//! Protocol-oriented ACP (JSON-RPC 2.0 over stdio) runtime adapter.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use similar::TextDiff;
use tokio::sync::{mpsc, oneshot};

use crate::agent::{
    AgentEvent, ApprovalChoice, PlanEntry, ToolExecutionStatus, TurnStopReason,
};
use crate::gateway::GatewayError;
use crate::security::{
    ApprovalDecision, CheckpointManager, PerFolderWriteLock, SessionGrants, ToolKind,
    WorkspaceJail, evaluate_tool_policy, redact_secrets,
};
use crate::storage::Storage;
use crate::tools::{ApprovalRequest, Cancellation};

use super::ExternalRuntimeError;
use super::consent::VerifiedExecutable;
use super::manifest::{CapabilityEnforcement, ExternalCapabilities, RuntimeManifest, RuntimeProtocol};
use super::process::{CANCEL_GRACE_MS, ProcessEnvConfig, SupervisedProcess};

pub const ACP_PROTOCOL_VERSION: u32 = 1;
const MAX_HOST_READ_BYTES: usize = 1_048_576;
const MAX_HOST_WRITE_BYTES: usize = 1_048_576;

static WRITE_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Host-side security dependencies optionally exposed to an ACP runtime for
/// `HostMediated` file operations. Terminal access is always denied.
pub struct AcpHostContext<'a> {
    pub jail: Option<&'a WorkspaceJail>,
    pub storage: Option<&'a Storage>,
    pub write_lock: Option<&'a PerFolderWriteLock>,
    pub lock_dir: Option<&'a Path>,
    pub session_id: i64,
    pub capabilities: ExternalCapabilities,
    pub cancellation: Option<&'a Cancellation>,
}

/// Runs only the `initialize` handshake against a hash-verified executable and
/// terminates the process cleanly afterwards.
pub async fn verify_handshake(
    verified: VerifiedExecutable,
    manifest: &RuntimeManifest,
    cwd: &Path,
    env_cfg: &ProcessEnvConfig,
    timeout: Duration,
) -> Result<Value, ExternalRuntimeError> {
    if manifest.protocol != RuntimeProtocol::AcpStdio {
        return Err(ExternalRuntimeError::Protocol(format!(
            "ожидается протокол acp_stdio, получен {}",
            manifest.protocol.as_str()
        )));
    }
    let mut adapter = AcpRuntimeAdapter::start_verified(verified, manifest.clone(), cwd, env_cfg)?;
    let init_res = adapter.initialize(timeout, None).await;
    let _ = adapter
        .shutdown(Duration::from_millis(CANCEL_GRACE_MS))
        .await;
    init_res
}

/// Convenience helper that spawns, handshakes, executes one prompt turn, and shuts down.
pub async fn run_acp_turn(
    verified: VerifiedExecutable,
    manifest: &RuntimeManifest,
    cwd: &Path,
    env_cfg: &ProcessEnvConfig,
    prompt: &str,
    host: AcpHostContext<'_>,
    events: mpsc::Sender<AgentEvent>,
) -> Result<Vec<i64>, ExternalRuntimeError> {
    let mut adapter = AcpRuntimeAdapter::start_verified(verified, manifest.clone(), cwd, env_cfg)?;
    if let Err(err) = adapter
        .initialize(Duration::from_secs(10), host.cancellation)
        .await
    {
        let _ = adapter
            .shutdown(Duration::from_millis(CANCEL_GRACE_MS))
            .await;
        return Err(err);
    }
    let turn_res = adapter.run_prompt(prompt, cwd, host, events).await;
    let _ = adapter
        .shutdown(Duration::from_millis(CANCEL_GRACE_MS))
        .await;
    turn_res
}

/// Stateful ACP JSON-RPC 2.0 client over [`SupervisedProcess`].
pub struct AcpRuntimeAdapter {
    manifest: RuntimeManifest,
    process: SupervisedProcess,
    next_id: u64,
    session_id: Option<String>,
    step_counter: i64,
}

impl AcpRuntimeAdapter {
    /// Spawns a hash-verified ACP external runtime process.
    pub fn start_verified(
        verified: VerifiedExecutable,
        manifest: RuntimeManifest,
        cwd: &Path,
        env_cfg: &ProcessEnvConfig,
    ) -> Result<Self, ExternalRuntimeError> {
        if manifest.protocol != RuntimeProtocol::AcpStdio {
            return Err(ExternalRuntimeError::Protocol(format!(
                "неподдерживаемый протокол для ACP-адаптера: {}",
                manifest.protocol.as_str()
            )));
        }
        let process = SupervisedProcess::spawn_verified(verified, &manifest, cwd, env_cfg)?;
        Ok(Self {
            manifest,
            process,
            next_id: 1,
            session_id: None,
            step_counter: 0,
        })
    }

    pub fn manifest(&self) -> &RuntimeManifest {
        &self.manifest
    }

    pub fn stderr_snapshot(&self) -> String {
        self.process.stderr_snapshot()
    }

    pub fn stderr_len(&self) -> usize {
        self.process.stderr_len()
    }

    /// Sends JSON-RPC `initialize` and waits for the matching response.
    pub async fn initialize(
        &mut self,
        timeout: Duration,
        cancellation: Option<&Cancellation>,
    ) -> Result<Value, ExternalRuntimeError> {
        let id = self.alloc_id();
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": ACP_PROTOCOL_VERSION,
                "clientCapabilities": {
                    "fs": {
                        "readTextFile": self.manifest.capabilities.read == CapabilityEnforcement::HostMediated,
                        "writeTextFile": self.manifest.capabilities.write == CapabilityEnforcement::HostMediated
                    },
                    "terminal": false
                },
                "clientInfo": {
                    "name": "hubneuro-desktop",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        });
        self.send_json(&req).await?;
        let fut = self.wait_for_response_id(id, cancellation);
        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(err)) => Err(err),
            Err(_) => {
                self.process.kill().await;
                Err(ExternalRuntimeError::Timeout)
            }
        }
    }

    /// Opens an ACP session (`session/new`) if needed and executes `session/prompt`.
    pub async fn run_prompt(
        &mut self,
        prompt: &str,
        cwd: &Path,
        host: AcpHostContext<'_>,
        events: mpsc::Sender<AgentEvent>,
    ) -> Result<Vec<i64>, ExternalRuntimeError> {
        let mut checkpoint_ids: Vec<i64> = Vec::new();
        let acp_session_id = match self.session_id.clone() {
            Some(existing) => existing,
            None => {
                let id = self.alloc_id();
                let req = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "session/new",
                    "params": {
                        "cwd": cwd.to_string_lossy(),
                        "mcpServers": []
                    }
                });
                self.send_json(&req).await?;
                let result = self
                    .pump_until_response(id, &host, &events, &mut checkpoint_ids, false)
                    .await?;
                let sid = result
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ExternalRuntimeError::Protocol(
                            "ответ session/new не содержит sessionId".to_owned(),
                        )
                    })?
                    .to_owned();
                self.session_id = Some(sid.clone());
                sid
            }
        };

        let prompt_id = self.alloc_id();
        let req = json!({
            "jsonrpc": "2.0",
            "id": prompt_id,
            "method": "session/prompt",
            "params": {
                "sessionId": acp_session_id,
                "prompt": [
                    { "type": "text", "text": prompt }
                ]
            }
        });
        self.send_json(&req).await?;

        match self
            .pump_until_response(prompt_id, &host, &events, &mut checkpoint_ids, true)
            .await
        {
            Ok(result) => {
                let stop_reason = parse_stop_reason(result.get("stopReason").and_then(Value::as_str));
                let _ = events
                    .send(AgentEvent::Done {
                        steps: u32::try_from(self.step_counter.max(0)).unwrap_or(u32::MAX),
                        checkpoint_ids: checkpoint_ids.clone(),
                        stop_reason,
                        assistant_message_id: None,
                    })
                    .await;
                Ok(checkpoint_ids)
            }
            Err(ExternalRuntimeError::Cancelled) => {
                let _ = events.send(AgentEvent::Cancelled).await;
                Err(ExternalRuntimeError::Cancelled)
            }
            Err(err) => {
                let _ = events
                    .send(AgentEvent::Error(GatewayError::Network(err.user_message_ru())))
                    .await;
                Err(err)
            }
        }
    }

    /// Gracefully stops the supervised ACP process, force-killing after `grace`.
    pub async fn shutdown(
        &mut self,
        grace: Duration,
    ) -> Result<Option<i32>, ExternalRuntimeError> {
        self.process.shutdown_with_cancel(grace).await
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    async fn send_json(&self, value: &Value) -> Result<(), ExternalRuntimeError> {
        let line = serde_json::to_string(value)
            .map_err(|err| ExternalRuntimeError::Protocol(err.to_string()))?;
        self.process.send_line(line).await
    }

    async fn wait_for_response_id(
        &mut self,
        expected_id: u64,
        cancellation: Option<&Cancellation>,
    ) -> Result<Value, ExternalRuntimeError> {
        loop {
            let line = match self.process.recv_line_with_cancel(cancellation).await {
                Ok(Some(line)) => line,
                Ok(None) => {
                    return Err(ExternalRuntimeError::ProcessExited {
                        code: None,
                        stderr_tail: self.process.stderr_snapshot(),
                    });
                }
                Err(ExternalRuntimeError::Cancelled) => {
                    self.process.kill().await;
                    return Err(ExternalRuntimeError::Cancelled);
                }
                Err(err) => return Err(err),
            };
            if line.trim().is_empty() {
                continue;
            }
            let msg: Value = serde_json::from_str(&line).map_err(|err| {
                ExternalRuntimeError::Protocol(format!("некорректный JSON-RPC ответ: {err}"))
            })?;
            if let Some(id) = msg.get("id").and_then(Value::as_u64)
                && id == expected_id
                && (msg.get("result").is_some() || msg.get("error").is_some())
            {
                return extract_rpc_result(msg);
            }
        }
    }

    async fn pump_until_response(
        &mut self,
        expected_id: u64,
        host: &AcpHostContext<'_>,
        events: &mpsc::Sender<AgentEvent>,
        checkpoint_ids: &mut Vec<i64>,
        send_session_cancel: bool,
    ) -> Result<Value, ExternalRuntimeError> {
        loop {
            let line = match self.process.recv_line_with_cancel(host.cancellation).await {
                Ok(Some(line)) => line,
                Ok(None) => {
                    return Err(ExternalRuntimeError::ProcessExited {
                        code: None,
                        stderr_tail: self.process.stderr_snapshot(),
                    });
                }
                Err(ExternalRuntimeError::Cancelled) => {
                    if send_session_cancel
                        && let Some(sid) = self.session_id.as_deref()
                    {
                        let cancel_note = json!({
                            "jsonrpc": "2.0",
                            "method": "session/cancel",
                            "params": { "sessionId": sid }
                        });
                        let _ = self.send_json(&cancel_note).await;
                    }
                    let _ = self
                        .process
                        .shutdown_with_cancel(Duration::from_millis(CANCEL_GRACE_MS))
                        .await;
                    return Err(ExternalRuntimeError::Cancelled);
                }
                Err(err) => return Err(err),
            };

            if line.trim().is_empty() {
                continue;
            }
            let msg: Value = serde_json::from_str(&line).map_err(|err| {
                ExternalRuntimeError::Protocol(format!("некорректный JSON-RPC кадр: {err}"))
            })?;

            // Incoming response matching our request id.
            if msg.get("method").is_none()
                && let Some(id) = msg.get("id").and_then(Value::as_u64)
                && id == expected_id
            {
                return extract_rpc_result(msg);
            }

            if let Some(method) = msg.get("method").and_then(Value::as_str) {
                let params = msg.get("params").cloned().unwrap_or(Value::Null);
                if let Some(req_id) = msg.get("id").cloned() {
                    self.handle_incoming_request(req_id, method, params, host, events, checkpoint_ids)
                        .await?;
                } else {
                    self.handle_notification(method, params, events).await;
                }
            }
        }
    }

    async fn handle_notification(
        &mut self,
        method: &str,
        params: Value,
        events: &mpsc::Sender<AgentEvent>,
    ) {
        if method != "session/update" {
            return;
        }
        let update = params.get("update").unwrap_or(&params);
        let kind = update
            .get("sessionUpdate")
            .or_else(|| update.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("");
        match kind {
            "agent_message_chunk" => {
                if let Some(text) = extract_content_text(update.get("content"))
                    && !text.is_empty()
                {
                    let _ = events.send(AgentEvent::TextDelta(text)).await;
                }
            }
            "plan" => {
                let entries = update
                    .get("entries")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| {
                                let title = item
                                    .get("content")
                                    .or_else(|| item.get("title"))
                                    .and_then(Value::as_str)?
                                    .to_owned();
                                let status = item
                                    .get("status")
                                    .and_then(Value::as_str)
                                    .unwrap_or("pending")
                                    .to_owned();
                                Some(PlanEntry { title, status })
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let _ = events.send(AgentEvent::PlanUpdated { entries }).await;
            }
            "tool_call" => {
                self.step_counter = self.step_counter.saturating_add(1);
                let call_id = update
                    .get("toolCallId")
                    .or_else(|| update.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_owned();
                let tool_name = update
                    .get("title")
                    .or_else(|| update.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("external_tool")
                    .to_owned();
                let target = update
                    .get("target")
                    .or_else(|| update.get("kind"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let _ = events
                    .send(AgentEvent::ToolCallStarted {
                        step_id: self.step_counter,
                        call_id,
                        tool_name,
                        kind: map_tool_kind(update.get("kind").and_then(Value::as_str)),
                        target,
                    })
                    .await;
            }
            "tool_call_update" => {
                let status_str = update
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("in_progress");
                let call_id = update
                    .get("toolCallId")
                    .or_else(|| update.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_owned();
                let tool_name = update
                    .get("title")
                    .or_else(|| update.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("external_tool")
                    .to_owned();
                let tool_kind = map_tool_kind(update.get("kind").and_then(Value::as_str));
                let preview = update
                    .get("content")
                    .and_then(extract_content_text_opt)
                    .or_else(|| update.get("output").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_default();
                match status_str {
                    "denied" | "rejected" | "cancelled" => {
                        let _ = events
                            .send(AgentEvent::ToolDenied {
                                step_id: self.step_counter.max(1),
                                call_id,
                                tool_name,
                                kind: tool_kind,
                                reason: if preview.is_empty() {
                                    "Отклонено внешним движком.".to_owned()
                                } else {
                                    preview
                                },
                            })
                            .await;
                    }
                    "completed" | "failed" => {
                        let status = if status_str == "completed" {
                            ToolExecutionStatus::Completed
                        } else {
                            ToolExecutionStatus::Failed
                        };
                        let _ = events
                            .send(AgentEvent::ToolCompleted {
                                step_id: self.step_counter.max(1),
                                call_id,
                                tool_name,
                                kind: tool_kind,
                                status,
                                checkpoint_id: None,
                                output_preview: preview,
                                truncated: false,
                                diff: None,
                            })
                            .await;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    async fn handle_incoming_request(
        &mut self,
        req_id: Value,
        method: &str,
        params: Value,
        host: &AcpHostContext<'_>,
        events: &mpsc::Sender<AgentEvent>,
        checkpoint_ids: &mut Vec<i64>,
    ) -> Result<(), ExternalRuntimeError> {
        let reply = match method {
            "session/request_permission" => {
                self.handle_permission_request(req_id, params, events).await
            }
            "fs/read_text_file" => handle_host_read(&req_id, &params, host),
            "fs/write_text_file" => {
                self.step_counter = self.step_counter.saturating_add(1);
                handle_host_write(&req_id, &params, host, self.step_counter, checkpoint_ids)
            }
            m if m.starts_with("terminal/") => rpc_error(
                req_id,
                -32601,
                "terminal access is disabled by host policy",
            ),
            _ => rpc_error(req_id, -32601, "method not supported by host"),
        };
        self.send_json(&reply).await
    }

    async fn handle_permission_request(
        &mut self,
        req_id: Value,
        params: Value,
        events: &mpsc::Sender<AgentEvent>,
    ) -> Value {
        self.step_counter = self.step_counter.saturating_add(1);
        let call_id = params
            .get("toolCall")
            .and_then(|t| t.get("toolCallId"))
            .and_then(Value::as_str)
            .unwrap_or("permission")
            .to_owned();
        let tool_name = params
            .get("toolCall")
            .and_then(|t| t.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("external_action")
            .to_owned();
        let target = params
            .get("toolCall")
            .and_then(|t| t.get("rawInput"))
            .map(Value::to_string)
            .unwrap_or_else(|| tool_name.clone());
        let (tx, rx) = oneshot::channel::<ApprovalChoice>();
        let send_res = events
            .send(AgentEvent::ApprovalRequired {
                step_id: self.step_counter,
                call_id,
                tool_name: tool_name.clone(),
                request: ApprovalRequest {
                    tool: "external_action",
                    kind: ToolKind::Shell,
                    target,
                    preview: "Внешний движок запрашивает разрешение на действие.".to_owned(),
                    diff: None,
                },
                reply: tx,
            })
            .await;
        if send_res.is_err() {
            return rpc_result(req_id, json!({ "outcome": { "outcome": "cancelled" } }));
        }
        let choice = rx.await.unwrap_or(ApprovalChoice::Deny);
        let options = params.get("options").and_then(Value::as_array);
        match choice {
            ApprovalChoice::Deny => {
                rpc_result(req_id, json!({ "outcome": { "outcome": "cancelled" } }))
            }
            ApprovalChoice::ApproveOnce => {
                let option_id = select_permission_option(options, "allow_once", "allow-once")
                    .unwrap_or_else(|| "allow_once".to_owned());
                rpc_result(
                    req_id,
                    json!({ "outcome": { "outcome": "selected", "optionId": option_id } }),
                )
            }
            ApprovalChoice::ApproveForSession => {
                let option_id = select_permission_option(options, "allow_always", "allow-always")
                    .or_else(|| select_permission_option(options, "allow_once", "allow-once"))
                    .unwrap_or_else(|| "allow_always".to_owned());
                rpc_result(
                    req_id,
                    json!({ "outcome": { "outcome": "selected", "optionId": option_id } }),
                )
            }
        }
    }
}

fn handle_host_read(req_id: &Value, params: &Value, host: &AcpHostContext<'_>) -> Value {
    if host.capabilities.read != CapabilityEnforcement::HostMediated {
        return rpc_error(req_id.clone(), -32601, "host-mediated fs/read_text_file is disabled");
    }
    let Some(jail) = host.jail else {
        return rpc_error(req_id.clone(), -32000, "workspace jail is unavailable");
    };
    let Some(path) = params.get("path").and_then(Value::as_str) else {
        return rpc_error(req_id.clone(), -32602, "missing path parameter");
    };
    let empty_grants = SessionGrants::new();
    if let ApprovalDecision::Deny(reason) =
        evaluate_tool_policy(ToolKind::Read, path, &empty_grants)
    {
        return rpc_error(req_id.clone(), -32001, &reason);
    }
    let resolved = match jail.resolve(path) {
        Ok(p) => p,
        Err(_) => return rpc_error(req_id.clone(), -32001, "access denied outside workspace"),
    };
    if let Ok(rel) = resolved.strip_prefix(jail.root()) {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if let ApprovalDecision::Deny(reason) =
            evaluate_tool_policy(ToolKind::Read, &rel_str, &empty_grants)
        {
            return rpc_error(req_id.clone(), -32001, &reason);
        }
    }
    let meta = match fs::metadata(&resolved) {
        Ok(m) if m.is_file() => m,
        _ => return rpc_error(req_id.clone(), -32002, "file not found or not a regular file"),
    };
    if meta.len() > MAX_HOST_READ_BYTES as u64 {
        return rpc_error(req_id.clone(), -32003, "file exceeds 1 MiB host read limit");
    }
    match fs::read_to_string(&resolved) {
        Ok(content) => rpc_result(req_id.clone(), json!({ "content": redact_secrets(&content) })),
        Err(_) => rpc_error(req_id.clone(), -32004, "failed to read UTF-8 file"),
    }
}

fn handle_host_write(
    req_id: &Value,
    params: &Value,
    host: &AcpHostContext<'_>,
    step_id: i64,
    checkpoint_ids: &mut Vec<i64>,
) -> Value {
    if host.capabilities.write != CapabilityEnforcement::HostMediated {
        return rpc_error(req_id.clone(), -32601, "host-mediated fs/write_text_file is disabled");
    }
    let (Some(jail), Some(storage), Some(write_lock), Some(lock_dir)) =
        (host.jail, host.storage, host.write_lock, host.lock_dir)
    else {
        return rpc_error(req_id.clone(), -32000, "host write guards are unavailable");
    };
    let (Some(path), Some(content)) = (
        params.get("path").and_then(Value::as_str),
        params.get("content").and_then(Value::as_str),
    ) else {
        return rpc_error(req_id.clone(), -32602, "missing path or content parameter");
    };
    if content.len() > MAX_HOST_WRITE_BYTES {
        return rpc_error(req_id.clone(), -32003, "content exceeds 1 MiB host write limit");
    }
    let empty_grants = SessionGrants::new();
    if let ApprovalDecision::Deny(reason) =
        evaluate_tool_policy(ToolKind::Write, path, &empty_grants)
    {
        return rpc_error(req_id.clone(), -32001, &reason);
    }
    let _lease = match write_lock.try_acquire(jail, lock_dir) {
        Ok(lease) => lease,
        Err(_) => return rpc_error(req_id.clone(), -32005, "workspace is locked by another write"),
    };
    let resolved = match jail.resolve(path) {
        Ok(p) => p,
        Err(_) => return rpc_error(req_id.clone(), -32001, "access denied outside workspace"),
    };
    if let Ok(rel) = resolved.strip_prefix(jail.root()) {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if let ApprovalDecision::Deny(reason) =
            evaluate_tool_policy(ToolKind::Write, &rel_str, &empty_grants)
        {
            return rpc_error(req_id.clone(), -32001, &reason);
        }
    }
    let prior_text = fs::read_to_string(&resolved).unwrap_or_default();
    let checkpoint_id = match CheckpointManager::snapshot_before_write(
        storage,
        jail,
        host.session_id,
        step_id,
        format!("ACP write: {path}"),
        [path],
    ) {
        Ok(id) => id,
        Err(_) => return rpc_error(req_id.clone(), -32006, "failed to create checkpoint"),
    };
    if let Some(parent) = resolved.parent()
        && let Err(_) = fs::create_dir_all(parent)
    {
        return rpc_error(req_id.clone(), -32007, "failed to create parent directory");
    }
    let seq = WRITE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = resolved.with_file_name(format!(
        ".hubneuro-acp-{}-{seq}.tmp",
        std::process::id()
    ));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp_path, &resolved)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return rpc_error(req_id.clone(), -32008, "failed to write file");
    }
    let (added, removed) = count_changed_lines(&prior_text, content);
    let _ = CheckpointManager::record_after_write(
        storage,
        jail,
        checkpoint_id,
        path,
        added,
        removed,
    );
    checkpoint_ids.push(checkpoint_id);
    rpc_result(req_id.clone(), json!({}))
}

fn count_changed_lines(old: &str, new: &str) -> (u32, u32) {
    let diff = TextDiff::from_lines(old, new);
    let mut added = 0u32;
    let mut removed = 0u32;
    for change in diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Insert => added = added.saturating_add(1),
            similar::ChangeTag::Delete => removed = removed.saturating_add(1),
            similar::ChangeTag::Equal => {}
        }
    }
    (added, removed)
}

fn extract_rpc_result(msg: Value) -> Result<Value, ExternalRuntimeError> {
    if let Some(err) = msg.get("error") {
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown JSON-RPC error");
        return Err(ExternalRuntimeError::Protocol(message.to_owned()));
    }
    Ok(msg.get("result").cloned().unwrap_or(Value::Null))
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn select_permission_option(
    options: Option<&Vec<Value>>,
    kind_snake: &str,
    kind_kebab: &str,
) -> Option<String> {
    let items = options?;
    for item in items {
        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
        if (kind == kind_snake || kind == kind_kebab)
            && let Some(id) = item.get("optionId").and_then(Value::as_str)
        {
            return Some(id.to_owned());
        }
    }
    None
}

fn extract_content_text(value: Option<&Value>) -> Option<String> {
    value.and_then(extract_content_text_opt)
}

fn extract_content_text_opt(value: &Value) -> Option<String> {
    if let Some(s) = value.as_str() {
        return Some(s.to_owned());
    }
    if let Some(s) = value.get("text").and_then(Value::as_str) {
        return Some(s.to_owned());
    }
    if let Some(arr) = value.as_array() {
        let mut out = String::new();
        for item in arr {
            if let Some(s) = item.get("text").and_then(Value::as_str) {
                out.push_str(s);
            } else if let Some(s) = item.get("content").and_then(|c| c.get("text")).and_then(Value::as_str) {
                out.push_str(s);
            }
        }
        return if out.is_empty() { None } else { Some(out) };
    }
    None
}

fn map_tool_kind(raw: Option<&str>) -> ToolKind {
    match raw.unwrap_or("") {
        "read" => ToolKind::Read,
        "search" => ToolKind::Search,
        "edit" | "write" | "delete" | "move" => ToolKind::Write,
        "execute" | "shell" => ToolKind::Shell,
        _ => ToolKind::Read,
    }
}

fn parse_stop_reason(raw: Option<&str>) -> TurnStopReason {
    match raw {
        Some("end_turn") | None => TurnStopReason::EndTurn,
        Some("cancelled") => TurnStopReason::Cancelled,
        Some("max_tokens") => TurnStopReason::BudgetReached,
        Some("max_turn_requests") => TurnStopReason::MaxSteps,
        Some(other) => TurnStopReason::Other(other.to_owned()),
    }
}
