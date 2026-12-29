//! Protocol-oriented ACP (JSON-RPC 2.0 over stdio) runtime adapter.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use crate::agent::{
    AgentEvent, ApprovalChoice, PlanEntry, ToolExecutionStatus, TurnStopReason,
};
use crate::gateway::GatewayError;
use crate::runtime::{
    COORDINATOR_CHANNEL_CAPACITY, EngineEvent, EngineExit, RuntimeCapabilities, RuntimeEngine,
    RuntimeId, RuntimeInput, RuntimeTurnFuture, reconcile_external_exit,
    run_agent_future_with_bridge,
};
use crate::security::{
    ApprovalDecision, PerFolderWriteLock, SessionGrants, ToolKind, WorkspaceJail,
    evaluate_tool_policy, redact_secrets,
};
use crate::storage::Storage;
use crate::tools::{ApprovalRequest, Cancellation};

use super::ExternalRuntimeError;
use super::consent::VerifiedExecutable;
use super::manifest::{
    CapabilityEnforcement, ExternalCapabilities, RuntimeManifest, RuntimeProtocol,
};
use super::process::{CANCEL_GRACE_MS, ProcessEnvConfig, SupervisedProcess};
use super::write_guard::{
    DEFAULT_APPROVAL_TIMEOUT, RpcId, WriteGate, WriteReject, WriteResult,
    resolve_safe_write_target, wait_for_cancel,
};

pub const ACP_PROTOCOL_VERSION: u32 = 1;
const MAX_HOST_READ_BYTES: usize = 1_048_576;
const SESSION_CANCEL_SEND_TIMEOUT: Duration = Duration::from_millis(250);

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
    pub approval_timeout: Option<Duration>,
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
    turn_counter: u64,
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
            turn_counter: 0,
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
        let mut setup_gate = WriteGate::new();

        let acp_session_id = match self.session_id.clone() {
            Some(existing) if !existing.trim().is_empty() => existing,
            _ => {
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
                    .pump_until_response(
                        id,
                        None,
                        0,
                        "",
                        &mut setup_gate,
                        &host,
                        &events,
                        &mut checkpoint_ids,
                        false,
                    )
                    .await?;
                let sid = result
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ExternalRuntimeError::Protocol(
                            "ответ session/new не содержит непустой sessionId".to_owned(),
                        )
                    })?
                    .to_owned();
                self.session_id = Some(sid.clone());
                sid
            }
        };

        self.turn_counter = self.turn_counter.saturating_add(1);
        let turn_id = self.turn_counter;
        let change_set_id = format!("acp-{}-{turn_id}", host.session_id);
        let mut turn_gate = WriteGate::new();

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
            .pump_until_response(
                prompt_id,
                Some(acp_session_id.as_str()),
                turn_id,
                &change_set_id,
                &mut turn_gate,
                &host,
                &events,
                &mut checkpoint_ids,
                true,
            )
            .await
        {
            Ok(result) => {
                let stop_reason =
                    parse_stop_reason(result.get("stopReason").and_then(Value::as_str));
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    events.send(AgentEvent::Done {
                        steps: u32::try_from(self.step_counter.max(0)).unwrap_or(u32::MAX),
                        checkpoint_ids: checkpoint_ids.clone(),
                        stop_reason,
                        assistant_message_id: None,
                    }),
                )
                .await;
                Ok(checkpoint_ids)
            }
            Err(ExternalRuntimeError::Cancelled) => {
                let _ = events.try_send(AgentEvent::Cancelled);
                Err(ExternalRuntimeError::Cancelled)
            }
            Err(err) => {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    events.send(AgentEvent::Error(GatewayError::Network(
                        err.user_message_ru(),
                    ))),
                )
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

    async fn send_json_bounded(
        &self,
        value: &Value,
        timeout: Duration,
    ) -> Result<(), ExternalRuntimeError> {
        let line = serde_json::to_string(value)
            .map_err(|err| ExternalRuntimeError::Protocol(err.to_string()))?;
        self.process.send_line_with_timeout(line, timeout).await
    }

    async fn cancel_and_shutdown(&mut self, send_session_cancel: bool) -> ExternalRuntimeError {
        if send_session_cancel && let Some(sid) = self.session_id.clone() {
            let cancel_note = json!({
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": { "sessionId": sid }
            });
            let _ = self
                .send_json_bounded(&cancel_note, SESSION_CANCEL_SEND_TIMEOUT)
                .await;
        }
        let _ = self
            .process
            .shutdown_with_cancel(Duration::from_millis(CANCEL_GRACE_MS))
            .await;
        ExternalRuntimeError::Cancelled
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

    #[allow(clippy::too_many_arguments)]
    async fn pump_until_response(
        &mut self,
        expected_id: u64,
        active_sid: Option<&str>,
        turn_id: u64,
        change_set_id: &str,
        gate: &mut WriteGate,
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
                    return Err(self.cancel_and_shutdown(send_session_cancel).await);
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
                    if let Err(err) = self
                        .handle_incoming_request(
                            req_id,
                            method,
                            params,
                            active_sid,
                            turn_id,
                            change_set_id,
                            gate,
                            host,
                            events,
                            checkpoint_ids,
                        )
                        .await
                    {
                        if err == ExternalRuntimeError::Cancelled {
                            return Err(self.cancel_and_shutdown(send_session_cancel).await);
                        }
                        return Err(err);
                    }
                } else if let Err(err) = self
                    .handle_notification(method, params, active_sid, events)
                    .await
                {
                    if err == ExternalRuntimeError::Cancelled {
                        return Err(self.cancel_and_shutdown(send_session_cancel).await);
                    }
                    return Err(err);
                }
            }
        }
    }

    async fn handle_notification(
        &mut self,
        method: &str,
        params: Value,
        active_sid: Option<&str>,
        events: &mpsc::Sender<AgentEvent>,
    ) -> Result<(), ExternalRuntimeError> {
        if method != "session/update" {
            return Ok(());
        }
        let Some(sid) = active_sid.filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        if params.get("sessionId").and_then(Value::as_str) != Some(sid) {
            return Ok(());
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
                    && events.send(AgentEvent::TextDelta(text)).await.is_err()
                {
                    return Err(ExternalRuntimeError::Cancelled);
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
                if events.send(AgentEvent::PlanUpdated { entries }).await.is_err() {
                    return Err(ExternalRuntimeError::Cancelled);
                }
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
                if events
                    .send(AgentEvent::ToolCallStarted {
                        step_id: self.step_counter,
                        call_id,
                        tool_name,
                        kind: map_tool_kind(update.get("kind").and_then(Value::as_str)),
                        target,
                    })
                    .await
                    .is_err()
                {
                    return Err(ExternalRuntimeError::Cancelled);
                }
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
                    .or_else(|| {
                        update
                            .get("output")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .unwrap_or_default();
                match status_str {
                    "denied" | "rejected" | "cancelled" => {
                        if events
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
                            .await
                            .is_err()
                        {
                            return Err(ExternalRuntimeError::Cancelled);
                        }
                    }
                    "completed" | "failed" => {
                        let status = if status_str == "completed" {
                            ToolExecutionStatus::Completed
                        } else {
                            ToolExecutionStatus::Failed
                        };
                        if events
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
                            .await
                            .is_err()
                        {
                            return Err(ExternalRuntimeError::Cancelled);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_incoming_request(
        &mut self,
        req_id: Value,
        method: &str,
        params: Value,
        active_sid: Option<&str>,
        turn_id: u64,
        change_set_id: &str,
        gate: &mut WriteGate,
        host: &AcpHostContext<'_>,
        events: &mpsc::Sender<AgentEvent>,
        checkpoint_ids: &mut Vec<i64>,
    ) -> Result<(), ExternalRuntimeError> {
        let Some(sid) = active_sid.filter(|s| !s.is_empty()) else {
            let reply = rpc_error(
                req_id,
                -32001,
                "host RPC is allowed only during an active prompt",
            );
            return self.send_json(&reply).await;
        };

        let mut cancelled_after_reply = false;
        let reply = match method {
            "session/request_permission" => {
                if !has_matching_session_id(&params, sid) {
                    rpc_error(req_id, -32001, "missing or mismatched active sessionId")
                } else {
                    match RpcId::from_value(&req_id) {
                        Err(reject) => {
                            let (code, msg) = reject.rpc_code_and_message(gate.is_blocked());
                            rpc_error(req_id, code, msg)
                        }
                        Ok(rpc_id) => {
                            if let Err(reject) = gate.record_rpc_id(&rpc_id) {
                                let (code, msg) = reject.rpc_code_and_message(gate.is_blocked());
                                let reply = rpc_error(req_id, code, msg);
                                let _ = self
                                    .send_json_bounded(&reply, SESSION_CANCEL_SEND_TIMEOUT)
                                    .await;
                                if gate.seen_overflow() {
                                    return Err(ExternalRuntimeError::Protocol(
                                        "превышен лимит RPC-запросов за ход (256)".to_owned(),
                                    ));
                                }
                                return Ok(());
                            }
                            let (reply, cancelled) =
                                self.handle_permission_request(req_id, params, host, events).await;
                            cancelled_after_reply = cancelled;
                            reply
                        }
                    }
                }
            }
            "fs/read_text_file" => {
                if !has_matching_session_id(&params, sid) {
                    rpc_error(req_id, -32001, "missing or mismatched active sessionId")
                } else {
                    match RpcId::from_value(&req_id) {
                        Err(reject) => {
                            let (code, msg) = reject.rpc_code_and_message(gate.is_blocked());
                            rpc_error(req_id, code, msg)
                        }
                        Ok(rpc_id) => {
                            if let Err(reject) = gate.record_rpc_id(&rpc_id) {
                                let (code, msg) = reject.rpc_code_and_message(gate.is_blocked());
                                let reply = rpc_error(req_id, code, msg);
                                let _ = self
                                    .send_json_bounded(&reply, SESSION_CANCEL_SEND_TIMEOUT)
                                    .await;
                                if gate.seen_overflow() {
                                    return Err(ExternalRuntimeError::Protocol(
                                        "превышен лимит RPC-запросов за ход (256)".to_owned(),
                                    ));
                                }
                                return Ok(());
                            }
                            handle_host_read(&req_id, &params, host)
                        }
                    }
                }
            }
            "fs/write_text_file" => {
                self.step_counter = self.step_counter.saturating_add(1);
                let step_id = self.step_counter;
                match RpcId::from_value(&req_id) {
                    Err(reject) => {
                        let (code, msg) = reject.rpc_code_and_message(gate.is_blocked());
                        rpc_error(req_id, code, msg)
                    }
                    Ok(rpc_id) => {
                        let (reply, cancelled) = self
                            .handle_gated_write(
                                req_id,
                                rpc_id,
                                &params,
                                sid,
                                turn_id,
                                change_set_id,
                                step_id,
                                gate,
                                host,
                                events,
                                checkpoint_ids,
                            )
                            .await?;
                        cancelled_after_reply = cancelled;
                        reply
                    }
                }
            }
            m if m.starts_with("terminal/") => rpc_error(
                req_id,
                -32601,
                "terminal access is disabled by host policy",
            ),
            _ => rpc_error(req_id, -32601, "method not supported by host"),
        };

        if cancelled_after_reply {
            let _ = self
                .send_json_bounded(&reply, SESSION_CANCEL_SEND_TIMEOUT)
                .await;
            return Err(ExternalRuntimeError::Cancelled);
        }
        self.send_json(&reply).await?;
        if gate.seen_overflow() {
            return Err(ExternalRuntimeError::Protocol(
                "превышен лимит RPC-запросов за ход (256)".to_owned(),
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_gated_write(
        &mut self,
        req_id: Value,
        rpc_id: RpcId,
        params: &Value,
        active_sid: &str,
        turn_id: u64,
        change_set_id: &str,
        step_id: i64,
        gate: &mut WriteGate,
        host: &AcpHostContext<'_>,
        events: &mpsc::Sender<AgentEvent>,
        checkpoint_ids: &mut Vec<i64>,
    ) -> Result<(Value, bool), ExternalRuntimeError> {
        let prepared = match gate.prepare(host, active_sid, turn_id, rpc_id, params) {
            Ok(item) => item,
            Err(reject) => {
                let (code, msg) = reject.rpc_code_and_message(gate.is_blocked());
                let reply = rpc_error(req_id, code, msg);
                if gate.seen_overflow() {
                    let _ = self
                        .send_json_bounded(&reply, SESSION_CANCEL_SEND_TIMEOUT)
                        .await;
                    return Err(ExternalRuntimeError::Protocol(
                        "превышен лимит RPC-запросов за ход (256)".to_owned(),
                    ));
                }
                return Ok((reply, false));
            }
        };

        if prepared.is_no_change() {
            return Ok((rpc_result(req_id, json!({})), false));
        }

        let timeout = host.approval_timeout.unwrap_or(DEFAULT_APPROVAL_TIMEOUT);
        let deadline = tokio::time::Instant::now() + timeout;
        let permit = match gate
            .approve(&prepared, step_id, events, host.cancellation, deadline)
            .await
        {
            Ok(permit) => permit,
            Err(reject) => {
                let (code, msg) = reject.rpc_code_and_message(gate.is_blocked());
                let cancelled = reject == WriteReject::Cancelled;
                return Ok((rpc_error(req_id, code, msg), cancelled));
            }
        };

        match gate.commit(host, step_id, prepared, permit, change_set_id) {
            WriteResult::NoChange => Ok((rpc_result(req_id, json!({})), false)),
            WriteResult::Applied { checkpoint_id } => {
                checkpoint_ids.push(checkpoint_id);
                Ok((rpc_result(req_id, json!({})), false))
            }
            WriteResult::Unconfirmed { checkpoint_id } => {
                checkpoint_ids.push(checkpoint_id);
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    events.send(AgentEvent::WriteUnconfirmed {
                        checkpoint_id,
                        change_set_id: change_set_id.to_owned(),
                    }),
                )
                .await;
                Ok((
                    rpc_error(
                        req_id,
                        -32009,
                        "write completed or may have completed, but rollback checkpoint is unconfirmed; further writes are blocked",
                    ),
                    false,
                ))
            }
            WriteResult::Rejected(reject) => {
                let (code, msg) = reject.rpc_code_and_message(gate.is_blocked());
                let cancelled = reject == WriteReject::Cancelled;
                Ok((rpc_error(req_id, code, msg), cancelled))
            }
        }
    }

    async fn handle_permission_request(
        &mut self,
        req_id: Value,
        params: Value,
        host: &AcpHostContext<'_>,
        events: &mpsc::Sender<AgentEvent>,
    ) -> (Value, bool) {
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

        let timeout = host.approval_timeout.unwrap_or(DEFAULT_APPROVAL_TIMEOUT);
        let deadline = tokio::time::Instant::now() + timeout;
        let (tx, rx) = oneshot::channel::<ApprovalChoice>();
        let event = AgentEvent::ApprovalRequired {
            step_id: self.step_counter,
            call_id,
            tool_name,
            request: ApprovalRequest {
                tool: "external_action",
                kind: ToolKind::Shell,
                target,
                preview: "Внешний движок запрашивает разрешение на действие.".to_owned(),
                diff: None,
                one_shot_only: false,
            },
            reply: tx,
        };

        let send_res = tokio::select! {
            biased;
            _ = wait_for_cancel(host.cancellation) => {
                return (cancelled_permission_result(req_id), true);
            }
            _ = tokio::time::sleep_until(deadline) => {
                return (cancelled_permission_result(req_id), false);
            }
            res = events.send(event) => res,
        };
        if send_res.is_err() {
            return (cancelled_permission_result(req_id), true);
        }

        let choice_res = tokio::select! {
            biased;
            _ = wait_for_cancel(host.cancellation) => {
                return (cancelled_permission_result(req_id), true);
            }
            _ = tokio::time::sleep_until(deadline) => {
                return (cancelled_permission_result(req_id), false);
            }
            res = rx => res,
        };
        if host.cancellation.is_some_and(Cancellation::is_cancelled) {
            return (cancelled_permission_result(req_id), true);
        }
        if tokio::time::Instant::now() >= deadline {
            return (cancelled_permission_result(req_id), false);
        }
        let Ok(choice) = choice_res else {
            return (cancelled_permission_result(req_id), true);
        };

        let options = params.get("options").and_then(Value::as_array);
        let reply = match choice {
            ApprovalChoice::Deny => cancelled_permission_result(req_id),
            ApprovalChoice::ApproveOnce => {
                match select_permission_option(options, "allow_once", "allow-once") {
                    Some(option_id) => rpc_result(
                        req_id,
                        json!({ "outcome": { "outcome": "selected", "optionId": option_id } }),
                    ),
                    None => cancelled_permission_result(req_id),
                }
            }
            ApprovalChoice::ApproveForSession => {
                match select_permission_option(options, "allow_always", "allow-always") {
                    Some(option_id) => rpc_result(
                        req_id,
                        json!({ "outcome": { "outcome": "selected", "optionId": option_id } }),
                    ),
                    None => cancelled_permission_result(req_id),
                }
            }
        };
        (reply, false)
    }
}

fn has_matching_session_id(params: &Value, expected_sid: &str) -> bool {
    !expected_sid.is_empty() && params.get("sessionId").and_then(Value::as_str) == Some(expected_sid)
}

fn cancelled_permission_result(req_id: Value) -> Value {
    rpc_result(req_id, json!({ "outcome": { "outcome": "cancelled" } }))
}

fn handle_host_read(req_id: &Value, params: &Value, host: &AcpHostContext<'_>) -> Value {
    if host.capabilities.read != CapabilityEnforcement::HostMediated {
        return rpc_error(
            req_id.clone(),
            -32601,
            "host-mediated fs/read_text_file is disabled",
        );
    }
    let Some(jail) = host.jail else {
        return rpc_error(req_id.clone(), -32000, "workspace jail is unavailable");
    };
    let Some(path) = params
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return rpc_error(req_id.clone(), -32602, "missing path parameter");
    };
    let empty_grants = SessionGrants::new();
    if let ApprovalDecision::Deny(reason) =
        evaluate_tool_policy(ToolKind::Read, path, &empty_grants)
    {
        return rpc_error(req_id.clone(), -32001, &reason);
    }
    let (resolved, _, rel_str) = match resolve_safe_write_target(jail, path) {
        Ok(parts) => parts,
        Err(_) => return rpc_error(req_id.clone(), -32001, "access denied outside workspace"),
    };
    if let ApprovalDecision::Deny(reason) =
        evaluate_tool_policy(ToolKind::Read, &rel_str, &empty_grants)
    {
        return rpc_error(req_id.clone(), -32001, &reason);
    }
    let meta = match fs::symlink_metadata(&resolved) {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => m,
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
            && let Some(id) = item
                .get("optionId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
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
            } else if let Some(s) = item
                .get("content")
                .and_then(|c| c.get("text"))
                .and_then(Value::as_str)
            {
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

/// [`RuntimeEngine`] wrapper driving [`run_acp_turn`] through the shared coordinator.
pub struct AcpEngine {
    verified: Mutex<Option<VerifiedExecutable>>,
    manifest: RuntimeManifest,
    cwd: PathBuf,
    env_cfg: ProcessEnvConfig,
    uses_proxy: bool,
    approval_timeout: Option<Duration>,
}

impl AcpEngine {
    pub fn new(
        verified: VerifiedExecutable,
        manifest: RuntimeManifest,
        cwd: PathBuf,
        env_cfg: ProcessEnvConfig,
        uses_proxy: bool,
        approval_timeout: Option<Duration>,
    ) -> Self {
        Self {
            verified: Mutex::new(Some(verified)),
            manifest,
            cwd,
            env_cfg,
            uses_proxy,
            approval_timeout,
        }
    }
}

impl RuntimeEngine for AcpEngine {
    fn id(&self) -> RuntimeId {
        RuntimeId::Acp
    }

    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities::acp(&self.manifest.capabilities, self.uses_proxy)
    }

    fn run_turn<'a>(
        &'a self,
        input: RuntimeInput<'a>,
        tx: mpsc::Sender<EngineEvent>,
    ) -> RuntimeTurnFuture<'a> {
        Box::pin(async move {
            let verified = match self
                .verified
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                Some(v) => v,
                None => {
                    return EngineExit::setup_failed(
                        "Исполняемый файл уже был использован для другого запуска.",
                    );
                }
            };
            let lock_dir = PerFolderWriteLock::effective_lock_dir();
            let host = AcpHostContext {
                jail: input.ctx.jail,
                storage: Some(input.ctx.storage),
                write_lock: Some(PerFolderWriteLock::shared()),
                lock_dir: Some(lock_dir.as_path()),
                session_id: input.ctx.session_id,
                capabilities: self.manifest.capabilities,
                cancellation: input.ctx.cancellation.as_ref(),
                approval_timeout: self.approval_timeout,
            };
            let (agent_tx, agent_rx) = mpsc::channel::<AgentEvent>(COORDINATOR_CHANNEL_CAPACITY);
            let turn_fut = run_acp_turn(
                verified,
                &self.manifest,
                &self.cwd,
                &self.env_cfg,
                input.prompt,
                host,
                agent_tx,
            );
            run_agent_future_with_bridge(turn_fut, agent_rx, tx, reconcile_external_exit).await
        })
    }
}
