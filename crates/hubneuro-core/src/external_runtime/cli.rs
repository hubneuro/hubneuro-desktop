//! Protocol-oriented CLI adapters (`JsonRpcStdio` and `NdjsonOneShot`).

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::agent::{AgentEvent, ToolExecutionStatus, TurnStopReason};
use crate::gateway::{GatewayError, Usage};
use crate::runtime::{
    COORDINATOR_CHANNEL_CAPACITY, EngineEvent, EngineExit, RuntimeCapabilities, RuntimeEngine,
    RuntimeId, RuntimeInput, RuntimeTurnFuture, reconcile_external_exit,
    run_agent_future_with_bridge,
};
use crate::security::ToolKind;
use crate::tools::Cancellation;

use super::ExternalRuntimeError;
use super::consent::VerifiedExecutable;
use super::manifest::{RuntimeManifest, RuntimeProtocol};
use super::process::{CANCEL_GRACE_MS, ProcessEnvConfig, SupervisedProcess};

/// Adapter supporting structured `JsonRpcStdio` and `NdjsonOneShot` external CLIs.
pub struct CliRuntimeAdapter {
    manifest: RuntimeManifest,
}

impl CliRuntimeAdapter {
    pub fn new(manifest: RuntimeManifest) -> Result<Self, ExternalRuntimeError> {
        match manifest.protocol {
            RuntimeProtocol::JsonRpcStdio | RuntimeProtocol::NdjsonOneShot => Ok(Self { manifest }),
            RuntimeProtocol::AcpStdio => Err(ExternalRuntimeError::Protocol(
                "для протокола acp_stdio используйте AcpRuntimeAdapter".to_owned(),
            )),
        }
    }

    pub fn manifest(&self) -> &RuntimeManifest {
        &self.manifest
    }

    /// Runs one prompt turn against a hash-verified CLI runtime process.
    ///
    /// In `NdjsonOneShot` mode, `stdin` is closed immediately after writing the
    /// single JSON request object.
    pub async fn run_prompt(
        &self,
        verified: VerifiedExecutable,
        cwd: &Path,
        env_cfg: &ProcessEnvConfig,
        prompt: &str,
        cancellation: Option<&Cancellation>,
        events: mpsc::Sender<AgentEvent>,
    ) -> Result<(), ExternalRuntimeError> {
        match self.manifest.protocol {
            RuntimeProtocol::NdjsonOneShot => {
                self.run_ndjson_one_shot(verified, cwd, env_cfg, prompt, cancellation, events)
                    .await
            }
            RuntimeProtocol::JsonRpcStdio => {
                self.run_json_rpc(verified, cwd, env_cfg, prompt, cancellation, events)
                    .await
            }
            RuntimeProtocol::AcpStdio => Err(ExternalRuntimeError::Protocol(
                "для протокола acp_stdio используйте AcpRuntimeAdapter".to_owned(),
            )),
        }
    }

    async fn run_ndjson_one_shot(
        &self,
        verified: VerifiedExecutable,
        cwd: &Path,
        env_cfg: &ProcessEnvConfig,
        prompt: &str,
        cancellation: Option<&Cancellation>,
        events: mpsc::Sender<AgentEvent>,
    ) -> Result<(), ExternalRuntimeError> {
        let mut process = SupervisedProcess::spawn_verified(verified, &self.manifest, cwd, env_cfg)?;
        let req = json!({
            "type": "prompt",
            "prompt": prompt,
            "cwd": cwd.to_string_lossy()
        });
        let line = serde_json::to_string(&req)
            .map_err(|err| ExternalRuntimeError::Protocol(err.to_string()))?;
        process.send_line(line).await?;
        process.close_stdin().await?;

        let mut step_counter = 0i64;
        let mut saw_done = false;
        let mut result = Ok(());

        loop {
            let next = match process.recv_line_with_cancel(cancellation).await {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(ExternalRuntimeError::Cancelled) => {
                    let _ = events.send(AgentEvent::Cancelled).await;
                    result = Err(ExternalRuntimeError::Cancelled);
                    break;
                }
                Err(err) => {
                    let _ = events
                        .send(AgentEvent::Error(GatewayError::Network(err.user_message_ru())))
                        .await;
                    result = Err(err);
                    break;
                }
            };
            if next.trim().is_empty() {
                continue;
            }
            let obj: Value = match serde_json::from_str(&next) {
                Ok(v) => v,
                Err(err) => {
                    let proto = ExternalRuntimeError::Protocol(format!(
                        "некорректная NDJSON строка: {err}"
                    ));
                    let _ = events
                        .send(AgentEvent::Error(GatewayError::Network(proto.user_message_ru())))
                        .await;
                    result = Err(proto);
                    break;
                }
            };
            match dispatch_ndjson_event(&obj, &mut step_counter, &events).await {
                NdjsonFlow::Continue => {}
                NdjsonFlow::Done => {
                    saw_done = true;
                    break;
                }
                NdjsonFlow::Error(msg) => {
                    let proto = ExternalRuntimeError::Protocol(msg);
                    let _ = events
                        .send(AgentEvent::Error(GatewayError::Network(proto.user_message_ru())))
                        .await;
                    result = Err(proto);
                    break;
                }
            }
        }

        let _ = process
            .shutdown_with_cancel(Duration::from_millis(CANCEL_GRACE_MS))
            .await;

        if result.is_ok() && !saw_done {
            let eof_err = ExternalRuntimeError::PrematureEof;
            let _ = events
                .send(AgentEvent::Error(GatewayError::Network(
                    eof_err.user_message_ru(),
                )))
                .await;
            result = Err(eof_err);
        }
        result
    }

    async fn run_json_rpc(
        &self,
        verified: VerifiedExecutable,
        cwd: &Path,
        env_cfg: &ProcessEnvConfig,
        prompt: &str,
        cancellation: Option<&Cancellation>,
        events: mpsc::Sender<AgentEvent>,
    ) -> Result<(), ExternalRuntimeError> {
        let mut process = SupervisedProcess::spawn_verified(verified, &self.manifest, cwd, env_cfg)?;
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "prompt",
            "params": {
                "prompt": prompt,
                "cwd": cwd.to_string_lossy()
            }
        });
        let line = serde_json::to_string(&req)
            .map_err(|err| ExternalRuntimeError::Protocol(err.to_string()))?;
        process.send_line(line).await?;

        let mut step_counter = 0i64;
        let mut saw_done = false;
        let mut result = Ok(());

        loop {
            let next = match process.recv_line_with_cancel(cancellation).await {
                Ok(Some(line)) => line,
                Ok(None) => {
                    let eof_err = ExternalRuntimeError::PrematureEof;
                    let _ = events
                        .send(AgentEvent::Error(GatewayError::Network(
                            eof_err.user_message_ru(),
                        )))
                        .await;
                    result = Err(eof_err);
                    break;
                }
                Err(ExternalRuntimeError::Cancelled) => {
                    let cancel_note = json!({
                        "jsonrpc": "2.0",
                        "method": "cancel",
                        "params": { "id": 1 }
                    });
                    if let Ok(text) = serde_json::to_string(&cancel_note) {
                        let _ = process.send_line(text).await;
                    }
                    let _ = events.send(AgentEvent::Cancelled).await;
                    result = Err(ExternalRuntimeError::Cancelled);
                    break;
                }
                Err(err) => {
                    let _ = events
                        .send(AgentEvent::Error(GatewayError::Network(err.user_message_ru())))
                        .await;
                    result = Err(err);
                    break;
                }
            };
            if next.trim().is_empty() {
                continue;
            }
            let obj: Value = match serde_json::from_str(&next) {
                Ok(v) => v,
                Err(err) => {
                    let proto = ExternalRuntimeError::Protocol(format!(
                        "некорректный JSON-RPC ответ: {err}"
                    ));
                    let _ = events
                        .send(AgentEvent::Error(GatewayError::Network(proto.user_message_ru())))
                        .await;
                    result = Err(proto);
                    break;
                }
            };
            if let Some(method) = obj.get("method").and_then(Value::as_str) {
                if method == "event"
                    && let Some(params) = obj.get("params")
                {
                    match dispatch_ndjson_event(params, &mut step_counter, &events).await {
                        NdjsonFlow::Continue => {}
                        NdjsonFlow::Done => {
                            saw_done = true;
                        }
                        NdjsonFlow::Error(msg) => {
                            let proto = ExternalRuntimeError::Protocol(msg);
                            let _ = events
                                .send(AgentEvent::Error(GatewayError::Network(
                                    proto.user_message_ru(),
                                )))
                                .await;
                            result = Err(proto);
                            break;
                        }
                    }
                }
                continue;
            }
            if obj.get("id").and_then(Value::as_u64) == Some(1) {
                if let Some(err) = obj.get("error") {
                    let msg = err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("JSON-RPC error")
                        .to_owned();
                    let proto = ExternalRuntimeError::Protocol(msg);
                    let _ = events
                        .send(AgentEvent::Error(GatewayError::Network(proto.user_message_ru())))
                        .await;
                    result = Err(proto);
                } else if !saw_done {
                    let _ = events
                        .send(AgentEvent::Done {
                            steps: u32::try_from(step_counter.max(0)).unwrap_or(u32::MAX),
                            checkpoint_ids: Vec::new(),
                            stop_reason: TurnStopReason::EndTurn,
                            assistant_message_id: None,
                        })
                        .await;
                }
                break;
            }
        }

        let _ = process
            .shutdown_with_cancel(Duration::from_millis(CANCEL_GRACE_MS))
            .await;
        result
    }
}

enum NdjsonFlow {
    Continue,
    Done,
    Error(String),
}

async fn dispatch_ndjson_event(
    obj: &Value,
    step_counter: &mut i64,
    events: &mpsc::Sender<AgentEvent>,
) -> NdjsonFlow {
    let event_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
    match event_type {
        "delta" => {
            if let Some(text) = obj.get("text").and_then(Value::as_str)
                && !text.is_empty()
            {
                let _ = events.send(AgentEvent::TextDelta(text.to_owned())).await;
            }
            NdjsonFlow::Continue
        }
        "tool_start" => {
            *step_counter = step_counter.saturating_add(1);
            let call_id = obj
                .get("call_id")
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_owned();
            let tool_name = obj
                .get("tool_name")
                .or_else(|| obj.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("external_tool")
                .to_owned();
            let target = obj
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let _ = events
                .send(AgentEvent::ToolCallStarted {
                    step_id: *step_counter,
                    call_id,
                    tool_name,
                    kind: ToolKind::Read,
                    target,
                })
                .await;
            NdjsonFlow::Continue
        }
        "tool_done" => {
            let call_id = obj
                .get("call_id")
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("tool")
                .to_owned();
            let tool_name = obj
                .get("tool_name")
                .or_else(|| obj.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("external_tool")
                .to_owned();
            let status_str = obj
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("completed");
            let status = match status_str {
                "failed" | "error" => ToolExecutionStatus::Failed,
                "denied" | "rejected" => ToolExecutionStatus::Denied,
                _ => ToolExecutionStatus::Completed,
            };
            let output_preview = obj
                .get("output_preview")
                .or_else(|| obj.get("output"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let truncated = obj
                .get("truncated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let _ = events
                .send(AgentEvent::ToolCompleted {
                    step_id: (*step_counter).max(1),
                    call_id,
                    tool_name,
                    kind: ToolKind::Read,
                    status,
                    checkpoint_id: None,
                    output_preview,
                    truncated,
                    diff: None,
                })
                .await;
            NdjsonFlow::Continue
        }
        "usage" => {
            let prompt_tokens = obj
                .get("prompt_tokens")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let completion_tokens = obj
                .get("completion_tokens")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let cached_tokens = obj
                .get("cached_tokens")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let total_tokens = obj
                .get("total_tokens")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or_else(|| prompt_tokens.saturating_add(completion_tokens));
            let _ = events
                .send(AgentEvent::Usage(Usage {
                    prompt_tokens,
                    completion_tokens,
                    total_tokens,
                    cached_tokens,
                    prompt_cache_hit_tokens: cached_tokens,
                }))
                .await;
            NdjsonFlow::Continue
        }
        "done" => {
            let stop_reason = match obj.get("stop_reason").and_then(Value::as_str) {
                Some("end_turn") | None => TurnStopReason::EndTurn,
                Some("cancelled") => TurnStopReason::Cancelled,
                Some("budget_reached") => TurnStopReason::BudgetReached,
                Some(other) => TurnStopReason::Other(other.to_owned()),
            };
            let _ = events
                .send(AgentEvent::Done {
                    steps: u32::try_from((*step_counter).max(0)).unwrap_or(u32::MAX),
                    checkpoint_ids: Vec::new(),
                    stop_reason,
                    assistant_message_id: None,
                })
                .await;
            NdjsonFlow::Done
        }
        "error" => {
            let msg = obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("ошибка внешнего CLI-движка")
                .to_owned();
            NdjsonFlow::Error(msg)
        }
        _ => NdjsonFlow::Continue,
    }
}

/// [`RuntimeEngine`] wrapper driving [`CliRuntimeAdapter`] through the shared coordinator.
pub struct ExternalCliEngine {
    verified: Mutex<Option<VerifiedExecutable>>,
    manifest: RuntimeManifest,
    cwd: PathBuf,
    env_cfg: ProcessEnvConfig,
    uses_proxy: bool,
}

impl ExternalCliEngine {
    pub fn new(
        verified: VerifiedExecutable,
        manifest: RuntimeManifest,
        cwd: PathBuf,
        env_cfg: ProcessEnvConfig,
        uses_proxy: bool,
    ) -> Self {
        Self {
            verified: Mutex::new(Some(verified)),
            manifest,
            cwd,
            env_cfg,
            uses_proxy,
        }
    }
}

impl RuntimeEngine for ExternalCliEngine {
    fn id(&self) -> RuntimeId {
        RuntimeId::ExternalCli
    }

    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities::external_cli(self.uses_proxy)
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
            let adapter = match CliRuntimeAdapter::new(self.manifest.clone()) {
                Ok(a) => a,
                Err(err) => return EngineExit::setup_failed(err.user_message_ru()),
            };
            let (agent_tx, agent_rx) = mpsc::channel::<AgentEvent>(COORDINATOR_CHANNEL_CAPACITY);
            let turn_fut = async {
                adapter
                    .run_prompt(
                        verified,
                        &self.cwd,
                        &self.env_cfg,
                        input.prompt,
                        input.ctx.cancellation.as_ref(),
                        agent_tx,
                    )
                    .await
                    .map(|()| Vec::new())
            };
            run_agent_future_with_bridge(turn_fut, agent_rx, tx, reconcile_external_exit).await
        })
    }
}
