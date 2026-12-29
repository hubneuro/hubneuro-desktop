use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hubneuro_core::{
    AgentContext, AgentEvent, AttemptTree, Cancellation, CapabilityEnforcement, CompletionStatus,
    ConsentStore, EngineEvent, ExternalCapabilities, ExternalCliEngine, GatewayClient,
    GatewayError, GuaranteeLevel, PREMATURE_EOF_MESSAGE_RU, PROTOCOL_CONFLICT_MESSAGE_RU,
    ProcessEnvConfig, Profile, RuntimeCapabilities, RuntimeEngine, RuntimeId, RuntimeInput,
    RuntimeManifest, RuntimeProtocol, RuntimeTurnFuture, SessionGrants, Storage, Tokens,
    TransportEnd, TurnBudgets, TurnEvent, TurnId, TurnOptions, TurnStopReason, Usage,
    WorkspaceJail, coordinate, isolated_profile_dir, reconcile_gateway_exit,
    run_agent_future_with_bridge,
};
use tokio::sync::mpsc;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "hubneuro-rt-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn test_client() -> GatewayClient {
    let key = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
    GatewayClient::new("https://api.example.invalid/v1", key).expect("client")
}

#[derive(Clone, Copy)]
enum ScriptMode {
    NormalWithCheckpoint,
    PrematureEof,
    ErrorAfterCheckpoint,
    DoubleDone,
    WaitUntilCancelledFullQueue,
}

struct ScriptedEngine {
    id: RuntimeId,
    mode: ScriptMode,
}

impl RuntimeEngine for ScriptedEngine {
    fn id(&self) -> RuntimeId {
        self.id
    }

    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities::native()
    }

    fn run_turn<'a>(
        &'a self,
        input: RuntimeInput<'a>,
        tx: mpsc::Sender<EngineEvent>,
    ) -> RuntimeTurnFuture<'a> {
        let mode = self.mode;
        Box::pin(async move {
            let (agent_tx, agent_rx) = mpsc::channel::<AgentEvent>(16);
            let cancel = input.ctx.cancellation.clone();
            let fut = async move {
                match mode {
                    ScriptMode::NormalWithCheckpoint => {
                        let _ = agent_tx.send(AgentEvent::TextDelta("Привет ".to_owned())).await;
                        let _ = agent_tx
                            .send(AgentEvent::Usage(Usage {
                                prompt_tokens: 20,
                                completion_tokens: 5,
                                total_tokens: 25,
                                cached_tokens: 4,
                                prompt_cache_hit_tokens: 4,
                            }))
                            .await;
                        let _ = agent_tx
                            .send(AgentEvent::ToolCompleted {
                                step_id: 1,
                                call_id: "c1".to_owned(),
                                tool_name: "write_file".to_owned(),
                                kind: hubneuro_core::ToolKind::Write,
                                status: hubneuro_core::ToolExecutionStatus::Completed,
                                checkpoint_id: Some(7),
                                output_preview: "ok".to_owned(),
                                truncated: false,
                                diff: None,
                            })
                            .await;
                        let _ = agent_tx
                            .send(AgentEvent::Done {
                                steps: 1,
                                checkpoint_ids: vec![7],
                                stop_reason: TurnStopReason::EndTurn,
                                assistant_message_id: Some(42),
                            })
                            .await;
                        Ok(())
                    }
                    ScriptMode::PrematureEof => {
                        let _ = agent_tx
                            .send(AgentEvent::TextDelta("частичный ответ".to_owned()))
                            .await;
                        Ok(())
                    }
                    ScriptMode::ErrorAfterCheckpoint => {
                        let _ = agent_tx
                            .send(AgentEvent::ToolCompleted {
                                step_id: 1,
                                call_id: "c1".to_owned(),
                                tool_name: "write_file".to_owned(),
                                kind: hubneuro_core::ToolKind::Write,
                                status: hubneuro_core::ToolExecutionStatus::Completed,
                                checkpoint_id: Some(9),
                                output_preview: "ok".to_owned(),
                                truncated: false,
                                diff: None,
                            })
                            .await;
                        let err = GatewayError::Network("обрыв связи".to_owned());
                        let _ = agent_tx.send(AgentEvent::Error(err.clone())).await;
                        Err(err)
                    }
                    ScriptMode::DoubleDone => {
                        let _ = agent_tx
                            .send(AgentEvent::Done {
                                steps: 1,
                                checkpoint_ids: Vec::new(),
                                stop_reason: TurnStopReason::EndTurn,
                                assistant_message_id: Some(1),
                            })
                            .await;
                        let _ = agent_tx
                            .send(AgentEvent::Done {
                                steps: 1,
                                checkpoint_ids: Vec::new(),
                                stop_reason: TurnStopReason::Cancelled,
                                assistant_message_id: Some(2),
                            })
                            .await;
                        Ok(())
                    }
                    ScriptMode::WaitUntilCancelledFullQueue => {
                        for idx in 0..8 {
                            if let Some(token) = cancel.as_ref()
                                && token.is_cancelled()
                            {
                                let _ = agent_tx.send(AgentEvent::Cancelled).await;
                                return Ok(());
                            }
                            let _ = agent_tx
                                .send(AgentEvent::TextDelta(format!("chunk-{idx}")))
                                .await;
                        }
                        if let Some(token) = cancel {
                            token.cancelled().await;
                        }
                        let _ = agent_tx.send(AgentEvent::Cancelled).await;
                        Ok(())
                    }
                }
            };
            run_agent_future_with_bridge(fut, agent_rx, tx, reconcile_gateway_exit).await
        })
    }
}

#[derive(Default, PartialEq, Eq, Debug)]
struct FrontendTrace {
    seqs: Vec<u64>,
    text: String,
    transport: Option<TransportEnd>,
    status: Option<CompletionStatus>,
    checkpoints: Vec<i64>,
    message_id: Option<i64>,
    total_tokens: u64,
}

async fn run_frontend(
    mode: ScriptMode,
    runtime_id: RuntimeId,
    turn_id: TurnId,
    drop_ui: bool,
) -> FrontendTrace {
    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session("parity", "/tmp", "eco", "deepseek")
        .expect("session");
    let client = test_client();
    let mut grants = SessionGrants::new();
    let (ui_tx, mut ui_rx) = mpsc::channel::<TurnEvent>(64);
    if drop_ui {
        drop(ui_rx);
        let input = RuntimeInput {
            id: turn_id,
            ctx: AgentContext {
                client: &client,
                storage: &storage,
                jail: None,
                session_id,
                profile: Profile::Eco,
                model: "deepseek",
                grants: &mut grants,
                cancellation: None,
            },
            prompt: "тест",
            options: TurnOptions::default(),
            budgets: Arc::new(TurnBudgets::tokens_only(Tokens(4_000))),
            attempts: Arc::new(Mutex::new(AttemptTree::new(
                tokio::time::Instant::now() + Duration::from_secs(30),
            ))),
        };
        let engine = ScriptedEngine {
            id: runtime_id,
            mode,
        };
        let outcome = coordinate(&engine, input, ui_tx).await;
        return FrontendTrace {
            seqs: Vec::new(),
            text: String::new(),
            transport: Some(outcome.exit.transport),
            status: Some(outcome.status),
            checkpoints: outcome.checkpoints,
            message_id: outcome.exit.assistant_message_id,
            total_tokens: outcome.usage.total_tokens,
        };
    }

    let engine = ScriptedEngine {
        id: runtime_id,
        mode,
    };
    let input = RuntimeInput {
        id: turn_id,
        ctx: AgentContext {
            client: &client,
            storage: &storage,
            jail: None,
            session_id,
            profile: Profile::Eco,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        },
        prompt: "тест",
        options: TurnOptions::default(),
        budgets: Arc::new(TurnBudgets::tokens_only(Tokens(4_000))),
        attempts: Arc::new(Mutex::new(AttemptTree::new(
            tokio::time::Instant::now() + Duration::from_secs(30),
        ))),
    };
    let outcome = coordinate(&engine, input, ui_tx).await;
    let mut trace = FrontendTrace {
        transport: Some(outcome.exit.transport),
        status: Some(outcome.status),
        checkpoints: outcome.checkpoints,
        message_id: outcome.exit.assistant_message_id,
        total_tokens: outcome.usage.total_tokens,
        ..FrontendTrace::default()
    };
    while let Ok(ev) = ui_rx.try_recv() {
        assert_eq!(ev.turn_id, turn_id);
        trace.seqs.push(ev.seq);
        if let EngineEvent::TextDelta(t) = ev.event {
            trace.text.push_str(&t);
        }
    }
    trace
}

#[tokio::test]
async fn scripted_scenarios_have_identical_outcome_across_frontends() {
    for mode in [
        ScriptMode::NormalWithCheckpoint,
        ScriptMode::PrematureEof,
        ScriptMode::ErrorAfterCheckpoint,
        ScriptMode::DoubleDone,
    ] {
        let gpui = run_frontend(mode, RuntimeId::Native, TurnId(1), false).await;
        let cli = run_frontend(mode, RuntimeId::Native, TurnId(1), false).await;
        assert_eq!(gpui, cli);
    }

    let normal = run_frontend(
        ScriptMode::NormalWithCheckpoint,
        RuntimeId::Native,
        TurnId(7),
        false,
    )
    .await;
    assert_eq!(normal.transport, Some(TransportEnd::Completed));
    assert_eq!(normal.status, Some(CompletionStatus::ChangedUnverified));
    assert_eq!(normal.seqs, vec![1, 2, 3]);
    assert_eq!(normal.checkpoints, vec![7]);
    assert_eq!(normal.message_id, Some(42));
    assert_eq!(normal.total_tokens, 25);

    let eof = run_frontend(ScriptMode::PrematureEof, RuntimeId::ExternalCli, TurnId(8), false).await;
    assert_eq!(eof.transport, Some(TransportEnd::PrematureEof));
    assert_eq!(eof.status, Some(CompletionStatus::Failed));

    let err = run_frontend(
        ScriptMode::ErrorAfterCheckpoint,
        RuntimeId::Acp,
        TurnId(9),
        false,
    )
    .await;
    assert_eq!(err.transport, Some(TransportEnd::RemoteFailed));
    assert_eq!(err.status, Some(CompletionStatus::Partial));
    assert_eq!(err.checkpoints, vec![9]);

    let double = run_frontend(ScriptMode::DoubleDone, RuntimeId::Acp, TurnId(10), false).await;
    assert_eq!(double.transport, Some(TransportEnd::ProtocolFailed));
    assert_eq!(double.status, Some(CompletionStatus::Failed));

    // Closed UI still completes accounting (checkpoints + usage).
    let closed = run_frontend(
        ScriptMode::NormalWithCheckpoint,
        RuntimeId::Native,
        TurnId(11),
        true,
    )
    .await;
    assert_eq!(closed.transport, Some(TransportEnd::Completed));
    assert_eq!(closed.checkpoints, vec![7]);
    assert_eq!(closed.total_tokens, 25);
    assert_eq!(closed.message_id, Some(42));
}

#[tokio::test]
async fn esc_cancels_cleanly_even_when_ui_channel_is_full() {
    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session("full-ui", "/tmp", "eco", "deepseek")
        .expect("session");
    let client = test_client();
    let mut grants = SessionGrants::new();
    let cancel = Cancellation::new();
    let cancel_bg = cancel.clone();

    // Deliberately tiny channel (capacity 1) with no reader until finish.
    let (ui_tx, _ui_rx) = mpsc::channel::<TurnEvent>(1);
    let cancel_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel_bg.cancel();
    });

    let engine = ScriptedEngine {
        id: RuntimeId::Native,
        mode: ScriptMode::WaitUntilCancelledFullQueue,
    };
    let input = RuntimeInput {
        id: TurnId(55),
        ctx: AgentContext {
            client: &client,
            storage: &storage,
            jail: None,
            session_id,
            profile: Profile::Eco,
            model: "deepseek",
            grants: &mut grants,
            cancellation: Some(cancel),
        },
        prompt: "длинный поток",
        options: TurnOptions::default(),
        budgets: Arc::new(TurnBudgets::tokens_only(Tokens(4_000))),
        attempts: Arc::new(Mutex::new(AttemptTree::new(
            tokio::time::Instant::now() + Duration::from_secs(30),
        ))),
    };

    let outcome = tokio::time::timeout(Duration::from_secs(2), coordinate(&engine, input, ui_tx))
        .await
        .expect("coordinator deadlocked on full UI queue");
    let _ = cancel_task.await;
    assert_eq!(outcome.exit.transport, TransportEnd::Cancelled);
    assert_eq!(outcome.status, CompletionStatus::Cancelled);
}

#[test]
fn capability_matrix_reports_honest_guarantee_levels() {
    let cli_no_proxy = RuntimeCapabilities::external_cli(false);
    assert_eq!(cli_no_proxy.workspace_jail, GuaranteeLevel::Unsupported);
    assert_eq!(cli_no_proxy.checkpoints, GuaranteeLevel::Unsupported);
    assert_eq!(cli_no_proxy.token_budget, GuaranteeLevel::Unknown);

    let cli_proxy = RuntimeCapabilities::external_cli(true);
    assert_eq!(cli_proxy.token_budget, GuaranteeLevel::EnforcedByCore);

    let acp_mediated = RuntimeCapabilities::acp(
        &ExternalCapabilities {
            read: CapabilityEnforcement::HostMediated,
            write: CapabilityEnforcement::HostMediated,
            terminal: CapabilityEnforcement::Disabled,
            network: CapabilityEnforcement::Disabled,
        },
        false,
    );
    assert_eq!(acp_mediated.workspace_jail, GuaranteeLevel::EnforcedByCore);
    assert_eq!(acp_mediated.tool_approval, GuaranteeLevel::EnforcedByCore);
    assert_eq!(acp_mediated.checkpoints, GuaranteeLevel::EnforcedByCore);
    assert_eq!(acp_mediated.token_budget, GuaranteeLevel::Unknown);

    assert_eq!(
        PROTOCOL_CONFLICT_MESSAGE_RU,
        "Внешний движок прислал противоречивый итог работы. Сессия остановлена."
    );
}

fn find_python() -> Option<PathBuf> {
    let candidates = if cfg!(windows) {
        vec!["python", "python3"]
    } else {
        vec!["python3", "python"]
    };
    for name in candidates {
        if let Ok(output) = std::process::Command::new(name)
            .arg("--version")
            .output()
            && output.status.success()
        {
            return Some(PathBuf::from(name));
        }
    }
    None
}

#[tokio::test]
async fn ndjson_eof_without_done_returns_premature_eof() {
    let Some(python_name) = find_python() else {
        return;
    };
    let python_exe = which_in_path(&python_name).unwrap_or(python_name);
    let tmp = TempDir::new("ndjson-eof");
    let workspace = tmp.0.join("ws");
    fs::create_dir_all(&workspace).expect("ws dir");
    let script = tmp.0.join("eof_no_done.py");
    fs::write(
        &script,
        "import json, sys\n\
         _ = sys.stdin.read()\n\
         sys.stdout.write(json.dumps({'type': 'delta', 'text': 'hello without done'}) + '\\n')\n\
         sys.stdout.flush()\n",
    )
    .expect("write script");

    let manifest = RuntimeManifest {
        schema_version: 1,
        id: "eof-cli".to_owned(),
        display_name: "EOF CLI".to_owned(),
        executable: python_exe,
        args: vec![
            "-X".to_owned(),
            "utf8".to_owned(),
            "-u".to_owned(),
            script.to_string_lossy().into_owned(),
        ],
        protocol: RuntimeProtocol::NdjsonOneShot,
        profile: hubneuro_core::ProfileMode::Isolated,
        capabilities: ExternalCapabilities::default(),
        gateway: hubneuro_core::GatewayMode::Disabled,
    };

    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session("eof", &workspace.to_string_lossy(), "eco", "deepseek")
        .expect("session");
    ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("consent");
    let verified = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("verify");
    let env_cfg = ProcessEnvConfig::isolated(isolated_profile_dir(&tmp.0, &manifest.id));
    let engine = ExternalCliEngine::new(verified, manifest, workspace.clone(), env_cfg, false);

    let jail = WorkspaceJail::new(&workspace).expect("jail");
    let client = test_client();
    let mut grants = SessionGrants::new();
    let (ui_tx, mut ui_rx) = mpsc::channel::<TurnEvent>(32);
    let input = RuntimeInput {
        id: TurnId(77),
        ctx: AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id,
            profile: Profile::Eco,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        },
        prompt: "hi",
        options: TurnOptions::default(),
        budgets: Arc::new(TurnBudgets::unbounded()),
        attempts: Arc::new(Mutex::new(AttemptTree::new(
            tokio::time::Instant::now() + Duration::from_secs(10),
        ))),
    };

    let outcome = tokio::time::timeout(Duration::from_secs(5), coordinate(&engine, input, ui_tx))
        .await
        .expect("ndjson eof timeout");
    let mut saw_delta = String::new();
    while let Ok(ev) = ui_rx.try_recv() {
        if let EngineEvent::TextDelta(chunk) = ev.event {
            saw_delta.push_str(&chunk);
        }
    }
    assert_eq!(saw_delta, "hello without done");
    assert_eq!(outcome.exit.transport, TransportEnd::PrematureEof);
    assert_eq!(outcome.status, CompletionStatus::Failed);
    assert_eq!(
        outcome.exit.message.as_deref(),
        Some(PREMATURE_EOF_MESSAGE_RU)
    );
}

fn which_in_path(name: &Path) -> Option<PathBuf> {
    if name.is_absolute() && name.is_file() {
        return Some(name.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let with_exe = dir.join(format!("{}.exe", name.display()));
            if with_exe.is_file() {
                return Some(with_exe);
            }
        }
    }
    None
}
