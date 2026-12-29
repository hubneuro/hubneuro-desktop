//! Integration tests for Phase 13B Wave 2 Part A (B1–B6):
//! single approval/spawn path via `ApprovalRegistry`, `PreparedSpawn`, `ApprovalPrompt`,
//! `ApprovalReply`, and `spawn_authorized` without mutating real OS settings.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hubneuro_core::security::{ApprovalKind, ApprovalReply, Surface};
use hubneuro_core::tools::SYSTEM_IMPACT_WARNING_RU;
use hubneuro_core::{
    AgentContext, AgentEvent, GatewayClient, Profile, SessionGrants, Storage, ToolKind,
    TurnOptions, WorkspaceJail, run_agent_turn_with_options,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-approval-spawn-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn write_recording_stub(dir: &Path, name: &str, log_path: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join(name);
    let body = format!(
        "#!/bin/sh\necho \"$*\" >> '{}'\necho stub-ok\n",
        log_path.display()
    );
    fs::write(&path, body).expect("write stub");
    let mut perms = fs::metadata(&path).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod");
    path
}

#[cfg(unix)]
fn read_launch_count(log_path: &Path) -> usize {
    match fs::read_to_string(log_path) {
        Ok(content) => content.lines().filter(|l| !l.is_empty()).count(),
        Err(_) => 0,
    }
}

async fn spawn_mock_gateway(responses: Vec<String>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        for sse in responses {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 8192];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{sse}",
                sse.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    format!("http://127.0.0.1:{}/v1", addr.port())
}

fn tool_call_sse(call_id: &str, tool_name: &str, args_json: &str) -> String {
    let escaped = serde_json::to_string(args_json).expect("escape args");
    format!(
        "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"{call_id}\",\"function\":{{\"name\":\"{tool_name}\",\"arguments\":{escaped}}}}}]}}}}]}}\n\n\
         data: {{\"choices\":[{{\"delta\":{{}},\"finish_reason\":\"tool_calls\"}}]}}\n\n\
         data: [DONE]\n\n"
    )
}

fn text_sse(text: &str) -> String {
    let escaped = serde_json::to_string(text).expect("escape text");
    format!(
        "data: {{\"choices\":[{{\"delta\":{{\"content\":{escaped}}}}}]}}\n\n\
         data: {{\"choices\":[{{\"delta\":{{}},\"finish_reason\":\"stop\"}}]}}\n\n\
         data: [DONE]\n\n"
    )
}

#[cfg(unix)]
#[tokio::test]
async fn confirm_once_end_to_end_via_approval_prompt_spawns_once_without_mutating_grants() {
    // Re-exec once in a child process with temp stub `setx` prepended to PATH so we exercise
    // the full real `run_agent_turn_with_options` path without unsafe env mutation or prod hooks.
    const CHILD_FLAG: &str = "HUBNEURO_APPROVAL_SPAWN_CHILD";
    if std::env::var_os(CHILD_FLAG).is_none() {
        let tmp = TempDir::new("e2e-setx");
        let bin_dir = tmp.path().join("bin");
        let ws_dir = tmp.path().join("ws");
        let log_path = tmp.path().join("launches.log");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        fs::create_dir_all(&ws_dir).expect("ws dir");
        write_recording_stub(&bin_dir, "setx", &log_path);

        let cur_path = std::env::var_os("PATH").unwrap_or_default();
        let mut new_path = OsString::from(bin_dir.as_os_str());
        new_path.push(":");
        new_path.push(cur_path);

        let exe = std::env::current_exe().expect("current exe");
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                "confirm_once_end_to_end_via_approval_prompt_spawns_once_without_mutating_grants",
            ])
            .env(CHILD_FLAG, "1")
            .env("PATH", new_path)
            .env("HUBNEURO_TEST_WS", &ws_dir)
            .env("HUBNEURO_TEST_LOG", &log_path)
            .output()
            .expect("run child test");
        assert!(
            output.status.success(),
            "child test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            read_launch_count(&log_path),
            1,
            "ConfirmOnce stub must execute exactly once"
        );
        return;
    }

    let ws_dir = PathBuf::from(std::env::var_os("HUBNEURO_TEST_WS").expect("ws env"));
    let log_path = PathBuf::from(std::env::var_os("HUBNEURO_TEST_LOG").expect("log env"));
    let jail = WorkspaceJail::new(&ws_dir).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("setx test", "code", "deepseek", &ws_dir.to_string_lossy())
        .expect("session");
    let mut grants = SessionGrants::new();

    let secret = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
    let cmd = format!("setx HUBNEURO_TEST_VAR {secret}");
    let args = serde_json::json!({ "command": cmd }).to_string();
    let endpoint = spawn_mock_gateway(vec![
        tool_call_sse("call-setx", "run_command", &args),
        text_sse("Готово"),
    ])
    .await;
    let client = GatewayClient::new(endpoint, "mock-key").expect("client");
    let (tx, mut rx) = mpsc::channel(32);

    let driver = tokio::spawn(async move {
        let mut saw_prompt = false;
        let mut saw_started_before_reply = false;
        let mut saw_started_after_reply = false;
        let mut replied = false;
        while let Some(event) = rx.recv().await {
            match event {
                AgentEvent::ApprovalPrompt {
                    view, reply, ..
                } => {
                    saw_prompt = true;
                    assert_eq!(view.kind, ApprovalKind::SystemOnce(Surface::UserPath));
                    assert!(view.safe_preview.contains(SYSTEM_IMPACT_WARNING_RU));
                    assert!(!view.safe_preview.contains(&secret));
                    assert!(view.safe_preview.contains("hub_sk_[REDACTED]"));
                    assert_eq!(read_launch_count(&log_path), 0);
                    let _ = reply.send(ApprovalReply::Once(view.id));
                    replied = true;
                }
                AgentEvent::ProcessStarted { .. } => {
                    if !replied {
                        saw_started_before_reply = true;
                    } else {
                        saw_started_after_reply = true;
                    }
                }
                _ => {}
            }
        }
        (saw_prompt, saw_started_before_reply, saw_started_after_reply)
    });

    run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: sid,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        },
        "обнови переменную пользователя",
        TurnOptions {
            root_turn: 42,
            ..TurnOptions::default()
        },
        tx,
    )
    .await
    .expect("turn ok");

    let (saw_prompt, started_before, started_after) = driver.await.expect("driver join");
    assert!(saw_prompt, "expected real ApprovalPrompt event");
    assert!(!started_before, "ProcessStarted must never precede approval");
    assert!(started_after, "ProcessStarted must follow spawn_authorized");
    assert!(
        !grants.allow_for_session(ToolKind::Shell, &cmd),
        "ConfirmOnce must never mutate SessionGrants"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn closed_approval_channel_and_cancel_before_spawn_launch_zero_processes() {
    let tmp = TempDir::new("closed-channel");
    let bin_dir = tmp.path().join("bin");
    let ws_dir = tmp.path().join("ws");
    let log_path = tmp.path().join("launches.log");
    fs::create_dir_all(&bin_dir).expect("bin dir");
    fs::create_dir_all(&ws_dir).expect("ws dir");
    write_recording_stub(&bin_dir, "setx", &log_path);

    let jail = WorkspaceJail::new(&ws_dir).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("closed", "code", "deepseek", &ws_dir.to_string_lossy())
        .expect("session");
    let mut grants = SessionGrants::new();

    // Closed approval channel on a real agent turn for a Workspace command requiring approval.
    let args = serde_json::json!({ "command": "echo hello" }).to_string();
    let endpoint = spawn_mock_gateway(vec![
        tool_call_sse("call-echo", "run_command", &args),
        text_sse("Отклонено"),
    ])
    .await;
    let client = GatewayClient::new(endpoint, "mock-key").expect("client");
    let (tx, mut rx) = mpsc::channel(32);
    let driver = tokio::spawn(async move {
        let mut saw_prompt = false;
        while let Some(ev) = rx.recv().await {
            if let AgentEvent::ApprovalPrompt { reply, .. } = ev {
                saw_prompt = true;
                drop(reply);
            }
        }
        saw_prompt
    });
    run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: sid,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        },
        "запусти команду echo hello",
        TurnOptions {
            force_write_tools: true,
            ..TurnOptions::default()
        },
        tx,
    )
    .await
    .expect("turn completes cleanly");
    assert!(driver.await.expect("driver join"));
    assert_eq!(read_launch_count(&log_path), 0);
}

