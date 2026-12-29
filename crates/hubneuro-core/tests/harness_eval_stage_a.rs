use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hubneuro_core::{
    AgentContext, AgentEvent, CODE_MAX_LINE_CHARS, ECO_MAX_LINE_CHARS, GatewayClient,
    LiveQuotaSnapshot, Profile, QuotaZone, SessionGrants, Storage, TaskRoute, TokenBudget,
    ToolContext, ToolError, ToolExecutionStatus, ToolKind, ToolOutcome, ToolPack, TurnOptions,
    TurnStopReason, UserMode, WorkspaceJail, apply_patch, detect_route, execute_tool_json_for_pack,
    extract_plain_text_from_html, read_file, run_agent_turn_with_options, run_command,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-stage-a-eval-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;
    while let Ok(n) = stream.read(&mut tmp).await {
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let headers = String::from_utf8_lossy(&buf[..pos]);
            for line in headers.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse::<usize>().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && buf.len() >= end + content_length
        {
            break;
        }
    }
    match header_end {
        Some(end) => buf[end..].to_vec(),
        None => Vec::new(),
    }
}

fn http_sse_response(sse: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
        sse.len()
    )
    .into_bytes()
}

fn tool_call_sse(id: &str, name: &str, args: &Value, usage: Option<Value>) -> String {
    let args_str = serde_json::to_string(args).expect("serialize tool args");
    let mut out = format!(
        "data: {}\n\n",
        serde_json::json!({
            "choices": [{
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "id": id,
                        "function": {
                            "name": name,
                            "arguments": args_str
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        })
    );
    if let Some(u) = usage {
        out.push_str(&format!(
            "data: {}\n\n",
            serde_json::json!({ "choices": [], "usage": u })
        ));
    }
    out.push_str("data: [DONE]\n\n");
    out
}

#[test]
fn malformed_html_with_bare_lt_finishes_in_linear_time() {
    let html = format!("<div>a < b < c << d <123 < {}</div>", "x < y ".repeat(200));
    let (text, _truncated) = extract_plain_text_from_html(&html, 500);
    assert!(text.contains("a < b < c"));
    assert!(text.contains("x < y"));
}

#[tokio::test]
async fn tool_pack_denies_write_and_shell_outside_active_pack() {
    let dir = TempDir::new("tool-pack");
    fs::write(dir.0.join("notes.txt"), "hello\n").expect("write notes");
    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("pack", &dir.0.to_string_lossy(), "eco", "mock")
        .expect("session");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Write, "*");
    grants.set(ToolKind::Shell, "*");
    let ctx = ToolContext::new(&jail, &storage, sid, 1, Profile::Eco, &grants);

    let write_denied = execute_tool_json_for_pack(
        &ctx,
        ToolPack::ReadOnly,
        "write_file",
        r#"{"path":"evil.txt","content":"boom"}"#,
        None,
    )
    .await;
    assert!(matches!(write_denied, Err(ToolError::Denied(_))));
    assert!(!dir.0.join("evil.txt").exists());

    let shell_denied = execute_tool_json_for_pack(
        &ctx,
        ToolPack::Web,
        "run_command",
        r#"{"command":"echo nope"}"#,
        None,
    )
    .await;
    assert!(matches!(shell_denied, Err(ToolError::Denied(_))));

    let read_allowed = execute_tool_json_for_pack(
        &ctx,
        ToolPack::ReadOnly,
        "read_file",
        r#"{"path":"notes.txt"}"#,
        None,
    )
    .await;
    assert!(matches!(read_allowed, Ok(ToolOutcome::Completed(_))));
}

#[test]
fn read_file_redacts_secrets_and_caps_giant_lines() {
    let dir = TempDir::new("read-redact");
    let secret = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
    let ghp = format!("ghp_{}", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4");
    let giant = format!("start_{}_end", "z".repeat(800));
    fs::write(
        dir.0.join("secret.txt"),
        format!("api={secret}\ntok={ghp}\n{giant}\n"),
    )
    .expect("write secret file");

    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("read", &dir.0.to_string_lossy(), "code", "mock")
        .expect("session");
    let grants = SessionGrants::new();

    let code_ctx = ToolContext::new(&jail, &storage, sid, 1, Profile::Code, &grants);
    let res_code = read_file(&code_ctx, "secret.txt", None, None).expect("read code");
    assert!(res_code.truncated);
    let rendered_code = res_code.render();
    assert!(!rendered_code.contains(&secret));
    assert!(!rendered_code.contains(&ghp));
    assert!(rendered_code.contains("[REDACTED]"));
    assert!(res_code.lines[2].ends_with(" [truncated]"));
    assert!(res_code.lines[2].chars().count() <= CODE_MAX_LINE_CHARS + 16);

    let eco_ctx = ToolContext::new(&jail, &storage, sid, 2, Profile::Eco, &grants);
    let res_eco = read_file(&eco_ctx, "secret.txt", None, None).expect("read eco");
    assert!(res_eco.truncated);
    assert!(res_eco.lines[2].chars().count() <= ECO_MAX_LINE_CHARS + 16);
}

#[test]
fn apply_patch_returns_nearest_candidates_and_ambiguous_lines() {
    let dir = TempDir::new("patch-hints");
    fs::write(
        dir.0.join("main.rs"),
        "fn alpha() {}\nfn beta_helper(value: i32) {\n    println!(\"{value}\");\n}\nfn gamma() {}\n",
    )
    .expect("write main.rs");
    fs::write(dir.0.join("dup.txt"), "same line\nother\nsame line\n").expect("write dup.txt");

    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("patch", &dir.0.to_string_lossy(), "code", "mock")
        .expect("session");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Write, "*");
    let ctx = ToolContext::new(&jail, &storage, sid, 1, Profile::Code, &grants);

    let miss = apply_patch(&ctx, "main.rs", "fn beta_helper(value: u64) {", "fn x() {")
        .expect_err("miss must error");
    let miss_msg = miss.to_string();
    assert!(miss_msg.contains("EDIT_NOT_FOUND"), "got: {miss_msg}");
    assert!(miss_msg.contains("No files changed"), "got: {miss_msg}");
    assert!(miss_msg.contains("2: fn beta_helper"), "got: {miss_msg}");

    let amb = apply_patch(&ctx, "dup.txt", "same line", "new line")
        .expect_err("ambiguous must error");
    let amb_msg = amb.to_string();
    assert!(amb_msg.contains("EDIT_AMBIGUOUS"), "got: {amb_msg}");
    assert!(amb_msg.contains("1,3"), "got: {amb_msg}");
    assert!(amb_msg.contains("No files changed"), "got: {amb_msg}");
}

#[tokio::test]
async fn run_command_failing_preserves_error_tail_and_marks_failed() {
    let dir = TempDir::new("cmd-fail");
    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("cmd", &dir.0.to_string_lossy(), "code", "mock")
        .expect("session");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Shell, "*");
    let ctx = ToolContext::new(&jail, &storage, sid, 1, Profile::Code, &grants);

    // Use a direct allowlisted command (`jq` with a missing path) that prints
    // noisy output before exiting with code 2, staying B4-compliant across OS runners.
    let noisy = serde_json::json!({ "lines": vec!["noisy repeated line"; 120] }).to_string();
    fs::write(dir.0.join("noisy.json"), noisy).expect("write noisy fixture");
    let cmd = "jq -r .lines[] noisy.json missing_final_marker.json";

    let out = run_command(&ctx, cmd, Some(10), None)
        .await
        .expect("command returns Completed(failed=true)");
    match out {
        ToolOutcome::Completed(output) => {
            assert!(output.failed, "non-zero exit must set failed=true");
            assert!(output.text.contains("exit code: 2"));
            assert!(output.text.contains("missing_final_marker.json"));
            assert!(output.text.contains("repeated"));
            assert!(output.text.len() <= 4_096);
        }
        ToolOutcome::ApprovalRequired(_) => panic!("wildcard shell grant must allow"),
    }
}

#[tokio::test]
async fn agent_deduplicates_reads_invalidates_on_write_and_keeps_eco_prefix_stable() {
    let dir = TempDir::new("dedup-prefix");
    let content = "alpha\nbeta\ngamma\ndelta\n";
    fs::write(dir.0.join("app.txt"), content).expect("write app.txt");
    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("dedup", &dir.0.to_string_lossy(), "eco", "mock")
        .expect("session");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Write, "*");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let recorded: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_bg = Arc::clone(&recorded);
    let server = tokio::spawn(async move {
        let responses = [
            // Step 1: read app.txt
            tool_call_sse("c1", "read_file", &serde_json::json!({"path": "app.txt"}), None),
            // Step 2: repeat same read -> must return unchanged dedup notice
            tool_call_sse("c2", "read_file", &serde_json::json!({"path": "app.txt"}), None),
            // Step 3: modify app.txt -> invalidates cache
            tool_call_sse(
                "c3",
                "write_file",
                &serde_json::json!({"path": "app.txt", "content": "alpha\nupdated\ngamma\n"}),
                None,
            ),
            // Step 4: read app.txt again -> must return updated content (not unchanged)
            tool_call_sse("c4", "read_file", &serde_json::json!({"path": "app.txt"}), None),
            // Step 5: finish
            "data: {\"choices\":[{\"delta\":{\"content\":\"done\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".to_owned(),
        ];
        for sse in responses {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
            else {
                break;
            };
            let body = read_http_request(&mut stream).await;
            recorded_bg
                .lock()
                .expect("lock")
                .push(serde_json::from_slice(&body).expect("json body"));
            let _ = stream.write_all(&http_sse_response(&sse)).await;
            let _ = stream.flush().await;
        }
    });

    let client =
        GatewayClient::new(format!("http://127.0.0.1:{}/v1", addr.port()), "mock-key")
            .expect("client");
    let (tx, mut rx) = mpsc::channel(64);
    let res = run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: sid,
            profile: Profile::Eco,
            model: "mock",
            grants: &mut grants,
            cancellation: None,
        },
        "Исправь файл app.txt",
        TurnOptions {
            budget: TokenBudget::Deep,
            user_mode: UserMode::Code,
            quota: LiveQuotaSnapshot::default(),
            is_hubneuro: false,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx,
    )
    .await;
    assert!(res.is_ok(), "turn failed: {res:?}");
    let _ = server.await;

    let mut previews = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let AgentEvent::ToolCompleted {
            tool_name,
            output_preview,
            ..
        } = ev
        {
            previews.push((tool_name, output_preview));
        }
    }
    assert_eq!(previews.len(), 4);
    assert!(previews[0].1.contains("alpha"));
    assert!(previews[1].1.contains("unchanged (app.txt lines 1-4 already supplied in step 1)"));
    assert!(previews[3].1.contains("updated"));

    // Eco append-only stability: messages from earlier steps must never mutate across steps.
    let reqs = recorded.lock().expect("lock").clone();
    assert_eq!(reqs.len(), 5);
    for step in 1..reqs.len() {
        let prev_msgs = reqs[step - 1]["messages"].as_array().expect("prev msgs");
        let cur_msgs = reqs[step]["messages"].as_array().expect("cur msgs");
        assert!(cur_msgs.len() > prev_msgs.len());
        assert_eq!(
            &cur_msgs[..prev_msgs.len()],
            prev_msgs.as_slice(),
            "step {} mutated earlier Eco messages (prefix cache broken!)",
            step + 1
        );
    }
}

#[tokio::test]
async fn agent_max_steps_emits_clean_done_with_attached_checkpoints() {
    let dir = TempDir::new("max-steps");
    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("maxsteps", &dir.0.to_string_lossy(), "code", "mock")
        .expect("session");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Write, "*");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        for step in 0..20usize {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
            else {
                break;
            };
            let _ = read_http_request(&mut stream).await;
            let sse = tool_call_sse(
                &format!("w{step}"),
                "write_file",
                &serde_json::json!({
                    "path": format!("step_{step}.txt"),
                    "content": format!("step {step}\n")
                }),
                Some(serde_json::json!({
                    "prompt_tokens": 5,
                    "completion_tokens": 5,
                    "total_tokens": 10
                })),
            );
            let _ = stream.write_all(&http_sse_response(&sse)).await;
            let _ = stream.flush().await;
        }
    });

    let client =
        GatewayClient::new(format!("http://127.0.0.1:{}/v1", addr.port()), "mock-key")
            .expect("client");
    let (tx, mut rx) = mpsc::channel(64);
    let res = run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: sid,
            profile: Profile::Code,
            model: "mock",
            grants: &mut grants,
            cancellation: None,
        },
        "Создай файлы шаг за шагом",
        TurnOptions {
            budget: TokenBudget::Economy,
            user_mode: UserMode::Code,
            quota: LiveQuotaSnapshot::default(),
            is_hubneuro: false,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx,
    )
    .await;
    server.abort();
    assert!(res.is_ok(), "max_steps must exit cleanly with Ok: {res:?}");

    let mut saw_max_steps = false;
    while let Ok(ev) = rx.try_recv() {
        match ev {
            AgentEvent::Done {
                stop_reason: TurnStopReason::MaxSteps,
                checkpoint_ids,
                assistant_message_id,
                ..
            } => {
                assert!(!checkpoint_ids.is_empty());
                assert!(assistant_message_id.is_some());
                saw_max_steps = true;
            }
            AgentEvent::Error(err) => panic!("must not emit Error on max_steps: {err:?}"),
            other => {
                assert!(
                    !matches!(other, AgentEvent::BudgetReached { .. }),
                    "expected MaxSteps before BudgetReached"
                );
            }
        }
    }
    assert!(saw_max_steps, "must emit Done(TurnStopReason::MaxSteps)");
}

#[tokio::test]
async fn agent_maps_nonzero_command_to_failed_invalidates_read_cache_and_reports_effective_model() {
    let dir = TempDir::new("agent-cmd-cache-model");
    let file_path = dir.0.join("file.txt");
    fs::write(&file_path, "v1\n").expect("write v1");
    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("cmd-cache", &dir.0.to_string_lossy(), "code", "glm")
        .expect("session");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Shell, "*");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let file_for_server = file_path.clone();
    let server = tokio::spawn(async move {
        // Direct allowlisted command exits 2 with stderr while staying B4-compliant across OS runners.
        let mutate_fail_cmd = "jq -r . missing_cmd_failed.txt";
        let responses = [
            tool_call_sse("r1", "read_file", &serde_json::json!({"path": "file.txt"}), None),
            tool_call_sse("cmd1", "run_command", &serde_json::json!({"command": mutate_fail_cmd}), None),
            tool_call_sse("r2", "read_file", &serde_json::json!({"path": "file.txt"}), None),
            "data: {\"choices\":[{\"delta\":{\"content\":\"done\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".to_owned(),
        ];
        for (idx, sse) in responses.into_iter().enumerate() {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
            else {
                break;
            };
            let _ = read_http_request(&mut stream).await;
            if idx == 2 {
                // Simulate disk mutation produced by cmd1 before the second read_file runs.
                fs::write(&file_for_server, "v2\n").expect("mutate file after failing command");
            }
            let _ = stream.write_all(&http_sse_response(&sse)).await;
            let _ = stream.flush().await;
        }
    });

    // Yellow quota triggers effective_model switch glm -> deepseek in Auto mode.
    let mut quota = LiveQuotaSnapshot::default();
    quota.apply_headers(hubneuro_core::QuotaHeaders {
        limit_requests: None,
        remaining_requests: None,
        five_hour_limit_micro_usd: Some(200_000_000),
        five_hour_remaining_micro_usd: Some(40_000_000), // 20% -> Yellow
        weekly_limit_micro_usd: Some(1_000_000_000),
        weekly_remaining_micro_usd: Some(800_000_000),
    });

    let client =
        GatewayClient::new(format!("http://127.0.0.1:{}/v1", addr.port()), "mock-key")
            .expect("client");
    let (tx, mut rx) = mpsc::channel(64);
    let res = run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: sid,
            profile: Profile::Code,
            model: "glm",
            grants: &mut grants,
            cancellation: None,
        },
        "Исправь файл file.txt и запусти тест",
        TurnOptions {
            budget: TokenBudget::Deep,
            user_mode: UserMode::Auto,
            quota,
            is_hubneuro: true,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx,
    )
    .await;
    let _ = server.await;
    assert!(res.is_ok(), "turn failed: {res:?}");

    let mut saw_policy_model = false;
    let mut tool_events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        match ev {
            AgentEvent::PolicyAdjusted {
                zone,
                effective_model,
                ..
            } => {
                assert_eq!(zone, QuotaZone::Yellow);
                assert_eq!(effective_model, "deepseek");
                saw_policy_model = true;
            }
            AgentEvent::ToolCompleted {
                tool_name,
                status,
                output_preview,
                ..
            } => {
                tool_events.push((tool_name, status, output_preview));
            }
            _ => {}
        }
    }
    assert!(saw_policy_model, "PolicyAdjusted must carry effective_model");
    assert_eq!(tool_events.len(), 3);
    assert_eq!(tool_events[0].1, ToolExecutionStatus::Completed);
    assert!(tool_events[0].2.contains("v1"));
    assert_eq!(tool_events[1].1, ToolExecutionStatus::Failed);
    assert!(tool_events[1].2.contains("missing_cmd_failed.txt"));
    assert_eq!(tool_events[2].1, ToolExecutionStatus::Completed);
    assert!(tool_events[2].2.contains("v2"), "run_command must invalidate read cache");
}

#[test]
fn beginner_routing_fixes_negations_verify_and_creation() {
    assert_eq!(
        detect_route(UserMode::Auto, "Не исправляй, только объясни ошибку в main.rs", true),
        TaskRoute::FileExplanation
    );
    assert_eq!(
        detect_route(UserMode::Auto, "Без правок: проверь, почему падает сборка", true),
        TaskRoute::CodeInvestigation
    );
    assert_eq!(
        detect_route(
            UserMode::Auto,
            "Проверь, что проект собирается и тесты проходят после этих правок.",
            true
        ),
        TaskRoute::CodeEdit
    );
    assert_eq!(
        detect_route(UserMode::Auto, "Сделай сайт-визитку", true),
        TaskRoute::CodeEdit
    );
    assert_eq!(
        detect_route(UserMode::Auto, "Сделай лендинг для кофейни", true),
        TaskRoute::CodeEdit
    );
    assert_eq!(
        detect_route(UserMode::Auto, "Напиши бота для заметок", true),
        TaskRoute::CodeEdit
    );
    assert_eq!(
        detect_route(UserMode::Auto, "Создай бота", true),
        TaskRoute::CodeEdit
    );
    assert_eq!(
        detect_route(UserMode::Auto, "Продолжи с того места, где остановился.", true),
        TaskRoute::CodeEdit
    );
    assert_eq!(
        detect_route(UserMode::Auto, "Открой https://example.com и перескажи", true),
        TaskRoute::WebResearch
    );
}
