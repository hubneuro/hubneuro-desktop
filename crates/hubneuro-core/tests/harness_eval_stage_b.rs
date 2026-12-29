#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use hubneuro_core::{
    AgentContext, AgentEvent, CheckpointError, CheckpointManager, CompletionStatus, GatewayClient,
    LiveQuotaSnapshot, PatchEdit, Profile, SCHEMA_VERSION, SessionGrants, Storage, TaskPhase,
    TaskStateRecord, TokenBudget, ToolContext, ToolError, ToolKind, ToolOutcome, TurnOptions,
    UserMode, VerificationOutcome, WorkspaceJail, WriteMode, apply_patch_multi,
    execute_tool_json_for_pack, read_file, run_agent_turn_with_options, run_native_verifiers,
    sha256_hex, suggest_command_for_changes, verify_changes, write_file_with_mode,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-stage-b-eval-{tag}-{}-{id}",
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

fn text_sse(text: &str) -> String {
    format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices": [{"delta": {"content": text}, "finish_reason": "stop"}]}),
        json!({"choices": [], "usage": {"prompt_tokens": 40, "completion_tokens": 10, "total_tokens": 50}})
    )
}

fn tool_call_sse(id: &str, name: &str, args: &Value) -> String {
    let args_str = serde_json::to_string(args).expect("serialize args");
    format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({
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
        }),
        json!({"choices": [], "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70}})
    )
}

fn sample_key() -> String {
    format!("hub_sk_{}", "abcdef0123456789".repeat(2))
}

async fn start_mock_gateway(
    replies: Vec<String>,
) -> (String, Arc<Mutex<Vec<Value>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock gateway");
    let addr = listener.local_addr().expect("local addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);
    let server = tokio::spawn(async move {
        for sse in replies {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = read_http_request(&mut stream).await;
            if let Ok(json) = serde_json::from_slice::<Value>(&body) {
                captured_bg.lock().expect("lock").push(json);
            }
            let _ = stream.write_all(&http_sse_response(&sse)).await;
        }
    });
    (format!("http://{addr}/v1"), captured, server)
}

#[test]
fn sqlite_v7_migrates_to_v8_preserving_rows_and_task_state_roundtrip() {
    let dir = TempDir::new("sqlite-v7-v8");
    let db_path = dir.0.join("state.db");
    let session_id;
    let msg_id;
    let cp_id;

    {
        let conn = Connection::open(&db_path).expect("seed v7 db");
        conn.execute_batch(
            "CREATE TABLE sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                workspace_root TEXT NOT NULL,
                mode TEXT NOT NULL,
                model TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                local_only INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE tool_calls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                step_id INTEGER NOT NULL,
                tool_name TEXT NOT NULL,
                arguments_json TEXT NOT NULL,
                status TEXT NOT NULL,
                output_raw TEXT,
                output_compacted TEXT,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE checkpoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                step_id INTEGER NOT NULL,
                summary TEXT NOT NULL,
                undone INTEGER NOT NULL DEFAULT 0 CHECK (undone IN (0, 1)),
                message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE checkpoint_files (
                checkpoint_id INTEGER NOT NULL REFERENCES checkpoints(id) ON DELETE CASCADE,
                rel_path TEXT NOT NULL,
                existed INTEGER NOT NULL CHECK (existed IN (0, 1)),
                content_blob BLOB,
                after_sha256 TEXT,
                lines_added INTEGER NOT NULL DEFAULT 0,
                lines_removed INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (checkpoint_id, rel_path)
            );
            PRAGMA user_version = 7;",
        )
        .expect("create v7 tables");
        conn.execute(
            "INSERT INTO sessions (title, workspace_root, mode, model, created_at, updated_at)
             VALUES ('v7-session', '/tmp/ws', 'code', 'deepseek', 100, 100)",
            [],
        )
        .expect("insert session");
        session_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO messages (session_id, role, content, created_at, local_only)
             VALUES (?1, 'assistant', 'local listing', 101, 1)",
            params![session_id],
        )
        .expect("insert message");
        msg_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO checkpoints (session_id, step_id, summary, undone, message_id, created_at)
             VALUES (?1, 1, 'old cp', 0, ?2, 102)",
            params![session_id, msg_id],
        )
        .expect("insert cp");
        cp_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO checkpoint_files (checkpoint_id, rel_path, existed, content_blob)
             VALUES (?1, 'a.txt', 1, ?2)",
            params![cp_id, b"hello\n".as_slice()],
        )
        .expect("insert cp file");
    }

    let storage = Storage::open(&db_path).expect("migrate v7 -> v8");
    assert_eq!(SCHEMA_VERSION, 9);
    assert_eq!(storage.schema_version().expect("version"), 9);
    assert!(storage.quick_check().expect("quick_check"));

    let session = storage
        .get_session(session_id)
        .expect("get session")
        .expect("preserved");
    assert_eq!(session.title, "v7-session");
    let message = storage
        .get_message(msg_id)
        .expect("get message")
        .expect("preserved");
    assert!(message.local_only);
    let cp = storage
        .get_checkpoint(cp_id)
        .expect("get cp")
        .expect("preserved");
    assert_eq!(cp.change_set_id, None);

    assert!(storage.set_checkpoint_change_set(cp_id, "cs-1").expect("set cs"));
    let list = storage
        .list_checkpoints_by_change_set(session_id, "cs-1")
        .expect("list cs");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].change_set_id.as_deref(), Some("cs-1"));

    let secret = sample_key();
    let record = TaskStateRecord {
        session_id,
        goal: format!("Fix config with {secret}"),
        phase: TaskPhase::Paused,
        status: CompletionStatus::Partial,
        change_set_id: Some("cs-1".to_owned()),
        changed_files: vec!["a.txt".to_owned(), "config.json".to_owned()],
        verification_summary: Some("Ошибка проверки".to_owned()),
        verification_cmd: Some("cargo check --quiet".to_owned()),
        updated_at: 200,
    };
    storage.upsert_task_state(&record).expect("upsert task state");
    let loaded = storage
        .get_task_state(session_id)
        .expect("get task state")
        .expect("task state exists");
    assert_eq!(loaded.phase, TaskPhase::Paused);
    assert_eq!(loaded.status, CompletionStatus::Partial);
    assert_eq!(loaded.change_set_id.as_deref(), Some("cs-1"));
    assert_eq!(loaded.changed_files, vec!["a.txt", "config.json"]);
    assert_eq!(loaded.verification_cmd.as_deref(), Some("cargo check --quiet"));
    assert!(!loaded.goal.contains(&secret));
    assert!(loaded.goal.contains("[REDACTED]"));

    assert!(storage.clear_task_state(session_id).expect("clear"));
    assert!(storage.get_task_state(session_id).expect("get after clear").is_none());
}

#[test]
fn apply_patch_multi_edit_atomic_revision_and_overlap_rejection() {
    let dir = TempDir::new("multi-edit");
    let original = "alpha = 1\r\ndup = 0\r\nbeta = 2\r\ndup = 0\r\ngamma = 3\r\n";
    fs::write(dir.0.join("app.toml"), original).expect("write app.toml");

    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("patch", &dir.0.to_string_lossy(), "code", "mock")
        .expect("session");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Write, "app.toml");
    let ctx = ToolContext::new(&jail, &storage, sid, 1, Profile::Code, &grants);

    let read = read_file(&ctx, "app.toml", None, None).expect("read");
    assert_eq!(read.rev.len(), 8);
    assert!(read.render().contains(&format!("app.toml rev={} (lines 1-5 of 5)", read.rev)));

    let stale = apply_patch_multi(
        &ctx,
        "app.toml",
        Some("deadbeef"),
        &[PatchEdit {
            start_line: None,
            old_text: "alpha = 1".to_owned(),
            new_text: "alpha = 10".to_owned(),
        }],
    );
    assert!(matches!(stale, Err(ToolError::StaleRevision { .. })));
    assert_eq!(fs::read_to_string(dir.0.join("app.toml")).expect("read"), original);

    let overlap = apply_patch_multi(
        &ctx,
        "app.toml",
        Some(&read.rev),
        &[
            PatchEdit {
                start_line: None,
                old_text: "alpha = 1\ndup = 0".to_owned(),
                new_text: "x".to_owned(),
            },
            PatchEdit {
                start_line: None,
                old_text: "dup = 0\nbeta = 2".to_owned(),
                new_text: "y".to_owned(),
            },
        ],
    );
    assert!(matches!(overlap, Err(ToolError::PatchOverlap { .. })));
    assert_eq!(fs::read_to_string(dir.0.join("app.toml")).expect("read"), original);

    let outcome = apply_patch_multi(
        &ctx,
        "app.toml",
        Some(&read.rev),
        &[
            PatchEdit {
                start_line: None,
                old_text: "alpha = 1".to_owned(),
                new_text: "alpha = 10".to_owned(),
            },
            PatchEdit {
                start_line: Some(4),
                old_text: "dup = 0".to_owned(),
                new_text: "dup = 4".to_owned(),
            },
            PatchEdit {
                start_line: None,
                old_text: "gamma = 3".to_owned(),
                new_text: "gamma = 30".to_owned(),
            },
        ],
    )
    .expect("multi edit");
    let cp_id = match outcome {
        ToolOutcome::Completed(out) => {
            let diff = out.diff.expect("combined diff");
            assert_eq!(diff.added, 3);
            assert_eq!(diff.removed, 3);
            out.checkpoint_id.expect("single checkpoint")
        }
        ToolOutcome::ApprovalRequired(_) => panic!("write grant should execute"),
    };
    let expected = "alpha = 10\r\ndup = 0\r\nbeta = 2\r\ndup = 4\r\ngamma = 30\r\n";
    assert_eq!(fs::read_to_string(dir.0.join("app.toml")).expect("read"), expected);
    assert_eq!(storage.list_checkpoints(sid).expect("cps").len(), 1);
    assert_eq!(storage.list_checkpoints(sid).expect("cps")[0].id, cp_id);

    // No-op patch must not create an extra checkpoint.
    let noop = apply_patch_multi(
        &ctx,
        "app.toml",
        None,
        &[PatchEdit {
            start_line: None,
            old_text: "beta = 2".to_owned(),
            new_text: "beta = 2".to_owned(),
        }],
    )
    .expect("noop");
    match noop {
        ToolOutcome::Completed(out) => assert_eq!(out.checkpoint_id, None),
        ToolOutcome::ApprovalRequired(_) => panic!("expected completed noop"),
    }
    assert_eq!(storage.list_checkpoints(sid).expect("cps").len(), 1);
}

#[test]
fn write_file_modes_create_and_replace_guard_existing_and_binary() {
    let dir = TempDir::new("write-modes");
    fs::write(dir.0.join("exists.txt"), b"old\r\nline\r\n").expect("write exists");
    fs::write(dir.0.join("blob.bin"), b"\x00\xff\xfe\x80").expect("write bin");

    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("modes", &dir.0.to_string_lossy(), "code", "mock")
        .expect("session");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Write, "*");
    let ctx = ToolContext::new(&jail, &storage, sid, 1, Profile::Code, &grants);

    let err_exists = write_file_with_mode(&ctx, "exists.txt", "overwrite", WriteMode::Create);
    assert!(err_exists.is_err());
    assert_eq!(fs::read(dir.0.join("exists.txt")).expect("read"), b"old\r\nline\r\n");

    let created = write_file_with_mode(&ctx, "fresh.txt", "hello\n", WriteMode::Create)
        .expect("create fresh");
    assert!(matches!(created, ToolOutcome::Completed(_)));
    assert_eq!(fs::read(dir.0.join("fresh.txt")).expect("read"), b"hello\n");

    let err_bin = write_file_with_mode(&ctx, "blob.bin", "text", WriteMode::Replace);
    assert!(matches!(err_bin, Err(ToolError::NotUtf8(_))));
    assert_eq!(fs::read(dir.0.join("blob.bin")).expect("read"), b"\x00\xff\xfe\x80");

    let bad_sha_ctx = ctx.with_expected_sha256("0000000000000000");
    let err_sha = write_file_with_mode(&bad_sha_ctx, "exists.txt", "new\n", WriteMode::Replace);
    assert!(err_sha.is_err());
    assert_eq!(fs::read(dir.0.join("exists.txt")).expect("read"), b"old\r\nline\r\n");

    let good_sha = sha256_hex(b"old\r\nline\r\n");
    let good_ctx = ctx.with_expected_sha256(&good_sha);
    let replaced = write_file_with_mode(&good_ctx, "exists.txt", "new\nline\n", WriteMode::Replace)
        .expect("replace ok");
    assert!(matches!(replaced, ToolOutcome::Completed(_)));
    assert_eq!(fs::read(dir.0.join("exists.txt")).expect("read"), b"new\r\nline\r\n");
}

#[test]
fn change_set_undo_reverts_multi_file_turn_and_blocks_on_conflict() {
    let dir = TempDir::new("cs-undo");
    fs::write(dir.0.join("a.txt"), b"a-orig\r\n").expect("write a");
    fs::write(dir.0.join("b.txt"), b"b-orig\n").expect("write b");

    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("cs", &dir.0.to_string_lossy(), "code", "mock")
        .expect("session");
    let cs_id = "cs-test-turn-1";

    // Checkpoint 1 touches a.txt -> a-v1
    let cp1 = CheckpointManager::snapshot_before_write(&storage, &jail, sid, 1, "step 1", ["a.txt"])
        .expect("cp1");
    fs::write(dir.0.join("a.txt"), b"a-v1\r\n").expect("write a-v1");
    CheckpointManager::record_after_write(&storage, &jail, cp1, "a.txt", 1, 1).expect("after cp1");

    // Checkpoint 2 touches a.txt -> a-v2, b.txt -> b-v1, creates c.txt
    let cp2 = CheckpointManager::snapshot_before_write(
        &storage,
        &jail,
        sid,
        2,
        "step 2",
        ["a.txt", "b.txt", "c.txt"],
    )
    .expect("cp2");
    fs::write(dir.0.join("a.txt"), b"a-v2\r\n").expect("write a-v2");
    fs::write(dir.0.join("b.txt"), b"b-v1\n").expect("write b-v1");
    fs::write(dir.0.join("c.txt"), b"c-new\n").expect("write c-new");
    CheckpointManager::record_after_write(&storage, &jail, cp2, "a.txt", 1, 1).expect("after a");
    CheckpointManager::record_after_write(&storage, &jail, cp2, "b.txt", 1, 1).expect("after b");
    CheckpointManager::record_after_write(&storage, &jail, cp2, "c.txt", 1, 0).expect("after c");

    storage
        .attach_change_set_to_checkpoints(&[cp1, cp2], cs_id)
        .expect("attach cs");

    // Manual edit in b.txt must block whole-task undo without changing a.txt or c.txt.
    fs::write(dir.0.join("b.txt"), b"b-manual\n").expect("manual b");
    let conflict = CheckpointManager::undo_change_set_checked(&storage, &jail, sid, cs_id, false);
    assert!(matches!(conflict, Err(CheckpointError::Conflict { ref rel_path, .. }) if rel_path == "b.txt"));
    assert_eq!(fs::read(dir.0.join("a.txt")).expect("read a"), b"a-v2\r\n");
    assert_eq!(fs::read(dir.0.join("b.txt")).expect("read b"), b"b-manual\n");
    assert!(dir.0.join("c.txt").exists());

    // Force undo reverts both checkpoints cleanly in reverse order.
    let report = CheckpointManager::undo_change_set_checked(&storage, &jail, sid, cs_id, true)
        .expect("force undo");
    assert!(!report.already_undone);
    assert_eq!(fs::read(dir.0.join("a.txt")).expect("read a"), b"a-orig\r\n");
    assert_eq!(fs::read(dir.0.join("b.txt")).expect("read b"), b"b-orig\n");
    assert!(!dir.0.join("c.txt").exists());
    assert!(storage.get_checkpoint(cp1).expect("get").expect("cp1").undone);
    assert!(storage.get_checkpoint(cp2).expect("get").expect("cp2").undone);
}

#[tokio::test]
async fn native_verifier_catches_broken_json_toml_csv_and_missing_html_asset() {
    let dir = TempDir::new("native-verify");
    fs::write(dir.0.join("ok.json"), r#"{"name":"hub"}"#).expect("ok json");
    fs::write(dir.0.join("bad.json"), r#"{"name": }"#).expect("bad json");
    fs::write(dir.0.join("bad.toml"), "[section\nkey = 1\n").expect("bad toml");
    fs::write(dir.0.join("bad.csv"), "a,b\n1,2,3\n").expect("bad csv");
    fs::write(dir.0.join("real.css"), "body{}").expect("css");
    fs::write(
        dir.0.join("index.html"),
        r#"<!doctype html>
<html>
  <head>
    <link rel="stylesheet" href="real.css">
    <link rel="stylesheet" href="missing.css">
    <link rel="canonical" href="https://example.com/page">
  </head>
  <body>
    <img src="data:image/png;base64,AA==">
    <img src="missing.png">
    <script>const decoy = "<img src='nope.png'>";</script>
    <script src="missing.js"></script>
  </body>
</html>"#,
    )
    .expect("html");
    fs::write(dir.0.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n")
        .expect("cargo");
    fs::create_dir_all(dir.0.join("src")).expect("src dir");
    fs::write(dir.0.join("src/lib.rs"), "pub fn ok() {}\n").expect("lib.rs");

    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("verify", &dir.0.to_string_lossy(), "code", "mock")
        .expect("session");
    let grants = SessionGrants::new();

    let (checked, issues) = run_native_verifiers(
        &jail,
        &[
            "bad.json".to_owned(),
            "bad.toml".to_owned(),
            "bad.csv".to_owned(),
            "index.html".to_owned(),
        ],
    );
    assert_eq!(checked, 4);
    assert!(issues.iter().any(|m| m.contains("bad.json")));
    assert!(issues.iter().any(|m| m.contains("bad.toml")));
    assert!(issues.iter().any(|m| m.contains("bad.csv")));
    assert!(issues.iter().any(|m| m.contains("missing.css")));
    assert!(issues.iter().any(|m| m.contains("missing.png")));
    assert!(issues.iter().any(|m| m.contains("missing.js")));
    assert!(!issues.iter().any(|m| m.contains("nope.png")));
    assert!(!issues.iter().any(|m| m.contains("real.css")));

    let passed = verify_changes(
        &jail,
        &storage,
        sid,
        1,
        Profile::Code,
        &grants,
        &["ok.json".to_owned()],
        None,
    )
    .await;
    assert!(matches!(passed, VerificationOutcome::Passed { .. }));

    assert_eq!(
        suggest_command_for_changes(&jail, &["src/lib.rs".to_owned()]).as_deref(),
        Some("cargo check --quiet")
    );
    let skipped = verify_changes(
        &jail,
        &storage,
        sid,
        2,
        Profile::Code,
        &grants,
        &["src/lib.rs".to_owned()],
        None,
    )
    .await;
    assert!(matches!(
        skipped,
        VerificationOutcome::SkippedUnapproved { ref suggested_command, .. }
        if suggested_command == "cargo check --quiet"
    ));
}

#[tokio::test]
async fn agent_auto_verify_repairs_broken_json_to_verified_and_stops_partial_on_repeat() {
    // Part 1: broken JSON -> native verify fails -> repair fixes JSON -> Verified.
    {
        let dir = TempDir::new("auto-verify-repair");
        let jail = WorkspaceJail::new(&dir.0).expect("jail");
        let storage = Storage::in_memory().expect("storage");
        let sid = storage
            .create_session("repair", &dir.0.to_string_lossy(), "code", "deepseek")
            .expect("session");
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Write, "*");

        let replies = vec![
            tool_call_sse(
                "c1",
                "write_file",
                &json!({"path": "config.json", "content": "{\"a\": }"}),
            ),
            text_sse("Записал config.json"),
            tool_call_sse(
                "c2",
                "write_file",
                &json!({"path": "config.json", "content": "{\"a\": 1}"}),
            ),
            text_sse("Исправил config.json"),
        ];
        let (base_url, _reqs, server) = start_mock_gateway(replies).await;
        let client = GatewayClient::new(base_url, sample_key()).expect("client");
        let (tx, mut rx) = mpsc::channel(64);
        let ctx = AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: sid,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };
        run_agent_turn_with_options(
            ctx,
            "Создай config.json",
            TurnOptions {
                budget: TokenBudget::Deep,
                user_mode: UserMode::Code,
                quota: LiveQuotaSnapshot::default(),
                is_hubneuro: false,
                auto_memory_enabled: false,
                verify_after_edits: true,
                force_write_tools: false,
                forced_skill_id: None,
                disabled_skill_ids: Default::default(),
                ..TurnOptions::default()
            },
            tx,
        )
        .await
        .expect("turn ok");
        server.abort();

        let mut final_status = None;
        let mut saw_repair = false;
        while let Ok(ev) = rx.try_recv() {
            if let AgentEvent::TaskStatusChanged { phase, status, .. } = ev {
                if phase == TaskPhase::Repair {
                    saw_repair = true;
                }
                if phase == TaskPhase::Finish {
                    final_status = status;
                }
            }
        }
        assert!(saw_repair, "expected Repair phase event");
        assert_eq!(final_status, Some(CompletionStatus::Verified));
        let persisted = storage.get_task_state(sid).expect("get").expect("task state");
        assert_eq!(persisted.status, CompletionStatus::Verified);
        assert!(persisted.change_set_id.is_some());
        let cps = storage.list_checkpoints(sid).expect("cps");
        assert_eq!(cps.len(), 2);
        assert!(cps.iter().all(|cp| cp.change_set_id == persisted.change_set_id));
    }

    // Part 2: repeated identical broken JSON stops immediately at Partial (never Verified).
    {
        let dir = TempDir::new("auto-verify-partial");
        let jail = WorkspaceJail::new(&dir.0).expect("jail");
        let storage = Storage::in_memory().expect("storage");
        let sid = storage
            .create_session("partial", &dir.0.to_string_lossy(), "code", "deepseek")
            .expect("session");
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Write, "*");

        let replies = vec![
            tool_call_sse(
                "c1",
                "write_file",
                &json!({"path": "broken.json", "content": "{\"bad\": }"}),
            ),
            text_sse("Готово"),
            tool_call_sse(
                "c2",
                "write_file",
                &json!({"path": "broken.json", "content": "{\"bad\": }"}),
            ),
            text_sse("Повторил"),
        ];
        let (base_url, _reqs, server) = start_mock_gateway(replies).await;
        let client = GatewayClient::new(base_url, sample_key()).expect("client");
        let (tx, mut rx) = mpsc::channel(64);
        let ctx = AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: sid,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };
        run_agent_turn_with_options(
            ctx,
            "Создай broken.json",
            TurnOptions {
                budget: TokenBudget::Deep,
                user_mode: UserMode::Code,
                quota: LiveQuotaSnapshot::default(),
                is_hubneuro: false,
                auto_memory_enabled: false,
                verify_after_edits: true,
                force_write_tools: false,
                forced_skill_id: None,
                disabled_skill_ids: Default::default(),
                ..TurnOptions::default()
            },
            tx,
        )
        .await
        .expect("turn ok");
        server.abort();

        let mut final_status = None;
        while let Ok(ev) = rx.try_recv() {
            if let AgentEvent::TaskStatusChanged {
                phase: TaskPhase::Finish,
                status,
                ..
            } = ev
            {
                final_status = status;
            }
        }
        assert_eq!(final_status, Some(CompletionStatus::Partial));
        let persisted = storage.get_task_state(sid).expect("get").expect("task state");
        assert_eq!(persisted.status, CompletionStatus::Partial);
    }
}

#[tokio::test]
async fn prewalk_emits_plan_updated_without_forcing_model_switch_and_continuation_keeps_write_tools()
{
    let dir = TempDir::new("prewalk-continue");
    fs::write(dir.0.join("a.json"), r#"{"a":1}"#).expect("a");
    fs::write(dir.0.join("b.json"), r#"{"b":1}"#).expect("b");
    fs::write(dir.0.join("c.json"), r#"{"c":1}"#).expect("c");

    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("prewalk", &dir.0.to_string_lossy(), "code", "deepseek")
        .expect("session");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Write, "*");

    let replies = vec![
        tool_call_sse(
            "c1",
            "write_file",
            &json!({"path": "a.json", "content": "{\"a\":2}"}),
        ),
        text_sse("Обновил файлы."),
    ];
    let (base_url, captured, server) = start_mock_gateway(replies).await;
    let client = GatewayClient::new(base_url, sample_key()).expect("client");
    let (tx, mut rx) = mpsc::channel(64);
    let ctx = AgentContext {
        client: &client,
        storage: &storage,
        jail: Some(&jail),
        session_id: sid,
        profile: Profile::Code,
        model: "deepseek",
        grants: &mut grants,
        cancellation: None,
    };
    run_agent_turn_with_options(
        ctx,
        "Обнови a.json, b.json и c.json",
        TurnOptions {
            budget: TokenBudget::Deep,
            user_mode: UserMode::Code,
            quota: LiveQuotaSnapshot::default(),
            is_hubneuro: false,
            auto_memory_enabled: false,
            verify_after_edits: true,
            force_write_tools: false,
            forced_skill_id: None,
            disabled_skill_ids: Default::default(),
            ..TurnOptions::default()
        },
        tx,
    )
    .await
    .expect("prewalk turn ok");
    server.abort();

    let mut plan_updates = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let AgentEvent::PlanUpdated { entries } = ev {
            plan_updates.push(entries);
        }
    }
    assert!(plan_updates.len() >= 3, "expected Planning -> Editing -> Verifying/Completed updates, got {}", plan_updates.len());
    assert_eq!(plan_updates[0][0].status, "in_progress");
    assert_eq!(
        plan_updates.last().expect("last")[2].status,
        "completed"
    );

    let reqs = captured.lock().expect("reqs").clone();
    assert!(!reqs.is_empty());
    assert!(reqs.iter().all(|req| req["model"].as_str() == Some("deepseek")));

    // Continuation after paused task preserves write tools even for short "Продолжи".
    storage
        .upsert_task_state(&TaskStateRecord {
            session_id: sid,
            goal: "Доделать b.json и c.json".to_owned(),
            phase: TaskPhase::Paused,
            status: CompletionStatus::Partial,
            change_set_id: Some("cs-prev".to_owned()),
            changed_files: vec!["a.json".to_owned()],
            verification_summary: None,
            verification_cmd: None,
            updated_at: 100,
        })
        .expect("seed paused task");

    let (base_url2, captured2, server2) = start_mock_gateway(vec![text_sse("Продолжаю.")]).await;
    let client2 = GatewayClient::new(base_url2, sample_key()).expect("client2");
    let (tx2, _rx2) = mpsc::channel(32);
    let ctx2 = AgentContext {
        client: &client2,
        storage: &storage,
        jail: Some(&jail),
        session_id: sid,
        profile: Profile::Code,
        model: "deepseek",
        grants: &mut grants,
        cancellation: None,
    };
    run_agent_turn_with_options(
        ctx2,
        "Продолжи",
        TurnOptions {
            budget: TokenBudget::Deep,
            user_mode: UserMode::Auto,
            quota: LiveQuotaSnapshot::default(),
            is_hubneuro: false,
            auto_memory_enabled: false,
            verify_after_edits: true,
            force_write_tools: true,
            forced_skill_id: None,
            disabled_skill_ids: Default::default(),
            ..TurnOptions::default()
        },
        tx2,
    )
    .await
    .expect("continuation ok");
    server2.abort();

    let reqs2 = captured2.lock().expect("reqs2").clone();
    assert_eq!(reqs2.len(), 1);
    let tool_names: Vec<&str> = reqs2[0]["tools"]
        .as_array()
        .expect("tools must be present on continuation")
        .iter()
        .filter_map(|t| t["function"]["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"write_file"));
    assert!(tool_names.contains(&"apply_patch"));

    let msgs = reqs2[0]["messages"].as_array().expect("messages");
    assert_eq!(
        msgs.iter().filter(|m| m["role"] == "system").count(),
        1,
        "continuation must have strictly one static system message"
    );
    let ctx_text: String = msgs
        .iter()
        .filter(|m| m["role"] == "user")
        .filter_map(|m| m["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(ctx_text.contains("Доделать b.json и c.json"));

    // Also verify execute_tool_json_for_pack parses multi-edit + mode JSON cleanly.
    let tool_ctx = ToolContext::new(&jail, &storage, sid, 99, Profile::Code, &grants);
    let json_res = execute_tool_json_for_pack(
        &tool_ctx,
        hubneuro_core::ToolPack::Code,
        "write_file",
        r#"{"path":"via_json.txt","content":"ok\n","mode":"create"}"#,
        None,
    )
    .await
    .expect("json write create");
    assert!(matches!(json_res, ToolOutcome::Completed(_)));
}
