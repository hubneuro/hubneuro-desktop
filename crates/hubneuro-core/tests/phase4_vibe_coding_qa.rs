#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hubneuro_core::{
    AgentContext, AgentEvent, ApprovalChoice, CONTEXT_SUMMARY_PREFIX, CheckpointError,
    CheckpointManager, DiffPayload, Enforcement, FIVE_HOURS_SECS, GatewayClient, GatewayError,
    LiveQuotaSnapshot, Message, NativeCoreEngine, Profile, RuntimeEngine, RuntimeId,
    SessionGrants, Storage, TokenBudget, ToolExecutionStatus, ToolKind, TurnOptions,
    TurnStopReason, UserMode, WorkspaceJail, compact_history_if_needed, extract_symbol_outline,
    history_limits, run_agent_turn_with_options, sha256_hex, start_of_utc_week_secs,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tokio::sync::mpsc;

const LEGACY_SCHEMA_V1: &str = r#"
CREATE TABLE sessions (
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
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_messages_session ON messages(session_id, id);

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

CREATE INDEX idx_tool_calls_session ON tool_calls(session_id, step_id, id);

CREATE TABLE checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    step_id INTEGER NOT NULL,
    summary TEXT NOT NULL,
    undone INTEGER NOT NULL DEFAULT 0 CHECK (undone IN (0, 1)),
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_checkpoints_session ON checkpoints(session_id, step_id, id);

CREATE TABLE checkpoint_files (
    checkpoint_id INTEGER NOT NULL REFERENCES checkpoints(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    existed INTEGER NOT NULL CHECK (existed IN (0, 1)),
    content_blob BLOB,
    PRIMARY KEY (checkpoint_id, rel_path)
);
"#;

const LEGACY_SCHEMA_V2: &str = r#"
CREATE TABLE IF NOT EXISTS usage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER REFERENCES sessions(id) ON DELETE SET NULL,
    model TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    cached_tokens INTEGER NOT NULL,
    total_tokens INTEGER NOT NULL,
    estimated_cost_micro_usd INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_usage_events_created ON usage_events(created_at);
"#;

struct TempDir {
    root: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "hubneuro-phase4-qa-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp dir");
        Self { root }
    }

    fn write_bytes(&self, rel: &str, bytes: &[u8]) {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(full, bytes).expect("write fixture bytes");
    }

    fn write(&self, rel: &str, content: &str) {
        self.write_bytes(rel, content.as_bytes());
    }

    fn read_bytes(&self, rel: &str) -> Vec<u8> {
        fs::read(self.root.join(rel)).expect("read fixture bytes")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct MockResponse {
    status: &'static str,
    headers: Vec<(&'static str, &'static str)>,
    body: String,
}

impl MockResponse {
    fn sse(body: impl Into<String>) -> Self {
        Self {
            status: "200 OK",
            headers: vec![("Content-Type", "text/event-stream")],
            body: body.into(),
        }
    }
}

struct MockGateway {
    addr: std::net::SocketAddr,
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Vec<String>>>,
}

impl MockGateway {
    fn start(responses: Vec<MockResponse>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = listener.local_addr().expect("mock local addr");
        let base_url = format!("http://{addr}/v1");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut captured = Vec::new();
            let mut iter = responses.into_iter();
            loop {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("set read timeout");
                let raw = read_http_request(&mut stream);
                let body = raw
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.to_owned())
                    .unwrap_or_default();
                captured.push(body);

                let Some(response) = iter.next() else {
                    let err_body = r#"{"error":{"message":"unexpected extra request"}}"#;
                    let head = format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        err_body.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(err_body.as_bytes());
                    let _ = stream.flush();
                    continue;
                };

                let mut head = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    response.status,
                    response.body.len()
                );
                for (name, value) in response.headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(response.body.as_bytes());
                let _ = stream.flush();
            }
            captured
        });

        Self {
            addr,
            base_url,
            stop,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> Vec<String> {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        self.handle
            .take()
            .expect("mock handle")
            .join()
            .expect("join mock server")
    }
}

fn read_http_request(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;

    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let headers_end = pos + 4;
                    let headers_text = String::from_utf8_lossy(&buf[..pos]);
                    let content_length = headers_text
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(headers_end + content_length);
                }
                if let Some(total) = expected_total
                    && buf.len() >= total
                {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => break,
            Err(err) => panic!("mock read error: {err}"),
        }
    }

    String::from_utf8_lossy(&buf).into_owned()
}

fn sse_content(text: &str) -> String {
    let chunk = json!({ "choices": [{ "delta": { "content": text }, "finish_reason": "stop" }] });
    format!("data: {chunk}\n\ndata: [DONE]\n\n")
}

fn sse_tool_call(id: &str, name: &str, arguments: &Value) -> String {
    let chunk = json!({
        "choices": [{
            "delta": {
                "tool_calls": [{
                    "index": 0,
                    "id": id,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": arguments.to_string(),
                    }
                }]
            }
        }]
    });
    let finish = json!({
        "choices": [{ "delta": {}, "finish_reason": "tool_calls" }]
    });
    format!("data: {chunk}\n\ndata: {finish}\n\ndata: [DONE]\n\n")
}

fn test_key() -> String {
    "test-api-key-placeholder".to_owned()
}

fn deterministic_midweek_ts() -> i64 {
    // Wednesday 12:00 UTC so `now - 2h` stays in 5h, `now - 24h` stays in the
    // same UTC week outside 5h, and `now - 8d` falls outside both windows.
    start_of_utc_week_secs(1_765_400_000) + 2 * 24 * 3600 + 12 * 3600
}

fn read_raw_user_version(path: &std::path::Path) -> i64 {
    let conn = Connection::open(path).expect("open raw db");
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("read user_version")
}

async fn drive_turn<F>(
    fut: F,
    mut rx: mpsc::Receiver<AgentEvent>,
    choice: ApprovalChoice,
) -> (Result<(), GatewayError>, Vec<AgentEvent>, Vec<(String, String, Option<DiffPayload>)>)
where
    F: std::future::Future<Output = Result<(), GatewayError>>,
{
    tokio::pin!(fut);
    let mut result: Option<Result<(), GatewayError>> = None;
    let mut events = Vec::new();
    let mut approvals = Vec::new();
    let mut channel_open = true;

    while result.is_none() {
        tokio::select! {
            biased;
            res = &mut fut => {
                result = Some(res);
            }
            maybe = rx.recv(), if channel_open => {
                match maybe {
                    Some(AgentEvent::ApprovalRequired { call_id, tool_name, request, reply, .. }) => {
                        approvals.push((call_id, tool_name, request.diff));
                        let _ = reply.send(choice);
                    }
                    Some(event) => events.push(event),
                    None => channel_open = false,
                }
            }
        }
    }

    while let Ok(event) = rx.try_recv() {
        match event {
            AgentEvent::ApprovalRequired {
                call_id,
                tool_name,
                request,
                reply,
                ..
            } => {
                approvals.push((call_id, tool_name, request.diff));
                let _ = reply.send(choice);
            }
            other => events.push(other),
        }
    }

    (result.unwrap_or(Ok(())), events, approvals)
}

#[test]
fn sqlite_v1_file_db_migrates_to_v3_preserving_rows_and_computing_usage() {
    let dir = TempDir::new("migrate-v1");
    let db_path = dir.root.join("state.db");
    let now = deterministic_midweek_ts();
    let legacy_crlf = b"line1\r\nline2\r\n";

    let session_id;
    let msg_id;
    let cp_id;
    {
        let conn = Connection::open(&db_path).expect("seed raw v1 db");
        conn.execute_batch(LEGACY_SCHEMA_V1).expect("apply v1 schema");
        conn.execute_batch("PRAGMA user_version = 1;").expect("set v1 version");
        conn.execute(
            "INSERT INTO sessions (title, workspace_root, mode, model, created_at, updated_at) \
             VALUES ('v1-session', 'ws', 'code', 'model-a', ?1, ?1)",
            params![now - 3600],
        )
        .expect("insert v1 session");
        session_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO messages (session_id, role, content, created_at) \
             VALUES (?1, 'user', 'legacy message', ?2)",
            params![session_id, now - 3500],
        )
        .expect("insert v1 message");
        msg_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO checkpoints (session_id, step_id, summary, undone, created_at) \
             VALUES (?1, 1, 'v1 checkpoint', 0, ?2)",
            params![session_id, now - 3400],
        )
        .expect("insert v1 checkpoint");
        cp_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO checkpoint_files (checkpoint_id, rel_path, existed, content_blob) \
             VALUES (?1, 'notes.txt', 1, ?2)",
            params![cp_id, legacy_crlf.as_slice()],
        )
        .expect("insert v1 checkpoint file");
    }

    let storage = Storage::open(&db_path).expect("open and migrate v1 -> v6");
    assert_eq!(storage.schema_version().expect("schema_version"), 9);
    assert_eq!(read_raw_user_version(&db_path), 9);

    let session = storage
        .get_session(session_id)
        .expect("get session")
        .expect("session preserved");
    assert_eq!(session.title, "v1-session");

    let message = storage
        .get_message(msg_id)
        .expect("get message")
        .expect("message preserved");
    assert_eq!(message.content, "legacy message");

    let cp = storage
        .get_checkpoint(cp_id)
        .expect("get checkpoint")
        .expect("checkpoint preserved");
    assert_eq!(cp.summary, "v1 checkpoint");
    assert_eq!(cp.message_id, None);
    assert!(!cp.undone);

    let files = storage
        .list_checkpoint_files(cp_id)
        .expect("list checkpoint files");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].rel_path, "notes.txt");
    assert_eq!(files[0].content_blob.as_deref(), Some(legacy_crlf.as_slice()));
    assert_eq!(files[0].after_sha256, None);
    assert_eq!(files[0].lines_added, 0);
    assert_eq!(files[0].lines_removed, 0);

    // Seed usage_events directly with deterministic timestamps relative to `now`.
    drop(storage);
    {
        let conn = Connection::open(&db_path).expect("open v3 db for usage seed");
        conn.execute(
            "INSERT INTO usage_events \
             (session_id, model, prompt_tokens, completion_tokens, cached_tokens, total_tokens, estimated_cost_micro_usd, created_at) \
             VALUES (?1, 'model-a', 1200, 300, 700, 1500, 400, ?2)",
            params![session_id, now - 1800],
        )
        .expect("insert 5h usage");
        conn.execute(
            "INSERT INTO usage_events \
             (session_id, model, prompt_tokens, completion_tokens, cached_tokens, total_tokens, estimated_cost_micro_usd, created_at) \
             VALUES (?1, 'model-a', 2000, 400, 800, 2400, 600, ?2)",
            params![session_id, now - FIVE_HOURS_SECS - 3600],
        )
        .expect("insert week usage");
        conn.execute(
            "INSERT INTO usage_events \
             (session_id, model, prompt_tokens, completion_tokens, cached_tokens, total_tokens, estimated_cost_micro_usd, created_at) \
             VALUES (?1, 'model-a', 5000, 500, 1500, 5500, 900, ?2)",
            params![session_id, now - 9 * 24 * 3600],
        )
        .expect("insert old usage");
    }

    let reopened = Storage::open(&db_path).expect("reopen migrated v3 db");
    let summary = reopened
        .summarize_usage_windows(now)
        .expect("summarize_usage_windows");
    assert_eq!(summary.five_hour_prompt_tokens, 1200);
    assert_eq!(summary.five_hour_cached_tokens, 700);
    assert_eq!(summary.week_prompt_tokens, 3200);
    assert_eq!(summary.week_cached_tokens, 1500);
    assert_eq!(summary.total_prompt_tokens, 8200);
    assert_eq!(summary.total_cached_tokens, 3000);
}

#[test]
fn sqlite_v2_file_db_migrates_to_v3_preserving_all_rows_and_usage_windows() {
    let dir = TempDir::new("migrate-v2");
    let db_path = dir.root.join("state.db");
    let now = deterministic_midweek_ts();
    let ts_5h = now - 600;
    let ts_week = now - FIVE_HOURS_SECS - 7200;
    let ts_old = now - 8 * 24 * 3600;
    assert!(ts_week >= start_of_utc_week_secs(now));
    assert!(ts_week < now - FIVE_HOURS_SECS);
    assert!(ts_old < start_of_utc_week_secs(now));

    let original_blob = b"alpha\r\nbeta\r\n";
    let session_id;
    let msg_id;
    let cp_id;
    {
        let conn = Connection::open(&db_path).expect("seed raw v2 db");
        conn.execute_batch(LEGACY_SCHEMA_V1).expect("apply v1 schema");
        conn.execute_batch(LEGACY_SCHEMA_V2).expect("apply v2 schema");
        conn.execute_batch("PRAGMA user_version = 2;").expect("set v2 version");
        conn.execute(
            "INSERT INTO sessions (title, workspace_root, mode, model, created_at, updated_at) \
             VALUES ('v2-session', 'ws', 'eco', 'deepseek', ?1, ?1)",
            params![ts_old],
        )
        .expect("insert v2 session");
        session_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO messages (session_id, role, content, created_at) \
             VALUES (?1, 'assistant', 'prior reply', ?2)",
            params![session_id, ts_old],
        )
        .expect("insert v2 message");
        msg_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO checkpoints (session_id, step_id, summary, undone, created_at) \
             VALUES (?1, 4, 'v2 checkpoint', 0, ?2)",
            params![session_id, ts_old],
        )
        .expect("insert v2 checkpoint");
        cp_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO checkpoint_files (checkpoint_id, rel_path, existed, content_blob) \
             VALUES (?1, 'crlf.txt', 1, ?2)",
            params![cp_id, original_blob.as_slice()],
        )
        .expect("insert v2 checkpoint file");
        for (prompt, completion, cached, total, cost, ts) in [
            (1000_i64, 200_i64, 600_i64, 1200_i64, 300_i64, ts_5h),
            (3000_i64, 400_i64, 900_i64, 3400_i64, 700_i64, ts_week),
            (4000_i64, 500_i64, 1000_i64, 4500_i64, 900_i64, ts_old),
        ] {
            conn.execute(
                "INSERT INTO usage_events \
                 (session_id, model, prompt_tokens, completion_tokens, cached_tokens, total_tokens, estimated_cost_micro_usd, created_at) \
                 VALUES (?1, 'deepseek', ?2, ?3, ?4, ?5, ?6, ?7)",
                params![session_id, prompt, completion, cached, total, cost, ts],
            )
            .expect("insert v2 usage event");
        }
    }

    let storage = Storage::open(&db_path).expect("migrate v2 -> v6");
    assert_eq!(storage.schema_version().expect("schema_version"), 9);
    assert_eq!(read_raw_user_version(&db_path), 9);
    drop(storage);

    // Reopen again to confirm migration is stable and persisted on disk.
    let reopened = Storage::open(&db_path).expect("reopen v6");
    assert_eq!(reopened.schema_version().expect("schema_version"), 9);
    assert_eq!(
        reopened
            .get_session(session_id)
            .expect("get session")
            .expect("session exists")
            .title,
        "v2-session"
    );
    assert_eq!(
        reopened
            .get_message(msg_id)
            .expect("get message")
            .expect("message exists")
            .content,
        "prior reply"
    );

    let cp = reopened
        .get_checkpoint(cp_id)
        .expect("get cp")
        .expect("cp exists");
    assert_eq!(cp.step_id, 4);
    assert_eq!(cp.message_id, None);
    let cp_files = reopened.list_checkpoint_files(cp_id).expect("cp files");
    assert_eq!(cp_files.len(), 1);
    assert_eq!(cp_files[0].after_sha256, None);
    assert_eq!(cp_files[0].lines_added, 0);
    assert_eq!(cp_files[0].lines_removed, 0);
    assert_eq!(cp_files[0].content_blob.as_deref(), Some(original_blob.as_slice()));

    let summary = reopened
        .summarize_usage_windows(now)
        .expect("summarize_usage_windows");
    assert_eq!(summary.five_hour_prompt_tokens, 1000);
    assert_eq!(summary.five_hour_cached_tokens, 600);
    assert_eq!(summary.week_prompt_tokens, 4000);
    assert_eq!(summary.week_cached_tokens, 1500);
    assert_eq!(summary.total_prompt_tokens, 8000);
    assert_eq!(summary.total_cached_tokens, 2500);
}

#[test]
fn conflict_safe_undo_handles_crlf_lf_and_multifile_atomicity() {
    let dir = TempDir::new("undo-conflicts");
    let jail = WorkspaceJail::new(&dir.root).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session("undo-qa", &dir.root.to_string_lossy(), "code", "deepseek")
        .expect("session");

    // 1. Single CRLF file: manual edit blocks unchecked undo, force restores exact CRLF.
    let crlf_original = b"first\r\nsecond\r\n";
    let crlf_agent = b"first\r\nagent\r\n";
    let crlf_manual = b"first\r\nagent\n";
    dir.write_bytes("win.txt", crlf_original);

    let crlf_cp = CheckpointManager::snapshot_before_write(
        &storage,
        &jail,
        session_id,
        1,
        "edit crlf",
        ["win.txt"],
    )
    .expect("snapshot crlf");
    dir.write_bytes("win.txt", crlf_agent);
    CheckpointManager::record_after_write(&storage, &jail, crlf_cp, "win.txt", 1, 1)
        .expect("record crlf after");

    dir.write_bytes("win.txt", crlf_manual);
    let err = CheckpointManager::undo_checkpoint_checked(&storage, &jail, crlf_cp, false)
        .expect_err("must detect CRLF manual edit");
    assert!(matches!(err, CheckpointError::Conflict { ref rel_path, .. } if rel_path == "win.txt"));
    assert_eq!(dir.read_bytes("win.txt"), crlf_manual);
    assert!(!storage.get_checkpoint(crlf_cp).expect("get").expect("cp").undone);

    let report = CheckpointManager::undo_checkpoint_checked(&storage, &jail, crlf_cp, true)
        .expect("force undo crlf");
    assert_eq!(report.restored, vec!["win.txt".to_owned()]);
    assert_eq!(dir.read_bytes("win.txt"), crlf_original);
    assert!(storage.get_checkpoint(crlf_cp).expect("get").expect("cp").undone);

    // 2. Single LF file: manual edit blocks unchecked undo, force restores exact LF.
    let lf_original = b"one\ntwo\n";
    let lf_agent = b"one\nagent\n";
    let lf_manual = b"one\nuser\n";
    dir.write_bytes("unix.txt", lf_original);

    let lf_cp = CheckpointManager::snapshot_before_write(
        &storage,
        &jail,
        session_id,
        2,
        "edit lf",
        ["unix.txt"],
    )
    .expect("snapshot lf");
    dir.write_bytes("unix.txt", lf_agent);
    CheckpointManager::record_after_write(&storage, &jail, lf_cp, "unix.txt", 1, 1)
        .expect("record lf after");

    dir.write_bytes("unix.txt", lf_manual);
    let err = CheckpointManager::undo_checkpoint_checked(&storage, &jail, lf_cp, false)
        .expect_err("must detect LF manual edit");
    assert!(matches!(err, CheckpointError::Conflict { ref rel_path, .. } if rel_path == "unix.txt"));
    assert_eq!(dir.read_bytes("unix.txt"), lf_manual);

    let report = CheckpointManager::undo_checkpoint_checked(&storage, &jail, lf_cp, true)
        .expect("force undo lf");
    assert_eq!(report.restored, vec!["unix.txt".to_owned()]);
    assert_eq!(dir.read_bytes("unix.txt"), lf_original);

    // 3. Multi-file checkpoint: conflict in 2nd file MUST NOT roll back 1st file.
    let f1_orig = b"alpha\n";
    let f2_orig = b"beta\r\n";
    let f1_agent = b"alpha-agent\n";
    let f2_agent = b"beta-agent\r\n";
    let f2_manual = b"beta-user\r\n";
    dir.write_bytes("a.txt", f1_orig);
    dir.write_bytes("b.txt", f2_orig);

    let multi_cp = CheckpointManager::snapshot_before_write(
        &storage,
        &jail,
        session_id,
        3,
        "edit pair",
        ["a.txt", "b.txt"],
    )
    .expect("snapshot multi");
    dir.write_bytes("a.txt", f1_agent);
    dir.write_bytes("b.txt", f2_agent);
    CheckpointManager::record_after_write(&storage, &jail, multi_cp, "a.txt", 1, 1)
        .expect("record a");
    CheckpointManager::record_after_write(&storage, &jail, multi_cp, "b.txt", 1, 1)
        .expect("record b");

    dir.write_bytes("b.txt", f2_manual);
    let err = CheckpointManager::undo_checkpoint_checked(&storage, &jail, multi_cp, false)
        .expect_err("must conflict on b.txt");
    assert!(matches!(err, CheckpointError::Conflict { ref rel_path, .. } if rel_path == "b.txt"));
    assert_eq!(dir.read_bytes("a.txt"), f1_agent, "a.txt must stay untouched on b.txt conflict");
    assert_eq!(dir.read_bytes("b.txt"), f2_manual);
    assert!(!storage.get_checkpoint(multi_cp).expect("get").expect("cp").undone);

    let report = CheckpointManager::undo_checkpoint_checked(&storage, &jail, multi_cp, true)
        .expect("force undo multi");
    assert_eq!(report.restored, vec!["a.txt".to_owned(), "b.txt".to_owned()]);
    assert_eq!(dir.read_bytes("a.txt"), f1_orig);
    assert_eq!(dir.read_bytes("b.txt"), f2_orig);
}

#[tokio::test]
async fn agent_turn_emits_diffs_call_ids_and_persists_receipts_across_reopen() {
    let dir = TempDir::new("turn-receipts");
    let db_path = dir.root.join("state.db");
    let jail = WorkspaceJail::new(&dir.root).expect("jail");
    dir.write_bytes("notes.txt", b"alpha\r\nbeta\r\n");

    let storage = Storage::open(&db_path).expect("open file db");
    let session_id = storage
        .create_session("receipts-turn", &dir.root.to_string_lossy(), "code", "deepseek")
        .expect("session");

    let gateway = MockGateway::start(vec![
        MockResponse::sse(sse_tool_call(
            "call_write_1",
            "write_file",
            &json!({
                "path": "new_file.txt",
                "content": "line1\nline2\n"
            }),
        )),
        MockResponse::sse(sse_tool_call(
            "call_patch_2",
            "apply_patch",
            &json!({
                "path": "notes.txt",
                "old_text": "beta",
                "new_text": "beta_v2\ngamma"
            }),
        )),
        MockResponse::sse(sse_content("Готово: файлы обновлены.")),
    ]);
    let client = GatewayClient::new(gateway.base_url.clone(), test_key()).expect("client");
    let mut grants = SessionGrants::new();
    let (tx, rx) = mpsc::channel(64);
    let ctx = AgentContext {
        client: &client,
        storage: &storage,
        jail: Some(&jail),
        session_id,
        profile: Profile::Code,
        model: "deepseek",
        grants: &mut grants,
        cancellation: None,
    };
    let options = TurnOptions {
        budget: TokenBudget::Balanced,
        user_mode: UserMode::Code,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: true,
        auto_memory_enabled: true,
        ..TurnOptions::default()
    };

    let (result, events, approvals) = drive_turn(
        run_agent_turn_with_options(ctx, "Создай new_file.txt и обнови notes.txt", options, tx),
        rx,
        ApprovalChoice::ApproveOnce,
    )
    .await;
    assert!(result.is_ok(), "turn failed: {result:?}");
    assert_eq!(gateway.finish().len(), 3);

    // Verify ApprovalRequired diff payloads.
    assert_eq!(approvals.len(), 2);
    let write_diff = approvals[0].2.as_ref().expect("write_file approval diff");
    assert_eq!(approvals[0].0, "call_write_1");
    assert_eq!(approvals[0].1, "write_file");
    assert_eq!(write_diff.path, "new_file.txt");
    assert_eq!(write_diff.added, 2);
    assert_eq!(write_diff.removed, 0);
    assert!(write_diff.unified_diff.contains("+line1"));
    assert!(write_diff.unified_diff.contains("+line2"));

    let patch_diff = approvals[1].2.as_ref().expect("apply_patch approval diff");
    assert_eq!(approvals[1].0, "call_patch_2");
    assert_eq!(approvals[1].1, "apply_patch");
    assert_eq!(patch_diff.path, "notes.txt");
    assert_eq!(patch_diff.added, 2);
    assert_eq!(patch_diff.removed, 1);
    assert!(patch_diff.unified_diff.contains("-beta"));
    assert!(patch_diff.unified_diff.contains("+beta_v2"));
    assert!(patch_diff.unified_diff.contains("+gamma"));

    // Verify matching call_id, ToolKind, ToolExecutionStatus, and diff on start/complete events.
    let mut started: HashMap<String, (String, ToolKind)> = HashMap::new();
    let mut completed: HashMap<String, (ToolKind, ToolExecutionStatus, Option<DiffPayload>)> =
        HashMap::new();
    let mut done_info: Option<(TurnStopReason, Option<i64>, Vec<i64>)> = None;

    for event in events {
        match event {
            AgentEvent::ToolCallStarted {
                call_id,
                tool_name,
                kind,
                ..
            } => {
                started.insert(call_id, (tool_name, kind));
            }
            AgentEvent::ToolCompleted {
                call_id,
                kind,
                status,
                diff,
                ..
            } => {
                completed.insert(call_id, (kind, status, diff));
            }
            AgentEvent::Done {
                stop_reason,
                assistant_message_id,
                checkpoint_ids,
                ..
            } => {
                done_info = Some((stop_reason, assistant_message_id, checkpoint_ids));
            }
            _ => {}
        }
    }

    for (expected_id, expected_name, expected_diff) in [
        ("call_write_1", "write_file", write_diff),
        ("call_patch_2", "apply_patch", patch_diff),
    ] {
        let (name, start_kind) = started.get(expected_id).expect("ToolCallStarted present");
        assert_eq!(name, expected_name);
        assert_eq!(*start_kind, ToolKind::Write);

        let (complete_kind, status, complete_diff) =
            completed.get(expected_id).expect("ToolCompleted present");
        assert_eq!(*complete_kind, *start_kind);
        assert_eq!(*status, ToolExecutionStatus::Completed);
        assert_eq!(complete_diff.as_ref(), Some(expected_diff));
    }

    let (stop_reason, assistant_message_id, checkpoint_ids) =
        done_info.expect("Done event must be emitted");
    assert_eq!(stop_reason, TurnStopReason::EndTurn);
    let msg_id = assistant_message_id.expect("assistant_message_id must be present");
    assert_eq!(checkpoint_ids.len(), 2);

    // Ensure CRLF was preserved on patched file.
    let patched_bytes = dir.read_bytes("notes.txt");
    assert_eq!(patched_bytes, b"alpha\r\nbeta_v2\r\ngamma\r\n");
    let created_bytes = dir.read_bytes("new_file.txt");
    assert_eq!(created_bytes, b"line1\nline2\n");

    // Reopen SQLite database from disk and verify persisted receipts.
    drop(storage);
    let reopened = Storage::open(&db_path).expect("reopen db");
    let receipts = CheckpointManager::list_receipts(&reopened, session_id).expect("list receipts");
    assert_eq!(receipts.len(), 2);
    for receipt in &receipts {
        assert_eq!(receipt.message_id, Some(msg_id));
        assert!(!receipt.undone);
        assert_eq!(receipt.files.len(), 1);
    }

    let write_receipt = &receipts[0].files[0];
    assert_eq!(write_receipt.rel_path, "new_file.txt");
    assert!(!write_receipt.existed_before);
    assert_eq!(write_receipt.lines_added, 2);
    assert_eq!(write_receipt.lines_removed, 0);
    assert_eq!(
        write_receipt.after_sha256.as_deref(),
        Some(sha256_hex(&created_bytes).as_str())
    );

    let patch_receipt = &receipts[1].files[0];
    assert_eq!(patch_receipt.rel_path, "notes.txt");
    assert!(patch_receipt.existed_before);
    assert_eq!(patch_receipt.lines_added, 2);
    assert_eq!(patch_receipt.lines_removed, 1);
    assert_eq!(
        patch_receipt.after_sha256.as_deref(),
        Some(sha256_hex(&patched_bytes).as_str())
    );
}

#[tokio::test]
async fn loop_guard_stops_after_two_identical_failed_tool_calls() {
    let dir = TempDir::new("loop-failed");
    let jail = WorkspaceJail::new(&dir.root).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session("loop-fail", &dir.root.to_string_lossy(), "code", "deepseek")
        .expect("session");

    let gateway = MockGateway::start(vec![
        MockResponse::sse(sse_tool_call(
            "fail_1",
            "read_file",
            &json!({ "path": "does_not_exist.txt" }),
        )),
        MockResponse::sse(sse_tool_call(
            "fail_2",
            "read_file",
            &json!({ "path": "does_not_exist.txt" }),
        )),
        MockResponse::sse(sse_content("3-й запрос не должен отправляться")),
    ]);
    let client = GatewayClient::new(gateway.base_url.clone(), test_key()).expect("client");
    let mut grants = SessionGrants::new();
    let (tx, rx) = mpsc::channel(64);
    let ctx = AgentContext {
        client: &client,
        storage: &storage,
        jail: Some(&jail),
        session_id,
        profile: Profile::Code,
        model: "deepseek",
        grants: &mut grants,
        cancellation: None,
    };
    let options = TurnOptions {
        budget: TokenBudget::Balanced,
        user_mode: UserMode::Code,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: true,
        auto_memory_enabled: true,
        ..TurnOptions::default()
    };

    let (result, events, _) =
        drive_turn(run_agent_turn_with_options(ctx, "Прочитай does_not_exist.txt", options, tx), rx, ApprovalChoice::Deny).await;
    assert!(result.is_ok());

    let requests = gateway.finish();
    assert_eq!(requests.len(), 2, "must not send a 3rd HTTP request");

    let failed_count = events
        .iter()
        .filter(|event| matches!(event, AgentEvent::ToolCompleted { status: ToolExecutionStatus::Failed, .. }))
        .count();
    assert_eq!(failed_count, 2);
    assert!(events.iter().any(|event| matches!(
        event,
        AgentEvent::Done {
            stop_reason: TurnStopReason::LoopDetected,
            assistant_message_id: Some(_),
            ..
        }
    )));
}

#[tokio::test]
async fn loop_guard_stops_after_two_identical_denied_tool_calls() {
    let dir = TempDir::new("loop-denied");
    let jail = WorkspaceJail::new(&dir.root).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session("loop-deny", &dir.root.to_string_lossy(), "code", "deepseek")
        .expect("session");

    let gateway = MockGateway::start(vec![
        MockResponse::sse(sse_tool_call(
            "deny_1",
            "write_file",
            &json!({ "path": "blocked.txt", "content": "x" }),
        )),
        MockResponse::sse(sse_tool_call(
            "deny_2",
            "write_file",
            &json!({ "path": "blocked.txt", "content": "x" }),
        )),
        MockResponse::sse(sse_content("3-й запрос не должен отправляться")),
    ]);
    let client = GatewayClient::new(gateway.base_url.clone(), test_key()).expect("client");
    let mut grants = SessionGrants::new();
    let (tx, rx) = mpsc::channel(64);
    let ctx = AgentContext {
        client: &client,
        storage: &storage,
        jail: Some(&jail),
        session_id,
        profile: Profile::Code,
        model: "deepseek",
        grants: &mut grants,
        cancellation: None,
    };
    let options = TurnOptions {
        budget: TokenBudget::Balanced,
        user_mode: UserMode::Code,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: true,
        auto_memory_enabled: true,
        ..TurnOptions::default()
    };

    let (result, events, _) =
        drive_turn(run_agent_turn_with_options(ctx, "Запиши blocked.txt", options, tx), rx, ApprovalChoice::Deny).await;
    assert!(result.is_ok());

    let requests = gateway.finish();
    assert_eq!(requests.len(), 2, "must not send a 3rd HTTP request");

    let denied_count = events
        .iter()
        .filter(|event| matches!(event, AgentEvent::ToolDenied { .. }))
        .count();
    assert_eq!(denied_count, 2);
    assert!(events.iter().any(|event| matches!(
        event,
        AgentEvent::Done {
            stop_reason: TurnStopReason::LoopDetected,
            assistant_message_id: Some(_),
            ..
        }
    )));
    assert!(!dir.root.join("blocked.txt").exists());
}

#[test]
fn compact_history_if_needed_summarizes_over_70_percent_and_keeps_recent_messages() {
    let (_, max_total_chars, _) = history_limits(Profile::Code);
    assert_eq!(max_total_chars, 12_000);

    let mut messages = Vec::new();
    messages.push(Message {
        id: 1,
        session_id: 1,
        role: "user".to_owned(),
        content: format!("Нужно поправить src/parser.rs и Cargo.toml {}", "x".repeat(900)),
        created_at: 1,
        local_only: false,
    });
    for idx in 2..=10_i64 {
        messages.push(Message {
            id: idx,
            session_id: 1,
            role: if idx % 2 == 0 { "assistant" } else { "user" }.to_owned(),
            content: format!("Сообщение {idx}: {}", "y".repeat(950)),
            created_at: idx,
            local_only: false,
        });
    }
    let last_user = "Свежий вопрос пользователя перед последним ответом.";
    let last_assistant = "Свежий ответ помощника, который обязан сохраниться полностью.";
    messages.push(Message {
        id: 11,
        session_id: 1,
        role: "user".to_owned(),
        content: last_user.to_owned(),
        created_at: 11,
        local_only: false,
    });
    messages.push(Message {
        id: 12,
        session_id: 1,
        role: "assistant".to_owned(),
        content: last_assistant.to_owned(),
        created_at: 12,
        local_only: false,
    });

    let total_chars: usize = messages.iter().map(|m| m.content.chars().count()).sum();
    assert!(total_chars > max_total_chars * 7 / 10);

    let compacted = compact_history_if_needed(Profile::Code, &messages);
    assert!(compacted.len() >= 3);
    assert_eq!(compacted[0].role, "system");
    assert!(compacted[0].content.starts_with(CONTEXT_SUMMARY_PREFIX));
    assert!(compacted[0].content.contains("src/parser.rs"));
    assert!(compacted[0].content.contains("Cargo.toml"));

    let tail = &compacted[compacted.len() - 2..];
    assert_eq!(tail[0].role, "user");
    assert_eq!(tail[0].content, last_user);
    assert_eq!(tail[1].role, "assistant");
    assert_eq!(tail[1].content, last_assistant);

    let out_chars: usize = compacted.iter().map(|m| m.content.chars().count()).sum();
    assert!(out_chars <= max_total_chars);

    // Below 70% threshold no summary message is injected.
    let short = vec![
        Message {
            id: 1,
            session_id: 1,
            role: "user".to_owned(),
            content: "Короткий вопрос".to_owned(),
            created_at: 1,
            local_only: false,
        },
        Message {
            id: 2,
            session_id: 1,
            role: "assistant".to_owned(),
            content: "Короткий ответ".to_owned(),
            created_at: 2,
            local_only: false,
        },
    ];
    let untouched = compact_history_if_needed(Profile::Code, &short);
    assert!(!untouched.iter().any(|m| m.content.starts_with(CONTEXT_SUMMARY_PREFIX)));
}

#[test]
fn extract_symbol_outline_handles_rs_ts_py_deterministically_within_budget() {
    let dir = TempDir::new("symbol-outline");
    dir.write(
        "src/engine.rs",
        "pub struct Runner {\n    id: u64,\n}\n\npub trait Task {\n    fn execute(&self);\n}\n\nimpl Runner {\n    pub fn nested_method(&self) {}\n}\n\npub async fn start_all() {}\n",
    );
    dir.write(
        "web/client.ts",
        "export interface ApiConfig {\n  baseUrl: string;\n}\nexport function createClient(cfg: ApiConfig) {\n  return cfg;\n}\nexport const formatId = (id: number) => String(id);\n",
    );
    dir.write(
        "scripts/check.py",
        "class Checker:\n    def inner(self):\n        return True\n\nasync def run_all():\n    pass\n",
    );
    dir.write("target/generated.rs", "pub fn should_skip_target() {}\n");
    dir.write("node_modules/pkg/index.ts", "export function shouldSkipNode() {}\n");

    let jail = WorkspaceJail::new(&dir.root).expect("jail");
    let grants = SessionGrants::new();

    let first = extract_symbol_outline(&jail, &grants, 10, 2000);
    let second = extract_symbol_outline(&jail, &grants, 10, 2000);
    assert_eq!(first, second, "outline must be deterministic");

    assert!(first.contains("src/engine.rs:"));
    assert!(first.contains("pub struct Runner"));
    assert!(first.contains("pub trait Task"));
    assert!(first.contains("impl Runner"));
    assert!(first.contains("pub async fn start_all()"));
    assert!(!first.contains("nested_method"));

    assert!(first.contains("web/client.ts:"));
    assert!(first.contains("export interface ApiConfig"));
    assert!(first.contains("export function createClient(cfg: ApiConfig)"));
    assert!(first.contains("export const formatId"));

    assert!(first.contains("scripts/check.py:"));
    assert!(first.contains("class Checker:"));
    assert!(first.contains("async def run_all():"));
    assert!(!first.contains("def inner"));

    assert!(!first.contains("should_skip_target"));
    assert!(!first.contains("shouldSkipNode"));
    assert!(!first.contains(&dir.root.display().to_string()));
    assert!(!first.contains(&jail.root().display().to_string()));

    let capped = extract_symbol_outline(&jail, &grants, 10, 80);
    assert!(capped.chars().count() <= 80);
}

#[tokio::test]
async fn native_core_engine_is_object_safe_reports_capabilities_and_runs_turn() {
    let engine: Box<dyn RuntimeEngine> = Box::new(NativeCoreEngine::new());
    assert_eq!(engine.id(), RuntimeId::Native);
    assert_eq!(engine.id().as_str(), "native");

    let caps = engine.capabilities();
    assert_eq!(caps.streaming, Enforcement::EnforcedByCore);
    assert_eq!(caps.structured_events, Enforcement::EnforcedByCore);
    assert_eq!(caps.workspace_jail, Enforcement::EnforcedByCore);
    assert_eq!(caps.tool_approval, Enforcement::EnforcedByCore);
    assert_eq!(caps.checkpoints, Enforcement::EnforcedByCore);
    assert_eq!(caps.token_budget, Enforcement::EnforcedByCore);
    assert_eq!(caps.cancellation, Enforcement::EnforcedByCore);
    assert_eq!(caps.read_only, Enforcement::EnforcedByCore);
    // Reported by gateway headers/telemetry rather than enforced locally by core.
    assert_eq!(caps.quota_headers, Enforcement::ReportedByRuntime);
    assert_eq!(caps.cache_usage, Enforcement::ReportedByRuntime);

    let dir = TempDir::new("native-engine");
    let jail = WorkspaceJail::new(&dir.root).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session("engine-turn", &dir.root.to_string_lossy(), "eco", "deepseek")
        .expect("session");

    let gateway = MockGateway::start(vec![MockResponse::sse(sse_content("Движок работает."))]);
    let client = GatewayClient::new(gateway.base_url.clone(), test_key()).expect("client");
    let mut grants = SessionGrants::new();
    let (ui_tx, mut ui_rx) = mpsc::channel(32);
    let ctx = AgentContext {
        client: &client,
        storage: &storage,
        jail: Some(&jail),
        session_id,
        profile: Profile::Eco,
        model: "deepseek",
        grants: &mut grants,
        cancellation: None,
    };
    let options = TurnOptions {
        budget: TokenBudget::Auto,
        user_mode: UserMode::Eco,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: true,
        auto_memory_enabled: true,
        ..TurnOptions::default()
    };
    let input = hubneuro_core::RuntimeInput {
        id: hubneuro_core::TurnId(1),
        ctx,
        prompt: "Привет",
        options,
        budgets: std::sync::Arc::new(hubneuro_core::TurnBudgets::unbounded()),
        attempts: std::sync::Arc::new(std::sync::Mutex::new(hubneuro_core::AttemptTree::new(
            tokio::time::Instant::now() + std::time::Duration::from_secs(30),
        ))),
    };

    let outcome = hubneuro_core::coordinate(engine.as_ref(), input, ui_tx).await;
    assert_eq!(
        outcome.exit.transport,
        hubneuro_core::TransportEnd::Completed,
        "coordinated native turn failed: {outcome:?}"
    );
    assert_eq!(outcome.exit.reason, Some(TurnStopReason::EndTurn));
    assert!(outcome.exit.assistant_message_id.is_some());
    assert_eq!(gateway.finish().len(), 1);

    let mut text = String::new();
    while let Ok(turn_event) = ui_rx.try_recv() {
        if let hubneuro_core::EngineEvent::TextDelta(delta) = turn_event.event {
            text.push_str(&delta);
        }
    }
    assert_eq!(text, "Движок работает.");
}
