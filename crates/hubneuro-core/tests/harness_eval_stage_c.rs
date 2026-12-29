#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use hubneuro_core::{
    AgentContext, AgentEvent, CSV_MAX_SAMPLE_ROWS, CompletionStatus, CsvColumnKind,
    GatewayClient, GatewayError, LiveQuotaSnapshot, MAX_INJECTED_MEMORIES, MapLimits, MemoryKind,
    MemoryOrigin, MicroCredits, MicroUsd, Owner, Profile, QuotaZone, SCHEMA_VERSION,
    SessionGrants, Storage, TaskPhase, TokenBudget, Tokens, ToolContext, ToolName, ToolOutcome,
    ToolPack, TurnOptions, UsageLedger, UserMode, WorkspaceJail, add_memory_entry,
    analyze_csv_bytes, build_project_map, estimate_deepseek_cost_micro_credits,
    execute_tool_for_pack, extract_ranked_symbol_outline, normalize_folder_id,
    run_agent_turn_with_options, select_relevant_memories, sha256_hex,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-stage-c-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write(&self, rel: &str, bytes: impl AsRef<[u8]>) {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(full, bytes.as_ref()).expect("write file");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct MockResponse {
    headers: Vec<(String, String)>,
    body: String,
}

impl MockResponse {
    fn sse(body: impl Into<String>) -> Self {
        Self {
            headers: Vec::new(),
            body: body.into(),
        }
    }

    fn sse_with_headers(body: impl Into<String>, headers: Vec<(&str, &str)>) -> Self {
        Self {
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            body: body.into(),
        }
    }
}

struct MockGateway {
    base_url: String,
    requests: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockGateway {
    async fn start(responses: Vec<MockResponse>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let base_url = format!("http://{addr}/v1");
        let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let req_clone = Arc::clone(&requests);
        let q_clone = Arc::clone(&queue);

        let task = tokio::spawn(async move {
            loop {
                let has_more = !q_clone.lock().expect("lock queue").is_empty();
                if !has_more {
                    break;
                }
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let body = read_http_body(&mut socket).await;
                req_clone.lock().expect("lock requests").push(body);
                let Some(resp) = q_clone.lock().expect("lock queue").pop_front() else {
                    break;
                };
                let mut raw = String::from(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n",
                );
                for (k, v) in resp.headers {
                    raw.push_str(&format!("{k}: {v}\r\n"));
                }
                raw.push_str(&format!("content-length: {}\r\n\r\n", resp.body.len()));
                raw.push_str(&resp.body);
                let _ = socket.write_all(raw.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });

        Self {
            base_url,
            requests,
            task,
        }
    }

    async fn finish(self) -> Vec<String> {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), self.task).await;
        self.requests.lock().expect("lock requests").clone()
    }
}

async fn read_http_body(socket: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = socket.read(&mut chunk).await.expect("read request");
        if n == 0 {
            return String::new();
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let headers = String::from_utf8_lossy(&buf[..header_end]);
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| val.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        let n = socket.read(&mut chunk).await.expect("read body");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&buf[header_end..header_end + content_length]).into_owned()
}

fn sse_content(text: &str) -> String {
    let payload = json!({
        "choices": [{
            "delta": { "content": text },
            "finish_reason": "stop"
        }]
    });
    format!("data: {payload}\n\ndata: [DONE]\n\n")
}

fn sse_tool_call_with_usage(id: &str, name: &str, args: &str, total_tokens: u32) -> String {
    let payload = json!({
        "choices": [{
            "delta": {
                "tool_calls": [{
                    "index": 0,
                    "id": id,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": args
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {
            "prompt_tokens": total_tokens.saturating_sub(20),
            "completion_tokens": 20.min(total_tokens),
            "total_tokens": total_tokens
        }
    });
    format!("data: {payload}\n\ndata: [DONE]\n\n")
}

fn sample_key() -> String {
    format!("hub_sk_{}", "0123456789abcdef".repeat(2))
}

fn parse_request_json(raw: &str) -> Value {
    serde_json::from_str(raw).expect("valid request JSON")
}

fn request_system_content(raw: &str) -> String {
    let v = parse_request_json(raw);
    v["messages"][0]["content"]
        .as_str()
        .unwrap_or("")
        .to_owned()
}

fn request_all_messages_text(raw: &str) -> String {
    let v = parse_request_json(raw);
    v["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn seed_v8_database(path: &std::path::Path) {
    let conn = Connection::open(path).expect("open raw v8 db");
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
            created_at INTEGER NOT NULL,
            message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL,
            change_set_id TEXT
        );
        CREATE TABLE checkpoint_files (
            checkpoint_id INTEGER NOT NULL REFERENCES checkpoints(id) ON DELETE CASCADE,
            rel_path TEXT NOT NULL,
            existed INTEGER NOT NULL CHECK (existed IN (0, 1)),
            content_blob BLOB,
            after_sha256 TEXT,
            PRIMARY KEY (checkpoint_id, rel_path)
        );
        CREATE TABLE usage_events (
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
        CREATE TABLE task_states (
            session_id INTEGER PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
            goal TEXT NOT NULL,
            phase TEXT NOT NULL,
            status TEXT NOT NULL,
            change_set_id TEXT,
            changed_files_json TEXT NOT NULL,
            verification_summary TEXT,
            verification_cmd TEXT,
            updated_at INTEGER NOT NULL
        );
        INSERT INTO sessions (title, workspace_root, mode, model, created_at, updated_at)
        VALUES ('v8-session', '/tmp/ws', 'auto', 'deepseek', 100, 100);
        PRAGMA user_version = 8;",
    )
    .expect("seed v8 schema");
}

#[tokio::test]
async fn analyze_csv_handles_bom_semicolon_quotes_crlf_and_aggregates() {
    let dir = TempDir::new("csv");
    let secret = format!("hub_sk_{}", "abcdef0123456789".repeat(2));
    let csv = format!(
        "\u{feff}Дата;Комментарий;Сумма\r\n\
         2026-01-01;\"Кофе, круассан\";\"150,50\"\r\n\
         2026-01-02;\"Обед \"\"Бизнес\"\"\";349.50\r\n\
         2026-01-01;\"Кофе, круассан\";\"150,50\"\r\n\
         2026-01-03;\"Метро\";50\r\n\
         2026-01-04;\"Такси\";200\r\n\
         2026-01-05;\"Секрет {secret}\";100\r\n\
         2026-01-06;\"Книга\";400\r\n\
         broken_row_missing_delims\r\n"
    );
    dir.write("expenses.csv", csv.as_bytes());

    let direct = analyze_csv_bytes(csv.as_bytes(), "expenses.csv");
    assert_eq!(direct.delimiter, ';');
    assert_eq!(direct.row_count, 8);
    assert_eq!(direct.malformed_rows, 1);
    assert_eq!(direct.duplicate_rows, 1);
    assert!(direct.sample_rows.len() <= CSV_MAX_SAMPLE_ROWS);
    let amount = &direct.columns[2];
    assert_eq!(amount.kind, CsvColumnKind::Number);
    assert_eq!(amount.non_empty, 7);
    assert!((amount.sum.expect("sum") - 1400.5).abs() < 1e-6);
    assert!((amount.min.expect("min") - 50.0).abs() < 1e-6);
    assert!((amount.max.expect("max") - 400.0).abs() < 1e-6);
    assert!((amount.avg.expect("avg") - (1400.5 / 7.0)).abs() < 1e-6);

    let jail = WorkspaceJail::new(&dir.path).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session("csv", &dir.path.to_string_lossy(), "eco", "deepseek")
        .expect("session");
    let grants = SessionGrants::new();
    let ctx = ToolContext::new(&jail, &storage, session_id, 1, Profile::Eco, &grants);

    let outcome = execute_tool_for_pack(
        &ctx,
        ToolPack::ReadOnly,
        ToolName::AnalyzeCsv,
        &json!({ "path": "expenses.csv" }),
        None,
    )
    .await
    .expect("execute analyze_csv");
    let ToolOutcome::Completed(out) = outcome else {
        panic!("expected completed outcome");
    };
    assert!(out.text.contains("sum=1400.5"));
    assert!(out.text.contains("min=50"));
    assert!(out.text.contains("max=400"));
    assert!(out.text.contains("Дубликатов: 1"));
    assert!(out.text.contains("Повреждённых: 1"));
    assert!(!out.text.contains(&secret));
}

#[test]
fn project_map_groups_depth_first_and_ranked_outline_includes_line_numbers() {
    let dir = TempDir::new("map");
    dir.write("README.md", "# Demo\n");
    dir.write("alpha/sub/one.rs", "pub fn nested() {}\n");
    dir.write("alpha/two.rs", "pub fn sibling() {}\n");
    dir.write("beta/other.rs", "pub fn other() {}\n");
    dir.write("src/aaa_alpha.rs", "pub fn unrelated() {}\n");
    dir.write(
        "src/billing.rs",
        "// header comment\n\npub fn calculate_total(a: i64, b: i64) -> i64 {\n    a + b\n}\n",
    );

    let jail = WorkspaceJail::new(&dir.path).expect("jail");
    let grants = SessionGrants::new();
    let map = build_project_map(&jail, &grants, MapLimits::default());
    let alpha_pos = map.text.find("alpha/").expect("alpha dir");
    let sub_pos = map.text.find("sub/").expect("sub dir");
    let one_pos = map.text.find("one.rs").expect("one.rs");
    let two_pos = map.text.find("two.rs").expect("two.rs");
    let beta_pos = map.text.find("beta/").expect("beta dir");
    let other_pos = map.text.find("other.rs").expect("other.rs");
    assert!(
        alpha_pos < sub_pos && sub_pos < one_pos && one_pos < two_pos && two_pos < beta_pos && beta_pos < other_pos,
        "expected depth-first grouping, got:\n{}",
        map.text
    );

    let outline =
        extract_ranked_symbol_outline(&jail, &grants, "calculate_total billing", 10, 2_000);
    let billing_pos = outline.find("src/billing.rs:").expect("billing block");
    let alpha_block = outline.find("src/aaa_alpha.rs:").expect("alpha block");
    assert!(
        billing_pos < alpha_block,
        "expected query-relevant file first, got:\n{outline}"
    );
    assert!(
        outline.contains("  3  pub fn calculate_total"),
        "expected 1-based line number, got:\n{outline}"
    );
}

#[test]
fn ledger_typed_units_deepseek_pricing_and_explicit_overage() {
    assert_eq!(
        estimate_deepseek_cost_micro_credits(Tokens(1_000_000), Tokens(0), Tokens(0)),
        MicroCredits(30_000_000)
    );
    assert_eq!(
        estimate_deepseek_cost_micro_credits(Tokens(0), Tokens(1_000_000), Tokens(0)),
        MicroCredits(600_000)
    );
    assert_eq!(
        estimate_deepseek_cost_micro_credits(Tokens(0), Tokens(0), Tokens(1_000_000)),
        MicroCredits(120_000_000)
    );
    assert_eq!(
        estimate_deepseek_cost_micro_credits(Tokens(0), Tokens(1), Tokens(0)),
        MicroCredits(1)
    );
    let usd = MicroUsd(1_500_000);
    assert_eq!(usd.0, 1_500_000);

    let ledger = UsageLedger::new(Tokens(1_000));
    let mut parent = ledger
        .reserve(Owner::Root, Tokens(600), hubneuro_core::ChargeId::new(1, 1, 0))
        .expect("reserve parent");
    parent.mark_sent().expect("mark_sent");
    parent
        .commit(hubneuro_core::Actual::Measured(Tokens(750)))
        .expect("commit");
    let snap = ledger.snapshot();
    assert_eq!(snap.spent, Tokens(750));
    assert_eq!(snap.reserved, Tokens(0));
    assert_eq!(snap.overage, Tokens(150));
    assert_eq!(snap.remaining(), Tokens(250));

    let mut child = ledger
        .reserve(Owner::Child, Tokens(200), hubneuro_core::ChargeId::new(1, 2, 1))
        .expect("reserve child");
    child.mark_sent().expect("mark_sent");
    child
        .commit(hubneuro_core::Actual::Measured(Tokens(260)))
        .expect("commit");
    let snap2 = ledger.snapshot();
    assert_eq!(snap2.child_spent, Tokens(260));
    assert_eq!(snap2.child_reserved, Tokens(0));
    assert_eq!(snap2.overage, Tokens(210));
    assert!(snap2.is_over_limit());
    assert_eq!(snap2.remaining(), Tokens(0));
}

#[tokio::test]
async fn pinned_convention_injects_without_keyword_overlap_preserving_system_prefix() {
    let dir = TempDir::new("pinned-mem");
    dir.write("README.md", "# Demo\n");
    let jail = WorkspaceJail::new(&dir.path).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let folder = normalize_folder_id(jail.root());

    add_memory_entry(
        &storage,
        &folder,
        MemoryKind::Convention,
        "Всегда форматировать денежные суммы с двумя знаками после запятой",
        MemoryOrigin::Manual,
        None,
        None,
        true,
        1_000,
    )
    .expect("add pinned convention");
    add_memory_entry(
        &storage,
        &folder,
        MemoryKind::Fact,
        "Архив отчётов хранится на внешнем диске",
        MemoryOrigin::Manual,
        None,
        None,
        false,
        1_000,
    )
    .expect("add unpinned fact");

    let gateway = MockGateway::start(vec![
        MockResponse::sse(sse_content("Ок 1")),
        MockResponse::sse(sse_content("Ок 2")),
    ])
    .await;
    let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).expect("client");

    let s1 = storage
        .create_session("no-mem", &dir.path.to_string_lossy(), "code", "deepseek")
        .expect("s1");
    let s2 = storage
        .create_session("with-mem", &dir.path.to_string_lossy(), "code", "deepseek")
        .expect("s2");

    let prompt = "Привет, расскажи анекдот про кота";
    let mut g1 = SessionGrants::new();
    let (tx1, _rx1) = mpsc::channel(16);
    run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: s1,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut g1,
            cancellation: None,
        },
        prompt,
        TurnOptions {
            user_mode: UserMode::Code,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx1,
    )
    .await
    .expect("turn without memory");

    let mut g2 = SessionGrants::new();
    let (tx2, _rx2) = mpsc::channel(16);
    run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: s2,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut g2,
            cancellation: None,
        },
        prompt,
        TurnOptions {
            user_mode: UserMode::Code,
            auto_memory_enabled: true,
            ..TurnOptions::default()
        },
        tx2,
    )
    .await
    .expect("turn with memory");

    let reqs = gateway.finish().await;
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        request_system_content(&reqs[0]),
        request_system_content(&reqs[1]),
        "system prefix must stay byte-identical"
    );
    let body = request_all_messages_text(&reqs[1]);
    assert!(body.contains("двумя знаками после запятой"));
    assert!(!body.contains("внешнем диске"));

    // Verify MAX_INJECTED_MEMORIES cap still holds with many pinned conventions.
    for i in 0..5 {
        add_memory_entry(
            &storage,
            &folder,
            MemoryKind::Convention,
            &format!("Правило оформления номер {i}"),
            MemoryOrigin::Manual,
            None,
            None,
            true,
            1_100 + i,
        )
        .expect("add extra convention");
    }
    let selected = select_relevant_memories(&storage, &jail, "нерелевантный запрос", 1_200);
    assert_eq!(selected.len(), MAX_INJECTED_MEMORIES);
}

#[cfg(not(windows))]
#[tokio::test]
async fn sqlite_v8_migrates_to_v9_and_project_rules_require_matching_consent_hash() {
    let dir = TempDir::new("consent");
    let db_path = dir.path.join("state.sqlite3");
    seed_v8_database(&db_path);

    let storage = Storage::open(&db_path).expect("migrate v8 -> v9");
    assert_eq!(SCHEMA_VERSION, 9);
    assert_eq!(storage.schema_version().expect("version"), 9);
    assert!(storage.quick_check().expect("quick_check"));

    let ws_dir = dir.path.join("workspace");
    fs::create_dir_all(&ws_dir).expect("create ws");
    let rules_v1 = "MARKER_RULE_Z9X: всегда отвечай кратко.\n";
    let rules_path = ws_dir.join(".hubneuro").join("rules.md");
    fs::create_dir_all(rules_path.parent().expect("parent")).expect("mkdir .hubneuro");
    fs::write(&rules_path, rules_v1).expect("write rules v1");

    let jail = WorkspaceJail::new(&ws_dir).expect("jail");
    let folder = normalize_folder_id(jail.root());

    let gateway = MockGateway::start(vec![
        MockResponse::sse(sse_content("1")),
        MockResponse::sse(sse_content("2")),
        MockResponse::sse(sse_content("3")),
    ])
    .await;
    let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).expect("client");

    // 1. Without consent -> rules.md must NOT be sent.
    let s1 = storage
        .create_session("r1", &ws_dir.to_string_lossy(), "code", "deepseek")
        .expect("s1");
    let mut g1 = SessionGrants::new();
    let (tx1, _rx1) = mpsc::channel(16);
    run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: s1,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut g1,
            cancellation: None,
        },
        "Привет",
        TurnOptions {
            user_mode: UserMode::Code,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx1,
    )
    .await
    .expect("turn 1");

    // 2. With matching SHA-256 consent -> rules.md IS sent.
    let hash_v1 = sha256_hex(rules_v1.as_bytes());
    storage
        .grant_project_skill_consent(&folder, "rules.md", &hash_v1)
        .expect("grant consent");
    let listed = storage.list_project_skill_consents(&folder).expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].content_sha256, hash_v1);

    let s2 = storage
        .create_session("r2", &ws_dir.to_string_lossy(), "code", "deepseek")
        .expect("s2");
    let mut g2 = SessionGrants::new();
    let (tx2, _rx2) = mpsc::channel(16);
    run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: s2,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut g2,
            cancellation: None,
        },
        "Привет",
        TurnOptions {
            user_mode: UserMode::Code,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx2,
    )
    .await
    .expect("turn 2");

    // 3. One byte changed -> consent no longer matches -> rules.md NOT sent.
    let rules_v2 = "MARKER_RULE_Z9X: всегда отвечай кратко!\n";
    fs::write(&rules_path, rules_v2).expect("write rules v2");

    let s3 = storage
        .create_session("r3", &ws_dir.to_string_lossy(), "code", "deepseek")
        .expect("s3");
    let mut g3 = SessionGrants::new();
    let (tx3, _rx3) = mpsc::channel(16);
    run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: s3,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut g3,
            cancellation: None,
        },
        "Привет",
        TurnOptions {
            user_mode: UserMode::Code,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx3,
    )
    .await
    .expect("turn 3");

    let reqs = gateway.finish().await;
    assert_eq!(reqs.len(), 3);
    assert!(!request_all_messages_text(&reqs[0]).contains("MARKER_RULE_Z9X"));
    assert!(request_all_messages_text(&reqs[1]).contains("MARKER_RULE_Z9X"));
    assert!(!request_all_messages_text(&reqs[2]).contains("MARKER_RULE_Z9X"));

    assert!(storage.revoke_project_skill_consent(&folder, "rules.md").expect("revoke"));
    assert!(
        storage
            .get_project_skill_consent(&folder, "rules.md")
            .expect("get after revoke")
            .is_none()
    );
}

#[cfg(windows)]
#[test]
fn sqlite_v8_migrates_to_v9_and_project_rules_fail_closed_on_windows() {
    let dir = TempDir::new("consent-win");
    let db_path = dir.path.join("state.sqlite3");
    seed_v8_database(&db_path);

    let storage = Storage::open(&db_path).expect("migrate v8 -> v9");
    assert_eq!(SCHEMA_VERSION, 9);
    assert_eq!(storage.schema_version().expect("version"), 9);
    assert!(storage.quick_check().expect("quick_check"));

    let ws_dir = dir.path.join("workspace");
    fs::create_dir_all(&ws_dir).expect("create ws");
    let rules_v1 = "MARKER_RULE_Z9X: всегда отвечай кратко.\n";
    let rules_path = ws_dir.join(".hubneuro").join("rules.md");
    fs::create_dir_all(rules_path.parent().expect("parent")).expect("mkdir .hubneuro");
    fs::write(&rules_path, rules_v1).expect("write rules v1");

    let jail = WorkspaceJail::new(&ws_dir).expect("jail");
    let folder = normalize_folder_id(jail.root());
    let sid = storage
        .create_session("r-win", &ws_dir.to_string_lossy(), "code", "deepseek")
        .expect("session");
    let hash_v1 = sha256_hex(rules_v1.as_bytes());
    storage
        .grant_project_skill_consent(&folder, "rules.md", &hash_v1)
        .expect("grant consent");
    let grants = SessionGrants::new();
    let inv = hubneuro_core::collect_context_with_options(
        &storage,
        Some(&jail),
        None,
        sid,
        Profile::Code,
        hubneuro_core::TaskRoute::CodeEdit,
        "Привет",
        false,
        false,
        &hubneuro_skills::Pick::Auto,
        &std::collections::BTreeSet::new(),
        &grants,
        1,
    )
    .expect("collect fail-closed inventory");
    assert_eq!(inv.approved_count, 0);
    assert!(inv.approved_payloads.is_empty());
    assert!(inv.rejected_count >= 1);
    assert!(
        inv.items.iter().any(|item| item
            .findings
            .iter()
            .any(|finding| finding.rule == "unsupported_guarantee")),
        "Windows must report unsupported pinned reader: {:?}",
        inv.items
    );
}

#[tokio::test]
async fn forced_skill_id_overrides_matching_and_mid_turn_quota_headers_tighten_limits() {
    let dir = TempDir::new("skill-quota");
    dir.write("note.txt", "hello world\n");
    let jail = WorkspaceJail::new(&dir.path).expect("jail");
    let storage = Storage::in_memory().expect("storage");

    let mut green_quota = LiveQuotaSnapshot::default();
    green_quota.apply_headers(hubneuro_core::QuotaHeaders {
        five_hour_limit_micro_usd: Some(1_000_000),
        five_hour_remaining_micro_usd: Some(900_000),
        ..Default::default()
    });

    // Part A + B: forced_skill_id injects sql-databases without trigger overlap;
    // mid-turn QuotaHeaders dropping to 5% (Red) tightens step 2 max_tokens <= 1024.
    let gateway = MockGateway::start(vec![
        MockResponse::sse_with_headers(
            sse_tool_call_with_usage("call-1", "read_file", r#"{"path":"note.txt"}"#, 220),
            vec![
                ("x-hubneuro-5h-limit-microusd", "1000000"),
                ("x-hubneuro-5h-remaining-microusd", "50000"),
            ],
        ),
        MockResponse::sse(sse_content("Готово")),
    ])
    .await;
    let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).expect("client");

    let s1 = storage
        .create_session("tighten", &dir.path.to_string_lossy(), "code", "deepseek")
        .expect("s1");
    let mut g1 = SessionGrants::new();
    let (tx1, mut rx1) = mpsc::channel(32);
    run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id: s1,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut g1,
            cancellation: None,
        },
        "Помоги разобраться с note.txt",
        TurnOptions {
            budget: TokenBudget::Deep,
            user_mode: UserMode::Code,
            quota: green_quota.clone(),
            is_hubneuro: true,
            auto_memory_enabled: false,
            forced_skill_id: Some("sql-databases".to_owned()),
            ..TurnOptions::default()
        },
        tx1,
    )
    .await
    .expect("tightened turn succeeds");

    let mut saw_red_adjustment = false;
    while let Ok(ev) = rx1.try_recv() {
        if let AgentEvent::PolicyAdjusted { zone, .. } = ev
            && zone == QuotaZone::Red
        {
            saw_red_adjustment = true;
        }
    }
    assert!(saw_red_adjustment, "expected Red PolicyAdjusted event");

    let reqs = gateway.finish().await;
    assert_eq!(reqs.len(), 2);
    let req0_text = request_all_messages_text(&reqs[0]);
    assert!(
        req0_text.contains("\"kind\":\"context_data\"")
            && req0_text.contains("\"id\":\"sql-databases\""),
        "forced_skill_id must inject sql-databases into context_data even without SQL triggers"
    );
    let step2_max = parse_request_json(&reqs[1])["max_tokens"]
        .as_u64()
        .expect("step 2 max_tokens");
    assert!(
        step2_max <= 1_024,
        "expected mid-turn Red tightening to cap max_tokens <= 1024, got {step2_max}"
    );

    // Part C: mid-turn QuotaHeaders dropping to 0 (HardStop) stops before step 2
    // and persists Paused/Blocked task state.
    let hs_gateway = MockGateway::start(vec![MockResponse::sse_with_headers(
        sse_tool_call_with_usage("call-hs", "read_file", r#"{"path":"note.txt"}"#, 220),
        vec![
            ("x-hubneuro-5h-limit-microusd", "1000000"),
            ("x-hubneuro-5h-remaining-microusd", "0"),
        ],
    )])
    .await;
    let hs_client = GatewayClient::new(hs_gateway.base_url.clone(), sample_key()).expect("hs client");
    let s2 = storage
        .create_session("hardstop", &dir.path.to_string_lossy(), "code", "deepseek")
        .expect("s2");
    let mut g2 = SessionGrants::new();
    let (tx2, _rx2) = mpsc::channel(32);
    let err = run_agent_turn_with_options(
        AgentContext {
            client: &hs_client,
            storage: &storage,
            jail: Some(&jail),
            session_id: s2,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut g2,
            cancellation: None,
        },
        "Прочитай note.txt",
        TurnOptions {
            budget: TokenBudget::Deep,
            user_mode: UserMode::Code,
            quota: green_quota,
            is_hubneuro: true,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx2,
    )
    .await
    .expect_err("expected HardStop RateLimited");
    assert!(matches!(err, GatewayError::RateLimited { .. }));

    let hs_reqs = hs_gateway.finish().await;
    assert_eq!(hs_reqs.len(), 1, "must stop before next HTTP step");

    let saved = storage
        .get_task_state(s2)
        .expect("get task state")
        .expect("task state persisted");
    assert_eq!(saved.phase, TaskPhase::Paused);
    assert_eq!(saved.status, CompletionStatus::Blocked);
}
