#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hubneuro_core::{
    AgentContext, AgentEvent, Cancellation, CheckpointManager, DEFAULT_ACCOUNT,
    DEFAULT_API_BASE_URL, FallbackFileStore, GatewayClient, GatewayError, GatewayProxy,
    GatewayProxyConfig, KeyringWithFallback, LiveQuotaSnapshot, SCHEMA_VERSION, SecretError, SecretStorageKind,
    SecretStore, SecretString, SessionGrants, Storage, TaskRoute, TokenBudget, Tokens, ToolKind,
    TurnOptions, UsageLedger, UserMode, WorkspaceJail, api_key_account_for_endpoint,
    canonical_endpoint_origin, detect_route, get_api_key_for_endpoint,
    run_agent_turn_with_options, set_api_key_for_endpoint,
};
use rusqlite::{Connection, params};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    raw: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let raw = std::env::temp_dir().join(format!(
            "hubneuro-phase8-qa-{tag}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&raw);
        fs::create_dir_all(&raw).expect("create temp dir");
        Self { raw }
    }

    fn canonical(&self) -> PathBuf {
        dunce::canonicalize(&self.raw).expect("canonicalize temp dir")
    }

    fn path(&self) -> &Path {
        &self.raw
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.raw);
    }
}

#[derive(Default)]
struct MemorySecretStore {
    entries: Mutex<HashMap<String, String>>,
}

impl SecretStore for MemorySecretStore {
    fn get(&self, account: &str) -> Result<Option<SecretString>, SecretError> {
        let map = self.entries.lock().expect("lock memory secrets");
        Ok(map.get(account).map(SecretString::new))
    }

    fn set(&self, account: &str, secret: &SecretString) -> Result<(), SecretError> {
        let mut map = self.entries.lock().expect("lock memory secrets");
        map.insert(account.to_owned(), secret.expose_secret().to_owned());
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), SecretError> {
        let mut map = self.entries.lock().expect("lock memory secrets");
        map.remove(account);
        Ok(())
    }
}

struct UnavailableSecretStore;

impl SecretStore for UnavailableSecretStore {
    fn get(&self, _account: &str) -> Result<Option<SecretString>, SecretError> {
        Err(SecretError::Unavailable("keychain offline".to_owned()))
    }

    fn set(&self, _account: &str, _secret: &SecretString) -> Result<(), SecretError> {
        Err(SecretError::Unavailable("keychain offline".to_owned()))
    }

    fn delete(&self, _account: &str) -> Result<(), SecretError> {
        Err(SecretError::Unavailable("keychain offline".to_owned()))
    }
}

async fn read_http_request(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    loop {
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk)).await
        else {
            break;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&buf[..pos]);
            for line in head.lines() {
                if let Some((name, val)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = val.trim().parse::<usize>().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && buf.len() >= end + content_length
        {
            break;
        }
    }

    let Some(end) = header_end else {
        return (String::from_utf8_lossy(&buf).into_owned(), Vec::new());
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let body_end = (end + content_length).min(buf.len());
    (head, buf[end..body_end].to_vec())
}

fn http_sse_response(sse_body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse_body}",
        sse_body.len()
    )
    .into_bytes()
}

fn tool_call_sse(call_id: &str, name: &str, args: &Value, text: &str, usage: Option<Value>) -> String {
    let mut out = String::new();
    if !text.is_empty() {
        for chunk in text.as_bytes().chunks(3000) {
            let piece = std::str::from_utf8(chunk).expect("utf8 chunk");
            let payload = serde_json::json!({
                "choices": [{
                    "index": 0,
                    "delta": { "content": piece }
                }]
            });
            out.push_str(&format!("data: {payload}\n\n"));
        }
    }
    let args_str = serde_json::to_string(args).expect("serialize tool args");
    let call_payload = serde_json::json!({
        "choices": [{
            "index": 0,
            "delta": {
                "tool_calls": [{
                    "index": 0,
                    "id": call_id,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": args_str
                    }
                }]
            },
            "finish_reason": "tool_calls"
        }]
    });
    out.push_str(&format!("data: {call_payload}\n\n"));
    if let Some(usage_obj) = usage {
        let usage_payload = serde_json::json!({
            "choices": [],
            "usage": usage_obj
        });
        out.push_str(&format!("data: {usage_payload}\n\n"));
    }
    out.push_str("data: [DONE]\n\n");
    out
}

fn text_sse(text: &str) -> String {
    let payload = serde_json::json!({
        "choices": [{
            "index": 0,
            "delta": { "content": text },
            "finish_reason": "stop"
        }]
    });
    format!("data: {payload}\n\ndata: [DONE]\n\n")
}

async fn send_proxy_request(addr: std::net::SocketAddr, raw: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect proxy");
    stream.write_all(raw.as_bytes()).await.expect("write req");
    stream.flush().await.expect("flush req");
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("read proxy response timeout");
    String::from_utf8_lossy(&response).into_owned()
}

fn extract_status_line(response: &str) -> &str {
    response.lines().next().unwrap_or("")
}

#[test]
fn origin_bound_keys_isolate_two_servers_and_require_consent_for_plaintext_fallback() {
    let server_a = "https://api-a.example.test/v1";
    let server_a_alias = "https://API-A.EXAMPLE.TEST./v1/";
    let server_a_port = "https://api-a.example.test:8443/v1";
    let server_b = "https://api-b.example.test/v1";
    let local_1 = "http://127.0.0.1:9001/v1";
    let local_2 = "http://127.0.0.1:9002/v1";

    assert_eq!(
        canonical_endpoint_origin(server_a).expect("origin a"),
        "https://api-a.example.test:443"
    );
    assert_eq!(
        canonical_endpoint_origin(server_a_alias).expect("origin a alias"),
        "https://api-a.example.test:443"
    );
    assert_eq!(
        canonical_endpoint_origin(server_b).expect("origin b"),
        "https://api-b.example.test:443"
    );
    assert_ne!(
        canonical_endpoint_origin(server_a).expect("origin a"),
        canonical_endpoint_origin(server_a_port).expect("origin a port")
    );
    assert_ne!(
        canonical_endpoint_origin(local_1).expect("origin local 1"),
        canonical_endpoint_origin(local_2).expect("origin local 2")
    );
    assert!(canonical_endpoint_origin("http://api-a.example.test/v1").is_err());
    assert!(canonical_endpoint_origin("https://user:pass@api-a.example.test/v1").is_err());

    let acc_a = api_key_account_for_endpoint(server_a).expect("acc a");
    let acc_a_alias = api_key_account_for_endpoint(server_a_alias).expect("acc a alias");
    let acc_a_port = api_key_account_for_endpoint(server_a_port).expect("acc a port");
    let acc_b = api_key_account_for_endpoint(server_b).expect("acc b");
    let acc_local_1 = api_key_account_for_endpoint(local_1).expect("acc local 1");
    let acc_local_2 = api_key_account_for_endpoint(local_2).expect("acc local 2");

    assert_eq!(acc_a, acc_a_alias);
    assert!(acc_a.starts_with("api_key:"));
    assert_eq!(acc_a.len(), "api_key:".len() + 16);
    assert!(acc_a[8..].chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(acc_a, acc_b);
    assert_ne!(acc_a, acc_a_port);
    assert_ne!(acc_local_1, acc_local_2);

    let mem = MemorySecretStore::default();
    let key_a = SecretString::new("synthetic-server-a-token");
    let key_legacy = SecretString::new("synthetic-legacy-default-token");
    let key_default_origin = SecretString::new("synthetic-default-origin-token");

    let stored_acc_a = set_api_key_for_endpoint(&mem, server_a, &key_a).expect("store key a");
    assert_eq!(stored_acc_a, acc_a);
    mem.set(DEFAULT_ACCOUNT, &key_legacy)
        .expect("store legacy default");

    assert_eq!(
        get_api_key_for_endpoint(&mem, server_a).expect("get a"),
        Some(key_a.clone())
    );
    assert_eq!(
        get_api_key_for_endpoint(&mem, server_b).expect("get b"),
        None,
        "key for Server A or legacy default must never leak to Server B"
    );
    assert_eq!(
        get_api_key_for_endpoint(&mem, server_a_port).expect("get a different port"),
        None,
        "key must be scoped by port"
    );
    assert_eq!(
        get_api_key_for_endpoint(&mem, local_1).expect("get loopback"),
        None,
        "legacy default key must never leak to loopback endpoints"
    );
    assert_eq!(
        get_api_key_for_endpoint(&mem, DEFAULT_API_BASE_URL).expect("get default legacy"),
        Some(key_legacy),
        "legacy default account applies only to confirmed default endpoint"
    );

    set_api_key_for_endpoint(&mem, DEFAULT_API_BASE_URL, &key_default_origin)
        .expect("store default origin key");
    assert_eq!(
        get_api_key_for_endpoint(&mem, DEFAULT_API_BASE_URL).expect("get default origin"),
        Some(key_default_origin),
        "origin-bound default entry takes precedence over legacy default account"
    );

    let dir = TempDir::new("fallback-consent");
    let fallback_path = dir.path().join("secrets.json");
    let guarded = KeyringWithFallback::new(
        UnavailableSecretStore,
        FallbackFileStore::new(&fallback_path),
    );
    let key_b = SecretString::new("synthetic-server-b-token");

    let denied = guarded.set_api_key_for_endpoint_with_consent(server_b, &key_b, false);
    assert!(
        matches!(denied, Err(SecretError::FallbackConsentRequired(_))),
        "expected FallbackConsentRequired, got {denied:?}"
    );
    assert!(
        !fallback_path.exists(),
        "refused plaintext fallback must not create a file on disk"
    );

    let allowed = guarded
        .set_api_key_for_endpoint_with_consent(server_b, &key_b, true)
        .expect("consent granted");
    assert_eq!(allowed, SecretStorageKind::PlaintextFallback);
    assert!(fallback_path.exists(), "consented fallback file must exist");
    assert_eq!(
        get_api_key_for_endpoint(&guarded, server_b).expect("read consented key"),
        Some(key_b)
    );
    assert_eq!(
        get_api_key_for_endpoint(&guarded, server_a).expect("read server a"),
        None
    );
}

#[tokio::test]
async fn gateway_client_blocks_remote_http_credentials_and_302_redirects() {
    let secret = "synthetic-redirect-guard-token";

    assert!(matches!(
        GatewayClient::new("http://remote-host.example/v1", secret),
        Err(GatewayError::Network(_))
    ));
    assert!(matches!(
        GatewayClient::new("https://user:pass@remote.example/v1", secret),
        Err(GatewayError::Network(_))
    ));
    assert!(matches!(
        GatewayClient::new("http://user:pass@127.0.0.1:44444/v1", secret),
        Err(GatewayError::Network(_))
    ));

    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind trap");
    let trap_addr = trap_listener.local_addr().expect("trap addr");
    let trap_hits_bg = Arc::clone(&trap_hits);
    let trap_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = trap_listener.accept().await {
            trap_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = read_http_request(&mut stream).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let redirect_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect");
    let redirect_addr = redirect_listener.local_addr().expect("redirect addr");
    let redirect_hits_bg = Arc::clone(&redirect_hits);
    let redirect_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = redirect_listener.accept().await {
            redirect_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = read_http_request(&mut stream).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                trap_addr.port()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
        }
    });

    let client = GatewayClient::new(format!("http://127.0.0.1:{}/v1", redirect_addr.port()), secret)
        .expect("loopback http must be accepted");
    let err = client
        .fetch_models()
        .await
        .expect_err("302 redirect must be rejected");
    assert!(
        matches!(err, GatewayError::Upstream(302, _)),
        "expected HTTP 302 rejection, got {err:?}"
    );
    assert!(
        !err.to_string().contains(secret),
        "error text must never echo the API key"
    );
    assert_eq!(redirect_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "redirect target must receive 0 requests so Authorization never leaks"
    );

    redirect_task.abort();
    trap_task.abort();
}

#[tokio::test]
async fn stalled_sse_cancels_within_two_seconds_and_attaches_step1_checkpoint() {
    let dir = TempDir::new("stalled-sse");
    let ws = dir.canonical().join("workspace");
    fs::create_dir_all(&ws).expect("create workspace");
    let canonical_ws = dunce::canonicalize(&ws).expect("canonicalize workspace");
    let db_path = dir.canonical().join("state.db");
    let storage = Storage::open(&db_path).expect("open storage");
    let jail = WorkspaceJail::new(&canonical_ws).expect("workspace jail");
    let session_id = storage
        .create_session("stalled-sse", &canonical_ws.to_string_lossy(), "code", "mock")
        .expect("create session");

    let chunk_sent = Arc::new(Notify::new());
    let release_server = Arc::new(Notify::new());
    let chunk_sent_bg = Arc::clone(&chunk_sent);
    let release_server_bg = Arc::clone(&release_server);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind sse mock");
    let addr = listener.local_addr().expect("sse mock addr");
    let server_task = tokio::spawn(async move {
        // Step 1: call write_file to create draft.txt.
        let (mut s1, _) = listener.accept().await.expect("accept step 1");
        let _ = read_http_request(&mut s1).await;
        let sse1 = tool_call_sse(
            "call_draft_1",
            "write_file",
            &serde_json::json!({
                "path": "draft.txt",
                "content": "черновик шага 1\n"
            }),
            "",
            None,
        );
        s1.write_all(&http_sse_response(&sse1))
            .await
            .expect("write step 1");
        s1.flush().await.expect("flush step 1");
        drop(s1);

        // Step 2: emit partial SSE chunk and keep socket open for 30s.
        let (mut s2, _) = listener.accept().await.expect("accept step 2");
        let _ = read_http_request(&mut s2).await;
        let partial_payload = serde_json::json!({
            "choices": [{
                "index": 0,
                "delta": { "content": "Частичный ответ..." }
            }]
        });
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\ndata: {partial_payload}\n\n"
        );
        s2.write_all(head.as_bytes()).await.expect("write partial sse");
        s2.flush().await.expect("flush partial sse");
        chunk_sent_bg.notify_one();

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            _ = release_server_bg.notified() => {}
        }
    });

    let client =
        GatewayClient::new(format!("http://127.0.0.1:{}/v1", addr.port()), "synthetic-key")
            .expect("client");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Write, "*");
    let cancellation = Cancellation::new();
    let cancel_trigger = cancellation.clone();

    let (tx, mut rx) = mpsc::channel(64);
    let cancel_started = Arc::new(Mutex::new(None::<Instant>));
    let cancel_started_bg = Arc::clone(&cancel_started);
    let canceller = tokio::spawn(async move {
        chunk_sent.notified().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        *cancel_started_bg.lock().expect("lock cancel instant") = Some(Instant::now());
        cancel_trigger.cancel();
    });

    let ctx = AgentContext {
        client: &client,
        storage: &storage,
        jail: Some(&jail),
        session_id,
        profile: hubneuro_core::Profile::Code,
        model: "mock",
        grants: &mut grants,
        cancellation: Some(cancellation),
    };
    let options = TurnOptions {
        budget: TokenBudget::Auto,
        user_mode: UserMode::Code,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: false,
        auto_memory_enabled: false,
        ..TurnOptions::default()
    };

    let turn_res = tokio::time::timeout(
        Duration::from_secs(2),
        run_agent_turn_with_options(ctx, "Создай draft.txt и объясни результат", options, tx),
    )
    .await
    .expect("turn must cancel within 2 seconds");
    let elapsed_after_cancel = cancel_started
        .lock()
        .expect("lock cancel instant")
        .expect("cancel must have fired")
        .elapsed();
    assert!(
        elapsed_after_cancel <= Duration::from_secs(2),
        "cancel latency exceeded 2s: {elapsed_after_cancel:?}"
    );
    assert!(turn_res.is_ok(), "cancelled turn should return Ok: {turn_res:?}");

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    assert!(
        events.iter().any(|ev| matches!(ev, AgentEvent::Cancelled)),
        "expected AgentEvent::Cancelled"
    );

    let draft_path = dunce::canonicalize(canonical_ws.join("draft.txt"))
        .expect("draft.txt must exist after step 1");
    assert_eq!(
        fs::read_to_string(&draft_path).expect("read draft.txt"),
        "черновик шага 1\n"
    );

    let checkpoints = storage.list_checkpoints(session_id).expect("list checkpoints");
    assert_eq!(checkpoints.len(), 1);
    let attached_msg_id = checkpoints[0]
        .message_id
        .expect("step 1 checkpoint must be attached to a message");
    let attached_msg = storage
        .get_message(attached_msg_id)
        .expect("get attached message")
        .expect("attached message must exist");
    assert!(
        attached_msg.content.contains("Частичный ответ..."),
        "interrupted message must keep streamed text: {}",
        attached_msg.content
    );

    let receipts = CheckpointManager::list_receipts(&storage, session_id).expect("list receipts");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].message_id, Some(attached_msg_id));
    assert!(!receipts[0].undone);
    assert_eq!(receipts[0].files.len(), 1);
    assert_eq!(receipts[0].files[0].rel_path, "draft.txt");
    assert!(!receipts[0].files[0].existed_before);

    let undo = CheckpointManager::undo_checkpoint_checked(
        &storage,
        &jail,
        receipts[0].checkpoint_id,
        false,
    )
    .expect("undo step 1 checkpoint cleanly");
    assert!(!undo.already_undone);
    assert!(
        !canonical_ws.join("draft.txt").exists(),
        "undo must remove draft.txt created in step 1"
    );

    canceller.await.expect("canceller task");
    release_server.notify_one();
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

#[tokio::test]
async fn mid_turn_429_preserves_and_attaches_step1_checkpoint_for_immediate_receipt() {
    let dir = TempDir::new("mid-turn-429");
    let ws = dir.canonical().join("workspace");
    fs::create_dir_all(&ws).expect("create workspace");
    let canonical_ws = dunce::canonicalize(&ws).expect("canonicalize workspace");
    let db_path = dir.canonical().join("state.db");
    let storage = Storage::open(&db_path).expect("open storage");
    let jail = WorkspaceJail::new(&canonical_ws).expect("workspace jail");
    let session_id = storage
        .create_session("mid-turn-429", &canonical_ws.to_string_lossy(), "code", "mock")
        .expect("create session");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind 429 mock");
    let addr = listener.local_addr().expect("429 mock addr");
    let server_task = tokio::spawn(async move {
        // Step 1: create edited.txt via write_file.
        let (mut s1, _) = listener.accept().await.expect("accept step 1");
        let _ = read_http_request(&mut s1).await;
        let sse1 = tool_call_sse(
            "call_edit_1",
            "write_file",
            &serde_json::json!({
                "path": "edited.txt",
                "content": "изменено до 429\n"
            }),
            "",
            None,
        );
        s1.write_all(&http_sse_response(&sse1))
            .await
            .expect("write step 1");
        s1.flush().await.expect("flush step 1");
        drop(s1);

        // Step 2: return 429 Too Many Requests with Retry-After: 30.
        let (mut s2, _) = listener.accept().await.expect("accept step 2");
        let _ = read_http_request(&mut s2).await;
        let body = r#"{"error":{"message":"rate limit reached","code":"rate_limit_exceeded"}}"#;
        let resp = format!(
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s2.write_all(resp.as_bytes()).await.expect("write 429");
        s2.flush().await.expect("flush 429");
    });

    let client =
        GatewayClient::new(format!("http://127.0.0.1:{}/v1", addr.port()), "synthetic-key")
            .expect("client");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Write, "*");
    let (tx, mut rx) = mpsc::channel(64);
    let ctx = AgentContext {
        client: &client,
        storage: &storage,
        jail: Some(&jail),
        session_id,
        profile: hubneuro_core::Profile::Code,
        model: "mock",
        grants: &mut grants,
        cancellation: None,
    };
    let options = TurnOptions {
        budget: TokenBudget::Auto,
        user_mode: UserMode::Code,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: false,
        auto_memory_enabled: false,
        ..TurnOptions::default()
    };

    let err = run_agent_turn_with_options(ctx, "Создай edited.txt", options, tx)
        .await
        .expect_err("step 2 429 must return Err");
    assert!(
        matches!(
            err,
            GatewayError::RateLimited {
                retry_after_secs: Some(30),
                ..
            }
        ),
        "expected RateLimited with Retry-After=30, got {err:?}"
    );

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, AgentEvent::Error(GatewayError::RateLimited { .. }))),
        "expected AgentEvent::Error(RateLimited)"
    );

    let edited_path = canonical_ws.join("edited.txt");
    assert!(edited_path.exists(), "edited.txt must exist after step 1");

    let checkpoints = storage.list_checkpoints(session_id).expect("list checkpoints");
    assert_eq!(checkpoints.len(), 1);
    let attached_msg_id = checkpoints[0]
        .message_id
        .expect("step 1 checkpoint must be attached after mid-turn 429");

    let receipts = CheckpointManager::list_receipts(&storage, session_id).expect("list receipts");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].message_id, Some(attached_msg_id));
    assert_eq!(receipts[0].files.len(), 1);
    assert_eq!(receipts[0].files[0].rel_path, "edited.txt");
    assert!(!receipts[0].undone);

    CheckpointManager::undo_checkpoint_checked(&storage, &jail, receipts[0].checkpoint_id, false)
        .expect("undo step 1 checkpoint");
    assert!(!edited_path.exists(), "undo must remove edited.txt");

    server_task.await.expect("server task");
}

#[tokio::test]
async fn budget_clamps_max_tokens_and_enforces_limit_when_provider_omits_usage() {
    let dir = TempDir::new("budget-clamp");
    let ws = dir.canonical().join("workspace");
    fs::create_dir_all(&ws).expect("create workspace");
    let canonical_ws = dunce::canonicalize(&ws).expect("canonicalize workspace");
    let big_content: String = (1..=220)
        .map(|i| format!("line-{i:03}: {}\n", "payload_data_".repeat(4)))
        .collect();
    fs::write(canonical_ws.join("big.txt"), &big_content).expect("write big.txt");
    fs::write(canonical_ws.join("tiny.txt"), "ok\n").expect("write tiny.txt");

    let db_path = dir.canonical().join("state.db");
    let storage = Storage::open(&db_path).expect("open storage");
    let jail = WorkspaceJail::new(&canonical_ws).expect("workspace jail");

    // Part A: Economy (8,000) without any server `usage` field; repeated large read_file loop
    // must trigger local fallback accounting and halt with BudgetReached before max_steps (6).
    let session_a = storage
        .create_session("budget-no-usage", &canonical_ws.to_string_lossy(), "code", "mock")
        .expect("create session a");
    let recorded_a: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_a_bg = Arc::clone(&recorded_a);
    let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind mock a");
    let addr_a = listener_a.local_addr().expect("addr a");
    let task_a = tokio::spawn(async move {
        for step in 0..8usize {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(3), listener_a.accept()).await
            else {
                break;
            };
            let (_head, body) = read_http_request(&mut stream).await;
            let parsed: Value = serde_json::from_slice(&body).expect("parse chat request");
            recorded_a_bg.lock().expect("lock recorded a").push(parsed);
            // Never include `usage` in SSE response.
            let sse = tool_call_sse(
                &format!("read_loop_{step}"),
                "read_file",
                &serde_json::json!({
                    "path": "big.txt",
                    "start_line": 1,
                    "max_lines": 220
                }),
                "",
                None,
            );
            let _ = stream.write_all(&http_sse_response(&sse)).await;
            let _ = stream.flush().await;
        }
    });

    let client_a =
        GatewayClient::new(format!("http://127.0.0.1:{}/v1", addr_a.port()), "synthetic-key")
            .expect("client a");
    let mut grants_a = SessionGrants::new();
    let (tx_a, mut rx_a) = mpsc::channel(64);
    let res_a = run_agent_turn_with_options(
        AgentContext {
            client: &client_a,
            storage: &storage,
            jail: Some(&jail),
            session_id: session_a,
            profile: hubneuro_core::Profile::Code,
            model: "mock",
            grants: &mut grants_a,
            cancellation: None,
        },
        "Прочитай файл big.txt",
        TurnOptions {
            budget: TokenBudget::Economy,
            user_mode: UserMode::Code,
            quota: LiveQuotaSnapshot::default(),
            is_hubneuro: false,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx_a,
    )
    .await;
    assert!(res_a.is_ok(), "budget stop must return Ok: {res_a:?}");

    let mut saw_budget_reached_a = false;
    let mut fallback_usage_total = 0u32;
    while let Ok(ev) = rx_a.try_recv() {
        match ev {
            AgentEvent::BudgetReached {
                used_tokens,
                limit_tokens,
                ..
            } => {
                assert_eq!(limit_tokens, 8_000);
                assert!(used_tokens > 0);
                saw_budget_reached_a = true;
            }
            AgentEvent::Usage(u) => {
                fallback_usage_total = fallback_usage_total.saturating_add(u.total_tokens);
            }
            _ => {}
        }
    }
    assert!(
        saw_budget_reached_a,
        "missing server usage must still halt via local BudgetReached"
    );
    assert!(
        fallback_usage_total > 0,
        "local fallback accounting must emit estimated Usage events"
    );

    let reqs_a = recorded_a.lock().expect("lock recorded a").clone();
    let max_steps_economy = TokenBudget::Economy.max_steps(hubneuro_core::Profile::Code) as usize;
    assert!(
        !reqs_a.is_empty() && reqs_a.len() < max_steps_economy,
        "expected loop to stop before max_steps={max_steps_economy}, got {} requests",
        reqs_a.len()
    );
    for (idx, req) in reqs_a.iter().enumerate() {
        let max_tokens = req
            .get("max_tokens")
            .and_then(Value::as_u64)
            .expect("outgoing request must specify max_tokens");
        assert!(
            max_tokens <= 1_024,
            "step {} max_tokens={max_tokens} exceeded Economy clamp (1,024 / 8,000)",
            idx + 1
        );
    }
    task_a.abort();

    // Part B: verify max_tokens strictly decreases below plan_max (2,048) as remaining budget drops.
    // Using Balanced (20,000 limit, 2,048 cap) keeps enough headroom for the injected Eco prompt +
    // ReadOnly tool definitions so step 2 executes with remaining = 1,500 < 2,048.
    let session_b = storage
        .create_session("budget-shrink", &canonical_ws.to_string_lossy(), "eco", "mock")
        .expect("create session b");
    let recorded_b: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_b_bg = Arc::clone(&recorded_b);
    let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind mock b");
    let addr_b = listener_b.local_addr().expect("addr b");
    let task_b = tokio::spawn(async move {
        // Step 1: report 18,000 tokens used so remaining = 2,000 (< 2,048 plan cap).
        let (mut s1, _) = listener_b.accept().await.expect("accept b1");
        let (_head1, body1) = read_http_request(&mut s1).await;
        recorded_b_bg
            .lock()
            .expect("lock recorded b")
            .push(serde_json::from_slice(&body1).expect("parse b1"));
        let sse1 = tool_call_sse(
            "tiny_read_1",
            "read_file",
            &serde_json::json!({
                "path": "tiny.txt",
                "start_line": 1,
                "max_lines": 10
            }),
            "",
            Some(serde_json::json!({
                "prompt_tokens": 1000,
                "completion_tokens": 17000,
                "total_tokens": 18000
            })),
        );
        s1.write_all(&http_sse_response(&sse1)).await.expect("write b1");
        s1.flush().await.expect("flush b1");
        drop(s1);

        // Step 2: omit usage so local fallback pushes used_tokens over remaining budget.
        let (mut s2, _) = listener_b.accept().await.expect("accept b2");
        let (_head2, body2) = read_http_request(&mut s2).await;
        recorded_b_bg
            .lock()
            .expect("lock recorded b")
            .push(serde_json::from_slice(&body2).expect("parse b2"));
        let sse2 = tool_call_sse(
            "tiny_read_2",
            "read_file",
            &serde_json::json!({
                "path": "tiny.txt",
                "start_line": 1,
                "max_lines": 10
            }),
            &"d".repeat(1800),
            None,
        );
        s2.write_all(&http_sse_response(&sse2)).await.expect("write b2");
        s2.flush().await.expect("flush b2");
    });

    let client_b =
        GatewayClient::new(format!("http://127.0.0.1:{}/v1", addr_b.port()), "synthetic-key")
            .expect("client b");
    let mut grants_b = SessionGrants::new();
    let (tx_b, mut rx_b) = mpsc::channel(64);
    let res_b = run_agent_turn_with_options(
        AgentContext {
            client: &client_b,
            storage: &storage,
            jail: Some(&jail),
            session_id: session_b,
            profile: hubneuro_core::Profile::Eco,
            model: "mock",
            grants: &mut grants_b,
            cancellation: None,
        },
        "Объясни файл tiny.txt",
        TurnOptions {
            budget: TokenBudget::Balanced,
            user_mode: UserMode::Eco,
            quota: LiveQuotaSnapshot::default(),
            is_hubneuro: false,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx_b,
    )
    .await;
    assert!(res_b.is_ok(), "part B must stop cleanly: {res_b:?}");

    let mut saw_budget_reached_b = false;
    while let Ok(ev) = rx_b.try_recv() {
        if matches!(ev, AgentEvent::BudgetReached { .. }) {
            saw_budget_reached_b = true;
        }
    }
    assert!(saw_budget_reached_b, "part B must stop on BudgetReached");

    let reqs_b = recorded_b.lock().expect("lock recorded b").clone();
    assert_eq!(reqs_b.len(), 2, "expected 2 requests in part B");
    let step1_max = reqs_b[0]["max_tokens"].as_u64().expect("step 1 max_tokens");
    let step2_max = reqs_b[1]["max_tokens"].as_u64().expect("step 2 max_tokens");
    let step2_prompt_est = {
        let mut chars = 0usize;
        if let Some(msgs) = reqs_b[1]["messages"].as_array() {
            for msg in msgs {
                chars += msg["content"].as_str().unwrap_or("").chars().count() + 16;
                if let Some(calls) = msg["tool_calls"].as_array() {
                    for call in calls {
                        let f = &call["function"];
                        chars += f["name"].as_str().unwrap_or("").chars().count()
                            + f["arguments"].as_str().unwrap_or("").chars().count()
                            + 12;
                    }
                }
            }
        }
        if let Some(tools) = reqs_b[1]["tools"].as_array() {
            for tool in tools {
                chars += tool.to_string().chars().count();
            }
        }
        ((chars / 3) as u64).max(16)
    };
    let expected_step2_max = 2_000u64.saturating_sub(step2_prompt_est).min(2_048);
    assert_eq!(step1_max, 2_048);
    assert_eq!(
        step2_max, expected_step2_max,
        "step 2 max_tokens must clamp strictly to remaining - prompt_est ({expected_step2_max})"
    );
    assert!(
        step2_prompt_est + step2_max <= 2_000,
        "prompt_est ({step2_prompt_est}) + max_tokens ({step2_max}) must stay within remaining (2,000)"
    );
    assert!(
        step2_max < step1_max,
        "max_tokens must decrease as budget is consumed ({step2_max} < {step1_max})"
    );
    task_b.await.expect("task b");
}

#[tokio::test]
async fn gateway_proxy_accounts_real_and_estimated_tokens_and_skips_models_deduction() {
    // Sub-test 1: /v1/models free, SSE usage=200 deducts 200, next oversized chat -> 429 before upstream.
    let upstream_chat_hits = Arc::new(AtomicUsize::new(0));
    let upstream_chat_hits_bg = Arc::clone(&upstream_chat_hits);
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream 1");
    let upstream_addr = upstream.local_addr().expect("upstream addr 1");
    let upstream_task = tokio::spawn(async move {
        // Request 1: GET /v1/models
        let (mut s1, _) = upstream.accept().await.expect("accept models");
        let _ = read_http_request(&mut s1).await;
        let models_body = r#"{"data":[{"id":"demo"}]}"#;
        let resp1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{models_body}",
            models_body.len()
        );
        s1.write_all(resp1.as_bytes()).await.expect("write models");
        s1.flush().await.expect("flush models");

        // Request 2: POST /v1/chat/completions with explicit usage total_tokens=200
        let (mut s2, _) = upstream.accept().await.expect("accept chat");
        upstream_chat_hits_bg.fetch_add(1, Ordering::SeqCst);
        let _ = read_http_request(&mut s2).await;
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n\
                   data: {\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":80,\"total_tokens\":200}}\n\n\
                   data: [DONE]\n\n";
        s2.write_all(&http_sse_response(sse)).await.expect("write chat sse");
        s2.flush().await.expect("flush chat sse");

        // Watch briefly for any unexpected third request (must not happen).
        if let Ok(Ok((mut s3, _))) =
            tokio::time::timeout(Duration::from_millis(200), upstream.accept()).await
        {
            upstream_chat_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = read_http_request(&mut s3).await;
        }
    });

    let ledger = UsageLedger::new(Tokens(500));
    let handle = GatewayProxy::start(
        GatewayProxyConfig {
            upstream_base_url: format!("http://{upstream_addr}/v1"),
            api_key: SecretString::new("synthetic-upstream-secret"),
            one_time_token: false,
            ledger: Some(ledger.clone()),
            allow_insecure_upstream_for_test: true,
        },
        Cancellation::new(),
    )
    .await
    .expect("start proxy 1");

    let token = handle.token.expose_secret().to_owned();
    let port = handle.bind_addr.port();

    let models_resp = send_proxy_request(
        handle.bind_addr,
        &format!(
            "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
        ),
    )
    .await;
    assert!(
        extract_status_line(&models_resp).starts_with("HTTP/1.1 200"),
        "{models_resp}"
    );
    assert_eq!(
        ledger.snapshot().spent,
        Tokens(0),
        "/v1/models must not spend tokens"
    );

    let chat_body = r#"{"model":"demo","messages":[{"role":"user","content":"hi"}],"max_tokens":100}"#;
    let chat_resp = send_proxy_request(
        handle.bind_addr,
        &format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{chat_body}",
            chat_body.len()
        ),
    )
    .await;
    assert!(
        extract_status_line(&chat_resp).starts_with("HTTP/1.1 200"),
        "{chat_resp}"
    );
    let snap = ledger.snapshot();
    assert_eq!(
        snap.spent,
        Tokens(200),
        "proxy must deduct full real usage.total_tokens (200) into spent"
    );
    assert_eq!(snap.overage, Tokens(81));
    assert_eq!(snap.remaining(), Tokens(300));

    // Remaining budget is 300. Build a prompt exceeding 300 estimated tokens (> 1,200 bytes).
    let oversized_text = "b".repeat(1_400);
    let oversized_body = serde_json::json!({
        "model": "demo",
        "messages": [{"role": "user", "content": oversized_text}],
        "max_tokens": 50
    })
    .to_string();
    let blocked_resp = send_proxy_request(
        handle.bind_addr,
        &format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{oversized_body}",
            oversized_body.len()
        ),
    )
    .await;
    assert!(
        extract_status_line(&blocked_resp).starts_with("HTTP/1.1 429"),
        "{blocked_resp}"
    );
    assert!(blocked_resp.contains("budget_exhausted"), "{blocked_resp}");

    handle.stop().await;
    upstream_task.await.expect("upstream task 1");
    assert_eq!(
        upstream_chat_hits.load(Ordering::SeqCst),
        1,
        "blocked request must never reach upstream"
    );

    // Sub-test 2: when upstream omits `usage`, proxy still deducts estimated tokens (> 1).
    let upstream2 = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream 2");
    let upstream2_addr = upstream2.local_addr().expect("upstream addr 2");
    let sse_no_usage = text_sse(&"token-estimate-sample-".repeat(8));
    let expected_resp_len = sse_no_usage.len() as u64;
    let upstream2_task = tokio::spawn(async move {
        let (mut s, _) = upstream2.accept().await.expect("accept no-usage chat");
        let _ = read_http_request(&mut s).await;
        s.write_all(&http_sse_response(&sse_no_usage))
            .await
            .expect("write no-usage sse");
        s.flush().await.expect("flush no-usage sse");
    });

    let ledger2 = UsageLedger::new(Tokens(500));
    let handle2 = GatewayProxy::start(
        GatewayProxyConfig {
            upstream_base_url: format!("http://{upstream2_addr}/v1"),
            api_key: SecretString::new("synthetic-upstream-secret-2"),
            one_time_token: false,
            ledger: Some(ledger2.clone()),
            allow_insecure_upstream_for_test: true,
        },
        Cancellation::new(),
    )
    .await
    .expect("start proxy 2");

    let token2 = handle2.token.expose_secret().to_owned();
    let port2 = handle2.bind_addr.port();
    let est_body = serde_json::json!({
        "model": "demo",
        "messages": [{"role": "user", "content": "c".repeat(200)}],
        "max_tokens": 120
    })
    .to_string();
    let expected_prompt_est = (est_body.len() as u64 / 4).max(16);
    let expected_total_est = expected_prompt_est.saturating_add((expected_resp_len / 4).max(1));

    let resp2 = send_proxy_request(
        handle2.bind_addr,
        &format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\nAuthorization: Bearer {token2}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{est_body}",
            est_body.len()
        ),
    )
    .await;
    assert!(
        extract_status_line(&resp2).starts_with("HTTP/1.1 200"),
        "{resp2}"
    );
    let snap2 = ledger2.snapshot();
    assert_eq!(
        snap2.spent,
        Tokens(expected_total_est),
        "missing usage must commit full estimated prompt + response bytes tokens"
    );
    assert!(snap2.spent > Tokens(1));

    handle2.stop().await;
    upstream2_task.await.expect("upstream task 2");
}

#[tokio::test]
async fn sqlite_v6_migrates_to_v7_and_local_file_list_never_leaks_to_network_history() {
    let dir = TempDir::new("sqlite-v6-local-only");
    let ws = dir.canonical().join("workspace");
    fs::create_dir_all(&ws).expect("create workspace");
    let canonical_ws = dunce::canonicalize(&ws).expect("canonicalize workspace");
    let sentinel_file = "secret-listing-sentinel-7731.txt";
    fs::write(canonical_ws.join(sentinel_file), "local only file").expect("write sentinel");

    let db_path = dir.canonical().join("state.db");
    let session_id;
    let legacy_msg_id;
    {
        let conn = Connection::open(&db_path).expect("open raw v6 sqlite");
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
                created_at INTEGER NOT NULL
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
                message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL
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
            CREATE TABLE runtime_consents (
                runtime_id TEXT PRIMARY KEY,
                executable_sha256 TEXT NOT NULL,
                manifest_sha256 TEXT NOT NULL,
                granted_at INTEGER NOT NULL
            );
            PRAGMA user_version = 6;",
        )
        .expect("seed v6 schema");

        conn.execute(
            "INSERT INTO sessions (title, workspace_root, mode, model, created_at, updated_at)
             VALUES ('v6-session', ?1, 'auto', 'mock', 100, 100)",
            params![canonical_ws.to_string_lossy().as_ref()],
        )
        .expect("insert v6 session");
        session_id = conn.last_insert_rowid();

        conn.execute(
            "INSERT INTO messages (session_id, role, content, created_at)
             VALUES (?1, 'user', 'старое сообщение до миграции', 100)",
            params![session_id],
        )
        .expect("insert v6 message");
        legacy_msg_id = conn.last_insert_rowid();
    }

    let storage = Storage::open(&db_path).expect("migrate v6 -> v7");
    assert_eq!(SCHEMA_VERSION, 9);
    assert_eq!(storage.schema_version().expect("schema version"), 9);
    assert!(storage.quick_check().expect("quick_check"));

    let legacy_msg = storage
        .get_message(legacy_msg_id)
        .expect("get legacy msg")
        .expect("legacy msg must survive migration");
    assert_eq!(legacy_msg.content, "старое сообщение до миграции");
    assert!(!legacy_msg.local_only);

    let http_hits = Arc::new(AtomicUsize::new(0));
    let recorded_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let http_hits_bg = Arc::clone(&http_hits);
    let recorded_bodies_bg = Arc::clone(&recorded_bodies);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind chat mock");
    let addr = listener.local_addr().expect("chat mock addr");
    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            http_hits_bg.fetch_add(1, Ordering::SeqCst);
            let (_head, body) = read_http_request(&mut stream).await;
            let parsed: Value = serde_json::from_slice(&body).expect("parse chat body");
            recorded_bodies_bg.lock().expect("lock bodies").push(parsed);
            let sse = text_sse("Принято");
            let _ = stream.write_all(&http_sse_response(&sse)).await;
            let _ = stream.flush().await;
        }
    });

    let client =
        GatewayClient::new(format!("http://127.0.0.1:{}/v1", addr.port()), "synthetic-key")
            .expect("client");
    let jail = WorkspaceJail::new(&canonical_ws).expect("workspace jail");
    let mut grants = SessionGrants::new();

    let file_list_prompt = "покажи список файлов";
    assert_eq!(
        detect_route(UserMode::Auto, file_list_prompt, true),
        TaskRoute::FileList
    );

    let (tx1, _rx1) = mpsc::channel(32);
    run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id,
            profile: hubneuro_core::Profile::Eco,
            model: "mock",
            grants: &mut grants,
            cancellation: None,
        },
        file_list_prompt,
        TurnOptions {
            budget: TokenBudget::Auto,
            user_mode: UserMode::Auto,
            quota: LiveQuotaSnapshot::default(),
            is_hubneuro: false,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx1,
    )
    .await
    .expect("local file list must succeed");

    assert_eq!(
        http_hits.load(Ordering::SeqCst),
        0,
        "FileList route must send 0 HTTP requests"
    );
    let msgs_after_list = storage.list_messages(session_id).expect("list messages");
    let local_listing = msgs_after_list
        .iter()
        .find(|m| m.local_only && m.role == "assistant")
        .expect("local_only assistant listing must be stored");
    assert!(
        local_listing.content.contains(sentinel_file),
        "local listing must include workspace sentinel file"
    );

    let (tx2, _rx2) = mpsc::channel(32);
    run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id,
            profile: hubneuro_core::Profile::Eco,
            model: "mock",
            grants: &mut grants,
            cancellation: None,
        },
        "Привет, ответь одним словом.",
        TurnOptions {
            budget: TokenBudget::Auto,
            user_mode: UserMode::Auto,
            quota: LiveQuotaSnapshot::default(),
            is_hubneuro: false,
            auto_memory_enabled: false,
            ..TurnOptions::default()
        },
        tx2,
    )
    .await
    .expect("normal chat turn must succeed");

    assert_eq!(http_hits.load(Ordering::SeqCst), 1);
    let bodies = recorded_bodies.lock().expect("lock bodies");
    assert_eq!(bodies.len(), 1);
    let sent_messages = bodies[0]["messages"]
        .as_array()
        .expect("messages array in network payload");
    let all_contents: Vec<&str> = sent_messages
        .iter()
        .filter_map(|m| m["content"].as_str())
        .collect();
    assert!(
        all_contents
            .iter()
            .any(|c| c.contains("старое сообщение до миграции")),
        "normal migrated history must still be sent"
    );
    assert!(
        all_contents.iter().all(|c| !c.contains(sentinel_file)),
        "local_only file listing sentinel leaked into outgoing messages: {all_contents:?}"
    );
    assert!(
        all_contents
            .iter()
            .all(|c| !c.contains(local_listing.content.as_str())),
        "local_only listing text leaked into outgoing messages"
    );

    server_task.abort();
}
