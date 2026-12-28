use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use hubneuro_core::{
    AgentContext, AgentEvent, ChatMessage, ChatRequest, CheckpointManager, GatewayClient,
    GatewayError, ImageSize, LineEnding, MediaClientConfig, MediaError, PinnedResolver, Profile,
    SecretString, SessionGrants, Storage, StorageError, TurnOptions, UserMode, WebFetchConfig,
    WebFetchError, WorkspaceJail, detect_line_endings, fetch_web_document, generate_image,
    is_public_ip, is_windows_reserved_name, next_chat_event, restore_line_endings,
    run_agent_turn_with_options,
};
use reqwest::dns::Resolve;
use tokio::sync::mpsc;

async fn authorized_stream_chat(
    client: &GatewayClient,
    request: &ChatRequest,
) -> Result<
    std::pin::Pin<
        Box<
            dyn futures_util::Stream<Item = Result<hubneuro_core::ChatEvent, GatewayError>> + Send,
        >,
    >,
    GatewayError,
> {
    use hubneuro_core::ChatEvent;
    use hubneuro_core::context::cost::{Bucket, Count, ProtectedReason, SourceOwnerKey};
    use hubneuro_core::gateway::{ChatAttemptEvent, next_chat_attempt_event};
    use hubneuro_core::ledger::{Owner, Tokens, TurnBudgets};
    use hubneuro_core::protocol::Api;
    use hubneuro_core::protocol::request::{
        MessageSpanSource, PrepareChatParams, authorize, build_live_stamp,
        prepare_chat_with_sources, route_for_base_url, schemas_digest, serialize_chat_request,
    };
    use hubneuro_core::runtime::accounting::TurnAccounting;
    use hubneuro_core::security::digest_bytes;

    let route = route_for_base_url(client.base_url(), &request.model, Api::ChatCompletions)
        .map_err(|e| GatewayError::Network(e.to_string()))?;
    let sources: Vec<MessageSpanSource> = request
        .messages
        .iter()
        .enumerate()
        .map(|(idx, msg)| {
            MessageSpanSource::plain(
                msg.clone(),
                SourceOwnerKey {
                    kind: 9,
                    scope: "test".to_owned(),
                    id: format!("m{idx}"),
                    revision: "1".to_owned(),
                    occurrence: idx as u32,
                },
                Bucket::Request,
                Some(ProtectedReason::RequestPayload),
            )
        })
        .collect();
    let prepared = prepare_chat_with_sources(PrepareChatParams {
        route: route.clone(),
        model: &request.model,
        messages: &sources,
        temperature: request.temperature,
        max_tokens: request.max_tokens,
        tools: request.tools.as_deref(),
        draft_epoch: 1,
        consent: digest_bytes(&[]),
        folder_generation: 1,
        input_count: Count::Estimate(Tokens(64)),
        output_cap: request.max_tokens.map(|v| Tokens(u64::from(v))),
        tariff: None,
        quote_valid_until: Some(std::time::Instant::now() + Duration::from_secs(60)),
    })
    .map_err(|e| GatewayError::Network(e.to_string()))?;
    let live_body =
        serialize_chat_request(request).map_err(|e| GatewayError::Network(e.to_string()))?;
    let live_schemas = schemas_digest(request.tools.as_deref())
        .map_err(|e| GatewayError::Network(e.to_string()))?;
    let live = build_live_stamp(
        1,
        &route,
        digest_bytes(&[]),
        live_schemas,
        &live_body,
        None,
        1,
        std::time::Instant::now(),
    );
    let authorized = authorize(prepared, &live).map_err(|e| GatewayError::Network(e.to_string()))?;
    let mut accounting = TurnAccounting::new(1, std::sync::Arc::new(TurnBudgets::default()));
    let charge = accounting
        .next_charge_id(0)
        .map_err(|e| GatewayError::Network(e.to_string()))?;
    let reserved = accounting
        .reserve(charge, Owner::Root, Tokens(512), None, None)
        .map_err(|e| GatewayError::Network(e.to_string()))?;
    let mut flight = accounting
        .begin_io(reserved)
        .map_err(|e| GatewayError::Network(e.to_string()))?;
    let mut attempt = client.send_chat(authorized, &mut flight);
    match next_chat_attempt_event(&mut attempt).await {
        Some(ChatAttemptEvent::Failure(failure)) => Err(failure.error),
        Some(ChatAttemptEvent::Head(_)) => Ok(Box::pin(futures_util::stream::unfold(
            (attempt, flight, accounting),
            |(mut attempt, flight, accounting)| async move {
                let _ = (&flight, &accounting);
                loop {
                    match next_chat_attempt_event(&mut attempt).await {
                        Some(ChatAttemptEvent::Head(_)) => {}
                        Some(ChatAttemptEvent::Event(ev)) => {
                            if matches!(
                                ev,
                                ChatEvent::RawUsage(_)
                                    | ChatEvent::Terminal(_)
                                    | ChatEvent::Progress
                            ) {
                                continue;
                            }
                            return Some((Ok(ev), (attempt, flight, accounting)));
                        }
                        Some(ChatAttemptEvent::Failure(failure)) => {
                            return Some((Err(failure.error), (attempt, flight, accounting)));
                        }
                        None => return None,
                    }
                }
            },
        ))),
        Some(ChatAttemptEvent::Event(first)) => Ok(Box::pin(futures_util::stream::unfold(
            (attempt, Some(first), flight, accounting),
            |(mut attempt, pending, flight, accounting)| async move {
                let _ = (&flight, &accounting);
                if let Some(ev) = pending {
                    return Some((Ok(ev), (attempt, None, flight, accounting)));
                }
                loop {
                    match next_chat_attempt_event(&mut attempt).await {
                        Some(ChatAttemptEvent::Head(_)) => {}
                        Some(ChatAttemptEvent::Event(ev)) => {
                            if matches!(
                                ev,
                                ChatEvent::RawUsage(_)
                                    | ChatEvent::Terminal(_)
                                    | ChatEvent::Progress
                            ) {
                                continue;
                            }
                            return Some((Ok(ev), (attempt, None, flight, accounting)));
                        }
                        Some(ChatAttemptEvent::Failure(failure)) => {
                            return Some((Err(failure.error), (attempt, None, flight, accounting)));
                        }
                        None => return None,
                    }
                }
            },
        ))),
        None => Err(GatewayError::Network("empty attempt stream".to_owned())),
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-edge-qa-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct RawMockServer {
    base_url: String,
    requests: Arc<Mutex<Vec<String>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RawMockServer {
    fn start(responses: Vec<Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = listener.local_addr().expect("local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_clone = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let req = read_http_request(&mut stream);
                reqs_clone.lock().expect("lock reqs").push(req);
                let _ = stream.write_all(&response);
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });
        Self {
            base_url: format!("http://127.0.0.1:{}", addr.port()),
            requests,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> Vec<String> {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.requests.lock().expect("lock reqs").clone()
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let mut content_length: Option<usize> = None;
    let mut header_end: Option<usize> = None;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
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
                            content_length = v.trim().parse::<usize>().ok();
                        }
                    }
                }
                if let Some(end) = header_end {
                    let expected = content_length.unwrap_or(0);
                    if buf.len() >= end + expected {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn http_response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn sample_key() -> String {
    format!("hub_sk_{}", "abcdef0123456789".repeat(2))
}

#[test]
fn sqlite_corrupted_header_future_schema_and_quick_check() {
    let temp = TempDir::new("sqlite-corrupt");

    let bad_path = temp.path.join("corrupt.db");
    fs::write(&bad_path, b"this is definitely not a sqlite database file").expect("write junk");
    let err = match Storage::open(&bad_path) {
        Err(err) => err,
        Ok(_) => panic!("corrupt file must fail to open"),
    };
    assert!(matches!(err, StorageError::Sqlite(_)));

    let future_path = temp.path.join("future.db");
    {
        let conn = rusqlite::Connection::open(&future_path).expect("open raw sqlite");
        conn.execute_batch("PRAGMA user_version = 99;")
            .expect("set future version");
    }
    let err = match Storage::open(&future_path) {
        Err(err) => err,
        Ok(_) => panic!("future schema must be rejected"),
    };
    assert!(matches!(
        err,
        StorageError::UnsupportedSchemaVersion {
            found: 99,
            supported: 9
        }
    ));

    let damaged_path = temp.path.join("damaged.db");
    {
        let storage = Storage::open(&damaged_path).expect("open valid db");
        let sid = storage
            .create_session("Тест", "ws", "Code", "deepseek")
            .expect("create session");
        for i in 0..40 {
            storage
                .add_message(sid, "user", &format!("сообщение номер {i} {}", "я".repeat(80)))
                .expect("add message");
        }
        assert!(storage.quick_check().expect("quick_check on clean db"));
    }
    // Overwrite a page inside the body while preserving the 100-byte SQLite header.
    let mut raw = fs::read(&damaged_path).expect("read db");
    assert!(raw.len() > 8192);
    for b in &mut raw[4096..8192] {
        *b = 0xff;
    }
    fs::write(&damaged_path, &raw).expect("write damaged db");
    if let Ok(reopened) = Storage::open(&damaged_path) {
        let qc = reopened.quick_check();
        assert!(matches!(qc, Ok(false) | Err(StorageError::Sqlite(_))));
    }
}

#[test]
fn sqlite_locked_writer_fails_cleanly_and_recovers_after_unlock() {
    let temp = TempDir::new("sqlite-lock");
    let db_path = temp.path.join("locked.db");
    let storage = Storage::open(&db_path).expect("create db");
    let sid = storage
        .create_session("Lock test", "ws", "Code", "deepseek")
        .expect("create session");

    let locker = rusqlite::Connection::open(&db_path).expect("open second connection");
    locker
        .execute_batch("BEGIN EXCLUSIVE;")
        .expect("acquire exclusive lock");

    let err = storage
        .add_message(sid, "user", "blocked while locked")
        .expect_err("write must fail while exclusive lock is held");
    assert!(matches!(err, StorageError::Sqlite(_)));

    locker.execute_batch("ROLLBACK;").expect("release lock");
    let mid = storage
        .add_message(sid, "user", "succeeds after unlock")
        .expect("write must succeed after lock release");
    assert!(mid > 0);
}

#[tokio::test]
async fn sse_truncation_mid_utf8_mid_json_and_incomplete_tool_call() {
    // 1. Raw truncated Cyrillic UTF-8 byte (0xD0 without continuation byte).
    let mut bad_utf8 = b"data: {\"choices\":[{\"delta\":{\"content\":\"".to_vec();
    bad_utf8.push(0xD0);
    bad_utf8.extend_from_slice(b"\"}}]}\n\ndata: [DONE]\n\n");

    // 2. Truncated JSON inside a complete SSE frame.
    let bad_json = b"data: {\"choices\":[{\"delta\":{\"content\":\"\xd0\x9f\xd1\x80\xd0\xb8\n\n";

    // 3. Valid fragmented tool_call cut off at EOF without [DONE] or finish_reason.
    let partial_tool = concat!(
        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,",
        "\"id\":\"call_1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"a\"}}]}}]}\n\n",
    )
    .as_bytes()
    .to_vec();

    // 4. Custom non-hub_sk_ secret echoed back in HTTP 500 body + oversized 128 KiB body.
    let custom_key = "sk-custom-canary-9876543210-secret";
    let mut huge_body = format!("{{\"error\":{{\"message\":\"boom {custom_key} ").into_bytes();
    huge_body.resize(128 * 1024, b'x');
    huge_body.extend_from_slice(b"\"}}");

    // 5. Absurdly huge Retry-After header must fail closed to Manual on Windows (FILETIME overflow)
    //    and remain verbatim on Unix without panic/overflow.
    let huge_retry = http_response(
        "429 Too Many Requests",
        &[
            ("Content-Type", "application/json"),
            ("Retry-After", "999999999999"),
        ],
        br#"{"error":{"code":"rpm","message":"wait"}}"#,
    );

    // 6. Large Retry-After representable on all OSes (> u32::MAX) must not truncate.
    let large_retry = http_response(
        "429 Too Many Requests",
        &[
            ("Content-Type", "application/json"),
            ("Retry-After", "4294967296"),
        ],
        br#"{"error":{"code":"rpm","message":"wait"}}"#,
    );

    let server = RawMockServer::start(vec![
        http_response("200 OK", &[("Content-Type", "text/event-stream")], &bad_utf8),
        http_response("200 OK", &[("Content-Type", "text/event-stream")], bad_json),
        http_response("200 OK", &[("Content-Type", "text/event-stream")], &partial_tool),
        http_response("500 Internal Server Error", &[("Content-Type", "application/json")], &huge_body),
        huge_retry,
        large_retry,
    ]);

    let client = GatewayClient::new(server.base_url.clone(), custom_key).expect("client");
    let req = ChatRequest::new("deepseek", vec![ChatMessage::user("Привет")]);

    // Case 1: mid-UTF-8
    let mut s1 = authorized_stream_chat(&client, &req).await.expect("open stream 1");
    let mut saw_err_1 = false;
    while let Some(ev) = next_chat_event(&mut s1).await {
        if let Err(err) = ev {
            assert!(matches!(err, GatewayError::Network(_)));
            saw_err_1 = true;
            break;
        }
    }
    assert!(saw_err_1, "truncated UTF-8 must produce a network error");

    // Case 2: mid-JSON
    let mut s2 = authorized_stream_chat(&client, &req).await.expect("open stream 2");
    let mut saw_err_2 = false;
    while let Some(ev) = next_chat_event(&mut s2).await {
        if let Err(err) = ev {
            assert!(matches!(err, GatewayError::Network(_)));
            saw_err_2 = true;
            break;
        }
    }
    assert!(saw_err_2, "truncated JSON must produce a network error");

    // Case 3: partial tool call EOF without [DONE]
    let mut s3 = authorized_stream_chat(&client, &req).await.expect("open stream 3");
    let mut saw_err_3 = false;
    while let Some(ev) = next_chat_event(&mut s3).await {
        if let Err(err) = ev {
            assert!(matches!(err, GatewayError::Network(_)));
            saw_err_3 = true;
            break;
        }
    }
    assert!(saw_err_3, "incomplete tool call at EOF must produce an error");

    // Case 4: oversized error body + exact custom key redaction
    let err4 = authorized_stream_chat(&client, &req).await.err().expect("500 must error");
    match err4 {
        GatewayError::Upstream(500, msg) => {
            assert!(!msg.contains(custom_key), "custom API key leaked: {msg}");
            assert!(msg.contains("[REDACTED]"));
            assert!(msg.chars().count() <= 400);
        }
        other => panic!("expected Upstream(500, _), got {other:?}"),
    }

    // Case 5: huge Retry-After fails closed to Manual (None) on Windows FILETIME overflow,
    // and is preserved verbatim on Unix without panic/overflow.
    let err5 = authorized_stream_chat(&client, &req).await.err().expect("429 must error");
    match err5 {
        GatewayError::RateLimited {
            retry_after_secs, ..
        } => {
            #[cfg(windows)]
            assert_eq!(retry_after_secs, None);
            #[cfg(unix)]
            assert_eq!(retry_after_secs, Some(999_999_999_999));
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }

    // Case 6: large OS-representable Retry-After (> u32::MAX) is preserved verbatim on all OSes.
    let err6 = authorized_stream_chat(&client, &req).await.err().expect("429 must error");
    match err6 {
        GatewayError::RateLimited {
            retry_after_secs, ..
        } => {
            assert_eq!(retry_after_secs, Some(4_294_967_296));
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }

    let _ = server.finish();
}

#[tokio::test]
async fn agent_mid_turn_429_and_401_preserve_step1_checkpoint_for_undo() {
    for second_case in ["429", "401"] {
        let temp = TempDir::new(&format!("mid-turn-{second_case}"));
        let jail = WorkspaceJail::new(&temp.path).expect("jail");
        let storage = Storage::in_memory().expect("storage");
        let session_id = storage
            .create_session("Mid-turn error", &temp.path.display().to_string(), "Code", "deepseek")
            .expect("session");
        let mut grants = SessionGrants::new();
        grants.set(hubneuro_core::ToolKind::Write, "*");

        let step1_sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",",
            "\"function\":{\"name\":\"write_file\",\"arguments\":\"{\\\"path\\\":\\\"заметка.txt\\\",\\\"content\\\":\\\"первый шаг\\\"}\"}}]},",
            "\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n",
        );

        let step2 = if second_case == "429" {
            http_response(
                "429 Too Many Requests",
                &[
                    ("Content-Type", "application/json"),
                    ("Retry-After", "45"),
                    ("x-hubneuro-5h-limit-microusd", "200000000"),
                    ("x-hubneuro-5h-remaining-microusd", "10000000"),
                ],
                br#"{"error":{"code":"rpm","message":"too fast"}}"#,
            )
        } else {
            http_response(
                "401 Unauthorized",
                &[("Content-Type", "application/json")],
                br#"{"error":{"message":"revoked"}}"#,
            )
        };

        let server = RawMockServer::start(vec![
            http_response(
                "200 OK",
                &[("Content-Type", "text/event-stream")],
                step1_sse.as_bytes(),
            ),
            step2,
        ]);

        let client = GatewayClient::new(server.base_url.clone(), sample_key()).expect("client");
        let (tx, mut rx) = mpsc::channel(32);
        let ctx = AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            grants: &mut grants,
            session_id,
            model: "deepseek",
            profile: Profile::Code,
            cancellation: None,
        };
        let options = TurnOptions {
            user_mode: UserMode::Code,
            ..TurnOptions::default()
        };
        let res = run_agent_turn_with_options(ctx, "создай заметка.txt", options, tx).await;
        let _ = server.finish();

        assert!(res.is_err());
        let mut saw_checkpoint = None;
        let mut saw_error_event = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                AgentEvent::ToolCompleted {
                    checkpoint_id: Some(cid),
                    ..
                } => saw_checkpoint = Some(cid),
                AgentEvent::Error(err) => {
                    saw_error_event = true;
                    if second_case == "429" {
                        assert!(matches!(
                            err,
                            GatewayError::RateLimited {
                                retry_after_secs: Some(45),
                                code: Some(ref c),
                                quota_headers: Some(_),
                                ..
                            } if c == "rpm"
                        ));
                    } else {
                        assert!(matches!(err, GatewayError::Unauthorized));
                    }
                }
                _ => {}
            }
        }
        assert!(saw_error_event, "must emit AgentEvent::Error for {second_case}");
        let cid = saw_checkpoint.expect("step 1 checkpoint must be recorded");
        assert!(temp.path.join("заметка.txt").exists());
        let report = CheckpointManager::undo_checkpoint_checked(&storage, &jail, cid, false)
            .expect("undo step 1 checkpoint after mid-turn error");
        assert_eq!(report.deleted, vec!["заметка.txt"]);
        assert!(!temp.path.join("заметка.txt").exists());
    }
}

#[test]
fn windows_cyrillic_spaces_reserved_names_and_ads_are_enforced() {
    let temp = TempDir::new("папка с пробелами 2026");
    let nested = temp.path.join("Мои проекты").join("Заметки 2026");
    fs::create_dir_all(&nested).expect("create cyrillic dir");
    let target = nested.join("отчёт.txt");
    fs::write(&target, b"line1\r\nline2\r\n").expect("write crlf file");
    assert_eq!(detect_line_endings("line1\r\nline2\r\n"), LineEnding::Crlf);
    assert_eq!(restore_line_endings("a\nb\n", LineEnding::Crlf), "a\r\nb\r\n");

    let jail = WorkspaceJail::new(&temp.path).expect("jail with cyrillic spaces");
    let resolved = jail
        .resolve("Мои проекты/Заметки 2026/отчёт.txt")
        .expect("resolve cyrillic path with spaces");
    assert_eq!(resolved, jail.root().join("Мои проекты/Заметки 2026/отчёт.txt"));

    let reserved = [
        "CON",
        "con.txt",
        "NUL",
        "nul. ",
        "PRN.log",
        "AUX",
        "COM1",
        "COM9.rs",
        "LPT1",
        "LPT9.md",
        "CON:stream",
        "NUL:ads.txt",
        "lpt1:bar",
        "папка/COM4.rs",
        "подкаталог/nul.txt",
    ];
    for name in reserved {
        assert!(
            matches!(jail.resolve(name), Err(hubneuro_core::security::JailError::ReservedName(_))),
            "expected ReservedName for {name}"
        );
    }

    for allowed in ["config.rs", "console.ts", "COM10.txt", "LPT0.txt", "null.rs", "auxillary.md"] {
        assert!(!is_windows_reserved_name(allowed), "false positive on {allowed}");
    }
}

#[cfg(unix)]
#[test]
fn workspace_jail_blocks_chained_dangling_and_sibling_escapes() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("jail-symlink");
    let outside = TempDir::new("jail-outside");
    let sibling_path = PathBuf::from(format!("{}-sibling", temp.path.display()));
    let _ = fs::remove_dir_all(&sibling_path);
    fs::create_dir_all(&sibling_path).expect("create sibling");
    fs::write(sibling_path.join("secret.txt"), b"x").expect("write sibling secret");
    fs::write(outside.path.join("secret.txt"), b"y").expect("write outside secret");

    // Chained symlink inside workspace -> symlink -> outside file.
    symlink(outside.path.join("secret.txt"), temp.path.join("hop1")).expect("symlink hop1");
    symlink(temp.path.join("hop1"), temp.path.join("hop2")).expect("symlink hop2");
    // Dangling symlink pointing outside root.
    symlink(outside.path.join("does-not-exist"), temp.path.join("dangling"))
        .expect("dangling symlink");

    let jail = WorkspaceJail::new(&temp.path).expect("jail");
    for bad in [
        "",
        "../secret.txt",
        "a/b/../../../etc/passwd",
        "hop1",
        "hop2",
        "dangling",
    ] {
        assert!(jail.resolve(bad).is_err(), "expected denial for {bad}");
    }
    assert!(jail.resolve(sibling_path.join("secret.txt")).is_err());

    let _ = fs::remove_dir_all(&sibling_path);
}

#[tokio::test]
async fn web_fetch_blocks_ssrf_ipv6_mapped_cidrs_and_redirects() {
    let private_16 = Ipv4Addr::new(192, 168, 10, 5);
    let private_ips = [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(127, 255, 255, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(private_16),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        IpAddr::V6(private_16.to_ipv6_mapped()),
        IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()),
        IpAddr::V6("fc00::1".parse().expect("ula")),
        IpAddr::V6("fd12:3456::1".parse().expect("ula2")),
        IpAddr::V6("fe80::1".parse().expect("link-local")),
        IpAddr::V6("ff02::1".parse().expect("multicast")),
        IpAddr::V6("64:ff9b::1".parse().expect("nat64")),
        IpAddr::V6("2001::1".parse().expect("teredo")),
        IpAddr::V6("2001:2::1".parse().expect("benchmark")),
        IpAddr::V6("2001:3::1".parse().expect("amt")),
        IpAddr::V6("2001:4:112::1".parse().expect("as112")),
        IpAddr::V6("2001:10::1".parse().expect("orchid")),
        IpAddr::V6("2001:20::1".parse().expect("orchid2")),
        IpAddr::V6("2001:db8::1".parse().expect("doc")),
        IpAddr::V6("2002:7f00:1::".parse().expect("6to4")),
    ];
    for ip in private_ips {
        assert!(!is_public_ip(ip), "must block non-public IP {ip}");
    }
    assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    assert!(is_public_ip(IpAddr::V6("2606:2800:220:1:248:1893:25c8:1946".parse().expect("pub v6"))));

    // Production config blocks schemes, credentials, ports, loopback, and IPv6-mapped loopback.
    let prod = WebFetchConfig::default();
    assert!(matches!(
        fetch_web_document("http://example.com/", &prod, None).await,
        Err(WebFetchError::BlockedScheme(_))
    ));
    assert!(matches!(
        fetch_web_document("file:///etc/passwd", &prod, None).await,
        Err(WebFetchError::BlockedScheme(_))
    ));
    assert!(matches!(
        fetch_web_document("https://user:pass@example.com/", &prod, None).await,
        Err(WebFetchError::CredentialsNotAllowed)
    ));
    assert!(matches!(
        fetch_web_document("https://example.com:8443/", &prod, None).await,
        Err(WebFetchError::BlockedPort(8443))
    ));
    for url in [
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://169.254.169.254/latest/meta-data/",
    ] {
        assert!(
            matches!(
                fetch_web_document(url, &prod, None).await,
                Err(WebFetchError::BlockedPrivateIp(_))
            ),
            "expected BlockedPrivateIp for {url}"
        );
    }

    // PinnedResolver rejects host mismatch and matches trailing-dot case-insensitively.
    let pinned: SocketAddr = "93.184.216.34:443".parse().expect("addr");
    let resolver = PinnedResolver::new("good.example", pinned);
    let ok_name: reqwest::dns::Name = "GOOD.EXAMPLE.".parse().expect("name");
    let bad_name: reqwest::dns::Name = "evil.example".parse().expect("bad name");
    assert!(resolver.resolve(ok_name).await.is_ok());
    assert!(resolver.resolve(bad_name).await.is_err());

    // Redirect loops and missing Location are rejected safely.
    let server = RawMockServer::start(vec![
        http_response("302 Found", &[("Location", "/hop2")], b""),
        http_response("302 Found", &[("Location", "/hop3")], b""),
        http_response("302 Found", &[], b""),
    ]);
    let test_cfg = WebFetchConfig {
        max_redirects: 1,
        https_only: false,
        allow_insecure_for_test: true,
        ..WebFetchConfig::default()
    };
    let err_loop = fetch_web_document(&format!("{}/start", server.base_url), &test_cfg, None).await;
    assert!(matches!(err_loop, Err(WebFetchError::TooManyRedirects(1))));
    let err_missing = fetch_web_document(&format!("{}/noloc", server.base_url), &test_cfg, None).await;
    assert!(matches!(err_missing, Err(WebFetchError::MissingRedirectLocation)));
    let _ = server.finish();
}

#[tokio::test]
async fn media_generate_image_redacts_secrets_and_clamps_retry_after() {
    let temp = TempDir::new("media-errors");
    let storage = Storage::in_memory().expect("storage");
    let key = sample_key();
    let bearer = format!("tok_{}", "1234567890abcdef".repeat(2));
    let err_502 = format!(
        r#"{{"error":{{"code":"upstream_fail","message":"boom with {key} and Bearer {bearer}"}}}}"#
    );
    let server = RawMockServer::start(vec![
        http_response(
            "502 Bad Gateway",
            &[("Content-Type", "application/json")],
            err_502.as_bytes(),
        ),
        http_response(
            "429 Too Many Requests",
            &[
                ("Content-Type", "application/json"),
                ("Retry-After", "999999999999"),
            ],
            br#"{"error":{"code":"rate_limit","message":"wait"}}"#,
        ),
    ]);
    let cfg = MediaClientConfig {
        api_base_url: server.base_url.clone(),
        api_key: SecretString::new(key.clone()),
    };
    let e1 = generate_image(
        &cfg,
        &storage,
        &temp.path,
        "scope-test",
        "просто кот",
        ImageSize::S512,
        1_700_000_000,
    )
    .await
    .expect_err("502 must error");
    match e1 {
        MediaError::TransientUpstream { message, .. } => {
            assert!(!message.contains(&key));
            assert!(!message.contains(&bearer));
            assert!(message.contains("[REDACTED]"));
        }
        other => panic!("expected TransientUpstream, got {other:?}"),
    }

    let e2 = generate_image(
        &cfg,
        &storage,
        &temp.path,
        "scope-test",
        "просто пёс",
        ImageSize::S512,
        1_700_000_100,
    )
    .await
    .expect_err("429 must error");
    match e2 {
        MediaError::RateLimited {
            retry_after_secs, ..
        } => {
            assert_eq!(retry_after_secs, 30 * 86_400);
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }
    let _ = server.finish();
}
