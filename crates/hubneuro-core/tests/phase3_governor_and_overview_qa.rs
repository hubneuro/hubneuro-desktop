#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hubneuro_core::{
    AgentContext, AgentEvent, ApprovalDecision, ChatEvent, ChatMessage, ChatRequest,
    FOLDER_OVERVIEW_MAX_TOKENS, GatewayClient, GatewayError, LiveQuotaSnapshot,
    MAX_GATEWAY_OUTPUT_TOKENS, MICRO_USD_PER_USD, Profile, QuotaZone, RateLimitKind,
    ServerQuotaSnapshot, SessionGrants, Storage, TaskRoute, TokenBudget, ToolKind, ToolPack,
    TurnOptions, UserMode, WorkspaceJail, detect_route, evaluate_quota_governor,
    evaluate_tool_policy, next_chat_event, run_agent_turn_with_options, tool_definitions_for,
};
use serde_json::Value;
use tokio::sync::mpsc;

async fn authorized_stream_chat(
    client: &GatewayClient,
    request: &ChatRequest,
) -> Result<
    std::pin::Pin<
        Box<
            dyn futures_util::Stream<Item = Result<ChatEvent, GatewayError>> + Send,
        >,
    >,
    GatewayError,
> {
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
    let first = loop {
        match next_chat_attempt_event(&mut attempt).await {
            Some(ChatAttemptEvent::Head(_)) => continue,
            Some(ChatAttemptEvent::Event(ev)) => {
                if matches!(
                    ev,
                    ChatEvent::RawUsage(_) | ChatEvent::Terminal(_) | ChatEvent::Progress
                ) {
                    continue;
                }
                break Some(ev);
            }
            Some(ChatAttemptEvent::Failure(failure)) => return Err(failure.error),
            None => break None,
        }
    };
    let mut initial = std::collections::VecDeque::new();
    if let Some(ev) = first {
        initial.push_back(Ok(ev));
    }
    Ok(Box::pin(futures_util::stream::unfold(
        (attempt, initial, flight, accounting),
        |(mut attempt, mut pending, flight, accounting)| async move {
            let _ = (&flight, &accounting);
            if let Some(item) = pending.pop_front() {
                return Some((item, (attempt, pending, flight, accounting)));
            }
            loop {
                match next_chat_attempt_event(&mut attempt).await {
                    Some(ChatAttemptEvent::Head(_)) => {}
                    Some(ChatAttemptEvent::Event(ev)) => {
                        if matches!(
                            ev,
                            ChatEvent::RawUsage(_) | ChatEvent::Terminal(_) | ChatEvent::Progress
                        ) {
                            continue;
                        }
                        return Some((Ok(ev), (attempt, pending, flight, accounting)));
                    }
                    Some(ChatAttemptEvent::Failure(failure)) => {
                        return Some((Err(failure.error), (attempt, pending, flight, accounting)));
                    }
                    None => return None,
                }
            }
        },
    )))
}

struct TempWorkspace {
    root: PathBuf,
    jail: WorkspaceJail,
    storage: Storage,
    session_id: i64,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "hubneuro-phase3-qa-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp workspace");
        let jail = WorkspaceJail::new(&root).expect("create workspace jail");
        let storage = Storage::in_memory().expect("open in-memory storage");
        let session_id = storage
            .create_session("phase3-qa", &root.to_string_lossy(), "eco", "deepseek")
            .expect("create session");
        Self {
            root,
            jail,
            storage,
            session_id,
        }
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(full, content).expect("write fixture");
    }
}

impl Drop for TempWorkspace {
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
    fn new(status: &'static str, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    fn sse(body: impl Into<String>) -> Self {
        Self::new("200 OK", body).header("Content-Type", "text/event-stream")
    }

    fn header(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers.push((name, value));
        self
    }
}

struct MockGateway {
    base_url: String,
    handle: Option<JoinHandle<Vec<String>>>,
}

impl MockGateway {
    fn start(responses: Vec<MockResponse>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        listener
            .set_nonblocking(false)
            .expect("configure blocking listener");
        let addr = listener.local_addr().expect("mock local addr");
        let base_url = format!("http://{addr}/v1");

        let handle = thread::spawn(move || {
            let mut captured = Vec::with_capacity(responses.len());
            for response in responses {
                let (mut stream, _) = listener.accept().expect("accept request");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("set read timeout");
                let raw = read_http_request(&mut stream);
                let body = raw
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.to_owned())
                    .unwrap_or_default();
                captured.push(body);

                let mut head = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    response.status,
                    response.body.len()
                );
                for (name, value) in response.headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                head.push_str("\r\n");
                stream
                    .write_all(head.as_bytes())
                    .expect("write response headers");
                stream
                    .write_all(response.body.as_bytes())
                    .expect("write response body");
                let _ = stream.flush();
            }
            captured
        });

        Self {
            base_url,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> Vec<String> {
        self.handle
            .take()
            .expect("mock handle")
            .join()
            .expect("join mock server")
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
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

fn test_key() -> String {
    "test-api-key-placeholder".to_owned()
}

fn snapshot_with_windows(
    rem_5h: u64,
    lim_5h: u64,
    rem_week: u64,
    lim_week: u64,
) -> LiveQuotaSnapshot {
    LiveQuotaSnapshot {
        server_quota: Some(ServerQuotaSnapshot {
            scope: Some("key".to_owned()),
            tier_name: Some("QA".to_owned()),
            tier_level: Some(1),
            rpm_limit: 20,
            five_hour_used_micro_usd: lim_5h.saturating_sub(rem_5h),
            five_hour_limit_micro_usd: lim_5h,
            five_hour_remaining_micro_usd: Some(rem_5h),
            five_hour_retry_after_secs: 0,
            week_used_micro_usd: lim_week.saturating_sub(rem_week),
            week_limit_micro_usd: lim_week,
            week_remaining_micro_usd: Some(rem_week),
            weekly_reset_at: None,
            daily_reset_at: None,
            allowed_models: vec!["deepseek".to_owned()],
            models: Vec::new(),
            today_requests: 0,
            today_tokens: 0,
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn sse_emits_quota_headers_before_deltas_and_updates_snapshot_without_extra_requests() {
    let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Привет\"}}]}\n\n\
               data: {\"choices\":[{\"delta\":{\"content\":\" мир\"},\"finish_reason\":\"stop\"}]}\n\n\
               data: [DONE]\n\n";
    let gateway = MockGateway::start(vec![
        MockResponse::sse(sse)
            .header("x-ratelimit-limit-requests", "20")
            .header("x-ratelimit-remaining-requests", "17")
            .header("x-hubneuro-5h-limit-microusd", "200000000")
            .header("x-hubneuro-5h-remaining-microusd", "150000000")
            .header("x-hubneuro-weekly-limit-microusd", "1000000000")
            .header("x-hubneuro-weekly-remaining-microusd", "840000000"),
    ]);
    let client = GatewayClient::new(gateway.base_url.clone(), test_key()).unwrap();
    let request = ChatRequest::new("deepseek", vec![ChatMessage::user("hi")]);
    let mut stream = authorized_stream_chat(&client, &request).await.unwrap();

    let mut events = Vec::new();
    while let Some(item) = next_chat_event(&mut stream).await {
        events.push(item.expect("valid stream event"));
    }

    let headers = match events.first() {
        Some(ChatEvent::QuotaHeaders(h)) => *h,
        other => panic!("expected QuotaHeaders before deltas, got {other:?}"),
    };
    assert!(matches!(events.get(1), Some(ChatEvent::Delta(s)) if s == "Привет"));
    assert!(matches!(events.get(2), Some(ChatEvent::Delta(s)) if s == " мир"));
    assert!(matches!(events.last(), Some(ChatEvent::Done)));

    let mut snapshot = LiveQuotaSnapshot::default();
    snapshot.apply_headers(headers);
    let server = snapshot.server_quota.expect("server quota created");
    assert_eq!(server.rpm_limit, 20);
    assert_eq!(server.five_hour_limit_micro_usd, 200 * MICRO_USD_PER_USD);
    assert_eq!(server.five_hour_remaining_micro_usd, Some(150 * MICRO_USD_PER_USD));
    assert_eq!(server.five_hour_used_micro_usd, 50 * MICRO_USD_PER_USD);
    assert_eq!(server.week_limit_micro_usd, 1_000 * MICRO_USD_PER_USD);
    assert_eq!(server.week_remaining_micro_usd, Some(840 * MICRO_USD_PER_USD));
    assert_eq!(server.week_used_micro_usd, 160 * MICRO_USD_PER_USD);

    let captured = gateway.finish();
    assert_eq!(captured.len(), 1, "must not issue any extra HTTP request");
}

#[tokio::test]
async fn rate_limited_429_preserves_all_error_codes_retry_after_and_headers() {
    let cases = [
        ("rpm", RateLimitKind::Rpm, "15", true),
        ("five_hour_budget", RateLimitKind::FiveHourBudget, "600", false),
        ("weekly_budget", RateLimitKind::WeeklyBudget, "3600", false),
        ("global_daily_requests", RateLimitKind::GlobalDaily, "120", false),
        ("global_daily_tokens", RateLimitKind::GlobalDaily, "180", false),
        ("daily_requests", RateLimitKind::DailyKey, "300", false),
        ("daily_tokens", RateLimitKind::DailyKey, "300", false),
        ("upstream_rate_limited", RateLimitKind::UpstreamTemporary, "12", true),
    ];

    for (raw_code, expected_kind, retry_after, expected_temporary) in cases {
        let body = format!(r#"{{"error":{{"code":"{raw_code}","message":"limit hit"}}}}"#);
        let gateway = MockGateway::start(vec![
            MockResponse::new("429 Too Many Requests", body)
                .header("Retry-After", retry_after)
                .header("x-ratelimit-limit-requests", "20")
                .header("x-ratelimit-remaining-requests", "0")
                .header("x-hubneuro-5h-limit-microusd", "200000000")
                .header("x-hubneuro-5h-remaining-microusd", "42000000"),
        ]);
        let client = GatewayClient::new(gateway.base_url.clone(), test_key()).unwrap();
        let request = ChatRequest::new("deepseek", vec![ChatMessage::user("hi")]);
        let err = match authorized_stream_chat(&client, &request).await {
            Ok(_) => panic!("expected 429 error for code `{raw_code}`"),
            Err(err) => err,
        };
        match err {
            GatewayError::RateLimited {
                retry_after_secs,
                code,
                message,
                quota_headers,
            } => {
                assert_eq!(retry_after_secs, Some(retry_after.parse::<u64>().unwrap()));
                assert_eq!(code.as_deref(), Some(raw_code));
                assert_eq!(message, "limit hit");
                let kind = RateLimitKind::from_error_code(code.as_deref());
                assert_eq!(kind, expected_kind);
                assert_eq!(kind.is_temporary(), expected_temporary);
                let headers = quota_headers.expect("quota headers must be preserved on 429");
                assert_eq!(headers.remaining_requests, Some(0));
                assert_eq!(headers.five_hour_remaining_micro_usd, Some(42_000_000));
            }
            other => panic!("unexpected error for `{raw_code}`: {other:?}"),
        }
        assert_eq!(gateway.finish().len(), 1);
    }
}

#[test]
fn quota_governor_covers_all_tiers_zones_windows_and_custom_endpoint() {
    let tiers = [
        ("L1", 200 * MICRO_USD_PER_USD, 1_000 * MICRO_USD_PER_USD),
        ("L2", 800 * MICRO_USD_PER_USD, 3_000 * MICRO_USD_PER_USD),
        ("L3", 2_400 * MICRO_USD_PER_USD, 10_000 * MICRO_USD_PER_USD),
    ];

    for (tier_name, lim_5h, lim_wk) in tiers {
        let ratios = [
            (lim_5h, QuotaZone::Green),
            (lim_5h * 3 / 10 + 1, QuotaZone::Green),
            (lim_5h * 3 / 10, QuotaZone::Yellow),
            (lim_5h / 10 + 1, QuotaZone::Yellow),
            (lim_5h / 10, QuotaZone::Red),
            (1, QuotaZone::Red),
            (0, QuotaZone::HardStop),
        ];

        // 5-hour window is the narrowest (weekly is 100%).
        for (rem_5h, expected_zone) in ratios {
            let q = snapshot_with_windows(rem_5h, lim_5h, lim_wk, lim_wk);
            let plan = evaluate_quota_governor(
                true,
                &q,
                "glm-5.3",
                TokenBudget::Balanced,
                Profile::Code,
                TaskRoute::CodeEdit,
                UserMode::Auto,
            );
            assert_eq!(
                plan.zone, expected_zone,
                "{tier_name} 5h rem={rem_5h}/{lim_5h}"
            );
            assert!(
                plan.max_response_tokens
                    .is_none_or(|t| t <= MAX_GATEWAY_OUTPUT_TOKENS)
            );
            assert_eq!(plan.blocked, expected_zone == QuotaZone::HardStop);
            if matches!(expected_zone, QuotaZone::Yellow | QuotaZone::Red) {
                assert_eq!(plan.effective_model, "deepseek");
            }
        }

        // Weekly window is the narrowest (5h is 100%).
        let wk_ratios = [
            (lim_wk, QuotaZone::Green),
            (lim_wk * 3 / 10 + 1, QuotaZone::Green),
            (lim_wk * 3 / 10, QuotaZone::Yellow),
            (lim_wk / 10 + 1, QuotaZone::Yellow),
            (lim_wk / 10, QuotaZone::Red),
            (1, QuotaZone::Red),
            (0, QuotaZone::HardStop),
        ];
        for (rem_wk, expected_zone) in wk_ratios {
            let q = snapshot_with_windows(lim_5h, lim_5h, rem_wk, lim_wk);
            let plan = evaluate_quota_governor(
                true,
                &q,
                "glm",
                TokenBudget::Balanced,
                Profile::Code,
                TaskRoute::CodeEdit,
                UserMode::Auto,
            );
            assert_eq!(
                plan.zone, expected_zone,
                "{tier_name} wk rem={rem_wk}/{lim_wk}"
            );
            assert_eq!(plan.blocked, expected_zone == QuotaZone::HardStop);
            if expected_zone == QuotaZone::Red {
                assert!(plan.tight_tool_limits);
                assert!(plan.max_steps <= 2);
            }
        }

        // HardStop still permits local zero-token FileList.
        let exhausted = snapshot_with_windows(lim_5h, lim_5h, 0, lim_wk);
        let local = evaluate_quota_governor(
            true,
            &exhausted,
            "deepseek",
            TokenBudget::Auto,
            Profile::Eco,
            TaskRoute::FileList,
            UserMode::Auto,
        );
        assert!(!local.blocked);
        assert_eq!(local.max_steps, 0);
    }

    // Non-HubNeuro endpoint stays Unknown and preserves custom model name.
    let q = snapshot_with_windows(0, 200 * MICRO_USD_PER_USD, 0, 1_000 * MICRO_USD_PER_USD);
    let custom = evaluate_quota_governor(
        false,
        &q,
        "custom-alias",
        TokenBudget::Deep,
        Profile::Code,
        TaskRoute::CodeEdit,
        UserMode::Auto,
    );
    assert_eq!(custom.zone, QuotaZone::Unknown);
    assert_eq!(custom.effective_model, "custom-alias");
    assert!(!custom.blocked);
    assert!(!custom.tight_tool_limits);
}

#[tokio::test]
async fn folder_overview_sends_one_request_without_tools_and_sanitizes_project_map() {
    let ws = TempWorkspace::new("overview");
    ws.write(".gitignore", "ignored_folder/\n");
    ws.write("Cargo.toml", "[package]\nname = \"demo\"\n");
    ws.write("src/lib.rs", "pub fn ok() {}\n");
    ws.write(".git/HEAD", "ref: refs/heads/main\n");
    ws.write("node_modules/pkg/index.js", "module.exports = {};\n");
    ws.write("target/debug/bin", "binary");
    ws.write("ignored_folder/temp.txt", "skip me");

    let prompt = "Кратко объясни структуру файлов в этой папке";
    assert_eq!(detect_route(UserMode::Auto, prompt, true), TaskRoute::FolderOverview);

    let gateway = MockGateway::start(vec![MockResponse::sse(
        "data: {\"choices\":[{\"delta\":{\"content\":\"В проекте есть Cargo.toml и папка src.\"},\"finish_reason\":\"stop\"}]}\n\n\
         data: [DONE]\n\n",
    )]);
    let client = GatewayClient::new(gateway.base_url.clone(), test_key()).unwrap();
    let mut grants = SessionGrants::new();
    let (tx, mut rx) = mpsc::channel(16);
    let ctx = AgentContext {
        client: &client,
        storage: &ws.storage,
        jail: Some(&ws.jail),
        session_id: ws.session_id,
        profile: Profile::Eco,
        model: "deepseek",
        grants: &mut grants,
        cancellation: None,
    };
    let options = TurnOptions {
        budget: TokenBudget::Deep,
        user_mode: UserMode::Auto,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: true,
        auto_memory_enabled: true,
        ..TurnOptions::default()
    };

    run_agent_turn_with_options(ctx, prompt, options, tx)
        .await
        .expect("folder overview turn");

    let mut saw_done_one = false;
    while let Ok(event) = rx.try_recv() {
        if matches!(event, AgentEvent::Done { steps: 1, .. }) {
            saw_done_one = true;
        }
    }
    assert!(saw_done_one);

    let requests = gateway.finish();
    assert_eq!(requests.len(), 1);
    let json: Value = serde_json::from_str(&requests[0]).expect("valid request JSON");
    let tools_absent_or_empty = match json.get("tools") {
        None => true,
        Some(Value::Array(items)) => items.is_empty(),
        Some(_) => false,
    };
    assert!(tools_absent_or_empty, "tools must be omitted or empty");
    let max_tokens = json["max_tokens"].as_u64().expect("max_tokens present");
    assert!(max_tokens <= u64::from(FOLDER_OVERVIEW_MAX_TOKENS));

    let serialized_messages = json["messages"].to_string();
    assert!(serialized_messages.contains("Cargo.toml"));
    assert!(serialized_messages.contains("src/"));
    assert!(!serialized_messages.contains(".git"));
    assert!(!serialized_messages.contains("node_modules"));
    assert!(!serialized_messages.contains("target/"));
    assert!(!serialized_messages.contains("ignored_folder"));
    assert!(!serialized_messages.contains(&ws.root.display().to_string()));
}

#[tokio::test]
async fn file_list_returns_local_listing_at_zero_http_requests() {
    let ws = TempWorkspace::new("filelist");
    ws.write("Cargo.toml", "[package]\nname = \"demo\"\n");
    ws.write("src/main.rs", "fn main() {}\n");

    let prompt = "Покажи список файлов";
    assert_eq!(detect_route(UserMode::Auto, prompt, true), TaskRoute::FileList);

    let gateway = MockGateway::start(Vec::new());
    let client = GatewayClient::new(gateway.base_url.clone(), test_key()).unwrap();
    let mut grants = SessionGrants::new();
    let (tx, mut rx) = mpsc::channel(16);
    let ctx = AgentContext {
        client: &client,
        storage: &ws.storage,
        jail: Some(&ws.jail),
        session_id: ws.session_id,
        profile: Profile::Eco,
        model: "deepseek",
        grants: &mut grants,
        cancellation: None,
    };
    let options = TurnOptions {
        budget: TokenBudget::Auto,
        user_mode: UserMode::Auto,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: true,
        auto_memory_enabled: true,
        ..TurnOptions::default()
    };

    run_agent_turn_with_options(ctx, prompt, options, tx)
        .await
        .expect("file list turn");

    let mut delta_text = String::new();
    let mut done_steps = None;
    while let Ok(event) = rx.try_recv() {
        match event {
            AgentEvent::TextDelta(chunk) => delta_text.push_str(&chunk),
            AgentEvent::Done { steps, .. } => done_steps = Some(steps),
            _ => {}
        }
    }

    assert_eq!(done_steps, Some(0));
    assert!(delta_text.contains("Cargo.toml"));
    assert!(delta_text.contains("src/"));
    assert!(gateway.finish().is_empty());
}

#[tokio::test]
async fn folderless_chat_omits_tools_and_ignores_unexpected_tool_calls() {
    let ws = TempWorkspace::new("folderless");
    ws.write("secret.txt", "do not read");

    let sse = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"Без папки всё работает.\",\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"secret.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let gateway = MockGateway::start(vec![MockResponse::sse(sse)]);
    let client = GatewayClient::new(gateway.base_url.clone(), test_key()).unwrap();
    let mut grants = SessionGrants::new();
    let (tx, mut rx) = mpsc::channel(16);
    let ctx = AgentContext {
        client: &client,
        storage: &ws.storage,
        jail: None,
        session_id: ws.session_id,
        profile: Profile::Eco,
        model: "deepseek",
        grants: &mut grants,
        cancellation: None,
    };
    let options = TurnOptions {
        budget: TokenBudget::Auto,
        user_mode: UserMode::Auto,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: true,
        auto_memory_enabled: true,
        ..TurnOptions::default()
    };

    run_agent_turn_with_options(ctx, "Объясни разницу между стеком и очередью", options, tx)
        .await
        .expect("folderless turn");

    let mut saw_tool_event = false;
    let mut saw_done_one = false;
    let mut text = String::new();
    while let Ok(event) = rx.try_recv() {
        match event {
            AgentEvent::TextDelta(chunk) => text.push_str(&chunk),
            AgentEvent::ToolCallStarted { .. } | AgentEvent::ToolCompleted { .. } => {
                saw_tool_event = true;
            }
            AgentEvent::Done { steps: 1, .. } => saw_done_one = true,
            _ => {}
        }
    }
    assert_eq!(text, "Без папки всё работает.");
    assert!(!saw_tool_event, "folderless turn must not execute tools");
    assert!(saw_done_one);
    assert!(ws.storage.list_tool_calls(ws.session_id).unwrap().is_empty());

    let requests = gateway.finish();
    assert_eq!(requests.len(), 1);
    let json: Value = serde_json::from_str(&requests[0]).expect("valid request JSON");
    assert!(json.get("tools").is_none());
}

#[test]
fn shell_listing_and_reading_commands_are_denied_even_with_wildcard_grants() {
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Shell, "*");

    let blocked = [
        "ls -la",
        "dir",
        "tree",
        "cat README.md",
        "head -n 10 a.rs",
        "tail a.rs",
        "type foo.txt",
        "Get-ChildItem",
        "Get-Content",
    ];
    for command in blocked {
        assert!(
            matches!(
                evaluate_tool_policy(ToolKind::Shell, command, &grants),
                ApprovalDecision::Deny(_)
            ),
            "expected Deny for `{command}`"
        );
    }

    // Build/test pipeline remains permitted under wildcard grant.
    assert_eq!(
        evaluate_tool_policy(ToolKind::Shell, "cargo test 2>&1 | tail -n 20", &grants),
        ApprovalDecision::Allow
    );
}

#[test]
fn tool_packs_are_deterministic_alphabetical_and_include_new_read_tools() {
    let packs = [
        (ToolPack::None, vec![]),
        (ToolPack::SystemRead, vec!["system_snapshot"]),
        (ToolPack::Web, vec!["web_fetch"]),
        (
            ToolPack::ReadOnly,
            vec![
                "analyze_csv",
                "glob",
                "list_dir",
                "project_map",
                "read_file",
                "search_text",
            ],
        ),
        (
            ToolPack::Code,
            vec![
                "analyze_csv",
                "apply_patch",
                "glob",
                "list_dir",
                "project_map",
                "read_file",
                "run_command",
                "search_text",
                "system_snapshot",
                "web_fetch",
                "write_file",
            ],
        ),
    ];

    for (pack, expected) in packs {
        let first = tool_definitions_for(pack);
        let second = tool_definitions_for(pack);
        assert_eq!(first, second, "pack {pack:?} must be deterministic");

        let names: Vec<&str> = first
            .iter()
            .filter_map(|def| def["function"]["name"].as_str())
            .collect();
        assert_eq!(names, expected, "unexpected tools for pack {pack:?}");

        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted, "pack {pack:?} must be sorted alphabetically");
    }
}
