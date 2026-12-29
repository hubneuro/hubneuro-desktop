use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hubneuro_core::media::{
    ImageSize, MediaClientConfig, MediaError, MediaKind, MediaProfileStore, MediaQuotaTracker,
    VoicePreset, generate_image, generate_speech_chunk,
};
use hubneuro_core::{
    AgentContext, AgentEvent, AppConfig, Cancellation, ChatEvent, CheckpointError,
    CheckpointManager, FallbackFileStore, GatewayClient, GatewayError, GatewayProxy,
    GatewayProxyConfig, KeyringWithFallback, LiveQuotaSnapshot, PerFolderWriteLock, Profile,
    SecretError, SecretStore, SecretString, SessionGrants, Storage, TokenBudget, Tokens,
    ToolContext, ToolKind, TurnOptions, UsageLedger, UserMode, WorkspaceJail, analyze_csv,
    evaluate_quota_governor, evaluate_tool_policy, fetch_live_quota, next_chat_event,
    parse_server_quota_json, redact_secrets, run_agent_turn_with_options,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

async fn authorized_stream_chat(
    client: &GatewayClient,
    request: &hubneuro_core::ChatRequest,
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
    use hubneuro_core::ledger::{Owner, TurnBudgets};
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
    let live_body = serialize_chat_request(request).map_err(|e| GatewayError::Network(e.to_string()))?;
    let live_schemas =
        schemas_digest(request.tools.as_deref()).map_err(|e| GatewayError::Network(e.to_string()))?;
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

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-astra-qa-{tag}-{}-{nanos}-{id}",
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

struct UnavailableStore;

impl SecretStore for UnavailableStore {
    fn get(&self, _account: &str) -> Result<Option<SecretString>, SecretError> {
        Err(SecretError::Unavailable("no keyring".to_owned()))
    }
    fn set(&self, _account: &str, _secret: &SecretString) -> Result<(), SecretError> {
        Err(SecretError::Unavailable("no keyring".to_owned()))
    }
    fn delete(&self, _account: &str) -> Result<(), SecretError> {
        Err(SecretError::Unavailable("no keyring".to_owned()))
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.expect("read req");
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]);
    let cl = headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + cl {
        let n = stream.read(&mut tmp).await.expect("read body");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf[header_end..].to_vec()
}

fn http_response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn p0_undo_refuses_unconfirmed_after_hash_and_respects_write_lock() {
    let dir = TempDir::new("undo-unconfirmed");
    let file_path = dir.0.join("note.txt");
    fs::write(&file_path, b"manual edit\r\n").expect("write manual");

    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("s", &dir.0.to_string_lossy(), "code", "deepseek")
        .expect("session");
    let cp_id = CheckpointManager::snapshot_before_write(
        &storage,
        &jail,
        sid,
        1,
        "incomplete write",
        ["note.txt"],
    )
    .expect("snapshot");
    storage
        .set_checkpoint_change_set(cp_id, "cs-unconfirmed")
        .expect("set cs");

    // Without after_sha256, non-force undo must refuse instead of clobbering manual edits.
    let err = CheckpointManager::undo_checkpoint_checked(&storage, &jail, cp_id, false)
        .expect_err("missing after_sha256 must conflict");
    assert!(matches!(err, CheckpointError::Conflict { .. }));
    assert_eq!(fs::read(&file_path).expect("read"), b"manual edit\r\n");

    let cs_err =
        CheckpointManager::undo_change_set_checked(&storage, &jail, sid, "cs-unconfirmed", false)
            .expect_err("missing after_sha256 in change set must conflict");
    assert!(matches!(cs_err, CheckpointError::Conflict { .. }));
    assert_eq!(fs::read(&file_path).expect("read"), b"manual edit\r\n");

    // While another writer holds the unified per-folder lock, undo returns Busy.
    let lock_dir = PerFolderWriteLock::effective_lock_dir();
    let lease = PerFolderWriteLock::shared()
        .try_acquire(&jail, &lock_dir)
        .expect("acquire shared lock");
    let busy = CheckpointManager::undo_checkpoint_checked(&storage, &jail, cp_id, true)
        .expect_err("busy expected");
    assert!(matches!(busy, CheckpointError::Busy(_)));
    drop(lease);
}

#[test]
fn p0_secrets_config_save_and_byok_require_consent() {
    let dir = TempDir::new("secrets-consent");
    let cfg_path = dir.0.join("config.json");
    let dummy_key = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
    let cfg = AppConfig::default().with_api_key(dummy_key.clone());
    cfg.save_to(&cfg_path).expect("save config");
    let raw = fs::read_to_string(&cfg_path).expect("read config");
    assert!(!raw.contains(&dummy_key), "config.json must never store api_key");

    let fallback = FallbackFileStore::new(dir.0.join("secrets.json"));
    let store = KeyringWithFallback::new(UnavailableStore, fallback);
    let profiles_path = dir.0.join("media_profiles.json");
    let secret = SecretString::new("test-media-token-value");
    let err = MediaProfileStore::upsert_profile(
        &profiles_path,
        &store,
        "byok-test",
        "Test Media",
        "https://example.invalid/v1",
        "img-1",
        vec![MediaKind::Image],
        Some(&secret),
        false,
    )
    .expect_err("must require consent before plaintext fallback");
    assert!(
        err.to_string().contains("соглас") || err.to_string().to_lowercase().contains("consent"),
        "unexpected error: {err}"
    );
    assert!(!dir.0.join("secrets.json").exists());
}

#[test]
fn p0_policy_blocks_env_and_analyze_csv_and_redacts_assignments() {
    let dir = TempDir::new("env-policy");
    fs::write(dir.0.join(".env"), "API_KEY=demo_secret_value\n").expect("write .env");
    fs::write(dir.0.join(".env.example"), "API_KEY=\n").expect("write .env.example");

    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Read, "*");
    grants.set(ToolKind::Search, "*");

    for sensitive in [
        ".env",
        ".env.local",
        "config/.env.production",
        "id_rsa",
        "certs/server.key",
        "credentials.json",
    ] {
        assert!(
            matches!(
                evaluate_tool_policy(ToolKind::Read, sensitive, &grants),
                hubneuro_core::ApprovalDecision::Deny(_)
            ),
            "expected Deny for {sensitive}"
        );
    }
    assert!(matches!(
        evaluate_tool_policy(ToolKind::Read, ".env.example", &grants),
        hubneuro_core::ApprovalDecision::Allow
    ));

    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("csv-env", &dir.0.to_string_lossy(), "code", "deepseek")
        .expect("session");
    let ctx = ToolContext::new(&jail, &storage, sid, 1, Profile::Code, &grants);
    assert!(analyze_csv(&ctx, ".env").is_err());

    let sample = format!(
        "DB_PASSWORD={} OPENAI_API_KEY={} \"api_key\": \"{}\" postgres://alice:{}@db.invalid/app",
        "myPass123", "raw_openai_val_88", "tok_\\\"_tail_999", "s3cr3tPass"
    );
    let redacted = redact_secrets(&sample);
    assert!(!redacted.contains("myPass123"), "{redacted}");
    assert!(!redacted.contains("raw_openai_val_88"), "{redacted}");
    assert!(!redacted.contains("tail_999"), "{redacted}");
    assert!(!redacted.contains("tok_"), "{redacted}");
    assert!(!redacted.contains("s3cr3tPass"), "{redacted}");
    assert!(redacted.contains("[REDACTED]"), "{redacted}");
}

#[test]
fn p1_parses_live_usage_iso_reset_and_epoch_and_governor_respects_allowed_models() {
    let payload = r#"{
        "object": "hubneuro.usage",
        "scope": "account",
        "key": {
            "limits": {
                "rpm": 20,
                "fiveHourBudgetMicroUsd": 200000000,
                "weeklyBudgetMicroUsd": 1000000000
            },
            "usage": {
                "todayRequests": 3,
                "todayTokens": 1200,
                "fiveHourCostMicroUsd": 170000000,
                "fiveHourRetryAfterSec": 45,
                "weekCostMicroUsd": 170000000
            }
        },
        "remaining": {
            "fiveHourBudgetMicroUsd": 30000000,
            "weeklyBudgetMicroUsd": 830000000,
            "todayRequests": 97,
            "todayTokens": null
        },
        "reset": {
            "fiveHourRetryAfterSec": 45,
            "weeklyResetAt": "2026-12-28T00:00:00.000Z",
            "weeklyResetEpoch": 1798416000,
            "dailyResetAt": "2026-12-27T00:00:00.000Z",
            "dailyResetEpoch": 1798329600
        },
        "tier": { "level": 1, "name": "Старт" },
        "models": [
            { "id": "alt-model", "displayName": "Alt", "minLevel": 1, "maxOutputTokens": 4096 }
        ]
    }"#;
    let parsed = parse_server_quota_json(payload).expect("live /v1/usage must parse");
    assert_eq!(parsed.weekly_reset_at, Some(1_798_416_000));
    assert_eq!(parsed.daily_reset_at, Some(1_798_329_600));
    assert_eq!(parsed.five_hour_remaining_micro_usd, Some(30_000_000));
    assert_eq!(parsed.allowed_models, vec!["alt-model"]);
    assert_eq!(parsed.models.len(), 1);
    assert_eq!(parsed.models[0].max_output_tokens, Some(4096));

    // Also accepts ISO-only reset strings when epoch fields are absent.
    let iso_only = payload
        .replace(r#""weeklyResetEpoch": 1798416000,"#, "")
        .replace(
            r#""dailyResetAt": "2026-12-27T00:00:00.000Z",
            "dailyResetEpoch": 1798329600"#,
            r#""dailyResetAt": "2026-12-27T00:00:00.000Z""#,
        );
    let parsed_iso = parse_server_quota_json(&iso_only).expect("ISO-only reset must parse");
    assert_eq!(parsed_iso.weekly_reset_at, Some(1_798_416_000));
    assert_eq!(parsed_iso.daily_reset_at, Some(1_798_329_600));

    // When allowed_models omits deepseek, governor must not switch to deepseek.
    let quota = LiveQuotaSnapshot {
        server_quota: Some(parsed),
        ..Default::default()
    };
    assert_eq!(
        quota.model_meta("alt-model").and_then(|m| m.max_output_tokens),
        Some(4096)
    );
    let plan = evaluate_quota_governor(
        true,
        &quota,
        "alt-model",
        TokenBudget::Auto,
        Profile::Code,
        hubneuro_core::TaskRoute::Chat,
        UserMode::Auto,
    );
    assert_eq!(plan.effective_model, "alt-model");
}

#[test]
fn p1_backfills_legacy_local_listings_to_local_only() {
    let dir = TempDir::new("legacy-listing");
    let db_path = dir.0.join("state.db");
    let sid;
    let listing_id;
    let normal_id;
    {
        let storage = Storage::open(&db_path).expect("open");
        sid = storage
            .create_session("legacy", "ws", "code", "deepseek")
            .expect("session");
        // Insert with local_only = 0 simulating a pre-v7 database row.
        listing_id = storage
            .add_message(sid, "assistant", "Файлы в рабочей папке:\n\nsrc/\nCargo.toml")
            .expect("insert listing");
        normal_id = storage
            .add_message(sid, "assistant", "Обычный ответ помощника")
            .expect("insert normal");
    }
    let reopened = Storage::open(&db_path).expect("reopen triggers backfill");
    assert!(
        reopened
            .get_message(listing_id)
            .expect("get")
            .expect("exists")
            .local_only
    );
    assert!(
        !reopened
            .get_message(normal_id)
            .expect("get")
            .expect("exists")
            .local_only
    );
}

#[tokio::test]
async fn p1_http_clients_block_remote_http_and_redirects() {
    let dir = TempDir::new("http-guards");
    let storage = Storage::in_memory().expect("storage");
    let media_root = dir.0.join("media");
    fs::create_dir_all(&media_root).expect("media dir");

    let bad_cfg = MediaClientConfig {
        api_base_url: "http://example.invalid/v1".to_owned(),
        api_key: SecretString::new("test-token"),
    };
    let img_err = generate_image(
        &bad_cfg,
        &storage,
        &media_root,
        "scope",
        "кот",
        ImageSize::S512,
        1_735_200_000,
    )
    .await
    .expect_err("remote http image must fail");
    assert!(matches!(img_err, MediaError::InvalidInput(_)));
    let tts_err = generate_speech_chunk(
        &bad_cfg,
        &storage,
        &media_root,
        "scope",
        None,
        "привет",
        VoicePreset::Svetlana,
        1_735_200_000,
    )
    .await
    .expect_err("remote http speech must fail");
    assert!(matches!(tts_err, MediaError::InvalidInput(_)));
    let snap = MediaQuotaTracker::snapshot(&storage, "scope", 1_735_200_000).expect("quota snap");
    assert_eq!(snap.images_used_today, 0);
    assert_eq!(snap.speech_used_today, 0);

    // Redirect on /usage must not leak Bearer token to another host.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        if let Ok(Ok((mut stream, _))) =
            tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
        {
            let _ = read_http_request(&mut stream).await;
            let resp = http_response(
                "302 Found",
                &[("Location", "http://127.0.0.1:1/steal")],
                b"",
            );
            let _ = stream.write_all(&resp).await;
        }
    });
    let cfg = AppConfig {
        api_base_url: format!("http://127.0.0.1:{}/v1", addr.port()),
        api_key: SecretString::new("secret-token"),
        ..AppConfig::default()
    };
    let live = fetch_live_quota(&cfg, 1_735_200_000).await;
    assert!(live.server_quota.is_none());
    let _ = server.await;
}

#[tokio::test]
async fn p1_sse_eof_errors_finish_reason_response_model_and_error_codes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let replies = [
            // 1. Truncated text SSE without [DONE] or finish_reason
            http_response(
                "200 OK",
                &[("Content-Type", "text/event-stream")],
                b"data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n",
            ),
            // 2. x-hubneuro-model + finish_reason="length"
            http_response(
                "200 OK",
                &[
                    ("Content-Type", "text/event-stream"),
                    ("x-hubneuro-model", "glm-fallback"),
                ],
                b"data: {\"choices\":[{\"delta\":{\"content\":\"cut\"},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n",
            ),
            // 3. 402 Payment Required
            http_response(
                "402 Payment Required",
                &[("Content-Type", "application/json")],
                br#"{"error":{"message":"balance empty"}}"#,
            ),
            // 4. 403 owner_blocked with quota headers
            http_response(
                "403 Forbidden",
                &[
                    ("Content-Type", "application/json"),
                    ("x-hubneuro-5h-limit-microusd", "200000000"),
                    ("x-hubneuro-5h-remaining-microusd", "100000000"),
                ],
                br#"{"error":{"code":"owner_blocked","message":"blocked"}}"#,
            ),
        ];
        for resp in replies {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
            else {
                break;
            };
            let _ = read_http_request(&mut stream).await;
            let _ = stream.write_all(&resp).await;
        }
    });

    let client = GatewayClient::new(format!("http://127.0.0.1:{}/v1", addr.port()), "mock-key")
        .expect("client");
    let req = hubneuro_core::ChatRequest::new("deepseek", vec![hubneuro_core::ChatMessage::user("hi")]);

    let mut s1 = authorized_stream_chat(&client, &req).await.expect("s1");
    let mut saw_eof_err = false;
    while let Some(ev) = next_chat_event(&mut s1).await {
        if matches!(ev, Err(GatewayError::Network(_))) {
            saw_eof_err = true;
            break;
        }
    }
    assert!(saw_eof_err, "truncated text SSE must return Network error");

    let mut s2 = authorized_stream_chat(&client, &req).await.expect("s2");
    let mut saw_model = None;
    let mut saw_length = false;
    while let Some(ev) = next_chat_event(&mut s2).await {
        match ev.expect("ok event") {
            ChatEvent::ResponseModel(m) => saw_model = Some(m),
            ChatEvent::FinishReason(r) if r == "length" => saw_length = true,
            _ => {}
        }
    }
    assert_eq!(saw_model.as_deref(), Some("glm-fallback"));
    assert!(saw_length);

    let err402 = authorized_stream_chat(&client, &req).await.err().expect("402");
    assert!(matches!(err402, GatewayError::PaymentRequired(_)));

    let err403 = authorized_stream_chat(&client, &req).await.err().expect("403");
    match err403 {
        GatewayError::Forbidden {
            code,
            quota_headers,
            ..
        } => {
            assert_eq!(code.as_deref(), Some("owner_blocked"));
            assert_eq!(
                quota_headers.and_then(|h| h.five_hour_remaining_micro_usd),
                Some(100_000_000)
            );
        }
        other => panic!("expected Forbidden, got {other:?}"),
    }
    let _ = server.await;
}

#[tokio::test]
async fn p1_proxy_rewrites_max_tokens_to_ledger_remaining() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = upstream.local_addr().expect("addr");
    let captured = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let captured_bg = Arc::clone(&captured);
    let server = tokio::spawn(async move {
        if let Ok(Ok((mut stream, _))) =
            tokio::time::timeout(Duration::from_secs(3), upstream.accept()).await
        {
            let body = read_http_request(&mut stream).await;
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            captured_bg.lock().expect("lock").push(json);
            let resp = http_response(
                "200 OK",
                &[("Content-Type", "application/json")],
                br#"{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#,
            );
            let _ = stream.write_all(&resp).await;
        }
    });

    let ledger = UsageLedger::new(Tokens(120));
    let cancel = Cancellation::new();
    let cfg = GatewayProxyConfig {
        upstream_base_url: format!("http://127.0.0.1:{}/v1", upstream_addr.port()),
        api_key: SecretString::new("upstream-secret"),
        one_time_token: false,
        ledger: Some(ledger),
        allow_insecure_upstream_for_test: true,
    };
    let handle = GatewayProxy::start(cfg, cancel).await.expect("proxy start");
    let req_body = serde_json::json!({
        "model": "deepseek",
        "messages": [{"role": "user", "content": "hi"}],
        "n": 4,
        "max_tokens": 4000,
        "max_completion_tokens": 4000
    });
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/chat/completions", handle.base_url))
        .bearer_auth(handle.token.expose_secret())
        .json(&req_body)
        .send()
        .await
        .expect("send");
    assert!(resp.status().is_success());
    handle.stop().await;
    let _ = server.await;

    let sent = captured.lock().expect("lock").pop().expect("captured body");
    assert_eq!(sent["n"].as_u64(), Some(1));
    assert!(sent.get("max_completion_tokens").is_none());
    let max_tokens = sent["max_tokens"].as_u64().expect("max_tokens");
    assert!(max_tokens < 120, "proxy must clamp upstream max_tokens, got {max_tokens}");
}

#[tokio::test]
async fn p1_cancel_during_approval_and_web_mode_without_workspace() {
    let dir = TempDir::new("cancel-approval");
    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("cancel", &dir.0.to_string_lossy(), "code", "deepseek")
        .expect("session");
    let mut grants = SessionGrants::new();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        // Turn 1: write_file triggers ApprovalRequired
        let sse1 = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"write_file\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\",\\\"content\\\":\\\"hi\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        // Turn 2 (folderless Web): requests read_file -> must be denied without workspace
        let sse2 = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c2\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let sse3 = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
        for sse in [sse1, sse2, sse3] {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
            else {
                break;
            };
            let body = read_http_request(&mut stream).await;
            if sse == sse2 {
                let req_json: serde_json::Value = serde_json::from_slice(&body).expect("json");
                let tools = req_json["tools"].as_array().expect("web tools without workspace");
                assert_eq!(tools.len(), 1);
                assert_eq!(tools[0]["function"]["name"], "web_fetch");
            }
            let resp = http_response(
                "200 OK",
                &[("Content-Type", "text/event-stream")],
                sse.as_bytes(),
            );
            let _ = stream.write_all(&resp).await;
        }
    });

    let client = GatewayClient::new(format!("http://127.0.0.1:{}/v1", addr.port()), "mock-key")
        .expect("client");
    let cancel = Cancellation::new();
    let cancel_bg = cancel.clone();
    let (tx, mut rx) = mpsc::channel(32);

    let canceller = tokio::spawn(async move {
        let mut saw_cancelled = false;
        while let Some(ev) = rx.recv().await {
            match ev {
                AgentEvent::ApprovalRequired { .. } => {
                    cancel_bg.cancel();
                    // Deliberately drop `reply` only after cancelling to prove select! wakes immediately.
                }
                AgentEvent::Cancelled => {
                    saw_cancelled = true;
                    break;
                }
                _ => {}
            }
        }
        saw_cancelled
    });

    let res = tokio::time::timeout(
        Duration::from_secs(3),
        run_agent_turn_with_options(
            AgentContext {
                client: &client,
                storage: &storage,
                jail: Some(&jail),
                session_id: sid,
                profile: Profile::Code,
                model: "deepseek",
                grants: &mut grants,
                cancellation: Some(cancel),
            },
            "создай файл a.txt",
            TurnOptions::default(),
            tx,
        ),
    )
    .await
    .expect("must cancel promptly during approval");
    assert!(res.is_ok());
    assert!(canceller.await.expect("join"));
    assert!(!dir.0.join("a.txt").exists());

    // Folderless Web mode must expose strictly web_fetch and deny read_file.
    let sid_web = storage
        .create_session("web", "", "web", "deepseek")
        .expect("web session");
    let (tx2, mut rx2) = mpsc::channel(32);
    let res2 = run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: None,
            session_id: sid_web,
            profile: Profile::Web,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        },
        "открой https://example.com",
        TurnOptions {
            user_mode: UserMode::Web,
            ..TurnOptions::default()
        },
        tx2,
    )
    .await;
    // Phase 13C C4: invalid Web batch containing disallowed `read_file` must
    // fail closed before executing any tool call in the batch.
    assert!(
        matches!(res2, Err(GatewayError::Network(ref msg)) if msg.contains("read_file")),
        "expected fail-closed Web batch error for read_file, got: {res2:?}"
    );
    let mut saw_error = false;
    let mut saw_tool_completed = false;
    while let Ok(ev) = rx2.try_recv() {
        match ev {
            AgentEvent::Error(GatewayError::Network(ref msg)) if msg.contains("read_file") => {
                saw_error = true;
            }
            AgentEvent::ToolCompleted { .. } => {
                saw_tool_completed = true;
            }
            _ => {}
        }
    }
    assert!(saw_error, "must emit AgentEvent::Error for rejected Web batch");
    assert!(!saw_tool_completed, "disallowed Web batch must execute zero tools");
    let _ = server.await;
}

#[test]
fn round2_changeset_chain_conflict_and_fallback_store_consent() {
    let dir = TempDir::new("cs-chain");
    let file_path = dir.0.join("app.txt");
    fs::write(&file_path, b"v0\n").expect("write v0");

    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("chain", &dir.0.to_string_lossy(), "code", "deepseek")
        .expect("session");

    // Step 1 writes v0 -> v1
    let cp1 = CheckpointManager::snapshot_before_write(&storage, &jail, sid, 1, "s1", ["app.txt"])
        .expect("cp1");
    fs::write(&file_path, b"v1\n").expect("write v1");
    CheckpointManager::record_after_write(&storage, &jail, cp1, "app.txt", 1, 1).expect("after1");
    storage.set_checkpoint_change_set(cp1, "cs-chain").expect("cs1");

    // Manual edit v1 -> v1-manual BETWEEN step 1 and step 2
    fs::write(&file_path, b"v1-manual\n").expect("write manual");

    // Step 2 writes v1-manual -> v2
    let cp2 = CheckpointManager::snapshot_before_write(&storage, &jail, sid, 2, "s2", ["app.txt"])
        .expect("cp2");
    fs::write(&file_path, b"v2\n").expect("write v2");
    CheckpointManager::record_after_write(&storage, &jail, cp2, "app.txt", 1, 1).expect("after2");
    storage.set_checkpoint_change_set(cp2, "cs-chain").expect("cs2");

    // Group undo must detect the broken chain between cp1.after and cp2.before before mutating disk!
    let err = CheckpointManager::undo_change_set_checked(&storage, &jail, sid, "cs-chain", false)
        .expect_err("broken chain must conflict");
    assert!(matches!(err, CheckpointError::Conflict { .. }));
    assert_eq!(fs::read(&file_path).expect("read"), b"v2\n");

    // Direct FallbackFileStore must refuse set_with_consent(..., false).
    let fb = FallbackFileStore::new(dir.0.join("fb.json"));
    let err_fb = fb
        .set_with_consent("acc", &SecretString::new("val"), false)
        .expect_err("fallback requires consent");
    assert!(matches!(err_fb, SecretError::FallbackConsentRequired(_)));
    assert!(!dir.0.join("fb.json").exists());
}

#[test]
fn round2_byok_origin_change_keeps_old_key_on_failure() {
    #[derive(Default)]
    struct MockOsStore(std::sync::Mutex<std::collections::HashMap<String, SecretString>>);
    impl SecretStore for MockOsStore {
        fn get(&self, account: &str) -> Result<Option<SecretString>, SecretError> {
            Ok(self.0.lock().unwrap().get(account).cloned())
        }
        fn set(&self, account: &str, secret: &SecretString) -> Result<(), SecretError> {
            self.0.lock().unwrap().insert(account.to_owned(), secret.clone());
            Ok(())
        }
        fn delete(&self, account: &str) -> Result<(), SecretError> {
            self.0.lock().unwrap().remove(account);
            Ok(())
        }
    }

    let dir = TempDir::new("byok-origin");
    let profiles_path = dir.0.join("media_profiles.json");
    let fb_path = dir.0.join("secrets.json");
    let fb_store = FallbackFileStore::new(fb_path.clone());
    let store = MockOsStore::default();

    let first = MediaProfileStore::upsert_profile(
        &profiles_path,
        &store,
        "my-media",
        "Media 1",
        "https://a.example.invalid/v1",
        "m1",
        vec![MediaKind::Image],
        Some(&SecretString::new("old-secret")),
        false,
    )
    .expect("first profile");
    assert_eq!(
        store.get(&first.keychain_account).expect("get").map(|s| s.expose_secret().to_owned()),
        Some("old-secret".to_owned())
    );

    // Changing origin with plaintext fallback store (even with consent=true) must fail and leave the previous key intact.
    let err = MediaProfileStore::upsert_profile_with_consent(
        &profiles_path,
        &fb_store,
        "my-media",
        "Media 2",
        "https://b.example.invalid/v1",
        "m2",
        vec![MediaKind::Image],
        Some(&SecretString::new("new-secret")),
        false,
        true,
    )
    .expect_err("BYOK must reject plaintext fallback");
    assert!(err.to_string().contains("хранилище ОС") || err.to_string().contains("соглас"));
    assert!(!fb_path.exists());
    assert_eq!(
        store.get(&first.keychain_account).expect("get old").map(|s| s.expose_secret().to_owned()),
        Some("old-secret".to_owned())
    );
}

#[tokio::test]
async fn round2_empty_sse_errors_and_length_clears_tool_calls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let replies = [
            // 1. Empty SSE stream with no [DONE] or finish_reason
            http_response(
                "200 OK",
                &[("Content-Type", "text/event-stream")],
                b"",
            ),
            // 2. Partial tool_call followed by finish_reason="length" and [DONE]
            http_response(
                "200 OK",
                &[("Content-Type", "text/event-stream")],
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"t1\",\"function\":{\"name\":\"write_file\",\"arguments\":\"{\\\"path\\\":\\\"a\"}}]}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"length\"}]}\n\n",
                    "data: [DONE]\n\n"
                )
                .as_bytes(),
            ),
        ];
        for resp in replies {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
            else {
                break;
            };
            let _ = read_http_request(&mut stream).await;
            let _ = stream.write_all(&resp).await;
        }
    });

    let client = GatewayClient::new(format!("http://127.0.0.1:{}/v1", addr.port()), "mock-key")
        .expect("client");
    let req = hubneuro_core::ChatRequest::new("deepseek", vec![hubneuro_core::ChatMessage::user("hi")]);

    let mut saw_err = false;
    match authorized_stream_chat(&client, &req).await {
        Err(GatewayError::Network(_)) => saw_err = true,
        Ok(mut s1) => {
            while let Some(ev) = next_chat_event(&mut s1).await {
                if matches!(ev, Err(GatewayError::Network(_))) {
                    saw_err = true;
                    break;
                }
            }
        }
        Err(other) => panic!("expected Network error for empty SSE, got {other:?}"),
    }
    assert!(saw_err, "empty SSE without terminator must fail");

    let mut s2 = authorized_stream_chat(&client, &req).await.expect("s2");
    let mut saw_tool_call = false;
    let mut saw_length = false;
    while let Some(ev) = next_chat_event(&mut s2).await {
        match ev.expect("ok") {
            ChatEvent::ToolCalls(_) => saw_tool_call = true,
            ChatEvent::FinishReason(r) if r == "length" => saw_length = true,
            _ => {}
        }
    }
    assert!(saw_length);
    assert!(!saw_tool_call, "truncated tool call must never be emitted on finish_reason=length");
    let _ = server.await;
}
