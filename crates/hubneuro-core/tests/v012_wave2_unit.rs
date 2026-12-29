use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hubneuro_core::AppConfig;
use hubneuro_core::DEFAULT_SITE_BASE_URL;
use hubneuro_core::agent::{DEFAULT_SYSTEM_SNAPSHOT_CHARS, ECO_SYSTEM_SNAPSHOT_CHARS};
use hubneuro_core::command_stream::StreamingSanitizer;
use hubneuro_core::diagnostics::{
    DeliveryState, DiagErrorKind, DiagEvent, DiagHandle, DiagRecord, DiagSequencer, DiagSink,
    HttpFinishFields, MAX_DIAG_LINE_BYTES, OperationId, RunNonce, ToolName, UpdateCheckOutcome,
};
use hubneuro_core::{
    Cancellation, Profile, SessionGrants, Storage, ToolContext, ToolError, ToolPack, WorkspaceJail,
    compact_tool_output, execute_tool_json_for_pack,
};
use hubneuro_core::router::{TaskRoute, UserMode, detect_route};
use hubneuro_core::update_check::{
    DesktopReleaseMeta, UPDATE_CHECK_CACHE_TTL_SECS, UPDATE_CHECK_MAX_BYTES, UpdateChannel,
    UpdateCheckCache, UpdateCheckResult, canonical_trusted_site_origin, evaluate_update,
    fetch_desktop_update_check, parse_site_config_desktop_update,
};

#[test]
fn diagnostics_jsonl_roundtrip_and_size_cap() {
    let sequencer = DiagSequencer::new(RunNonce::from_bytes([0x5a; 16]));
    let record = sequencer.build(
        Some(4),
        Some(OperationId(9)),
        DiagEvent::HttpFinished(HttpFinishFields {
            status: Some(200),
            headers_ms: Some(120),
            first_event_ms: Some(240),
            total_ms: 600,
            delivery: DeliveryState::Complete,
            error_kind: Some(DiagErrorKind::None),
            cancelled: false,
        }),
    );
    let line = record.to_jsonl_line().expect("record must serialize");
    assert!(line.ends_with('\n'));
    assert!(line.len() <= MAX_DIAG_LINE_BYTES);
    assert_eq!(DiagRecord::from_jsonl_line(&line), Some(record));

    let oversized = format!(
        "{{\"schema\":1,\"pad\":\"{}\"}}",
        "x".repeat(MAX_DIAG_LINE_BYTES)
    );
    assert!(DiagRecord::from_jsonl_line(&oversized).is_none());
}

#[test]
fn diagnostics_tool_name_collapses_paths_and_tokens_to_unknown() {
    assert_eq!(ToolName::parse("read_file"), ToolName::ReadFile);
    assert_eq!(ToolName::parse("run_command"), ToolName::RunCommand);
    assert_eq!(ToolName::parse("../../etc/passwd"), ToolName::Unknown);
    assert_eq!(
        ToolName::parse("custom_dir/secret-tool?token=abc"),
        ToolName::Unknown
    );
    assert_eq!(
        ToolName::parse("run_command --token=abc"),
        ToolName::Unknown
    );
}

#[test]
fn diagnostics_invalid_schema_is_rejected() {
    let sequencer = DiagSequencer::new(RunNonce::from_bytes([0x11; 16]));
    let record = sequencer.build(None, None, DiagEvent::EventsDropped { count: 1 });
    let line = record.to_jsonl_line().expect("line");
    let bad_schema = line.replacen("\"schema\":1", "\"schema\":99", 1);
    assert!(DiagRecord::from_jsonl_line(&bad_schema).is_none());
    assert!(DiagRecord::from_jsonl_line("not-json").is_none());
}

#[test]
fn update_check_semver_prerelease_and_downgrade_block() {
    let json = r#"{
        "desktop": {
            "schema": 1,
            "stable": null,
            "beta": {
                "version": "0.1.2-beta.10",
                "publishedAt": "2027-01-10T12:00:00Z",
                "minimumSupportedVersion": "0.1.0-beta"
            }
        }
    }"#;
    let meta = parse_site_config_desktop_update(json, UpdateChannel::Beta)
        .expect("valid payload")
        .expect("beta entry");
    let mut cache = UpdateCheckCache::default();
    match evaluate_update("0.1.2-beta.2", &meta, DEFAULT_SITE_BASE_URL, &mut cache) {
        UpdateCheckResult::Available(available) => {
            assert_eq!(available.channel, UpdateChannel::Beta);
            assert_eq!(available.version, "0.1.2-beta.10");
            assert!(!available.below_minimum_supported);
        }
        other => panic!("expected Available, got {other:?}"),
    }

    let downgrade = DesktopReleaseMeta {
        channel: UpdateChannel::Beta,
        version: "0.1.2-beta.3".to_owned(),
        published_at: None,
        minimum_supported_version: None,
    };
    assert_eq!(
        evaluate_update(
            "0.1.2-beta.2",
            &downgrade,
            DEFAULT_SITE_BASE_URL,
            &mut cache
        ),
        UpdateCheckResult::Failed(UpdateCheckOutcome::DowngradeBlocked)
    );
}

#[tokio::test]
async fn update_check_skips_custom_endpoint() {
    let config = AppConfig {
        api_base_url: "https://custom.example/v1".to_owned(),
        ..Default::default()
    };
    let mut cache = UpdateCheckCache::default();
    let result = fetch_desktop_update_check(
        &config,
        "0.1.1-beta",
        UpdateChannel::Beta,
        &mut cache,
        1_000,
        true,
    )
    .await;
    assert_eq!(result, UpdateCheckResult::SkippedCustomEndpoint);
}

#[test]
fn update_check_trusted_origin_rules() {
    let http = DEFAULT_SITE_BASE_URL.replacen("https://", "http://", 1);
    let port = format!("{DEFAULT_SITE_BASE_URL}:8443");
    let userinfo = DEFAULT_SITE_BASE_URL.replacen("https://", "https://user:pass@", 1);
    assert!(canonical_trusted_site_origin(&http).is_none());
    assert!(canonical_trusted_site_origin(&port).is_none());
    assert!(canonical_trusted_site_origin(&userinfo).is_none());
    assert!(canonical_trusted_site_origin("https://evil.example").is_none());
    assert_eq!(
        canonical_trusted_site_origin(DEFAULT_SITE_BASE_URL),
        Some(DEFAULT_SITE_BASE_URL.to_owned())
    );
}

#[test]
fn update_check_24h_ttl_cache_and_payload_cap() {
    let mut cache = UpdateCheckCache::default();
    assert!(!cache.is_fresh(1_000));
    cache.record_failed(1_000);
    assert!(!cache.is_fresh(1_001));
    cache.record_verified(1_000);
    assert!(cache.is_fresh(1_000 + UPDATE_CHECK_CACHE_TTL_SECS - 1));
    assert!(!cache.is_fresh(1_000 + UPDATE_CHECK_CACHE_TTL_SECS));
    assert!(!cache.is_fresh(999));

    let oversized = "x".repeat(UPDATE_CHECK_MAX_BYTES + 1);
    assert_eq!(
        parse_site_config_desktop_update(&oversized, UpdateChannel::Beta),
        Err(UpdateCheckOutcome::InvalidPayload)
    );
    let bad_schema = r#"{"desktop":{"schema":2,"beta":{"version":"0.2.0"}}}"#;
    assert_eq!(
        parse_site_config_desktop_update(bad_schema, UpdateChannel::Beta),
        Err(UpdateCheckOutcome::InvalidPayload)
    );
}

#[test]
fn command_stream_flush_ready_emits_complete_lines_only() {
    let mut sanitizer = StreamingSanitizer::new();
    let t0 = Instant::now();
    assert!(sanitizer.push_bytes(b"ready-line\n", t0).is_none());
    assert!(
        sanitizer
            .flush_ready(t0 + Duration::from_millis(50))
            .is_none()
    );
    let chunk = sanitizer
        .flush_ready(t0 + Duration::from_millis(100))
        .expect("complete line flushes after interval");
    assert_eq!(chunk, "ready-line\n");
    assert!(
        sanitizer
            .flush_ready(t0 + Duration::from_secs(1))
            .is_none()
    );

    let mut secret_sanitizer = StreamingSanitizer::new();
    let s0 = Instant::now();
    let part_a = format!("token {}0123456789abcdef", ["hub_", "sk_"].concat());
    let part_b = "0123456789abcdef";
    assert!(secret_sanitizer.push_bytes(part_a.as_bytes(), s0).is_none());
    assert!(
        secret_sanitizer
            .push_bytes(part_b.as_bytes(), s0 + Duration::from_millis(1))
            .is_none()
    );
    // Incomplete line / split secret stays buffered across the timer callback.
    assert!(
        secret_sanitizer
            .flush_ready(s0 + Duration::from_secs(5))
            .is_none()
    );
    let mut tail = secret_sanitizer.push_bytes(b"\n", s0 + Duration::from_secs(5));
    if tail.is_none() {
        tail = secret_sanitizer.flush_ready(s0 + Duration::from_secs(5));
    }
    let tail = tail.expect("completed line flushes after newline");
    assert!(tail.contains("REDACTED"), "secret must be redacted: {tail}");
    assert!(
        !tail.contains("0123456789abcdef"),
        "secret halves must not leak: {tail}"
    );
}

#[test]
fn router_narrowed_system_monitor_phrases() {
    let setup_question = "на моем компе стоит VS Code, как настроить форматтер?";
    assert_eq!(
        detect_route(UserMode::Auto, setup_question, false),
        TaskRoute::Chat
    );
    assert_eq!(
        detect_route(UserMode::Eco, setup_question, false),
        TaskRoute::Chat
    );
    assert_eq!(
        detect_route(UserMode::Auto, "мой комп", false),
        TaskRoute::Chat
    );
    assert_eq!(
        detect_route(UserMode::Auto, "на компе", false),
        TaskRoute::Chat
    );
    assert_eq!(
        detect_route(UserMode::Auto, "промониторь как работает дота", false),
        TaskRoute::SystemMonitor
    );
    assert_eq!(
        detect_route(UserMode::Eco, "на моем компе промониторь", false),
        TaskRoute::SystemMonitor
    );
}

struct CollectDiagSink(Arc<Mutex<Vec<DiagRecord>>>);

impl DiagSink for CollectDiagSink {
    fn emit(&self, record: DiagRecord) {
        if let Ok(mut records) = self.0.lock() {
            records.push(record);
        }
    }
}

#[test]
fn snapshot_output_limits_are_stable() {
    assert_eq!(ECO_SYSTEM_SNAPSHOT_CHARS, 1800);
    assert_eq!(DEFAULT_SYSTEM_SNAPSHOT_CHARS, 2400);
}

#[cfg(not(target_os = "macos"))]
#[test]
fn system_snapshot_query_section_stays_early_after_eco_compaction() {
    let filter = "hubneuro_definitely_missing_proc_987654";
    let out = hubneuro_core::system_snapshot::collect_system_snapshot_with_diag(
        Some(filter),
        None,
        Some(7),
        Some(OperationId(11)),
    );
    let lines: Vec<&str> = out.lines().collect();
    let os_idx = lines
        .iter()
        .position(|line| line.starts_with("ОС:"))
        .expect("OS line present");
    let query_idx = lines
        .iter()
        .position(|line| line.starts_with(&format!("Поиск процесса «{filter}»")))
        .expect("query section present");
    let gpu_idx = lines
        .iter()
        .position(|line| line.starts_with("GPU"))
        .unwrap_or(lines.len());
    assert!(os_idx < query_idx);
    assert!(query_idx < gpu_idx);
    let compacted = compact_tool_output(&out, ECO_SYSTEM_SNAPSHOT_CHARS);
    assert!(compacted.contains(&format!("Поиск процесса «{filter}»")));
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[test]
fn system_snapshot_diag_emits_safe_probe_finished_jsonl() {
    let records = Arc::new(Mutex::new(Vec::new()));
    let handle = DiagHandle::new(
        Arc::new(CollectDiagSink(Arc::clone(&records))),
        Arc::new(DiagSequencer::new(RunNonce::from_bytes([0x4c; 16]))),
    );
    let filter = "hubneuro_definitely_missing_proc_987654";
    let _out = hubneuro_core::system_snapshot::collect_system_snapshot_with_diag(
        Some(filter),
        Some(&handle),
        Some(7),
        Some(OperationId(11)),
    );
    let records = records.lock().expect("diag records lock");
    assert!(!records.is_empty(), "snapshot must emit probe diagnostics");
    for record in records.iter() {
        assert!(matches!(record.event, DiagEvent::ProbeFinished(_)));
        assert_eq!(record.turn_id, Some(7));
        assert_eq!(record.correlation_id, Some(OperationId(11)));
        let line = record.to_jsonl_line().expect("valid JSONL line");
        assert!(line.len() <= MAX_DIAG_LINE_BYTES);
        assert!(!line.contains("/usr/"));
        assert!(!line.contains("nvidia-smi"));
        assert!(!line.contains(filter));
    }
}

#[tokio::test]
async fn system_snapshot_tool_cancelled_before_spawn_returns_command_cancelled() {
    let dir = std::env::temp_dir().join(format!(
        "hubneuro-wave2c-cancel-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp workspace");
    let storage = Storage::in_memory().expect("in-memory storage");
    let jail = WorkspaceJail::new(&dir).expect("workspace jail");
    let session_id = storage
        .create_session("test", &dir.display().to_string(), "code", "deepseek")
        .expect("session");
    let mut grants = SessionGrants::new();
    grants.grant_system_snapshot();
    let cancellation = Cancellation::new();
    cancellation.cancel();
    let ctx = ToolContext::new(&jail, &storage, session_id, 1, Profile::Code, &grants);
    let result = execute_tool_json_for_pack(
        &ctx,
        ToolPack::SystemRead,
        "system_snapshot",
        r#"{"process_filter":"missing"}"#,
        Some(&cancellation),
    )
    .await;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(matches!(result, Err(ToolError::CommandCancelled)));
}
