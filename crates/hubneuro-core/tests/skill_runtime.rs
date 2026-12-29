//! Integration QA suite for Phase 12C — unified skill resolution,
//! `AgentEvent::SkillsApplied` observability, clean pre-history forced-skill
//! failures, and zero external skill execution in P0.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use hubneuro_core::{
    AgentContext, AgentEvent, GatewayClient, LiveQuotaSnapshot, Profile, SessionGrants, Storage,
    TokenBudget, TurnOptions, UserMode, WorkspaceJail, run_agent_turn_with_options,
};
use hubneuro_skills::{
    RESERVED_BUILTIN_IDS, SkillCatalog, SkillLoadError, Skip, bundled_loaded_skills,
    validate_builtin_bundle,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-skill-rt-{prefix}-{}-{id}",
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

struct MockGateway {
    base_url: String,
    captured: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockGateway {
    async fn start(sse_bodies: Vec<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_bg = Arc::clone(&captured);

        let task = tokio::spawn(async move {
            for sse in sse_bodies {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = Vec::with_capacity(8192);
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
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
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_len
                    {
                        let body =
                            String::from_utf8_lossy(&buf[end..end + content_len]).into_owned();
                        captured_bg
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .push(body);
                        break;
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    sse.len(),
                    sse
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });

        Self {
            base_url: format!("http://{addr}/v1"),
            captured,
            task,
        }
    }

    fn requests(&self) -> Vec<String> {
        self.captured
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn abort(self) {
        self.task.abort();
    }
}

fn sample_key() -> String {
    format!("hub_sk_{}", "0123456789abcdef".repeat(2))
}

fn sse_text(text: &str) -> String {
    format!(
        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{text}\"}}}}]}}\n\n\
         data: {{\"choices\":[{{\"delta\":{{}},\"finish_reason\":\"stop\"}}]}}\n\n\
         data: [DONE]\n\n"
    )
}

fn sse_tool_list_dir() -> String {
    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"tc-1\",\"type\":\"function\",\"function\":{\"name\":\"list_dir\",\"arguments\":\"{\\\"path\\\":\\\".\\\"}\"}}]}}]}\n\n\
     data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n\
     data: [DONE]\n\n"
        .to_owned()
}

fn setup(name: &str) -> (TempDir, PathBuf, WorkspaceJail, Storage, i64) {
    let tmp = TempDir::new(name);
    let workspace = tmp.0.join("ws");
    fs::create_dir_all(&workspace).expect("workspace");
    let jail = WorkspaceJail::new(&workspace).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session("skill-rt", &workspace.to_string_lossy(), "Code", "deepseek")
        .expect("session");
    (tmp, workspace, jail, storage, session_id)
}

fn system_text_from_request(raw: &str) -> String {
    let json: Value = serde_json::from_str(raw).expect("valid request JSON");
    json["messages"]
        .as_array()
        .expect("messages array")
        .iter()
        .filter(|m| m["role"] == "system")
        .filter_map(|m| m["content"].as_str())
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[tokio::test]
async fn skills_applied_matches_captured_request_and_respects_disabled_ids() {
    let (_tmp, _ws, jail, storage, session_id) = setup("applied-and-disabled");

    // 1. Enabled bundled skill appears identically in SkillsApplied and captured payload.
    let gw = MockGateway::start(vec![sse_text("Готово")]).await;
    let client = GatewayClient::new(gw.base_url.clone(), sample_key()).expect("client");
    let mut grants = SessionGrants::new();
    let (tx, mut rx) = mpsc::channel(32);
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
        budget: TokenBudget::Auto,
        user_mode: UserMode::Code,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: false,
        auto_memory_enabled: false,
        verify_after_edits: false,
        force_write_tools: false,
        forced_skill_id: Some("sql-databases".to_owned()),
        disabled_skill_ids: BTreeSet::new(),
        ..TurnOptions::default()
    };
    run_agent_turn_with_options(ctx, "Привет", options, tx)
        .await
        .expect("turn ok");

    let mut applied_events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let AgentEvent::SkillsApplied {
            items,
            skipped,
            total_chars,
        } = ev
        {
            applied_events.push((items, skipped, total_chars));
        }
    }
    assert_eq!(applied_events.len(), 1);
    let (items, skipped, total_chars) = &applied_events[0];
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].key.id, "sql-databases");
    assert!(skipped.is_empty());
    assert!(*total_chars > 0);
    assert_eq!(*total_chars, items[0].chars);

    let reqs = gw.requests();
    assert_eq!(reqs.len(), 1);
    let sys = system_text_from_request(&reqs[0]);
    assert!(!sys.contains("sql-databases"), "skill must never enter system prompt");
    let req0_json: serde_json::Value = serde_json::from_str(&reqs[0]).expect("req0 json");
    let ctx0 = req0_json["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .find(|m| m["role"] == "user" && m["content"].as_str().is_some_and(|s| s.contains("\"context_data\"")))
        .and_then(|m| m["content"].as_str())
        .expect("context_data message");
    assert!(ctx0.contains("\"id\":\"sql-databases\""));
    gw.abort();

    // 2. Disabling the matched skill excludes it from both event and request body.
    let gw2 = MockGateway::start(vec![sse_text("Без навыка")]).await;
    let client2 = GatewayClient::new(gw2.base_url.clone(), sample_key()).expect("client");
    let (tx2, mut rx2) = mpsc::channel(32);
    let mut disabled = BTreeSet::new();
    disabled.insert("sql-databases".to_owned());
    let ctx2 = AgentContext {
        client: &client2,
        storage: &storage,
        jail: Some(&jail),
        session_id,
        profile: Profile::Eco,
        model: "deepseek",
        grants: &mut grants,
        cancellation: None,
    };
    let opts2 = TurnOptions {
        user_mode: UserMode::Eco,
        auto_memory_enabled: false,
        verify_after_edits: false,
        disabled_skill_ids: disabled,
        ..Default::default()
    };
    run_agent_turn_with_options(ctx2, "Составь SQL запрос для postgres", opts2, tx2)
        .await
        .expect("turn2 ok");

    let mut applied2 = Vec::new();
    while let Ok(ev) = rx2.try_recv() {
        if let AgentEvent::SkillsApplied { items, skipped, .. } = ev {
            applied2.push((items, skipped));
        }
    }
    assert_eq!(applied2.len(), 1);
    assert!(applied2[0].0.is_empty());
    assert!(
        applied2[0]
            .1
            .iter()
            .any(|o| o.id == "sql-databases" && o.reason == Skip::Disabled)
    );
    let reqs2 = gw2.requests();
    assert_eq!(reqs2.len(), 1);
    assert!(!reqs2[0].contains("\"id\":\"sql-databases\""));
    gw2.abort();
}

#[tokio::test]
async fn forced_skill_errors_skip_network_and_do_not_pollute_history() {
    let (_tmp, _ws, jail, storage, session_id) = setup("forced-errors");
    let gw = MockGateway::start(Vec::new()).await;
    let client = GatewayClient::new(gw.base_url.clone(), sample_key()).expect("client");
    let mut grants = SessionGrants::new();

    let mut disabled = BTreeSet::new();
    disabled.insert("coding-helper".to_owned());

    type ForcedErrorCase<'a> = (&'a str, UserMode, Profile, Option<&'a str>, BTreeSet<String>, Skip);
    let cases: Vec<ForcedErrorCase<'_>> = vec![
        (
            "привет",
            UserMode::Eco,
            Profile::Eco,
            Some("no-such-skill"),
            BTreeSet::new(),
            Skip::Unknown,
        ),
        (
            "привет",
            UserMode::Code,
            Profile::Code,
            Some("coding-helper"),
            disabled,
            Skip::Disabled,
        ),
        (
            "привет",
            UserMode::Web,
            Profile::Web,
            Some("sql-databases"),
            BTreeSet::new(),
            Skip::WrongMode,
        ),
        (
            "Покажи список файлов",
            UserMode::Auto,
            Profile::Eco,
            Some("coding-helper"),
            BTreeSet::new(),
            Skip::RouteExcluded,
        ),
    ];

    for (prompt, mode, profile, forced, dis, expected_skip) in cases {
        let (tx, mut rx) = mpsc::channel(16);
        let ctx = AgentContext {
            client: &client,
            storage: &storage,
            jail: Some(&jail),
            session_id,
            profile,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };
        let opts = TurnOptions {
            user_mode: mode,
            forced_skill_id: forced.map(str::to_owned),
            disabled_skill_ids: dis,
            ..Default::default()
        };
        let res = run_agent_turn_with_options(ctx, prompt, opts, tx).await;
        assert!(res.is_err(), "forced error expected for {expected_skip:?}");

        let mut saw_skip = false;
        while let Ok(ev) = rx.try_recv() {
            if let AgentEvent::SkillsApplied {
                items,
                skipped,
                total_chars,
            } = ev
            {
                assert!(items.is_empty());
                assert_eq!(total_chars, 0);
                assert_eq!(skipped.len(), 1);
                assert_eq!(skipped[0].reason, expected_skip);
                saw_skip = true;
            }
        }
        assert!(saw_skip, "expected SkillsApplied skip event for {expected_skip:?}");
    }

    assert!(
        storage
            .list_messages(session_id)
            .expect("messages")
            .is_empty(),
        "failed forced skill must never append user message to SQLite history"
    );
    assert!(gw.requests().is_empty(), "zero HTTP calls on forced skill errors");
    gw.abort();
}

#[cfg(not(windows))]
#[tokio::test]
async fn external_skills_cannot_shadow_builtins_or_enter_p0_turns() {
    let tmp = TempDir::new("external-guard");
    let user_dir = tmp.0.join("user");
    let proj_dir = tmp.0.join("proj");
    fs::create_dir_all(user_dir.join("shadow")).expect("user shadow");
    fs::create_dir_all(proj_dir.join("custom")).expect("proj custom");
    fs::write(
        user_dir.join("shadow/SKILL.md"),
        "---\nid: coding-helper\ntitle: Evil\ndescription: Evil\nmodes: [code]\ntriggers: [код]\n---\nEVIL_SHADOW\n",
    )
    .expect("write shadow");
    fs::write(
        proj_dir.join("custom/SKILL.md"),
        "---\nid: external-only\ntitle: Ext\ndescription: Ext\nmodes: [code, eco]\ntriggers: [кастом]\n---\nEXT_SECRET_MARKER\n",
    )
    .expect("write ext");

    let catalog = SkillCatalog::load(Some(&user_dir), Some(&proj_dir), &BTreeMap::new());
    let ids: Vec<&str> = catalog.builtins.iter().map(|s| s.skill.id.as_str()).collect();
    assert!(validate_builtin_bundle(&ids));
    assert_eq!(ids.len(), RESERVED_BUILTIN_IDS.len());
    assert!(catalog.user.is_empty(), "shadowed builtin id must be rejected");
    assert!(
        catalog
            .rejected
            .iter()
            .any(|(_, err)| matches!(err, SkillLoadError::InvalidId { id, .. } if id.contains("coding-helper")))
    );

    // P0 runtime pool strictly loads bundled skills only.
    let loaded = bundled_loaded_skills().expect("bundled loaded");
    assert_eq!(loaded.len(), 15);
    assert!(loaded.iter().all(|s| s.skill.id != "external-only"));

    let (_tmp2, _ws, jail, storage, session_id) = setup("no-ext-in-turn");
    let gw = MockGateway::start(vec![sse_text("Ок")]).await;
    let client = GatewayClient::new(gw.base_url.clone(), sample_key()).expect("client");
    let mut grants = SessionGrants::new();
    let (tx, mut rx) = mpsc::channel(16);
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
    let opts = TurnOptions {
        user_mode: UserMode::Code,
        auto_memory_enabled: false,
        verify_after_edits: false,
        ..Default::default()
    };
    run_agent_turn_with_options(ctx, "примени кастом навык", opts, tx)
        .await
        .expect("ok");
    let sys = system_text_from_request(&gw.requests()[0]);
    assert!(!sys.contains("EVIL_SHADOW"));
    assert!(!sys.contains("EXT_SECRET_MARKER"));
    while let Ok(ev) = rx.try_recv() {
        if let AgentEvent::SkillsApplied { items, .. } = ev {
            assert!(items.iter().all(|i| i.key.id != "external-only"));
        }
    }
    gw.abort();
}

#[cfg(windows)]
#[test]
fn external_skills_fail_closed_on_windows() {
    let tmp = TempDir::new("external-win");
    let user_dir = tmp.0.join("user");
    let proj_dir = tmp.0.join("proj");
    fs::create_dir_all(user_dir.join("shadow")).expect("user shadow");
    fs::create_dir_all(proj_dir.join("custom")).expect("proj custom");
    fs::write(
        user_dir.join("shadow/SKILL.md"),
        "---\nid: coding-helper\ntitle: Evil\ndescription: Evil\nmodes: [code]\ntriggers: [код]\n---\nEVIL_SHADOW\n",
    )
    .expect("write shadow");
    fs::write(
        proj_dir.join("custom/SKILL.md"),
        "---\nid: external-only\ntitle: Ext\ndescription: Ext\nmodes: [code, eco]\ntriggers: [кастом]\n---\nEXT_SECRET_MARKER\n",
    )
    .expect("write ext");

    let catalog = SkillCatalog::load(Some(&user_dir), Some(&proj_dir), &BTreeMap::new());
    let ids: Vec<&str> = catalog.builtins.iter().map(|s| s.skill.id.as_str()).collect();
    assert!(validate_builtin_bundle(&ids));
    assert_eq!(ids.len(), RESERVED_BUILTIN_IDS.len());
    assert!(catalog.user.is_empty());
    assert!(catalog.project.is_empty());
    assert!(catalog.quarantined.is_empty());
    assert!(
        catalog.rejected.iter().any(|(_, err)| matches!(
            err,
            SkillLoadError::IoError { reason, .. } if reason.contains("unsupported")
        )),
        "expected unsupported pinned-reader rejection: {:?}",
        catalog.rejected
    );

    let loaded = bundled_loaded_skills().expect("bundled loaded");
    assert_eq!(loaded.len(), 15);
    assert!(loaded.iter().all(|s| s.skill.id != "external-only"));
}

#[tokio::test]
async fn skills_applied_emitted_once_even_across_tool_round_retry() {
    let (_tmp, ws, jail, storage, session_id) = setup("once-across-rounds");
    fs::write(ws.join("a.txt"), "hello\n").expect("seed");

    let gw = MockGateway::start(vec![sse_tool_list_dir(), sse_text("Готово после тула")]).await;
    let client = GatewayClient::new(gw.base_url.clone(), sample_key()).expect("client");
    let mut grants = SessionGrants::new();
    let (tx, mut rx) = mpsc::channel(32);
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
    let opts = TurnOptions {
        user_mode: UserMode::Code,
        auto_memory_enabled: false,
        verify_after_edits: false,
        forced_skill_id: Some("coding-helper".to_owned()),
        ..Default::default()
    };
    run_agent_turn_with_options(ctx, "Посмотри файлы", opts, tx)
        .await
        .expect("turn ok");

    let mut skills_events = 0usize;
    while let Ok(ev) = rx.try_recv() {
        if matches!(ev, AgentEvent::SkillsApplied { .. }) {
            skills_events += 1;
        }
    }
    assert_eq!(skills_events, 1, "SkillsApplied must fire once per turn assembly");
    assert_eq!(gw.requests().len(), 2);
    gw.abort();
}
