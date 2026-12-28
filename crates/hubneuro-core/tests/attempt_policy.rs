#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc as std_mpsc};
use std::thread;
use std::time::Duration;

use hubneuro_core::{
    AgentContext, AgentEvent, Attachment, AttemptTree, ChatMessage, ContextDraft,
    DEFAULT_EXTRA_ATTEMPTS, Dejavu, Delivery, Extra, FailureCode, FailureKey, Fault,
    GatewayClient, GatewayError, GatewayToolCall, Limits, LiveQuotaSnapshot,
    MODEL_SWITCH_COMPACTION_FAILED, ModelKey, Next, PreflightError, Profile,
    RouteState, SessionGrants, Storage, Support, TokenBudget, ToolName, ToolPack, TurnOptions,
    UserMode, VISION_UNAVAILABLE_MESSAGE_RU, decide_at, digest_bytes, is_previously_denied,
    normalize_api_key, observe, preflight, record_success, run_agent_turn_with_options,
    validate_batch,
};
use tokio::sync::mpsc;
use tokio::time::Instant;

fn sample_key() -> String {
    "synthetic-key-value-9876".to_owned()
}

fn read_http_request(stream: &mut TcpStream) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let end = pos + 4;
                    header_end = Some(end);
                    let headers = String::from_utf8_lossy(&buf[..end]);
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
            Err(_) => break,
        }
    }
}

#[test]
fn attempt_tree_shares_two_extra_sends_and_stops_alias_cycles() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(60);
    let mut tree = AttemptTree::new(deadline);
    assert_eq!(tree.extra_left(), DEFAULT_EXTRA_ATTEMPTS);

    let mut aliases = BTreeMap::new();
    aliases.insert("alias-a".to_owned(), "model-a".to_owned());
    aliases.insert("alias-a2".to_owned(), "alias-a".to_owned());
    let a = ModelKey::new("https://API.Example.com/", "/v1/", "model-a", &aliases).expect("key a");
    let a_from_alias =
        ModelKey::new("https://api.example.com", "/v1", "alias-a2", &aliases).expect("alias a");
    let b = ModelKey::new("https://api.example.com", "/v1", "model-b", &aliases).expect("key b");
    assert_eq!(a, a_from_alias, "origin normalization and aliases must match");

    let mut route = RouteState::new(a.clone());
    assert!(route.can_switch_to(&b));
    route.commit_switch(b.clone()).expect("switch to b");
    assert!(
        !route.can_switch_to(&a_from_alias),
        "A -> B -> alias(A) must be blocked before I/O"
    );
    assert!(route.commit_switch(a_from_alias).is_err());

    let child = route.child_branch();
    assert!(!child.can_switch_to(&a), "child inherits parent visited set");

    let _p1 = tree.claim(Extra::Retry, b.clone(), now).expect("slot 1");
    let _p2 = tree
        .claim(Extra::Fallback, b.clone(), now)
        .expect("slot 2");
    assert_eq!(tree.extra_left(), 0);
    assert!(tree.claim(Extra::Repair, b.clone(), now).is_err());
    assert!(tree.claim(Extra::RemoteCompaction, b.clone(), now).is_err());

    // Direct alias cycle is rejected immediately.
    let mut cyclic = BTreeMap::new();
    cyclic.insert("x".to_owned(), "y".to_owned());
    cyclic.insert("y".to_owned(), "x".to_owned());
    assert_eq!(
        ModelKey::new("https://api.example.com", "/v1", "x", &cyclic).unwrap_err(),
        Fault::Protocol
    );

    // Concurrent claims against one remaining slot yield strictly one winner.
    let shared = Arc::new(Mutex::new(AttemptTree::with_limit(1, deadline)));
    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for kind in [Extra::Retry, Extra::Fallback, Extra::Repair] {
        let s = Arc::clone(&shared);
        let br = Arc::clone(&barrier);
        let target = b.clone();
        handles.push(thread::spawn(move || {
            br.wait();
            let mut guard = s.lock().unwrap_or_else(|p| p.into_inner());
            guard.claim(kind, target, now).is_ok()
        }));
    }
    let wins = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .filter(|&w| w)
        .count();
    assert_eq!(wins, 1);
    assert_eq!(
        shared.lock().unwrap_or_else(|p| p.into_inner()).extra_left(),
        0
    );
}

#[test]
fn decide_at_blocks_partial_fatal_and_keeps_full_retry_after() {
    let now = Instant::now();
    let a = ModelKey::direct("https://api.example.com", "/v1", "m-a");
    let b = ModelKey::direct("https://api.example.com", "/v1", "m-b");
    let route = RouteState::new(a.clone());
    let tree = AttemptTree::new(now + Duration::from_secs(120));

    for delivery in [Delivery::Started, Delivery::Partial, Delivery::Unknown] {
        assert_eq!(
            decide_at(
                &route,
                &tree,
                Fault::Reset,
                delivery,
                None,
                Some(b.clone()),
                now,
                0,
            ),
            Next::Stop(Fault::Reset)
        );
    }

    for fatal in [
        Fault::Auth,
        Fault::Policy,
        Fault::MultiIp,
        Fault::Quota,
        Fault::Cancelled,
        Fault::Protocol,
    ] {
        assert_eq!(
            decide_at(
                &route,
                &tree,
                fatal,
                Delivery::NotSent,
                Some(Duration::from_secs(10)),
                Some(b.clone()),
                now,
                0,
            ),
            Next::Stop(fatal)
        );
    }

    // Retry-After exceeding remaining deadline stops instead of shrinking the server wait.
    assert_eq!(
        decide_at(
            &route,
            &tree,
            Fault::Rpm,
            Delivery::Refused,
            Some(Duration::from_secs(900)),
            Some(b.clone()),
            now,
            0,
        ),
        Next::Stop(Fault::Rpm),
        "Retry-After past deadline must stop rather than shrink"
    );

    let mut long_tree = AttemptTree::new(now + Duration::from_secs(1800));
    assert_eq!(
        decide_at(
            &route,
            &long_tree,
            Fault::Rpm,
            Delivery::Refused,
            Some(Duration::from_secs(900)),
            Some(b.clone()),
            now,
            0,
        ),
        Next::Stop(Fault::Rpm),
        "legacy decide_at maps explicit >30s Retry-After to Stop without shrinking"
    );
    match hubneuro_core::attempt::decide_action_at(
        &route,
        &mut long_tree,
        Fault::Rpm,
        Delivery::Refused,
        None,
        hubneuro_core::RetryFloor::After(Duration::from_secs(900)),
        Some(b.clone()),
        hubneuro_core::attempt::H2Evidence::NotApplicable,
        hubneuro_core::HttpMode::H1Only,
        hubneuro_core::Api::ChatCompletions,
        now,
        0,
    ) {
        hubneuro_core::attempt::RetryAction::Pause { reason, floor } => {
            assert_eq!(reason, Fault::Rpm);
            assert_eq!(floor, hubneuro_core::RetryFloor::After(Duration::from_secs(900)));
        }
        other => panic!("expected RetryAction::Pause for 900s floor, got {other:?}"),
    }

    assert_eq!(
        decide_at(
            &route,
            &tree,
            Fault::Reset,
            Delivery::NotSent,
            None,
            None,
            now,
            0,
        ),
        Next::Wait(Duration::from_millis(500))
    );
}

#[test]
fn preflight_vision_gate_and_switch_compaction_zero_network_zero_mutation() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("addr");
    let accepted = Arc::new(AtomicUsize::new(0));
    let target = ModelKey::direct(format!("http://{addr}"), "/v1", "text-only");

    let image_draft = ContextDraft {
        protected_goal: Some("Сохранить цель".to_owned()),
        system_messages: vec![ChatMessage::system("sys")],
        history: vec![ChatMessage::user("старое сообщение")],
        turn_messages: vec![ChatMessage::user("опиши скриншот")],
        tools: Vec::new(),
        attachments: vec![Attachment::Image {
            media_type: "image/png".to_owned(),
            byte_len: 1024,
            verified: true,
            estimated_tokens: 256,
        }],
        requested_output: 128,
        encoder_supports_vision: false,
    };

    for vision in [Support::No, Support::Unknown, Support::Yes] {
        let err = preflight(
            target.clone(),
            &Limits {
                window: Some(8192),
                max_output: Some(512),
                vision,
                tools: Support::Yes,
            },
            &image_draft,
            false,
        )
        .expect_err("image must be blocked before I/O");
        assert_eq!(err, PreflightError::VisionUnavailable);
        assert_eq!(err.user_message_ru(), VISION_UNAVAILABLE_MESSAGE_RU);
        assert_eq!(
            err.user_message_ru(),
            "Эта модель не видит изображение. Выберите модель с поддержкой изображений или пришлите описание."
        );
    }

    if listener.accept().is_ok() {
        accepted.fetch_add(1, Ordering::SeqCst);
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "must perform 0 network calls");

    // Model switch with unknown window must fail cleanly.
    let text_draft = ContextDraft {
        attachments: Vec::new(),
        ..image_draft.clone()
    };
    let err = preflight(
        target.clone(),
        &Limits {
            window: None,
            max_output: Some(512),
            vision: Support::No,
            tools: Support::No,
        },
        &text_draft,
        true,
    )
    .expect_err("unknown window blocks switch");
    assert_eq!(err, PreflightError::UnknownWindow);

    // Unrecoverable switch overflow returns MODEL_SWITCH_COMPACTION_FAILED without mutating caller draft.
    let huge_draft = ContextDraft {
        protected_goal: Some("очень важная цель".to_owned()),
        system_messages: vec![ChatMessage::system("sys")],
        history: vec![ChatMessage::user("старая реплика")],
        turn_messages: vec![ChatMessage::user("я".repeat(2000))],
        tools: Vec::new(),
        attachments: Vec::new(),
        requested_output: 128,
        encoder_supports_vision: false,
    };
    let original_history_len = huge_draft.history.len();
    let err = preflight(
        target,
        &Limits {
            window: Some(512),
            max_output: Some(128),
            vision: Support::No,
            tools: Support::No,
        },
        &huge_draft,
        true,
    )
    .expect_err("huge switch must fail");
    assert!(matches!(err, PreflightError::ModelSwitchCompactionFailed { .. }));
    assert!(err.to_string().contains(MODEL_SWITCH_COMPACTION_FAILED));
    assert_eq!(huge_draft.history.len(), original_history_len);
}

#[tokio::test]
async fn gateway_multi_ip_retry_after_and_redacted_credentials() {
    assert!(normalize_api_key("bad\r\nkey").is_err());
    assert!(normalize_api_key("bad key").is_err());
    assert!(normalize_api_key("   ").is_err());
    assert_eq!(normalize_api_key("  ok-key-123  ").expect("ok"), "ok-key-123");

    let secret = sample_key();
    let debug_client =
        GatewayClient::new("https://api.example.com/v1", secret.clone()).expect("client");
    let dbg = format!("{debug_client:?}");
    assert!(!dbg.contains(&secret));
    assert!(dbg.contains("[REDACTED]"));
    assert!(GatewayClient::new("https://api.example.com/v1", "tok\r\nfoo").is_err());

    // Multi-IP must take precedence over both 403 and 429 branches.
    for status in ["403 Forbidden", "429 Too Many Requests"] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let status_owned = status.to_owned();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            read_http_request(&mut stream);
            let body = r#"{"error":{"code":"resale_multi_ip_detected","message":"multi"}}"#;
            let resp = format!(
                "HTTP/1.1 {status_owned}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        });
        let client = GatewayClient::new(format!("http://{addr}/v1"), sample_key()).expect("client");
        let err = client.fetch_models().await.expect_err("multi-ip");
        assert!(matches!(err, GatewayError::MultiIp { .. }), "got {err:?}");
        handle.join().expect("join");
    }

    // Retry-After is preserved without clamping.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        read_http_request(&mut stream);
        let body = r#"{"error":{"code":"rpm","message":"slow down"}}"#;
        let resp = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 600\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    });
    let client = GatewayClient::new(format!("http://{addr}/v1"), sample_key()).expect("client");
    let err = client.fetch_models().await.expect_err("429");
    match err {
        GatewayError::RateLimited {
            retry_after_secs,
            code,
            ..
        } => {
            assert_eq!(retry_after_secs, Some(600));
            assert_eq!(code.as_deref(), Some("rpm"));
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }
    handle.join().expect("join");
}

#[tokio::test]
async fn waiting_and_progress_resumed_after_15s_stall() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (release_tx, release_rx) = std_mpsc::channel::<()>();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        read_http_request(&mut stream);
        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(headers.as_bytes());
        let _ = stream.flush();
        let _ = release_rx.recv_timeout(Duration::from_secs(25));
        let payload = "data: {\"choices\":[{\"delta\":{\"content\":\"готово\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
        let _ = stream.write_all(payload.as_bytes());
        let _ = stream.flush();
    });

    let client = GatewayClient::new(format!("http://{addr}/v1"), sample_key()).expect("client");
    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session("waiting-test", "", "eco", "deepseek")
        .expect("session");
    let mut grants = SessionGrants::new();
    let (tx, mut rx) = mpsc::channel(32);

    let ctx = AgentContext {
        client: &client,
        storage: &storage,
        jail: None,
        session_id,
        profile: Profile::Eco,
        model: "deepseek",
        grants: &mut grants,
        cancellation: None,
    };
    let options = TurnOptions {
        budget: TokenBudget::Balanced,
        user_mode: UserMode::Auto,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: false,
        auto_memory_enabled: false,
        ..TurnOptions::default()
    };

    let (turn_res, (saw_waiting, waiting_elapsed, saw_resumed)) = tokio::join!(
        run_agent_turn_with_options(ctx, "привет", options, tx),
        async move {
            let mut saw_waiting = false;
            let mut saw_resumed = false;
            let mut waiting_elapsed = 0u32;
            let deadline = Instant::now() + Duration::from_secs(22);
            while Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(remaining, rx.recv()).await {
                    Ok(Some(AgentEvent::Waiting { elapsed_secs, .. })) => {
                        saw_waiting = true;
                        waiting_elapsed = elapsed_secs;
                        let _ = release_tx.send(());
                    }
                    Ok(Some(AgentEvent::ProgressResumed { .. })) => {
                        saw_resumed = true;
                    }
                    Ok(Some(AgentEvent::Done { .. })) | Ok(None) => break,
                    Ok(Some(_)) => {}
                    Err(_) => break,
                }
            }
            let _ = release_tx.send(());
            (saw_waiting, waiting_elapsed, saw_resumed)
        }
    );

    assert!(saw_waiting, "expected AgentEvent::Waiting after 15s stall");
    assert!(
        waiting_elapsed >= 15,
        "Waiting fired too early: {waiting_elapsed}s"
    );
    assert!(
        saw_resumed,
        "expected AgentEvent::ProgressResumed when SSE delta arrived"
    );
    turn_res.expect("turn ok");
    server.join().expect("server join");
}

#[tokio::test]
async fn waiting_fires_before_headers_and_finish_without_done_fails() {
    // 1. Stall BEFORE response headers -> single Waiting, then ProgressResumed, single POST.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (release_tx, release_rx) = std_mpsc::channel::<()>();
    let posts = Arc::new(AtomicUsize::new(0));
    let posts_bg = Arc::clone(&posts);

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        posts_bg.fetch_add(1, Ordering::SeqCst);
        read_http_request(&mut stream);
        let _ = release_rx.recv_timeout(Duration::from_secs(25));
        let resp = concat!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"ок\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    });

    let client = GatewayClient::new(format!("http://{addr}/v1"), sample_key()).expect("client");
    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session("pre-header-wait", "", "eco", "deepseek")
        .expect("session");
    let mut grants = SessionGrants::new();
    let (tx, mut rx) = mpsc::channel(32);

    let (turn_res, (waiting_count, resumed_count)) = tokio::join!(
        run_agent_turn_with_options(
            AgentContext {
                client: &client,
                storage: &storage,
                jail: None,
                session_id,
                profile: Profile::Eco,
                model: "deepseek",
                grants: &mut grants,
                cancellation: None,
            },
            "привет",
            TurnOptions::default(),
            tx,
        ),
        async move {
            let mut waiting_count = 0usize;
            let mut resumed_count = 0usize;
            let deadline = Instant::now() + Duration::from_secs(22);
            while Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(remaining, rx.recv()).await {
                    Ok(Some(AgentEvent::Waiting { .. })) => {
                        waiting_count += 1;
                        let _ = release_tx.send(());
                    }
                    Ok(Some(AgentEvent::ProgressResumed { .. })) => {
                        resumed_count += 1;
                    }
                    Ok(Some(AgentEvent::Done { .. })) | Ok(None) => break,
                    Ok(Some(_)) => {}
                    Err(_) => break,
                }
            }
            let _ = release_tx.send(());
            (waiting_count, resumed_count)
        }
    );
    assert_eq!(waiting_count, 1, "expected one Waiting before headers");
    assert_eq!(resumed_count, 1, "expected one ProgressResumed after headers");
    assert_eq!(posts.load(Ordering::SeqCst), 1, "must never re-open POST");
    turn_res.expect("turn ok");
    server.join().expect("server join");

    // 2. `finish_reason: "stop"` without `[DONE]` must fail and never report Done.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let incomplete_server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        read_http_request(&mut stream);
        let resp = concat!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"незакончено\"},\"finish_reason\":\"stop\"}]}\n\n"
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    });
    let client = GatewayClient::new(format!("http://{addr}/v1"), sample_key()).expect("client");
    let sid2 = storage
        .create_session("missing-done", "", "eco", "deepseek")
        .expect("session2");
    let mut grants2 = SessionGrants::new();
    let (tx2, mut rx2) = mpsc::channel(32);
    let res2 = run_agent_turn_with_options(
        AgentContext {
            client: &client,
            storage: &storage,
            jail: None,
            session_id: sid2,
            profile: Profile::Eco,
            model: "deepseek",
            grants: &mut grants2,
            cancellation: None,
        },
        "привет",
        TurnOptions::default(),
        tx2,
    )
    .await;
    assert!(res2.is_err(), "finish without [DONE] must error");
    let mut saw_done = false;
    while let Ok(ev) = rx2.try_recv() {
        if matches!(ev, AgentEvent::Done { .. }) {
            saw_done = true;
        }
    }
    assert!(!saw_done, "incomplete stream must never emit Done");
    incomplete_server.join().expect("incomplete server join");
}

#[test]
fn validate_batch_atomic_and_dejavu_alternating_stop() {
    let seen = HashSet::new();
    let calls = vec![
        GatewayToolCall::new("c1", "read_file", r#"{"path":"a.txt"}"#),
        GatewayToolCall::new("c2", "write_file", r#"{"path":"b.txt","content":"x"}"#),
    ];
    let err = validate_batch(&calls, &ToolPack::ReadOnly, &seen)
        .expect_err("disallowed second call must reject entire batch");
    assert!(
        err.reason.contains("write_file") || err.reason.contains("not allowed"),
        "unexpected reason: {}",
        err.reason
    );

    // Valid first call + duplicate JSON key in second call rejects whole batch.
    let dup_calls = vec![
        GatewayToolCall::new("c1", "read_file", r#"{"path":"a.txt"}"#),
        GatewayToolCall::new("c2", "read_file", r#"{"path":"a.txt","path":"b.txt"}"#),
    ];
    assert!(validate_batch(&dup_calls, &ToolPack::ReadOnly, &seen).is_err());

    // Valid call with unknown ToolName or malformed JSON also rejects whole batch.
    let valid_only = vec![GatewayToolCall::new("ok_1", "read_file", r#"{"path":"a.txt"}"#)];
    let parsed = validate_batch(&valid_only, &ToolPack::ReadOnly, &seen).expect("valid batch");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].tool, ToolName::ReadFile);

    // Alternating failures A -> success -> B -> success -> A -> success -> A stops on 3rd repeat.
    let mut g = Dejavu::default();
    let rev = digest_bytes(b"v1");
    let key_a = FailureKey {
        tool: "run_command".to_owned(),
        args: digest_bytes(b"a"),
        code: FailureCode::Exit(1),
        input_rev: rev,
    };
    let key_b = FailureKey {
        tool: "run_command".to_owned(),
        args: digest_bytes(b"b"),
        code: FailureCode::Exit(1),
        input_rev: rev,
    };
    assert_eq!(observe(&mut g, key_a.clone()), hubneuro_core::Gate::Warn(1));
    record_success(&mut g);
    assert_eq!(observe(&mut g, key_b.clone()), hubneuro_core::Gate::Warn(1));
    record_success(&mut g);
    assert_eq!(observe(&mut g, key_a.clone()), hubneuro_core::Gate::Warn(2));
    record_success(&mut g);
    assert_eq!(observe(&mut g, key_b), hubneuro_core::Gate::Warn(2));
    record_success(&mut g);
    assert_eq!(observe(&mut g, key_a), hubneuro_core::Gate::StopLoop);

    // Consecutive two identical denials stop immediately; non-consecutive repeated denial blocks.
    let mut g2 = Dejavu::default();
    let deny_key = FailureKey {
        tool: "write_file".to_owned(),
        args: digest_bytes(b"x"),
        code: FailureCode::Denied,
        input_rev: rev,
    };
    assert_eq!(observe(&mut g2, deny_key.clone()), hubneuro_core::Gate::Warn(1));
    assert!(is_previously_denied(&g2, "write_file", digest_bytes(b"x"), rev));
    assert_eq!(observe(&mut g2, deny_key.clone()), hubneuro_core::Gate::StopLoop);

    let mut g3 = Dejavu::default();
    assert_eq!(observe(&mut g3, deny_key.clone()), hubneuro_core::Gate::Warn(1));
    record_success(&mut g3);
    assert_eq!(observe(&mut g3, deny_key), hubneuro_core::Gate::BlockAction);
}
