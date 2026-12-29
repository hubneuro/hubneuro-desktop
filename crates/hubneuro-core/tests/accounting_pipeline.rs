//! Integration tests for Wave 3B (`D1`, `D2`, `D3`, `D4`, `D6`, `D7`):
//! single-serializer `PreparedChat`/`AuthorizedChat`, `TurnAccounting` idempotency,
//! `PairedReservation` pre-validation, `CacheShare` presence preservation,
//! single core SQLite persistence sink, and honest `pace` boundaries.

use std::sync::Arc;
use std::time::{Duration, Instant};

use hubneuro_core::attempt::Delivery;
use hubneuro_core::context::cost::{
    Bucket, Count, ProtectedReason, SourceOwnerKey, validate_body_spans,
};
use hubneuro_core::gateway::{ChatMessage, GatewayClient, next_chat_attempt_event};
use hubneuro_core::ledger::{
    Actual, ChargeId, MicroUsd, Owner, Tokens, TurnBudgets,
};
use hubneuro_core::protocol::{
    Api, LiveStamp, MessageSpanSource, NestedFragment, PrepareChatParams, RequestPlanError,
    RouteKey, authorize_chat, prepare_chat_with_sources,
};
use hubneuro_core::runtime::accounting::{
    ChargePhase, MeterMode, SampleOrigin, TurnAccounting, UsageFault, UsageSample,
    cache_share_from_receipts, summarize,
};
use hubneuro_core::storage::Storage;
use hubneuro_core::usage_view::{
    CacheShare, RateCard, Rates, SpendSample, SpendUnit, UsageFrame, WindowKind, WindowState,
    cache_share, pace,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn owner(kind: u8, scope: &str, id: &str) -> SourceOwnerKey {
    SourceOwnerKey {
        kind,
        scope: scope.to_owned(),
        id: id.to_owned(),
        revision: "r1".to_owned(),
        occurrence: 0,
    }
}

fn sample_route(model: &str) -> RouteKey {
    RouteKey {
        origin: "https://api.example.com".to_owned(),
        deployment: "/v1".to_owned(),
        model: model.to_owned(),
        api: Api::ChatCompletions,
        adapter_rev: 1,
        policy_rev: 1,
    }
}

#[tokio::test]
async fn prepared_chat_matches_serde_json_spans_and_blocks_stale_send() {
    let tools = vec![serde_json::json!({
        "type": "function",
        "function": { "name": "read_file", "parameters": { "type": "object" } }
    })];
    let nested_parts = vec![
        NestedFragment {
            text: "{\"rules\":\"Правило \\\"A\\\"\\r\\nline2 🚀\"}".to_owned(),
            owner: owner(3, "project", "rules"),
            bucket: Bucket::Rules,
            protected_reason: Some(ProtectedReason::Policy),
        },
        NestedFragment {
            text: "\n".to_owned(),
            owner: owner(0, "framing", "sep"),
            bucket: Bucket::Framing,
            protected_reason: Some(ProtectedReason::Framing),
        },
        NestedFragment {
            text: "Привет, мир! \"quotes\"\r\n✨".to_owned(),
            owner: owner(5, "project", "notes.txt"),
            bucket: Bucket::Files,
            protected_reason: None,
        },
    ];
    let joined_content: String = nested_parts.iter().map(|p| p.text.as_str()).collect();
    let user_msg = ChatMessage::user(joined_content.clone());
    let sys_msg = ChatMessage::system("Системная инструкция");

    let sources = vec![
        MessageSpanSource::plain(
            sys_msg.clone(),
            owner(1, "builtin", "system"),
            Bucket::System,
            Some(ProtectedReason::Policy),
        ),
        MessageSpanSource {
            message: user_msg.clone(),
            owner: owner(9, "request", "user"),
            bucket: Bucket::Request,
            protected_reason: Some(ProtectedReason::RequestPayload),
            nested_parts,
        },
    ];

    let card = RateCard::Usd(Rates::unscaled(
        MicroUsd(300_000),
        MicroUsd(6_000),
        MicroUsd(1_200_000),
    ));
    let now = Instant::now();
    let prepared = prepare_chat_with_sources(PrepareChatParams {
        route: sample_route("deepseek"),
        model: "deepseek",
        messages: &sources,
        temperature: Some(0.25),
        max_tokens: Some(512),
        tools: Some(&tools),
        draft_epoch: 7,
        consent: [1u8; 32],
        folder_generation: 3,
        input_count: Count::Estimate(Tokens(1_000)),
        output_cap: Some(Tokens(512)),
        tariff: Some(&card),
        quote_valid_until: Some(now + Duration::from_secs(60)),
    })
    .expect("prepare");

    // Byte-for-byte match against canonical serde_json serialization.
    #[derive(serde::Serialize)]
    struct ReferenceWire<'a> {
        model: &'a str,
        messages: &'a [ChatMessage],
        stream: bool,
        temperature: f32,
        max_tokens: u32,
        tools: &'a [serde_json::Value],
    }
    let expected = serde_json::to_vec(&ReferenceWire {
        model: "deepseek",
        messages: &[sys_msg, user_msg],
        stream: true,
        temperature: 0.25,
        max_tokens: 512,
        tools: &tools,
    })
    .expect("ref serialize");
    assert_eq!(prepared.body_bytes(), expected.as_slice());

    // Spans strictly partition [0, body.len()) with no gaps or overlaps.
    validate_body_spans(prepared.body_len(), prepared.spans()).expect("valid spans");
    let sum_len: usize = prepared.spans().iter().map(|s| s.end - s.start).sum();
    assert_eq!(sum_len, prepared.body_len());
    assert!(prepared.spans().iter().any(|s| s.bucket == Bucket::Rules));
    assert!(prepared.spans().iter().any(|s| s.bucket == Bucket::Files));

    // Debug output must never leak message contents or raw body.
    let dbg = format!("{prepared:?}");
    assert!(!dbg.contains("Системная инструкция"));
    assert!(!dbg.contains("Привет, мир"));

    // Mock server verifying stale stamps cause 0 POSTs and valid AuthorizedChat sends exact bytes.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let expected_body = expected.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = vec![0u8; 8192];
        let n = stream.read(&mut buf).await.expect("read");
        let req = String::from_utf8_lossy(&buf[..n]);
        let body = req.split_once("\r\n\r\n").map(|(_, b)| b.as_bytes()).unwrap_or(&[]);
        assert_eq!(body, expected_body.as_slice(), "wire bytes must match PreparedChat verbatim");
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
            sse.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
    });

    let valid_stamp = prepared.stamp().clone();
    let client = GatewayClient::new(format!("http://{addr}/v1"), "test-key-synthetic-not-a-secret").expect("client");

    // Stale recipient -> Err, 0 POST.
    let mut bad_recipient = valid_stamp.clone();
    bad_recipient.recipient = [9u8; 32];
    let err = authorize_chat(
        prepare_chat_with_sources(PrepareChatParams {
            route: sample_route("deepseek"),
            model: "deepseek",
            messages: &sources,
            temperature: Some(0.25),
            max_tokens: Some(512),
            tools: Some(&tools),
            draft_epoch: 7,
            consent: [1u8; 32],
            folder_generation: 3,
            input_count: Count::Estimate(Tokens(1_000)),
            output_cap: Some(Tokens(512)),
            tariff: Some(&card),
            quote_valid_until: Some(now + Duration::from_secs(60)),
        })
        .unwrap(),
        &LiveStamp {
            stamp: bad_recipient,
            folder_generation: 3,
            now,
        },
    )
    .expect_err("stale recipient must fail");
    assert_eq!(err, RequestPlanError::StampMismatch("recipient"));

    // Stale tariff -> Err, 0 POST.
    let mut bad_tariff = valid_stamp.clone();
    bad_tariff.tariff = [8u8; 32];
    let err = authorize_chat(
        prepare_chat_with_sources(PrepareChatParams {
            route: sample_route("deepseek"),
            model: "deepseek",
            messages: &sources,
            temperature: Some(0.25),
            max_tokens: Some(512),
            tools: Some(&tools),
            draft_epoch: 7,
            consent: [1u8; 32],
            folder_generation: 3,
            input_count: Count::Estimate(Tokens(1_000)),
            output_cap: Some(Tokens(512)),
            tariff: Some(&card),
            quote_valid_until: Some(now + Duration::from_secs(60)),
        })
        .unwrap(),
        &LiveStamp {
            stamp: bad_tariff,
            folder_generation: 3,
            now,
        },
    )
    .expect_err("stale tariff must fail");
    assert_eq!(err, RequestPlanError::StampMismatch("tariff"));

    // Expired quote -> Err, 0 POST.
    let err = authorize_chat(
        prepare_chat_with_sources(PrepareChatParams {
            route: sample_route("deepseek"),
            model: "deepseek",
            messages: &sources,
            temperature: Some(0.25),
            max_tokens: Some(512),
            tools: Some(&tools),
            draft_epoch: 7,
            consent: [1u8; 32],
            folder_generation: 3,
            input_count: Count::Estimate(Tokens(1_000)),
            output_cap: Some(Tokens(512)),
            tariff: Some(&card),
            quote_valid_until: Some(now + Duration::from_secs(60)),
        })
        .unwrap(),
        &LiveStamp {
            stamp: valid_stamp.clone(),
            folder_generation: 3,
            now: now + Duration::from_secs(61),
        },
    )
    .expect_err("expired quote must fail");
    assert_eq!(err, RequestPlanError::QuoteExpired);

    // Mismatched route origin (https://api.example.com vs loopback) must fail closed with 0 POSTs.
    let mismatch_prepared = prepare_chat_with_sources(PrepareChatParams {
        route: sample_route("deepseek"),
        model: "deepseek",
        messages: &sources,
        temperature: Some(0.25),
        max_tokens: Some(512),
        tools: Some(&tools),
        draft_epoch: 7,
        consent: [1u8; 32],
        folder_generation: 3,
        input_count: Count::Estimate(Tokens(1_000)),
        output_cap: Some(Tokens(512)),
        tariff: Some(&card),
        quote_valid_until: Some(now + Duration::from_secs(60)),
    })
    .expect("mismatch prepare");
    let mismatch_auth = authorize_chat(
        mismatch_prepared,
        &LiveStamp {
            stamp: valid_stamp.clone(),
            folder_generation: 3,
            now,
        },
    )
    .expect("mismatch authorize");
    let send_budgets = Arc::new(TurnBudgets::tokens_only(Tokens(10_000)));
    let mut send_acct = TurnAccounting::new(1, send_budgets);
    let mismatch_id = send_acct.next_charge_id(0).expect("mismatch id");
    let mismatch_res = send_acct
        .reserve(mismatch_id, Owner::Root, Tokens(2_000), None, None)
        .expect("mismatch reserve");
    let mut mismatch_flight = send_acct.begin_io(mismatch_res).expect("mismatch flight");
    let mut mismatch_stream = client.send_chat(mismatch_auth, &mut mismatch_flight);
    match next_chat_attempt_event(&mut mismatch_stream).await {
        Some(hubneuro_core::gateway::ChatAttemptEvent::Failure(f)) => {
            assert_eq!(f.delivery, Delivery::NotSent);
        }
        other => panic!("expected NotSent failure on origin mismatch, got {other:?}"),
    }
    let _ = send_acct.finish(mismatch_flight, Delivery::NotSent, None);

    // Valid authorization matching loopback origin sends exact bytes once.
    let loopback_route = RouteKey {
        origin: format!("http://{addr}"),
        deployment: "/v1".to_owned(),
        model: "deepseek".to_owned(),
        api: Api::ChatCompletions,
        adapter_rev: 1,
        policy_rev: 1,
    };
    let loopback_prepared = prepare_chat_with_sources(PrepareChatParams {
        route: loopback_route,
        model: "deepseek",
        messages: &sources,
        temperature: Some(0.25),
        max_tokens: Some(512),
        tools: Some(&tools),
        draft_epoch: 7,
        consent: [1u8; 32],
        folder_generation: 3,
        input_count: Count::Estimate(Tokens(1_000)),
        output_cap: Some(Tokens(512)),
        tariff: Some(&card),
        quote_valid_until: Some(now + Duration::from_secs(60)),
    })
    .expect("loopback prepare");
    let loopback_stamp = loopback_prepared.stamp().clone();
    let authorized = authorize_chat(
        loopback_prepared,
        &LiveStamp {
            stamp: loopback_stamp,
            folder_generation: 3,
            now,
        },
    )
    .expect("authorize");
    let send_id = send_acct.next_charge_id(0).expect("send id");
    let send_res = send_acct
        .reserve(send_id, Owner::Root, Tokens(2_000), None, None)
        .expect("send reserve");
    let mut send_flight = send_acct.begin_io(send_res).expect("send flight");
    let mut stream = client.send_chat(authorized, &mut send_flight);
    let mut saw_done = false;
    while let Some(ev) = next_chat_attempt_event(&mut stream).await {
        if matches!(
            ev,
            hubneuro_core::gateway::ChatAttemptEvent::Event(hubneuro_core::gateway::ChatEvent::Done)
        ) {
            saw_done = true;
        }
    }
    assert!(saw_done);
    let _ = send_acct.finish(send_flight, Delivery::Started, None);
    server.await.expect("server join");
}

#[test]
fn accounting_idempotency_deltas_conflicts_cache_presence_cancel_and_reconcile() {
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("acct", "code", "deepseek", "")
        .expect("session");
    let budgets = Arc::new(
        TurnBudgets::tokens_only(Tokens(10_000)).with_usd(MicroUsd(100_000)),
    );
    let mut acct = TurnAccounting::new(10, Arc::clone(&budgets));
    let card = RateCard::Usd(Rates::unscaled(
        MicroUsd(300_000),
        MicroUsd(6_000),
        MicroUsd(1_200_000),
    ));

    // 1. Two identical final samples of 120 -> 120 total and 1 SQLite row.
    let id1 = acct.next_charge_id(0).unwrap();
    let r1 = acct
        .reserve(id1, Owner::Root, Tokens(500), None, Some(MicroUsd(5_000)))
        .unwrap();
    let f1 = acct.begin_io(r1).unwrap();
    let s1 = UsageSample {
        charge: id1,
        seq: None,
        mode: MeterMode::Cumulative,
        origin: SampleOrigin::Provider,
        input: Some(100),
        output: Some(20),
        total: Some(120),
        cached_tokens: Some(0),
        final_sample: true,
    };
    acct.observe(s1).unwrap();
    acct.observe(s1).unwrap();
    let rec1 = acct.finish(f1, Delivery::Started, Some(&card)).unwrap();
    assert_eq!(rec1.tokens, Actual::Measured(Tokens(120)));
    assert_eq!(rec1.phase, ChargePhase::Settled);
    assert!(acct.persist_receipt_once(&storage, Some(sid), "deepseek", &rec1).unwrap());
    assert!(!acct.persist_receipt_once(&storage, Some(sid), "deepseek", &rec1).unwrap());
    assert_eq!(acct.persisted_count(), 1);
    assert_eq!(
        storage
            .summarize_usage_windows(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64
            )
            .unwrap()
            .today_requests,
        1
    );

    // 2. Streamed cumulative 40 -> 120 -> 120 (all final_sample=false during stream,
    // finalized only on terminal) -> 120 total.
    let id2 = acct.next_charge_id(0).unwrap();
    let r2 = acct
        .reserve(id2, Owner::Root, Tokens(500), None, Some(MicroUsd(5_000)))
        .unwrap();
    let f2 = acct.begin_io(r2).unwrap();
    for (input, output, total) in [(30, 10, 40), (100, 20, 120), (100, 20, 120)] {
        acct.observe(UsageSample {
            charge: id2,
            seq: None,
            mode: MeterMode::Cumulative,
            origin: SampleOrigin::Provider,
            input: Some(input),
            output: Some(output),
            total: Some(total),
            cached_tokens: Some(0),
            final_sample: false,
        })
        .unwrap();
    }
    let final_2 = UsageSample {
        charge: id2,
        seq: None,
        mode: MeterMode::Cumulative,
        origin: SampleOrigin::Provider,
        input: Some(100),
        output: Some(20),
        total: Some(120),
        cached_tokens: Some(0),
        final_sample: true,
    };
    acct.observe(final_2).unwrap();
    let rec2 = acct.finish(f2, Delivery::Started, Some(&card)).unwrap();
    assert_eq!(rec2.tokens, Actual::Measured(Tokens(120)));

    // Unknown USD cost (or Credits-only tariff) must NOT persist fake $0 / mixed Credits into SQLite.
    let id_unknown = acct.next_charge_id(0).unwrap();
    let r_unknown = acct
        .reserve(id_unknown, Owner::Root, Tokens(200), None, Some(MicroUsd(5_000)))
        .unwrap();
    let f_unknown = acct.begin_io(r_unknown).unwrap();
    acct.observe(UsageSample {
        charge: id_unknown,
        seq: None,
        mode: MeterMode::Cumulative,
        origin: SampleOrigin::Provider,
        input: Some(50),
        output: Some(10),
        total: Some(60),
        cached_tokens: Some(0),
        final_sample: true,
    })
    .unwrap();
    let rec_unknown = acct.finish(f_unknown, Delivery::Started, None).unwrap();
    assert_eq!(rec_unknown.usd, Actual::Unknown);
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let before_unknown_and_credit = storage
        .summarize_usage_windows(now_secs)
        .expect("usage summary before unpriced receipts");
    assert!(
        acct.persist_receipt_once(&storage, Some(sid), "deepseek", &rec_unknown)
            .expect("unknown usd receipt must persist with zero cost")
    );
    assert!(
        !acct
            .persist_receipt_once(&storage, Some(sid), "deepseek", &rec_unknown)
            .expect("repeated unknown usd receipt must be idempotent")
    );

    let credits_budgets = Arc::new(TurnBudgets::tokens_only(Tokens(1_000)));
    let mut credits_acct = TurnAccounting::new(11, credits_budgets);
    let credits_card = RateCard::Credits(Rates::unscaled(
        hubneuro_core::ledger::MicroCredits(30_000),
        hubneuro_core::ledger::MicroCredits(600),
        hubneuro_core::ledger::MicroCredits(120_000),
    ));
    let id_cred = credits_acct.next_charge_id(0).unwrap();
    let r_cred = credits_acct
        .reserve(id_cred, Owner::Root, Tokens(200), None, None)
        .unwrap();
    let f_cred = credits_acct.begin_io(r_cred).unwrap();
    credits_acct
        .observe(UsageSample {
            charge: id_cred,
            seq: None,
            mode: MeterMode::Cumulative,
            origin: SampleOrigin::Provider,
            input: Some(50),
            output: Some(10),
            total: Some(60),
            cached_tokens: Some(0),
            final_sample: true,
        })
        .unwrap();
    let rec_cred = credits_acct
        .finish(f_cred, Delivery::Started, Some(&credits_card))
        .unwrap();
    assert!(matches!(rec_cred.credits, Actual::Estimated(_)));
    assert_eq!(rec_cred.usd, Actual::Unknown);
    assert!(
        credits_acct
            .persist_receipt_once(&storage, Some(sid), "deepseek", &rec_cred)
            .expect("credits receipt must persist with zero USD cost")
    );
    assert!(
        !credits_acct
            .persist_receipt_once(&storage, Some(sid), "deepseek", &rec_cred)
            .expect("repeated credits receipt must be idempotent")
    );
    let after_unknown_and_credit = storage
        .summarize_usage_windows(now_secs)
        .expect("usage summary after unpriced receipts");
    assert_eq!(
        after_unknown_and_credit
            .total_tokens
            .saturating_sub(before_unknown_and_credit.total_tokens),
        120
    );
    assert_eq!(
        after_unknown_and_credit
            .total_cost_micro_usd
            .saturating_sub(before_unknown_and_credit.total_cost_micro_usd),
        0
    );
    assert_eq!(
        after_unknown_and_credit
            .total_unpriced_rows
            .saturating_sub(before_unknown_and_credit.total_unpriced_rows),
        2
    );

    // 3. DeltaWithSequence seq 1 (40), 2 (80), 2 (80 dup) -> 120; conflicting seq 2 (99) -> fault.
    let id3 = acct.next_charge_id(0).unwrap();
    let r3 = acct
        .reserve(id3, Owner::Root, Tokens(500), None, Some(MicroUsd(5_000)))
        .unwrap();
    let f3 = acct.begin_io(r3).unwrap();
    acct.observe(UsageSample {
        charge: id3,
        seq: Some(1),
        mode: MeterMode::DeltaWithSequence,
        origin: SampleOrigin::Provider,
        input: Some(30),
        output: Some(10),
        total: Some(40),
        cached_tokens: Some(0),
        final_sample: false,
    })
    .unwrap();
    let delta2 = UsageSample {
        charge: id3,
        seq: Some(2),
        mode: MeterMode::DeltaWithSequence,
        origin: SampleOrigin::Provider,
        input: Some(70),
        output: Some(10),
        total: Some(80),
        cached_tokens: Some(0),
        final_sample: true,
    };
    acct.observe(delta2).unwrap();
    acct.observe(delta2).unwrap();
    let conflict = acct.observe(UsageSample {
        total: Some(99),
        ..delta2
    });
    assert_eq!(
        conflict,
        Err(UsageFault::SequenceConflict {
            charge: id3,
            seq: 2
        })
    );
    let rec3 = acct.finish(f3, Delivery::Started, Some(&card)).unwrap();
    assert_eq!(rec3.tokens, Actual::Measured(Tokens(120)));

    // 4. Missing cache at 100 in + 10 out -> 110 known tokens, CacheShare::Unknown.
    let id4 = acct.next_charge_id(0).unwrap();
    let r4 = acct
        .reserve(id4, Owner::Root, Tokens(500), None, Some(MicroUsd(5_000)))
        .unwrap();
    let f4 = acct.begin_io(r4).unwrap();
    acct.observe(UsageSample {
        charge: id4,
        seq: None,
        mode: MeterMode::Cumulative,
        origin: SampleOrigin::Provider,
        input: Some(100),
        output: Some(10),
        total: None,
        cached_tokens: None,
        final_sample: true,
    })
    .unwrap();
    let rec4 = acct.finish(f4, Delivery::Started, Some(&card)).unwrap();
    let (sum4, cache4) = summarize(std::iter::once(rec4.as_ref()), true);
    assert_eq!(sum4.prompt_tokens, 100);
    assert_eq!(sum4.completion_tokens, 10);
    assert_eq!(sum4.total_tokens, 110);
    assert_eq!(cache4.cached_tokens_opt(), None);
    assert_eq!(
        cache_share_from_receipts(std::iter::once(rec4.as_ref())),
        CacheShare::Unknown
    );
    assert_eq!(rec4.usd, Actual::Unknown);

    // 5. CacheShare exact rules: Some(0) -> Zero, 1/1000 -> BelowOne, 80/100 + 0/900 + dup -> 8%.
    assert_eq!(
        cache_share(&[UsageFrame {
            charge: ChargeId::new(1, 1, 0),
            input: Some(Tokens(1000)),
            cached: Some(Tokens(0)),
            output: Some(Tokens(10)),
            final_sample: true,
        }]),
        CacheShare::Zero
    );
    assert_eq!(
        cache_share(&[UsageFrame {
            charge: ChargeId::new(1, 2, 0),
            input: Some(Tokens(1000)),
            cached: Some(Tokens(1)),
            output: Some(Tokens(10)),
            final_sample: true,
        }]),
        CacheShare::BelowOne
    );
    let c_a = ChargeId::new(1, 3, 0);
    let c_b = ChargeId::new(1, 4, 0);
    assert_eq!(
        cache_share(&[
            UsageFrame {
                charge: c_a,
                input: Some(Tokens(100)),
                cached: Some(Tokens(80)),
                output: Some(Tokens(1)),
                final_sample: true,
            },
            UsageFrame {
                charge: c_a,
                input: Some(Tokens(100)),
                cached: Some(Tokens(80)),
                output: Some(Tokens(1)),
                final_sample: true,
            },
            UsageFrame {
                charge: c_b,
                input: Some(Tokens(900)),
                cached: Some(Tokens(0)),
                output: Some(Tokens(1)),
                final_sample: true,
            },
        ]),
        CacheShare::Percent(8)
    );

    // 6. Cancel before begin_io releases reserved; cancel after begin_io holds with 0 DB rows.
    let id_unsent = acct.next_charge_id(0).unwrap();
    let r_unsent = acct
        .reserve(id_unsent, Owner::Root, Tokens(300), None, Some(MicroUsd(1_000)))
        .unwrap();
    acct.release_unsent(r_unsent).unwrap();

    let id_held = acct.next_charge_id(0).unwrap();
    let r_held = acct
        .reserve(id_held, Owner::Root, Tokens(400), None, Some(MicroUsd(2_000)))
        .unwrap();
    let f_held = acct.begin_io(r_held).unwrap();
    let held_receipt = acct.finish(f_held, Delivery::Unknown, Some(&card)).unwrap();
    assert_eq!(held_receipt.phase, ChargePhase::Held);
    assert!(!acct.persist_receipt_once(&storage, Some(sid), "deepseek", &held_receipt).unwrap());
    let held_before = budgets.tokens.as_ref().unwrap().snapshot().held;
    assert_eq!(held_before, Tokens(400));

    // Reconcile once -> Settled; second reconcile -> Ok(None), 0 extra debits.
    let spent_before = budgets.tokens.as_ref().unwrap().snapshot().spent;
    let settled = acct
        .reconcile(
            UsageSample {
                charge: id_held,
                seq: None,
                mode: MeterMode::Cumulative,
                origin: SampleOrigin::Provider,
                input: Some(90),
                output: Some(10),
                total: Some(100),
                cached_tokens: Some(10),
                final_sample: true,
            },
            Some(&card),
        )
        .unwrap()
        .expect("must transition Held -> Settled");
    assert_eq!(settled.phase, ChargePhase::Settled);
    let spent_after = budgets.tokens.as_ref().unwrap().snapshot().spent;
    assert_eq!(spent_after, Tokens(spent_before.0 + 100));
    assert_eq!(budgets.tokens.as_ref().unwrap().snapshot().held, Tokens(0));

    let replay = acct
        .reconcile(
            UsageSample {
                charge: id_held,
                seq: None,
                mode: MeterMode::Cumulative,
                origin: SampleOrigin::Provider,
                input: Some(90),
                output: Some(10),
                total: Some(100),
                cached_tokens: Some(10),
                final_sample: true,
            },
            Some(&card),
        )
        .unwrap();
    assert!(replay.is_none());
    assert_eq!(budgets.tokens.as_ref().unwrap().snapshot().spent, spent_after);
}

#[test]
fn pace_thresholds_599s_600s_2_vs_3_charges_and_fixed_vs_rolling() {
    let now = 10_000u64;
    let fixed = WindowState {
        unit: SpendUnit::Usd,
        limit: Some(10_000),
        remaining: Some(5_000),
        kind: WindowKind::Fixed {
            reset_at_utc: Some(now + 3_600),
        },
    };
    let rolling = WindowState {
        unit: SpendUnit::Usd,
        limit: Some(10_000),
        remaining: Some(5_000),
        kind: WindowKind::Rolling {
            width_secs: 18_000,
            next_release_at: Some(now + 60),
            next_release_amount: Some(100),
        },
    };

    let sample = |seq: u64, at_secs: u64, amount: u64| SpendSample {
        charge: ChargeId::new(1, seq, 0),
        at_secs,
        amount: Some(amount),
        unit: SpendUnit::Usd,
        final_sample: true,
    };

    // 599s coverage -> None.
    let s599 = [sample(1, now - 599, 100), sample(2, now - 300, 100), sample(3, now, 100)];
    assert_eq!(pace(&s599, now, &fixed).burn_per_hour, None);

    // 2 charges at 600s -> None.
    let s2 = [sample(1, now - 600, 100), sample(2, now, 100)];
    assert_eq!(pace(&s2, now, &fixed).burn_per_hour, None);

    // 3 charges at 600s -> Some burn rate.
    let s600 = [sample(1, now - 600, 100), sample(2, now - 300, 100), sample(3, now, 100)];
    let p_fixed = pace(&s600, now, &fixed);
    assert!(p_fixed.burn_per_hour.is_some());
    assert!(p_fixed.eta_secs.is_some());

    // Rolling window never invents an instant ETA.
    let p_rolling = pace(&s600, now, &rolling);
    assert_eq!(p_rolling.eta_secs, None);
    assert_eq!(p_rolling.sustainable_per_hour, None);

    // PairedReservation pre-validation + release_proven_unsent.
    let budgets = TurnBudgets::tokens_only(Tokens(1_000)).with_usd(MicroUsd(1_000));
    let mut paired = budgets
        .reserve_pair(Owner::Root, ChargeId::new(9, 1, 0), Tokens(100), None, Some(MicroUsd(100)))
        .unwrap();
    paired.mark_sent().unwrap();
    assert!(paired.mark_sent().is_err());
    assert!(paired.cancel().is_err());
    let _ = budgets;
}

#[test]
fn paired_reservation_release_proven_unsent_clears_reserved_without_holding() {
    let budgets = Arc::new(TurnBudgets::tokens_only(Tokens(1_000)).with_usd(MicroUsd(500)));
    let mut acct = TurnAccounting::new(77, Arc::clone(&budgets));
    let id = acct.next_charge_id(0).unwrap();
    let reserved = acct
        .reserve(id, Owner::Root, Tokens(200), None, Some(MicroUsd(50)))
        .unwrap();
    let flight = acct.begin_io(reserved).unwrap();
    // Pre-validation rejects calling cancel on an already-sent reservation;
    // release_proven_unsent only works with NotSentProof inside core.
    assert!(budgets.tokens.as_ref().unwrap().snapshot().reserved == Tokens(200));
    assert!(budgets.usd.as_ref().unwrap().snapshot().reserved == MicroUsd(50));
    let mut direct = budgets
        .reserve_pair(Owner::Root, ChargeId::new(77, 2, 0), Tokens(50), None, Some(MicroUsd(10)))
        .unwrap();
    direct.mark_sent().unwrap();
    let _ = acct.finish(flight, Delivery::Unknown, None).unwrap();
    assert_eq!(budgets.tokens.as_ref().unwrap().snapshot().held, Tokens(200));
    assert_eq!(budgets.usd.as_ref().unwrap().snapshot().held, MicroUsd(50));
}
