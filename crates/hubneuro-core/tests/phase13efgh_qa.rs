//! End-to-end offline integration checks for Phase 13E–13H core modules
//! (`SQLite v9`, `#![forbid(unsafe_code)]`, zero network calls).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use hubneuro_core::context::file_ops::{Proof, rebuild};
use hubneuro_core::context::handoff::{
    Artifact, ExploreBranch, ExploreExit, MAX_RELAY_BYTES, RelayConsent, ResumeError,
    finish_explore, prepare_relay, render_continuity_preview, start_relay, TargetBaseRev,
};
use hubneuro_core::protocol::responses::{
    Effort, OpaqueResponsesState, ResponsesProtocolError, ResponsesSseDecoder, ResponsesTerminal,
    RouteCapability, check_response_model_match, effective_window, validate_effort,
};
use hubneuro_core::protocol::{Api, RouteKey};
use hubneuro_core::security::{Rev, WorkspaceJail, digest_bytes, digest_to_hex};
use hubneuro_core::storage::{NewCheckpointFile, Storage};
use hubneuro_core::text_review::{LanguageIntent, TextIssue, review_prose};
use hubneuro_core::verify::mocktrap::{TestLanguage, TestRisk, blocks_verified, compare_tests};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hubneuro-13efgh-{label}-{nanos}"));
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn responses_route(model: &str) -> RouteKey {
    RouteKey {
        origin: "https://api.example.com/v1".to_owned(),
        deployment: "default".to_owned(),
        model: model.to_owned(),
        api: Api::Responses,
        adapter_rev: 1,
        policy_rev: 1,
    }
}

#[test]
fn phase13f_continuity_marks_missing_after_hash_unconfirmed_and_undone_historical() {
    let dir = temp_dir("13f");
    let file = dir.join("app.txt");
    fs::write(&file, b"after-v1").expect("write");
    let jail = WorkspaceJail::new(&dir).expect("jail");
    let db = Storage::in_memory().expect("db");
    let sid = db
        .create_session("Тест 13F", &dir.to_string_lossy(), "Code", "deepseek")
        .expect("session");

    // Checkpoint 1: missing after_sha256 -> Unconfirmed (never inferred delete).
    let _cp1 = db
        .create_checkpoint(
            sid,
            1,
            "missing hash",
            &[NewCheckpointFile::existing("app.txt", b"before-v1".to_vec())],
        )
        .expect("cp1");

    // Checkpoint 2: confirmed write then undone -> Historical.
    let cp2 = db
        .create_checkpoint(
            sid,
            2,
            "undone write",
            &[NewCheckpointFile::existing("other.txt", b"old".to_vec())],
        )
        .expect("cp2");
    db.update_checkpoint_file_after_checked(
        cp2,
        "other.txt",
        &digest_to_hex(&digest_bytes(b"new")),
        1,
        1,
    )
    .expect("after");
    assert!(db.mark_checkpoint_undone(cp2).expect("undo"));

    let cont = rebuild(&db, &jail, sid, 50).expect("rebuild");
    assert_eq!(cont.ops.len(), 2);
    assert!(
        cont.ops
            .iter()
            .any(|o| o.rel.as_path() == std::path::Path::new("app.txt")
                && o.proof == Proof::Unconfirmed)
    );
    assert!(
        cont.ops
            .iter()
            .any(|o| o.rel.as_path() == std::path::Path::new("other.txt")
                && o.proof == Proof::Historical)
    );

    let preview = render_continuity_preview(&cont, "Продолжить проверку");
    assert!(preview.contains("Continuity v1"));
    assert!(!preview.contains("CONTINUITY.md"));

    // Explore blocks mutating tools, caps budget at 1/4, keeps spend on discard.
    let mut branch = ExploreBranch::start(1_000, Vec::new());
    assert!(branch.authorize_tool("read_file").is_ok());
    assert!(matches!(
        branch.authorize_tool("run_command"),
        Err(ResumeError::ToolForbidden(_))
    ));
    branch.record_spend(250).expect("within quarter");
    assert!(branch.record_spend(1).is_err());
    let (spent, parcel) = finish_explore(&branch, ExploreExit::Discard, &jail).expect("discard");
    assert_eq!(spent, 250);
    assert!(parcel.is_none());

    // Relay refuses stale base revision and disables auto memory/external skills.
    let rev_now = Rev::Present(digest_bytes(b"after-v1"));
    let relay = prepare_relay(
        Artifact::File {
            rel: PathBuf::from("app.txt"),
            rev: rev_now,
        },
        &jail,
    )
    .expect("relay");
    let consent = RelayConsent::approve(&relay);
    let turn = start_relay(relay.clone(), "Новый чистый шаг", consent.clone(), &jail).expect("ok");
    assert!(!turn.auto_memory_enabled);
    assert!(!turn.auto_external_skills_enabled);
    assert!(turn.host_rules_enabled);

    fs::write(&file, b"drifted").expect("drift");
    assert!(matches!(
        start_relay(relay, "Снова", consent, &jail),
        Err(ResumeError::BaseConflict(_))
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase13g_responses_strict_terminal_and_opaque_route_isolation() {
    let mut dec = ResponsesSseDecoder::new();
    dec.push_data(
        Some("response.output_item.done"),
        r#"{"type":"response.output_item.done","response_id":"r1","output_index":0,"item":{"type":"function_call","id":"i1","call_id":"c1","name":"read_file","arguments":"{}"}}"#,
    )
    .expect("item");
    dec.push_data(None, "[DONE]").expect("done");
    assert_eq!(
        dec.finish(),
        Err(ResponsesProtocolError::MissingCompletedTerminal)
    );

    let mut ok = ResponsesSseDecoder::new();
    ok.push_data(
        Some("response.created"),
        r#"{"type":"response.created","response":{"id":"r2","model":"m1"}}"#,
    )
    .expect("created");
    ok.push_data(
        Some("response.output_text.delta"),
        r#"{"type":"response.output_text.delta","response_id":"r2","delta":"ok"}"#,
    )
    .expect("delta");
    ok.push_data(
        Some("response.completed"),
        r#"{"type":"response.completed","response":{"id":"r2","model":"m1","status":"completed","output":[]}}"#,
    )
    .expect("completed");
    assert!(matches!(
        ok.finish(),
        Ok(ResponsesTerminal::Completed { response_id, text, calls, .. })
            if response_id == "r2" && text == "ok" && calls.is_empty()
    ));

    let mut opaque = OpaqueResponsesState::new(responses_route("m1"));
    opaque
        .set_for_route(&responses_route("m1"), Some("r2".into()), b"BLOB".to_vec())
        .expect("store");
    assert!(!format!("{opaque:?}").contains("BLOB"));
    assert!(
        opaque
            .set_for_route(&responses_route("m2"), Some("r3".into()), b"NEW".to_vec())
            .is_err()
    );
    assert_eq!(opaque.encrypted_len(), 0);
    assert_eq!(opaque.previous_response_id(), None);

    let cap = RouteCapability {
        model_window: Some(1_000_000),
        configured_cap: Some(400_000),
        accepted_cap: Some(320_000),
        allowed_effort: vec![Effort::Low, Effort::Medium],
        max_rounds: Some(16),
    };
    assert_eq!(effective_window(&cap), Ok(Some(320_000)));
    assert!(validate_effort(&cap, Some(Effort::High)).is_err());
}

#[test]
fn phase13g_responses_completed_calls_terminals_and_protocol_errors() {
    // Completed stream with a valid function call emitted only by response.completed.
    let mut tool = ResponsesSseDecoder::new();
    tool.push_data(
        Some("response.created"),
        r#"{"type":"response.created","sequence_number":1,"response":{"id":"rt","model":"m1"}}"#,
    )
    .expect("created");
    tool.push_data(
        Some("response.output_item.added"),
        r#"{"type":"response.output_item.added","sequence_number":2,"response_id":"rt","output_index":0,"item":{"type":"function_call","id":"item-1","call_id":"call-1","name":"read_file","arguments":""}}"#,
    )
    .expect("item added");
    tool.push_data(
        Some("response.function_call_arguments.delta"),
        r#"{"type":"response.function_call_arguments.delta","sequence_number":3,"response_id":"rt","output_index":0,"item_id":"item-1","call_id":"call-1","delta":"{\"path\":"}"#,
    )
    .expect("delta 1");
    tool.push_data(
        Some("response.function_call_arguments.delta"),
        r#"{"type":"response.function_call_arguments.delta","sequence_number":4,"response_id":"rt","output_index":0,"item_id":"item-1","call_id":"call-1","delta":"\"README.md\"}"}"#,
    )
    .expect("delta 2");
    assert!(tool.observed_output());
    tool.push_data(
        Some("response.completed"),
        r#"{"type":"response.completed","sequence_number":5,"response":{"id":"rt","model":"m1","status":"completed","output":[{"type":"function_call","id":"item-1","call_id":"call-1","name":"read_file","arguments":"{\"path\":\"README.md\"}"}]}}"#,
    )
    .expect("completed");
    match tool.finish().expect("terminal") {
        ResponsesTerminal::Completed {
            response_id,
            model,
            calls,
            ..
        } => {
            assert_eq!(response_id, "rt");
            assert_eq!(model.as_deref(), Some("m1"));
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].id, "call-1");
            assert_eq!(calls[0].name, "read_file");
            assert_eq!(calls[0].arguments, r#"{"path":"README.md"}"#);
        }
        other => panic!("unexpected terminal: {other:?}"),
    }

    // Explicit non-success terminals do not emit calls.
    let mut incomplete = ResponsesSseDecoder::new();
    incomplete
        .push_data(
            Some("response.created"),
            r#"{"type":"response.created","response":{"id":"ri","model":"m1"}}"#,
        )
        .expect("created");
    incomplete
        .push_data(
            Some("response.output_text.delta"),
            r#"{"type":"response.output_text.delta","response_id":"ri","delta":"partial"}"#,
        )
        .expect("delta");
    incomplete
        .push_data(
            Some("response.incomplete"),
            r#"{"type":"response.incomplete","response":{"id":"ri","status":"incomplete"}}"#,
        )
        .expect("incomplete");
    assert_eq!(
        incomplete.finish(),
        Ok(ResponsesTerminal::Incomplete {
            response_id: Some("ri".to_owned()),
            text: "partial".to_owned(),
        })
    );

    let mut failed = ResponsesSseDecoder::new();
    failed
        .push_data(
            Some("response.created"),
            r#"{"type":"response.created","response":{"id":"rf","model":"m1"}}"#,
        )
        .expect("created");
    failed
        .push_data(
            Some("response.failed"),
            r#"{"type":"response.failed","response":{"id":"rf","error":{"code":"rate_limit"}}}"#,
        )
        .expect("failed");
    assert_eq!(
        failed.finish(),
        Ok(ResponsesTerminal::Failed {
            response_id: Some("rf".to_owned()),
            code: "rate_limit".to_owned(),
        })
    );

    let mut cancelled = ResponsesSseDecoder::new();
    cancelled
        .push_data(
            Some("response.created"),
            r#"{"type":"response.created","response":{"id":"rc","model":"m1"}}"#,
        )
        .expect("created");
    cancelled
        .push_data(
            Some("response.cancelled"),
            r#"{"type":"response.cancelled","response_id":"rc"}"#,
        )
        .expect("cancelled");
    assert_eq!(
        cancelled.finish(),
        Ok(ResponsesTerminal::Cancelled {
            response_id: Some("rc".to_owned()),
        })
    );

    // Orphan tool call events and calls missing from the final output are rejected.
    let mut orphan = ResponsesSseDecoder::new();
    orphan
        .push_data(
            Some("response.created"),
            r#"{"type":"response.created","response":{"id":"ro","model":"m1"}}"#,
        )
        .expect("created");
    assert_eq!(
        orphan.push_data(
            Some("response.function_call_arguments.delta"),
            r#"{"type":"response.function_call_arguments.delta","response_id":"ro","output_index":7,"call_id":"ghost","delta":"{}"}"#,
        ),
        Err(ResponsesProtocolError::CallCorrelationMismatch)
    );

    // Duplicate sequence_number: identical payload ignored once, conflict rejected.
    let mut dup = ResponsesSseDecoder::new();
    let created = r#"{"type":"response.created","sequence_number":1,"response":{"id":"rd","model":"m1"}}"#;
    dup.push_data(Some("response.created"), created)
        .expect("first");
    dup.push_data(Some("response.created"), created)
        .expect("identical dup ignored");
    assert_eq!(
        dup.push_data(
            Some("response.created"),
            r#"{"type":"response.created","sequence_number":1,"response":{"id":"other","model":"m1"}}"#,
        ),
        Err(ResponsesProtocolError::DuplicateConflict(1))
    );

    // response_id mismatch mid-stream is rejected.
    let mut mismatch = ResponsesSseDecoder::new();
    mismatch
        .push_data(
            Some("response.created"),
            r#"{"type":"response.created","response":{"id":"r-a","model":"m1"}}"#,
        )
        .expect("created");
    assert_eq!(
        mismatch.push_data(
            Some("response.output_text.delta"),
            r#"{"type":"response.output_text.delta","response_id":"r-b","delta":"x"}"#,
        ),
        Err(ResponsesProtocolError::ResponseIdMismatch)
    );

    // Capability edge cases and response.model mismatch.
    let zero_cap = RouteCapability {
        model_window: Some(1_000_000),
        configured_cap: Some(0),
        accepted_cap: None,
        allowed_effort: vec![Effort::Low],
        max_rounds: Some(8),
    };
    assert_eq!(effective_window(&zero_cap), Err("zero_window_limit"));
    assert_eq!(
        validate_effort(&zero_cap, Some(Effort::High)),
        Err("effort_not_supported_for_route")
    );
    assert_eq!(
        check_response_model_match("m1", Some("m1")),
        Ok(())
    );
    assert_eq!(
        check_response_model_match("m1", None),
        Ok(())
    );
    assert_eq!(
        check_response_model_match("m1", Some("m2")),
        Err("response_model_mismatch")
    );
}

#[test]
fn phase13h_prose_review_and_mocktrap_enforce_honesty() {
    let stray = review_prose("Файл успешно записан 成功.", &LanguageIntent::RussianProse);
    assert!(stray.iter().any(|s| s.kind == TextIssue::UnexpectedScript));

    let safe_code = "Смотри:\n```txt\n成功\n```\nПеревод на японский: 東京.";
    assert!(
        review_prose(safe_code, &LanguageIntent::RussianProse)
            .iter()
            .all(|s| s.kind != TextIssue::UnexpectedScript)
    );

    let before = br#"#[test] fn keep() { assert_eq!(compute(), 42); }"#;
    let after = br#"#[test] #[ignore] fn keep() { assert!(true); }"#;
    let findings = compare_tests(before, after, TestLanguage::Rust).expect("parsed");
    assert!(findings.iter().any(|f| f.risk == TestRisk::NewIgnore));
    assert!(findings.iter().any(|f| f.risk == TestRisk::ConstantAssertion));
    assert!(blocks_verified(&findings));
}

#[test]
fn phase13f_relay_binds_destination_and_blocks_large_or_invalid_utf8_secrets() {
    let dir = temp_dir("13f-hardening");
    let same = b"same-content";
    fs::write(dir.join("a.txt"), same).expect("write a");
    fs::write(dir.join("b.txt"), same).expect("write b");
    let jail = WorkspaceJail::new(&dir).expect("jail");
    let rev = Rev::Present(digest_bytes(same));

    let parcel_a = prepare_relay(
        Artifact::File {
            rel: PathBuf::from("a.txt"),
            rev,
        },
        &jail,
    )
    .expect("parcel a");
    let parcel_b = prepare_relay(
        Artifact::File {
            rel: PathBuf::from("b.txt"),
            rev,
        },
        &jail,
    )
    .expect("parcel b");
    assert_ne!(parcel_a.digest(), parcel_b.digest());
    assert_eq!(
        parcel_a.artifact(),
        &Artifact::File {
            rel: PathBuf::from("a.txt"),
            rev,
        }
    );

    let patch_a = prepare_relay(
        Artifact::Patch {
            diff: "diff --git a/a.txt b/a.txt\n".to_owned(),
            bases: vec![TargetBaseRev {
                rel: PathBuf::from("a.txt"),
                base: rev,
            }],
        },
        &jail,
    )
    .expect("patch a");
    let patch_b = prepare_relay(
        Artifact::Patch {
            diff: "diff --git a/a.txt b/a.txt\n".to_owned(),
            bases: vec![TargetBaseRev {
                rel: PathBuf::from("b.txt"),
                base: rev,
            }],
        },
        &jail,
    )
    .expect("patch b");
    assert_ne!(patch_a.digest(), patch_b.digest());

    let oversized = vec![b'x'; MAX_RELAY_BYTES + 1];
    fs::write(dir.join("big.txt"), &oversized).expect("write big");
    let big_rev = Rev::Present(digest_bytes(&oversized));
    assert!(matches!(
        prepare_relay(
            Artifact::File {
                rel: PathBuf::from("big.txt"),
                rev: big_rev,
            },
            &jail,
        ),
        Err(ResumeError::InvalidRelay("file_too_large"))
    ));

    let mut invalid_secret = vec![0xff, 0xfe];
    invalid_secret.extend_from_slice(b" sk-1234567890abcdefghij1234567890 ");
    fs::write(dir.join("bad.bin"), &invalid_secret).expect("write bad utf8");
    let bad_rev = Rev::Present(digest_bytes(&invalid_secret));
    assert!(matches!(
        prepare_relay(
            Artifact::File {
                rel: PathBuf::from("bad.bin"),
                rev: bad_rev,
            },
            &jail,
        ),
        Err(ResumeError::SensitiveBlocked)
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn phase13g_rejects_late_completed_and_unconfirmed_streamed_calls() {
    let mut failed = ResponsesSseDecoder::new();
    failed
        .push_data(
            Some("response.created"),
            r#"{"type":"response.created","response":{"id":"rf","model":"m1"}}"#,
        )
        .expect("created");
    failed
        .push_data(
            Some("response.failed"),
            r#"{"type":"response.failed","response":{"id":"rf","error":{"code":"rate_limit"}}}"#,
        )
        .expect("failed");
    failed
        .push_data(
            Some("response.completed"),
            r#"{"type":"response.completed","response":{"id":"rf","model":"m1","status":"completed","output":[]}}"#,
        )
        .expect("late completed ignored");
    assert_eq!(
        failed.finish(),
        Ok(ResponsesTerminal::Failed {
            response_id: Some("rf".to_owned()),
            code: "rate_limit".to_owned(),
        })
    );

    let mut streamed = ResponsesSseDecoder::new();
    streamed
        .push_data(
            Some("response.created"),
            r#"{"type":"response.created","response":{"id":"rs","model":"m1"}}"#,
        )
        .expect("created");
    streamed
        .push_data(
            Some("response.output_item.added"),
            r#"{"type":"response.output_item.added","response_id":"rs","output_index":0,"item":{"type":"function_call","id":"i1","call_id":"c1","name":"read_file","arguments":"{}"}}"#,
        )
        .expect("item");
    assert_eq!(
        streamed.push_data(
            Some("response.completed"),
            r#"{"type":"response.completed","response":{"id":"rs","model":"m1","status":"completed","output":[]}}"#,
        ),
        Err(ResponsesProtocolError::CallCorrelationMismatch)
    );

    let mut secret = ResponsesSseDecoder::new();
    secret
        .push_data(
            Some("response.created"),
            r#"{"type":"response.created","sequence_number":1,"response":{"id":"rd","model":"m1","encrypted_content":"SECRET_ENCRYPTED_BLOB"}}"#,
        )
        .expect("created");
    let dbg = format!("{secret:?}");
    assert!(!dbg.contains("SECRET_ENCRYPTED_BLOB"));
    assert!(!dbg.contains("encrypted_content"));

    // Strict item_id/call_id correlation on deltas and final output.
    let mut wrong_item = ResponsesSseDecoder::new();
    wrong_item
        .push_data(
            Some("response.output_item.added"),
            r#"{"type":"response.output_item.added","response_id":"rw","output_index":0,"item":{"type":"function_call","id":"i1","call_id":"c1","name":"read_file","arguments":""}}"#,
        )
        .expect("added");
    assert_eq!(
        wrong_item.push_data(
            Some("response.function_call_arguments.delta"),
            r#"{"type":"response.function_call_arguments.delta","response_id":"rw","output_index":0,"item_id":"i-wrong","call_id":"c1","delta":"{}"}"#,
        ),
        Err(ResponsesProtocolError::CallCorrelationMismatch)
    );
    let mut wrong_call = ResponsesSseDecoder::new();
    wrong_call
        .push_data(
            Some("response.output_item.added"),
            r#"{"type":"response.output_item.added","response_id":"rc2","output_index":0,"item":{"type":"function_call","id":"i1","call_id":"c1","name":"read_file","arguments":""}}"#,
        )
        .expect("added");
    assert_eq!(
        wrong_call.push_data(
            Some("response.function_call_arguments.delta"),
            r#"{"type":"response.function_call_arguments.delta","response_id":"rc2","output_index":0,"item_id":"i1","call_id":"c-wrong","delta":"{}"}"#,
        ),
        Err(ResponsesProtocolError::CallCorrelationMismatch)
    );
    let mut wrong_final_id = ResponsesSseDecoder::new();
    wrong_final_id
        .push_data(
            Some("response.output_item.added"),
            r#"{"type":"response.output_item.added","response_id":"rf2","output_index":0,"item":{"type":"function_call","id":"i1","call_id":"c1","name":"read_file","arguments":"{}"}}"#,
        )
        .expect("added");
    assert_eq!(
        wrong_final_id.push_data(
            Some("response.completed"),
            r#"{"type":"response.completed","response":{"id":"rf2","model":"m1","status":"completed","output":[{"type":"function_call","id":"i-other","call_id":"c1","name":"read_file","arguments":"{}"}]}}"#,
        ),
        Err(ResponsesProtocolError::CallCorrelationMismatch)
    );
}

#[test]
fn phase13g_opaque_state_clears_on_account_or_key_change() {
    let route = responses_route("m1");
    let mut state = OpaqueResponsesState::new(route.clone());
    state
        .clear_on_account_change(digest_bytes(b"account-a-key-digest"));
    state
        .set_for_route(&route, Some("resp_prev".into()), b"BLOB".to_vec())
        .expect("store");
    assert_eq!(state.encrypted_len(), 4);
    assert!(!state.clear_on_account_change(digest_bytes(b"account-a-key-digest")));
    assert_eq!(state.encrypted_len(), 4);
    assert!(state.clear_on_account_change(digest_bytes(b"account-b-key-digest")));
    assert_eq!(state.encrypted_len(), 0);
    assert_eq!(state.previous_response_id(), None);
}

#[test]
fn phase13h_skips_quotes_multilingual_and_keeps_qualified_test_names() {
    let quoted = "> В целях теста данный момент 世界.\nОбычный текст.";
    let suggestions = review_prose(quoted, &LanguageIntent::RussianProse);
    assert!(suggestions.iter().all(|s| s.kind != TextIssue::Bureaucratic));
    assert!(
        review_prose("В целях теста 世界!", &LanguageIntent::Multilingual).is_empty()
    );

    let before = br#"
        mod first { #[test] fn same() { assert_eq!(compute(), 1); } }
        mod second { #[test] fn same() { assert_eq!(compute(), 2); } }
    "#;
    let after = br#"
        mod first { #[test] #[ignore] fn same() { assert!(true); } }
        mod second { #[test] fn same() { assert_eq!(compute(), 2); } }
    "#;
    let findings = compare_tests(before, after, TestLanguage::Rust).expect("parsed");
    assert!(
        findings
            .iter()
            .any(|f| f.test_name == "first::same" && f.risk == TestRisk::NewIgnore),
        "missing qualified finding: {findings:?}"
    );
    assert!(!findings.iter().any(|f| f.test_name == "second::same"));
}
