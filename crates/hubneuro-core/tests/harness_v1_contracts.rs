//! Honest offline `harness-v1` anti-forgery and host-contract checks.
//!
//! Intentionally does NOT forge `match` verdicts for cases requiring a live LLM,
//! rendered browser viewport (`C04` 360/768/1280), or OS process restart (`C05`).

use hubneuro_core::eval::{EvalSuite, run_eval_offline, validate_manifest_ids};
use hubneuro_core::security::digest_bytes;
use hubneuro_core::security::digest_to_hex;
use hubneuro_core::verify::{
    Comparator, Finding, GoldenCase, ReplayError, SAFE_TAPE_VERSION, SafeTape, TapeEvent, replay,
};

fn valid_tape(case_id: &str, inputs: &[u8]) -> SafeTape {
    SafeTape {
        version: SAFE_TAPE_VERSION,
        fixture_id: case_id.to_owned(),
        input_sha256: digest_to_hex(&digest_bytes(inputs)),
        events: vec![TapeEvent {
            kind: "virtual_effect".to_owned(),
            payload_sha256: digest_to_hex(&digest_bytes(b"step-1")),
        }],
        expected_outcome: "pass".to_owned(),
    }
}

#[test]
fn harness_v1_stays_honestly_incomplete_and_exits_two() {
    let report = run_eval_offline(EvalSuite::HarnessV1, None).expect("harness manifest valid");
    assert_eq!(report.assigned, 32);
    assert_eq!(report.executed, 0);
    assert_eq!(report.totals.matched, 0);
    assert_eq!(report.totals.pending_oracle, 32);
    assert_eq!(report.exit_code(), 2);
}

#[test]
fn skills_v1_executes_all_cases_offline_with_zero_pending() {
    let report = run_eval_offline(EvalSuite::SkillsV1, None).expect("skills manifest valid");
    assert!(report.assigned >= 30);
    assert_eq!(report.executed, report.assigned);
    assert_eq!(report.totals.pending_oracle, 0);
    assert_eq!(report.totals.mismatched, 0);
    assert_eq!(report.exit_code(), 0);
}

#[test]
fn golden_replay_rejects_forgery_mutations() {
    let inputs = b"input-bytes";
    let expected = br#"{"b":2,"a":1}"#;
    let actual_same = br#"{"a":1,"b":2}"#;
    let actual_bad = br#"{"a":1,"b":9}"#;

    let case = GoldenCase {
        id: "E01".to_owned(),
        inputs: digest_bytes(inputs),
        expected: digest_bytes(expected),
        comparator: Comparator::CanonicalJson,
    };

    // Valid match passes only when every digest and event kind checks out.
    let ok = replay(&case, &valid_tape("E01", inputs), expected, actual_same).expect("replay ok");
    assert_eq!(ok.finding, Finding::Pass);

    // Tampered actual bytes must fail.
    let mismatch =
        replay(&case, &valid_tape("E01", inputs), expected, actual_bad).expect("replay ran");
    assert!(matches!(mismatch.finding, Finding::Fail { .. }));

    // Empty events refused.
    let mut empty = valid_tape("E01", inputs);
    empty.events.clear();
    assert_eq!(
        replay(&case, &empty, expected, actual_same),
        Err(ReplayError::EmptyEvents)
    );

    // Forbidden live effect refused.
    let mut live = valid_tape("E01", inputs);
    live.events.push(TapeEvent {
        kind: "live_network".to_owned(),
        payload_sha256: digest_to_hex(&digest_bytes(b"net")),
    });
    assert!(matches!(
        replay(&case, &live, expected, actual_same),
        Err(ReplayError::ForbiddenLiveEffect(_))
    ));

    // Wrong expected bytes rejected against GoldenCase digest.
    assert_eq!(
        replay(&case, &valid_tape("E01", inputs), b"{}", b"{}"),
        Err(ReplayError::ExpectedDigestMismatch)
    );

    // Wrong input digest rejected.
    assert_eq!(
        replay(&case, &valid_tape("E01", b"other"), expected, actual_same),
        Err(ReplayError::InputDigestMismatch)
    );

    // Wrong fixture ID rejected.
    assert!(matches!(
        replay(&case, &valid_tape("E02", inputs), expected, actual_same),
        Err(ReplayError::FixtureMismatch { .. })
    ));

    // Duplicate/empty manifest IDs rejected.
    assert!(validate_manifest_ids(["R01", "R01"]).is_err());
    assert!(validate_manifest_ids([""]).is_err());
    assert!(validate_manifest_ids([] as [&str; 0]).is_err());
}

#[test]
fn exit_code_rejects_unknown_suite_and_unverified_attempts() {
    let skills = run_eval_offline(EvalSuite::SkillsV1, None).expect("skills manifest");
    assert_eq!(skills.exit_code(), 0);

    let mut unknown = skills.clone();
    unknown.suite = "unknown-v1".to_owned();
    assert_eq!(unknown.exit_code(), 2);

    let mut zero_attempts = skills.clone();
    zero_attempts.cases[0].attempts = 0;
    assert_eq!(zero_attempts.exit_code(), 2);

    let mut unverified = skills.clone();
    unverified.cases[0].verified = false;
    assert_eq!(unverified.exit_code(), 2);

    let mut replaced = skills;
    replaced.cases[0].id = "UNIQUE-REPLACED-ID".to_owned();
    assert_eq!(replaced.exit_code(), 2);
}

#[test]
fn golden_exact_bytes_preserves_bom_and_crlf() {
    let inputs = b"bom-crlf";
    let expected = b"\xef\xbb\xbf\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82\r\n";
    let lf_only = b"\xef\xbb\xbf\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82\n";
    let case = GoldenCase {
        id: "E03".to_owned(),
        inputs: digest_bytes(inputs),
        expected: digest_bytes(expected),
        comparator: Comparator::ExactBytes,
    };
    let pass = replay(&case, &valid_tape("E03", inputs), expected, expected).expect("pass");
    assert_eq!(pass.finding, Finding::Pass);

    let fail = replay(&case, &valid_tape("E03", inputs), expected, lf_only).expect("fail");
    assert!(matches!(fail.finding, Finding::Fail { .. }));
}
