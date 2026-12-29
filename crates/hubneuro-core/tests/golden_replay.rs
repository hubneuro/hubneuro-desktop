use std::path::PathBuf;

use hubneuro_core::security::{Rev, digest_bytes, digest_to_hex};
use hubneuro_core::verify::golden::{
    Comparator, GoldenCase, ReplayError, SAFE_TAPE_VERSION, SafeTape, TapeEvent, compare_bytes,
    replay, review_new_files,
};
use hubneuro_core::{Finding, TargetRev};

fn rev_of(bytes: &[u8]) -> Rev {
    Rev::Present(digest_bytes(bytes))
}

#[test]
fn ub_mode_warns_only_on_new_v2_or_final_siblings_without_mutating() {
    let before = vec![
        TargetRev {
            rel: PathBuf::from("report.txt"),
            expected: rev_of(b"a"),
            checkpoint_id: 1,
        },
        TargetRev {
            rel: PathBuf::from("legacy_v2.txt"),
            expected: rev_of(b"b"),
            checkpoint_id: 1,
        },
    ];
    let after = vec![
        before[0].clone(),
        before[1].clone(),
        TargetRev {
            rel: PathBuf::from("report_v2.txt"),
            expected: rev_of(b"c"),
            checkpoint_id: 2,
        },
        TargetRev {
            rel: PathBuf::from("report_FINAL.txt"),
            expected: rev_of(b"d"),
            checkpoint_id: 2,
        },
    ];
    let warnings = review_new_files(&before, &after);
    assert_eq!(warnings.len(), 2);
    assert_eq!(warnings[0].rel, PathBuf::from("report_v2.txt"));
    assert_eq!(warnings[0].sibling, Some(PathBuf::from("report.txt")));
    assert_eq!(warnings[1].rel, PathBuf::from("report_FINAL.txt"));
    assert_eq!(warnings[1].rule, "ub_mode_duplicate_final");
}

#[test]
fn comparators_handle_exact_bytes_canonical_json_and_numeric_tolerance() {
    assert!(compare_bytes(&Comparator::ExactBytes, b"\xef\xbb\xbfa\r\n", b"\xef\xbb\xbfa\r\n").expect("eq"));
    assert!(!compare_bytes(&Comparator::ExactBytes, b"a\r\n", b"a\n").expect("crlf differs"));

    let cj = Comparator::CanonicalJson;
    assert!(compare_bytes(&cj, br#"{"b":1,"a":[1,2]}"#, br#"{"a":[1,2],"b":1}"#).expect("obj order"));
    assert!(!compare_bytes(&cj, br#"{"a":[1,2]}"#, br#"{"a":[2,1]}"#).expect("array order"));

    let num = Comparator::Numeric {
        atol: 0.01,
        rtol: 1e-4,
    };
    assert!(compare_bytes(&num, b"10.000", b"10.005").expect("within tol"));
    assert!(!compare_bytes(&num, b"10.000", b"10.100").expect("outside tol"));
    assert!(matches!(
        compare_bytes(&num, b"NaN", b"1.0"),
        Err(ReplayError::InvalidNumber(_))
    ));
}

#[test]
fn safe_tape_replay_verifies_offline_and_rejects_mismatches_or_live_effects() {
    let inputs = digest_bytes(b"input-v1");
    let expected_bytes = br#"{"sum":5}"#;
    let case = GoldenCase {
        id: "N03".to_owned(),
        inputs,
        expected: digest_bytes(expected_bytes),
        comparator: Comparator::CanonicalJson,
    };
    let good_tape = SafeTape {
        version: SAFE_TAPE_VERSION,
        fixture_id: "N03".to_owned(),
        input_sha256: digest_to_hex(&inputs),
        events: vec![TapeEvent {
            kind: "virtual_effect".to_owned(),
            payload_sha256: digest_to_hex(&digest_bytes(expected_bytes)),
        }],
        expected_outcome: "pass".to_owned(),
    };
    let ev = replay(&case, &good_tape, expected_bytes, br#"{ "sum" : 5 }"#).expect("replay ok");
    assert_eq!(ev.finding, Finding::Pass);

    let bad_ev = replay(&case, &good_tape, expected_bytes, br#"{"sum":6}"#).expect("mismatch evidence");
    assert!(matches!(bad_ev.finding, Finding::Fail { .. }));

    let mut bad_ver = good_tape.clone();
    bad_ver.version = 99;
    assert_eq!(
        replay(&case, &bad_ver, expected_bytes, expected_bytes),
        Err(ReplayError::UnsupportedVersion(99))
    );

    let mut live_tape = good_tape;
    live_tape.events.push(TapeEvent {
        kind: "live_shell".to_owned(),
        payload_sha256: String::new(),
    });
    assert!(matches!(
        replay(&case, &live_tape, expected_bytes, expected_bytes),
        Err(ReplayError::ForbiddenLiveEffect(_))
    ));
}
