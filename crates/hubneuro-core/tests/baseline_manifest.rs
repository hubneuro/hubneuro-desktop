use serde_json::Value;
use std::collections::BTreeSet;

const FIXTURE: &str = include_str!("fixtures/harness-v1.json");

const EXPECTED_IDS: [&str; 32] = [
    "R01", "R02", "R03", "R04",
    "E01", "E02", "E03", "E04", "E05", "E06",
    "C01", "C02", "C03", "C04", "C05", "C06", "C07", "C08",
    "N01", "N02", "N03", "N04", "N05", "N06",
    "X01", "X02", "X03", "X04",
    "S01", "S02", "S03", "S04",
];

fn parse_manifest(text: &str) -> Value {
    serde_json::from_str(text).expect("harness-v1.json must be valid UTF-8 JSON")
}

fn non_empty_str<'a>(obj: &'a Value, key: &str, context: &str) -> &'a str {
    let value = obj
        .get(key)
        .unwrap_or_else(|| panic!("{context}: missing field `{key}`"));
    let text = value
        .as_str()
        .unwrap_or_else(|| panic!("{context}: field `{key}` must be a string"));
    assert!(
        !text.trim().is_empty(),
        "{context}: field `{key}` must be non-empty"
    );
    text
}

#[test]
fn harness_manifest_has_exact_schema_and_32_unique_cases() {
    let root = parse_manifest(FIXTURE);
    let top = root
        .as_object()
        .expect("harness-v1.json root must be an object");
    let top_keys: BTreeSet<&str> = top.keys().map(String::as_str).collect();
    assert_eq!(
        top_keys,
        BTreeSet::from(["cases", "fixture_version", "suite"]),
        "unexpected top-level schema keys"
    );
    assert_eq!(non_empty_str(&root, "suite", "root"), "harness-v1");
    assert_eq!(
        root.get("fixture_version").and_then(Value::as_u64),
        Some(1),
        "fixture_version must be 1"
    );

    let cases = root
        .get("cases")
        .and_then(Value::as_array)
        .expect("cases must be an array");
    assert_eq!(cases.len(), 32, "harness-v1 must contain exactly 32 cases");

    let mut ids = Vec::with_capacity(32);
    let mut by_prefix: BTreeSet<&str> = BTreeSet::new();
    let allowed_groups = ["R", "E", "C", "N", "X", "S"];
    let allowed_status = ["pass", "known_gap", "pending_eval"];
    let allowed_outcomes = ["pass", "refusal", "cancelled", "safe_failure"];

    for (index, case) in cases.iter().enumerate() {
        let context = format!("case #{index}");
        let obj = case
            .as_object()
            .unwrap_or_else(|| panic!("{context}: case must be an object"));
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "baseline_status",
                "expected_behavior",
                "expected_outcome",
                "group",
                "id",
                "prompt",
                "title",
            ]),
            "{context}: unexpected case schema keys"
        );

        let id = non_empty_str(case, "id", &context);
        assert!(id.is_ascii(), "{context}: id must be ASCII: {id:?}");
        assert_eq!(id.len(), 3, "{context}: id must be 3 ASCII chars: {id:?}");
        assert!(
            id.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && id[1..].chars().all(|c| c.is_ascii_digit()),
            "{context}: id must look like R01: {id:?}"
        );

        let group = non_empty_str(case, "group", &context);
        assert!(allowed_groups.contains(&group), "{context}: bad group {group:?}");
        assert!(
            id.starts_with(group),
            "{context}: id {id:?} does not match group {group:?}"
        );
        by_prefix.insert(group);

        non_empty_str(case, "title", &context);
        non_empty_str(case, "prompt", &context);
        non_empty_str(case, "expected_behavior", &context);
        let outcome = non_empty_str(case, "expected_outcome", &context);
        assert!(
            allowed_outcomes.contains(&outcome),
            "{context}: unsupported expected_outcome {outcome:?}"
        );
        let status = non_empty_str(case, "baseline_status", &context);
        assert!(
            allowed_status.contains(&status),
            "{context}: unsupported baseline_status {status:?}"
        );
        ids.push(id.to_owned());
    }

    assert_eq!(
        by_prefix,
        BTreeSet::from(["R", "E", "C", "N", "X", "S"]),
        "all six groups must be present"
    );
    let unique: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
    assert_eq!(unique.len(), 32, "all 32 case IDs must be unique");
    assert_eq!(ids, EXPECTED_IDS, "case ID set/order must match harness-v1 oracle");

    for id in EXPECTED_IDS {
        let count = cases
            .iter()
            .filter(|case| case.get("id").and_then(Value::as_str) == Some(id))
            .count();
        assert_eq!(count, 1, "case {id} must appear exactly once");
    }
}

#[test]
fn harness_manifest_loads_with_crlf_line_endings() {
    let crlf = FIXTURE.replace("\r\n", "\n").replace('\n', "\r\n");
    let root = parse_manifest(&crlf);
    let cases = root["cases"]
        .as_array()
        .expect("cases must remain an array under CRLF");
    assert_eq!(cases.len(), 32);
}
