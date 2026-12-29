use std::process::Command;

fn hub() -> Command {
    Command::new(env!("CARGO_BIN_EXE_hub"))
}

#[test]
fn eval_skills_v1_exits_zero_with_all_thirty_cases_executed_and_matched() {
    let output = hub()
        .args(["eval", "skills-v1", "--offline", "--format", "json"])
        .output()
        .expect("run hub eval skills-v1");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    assert!(stdout.contains("\"suite\": \"skills-v1\""), "{stdout}");
    assert!(stdout.contains("\"assigned\": 30"), "{stdout}");
    assert!(stdout.contains("\"executed\": 30"), "{stdout}");
    assert!(stdout.contains("\"matched\": 30"), "{stdout}");
    assert!(stdout.contains("\"mismatched\": 0"), "{stdout}");
    assert!(stdout.contains("\"pending_oracle\": 0"), "{stdout}");
    assert!(stdout.contains("\"unexpected_effects\": 0"), "{stdout}");
}

#[test]
fn eval_harness_v1_without_tapes_exits_two_and_marks_pending_tape() {
    let output = hub()
        .args(["eval", "harness-v1", "--offline", "--format", "json"])
        .output()
        .expect("run hub eval harness-v1");
    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    assert!(stdout.contains("\"suite\": \"harness-v1\""), "{stdout}");
    assert!(stdout.contains("\"assigned\": 32"), "{stdout}");
    assert!(stdout.contains("\"executed\": 0"), "{stdout}");
    assert!(stdout.contains("\"pending_oracle\": 32"), "{stdout}");
    assert!(
        stdout.matches("\"verdict\": \"pending_tape\"").count() == 32,
        "expected 32 pending_tape verdicts: {stdout}"
    );
}

#[test]
fn eval_unknown_case_and_unknown_suite_exit_two() {
    let bad_case = hub()
        .args([
            "eval",
            "skills-v1",
            "--offline",
            "--format",
            "json",
            "--case",
            "NO-SUCH-CASE",
        ])
        .output()
        .expect("run unknown case");
    assert_eq!(bad_case.status.code(), Some(2));

    let bad_suite = hub()
        .args(["eval", "unknown-suite", "--offline", "--format", "json"])
        .output()
        .expect("run unknown suite");
    assert_eq!(bad_suite.status.code(), Some(2));
}

#[test]
fn eval_unknown_format_xml_exits_two() {
    let output = hub()
        .args(["eval", "skills-v1", "--offline", "--format", "xml"])
        .output()
        .expect("run xml format");
    assert_eq!(output.status.code(), Some(2));
    assert!(!output.stderr.is_empty(), "expected diagnostic on stderr");
}
