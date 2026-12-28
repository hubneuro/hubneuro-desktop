use std::process::Command;

fn hub_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hub")
}

#[test]
fn eval_skills_v1_offline_passes_all_thirty_cases() {
    let output = Command::new(hub_bin())
        .args(["eval", "skills-v1", "--offline", "--format", "json"])
        .output()
        .expect("run hub eval skills-v1");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 json");
    assert!(stdout.contains("\"suite\": \"skills-v1\""), "stdout: {stdout}");
    assert!(stdout.contains("\"assigned\": 30"), "stdout: {stdout}");
    assert!(stdout.contains("\"executed\": 30"), "stdout: {stdout}");
    assert!(stdout.contains("\"matched\": 30"), "stdout: {stdout}");
    assert!(stdout.contains("\"mismatched\": 0"), "stdout: {stdout}");
}

#[test]
fn eval_harness_v1_offline_reports_pending_tape_with_exit_two() {
    let output = Command::new(hub_bin())
        .args(["eval", "harness-v1", "--offline", "--format", "json"])
        .output()
        .expect("run hub eval harness-v1");
    assert_eq!(
        output.status.code(),
        Some(2),
        "unscripted harness-v1 must not fake exit 0; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 json");
    assert!(stdout.contains("\"suite\": \"harness-v1\""), "stdout: {stdout}");
    assert!(stdout.contains("\"assigned\": 32"), "stdout: {stdout}");
    assert!(stdout.contains("\"executed\": 0"), "stdout: {stdout}");
    assert!(stdout.contains("\"pending_oracle\": 32"), "stdout: {stdout}");
}

#[test]
fn eval_rejects_unknown_case_and_suite_with_exit_two() {
    let bad_case = Command::new(hub_bin())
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
        .expect("run bad case");
    assert_eq!(bad_case.status.code(), Some(2));

    let bad_suite = Command::new(hub_bin())
        .args(["eval", "unknown-suite", "--offline"])
        .output()
        .expect("run bad suite");
    assert_eq!(bad_suite.status.code(), Some(2));
}
