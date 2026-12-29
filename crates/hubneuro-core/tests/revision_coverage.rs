#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hubneuro_core::{
    Cancellation, CheckpointManager, CompletionStatus, Evidence, Finding, Gap, Profile, Property,
    Rev, SessionGrants, Storage, TargetRev, ToolContext, ToolKind, VerificationReport,
    WorkspaceJail, compute_completion_status_from_report, covers_latest, digest_bytes,
    verify_revisions,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    root: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hubneuro-rev-cov-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp dir");
        Self { root }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_and_target(jail: &WorkspaceJail, rel: &str, bytes: &[u8], cp_id: i64) -> TargetRev {
    let full = jail.root().join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(&full, bytes).expect("write file");
    TargetRev {
        rel: PathBuf::from(rel),
        expected: Rev::Present(digest_bytes(bytes)),
        checkpoint_id: cp_id,
    }
}

fn setup_session(root: &Path) -> (WorkspaceJail, Storage, i64) {
    let jail = WorkspaceJail::new(root).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("rev-cov", &root.to_string_lossy(), "code", "deepseek")
        .expect("session");
    (jail, storage, sid)
}

#[tokio::test]
async fn json_plus_unsupported_file_is_partial_never_verified() {
    let dir = TempDir::new("json-unsupported");
    let (jail, storage, sid) = setup_session(&dir.root);
    let grants = SessionGrants::new();
    let ctx = ToolContext::new(&jail, &storage, sid, 1, Profile::Code, &grants);

    let targets = vec![
        write_and_target(&jail, "cfg.json", br#"{"ok": true}"#, 10),
        write_and_target(&jail, "notes.xyz", b"opaque format", 10),
    ];

    let report = verify_revisions(&ctx, &targets, None).await;
    assert_eq!(report.rows.len(), 2);
    assert_eq!(report.rows[0].finding, Finding::Pass);
    assert_eq!(report.rows[1].finding, Finding::Skip(Gap::Unsupported));
    assert!(!covers_latest(&report, &targets));
    assert_eq!(
        compute_completion_status_from_report(true, Some(&report), &targets, None),
        CompletionStatus::Partial
    );
}

#[tokio::test]
async fn two_js_files_and_unapproved_python_coverage() {
    let dir = TempDir::new("js-py");
    let (jail, storage, sid) = setup_session(&dir.root);
    let no_shell = SessionGrants::new();
    let ctx_no_shell = ToolContext::new(&jail, &storage, sid, 1, Profile::Code, &no_shell);

    let js1 = write_and_target(&jail, "a.js", b"const a = 1;\n", 1);
    let js2 = write_and_target(&jail, "b.js", b"const b = 2;\n", 1);
    let py = write_and_target(&jail, "script.py", b"x = 1\n", 1);

    // Without shell grant: both JS files and Python must explicitly skip as Unapproved.
    let targets = vec![js1.clone(), js2.clone(), py.clone()];
    let report = verify_revisions(&ctx_no_shell, &targets, None).await;
    assert!(
        report
            .rows
            .iter()
            .all(|r| r.finding == Finding::Skip(Gap::Unapproved))
    );
    assert!(!covers_latest(&report, &targets));
    assert_eq!(
        compute_completion_status_from_report(true, Some(&report), &targets, None),
        CompletionStatus::ChangedUnverified
    );

    // With shell grant and node installed: both valid JS files pass; one broken JS yields Partial.
    let node_ok = Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if node_ok {
        let mut allow_shell = SessionGrants::new();
        allow_shell.set(ToolKind::Shell, "*");
        let ctx_shell = ToolContext::new(&jail, &storage, sid, 2, Profile::Code, &allow_shell);

        let js_targets = vec![js1.clone(), js2];
        let ok_report = verify_revisions(&ctx_shell, &js_targets, None).await;
        assert!(covers_latest(&ok_report, &js_targets));
        assert_eq!(
            compute_completion_status_from_report(true, Some(&ok_report), &js_targets, None),
            CompletionStatus::Verified
        );

        let bad_js = write_and_target(&jail, "bad.js", b"const x = (;\n", 2);
        let mixed = vec![js1, bad_js];
        let mixed_report = verify_revisions(&ctx_shell, &mixed, None).await;
        assert_eq!(mixed_report.rows[0].finding, Finding::Pass);
        assert!(matches!(mixed_report.rows[1].finding, Finding::Fail { .. }));
        assert!(!covers_latest(&mixed_report, &mixed));
        assert_eq!(
            compute_completion_status_from_report(true, Some(&mixed_report), &mixed, None),
            CompletionStatus::Partial
        );
    }
}

#[tokio::test]
async fn oversized_toml_is_skipped_too_large() {
    let dir = TempDir::new("oversized-toml");
    let (jail, storage, sid) = setup_session(&dir.root);
    let grants = SessionGrants::new();
    let ctx = ToolContext::new(&jail, &storage, sid, 1, Profile::Code, &grants);

    let big = format!("k = \"{}\"\n", "a".repeat(4 * 1024 * 1024 + 64));
    let targets = vec![write_and_target(&jail, "huge.toml", big.as_bytes(), 3)];
    let report = verify_revisions(&ctx, &targets, None).await;
    assert_eq!(report.rows[0].finding, Finding::Skip(Gap::TooLarge));
    assert!(!covers_latest(&report, &targets));
    assert_eq!(
        compute_completion_status_from_report(true, Some(&report), &targets, None),
        CompletionStatus::ChangedUnverified
    );
}

#[tokio::test]
async fn multi_file_checkpoint_second_write_stale_race_cancel_and_undo() {
    let dir = TempDir::new("multi-lifecycle");
    let (jail, storage, sid) = setup_session(&dir.root);
    let grants = SessionGrants::new();
    let ctx = ToolContext::new(&jail, &storage, sid, 1, Profile::Code, &grants);

    // Seed original files, snapshot multi-file checkpoint, edit both (one valid JSON, one invalid JSON).
    fs::write(dir.root.join("a.json"), b"{\"v\":0}").expect("seed a");
    fs::write(dir.root.join("b.json"), b"{\"v\":0}").expect("seed b");
    let cp_id = CheckpointManager::snapshot_before_write(
        &storage,
        &jail,
        sid,
        1,
        "multi edit",
        ["a.json", "b.json"],
    )
    .expect("snapshot");
    let a_bytes = br#"{"v":1}"#;
    let b_bad = br#"{"v":broken}"#;
    fs::write(dir.root.join("a.json"), a_bytes).expect("write a");
    fs::write(dir.root.join("b.json"), b_bad).expect("write b");
    CheckpointManager::record_after_write_checked(
        &storage,
        &jail,
        cp_id,
        "a.json",
        digest_bytes(a_bytes),
        (1, 1),
    )
    .expect("record a");
    CheckpointManager::record_after_write_checked(
        &storage,
        &jail,
        cp_id,
        "b.json",
        digest_bytes(b_bad),
        (1, 1),
    )
    .expect("record b");

    let cp_files = storage.list_checkpoint_files(cp_id).expect("list cp files");
    assert_eq!(cp_files.len(), 2);

    let targets = vec![
        TargetRev {
            rel: PathBuf::from("a.json"),
            expected: Rev::Present(digest_bytes(a_bytes)),
            checkpoint_id: cp_id,
        },
        TargetRev {
            rel: PathBuf::from("b.json"),
            expected: Rev::Present(digest_bytes(b_bad)),
            checkpoint_id: cp_id,
        },
    ];
    let mixed = verify_revisions(&ctx, &targets, None).await;
    assert_eq!(mixed.rows[0].finding, Finding::Pass);
    assert!(matches!(mixed.rows[1].finding, Finding::Fail { .. }));
    assert!(!covers_latest(&mixed, &targets));
    assert_eq!(
        compute_completion_status_from_report(true, Some(&mixed), &targets, None),
        CompletionStatus::Partial
    );

    // Fix b.json in a second write: previous pass on a.json alone must not cover new revision.
    let b_good = br#"{"v":2}"#;
    fs::write(dir.root.join("b.json"), b_good).expect("write b good");
    let t_a_only = vec![targets[0].clone()];
    let pass_a = verify_revisions(&ctx, &t_a_only, None).await;
    assert!(covers_latest(&pass_a, &t_a_only));

    let a_v2 = write_and_target(&jail, "a.json", br#"{"v":2}"#, cp_id + 1);
    assert!(
        !covers_latest(&pass_a, std::slice::from_ref(&a_v2)),
        "second write after Pass invalidates prior evidence"
    );

    // Concurrent edit before check yields Stale; covers_latest rejects mismatched before/after directly.
    let expected_v3 = Rev::Present(digest_bytes(br#"{"v":3}"#));
    let stale_target = vec![TargetRev {
        rel: PathBuf::from("a.json"),
        expected: expected_v3,
        checkpoint_id: cp_id + 2,
    }];
    let stale_report = verify_revisions(&ctx, &stale_target, None).await;
    assert_eq!(stale_report.rows[0].finding, Finding::Skip(Gap::Stale));
    assert!(!covers_latest(&stale_report, &stale_target));

    let forged = VerificationReport {
        rows: vec![Evidence {
            target: a_v2.clone(),
            before: Some(a_v2.expected),
            after: Some(expected_v3),
            property: Some(Property::JsonSyntax),
            finding: Finding::Pass,
        }],
        unknown_writes: false,
    };
    assert!(!covers_latest(&forged, std::slice::from_ref(&a_v2)));

    let unknown_report = VerificationReport {
        rows: pass_a.rows.clone(),
        unknown_writes: true,
    };
    assert!(!covers_latest(&unknown_report, &t_a_only));

    // Cancelled verification yields Gap::Cancelled, never Verified.
    let cancel = Cancellation::new();
    cancel.cancel();
    let cancelled = verify_revisions(&ctx, std::slice::from_ref(&a_v2), Some(&cancel)).await;
    assert_eq!(cancelled.rows[0].finding, Finding::Skip(Gap::Cancelled));
    assert!(!covers_latest(&cancelled, std::slice::from_ref(&a_v2)));

    // Undo restores original bytes (force=true since b.json/a.json changed after cp); old expected rev becomes Stale.
    CheckpointManager::undo_checkpoint_checked(&storage, &jail, cp_id, true).expect("undo");
    assert_eq!(
        fs::read(dir.root.join("a.json")).expect("read a"),
        b"{\"v\":0}"
    );
    assert_eq!(
        fs::read(dir.root.join("b.json")).expect("read b"),
        b"{\"v\":0}"
    );
    let after_undo = verify_revisions(&ctx, &targets, None).await;
    assert!(
        after_undo
            .rows
            .iter()
            .all(|r| r.finding == Finding::Skip(Gap::Stale))
    );
    assert!(!covers_latest(&after_undo, &targets));
}
