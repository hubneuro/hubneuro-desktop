use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hubneuro_core::{
    ApprovalDecision, Cancellation, CheckpointError, CheckpointManager, EXTENDED_PC_IDLE_SECS,
    EXTENDED_PC_MAX_SECS, LiveGrantsController, Profile, SessionGrants, Storage, ToolContext,
    ToolKind, ToolOutcome, ToolError, TrustLevel, WorkspaceAutoBudget, WorkspaceJail, apply_patch,
    evaluate_tool_policy, sha256_hex, write_file,
};

struct TestWorkspace {
    path: PathBuf,
}

impl TestWorkspace {
    fn new(name: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-wave3-{name}-{}-{nonce}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp workspace");
        Self { path }
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let path = self.path.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent directory");
        }
        fs::write(&path, bytes).expect("write fixture file");
    }

    fn read(&self, rel: &str) -> Vec<u8> {
        fs::read(self.path.join(rel)).expect("read fixture file")
    }
}

impl Drop for TestWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn setup(workspace: &TestWorkspace) -> (WorkspaceJail, Storage, i64) {
    let jail = WorkspaceJail::new(&workspace.path).expect("workspace jail");
    let storage = Storage::in_memory().expect("in-memory storage");
    let session_id = storage
        .create_session(
            "test",
            &workspace.path.to_string_lossy(),
            Profile::Code.as_str(),
            "mock",
        )
        .expect("create session");
    (jail, storage, session_id)
}

fn checkpoint_id(outcome: ToolOutcome) -> i64 {
    match outcome {
        ToolOutcome::Completed(output) => output.checkpoint_id.expect("checkpoint id"),
        other => panic!("expected completed write, got {other:?}"),
    }
}

#[test]
fn workspace_auto_policy_denies_env_and_requires_ask_for_delete_shell() {
    let mut grants = SessionGrants::new();
    grants.set_trust_level(TrustLevel::WorkspaceAuto);

    assert_eq!(
        evaluate_tool_policy(ToolKind::Write, "src/main.rs", &grants),
        ApprovalDecision::Allow
    );
    assert!(matches!(
        evaluate_tool_policy(ToolKind::Write, ".env", &grants),
        ApprovalDecision::Deny(_)
    ));
    assert!(matches!(
        evaluate_tool_policy(ToolKind::Write, ".env.example", &grants),
        ApprovalDecision::Deny(_)
    ));
    assert_eq!(
        evaluate_tool_policy(ToolKind::Delete, "src/main.rs", &grants),
        ApprovalDecision::Ask
    );
    assert_eq!(
        evaluate_tool_policy(ToolKind::Shell, "cargo build", &grants),
        ApprovalDecision::Ask
    );

    grants.set(ToolKind::Read, "*");
    assert!(!grants.allow_system_snapshot());
    assert_eq!(
        evaluate_tool_policy(ToolKind::Read, "src/main.rs", &grants),
        ApprovalDecision::Allow
    );
}

#[test]
fn write_policy_uses_final_canonical_path_and_blocks_sensitive_targets() {
    let workspace = TestWorkspace::new("policy");
    workspace.write("notes.txt", b"old\n");
    workspace.write(".env", b"keep\n");
    let (jail, storage, session_id) = setup(&workspace);

    let mut grants = SessionGrants::new();
    let absolute = workspace.path.join("notes.txt").to_string_lossy().into_owned();
    grants.set(ToolKind::Write, absolute.as_str());

    let ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        1,
        Profile::Code,
        &grants,
    );
    match write_file(&ctx, absolute.as_str(), "new\n").expect("write attempt") {
        ToolOutcome::ApprovalRequired(request) => {
            assert_eq!(request.target, "notes.txt");
        }
        other => panic!("expected approval required, got {other:?}"),
    }
    assert_eq!(workspace.read("notes.txt"), b"old\n");

    let denied = write_file(&ctx, ".env", "changed\n");
    assert!(matches!(denied, Err(ToolError::Denied(_))));
    assert_eq!(workspace.read(".env"), b"keep\n");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            workspace.path.join(".env"),
            workspace.path.join("alias.txt"),
        )
        .expect("create symlink");
        let denied = write_file(&ctx, "alias.txt", "changed\n");
        assert!(matches!(denied, Err(ToolError::Denied(_))));
        assert_eq!(workspace.read(".env"), b"keep\n");
    }
}

#[test]
fn auto_write_budget_limits_files_and_bytes() {
    let workspace = TestWorkspace::new("budget");
    let (jail, storage, session_id) = setup(&workspace);

    let mut grants = SessionGrants::new();
    grants.set_trust_level(TrustLevel::WorkspaceAuto);
    let file_budget = Mutex::new(WorkspaceAutoBudget::new(2, 1024, 1024));
    let ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        1,
        Profile::Code,
        &grants,
    )
    .with_auto_write_budget(&file_budget);

    for name in ["first.txt", "second.txt"] {
        let outcome = write_file(&ctx, name, "data").expect("automatic write");
        assert!(matches!(outcome, ToolOutcome::Completed(_)));
    }
    match write_file(&ctx, "third.txt", "data").expect("budget check") {
        ToolOutcome::ApprovalRequired(request) => {
            assert!(request.preview.contains("20 файлов / 2 МиБ"));
        }
        other => panic!("expected budget approval required, got {other:?}"),
    }

    let byte_budget = Mutex::new(WorkspaceAutoBudget::new(10, 4, 1024));
    let ctx_bytes = ToolContext::new(
        &jail,
        &storage,
        session_id,
        2,
        Profile::Code,
        &grants,
    )
    .with_auto_write_budget(&byte_budget);
    match write_file(&ctx_bytes, "large.txt", "12345").expect("byte budget check") {
        ToolOutcome::ApprovalRequired(request) => {
            assert!(request.preview.contains("20 файлов / 2 МиБ"));
        }
        other => panic!("expected byte budget approval required, got {other:?}"),
    }
    let outcome = write_file(&ctx_bytes, "fit.txt", "1234").expect("fits budget");
    assert!(matches!(outcome, ToolOutcome::Completed(_)));
}

#[test]
fn write_and_patch_persist_change_set_and_after_sha256() {
    let workspace = TestWorkspace::new("checksums");
    let (jail, storage, session_id) = setup(&workspace);

    let mut grants = SessionGrants::new();
    grants.set_trust_level(TrustLevel::WorkspaceAuto);
    let budget = Mutex::new(WorkspaceAutoBudget::default());

    let write_ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        1,
        Profile::Code,
        &grants,
    )
    .with_change_set_id("change-write")
    .with_auto_write_budget(&budget);
    let written_checkpoint =
        checkpoint_id(write_file(&write_ctx, "doc.txt", "alpha\n").expect("write"));
    let checkpoint = storage
        .get_checkpoint(written_checkpoint)
        .expect("checkpoint lookup")
        .expect("checkpoint exists");
    assert_eq!(checkpoint.change_set_id.as_deref(), Some("change-write"));
    let files = storage
        .list_checkpoint_files(written_checkpoint)
        .expect("checkpoint files");
    assert_eq!(files.len(), 1);
    let expected_write_sha = sha256_hex(b"alpha\n");
    assert_eq!(
        files[0].after_sha256.as_deref(),
        Some(expected_write_sha.as_str())
    );

    let patch_ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        2,
        Profile::Code,
        &grants,
    )
    .with_change_set_id("change-patch")
    .with_auto_write_budget(&budget);
    let patched_checkpoint =
        checkpoint_id(apply_patch(&patch_ctx, "doc.txt", "alpha", "beta").expect("patch"));
    let checkpoint = storage
        .get_checkpoint(patched_checkpoint)
        .expect("checkpoint lookup")
        .expect("checkpoint exists");
    assert_eq!(checkpoint.change_set_id.as_deref(), Some("change-patch"));
    let files = storage
        .list_checkpoint_files(patched_checkpoint)
        .expect("checkpoint files");
    assert_eq!(files.len(), 1);
    let expected_patch_sha = sha256_hex(b"beta\n");
    assert_eq!(
        files[0].after_sha256.as_deref(),
        Some(expected_patch_sha.as_str())
    );
    assert_eq!(workspace.read("doc.txt"), b"beta\n");
}

#[test]
fn extended_pc_auto_reset_and_revoke_all_clears_grants() {
    let mut grants = SessionGrants::new();
    let started = Instant::now();
    grants.set_trust_level_at(TrustLevel::ExtendedPc, started);
    grants.set(ToolKind::Shell, "cargo build");
    grants.grant_system_snapshot();

    let idle = Duration::from_secs(EXTENDED_PC_IDLE_SECS);
    assert_eq!(
        grants.effective_trust_level_at(started + idle - Duration::from_secs(1)),
        TrustLevel::ExtendedPc
    );
    assert_eq!(
        grants.effective_trust_level_at(started + idle),
        TrustLevel::Standard
    );

    let mut active = SessionGrants::new();
    active.set_trust_level_at(TrustLevel::ExtendedPc, started);
    active.record_activity_at(started + Duration::from_secs(10));
    assert_eq!(
        active.effective_trust_level_at(
            started + Duration::from_secs(10) + idle - Duration::from_secs(1)
        ),
        TrustLevel::ExtendedPc
    );
    assert_eq!(
        active.effective_trust_level_at(started + Duration::from_secs(10) + idle),
        TrustLevel::Standard
    );
    assert_eq!(
        active.effective_trust_level_at(started + Duration::from_secs(EXTENDED_PC_MAX_SECS)),
        TrustLevel::Standard
    );

    let mut revoked = SessionGrants::new();
    revoked.set_trust_level(TrustLevel::WorkspaceAuto);
    revoked.set(ToolKind::Shell, "cargo build");
    revoked.grant_system_snapshot();
    let before = revoked.grants_epoch();
    revoked.revoke_all();
    assert_eq!(revoked.trust_level(), TrustLevel::Standard);
    assert_eq!(revoked.grants_epoch(), before.saturating_add(1));
    assert!(!revoked.allow_system_snapshot());
    assert!(!revoked.allow_for_session(ToolKind::Shell, "cargo build"));
    assert!(revoked.is_empty());
}

#[test]
fn undo_change_set_conflict_guard_and_clean_group_restore() {
    let workspace = TestWorkspace::new("undo");
    workspace.write("a.txt", b"one\n");
    workspace.write("b.txt", b"two\n");
    let (jail, storage, session_id) = setup(&workspace);

    let mut grants = SessionGrants::new();
    grants.set_trust_level(TrustLevel::WorkspaceAuto);
    let budget = Mutex::new(WorkspaceAutoBudget::default());

    let ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        1,
        Profile::Code,
        &grants,
    )
    .with_change_set_id("set-conflict")
    .with_auto_write_budget(&budget);
    let _ = checkpoint_id(write_file(&ctx, "a.txt", "one-new\n").expect("write a"));
    let _ = checkpoint_id(write_file(&ctx, "b.txt", "two-new\n").expect("write b"));

    fs::write(workspace.path.join("a.txt"), b"external\n").expect("external edit");
    let conflict =
        CheckpointManager::undo_change_set_checked(&storage, &jail, session_id, "set-conflict", false)
            .expect_err("external edit must conflict");
    assert!(matches!(conflict, CheckpointError::Conflict { .. }));
    assert_eq!(workspace.read("a.txt"), b"external\n");
    assert_eq!(workspace.read("b.txt"), b"two-new\n");

    workspace.write("c.txt", b"three\n");
    workspace.write("d.txt", b"four\n");
    let clean_ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        2,
        Profile::Code,
        &grants,
    )
    .with_change_set_id("set-clean")
    .with_auto_write_budget(&budget);
    let _ = checkpoint_id(write_file(&clean_ctx, "c.txt", "three-new\n").expect("write c"));
    let _ = checkpoint_id(write_file(&clean_ctx, "d.txt", "four-new\n").expect("write d"));

    let report = CheckpointManager::undo_change_set_checked(
        &storage,
        &jail,
        session_id,
        "set-clean",
        false,
    )
    .expect("clean group undo");
    assert!(report.restored.contains(&"c.txt".to_owned()));
    assert!(report.restored.contains(&"d.txt".to_owned()));
    assert_eq!(workspace.read("c.txt"), b"three\n");
    assert_eq!(workspace.read("d.txt"), b"four\n");
}

#[test]
fn live_revocation_cancellation_and_expired_ttl_block_writes() {
    let workspace = TestWorkspace::new("live-guard");
    workspace.write("a.txt", b"old-a\n");
    workspace.write("b.txt", b"old-b\n");
    let (jail, storage, session_id) = setup(&workspace);
    let budget = Mutex::new(WorkspaceAutoBudget::default());

    let controller = LiveGrantsController::new(7);
    let mut guarded = SessionGrants::new();
    guarded.set_trust_level(TrustLevel::WorkspaceAuto);
    guarded.attach_live_guard(controller.guard());
    let guarded_for_tool = guarded.clone();
    controller.bump();
    let revoked_ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        1,
        Profile::Code,
        &guarded_for_tool,
    )
    .with_auto_write_budget(&budget);
    assert!(matches!(
        write_file(&revoked_ctx, "a.txt", "new-a\n"),
        Err(ToolError::Denied(_))
    ));
    assert_eq!(workspace.read("a.txt"), b"old-a\n");
    assert!(matches!(
        apply_patch(&revoked_ctx, "b.txt", "old-b", "new-b"),
        Err(ToolError::Denied(_))
    ));
    assert_eq!(workspace.read("b.txt"), b"old-b\n");

    let mut cancel_grants = SessionGrants::new();
    cancel_grants.set_trust_level(TrustLevel::WorkspaceAuto);
    let cancellation = Cancellation::new();
    cancellation.cancel();
    let cancelled_ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        2,
        Profile::Code,
        &cancel_grants,
    )
    .with_auto_write_budget(&budget)
    .with_cancellation(&cancellation);
    assert!(matches!(
        write_file(&cancelled_ctx, "a.txt", "new-a\n"),
        Err(ToolError::CommandCancelled)
    ));
    assert!(matches!(
        apply_patch(&cancelled_ctx, "b.txt", "old-b", "new-b"),
        Err(ToolError::CommandCancelled)
    ));
    assert_eq!(workspace.read("a.txt"), b"old-a\n");
    assert_eq!(workspace.read("b.txt"), b"old-b\n");

    let started = Instant::now();
    let after_ttl = started + Duration::from_secs(EXTENDED_PC_MAX_SECS + 60);
    let mut expired = SessionGrants::new();
    expired.set_trust_level_at(TrustLevel::ExtendedPc, started);
    assert!(expired.is_elevated_expired_at(after_ttl));
    let expired_ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        3,
        Profile::Code,
        &expired,
    )
    .with_auto_write_budget(&budget)
    .with_now(after_ttl);
    assert!(matches!(
        write_file(&expired_ctx, "a.txt", "new-a\n"),
        Err(ToolError::Denied(_))
    ));
    assert_eq!(workspace.read("a.txt"), b"old-a\n");
    assert!(matches!(
        apply_patch(&expired_ctx, "b.txt", "old-b", "new-b"),
        Err(ToolError::Denied(_))
    ));
    assert_eq!(workspace.read("b.txt"), b"old-b\n");
}

#[test]
fn downgrade_and_ttl_expiry_clear_grants_and_bump_epoch() {
    let mut grants = SessionGrants::new();
    grants.set_trust_level(TrustLevel::ExtendedPc);
    grants.set(ToolKind::Shell, "cargo build");
    grants.grant_system_snapshot();
    let before = grants.grants_epoch();
    grants.set_trust_level(TrustLevel::WorkspaceAuto);
    assert_eq!(grants.trust_level(), TrustLevel::WorkspaceAuto);
    assert!(!grants.allow_for_session(ToolKind::Shell, "cargo build"));
    assert!(!grants.allow_system_snapshot());
    assert_eq!(grants.grants_epoch(), before.saturating_add(1));

    let started = Instant::now();
    let after_ttl = started + Duration::from_secs(EXTENDED_PC_MAX_SECS + 60);
    let mut expired = SessionGrants::new();
    expired.set_trust_level_at(TrustLevel::ExtendedPc, started);
    expired.set(ToolKind::Shell, "cargo build");
    expired.grant_system_snapshot();
    let before_read_only = expired.grants_epoch();
    assert!(!expired.allow_for_session_at(ToolKind::Shell, "cargo build", after_ttl));
    assert!(!expired.allow_system_snapshot_at(after_ttl));
    assert_eq!(expired.grants_epoch(), before_read_only);
    assert!(expired.enforce_ttl_at(after_ttl));
    assert_eq!(expired.trust_level(), TrustLevel::Standard);
    assert!(!expired.allow_for_session(ToolKind::Shell, "cargo build"));
    assert!(!expired.allow_system_snapshot());
    assert_eq!(expired.grants_epoch(), before_read_only.saturating_add(1));

    let mut activity = SessionGrants::new();
    activity.set_trust_level_at(TrustLevel::ExtendedPc, started);
    activity.set(ToolKind::Shell, "cargo build");
    activity.grant_system_snapshot();
    let before_activity = activity.grants_epoch();
    activity.record_activity_at(after_ttl);
    assert_eq!(activity.trust_level(), TrustLevel::Standard);
    assert!(!activity.allow_for_session(ToolKind::Shell, "cargo build"));
    assert!(!activity.allow_system_snapshot());
    assert_eq!(activity.grants_epoch(), before_activity.saturating_add(1));
}

#[test]
fn auto_write_budget_fails_closed_for_missing_budget_and_session_grants() {
    let workspace = TestWorkspace::new("budget-strict");
    let (jail, storage, session_id) = setup(&workspace);

    let mut grants = SessionGrants::new();
    grants.set_trust_level(TrustLevel::WorkspaceAuto);
    let no_budget_ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        1,
        Profile::Code,
        &grants,
    );
    match write_file(&no_budget_ctx, "x.txt", "data").expect("missing budget outcome") {
        ToolOutcome::ApprovalRequired(request) => {
            assert!(request.one_shot_only);
            assert!(request.preview.contains("20 файлов / 2 МиБ"));
        }
        other => panic!("expected fail-closed budget approval, got {other:?}"),
    }
    assert!(!workspace.path.join("x.txt").exists());

    let mut session_grants = SessionGrants::new();
    session_grants.set_trust_level(TrustLevel::WorkspaceAuto);
    session_grants.set(ToolKind::Write, "*");
    let budget = Mutex::new(WorkspaceAutoBudget::new(1, 1024, 1024));
    let strict_ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        2,
        Profile::Code,
        &session_grants,
    )
    .with_auto_write_budget(&budget);
    assert!(matches!(
        write_file(&strict_ctx, "first.txt", "1"),
        Ok(ToolOutcome::Completed(_))
    ));
    match write_file(&strict_ctx, "second.txt", "2").expect("session grant over budget") {
        ToolOutcome::ApprovalRequired(request) => {
            assert!(request.one_shot_only);
            assert!(request.preview.contains("20 файлов / 2 МиБ"));
        }
        other => panic!("expected budget approval required, got {other:?}"),
    }
    assert!(!workspace.path.join("second.txt").exists());

    let one_shot_ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        3,
        Profile::Code,
        &session_grants,
    )
    .with_auto_write_budget(&budget)
    .with_one_shot_approved(true);
    assert!(matches!(
        write_file(&one_shot_ctx, "second.txt", "2"),
        Ok(ToolOutcome::Completed(_))
    ));
    assert_eq!(workspace.read("second.txt"), b"2");
    match write_file(&strict_ctx, "third.txt", "3").expect("subsequent budget check") {
        ToolOutcome::ApprovalRequired(request) => assert!(request.one_shot_only),
        other => panic!("expected one-shot approval required, got {other:?}"),
    }
    assert!(!workspace.path.join("third.txt").exists());

    let snapshot_workspace = TestWorkspace::new("budget-snapshot");
    snapshot_workspace.write("big.txt", b"12345");
    let (snapshot_jail, snapshot_storage, snapshot_session) = setup(&snapshot_workspace);
    let snapshot_budget = Mutex::new(WorkspaceAutoBudget::new(10, 1024, 4));
    let snapshot_ctx = ToolContext::new(
        &snapshot_jail,
        &snapshot_storage,
        snapshot_session,
        1,
        Profile::Code,
        &grants,
    )
    .with_auto_write_budget(&snapshot_budget);
    match write_file(&snapshot_ctx, "big.txt", "ok").expect("snapshot budget check") {
        ToolOutcome::ApprovalRequired(request) => {
            assert!(request.one_shot_only);
            assert!(request.preview.contains("20 файлов / 2 МиБ"));
        }
        other => panic!("expected snapshot budget approval, got {other:?}"),
    }
    assert_eq!(snapshot_workspace.read("big.txt"), b"12345");
}

#[test]
fn git_metadata_and_hooks_are_denied_without_breaking_regular_git_files() {
    for level in [TrustLevel::WorkspaceAuto, TrustLevel::ExtendedPc] {
        let mut grants = SessionGrants::new();
        grants.set_trust_level(level);
        for path in [
            ".git/config",
            ".git/hooks/pre-commit",
            "sub/.git/HEAD",
            ".GIT\\hooks\\post-checkout",
        ] {
            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Write, path, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "{path} must be denied under {level:?}"
            );
        }
        assert!(matches!(
            evaluate_tool_policy(
                ToolKind::Shell,
                "echo x > .git/hooks/pre-commit",
                &grants
            ),
            ApprovalDecision::Deny(_)
        ));
        for allowed in [".gitignore", ".gitattributes", ".github/workflows/ci.yml"] {
            assert_eq!(
                evaluate_tool_policy(ToolKind::Write, allowed, &grants),
                ApprovalDecision::Allow,
                "{allowed} must stay writable under {level:?}"
            );
        }
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "git status", &grants),
            ApprovalDecision::Ask
        );
    }

    let workspace = TestWorkspace::new("git-deny");
    workspace.write(".git/config", b"orig\n");
    let (jail, storage, session_id) = setup(&workspace);
    let mut grants = SessionGrants::new();
    grants.set_trust_level(TrustLevel::WorkspaceAuto);
    let budget = Mutex::new(WorkspaceAutoBudget::default());
    let ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        1,
        Profile::Code,
        &grants,
    )
    .with_auto_write_budget(&budget);
    assert!(matches!(
        write_file(&ctx, ".git/config", "changed\n"),
        Err(ToolError::Denied(_))
    ));
    assert_eq!(workspace.read(".git/config"), b"orig\n");
    assert!(matches!(
        write_file(&ctx, ".gitignore", "target/\n"),
        Ok(ToolOutcome::Completed(_))
    ));
}

#[test]
fn group_undo_conflicts_after_mid_group_manual_edit_without_overwriting_user() {
    let workspace = TestWorkspace::new("undo-mid-manual");
    workspace.write("a.txt", b"a-original\n");
    workspace.write("b.txt", b"b-original\n");
    workspace.write("c.txt", b"c-original\n");
    let (jail, storage, session_id) = setup(&workspace);

    let mut grants = SessionGrants::new();
    grants.set_trust_level(TrustLevel::WorkspaceAuto);
    let budget = Mutex::new(WorkspaceAutoBudget::default());
    let ctx = ToolContext::new(
        &jail,
        &storage,
        session_id,
        1,
        Profile::Code,
        &grants,
    )
    .with_change_set_id("set-mid-manual")
    .with_auto_write_budget(&budget);
    let _ = checkpoint_id(write_file(&ctx, "a.txt", "a-agent\n").expect("write a"));
    fs::write(workspace.path.join("a.txt"), b"a-user\n").expect("manual edit a");
    let _ = checkpoint_id(write_file(&ctx, "b.txt", "b-agent\n").expect("write b"));
    let _ = checkpoint_id(write_file(&ctx, "c.txt", "c-agent\n").expect("write c"));

    let conflict = CheckpointManager::undo_change_set_checked(
        &storage,
        &jail,
        session_id,
        "set-mid-manual",
        false,
    )
    .expect_err("manual mid-group edit must conflict");
    assert!(matches!(conflict, CheckpointError::Conflict { .. }));
    assert_eq!(workspace.read("a.txt"), b"a-user\n");
    assert_eq!(workspace.read("b.txt"), b"b-agent\n");
    assert_eq!(workspace.read("c.txt"), b"c-agent\n");
}
