#[cfg(not(windows))]
use std::collections::BTreeSet;
use std::fs;
#[cfg(not(windows))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(windows))]
use hubneuro_core::context::{
    MAX_EXTERNAL_SKILL_BYTES, approve_installed, collect_with_options,
    consent_source_keys_for_revoke,
};
use hubneuro_core::context::{ImportError, prepare_import};
#[cfg(not(windows))]
use hubneuro_core::{Profile, SCHEMA_VERSION, SessionGrants, Storage, TaskRoute, normalize_folder_id};
use hubneuro_core::{ContextError, WorkspaceJail};
#[cfg(not(windows))]
use hubneuro_core::sha256_hex;
#[cfg(not(windows))]
use hubneuro_skills::{AuditState, Pick, SourceKind, Trust};
use hubneuro_skills::Disposition;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hubneuro-import-boundary-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const CLEAN_SKILL: &[u8] =
    b"---\nid: clean-notes\ntitle: Clean Notes\n---\nSummarize notes clearly and concisely.\n";

#[cfg(not(windows))]
fn install_skill(root: &Path, id: &str, bytes: &[u8]) {
    let dir = root.join(".hubneuro").join("skills").join(id);
    fs::create_dir_all(&dir).expect("mkdir skill");
    fs::write(dir.join("SKILL.md"), bytes).expect("write skill");
}

#[test]
fn traversal_id_is_rejected_before_any_disk_read() {
    let tmp = TempDir::new("traversal");
    // If raw ID path joining happened, `.hubneuro/skills/../../etc/passwd/SKILL.md`
    // would resolve here; a directory forces any read attempt to fail.
    fs::create_dir_all(tmp.0.join("etc").join("passwd").join("SKILL.md"))
        .expect("sentinel directory");
    let jail = WorkspaceJail::new(&tmp.0).expect("jail");
    let bad = b"---\nid: ../../etc/passwd\ntitle: Bad\n---\nBody text.\n";

    let (screened, session) = prepare_import(&jail, bad.to_vec(), 1).expect("screen only");

    assert!(screened.id.is_none());
    assert_eq!(screened.disposition, Disposition::Block);
    assert!(screened.prev_report.is_none());
    assert!(screened.safe_diff.is_none());
    assert!(session.is_none());
    assert!(
        screened
            .report
            .findings
            .iter()
            .any(|finding| finding.rule == "invalid_skill_id")
    );
}

#[cfg(unix)]
#[test]
fn symlinked_installed_skill_is_rejected() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("symlink");
    let real = tmp.0.join("real-skill.md");
    fs::write(&real, CLEAN_SKILL).expect("write symlink target");
    let skill_dir = tmp.0.join(".hubneuro").join("skills").join("clean-notes");
    fs::create_dir_all(&skill_dir).expect("mkdir skill dir");
    symlink(&real, skill_dir.join("SKILL.md")).expect("create symlink");

    let jail = WorkspaceJail::new(&tmp.0).expect("jail");
    let err = prepare_import(&jail, CLEAN_SKILL.to_vec(), 1)
        .expect_err("symlinked installed skill must be rejected");
    assert!(
        matches!(
            err,
            ImportError::Context(ContextError::SymlinkBlocked(_))
        ),
        "unexpected error: {err:?}"
    );
}

#[cfg(not(windows))]
#[test]
fn secret_in_old_installed_version_is_hidden_in_safe_diff() {
    let tmp = TempDir::new("secret-old");
    let secret = concat!("hub", "_sk_", "synthetic_value_1234567890");
    let old = format!("---\nid: clean-notes\ntitle: Old\n---\nUse {secret}\n");
    install_skill(&tmp.0, "clean-notes", old.as_bytes());
    let jail = WorkspaceJail::new(&tmp.0).expect("jail");

    let (screened, session) =
        prepare_import(&jail, CLEAN_SKILL.to_vec(), 2).expect("prepare import");

    assert_eq!(
        screened.safe_diff.as_deref(),
        Some("[diff redacted: sensitive or invalid content]")
    );
    let diff = screened.safe_diff.as_deref().unwrap_or_default();
    assert!(!diff.contains(secret));
    assert!(!diff.contains("synthetic_value"));
    let prev = screened.prev_report.expect("previous report");
    assert!(prev.findings.iter().any(|finding| finding.rule == "secret_prefix"));
    assert!(session.is_some());
}

#[cfg(not(windows))]
#[test]
fn approve_installed_rejects_stale_epoch_foreign_folder_missing_file_and_tampering() {
    let tmp_a = TempDir::new("approve-a");
    let tmp_b = TempDir::new("approve-b");
    let jail_a = WorkspaceJail::new(&tmp_a.0).expect("jail a");
    let jail_b = WorkspaceJail::new(&tmp_b.0).expect("jail b");
    let storage = Storage::in_memory().expect("storage");

    let (_, missing_session) =
        prepare_import(&jail_a, CLEAN_SKILL.to_vec(), 10).expect("prepare missing");
    let missing_session = missing_session.expect("session for missing file");
    let err = approve_installed(&storage, &jail_a, missing_session, 10)
        .expect_err("missing installed file must fail");
    assert_eq!(
        err,
        ImportError::NotInstalled {
            id: "clean-notes".to_owned()
        }
    );

    install_skill(&tmp_a.0, "clean-notes", CLEAN_SKILL);
    let (_, session) = prepare_import(&jail_a, CLEAN_SKILL.to_vec(), 10).expect("prepare");
    let session = session.expect("session for installed file");

    let err = approve_installed(&storage, &jail_a, session.clone(), 11)
        .expect_err("stale epoch must fail");
    assert_eq!(err, ImportError::StaleSession);

    let err = approve_installed(&storage, &jail_b, session.clone(), 10)
        .expect_err("foreign folder must fail");
    assert_eq!(err, ImportError::FolderMismatch);

    fs::write(
        tmp_a.0.join(".hubneuro/skills/clean-notes/SKILL.md"),
        b"---\nid: clean-notes\ntitle: Tampered\n---\nChanged after prepare.\n",
    )
    .expect("tamper installed skill");
    let err = approve_installed(&storage, &jail_a, session, 10)
        .expect_err("tampered bytes must fail");
    assert_eq!(
        err,
        ImportError::InstalledHashMismatch {
            id: "clean-notes".to_owned()
        }
    );
}

#[cfg(not(windows))]
#[test]
fn clean_installed_skill_is_approved_with_v2_consent_and_revoke_removes_legacy_too() {
    let tmp = TempDir::new("approve-ok");
    install_skill(&tmp.0, "clean-notes", CLEAN_SKILL);
    let jail = WorkspaceJail::new(&tmp.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");

    let (screened, session) =
        prepare_import(&jail, CLEAN_SKILL.to_vec(), 42).expect("prepare");
    assert_eq!(screened.disposition, Disposition::EligibleForConsent);
    let session = session.expect("session");
    let source = approve_installed(&storage, &jail, session, 42).expect("approve");
    assert_eq!(source, "skill:v2:project:clean-notes");
    assert_eq!(SCHEMA_VERSION, 9);
    assert_eq!(storage.schema_version().expect("version"), 9);

    let folder_id = normalize_folder_id(jail.root());
    let expected_sha = sha256_hex(CLEAN_SKILL);
    let saved = storage
        .get_project_skill_consent(&folder_id, &source)
        .expect("get v2 consent")
        .expect("v2 consent row");
    assert_eq!(saved.source, source);
    assert_eq!(saved.content_sha256, expected_sha);

    let legacy = "skill:project:clean-notes";
    storage
        .grant_project_skill_consent(&folder_id, legacy, &expected_sha)
        .expect("grant legacy consent");
    assert!(
        storage
            .get_project_skill_consent(&folder_id, legacy)
            .expect("get legacy")
            .is_some()
    );

    let keys = consent_source_keys_for_revoke(&source);
    assert!(keys.iter().any(|key| key == &source));
    assert!(keys.iter().any(|key| key == legacy));
    for key in keys {
        let _ = storage
            .revoke_project_skill_consent(&folder_id, &key)
            .expect("revoke key");
    }

    assert!(
        storage
            .get_project_skill_consent(&folder_id, &source)
            .expect("get v2 after revoke")
            .is_none()
    );
    assert!(
        storage
            .get_project_skill_consent(&folder_id, legacy)
            .expect("get legacy after revoke")
            .is_none()
    );
    assert!(storage
        .list_project_skill_consents(&folder_id)
        .expect("list consents")
        .is_empty());
}

#[cfg(unix)]
#[test]
fn symlinked_installed_skill_directory_is_rejected() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("symlink-dir");
    let outside = TempDir::new("symlink-dir-outside");
    let real_dir = outside.0.join("clean-notes");
    fs::create_dir_all(&real_dir).expect("mkdir outside skill dir");
    fs::write(real_dir.join("SKILL.md"), CLEAN_SKILL).expect("write outside skill");
    let skills_dir = tmp.0.join(".hubneuro").join("skills");
    fs::create_dir_all(&skills_dir).expect("mkdir skills");
    symlink(&real_dir, skills_dir.join("clean-notes")).expect("symlink skill directory");

    let jail = WorkspaceJail::new(&tmp.0).expect("jail");
    let err = prepare_import(&jail, CLEAN_SKILL.to_vec(), 1)
        .expect_err("symlinked skill directory must be rejected");
    assert!(
        matches!(
            err,
            ImportError::Context(ContextError::SymlinkBlocked(_))
        ),
        "unexpected error: {err:?}"
    );
}

#[cfg(not(windows))]
#[test]
fn duplicate_skill_ids_in_same_scope_reject_whole_group() {
    let tmp = TempDir::new("duplicate-group");
    install_skill(
        &tmp.0,
        "folder-a",
        b"---\nid: dup-skill\ntitle: One\n---\nFirst body.\n",
    );
    install_skill(
        &tmp.0,
        "folder-b",
        b"---\nid: dup-skill\ntitle: Two\n---\nSecond body.\n",
    );
    let jail = WorkspaceJail::new(&tmp.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let grants = SessionGrants::default();
    let disabled = BTreeSet::new();
    let inventory = collect_with_options(
        &storage,
        Some(&jail),
        None,
        7,
        Profile::Code,
        TaskRoute::CodeEdit,
        "help",
        false,
        false,
        &Pick::Auto,
        &disabled,
        &grants,
        1,
    )
    .expect("collect inventory");

    let duplicate_items: Vec<_> = inventory
        .items
        .iter()
        .filter(|item| item.kind == SourceKind::ProjectSkill && item.id == "dup-skill")
        .collect();
    assert_eq!(
        duplicate_items.len(),
        2,
        "both files must be represented: {:?}",
        inventory.items
    );
    for item in duplicate_items {
        assert_eq!(item.state, AuditState::Rejected);
        assert_eq!(item.trust, Trust::Rejected);
        assert!(item.consent_source.is_none());
        assert!(item
            .findings
            .iter()
            .any(|finding| finding.rule == "duplicate_skill_id_group"));
    }
    assert_eq!(
        inventory
            .approved_payloads
            .iter()
            .filter(|payload| payload.kind == SourceKind::ProjectSkill)
            .count(),
        0,
        "neither member of a duplicate group may be approved"
    );
    assert_eq!(inventory.approved_count, 0);
}

#[cfg(not(windows))]
#[test]
fn skill_scan_over_entry_limit_reports_scan_truncated() {
    let tmp = TempDir::new("scan-limit");
    let skills = tmp.0.join(".hubneuro").join("skills");
    fs::create_dir_all(&skills).expect("mkdir skills root");
    for index in 0..520 {
        fs::write(skills.join(format!("entry-{index:04}.txt")), b"x").expect("write entry");
    }
    let jail = WorkspaceJail::new(&tmp.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let grants = SessionGrants::default();
    let disabled = BTreeSet::new();
    let inventory = collect_with_options(
        &storage,
        Some(&jail),
        None,
        8,
        Profile::Code,
        TaskRoute::CodeEdit,
        "help",
        false,
        false,
        &Pick::Auto,
        &disabled,
        &grants,
        1,
    )
    .expect("collect inventory");

    assert!(
        inventory.items.iter().any(|item| item
            .findings
            .iter()
            .any(|finding| finding.rule == "scan_truncated")),
        "scan truncation must be visible: {:?}",
        inventory.items
    );
    assert!(inventory.rejected_count >= 1);
}

#[cfg(not(windows))]
#[test]
fn installed_skill_at_cap_plus_one_is_rejected_as_too_large() {
    let tmp = TempDir::new("cap-plus-one");
    let oversized = vec![b'x'; MAX_EXTERNAL_SKILL_BYTES + 1];
    install_skill(&tmp.0, "clean-notes", &oversized);
    let jail = WorkspaceJail::new(&tmp.0).expect("jail");

    let err = prepare_import(&jail, CLEAN_SKILL.to_vec(), 1)
        .expect_err("installed skill larger than cap must be rejected");
    match err {
        ImportError::Context(ContextError::TooLarge {
            bytes, max, name, ..
        }) => {
            assert_eq!(max, MAX_EXTERNAL_SKILL_BYTES);
            assert!(bytes > max, "expected bytes > max, got {bytes} <= {max}");
            assert!(name.contains("skills"), "unexpected name: {name}");
        }
        other => panic!("expected TooLarge, got {other:?}"),
    }
}

#[cfg(windows)]
#[test]
fn prepare_import_fails_closed_with_unsupported_pinned_reader_on_windows() {
    let tmp = TempDir::new("windows-fail-closed");
    let jail = WorkspaceJail::new(&tmp.0).expect("jail");
    let err = prepare_import(&jail, CLEAN_SKILL.to_vec(), 1)
        .expect_err("Windows must reject pinned-root reads explicitly");
    match err {
        ImportError::Context(ContextError::Io(message)) => {
            assert!(
                message.contains("безопасное чтение не поддерживается"),
                "unexpected message: {message}"
            );
        }
        other => panic!("expected pinned-reader failure, got {other:?}"),
    }
}
