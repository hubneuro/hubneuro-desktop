#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hubneuro_core::{
    CheckpointManager, ConsentError, FallbackChallenge, FallbackFileStore, KeyringWithFallback,
    MediaKind, MediaProfileStore, ReplyRef, SecretError, SecretStore, SecretString,
    SecretStorageKind, Storage, UndoGuardError, UndoTarget, WorkspaceJail, confirm_fallback,
    digest_bytes, recheck_undo, undo_target_checked,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hubneuro-consent-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("mkdir temp");
        Self(root)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct UnavailableKeyring;

impl SecretStore for UnavailableKeyring {
    fn get(&self, _account: &str) -> Result<Option<SecretString>, SecretError> {
        Err(SecretError::Unavailable("no keyring".to_owned()))
    }

    fn set(&self, _account: &str, _secret: &SecretString) -> Result<(), SecretError> {
        Err(SecretError::Unavailable("no keyring".to_owned()))
    }

    fn delete(&self, _account: &str) -> Result<(), SecretError> {
        Err(SecretError::Unavailable("no keyring".to_owned()))
    }
}

#[test]
fn keyring_with_fallback_set_fails_closed_without_consent() {
    let dir = TempDir::new("fail-closed");
    let fb_path = dir.0.join("secrets.json");
    let store = KeyringWithFallback::new(UnavailableKeyring, FallbackFileStore::new(fb_path.clone()));
    let secret = SecretString::new("synthetic-api-token-12345");

    let err = store
        .set("api_key:test", &secret)
        .expect_err("silent plaintext fallback must fail");
    assert!(matches!(err, SecretError::FallbackConsentRequired(_)));
    assert!(!fb_path.exists(), "must write zero plaintext bytes");

    let err2 = store
        .set_with_consent("api_key:test", &secret, false)
        .expect_err("unchecked consent must fail");
    assert!(matches!(err2, SecretError::FallbackConsentRequired(_)));
    assert!(!fb_path.exists());

    let kind = store
        .set_with_consent("api_key:test", &secret, true)
        .expect("explicit consent allowed");
    assert_eq!(kind, SecretStorageKind::PlaintextFallback);
    assert!(fb_path.exists());
}

#[test]
fn fallback_challenge_rejects_unchecked_and_stale_inputs_without_secrets() {
    let unchecked = FallbackChallenge {
        origin: "https://api.example.com:443".to_owned(),
        edit_epoch: 3,
        request: 7,
        checked: false,
    };
    assert_eq!(
        confirm_fallback(&unchecked, "https://api.example.com:443", 3, 7),
        Err(ConsentError::NotChecked)
    );

    let checked = FallbackChallenge {
        checked: true,
        ..unchecked
    };
    assert_eq!(
        confirm_fallback(&checked, "https://other.example.com:443", 3, 7),
        Err(ConsentError::OriginMismatch)
    );
    assert_eq!(
        confirm_fallback(&checked, "https://api.example.com:443", 4, 7),
        Err(ConsentError::StaleEpoch)
    );
    assert_eq!(
        confirm_fallback(&checked, "https://api.example.com:443", 3, 8),
        Err(ConsentError::StaleRequest)
    );
    let grant = confirm_fallback(&checked, "https://api.example.com:443", 3, 7)
        .expect("matching current challenge succeeds");
    assert_eq!(grant.origin(), "https://api.example.com:443");
    assert_eq!(grant.edit_epoch(), 3);
    assert_eq!(grant.request(), 7);
}

#[test]
fn byok_media_profiles_refuse_plaintext_fallback_even_with_consent_flag() {
    let dir = TempDir::new("byok-os-only");
    let profiles_path = dir.0.join("media_profiles.json");
    let fb_path = dir.0.join("secrets.json");
    let store = KeyringWithFallback::new(UnavailableKeyring, FallbackFileStore::new(fb_path.clone()));

    let err = MediaProfileStore::upsert_profile_with_consent(
        &profiles_path,
        &store,
        "byok-test",
        "BYOK Test",
        "https://media.example.com/v1",
        "img-model",
        vec![MediaKind::Image],
        Some(&SecretString::new("synthetic-byok-secret")),
        false,
        true,
    )
    .expect_err("BYOK must reject plaintext fallback");
    assert!(err.to_string().contains("хранилище ОС"));
    assert!(!fb_path.exists());
    assert!(!profiles_path.exists());
}

#[test]
fn recheck_undo_and_group_undo_enforce_membership_and_zero_partial_restore() {
    let dir = TempDir::new("undo-guard");
    let other_dir = TempDir::new("other-ws");
    let jail = WorkspaceJail::new(&dir.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("Undo Guard", &dir.0.to_string_lossy(), "code", "deepseek")
        .expect("session");
    let msg_a = storage.add_message(sid, "assistant", "правка A").expect("msg a");
    let msg_b = storage.add_message(sid, "assistant", "ответ B без правок").expect("msg b");

    fs::write(dir.0.join("one.txt"), b"v0-one").expect("seed one");
    fs::write(dir.0.join("two.txt"), b"v0-two").expect("seed two");

    let cp1 = CheckpointManager::snapshot_before_write(&storage, &jail, sid, 1, "edit one", ["one.txt"])
        .expect("cp1");
    storage.attach_checkpoints_to_message(&[cp1], msg_a).expect("attach cp1");
    storage.set_checkpoint_change_set(cp1, "cs-turn-a").expect("cs cp1");
    fs::write(dir.0.join("one.txt"), b"v1-one").expect("write one");
    CheckpointManager::record_after_write_checked(
        &storage,
        &jail,
        cp1,
        "one.txt",
        digest_bytes(b"v1-one"),
        (1, 1),
    )
    .expect("rec cp1");

    let cp2 = CheckpointManager::snapshot_before_write(&storage, &jail, sid, 2, "edit two", ["two.txt"])
        .expect("cp2");
    storage.attach_checkpoints_to_message(&[cp2], msg_a).expect("attach cp2");
    storage.set_checkpoint_change_set(cp2, "cs-turn-a").expect("cs cp2");
    fs::write(dir.0.join("two.txt"), b"v1-two").expect("write two");
    CheckpointManager::record_after_write_checked(
        &storage,
        &jail,
        cp2,
        "two.txt",
        digest_bytes(b"v1-two"),
        (1, 1),
    )
    .expect("rec cp2");

    let reply_a = ReplyRef {
        session: sid,
        message: msg_a,
        workspace: dir.0.clone(),
        epoch: 1,
    };
    let reply_b = ReplyRef {
        message: msg_b,
        ..reply_a.clone()
    };
    let wrong_ws = ReplyRef {
        workspace: other_dir.0.clone(),
        ..reply_a.clone()
    };

    let mut ids = vec![cp1, cp2];
    ids.sort_unstable();
    let group_a = UndoTarget::Group(reply_a.clone(), "cs-turn-a".to_owned(), ids.clone());
    let group_b = UndoTarget::Group(reply_b, "cs-turn-a".to_owned(), ids.clone());
    let group_wrong_ws = UndoTarget::Group(wrong_ws, "cs-turn-a".to_owned(), ids.clone());
    let partial_group = UndoTarget::Group(reply_a, "cs-turn-a".to_owned(), vec![cp1, cp2 + 99]);

    // Clean check passes under a single lease.
    recheck_undo(&storage, &jail, &group_a).expect("clean group recheck");
    assert!(matches!(
        recheck_undo(&storage, &jail, &group_b),
        Err(UndoGuardError::MessageMismatch(_))
    ));
    assert!(matches!(
        recheck_undo(&storage, &jail, &group_wrong_ws),
        Err(UndoGuardError::WorkspaceMismatch)
    ));
    assert!(matches!(
        recheck_undo(&storage, &jail, &partial_group),
        Err(UndoGuardError::GroupMismatch)
    ));

    // Modify second file manually: group conflict must restore ZERO files (one.txt stays v1-one).
    fs::write(dir.0.join("two.txt"), b"manual-edit").expect("manual two");
    let conflict = undo_target_checked(&storage, &jail, &group_a, false)
        .expect_err("conflict must block whole group");
    assert!(matches!(conflict, UndoGuardError::Conflict { ref rel_path, .. } if rel_path == "two.txt"));
    assert_eq!(fs::read(dir.0.join("one.txt")).expect("read one"), b"v1-one");
    assert_eq!(fs::read(dir.0.join("two.txt")).expect("read two"), b"manual-edit");

    // Force undo restores both files atomically under one lease.
    let report = undo_target_checked(&storage, &jail, &group_a, true).expect("force undo");
    assert_eq!(report.restored.len(), 2);
    assert_eq!(fs::read(dir.0.join("one.txt")).expect("read one"), b"v0-one");
    assert_eq!(fs::read(dir.0.join("two.txt")).expect("read two"), b"v0-two");
}
