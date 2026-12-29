//! Per-folder non-cloneable RAII write lock shared across tabs and processes.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::security::{WorkspaceJail, sha256_hex};

/// Canonicalized folder identifier paired with a stable SHA-256 hash for lock files.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FolderId {
    canonical: String,
    hash_hex: String,
}

impl FolderId {
    pub fn from_jail(jail: &WorkspaceJail) -> Self {
        Self::from_path(jail.root())
    }

    pub fn from_path(path: &Path) -> Self {
        let canonical_path = dunce::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mut normalized = canonical_path.to_string_lossy().replace('\\', "/");
        if normalized.len() > 1 {
            let trimmed = normalized.trim_end_matches('/');
            if !trimmed.is_empty() && !(trimmed.len() == 2 && trimmed.ends_with(':')) {
                normalized = trimmed.to_owned();
            }
        }
        #[cfg(windows)]
        {
            normalized = normalized.to_lowercase();
        }
        let hash_hex = sha256_hex(normalized.as_bytes());
        Self {
            canonical: normalized,
            hash_hex,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    pub fn hash_hex(&self) -> &str {
        &self.hash_hex
    }

    pub fn lock_file_name(&self) -> String {
        format!("write-{}.lock", self.hash_hex)
    }
}

/// Errors returned when trying to acquire a [`WriteLease`].
#[derive(Debug, thiserror::Error)]
pub enum WriteLockError {
    #[error("папка занята другой записью: {folder}")]
    Busy { folder: String },
    #[error("ошибка блокировки записи: {0}")]
    Io(#[from] std::io::Error),
}

/// Coordinates exclusive writes per canonical workspace folder both within one
/// process (`tokio::sync::Mutex`) and across processes (`std::fs::File::try_lock`).
#[derive(Debug, Default)]
pub struct PerFolderWriteLock {
    registry: Mutex<HashMap<String, Weak<AsyncMutex<()>>>>,
}

impl PerFolderWriteLock {
    pub fn new() -> Self {
        Self::default()
    }

    /// Default OS directory for cross-process lock files: `<data_dir>/hubneuro/locks`.
    pub fn default_lock_dir() -> Option<PathBuf> {
        dirs::data_dir().map(|dir| dir.join("hubneuro").join("locks"))
    }

    /// Unified cross-process lock directory used by built-in tools, Undo, and ACP.
    pub fn effective_lock_dir() -> PathBuf {
        Self::default_lock_dir().unwrap_or_else(|| std::env::temp_dir().join("hubneuro-locks"))
    }

    /// Process-wide shared lock registry coordinated across tools, Undo, and ACP.
    pub fn shared() -> &'static PerFolderWriteLock {
        static SHARED: OnceLock<PerFolderWriteLock> = OnceLock::new();
        SHARED.get_or_init(PerFolderWriteLock::new)
    }

    /// Attempts to acquire an exclusive write lease without blocking.
    /// Returns [`WriteLockError::Busy`] immediately if another tab or process
    /// holds the lock for the same canonical folder.
    pub fn try_acquire(
        &self,
        jail: &WorkspaceJail,
        lock_dir: &Path,
    ) -> Result<WriteLease, WriteLockError> {
        let folder_id = FolderId::from_jail(jail);
        let mutex_arc = {
            let mut map = self
                .registry
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.retain(|_, weak| weak.strong_count() > 0);
            if let Some(existing) = map.get(&folder_id.hash_hex).and_then(Weak::upgrade) {
                existing
            } else {
                let created = Arc::new(AsyncMutex::new(()));
                map.insert(folder_id.hash_hex.clone(), Arc::downgrade(&created));
                created
            }
        };

        let guard = mutex_arc.try_lock_owned().map_err(|_| WriteLockError::Busy {
            folder: folder_id.canonical.clone(),
        })?;

        fs::create_dir_all(lock_dir)?;
        let lock_path = lock_dir.join(folder_id.lock_file_name());
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;

        match file.try_lock() {
            Ok(()) => Ok(WriteLease {
                folder_id,
                _guard: guard,
                _file: file,
            }),
            Err(TryLockError::WouldBlock) => Err(WriteLockError::Busy {
                folder: folder_id.canonical,
            }),
            Err(TryLockError::Error(err)) => Err(WriteLockError::Io(err)),
        }
    }
}

/// Non-cloneable RAII write lease. Both the OS file lock and the in-process
/// mutex guard are released automatically on drop (including unwind/cancel).
#[derive(Debug)]
pub struct WriteLease {
    folder_id: FolderId,
    _guard: OwnedMutexGuard<()>,
    _file: File,
}

impl WriteLease {
    pub fn folder_id(&self) -> &FolderId {
        &self.folder_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "hubneuro-writelock-{tag}-{}-{nonce}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn second_writer_receives_busy_and_releases_on_drop_and_panic() {
        let ws = TempDir::new("ws");
        let locks = TempDir::new("locks");
        let jail = WorkspaceJail::new(&ws.0).unwrap();
        let manager = PerFolderWriteLock::new();

        let lease1 = manager.try_acquire(&jail, &locks.0).unwrap();
        assert_eq!(lease1.folder_id().hash_hex().len(), 64);

        // Same instance returns Busy immediately.
        assert!(matches!(
            manager.try_acquire(&jail, &locks.0),
            Err(WriteLockError::Busy { .. })
        ));

        // Separate manager (simulating another process) also sees Busy via OS file lock.
        let other_manager = PerFolderWriteLock::new();
        assert!(matches!(
            other_manager.try_acquire(&jail, &locks.0),
            Err(WriteLockError::Busy { .. })
        ));

        drop(lease1);

        // Panic unwind while holding lease still releases both locks.
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let _lease = manager.try_acquire(&jail, &locks.0).unwrap();
            std::panic::resume_unwind(Box::new("simulated unwind"));
        }));
        assert!(outcome.is_err());

        let lease_after = manager.try_acquire(&jail, &locks.0).unwrap();
        assert_eq!(lease_after.folder_id(), &FolderId::from_jail(&jail));
    }
}
