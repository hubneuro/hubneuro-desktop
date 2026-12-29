use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::write_lock::PerFolderWriteLock;
use super::{Digest, JailError, WorkspaceJail, digest_bytes, digest_to_hex};
use crate::storage::{CheckpointFile, NewCheckpointFile, Storage, StorageError};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Computes the lowercase hexadecimal SHA-256 digest of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    digest_to_hex(&digest_bytes(bytes))
}

#[derive(Debug, thiserror::Error)]
pub enum CheckpointError {
    #[error(transparent)]
    Jail(#[from] JailError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("checkpoint {0} was not found")]
    NotFound(i64),
    #[error("checkpoint file `{rel_path}` has no saved content")]
    MissingContent { rel_path: String },
    #[error("checkpoint file `{rel_path}` is a directory")]
    NotAFile { rel_path: String },
    #[error("file `{rel_path}` was modified after checkpoint: {reason}")]
    Conflict { rel_path: String, reason: String },
    #[error("workspace is busy with another write: {0}")]
    Busy(String),
    #[error("checkpoint I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Persisted metadata for one file captured inside a [`FileReceipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReceiptEntry {
    pub rel_path: String,
    pub existed_before: bool,
    pub after_sha256: Option<String>,
    pub lines_added: u32,
    pub lines_removed: u32,
}

/// Persistent summary of files modified by a checkpoint step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReceipt {
    pub checkpoint_id: i64,
    pub session_id: i64,
    pub message_id: Option<i64>,
    pub change_set_id: Option<String>,
    pub step_id: i64,
    pub summary: String,
    pub undone: bool,
    pub created_at: i64,
    pub files: Vec<FileReceiptEntry>,
}

/// Immutable reference to the completed assistant reply that owns an Undo suggestion.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReplyRef {
    pub session: i64,
    pub message: i64,
    pub workspace: PathBuf,
    pub epoch: u64,
}

/// Strictly scoped Undo target derived from a single completed assistant reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoTarget {
    One(ReplyRef, i64),
    Group(ReplyRef, String, Vec<i64>),
}

impl UndoTarget {
    pub fn reply(&self) -> &ReplyRef {
        match self {
            Self::One(reply, _) | Self::Group(reply, _, _) => reply,
        }
    }

    pub fn checkpoint_ids(&self) -> Vec<i64> {
        match self {
            Self::One(_, id) => vec![*id],
            Self::Group(_, _, ids) => ids.clone(),
        }
    }
}

/// Typed guard failure returned by [`recheck_undo`] before touching workspace files.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UndoGuardError {
    #[error("undo target workspace does not match the active folder")]
    WorkspaceMismatch,
    #[error("checkpoint {0} belongs to another chat session")]
    SessionMismatch(i64),
    #[error("checkpoint {0} belongs to another assistant reply")]
    MessageMismatch(i64),
    #[error("undo group is empty or contains duplicate/unsorted checkpoint IDs")]
    InvalidGroup,
    #[error("undo group membership changed in storage")]
    GroupMismatch,
    #[error("checkpoint {0} is already undone")]
    AlreadyUndone(i64),
    #[error("checkpoint {0} was not found")]
    NotFound(i64),
    #[error("file `{rel_path}` was modified after checkpoint: {reason}")]
    Conflict { rel_path: String, reason: String },
    #[error("workspace is busy with another write: {0}")]
    Busy(String),
    #[error("undo guard error: {0}")]
    Other(String),
}

/// Summary of files restored or removed by [`undo_checkpoint`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UndoReport {
    pub restored: Vec<String>,
    pub deleted: Vec<String>,
    pub already_undone: bool,
}

/// Git-free snapshot and undo manager for workspace file mutations.
#[derive(Debug, Clone, Copy, Default)]
pub struct CheckpointManager;

impl CheckpointManager {
    pub fn new() -> Self {
        Self
    }

    /// Snapshots the prior state of `rel_paths` before a write or patch.
    ///
    /// Every path is resolved through [`WorkspaceJail`] first; if any path is
    /// rejected, no checkpoint row is created. Existing files store their exact
    /// bytes (CRLF/LF preserved) and missing files store an absence marker.
    pub fn snapshot_before_write<I, P>(
        storage: &Storage,
        jail: &WorkspaceJail,
        session_id: i64,
        step_id: i64,
        summary: impl Into<String>,
        rel_paths: I,
    ) -> Result<i64, CheckpointError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        Self::snapshot_before_write_in_change_set(
            storage,
            jail,
            session_id,
            step_id,
            summary,
            None,
            rel_paths,
        )
    }

    /// Snapshots target files and persists the checkpoint together with its optional
    /// `change_set_id` inside one SQLite transaction BEFORE modifying disk.
    pub fn snapshot_before_write_in_change_set<I, P>(
        storage: &Storage,
        jail: &WorkspaceJail,
        session_id: i64,
        step_id: i64,
        summary: impl Into<String>,
        change_set_id: Option<&str>,
        rel_paths: I,
    ) -> Result<i64, CheckpointError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut seen: HashSet<PathBuf> = HashSet::new();
        let mut files: Vec<NewCheckpointFile> = Vec::new();

        for rel_path in rel_paths {
            let rel_path = rel_path.as_ref();
            let resolved = jail.resolve(rel_path)?;
            if resolved.is_dir() {
                return Err(CheckpointError::NotAFile {
                    rel_path: rel_path.display().to_string(),
                });
            }
            if !seen.insert(resolved.clone()) {
                continue;
            }

            let stored_rel_path = stored_relative_path(jail.root(), &resolved, rel_path)?;

            let (existed, content_blob) = match fs::read(&resolved) {
                Ok(bytes) => (true, Some(bytes)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => (false, None),
                Err(err) => return Err(CheckpointError::Io(err)),
            };

            files.push(NewCheckpointFile {
                rel_path: stored_rel_path,
                existed,
                content_blob,
            });
        }

        let summary = summary.into();
        let checkpoint_id = storage.create_checkpoint_in_change_set(
            session_id,
            step_id,
            &summary,
            change_set_id,
            &files,
        )?;
        Ok(checkpoint_id)
    }

    /// Records the SHA-256 of raw post-write bytes (CRLF/LF preserved) and line
    /// diff counts for `rel_path` inside `checkpoint_id`.
    pub fn record_after_write(
        storage: &Storage,
        jail: &WorkspaceJail,
        checkpoint_id: i64,
        rel_path: impl AsRef<Path>,
        lines_added: u32,
        lines_removed: u32,
    ) -> Result<(), CheckpointError> {
        let rel_path = rel_path.as_ref();
        let resolved = jail.resolve(rel_path)?;
        let stored_rel_path = stored_relative_path(jail.root(), &resolved, rel_path)?;
        let after_sha256 = match fs::read(&resolved) {
            Ok(bytes) => Some(sha256_hex(&bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(CheckpointError::Io(err)),
        };
        storage.update_checkpoint_file_after(
            checkpoint_id,
            &stored_rel_path,
            after_sha256.as_deref(),
            lines_added,
            lines_removed,
        )?;
        Ok(())
    }

    /// Reads the target file once after write, verifies its exact binary SHA-256
    /// digest equals `expected`, and records it while asserting that SQLite
    /// updated exactly one `checkpoint_files` row.
    pub fn record_after_write_checked(
        storage: &Storage,
        jail: &WorkspaceJail,
        checkpoint_id: i64,
        rel_path: impl AsRef<Path>,
        expected: Digest,
        delta: (u32, u32),
    ) -> Result<(), CheckpointError> {
        let rel_path = rel_path.as_ref();
        let resolved = jail.resolve(rel_path)?;
        let stored_rel_path = stored_relative_path(jail.root(), &resolved, rel_path)?;
        let bytes = fs::read(&resolved).map_err(CheckpointError::Io)?;
        let actual = digest_bytes(&bytes);
        if actual != expected {
            return Err(CheckpointError::Conflict {
                rel_path: stored_rel_path,
                reason: "контрольная сумма файла после записи не совпадает с ожидаемой".to_owned(),
            });
        }
        let expected_hex = digest_to_hex(&expected);
        storage.update_checkpoint_file_after_checked(
            checkpoint_id,
            &stored_rel_path,
            &expected_hex,
            delta.0,
            delta.1,
        )?;
        Ok(())
    }

    /// Returns persistent file receipts for every checkpoint in `session_id`.
    pub fn list_receipts(
        storage: &Storage,
        session_id: i64,
    ) -> Result<Vec<FileReceipt>, CheckpointError> {
        let checkpoints = storage.list_checkpoints(session_id)?;
        let mut receipts = Vec::with_capacity(checkpoints.len());
        for checkpoint in checkpoints {
            let files = storage
                .list_checkpoint_files(checkpoint.id)?
                .into_iter()
                .map(|file| FileReceiptEntry {
                    rel_path: file.rel_path,
                    existed_before: file.existed,
                    after_sha256: file.after_sha256,
                    lines_added: file.lines_added,
                    lines_removed: file.lines_removed,
                })
                .collect();
            receipts.push(FileReceipt {
                checkpoint_id: checkpoint.id,
                session_id: checkpoint.session_id,
                message_id: checkpoint.message_id,
                change_set_id: checkpoint.change_set_id,
                step_id: checkpoint.step_id,
                summary: checkpoint.summary,
                undone: checkpoint.undone,
                created_at: checkpoint.created_at,
                files,
            });
        }
        Ok(receipts)
    }

    /// Restores every file captured by `checkpoint_id` without conflict checks
    /// (delegates to [`Self::undo_checkpoint_checked`] with `force = true`).
    pub fn undo_checkpoint(
        storage: &Storage,
        jail: &WorkspaceJail,
        checkpoint_id: i64,
    ) -> Result<UndoReport, CheckpointError> {
        Self::undo_checkpoint_checked(storage, jail, checkpoint_id, true)
    }

    /// Restores every file captured by `checkpoint_id` and marks it undone.
    ///
    /// When `force` is `false`, every file with a recorded `after_sha256` is
    /// verified against the current raw bytes on disk before any mutation.
    /// If any file changed externally or disappeared, returns
    /// [`CheckpointError::Conflict`] leaving the workspace untouched.
    pub fn undo_checkpoint_checked(
        storage: &Storage,
        jail: &WorkspaceJail,
        checkpoint_id: i64,
        force: bool,
    ) -> Result<UndoReport, CheckpointError> {
        let lock_dir = PerFolderWriteLock::effective_lock_dir();
        let _lease = PerFolderWriteLock::shared()
            .try_acquire(jail, &lock_dir)
            .map_err(|err| CheckpointError::Busy(err.to_string()))?;
        Self::undo_checkpoint_checked_locked(storage, jail, checkpoint_id, force)
    }

    fn undo_checkpoint_checked_locked(
        storage: &Storage,
        jail: &WorkspaceJail,
        checkpoint_id: i64,
        force: bool,
    ) -> Result<UndoReport, CheckpointError> {
        let checkpoint = storage
            .get_checkpoint(checkpoint_id)?
            .ok_or(CheckpointError::NotFound(checkpoint_id))?;
        if checkpoint.undone {
            return Ok(UndoReport {
                already_undone: true,
                ..UndoReport::default()
            });
        }

        let files = storage.list_checkpoint_files(checkpoint_id)?;
        let work = Self::precheck_checkpoint_locked(jail, &files, force)?;

        let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (file, target) in &work {
            if !file.existed {
                continue;
            }
            let content = match file.content_blob.as_deref() {
                Some(content) => content,
                None => {
                    cleanup_staged(&staged);
                    return Err(CheckpointError::MissingContent {
                        rel_path: file.rel_path.clone(),
                    });
                }
            };
            if let Some(parent) = target.parent()
                && let Err(err) = fs::create_dir_all(parent)
            {
                cleanup_staged(&staged);
                return Err(CheckpointError::Io(err));
            }
            match create_temp_file(target, content) {
                Ok(temp_path) => staged.push((temp_path, target.clone())),
                Err(err) => {
                    cleanup_staged(&staged);
                    return Err(err);
                }
            }
        }

        let mut report = UndoReport::default();
        for (temp_path, target) in &staged {
            if let Err(err) = fs::rename(temp_path, target) {
                cleanup_staged(&staged);
                return Err(CheckpointError::Io(err));
            }
        }

        for (file, target) in &work {
            if file.existed {
                report.restored.push(file.rel_path.clone());
                continue;
            }
            match fs::remove_file(target) {
                Ok(()) => report.deleted.push(file.rel_path.clone()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    report.deleted.push(file.rel_path.clone());
                }
                Err(err) => return Err(CheckpointError::Io(err)),
            }
        }

        storage.mark_checkpoint_undone(checkpoint_id)?;
        Ok(report)
    }

    /// Reverts all non-undone checkpoints belonging to `(session_id, change_set_id)`
    /// in reverse checkpoint order (`id DESC`).
    ///
    /// When `force` is `false`, performs a conflict pre-check across every unique
    /// file path using the **latest** non-undone checkpoint touching that file
    /// before modifying disk. Any conflict returns [`CheckpointError::Conflict`]
    /// leaving all workspace files untouched.
    pub fn undo_change_set_checked(
        storage: &Storage,
        jail: &WorkspaceJail,
        session_id: i64,
        change_set_id: &str,
        force: bool,
    ) -> Result<UndoReport, CheckpointError> {
        let lock_dir = PerFolderWriteLock::effective_lock_dir();
        let _lease = PerFolderWriteLock::shared()
            .try_acquire(jail, &lock_dir)
            .map_err(|err| CheckpointError::Busy(err.to_string()))?;
        let checkpoints = storage.list_checkpoints_by_change_set(session_id, change_set_id)?;
        let pending: Vec<_> = checkpoints.into_iter().filter(|cp| !cp.undone).collect();
        if pending.is_empty() {
            return Ok(UndoReport {
                already_undone: true,
                ..UndoReport::default()
            });
        }
        Self::precheck_change_set_locked(storage, jail, &pending, force)?;
        Self::restore_change_set_locked(storage, jail, &pending, force)
    }

    fn restore_change_set_locked(
        storage: &Storage,
        jail: &WorkspaceJail,
        pending: &[crate::storage::Checkpoint],
        force: bool,
    ) -> Result<UndoReport, CheckpointError> {
        Self::restore_change_set_locked_with_hook(storage, jail, pending, force, |_| {})
    }

    fn restore_change_set_locked_with_hook<F>(
        storage: &Storage,
        jail: &WorkspaceJail,
        pending: &[crate::storage::Checkpoint],
        force: bool,
        mut after_step: F,
    ) -> Result<UndoReport, CheckpointError>
    where
        F: FnMut(i64),
    {
        let mut restored: Vec<String> = Vec::new();
        let mut deleted: Vec<String> = Vec::new();
        for checkpoint in pending {
            let step_report =
                match Self::undo_checkpoint_checked_locked(storage, jail, checkpoint.id, force) {
                    Ok(report) => report,
                    Err(CheckpointError::Conflict { rel_path, reason })
                        if !restored.is_empty() || !deleted.is_empty() =>
                    {
                        return Err(CheckpointError::Conflict {
                            rel_path,
                            reason: format!(
                                "{reason} во время группового отката (уже восстановлено: {}, удалено: {})",
                                restored.len(),
                                deleted.len()
                            ),
                        });
                    }
                    Err(err) => return Err(err),
                };
            for path in step_report.restored {
                if !deleted.contains(&path) && !restored.contains(&path) {
                    restored.push(path);
                }
            }
            for path in step_report.deleted {
                restored.retain(|existing| existing != &path);
                if !deleted.contains(&path) {
                    deleted.push(path);
                }
            }
            after_step(checkpoint.id);
        }
        Ok(UndoReport {
            restored,
            deleted,
            already_undone: pending.is_empty(),
        })
    }

    /// Re-verifies target session, reply message ownership, workspace root, group
    /// membership, and disk byte revisions under a single [`PerFolderWriteLock`] lease
    /// without mutating any file.
    pub fn recheck_undo(
        storage: &Storage,
        jail: &WorkspaceJail,
        target: &UndoTarget,
    ) -> Result<(), UndoGuardError> {
        let lock_dir = PerFolderWriteLock::effective_lock_dir();
        let _lease = PerFolderWriteLock::shared()
            .try_acquire(jail, &lock_dir)
            .map_err(|err| UndoGuardError::Busy(err.to_string()))?;
        Self::recheck_undo_locked(storage, jail, target, false)
    }

    /// Re-verifies `target` and restores all covered files under one single
    /// [`PerFolderWriteLock`] lease (never double-acquiring the lock).
    pub fn undo_target_checked(
        storage: &Storage,
        jail: &WorkspaceJail,
        target: &UndoTarget,
        force: bool,
    ) -> Result<UndoReport, UndoGuardError> {
        let lock_dir = PerFolderWriteLock::effective_lock_dir();
        let _lease = PerFolderWriteLock::shared()
            .try_acquire(jail, &lock_dir)
            .map_err(|err| UndoGuardError::Busy(err.to_string()))?;
        Self::recheck_undo_locked(storage, jail, target, force)?;
        match target {
            UndoTarget::One(_, cp_id) => {
                Self::undo_checkpoint_checked_locked(storage, jail, *cp_id, force)
                    .map_err(UndoGuardError::from_checkpoint)
            }
            UndoTarget::Group(reply, cs_id, _) => {
                let checkpoints = storage
                    .list_checkpoints_by_change_set(reply.session, cs_id)
                    .map_err(|err| UndoGuardError::Other(err.to_string()))?;
                let pending: Vec<_> = checkpoints.into_iter().filter(|cp| !cp.undone).collect();
                Self::restore_change_set_locked(storage, jail, &pending, force)
                    .map_err(UndoGuardError::from_checkpoint)
            }
        }
    }

    fn precheck_checkpoint_locked(
        jail: &WorkspaceJail,
        files: &[CheckpointFile],
        force: bool,
    ) -> Result<Vec<(CheckpointFile, PathBuf)>, CheckpointError> {
        let mut work: Vec<(CheckpointFile, PathBuf)> = Vec::with_capacity(files.len());
        for file in files {
            let resolved = jail.resolve(&file.rel_path)?;
            if resolved.is_dir() {
                return Err(CheckpointError::NotAFile {
                    rel_path: file.rel_path.clone(),
                });
            }
            if file.existed && file.content_blob.is_none() {
                return Err(CheckpointError::MissingContent {
                    rel_path: file.rel_path.clone(),
                });
            }
            work.push((file.clone(), resolved));
        }
        if !force {
            for (file, resolved) in &work {
                let Some(expected_hash) = file.after_sha256.as_deref() else {
                    return Err(CheckpointError::Conflict {
                        rel_path: file.rel_path.clone(),
                        reason: "контрольная сумма после записи не подтверждена (возможна неполная запись или ручная правка)".to_owned(),
                    });
                };
                match fs::read(resolved) {
                    Ok(bytes) => {
                        let actual_hash = sha256_hex(&bytes);
                        if actual_hash != expected_hash {
                            return Err(CheckpointError::Conflict {
                                rel_path: file.rel_path.clone(),
                                reason: "файл изменён вручную после правки".to_owned(),
                            });
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Err(CheckpointError::Conflict {
                            rel_path: file.rel_path.clone(),
                            reason: "файл был удалён или перемещён после правки".to_owned(),
                        });
                    }
                    Err(err) => return Err(CheckpointError::Io(err)),
                }
            }
        }
        Ok(work)
    }

    fn precheck_change_set_locked(
        storage: &Storage,
        jail: &WorkspaceJail,
        pending: &[crate::storage::Checkpoint],
        force: bool,
    ) -> Result<(), CheckpointError> {
        let mut prev_state_by_path: std::collections::HashMap<String, Option<String>> =
            std::collections::HashMap::new();
        for checkpoint in pending {
            let files = storage.list_checkpoint_files(checkpoint.id)?;
            for file in files {
                let resolved = jail.resolve(&file.rel_path)?;
                if resolved.is_dir() {
                    return Err(CheckpointError::NotAFile {
                        rel_path: file.rel_path,
                    });
                }
                if file.existed && file.content_blob.is_none() {
                    return Err(CheckpointError::MissingContent {
                        rel_path: file.rel_path,
                    });
                }
                if !force {
                    let Some(after_hash) = file.after_sha256.as_deref() else {
                        return Err(CheckpointError::Conflict {
                            rel_path: file.rel_path,
                            reason: "контрольная сумма после записи не подтверждена (возможна неполная запись или ручная правка)".to_owned(),
                        });
                    };
                    if let Some(expected_after) = prev_state_by_path.get(&file.rel_path) {
                        if expected_after.as_deref() != Some(after_hash) {
                            return Err(CheckpointError::Conflict {
                                rel_path: file.rel_path,
                                reason: "файл изменён вручную между шагами одного хода".to_owned(),
                            });
                        }
                    } else {
                        match fs::read(&resolved) {
                            Ok(bytes) => {
                                let actual_hash = sha256_hex(&bytes);
                                if actual_hash != after_hash {
                                    return Err(CheckpointError::Conflict {
                                        rel_path: file.rel_path,
                                        reason: "файл изменён вручную после правки".to_owned(),
                                    });
                                }
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                return Err(CheckpointError::Conflict {
                                    rel_path: file.rel_path,
                                    reason: "файл был удалён или перемещён после правки".to_owned(),
                                });
                            }
                            Err(err) => return Err(CheckpointError::Io(err)),
                        }
                    }
                    let before_hash = if file.existed {
                        file.content_blob.as_deref().map(sha256_hex)
                    } else {
                        None
                    };
                    prev_state_by_path.insert(file.rel_path.clone(), before_hash);
                }
            }
        }
        Ok(())
    }

    fn recheck_undo_locked(
        storage: &Storage,
        jail: &WorkspaceJail,
        target: &UndoTarget,
        force: bool,
    ) -> Result<(), UndoGuardError> {
        let reply = target.reply();
        if !reply.workspace.as_os_str().is_empty() {
            let expected_root = fs::canonicalize(&reply.workspace)
                .unwrap_or_else(|_| reply.workspace.clone());
            let actual_root = fs::canonicalize(jail.root())
                .unwrap_or_else(|_| jail.root().to_path_buf());
            if expected_root != actual_root {
                return Err(UndoGuardError::WorkspaceMismatch);
            }
        }

        match target {
            UndoTarget::One(_, cp_id) => {
                let cp = storage
                    .get_checkpoint(*cp_id)
                    .map_err(|err| UndoGuardError::Other(err.to_string()))?
                    .ok_or(UndoGuardError::NotFound(*cp_id))?;
                if cp.session_id != reply.session {
                    return Err(UndoGuardError::SessionMismatch(*cp_id));
                }
                if cp.message_id != Some(reply.message) {
                    return Err(UndoGuardError::MessageMismatch(*cp_id));
                }
                if cp.undone {
                    return Err(UndoGuardError::AlreadyUndone(*cp_id));
                }
                let files = storage
                    .list_checkpoint_files(*cp_id)
                    .map_err(|err| UndoGuardError::Other(err.to_string()))?;
                Self::precheck_checkpoint_locked(jail, &files, force)
                    .map(|_| ())
                    .map_err(UndoGuardError::from_checkpoint)
            }
            UndoTarget::Group(_, cs_id, expected_ids) => {
                if expected_ids.len() < 2
                    || expected_ids.windows(2).any(|w| w[0] >= w[1])
                {
                    return Err(UndoGuardError::InvalidGroup);
                }
                let all = storage
                    .list_checkpoints_by_change_set(reply.session, cs_id)
                    .map_err(|err| UndoGuardError::Other(err.to_string()))?;
                let pending: Vec<_> = all.into_iter().filter(|cp| !cp.undone).collect();
                if pending.is_empty() {
                    return Err(UndoGuardError::AlreadyUndone(expected_ids[0]));
                }
                let mut actual_ids: Vec<i64> = Vec::with_capacity(pending.len());
                for cp in &pending {
                    if cp.session_id != reply.session {
                        return Err(UndoGuardError::SessionMismatch(cp.id));
                    }
                    if cp.message_id != Some(reply.message) {
                        return Err(UndoGuardError::MessageMismatch(cp.id));
                    }
                    actual_ids.push(cp.id);
                }
                actual_ids.sort_unstable();
                if actual_ids != *expected_ids {
                    return Err(UndoGuardError::GroupMismatch);
                }
                Self::precheck_change_set_locked(storage, jail, &pending, force)
                    .map_err(UndoGuardError::from_checkpoint)
            }
        }
    }
}

impl UndoGuardError {
    fn from_checkpoint(err: CheckpointError) -> Self {
        match err {
            CheckpointError::Conflict { rel_path, reason } => Self::Conflict { rel_path, reason },
            CheckpointError::Busy(msg) => Self::Busy(msg),
            CheckpointError::NotFound(id) => Self::NotFound(id),
            other => Self::Other(other.to_string()),
        }
    }
}

/// Free-function form of [`CheckpointManager::snapshot_before_write`].
pub fn snapshot_before_write<I, P>(
    storage: &Storage,
    jail: &WorkspaceJail,
    session_id: i64,
    step_id: i64,
    summary: impl Into<String>,
    rel_paths: I,
) -> Result<i64, CheckpointError>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    CheckpointManager::snapshot_before_write(
        storage, jail, session_id, step_id, summary, rel_paths,
    )
}

/// Free-function form of [`CheckpointManager::snapshot_before_write_in_change_set`].
pub fn snapshot_before_write_in_change_set<I, P>(
    storage: &Storage,
    jail: &WorkspaceJail,
    session_id: i64,
    step_id: i64,
    summary: impl Into<String>,
    change_set_id: Option<&str>,
    rel_paths: I,
) -> Result<i64, CheckpointError>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    CheckpointManager::snapshot_before_write_in_change_set(
        storage,
        jail,
        session_id,
        step_id,
        summary,
        change_set_id,
        rel_paths,
    )
}

/// Free-function form of [`CheckpointManager::record_after_write`].
pub fn record_after_write(
    storage: &Storage,
    jail: &WorkspaceJail,
    checkpoint_id: i64,
    rel_path: impl AsRef<Path>,
    lines_added: u32,
    lines_removed: u32,
) -> Result<(), CheckpointError> {
    CheckpointManager::record_after_write(
        storage,
        jail,
        checkpoint_id,
        rel_path,
        lines_added,
        lines_removed,
    )
}

/// Free-function form of [`CheckpointManager::record_after_write_checked`].
pub fn record_after_write_checked(
    storage: &Storage,
    jail: &WorkspaceJail,
    checkpoint_id: i64,
    rel_path: impl AsRef<Path>,
    expected: Digest,
    delta: (u32, u32),
) -> Result<(), CheckpointError> {
    CheckpointManager::record_after_write_checked(
        storage,
        jail,
        checkpoint_id,
        rel_path,
        expected,
        delta,
    )
}

/// Free-function form of [`CheckpointManager::list_receipts`].
pub fn list_receipts(
    storage: &Storage,
    session_id: i64,
) -> Result<Vec<FileReceipt>, CheckpointError> {
    CheckpointManager::list_receipts(storage, session_id)
}

/// Free-function form of [`CheckpointManager::undo_checkpoint`].
pub fn undo_checkpoint(
    storage: &Storage,
    jail: &WorkspaceJail,
    checkpoint_id: i64,
) -> Result<UndoReport, CheckpointError> {
    CheckpointManager::undo_checkpoint(storage, jail, checkpoint_id)
}

/// Free-function form of [`CheckpointManager::undo_checkpoint_checked`].
pub fn undo_checkpoint_checked(
    storage: &Storage,
    jail: &WorkspaceJail,
    checkpoint_id: i64,
    force: bool,
) -> Result<UndoReport, CheckpointError> {
    CheckpointManager::undo_checkpoint_checked(storage, jail, checkpoint_id, force)
}

/// Free-function form of [`CheckpointManager::recheck_undo`].
pub fn recheck_undo(
    storage: &Storage,
    jail: &WorkspaceJail,
    target: &UndoTarget,
) -> Result<(), UndoGuardError> {
    CheckpointManager::recheck_undo(storage, jail, target)
}

/// Free-function form of [`CheckpointManager::undo_target_checked`].
pub fn undo_target_checked(
    storage: &Storage,
    jail: &WorkspaceJail,
    target: &UndoTarget,
    force: bool,
) -> Result<UndoReport, UndoGuardError> {
    CheckpointManager::undo_target_checked(storage, jail, target, force)
}

fn stored_relative_path(
    root: &Path,
    resolved: &Path,
    original: &Path,
) -> Result<String, CheckpointError> {
    let relative = resolved
        .strip_prefix(root)
        .map_err(|_| JailError::AccessDenied(original.to_path_buf()))?;
    let stored_rel_path = relative
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    if stored_rel_path.is_empty() {
        return Err(CheckpointError::NotAFile {
            rel_path: original.display().to_string(),
        });
    }
    Ok(stored_rel_path)
}

fn create_temp_file(target: &Path, content: &[u8]) -> Result<PathBuf, CheckpointError> {
    let parent = target.parent().ok_or_else(|| {
        CheckpointError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "checkpoint target has no parent directory",
        ))
    })?;
    for _ in 0..128 {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent.join(format!(
            ".hubneuro-undo-{}-{}.tmp",
            std::process::id(),
            id
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(mut file) => {
                let write_result = file
                    .write_all(content)
                    .and_then(|_| file.flush())
                    .and_then(|_| file.sync_all());
                if let Err(err) = write_result {
                    let _ = fs::remove_file(&temp_path);
                    return Err(CheckpointError::Io(err));
                }
                return Ok(temp_path);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(CheckpointError::Io(err)),
        }
    }
    Err(CheckpointError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate temporary undo file",
    )))
}

fn cleanup_staged(staged: &[(PathBuf, PathBuf)]) {
    for (temp_path, _) in staged {
        let _ = fs::remove_file(temp_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "hubneuro-checkpoint-test-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp workspace");
        root
    }

    fn setup(name: &str) -> (PathBuf, WorkspaceJail, Storage, i64) {
        let root = temp_root(name);
        let jail = WorkspaceJail::new(&root).expect("create jail");
        let storage = Storage::in_memory().expect("open storage");
        let workspace = root.to_string_lossy().into_owned();
        let session_id = storage
            .create_session("checkpoint test", &workspace, "Code", "model")
            .expect("create session");
        (root, jail, storage, session_id)
    }

    #[test]
    fn undo_restores_crlf_file_and_removes_created_file_without_git() {
        let (root, jail, storage, session_id) = setup("crlf-new");
        let notes = root.join("notes.txt");
        let draft = root.join("draft.txt");
        let original = b"first line\r\nsecond line\r\n";
        fs::write(&notes, original).expect("write notes");

        let checkpoint_id = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            1,
            "edit notes and create draft",
            ["notes.txt", "draft.txt"],
        )
        .expect("snapshot");

        fs::write(&notes, b"changed\n").expect("modify notes");
        fs::write(&draft, b"new draft\n").expect("create draft");
        assert!(!root.join(".git").exists());

        let report = CheckpointManager::undo_checkpoint(&storage, &jail, checkpoint_id)
            .expect("undo checkpoint");
        assert!(!report.already_undone);
        assert_eq!(report.restored, vec!["notes.txt".to_owned()]);
        assert_eq!(report.deleted, vec!["draft.txt".to_owned()]);
        assert_eq!(fs::read(&notes).expect("read restored notes"), original);
        assert!(!draft.exists());
        assert!(
            storage
                .get_checkpoint(checkpoint_id)
                .expect("get checkpoint")
                .expect("checkpoint present")
                .undone
        );

        // Second undo is a no-op and does not overwrite later changes.
        fs::write(&notes, b"later change").expect("later change");
        let second = CheckpointManager::undo_checkpoint(&storage, &jail, checkpoint_id)
            .expect("second undo");
        assert!(second.already_undone);
        assert_eq!(fs::read(&notes).expect("read later"), b"later change");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn undo_restores_a_deleted_file_byte_for_byte() {
        let (root, jail, storage, session_id) = setup("deleted");
        let file = root.join("data.bin");
        let original = b"\x00\x01CRLF\r\nline\n\xff".to_vec();
        fs::write(&file, &original).expect("write file");

        let checkpoint_id = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            7,
            "delete data.bin",
            ["data.bin"],
        )
        .expect("snapshot");
        fs::remove_file(&file).expect("delete file");
        assert!(!file.exists());

        let report = CheckpointManager::undo_checkpoint(&storage, &jail, checkpoint_id)
            .expect("undo checkpoint");
        assert_eq!(report.restored, vec!["data.bin".to_owned()]);
        assert!(report.deleted.is_empty());
        assert_eq!(fs::read(&file).expect("read restored"), original);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn snapshot_rejects_path_traversal_before_creating_checkpoint() {
        let (root, jail, storage, session_id) = setup("snapshot-traversal");
        let outside_name = format!(
            "hubneuro-checkpoint-outside-{}-{}.txt",
            std::process::id(),
            "snapshot"
        );
        let outside_path = root.parent().expect("temp parent").join(&outside_name);
        fs::write(&outside_path, b"outside secret").expect("write outside");

        let escape = format!("../{outside_name}");
        let result = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            1,
            "escape attempt",
            [escape.as_str()],
        );
        assert!(matches!(
            result,
            Err(CheckpointError::Jail(JailError::AccessDenied(_)))
        ));
        assert!(
            storage
                .list_checkpoints(session_id)
                .expect("list checkpoints")
                .is_empty()
        );

        let _ = fs::remove_file(&outside_path);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn undo_rejects_tampered_traversal_path_without_touching_outside() {
        let (root, jail, storage, session_id) = setup("undo-traversal");
        let outside_name = format!(
            "hubneuro-checkpoint-outside-{}-{}.txt",
            std::process::id(),
            "undo"
        );
        let outside_path = root.parent().expect("temp parent").join(&outside_name);
        let _ = fs::remove_file(&outside_path);

        let tampered = vec![NewCheckpointFile::existing(
            format!("../{outside_name}"),
            b"pwned".to_vec(),
        )];
        let checkpoint_id = storage
            .create_checkpoint(session_id, 1, "tampered", &tampered)
            .expect("insert tampered checkpoint");

        let result = CheckpointManager::undo_checkpoint(&storage, &jail, checkpoint_id);
        assert!(matches!(
            result,
            Err(CheckpointError::Jail(JailError::AccessDenied(_)))
        ));
        assert!(!outside_path.exists());
        assert!(
            !storage
                .get_checkpoint(checkpoint_id)
                .expect("get checkpoint")
                .expect("checkpoint present")
                .undone
        );

        let _ = fs::remove_file(&outside_path);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn snapshot_rejects_directories_and_deduplicates_paths() {
        let (root, jail, storage, session_id) = setup("dedup");
        fs::create_dir_all(root.join("sub")).expect("create subdir");
        fs::write(root.join("file.txt"), b"content").expect("write file");

        let dir_result = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            1,
            "directory",
            ["sub"],
        );
        assert!(matches!(dir_result, Err(CheckpointError::NotAFile { .. })));
        assert!(
            storage
                .list_checkpoints(session_id)
                .expect("list")
                .is_empty()
        );

        let checkpoint_id = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            1,
            "duplicate",
            ["file.txt", "./file.txt"],
        )
        .expect("snapshot");
        let files = storage
            .list_checkpoint_files(checkpoint_id)
            .expect("list files");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].rel_path, "file.txt");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn undo_creates_missing_parent_directories_for_restored_files() {
        let (root, jail, storage, session_id) = setup("nested");
        let nested = root.join("src").join("nested.txt");
        fs::create_dir_all(root.join("src")).expect("create src");
        fs::write(&nested, b"nested\r\n").expect("write nested");

        let checkpoint_id = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            2,
            "restore nested",
            ["src/nested.txt"],
        )
        .expect("snapshot");
        fs::remove_dir_all(root.join("src")).expect("remove src tree");

        let report = CheckpointManager::undo_checkpoint(&storage, &jail, checkpoint_id)
            .expect("undo checkpoint");
        assert_eq!(report.restored, vec!["src/nested.txt".to_owned()]);
        assert_eq!(fs::read(&nested).expect("read restored"), b"nested\r\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sha256_hex_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn undo_checked_detects_manual_crlf_edit_before_mutating_any_file() {
        let (root, jail, storage, session_id) = setup("conflict-atomic");
        let first = root.join("a.txt");
        let second = root.join("b.txt");
        fs::write(&first, b"a-old\r\n").expect("write a");
        fs::write(&second, b"b-old\r\n").expect("write b");

        let cp_id = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            1,
            "edit pair",
            ["a.txt", "b.txt"],
        )
        .expect("snapshot");
        fs::write(&first, b"a-agent\r\n").expect("write a agent");
        fs::write(&second, b"b-agent\r\n").expect("write b agent");
        CheckpointManager::record_after_write(&storage, &jail, cp_id, "a.txt", 1, 1)
            .expect("after a");
        CheckpointManager::record_after_write(&storage, &jail, cp_id, "b.txt", 1, 1)
            .expect("after b");

        // User edits only the second file (LF vs CRLF counts as modification).
        fs::write(&second, b"b-agent\n").expect("manual crlf edit");
        let err = CheckpointManager::undo_checkpoint_checked(&storage, &jail, cp_id, false)
            .expect_err("must conflict");
        assert!(matches!(err, CheckpointError::Conflict { ref rel_path, .. } if rel_path == "b.txt"));
        // First file must remain untouched (atomic pre-check).
        assert_eq!(fs::read(&first).expect("read a"), b"a-agent\r\n");
        assert_eq!(fs::read(&second).expect("read b"), b"b-agent\n");
        assert!(!storage.get_checkpoint(cp_id).expect("get").expect("cp").undone);

        // Force undo restores both files with exact original CRLF bytes.
        let report = CheckpointManager::undo_checkpoint_checked(&storage, &jail, cp_id, true)
            .expect("force undo");
        assert_eq!(report.restored, vec!["a.txt", "b.txt"]);
        assert_eq!(fs::read(&first).expect("read a"), b"a-old\r\n");
        assert_eq!(fs::read(&second).expect("read b"), b"b-old\r\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn list_receipts_returns_line_counts_message_id_and_undone_state() {
        let (root, jail, storage, session_id) = setup("receipts");
        let target = root.join("notes.txt");
        fs::write(&target, b"old\n").expect("write old");
        let msg_id = storage
            .add_message(session_id, "assistant", "Готово")
            .expect("add msg");
        let cp_id = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            3,
            "write_file: notes.txt",
            ["notes.txt"],
        )
        .expect("snapshot");
        fs::write(&target, b"new1\nnew2\n").expect("write new");
        CheckpointManager::record_after_write(&storage, &jail, cp_id, "notes.txt", 2, 1)
            .expect("record after");
        storage
            .attach_checkpoints_to_message(&[cp_id], msg_id)
            .expect("attach");

        let receipts = CheckpointManager::list_receipts(&storage, session_id).expect("list");
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].checkpoint_id, cp_id);
        assert_eq!(receipts[0].message_id, Some(msg_id));
        assert_eq!(receipts[0].step_id, 3);
        assert!(!receipts[0].undone);
        assert_eq!(receipts[0].files.len(), 1);
        assert_eq!(receipts[0].files[0].rel_path, "notes.txt");
        assert_eq!(receipts[0].files[0].lines_added, 2);
        assert_eq!(receipts[0].files[0].lines_removed, 1);
        assert_eq!(
            receipts[0].files[0].after_sha256.as_deref(),
            Some(sha256_hex(b"new1\nnew2\n").as_str())
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn group_undo_rechecks_after_hash_before_each_step_and_preserves_mid_undo_manual_edit() {
        let (root, jail, storage, session_id) = setup("group-mid-edit");
        let target = root.join("same.txt");
        fs::write(&target, b"v0\n").expect("write v0");

        let cp_a = CheckpointManager::snapshot_before_write_in_change_set(
            &storage,
            &jail,
            session_id,
            1,
            "step A",
            Some("cs-abc"),
            ["same.txt"],
        )
        .expect("cp A");
        fs::write(&target, b"v1\n").expect("write v1");
        CheckpointManager::record_after_write_checked(
            &storage,
            &jail,
            cp_a,
            "same.txt",
            digest_bytes(b"v1\n"),
            (1, 1),
        )
        .expect("after A");

        let cp_b = CheckpointManager::snapshot_before_write_in_change_set(
            &storage,
            &jail,
            session_id,
            2,
            "step B",
            Some("cs-abc"),
            ["same.txt"],
        )
        .expect("cp B");
        fs::write(&target, b"v2\n").expect("write v2");
        CheckpointManager::record_after_write_checked(
            &storage,
            &jail,
            cp_b,
            "same.txt",
            digest_bytes(b"v2\n"),
            (1, 1),
        )
        .expect("after B");

        let cp_c = CheckpointManager::snapshot_before_write_in_change_set(
            &storage,
            &jail,
            session_id,
            3,
            "step C",
            Some("cs-abc"),
            ["same.txt"],
        )
        .expect("cp C");
        fs::write(&target, b"v3\n").expect("write v3");
        CheckpointManager::record_after_write_checked(
            &storage,
            &jail,
            cp_c,
            "same.txt",
            digest_bytes(b"v3\n"),
            (1, 1),
        )
        .expect("after C");

        let pending = storage
            .list_checkpoints_by_change_set(session_id, "cs-abc")
            .expect("list cs");
        assert_eq!(pending.len(), 3);
        assert_eq!(pending[0].id, cp_c);

        // Simulate a concurrent manual edit arriving right after reverting step C -> B,
        // before reverting step B -> A. Step B must re-check disk against B.after_sha256
        // and refuse to overwrite the manual edit.
        let err = CheckpointManager::restore_change_set_locked_with_hook(
            &storage,
            &jail,
            &pending,
            false,
            |undone_id| {
                if undone_id == cp_c {
                    fs::write(&target, b"manual-between-steps\n").expect("manual edit");
                }
            },
        )
        .expect_err("mid-undo manual edit must trigger Conflict");
        assert!(matches!(
            err,
            CheckpointError::Conflict { ref rel_path, .. } if rel_path == "same.txt"
        ));
        assert_eq!(
            fs::read(&target).expect("read after conflict"),
            b"manual-between-steps\n"
        );
        assert!(storage.get_checkpoint(cp_c).expect("get C").expect("C").undone);
        assert!(!storage.get_checkpoint(cp_b).expect("get B").expect("B").undone);
        assert!(!storage.get_checkpoint(cp_a).expect("get A").expect("A").undone);

        // Clean A -> B -> C group undo without external edits restores exact v0 bytes.
        let target2 = root.join("clean.txt");
        fs::write(&target2, b"c0\n").expect("write c0");
        for (step, bytes) in [(4, b"c1\n".as_slice()), (5, b"c2\n"), (6, b"c3\n")] {
            let cp = CheckpointManager::snapshot_before_write_in_change_set(
                &storage,
                &jail,
                session_id,
                step,
                format!("clean {step}"),
                Some("cs-clean"),
                ["clean.txt"],
            )
            .expect("clean cp");
            fs::write(&target2, bytes).expect("write clean");
            CheckpointManager::record_after_write_checked(
                &storage,
                &jail,
                cp,
                "clean.txt",
                digest_bytes(bytes),
                (1, 1),
            )
            .expect("clean after");
        }
        let report = CheckpointManager::undo_change_set_checked(
            &storage, &jail, session_id, "cs-clean", false,
        )
        .expect("clean A->B->C undo");
        assert_eq!(report.restored, vec!["clean.txt".to_owned()]);
        assert_eq!(fs::read(&target2).expect("read c0"), b"c0\n");

        let _ = fs::remove_dir_all(&root);
    }
}
