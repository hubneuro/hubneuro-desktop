//! Evidence-backed file-ops continuity projection on SQLite `v9` (`Phase 13F`).
//!
//! Reads strictly bounded checkpoint metadata (zero eager `content_blob` reads).
//! Missing `after_sha256` maps to [`Proof::Unconfirmed`] (never inferred deletion),
//! undone entries map to [`Proof::Historical`], and disk drift produces
//! [`Proof::Conflict`] with `GapCode::UnknownWrites`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::security::{Rev, WorkspaceJail, digest_bytes, hex_to_digest};
use crate::storage::{Storage, StorageError};
use crate::task_state::TaskStateRecord;

pub const DEFAULT_FILE_OPS_LIMIT: usize = 200;

/// Operation kind recorded in continuity history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Read,
    Create,
    Edit,
    Remove,
    Undo,
    Verify,
    UnknownExternal,
}

/// Strength of host evidence backing a [`FileOp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    Confirmed,
    Conflict,
    Unconfirmed,
    Historical,
}

/// Explicitly tracked continuity gaps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GapCode {
    UnknownWrites(PathBuf),
    MissingAfterHash(PathBuf),
    UnreadablePath(PathBuf),
    Truncated,
}

/// One projected file operation backed by host metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOp {
    pub rel: PathBuf,
    pub kind: OpKind,
    pub before: Option<Rev>,
    pub after: Option<Rev>,
    pub checkpoint: Option<i64>,
    pub change_set: Option<String>,
    pub proof: Proof,
}

/// Reconstructed continuity state for one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Continuity {
    pub task: Option<TaskStateRecord>,
    pub ops: Vec<FileOp>,
    pub unresolved: Vec<GapCode>,
}

#[derive(Debug, thiserror::Error)]
pub enum ResumeError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("path outside workspace jail: {0}")]
    OutsideWorkspace(String),
    #[error("relay validation failed: {0}")]
    InvalidRelay(&'static str),
    #[error("sensitive material blocked from relay or continuity export")]
    SensitiveBlocked,
    #[error("base revision conflict on `{0}`")]
    BaseConflict(String),
    #[error("exploration budget exceeded")]
    BudgetExceeded,
    #[error("tool `{0}` is forbidden in read-only exploration")]
    ToolForbidden(String),
}

/// Rebuilds continuity strictly from bounded metadata + verified disk revisions.
pub fn rebuild(
    db: &Storage,
    jail: &WorkspaceJail,
    session_id: i64,
    limit: usize,
) -> Result<Continuity, ResumeError> {
    let effective_limit = limit.clamp(1, 500);
    let rows = db.list_checkpoint_metadata(session_id, effective_limit)?;
    let truncated = rows.len() == effective_limit;
    let task = db.get_task_state(session_id)?;

    let mut ops = Vec::with_capacity(rows.len());
    let mut unresolved = Vec::new();
    let mut latest_by_rel: BTreeMap<PathBuf, usize> = BTreeMap::new();

    for row in rows {
        let rel = PathBuf::from(&row.rel_path);
        let after = row
            .after_sha256
            .as_deref()
            .and_then(hex_to_digest)
            .map(Rev::Present);
        let kind = if row.undone {
            OpKind::Undo
        } else if !row.existed_before {
            OpKind::Create
        } else if after.is_none() {
            // Never infer deletion when `after_sha256` is absent.
            OpKind::Edit
        } else {
            OpKind::Edit
        };
        let proof = if row.undone {
            Proof::Historical
        } else if after.is_none() {
            unresolved.push(GapCode::MissingAfterHash(rel.clone()));
            Proof::Unconfirmed
        } else {
            Proof::Confirmed
        };
        let idx = ops.len();
        ops.push(FileOp {
            rel: rel.clone(),
            kind,
            before: None,
            after,
            checkpoint: Some(row.checkpoint_id),
            change_set: row.change_set_id,
            proof,
        });
        if !row.undone {
            latest_by_rel.insert(rel, idx);
        }
    }

    // Check only active latest non-undone entries against disk revisions.
    for (rel, idx) in latest_by_rel {
        let expected = ops[idx].after;
        match current_disk_rev(jail, &rel) {
            Ok(actual) => {
                if let Some(exp) = expected
                    && actual != exp
                {
                    ops[idx].proof = Proof::Conflict;
                    unresolved.push(GapCode::UnknownWrites(rel));
                }
            }
            Err(_) => {
                ops[idx].proof = Proof::Unconfirmed;
                unresolved.push(GapCode::UnreadablePath(rel));
            }
        }
    }

    if truncated {
        unresolved.push(GapCode::Truncated);
    }

    Ok(Continuity {
        task,
        ops,
        unresolved,
    })
}

fn current_disk_rev(jail: &WorkspaceJail, rel: &Path) -> Result<Rev, std::io::Error> {
    let resolved = jail
        .resolve(rel)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::PermissionDenied, "outside jail"))?;
    match fs::read(&resolved) {
        Ok(bytes) => Ok(Rev::Present(digest_bytes(&bytes))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Rev::Missing),
        Err(err) => Err(err),
    }
}
