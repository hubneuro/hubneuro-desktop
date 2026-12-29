use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::security::redact_secrets;
use crate::task_state::{CompletionStatus, TaskPhase, TaskStateRecord};

/// Current SQLite schema version stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 9;

const SCHEMA_V1: &str = r#"
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    workspace_root TEXT NOT NULL,
    mode TEXT NOT NULL,
    model TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    local_only INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_messages_session ON messages(session_id, id);

CREATE TABLE tool_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    step_id INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    status TEXT NOT NULL,
    output_raw TEXT,
    output_compacted TEXT,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_tool_calls_session ON tool_calls(session_id, step_id, id);

CREATE TABLE checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    step_id INTEGER NOT NULL,
    summary TEXT NOT NULL,
    undone INTEGER NOT NULL DEFAULT 0 CHECK (undone IN (0, 1)),
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_checkpoints_session ON checkpoints(session_id, step_id, id);

CREATE TABLE checkpoint_files (
    checkpoint_id INTEGER NOT NULL REFERENCES checkpoints(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    existed INTEGER NOT NULL CHECK (existed IN (0, 1)),
    content_blob BLOB,
    PRIMARY KEY (checkpoint_id, rel_path)
);
"#;

const SCHEMA_V2_MIGRATION: &str = r#"
CREATE TABLE IF NOT EXISTS usage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER REFERENCES sessions(id) ON DELETE SET NULL,
    model TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    cached_tokens INTEGER NOT NULL,
    total_tokens INTEGER NOT NULL,
    estimated_cost_micro_usd INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_usage_events_created ON usage_events(created_at);
"#;

/// Metadata-only checkpoint entry (omits `content_blob`, `Phase 13F`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointMetaEntry {
    pub checkpoint_id: i64,
    pub undone: bool,
    pub change_set_id: Option<String>,
    pub rel_path: String,
    pub existed_before: bool,
    pub after_sha256: Option<String>,
}

/// Aggregated local token/cost usage across rolling 5h, UTC day, and UTC week windows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsageWindowSummary {
    pub five_hour_requests: u64,
    pub five_hour_tokens: u64,
    pub five_hour_prompt_tokens: u64,
    pub five_hour_cached_tokens: u64,
    pub five_hour_cost_micro_usd: u64,
    pub five_hour_unpriced_rows: u64,
    pub oldest_five_hour_ts: Option<i64>,
    pub today_requests: u64,
    pub today_tokens: u64,
    pub today_cost_micro_usd: u64,
    pub today_unpriced_rows: u64,
    pub week_requests: u64,
    pub week_tokens: u64,
    pub week_prompt_tokens: u64,
    pub week_cached_tokens: u64,
    pub week_cost_micro_usd: u64,
    pub week_unpriced_rows: u64,
    pub total_requests: u64,
    pub total_tokens: u64,
    pub total_prompt_tokens: u64,
    pub total_cached_tokens: u64,
    pub total_cost_micro_usd: u64,
    pub total_unpriced_rows: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("unsupported schema version {found}; supported version is {supported}")]
    UnsupportedSchemaVersion { found: i64, supported: i64 },
    #[error("OS data directory is unavailable")]
    NoDataDir,
    #[error("invalid checkpoint file `{rel_path}`: {reason}")]
    InvalidCheckpointFile {
        rel_path: String,
        reason: &'static str,
    },
    #[error(
        "post-write checkpoint update for #{checkpoint_id} `{rel_path}` affected {rows} row(s), expected 1"
    )]
    CheckpointUpdateMismatch {
        checkpoint_id: i64,
        rel_path: String,
        rows: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id: i64,
    pub title: String,
    pub workspace_root: String,
    pub mode: String,
    pub model: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: i64,
    pub session_id: i64,
    pub role: String,
    pub content: String,
    pub created_at: i64,
    pub local_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    pub id: i64,
    pub session_id: i64,
    pub step_id: i64,
    pub tool_name: String,
    pub arguments_json: String,
    pub status: String,
    pub output_raw: Option<String>,
    pub output_compacted: Option<String>,
    pub created_at: i64,
}

/// Input for creating a tool call record. Arguments and outputs are passed
/// through secret redaction before they reach SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewToolCall {
    pub session_id: i64,
    pub step_id: i64,
    pub tool_name: String,
    pub arguments_json: String,
    pub status: String,
    pub output_raw: Option<String>,
    pub output_compacted: Option<String>,
}

impl NewToolCall {
    pub fn new(
        session_id: i64,
        step_id: i64,
        tool_name: impl Into<String>,
        arguments_json: impl Into<String>,
        status: impl Into<String>,
    ) -> Self {
        Self {
            session_id,
            step_id,
            tool_name: tool_name.into(),
            arguments_json: arguments_json.into(),
            status: status.into(),
            output_raw: None,
            output_compacted: None,
        }
    }

    pub fn with_outputs(
        mut self,
        output_raw: Option<&str>,
        output_compacted: Option<&str>,
    ) -> Self {
        self.output_raw = output_raw.map(str::to_owned);
        self.output_compacted = output_compacted.map(str::to_owned);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub id: i64,
    pub session_id: i64,
    pub step_id: i64,
    pub summary: String,
    pub undone: bool,
    pub message_id: Option<i64>,
    pub change_set_id: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointFile {
    pub checkpoint_id: i64,
    pub rel_path: String,
    pub existed: bool,
    pub content_blob: Option<Vec<u8>>,
    pub after_sha256: Option<String>,
    pub lines_added: u32,
    pub lines_removed: u32,
}

/// Input row for a checkpoint file snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCheckpointFile {
    pub rel_path: String,
    pub existed: bool,
    pub content_blob: Option<Vec<u8>>,
}

impl NewCheckpointFile {
    pub fn existing(rel_path: impl Into<String>, content: impl Into<Vec<u8>>) -> Self {
        Self {
            rel_path: rel_path.into(),
            existed: true,
            content_blob: Some(content.into()),
        }
    }

    pub fn absent(rel_path: impl Into<String>) -> Self {
        Self {
            rel_path: rel_path.into(),
            existed: false,
            content_blob: None,
        }
    }
}

/// SQLite-backed state store using WAL and versioned migrations.
pub struct Storage {
    conn: Connection,
    db_path: Option<PathBuf>,
}

/// Cross-process dispatch gate guard. Intentionally `!Send` via `MutexGuard` and
/// must be dropped strictly before any network `.await`.
#[derive(Debug)]
pub struct DispatchGuard {
    _file: Option<std::fs::File>,
    _mem_lock: Option<std::sync::MutexGuard<'static, ()>>,
}

fn dispatch_lock_path(db_path: &Path) -> PathBuf {
    let mut name = db_path
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_else(|| std::ffi::OsString::from("state.db"));
    name.push(".dispatch.lock");
    db_path.with_file_name(name)
}

impl Storage {
    /// Opens (or creates) the database at `path` and applies migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::from_connection(conn, false, Some(path.to_path_buf()))
    }

    /// Opens an existing database strictly read-only without creating files,
    /// changing journal mode, or applying migrations (`Phase 13E doctor`).
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        conn.busy_timeout(Duration::from_secs(2))?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            return Err(StorageError::UnsupportedSchemaVersion {
                found: version,
                supported: SCHEMA_VERSION,
            });
        }
        Ok(Self {
            conn,
            db_path: Some(path.to_path_buf()),
        })
    }

    /// Opens an in-memory database with the same schema as on-disk storage.
    pub fn in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        Self::from_connection(conn, true, None)
    }

    /// Default persistent database path: `<data_dir>/hubneuro/state.db`.
    pub fn default_path() -> Option<PathBuf> {
        dirs::data_dir().map(|dir| dir.join("hubneuro").join("state.db"))
    }

    /// Opens the default persistent database, creating directories as needed.
    pub fn open_default() -> Result<Self, StorageError> {
        let path = Self::default_path().ok_or(StorageError::NoDataDir)?;
        Self::open(path)
    }

    fn from_connection(
        mut conn: Connection,
        in_memory: bool,
        db_path: Option<PathBuf>,
    ) -> Result<Self, StorageError> {
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        if !in_memory {
            let _mode: String =
                conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
            conn.execute_batch("PRAGMA synchronous = NORMAL;")?;
        }

        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version == 0 {
            let tx = conn.transaction()?;
            tx.execute_batch(SCHEMA_V1)?;
            tx.execute_batch(SCHEMA_V2_MIGRATION)?;
            migrate_v2_to_v3(&tx)?;
            migrate_v3_to_v4(&tx)?;
            migrate_v4_to_v5(&tx)?;
            migrate_v5_to_v6(&tx)?;
            migrate_v6_to_v7(&tx)?;
            migrate_v7_to_v8(&tx)?;
            migrate_v8_to_v9(&tx)?;
            tx.execute_batch("PRAGMA user_version = 9;")?;
            tx.commit()?;
        } else if version == 1 {
            let tx = conn.transaction()?;
            tx.execute_batch(SCHEMA_V2_MIGRATION)?;
            migrate_v2_to_v3(&tx)?;
            migrate_v3_to_v4(&tx)?;
            migrate_v4_to_v5(&tx)?;
            migrate_v5_to_v6(&tx)?;
            migrate_v6_to_v7(&tx)?;
            migrate_v7_to_v8(&tx)?;
            migrate_v8_to_v9(&tx)?;
            tx.execute_batch("PRAGMA user_version = 9;")?;
            tx.commit()?;
        } else if version == 2 {
            let tx = conn.transaction()?;
            migrate_v2_to_v3(&tx)?;
            migrate_v3_to_v4(&tx)?;
            migrate_v4_to_v5(&tx)?;
            migrate_v5_to_v6(&tx)?;
            migrate_v6_to_v7(&tx)?;
            migrate_v7_to_v8(&tx)?;
            migrate_v8_to_v9(&tx)?;
            tx.execute_batch("PRAGMA user_version = 9;")?;
            tx.commit()?;
        } else if version == 3 {
            let tx = conn.transaction()?;
            migrate_v3_to_v4(&tx)?;
            migrate_v4_to_v5(&tx)?;
            migrate_v5_to_v6(&tx)?;
            migrate_v6_to_v7(&tx)?;
            migrate_v7_to_v8(&tx)?;
            migrate_v8_to_v9(&tx)?;
            tx.execute_batch("PRAGMA user_version = 9;")?;
            tx.commit()?;
        } else if version == 4 {
            let tx = conn.transaction()?;
            migrate_v4_to_v5(&tx)?;
            migrate_v5_to_v6(&tx)?;
            migrate_v6_to_v7(&tx)?;
            migrate_v7_to_v8(&tx)?;
            migrate_v8_to_v9(&tx)?;
            tx.execute_batch("PRAGMA user_version = 9;")?;
            tx.commit()?;
        } else if version == 5 {
            let tx = conn.transaction()?;
            migrate_v5_to_v6(&tx)?;
            migrate_v6_to_v7(&tx)?;
            migrate_v7_to_v8(&tx)?;
            migrate_v8_to_v9(&tx)?;
            tx.execute_batch("PRAGMA user_version = 9;")?;
            tx.commit()?;
        } else if version == 6 {
            let tx = conn.transaction()?;
            migrate_v6_to_v7(&tx)?;
            migrate_v7_to_v8(&tx)?;
            migrate_v8_to_v9(&tx)?;
            tx.execute_batch("PRAGMA user_version = 9;")?;
            tx.commit()?;
        } else if version == 7 {
            let tx = conn.transaction()?;
            migrate_v7_to_v8(&tx)?;
            migrate_v8_to_v9(&tx)?;
            tx.execute_batch("PRAGMA user_version = 9;")?;
            tx.commit()?;
        } else if version == 8 {
            let tx = conn.transaction()?;
            migrate_v8_to_v9(&tx)?;
            tx.execute_batch("PRAGMA user_version = 9;")?;
            tx.commit()?;
        } else if version != SCHEMA_VERSION {
            return Err(StorageError::UnsupportedSchemaVersion {
                found: version,
                supported: SCHEMA_VERSION,
            });
        }
        // Idempotent backfill protecting legacy pre-v7 local file listings from network replay.
        backfill_legacy_local_listings(&conn)?;

        Ok(Self { conn, db_path })
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Tries to acquire the cross-process dispatch gate without blocking.
    pub fn try_acquire_dispatch_gate(&self) -> Result<Option<DispatchGuard>, StorageError> {
        if let Some(db_path) = self.db_path.as_deref() {
            let lock_path = dispatch_lock_path(db_path);
            match fs::symlink_metadata(&lock_path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() {
                        return Err(StorageError::Io(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "dispatch lock symlink blocked",
                        )));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(StorageError::Io(err)),
            }

            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;

                let opened = file.metadata()?;
                let path_meta = fs::symlink_metadata(&lock_path)?;
                if path_meta.file_type().is_symlink()
                    || opened.dev() != path_meta.dev()
                    || opened.ino() != path_meta.ino()
                {
                    return Err(StorageError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "dispatch lock symlink blocked",
                    )));
                }
            }

            match file.try_lock() {
                Ok(()) => Ok(Some(DispatchGuard {
                    _file: Some(file),
                    _mem_lock: None,
                })),
                Err(std::fs::TryLockError::WouldBlock) => Ok(None),
                Err(std::fs::TryLockError::Error(err)) => Err(StorageError::Io(err)),
            }
        } else {
            static IN_MEMORY_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
            match IN_MEMORY_GATE.try_lock() {
                Ok(guard) => Ok(Some(DispatchGuard {
                    _file: None,
                    _mem_lock: Some(guard),
                })),
                Err(std::sync::TryLockError::WouldBlock) => Ok(None),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => Ok(Some(DispatchGuard {
                    _file: None,
                    _mem_lock: Some(poisoned.into_inner()),
                })),
            }
        }
    }

    /// Acquires the dispatch gate, polling every 5ms until `timeout` expires.
    pub fn acquire_dispatch_gate(&self, timeout: Duration) -> Result<DispatchGuard, StorageError> {
        let start = std::time::Instant::now();
        let deadline = start.checked_add(timeout).unwrap_or(start);
        loop {
            if let Some(guard) = self.try_acquire_dispatch_gate()? {
                return Ok(guard);
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return Err(StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "dispatch gate timeout",
                )));
            }
            let remaining = deadline.saturating_duration_since(now);
            std::thread::sleep(Duration::from_millis(5).min(remaining));
        }
    }

    /// Reads `PRAGMA user_version`.
    pub fn schema_version(&self) -> Result<i64, StorageError> {
        Ok(self.conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
    }

    /// Runs `PRAGMA quick_check` and returns `true` only when SQLite reports `"ok"`.
    pub fn quick_check(&self) -> Result<bool, StorageError> {
        let result: String = self
            .conn
            .query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        Ok(result.eq_ignore_ascii_case("ok"))
    }

    /// Records one completed API call's token usage for local 5h/day/week accounting.
    #[allow(clippy::too_many_arguments)]
    pub fn record_usage_event(
        &self,
        session_id: Option<i64>,
        model: &str,
        prompt_tokens: u32,
        completion_tokens: u32,
        cached_tokens: u32,
        total_tokens: u32,
        estimated_cost_micro_usd: u64,
    ) -> Result<i64, StorageError> {
        let now = now_unix();
        let total = if total_tokens > 0 {
            total_tokens
        } else {
            prompt_tokens.saturating_add(completion_tokens)
        };
        self.conn.execute(
            "INSERT INTO usage_events \
             (session_id, model, prompt_tokens, completion_tokens, cached_tokens, total_tokens, estimated_cost_micro_usd, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                session_id,
                model,
                prompt_tokens as i64,
                completion_tokens as i64,
                cached_tokens as i64,
                total as i64,
                estimated_cost_micro_usd.min(i64::MAX as u64) as i64,
                now
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Computes local rolling 5-hour, UTC day, and UTC week usage windows.
    pub fn summarize_usage_windows(&self, now_secs: i64) -> Result<UsageWindowSummary, StorageError> {
        let five_hour_cutoff = now_secs.saturating_sub(crate::quota::FIVE_HOURS_SECS);
        let day_start = crate::quota::start_of_utc_day_secs(now_secs);
        let week_start = crate::quota::start_of_utc_week_secs(now_secs);

        let (
            five_hour_requests,
            five_hour_tokens,
            five_hour_prompt_tokens,
            five_hour_cached_tokens,
            five_hour_cost_micro_usd,
            five_hour_unpriced_rows,
            oldest_five_hour_ts,
        ): (i64, i64, i64, i64, i64, i64, Option<i64>) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(prompt_tokens), 0), \
             COALESCE(SUM(cached_tokens), 0), COALESCE(SUM(estimated_cost_micro_usd), 0), \
             COALESCE(SUM(CASE WHEN estimated_cost_micro_usd = 0 THEN 1 ELSE 0 END), 0), \
             MIN(created_at) \
             FROM usage_events WHERE created_at >= ?1",
            params![five_hour_cutoff],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )?;

        let (
            today_requests,
            today_tokens,
            today_cost_micro_usd,
            today_unpriced_rows,
        ): (i64, i64, i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), \
             COALESCE(SUM(estimated_cost_micro_usd), 0), \
             COALESCE(SUM(CASE WHEN estimated_cost_micro_usd = 0 THEN 1 ELSE 0 END), 0) \
             FROM usage_events WHERE created_at >= ?1",
            params![day_start],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;

        let (
            week_requests,
            week_tokens,
            week_prompt_tokens,
            week_cached_tokens,
            week_cost_micro_usd,
            week_unpriced_rows,
        ): (i64, i64, i64, i64, i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(prompt_tokens), 0), \
             COALESCE(SUM(cached_tokens), 0), COALESCE(SUM(estimated_cost_micro_usd), 0), \
             COALESCE(SUM(CASE WHEN estimated_cost_micro_usd = 0 THEN 1 ELSE 0 END), 0) \
             FROM usage_events WHERE created_at >= ?1",
            params![week_start],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )?;

        let (
            total_requests,
            total_tokens,
            total_prompt_tokens,
            total_cached_tokens,
            total_cost_micro_usd,
            total_unpriced_rows,
        ): (i64, i64, i64, i64, i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(prompt_tokens), 0), \
             COALESCE(SUM(cached_tokens), 0), COALESCE(SUM(estimated_cost_micro_usd), 0), \
             COALESCE(SUM(CASE WHEN estimated_cost_micro_usd = 0 THEN 1 ELSE 0 END), 0) \
             FROM usage_events",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )?;

        Ok(UsageWindowSummary {
            five_hour_requests: five_hour_requests.max(0) as u64,
            five_hour_tokens: five_hour_tokens.max(0) as u64,
            five_hour_prompt_tokens: five_hour_prompt_tokens.max(0) as u64,
            five_hour_cached_tokens: five_hour_cached_tokens.max(0) as u64,
            five_hour_cost_micro_usd: five_hour_cost_micro_usd.max(0) as u64,
            five_hour_unpriced_rows: five_hour_unpriced_rows.max(0) as u64,
            oldest_five_hour_ts,
            today_requests: today_requests.max(0) as u64,
            today_tokens: today_tokens.max(0) as u64,
            today_cost_micro_usd: today_cost_micro_usd.max(0) as u64,
            today_unpriced_rows: today_unpriced_rows.max(0) as u64,
            week_requests: week_requests.max(0) as u64,
            week_tokens: week_tokens.max(0) as u64,
            week_prompt_tokens: week_prompt_tokens.max(0) as u64,
            week_cached_tokens: week_cached_tokens.max(0) as u64,
            week_cost_micro_usd: week_cost_micro_usd.max(0) as u64,
            week_unpriced_rows: week_unpriced_rows.max(0) as u64,
            total_requests: total_requests.max(0) as u64,
            total_tokens: total_tokens.max(0) as u64,
            total_prompt_tokens: total_prompt_tokens.max(0) as u64,
            total_cached_tokens: total_cached_tokens.max(0) as u64,
            total_cost_micro_usd: total_cost_micro_usd.max(0) as u64,
            total_unpriced_rows: total_unpriced_rows.max(0) as u64,
        })
    }

    // --- sessions ---

    pub fn create_session(
        &self,
        title: &str,
        workspace_root: &str,
        mode: &str,
        model: &str,
    ) -> Result<i64, StorageError> {
        let now = now_unix();
        self.conn.execute(
            "INSERT INTO sessions (title, workspace_root, mode, model, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![title, workspace_root, mode, model, now],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_session(&self, id: i64) -> Result<Option<Session>, StorageError> {
        let session = self
            .conn
            .query_row(
                "SELECT id, title, workspace_root, mode, model, created_at, updated_at
                 FROM sessions WHERE id = ?1",
                params![id],
                session_from_row,
            )
            .optional()?;
        Ok(session)
    }

    pub fn list_sessions(&self) -> Result<Vec<Session>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, title, workspace_root, mode, model, created_at, updated_at
             FROM sessions ORDER BY updated_at DESC, id DESC",
        )?;
        let rows = stmt.query_map([], session_from_row)?;
        let mut sessions = Vec::new();
        for row in rows {
            sessions.push(row?);
        }
        Ok(sessions)
    }

    /// Updates editable session fields and bumps `updated_at`.
    pub fn update_session(&self, session: &Session) -> Result<bool, StorageError> {
        let now = now_unix();
        let changed = self.conn.execute(
            "UPDATE sessions
             SET title = ?1, workspace_root = ?2, mode = ?3, model = ?4, updated_at = ?5
             WHERE id = ?6",
            params![
                session.title,
                session.workspace_root,
                session.mode,
                session.model,
                now,
                session.id
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_session(&self, id: i64) -> Result<bool, StorageError> {
        let changed = self
            .conn
            .execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    // --- messages ---

    pub fn add_message(
        &self,
        session_id: i64,
        role: &str,
        content: &str,
    ) -> Result<i64, StorageError> {
        let now = now_unix();
        self.conn.execute(
            "INSERT INTO messages (session_id, role, content, created_at, local_only)
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![session_id, role, content, now],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Inserts a UI-visible message flagged `local_only = 1` so it is excluded
    /// from subsequent outgoing network LLM context.
    pub fn add_local_message(
        &self,
        session_id: i64,
        role: &str,
        content: &str,
    ) -> Result<i64, StorageError> {
        let now = now_unix();
        self.conn.execute(
            "INSERT INTO messages (session_id, role, content, created_at, local_only)
             VALUES (?1, ?2, ?3, ?4, 1)",
            params![session_id, role, content, now],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_message(&self, id: i64) -> Result<Option<Message>, StorageError> {
        let message = self
            .conn
            .query_row(
                "SELECT id, session_id, role, content, created_at, local_only FROM messages WHERE id = ?1",
                params![id],
                message_from_row,
            )
            .optional()?;
        Ok(message)
    }

    pub fn list_messages(&self, session_id: i64) -> Result<Vec<Message>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, role, content, created_at, local_only
             FROM messages WHERE session_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![session_id], message_from_row)?;
        let mut messages = Vec::new();
        for row in rows {
            messages.push(row?);
        }
        Ok(messages)
    }

    pub fn delete_message(&self, id: i64) -> Result<bool, StorageError> {
        let changed = self
            .conn
            .execute("DELETE FROM messages WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    // --- tool calls ---

    pub fn record_tool_call(&self, call: &NewToolCall) -> Result<i64, StorageError> {
        let arguments_json = redact_secrets(&call.arguments_json);
        let output_raw = call.output_raw.as_deref().map(redact_secrets);
        let output_compacted = call.output_compacted.as_deref().map(redact_secrets);
        let now = now_unix();
        self.conn.execute(
            "INSERT INTO tool_calls
                (session_id, step_id, tool_name, arguments_json, status,
                 output_raw, output_compacted, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                call.session_id,
                call.step_id,
                call.tool_name,
                arguments_json,
                call.status,
                output_raw,
                output_compacted,
                now,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn get_tool_call(&self, id: i64) -> Result<Option<ToolCall>, StorageError> {
        let call = self
            .conn
            .query_row(
                "SELECT id, session_id, step_id, tool_name, arguments_json, status,
                        output_raw, output_compacted, created_at
                 FROM tool_calls WHERE id = ?1",
                params![id],
                tool_call_from_row,
            )
            .optional()?;
        Ok(call)
    }

    pub fn list_tool_calls(&self, session_id: i64) -> Result<Vec<ToolCall>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, step_id, tool_name, arguments_json, status,
                    output_raw, output_compacted, created_at
             FROM tool_calls WHERE session_id = ?1 ORDER BY step_id ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![session_id], tool_call_from_row)?;
        let mut calls = Vec::new();
        for row in rows {
            calls.push(row?);
        }
        Ok(calls)
    }

    pub fn update_tool_call(
        &self,
        id: i64,
        status: &str,
        output_raw: Option<&str>,
        output_compacted: Option<&str>,
    ) -> Result<bool, StorageError> {
        let output_raw = output_raw.map(redact_secrets);
        let output_compacted = output_compacted.map(redact_secrets);
        let changed = self.conn.execute(
            "UPDATE tool_calls
             SET status = ?1, output_raw = ?2, output_compacted = ?3
             WHERE id = ?4",
            params![status, output_raw, output_compacted, id],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_tool_call(&self, id: i64) -> Result<bool, StorageError> {
        let changed = self
            .conn
            .execute("DELETE FROM tool_calls WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    // --- checkpoints ---

    /// Writes a checkpoint and all file snapshots in one transaction.
    pub fn create_checkpoint(
        &self,
        session_id: i64,
        step_id: i64,
        summary: &str,
        files: &[NewCheckpointFile],
    ) -> Result<i64, StorageError> {
        self.create_checkpoint_in_change_set(session_id, step_id, summary, None, files)
    }

    /// Writes a checkpoint, its optional `change_set_id`, and all file snapshots in one transaction
    /// BEFORE any disk mutation occurs.
    pub fn create_checkpoint_in_change_set(
        &self,
        session_id: i64,
        step_id: i64,
        summary: &str,
        change_set_id: Option<&str>,
        files: &[NewCheckpointFile],
    ) -> Result<i64, StorageError> {
        validate_checkpoint_files(files)?;
        let summary = redact_secrets(summary);
        let now = now_unix();

        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO checkpoints (session_id, step_id, summary, undone, change_set_id, created_at)
             VALUES (?1, ?2, ?3, 0, ?4, ?5)",
            params![session_id, step_id, summary, change_set_id, now],
        )?;
        let checkpoint_id = tx.last_insert_rowid();
        {
            let mut stmt = tx.prepare(
                "INSERT INTO checkpoint_files (checkpoint_id, rel_path, existed, content_blob)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for file in files {
                stmt.execute(params![
                    checkpoint_id,
                    file.rel_path,
                    file.existed,
                    file.content_blob.as_deref(),
                ])?;
            }
        }
        tx.commit()?;
        Ok(checkpoint_id)
    }

    pub fn get_checkpoint(&self, id: i64) -> Result<Option<Checkpoint>, StorageError> {
        let checkpoint = self
            .conn
            .query_row(
                "SELECT id, session_id, step_id, summary, undone, message_id, change_set_id, created_at
                 FROM checkpoints WHERE id = ?1",
                params![id],
                checkpoint_from_row,
            )
            .optional()?;
        Ok(checkpoint)
    }

    pub fn list_checkpoints(&self, session_id: i64) -> Result<Vec<Checkpoint>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, step_id, summary, undone, message_id, change_set_id, created_at
             FROM checkpoints WHERE session_id = ?1 ORDER BY step_id ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![session_id], checkpoint_from_row)?;
        let mut checkpoints = Vec::new();
        for row in rows {
            checkpoints.push(row?);
        }
        Ok(checkpoints)
    }

    /// Lists all checkpoints in `session_id` belonging to `change_set_id`, newest first (`id DESC`).
    pub fn list_checkpoints_by_change_set(
        &self,
        session_id: i64,
        change_set_id: &str,
    ) -> Result<Vec<Checkpoint>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, step_id, summary, undone, message_id, change_set_id, created_at
             FROM checkpoints
             WHERE session_id = ?1 AND change_set_id = ?2
             ORDER BY id DESC",
        )?;
        let rows = stmt.query_map(params![session_id, change_set_id], checkpoint_from_row)?;
        let mut checkpoints = Vec::new();
        for row in rows {
            checkpoints.push(row?);
        }
        Ok(checkpoints)
    }

    /// Sets `change_set_id` on a single checkpoint row.
    pub fn set_checkpoint_change_set(
        &self,
        checkpoint_id: i64,
        change_set_id: &str,
    ) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "UPDATE checkpoints SET change_set_id = ?1 WHERE id = ?2",
            params![change_set_id, checkpoint_id],
        )?;
        Ok(changed > 0)
    }

    /// Links the given checkpoints to a turn `change_set_id` in one transaction.
    pub fn attach_change_set_to_checkpoints(
        &self,
        checkpoint_ids: &[i64],
        change_set_id: &str,
    ) -> Result<(), StorageError> {
        if checkpoint_ids.is_empty() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt =
                tx.prepare("UPDATE checkpoints SET change_set_id = ?1 WHERE id = ?2")?;
            for checkpoint_id in checkpoint_ids {
                stmt.execute(params![change_set_id, checkpoint_id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_checkpoint_files(
        &self,
        checkpoint_id: i64,
    ) -> Result<Vec<CheckpointFile>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT checkpoint_id, rel_path, existed, content_blob, after_sha256, lines_added, lines_removed
             FROM checkpoint_files WHERE checkpoint_id = ?1 ORDER BY rel_path ASC",
        )?;
        let rows = stmt.query_map(params![checkpoint_id], checkpoint_file_from_row)?;
        let mut files = Vec::new();
        for row in rows {
            files.push(row?);
        }
        Ok(files)
    }

    /// Links the given checkpoints to an assistant message in one transaction.
    pub fn attach_checkpoints_to_message(
        &self,
        checkpoint_ids: &[i64],
        message_id: i64,
    ) -> Result<(), StorageError> {
        if checkpoint_ids.is_empty() {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt =
                tx.prepare("UPDATE checkpoints SET message_id = ?1 WHERE id = ?2")?;
            for checkpoint_id in checkpoint_ids {
                stmt.execute(params![message_id, checkpoint_id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Stores post-write hash and line counts for a tracked checkpoint file.
    pub fn update_checkpoint_file_after(
        &self,
        checkpoint_id: i64,
        rel_path: &str,
        after_sha256: Option<&str>,
        lines_added: u32,
        lines_removed: u32,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE checkpoint_files
             SET after_sha256 = ?1, lines_added = ?2, lines_removed = ?3
             WHERE checkpoint_id = ?4 AND rel_path = ?5",
            params![
                after_sha256,
                i64::from(lines_added),
                i64::from(lines_removed),
                checkpoint_id,
                rel_path
            ],
        )?;
        Ok(())
    }

    /// Stores a verified post-write hash and line counts, asserting exactly one row updated.
    pub fn update_checkpoint_file_after_checked(
        &self,
        checkpoint_id: i64,
        rel_path: &str,
        after_sha256: &str,
        lines_added: u32,
        lines_removed: u32,
    ) -> Result<(), StorageError> {
        let changed = self.conn.execute(
            "UPDATE checkpoint_files
             SET after_sha256 = ?1, lines_added = ?2, lines_removed = ?3
             WHERE checkpoint_id = ?4 AND rel_path = ?5",
            params![
                after_sha256,
                i64::from(lines_added),
                i64::from(lines_removed),
                checkpoint_id,
                rel_path
            ],
        )?;
        if changed != 1 {
            return Err(StorageError::CheckpointUpdateMismatch {
                checkpoint_id,
                rel_path: rel_path.to_owned(),
                rows: changed,
            });
        }
        Ok(())
    }

    /// Lists bounded checkpoint metadata without loading any `content_blob` payloads (`Phase 13F`).
    pub fn list_checkpoint_metadata(
        &self,
        session_id: i64,
        limit: usize,
    ) -> Result<Vec<CheckpointMetaEntry>, StorageError> {
        let cap = limit.min(500) as i64;
        let mut stmt = self.conn.prepare(
            "SELECT c.id, c.undone, c.change_set_id, f.rel_path, f.existed, f.after_sha256
             FROM checkpoints c
             JOIN checkpoint_files f ON f.checkpoint_id = c.id
             WHERE c.session_id = ?1
             ORDER BY c.id DESC, f.rel_path DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![session_id, cap], |row| {
            Ok(CheckpointMetaEntry {
                checkpoint_id: row.get(0)?,
                undone: row.get::<_, i64>(1)? != 0,
                change_set_id: row.get(2)?,
                rel_path: row.get(3)?,
                existed_before: row.get::<_, i64>(4)? != 0,
                after_sha256: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out.reverse();
        Ok(out)
    }

    /// Marks a checkpoint as undone; returns `true` only on the first call.
    pub fn mark_checkpoint_undone(&self, id: i64) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "UPDATE checkpoints SET undone = 1 WHERE id = ?1 AND undone = 0",
            params![id],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_checkpoint(&self, id: i64) -> Result<bool, StorageError> {
        let changed = self
            .conn
            .execute("DELETE FROM checkpoints WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    // --- task_states ---

    /// Inserts or updates the persisted task state for `state.session_id`.
    pub fn upsert_task_state(&self, state: &TaskStateRecord) -> Result<(), StorageError> {
        let goal = redact_secrets(&state.goal);
        let verification_summary = state.verification_summary.as_deref().map(redact_secrets);
        let verification_cmd = state.verification_cmd.as_deref().map(redact_secrets);
        let changed_files_json =
            serde_json::to_string(&state.changed_files).unwrap_or_else(|_| "[]".to_owned());
        let updated_at = if state.updated_at > 0 {
            state.updated_at
        } else {
            now_unix()
        };
        self.conn.execute(
            "INSERT INTO task_states
                (session_id, goal, phase, status, change_set_id, changed_files_json,
                 verification_summary, verification_cmd, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(session_id) DO UPDATE SET
                goal = excluded.goal,
                phase = excluded.phase,
                status = excluded.status,
                change_set_id = excluded.change_set_id,
                changed_files_json = excluded.changed_files_json,
                verification_summary = excluded.verification_summary,
                verification_cmd = excluded.verification_cmd,
                updated_at = excluded.updated_at",
            params![
                state.session_id,
                goal,
                state.phase.as_str(),
                state.status.as_str(),
                state.change_set_id.as_deref(),
                changed_files_json,
                verification_summary.as_deref(),
                verification_cmd.as_deref(),
                updated_at,
            ],
        )?;
        Ok(())
    }

    /// Loads the persisted task state for `session_id`, if any.
    pub fn get_task_state(&self, session_id: i64) -> Result<Option<TaskStateRecord>, StorageError> {
        let row = self
            .conn
            .query_row(
                "SELECT session_id, goal, phase, status, change_set_id, changed_files_json,
                        verification_summary, verification_cmd, updated_at
                 FROM task_states WHERE session_id = ?1",
                params![session_id],
                task_state_from_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Deletes the persisted task state row for `session_id`.
    pub fn clear_task_state(&self, session_id: i64) -> Result<bool, StorageError> {
        let changed = self
            .conn
            .execute("DELETE FROM task_states WHERE session_id = ?1", params![session_id])?;
        Ok(changed > 0)
    }

    /// Runs a short synchronous SQLite transaction with IMMEDIATE serialization
    /// against concurrent consent revoke, without any `.await` in the critical section.
    pub(crate) fn with_read_transaction<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let result = f(&tx)?;
        tx.commit()?;
        Ok(result)
    }

    /// Reads the stored consent record for a project skill or rule source.
    pub fn get_project_skill_consent(
        &self,
        folder_id: &str,
        source: &str,
    ) -> Result<Option<ProjectSkillConsent>, StorageError> {
        let row = self
            .conn
            .query_row(
                "SELECT folder_id, source, content_sha256, granted_at
                 FROM project_skill_consents
                 WHERE folder_id = ?1 AND source = ?2",
                params![folder_id, source],
                |row| {
                    Ok(ProjectSkillConsent {
                        folder_id: row.get(0)?,
                        source: row.get(1)?,
                        content_sha256: row.get(2)?,
                        granted_at: row.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Records or updates consent for `(folder_id, source)` bound to `content_sha256`.
    pub fn grant_project_skill_consent(
        &self,
        folder_id: &str,
        source: &str,
        content_sha256: &str,
    ) -> Result<(), StorageError> {
        let _gate = self.acquire_dispatch_gate(Duration::from_secs(5))?;
        self.conn.execute(
            "INSERT INTO project_skill_consents (folder_id, source, content_sha256, granted_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(folder_id, source) DO UPDATE SET
                 content_sha256 = excluded.content_sha256,
                 granted_at = excluded.granted_at",
            params![folder_id, source, content_sha256, now_unix()],
        )?;
        Ok(())
    }

    /// Revokes consent for `(folder_id, source)`. Returns `true` if a row was deleted.
    pub fn revoke_project_skill_consent(
        &self,
        folder_id: &str,
        source: &str,
    ) -> Result<bool, StorageError> {
        let _gate = self.acquire_dispatch_gate(Duration::from_secs(5))?;
        let changed = self.conn.execute(
            "DELETE FROM project_skill_consents WHERE folder_id = ?1 AND source = ?2",
            params![folder_id, source],
        )?;
        Ok(changed > 0)
    }

    /// Atomically revokes all consent keys belonging to a logical source under
    /// `folder_id` in a single parameterized `DELETE` statement.
    ///
    /// Canonical project/user skill keys remove both `skill:v2:*:<id>` and
    /// `skill:*:<id>` rows together. Historical non-canonical rows and documents
    /// delete only their exact stored key without widening the match.
    pub fn revoke_source(
        &self,
        folder_id: &str,
        source: &str,
    ) -> Result<bool, StorageError> {
        let _gate = self.acquire_dispatch_gate(Duration::from_secs(5))?;
        let trimmed = source.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let keys = crate::context::import::consent_source_keys_for_revoke(trimmed);
        let changed = match keys.as_slice() {
            [single] => self.conn.execute(
                "DELETE FROM project_skill_consents WHERE folder_id = ?1 AND source = ?2",
                params![folder_id, single],
            )?,
            [first, second] => self.conn.execute(
                "DELETE FROM project_skill_consents WHERE folder_id = ?1 AND source IN (?2, ?3)",
                params![folder_id, first, second],
            )?,
            [] => 0,
            _ => {
                return Err(StorageError::Sqlite(rusqlite::Error::InvalidQuery));
            }
        };
        Ok(changed > 0)
    }

    /// Lists all consent records for `folder_id` in deterministic `source` order.
    pub fn list_project_skill_consents(
        &self,
        folder_id: &str,
    ) -> Result<Vec<ProjectSkillConsent>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT folder_id, source, content_sha256, granted_at
             FROM project_skill_consents
             WHERE folder_id = ?1
             ORDER BY source ASC",
        )?;
        let rows = stmt.query_map(params![folder_id], |row| {
            Ok(ProjectSkillConsent {
                folder_id: row.get(0)?,
                source: row.get(1)?,
                content_sha256: row.get(2)?,
                granted_at: row.get(3)?,
            })
        })?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }
}

/// SHA-256-pinned user consent for loading a project skill or `.hubneuro/rules.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSkillConsent {
    pub folder_id: String,
    pub source: String,
    pub content_sha256: String,
    pub granted_at: i64,
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool, StorageError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn migrate_v2_to_v3(conn: &Connection) -> Result<(), StorageError> {
    if !column_exists(conn, "checkpoints", "message_id")? {
        conn.execute_batch(
            "ALTER TABLE checkpoints ADD COLUMN message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL;",
        )?;
    }
    if !column_exists(conn, "checkpoint_files", "after_sha256")? {
        conn.execute_batch("ALTER TABLE checkpoint_files ADD COLUMN after_sha256 TEXT;")?;
    }
    if !column_exists(conn, "checkpoint_files", "lines_added")? {
        conn.execute_batch(
            "ALTER TABLE checkpoint_files ADD COLUMN lines_added INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    if !column_exists(conn, "checkpoint_files", "lines_removed")? {
        conn.execute_batch(
            "ALTER TABLE checkpoint_files ADD COLUMN lines_removed INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_checkpoints_message ON checkpoints(message_id);",
    )?;
    Ok(())
}

const SCHEMA_V4_MIGRATION: &str = r#"
CREATE TABLE IF NOT EXISTS media_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    mime TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    width INTEGER,
    height INTEGER,
    duration_ms INTEGER,
    created_at INTEGER NOT NULL,
    UNIQUE(kind, sha256)
);

CREATE INDEX IF NOT EXISTS idx_media_assets_kind_created
    ON media_assets(kind, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS media_projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    aspect TEXT NOT NULL,
    fps INTEGER NOT NULL DEFAULT 30,
    render_spec_json TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS media_scenes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES media_projects(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    prompt TEXT NOT NULL,
    narration TEXT NOT NULL,
    voice TEXT NOT NULL,
    image_asset_id INTEGER REFERENCES media_assets(id) ON DELETE SET NULL,
    audio_asset_id INTEGER REFERENCES media_assets(id) ON DELETE SET NULL,
    duration_ms INTEGER NOT NULL DEFAULT 4000,
    revision INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_media_scenes_project_pos
    ON media_scenes(project_id, position, id);

CREATE TABLE IF NOT EXISTS media_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER REFERENCES media_projects(id) ON DELETE CASCADE,
    scene_id INTEGER REFERENCES media_scenes(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    input_json TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    output_asset_id INTEGER REFERENCES media_assets(id) ON DELETE SET NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_run_at INTEGER,
    lease_until INTEGER,
    error_code TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_media_jobs_state_next
    ON media_jobs(state, next_run_at, id);

CREATE INDEX IF NOT EXISTS idx_media_jobs_project_scene
    ON media_jobs(project_id, scene_id, kind, id);

CREATE INDEX IF NOT EXISTS idx_media_jobs_input_hash
    ON media_jobs(kind, input_hash, state);

CREATE TABLE IF NOT EXISTS media_job_deps (
    job_id INTEGER NOT NULL REFERENCES media_jobs(id) ON DELETE CASCADE,
    depends_on_job_id INTEGER NOT NULL REFERENCES media_jobs(id) ON DELETE CASCADE,
    PRIMARY KEY (job_id, depends_on_job_id)
);

CREATE TABLE IF NOT EXISTS media_quota_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    kind TEXT NOT NULL,
    job_id INTEGER REFERENCES media_jobs(id) ON DELETE SET NULL,
    attempt_id TEXT NOT NULL UNIQUE,
    utc_day TEXT NOT NULL,
    state TEXT NOT NULL,
    requested_at INTEGER NOT NULL,
    completed_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_media_quota_events_day
    ON media_quota_events(scope, kind, utc_day, state);

CREATE TABLE IF NOT EXISTS media_rate_limits (
    scope TEXT NOT NULL,
    kind TEXT NOT NULL,
    next_allowed_at INTEGER NOT NULL DEFAULT 0,
    blocked_until INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (scope, kind)
);
"#;

fn migrate_v3_to_v4(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(SCHEMA_V4_MIGRATION)?;
    Ok(())
}

const SCHEMA_V5_MIGRATION: &str = r#"
CREATE TABLE IF NOT EXISTS project_memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folder_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('fact', 'convention', 'decision')),
    body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 4096),
    tokens INTEGER NOT NULL CHECK (tokens BETWEEN 1 AND 200),
    origin TEXT NOT NULL CHECK (origin IN ('auto', 'manual')),
    source_path TEXT,
    source_hash TEXT,
    pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(folder_id, body)
);

CREATE INDEX IF NOT EXISTS idx_project_memory_folder
    ON project_memory(folder_id, updated_at DESC, id ASC);
"#;

fn migrate_v4_to_v5(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(SCHEMA_V5_MIGRATION)?;
    Ok(())
}

const SCHEMA_V6_MIGRATION: &str = r#"
CREATE TABLE IF NOT EXISTS runtime_consents (
    runtime_id TEXT PRIMARY KEY,
    executable_sha256 TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    granted_at INTEGER NOT NULL
);
"#;

fn migrate_v5_to_v6(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(SCHEMA_V6_MIGRATION)?;
    Ok(())
}

fn migrate_v6_to_v7(conn: &Connection) -> Result<(), StorageError> {
    if !column_exists(conn, "messages", "local_only")? {
        conn.execute_batch(
            "ALTER TABLE messages ADD COLUMN local_only INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    backfill_legacy_local_listings(conn)?;
    Ok(())
}

fn backfill_legacy_local_listings(conn: &Connection) -> Result<(), StorageError> {
    conn.execute(
        "UPDATE messages SET local_only = 1 \
         WHERE role = 'assistant' AND local_only = 0 AND content LIKE 'Файлы в рабочей папке:%'",
        [],
    )?;
    Ok(())
}

const SCHEMA_V8_TASK_STATES: &str = r#"
CREATE TABLE IF NOT EXISTS task_states (
    session_id INTEGER PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
    goal TEXT NOT NULL,
    phase TEXT NOT NULL,
    status TEXT NOT NULL,
    change_set_id TEXT,
    changed_files_json TEXT NOT NULL,
    verification_summary TEXT,
    verification_cmd TEXT,
    updated_at INTEGER NOT NULL
);
"#;

fn migrate_v7_to_v8(conn: &Connection) -> Result<(), StorageError> {
    if !column_exists(conn, "checkpoints", "change_set_id")? {
        conn.execute_batch("ALTER TABLE checkpoints ADD COLUMN change_set_id TEXT;")?;
    }
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_checkpoints_change_set ON checkpoints(session_id, change_set_id, id);",
    )?;
    conn.execute_batch(SCHEMA_V8_TASK_STATES)?;
    Ok(())
}

const SCHEMA_V9_PROJECT_SKILL_CONSENTS: &str = r#"
CREATE TABLE IF NOT EXISTS project_skill_consents (
    folder_id TEXT NOT NULL,
    source TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    granted_at INTEGER NOT NULL,
    PRIMARY KEY (folder_id, source)
);
"#;

fn migrate_v8_to_v9(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(SCHEMA_V9_PROJECT_SKILL_CONSENTS)?;
    Ok(())
}

fn validate_checkpoint_files(files: &[NewCheckpointFile]) -> Result<(), StorageError> {
    let mut seen = HashSet::with_capacity(files.len());
    for file in files {
        if file.rel_path.trim().is_empty() {
            return Err(StorageError::InvalidCheckpointFile {
                rel_path: file.rel_path.clone(),
                reason: "path must not be empty",
            });
        }
        if !seen.insert(file.rel_path.as_str()) {
            return Err(StorageError::InvalidCheckpointFile {
                rel_path: file.rel_path.clone(),
                reason: "duplicate path in checkpoint",
            });
        }
        match (file.existed, file.content_blob.as_ref()) {
            (true, None) => {
                return Err(StorageError::InvalidCheckpointFile {
                    rel_path: file.rel_path.clone(),
                    reason: "existing file requires content bytes",
                });
            }
            (false, Some(_)) => {
                return Err(StorageError::InvalidCheckpointFile {
                    rel_path: file.rel_path.clone(),
                    reason: "absent file must not carry content bytes",
                });
            }
            _ => {}
        }
    }
    Ok(())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

fn session_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Session> {
    Ok(Session {
        id: row.get(0)?,
        title: row.get(1)?,
        workspace_root: row.get(2)?,
        mode: row.get(3)?,
        model: row.get(4)?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

fn message_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Message> {
    Ok(Message {
        id: row.get(0)?,
        session_id: row.get(1)?,
        role: row.get(2)?,
        content: row.get(3)?,
        created_at: row.get(4)?,
        local_only: row.get::<_, i64>(5)? != 0,
    })
}

fn tool_call_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ToolCall> {
    Ok(ToolCall {
        id: row.get(0)?,
        session_id: row.get(1)?,
        step_id: row.get(2)?,
        tool_name: row.get(3)?,
        arguments_json: row.get(4)?,
        status: row.get(5)?,
        output_raw: row.get(6)?,
        output_compacted: row.get(7)?,
        created_at: row.get(8)?,
    })
}

fn checkpoint_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Checkpoint> {
    Ok(Checkpoint {
        id: row.get(0)?,
        session_id: row.get(1)?,
        step_id: row.get(2)?,
        summary: row.get(3)?,
        undone: row.get(4)?,
        message_id: row.get(5)?,
        change_set_id: row.get(6)?,
        created_at: row.get(7)?,
    })
}

fn task_state_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskStateRecord> {
    let phase_raw: String = row.get(2)?;
    let status_raw: String = row.get(3)?;
    let changed_files_json: String = row.get(5)?;
    let changed_files: Vec<String> = serde_json::from_str(&changed_files_json).unwrap_or_default();
    Ok(TaskStateRecord {
        session_id: row.get(0)?,
        goal: row.get(1)?,
        phase: TaskPhase::from_str_lossy(&phase_raw),
        status: CompletionStatus::from_str_lossy(&status_raw),
        change_set_id: row.get(4)?,
        changed_files,
        verification_summary: row.get(6)?,
        verification_cmd: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn checkpoint_file_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CheckpointFile> {
    let lines_added: i64 = row.get(5)?;
    let lines_removed: i64 = row.get(6)?;
    Ok(CheckpointFile {
        checkpoint_id: row.get(0)?,
        rel_path: row.get(1)?,
        existed: row.get(2)?,
        content_blob: row.get(3)?,
        after_sha256: row.get(4)?,
        lines_added: u32::try_from(lines_added.max(0)).unwrap_or(u32::MAX),
        lines_removed: u32::try_from(lines_removed.max(0)).unwrap_or(u32::MAX),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hubneuro-storage-test-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir.join("state.db")
    }

    #[test]
    fn file_database_uses_wal_foreign_keys_and_version_one() {
        let path = temp_db("wal");
        let storage = Storage::open(&path).expect("open storage");

        let journal: String = storage
            .conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .expect("read journal mode");
        let foreign_keys: i64 = storage
            .conn
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .expect("read foreign_keys");
        assert_eq!(journal.to_ascii_lowercase(), "wal");
        assert_eq!(foreign_keys, 1);
        assert_eq!(storage.schema_version().expect("version"), 9);

        let session_id = storage
            .create_session("persisted", "/tmp/ws", "Code", "model-a")
            .expect("create session");
        drop(storage);

        let reopened = Storage::open(&path).expect("reopen storage");
        assert_eq!(reopened.schema_version().expect("version"), 9);
        let session = reopened
            .get_session(session_id)
            .expect("get session")
            .expect("session exists after reopen");
        assert_eq!(session.title, "persisted");

        drop(reopened);
        let _ = fs::remove_dir_all(path.parent().expect("db parent"));
    }

    #[test]
    fn in_memory_schema_starts_at_version_four() {
        let storage = Storage::in_memory().expect("open memory");
        assert_eq!(storage.schema_version().expect("version"), 9);
        let foreign_keys: i64 = storage
            .conn
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .expect("read foreign_keys");
        assert_eq!(foreign_keys, 1);
    }

    #[test]
    fn v1_database_migrates_to_v4_and_tracks_usage_windows() {
        let path = temp_db("migrate-v1");
        {
            let conn = Connection::open(&path).expect("raw open");
            conn.execute_batch(SCHEMA_V1).expect("seed v1");
            conn.execute_batch("PRAGMA user_version = 1;").expect("set v1");
        }
        let storage = Storage::open(&path).expect("migrate");
        assert_eq!(storage.schema_version().expect("version"), 9);

        let session_id = storage
            .create_session("usage-test", "/tmp/ws", "auto", "deepseek")
            .expect("session");
        storage
            .record_usage_event(Some(session_id), "deepseek", 1000, 500, 200, 1500, 1800)
            .expect("record usage");
        let now = now_unix();
        let summary = storage.summarize_usage_windows(now).expect("summary");
        assert_eq!(summary.five_hour_requests, 1);
        assert_eq!(summary.five_hour_tokens, 1500);
        assert_eq!(summary.five_hour_prompt_tokens, 1000);
        assert_eq!(summary.five_hour_cached_tokens, 200);
        assert_eq!(summary.five_hour_cost_micro_usd, 1800);
        assert_eq!(summary.week_tokens, 1500);
        assert_eq!(summary.week_prompt_tokens, 1000);
        assert_eq!(summary.week_cached_tokens, 200);
        assert_eq!(summary.total_prompt_tokens, 1000);
        assert_eq!(summary.total_cached_tokens, 200);
        assert_eq!(summary.today_tokens, 1500);
        assert!(summary.oldest_five_hour_ts.is_some());

        drop(storage);
        let _ = fs::remove_dir_all(path.parent().expect("db parent"));
    }

    #[test]
    fn v2_database_migrates_to_v3_preserving_data_and_cache_tokens() {
        let path = temp_db("migrate-v2");
        let now = now_unix();
        let old_ts = now - 8 * 24 * 3600;
        let session_id;
        let cp_id;
        let msg_id;
        {
            let conn = Connection::open(&path).expect("raw open");
            conn.execute_batch(SCHEMA_V1).expect("seed v1");
            conn.execute_batch(SCHEMA_V2_MIGRATION).expect("seed v2");
            conn.execute_batch("PRAGMA user_version = 2;").expect("set v2");
            conn.execute(
                "INSERT INTO sessions (title, workspace_root, mode, model, created_at, updated_at) \
                 VALUES ('legacy', '/tmp/ws', 'code', 'm1', ?1, ?1)",
                params![old_ts],
            )
            .expect("insert session");
            session_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO messages (session_id, role, content, created_at) \
                 VALUES (?1, 'assistant', 'saved reply', ?2)",
                params![session_id, old_ts],
            )
            .expect("insert message");
            msg_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO checkpoints (session_id, step_id, summary, undone, created_at) \
                 VALUES (?1, 1, 'old edit', 0, ?2)",
                params![session_id, old_ts],
            )
            .expect("insert checkpoint");
            cp_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO checkpoint_files (checkpoint_id, rel_path, existed, content_blob) \
                 VALUES (?1, 'a.txt', 1, ?2)",
                params![cp_id, b"old\r\n".as_slice()],
            )
            .expect("insert checkpoint file");
            conn.execute(
                "INSERT INTO usage_events \
                 (session_id, model, prompt_tokens, completion_tokens, cached_tokens, total_tokens, estimated_cost_micro_usd, created_at) \
                 VALUES (?1, 'm1', 1000, 200, 600, 1200, 500, ?2)",
                params![session_id, now],
            )
            .expect("insert recent usage");
            conn.execute(
                "INSERT INTO usage_events \
                 (session_id, model, prompt_tokens, completion_tokens, cached_tokens, total_tokens, estimated_cost_micro_usd, created_at) \
                 VALUES (?1, 'm1', 4000, 500, 1000, 4500, 900, ?2)",
                params![session_id, old_ts],
            )
            .expect("insert old usage");
        }

        let storage = Storage::open(&path).expect("migrate v2 -> v5");
        assert_eq!(storage.schema_version().expect("version"), 9);
        // Re-running migration helpers on an already upgraded DB must be a no-op.
        migrate_v2_to_v3(&storage.conn).expect("idempotent migrate v2->v3");
        migrate_v3_to_v4(&storage.conn).expect("idempotent migrate v3->v4");
        migrate_v4_to_v5(&storage.conn).expect("idempotent migrate v4->v5");

        let cp = storage
            .get_checkpoint(cp_id)
            .expect("get cp")
            .expect("cp exists");
        assert_eq!(cp.summary, "old edit");
        assert_eq!(cp.message_id, None);
        let files = storage.list_checkpoint_files(cp_id).expect("files");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].after_sha256, None);
        assert_eq!(files[0].lines_added, 0);
        assert_eq!(files[0].lines_removed, 0);

        storage
            .attach_checkpoints_to_message(&[cp_id], msg_id)
            .expect("attach");
        storage
            .update_checkpoint_file_after(cp_id, "a.txt", Some("deadbeef"), 5, 2)
            .expect("update after");
        assert_eq!(
            storage.get_checkpoint(cp_id).expect("get cp").expect("cp").message_id,
            Some(msg_id)
        );
        let updated_files = storage.list_checkpoint_files(cp_id).expect("files");
        assert_eq!(updated_files[0].after_sha256.as_deref(), Some("deadbeef"));
        assert_eq!(updated_files[0].lines_added, 5);
        assert_eq!(updated_files[0].lines_removed, 2);

        let summary = storage.summarize_usage_windows(now).expect("summary");
        assert_eq!(summary.five_hour_prompt_tokens, 1000);
        assert_eq!(summary.five_hour_cached_tokens, 600);
        assert_eq!(summary.week_prompt_tokens, 1000);
        assert_eq!(summary.week_cached_tokens, 600);
        assert_eq!(summary.total_prompt_tokens, 5000);
        assert_eq!(summary.total_cached_tokens, 1600);

        drop(storage);
        let _ = fs::remove_dir_all(path.parent().expect("db parent"));
    }

    #[test]
    fn v3_database_migrates_to_v4_with_media_tables_preserving_data() {
        let path = temp_db("migrate-v3");
        let session_id;
        {
            let conn = Connection::open(&path).expect("raw open");
            conn.execute_batch(SCHEMA_V1).expect("seed v1");
            conn.execute_batch(SCHEMA_V2_MIGRATION).expect("seed v2");
            migrate_v2_to_v3(&conn).expect("seed v3");
            conn.execute_batch("PRAGMA user_version = 3;").expect("set v3");
            conn.execute(
                "INSERT INTO sessions (title, workspace_root, mode, model, created_at, updated_at) \
                 VALUES ('v3-session', '/tmp/ws', 'auto', 'deepseek', 100, 100)",
                [],
            )
            .expect("insert session");
            session_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO messages (session_id, role, content, created_at) \
                 VALUES (?1, 'user', 'keep me', 100)",
                params![session_id],
            )
            .expect("insert message");
        }

        let storage = Storage::open(&path).expect("migrate v3 -> v5");
        assert_eq!(storage.schema_version().expect("version"), 9);
        migrate_v3_to_v4(&storage.conn).expect("idempotent v3->v4");
        migrate_v4_to_v5(&storage.conn).expect("idempotent v4->v5");

        assert_eq!(
            storage.get_session(session_id).expect("session").expect("exists").title,
            "v3-session"
        );
        assert_eq!(storage.list_messages(session_id).expect("messages").len(), 1);

        let expected_tables = [
            "media_assets",
            "media_projects",
            "media_scenes",
            "media_jobs",
            "media_job_deps",
            "media_quota_events",
            "media_rate_limits",
        ];
        for table in expected_tables {
            let exists: i64 = storage
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table],
                    |row| row.get(0),
                )
                .expect("check table");
            assert_eq!(exists, 1, "missing table {table}");
        }

        drop(storage);
        let _ = fs::remove_dir_all(path.parent().expect("db parent"));
    }

    #[test]
    fn sessions_and_messages_roundtrip_with_cascade_delete() {
        let storage = Storage::in_memory().expect("open memory");
        let session_id = storage
            .create_session("Первая сессия", "/tmp/workspace", "Auto", "deepseek")
            .expect("create session");

        let mut session = storage
            .get_session(session_id)
            .expect("get session")
            .expect("session present");
        assert_eq!(session.title, "Первая сессия");
        assert_eq!(session.mode, "Auto");

        session.title = "Обновлённая сессия".to_owned();
        session.mode = "Code".to_owned();
        assert!(storage.update_session(&session).expect("update session"));
        let updated = storage
            .get_session(session_id)
            .expect("get updated")
            .expect("session present");
        assert_eq!(updated.title, "Обновлённая сессия");
        assert_eq!(updated.mode, "Code");
        assert_eq!(storage.list_sessions().expect("list").len(), 1);

        let first = storage
            .add_message(session_id, "user", "Привет")
            .expect("add user message");
        let second = storage
            .add_message(session_id, "assistant", "Здравствуйте")
            .expect("add assistant message");
        assert_ne!(first, second);

        let messages = storage.list_messages(session_id).expect("list messages");
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].role, "user");
        assert_eq!(messages[0].content, "Привет");
        assert_eq!(messages[1].role, "assistant");
        assert!(storage.get_message(second).expect("get message").is_some());

        assert!(storage.delete_message(first).expect("delete message"));
        assert_eq!(storage.list_messages(session_id).expect("list").len(), 1);
        assert!(!storage.delete_message(first).expect("delete again"));

        assert!(storage.delete_session(session_id).expect("delete session"));
        assert!(storage.get_session(session_id).expect("get").is_none());
        assert!(storage.list_messages(session_id).expect("list").is_empty());
        assert!(storage.list_sessions().expect("list").is_empty());
    }

    #[test]
    fn tool_calls_roundtrip_and_redact_secrets() {
        let storage = Storage::in_memory().expect("open memory");
        let session_id = storage
            .create_session("tools", "/tmp/ws", "Code", "model")
            .expect("create session");
        let secret_key = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
        let bearer = format!("tok_{}", "9876543210fedcba".repeat(2));

        let input = NewToolCall::new(
            session_id,
            3,
            "run_command",
            format!("{{\"api_key\":\"{secret_key}\"}}"),
            "ok",
        )
        .with_outputs(
            Some(&format!("Authorization: Bearer {bearer}")),
            Some(&format!("key={secret_key}")),
        );
        let call_id = storage.record_tool_call(&input).expect("record tool call");

        let call = storage
            .get_tool_call(call_id)
            .expect("get tool call")
            .expect("tool call present");
        assert_eq!(call.session_id, session_id);
        assert_eq!(call.step_id, 3);
        assert_eq!(call.tool_name, "run_command");
        assert_eq!(call.status, "ok");
        assert!(!call.arguments_json.contains(&secret_key));
        assert!(call.arguments_json.contains("[REDACTED]"));
        let raw = call.output_raw.as_deref().expect("raw output");
        assert!(!raw.contains(&bearer));
        assert!(raw.contains("Bearer [REDACTED]"));
        let compacted = call.output_compacted.as_deref().expect("compacted output");
        assert!(!compacted.contains(&secret_key));
        assert!(compacted.contains("hub_sk_[REDACTED]"));

        assert!(
            storage
                .update_tool_call(call_id, "failed", Some(&format!("Bearer {bearer}")), None)
                .expect("update tool call")
        );
        let updated = storage
            .get_tool_call(call_id)
            .expect("get updated")
            .expect("tool call present");
        assert_eq!(updated.status, "failed");
        assert!(!updated.output_raw.as_deref().unwrap_or("").contains(&bearer));
        assert!(updated.output_compacted.is_none());

        assert_eq!(storage.list_tool_calls(session_id).expect("list").len(), 1);
        assert!(storage.delete_tool_call(call_id).expect("delete"));
        assert!(storage.get_tool_call(call_id).expect("get").is_none());
    }

    #[test]
    fn checkpoints_files_and_undone_flag_roundtrip() {
        let storage = Storage::in_memory().expect("open memory");
        let session_id = storage
            .create_session("undo", "/tmp/ws", "Code", "model")
            .expect("create session");
        let files = vec![
            NewCheckpointFile::existing("notes.txt", b"old\r\nbytes".to_vec()),
            NewCheckpointFile::absent("draft.txt"),
        ];
        let checkpoint_id = storage
            .create_checkpoint(session_id, 2, "edit notes", &files)
            .expect("create checkpoint");

        let checkpoint = storage
            .get_checkpoint(checkpoint_id)
            .expect("get checkpoint")
            .expect("checkpoint present");
        assert_eq!(checkpoint.session_id, session_id);
        assert_eq!(checkpoint.step_id, 2);
        assert_eq!(checkpoint.summary, "edit notes");
        assert!(!checkpoint.undone);

        let stored_files = storage
            .list_checkpoint_files(checkpoint_id)
            .expect("list checkpoint files");
        assert_eq!(stored_files.len(), 2);
        let draft = stored_files
            .iter()
            .find(|file| file.rel_path == "draft.txt")
            .expect("absent file row");
        assert!(!draft.existed);
        assert!(draft.content_blob.is_none());
        let notes = stored_files
            .iter()
            .find(|file| file.rel_path == "notes.txt")
            .expect("existing file row");
        assert!(notes.existed);
        assert_eq!(
            notes.content_blob.as_deref(),
            Some(b"old\r\nbytes".as_slice())
        );

        assert_eq!(storage.list_checkpoints(session_id).expect("list").len(), 1);
        assert!(storage.mark_checkpoint_undone(checkpoint_id).expect("mark"));
        assert!(!storage.mark_checkpoint_undone(checkpoint_id).expect("mark again"));
        assert!(
            storage
                .get_checkpoint(checkpoint_id)
                .expect("get")
                .expect("present")
                .undone
        );

        assert!(storage.delete_checkpoint(checkpoint_id).expect("delete"));
        assert!(
            storage
                .list_checkpoint_files(checkpoint_id)
                .expect("list")
                .is_empty()
        );
    }

    #[test]
    fn foreign_key_violations_and_invalid_checkpoint_files_fail() {
        let storage = Storage::in_memory().expect("open memory");
        assert!(storage.add_message(999, "user", "text").is_err());

        let session_id = storage
            .create_session("validation", "/tmp/ws", "Auto", "model")
            .expect("create session");
        let invalid_existing = NewCheckpointFile {
            rel_path: "a.txt".to_owned(),
            existed: true,
            content_blob: None,
        };
        assert!(matches!(
            storage.create_checkpoint(session_id, 1, "bad", &[invalid_existing]),
            Err(StorageError::InvalidCheckpointFile { .. })
        ));
        let invalid_absent = NewCheckpointFile {
            rel_path: "b.txt".to_owned(),
            existed: false,
            content_blob: Some(vec![1]),
        };
        assert!(matches!(
            storage.create_checkpoint(session_id, 1, "bad", &[invalid_absent]),
            Err(StorageError::InvalidCheckpointFile { .. })
        ));
        let duplicates = vec![
            NewCheckpointFile::absent("c.txt"),
            NewCheckpointFile::absent("c.txt"),
        ];
        assert!(matches!(
            storage.create_checkpoint(session_id, 1, "bad", &duplicates),
            Err(StorageError::InvalidCheckpointFile { .. })
        ));
        assert!(storage.list_checkpoints(session_id).expect("list").is_empty());
    }

    #[test]
    fn v5_database_migrates_to_v6_with_runtime_consents_preserving_data() {
        let path = temp_db("migrate-v5");
        let session_id;
        {
            let conn = Connection::open(&path).expect("raw open");
            conn.execute_batch(SCHEMA_V1).expect("seed v1");
            conn.execute_batch(SCHEMA_V2_MIGRATION).expect("seed v2");
            migrate_v2_to_v3(&conn).expect("seed v3");
            migrate_v3_to_v4(&conn).expect("seed v4");
            migrate_v4_to_v5(&conn).expect("seed v5");
            conn.execute_batch("PRAGMA user_version = 5;").expect("set v5");
            conn.execute(
                "INSERT INTO sessions (title, workspace_root, mode, model, created_at, updated_at) \
                 VALUES ('v5-session', '/tmp/ws', 'auto', 'deepseek', 200, 200)",
                [],
            )
            .expect("insert session");
            session_id = conn.last_insert_rowid();
        }

        let storage = Storage::open(&path).expect("migrate v5 -> v6");
        assert_eq!(storage.schema_version().expect("version"), 9);
        assert!(storage.quick_check().expect("quick_check"));
        migrate_v5_to_v6(&storage.conn).expect("idempotent v5->v6");
        migrate_v6_to_v7(&storage.conn).expect("idempotent v6->v7");
        assert_eq!(
            storage.get_session(session_id).expect("session").expect("exists").title,
            "v5-session"
        );
        let exists: i64 = storage
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'runtime_consents'",
                [],
                |row| row.get(0),
            )
            .expect("check runtime_consents");
        assert_eq!(exists, 1);

        let local_id = storage
            .add_local_message(session_id, "assistant", "local listing")
            .expect("add local message");
        let local_msg = storage
            .get_message(local_id)
            .expect("get local message")
            .expect("exists");
        assert!(local_msg.local_only);

        drop(storage);
        let _ = fs::remove_dir_all(path.parent().expect("db parent"));
    }

    #[test]
    fn v6_database_migrates_to_v7_adding_local_only_default_zero() {
        let path = temp_db("migrate-v6");
        let session_id;
        let msg_id;
        {
            let conn = Connection::open(&path).expect("raw open");
            conn.execute_batch(SCHEMA_V1).expect("seed v1");
            conn.execute_batch(SCHEMA_V2_MIGRATION).expect("seed v2");
            migrate_v2_to_v3(&conn).expect("seed v3");
            migrate_v3_to_v4(&conn).expect("seed v4");
            migrate_v4_to_v5(&conn).expect("seed v5");
            migrate_v5_to_v6(&conn).expect("seed v6");
            conn.execute_batch("PRAGMA user_version = 6;").expect("set v6");
            conn.execute(
                "INSERT INTO sessions (title, workspace_root, mode, model, created_at, updated_at) \
                 VALUES ('v6-session', '/tmp/ws', 'auto', 'deepseek', 200, 200)",
                [],
            )
            .expect("insert session");
            session_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO messages (session_id, role, content, created_at) \
                 VALUES (?1, 'user', 'existing msg', 200)",
                params![session_id],
            )
            .expect("insert msg");
            msg_id = conn.last_insert_rowid();
        }

        let storage = Storage::open(&path).expect("migrate v6 -> v7");
        assert_eq!(storage.schema_version().expect("version"), 9);
        assert!(storage.quick_check().expect("quick_check"));
        migrate_v6_to_v7(&storage.conn).expect("idempotent v6->v7");
        let existing = storage
            .get_message(msg_id)
            .expect("get existing")
            .expect("exists");
        assert_eq!(existing.content, "existing msg");
        assert!(!existing.local_only);

        let local_id = storage
            .add_local_message(session_id, "assistant", "dir tree")
            .expect("add local");
        assert!(
            storage
                .get_message(local_id)
                .expect("get local")
                .expect("exists")
                .local_only
        );

        drop(storage);
        let _ = fs::remove_dir_all(path.parent().expect("db parent"));
    }

    #[test]
    fn v7_to_v8_migration_rolls_back_atomically_on_failure() {
        let path = temp_db("rollback-v7-v8");
        {
            let conn = Connection::open(&path).expect("raw open");
            // Omit `session_id` so ALTER TABLE succeeds inside the transaction
            // and CREATE INDEX fails mid-migration, forcing full SQLite rollback.
            conn.execute_batch(
                "CREATE TABLE checkpoints (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    step_id INTEGER NOT NULL,
                    summary TEXT NOT NULL
                );
                PRAGMA user_version = 7;",
            )
            .expect("seed broken v7");
        }

        let err = match Storage::open(&path) {
            Err(err) => err,
            Ok(_) => panic!("broken v7 migration must fail"),
        };
        assert!(matches!(err, StorageError::Sqlite(_)));

        let conn = Connection::open(&path).expect("reopen after rollback");
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .expect("read user_version");
        assert_eq!(version, 7, "failed migration must leave user_version at 7");
        assert!(
            !column_exists(&conn, "checkpoints", "change_set_id").expect("check column"),
            "failed migration must roll back ALTER TABLE change_set_id"
        );
        let task_states_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'task_states'",
                [],
                |row| row.get(0),
            )
            .expect("check task_states");
        assert_eq!(task_states_exists, 0);

        drop(conn);
        let _ = fs::remove_dir_all(path.parent().expect("db parent"));
    }

    #[test]
    fn dispatch_gate_serializes_and_blocks_symlink() {
        let memory = Storage::in_memory().expect("in memory");
        let mut first = None;
        for _ in 0..100 {
            if let Some(guard) = memory
                .try_acquire_dispatch_gate()
                .expect("in-memory gate")
            {
                first = Some(guard);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let first = first.expect("acquire in-memory dispatch gate");
        assert!(
            memory
                .try_acquire_dispatch_gate()
                .expect("in-memory contention")
                .is_none()
        );
        drop(first);
        let mut released = false;
        for _ in 0..100 {
            if memory
                .try_acquire_dispatch_gate()
                .expect("in-memory reacquire")
                .is_some()
            {
                released = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(released, "in-memory dispatch gate must be released");

        let path = temp_db("dispatch-gate");
        let storage = Storage::open(&path).expect("open gated storage");
        let first = storage
            .try_acquire_dispatch_gate()
            .expect("file gate")
            .expect("first file gate must succeed");
        assert!(
            storage
                .try_acquire_dispatch_gate()
                .expect("file contention")
                .is_none()
        );
        drop(first);
        let released = storage
            .try_acquire_dispatch_gate()
            .expect("file reacquire")
            .is_some();
        assert!(released, "file dispatch gate must be released after drop");

        #[cfg(unix)]
        {
            let lock_path = dispatch_lock_path(&path);
            let _ = fs::remove_file(&lock_path);
            std::os::unix::fs::symlink(&path, &lock_path).expect("create lock symlink");
            let err = storage
                .try_acquire_dispatch_gate()
                .expect_err("symlink lock must be rejected");
            match err {
                StorageError::Io(err) => {
                    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
                }
                other => panic!("expected permission denied, got {other:?}"),
            }
        }

        drop(storage);
        let _ = fs::remove_dir_all(path.parent().expect("db parent"));
    }
}
