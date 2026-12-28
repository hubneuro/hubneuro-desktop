//! SQLite v5 project memory with secret rejection, SHA-256 staleness checks,
//! bounded capacity, and deterministic tail-only injection.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use crate::security::{WorkspaceJail, sha256_hex};
use crate::storage::{Storage, StorageError};

/// Maximum number of memory entries stored per workspace folder.
pub const MAX_MEMORY_ENTRIES_PER_FOLDER: usize = 100;
/// Maximum token budget for a single memory entry.
pub const MAX_MEMORY_ENTRY_TOKENS: u32 = 200;
/// Maximum number of memory entries injected into one turn's dynamic tail.
pub const MAX_INJECTED_MEMORIES: usize = 3;
/// Maximum combined token budget for injected memory block (including markup).
pub const MAX_INJECTED_MEMORY_TOKENS: u32 = 500;
/// Hard SQLite character cap on `body`.
pub const MAX_MEMORY_BODY_CHARS: usize = 4_096;

/// Category of a project memory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryKind {
    Fact,
    Convention,
    Decision,
}

impl MemoryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MemoryKind::Fact => "fact",
            MemoryKind::Convention => "convention",
            MemoryKind::Decision => "decision",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fact" | "факт" => Some(MemoryKind::Fact),
            "convention" | "правило" | "соглашение" => Some(MemoryKind::Convention),
            "decision" | "решение" => Some(MemoryKind::Decision),
            _ => None,
        }
    }

    pub fn label_ru(self) -> &'static str {
        match self {
            MemoryKind::Fact => "Факт",
            MemoryKind::Convention => "Соглашение",
            MemoryKind::Decision => "Решение",
        }
    }
}

/// Source provenance of a project memory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryOrigin {
    Auto,
    Manual,
}

impl MemoryOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            MemoryOrigin::Auto => "auto",
            MemoryOrigin::Manual => "manual",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(MemoryOrigin::Auto),
            "manual" => Some(MemoryOrigin::Manual),
            _ => None,
        }
    }

    pub fn label_ru(self) -> &'static str {
        match self {
            MemoryOrigin::Auto => "Авто",
            MemoryOrigin::Manual => "Вручную",
        }
    }
}

/// One stored project memory entry for a workspace folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectMemoryEntry {
    pub id: i64,
    pub folder_id: String,
    pub kind: MemoryKind,
    pub body: String,
    pub tokens: u32,
    pub origin: MemoryOrigin,
    pub source_path: Option<String>,
    pub source_hash: Option<String>,
    pub pinned: bool,
    pub stale: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// One entry chosen for injection into a turn's dynamic tail with score breakdown.
#[derive(Debug, Clone, PartialEq)]
pub struct MemorySelection {
    pub entry: ProjectMemoryEntry,
    pub score: f64,
    pub reason: String,
}

/// Typed errors produced by project memory operations.
#[derive(Debug, thiserror::Error)]
pub enum MemoryError {
    #[error("нельзя сохранить секрет, ключ, пароль или ссылку на .env в память проекта")]
    SecretRejected,
    #[error("недопустимая запись памяти: {0}")]
    InvalidInput(String),
    #[error("достигнут лимит памяти папки ({limit} записей); открепите или удалите старые записи")]
    CapacityReached { limit: usize },
    #[error("запись памяти №{0} не найдена")]
    NotFound(i64),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("ошибка SQLite памяти проекта: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Normalizes a workspace path into a stable per-folder isolation key.
pub fn normalize_folder_id(path: &Path) -> String {
    let canonical = dunce::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(not(windows))]
    let mut raw = canonical.as_os_str().as_encoded_bytes().to_vec();
    #[cfg(windows)]
    let mut raw = canonical.to_string_lossy().to_lowercase().into_bytes();
    #[cfg(not(windows))]
    while raw.len() > 1 && raw.last() == Some(&b'/') {
        raw.pop();
    }
    #[cfg(windows)]
    while raw.len() > 1 && matches!(raw.last(), Some(b'/' | b'\\')) {
        raw.pop();
    }
    format!("folder-v1:{}", sha256_hex(&raw))
}

/// Conservative token estimate (`ceil(chars / 3)`) safe for Cyrillic and Latin.
pub fn estimate_memory_tokens(text: &str) -> u32 {
    let count = text.chars().count();
    if count == 0 {
        0
    } else {
        count.div_ceil(3).max(1) as u32
    }
}

/// Returns `true` when `text` appears to contain credentials, keys, tokens,
/// private key blocks, DSNs with passwords, or `.env` references.
pub fn contains_memory_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const SUBSTRINGS: &[&str] = &[
        "hub_sk_",
        "sk-",
        "sk_",
        "bearer ",
        "ghp_",
        "glpat-",
        "xoxb-",
        "aiza",
        "begin private key",
        "begin rsa private key",
        "begin openssh private key",
        "begin ec private key",
        "password=",
        "passwd=",
        "api_key=",
        "apikey=",
        "secret=",
        "access_token=",
        "auth_token=",
        "private_key=",
    ];
    if SUBSTRINGS.iter().any(|needle| lower.contains(needle)) {
        return true;
    }
    if contains_env_file_reference(&lower) {
        return true;
    }
    contains_dsn_with_password(&lower)
}

fn contains_env_file_reference(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let needle = b".env";
    let mut idx = 0usize;
    while let Some(rel) = lower[idx..].find(".env") {
        let pos = idx + rel;
        let before_ok = pos == 0
            || !bytes[pos - 1].is_ascii_alphanumeric();
        let after = pos + needle.len();
        let after_ok = after >= bytes.len()
            || matches!(
                bytes[after],
                b'.' | b'/' | b'\\' | b' ' | b'\t' | b'\n' | b'\r' | b',' | b';' | b':' | b')' | b']' | b'"' | b'\''
            );
        if before_ok && after_ok {
            return true;
        }
        idx = pos + 1;
    }
    false
}

fn contains_dsn_with_password(lower: &str) -> bool {
    let Some(scheme_pos) = lower.find("://") else {
        return false;
    };
    let rest = &lower[scheme_pos + 3..];
    let authority_end = rest.find(['/', '?', '#', ' ', '\n']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some((userinfo, _host)) = authority.split_once('@')
        && userinfo.contains(':')
    {
        return true;
    }
    false
}

/// Inserts (or refreshes an identical existing) memory entry for `folder_id` inside
/// a `BEGIN IMMEDIATE` transaction, enforcing the 100-entry per-folder cap.
#[allow(clippy::too_many_arguments)]
pub fn add_memory_entry(
    storage: &Storage,
    folder_id: &str,
    kind: MemoryKind,
    body: &str,
    origin: MemoryOrigin,
    source_path: Option<&str>,
    source_hash: Option<&str>,
    pinned: bool,
    now_secs: i64,
) -> Result<ProjectMemoryEntry, MemoryError> {
    let cleaned = body.trim();
    if cleaned.is_empty() {
        return Err(MemoryError::InvalidInput("текст записи не должен быть пустым".to_owned()));
    }
    if contains_memory_secret(cleaned) {
        return Err(MemoryError::SecretRejected);
    }
    let char_count = cleaned.chars().count();
    if char_count > MAX_MEMORY_BODY_CHARS {
        return Err(MemoryError::InvalidInput(format!(
            "длина записи {char_count} превышает лимит {MAX_MEMORY_BODY_CHARS} символов"
        )));
    }
    let tokens = estimate_memory_tokens(cleaned);
    if tokens == 0 || tokens > MAX_MEMORY_ENTRY_TOKENS {
        return Err(MemoryError::InvalidInput(format!(
            "размер записи ({tokens} ток.) превышает лимит {MAX_MEMORY_ENTRY_TOKENS} токенов"
        )));
    }
    let folder = folder_id.trim();
    if folder.is_empty() {
        return Err(MemoryError::InvalidInput("folder_id не должен быть пустым".to_owned()));
    }
    if let Some(src) = source_path
        && contains_memory_secret(src)
    {
        return Err(MemoryError::SecretRejected);
    }

    let tx = Transaction::new_unchecked(storage.conn(), TransactionBehavior::Immediate)?;
    let existing_id: Option<i64> = tx
        .query_row(
            "SELECT id FROM project_memory WHERE folder_id = ?1 AND body = ?2",
            params![folder, cleaned],
            |row| row.get(0),
        )
        .optional()?;

    let id = if let Some(existing_id) = existing_id {
        tx.execute(
            "UPDATE project_memory
             SET kind = ?1, tokens = ?2, origin = ?3, source_path = ?4, source_hash = ?5,
                 pinned = CASE WHEN ?6 = 1 THEN 1 ELSE pinned END, updated_at = ?7
             WHERE id = ?8",
            params![
                kind.as_str(),
                i64::from(tokens),
                origin.as_str(),
                source_path,
                source_hash,
                if pinned { 1i64 } else { 0i64 },
                now_secs,
                existing_id
            ],
        )?;
        existing_id
    } else {
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM project_memory WHERE folder_id = ?1",
            params![folder],
            |row| row.get(0),
        )?;
        if count as usize >= MAX_MEMORY_ENTRIES_PER_FOLDER {
            let victim: Option<i64> = tx
                .query_row(
                    "SELECT id FROM project_memory
                     WHERE folder_id = ?1 AND origin = 'auto' AND pinned = 0
                     ORDER BY updated_at ASC, id ASC
                     LIMIT 1",
                    params![folder],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(victim_id) = victim else {
                return Err(MemoryError::CapacityReached {
                    limit: MAX_MEMORY_ENTRIES_PER_FOLDER,
                });
            };
            tx.execute("DELETE FROM project_memory WHERE id = ?1", params![victim_id])?;
        }
        tx.execute(
            "INSERT INTO project_memory
                (folder_id, kind, body, tokens, origin, source_path, source_hash, pinned, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
            params![
                folder,
                kind.as_str(),
                cleaned,
                i64::from(tokens),
                origin.as_str(),
                source_path,
                source_hash,
                if pinned { 1i64 } else { 0i64 },
                now_secs
            ],
        )?;
        tx.last_insert_rowid()
    };

    let entry = fetch_entry_tx(&tx, id, None)?;
    tx.commit()?;
    entry.ok_or(MemoryError::NotFound(id))
}

/// Lists all entries for `folder_id`, optionally flagging SHA-256 staleness against `jail`.
pub fn list_memory_entries(
    storage: &Storage,
    folder_id: &str,
    jail: Option<&WorkspaceJail>,
) -> Result<Vec<ProjectMemoryEntry>, MemoryError> {
    let mut stmt = storage.conn().prepare(
        "SELECT id, folder_id, kind, body, tokens, origin, source_path, source_hash,
                pinned, created_at, updated_at
         FROM project_memory
         WHERE folder_id = ?1
         ORDER BY pinned DESC, updated_at DESC, id ASC",
    )?;
    let rows = stmt.query_map(params![folder_id], row_to_entry)?;
    let mut entries = Vec::new();
    for row in rows {
        let mut entry = row?;
        if let Some(jail) = jail {
            entry.stale = is_entry_stale(jail, &entry);
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// Pins or unpins a stored memory entry by ID.
pub fn set_memory_pinned(
    storage: &Storage,
    id: i64,
    pinned: bool,
    now_secs: i64,
) -> Result<bool, MemoryError> {
    let changed = storage.conn().execute(
        "UPDATE project_memory SET pinned = ?1, updated_at = ?2 WHERE id = ?3",
        params![if pinned { 1i64 } else { 0i64 }, now_secs, id],
    )?;
    Ok(changed > 0)
}

/// Updates the body text of an existing entry after validating secrets and token limits.
pub fn update_memory_body(
    storage: &Storage,
    id: i64,
    new_body: &str,
    now_secs: i64,
) -> Result<ProjectMemoryEntry, MemoryError> {
    let cleaned = new_body.trim();
    if cleaned.is_empty() {
        return Err(MemoryError::InvalidInput("текст записи не должен быть пустым".to_owned()));
    }
    if contains_memory_secret(cleaned) {
        return Err(MemoryError::SecretRejected);
    }
    let char_count = cleaned.chars().count();
    if char_count > MAX_MEMORY_BODY_CHARS {
        return Err(MemoryError::InvalidInput(format!(
            "длина записи {char_count} превышает лимит {MAX_MEMORY_BODY_CHARS} символов"
        )));
    }
    let tokens = estimate_memory_tokens(cleaned);
    if tokens == 0 || tokens > MAX_MEMORY_ENTRY_TOKENS {
        return Err(MemoryError::InvalidInput(format!(
            "размер записи ({tokens} ток.) превышает лимит {MAX_MEMORY_ENTRY_TOKENS} токенов"
        )));
    }

    let changed = storage.conn().execute(
        "UPDATE project_memory
         SET body = ?1, tokens = ?2, origin = 'manual', source_path = NULL, source_hash = NULL, updated_at = ?3
         WHERE id = ?4",
        params![cleaned, i64::from(tokens), now_secs, id],
    )?;
    if changed == 0 {
        return Err(MemoryError::NotFound(id));
    }
    let tx = Transaction::new_unchecked(storage.conn(), TransactionBehavior::Deferred)?;
    let entry = fetch_entry_tx(&tx, id, None)?;
    tx.commit()?;
    entry.ok_or(MemoryError::NotFound(id))
}

/// Deletes a single memory entry by ID.
pub fn delete_memory_entry(storage: &Storage, id: i64) -> Result<bool, MemoryError> {
    let changed = storage
        .conn()
        .execute("DELETE FROM project_memory WHERE id = ?1", params![id])?;
    Ok(changed > 0)
}

/// Deletes all memory entries belonging to `folder_id`.
pub fn clear_folder_memory(storage: &Storage, folder_id: &str) -> Result<usize, MemoryError> {
    let changed = storage.conn().execute(
        "DELETE FROM project_memory WHERE folder_id = ?1",
        params![folder_id],
    )?;
    Ok(changed)
}

/// Selects up to `MAX_INJECTED_MEMORIES` fresh relevant entries fitting within
/// `MAX_INJECTED_MEMORY_TOKENS` using deterministic scoring:
/// `score = 60*|Q∩M|/|Q| + 20*pinned + 10*manual + 10/(1 + age_days/30)`.
pub fn select_relevant_memories(
    storage: &Storage,
    jail: &WorkspaceJail,
    query: &str,
    now_secs: i64,
) -> Vec<MemorySelection> {
    let folder_id = normalize_folder_id(jail.root());
    let Ok(entries) = list_memory_entries(storage, &folder_id, Some(jail)) else {
        return Vec::new();
    };
    let q_tokens = tokenize_significant(query);
    let mut ranked: Vec<MemorySelection> = Vec::new();
    for entry in entries {
        if entry.stale {
            continue;
        }
        let is_pinned_convention = entry.pinned && entry.kind == MemoryKind::Convention;
        let overlap = if q_tokens.is_empty() {
            0
        } else {
            let m_tokens = tokenize_significant(&entry.body);
            q_tokens.intersection(&m_tokens).count()
        };
        if overlap == 0 && !is_pinned_convention {
            continue;
        }
        let overlap_ratio = if q_tokens.is_empty() {
            0.0
        } else {
            overlap as f64 / q_tokens.len() as f64
        };
        let pinned_bonus = if entry.pinned { 20.0 } else { 0.0 };
        let manual_bonus = if entry.origin == MemoryOrigin::Manual {
            10.0
        } else {
            0.0
        };
        let age_days = (now_secs.saturating_sub(entry.updated_at).max(0) as f64) / 86_400.0;
        let recency = 10.0 / (1.0 + age_days / 30.0);
        let score = 60.0 * overlap_ratio + pinned_bonus + manual_bonus + recency;
        let reason = if overlap == 0 && is_pinned_convention {
            "закреплённое соглашение проекта".to_owned()
        } else {
            format!(
                "совпадение {overlap}/{} слов{}",
                q_tokens.len(),
                if entry.pinned { ", закреплено" } else { "" }
            )
        };
        ranked.push(MemorySelection {
            entry,
            score,
            reason,
        });
    }

    ranked.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.entry.updated_at.cmp(&a.entry.updated_at))
            .then_with(|| a.entry.id.cmp(&b.entry.id))
    });

    let mut chosen: Vec<MemorySelection> = Vec::new();
    for candidate in ranked {
        if chosen.len() >= MAX_INJECTED_MEMORIES {
            break;
        }
        chosen.push(candidate);
        let rendered = format_memory_tail(&chosen);
        if estimate_memory_tokens(&rendered) > MAX_INJECTED_MEMORY_TOKENS {
            chosen.pop();
        }
    }
    chosen
}

/// Renders selected memory entries strictly for appending into the dynamic tail.
pub fn format_memory_tail(selections: &[MemorySelection]) -> String {
    if selections.is_empty() {
        return String::new();
    }
    let mut lines = Vec::with_capacity(selections.len() + 1);
    lines.push("Заметки о проекте (актуальная память папки):".to_owned());
    for sel in selections {
        let source = sel
            .entry
            .source_path
            .as_deref()
            .map(|p| format!(" [{p}]"))
            .unwrap_or_default();
        lines.push(format!("- ({}{}) {}", sel.entry.kind.label_ru(), source, sel.entry.body));
    }
    lines.join("\n")
}

/// Deterministically scans safe root project manifests and stores verifiable
/// `auto` facts with SHA-256 `source_hash`.
pub fn scan_safe_project_facts(
    storage: &Storage,
    jail: &WorkspaceJail,
    now_secs: i64,
) -> Result<Vec<ProjectMemoryEntry>, MemoryError> {
    let folder_id = normalize_folder_id(jail.root());
    let mut saved: Vec<ProjectMemoryEntry> = Vec::new();

    for file_name in ["Cargo.toml", "package.json", "pyproject.toml", "go.mod"] {
        let Ok(resolved) = jail.resolve(file_name) else {
            continue;
        };
        let Ok(bytes) = fs::read(&resolved) else {
            continue;
        };
        if bytes.len() > 256 * 1024 {
            continue;
        }
        let Ok(text) = String::from_utf8(bytes.clone()) else {
            continue;
        };
        let hash = sha256_hex(&bytes);
        let facts = extract_manifest_facts(file_name, &text);
        for fact in facts {
            if contains_memory_secret(&fact) {
                continue;
            }
            if let Ok(entry) = add_memory_entry(
                storage,
                &folder_id,
                MemoryKind::Fact,
                &fact,
                MemoryOrigin::Auto,
                Some(file_name),
                Some(&hash),
                false,
                now_secs,
            ) {
                saved.push(entry);
            }
        }
    }

    Ok(saved)
}

fn extract_manifest_facts(file_name: &str, text: &str) -> Vec<String> {
    let mut facts = Vec::new();
    match file_name {
        "Cargo.toml" => {
            if let Some(name) = extract_toml_value(text, "name") {
                let edition = extract_toml_value(text, "edition")
                    .map(|ed| format!(", edition {ed}"))
                    .unwrap_or_default();
                facts.push(format!("Проект Rust (Cargo.toml): пакет {name}{edition}."));
            }
            if text.lines().any(|line| line.trim() == "[workspace]") {
                facts.push("Проект Rust использует Cargo workspace (Cargo.toml).".to_owned());
            }
        }
        "package.json" => {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(text) {
                if let Some(name) = json.get("name").and_then(serde_json::Value::as_str) {
                    facts.push(format!("Проект JS/TS (package.json): пакет {name}."));
                }
                if let Some(scripts) = json.get("scripts").and_then(serde_json::Value::as_object) {
                    let mut names: Vec<&str> = scripts.keys().map(String::as_str).collect();
                    names.sort_unstable();
                    names.truncate(8);
                    if !names.is_empty() {
                        facts.push(format!(
                            "Скрипты package.json: {}.",
                            names.join(", ")
                        ));
                    }
                }
            }
        }
        "pyproject.toml" => {
            if let Some(name) = extract_toml_value(text, "name") {
                let py = extract_toml_value(text, "requires-python")
                    .map(|v| format!(", Python {v}"))
                    .unwrap_or_default();
                facts.push(format!("Проект Python (pyproject.toml): {name}{py}."));
            }
        }
        "go.mod" => {
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(module) = trimmed.strip_prefix("module ") {
                    facts.push(format!("Модуль Go (go.mod): {}.", module.trim()));
                } else if let Some(version) = trimmed.strip_prefix("go ") {
                    facts.push(format!("Версия Go (go.mod): {}.", version.trim()));
                }
            }
        }
        _ => {}
    }
    facts
}

fn extract_toml_value(text: &str, key: &str) -> Option<String> {
    let mut section = "";
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed;
            continue;
        }
        if section != "[package]" && section != "[project]" {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once('=')
            && lhs.trim() == key
        {
            let value = rhs.trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

fn is_entry_stale(jail: &WorkspaceJail, entry: &ProjectMemoryEntry) -> bool {
    let (Some(source_path), Some(expected_hash)) =
        (entry.source_path.as_deref(), entry.source_hash.as_deref())
    else {
        return false;
    };
    let Ok(resolved) = jail.resolve(source_path) else {
        return true;
    };
    let Ok(bytes) = fs::read(&resolved) else {
        return true;
    };
    sha256_hex(&bytes) != expected_hash
}

fn tokenize_significant(text: &str) -> HashSet<String> {
    const STOP_WORDS: &[&str] = &[
        "и", "в", "на", "с", "по", "для", "от", "до", "из", "к", "о", "у", "не", "но", "что",
        "как", "это", "или", "the", "and", "for", "with", "from", "that", "this", "are", "was",
    ];
    text.split(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '-')
        .map(|raw| raw.trim_matches(['_', '-']).to_lowercase())
        .filter(|word| word.chars().count() >= 2 && !STOP_WORDS.contains(&word.as_str()))
        .collect()
}

fn fetch_entry_tx(
    tx: &Transaction<'_>,
    id: i64,
    jail: Option<&WorkspaceJail>,
) -> Result<Option<ProjectMemoryEntry>, MemoryError> {
    let mut entry = tx
        .query_row(
            "SELECT id, folder_id, kind, body, tokens, origin, source_path, source_hash,
                    pinned, created_at, updated_at
             FROM project_memory WHERE id = ?1",
            params![id],
            row_to_entry,
        )
        .optional()?;
    if let (Some(item), Some(jail)) = (entry.as_mut(), jail) {
        item.stale = is_entry_stale(jail, item);
    }
    Ok(entry)
}

fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProjectMemoryEntry> {
    let kind_raw: String = row.get(2)?;
    let origin_raw: String = row.get(5)?;
    let pinned_int: i64 = row.get(8)?;
    let tokens_int: i64 = row.get(4)?;
    Ok(ProjectMemoryEntry {
        id: row.get(0)?,
        folder_id: row.get(1)?,
        kind: MemoryKind::parse(&kind_raw).unwrap_or(MemoryKind::Fact),
        body: row.get(3)?,
        tokens: tokens_int.max(0) as u32,
        origin: MemoryOrigin::parse(&origin_raw).unwrap_or(MemoryOrigin::Manual),
        source_path: row.get(6)?,
        source_hash: row.get(7)?,
        pinned: pinned_int != 0,
        stale: false,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "hubneuro-memory-{tag}-{}-{nonce}",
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

    #[cfg(unix)]
    #[test]
    fn folder_key_keeps_trailing_backslash_distinct_from_plain_name() {
        let root = TempDir::new("folder-key");
        let plain = root.0.join("dir");
        let with_backslash = root.0.join("dir\\");
        fs::create_dir_all(&plain).unwrap();
        fs::create_dir_all(&with_backslash).unwrap();
        assert_ne!(
            normalize_folder_id(&plain),
            normalize_folder_id(&with_backslash)
        );

        #[cfg(not(target_os = "macos"))]
        {
            use std::os::unix::ffi::OsStringExt as _;
            // macOS APFS rejects invalid UTF-8 filenames with EILSEQ.
            let non_utf8_a = root.0.join(std::ffi::OsString::from_vec(vec![0xff, b'a']));
            let non_utf8_b = root.0.join(std::ffi::OsString::from_vec(vec![0xfe, b'a']));
            fs::create_dir_all(&non_utf8_a).unwrap();
            fs::create_dir_all(&non_utf8_b).unwrap();
            assert_ne!(
                normalize_folder_id(&non_utf8_a),
                normalize_folder_id(&non_utf8_b)
            );
        }
    }

    #[test]
    fn rejects_secrets_and_env_references() {
        let storage = Storage::in_memory().unwrap();
        let hub_secret = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
        let cases = vec![
            hub_secret,
            "Bearer abcdef123456".to_owned(),
            "Используй .env для настроек".to_owned(),
            "postgres://user:pass@localhost/db".to_owned(),
            "api_key=123456789".to_owned(),
            "BEGIN PRIVATE KEY block".to_owned(),
        ];
        for bad in cases {
            assert!(
                matches!(
                    add_memory_entry(
                        &storage,
                        "/ws",
                        MemoryKind::Fact,
                        &bad,
                        MemoryOrigin::Manual,
                        None,
                        None,
                        false,
                        1_000,
                    ),
                    Err(MemoryError::SecretRejected)
                ),
                "expected SecretRejected for `{bad}`"
            );
        }
    }

    #[test]
    fn enforces_cap_evicting_oldest_auto_unpinned_only() {
        let storage = Storage::in_memory().unwrap();
        // Fill 100 entries with entry 0 as oldest auto+unpinned.
        add_memory_entry(
            &storage,
            "/ws",
            MemoryKind::Fact,
            "Авто-запись 0 для вытеснения",
            MemoryOrigin::Auto,
            None,
            None,
            false,
            100,
        )
        .unwrap();
        for i in 1..MAX_MEMORY_ENTRIES_PER_FOLDER {
            add_memory_entry(
                &storage,
                "/ws",
                MemoryKind::Convention,
                &format!("Ручная запись номер {i}"),
                MemoryOrigin::Manual,
                None,
                None,
                true,
                100 + i as i64,
            )
            .unwrap();
        }

        // Adding 101st evicts the oldest auto+unpinned entry.
        add_memory_entry(
            &storage,
            "/ws",
            MemoryKind::Decision,
            "Новая запись 101",
            MemoryOrigin::Manual,
            None,
            None,
            true,
            500,
        )
        .unwrap();
        let entries = list_memory_entries(&storage, "/ws", None).unwrap();
        assert_eq!(entries.len(), MAX_MEMORY_ENTRIES_PER_FOLDER);
        assert!(!entries.iter().any(|e| e.body.contains("Авто-запись 0")));

        // Now all 100 are manual+pinned -> 101st fails with CapacityReached.
        assert!(matches!(
            add_memory_entry(
                &storage,
                "/ws",
                MemoryKind::Fact,
                "Лишняя запись 102",
                MemoryOrigin::Manual,
                None,
                None,
                false,
                600,
            ),
            Err(MemoryError::CapacityReached {
                limit: MAX_MEMORY_ENTRIES_PER_FOLDER
            })
        ));
    }

    #[test]
    fn detects_stale_hash_and_ranks_deterministically() {
        let dir = TempDir::new("rank");
        fs::write(dir.0.join("Cargo.toml"), "[package]\nname = \"demo\"\nedition = \"2024\"\n").unwrap();
        let jail = WorkspaceJail::new(&dir.0).unwrap();
        let storage = Storage::in_memory().unwrap();
        let folder = normalize_folder_id(jail.root());

        let scanned = scan_safe_project_facts(&storage, &jail, 1_000).unwrap();
        assert!(!scanned.is_empty());

        add_memory_entry(
            &storage,
            &folder,
            MemoryKind::Convention,
            "Используй cargo test для проверки модуля оплаты",
            MemoryOrigin::Manual,
            None,
            None,
            true,
            1_000,
        )
        .unwrap();

        let selected = select_relevant_memories(&storage, &jail, "проверка cargo test", 1_000);
        assert_eq!(selected.len(), 2);
        assert!(selected[0].entry.body.contains("cargo test"));
        assert_eq!(selected[1].entry.source_path.as_deref(), Some("Cargo.toml"));
        assert!(format_memory_tail(&selected).contains("Заметки о проекте"));

        // Modifying Cargo.toml marks the scanned entry stale and excludes it.
        fs::write(dir.0.join("Cargo.toml"), "[package]\nname = \"changed\"\n").unwrap();
        let list = list_memory_entries(&storage, &folder, Some(&jail)).unwrap();
        let cargo_entry = list
            .iter()
            .find(|e| e.source_path.as_deref() == Some("Cargo.toml"))
            .unwrap();
        assert!(cargo_entry.stale);
        let after = select_relevant_memories(&storage, &jail, "demo edition", 1_000);
        assert!(
            !after
                .iter()
                .any(|s| s.entry.source_path.as_deref() == Some("Cargo.toml"))
        );
        assert!(
            after
                .iter()
                .any(|s| s.entry.pinned && s.entry.kind == MemoryKind::Convention)
        );
    }
}
