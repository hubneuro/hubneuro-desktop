use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest as DigestTrait, Sha256};

pub mod checkpoint;
pub mod policy;
pub mod spawn;
pub mod system_impact;
pub mod write_lock;

pub use checkpoint::{
    CheckpointError, CheckpointManager, FileReceipt, FileReceiptEntry, ReplyRef, UndoGuardError,
    UndoReport, UndoTarget, list_receipts, recheck_undo, record_after_write,
    record_after_write_checked, sha256_hex, snapshot_before_write,
    snapshot_before_write_in_change_set, undo_checkpoint, undo_checkpoint_checked,
    undo_target_checked,
};
pub use policy::{
    ApprovalDecision, EXTENDED_PC_IDLE_SECS, EXTENDED_PC_MAX_SECS, LiveGrantsCommitGuard,
    LiveGrantsController, LiveGrantsGuard, SessionGrants, ToolKind, TrustLevel,
    WORKSPACE_AUTO_MAX_FILES, WORKSPACE_AUTO_MAX_SNAPSHOT_BYTES, WORKSPACE_AUTO_MAX_WRITTEN_BYTES,
    WorkspaceAutoBudget, evaluate_tool_policy, evaluate_tool_policy_at,
};
pub(crate) use spawn::{ApprovalRegistry, prepare_spawn, spawn_authorized};
pub use spawn::{
    ApprovalId, ApprovalKind, ApprovalReply, ApprovalView, PrepareRequest, PreparedSpawn,
    SPAWN_POLICY_REV, SpawnError, SpawnPermit, env_digest, minimal_safe_env,
    sanitize_approval_label, sanitize_approval_preview,
};
pub use system_impact::{
    CommandSpec, Impact, ImpactError, RunPermit, Surface, SystemPermit, WINDOWS_UTF8_PRELUDE,
    authorize_spawn, classify, command_binding,
};
pub use write_lock::{FolderId, PerFolderWriteLock, WriteLease, WriteLockError};

/// Raw binary SHA-256 digest (32 bytes).
pub type Digest = [u8; 32];

/// Exact byte revision of a workspace file target.
#[derive(Clone, Copy, Eq, PartialEq, PartialOrd, Ord, Hash, Debug)]
pub enum Rev {
    Missing,
    Present(Digest),
}

/// Computes the binary SHA-256 digest of raw bytes.
pub fn digest_bytes(bytes: &[u8]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Formats a binary SHA-256 digest as 64 lowercase hexadecimal characters.
pub fn digest_to_hex(digest: &Digest) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Strictly parses a 64-character lowercase/uppercase hexadecimal SHA-256 digest.
pub fn hex_to_digest(hex: &str) -> Option<Digest> {
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[idx * 2])?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Access-denied failure for paths escaping the workspace jail.
#[derive(Debug, thiserror::Error)]
pub enum JailError {
    #[error("workspace root does not exist: {}", .0.display())]
    RootNotFound(PathBuf),
    #[error("workspace root is not a directory: {}", .0.display())]
    RootNotDirectory(PathBuf),
    #[error("access denied for path outside workspace: {}", .0.display())]
    AccessDenied(PathBuf),
    #[error("reserved Windows device name is not allowed: {0}")]
    ReservedName(String),
    #[error("workspace jail I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Canonicalized workspace root that prevents escapes via `..`, absolute paths,
/// symlinks, and Windows reserved device names.
#[derive(Debug, Clone)]
pub struct WorkspaceJail {
    root: PathBuf,
}

impl WorkspaceJail {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, JailError> {
        let root = root.as_ref();
        let canonical = dunce::canonicalize(root).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                JailError::RootNotFound(root.to_path_buf())
            } else {
                JailError::Io(err)
            }
        })?;
        if !canonical.is_dir() {
            return Err(JailError::RootNotDirectory(canonical));
        }
        Ok(Self { root: canonical })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves `candidate` inside the workspace. The target does not have to
    /// exist yet, but its existing ancestor and any symlink target must stay
    /// inside the workspace root.
    pub fn resolve(&self, candidate: impl AsRef<Path>) -> Result<PathBuf, JailError> {
        let candidate = candidate.as_ref();
        if candidate.as_os_str().is_empty() {
            return Err(JailError::AccessDenied(candidate.to_path_buf()));
        }

        let absolute = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            self.root.join(candidate)
        };

        let lexical = lexical_normalize(&absolute, candidate)?;

        // Reserved device names are checked on every path component we were
        // asked to resolve (including subdirectories and file names).
        let mut stack_parts: Vec<OsString> = Vec::new();
        for component in lexical.components() {
            if let Component::Normal(part) = component {
                if let Some(text) = part.to_str()
                    && is_windows_reserved_name(text)
                {
                    return Err(JailError::ReservedName(text.to_owned()));
                }
                stack_parts.push(part.to_os_string());
            }
        }

        // Find the longest existing prefix (using symlink_metadata so a dangling
        // symlink is treated as an existing entry we must validate).
        let mut existing = lexical.clone();
        let mut remainder: Vec<OsString> = Vec::new();
        loop {
            match std::fs::symlink_metadata(&existing) {
                Ok(_) => break,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    let Some(file_name) = existing.file_name().map(OsString::from) else {
                        return Err(JailError::AccessDenied(candidate.to_path_buf()));
                    };
                    remainder.push(file_name);
                    if !existing.pop() {
                        return Err(JailError::AccessDenied(candidate.to_path_buf()));
                    }
                }
                Err(err) => return Err(JailError::Io(err)),
            }
        }

        let canonical_existing = dunce::canonicalize(&existing).map_err(|err| {
            // Dangling symlink or unreadable path: refuse instead of guessing.
            if err.kind() == std::io::ErrorKind::NotFound {
                JailError::AccessDenied(candidate.to_path_buf())
            } else {
                JailError::Io(err)
            }
        })?;

        if !canonical_existing.starts_with(&self.root) {
            return Err(JailError::AccessDenied(candidate.to_path_buf()));
        }

        let mut resolved = canonical_existing;
        for part in remainder.into_iter().rev() {
            resolved.push(part);
        }
        Ok(resolved)
    }
}

fn lexical_normalize(absolute: &Path, original: &Path) -> Result<PathBuf, JailError> {
    let mut prefix: Option<OsString> = None;
    let mut has_root = false;
    let mut parts: Vec<OsString> = Vec::new();

    for component in absolute.components() {
        match component {
            Component::Prefix(value) => prefix = Some(value.as_os_str().to_os_string()),
            Component::RootDir => has_root = true,
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(JailError::AccessDenied(original.to_path_buf()));
                }
            }
            Component::Normal(part) => parts.push(part.to_os_string()),
        }
    }

    let mut normalized = PathBuf::new();
    if let Some(value) = prefix {
        normalized.push(value);
    }
    if has_root {
        normalized.push(std::path::MAIN_SEPARATOR_STR);
    }
    for part in parts {
        normalized.push(part);
    }
    Ok(normalized)
}

/// Returns true for Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`,
/// `COM1..COM9`, `LPT1..LPT9`), including names with an extension, alternate
/// data stream (`CON:stream`), or trailing dots/spaces such as `CON.txt` or `NUL `.
pub fn is_windows_reserved_name(name: &str) -> bool {
    let base = name.split(['.', ':']).next().unwrap_or(name);
    let base = base.trim_end_matches([' ', '.']);
    let upper = base.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let bytes = upper.as_bytes();
    bytes.len() == 4
        && (upper.starts_with("COM") || upper.starts_with("LPT"))
        && (b'1'..=b'9').contains(&bytes[3])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEnding {
    Lf,
    Crlf,
}

/// Detects the dominant line ending style of text (CRLF if any `\r\n` exists).
pub fn detect_line_endings(text: &str) -> LineEnding {
    if text.contains("\r\n") {
        LineEnding::Crlf
    } else {
        LineEnding::Lf
    }
}

/// Normalizes CRLF and lone CR sequences to LF for internal processing.
pub fn normalize_line_endings(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Restores the requested line ending style after normalization.
pub fn restore_line_endings(text: &str, ending: LineEnding) -> String {
    let normalized = normalize_line_endings(text);
    match ending {
        LineEnding::Lf => normalized,
        LineEnding::Crlf => normalized.replace('\n', "\r\n"),
    }
}

const REDACTED: &str = "[REDACTED]";

/// Masks `hub_sk_...`, long `sk-...` / `ghp_...` / `AIza...` keys,
/// `Bearer <token>`, URL/DSN passwords, and secret `key=value` assignments.
pub fn redact_secrets(text: &str) -> String {
    let redacted = redact_prefixed_tokens(text, "hub_sk_", 1);
    let redacted = redact_prefixed_tokens(&redacted, "sk-", 20);
    let redacted = redact_prefixed_tokens(&redacted, "ghp_", 20);
    let redacted = redact_prefixed_tokens(&redacted, "AIza", 20);
    let redacted = redact_bearer_tokens(&redacted);
    let redacted = redact_url_passwords(&redacted);
    redact_secret_assignments(&redacted)
}

fn redact_url_passwords(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = &rest[scheme_pos + 3..];
        let auth_end = after_scheme
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@')
            && let Some(colon_pos) = authority[..at_pos].find(':')
        {
            out.push_str(&rest[..scheme_pos + 3]);
            out.push_str(&authority[..colon_pos + 1]);
            out.push_str(REDACTED);
            out.push_str(&authority[at_pos..]);
            rest = &after_scheme[auth_end..];
            continue;
        }
        out.push_str(&rest[..scheme_pos + 3]);
        rest = after_scheme;
    }
    out.push_str(rest);
    out
}

fn is_sensitive_env_key(ident: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "bot_token",
        "client_secret",
        "password",
        "passwd",
        "secret_key",
        "secret",
        "db_pass",
        "private_key",
    ];
    SUFFIXES
        .iter()
        .any(|s| ident == *s || ident.ends_with(&format!("_{s}")))
}

fn redact_secret_assignments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i < text.len() {
        let start_ident = bytes.get(i).is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            && (i == 0
                || !bytes
                    .get(i - 1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_'));
        if start_ident {
            let mut end_ident = i + 1;
            while bytes
                .get(end_ident)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            {
                end_ident += 1;
            }
            let ident_norm = lower[i..end_ident].replace('-', "_");
            if is_sensitive_env_key(&ident_norm) {
                let mut sep = end_ident;
                // Allow closing quote for JSON keys like `"OPENAI_API_KEY": "value"`.
                if matches!(bytes.get(sep), Some(b'"' | b'\'')) {
                    sep += 1;
                }
                while matches!(bytes.get(sep), Some(b' ' | b'\t')) {
                    sep += 1;
                }
                if matches!(bytes.get(sep), Some(b'=' | b':')) {
                    let mut val_start = sep + 1;
                    while matches!(bytes.get(val_start), Some(b' ' | b'\t')) {
                        val_start += 1;
                    }
                    let quote = match bytes.get(val_start) {
                        Some(b'"') => Some(b'"'),
                        Some(b'\'') => Some(b'\''),
                        _ => None,
                    };
                    if let Some(q) = quote {
                        let inner_start = val_start + 1;
                        let quote_char = char::from(q);
                        let mut inner_len = text.len() - inner_start;
                        let mut chars = text[inner_start..].char_indices();
                        while let Some((idx, ch)) = chars.next() {
                            if ch == '\\' {
                                let _ = chars.next();
                                continue;
                            }
                            if ch == quote_char {
                                inner_len = idx;
                                break;
                            }
                        }
                        let val = &text[inner_start..inner_start + inner_len];
                        if !val.is_empty() && val != REDACTED {
                            out.push_str(&text[i..inner_start]);
                            out.push_str(REDACTED);
                            i = inner_start + inner_len;
                            continue;
                        }
                    } else {
                        let rest = &text[val_start..];
                        let val_len = rest
                            .char_indices()
                            .take_while(|(_, ch)| {
                                !ch.is_whitespace() && !matches!(ch, ',' | ';' | ')' | ']' | '}')
                            })
                            .map(|(idx, ch)| idx + ch.len_utf8())
                            .last()
                            .unwrap_or(0);
                        let val = &rest[..val_len];
                        if !val.is_empty() && val != REDACTED && val != "null" && val != "None" {
                            out.push_str(&text[i..val_start]);
                            out.push_str(REDACTED);
                            i = val_start + val_len;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = match text[i..].chars().next() {
            Some(c) => c,
            None => break,
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_prefixed_tokens(text: &str, prefix: &str, min_len: usize) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        out.push_str(&rest[..pos]);
        let token_start = pos + prefix.len();
        let after_prefix = &rest[token_start..];
        let token_len = after_prefix
            .char_indices()
            .take_while(|(_, ch)| is_token_char(*ch))
            .map(|(idx, ch)| idx + ch.len_utf8())
            .last()
            .unwrap_or(0);
        if token_len < min_len {
            out.push_str(prefix);
            rest = after_prefix;
        } else {
            out.push_str(prefix);
            out.push_str(REDACTED);
            rest = &after_prefix[token_len..];
        }
    }
    out.push_str(rest);
    out
}

fn is_token_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.'
}

fn redact_bearer_tokens(text: &str) -> String {
    const KEYWORD: &str = "bearer";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = find_ascii_case_insensitive(rest, KEYWORD) {
        let keyword_end = pos + KEYWORD.len();
        out.push_str(&rest[..keyword_end]);
        let after = &rest[keyword_end..];
        let ws_len = after
            .char_indices()
            .take_while(|(_, ch)| *ch == ' ' || *ch == '\t')
            .map(|(idx, ch)| idx + ch.len_utf8())
            .last()
            .unwrap_or(0);
        if ws_len == 0 {
            rest = after;
            continue;
        }
        out.push_str(&after[..ws_len]);
        let token_part = &after[ws_len..];
        let token_len = token_part
            .char_indices()
            .take_while(|(_, ch)| {
                !ch.is_whitespace() && !matches!(ch, '"' | '\'' | ',' | ';' | ')' | ']')
            })
            .map(|(idx, ch)| idx + ch.len_utf8())
            .last()
            .unwrap_or(0);
        if token_len == 0 {
            rest = token_part;
        } else {
            out.push_str(REDACTED);
            rest = &token_part[token_len..];
        }
    }
    out.push_str(rest);
    out
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let needle_bytes = needle.as_bytes();
    let haystack_bytes = haystack.as_bytes();
    if needle_bytes.is_empty() || haystack_bytes.len() < needle_bytes.len() {
        return None;
    }
    for (idx, window) in haystack_bytes.windows(needle_bytes.len()).enumerate() {
        if window
            .iter()
            .zip(needle_bytes)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return Some(idx);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "hubneuro-jail-test-{}-{}",
            name,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn resolves_relative_paths_inside_root() {
        let root = temp_root("inside");
        std::fs::create_dir_all(root.join("src")).unwrap();
        let jail = WorkspaceJail::new(&root).unwrap();

        let resolved = jail.resolve("src/main.rs").unwrap();
        assert_eq!(resolved, jail.root().join("src").join("main.rs"));
        assert!(resolved.starts_with(jail.root()));

        let dotted = jail.resolve("src/./lib.rs").unwrap();
        assert_eq!(dotted, jail.root().join("src").join("lib.rs"));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_parent_traversal_relative_and_absolute() {
        let root = temp_root("traversal");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let jail = WorkspaceJail::new(&root).unwrap();

        let escaped = jail.resolve("../secrets.txt");
        assert!(matches!(escaped, Err(JailError::AccessDenied(_))));

        let nested_escape = jail.resolve("sub/../../secrets.txt");
        assert!(matches!(nested_escape, Err(JailError::AccessDenied(_))));

        let absolute_outside = jail.resolve("/etc/passwd");
        assert!(matches!(absolute_outside, Err(JailError::AccessDenied(_))));

        // `..` that stays inside the root is allowed.
        let inside = jail.resolve("sub/../file.txt").unwrap();
        assert_eq!(inside, jail.root().join("file.txt"));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_absolute_path_inside_a_sibling_dir_with_same_prefix() {
        let root = temp_root("sibling");
        let sibling = PathBuf::from(format!("{}-evil", root.display()));
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(sibling.join("x.txt"), "x").unwrap();
        let jail = WorkspaceJail::new(&root).unwrap();

        let result = jail.resolve(sibling.join("x.txt"));
        assert!(matches!(result, Err(JailError::AccessDenied(_))));

        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&sibling).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_pointing_outside_workspace() {
        use std::os::unix::fs::symlink;

        let root = temp_root("symlink");
        let outside = temp_root("symlink-outside");
        std::fs::write(outside.join("secret.txt"), "nope").unwrap();
        symlink(outside.join("secret.txt"), root.join("escape.txt")).unwrap();
        symlink(&outside, root.join("escape-dir")).unwrap();
        let jail = WorkspaceJail::new(&root).unwrap();

        assert!(matches!(
            jail.resolve("escape.txt"),
            Err(JailError::AccessDenied(_))
        ));
        assert!(matches!(
            jail.resolve("escape-dir/secret.txt"),
            Err(JailError::AccessDenied(_))
        ));
        assert!(matches!(
            jail.resolve("escape-dir/new-file.txt"),
            Err(JailError::AccessDenied(_))
        ));

        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn allows_symlink_within_workspace() {
        use std::os::unix::fs::symlink;

        let root = temp_root("symlink-inside");
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::write(root.join("real/a.txt"), "ok").unwrap();
        symlink(root.join("real"), root.join("link")).unwrap();
        let jail = WorkspaceJail::new(&root).unwrap();

        let resolved = jail.resolve("link/a.txt").unwrap();
        assert_eq!(resolved, jail.root().join("real").join("a.txt"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_windows_reserved_device_names() {
        assert!(is_windows_reserved_name("CON"));
        assert!(is_windows_reserved_name("con"));
        assert!(is_windows_reserved_name("Prn"));
        assert!(is_windows_reserved_name("AUX"));
        assert!(is_windows_reserved_name("nul"));
        assert!(is_windows_reserved_name("COM1"));
        assert!(is_windows_reserved_name("com9.txt"));
        assert!(is_windows_reserved_name("LPT1"));
        assert!(is_windows_reserved_name("lpt9.log"));
        assert!(is_windows_reserved_name("CON "));
        assert!(is_windows_reserved_name("NUL."));
        assert!(!is_windows_reserved_name("console"));
        assert!(!is_windows_reserved_name("COM0"));
        assert!(!is_windows_reserved_name("COM10"));
        assert!(!is_windows_reserved_name("LPT10"));
        assert!(!is_windows_reserved_name("notes.txt"));
    }

    #[test]
    fn jail_rejects_reserved_names_in_any_component() {
        let root = temp_root("reserved");
        let jail = WorkspaceJail::new(&root).unwrap();

        assert!(matches!(
            jail.resolve("CON"),
            Err(JailError::ReservedName(_))
        ));
        assert!(matches!(
            jail.resolve("sub/NUL.txt"),
            Err(JailError::ReservedName(_))
        ));
        assert!(matches!(
            jail.resolve("com1/data.json"),
            Err(JailError::ReservedName(_))
        ));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn line_endings_roundtrip_crlf_and_lf() {
        let crlf = "one\r\ntwo\r\nthree\r\n";
        let lf = "one\ntwo\nthree\n";

        assert_eq!(detect_line_endings(crlf), LineEnding::Crlf);
        assert_eq!(detect_line_endings(lf), LineEnding::Lf);
        assert_eq!(normalize_line_endings(crlf), lf);
        assert_eq!(normalize_line_endings("a\rb\r\nc"), "a\nb\nc");
        assert_eq!(restore_line_endings(lf, LineEnding::Crlf), crlf);
        assert_eq!(restore_line_endings(crlf, LineEnding::Lf), lf);
        assert_eq!(
            restore_line_endings(crlf, LineEnding::Crlf),
            crlf,
            "normalizing then restoring CRLF must be idempotent"
        );
    }

    #[test]
    fn redacts_hub_keys_and_bearer_tokens() {
        let key = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
        let bearer = format!("tok_{}", "9876543210fedcba".repeat(2));

        let text = format!(
            "Authorization: Bearer {bearer}\napi_key={key}\nagain {key}; Bearer {bearer}"
        );
        let redacted = redact_secrets(&text);

        assert!(!redacted.contains(&key));
        assert!(!redacted.contains(&bearer));
        assert!(redacted.contains("hub_sk_[REDACTED]"));
        assert!(redacted.contains("Bearer [REDACTED]"));
        assert!(redacted.contains("again hub_sk_[REDACTED];"));
        assert_eq!(redact_secrets("plain text"), "plain text");
        assert_eq!(redact_secrets("hub_sk_"), "hub_sk_");
    }
}
