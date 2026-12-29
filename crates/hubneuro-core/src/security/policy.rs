use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::diagnostics::DiagTrustLevel;

#[derive(Debug, Default)]
struct LiveGrantsInner {
    epoch: AtomicU64,
    commit_gate: Mutex<()>,
}

/// Short-lived exclusive guard held across the final authorization re-check and atomic
/// rename of a workspace write so revocations/downgrades cannot race past the commit point.
pub struct LiveGrantsCommitGuard<'a> {
    _lock: MutexGuard<'a, ()>,
}

/// Shared synchronization controller owned by the UI/session coordinator.
///
/// Advancing or bumping the epoch acquires the same short commit mutex held during final
/// file renames: either an in-flight rename completed BEFORE revocation returned, or the
/// worker sees the bumped epoch inside the lock and aborts with 0 modified bytes.
#[derive(Debug, Clone, Default)]
pub struct LiveGrantsController {
    inner: Arc<LiveGrantsInner>,
}

impl LiveGrantsController {
    pub fn new(initial_epoch: u64) -> Self {
        Self {
            inner: Arc::new(LiveGrantsInner {
                epoch: AtomicU64::new(initial_epoch),
                commit_gate: Mutex::new(()),
            }),
        }
    }

    pub fn current_epoch(&self) -> u64 {
        self.inner.epoch.load(Ordering::SeqCst)
    }

    /// Synchronously advances the shared epoch to `next_epoch` under the commit lock.
    pub fn advance_to(&self, next_epoch: u64) {
        let _gate = self.lock_gate();
        self.inner.epoch.store(next_epoch, Ordering::SeqCst);
    }

    /// Synchronously increments the shared epoch under the commit lock and returns the new value.
    pub fn bump(&self) -> u64 {
        let _gate = self.lock_gate();
        self.inner.epoch.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
    }

    /// Creates a worker-bound [`LiveGrantsGuard`] pinned to the current epoch.
    pub fn guard(&self) -> LiveGrantsGuard {
        let expected_epoch = self.current_epoch();
        LiveGrantsGuard {
            inner: Arc::clone(&self.inner),
            expected_epoch,
        }
    }

    fn lock_gate(&self) -> MutexGuard<'_, ()> {
        match self.inner.commit_gate.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// Shared epoch guard that allows in-flight background turns and write tools to detect
/// live permission revocations, trust-level downgrades, or session/workspace resets
/// and synchronize with the final atomic rename on disk.
#[derive(Debug, Clone)]
pub struct LiveGrantsGuard {
    inner: Arc<LiveGrantsInner>,
    expected_epoch: u64,
}

impl LiveGrantsGuard {
    pub fn expected_epoch(&self) -> u64 {
        self.expected_epoch
    }

    pub fn current_epoch(&self) -> u64 {
        self.inner.epoch.load(Ordering::SeqCst)
    }

    pub fn is_valid(&self) -> bool {
        self.current_epoch() == self.expected_epoch
    }

    /// Acquires the short-lived commit gate shared with [`LiveGrantsController::bump`] /
    /// [`LiveGrantsController::advance_to`]. Callers MUST re-check authorization/cancel/TTL
    /// while holding the returned guard and only perform the fast final rename inside it.
    pub fn lock_for_commit(&self) -> LiveGrantsCommitGuard<'_> {
        let lock = match self.inner.commit_gate.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        LiveGrantsCommitGuard { _lock: lock }
    }
}

/// Inactivity timeout after which `ExtendedPc` automatically reverts to `Standard` (30 minutes).
pub const EXTENDED_PC_IDLE_SECS: u64 = 30 * 60;
/// Hard absolute session lifetime for `ExtendedPc` (2 hours).
pub const EXTENDED_PC_MAX_SECS: u64 = 2 * 60 * 60;

/// Default per-turn limits for automatic reversible workspace edits in `WorkspaceAuto`.
pub const WORKSPACE_AUTO_MAX_FILES: usize = 20;
pub const WORKSPACE_AUTO_MAX_WRITTEN_BYTES: usize = 2 * 1024 * 1024;
pub const WORKSPACE_AUTO_MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;

/// Explicit user-selected trust level for the current in-memory session (never persisted as elevated).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    #[default]
    Standard,
    WorkspaceAuto,
    ExtendedPc,
}

impl TrustLevel {
    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Standard => "Стандартный",
            Self::WorkspaceAuto => "Авто в папке",
            Self::ExtendedPc => "Расширенный доступ",
        }
    }

    pub const fn description_ru(self) -> &'static str {
        match self {
            Self::Standard => "Читаю выбранную папку. Перед изменениями спрошу.",
            Self::WorkspaceAuto => {
                "Могу самостоятельно править файлы в папке (до 20 файлов и 2 МиБ за ход). Изменения хода можно посмотреть и отменить."
            }
            Self::ExtendedPc => {
                "Могу проверять состояние ПК и выбранные источники (до 30 мин бездействия / 2 ч). Системные изменения, секреты и необратимое удаление заблокированы."
            }
        }
    }

    pub const fn to_diag(self) -> DiagTrustLevel {
        match self {
            Self::Standard => DiagTrustLevel::Standard,
            Self::WorkspaceAuto => DiagTrustLevel::WorkspaceAuto,
            Self::ExtendedPc => DiagTrustLevel::ExtendedPc,
        }
    }

    pub const fn allows_automatic_workspace_writes(self) -> bool {
        matches!(self, Self::WorkspaceAuto | Self::ExtendedPc)
    }

    pub const fn is_automatic(self) -> bool {
        !matches!(self, Self::Standard)
    }
}

/// Per-turn budget limiting automatic reversible writes under `WorkspaceAuto` / `ExtendedPc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceAutoBudget {
    pub max_files: usize,
    pub max_written_bytes: usize,
    pub max_snapshot_bytes: usize,
    used_files: HashSet<String>,
    used_written_bytes: usize,
    used_snapshot_bytes: usize,
}

impl Default for WorkspaceAutoBudget {
    fn default() -> Self {
        Self {
            max_files: WORKSPACE_AUTO_MAX_FILES,
            max_written_bytes: WORKSPACE_AUTO_MAX_WRITTEN_BYTES,
            max_snapshot_bytes: WORKSPACE_AUTO_MAX_SNAPSHOT_BYTES,
            used_files: HashSet::new(),
            used_written_bytes: 0,
            used_snapshot_bytes: 0,
        }
    }
}

impl WorkspaceAutoBudget {
    pub fn new(max_files: usize, max_written_bytes: usize, max_snapshot_bytes: usize) -> Self {
        Self {
            max_files,
            max_written_bytes,
            max_snapshot_bytes,
            used_files: HashSet::new(),
            used_written_bytes: 0,
            used_snapshot_bytes: 0,
        }
    }

    /// Checks whether editing `rel_path` with `written_bytes` and pre-write `snapshot_bytes`
    /// fits within the remaining per-turn automatic edit budget.
    pub fn can_admit(&self, rel_path: &str, written_bytes: usize, snapshot_bytes: usize) -> bool {
        let next_files = if self.used_files.contains(rel_path) {
            self.used_files.len()
        } else {
            self.used_files.len().saturating_add(1)
        };
        let next_written = self.used_written_bytes.saturating_add(written_bytes);
        let next_snapshot = self.used_snapshot_bytes.saturating_add(snapshot_bytes);
        next_files <= self.max_files
            && next_written <= self.max_written_bytes
            && next_snapshot <= self.max_snapshot_bytes
    }

    /// Atomically reserves budget for an automatic edit, returning `false` without mutating
    /// counters when any cap would be exceeded.
    pub fn try_consume(&mut self, rel_path: &str, written_bytes: usize, snapshot_bytes: usize) -> bool {
        if !self.can_admit(rel_path, written_bytes, snapshot_bytes) {
            return false;
        }
        self.used_files.insert(rel_path.to_owned());
        self.used_written_bytes = self.used_written_bytes.saturating_add(written_bytes);
        self.used_snapshot_bytes = self.used_snapshot_bytes.saturating_add(snapshot_bytes);
        true
    }

    pub fn files_used(&self) -> usize {
        self.used_files.len()
    }

    pub fn written_bytes_used(&self) -> usize {
        self.used_written_bytes
    }

    pub fn snapshot_bytes_used(&self) -> usize {
        self.used_snapshot_bytes
    }
}

/// Local tool categories covered by the approval policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolKind {
    Read,
    Search,
    Write,
    Delete,
    Shell,
}

/// Result of the policy gate for a proposed tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    Allow,
    Ask,
    Deny(String),
}

/// Per-session approvals granted by the user ("Для этой сессии").
#[derive(Debug, Clone, Default)]
pub struct SessionGrants {
    allowed: HashSet<(ToolKind, String)>,
    allow_system_snapshot: bool,
    trust_level: TrustLevel,
    grants_epoch: u64,
    elevated_started_at: Option<Instant>,
    elevated_last_activity: Option<Instant>,
    live_guard: Option<LiveGrantsGuard>,
}

impl PartialEq for SessionGrants {
    fn eq(&self, other: &Self) -> bool {
        self.allowed == other.allowed
            && self.allow_system_snapshot == other.allow_system_snapshot
            && self.trust_level == other.trust_level
            && self.grants_epoch == other.grants_epoch
    }
}

impl Eq for SessionGrants {}

impl SessionGrants {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches a shared epoch guard so background workers immediately observe live
    /// revocations, downgrades, or session resets on the UI thread.
    pub fn attach_live_guard(&mut self, guard: LiveGrantsGuard) {
        self.live_guard = Some(guard);
    }

    /// Detaches any live worker guard before merging grants back into UI-owned state.
    pub fn detach_live_guard(&mut self) {
        self.live_guard = None;
    }

    /// Acquires the live commit gate if a [`LiveGrantsGuard`] is attached.
    pub fn lock_live_commit(&self) -> Option<LiveGrantsCommitGuard<'_>> {
        self.live_guard.as_ref().map(LiveGrantsGuard::lock_for_commit)
    }

    /// Returns `true` when no live guard is attached or the shared epoch still matches.
    pub fn live_guard_is_valid(&self) -> bool {
        self.live_guard
            .as_ref()
            .is_none_or(LiveGrantsGuard::is_valid)
    }

    /// Returns `true` when permissions were revoked/changed via the shared live guard
    /// OR `ExtendedPc` TTL has elapsed at `now`.
    pub fn is_revoked_or_expired_at(&self, now: Instant) -> bool {
        !self.live_guard_is_valid() || self.is_elevated_expired_at(now)
    }

    /// Returns `true` when permissions were revoked/changed via the shared live guard
    /// OR `ExtendedPc` TTL has elapsed as of `Instant::now()`.
    pub fn is_revoked_or_expired(&self) -> bool {
        self.is_revoked_or_expired_at(Instant::now())
    }

    pub fn trust_level(&self) -> TrustLevel {
        self.effective_trust_level_at(Instant::now())
    }

    /// Returns the effective trust level at `now`, automatically reverting revoked or
    /// expired `ExtendedPc` back to `Standard`.
    pub fn effective_trust_level_at(&self, now: Instant) -> TrustLevel {
        if !self.live_guard_is_valid() {
            return TrustLevel::Standard;
        }
        if self.trust_level != TrustLevel::ExtendedPc {
            return self.trust_level;
        }
        let Some(started) = self.elevated_started_at else {
            return TrustLevel::Standard;
        };
        let last = self.elevated_last_activity.unwrap_or(started);
        let total_elapsed = now.saturating_duration_since(started);
        let idle_elapsed = now.saturating_duration_since(last);
        if total_elapsed >= Duration::from_secs(EXTENDED_PC_MAX_SECS)
            || idle_elapsed >= Duration::from_secs(EXTENDED_PC_IDLE_SECS)
        {
            TrustLevel::Standard
        } else {
            TrustLevel::ExtendedPc
        }
    }

    /// Returns `true` when `ExtendedPc` was previously active and its idle or absolute TTL
    /// has now elapsed at `now`.
    pub fn is_elevated_expired_at(&self, now: Instant) -> bool {
        self.trust_level == TrustLevel::ExtendedPc
            && self.effective_trust_level_at(now) != TrustLevel::ExtendedPc
    }

    /// Returns `true` when `ExtendedPc` has expired as of `Instant::now()`.
    pub fn is_expired(&self) -> bool {
        self.is_elevated_expired_at(Instant::now())
    }

    /// Sets the session trust level explicitly (never callable by model output).
    /// Lowering the level clears session grants and snapshot consent, and increments `grants_epoch`.
    pub fn set_trust_level(&mut self, level: TrustLevel) {
        self.set_trust_level_at(level, Instant::now());
    }

    pub fn set_trust_level_at(&mut self, level: TrustLevel, now: Instant) {
        let prev = self.effective_trust_level_at(now);
        let was_expired = self.is_elevated_expired_at(now);
        self.trust_level = level;
        self.grants_epoch = self.grants_epoch.saturating_add(1);
        match level {
            TrustLevel::ExtendedPc => {
                if was_expired {
                    self.allowed.clear();
                    self.allow_system_snapshot = false;
                }
                self.elevated_started_at = Some(now);
                self.elevated_last_activity = Some(now);
            }
            TrustLevel::WorkspaceAuto => {
                self.elevated_started_at = None;
                self.elevated_last_activity = None;
                if prev == TrustLevel::ExtendedPc || was_expired {
                    self.allowed.clear();
                    self.allow_system_snapshot = false;
                }
            }
            TrustLevel::Standard => {
                self.elevated_started_at = None;
                self.elevated_last_activity = None;
                self.allowed.clear();
                self.allow_system_snapshot = false;
            }
        }
    }

    /// Checks whether `ExtendedPc` has expired at `now`; if so, reverts to `Standard`, clears
    /// all session grants and snapshot consent, increments `grants_epoch`, and returns `true`.
    pub fn enforce_ttl_at(&mut self, now: Instant) -> bool {
        if self.is_elevated_expired_at(now) {
            self.trust_level = TrustLevel::Standard;
            self.elevated_started_at = None;
            self.elevated_last_activity = None;
            self.allowed.clear();
            self.allow_system_snapshot = false;
            self.grants_epoch = self.grants_epoch.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn record_activity_at(&mut self, now: Instant) {
        if !self.enforce_ttl_at(now) && self.trust_level == TrustLevel::ExtendedPc {
            self.elevated_last_activity = Some(now);
        }
    }

    /// Remaining seconds before `ExtendedPc` auto-expires (minimum of idle and absolute cap).
    pub fn remaining_extended_secs_at(&self, now: Instant) -> Option<u64> {
        if self.effective_trust_level_at(now) != TrustLevel::ExtendedPc {
            return None;
        }
        let started = self.elevated_started_at?;
        let last = self.elevated_last_activity.unwrap_or(started);
        let rem_max = Duration::from_secs(EXTENDED_PC_MAX_SECS)
            .saturating_sub(now.saturating_duration_since(started));
        let rem_idle = Duration::from_secs(EXTENDED_PC_IDLE_SECS)
            .saturating_sub(now.saturating_duration_since(last));
        Some(rem_max.min(rem_idle).as_secs())
    }

    pub fn grants_epoch(&self) -> u64 {
        self.grants_epoch
    }

    /// Grants session-scoped access to the read-only PC snapshot, isolated from
    /// file-read grants and `(ToolKind::Read, "*")` wildcards.
    pub fn grant_system_snapshot(&mut self) {
        self.allow_system_snapshot = true;
    }

    /// Returns true only when the user explicitly approved `system_snapshot`
    /// for this session (never satisfied by `(ToolKind::Read, "*")`) and elevated
    /// trust has not expired.
    pub fn allow_system_snapshot(&self) -> bool {
        self.allow_system_snapshot_at(Instant::now())
    }

    pub fn allow_system_snapshot_at(&self, now: Instant) -> bool {
        if self.is_revoked_or_expired_at(now) {
            return false;
        }
        self.allow_system_snapshot
    }

    /// Records a session grant for an exact target. `"*"` grants every target
    /// for that tool kind (still subject to the hard denylist).
    pub fn set(&mut self, tool: ToolKind, target: impl AsRef<str>) {
        self.allowed
            .insert((tool, normalize_grant_target(tool, target.as_ref())));
    }

    /// Returns true when the exact tool/target pair (or a wildcard for the
    /// tool) was approved for this session and permissions are neither revoked nor expired.
    pub fn allow_for_session(&self, tool: ToolKind, target: &str) -> bool {
        self.allow_for_session_at(tool, target, Instant::now())
    }

    pub fn allow_for_session_at(&self, tool: ToolKind, target: &str, now: Instant) -> bool {
        if self.is_revoked_or_expired_at(now) {
            return false;
        }
        self.allowed.contains(&(tool, "*".to_owned()))
            || self
                .allowed
                .contains(&(tool, normalize_grant_target(tool, target)))
    }

    /// Revokes all active grants and resets trust level to `Standard`.
    pub fn revoke_all(&mut self) {
        self.allowed.clear();
        self.allow_system_snapshot = false;
        self.trust_level = TrustLevel::Standard;
        self.elevated_started_at = None;
        self.elevated_last_activity = None;
        self.grants_epoch = self.grants_epoch.saturating_add(1);
    }

    pub fn clear(&mut self) {
        self.revoke_all();
    }

    pub fn is_empty(&self) -> bool {
        let now = Instant::now();
        if self.is_revoked_or_expired_at(now) {
            return true;
        }
        self.allowed.is_empty()
            && !self.allow_system_snapshot
            && self.effective_trust_level_at(now) == TrustLevel::Standard
    }

    /// Human-readable Russian summary of active session permissions for the "Права доступа" view.
    pub fn describe_active_grants_ru(&self) -> Vec<String> {
        let now = Instant::now();
        if self.is_revoked_or_expired_at(now) {
            return Vec::new();
        }
        let level = self.effective_trust_level_at(now);
        let mut items = Vec::new();
        match level {
            TrustLevel::Standard => {}
            TrustLevel::WorkspaceAuto => {
                items.push("Уровень «Авто в папке»: обратимые правки до 20 файлов / 2 МиБ за ход".to_owned());
            }
            TrustLevel::ExtendedPc => {
                let mins = self
                    .remaining_extended_secs_at(now)
                    .map(|s| s.div_ceil(60))
                    .unwrap_or(0);
                items.push(format!(
                    "Уровень «Расширенный доступ»: осталось ~{mins} мин (секреты и системные изменения заблокированы)"
                ));
            }
        }
        if self.allow_system_snapshot {
            items.push("Снимок состояния ПК (system_snapshot) — на текущую сессию".to_owned());
        }
        let mut sorted: Vec<String> = self
            .allowed
            .iter()
            .map(|(kind, target)| {
                let label = match kind {
                    ToolKind::Read => "Чтение",
                    ToolKind::Search => "Поиск",
                    ToolKind::Write => "Запись",
                    ToolKind::Delete => "Удаление",
                    ToolKind::Shell => "Команда",
                };
                format!("{label}: {target}")
            })
            .collect();
        sorted.sort();
        items.extend(sorted);
        items
    }
}

/// Evaluates the approval matrix for a tool call.
///
/// Reads and searches inside the workspace are allowed automatically. Writes
/// are allowed automatically under `TrustLevel::WorkspaceAuto`/`ExtendedPc`
/// (still subject to per-turn `WorkspaceAutoBudget` enforcement in `tools.rs`
/// and unconditional denylist blocks, including ALL `.env.*` under automatic levels).
/// Deletes and shell commands always require approval unless covered by a matching
/// session grant. Sensitive paths and destructive shell commands are denied
/// unconditionally, even when a session grant or elevated trust level exists.
pub fn evaluate_tool_policy(
    tool: ToolKind,
    target: &str,
    grants: &SessionGrants,
) -> ApprovalDecision {
    evaluate_tool_policy_at(tool, target, grants, Instant::now())
}

/// Evaluates the approval matrix for a tool call at an explicit monotonic timestamp `now`.
pub fn evaluate_tool_policy_at(
    tool: ToolKind,
    target: &str,
    grants: &SessionGrants,
    now: Instant,
) -> ApprovalDecision {
    let effective_level = grants.effective_trust_level_at(now);
    let automatic = effective_level.is_automatic();
    if matches!(tool, ToolKind::Shell) {
        if is_destructive_command(target) {
            return ApprovalDecision::Deny("destructive shell command is blocked".to_owned());
        }
        if command_references_sensitive_path(target, automatic) {
            return ApprovalDecision::Deny(
                "shell command references a sensitive path".to_owned(),
            );
        }
        if is_pure_read_or_list_command(target) {
            return ApprovalDecision::Deny(
                "pure file listing/reading shell command is blocked; use built-in tools (list_dir, project_map, read_file) instead".to_owned(),
            );
        }
    } else if is_sensitive_path_with_mode(target, automatic) {
        return ApprovalDecision::Deny(format!(
            "access to sensitive path is blocked: {}",
            target.trim()
        ));
    }

    match tool {
        ToolKind::Read | ToolKind::Search => ApprovalDecision::Allow,
        ToolKind::Write => {
            if effective_level.allows_automatic_workspace_writes()
                || grants.allow_for_session_at(tool, target, now)
            {
                ApprovalDecision::Allow
            } else {
                ApprovalDecision::Ask
            }
        }
        ToolKind::Delete | ToolKind::Shell => {
            if grants.allow_for_session_at(tool, target, now) {
                ApprovalDecision::Allow
            } else {
                ApprovalDecision::Ask
            }
        }
    }
}

fn normalize_grant_target(tool: ToolKind, target: &str) -> String {
    let trimmed = target.trim();
    if trimmed == "*" {
        return "*".to_owned();
    }
    match tool {
        ToolKind::Shell => normalize_shell_grant_target(trimmed),
        _ => normalize_path(trimmed),
    }
}

fn parse_shell_grant_words(command: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut saw_token = false;
    for ch in command.chars() {
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                saw_token = true;
            }
            c if c.is_whitespace() => {
                if saw_token {
                    tokens.push(std::mem::take(&mut current));
                    saw_token = false;
                }
            }
            other => {
                current.push(other);
                saw_token = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if saw_token {
        tokens.push(current);
    }
    Some(tokens)
}

fn normalize_shell_grant_target(target: &str) -> String {
    let Some(tokens) = parse_shell_grant_words(target) else {
        return format!("invalid:{}", target.trim());
    };
    let Some((exe, args)) = tokens.split_first() else {
        return String::new();
    };
    let mut canonical = format!("exe:{}", normalize_path(exe));
    for arg in args {
        canonical.push('\u{1f}');
        canonical.push_str(arg);
    }
    canonical
}

/// Lexically normalizes a path for policy checks: lowercase, forward slashes,
/// collapsed `.`/`..` segments, and an optional Windows drive prefix.
fn normalize_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let lower = replaced.to_ascii_lowercase();

    let mut prefix = String::new();
    let mut rest = lower.as_str();
    let bytes = rest.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        prefix.push_str(&rest[..2]);
        rest = &rest[2..];
    }

    let absolute = rest.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => match parts.last() {
                Some(last) if *last != ".." => {
                    parts.pop();
                }
                _ => parts.push(".."),
            },
            other => parts.push(other),
        }
    }

    let mut normalized = prefix;
    if absolute {
        normalized.push('/');
    }
    normalized.push_str(&parts.join("/"));
    normalized
}

#[cfg(test)]
fn is_sensitive_path(target: &str) -> bool {
    is_sensitive_path_with_mode(target, false)
}

fn is_sensitive_path_with_mode(target: &str, strict_env_templates: bool) -> bool {
    let normalized = normalize_path(target);
    if normalized.is_empty() {
        return false;
    }
    let components: Vec<&str> = normalized
        .split('/')
        .filter(|component| !component.is_empty())
        .collect();

    if components
        .iter()
        .any(|component| is_sensitive_filename(component, strict_env_templates))
    {
        return true;
    }

    if components.iter().any(|component| {
        matches!(
            *component,
            ".git"
                | ".ssh"
                | ".aws"
                | ".gnupg"
                | ".mozilla"
                | "google-chrome"
                | "chromium"
                | "microsoft-edge"
                | "firefox"
        ) || component.ends_with(".kdbx")
    }) {
        return true;
    }

    if components.windows(2).any(|pair| {
        matches!(
            (pair[0], pair[1]),
            ("google", "chrome")
                | ("microsoft", "edge")
                | ("mozilla", "firefox")
                | ("windows", "system32")
                | ("windows", "syswow64")
        )
    }) {
        return true;
    }

    if matches!(
        normalized.as_str(),
        "/etc/shadow" | "/etc/gshadow" | "/etc/sudoers" | "/etc/ssh"
    ) || normalized.starts_with("/etc/ssh/")
    {
        return true;
    }

    if normalized.starts_with('/')
        && matches!(components.first().copied(), Some("proc" | "sys" | "dev"))
    {
        return true;
    }

    false
}

fn command_references_sensitive_path(command: &str, strict_env_templates: bool) -> bool {
    let normalized = command.to_ascii_lowercase().replace('\\', "/");
    const NEEDLES: &[&str] = &[
        ".ssh",
        ".aws",
        ".gnupg",
        ".kdbx",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        "secrets.json",
        "credentials.json",
        ".mozilla",
        "google-chrome",
        "chromium",
        "microsoft-edge",
        "mozilla/firefox",
        "google/chrome",
        "microsoft/edge",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/ssh",
        "windows/system32",
        "windows/syswow64",
    ];
    if NEEDLES.iter().any(|needle| normalized.contains(*needle)) {
        return true;
    }
    tokenize_command(command).iter().any(|token| {
        for piece in token.split(['=', '>', '<']) {
            let trimmed = piece.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized_piece = normalize_path(trimmed);
            if normalized_piece.split('/').any(|component| component == ".git") {
                return true;
            }
            let base = trimmed
                .replace('\\', "/")
                .rsplit('/')
                .next()
                .unwrap_or(trimmed)
                .to_owned();
            if is_sensitive_filename(&base, strict_env_templates) {
                return true;
            }
        }
        false
    })
}

fn is_sensitive_filename(name: &str, strict_env_templates: bool) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == ".env" {
        return true;
    }
    if lower.starts_with(".env.") {
        if strict_env_templates {
            return true;
        }
        return !matches!(
            lower.as_str(),
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
        );
    }
    if matches!(
        lower.as_str(),
        "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "credentials.json"
            | "secrets.json"
            | ".netrc"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
    ) {
        return true;
    }
    lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".pfx")
        || lower.ends_with(".p12")
}

fn is_destructive_command(command: &str) -> bool {
    let tokens = tokenize_command(command);
    if tokens.is_empty() {
        return false;
    }

    let has_command = |names: &[&str]| {
        tokens.iter().any(|token| {
            let base = token.rsplit('/').next().unwrap_or(token);
            names.contains(&base)
        })
    };

    if has_command(&["rm"]) {
        let recursive = tokens.iter().any(|token| {
            matches!(
                token.as_str(),
                "-r" | "-rf" | "-fr" | "--recursive" | "-recurse"
            )
        });
        if recursive && tokens.iter().any(|token| is_root_or_home_target(token)) {
            return true;
        }
    }

    if has_command(&["del", "erase", "rd", "rmdir"]) {
        let recursive = tokens.iter().any(|token| token == "/s");
        if recursive && tokens.iter().any(|token| is_drive_root(token)) {
            return true;
        }
    }

    if has_command(&["format"]) {
        let has_drive = tokens.iter().any(|token| is_drive_spec(token));
        if has_drive || tokens.len() == 1 {
            return true;
        }
    }

    if tokens
        .iter()
        .any(|token| token.starts_with("mkfs") || token == "mkfs")
    {
        return true;
    }

    if has_command(&["dd"]) && tokens.iter().any(|token| token.starts_with("if=")) {
        return true;
    }

    if tokens.iter().any(|token| {
        matches!(
            token.rsplit('/').next().unwrap_or(token),
            "shutdown" | "shutdown.exe" | "reboot" | "reboot.exe"
        )
    }) {
        return true;
    }

    if has_command(&["remove-item"]) {
        let recursive = tokens
            .iter()
            .any(|token| matches!(token.as_str(), "-recurse" | "-r"));
        let force = tokens
            .iter()
            .any(|token| matches!(token.as_str(), "-force" | "-fo"));
        if recursive && force && tokens.iter().any(|token| is_drive_root(token)) {
            return true;
        }
    }

    false
}

fn is_pure_read_or_list_command(command: &str) -> bool {
    const READ_LIST_CMDS: &[&str] = &[
        "ls",
        "dir",
        "tree",
        "cat",
        "head",
        "tail",
        "type",
        "get-childitem",
        "get-content",
        "gci",
        "gc",
    ];
    let mut saw_read_list = false;
    for raw_segment in command.split([';', '|', '&']) {
        let seg = raw_segment.trim();
        if seg.is_empty() {
            continue;
        }
        let Some(first) = seg.split_whitespace().next() else {
            continue;
        };
        let lowered = first
            .trim_matches(|c| c == '"' || c == '\'')
            .to_ascii_lowercase()
            .replace('\\', "/");
        let base = lowered.rsplit('/').next().unwrap_or(&lowered);
        if READ_LIST_CMDS.contains(&base) {
            saw_read_list = true;
        } else if matches!(base, "cd" | "pwd" | "pushd" | "set-location" | "sl") {
            continue;
        } else {
            return false;
        }
    }
    saw_read_list
}

fn tokenize_command(command: &str) -> Vec<String> {
    let lowered = command.to_ascii_lowercase().replace('\\', "/");
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in lowered.chars() {
        if ch.is_whitespace()
            || matches!(ch, ';' | '|' | '&' | '(' | ')' | '`' | '"' | '\'')
        {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn is_root_or_home_target(token: &str) -> bool {
    matches!(
        token,
        "/" | "/*"
            | "~"
            | "~/"
            | "~/*"
            | "$home"
            | "${home}"
            | "$home/"
            | "${home}/"
            | "/home"
            | "/home/"
            | "/users"
            | "/users/"
    ) || is_drive_root(token)
}

fn is_drive_spec(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_drive_root(token: &str) -> bool {
    if !is_drive_spec(token) {
        return false;
    }
    matches!(&token[2..], "" | "/" | "/*")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_searches_are_allowed_without_grants() {
        let grants = SessionGrants::new();
        assert_eq!(
            evaluate_tool_policy(ToolKind::Read, "src/main.rs", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Search, "notes.txt", &grants),
            ApprovalDecision::Allow
        );
    }

    #[test]
    fn writes_deletes_and_shell_require_approval_without_grants() {
        let grants = SessionGrants::new();
        assert_eq!(
            evaluate_tool_policy(ToolKind::Write, "notes.txt", &grants),
            ApprovalDecision::Ask
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Delete, "old.txt", &grants),
            ApprovalDecision::Ask
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "cargo test", &grants),
            ApprovalDecision::Ask
        );
    }

    #[test]
    fn shell_grant_quotes_and_executable_paths_do_not_collide() {
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Shell, "tool \"a b\"");
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "tool \"a b\"", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "tool a b", &grants),
            ApprovalDecision::Ask
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "other \"a b\"", &grants),
            ApprovalDecision::Ask
        );

        let mut exe_grants = SessionGrants::new();
        exe_grants.set(ToolKind::Shell, "\"/opt/tools/run\" --safe");
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "/opt/tools/run --safe", &exe_grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "run --safe", &exe_grants),
            ApprovalDecision::Ask
        );
    }

    #[test]
    fn session_grants_allow_matching_write_delete_and_shell() {
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Write, "notes.txt");
        grants.set(ToolKind::Delete, "old.txt");
        grants.set(ToolKind::Shell, "cargo test --workspace");

        assert_eq!(
            evaluate_tool_policy(ToolKind::Write, "notes.txt", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Delete, "old.txt", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "cargo test  --workspace", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Write, "other.txt", &grants),
            ApprovalDecision::Ask
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "cargo build", &grants),
            ApprovalDecision::Ask
        );
    }

    #[test]
    fn wildcard_grant_applies_to_tool_but_not_denylist() {
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Write, "*");
        assert_eq!(
            evaluate_tool_policy(ToolKind::Write, "anything.txt", &grants),
            ApprovalDecision::Allow
        );
        assert!(matches!(
            evaluate_tool_policy(ToolKind::Write, ".ssh/config", &grants),
            ApprovalDecision::Deny(_)
        ));
    }

    #[test]
    fn sensitive_paths_are_denied_even_with_session_grants() {
        let sensitive = [
            ".ssh/id_rsa",
            "C:\\Users\\user\\.aws\\credentials",
            ".gnupg/private-keys-v1.d/key",
            "secrets/vault.kdbx",
            "/home/user/.config/google-chrome/Default/Login Data",
            "C:\\Users\\user\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Login Data",
            "/home/user/.mozilla/firefox/abc.default/prefs.js",
            "/etc/shadow",
            "C:\\Windows\\System32\\drivers\\etc\\hosts",
        ];

        for path in sensitive {
            let mut grants = SessionGrants::new();
            grants.set(ToolKind::Write, path);
            grants.set(ToolKind::Delete, path);
            grants.set(ToolKind::Read, path);

            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Read, path, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "read must deny sensitive path {path}"
            );
            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Search, path, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "search must deny sensitive path {path}"
            );
            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Write, path, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "write must deny sensitive path {path}"
            );
            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Delete, path, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "delete must deny sensitive path {path}"
            );
        }
    }

    #[test]
    fn destructive_commands_are_denied_even_with_session_grants() {
        let commands = [
            "rm -rf /",
            "rm -rf ~",
            "rm -fr /*",
            "sudo rm -rf /",
            "del /s /q C:\\",
            "del /s /q c:\\*",
            "format C:",
            "mkfs.ext4 /dev/sda1",
            "dd if=/dev/zero of=/dev/sda",
            "shutdown -h now",
            "reboot",
            "Remove-Item -Recurse -Force C:\\",
        ];

        for command in commands {
            let mut grants = SessionGrants::new();
            grants.set(ToolKind::Shell, command);
            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Shell, command, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "shell must deny destructive command `{command}`"
            );
        }
    }

    #[test]
    fn shell_commands_touching_sensitive_paths_are_denied_with_grants() {
        let commands = [
            "cat ~/.ssh/id_rsa",
            "cat /home/user/.aws/credentials",
            "type C:\\Users\\user\\.aws\\credentials",
            "echo secret > vault.kdbx",
            "cat /etc/shadow",
            "dir C:\\Windows\\System32",
        ];
        for command in commands {
            let mut grants = SessionGrants::new();
            grants.set(ToolKind::Shell, command);
            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Shell, command, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "shell must deny sensitive path access in `{command}`"
            );
        }
    }

    #[test]
    fn benign_shell_commands_respect_grants() {
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Shell, "cargo test --workspace");
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "cargo test --workspace", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "echo hello", &grants),
            ApprovalDecision::Ask
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "cargo test 2>&1 | tail -n 20", &grants),
            ApprovalDecision::Ask
        );
    }

    #[test]
    fn pure_listing_and_reading_shell_commands_are_denied() {
        let commands = [
            "ls",
            "ls -la",
            "dir /s",
            "tree -L 2",
            "cat Cargo.toml",
            "head -n 20 src/lib.rs",
            "tail -n 20 src/lib.rs",
            "type README.md",
            "Get-ChildItem -Recurse",
            "Get-Content Cargo.toml",
            "gci",
            "gc README.md",
            "cd src && ls -la",
        ];
        for command in commands {
            let mut grants = SessionGrants::new();
            grants.set(ToolKind::Shell, command);
            match evaluate_tool_policy(ToolKind::Shell, command, &grants) {
                ApprovalDecision::Deny(msg) => {
                    assert!(
                        msg.contains("list_dir") || msg.contains("read_file"),
                        "unexpected deny message for `{command}`: {msg}"
                    );
                }
                other => panic!("expected Deny for `{command}`, got {other:?}"),
            }
        }
    }

    #[test]
    fn path_and_command_normalization_edge_cases() {
        assert!(is_destructive_command("rm -rf ~/"));
        assert!(is_destructive_command("rm -rf $HOME"));
        assert!(is_destructive_command("rm -rf C:\\"));
        assert!(!is_destructive_command("rm -rf ./build"));
        assert!(!is_destructive_command("rm notes.txt"));
        assert!(is_destructive_command("format"));
        assert!(!is_destructive_command("echo format documentation"));
        assert!(!is_destructive_command("cargo build"));
        assert!(!is_sensitive_path("src/main.rs"));
        assert!(!is_sensitive_path("docs/.ssh-guide.md"));
    }
}
