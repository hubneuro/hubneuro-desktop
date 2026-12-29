//! Single-path command preparation, pending-approval binding, and authorized spawning.
//!
//! External callers (UI, CLI, runtime observers) only see [`ApprovalView`] and
//! send back [`ApprovalReply`]. The [`PreparedSpawn`] plan, its private
//! [`ApprovalKey`], and the single-use [`SpawnPermit`] remain owned by core.
//!
//! On platforms without atomic execute-by-fd (`fexecve`), [`spawn_authorized`]
//! narrows TOCTOU by pinning and re-verifying file metadata/script digests right
//! before calling `Command::spawn`, without claiming kernel-atomic fd execution.
//! `std::process::Command` on Unix/Windows still accepts a path/name rather than
//! an open executable descriptor, so a hostile same-user swap between the final
//! verification and the OS spawn syscall remains an OS/std boundary, not a claim
//! of atomic identity. Permits and approval entries are single-use and expired or
//! already-closed plan IDs cannot be re-registered in [`ApprovalRegistry`].

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use tokio::process::Command;

use crate::process_tree::ProcessTree;
use crate::security::policy::{ApprovalDecision, SessionGrants, ToolKind, evaluate_tool_policy};
use crate::security::redact_secrets;
use crate::security::system_impact::{
    CommandSpec, Impact, ImpactError, Surface, SystemPermit, authorize_spawn, classify,
    command_binding,
};
use crate::security::{Digest, Rev, WorkspaceJail, digest_bytes};
use crate::tools::{Cancellation, SYSTEM_IMPACT_WARNING_RU};

pub const SPAWN_POLICY_REV: u16 = 1;
const SCRIPT_REV_MAX_BYTES: u64 = 1024 * 1024;
const MAX_LABEL_CHARS: usize = 120;
const MAX_PREVIEW_CHARS: usize = 4_000;
const MINIMAL_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "TMPDIR",
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "NO_COLOR",
    "COLORTERM",
];

static NEXT_APPROVAL_ID: AtomicU64 = AtomicU64::new(1);

/// Monotonic process-local approval identifier. Never sourced from model output.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct ApprovalId(u64);

impl ApprovalId {
    pub fn raw(self) -> u64 {
        self.0
    }

    fn allocate() -> Result<Self, SpawnError> {
        NEXT_APPROVAL_ID
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(1)
            })
            .map(ApprovalId)
            .map_err(|_| SpawnError::IdOverflow)
    }
}

/// Private identity binding an approval request to one exact plan and turn.
#[derive(Clone, PartialEq, Eq)]
struct ApprovalKey {
    id: ApprovalId,
    session: i64,
    turn: u64,
    step: i64,
    call: String,
    revision: u16,
    binding: Digest,
}

impl std::fmt::Debug for ApprovalKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalKey")
            .field("id", &self.id)
            .field("session", &self.session)
            .field("turn", &self.turn)
            .field("step", &self.step)
            .field("revision", &self.revision)
            .field(
                "binding_prefix",
                &format_args!(
                    "{:02x}{:02x}{:02x}{:02x}",
                    self.binding[0], self.binding[1], self.binding[2], self.binding[3]
                ),
            )
            .finish()
    }
}

/// User-facing category of an approval prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalKind {
    Workspace,
    SystemOnce(Surface),
    AcpWrite,
}

/// Reply sent from UI or CLI referencing the exact [`ApprovalId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalReply {
    Deny(ApprovalId),
    Once(ApprovalId),
    Session(ApprovalId),
}

impl ApprovalReply {
    pub fn id(self) -> ApprovalId {
        match self {
            ApprovalReply::Deny(id) | ApprovalReply::Once(id) | ApprovalReply::Session(id) => id,
        }
    }
}

/// Redacted view rendered by UI and CLI. Never carries raw argv/env/host paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalView {
    pub id: ApprovalId,
    pub kind: ApprovalKind,
    pub safe_label: String,
    pub safe_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpawnError {
    #[error("empty command")]
    EmptyCommand,
    #[error("approval id counter exhausted")]
    IdOverflow,
    #[error("system surface {0:?} mutation is refused")]
    Refused(Surface),
    #[error("command is unclassified and blocked")]
    Unclassified,
    #[error("command denied: {0}")]
    Denied(String),
    #[error("executable not found: {0}")]
    ExecutableNotFound(String),
    #[error("executable changed or became unavailable before spawn")]
    ExecutableUnstable,
    #[error("working directory changed or is unavailable")]
    CwdInvalid,
    #[error("approval request is not pending")]
    UnknownApproval,
    #[error("approval reply does not match pending command")]
    ApprovalMismatch,
    #[error("approval request has expired")]
    ApprovalExpired,
    #[error("session-wide grant is forbidden for system commands")]
    SessionGrantForbidden,
    #[error("spawn permit does not match prepared command")]
    PermitMismatch,
    #[error("command cancelled before spawn")]
    Cancelled,
    #[error("prepared command binding changed before spawn")]
    BindingChanged,
    #[error("process spawn failed: {0}")]
    SpawnFailed(String),
}

impl SpawnError {
    pub fn user_message_ru(&self) -> String {
        match self {
            SpawnError::EmptyCommand => "Пустая команда не может быть выполнена.".to_owned(),
            SpawnError::IdOverflow => {
                "Счётчик подтверждений исчерпан — перезапустите приложение.".to_owned()
            }
            SpawnError::Refused(surface) => format!(
                "Команда затрагивает защищённую системную область ({}) и заблокирована. Автоповышение прав и takeown не используются — требуется ручное решение администратора.",
                surface_label_ru(*surface)
            ),
            SpawnError::Unclassified => {
                "Команда не распознана как безопасная прямая операция (составная, скриптовая или непрозрачная оболочка) и заблокирована без выдачи разрешения.".to_owned()
            }
            SpawnError::Denied(msg) => redact_secrets(msg),
            SpawnError::ExecutableNotFound(name) => {
                format!("Программа не найдена: {}", sanitize_approval_label(name))
            }
            SpawnError::ExecutableUnstable => {
                "Исполняемый файл изменился или стал недоступен после проверки — запуск отменён."
                    .to_owned()
            }
            SpawnError::CwdInvalid => {
                "Рабочая папка изменилась или стала недоступной — запуск отменён.".to_owned()
            }
            SpawnError::UnknownApproval => {
                "Запрос подтверждения уже использован или отменён.".to_owned()
            }
            SpawnError::ApprovalMismatch => {
                "Ответ не совпадает с ожидающей командой — запуск отменён.".to_owned()
            }
            SpawnError::ApprovalExpired => {
                "Срок действия подтверждения истёк — подтвердите запуск заново.".to_owned()
            }
            SpawnError::SessionGrantForbidden => {
                "Для системной или непроверенной команды разрешение на сессию запрещено.".to_owned()
            }
            SpawnError::PermitMismatch => {
                "Тип разрешения не соответствует классу команды — запуск отменён.".to_owned()
            }
            SpawnError::Cancelled => "Запуск команды отменён.".to_owned(),
            SpawnError::BindingChanged => {
                "Параметры команды или файла скрипта изменились после проверки — запуск отменён."
                    .to_owned()
            }
            SpawnError::SpawnFailed(msg) => {
                format!("Не удалось запустить процесс: {}", redact_secrets(msg))
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileFingerprint {
    fn capture_resolved(path: &Path) -> Result<Self, SpawnError> {
        let meta = fs::metadata(path).map_err(|_| SpawnError::ExecutableUnstable)?;
        if !meta.is_file() {
            return Err(SpawnError::ExecutableUnstable);
        }
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            dev: std::os::unix::fs::MetadataExt::dev(&meta),
            #[cfg(unix)]
            ino: std::os::unix::fs::MetadataExt::ino(&meta),
        })
    }
}

/// Pins an executable path while preserving multicall symlink names (e.g. `cargo -> rustup`).
#[derive(Clone, PartialEq, Eq)]
struct ExecFingerprint {
    is_symlink: bool,
    canonical_target: PathBuf,
    target: FileFingerprint,
}

impl ExecFingerprint {
    fn capture(path: &Path) -> Result<Self, SpawnError> {
        let link_meta = fs::symlink_metadata(path).map_err(|_| SpawnError::ExecutableUnstable)?;
        let is_symlink = link_meta.file_type().is_symlink();
        if !is_symlink && !link_meta.is_file() {
            return Err(SpawnError::ExecutableUnstable);
        }
        let canonical_target =
            dunce::canonicalize(path).map_err(|_| SpawnError::ExecutableUnstable)?;
        let target = FileFingerprint::capture_resolved(&canonical_target)?;
        Ok(Self {
            is_symlink,
            canonical_target,
            target,
        })
    }

    fn verify(&self, path: &Path) -> Result<(), SpawnError> {
        let current = Self::capture(path)?;
        if &current != self {
            return Err(SpawnError::ExecutableUnstable);
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
struct DirFingerprint {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    canonical: PathBuf,
}

impl DirFingerprint {
    fn capture(path: &Path) -> Result<Self, SpawnError> {
        let canonical = dunce::canonicalize(path).map_err(|_| SpawnError::CwdInvalid)?;
        let meta = fs::symlink_metadata(&canonical).map_err(|_| SpawnError::CwdInvalid)?;
        if !meta.is_dir() {
            return Err(SpawnError::CwdInvalid);
        }
        Ok(Self {
            #[cfg(unix)]
            dev: std::os::unix::fs::MetadataExt::dev(&meta),
            #[cfg(unix)]
            ino: std::os::unix::fs::MetadataExt::ino(&meta),
            canonical,
        })
    }

    fn verify(&self, path: &Path) -> Result<(), SpawnError> {
        let current = Self::capture(path)?;
        if &current != self {
            return Err(SpawnError::CwdInvalid);
        }
        Ok(())
    }
}

/// Immutable, non-cloneable plan bound to one executable, argv, cwd, env, and approval key.
/// Diagnostic `Debug` intentionally redacts `executable`, `argv`, `cwd`, and `env`.
pub struct PreparedSpawn {
    key: ApprovalKey,
    executable: PathBuf,
    argv: Box<[OsString]>,
    cwd: PathBuf,
    env: Box<[(OsString, OsString)]>,
    env_digest: Digest,
    script_path: Option<PathBuf>,
    script_rev: Option<Rev>,
    exec_fingerprint: ExecFingerprint,
    cwd_fingerprint: DirFingerprint,
    impact: Impact,
    policy_decision: ApprovalDecision,
    deadline: Instant,
    approval_kind: ApprovalKind,
    safe_label: String,
    safe_preview: String,
    command_grant_key: String,
}

impl std::fmt::Debug for PreparedSpawn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedSpawn")
            .field("key", &self.key)
            .field("impact", &self.impact)
            .field("approval_kind", &self.approval_kind)
            .field("argv_len", &self.argv.len())
            .field("env_count", &self.env.len())
            .field("has_script_rev", &self.script_rev.is_some())
            .field("expired", &(Instant::now() >= self.deadline))
            .finish()
    }
}

impl PreparedSpawn {
    pub fn approval_id(&self) -> ApprovalId {
        self.key.id
    }

    pub fn impact(&self) -> Impact {
        self.impact
    }

    pub fn approval_kind(&self) -> ApprovalKind {
        self.approval_kind
    }

    pub fn policy_decision(&self) -> &ApprovalDecision {
        &self.policy_decision
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn command_grant_key(&self) -> &str {
        &self.command_grant_key
    }

    pub fn view(&self) -> ApprovalView {
        ApprovalView {
            id: self.key.id,
            kind: self.approval_kind,
            safe_label: self.safe_label.clone(),
            safe_preview: self.safe_preview.clone(),
        }
    }

    fn command_spec(&self) -> CommandSpec {
        CommandSpec {
            executable: self.executable.clone(),
            argv: self.argv.to_vec(),
            cwd: self.cwd.clone(),
            script_rev: self.script_rev,
            env_digest: self.env_digest,
        }
    }
}

enum SpawnPermitInner {
    Ordinary {
        key: ApprovalKey,
        expires: Instant,
    },
    Explicit {
        key: ApprovalKey,
        system: SystemPermit,
    },
}

/// Non-cloneable, single-use authorization consumed by [`spawn_authorized`].
pub struct SpawnPermit {
    inner: SpawnPermitInner,
}

impl std::fmt::Debug for SpawnPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            SpawnPermitInner::Ordinary { key, expires } => f
                .debug_struct("SpawnPermit")
                .field("kind", &"Ordinary")
                .field("key", key)
                .field("expired", &(Instant::now() >= *expires))
                .finish(),
            SpawnPermitInner::Explicit { key, system } => f
                .debug_struct("SpawnPermit")
                .field("kind", &"Explicit")
                .field("key", key)
                .field("expired", &(Instant::now() >= system.expires()))
                .finish(),
        }
    }
}

struct PendingEntry {
    key: ApprovalKey,
    impact: Impact,
    deadline: Instant,
}

/// Per-turn owner of pending approval records and the sole emitter of [`SpawnPermit`].
#[derive(Default)]
pub(crate) struct ApprovalRegistry {
    pending: BTreeMap<u64, PendingEntry>,
    closed: BTreeSet<u64>,
}

impl ApprovalRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Registers a prepared command as pending confirmation.
    /// Hard-refused, unclassified, and policy-denied commands are never registered.
    pub fn register(&mut self, plan: &PreparedSpawn) -> Result<ApprovalView, SpawnError> {
        match plan.impact {
            Impact::Refuse(surface) => return Err(SpawnError::Refused(surface)),
            Impact::Unclassified => return Err(SpawnError::Unclassified),
            Impact::Workspace | Impact::ReadOnlySystem(_) | Impact::ConfirmOnce(_) => {}
        }
        if let ApprovalDecision::Deny(msg) = &plan.policy_decision {
            return Err(SpawnError::Denied(msg.clone()));
        }
        if Instant::now() >= plan.deadline {
            return Err(SpawnError::ApprovalExpired);
        }
        if self.closed.contains(&plan.key.id.0) {
            return Err(SpawnError::UnknownApproval);
        }
        if self.pending.contains_key(&plan.key.id.0) {
            return Err(SpawnError::ApprovalMismatch);
        }
        self.pending.insert(
            plan.key.id.0,
            PendingEntry {
                key: plan.key.clone(),
                impact: plan.impact,
                deadline: plan.deadline,
            },
        );
        Ok(plan.view())
    }

    /// Issues an ordinary permit without UI prompting ONLY when the command is
    /// classified as `Workspace` or `ReadOnlySystem` AND policy evaluated to `Allow`.
    pub fn issue_ordinary_if_allowed(
        &self,
        plan: &PreparedSpawn,
        now: Instant,
    ) -> Result<SpawnPermit, SpawnError> {
        if now >= plan.deadline {
            return Err(SpawnError::ApprovalExpired);
        }
        if self.closed.contains(&plan.key.id.0) {
            return Err(SpawnError::UnknownApproval);
        }
        match plan.impact {
            Impact::Refuse(surface) => return Err(SpawnError::Refused(surface)),
            Impact::Unclassified => return Err(SpawnError::Unclassified),
            Impact::ConfirmOnce(_) => return Err(SpawnError::PermitMismatch),
            Impact::Workspace | Impact::ReadOnlySystem(_) => {}
        }
        match &plan.policy_decision {
            ApprovalDecision::Allow => Ok(SpawnPermit {
                inner: SpawnPermitInner::Ordinary {
                    key: plan.key.clone(),
                    expires: plan.deadline,
                },
            }),
            ApprovalDecision::Ask => Err(SpawnError::ApprovalMismatch),
            ApprovalDecision::Deny(msg) => Err(SpawnError::Denied(msg.clone())),
        }
    }

    /// Atomically consumes a pending entry on matching [`ApprovalId`] and issues a
    /// single-use [`SpawnPermit`]. A mismatched ID never removes another pending card.
    pub fn decide(
        &mut self,
        plan: &PreparedSpawn,
        reply: ApprovalReply,
        now: Instant,
    ) -> Result<SpawnPermit, SpawnError> {
        if reply.id() != plan.key.id {
            return Err(SpawnError::ApprovalMismatch);
        }
        let Some(entry) = self.pending.remove(&plan.key.id.0) else {
            return Err(SpawnError::UnknownApproval);
        };
        self.closed.insert(plan.key.id.0);
        if entry.key != plan.key {
            return Err(SpawnError::ApprovalMismatch);
        }
        if now >= entry.deadline || now >= plan.deadline {
            return Err(SpawnError::ApprovalExpired);
        }
        if let ApprovalDecision::Deny(msg) = &plan.policy_decision {
            return Err(SpawnError::Denied(msg.clone()));
        }
        match (entry.impact, reply) {
            (Impact::Refuse(surface), _) => Err(SpawnError::Refused(surface)),
            (Impact::Unclassified, _) => Err(SpawnError::Unclassified),
            (_, ApprovalReply::Deny(_)) => Err(SpawnError::Denied(
                "Действие отклонено пользователем.".to_owned(),
            )),
            (Impact::ConfirmOnce(_), ApprovalReply::Session(_)) => {
                Err(SpawnError::SessionGrantForbidden)
            }
            (Impact::ConfirmOnce(_), ApprovalReply::Once(_)) => {
                let system =
                    SystemPermit::issue_for_binding(plan.key.turn, plan.key.binding, entry.deadline);
                Ok(SpawnPermit {
                    inner: SpawnPermitInner::Explicit {
                        key: entry.key,
                        system,
                    },
                })
            }
            (
                Impact::Workspace | Impact::ReadOnlySystem(_),
                ApprovalReply::Once(_) | ApprovalReply::Session(_),
            ) => Ok(SpawnPermit {
                inner: SpawnPermitInner::Ordinary {
                    key: entry.key,
                    expires: entry.deadline,
                },
            }),
        }
    }

    /// Cancels and removes one pending entry by exact ID.
    pub fn cancel_id(&mut self, id: ApprovalId) {
        if self.pending.remove(&id.0).is_some() {
            self.closed.insert(id.0);
        }
    }

    /// Cancels and removes all pending entries belonging to `(session, turn)`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn cancel_turn(&mut self, session: i64, turn: u64) {
        let mut cancelled = Vec::new();
        self.pending.retain(|id, entry| {
            let keep = !(entry.key.session == session && entry.key.turn == turn);
            if !keep {
                cancelled.push(*id);
            }
            keep
        });
        self.closed.extend(cancelled);
    }
}

/// Request metadata used to bind a prepared spawn plan to one exact agent call.
#[derive(Debug, Clone)]
pub struct PrepareRequest<'a> {
    pub jail: &'a WorkspaceJail,
    pub grants: &'a SessionGrants,
    pub session_id: i64,
    pub turn_id: u64,
    pub step_id: i64,
    pub call_id: &'a str,
    pub command: &'a str,
    pub ttl: Duration,
    pub now: Instant,
}

/// Builds the minimal allowlisted environment sorted deterministically.
pub fn minimal_safe_env<I, K, V>(raw_env: I) -> Box<[(OsString, OsString)]>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    let mut map: BTreeMap<String, (OsString, OsString)> = BTreeMap::new();
    for (k, v) in raw_env {
        let key: OsString = k.into();
        let val: OsString = v.into();
        let key_str = key.to_string_lossy();
        let Some(canonical_name) = MINIMAL_ENV_ALLOWLIST
            .iter()
            .find(|allowed| allowed.eq_ignore_ascii_case(&key_str))
        else {
            continue;
        };
        #[cfg(windows)]
        let sort_key = canonical_name.to_ascii_uppercase();
        #[cfg(not(windows))]
        let sort_key = (*canonical_name).to_owned();
        map.insert(sort_key, (key, val));
    }
    map.into_values().collect::<Vec<_>>().into_boxed_slice()
}

/// Computes a deterministic SHA-256 digest over the exact environment passed to `Command`.
pub fn env_digest(env: &[(OsString, OsString)]) -> Digest {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"hubneuro.env.v2\0");
    buf.extend_from_slice(&(env.len() as u64).to_le_bytes());
    for (k, v) in env {
        push_len_bytes(&mut buf, k.as_encoded_bytes());
        push_len_bytes(&mut buf, v.as_encoded_bytes());
    }
    digest_bytes(&buf)
}

fn push_len_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// Prepares a command plan from the current process environment (filtered to the minimal allowlist).
pub(crate) fn prepare_spawn(req: PrepareRequest<'_>) -> Result<PreparedSpawn, SpawnError> {
    let env = minimal_safe_env(std::env::vars_os());
    prepare_spawn_with_filtered_env(req, env)
}

/// Prepares a command plan using an explicit base environment (still filtered through the allowlist).
/// Cannot synthesize a [`SpawnPermit`] or bypass classification/approval rules.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn prepare_spawn_with_env<I, K, V>(
    req: PrepareRequest<'_>,
    base_env: I,
) -> Result<PreparedSpawn, SpawnError>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<OsString>,
    V: Into<OsString>,
{
    let env = minimal_safe_env(base_env);
    prepare_spawn_with_filtered_env(req, env)
}

fn prepare_spawn_with_filtered_env(
    req: PrepareRequest<'_>,
    env: Box<[(OsString, OsString)]>,
) -> Result<PreparedSpawn, SpawnError> {
    let trimmed = req.command.trim();
    if trimmed.is_empty() {
        return Err(SpawnError::EmptyCommand);
    }

    // Step 1 (B4): Classify the full raw command BEFORE consulting grants or resolving executables.
    let raw_spec = crate::tools::build_shell_command_spec(trimmed, req.jail);
    let raw_impact = classify(&raw_spec, req.jail);
    if let Impact::Refuse(surface) = raw_impact {
        return Err(SpawnError::Refused(surface));
    }
    if raw_impact == Impact::Unclassified {
        return Err(SpawnError::Unclassified);
    }

    // Step 2: Evaluate static/session policy (Deny always wins).
    let policy_decision = evaluate_tool_policy(ToolKind::Shell, trimmed, req.grants);
    if let ApprovalDecision::Deny(msg) = &policy_decision {
        return Err(SpawnError::Denied(msg.clone()));
    }

    // Step 3 (B3): Parse direct native argv without shell indirection.
    let tokens = parse_direct_argv(trimmed)?;
    let (program_token, arg_tokens) = tokens.split_first().ok_or(SpawnError::EmptyCommand)?;

    let cwd_fingerprint = DirFingerprint::capture(req.jail.root())?;
    let cwd = cwd_fingerprint.canonical.clone();

    let (executable, argv) = resolve_executable_and_argv(program_token, arg_tokens, &cwd, &env)?;
    let exec_fingerprint = ExecFingerprint::capture(&executable)?;

    let (script_path, script_rev) = capture_script_fingerprint(program_token, req.jail);
    let computed_env_digest = env_digest(&env);

    // Re-classify the exact resolved executable + native argv + cwd + script_rev + env_digest.
    let spec = CommandSpec {
        executable: executable.clone(),
        argv: argv.to_vec(),
        cwd: cwd.clone(),
        script_rev,
        env_digest: computed_env_digest,
    };
    let resolved_impact = classify(&spec, req.jail);
    let impact = max_impact(raw_impact, resolved_impact);
    if let Impact::Refuse(surface) = impact {
        return Err(SpawnError::Refused(surface));
    }
    if impact == Impact::Unclassified {
        return Err(SpawnError::Unclassified);
    }

    let binding = command_binding(&spec);
    let id = ApprovalId::allocate()?;
    let deadline = req.now.checked_add(req.ttl).unwrap_or(req.now);
    let approval_kind = match impact {
        Impact::ConfirmOnce(surface) => ApprovalKind::SystemOnce(surface),
        Impact::Workspace | Impact::ReadOnlySystem(_) => ApprovalKind::Workspace,
        Impact::Refuse(surface) => return Err(SpawnError::Refused(surface)),
        Impact::Unclassified => return Err(SpawnError::Unclassified),
    };
    let safe_label = build_safe_label(program_token, impact);
    let safe_preview = build_safe_preview(trimmed, impact);

    Ok(PreparedSpawn {
        key: ApprovalKey {
            id,
            session: req.session_id,
            turn: req.turn_id,
            step: req.step_id,
            call: req.call_id.to_owned(),
            revision: SPAWN_POLICY_REV,
            binding,
        },
        executable,
        argv,
        cwd,
        env,
        env_digest: computed_env_digest,
        script_path,
        script_rev,
        exec_fingerprint,
        cwd_fingerprint,
        impact,
        policy_decision,
        deadline,
        approval_kind,
        safe_label,
        safe_preview,
        command_grant_key: trimmed.to_owned(),
    })
}

/// Executes a previously prepared and authorized command exactly once.
/// Both `plan` and `permit` are consumed by value, so any error burns them.
pub(crate) fn spawn_authorized(
    plan: PreparedSpawn,
    permit: SpawnPermit,
    cancel: Option<&Cancellation>,
) -> Result<ProcessTree, SpawnError> {
    if cancel.is_some_and(Cancellation::is_cancelled) {
        return Err(SpawnError::Cancelled);
    }
    let now = Instant::now();
    if now >= plan.deadline {
        return Err(SpawnError::ApprovalExpired);
    }

    let spec = plan.command_spec();
    let recomputed_binding = command_binding(&spec);
    if recomputed_binding != plan.key.binding {
        return Err(SpawnError::BindingChanged);
    }

    match (plan.impact, permit.inner) {
        (Impact::Refuse(surface), _) => return Err(SpawnError::Refused(surface)),
        (Impact::Unclassified, _) => return Err(SpawnError::Unclassified),
        (Impact::ConfirmOnce(_), SpawnPermitInner::Explicit { key, system }) => {
            if key != plan.key {
                return Err(SpawnError::PermitMismatch);
            }
            if now >= system.expires() {
                return Err(SpawnError::ApprovalExpired);
            }
            authorize_spawn(&spec, plan.key.turn, ApprovalDecision::Allow, Some(system))
                .map_err(map_impact_error)?;
        }
        (Impact::ConfirmOnce(_), SpawnPermitInner::Ordinary { .. }) => {
            return Err(SpawnError::PermitMismatch);
        }
        (
            Impact::Workspace | Impact::ReadOnlySystem(_),
            SpawnPermitInner::Ordinary { key, expires },
        ) => {
            if key != plan.key {
                return Err(SpawnError::PermitMismatch);
            }
            if now >= expires {
                return Err(SpawnError::ApprovalExpired);
            }
            authorize_spawn(&spec, plan.key.turn, ApprovalDecision::Allow, None)
                .map_err(map_impact_error)?;
        }
        (Impact::Workspace | Impact::ReadOnlySystem(_), SpawnPermitInner::Explicit { .. }) => {
            return Err(SpawnError::PermitMismatch);
        }
    }

    // Re-verify pinned directory, executable identity, and optional script digest before spawn.
    plan.cwd_fingerprint.verify(&plan.cwd)?;
    plan.exec_fingerprint.verify(&plan.executable)?;
    if let (Some(script_path), Some(expected_rev)) = (&plan.script_path, plan.script_rev) {
        let fresh_rev = read_script_rev_at(script_path);
        if fresh_rev != Some(expected_rev) {
            return Err(SpawnError::BindingChanged);
        }
    }
    if Instant::now() >= plan.deadline {
        return Err(SpawnError::ApprovalExpired);
    }

    let mut cmd = Command::new(&plan.executable);
    cmd.args(plan.argv.iter())
        .current_dir(&plan.cwd)
        .env_clear()
        .envs(plan.env.iter().map(|(k, v)| (k.as_os_str(), v.as_os_str())))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    // Final cancellation, deadline, and identity checks immediately before the OS spawn call.
    if cancel.is_some_and(Cancellation::is_cancelled) {
        return Err(SpawnError::Cancelled);
    }
    if Instant::now() >= plan.deadline {
        return Err(SpawnError::ApprovalExpired);
    }
    plan.cwd_fingerprint.verify(&plan.cwd)?;
    plan.exec_fingerprint.verify(&plan.executable)?;

    let child = cmd
        .spawn()
        .map_err(|err| SpawnError::SpawnFailed(redact_secrets(&err.to_string())))?;
    Ok(ProcessTree::new(child))
}

fn map_impact_error(err: ImpactError) -> SpawnError {
    match err {
        ImpactError::Refused(surface) => SpawnError::Refused(surface),
        ImpactError::MissingPermit(_) => SpawnError::PermitMismatch,
        ImpactError::UnclassifiedRequiresPermit => SpawnError::Unclassified,
        ImpactError::ApprovalRequired => SpawnError::ApprovalMismatch,
        ImpactError::Denied(msg) => SpawnError::Denied(msg),
        ImpactError::BindingMismatch => SpawnError::BindingChanged,
        ImpactError::TurnMismatch => SpawnError::ApprovalMismatch,
        ImpactError::Expired => SpawnError::ApprovalExpired,
    }
}

fn parse_direct_argv(command: &str) -> Result<Vec<String>, SpawnError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut saw_token = false;
    let mut chars = command.chars().peekable();

    while let Some(ch) = chars.next() {
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            } else if active == '"' && ch == '\\' && chars.peek() == Some(&'"') {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            } else if active == '"' && (ch == '`' || (ch == '$' && chars.peek() == Some(&'('))) {
                return Err(SpawnError::Unclassified);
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
            ';' | '&' | '|' | '<' | '>' | '`' | '(' | ')' | '{' | '}' | '\n' | '\r' => {
                return Err(SpawnError::Unclassified);
            }
            '$' if matches!(chars.peek(), Some('(') | Some('{')) => {
                return Err(SpawnError::Unclassified);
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
        return Err(SpawnError::Unclassified);
    }
    if saw_token {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return Err(SpawnError::EmptyCommand);
    }
    Ok(tokens)
}

fn resolve_executable_and_argv(
    program: &str,
    args: &[String],
    cwd: &Path,
    env: &[(OsString, OsString)],
) -> Result<(PathBuf, Box<[OsString]>), SpawnError> {
    if let Some(path) = resolve_executable_in_env(program, cwd, env) {
        // Keep the resolved path (preserving multicall symlink argv[0] names such as cargo -> rustup);
        // ExecFingerprint pins both the symlink target path and target file identity.
        let abs = if path.is_absolute() {
            path
        } else {
            cwd.join(path)
        };
        let argv = args
            .iter()
            .map(OsString::from)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        return Ok((abs, argv));
    }

    #[cfg(windows)]
    {
        let lower = program.to_ascii_lowercase();
        if matches!(lower.as_str(), "echo" | "write-output" | "start-sleep")
            && let Some(ps_path) = resolve_executable_in_env("powershell.exe", cwd, env)
        {
            let abs = if ps_path.is_absolute() {
                ps_path
            } else {
                cwd.join(ps_path)
            };
            let mut inner = String::from(program);
            for arg in args {
                inner.push(' ');
                inner.push_str(&quote_powershell_literal(arg));
            }
            let full = format!(
                "{}{inner}",
                crate::security::system_impact::WINDOWS_UTF8_PRELUDE
            );
            let argv = vec![
                OsString::from("-NoProfile"),
                OsString::from("-NonInteractive"),
                OsString::from("-Command"),
                OsString::from(full),
            ]
            .into_boxed_slice();
            return Ok((abs, argv));
        }
    }

    Err(SpawnError::ExecutableNotFound(program.to_owned()))
}

#[cfg(windows)]
fn quote_powershell_literal(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "''"))
}

fn resolve_executable_in_env(
    program: &str,
    cwd: &Path,
    env: &[(OsString, OsString)],
) -> Option<PathBuf> {
    let raw_path = Path::new(program);
    if raw_path.is_absolute() || program.contains('/') || program.contains('\\') {
        let candidate = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            cwd.join(raw_path)
        };
        return is_executable_file(&candidate).then_some(candidate);
    }

    let path_var = env
        .iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| v.as_os_str())?;

    let pathext: Vec<String> = env
        .iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATHEXT"))
        .map(|(_, v)| {
            v.to_string_lossy()
                .split(';')
                .filter(|ext| !ext.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    for dir in std::env::split_paths(path_var) {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            if raw_path.extension().is_none() {
                for ext in &pathext {
                    let with_ext = dir.join(format!("{program}{ext}"));
                    if is_executable_file(&with_ext) {
                        return Some(with_ext);
                    }
                }
            }
        }
        #[cfg(not(windows))]
        let _ = &pathext;
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn capture_script_fingerprint(program: &str, jail: &WorkspaceJail) -> (Option<PathBuf>, Option<Rev>) {
    let lower = program.to_ascii_lowercase();
    let is_script = [".ps1", ".bat", ".cmd", ".sh", ".zsh", ".fish"]
        .iter()
        .any(|ext| lower.ends_with(ext));
    if !is_script {
        return (None, None);
    }
    let Ok(resolved) = jail.resolve(program) else {
        return (None, None);
    };
    let rev = read_script_rev_at(&resolved);
    (Some(resolved), rev)
}

fn read_script_rev_at(path: &Path) -> Option<Rev> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Some(Rev::Missing),
        Err(_) => return None,
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > SCRIPT_REV_MAX_BYTES {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    let mut taken = file.by_ref().take(SCRIPT_REV_MAX_BYTES.saturating_add(1));
    taken.read_to_end(&mut bytes).ok()?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > SCRIPT_REV_MAX_BYTES {
        return None;
    }
    Some(Rev::Present(digest_bytes(&bytes)))
}

fn max_impact(left: Impact, right: Impact) -> Impact {
    if impact_rank(right) > impact_rank(left) {
        right
    } else {
        left
    }
}

fn impact_rank(impact: Impact) -> u8 {
    match impact {
        Impact::Workspace => 0,
        Impact::ReadOnlySystem(_) => 1,
        Impact::ConfirmOnce(_) => 2,
        Impact::Unclassified => 3,
        Impact::Refuse(_) => 4,
    }
}

fn surface_label_ru(surface: Surface) -> &'static str {
    match surface {
        Surface::Registry => "реестр Windows",
        Surface::Driver => "драйверы Windows",
        Surface::UserPath => "переменные среды пользователя (PATH)",
        Surface::MachinePath => "системные переменные среды (Machine PATH)",
        Surface::Store => "приложения Windows Store / winget",
        Surface::CodePage => "кодовая страница системы",
        Surface::Security => "параметры безопасности, ACL и права",
        Surface::Services => "системные службы Windows",
        Surface::UnknownShell => "вложенная или закодированная оболочка",
    }
}

fn build_safe_label(program_token: &str, impact: Impact) -> String {
    let base = program_token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program_token);
    let clean_base = sanitize_approval_label(base);
    match impact {
        Impact::ConfirmOnce(surface) => {
            format!("Системное действие ({clean_base} · {})", surface_label_ru(surface))
        }
        Impact::ReadOnlySystem(surface) => {
            format!("Чтение сведений ({clean_base} · {})", surface_label_ru(surface))
        }
        _ => format!("Запуск команды ({clean_base})"),
    }
}

fn build_safe_preview(command: &str, impact: Impact) -> String {
    let redacted = sanitize_approval_preview(command);
    match impact {
        Impact::ConfirmOnce(surface) => format!(
            "{SYSTEM_IMPACT_WARNING_RU}\nОбласть риска: {}.\n$ {redacted}",
            surface_label_ru(surface)
        ),
        _ => format!("$ {redacted}"),
    }
}

/// Sanitizes a single-line approval label (redacts secrets and strips control/bidi chars).
pub fn sanitize_approval_label(text: &str) -> String {
    let redacted = redact_secrets(text);
    let mut out = String::new();
    for ch in redacted.chars() {
        if out.chars().count() >= MAX_LABEL_CHARS {
            break;
        }
        if is_bidi_or_control(ch) {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

/// Sanitizes multi-line approval preview text (redacts secrets and strips unsafe control/bidi chars).
pub fn sanitize_approval_preview(text: &str) -> String {
    let redacted = redact_secrets(text);
    let mut out = String::new();
    for ch in redacted.chars() {
        if out.chars().count() >= MAX_PREVIEW_CHARS {
            break;
        }
        if ch == '\n' {
            out.push('\n');
        } else if is_bidi_or_control(ch) {
            out.push('\u{FFFD}');
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_bidi_or_control(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(label: &str) -> Self {
            let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "hubneuro-spawn-unit-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn write_stub_exe(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join(name);
        fs::write(&path, body).expect("write stub");
        let mut perms = fs::metadata(&path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).expect("chmod");
        path
    }

    #[cfg(unix)]
    #[test]
    fn prepared_spawn_debug_redacts_secrets_argv_env_and_paths() {
        let root = TempRoot::new("debug");
        let bin_dir = root.0.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        write_stub_exe(&bin_dir, "setx", "#!/bin/sh\nexit 0\n");
        let jail = WorkspaceJail::new(&root.0).expect("jail");
        let grants = SessionGrants::new();
        let secret = format!("hub_sk_{}", "abcdef0123456789".repeat(2));
        let cmd = format!("setx TEST_SECRET {secret}");
        let env = vec![
            (OsString::from("PATH"), bin_dir.as_os_str().to_owned()),
            (OsString::from("MY_PRIVATE_TOKEN"), OsString::from("top-secret-val")),
        ];
        let plan = prepare_spawn_with_env(
            PrepareRequest {
                jail: &jail,
                grants: &grants,
                session_id: 1,
                turn_id: 10,
                step_id: 2,
                call_id: "call-1",
                command: &cmd,
                ttl: Duration::from_secs(60),
                now: Instant::now(),
            },
            env,
        )
        .expect("prepare");

        let debug = format!("{plan:?}");
        assert!(!debug.contains(&secret), "debug leaked secret: {debug}");
        assert!(!debug.contains("TEST_SECRET"), "debug leaked argv: {debug}");
        assert!(!debug.contains("top-secret-val"), "debug leaked env: {debug}");
        assert!(
            !debug.contains(&root.0.to_string_lossy().to_string()),
            "debug leaked cwd/executable path: {debug}"
        );
        let view = plan.view();
        assert!(!view.safe_preview.contains(&secret));
        assert!(view.safe_preview.contains("hub_sk_[REDACTED]"));
        assert_eq!(view.kind, ApprovalKind::SystemOnce(Surface::UserPath));
    }

    #[cfg(unix)]
    #[test]
    fn registry_rejects_wrong_id_without_removing_active_card_and_blocks_session_for_confirm_once() {
        let root = TempRoot::new("registry");
        let bin_dir = root.0.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        write_stub_exe(&bin_dir, "setx", "#!/bin/sh\nexit 0\n");
        let jail = WorkspaceJail::new(&root.0).expect("jail");
        let grants = SessionGrants::new();
        let env = vec![(OsString::from("PATH"), bin_dir.as_os_str().to_owned())];
        let now = Instant::now();
        let plan = prepare_spawn_with_env(
            PrepareRequest {
                jail: &jail,
                grants: &grants,
                session_id: 1,
                turn_id: 1,
                step_id: 1,
                call_id: "c1",
                command: "setx HUBNEURO_VAR 1",
                ttl: Duration::from_secs(60),
                now,
            },
            env,
        )
        .expect("prepare");

        let mut registry = ApprovalRegistry::new();
        let view = registry.register(&plan).expect("register");
        assert_eq!(registry.pending_len(), 1);
        assert!(registry.issue_ordinary_if_allowed(&plan, now).is_err());

        let wrong_id = ApprovalId(view.id.raw() + 999);
        assert_eq!(
            registry.decide(&plan, ApprovalReply::Once(wrong_id), now).err(),
            Some(SpawnError::ApprovalMismatch)
        );
        // Active card must remain pending after a mismatched ID!
        assert_eq!(registry.pending_len(), 1);

        // Session grant reply is strictly forbidden for ConfirmOnce.
        assert_eq!(
            registry.decide(&plan, ApprovalReply::Session(view.id), now).err(),
            Some(SpawnError::SessionGrantForbidden)
        );
        // Replaying the consumed ID fails.
        assert_eq!(
            registry.decide(&plan, ApprovalReply::Once(view.id), now).err(),
            Some(SpawnError::UnknownApproval)
        );
    }

    #[cfg(unix)]
    #[test]
    fn refused_and_unclassified_fail_before_registering_pending() {
        let root = TempRoot::new("refuse");
        let jail = WorkspaceJail::new(&root.0).expect("jail");
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Shell, "*");
        let env = vec![(OsString::from("PATH"), OsString::from("/usr/bin:/bin"))];
        let now = Instant::now();

        for cmd in [
            "reg add HKCU\\Test /v X /d 1",
            "takeown /f a.txt",
            "echo ok && echo two",
            "echo \"unclosed",
            "./script.sh",
        ] {
            let err = prepare_spawn_with_env(
                PrepareRequest {
                    jail: &jail,
                    grants: &grants,
                    session_id: 1,
                    turn_id: 1,
                    step_id: 1,
                    call_id: "c",
                    command: cmd,
                    ttl: Duration::from_secs(60),
                    now,
                },
                env.clone(),
            )
            .expect_err("must reject");
            assert!(
                matches!(err, SpawnError::Refused(_) | SpawnError::Unclassified),
                "unexpected error for `{cmd}`: {err:?}"
            );
        }
    }

    #[test]
    fn sanitize_strips_bidi_and_control_characters() {
        let raw = "cmd\u{202E}evil\x07\nline2";
        let label = sanitize_approval_label(raw);
        assert!(!label.contains('\u{202E}'));
        assert!(!label.contains('\x07'));
        assert!(!label.contains('\n'));
        let preview = sanitize_approval_preview(raw);
        assert!(!preview.contains('\u{202E}'));
        assert!(!preview.contains('\x07'));
        assert!(preview.contains('\n'));
    }

    #[test]
    fn minimal_safe_env_filters_secrets() {
        let filtered = minimal_safe_env([
            ("PATH", "/usr/bin"),
            ("OPENAI_API_KEY", "sk-secret"),
            ("HUBNEURO_KEY", "hub_sk_secret"),
            ("HOME", "/tmp/home"),
        ]);
        let keys: Vec<_> = filtered
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert_eq!(keys, vec!["HOME", "PATH"]);
    }

    #[cfg(unix)]
    #[test]
    fn closed_cancel_and_refused_surfaces_launch_zero_processes() {
        use crate::tools::Cancellation;
        let root = TempRoot::new("closed-cancel");
        let bin_dir = root.0.join("bin");
        let ws_dir = root.0.join("ws");
        let log_path = root.0.join("launches.log");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        fs::create_dir_all(&ws_dir).expect("ws dir");
        write_stub_exe(
            &bin_dir,
            "setx",
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\necho stub-ok\n",
                log_path.display()
            ),
        );
        let jail = WorkspaceJail::new(&ws_dir).expect("jail");
        let grants = SessionGrants::new();
        let now = Instant::now();
        let plan = prepare_spawn_with_env(
            PrepareRequest {
                jail: &jail,
                grants: &grants,
                session_id: 1,
                turn_id: 1,
                step_id: 1,
                call_id: "c1",
                command: "setx HUBNEURO_VAR 1",
                ttl: Duration::from_secs(60),
                now,
            },
            [("PATH", bin_dir.as_os_str())],
        )
        .expect("prepare");
        let mut registry = ApprovalRegistry::new();
        let view = registry.register(&plan).expect("register");
        let permit = registry
            .decide(&plan, ApprovalReply::Once(view.id), now)
            .expect("decide");
        let cancel = Cancellation::new();
        cancel.cancel();
        assert_eq!(
            spawn_authorized(plan, permit, Some(&cancel)).err(),
            Some(SpawnError::Cancelled)
        );
        assert!(!log_path.exists() || fs::read_to_string(&log_path).map_or(true, |s| s.is_empty()));

        // Hard-refused surfaces can never even register a pending approval card.
        let mut wildcard = SessionGrants::new();
        wildcard.set(ToolKind::Shell, "*");
        let refused_err = prepare_spawn_with_env(
            PrepareRequest {
                jail: &jail,
                grants: &wildcard,
                session_id: 1,
                turn_id: 1,
                step_id: 1,
                call_id: "c-refused",
                command: "reg add HKCU\\Software\\Test /v X /d 1",
                ttl: Duration::from_secs(60),
                now,
            },
            [("PATH", "/usr/bin:/bin")],
        )
        .expect_err("refused surface must fail at prepare");
        assert!(matches!(refused_err, SpawnError::Refused(Surface::Registry)));
        assert_eq!(registry.pending_len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn negative_matrix_double_click_wrong_id_turn_env_cwd_exec_tamper_and_wildcard_refuse() {
        let root = TempRoot::new("matrix");
        let bin_dir = root.0.join("bin");
        let ws1 = root.0.join("ws1");
        let ws2 = root.0.join("ws2");
        let log_path = root.0.join("launches.log");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        fs::create_dir_all(&ws1).expect("ws1");
        fs::create_dir_all(&ws2).expect("ws2");
        let stub = write_stub_exe(
            &bin_dir,
            "setx",
            &format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\necho stub-ok\n",
                log_path.display()
            ),
        );
        let jail1 = WorkspaceJail::new(&ws1).expect("jail1");
        let jail2 = WorkspaceJail::new(&ws2).expect("jail2");
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Shell, "*");
        let now = Instant::now();
        let prepare =
            |jail: &WorkspaceJail, turn: u64, step: i64, cmd: &str, lang: &str, ttl: Duration| {
                prepare_spawn_with_env(
                    PrepareRequest {
                        jail,
                        grants: &grants,
                        session_id: 1,
                        turn_id: turn,
                        step_id: step,
                        call_id: "call-x",
                        command: cmd,
                        ttl,
                        now,
                    },
                    [
                        ("PATH", bin_dir.as_os_str()),
                        ("LANG", std::ffi::OsStr::new(lang)),
                    ],
                )
            };

        // 1. Refuse & Unclassified even with wildcard grant -> 0 pending, 0 processes.
        let mut registry = ApprovalRegistry::new();
        for blocked in [
            "reg add HKCU\\Test /v X /d 1",
            "takeown /f some.txt",
            "setx /M PATH C:\\Tools",
            "chcp 65001",
            "powershell -EncodedCommand SQBFAFgA",
            "echo a && echo b",
            "echo \"unclosed",
            "python3 -c \"print(1)\"",
            "sudo cargo test",
            "./script.sh",
        ] {
            let err = prepare(&jail1, 1, 1, blocked, "C", Duration::from_secs(60))
                .expect_err("blocked command must fail at prepare");
            assert!(
                matches!(err, SpawnError::Refused(_) | SpawnError::Unclassified),
                "unexpected error for `{blocked}`: {err:?}"
            );
        }
        assert_eq!(registry.pending_len(), 0);

        // 2. Wrong ApprovalId must NOT drop either active pending card.
        let plan_a = prepare(&jail1, 1, 1, "setx A 1", "C", Duration::from_secs(60)).expect("a");
        let plan_b = prepare(&jail1, 1, 2, "setx B 2", "C", Duration::from_secs(60)).expect("b");
        let view_a = registry.register(&plan_a).expect("reg a");
        let view_b = registry.register(&plan_b).expect("reg b");
        assert_eq!(registry.pending_len(), 2);
        let rogue_id = prepare(&jail1, 9, 9, "setx R 1", "C", Duration::from_secs(60))
            .expect("unregistered rogue plan")
            .approval_id();
        assert_eq!(
            registry.decide(&plan_a, ApprovalReply::Once(rogue_id), now).err(),
            Some(SpawnError::ApprovalMismatch)
        );
        assert_eq!(registry.pending_len(), 2);
        assert_eq!(
            registry.decide(&plan_a, ApprovalReply::Once(view_b.id), now).err(),
            Some(SpawnError::ApprovalMismatch)
        );
        assert_eq!(registry.pending_len(), 2);

        // 3. Same step in another turn, changed argv, changed env, changed cwd -> rejected.
        let same_step_other_turn =
            prepare(&jail1, 2, 1, "setx A 1", "C", Duration::from_secs(60)).expect("other turn");
        let changed_argv =
            prepare(&jail1, 1, 1, "setx A 999", "C", Duration::from_secs(60)).expect("argv");
        let changed_env =
            prepare(&jail1, 1, 1, "setx A 1", "ru_RU.UTF-8", Duration::from_secs(60)).expect("env");
        let changed_cwd =
            prepare(&jail2, 1, 1, "setx A 1", "C", Duration::from_secs(60)).expect("cwd");
        for mutated in [same_step_other_turn, changed_argv, changed_env, changed_cwd] {
            assert_eq!(
                registry.decide(&mutated, ApprovalReply::Once(view_a.id), now).err(),
                Some(SpawnError::ApprovalMismatch)
            );
        }
        assert_eq!(registry.pending_len(), 2);

        // 4. Session reply forbidden for ConfirmOnce; replay forbidden afterwards.
        assert_eq!(
            registry.decide(&plan_b, ApprovalReply::Session(view_b.id), now).err(),
            Some(SpawnError::SessionGrantForbidden)
        );
        assert_eq!(
            registry.decide(&plan_b, ApprovalReply::Once(view_b.id), now).err(),
            Some(SpawnError::UnknownApproval)
        );

        // 5. Expired plan cannot be registered or replied to -> 0 processes.
        let expired = prepare(&jail1, 1, 3, "setx E 1", "C", Duration::ZERO).expect("expired");
        assert_eq!(
            registry.register(&expired).err(),
            Some(SpawnError::ApprovalExpired)
        );

        // Cancelled plan ID is permanently closed and cannot be registered again.
        let cancelled_plan = prepare(&jail1, 1, 4, "setx C 1", "C", Duration::from_secs(60))
            .expect("cancelled plan");
        let cancelled_view = registry.register(&cancelled_plan).expect("reg cancel");
        registry.cancel_id(cancelled_view.id);
        assert_eq!(
            registry.register(&cancelled_plan).err(),
            Some(SpawnError::UnknownApproval)
        );

        // 6. Executable removed/modified after prepare & decide -> burns plan+permit, 0 processes.
        let permit_a = registry
            .decide(&plan_a, ApprovalReply::Once(view_a.id), now)
            .expect("permit a");
        assert_eq!(
            registry.decide(&plan_a, ApprovalReply::Once(view_a.id), now).err(),
            Some(SpawnError::UnknownApproval)
        );
        fs::remove_file(&stub).expect("remove stub");
        let spawn_err = spawn_authorized(plan_a, permit_a, None).err();
        assert_eq!(spawn_err, Some(SpawnError::ExecutableUnstable));
        assert!(!log_path.exists() || fs::read_to_string(&log_path).map_or(true, |s| s.is_empty()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn permit_binding_turn_and_expiry_are_enforced() {
        let root = TempRoot::new("permit-binding");
        let jail = WorkspaceJail::new(&root.0).expect("jail");
        let bin_dir = root.0.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        write_stub_exe(&bin_dir, "setx", "#!/bin/sh\nexit 0\n");
        let grants = SessionGrants::new();
        let now = Instant::now();
        let make_plan = |turn: u64, cmd: &str, ttl: Duration| {
            prepare_spawn_with_env(
                PrepareRequest {
                    jail: &jail,
                    grants: &grants,
                    session_id: 1,
                    turn_id: turn,
                    step_id: 7,
                    call_id: "c7",
                    command: cmd,
                    ttl,
                    now,
                },
                [("PATH", bin_dir.as_os_str())],
            )
            .expect("prepare")
        };

        let mut registry = ApprovalRegistry::new();
        let plan = make_plan(7, "setx PATH C:\\Tools", Duration::from_secs(60));
        let view = registry.register(&plan).expect("register");
        assert_eq!(view.kind, ApprovalKind::SystemOnce(Surface::UserPath));

        let wrong_turn = make_plan(8, "setx PATH C:\\Tools", Duration::from_secs(60));
        assert_eq!(
            registry.decide(&wrong_turn, ApprovalReply::Once(view.id), now).err(),
            Some(SpawnError::ApprovalMismatch)
        );
        assert_eq!(registry.pending_len(), 1);

        let wrong_argv = make_plan(7, "setx PATH C:\\Other", Duration::from_secs(60));
        assert_eq!(
            registry.decide(&wrong_argv, ApprovalReply::Once(view.id), now).err(),
            Some(SpawnError::ApprovalMismatch)
        );
        assert_eq!(registry.pending_len(), 1);

        let permit = registry
            .decide(&plan, ApprovalReply::Once(view.id), now)
            .expect("valid permit");
        let _tree = spawn_authorized(plan, permit, None).expect("spawn stub");

        let expired_plan = make_plan(7, "setx PATH C:\\Tools", Duration::ZERO);
        assert_eq!(
            registry.register(&expired_plan).err(),
            Some(SpawnError::ApprovalExpired)
        );

        let cancellable = make_plan(9, "setx PATH C:\\Cancel", Duration::from_secs(60));
        registry.register(&cancellable).expect("register cancellable");
        registry.cancel_turn(1, 9);
        assert_eq!(registry.pending_len(), 0);
        assert_eq!(
            registry.register(&cancellable).err(),
            Some(SpawnError::UnknownApproval)
        );
    }
}
