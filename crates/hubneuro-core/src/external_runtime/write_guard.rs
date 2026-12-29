//! Capability-gated authorization, conflict detection, and safe commit for
//! host-mediated ACP file writes.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::Value;
use similar::TextDiff;
use tokio::sync::{mpsc, oneshot};

use crate::agent::{AgentEvent, ApprovalChoice};
use crate::security::{
    ApprovalDecision, CheckpointManager, Digest, LineEnding, Rev, SessionGrants, ToolKind,
    WorkspaceJail, detect_line_endings, digest_bytes, evaluate_tool_policy,
    restore_line_endings,
};
use crate::tools::{ApprovalRequest, Cancellation, DiffPayload, MAX_DIFF_BYTES};

use super::acp::AcpHostContext;
use super::manifest::CapabilityEnforcement;

pub(super) const MAX_HOST_WRITE_BYTES: usize = 1_048_576;
pub(super) const MAX_SEEN_RPC_IDS: usize = 256;
pub(super) const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

static WRITE_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub(super) enum RpcId {
    Number(u64),
    Text(String),
}

impl RpcId {
    pub(super) fn from_value(value: &Value) -> Result<Self, WriteReject> {
        if let Some(n) = value.as_u64() {
            return Ok(Self::Number(n));
        }
        if let Some(s) = value.as_str()
            && !s.is_empty()
        {
            return Ok(Self::Text(s.to_owned()));
        }
        Err(WriteReject::Invalid)
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub(super) struct WriteBinding {
    session_id: i64,
    acp_session_id: String,
    turn_id: u64,
    request_id: RpcId,
    canonical_path: PathBuf,
    rev: Rev,
    new_sha256: Digest,
}

#[derive(Debug)]
pub(super) struct PreparedWrite {
    binding: WriteBinding,
    rel: PathBuf,
    rel_display: String,
    bytes: Vec<u8>,
    diff: DiffPayload,
    line_counts: (u32, u32),
    no_change: bool,
}

impl PreparedWrite {
    pub(super) fn is_no_change(&self) -> bool {
        self.no_change
    }

    fn deny_key(&self) -> (PathBuf, Rev, Digest) {
        (
            self.binding.canonical_path.clone(),
            self.binding.rev,
            self.binding.new_sha256,
        )
    }
}

/// Non-cloneable, non-serializable capability token proving explicit single-write approval.
#[derive(Debug)]
pub(super) struct WritePermit {
    binding: WriteBinding,
    expires: tokio::time::Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteResult {
    NoChange,
    Applied { checkpoint_id: i64 },
    Unconfirmed { checkpoint_id: i64 },
    Rejected(WriteReject),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteReject {
    Disabled,
    Session,
    Replay,
    Policy,
    Invalid,
    Busy,
    Conflict,
    Denied,
    Cancelled,
    Timeout,
    Snapshot,
    Io,
}

impl WriteReject {
    pub(super) fn rpc_code_and_message(self, gate_blocked: bool) -> (i64, &'static str) {
        match self {
            Self::Disabled => (-32601, "host-mediated fs/write_text_file is disabled"),
            Self::Session => (-32001, "missing or mismatched active sessionId"),
            Self::Replay => (-32001, "replayed or excessive RPC request id"),
            Self::Policy => (-32001, "write denied by host policy"),
            Self::Invalid => (-32602, "invalid write parameters or content"),
            Self::Busy => (-32005, "workspace is locked by another write"),
            Self::Conflict => (-32006, "target file changed during confirmation"),
            Self::Denied => (-32001, "write rejected by user"),
            Self::Cancelled => (-32007, "write cancelled"),
            Self::Timeout => (-32008, "write approval timed out"),
            Self::Snapshot if gate_blocked => (
                -32009,
                "previous write checkpoint is unconfirmed; further writes are blocked",
            ),
            Self::Snapshot => (-32006, "failed to create verified checkpoint snapshot"),
            Self::Io => (-32008, "failed to write file"),
        }
    }
}

/// Per-turn state guarding all host-mediated ACP RPCs and writes.
#[derive(Debug)]
pub(super) struct WriteGate {
    seen: HashSet<RpcId>,
    seen_overflow: bool,
    blocked: bool,
    denied: HashSet<(PathBuf, Rev, Digest)>,
    in_flight: bool,
}

impl WriteGate {
    pub(super) fn new() -> Self {
        Self {
            seen: HashSet::new(),
            seen_overflow: false,
            blocked: false,
            denied: HashSet::new(),
            in_flight: false,
        }
    }

    pub(super) fn is_blocked(&self) -> bool {
        self.blocked
    }

    pub(super) fn seen_overflow(&self) -> bool {
        self.seen_overflow
    }

    /// Registers an incoming host RPC id for replay protection and the 256-id per-turn cap.
    pub(super) fn record_rpc_id(&mut self, id: &RpcId) -> Result<(), WriteReject> {
        if self.seen.contains(id) {
            return Err(WriteReject::Replay);
        }
        if self.seen.len() >= MAX_SEEN_RPC_IDS {
            self.seen_overflow = true;
            return Err(WriteReject::Replay);
        }
        self.seen.insert(id.clone());
        Ok(())
    }

    /// Validates scope, policy, path safety, revision, and exact final bytes without writing.
    pub(super) fn prepare(
        &mut self,
        host: &AcpHostContext<'_>,
        active_sid: &str,
        turn_id: u64,
        rpc_id: RpcId,
        params: &Value,
    ) -> Result<PreparedWrite, WriteReject> {
        if self.blocked {
            return Err(WriteReject::Snapshot);
        }
        if host.capabilities.write != CapabilityEnforcement::HostMediated {
            return Err(WriteReject::Disabled);
        }
        if active_sid.is_empty()
            || params.get("sessionId").and_then(Value::as_str) != Some(active_sid)
        {
            return Err(WriteReject::Session);
        }
        let (Some(jail), Some(_storage), Some(_write_lock), Some(_lock_dir)) =
            (host.jail, host.storage, host.write_lock, host.lock_dir)
        else {
            return Err(WriteReject::Disabled);
        };
        if self.in_flight {
            return Err(WriteReject::Busy);
        }
        self.record_rpc_id(&rpc_id)?;

        let raw_path = params
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(WriteReject::Invalid)?;
        let incoming_content = params
            .get("content")
            .and_then(Value::as_str)
            .ok_or(WriteReject::Invalid)?;
        if incoming_content.len() > MAX_HOST_WRITE_BYTES || incoming_content.contains('\0') {
            return Err(WriteReject::Invalid);
        }

        let empty_grants = SessionGrants::new();
        if matches!(
            evaluate_tool_policy(ToolKind::Write, raw_path, &empty_grants),
            ApprovalDecision::Deny(_)
        ) {
            return Err(WriteReject::Policy);
        }

        let (resolved, rel, rel_display) = resolve_safe_write_target(jail, raw_path)?;
        if matches!(
            evaluate_tool_policy(ToolKind::Write, &rel_display, &empty_grants),
            ApprovalDecision::Deny(_)
        ) {
            return Err(WriteReject::Policy);
        }

        let parent = resolved.parent().ok_or(WriteReject::Invalid)?;
        let parent_meta = fs::symlink_metadata(parent).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                WriteReject::Invalid
            } else {
                WriteReject::Io
            }
        })?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(WriteReject::Policy);
        }

        let (rev, old_text, existed) = match fs::symlink_metadata(&resolved) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(WriteReject::Policy);
                }
                if meta.len() > MAX_HOST_WRITE_BYTES as u64 {
                    return Err(WriteReject::Invalid);
                }
                let raw_bytes = fs::read(&resolved).map_err(|_| WriteReject::Io)?;
                if raw_bytes.len() > MAX_HOST_WRITE_BYTES || raw_bytes.contains(&0) {
                    return Err(WriteReject::Invalid);
                }
                let text = std::str::from_utf8(&raw_bytes)
                    .map_err(|_| WriteReject::Invalid)?
                    .to_owned();
                (Rev::Present(digest_bytes(&raw_bytes)), text, true)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                (Rev::Missing, String::new(), false)
            }
            Err(_) => return Err(WriteReject::Io),
        };

        let final_text = format_target_content(existed, &old_text, incoming_content);
        let bytes = final_text.as_bytes().to_vec();
        if bytes.len() > MAX_HOST_WRITE_BYTES {
            return Err(WriteReject::Invalid);
        }
        let new_sha256 = digest_bytes(&bytes);
        let no_change = matches!(rev, Rev::Present(orig) if orig == new_sha256);

        let binding = WriteBinding {
            session_id: host.session_id,
            acp_session_id: active_sid.to_owned(),
            turn_id,
            request_id: rpc_id,
            canonical_path: resolved,
            rev,
            new_sha256,
        };

        if !no_change && self.denied.contains(&(binding.canonical_path.clone(), rev, new_sha256)) {
            return Err(WriteReject::Denied);
        }

        let (diff, line_counts) = if no_change {
            (
                DiffPayload {
                    path: rel_display.clone(),
                    unified_diff: String::new(),
                    added: 0,
                    removed: 0,
                },
                (0, 0),
            )
        } else {
            build_exact_diff(&rel_display, existed, &old_text, &final_text)?
        };

        Ok(PreparedWrite {
            binding,
            rel,
            rel_display,
            bytes,
            diff,
            line_counts,
            no_change,
        })
    }

    /// Requests explicit single-write confirmation via `AgentEvent::ApprovalRequired`.
    ///
    /// Never holds a `WriteLease` and never accepts session-wide approval for `acp_write`.
    pub(super) async fn approve(
        &mut self,
        item: &PreparedWrite,
        step_id: i64,
        events: &mpsc::Sender<AgentEvent>,
        cancel: Option<&Cancellation>,
        deadline: tokio::time::Instant,
    ) -> Result<WritePermit, WriteReject> {
        if self.blocked {
            return Err(WriteReject::Snapshot);
        }
        if item.no_change {
            return Err(WriteReject::Invalid);
        }
        if self.denied.contains(&item.deny_key()) {
            return Err(WriteReject::Denied);
        }
        if cancel.is_some_and(Cancellation::is_cancelled) {
            return Err(WriteReject::Cancelled);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(WriteReject::Timeout);
        }

        self.in_flight = true;
        let result = self
            .approve_inner(item, step_id, events, cancel, deadline)
            .await;
        self.in_flight = false;
        result
    }

    async fn approve_inner(
        &mut self,
        item: &PreparedWrite,
        step_id: i64,
        events: &mpsc::Sender<AgentEvent>,
        cancel: Option<&Cancellation>,
        deadline: tokio::time::Instant,
    ) -> Result<WritePermit, WriteReject> {
        let (reply_tx, reply_rx) = oneshot::channel::<ApprovalChoice>();
        let preview = format!(
            "Внешний движок запрашивает разовую запись файла `{}` (+{} / -{}).",
            item.rel_display, item.diff.added, item.diff.removed
        );
        let event = AgentEvent::ApprovalRequired {
            step_id,
            call_id: format!("acp-write-{}", step_id),
            tool_name: "acp_write".to_owned(),
            request: ApprovalRequest {
                tool: "acp_write",
                kind: ToolKind::Write,
                target: item.rel_display.clone(),
                preview,
                diff: Some(item.diff.clone()),
                one_shot_only: true,
            },
            reply: reply_tx,
        };

        let send_res = tokio::select! {
            biased;
            _ = wait_for_cancel(cancel) => return Err(WriteReject::Cancelled),
            _ = tokio::time::sleep_until(deadline) => return Err(WriteReject::Timeout),
            res = events.send(event) => res,
        };
        if send_res.is_err() {
            return Err(WriteReject::Cancelled);
        }

        let recv_res = tokio::select! {
            biased;
            _ = wait_for_cancel(cancel) => return Err(WriteReject::Cancelled),
            _ = tokio::time::sleep_until(deadline) => return Err(WriteReject::Timeout),
            res = reply_rx => res,
        };

        let choice = recv_res.map_err(|_| WriteReject::Cancelled)?;
        if cancel.is_some_and(Cancellation::is_cancelled) {
            return Err(WriteReject::Cancelled);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(WriteReject::Timeout);
        }

        match choice {
            ApprovalChoice::ApproveOnce => Ok(WritePermit {
                binding: item.binding.clone(),
                expires: deadline,
            }),
            ApprovalChoice::ApproveForSession => {
                self.denied.insert(item.deny_key());
                Err(WriteReject::Policy)
            }
            ApprovalChoice::Deny => {
                self.denied.insert(item.deny_key());
                Err(WriteReject::Denied)
            }
        }
    }

    /// Consumes `permit`, acquires `WriteLease`, re-verifies invariants, stages via
    /// private `create_new` temp file + `sync_all`, commits, and runs checked post-write
    /// recording.
    pub(super) fn commit(
        &mut self,
        host: &AcpHostContext<'_>,
        step_id: i64,
        item: PreparedWrite,
        permit: WritePermit,
        change_set_id: &str,
    ) -> WriteResult {
        let WritePermit { binding, expires } = permit;
        if binding != item.binding {
            return WriteResult::Rejected(WriteReject::Invalid);
        }
        if tokio::time::Instant::now() >= expires {
            return WriteResult::Rejected(WriteReject::Timeout);
        }
        if host.cancellation.is_some_and(Cancellation::is_cancelled) {
            return WriteResult::Rejected(WriteReject::Cancelled);
        }
        if self.blocked {
            return WriteResult::Rejected(WriteReject::Snapshot);
        }
        if host.capabilities.write != CapabilityEnforcement::HostMediated {
            return WriteResult::Rejected(WriteReject::Disabled);
        }
        if host.session_id != binding.session_id {
            return WriteResult::Rejected(WriteReject::Session);
        }
        let (Some(jail), Some(storage), Some(write_lock), Some(lock_dir)) =
            (host.jail, host.storage, host.write_lock, host.lock_dir)
        else {
            return WriteResult::Rejected(WriteReject::Disabled);
        };

        let _lease = match write_lock.try_acquire(jail, lock_dir) {
            Ok(lease) => lease,
            Err(_) => return WriteResult::Rejected(WriteReject::Busy),
        };

        let empty_grants = SessionGrants::new();
        if matches!(
            evaluate_tool_policy(ToolKind::Write, &item.rel_display, &empty_grants),
            ApprovalDecision::Deny(_)
        ) {
            return WriteResult::Rejected(WriteReject::Policy);
        }
        let (resolved, _, re_rel_display) = match resolve_safe_write_target(jail, &item.rel_display)
        {
            Ok(parts) => parts,
            Err(reject) => return WriteResult::Rejected(reject),
        };
        if matches!(
            evaluate_tool_policy(ToolKind::Write, &re_rel_display, &empty_grants),
            ApprovalDecision::Deny(_)
        ) {
            return WriteResult::Rejected(WriteReject::Policy);
        }
        if resolved != binding.canonical_path {
            return WriteResult::Rejected(WriteReject::Conflict);
        }
        let Some(parent) = resolved.parent() else {
            return WriteResult::Rejected(WriteReject::Invalid);
        };
        match fs::symlink_metadata(parent) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
            _ => return WriteResult::Rejected(WriteReject::Conflict),
        }

        if digest_bytes(&item.bytes) != binding.new_sha256 {
            return WriteResult::Rejected(WriteReject::Invalid);
        }

        let current_rev = match read_current_rev(&resolved) {
            Ok(rev) => rev,
            Err(reject) => return WriteResult::Rejected(reject),
        };
        if current_rev != binding.rev {
            return WriteResult::Rejected(WriteReject::Conflict);
        }
        if matches!(current_rev, Rev::Present(orig) if orig == binding.new_sha256) {
            return WriteResult::NoChange;
        }

        let checkpoint_id = match CheckpointManager::snapshot_before_write(
            storage,
            jail,
            host.session_id,
            step_id,
            format!("ACP write: {}", item.rel_display),
            [&item.rel],
        ) {
            Ok(id) => id,
            Err(_) => return WriteResult::Rejected(WriteReject::Snapshot),
        };

        if !matches!(
            storage.set_checkpoint_change_set(checkpoint_id, change_set_id),
            Ok(true)
        ) {
            let _ = storage.delete_checkpoint(checkpoint_id);
            return WriteResult::Rejected(WriteReject::Snapshot);
        }

        if !verify_snapshot_matches_rev(storage, checkpoint_id, binding.rev) {
            let _ = storage.delete_checkpoint(checkpoint_id);
            return WriteResult::Rejected(WriteReject::Snapshot);
        }

        if host.cancellation.is_some_and(Cancellation::is_cancelled) {
            let _ = storage.delete_checkpoint(checkpoint_id);
            return WriteResult::Rejected(WriteReject::Cancelled);
        }

        let tmp_path = match create_private_temp_file(parent, &item.bytes) {
            Ok(path) => path,
            Err(_) => {
                let _ = storage.delete_checkpoint(checkpoint_id);
                return WriteResult::Rejected(WriteReject::Io);
            }
        };

        // Final re-check immediately prior to irreversible replacement.
        if host.cancellation.is_some_and(Cancellation::is_cancelled) {
            let _ = fs::remove_file(&tmp_path);
            let _ = storage.delete_checkpoint(checkpoint_id);
            return WriteResult::Rejected(WriteReject::Cancelled);
        }

        match commit_temp_to_target(&tmp_path, &resolved, binding.rev) {
            Ok(()) => {}
            Err(reject) => {
                let _ = fs::remove_file(&tmp_path);
                let _ = storage.delete_checkpoint(checkpoint_id);
                return WriteResult::Rejected(reject);
            }
        }

        // Past irreversible write: always complete checked post-write recording even if cancelled.
        match CheckpointManager::record_after_write_checked(
            storage,
            jail,
            checkpoint_id,
            &item.rel,
            binding.new_sha256,
            item.line_counts,
        ) {
            Ok(()) => WriteResult::Applied { checkpoint_id },
            Err(_) => {
                self.blocked = true;
                WriteResult::Unconfirmed { checkpoint_id }
            }
        }
    }
}

#[cfg(test)]
impl WriteGate {
    fn issue_test_permit(&self, item: &PreparedWrite, ttl: Duration) -> WritePermit {
        WritePermit {
            binding: item.binding.clone(),
            expires: tokio::time::Instant::now() + ttl,
        }
    }
}

pub(super) async fn wait_for_cancel(cancel: Option<&Cancellation>) {
    if let Some(cancel) = cancel {
        cancel.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

pub(super) fn resolve_safe_write_target(
    jail: &WorkspaceJail,
    raw_path: &str,
) -> Result<(PathBuf, PathBuf, String), WriteReject> {
    if raw_path.trim().is_empty() || raw_path.contains('\0') {
        return Err(WriteReject::Invalid);
    }
    if has_symlink_in_raw_prefix(jail.root(), Path::new(raw_path))? {
        return Err(WriteReject::Policy);
    }
    let resolved = jail.resolve(raw_path).map_err(|_| WriteReject::Policy)?;
    let rel = resolved
        .strip_prefix(jail.root())
        .map_err(|_| WriteReject::Policy)?
        .to_path_buf();
    if rel.as_os_str().is_empty() {
        return Err(WriteReject::Invalid);
    }
    if has_symlink_below_root(jail.root(), &rel)? {
        return Err(WriteReject::Policy);
    }
    let rel_display = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    if rel_display.is_empty() {
        return Err(WriteReject::Invalid);
    }
    Ok((resolved, rel, rel_display))
}

fn has_symlink_in_raw_prefix(jail_root: &Path, candidate: &Path) -> Result<bool, WriteReject> {
    let base = if candidate.is_absolute() {
        match candidate.strip_prefix(jail_root) {
            Ok(rel) => rel,
            Err(_) => return Ok(false),
        }
    } else {
        candidate
    };
    let mut cur = jail_root.to_path_buf();
    for comp in base.components() {
        match comp {
            Component::CurDir => continue,
            Component::ParentDir => {
                if !cur.pop() || !cur.starts_with(jail_root) {
                    return Ok(false);
                }
                continue;
            }
            Component::Normal(part) => cur.push(part),
            Component::Prefix(_) | Component::RootDir => return Ok(false),
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Ok(true);
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => break,
            Err(_) => return Err(WriteReject::Io),
        }
    }
    Ok(false)
}

fn has_symlink_below_root(jail_root: &Path, rel: &Path) -> Result<bool, WriteReject> {
    let mut cur = jail_root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Ok(true);
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => break,
            Err(_) => return Err(WriteReject::Io),
        }
    }
    Ok(false)
}

fn format_target_content(existed: bool, old_text: &str, incoming: &str) -> String {
    if !existed {
        return incoming.to_owned();
    }
    let has_bom = old_text.starts_with('\u{feff}');
    let ending = detect_line_endings(old_text);
    let mut formatted = match ending {
        LineEnding::Crlf => restore_line_endings(incoming, LineEnding::Crlf),
        LineEnding::Lf => restore_line_endings(incoming, LineEnding::Lf),
    };
    if has_bom && !formatted.starts_with('\u{feff}') {
        formatted.insert(0, '\u{feff}');
    }
    formatted
}

fn build_exact_diff(
    rel_display: &str,
    existed: bool,
    old_text: &str,
    new_text: &str,
) -> Result<(DiffPayload, (u32, u32)), WriteReject> {
    let old_header = if existed {
        format!("a/{rel_display}")
    } else {
        "/dev/null".to_owned()
    };
    let new_header = format!("b/{rel_display}");
    let text_diff = TextDiff::from_lines(old_text, new_text);
    let mut added = 0usize;
    let mut removed = 0usize;
    for change in text_diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Insert => added = added.saturating_add(1),
            similar::ChangeTag::Delete => removed = removed.saturating_add(1),
            similar::ChangeTag::Equal => {}
        }
    }
    let mut unified = text_diff.unified_diff();
    unified.context_radius(3);
    unified.header(&old_header, &new_header);
    let mut rendered = unified.to_string();
    if !existed && rendered.is_empty() {
        rendered = format!("--- {old_header}\n+++ {new_header}\n@@ -0,0 +0,0 @@\n");
    }
    if rendered.len() > MAX_DIFF_BYTES {
        return Err(WriteReject::Invalid);
    }
    let counts = (
        u32::try_from(added).unwrap_or(u32::MAX),
        u32::try_from(removed).unwrap_or(u32::MAX),
    );
    Ok((
        DiffPayload {
            path: rel_display.to_owned(),
            unified_diff: rendered,
            added,
            removed,
        },
        counts,
    ))
}

fn read_current_rev(resolved: &Path) -> Result<Rev, WriteReject> {
    match fs::symlink_metadata(resolved) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(WriteReject::Conflict);
            }
            let bytes = fs::read(resolved).map_err(|_| WriteReject::Io)?;
            Ok(Rev::Present(digest_bytes(&bytes)))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(Rev::Missing),
        Err(_) => Err(WriteReject::Io),
    }
}

fn verify_snapshot_matches_rev(
    storage: &crate::storage::Storage,
    checkpoint_id: i64,
    expected_rev: Rev,
) -> bool {
    let Ok(files) = storage.list_checkpoint_files(checkpoint_id) else {
        return false;
    };
    let [file] = files.as_slice() else {
        return false;
    };
    match expected_rev {
        Rev::Missing => !file.existed && file.content_blob.is_none(),
        Rev::Present(expected) => {
            if !file.existed {
                return false;
            }
            let Some(blob) = file.content_blob.as_deref() else {
                return false;
            };
            digest_bytes(blob) == expected
        }
    }
}

fn create_private_temp_file(parent: &Path, content: &[u8]) -> Result<PathBuf, std::io::Error> {
    for _ in 0..128 {
        let seq = WRITE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent.join(format!(
            ".hubneuro-acp-{}-{seq}.tmp",
            std::process::id()
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&temp_path) {
            Ok(mut file) => {
                let res = file
                    .write_all(content)
                    .and_then(|_| file.flush())
                    .and_then(|_| file.sync_all());
                if let Err(err) = res {
                    let _ = fs::remove_file(&temp_path);
                    return Err(err);
                }
                return Ok(temp_path);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::new(
        ErrorKind::AlreadyExists,
        "could not allocate private temporary file",
    ))
}

fn commit_temp_to_target(
    tmp_path: &Path,
    resolved: &Path,
    expected_rev: Rev,
) -> Result<(), WriteReject> {
    match expected_rev {
        Rev::Missing => {
            if !matches!(fs::symlink_metadata(resolved), Err(e) if e.kind() == ErrorKind::NotFound)
            {
                return Err(WriteReject::Conflict);
            }
            match fs::hard_link(tmp_path, resolved) {
                Ok(()) => {
                    let _ = fs::remove_file(tmp_path);
                    Ok(())
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => Err(WriteReject::Conflict),
                Err(err) if err.kind() == ErrorKind::Unsupported => {
                    if !matches!(fs::symlink_metadata(resolved), Err(e) if e.kind() == ErrorKind::NotFound)
                    {
                        return Err(WriteReject::Conflict);
                    }
                    fs::rename(tmp_path, resolved).map_err(|_| WriteReject::Io)
                }
                Err(_) => Err(WriteReject::Io),
            }
        }
        Rev::Present(expected) => {
            let cur = read_current_rev(resolved)?;
            if cur != Rev::Present(expected) {
                return Err(WriteReject::Conflict);
            }
            fs::rename(tmp_path, resolved).map_err(|_| WriteReject::Io)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::PerFolderWriteLock;
    use crate::storage::Storage;
    use serde_json::json;

    struct TestEnv {
        root: PathBuf,
        workspace: PathBuf,
        lock_dir: PathBuf,
        jail: WorkspaceJail,
        storage: Storage,
        write_lock: PerFolderWriteLock,
        session_id: i64,
    }

    impl TestEnv {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "hubneuro-acp-wg-{name}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let workspace = root.join("папка проекта");
            let lock_dir = root.join("locks");
            fs::create_dir_all(&workspace).expect("workspace");
            fs::create_dir_all(&lock_dir).expect("locks");
            let jail = WorkspaceJail::new(&workspace).expect("jail");
            let storage = Storage::in_memory().expect("storage");
            let session_id = storage
                .create_session("wg", &workspace.to_string_lossy(), "Code", "model")
                .expect("session");
            Self {
                root,
                workspace,
                lock_dir,
                jail,
                storage,
                write_lock: PerFolderWriteLock::new(),
                session_id,
            }
        }

        fn host(&self, write_cap: CapabilityEnforcement) -> AcpHostContext<'_> {
            AcpHostContext {
                jail: Some(&self.jail),
                storage: Some(&self.storage),
                write_lock: Some(&self.write_lock),
                lock_dir: Some(&self.lock_dir),
                session_id: self.session_id,
                capabilities: super::super::manifest::ExternalCapabilities {
                    read: CapabilityEnforcement::HostMediated,
                    write: write_cap,
                    terminal: CapabilityEnforcement::Disabled,
                    network: CapabilityEnforcement::Disabled,
                },
                cancellation: None,
                approval_timeout: Some(Duration::from_secs(2)),
            }
        }
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn missing_and_empty_existing_file_have_distinct_revs() {
        let env = TestEnv::new("missing-vs-empty");
        let mut gate = WriteGate::new();
        let host = env.host(CapabilityEnforcement::HostMediated);
        let p_missing = gate
            .prepare(
                &host,
                "s1",
                1,
                RpcId::Number(1),
                &json!({"sessionId": "s1", "path": "новый файл.txt", "content": ""}),
            )
            .expect("prepare missing");
        assert_eq!(p_missing.binding.rev, Rev::Missing);
        assert!(!p_missing.is_no_change());

        fs::write(env.workspace.join("пустой.txt"), b"").expect("write empty");
        let p_empty = gate
            .prepare(
                &host,
                "s1",
                1,
                RpcId::Number(2),
                &json!({"sessionId": "s1", "path": "пустой.txt", "content": ""}),
            )
            .expect("prepare empty");
        assert_eq!(p_empty.binding.rev, Rev::Present(digest_bytes(b"")));
        assert_ne!(p_missing.binding.rev, p_empty.binding.rev);
        assert!(p_empty.is_no_change());
    }

    #[test]
    fn denies_sensitive_policy_disabled_cap_replay_and_mismatched_session() {
        let env = TestEnv::new("policy-replay");
        let mut gate = WriteGate::new();
        let disabled = env.host(CapabilityEnforcement::Disabled);
        assert_eq!(
            gate.prepare(
                &disabled,
                "s1",
                1,
                RpcId::Number(1),
                &json!({"sessionId": "s1", "path": "a.txt", "content": "x"}),
            )
            .unwrap_err(),
            WriteReject::Disabled
        );

        let host = env.host(CapabilityEnforcement::HostMediated);
        assert_eq!(
            gate.prepare(
                &host,
                "s1",
                1,
                RpcId::Number(1),
                &json!({"path": "a.txt", "content": "x"}),
            )
            .unwrap_err(),
            WriteReject::Session
        );
        assert_eq!(
            gate.prepare(
                &host,
                "s1",
                1,
                RpcId::Number(1),
                &json!({"sessionId": "s1", "path": ".env", "content": "SECRET=1"}),
            )
            .unwrap_err(),
            WriteReject::Policy
        );
        assert_eq!(
            gate.prepare(
                &host,
                "s1",
                1,
                RpcId::Number(1),
                &json!({"sessionId": "s1", "path": "a.txt", "content": "ok"}),
            )
            .unwrap_err(),
            WriteReject::Replay
        );
        assert_eq!(
            gate.prepare(
                &host,
                "s1",
                1,
                RpcId::Text("txt-1".to_owned()),
                &json!({"sessionId": "s1", "path": "../escape.txt", "content": "x"}),
            )
            .unwrap_err(),
            WriteReject::Policy
        );
    }

    #[test]
    fn preserves_bom_and_crlf_and_detects_noop() {
        let env = TestEnv::new("bom-crlf");
        let target = env.workspace.join("заметка.txt");
        let original = "\u{feff}строка1\r\nстрока2\r\n";
        fs::write(&target, original.as_bytes()).expect("write original");

        let mut gate = WriteGate::new();
        let host = env.host(CapabilityEnforcement::HostMediated);
        let noop = gate
            .prepare(
                &host,
                "s1",
                1,
                RpcId::Number(1),
                &json!({"sessionId": "s1", "path": "заметка.txt", "content": "строка1\nстрока2\n"}),
            )
            .expect("prepare noop");
        assert!(noop.is_no_change());

        let changed = gate
            .prepare(
                &host,
                "s1",
                1,
                RpcId::Number(2),
                &json!({"sessionId": "s1", "path": "заметка.txt", "content": "строка1\nизменено\n"}),
            )
            .expect("prepare changed");
        let expected = "\u{feff}строка1\r\nизменено\r\n".as_bytes();
        assert_eq!(changed.bytes, expected);
        assert_eq!(changed.binding.new_sha256, digest_bytes(expected));
        assert_eq!(
            crate::security::digest_to_hex(&changed.binding.new_sha256).len(),
            64
        );
    }

    #[test]
    fn commit_rejects_tampered_binding_and_expired_permit() {
        let env = TestEnv::new("binding-expired");
        let mut gate = WriteGate::new();
        let host = env.host(CapabilityEnforcement::HostMediated);
        let item_a = gate
            .prepare(
                &host,
                "s1",
                1,
                RpcId::Number(1),
                &json!({"sessionId": "s1", "path": "a.txt", "content": "hello\n"}),
            )
            .expect("prepare a");
        let item_b = gate
            .prepare(
                &host,
                "s1",
                1,
                RpcId::Number(2),
                &json!({"sessionId": "s1", "path": "b.txt", "content": "world\n"}),
            )
            .expect("prepare b");

        // Swapped permit binding must be rejected with zero writes.
        let wrong_permit = gate.issue_test_permit(&item_b, Duration::from_secs(5));
        assert_eq!(
            gate.commit(&host, 1, item_a, wrong_permit, "cs-1"),
            WriteResult::Rejected(WriteReject::Invalid)
        );
        assert!(!env.workspace.join("a.txt").exists());

        // Expired permit must be rejected with zero writes.
        let expired = WritePermit {
            binding: item_b.binding.clone(),
            expires: tokio::time::Instant::now()
                .checked_sub(Duration::from_secs(1))
                .expect("past instant"),
        };
        assert_eq!(
            gate.commit(&host, 2, item_b, expired, "cs-1"),
            WriteResult::Rejected(WriteReject::Timeout)
        );
        assert!(!env.workspace.join("b.txt").exists());
    }

    #[tokio::test]
    async fn approve_rejects_session_approval_and_suppresses_denied_target() {
        let env = TestEnv::new("approve-policy");
        let mut gate = WriteGate::new();
        let host = env.host(CapabilityEnforcement::HostMediated);
        let item = gate
            .prepare(
                &host,
                "s1",
                1,
                RpcId::Number(1),
                &json!({"sessionId": "s1", "path": "a.txt", "content": "hello\n"}),
            )
            .expect("prepare");
        let (tx, mut rx) = mpsc::channel(4);
        let responder = tokio::spawn(async move {
            let ev = rx.recv().await.expect("event");
            if let AgentEvent::ApprovalRequired {
                tool_name,
                request,
                reply,
                ..
            } = ev
            {
                assert_eq!(tool_name, "acp_write");
                assert_eq!(request.tool, "acp_write");
                assert!(request.diff.is_some());
                let _ = reply.send(ApprovalChoice::ApproveForSession);
            } else {
                panic!("unexpected event: {ev:?}");
            }
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let err = gate
            .approve(&item, 1, &tx, None, deadline)
            .await
            .unwrap_err();
        responder.await.expect("responder");
        assert_eq!(err, WriteReject::Policy);

        // Repeat with different RPC id targeting same (path, rev, new_sha256) is suppressed.
        let repeat_err = gate
            .prepare(
                &host,
                "s1",
                1,
                RpcId::Number(2),
                &json!({"sessionId": "s1", "path": "a.txt", "content": "hello\n"}),
            )
            .unwrap_err();
        assert_eq!(repeat_err, WriteReject::Denied);
    }

    #[test]
    fn unreadable_source_returns_io_without_creating_diff() {
        let env = TestEnv::new("unreadable");
        let dir_path = env.workspace.join("subdir");
        fs::create_dir_all(&dir_path).expect("dir");
        let mut gate = WriteGate::new();
        let host = env.host(CapabilityEnforcement::HostMediated);
        assert_eq!(
            gate.prepare(
                &host,
                "s1",
                1,
                RpcId::Number(1),
                &json!({"sessionId": "s1", "path": "subdir", "content": "text"}),
            )
            .unwrap_err(),
            WriteReject::Policy
        );

        let bin_path = env.workspace.join("binary.bin");
        fs::write(&bin_path, b"\x00\x01\xff\xfe").expect("write bin");
        assert_eq!(
            gate.prepare(
                &host,
                "s1",
                1,
                RpcId::Number(2),
                &json!({"sessionId": "s1", "path": "binary.bin", "content": "text"}),
            )
            .unwrap_err(),
            WriteReject::Invalid
        );
    }
}
