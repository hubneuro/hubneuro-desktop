//! Safe, bounded process-tree termination without `unsafe_code`.

use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::process::{Child, Command};

use crate::diagnostics::{DiagEvent, DiagHandle, OperationId, ProcessStopFields, StopReasonKind};

const STOP_HELPER_TIMEOUT: Duration = Duration::from_secs(2);
const FINAL_REAP_TIMEOUT: Duration = Duration::from_secs(2);

/// Result of attempting to stop a spawned child process tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopResult {
    /// Process exited cleanly after a graceful signal (or had already exited).
    Reaped,
    /// Process required forced termination and was reaped within the bounded deadline.
    Forced,
    /// Termination or reap could not be confirmed within bounded timeouts.
    Unconfirmed,
}

/// Owned child process handle paired with its Unix process-group ID when available.
pub struct ProcessTree {
    child: Child,
    group_id: Option<u32>,
}

impl ProcessTree {
    /// Wrap a spawned child created with `process_group(0)` on Unix.
    pub fn new(child: Child) -> Self {
        let group_id = child.id();
        Self { child, group_id }
    }

    /// Borrow the underlying `tokio::process::Child`.
    pub fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Return the tracked OS process ID while the child is still alive.
    pub fn id(&self) -> Option<u32> {
        self.child.id()
    }

    /// Return the tracked group ID (Unix `pgid == initial pid`).
    pub fn group_id(&self) -> Option<u32> {
        self.group_id
    }

    /// Consume the handle and wait for exit.
    pub async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.child.wait().await
    }

    /// Non-blocking check for whether the root process has already exited.
    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }
}

/// Stop a process tree and emit a typed [`DiagEvent::ProcessStopped`] record when `diag` is set.
pub async fn stop_tree_with_diag(
    tree: &mut ProcessTree,
    grace: Duration,
    reason: StopReasonKind,
    diag: Option<&DiagHandle>,
    turn_id: Option<u64>,
    corr_id: Option<OperationId>,
) -> StopResult {
    let started = Instant::now();
    let result = stop_tree(tree, grace).await;
    if let Some(handle) = diag {
        let (root_reaped, tree_confirmed) = match result {
            StopResult::Reaped | StopResult::Forced => (true, true),
            StopResult::Unconfirmed => (matches!(tree.try_wait(), Ok(Some(_))), false),
        };
        handle.emit(
            turn_id,
            corr_id,
            DiagEvent::ProcessStopped(ProcessStopFields {
                reason,
                root_reaped,
                tree_confirmed,
                duration_ms: started
                    .elapsed()
                    .as_millis()
                    .min(u128::from(u64::MAX)) as u64,
            }),
        );
    }
    result
}

/// Stop a process tree gracefully (when supported), then forcibly, with bounded waits.
///
/// On Unix, signals target the dedicated process group created with `process_group(0)`.
/// On Windows (under `#![forbid(unsafe_code)]`), runs bounded `taskkill /T /F` and reports
/// `StopResult::Unconfirmed` if termination cannot be verified within the timeout.
pub async fn stop_tree(tree: &mut ProcessTree, grace: Duration) -> StopResult {
    if matches!(tree.try_wait(), Ok(Some(_))) {
        return StopResult::Reaped;
    }

    let capped_grace = grace.min(Duration::from_secs(5));

    #[cfg(unix)]
    {
        let mut signaled = false;
        if let Some(pgid) = tree.group_id {
            signaled |= run_bounded_kill(&["-TERM", "--", &format!("-{pgid}")], STOP_HELPER_TIMEOUT).await;
        }
        if wait_for_exit(tree, capped_grace).await && signaled {
            return StopResult::Reaped;
        }
        if let Some(pgid) = tree.group_id {
            signaled |= run_bounded_kill(&["-KILL", "--", &format!("-{pgid}")], STOP_HELPER_TIMEOUT).await;
        }
        let _ = tree.child.kill().await;
        if wait_for_exit(tree, FINAL_REAP_TIMEOUT).await && signaled {
            StopResult::Forced
        } else {
            StopResult::Unconfirmed
        }
    }

    #[cfg(windows)]
    {
        let _ = capped_grace;
        let killed_tree = if let Some(pid) = tree.group_id {
            run_bounded_taskkill(pid, STOP_HELPER_TIMEOUT).await
        } else {
            false
        };
        let _ = tree.child.kill().await;
        if wait_for_exit(tree, FINAL_REAP_TIMEOUT).await && killed_tree {
            StopResult::Forced
        } else {
            StopResult::Unconfirmed
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = capped_grace;
        let _ = tree.child.kill().await;
        if wait_for_exit(tree, FINAL_REAP_TIMEOUT).await {
            StopResult::Forced
        } else {
            StopResult::Unconfirmed
        }
    }
}

async fn wait_for_exit(tree: &mut ProcessTree, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        if matches!(tree.try_wait(), Ok(Some(_))) {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return matches!(tree.try_wait(), Ok(Some(_)));
        }
        let step = (deadline - now).min(Duration::from_millis(25));
        tokio::time::sleep(step).await;
    }
}

#[cfg(unix)]
fn trusted_unix_kill() -> Option<std::path::PathBuf> {
    for candidate in ["/usr/bin/kill", "/bin/kill"] {
        let path = std::path::PathBuf::from(candidate);
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.is_file()
            && !meta.file_type().is_symlink()
        {
            return Some(path);
        }
    }
    None
}

#[cfg(unix)]
async fn run_bounded_kill(args: &[&str], timeout: Duration) -> bool {
    let Some(kill_bin) = trusted_unix_kill() else {
        return false;
    };
    let mut cmd = Command::new(kill_bin);
    cmd.args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    match tokio::time::timeout(timeout, cmd.status()).await {
        Ok(Ok(status)) => status.success(),
        _ => false,
    }
}

#[cfg(windows)]
fn trusted_windows_taskkill() -> Option<std::path::PathBuf> {
    let root = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR"))?;
    let path = std::path::PathBuf::from(root)
        .join("System32")
        .join("taskkill.exe");
    (path.is_absolute() && path.is_file()).then_some(path)
}

#[cfg(windows)]
async fn run_bounded_taskkill(pid: u32, timeout: Duration) -> bool {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Some(taskkill_bin) = trusted_windows_taskkill() else {
        return false;
    };
    let mut cmd = Command::new(taskkill_bin);
    cmd.args(["/T", "/F", "/PID", &pid.to_string()])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .kill_on_drop(true);
    if let Some(root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        cmd.env("SystemRoot", &root);
        cmd.env("WINDIR", &root);
    }
    match tokio::time::timeout(timeout, cmd.status()).await {
        Ok(Ok(status)) => status.success(),
        _ => false,
    }
}
