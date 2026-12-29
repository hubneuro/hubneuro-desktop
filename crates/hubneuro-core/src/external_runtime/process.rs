//! Deadlock-free supervised child process transport without `unsafe`.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::tools::Cancellation;

use super::ExternalRuntimeError;
use super::consent::VerifiedExecutable;
use super::manifest::{ProfileMode, RuntimeManifest};

pub const MAX_STDOUT_FRAME_BYTES: usize = 1_048_576;
pub const STDERR_RING_CAPACITY: usize = 64 * 1024;
pub const MAX_INFLIGHT_RPC: usize = 64;
pub const CANCEL_GRACE_MS: u64 = 2_000;

const STDERR_READ_CHUNK_BYTES: usize = 8 * 1024;
const STDOUT_READ_CHUNK_BYTES: usize = 8 * 1024;

/// Strictly bounded ring buffer retaining only the most recent `capacity` bytes.
#[derive(Debug)]
pub struct StderrRingBuffer {
    buf: VecDeque<u8>,
    capacity: usize,
}

impl StderrRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(capacity.min(STDERR_RING_CAPACITY)),
            capacity,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Appends `bytes`, discarding oldest bytes immediately so memory stays capped.
    pub fn push_bytes(&mut self, bytes: &[u8]) {
        if self.capacity == 0 || bytes.is_empty() {
            return;
        }
        if bytes.len() >= self.capacity {
            self.buf.clear();
            let start = bytes.len() - self.capacity;
            self.buf.extend(&bytes[start..]);
            return;
        }
        let overflow = self.buf.len().saturating_add(bytes.len()).saturating_sub(self.capacity);
        for _ in 0..overflow {
            let _ = self.buf.pop_front();
        }
        self.buf.extend(bytes);
    }

    pub fn snapshot_bytes(&self) -> Vec<u8> {
        self.buf.iter().copied().collect()
    }

    pub fn snapshot_lossy(&self) -> String {
        let bytes = self.snapshot_bytes();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// Environment isolation and optional local proxy injection settings.
#[derive(Debug, Clone)]
pub struct ProcessEnvConfig {
    pub profile_mode: ProfileMode,
    pub isolated_profile_dir: PathBuf,
    pub proxy_url: Option<String>,
    pub proxy_token: Option<String>,
}

impl ProcessEnvConfig {
    pub fn isolated(isolated_profile_dir: impl Into<PathBuf>) -> Self {
        Self {
            profile_mode: ProfileMode::Isolated,
            isolated_profile_dir: isolated_profile_dir.into(),
            proxy_url: None,
            proxy_token: None,
        }
    }

    pub fn with_proxy(
        mut self,
        proxy_url: impl Into<String>,
        proxy_token: impl Into<String>,
    ) -> Self {
        self.proxy_url = Some(proxy_url.into());
        self.proxy_token = Some(proxy_token.into());
        self
    }

    /// Constructs the minimal allowlisted environment passed after `env_clear()`.
    ///
    /// Real API keys are never included; when configured, only the ephemeral
    /// local proxy URL and token are exposed.
    pub fn build_env(&self, executable: &Path) -> Vec<(OsString, OsString)> {
        let mut env: Vec<(OsString, OsString)> = Vec::new();
        let exe_dir = executable.parent().filter(|p| !p.as_os_str().is_empty());

        #[cfg(unix)]
        {
            let mut path_parts: Vec<PathBuf> = Vec::new();
            if let Some(dir) = exe_dir {
                path_parts.push(dir.to_path_buf());
            }
            for default_dir in ["/usr/local/bin", "/usr/bin", "/bin"] {
                path_parts.push(PathBuf::from(default_dir));
            }
            if let Ok(joined) = std::env::join_paths(path_parts) {
                env.push((OsString::from("PATH"), joined));
            }
            let lang = std::env::var_os("LANG").unwrap_or_else(|| OsString::from("C.UTF-8"));
            env.push((OsString::from("LANG"), lang));
            for key in ["LC_ALL", "TZ"] {
                if let Some(val) = std::env::var_os(key) {
                    env.push((OsString::from(key), val));
                }
            }
            match self.profile_mode {
                ProfileMode::Isolated => {
                    let root = &self.isolated_profile_dir;
                    env.push((OsString::from("HOME"), root.as_os_str().to_os_string()));
                    env.push((
                        OsString::from("TMPDIR"),
                        root.join("tmp").into_os_string(),
                    ));
                    env.push((
                        OsString::from("XDG_CONFIG_HOME"),
                        root.join("config").into_os_string(),
                    ));
                    env.push((
                        OsString::from("XDG_DATA_HOME"),
                        root.join("data").into_os_string(),
                    ));
                    env.push((
                        OsString::from("XDG_CACHE_HOME"),
                        root.join("cache").into_os_string(),
                    ));
                    env.push((
                        OsString::from("XDG_STATE_HOME"),
                        root.join("state").into_os_string(),
                    ));
                }
                ProfileMode::SystemOptIn => {
                    for key in [
                        "HOME",
                        "TMPDIR",
                        "USER",
                        "XDG_CONFIG_HOME",
                        "XDG_DATA_HOME",
                        "XDG_CACHE_HOME",
                        "XDG_STATE_HOME",
                    ] {
                        if let Some(val) = std::env::var_os(key) {
                            env.push((OsString::from(key), val));
                        }
                    }
                }
            }
        }

        #[cfg(windows)]
        {
            for key in ["SystemRoot", "WINDIR", "ComSpec", "SystemDrive", "PATHEXT"] {
                if let Some(val) = std::env::var_os(key) {
                    env.push((OsString::from(key), val));
                }
            }
            let mut path_parts: Vec<PathBuf> = Vec::new();
            if let Some(dir) = exe_dir {
                path_parts.push(dir.to_path_buf());
            }
            if let Some(sys_root) = std::env::var_os("SystemRoot") {
                let sys_path = PathBuf::from(sys_root);
                path_parts.push(sys_path.join("System32"));
                path_parts.push(sys_path);
            }
            if let Ok(joined) = std::env::join_paths(path_parts) {
                env.push((OsString::from("PATH"), joined));
            }
            match self.profile_mode {
                ProfileMode::Isolated => {
                    let root = &self.isolated_profile_dir;
                    let tmp = root.join("tmp");
                    env.push((OsString::from("USERPROFILE"), root.as_os_str().to_os_string()));
                    env.push((
                        OsString::from("APPDATA"),
                        root.join("config").into_os_string(),
                    ));
                    env.push((
                        OsString::from("LOCALAPPDATA"),
                        root.join("data").into_os_string(),
                    ));
                    env.push((OsString::from("TEMP"), tmp.as_os_str().to_os_string()));
                    env.push((OsString::from("TMP"), tmp.into_os_string()));
                }
                ProfileMode::SystemOptIn => {
                    for key in ["USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"] {
                        if let Some(val) = std::env::var_os(key) {
                            env.push((OsString::from(key), val));
                        }
                    }
                }
            }
        }

        if let (Some(url), Some(token)) = (&self.proxy_url, &self.proxy_token)
            && !url.trim().is_empty()
            && !token.trim().is_empty()
        {
            let trimmed = url.trim().trim_end_matches('/');
            let openai_base = if trimmed.ends_with("/v1") {
                trimmed.to_owned()
            } else {
                format!("{trimmed}/v1")
            };
            env.push((OsString::from("HUBNEURO_PROXY_URL"), OsString::from(trimmed)));
            env.push((OsString::from("HUBNEURO_PROXY_TOKEN"), OsString::from(token)));
            env.push((OsString::from("OPENAI_BASE_URL"), OsString::from(openai_base)));
            env.push((OsString::from("OPENAI_API_KEY"), OsString::from(token)));
        }

        env
    }
}

enum StdinCommand {
    Line(String),
    Close,
}

enum StdoutEvent {
    Line(String),
    FrameTooLarge,
    IoError(String),
}

/// Supervised child process with independent stdout, stderr, and stdin tasks.
pub struct SupervisedProcess {
    child: Option<Child>,
    pid: Option<u32>,
    stdin_tx: mpsc::Sender<StdinCommand>,
    stdout_rx: mpsc::Receiver<StdoutEvent>,
    stderr_ring: Arc<Mutex<StderrRingBuffer>>,
    kill_tx: watch::Sender<bool>,
    stdout_task: Option<JoinHandle<()>>,
    stderr_task: Option<JoinHandle<()>>,
    stdin_task: Option<JoinHandle<()>>,
}

impl SupervisedProcess {
    /// Spawns a previously hash-verified executable with strict environment isolation
    /// and three independent async pipe tasks.
    pub fn spawn_verified(
        verified_exe: VerifiedExecutable,
        manifest: &RuntimeManifest,
        cwd: &Path,
        env_cfg: &ProcessEnvConfig,
    ) -> Result<Self, ExternalRuntimeError> {
        if env_cfg.profile_mode == ProfileMode::Isolated {
            for sub in ["", "tmp", "config", "data", "cache", "state"] {
                let target = if sub.is_empty() {
                    env_cfg.isolated_profile_dir.clone()
                } else {
                    env_cfg.isolated_profile_dir.join(sub)
                };
                fs::create_dir_all(&target)?;
            }
        }

        let mut cmd = Command::new(verified_exe.path());
        cmd.args(&manifest.args)
            .current_dir(cwd)
            .env_clear()
            .envs(env_cfg.build_env(verified_exe.path()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        // Keep `verified_exe` (and its open guard handle) alive through `spawn()`.
        let mut child = cmd.spawn().map_err(|err| ExternalRuntimeError::Io(err.to_string()))?;
        drop(verified_exe);

        let pid = child.id();
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| ExternalRuntimeError::Io("не удалось открыть stdin процесса".to_owned()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ExternalRuntimeError::Io("не удалось открыть stdout процесса".to_owned()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| ExternalRuntimeError::Io("не удалось открыть stderr процесса".to_owned()))?;

        let (kill_tx, kill_rx) = watch::channel(false);
        let (stdin_tx, stdin_rx) = mpsc::channel::<StdinCommand>(MAX_INFLIGHT_RPC);
        let (stdout_tx, stdout_rx) = mpsc::channel::<StdoutEvent>(MAX_INFLIGHT_RPC);
        let stderr_ring = Arc::new(Mutex::new(StderrRingBuffer::new(STDERR_RING_CAPACITY)));

        let stdout_task = tokio::spawn(run_stdout_reader(stdout, stdout_tx, kill_rx.clone()));
        let stderr_task = tokio::spawn(run_stderr_drainer(
            stderr,
            Arc::clone(&stderr_ring),
            kill_rx.clone(),
        ));
        let stdin_task = tokio::spawn(run_stdin_writer(stdin, stdin_rx, kill_rx));

        Ok(Self {
            child: Some(child),
            pid,
            stdin_tx,
            stdout_rx,
            stderr_ring,
            kill_tx,
            stdout_task: Some(stdout_task),
            stderr_task: Some(stderr_task),
            stdin_task: Some(stdin_task),
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Sends one newline-terminated UTF-8 frame to the child process.
    pub async fn send_line(&self, line: impl Into<String>) -> Result<(), ExternalRuntimeError> {
        self.stdin_tx
            .send(StdinCommand::Line(line.into()))
            .await
            .map_err(|_| ExternalRuntimeError::ProcessExited {
                code: None,
                stderr_tail: self.stderr_snapshot(),
            })
    }

    /// Sends one newline-terminated UTF-8 frame with a bounded timeout.
    pub async fn send_line_with_timeout(
        &self,
        line: impl Into<String>,
        timeout: Duration,
    ) -> Result<(), ExternalRuntimeError> {
        match tokio::time::timeout(timeout, self.stdin_tx.send(StdinCommand::Line(line.into()))).await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(ExternalRuntimeError::ProcessExited {
                code: None,
                stderr_tail: self.stderr_snapshot(),
            }),
            Err(_) => Err(ExternalRuntimeError::Timeout),
        }
    }

    /// Closes the child's `stdin` pipe (EOF), bounded so a stuck child cannot hang shutdown.
    pub async fn close_stdin(&self) -> Result<(), ExternalRuntimeError> {
        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            self.stdin_tx.send(StdinCommand::Close),
        )
        .await;
        Ok(())
    }

    /// Reads the next line from `stdout`, enforcing `MAX_STDOUT_FRAME_BYTES`.
    pub async fn recv_line(&mut self) -> Result<Option<String>, ExternalRuntimeError> {
        self.recv_line_with_cancel(None).await
    }

    /// Reads the next line from `stdout` while observing an optional [`Cancellation`].
    pub async fn recv_line_with_cancel(
        &mut self,
        cancellation: Option<&Cancellation>,
    ) -> Result<Option<String>, ExternalRuntimeError> {
        let event = tokio::select! {
            biased;
            _ = wait_for_cancel(cancellation) => {
                return Err(ExternalRuntimeError::Cancelled);
            }
            item = self.stdout_rx.recv() => item,
        };
        match event {
            Some(StdoutEvent::Line(line)) => Ok(Some(line)),
            Some(StdoutEvent::FrameTooLarge) => {
                self.kill().await;
                Err(ExternalRuntimeError::FrameTooLarge {
                    limit: MAX_STDOUT_FRAME_BYTES,
                })
            }
            Some(StdoutEvent::IoError(msg)) => Err(ExternalRuntimeError::Io(msg)),
            None => Ok(None),
        }
    }

    pub fn stderr_snapshot(&self) -> String {
        self.stderr_ring
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .snapshot_lossy()
    }

    pub fn stderr_len(&self) -> usize {
        self.stderr_ring
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Waits for the child process to exit and returns its exit code if available.
    pub async fn wait(&mut self) -> Result<Option<i32>, ExternalRuntimeError> {
        let code = if let Some(child) = self.child.as_mut() {
            let status = child.wait().await?;
            self.child = None;
            status.code()
        } else {
            None
        };
        self.join_io_tasks().await;
        Ok(code)
    }

    /// Terminates the child process immediately without invoking a shell.
    pub async fn kill(&mut self) {
        self.kill_tx.send_replace(true);
        #[cfg(windows)]
        if let Some(pid) = self.pid {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let mut killer = Command::new("taskkill");
            killer
                .args(["/T", "/F", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW);
            let _ = tokio::time::timeout(Duration::from_secs(2), killer.status()).await;
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        }
        self.abort_io_tasks();
    }

    /// Waits up to `cancel_grace` for a graceful exit, then force-kills the process.
    pub async fn shutdown_with_cancel(
        &mut self,
        cancel_grace: Duration,
    ) -> Result<Option<i32>, ExternalRuntimeError> {
        let _ = self.close_stdin().await;
        if let Some(child) = self.child.as_mut() {
            match tokio::time::timeout(cancel_grace, child.wait()).await {
                Ok(Ok(status)) => {
                    self.child = None;
                    self.kill_tx.send_replace(true);
                    self.join_io_tasks().await;
                    return Ok(status.code());
                }
                Ok(Err(err)) => {
                    self.kill().await;
                    return Err(ExternalRuntimeError::Io(err.to_string()));
                }
                Err(_) => {
                    self.kill().await;
                    return Ok(None);
                }
            }
        }
        self.kill_tx.send_replace(true);
        self.join_io_tasks().await;
        Ok(None)
    }

    async fn join_io_tasks(&mut self) {
        for task in [
            self.stdout_task.take(),
            self.stderr_task.take(),
            self.stdin_task.take(),
        ]
        .into_iter()
        .flatten()
        {
            let _ = tokio::time::timeout(Duration::from_millis(250), task).await;
        }
    }

    fn abort_io_tasks(&mut self) {
        for task in [
            self.stdout_task.take(),
            self.stderr_task.take(),
            self.stdin_task.take(),
        ]
        .into_iter()
        .flatten()
        {
            task.abort();
        }
    }
}

impl Drop for SupervisedProcess {
    fn drop(&mut self) {
        self.kill_tx.send_replace(true);
        self.abort_io_tasks();
    }
}

async fn run_stdout_reader(
    mut stdout: tokio::process::ChildStdout,
    tx: mpsc::Sender<StdoutEvent>,
    mut kill_rx: watch::Receiver<bool>,
) {
    let mut chunk = [0u8; STDOUT_READ_CHUNK_BYTES];
    let mut line_buf: Vec<u8> = Vec::with_capacity(4096);

    loop {
        if *kill_rx.borrow() {
            break;
        }
        let read_res = tokio::select! {
            biased;
            _ = kill_rx.changed() => break,
            res = stdout.read(&mut chunk) => res,
        };
        let n = match read_res {
            Ok(0) => {
                if !line_buf.is_empty() {
                    let text = String::from_utf8_lossy(&line_buf).into_owned();
                    let _ = tx.send(StdoutEvent::Line(text)).await;
                }
                break;
            }
            Ok(n) => n,
            Err(err) => {
                let _ = tx.send(StdoutEvent::IoError(err.to_string())).await;
                break;
            }
        };

        let mut slice = &chunk[..n];
        while let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            let segment = &slice[..pos];
            if line_buf.len().saturating_add(segment.len()) > MAX_STDOUT_FRAME_BYTES {
                let _ = tx.send(StdoutEvent::FrameTooLarge).await;
                return;
            }
            line_buf.extend_from_slice(segment);
            if line_buf.last() == Some(&b'\r') {
                line_buf.pop();
            }
            let text = String::from_utf8_lossy(&line_buf).into_owned();
            line_buf.clear();
            if tx.send(StdoutEvent::Line(text)).await.is_err() {
                return;
            }
            slice = &slice[pos + 1..];
        }

        if !slice.is_empty() {
            if line_buf.len().saturating_add(slice.len()) > MAX_STDOUT_FRAME_BYTES {
                let _ = tx.send(StdoutEvent::FrameTooLarge).await;
                return;
            }
            line_buf.extend_from_slice(slice);
        }
    }
}

async fn run_stderr_drainer(
    mut stderr: tokio::process::ChildStderr,
    ring: Arc<Mutex<StderrRingBuffer>>,
    mut kill_rx: watch::Receiver<bool>,
) {
    let mut chunk = [0u8; STDERR_READ_CHUNK_BYTES];
    loop {
        if *kill_rx.borrow() {
            break;
        }
        let read_res = tokio::select! {
            biased;
            _ = kill_rx.changed() => break,
            res = stderr.read(&mut chunk) => res,
        };
        match read_res {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut guard = ring
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.push_bytes(&chunk[..n]);
            }
        }
    }
}

async fn run_stdin_writer(
    mut stdin: tokio::process::ChildStdin,
    mut rx: mpsc::Receiver<StdinCommand>,
    mut kill_rx: watch::Receiver<bool>,
) {
    loop {
        if *kill_rx.borrow() {
            break;
        }
        let cmd = tokio::select! {
            biased;
            _ = kill_rx.changed() => break,
            cmd = rx.recv() => cmd,
        };
        match cmd {
            Some(StdinCommand::Line(line)) => {
                if stdin.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                if !line.ends_with('\n') && stdin.write_all(b"\n").await.is_err() {
                    break;
                }
                if stdin.flush().await.is_err() {
                    break;
                }
            }
            Some(StdinCommand::Close) | None => {
                let _ = stdin.shutdown().await;
                break;
            }
        }
    }
}

async fn wait_for_cancel(cancellation: Option<&Cancellation>) {
    if let Some(cancel) = cancellation {
        cancel.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_strictly_caps_size_and_keeps_tail() {
        let mut ring = StderrRingBuffer::new(16);
        ring.push_bytes(b"0123456789");
        assert_eq!(ring.len(), 10);
        ring.push_bytes(b"abcdefghij");
        assert_eq!(ring.len(), 16);
        assert_eq!(ring.snapshot_lossy(), "456789abcdefghij");

        let huge = vec![b'x'; 1024];
        ring.push_bytes(&huge);
        assert_eq!(ring.len(), 16);
        assert!(ring.snapshot_bytes().iter().all(|&b| b == b'x'));
    }

    #[test]
    fn isolated_env_uses_allowlist_and_only_proxy_token() {
        let cfg = ProcessEnvConfig::isolated("/tmp/hub-iso")
            .with_proxy("http://127.0.0.1:43210", "ephemeral-tok");
        let env = cfg.build_env(Path::new("/usr/bin/echo"));
        let lookup = |k: &str| {
            env.iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.to_string_lossy().into_owned())
        };
        assert_eq!(lookup("HUBNEURO_PROXY_URL").as_deref(), Some("http://127.0.0.1:43210"));
        assert_eq!(lookup("HUBNEURO_PROXY_TOKEN").as_deref(), Some("ephemeral-tok"));
        assert_eq!(
            lookup("OPENAI_BASE_URL").as_deref(),
            Some("http://127.0.0.1:43210/v1")
        );
        assert_eq!(lookup("OPENAI_API_KEY").as_deref(), Some("ephemeral-tok"));
        #[cfg(unix)]
        assert_eq!(lookup("HOME").as_deref(), Some("/tmp/hub-iso"));
        #[cfg(windows)]
        assert_eq!(lookup("USERPROFILE").as_deref(), Some("/tmp/hub-iso"));
    }
}
