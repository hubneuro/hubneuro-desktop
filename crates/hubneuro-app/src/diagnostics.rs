//! Typed-only JSONL diagnostics for the app.
//!
//! `app.log` contains schema-v1 [`DiagRecord`] lines only. It never installs a
//! `tracing` subscriber, so library/framework free-text logs cannot leak into
//! the file. The logger keeps a bounded in-memory ring for support export and a
//! non-blocking writer thread with bounded, symlink-safe rotation.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use hubneuro_core::diagnostics::{
    ArchKind, DiagEvent, DiagRecord, DiagSequencer, DiagSink, GraphicsBackend, KeyringFields,
    OsKind, PanicComponent, PanicFields, PanicPhase, RunNonce, StartupFields,
    DIAG_SCHEMA_VERSION, MAX_DIAG_LINE_BYTES,
};
use hubneuro_core::storage::SCHEMA_VERSION;

pub const DIAG_RING_CAPACITY: usize = 256;
pub const DIAG_CHANNEL_CAPACITY: usize = 512;
pub const DIAG_MAX_FILE_BYTES: u64 = 1024 * 1024;
pub const DIAG_MAX_ARCHIVES: usize = 3;
pub const DIAG_MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024;
pub const DIAG_MAX_AGE_DAYS: u64 = 14;
const DIAG_READ_TAIL_BYTES: u64 = 128 * 1024;
const DIAG_ROTATE_BACKOFF: Duration = Duration::from_secs(5);
const PANIC_MARKER_NAME: &str = "panic.marker";

#[cfg(any(target_os = "windows", target_os = "macos"))]
const LOG_DIR_NATIVE: &str = "HubNeuro";
#[cfg(all(unix, not(target_os = "macos")))]
const LOG_DIR_NATIVE: &str = "hubneuro";
const LOG_FILE_NAME: &str = "app.log";

/// Resolves the platform-specific application log path.
pub fn log_file_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        env_dir("LOCALAPPDATA").map(|base| base.join(LOG_DIR_NATIVE).join("logs").join(LOG_FILE_NAME))
    }
    #[cfg(target_os = "macos")]
    {
        env_dir("HOME").map(|home| {
            home.join("Library")
                .join("Logs")
                .join(LOG_DIR_NATIVE)
                .join(LOG_FILE_NAME)
        })
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(state) = env_dir("XDG_STATE_HOME") {
            return Some(state.join(LOG_DIR_NATIVE).join("logs").join(LOG_FILE_NAME));
        }
        env_dir("HOME").map(|home| {
            home.join(".local")
                .join("state")
                .join(LOG_DIR_NATIVE)
                .join("logs")
                .join(LOG_FILE_NAME)
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Detects the graphics backend label for [`GraphicsBackend::from_label`].
pub fn detect_graphics_backend() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "dx11"
    }
    #[cfg(target_os = "macos")]
    {
        "metal"
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if env_present("WAYLAND_DISPLAY") {
            "wayland"
        } else if env_present("DISPLAY") {
            "x11"
        } else {
            "headless"
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        "unknown"
    }
}

/// Presence-only snapshot of proxy environment variables.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyEnvFlags {
    pub http_proxy: bool,
    pub https_proxy: bool,
    pub all_proxy: bool,
    pub no_proxy: bool,
}

impl ProxyEnvFlags {
    pub fn from_env() -> Self {
        Self {
            http_proxy: env_present("HTTP_PROXY") || env_present("http_proxy"),
            https_proxy: env_present("HTTPS_PROXY") || env_present("https_proxy"),
            all_proxy: env_present("ALL_PROXY") || env_present("all_proxy"),
            no_proxy: env_present("NO_PROXY") || env_present("no_proxy"),
        }
    }

    pub fn format_ru(self) -> String {
        let flag = |set: bool| if set { "задан" } else { "нет" };
        format!(
            "HTTP_PROXY={}, HTTPS_PROXY={}, ALL_PROXY={}, NO_PROXY={}",
            flag(self.http_proxy),
            flag(self.https_proxy),
            flag(self.all_proxy),
            flag(self.no_proxy),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportDoctorCheck {
    pub id: String,
    pub status_label_ru: &'static str,
}

/// Inputs for the secret-free support report. Every field is closed/typed or a
/// boolean/number; free-form URLs, statuses, model names and doctor messages
/// have no place in this structure.
pub struct SupportDiagnosticsInput<'a> {
    pub version: &'a str,
    pub os: OsKind,
    pub arch: ArchKind,
    pub graphics_backend: GraphicsBackend,
    pub has_api_key: bool,
    pub is_default_endpoint: bool,
    pub ffmpeg_available: bool,
    pub proxy: ProxyEnvFlags,
    pub doctor_checks: &'a [SupportDoctorCheck],
    pub events: &'a [DiagRecord],
}

/// Typed diagnostics handle owned by `main` / `HubNeuroApp`.
#[derive(Clone)]
pub struct DiagnosticsHandle {
    pub log_path: Option<PathBuf>,
    pub logger: Arc<DiagLogger>,
    pub sequencer: Arc<DiagSequencer>,
    pub observed_prev_panic: bool,
}

impl DiagnosticsHandle {
    pub fn emit_event(&self, event: DiagEvent) {
        let record = self.sequencer.build(None, None, event);
        self.logger.emit(record);
    }

    pub fn emit_keyring(&self, result: hubneuro_core::diagnostics::KeyringOutcome, elapsed_ms: u64, worker_busy: bool) {
        self.emit_event(DiagEvent::KeyringFinished(KeyringFields {
            result,
            elapsed_ms,
            worker_busy,
        }));
    }

    #[cfg(test)]
    pub fn flush(&self, timeout: Duration) -> bool {
        self.logger.flush(timeout)
    }

    /// Core agent handle sharing the same typed sink and sequencer.
    pub fn core_handle(&self) -> hubneuro_core::diagnostics::DiagHandle {
        let sink: Arc<dyn DiagSink> = self.logger.clone();
        hubneuro_core::diagnostics::DiagHandle::new(sink, Arc::clone(&self.sequencer))
    }
}

enum WriteMsg {
    Line(String),
}

struct WriterState {
    path: PathBuf,
    file: Option<File>,
    size: u64,
    retry_at: Option<Instant>,
}

impl WriterState {
    fn new(path: PathBuf) -> std::io::Result<Self> {
        prune_expired(&path);
        let file = open_private_file(&path)?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            file: Some(file),
            size,
            retry_at: None,
        })
    }

    fn write_line(&mut self, line: &str) {
        if line.len() > MAX_DIAG_LINE_BYTES {
            return;
        }
        let now = Instant::now();
        if self.retry_at.is_some_and(|t| now < t) {
            return;
        }
        if self.size.saturating_add(line.len() as u64) > DIAG_MAX_FILE_BYTES {
            if let Some(mut file) = self.file.take() {
                let _ = file.flush();
                drop(file);
            }
            if rotate_archives(&self.path).is_err() {
                self.retry_at = Some(Instant::now() + DIAG_ROTATE_BACKOFF);
                return;
            }
            self.size = 0;
            self.retry_at = None;
        }
        if self.file.is_none() {
            match open_private_file(&self.path) {
                Ok(file) => self.file = Some(file),
                Err(_) => {
                    self.retry_at = Some(Instant::now() + DIAG_ROTATE_BACKOFF);
                    return;
                }
            }
        }
        if let Some(file) = self.file.as_mut() {
            if file.write_all(line.as_bytes()).is_ok() && file.flush().is_ok() {
                self.size = self.size.saturating_add(line.len() as u64);
            } else {
                self.file = None;
                self.retry_at = Some(Instant::now() + DIAG_ROTATE_BACKOFF);
            }
        }
    }
}

/// Non-blocking typed diagnostics logger with a 256-event ring and single writer.
pub struct DiagLogger {
    ring: Mutex<VecDeque<DiagRecord>>,
    sender: Option<SyncSender<WriteMsg>>,
    pending_dropped: AtomicU32,
    pending_writes: Arc<AtomicUsize>,
}

impl DiagLogger {
    pub fn try_new(path: Option<PathBuf>) -> std::io::Result<Self> {
        Self::try_new_with_options(path, DIAG_CHANNEL_CAPACITY, Duration::ZERO)
    }

    fn try_new_with_options(
        path: Option<PathBuf>,
        capacity: usize,
        writer_delay: Duration,
    ) -> std::io::Result<Self> {
        let pending_writes = Arc::new(AtomicUsize::new(0));
        let sender = match path {
            None => None,
            Some(path) => {
                let writer = WriterState::new(path)?;
                let (tx, rx) = mpsc::sync_channel::<WriteMsg>(capacity.max(1));
                let pending = Arc::clone(&pending_writes);
                std::thread::Builder::new()
                    .name("hubneuro-diag-writer".to_owned())
                    .spawn(move || writer_loop(writer, rx, writer_delay, pending))?;
                Some(tx)
            }
        };
        Ok(Self {
            ring: Mutex::new(VecDeque::with_capacity(DIAG_RING_CAPACITY)),
            sender,
            pending_dropped: AtomicU32::new(0),
            pending_writes,
        })
    }

    /// Ring-only logger used when no writable log path exists.
    pub fn memory() -> Self {
        Self {
            ring: Mutex::new(VecDeque::with_capacity(DIAG_RING_CAPACITY)),
            sender: None,
            pending_dropped: AtomicU32::new(0),
            pending_writes: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn recent_events(&self) -> Vec<DiagRecord> {
        self.ring
            .lock()
            .map(|ring| ring.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Waits until queued writer messages are processed (bounded, test/support).
    #[cfg(test)]
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while self.pending_writes.load(Ordering::Acquire) > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }

    fn push_ring(&self, record: DiagRecord) {
        if let Ok(mut ring) = self.ring.lock() {
            if ring.len() >= DIAG_RING_CAPACITY {
                ring.pop_front();
            }
            ring.push_back(record);
        }
    }

    fn push_file(&self, line: String) {
        let Some(sender) = self.sender.as_ref() else {
            return;
        };
        self.pending_writes.fetch_add(1, Ordering::AcqRel);
        match sender.try_send(WriteMsg::Line(line)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.pending_writes.fetch_sub(1, Ordering::AcqRel);
                self.pending_dropped.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    fn emit_record(&self, record: DiagRecord) {
        if !matches!(record.event, DiagEvent::EventsDropped { .. }) {
            let dropped = self.pending_dropped.swap(0, Ordering::AcqRel);
            if dropped > 0 {
                let dropped_record = DiagRecord {
                    schema: DIAG_SCHEMA_VERSION,
                    timestamp_ms: hubneuro_core::diagnostics::now_unix_ms(),
                    seq: record.seq,
                    run_id: record.run_id,
                    turn_id: record.turn_id,
                    correlation_id: record.correlation_id,
                    event: DiagEvent::EventsDropped { count: dropped },
                };
                if let Some(line) = dropped_record.to_jsonl_line() {
                    self.push_ring(dropped_record);
                    self.push_file(line);
                }
            }
        }
        if let Some(line) = record.to_jsonl_line() {
            self.push_ring(record);
            self.push_file(line);
        }
    }
}

impl DiagSink for DiagLogger {
    fn emit(&self, record: DiagRecord) {
        self.emit_record(record);
    }
}

/// Initializes typed diagnostics at the default private log location.
pub fn init_diagnostics(version: &str) -> DiagnosticsHandle {
    // Keep framework/subscriber free text out of app.log; diagnostics are typed JSONL only.
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::io::sink)
        .try_init();
    match log_file_path() {
        Some(path) => init_diagnostics_at(version, path),
        None => empty_handle(false),
    }
}

/// Initializes diagnostics at an explicit log path (also used by tests).
pub fn init_diagnostics_at(version: &str, log_path: PathBuf) -> DiagnosticsHandle {
    let logger = DiagLogger::try_new(Some(log_path.clone()));
    let (logger, log_path) = match logger {
        Ok(logger) => (Arc::new(logger), Some(log_path)),
        Err(_) => (Arc::new(DiagLogger::memory()), None),
    };
    let observed_prev_panic = log_path
        .as_deref()
        .and_then(Path::parent)
        .is_some_and(consume_panic_marker);
    let backend = GraphicsBackend::from_label(detect_graphics_backend());
    let sequencer = Arc::new(DiagSequencer::new(RunNonce::generate()));
    let handle = DiagnosticsHandle {
        log_path,
        logger,
        sequencer,
        observed_prev_panic,
    };
    if observed_prev_panic {
        handle.emit_event(DiagEvent::PanicObserved(PanicFields {
            component: PanicComponent::App,
            phase: PanicPhase::Runtime,
        }));
    }
    handle.emit_event(DiagEvent::Startup(StartupFields::current(
        version,
        backend,
        SCHEMA_VERSION as u32,
    )));
    handle
}

fn empty_handle(observed_prev_panic: bool) -> DiagnosticsHandle {
    DiagnosticsHandle {
        log_path: None,
        logger: Arc::new(DiagLogger::memory()),
        sequencer: Arc::new(DiagSequencer::new(RunNonce::generate())),
        observed_prev_panic,
    }
}

/// Installs the panic hook once. The hook never inspects the payload, paths,
/// or backtrace and never waits on the logger or any mutex.
pub fn install_panic_hook_once() {
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    static REENTER: AtomicBool = AtomicBool::new(false);
    if INSTALLED.swap(true, Ordering::AcqRel) {
        return;
    }
    let marker_dir = log_file_path().and_then(|p| p.parent().map(Path::to_path_buf));
    std::panic::set_hook(Box::new(move |_| {
        if REENTER.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(dir) = marker_dir.as_deref() {
            write_panic_marker_best_effort(dir);
        }
        REENTER.store(false, Ordering::Release);
    }));
}

fn write_panic_marker_best_effort(dir: &Path) {
    let _ = write_panic_marker_in_dir(dir);
}

fn write_panic_marker_in_dir(dir: &Path) -> std::io::Result<()> {
    ensure_private_dir(dir)?;
    let marker = dir.join(PANIC_MARKER_NAME);
    ensure_not_symlink(&marker)?;
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&marker)?;
    restrict_file_permissions(&marker);
    file.write_all(b"panic\n")?;
    file.flush()
}

fn consume_panic_marker(dir: &Path) -> bool {
    let marker = dir.join(PANIC_MARKER_NAME);
    let Ok(meta) = fs::symlink_metadata(&marker) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let observed = fs::read_to_string(&marker).is_ok();
    let _ = fs::remove_file(&marker);
    observed
}

fn writer_loop(
    mut writer: WriterState,
    rx: mpsc::Receiver<WriteMsg>,
    delay: Duration,
    pending: Arc<AtomicUsize>,
) {
    while let Ok(msg) = rx.recv() {
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        match msg {
            WriteMsg::Line(line) => writer.write_line(&line),
        }
        pending.fetch_sub(1, Ordering::AcqRel);
    }
    if let Some(mut file) = writer.file.take() {
        let _ = file.flush();
    }
}

/// Reads valid schema-v1 JSONL events from a bounded tail of archives and app.log.
pub fn read_recent_events(log_path: &Path) -> Vec<DiagRecord> {
    let mut out = Vec::new();
    for archive_no in (1..=DIAG_MAX_ARCHIVES).rev() {
        let path = archive_path(log_path, archive_no);
        out.extend(read_tail_records(&path));
    }
    out.extend(read_tail_records(log_path));
    dedup_sorted_events(out)
}

/// Combines the in-memory ring with a bounded JSONL tail, deduplicated.
pub fn collect_recent_events(logger: &DiagLogger, log_path: Option<&Path>) -> Vec<DiagRecord> {
    let mut events = logger.recent_events();
    if let Some(path) = log_path {
        events.extend(read_recent_events(path));
    }
    dedup_sorted_events(events)
}

fn dedup_sorted_events(mut events: Vec<DiagRecord>) -> Vec<DiagRecord> {
    events.sort_by_key(|r| (r.timestamp_ms, r.seq));
    let mut seen = std::collections::BTreeSet::new();
    events.retain(|r| seen.insert((r.run_id.to_hex(), r.seq)));
    if events.len() > 200 {
        let start = events.len() - 200;
        events.drain(0..start);
    }
    events
}

fn read_tail_records(path: &Path) -> Vec<DiagRecord> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Vec::new();
    }
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if !meta.is_file() {
        return Vec::new();
    }
    let len = meta.len();
    let start = len.saturating_sub(DIAG_READ_TAIL_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    let mut out = Vec::new();
    for line in lines {
        if let Some(rec) = DiagRecord::from_jsonl_line(line)
            && rec.event.is_support_relevant()
        {
            out.push(rec);
        }
    }
    out
}

/// Formats a secret-free support diagnostics report from cached safe state and typed events.
pub fn build_support_diagnostics_report(input: &SupportDiagnosticsInput<'_>) -> String {
    let mut lines = Vec::new();
    lines.push("Диагностика HubNeuro Desktop (без ключей и паролей)".to_owned());
    lines.push(format!("Версия: {}", input.version));
    lines.push(format!(
        "ОС: {} ({}), графика: {}",
        os_label(input.os),
        arch_label(input.arch),
        input.graphics_backend.as_str()
    ));
    lines.push(format!(
        "Ключ API: {} · эндпоинт: {}",
        if input.has_api_key { "задан" } else { "отсутствует" },
        if input.is_default_endpoint { "HubNeuro" } else { "пользовательский" }
    ));
    lines.push(format!(
        "FFmpeg для рендера: {}",
        if input.ffmpeg_available { "доступен" } else { "недоступен" }
    ));
    lines.push(format!("Прокси (только наличие): {}", input.proxy.format_ru()));

    if !input.doctor_checks.is_empty() {
        lines.push("Проверки ядра:".to_owned());
        for check in input.doctor_checks {
            lines.push(format!(
                "- [{}] {}",
                check.status_label_ru,
                sanitize_id(&check.id)
            ));
        }
    }

    let events: Vec<&DiagRecord> = input
        .events
        .iter()
        .filter(|r| r.event.is_support_relevant())
        .collect();
    if let Some(last_fail) = events
        .iter()
        .rev()
        .find(|r| matches!(r.event, DiagEvent::TurnFinished(_)) && r.event.is_problem())
    {
        lines.push(format!(
            "Последний неуспешный ход: #{} {}",
            last_fail.seq,
            event_json(&last_fail.event)
        ));
    }

    let start = events.len().saturating_sub(20);
    let tail = &events[start..];
    lines.push(format!("Полезные события ({}):", tail.len()));
    if tail.is_empty() {
        lines.push("(пусто)".to_owned());
    } else {
        let mut collapsed: Vec<(String, String, u32)> = Vec::new();
        for rec in tail {
            let key = event_json(&rec.event);
            let rendered = format!("#{} {}ms {}", rec.seq, rec.timestamp_ms, key);
            if rec.event.is_problem()
                && let Some(last) = collapsed.last_mut()
                && last.0 == key
            {
                last.2 = last.2.saturating_add(1);
                continue;
            }
            collapsed.push((key, rendered, 1));
        }
        for (_, rendered, count) in collapsed {
            if count > 1 {
                lines.push(format!("{rendered} ×{count}"));
            } else {
                lines.push(rendered);
            }
        }
    }
    lines.join("\n")
}

fn event_json(event: &DiagEvent) -> String {
    let text = serde_json::to_string(event).unwrap_or_else(|_| "\"unknown\"".to_owned());
    text.chars().take(240).collect()
}

fn sanitize_id(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect()
}

fn os_label(os: OsKind) -> &'static str {
    match os {
        OsKind::Windows => "windows",
        OsKind::Linux => "linux",
        OsKind::Macos => "macos",
        OsKind::Other => "other",
    }
}

fn arch_label(arch: ArchKind) -> &'static str {
    match arch {
        ArchKind::X86_64 => "x86_64",
        ArchKind::Aarch64 => "aarch64",
        ArchKind::Other => "other",
    }
}

fn env_dir(key: &str) -> Option<PathBuf> {
    let value = std::env::var_os(key)?;
    if value.is_empty() {
        return None;
    }
    let path = PathBuf::from(value);
    path.is_absolute().then_some(path)
}

fn env_present(key: &str) -> bool {
    std::env::var_os(key).is_some_and(|value| !value.is_empty())
}

fn archive_path(path: &Path, index: usize) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(format!(".{index}"));
    path.with_file_name(name)
}

fn ensure_not_symlink(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "diagnostic log symlink blocked",
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    ensure_not_symlink(dir)?;
    #[cfg(unix)]
    let existed = dir.exists();
    fs::create_dir_all(dir)?;
    ensure_not_symlink(dir)?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn restrict_file_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn open_private_file(path: &Path) -> std::io::Result<File> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    ensure_not_symlink(path)?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    restrict_file_permissions(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let opened = file.metadata()?;
        let on_disk = fs::symlink_metadata(path)?;
        if on_disk.file_type().is_symlink()
            || opened.dev() != on_disk.dev()
            || opened.ino() != on_disk.ino()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "diagnostic log changed during open",
            ));
        }
    }
    Ok(file)
}

fn rotating_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".rotating");
    PathBuf::from(name)
}

fn archive_rotating_file<F>(
    path: &Path,
    rotating: &Path,
    rename_fn: &mut F,
) -> std::io::Result<()>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    match fs::symlink_metadata(rotating) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "rotating log path is not a regular file",
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    }
    for extra in (DIAG_MAX_ARCHIVES + 1)..=(DIAG_MAX_ARCHIVES + 2) {
        let _ = fs::remove_file(archive_path(path, extra));
    }
    for index in (2..=DIAG_MAX_ARCHIVES).rev() {
        let src = archive_path(path, index - 1);
        let dst = archive_path(path, index);
        if fs::symlink_metadata(&src).is_ok() {
            match fs::remove_file(&dst) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
            rename_fn(&src, &dst)?;
        }
    }
    let dst = archive_path(path, 1);
    match fs::remove_file(&dst) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    rename_fn(rotating, &dst)?;
    Ok(())
}

fn rotate_archives_with_rename<F>(path: &Path, mut rename_fn: F) -> std::io::Result<()>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    let rotating = rotating_path(path);
    // Recover a leftover `.rotating` from a previous crash/restart before touching active.
    if fs::symlink_metadata(&rotating).is_ok() {
        archive_rotating_file(path, &rotating, &mut rename_fn)?;
    }
    if fs::symlink_metadata(path).is_ok() {
        rename_fn(path, &rotating)?;
    }
    if fs::symlink_metadata(&rotating).is_ok() {
        archive_rotating_file(path, &rotating, &mut rename_fn)?;
    }
    prune_total_bytes(path);
    Ok(())
}

fn rotate_archives(path: &Path) -> std::io::Result<()> {
    rotate_archives_with_rename(path, |src, dst| fs::rename(src, dst))
}

fn prune_total_bytes(path: &Path) {
    let size_of = |p: &Path| fs::metadata(p).ok().map(|m| m.len()).unwrap_or(0);
    let mut total = size_of(path);
    for index in 1..=DIAG_MAX_ARCHIVES {
        total = total.saturating_add(size_of(&archive_path(path, index)));
    }
    for index in (1..=DIAG_MAX_ARCHIVES).rev() {
        if total <= DIAG_MAX_TOTAL_BYTES {
            break;
        }
        let archive = archive_path(path, index);
        let len = size_of(&archive);
        if fs::remove_file(&archive).is_ok() {
            total = total.saturating_sub(len);
        }
    }
}

fn prune_expired(path: &Path) {
    let now = SystemTime::now();
    let max_age = Duration::from_secs(DIAG_MAX_AGE_DAYS * 24 * 60 * 60);
    let mut targets = vec![path.to_path_buf(), rotating_path(path)];
    for index in 1..=DIAG_MAX_ARCHIVES {
        targets.push(archive_path(path, index));
    }
    for target in targets {
        let Ok(meta) = fs::symlink_metadata(&target) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if now.duration_since(modified).unwrap_or_default() > max_age {
            let _ = fs::remove_file(target);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubneuro_core::diagnostics::{
        TurnFinishFields, TurnResultKind, UpdateCheckDiagFields, UpdateCheckOutcome,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hubneuro-app-diag-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn sample_record(seq: u64, event: DiagEvent) -> DiagRecord {
        DiagRecord {
            schema: DIAG_SCHEMA_VERSION,
            timestamp_ms: 1000 + seq,
            seq,
            run_id: RunNonce::from_bytes([7; 16]),
            turn_id: Some(1),
            correlation_id: None,
            event,
        }
    }

    #[test]
    fn rotates_over_one_mib_and_keeps_total_bounded() {
        let dir = temp_dir("rotate");
        let path = dir.join("app.log");
        fs::write(&path, vec![b'x'; (DIAG_MAX_FILE_BYTES as usize) + 10]).expect("seed log");
        for idx in 1..=DIAG_MAX_ARCHIVES {
            fs::write(archive_path(&path, idx), vec![b'y'; DIAG_MAX_FILE_BYTES as usize])
                .expect("seed archive");
        }
        let logger = DiagLogger::try_new(Some(path.clone())).expect("logger");
        logger.emit(sample_record(
            1,
            DiagEvent::TurnFinished(TurnFinishFields {
                result: TurnResultKind::Completed,
                elapsed_ms: 1,
                steps: 1,
                retry_count: 0,
            }),
        ));
        assert!(logger.flush(Duration::from_secs(2)));
        assert!(path.exists());
        assert!(archive_path(&path, 1).exists());
        assert!(archive_path(&path, 3).exists());
        assert!(!archive_path(&path, 4).exists());
        let total: u64 = std::iter::once(path.clone())
            .chain((1..=DIAG_MAX_ARCHIVES).map(|n| archive_path(&path, n)))
            .filter_map(|p| fs::metadata(p).ok().map(|m| m.len()))
            .sum();
        assert!(total <= DIAG_MAX_TOTAL_BYTES, "total={total}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotate_archives_preserves_history_when_active_file_is_locked() {
        let dir = temp_dir("rotate-locked");
        let path = dir.join("app.jsonl");
        fs::write(&path, b"active\n").expect("active log");
        fs::write(archive_path(&path, 1), b"h1\n").expect("archive 1");
        fs::write(archive_path(&path, 2), b"h2\n").expect("archive 2");
        fs::write(archive_path(&path, 3), b"h3\n").expect("archive 3");
        for _ in 0..5 {
            let result = rotate_archives_with_rename(&path, |src, dst| {
                if src == path {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "active log is locked",
                    ))
                } else {
                    fs::rename(src, dst)
                }
            });
            assert!(result.is_err());
            assert_eq!(fs::read(&path).expect("active"), b"active\n");
            assert_eq!(fs::read(archive_path(&path, 1)).expect("archive 1"), b"h1\n");
            assert_eq!(fs::read(archive_path(&path, 2)).expect("archive 2"), b"h2\n");
            assert_eq!(fs::read(archive_path(&path, 3)).expect("archive 3"), b"h3\n");
        }
        rotate_archives(&path).expect("rotate after unlock");
        assert!(!path.exists());
        assert_eq!(fs::read(archive_path(&path, 1)).expect("archive 1"), b"active\n");
        assert_eq!(fs::read(archive_path(&path, 2)).expect("archive 2"), b"h1\n");
        assert_eq!(fs::read(archive_path(&path, 3)).expect("archive 3"), b"h2\n");
        assert!(!archive_path(&path, 4).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotate_archives_recovers_orphaned_rotating_file_instead_of_deleting() {
        let dir = temp_dir("rotate-orphan");
        let path = dir.join("app.jsonl");
        fs::write(&path, b"new-active\n").expect("active log");
        fs::write(rotating_path(&path), b"orphan\n").expect("orphan rotating");
        fs::write(archive_path(&path, 1), b"h1\n").expect("archive 1");
        fs::write(archive_path(&path, 2), b"h2\n").expect("archive 2");
        rotate_archives(&path).expect("rotate with orphan");
        assert!(!path.exists());
        assert!(!rotating_path(&path).exists());
        assert_eq!(
            fs::read(archive_path(&path, 1)).expect("archive 1"),
            b"new-active\n"
        );
        assert_eq!(fs::read(archive_path(&path, 2)).expect("archive 2"), b"orphan\n");
        assert_eq!(fs::read(archive_path(&path, 3)).expect("archive 3"), b"h1\n");
        let _ = fs::remove_dir_all(&dir);

        let dir = temp_dir("rotate-orphan-locked");
        let path = dir.join("app.jsonl");
        fs::write(&path, b"locked\n").expect("active log");
        fs::write(rotating_path(&path), b"orphan2\n").expect("orphan rotating");
        fs::write(archive_path(&path, 1), b"a1\n").expect("archive 1");
        fs::write(archive_path(&path, 2), b"a2\n").expect("archive 2");
        for _ in 0..5 {
            let result = rotate_archives_with_rename(&path, |src, dst| {
                if src == path {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "active log is locked",
                    ))
                } else {
                    fs::rename(src, dst)
                }
            });
            assert!(result.is_err());
            assert_eq!(fs::read(&path).expect("active"), b"locked\n");
            assert!(!rotating_path(&path).exists());
            assert_eq!(
                fs::read(archive_path(&path, 1)).expect("archive 1"),
                b"orphan2\n"
            );
            assert_eq!(fs::read(archive_path(&path, 2)).expect("archive 2"), b"a1\n");
            assert_eq!(fs::read(archive_path(&path, 3)).expect("archive 3"), b"a2\n");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn channel_overflow_emits_events_dropped() {
        let dir = temp_dir("drop");
        let path = dir.join("app.log");
        let logger = DiagLogger::try_new_with_options(
            Some(path.clone()),
            1,
            Duration::from_millis(50),
        )
        .expect("logger");
        for seq in 1..=4 {
            logger.emit(sample_record(
                seq,
                DiagEvent::KeyringFinished(KeyringFields {
                    result: hubneuro_core::diagnostics::KeyringOutcome::Ok,
                    elapsed_ms: seq,
                    worker_busy: false,
                }),
            ));
        }
        assert!(logger.flush(Duration::from_secs(2)));
        logger.emit(sample_record(
            5,
            DiagEvent::TurnFinished(TurnFinishFields {
                result: TurnResultKind::Completed,
                elapsed_ms: 1,
                steps: 1,
                retry_count: 0,
            }),
        ));
        assert!(logger.flush(Duration::from_secs(2)));
        let events = logger.recent_events();
        assert!(events.iter().any(|r| matches!(r.event, DiagEvent::EventsDropped { count } if count > 0)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_log_path_is_rejected() {
        use std::os::unix::fs::symlink;
        let dir = temp_dir("symlink");
        let target = dir.join("target.log");
        fs::write(&target, b"").expect("target");
        let link = dir.join("app.log");
        symlink(&target, &link).expect("symlink");
        assert!(DiagLogger::try_new(Some(link)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn free_text_and_unknown_schema_are_ignored_in_reader_and_report() {
        let dir = temp_dir("filter");
        let path = dir.join("app.log");
        let valid = sample_record(
            1,
            DiagEvent::TurnFinished(TurnFinishFields {
                result: TurnResultKind::RateLimited,
                elapsed_ms: 5,
                steps: 2,
                retry_count: 1,
            }),
        );
        let mut body = String::from("free-text line with secret hub_sk_0123456789\n");
        body.push_str(
            "{\"schema\":99,\"event\":\"startup\",\"timestamp_ms\":1,\"seq\":1,\"run_id\":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}\n",
        );
        body.push_str(&valid.to_jsonl_line().expect("line"));
        fs::write(&path, body).expect("write");
        let events = read_recent_events(&path);
        assert_eq!(events.len(), 1);
        let report = build_support_diagnostics_report(&SupportDiagnosticsInput {
            version: "0.1.2",
            os: OsKind::Linux,
            arch: ArchKind::X86_64,
            graphics_backend: GraphicsBackend::Wayland,
            has_api_key: true,
            is_default_endpoint: true,
            ffmpeg_available: false,
            proxy: ProxyEnvFlags::default(),
            doctor_checks: &[SupportDoctorCheck {
                id: "api_config".to_owned(),
                status_label_ru: "OK",
            }],
            events: &events,
        });
        assert!(report.contains("rate_limited") || report.contains("RateLimited") || report.contains("rate"));
        assert!(!report.contains("hub_sk_0123456789"));
        assert!(!report.contains("free-text"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn support_report_does_not_expose_free_form_inputs_and_collapses_warnings() {
        let events = vec![
            sample_record(
                1,
                DiagEvent::UpdateCheckFinished(UpdateCheckDiagFields {
                    outcome: UpdateCheckOutcome::OfflineOrTimeout,
                    elapsed_ms: 10,
                }),
            ),
            sample_record(
                2,
                DiagEvent::UpdateCheckFinished(UpdateCheckDiagFields {
                    outcome: UpdateCheckOutcome::OfflineOrTimeout,
                    elapsed_ms: 10,
                }),
            ),
        ];
        let report = build_support_diagnostics_report(&SupportDiagnosticsInput {
            version: "0.1.2",
            os: OsKind::Windows,
            arch: ArchKind::X86_64,
            graphics_backend: GraphicsBackend::Dx11,
            has_api_key: false,
            is_default_endpoint: false,
            ffmpeg_available: false,
            proxy: ProxyEnvFlags {
                https_proxy: true,
                ..Default::default()
            },
            doctor_checks: &[],
            events: &events,
        });
        assert!(report.contains("HTTPS_PROXY=задан"));
        assert!(report.contains("пользовательский"));
        assert!(!report.contains("api.example"));
        assert!(!report.contains("deepseek"));
        assert!(!report.contains("ffmpeg version"));
        assert!(report.contains("×2"), "consecutive identical warnings must collapse: {report}");
    }

    #[test]
    fn panic_marker_roundtrip_is_consumed_once() {
        let dir = temp_dir("panic");
        write_panic_marker_in_dir(&dir).expect("write marker");
        assert!(dir.join(PANIC_MARKER_NAME).exists());
        assert!(consume_panic_marker(&dir));
        assert!(!dir.join(PANIC_MARKER_NAME).exists());
        assert!(!consume_panic_marker(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_diagnostics_at_writes_typed_startup_and_observed_panic() {
        let dir = temp_dir("init");
        let path = dir.join("app.log");
        write_panic_marker_in_dir(&dir).expect("marker");
        let handle = init_diagnostics_at("0.1.2", path.clone());
        assert!(handle.observed_prev_panic);
        assert!(handle.flush(Duration::from_secs(2)));
        let events = collect_recent_events(&handle.logger, Some(&path));
        assert!(events.iter().any(|r| matches!(r.event, DiagEvent::PanicObserved(_))));
        assert!(events.iter().any(|r| matches!(r.event, DiagEvent::Startup(_))));
        assert!(!dir.join(PANIC_MARKER_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
