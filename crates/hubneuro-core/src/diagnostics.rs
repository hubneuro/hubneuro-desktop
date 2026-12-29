//! Strict, typed-only diagnostic events for local JSONL logging and support export.
//!
//! By construction, [`DiagEvent`] accepts only closed enums, numbers, booleans,
//! and locally generated correlation identifiers. Free-form strings, paths, URLs,
//! prompt/response bodies, command arguments, env values, process names, PIDs,
//! credentials, and raw `error.to_string()` payloads cannot enter this schema.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const DIAG_SCHEMA_VERSION: u8 = 1;
pub const MAX_DIAG_LINE_BYTES: usize = 2048;

/// Process-local random 128-bit launch identifier (never derived from user, key, or device data).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RunNonce([u8; 16]);

impl RunNonce {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 16];
        if getrandom::getrandom(&mut bytes).is_err() {
            // Deterministic clock+counter fallback only if OS CSPRNG fails.
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let pid = u64::from(std::process::id());
            bytes[..8].copy_from_slice(&(nanos as u64).to_le_bytes());
            bytes[8..].copy_from_slice(&pid.to_le_bytes());
        }
        Self(bytes)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase 32-char hex representation safe for local JSONL records.
    pub fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(32);
        for b in self.0 {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }
}

/// Process-local monotonic logical operation identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OperationId(pub u64);

/// Allocates process-local monotonic sequence and operation IDs.
pub struct DiagSequencer {
    run_id: RunNonce,
    next_seq: AtomicU64,
    next_op: AtomicU64,
}

impl DiagSequencer {
    pub fn new(run_id: RunNonce) -> Self {
        Self {
            run_id,
            next_seq: AtomicU64::new(1),
            next_op: AtomicU64::new(1),
        }
    }

    pub fn run_id(&self) -> RunNonce {
        self.run_id
    }

    pub fn next_operation_id(&self) -> OperationId {
        OperationId(self.next_op.fetch_add(1, Ordering::Relaxed))
    }

    pub fn build(
        &self,
        turn_id: Option<u64>,
        correlation_id: Option<OperationId>,
        event: DiagEvent,
    ) -> DiagRecord {
        DiagRecord {
            schema: DIAG_SCHEMA_VERSION,
            timestamp_ms: now_unix_ms(),
            seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
            run_id: self.run_id,
            turn_id,
            correlation_id,
            event,
        }
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagRecord {
    pub schema: u8,
    pub timestamp_ms: u64,
    pub seq: u64,
    pub run_id: RunNonce,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<OperationId>,
    #[serde(flatten)]
    pub event: DiagEvent,
}

impl DiagRecord {
    /// Serializes a record to single-line JSONL strictly bounded by [`MAX_DIAG_LINE_BYTES`]
    /// including the trailing `\n`. Returns `None` if serialization fails or exceeds the cap.
    pub fn to_jsonl_line(&self) -> Option<String> {
        let mut line = serde_json::to_string(self).ok()?;
        line.push('\n');
        if line.len() > MAX_DIAG_LINE_BYTES || line[..line.len() - 1].contains(['\n', '\r']) {
            return None;
        }
        Some(line)
    }

    /// Parses only valid schema-v1 typed JSONL lines within [`MAX_DIAG_LINE_BYTES`].
    pub fn from_jsonl_line(line: &str) -> Option<Self> {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() || trimmed.len() + 1 > MAX_DIAG_LINE_BYTES {
            return None;
        }
        let rec: Self = serde_json::from_str(trimmed).ok()?;
        (rec.schema == DIAG_SCHEMA_VERSION).then_some(rec)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DiagEvent {
    Startup(StartupFields),
    GpuWindowInitialized(WindowFields),
    TurnStarted(TurnStartFields),
    TurnFinished(TurnFinishFields),
    HttpStarted(HttpStartFields),
    HttpFinished(HttpFinishFields),
    RetryPlanned(RetryFields),
    StreamRejected(StreamRejectFields),
    Approval(ApprovalFields),
    ToolFinished(ToolFinishFields),
    ProbeFinished(ProbeFinishFields),
    ProcessStopped(ProcessStopFields),
    KeyringFinished(KeyringFields),
    UpdateCheckFinished(UpdateCheckDiagFields),
    PanicObserved(PanicFields),
    EventsDropped { count: u32 },
}

impl DiagEvent {
    /// True for high-value lifecycle, failure, warning, or diagnostic events kept in support export.
    pub fn is_support_relevant(&self) -> bool {
        !matches!(self, Self::GpuWindowInitialized(_))
    }

    /// True if the event represents a failure, rejection, drop, timeout, or panic.
    pub fn is_problem(&self) -> bool {
        match self {
            Self::EventsDropped { count } => *count > 0,
            Self::PanicObserved(_) | Self::StreamRejected(_) => true,
            Self::TurnFinished(f) => f.result.is_problem(),
            Self::HttpFinished(f) => f.error_kind.is_some() || f.cancelled,
            Self::RetryPlanned(_) => true,
            Self::ToolFinished(f) => f.outcome != ToolOutcome::Ok,
            Self::ProbeFinished(f) => f.result.is_some(),
            Self::ProcessStopped(f) => !f.tree_confirmed || !f.root_reaped,
            Self::KeyringFinished(f) => f.result != KeyringOutcome::Ok,
            Self::UpdateCheckFinished(f) => f.outcome.is_problem(),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsKind {
    Windows,
    Linux,
    Macos,
    Other,
}

impl OsKind {
    pub fn current() -> Self {
        match std::env::consts::OS {
            "windows" => Self::Windows,
            "linux" => Self::Linux,
            "macos" => Self::Macos,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchKind {
    X86_64,
    Aarch64,
    Other,
}

impl ArchKind {
    pub fn current() -> Self {
        match std::env::consts::ARCH {
            "x86_64" => Self::X86_64,
            "aarch64" => Self::Aarch64,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphicsBackend {
    Dx11,
    Metal,
    Wayland,
    X11,
    Headless,
    Unknown,
}

impl GraphicsBackend {
    pub fn from_label(label: &str) -> Self {
        match label {
            "dx11" => Self::Dx11,
            "metal" => Self::Metal,
            "wayland" => Self::Wayland,
            "x11" => Self::X11,
            "headless" => Self::Headless,
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dx11 => "dx11",
            Self::Metal => "metal",
            Self::Wayland => "wayland",
            Self::X11 => "x11",
            Self::Headless => "headless",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupFields {
    pub version_major: u16,
    pub version_minor: u16,
    pub version_patch: u16,
    pub os: OsKind,
    pub arch: ArchKind,
    pub graphics_backend: GraphicsBackend,
    pub schema_version: u32,
}

impl StartupFields {
    pub fn current(version: &str, graphics_backend: GraphicsBackend, schema_version: u32) -> Self {
        let mut parts = version.split(['.', '-', '+']);
        let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let patch = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        Self {
            version_major: major,
            version_minor: minor,
            version_patch: patch,
            os: OsKind::current(),
            arch: ArchKind::current(),
            graphics_backend,
            schema_version,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowFields {
    pub backend: GraphicsBackend,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagMode {
    Auto,
    Code,
    Eco,
    Web,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagRoute {
    Chat,
    Code,
    Eco,
    Web,
    SystemRead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagToolPack {
    None,
    SystemSnapshot,
    SystemRead,
    WorkspaceRead,
    WorkspaceFull,
    Web,
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagTrustLevel {
    Standard,
    WorkspaceAuto,
    ExtendedPc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnStartFields {
    pub mode: DiagMode,
    pub route: DiagRoute,
    pub tool_pack: DiagToolPack,
    pub trust_level: DiagTrustLevel,
    pub has_workspace: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnResultKind {
    Completed,
    Cancelled,
    MaxSteps,
    BudgetExhausted,
    RateLimited,
    NetworkError,
    AuthError,
    ProtocolError,
    DispatchBusy,
    InternalError,
}

impl TurnResultKind {
    pub fn is_problem(self) -> bool {
        !matches!(self, Self::Completed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnFinishFields {
    pub result: TurnResultKind,
    pub elapsed_ms: u64,
    pub steps: u16,
    pub retry_count: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpOperation {
    Chat,
    Models,
    Usage,
    SiteConfig,
    GatewayStatus,
    Media,
    WebFetch,
    UpdateCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpMode {
    StreamSse,
    Json,
    HeadOrGet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpStartFields {
    pub operation: HttpOperation,
    pub attempt_no: u8,
    pub http_mode: HttpMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    NotSent,
    Unknown,
    Partial,
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagErrorKind {
    None,
    Connect,
    Dns,
    Tls,
    Timeout,
    HttpStatus,
    RateLimited,
    Unauthorized,
    UnrecognizedStream,
    TruncatedStream,
    EmptyStream,
    DecodeError,
    DispatchBusy,
    Cancelled,
    RedirectBlocked,
    PolicyBlocked,
    ResponseTooLarge,
    Io,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpFinishFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_event_ms: Option<u64>,
    pub total_ms: u64,
    pub delivery: DeliveryState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<DiagErrorKind>,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryReason {
    RateLimited,
    TransientServer,
    ConnectNotSent,
    EmptyNotSent,
    FallbackRoute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryFields {
    pub reason: RetryReason,
    pub delay_ms: u64,
    pub attempt_no: u8,
    pub switch_route: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamPrefixKind {
    Empty,
    Sse,
    JsonObject,
    JsonArray,
    Html,
    PlainText,
    Binary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamRejectFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub prefix_len: u32,
    pub prefix_kind: StreamPrefixKind,
    pub observed_output: bool,
    pub delivery: DeliveryState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolName {
    ReadFile,
    ListFiles,
    SearchFiles,
    WriteFile,
    ApplyPatch,
    RunCommand,
    SystemSnapshot,
    WebFetch,
    CsvInspect,
    MemoryNote,
    ProjectMap,
    MediaTool,
    Unknown,
}

impl ToolName {
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "read_file" => Self::ReadFile,
            "list_dir" | "list_files" => Self::ListFiles,
            "search_files" | "grep_search" | "search_text" => Self::SearchFiles,
            "write_file" => Self::WriteFile,
            "apply_patch" => Self::ApplyPatch,
            "run_command" => Self::RunCommand,
            "system_snapshot" => Self::SystemSnapshot,
            "web_fetch" => Self::WebFetch,
            "csv_inspect" | "inspect_csv" => Self::CsvInspect,
            "memory_save" | "memory_note" => Self::MemoryNote,
            "project_map" => Self::ProjectMap,
            "generate_image" | "generate_speech" | "media_export" => Self::MediaTool,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagCapability {
    WorkspaceRead,
    WorkspaceEdit,
    CommandRun,
    SnapshotBasic,
    SnapshotProcesses,
    WebFetch,
    SystemRead,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    AllowOnce,
    AllowSession,
    Deny,
    Cancelled,
    Expired,
    PolicyRefused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalSource {
    UserPrompt,
    SessionGrant,
    TrustPolicy,
    HardRule,
    SystemCancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalFields {
    pub tool_kind: ToolName,
    pub capability: DiagCapability,
    pub decision: ApprovalDecision,
    pub source: ApprovalSource,
    pub wait_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolOutcome {
    Ok,
    Failed,
    Denied,
    Cancelled,
    TimedOut,
    PolicyRefused,
    InvalidArgs,
    Busy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolFinishFields {
    pub tool_kind: ToolName,
    pub outcome: ToolOutcome,
    pub duration_ms: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    PowerShellCim,
    PowerCfg,
    NvidiaSmi,
    Lspci,
    Sensors,
    Disks,
    TaskKill,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbePhase {
    Resolve,
    Spawn,
    Read,
    Parse,
    Cleanup,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeFailure {
    Unsupported,
    UntrustedPath,
    MissingBinary,
    EnvironmentMissing,
    SpawnDenied,
    SpawnFailed,
    ReaderFailed,
    Timeout,
    PipeTimeout,
    OutputLimit,
    NonZeroExit,
    InvalidEncoding,
    EmptyOutput,
    ParseEmpty,
    Cancelled,
    TerminationUnconfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeExitClass {
    None,
    Zero,
    NonZero,
    Signaled,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeFinishFields {
    pub probe: ProbeKind,
    pub phase: ProbePhase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<ProbeFailure>,
    pub duration_ms: u64,
    pub exit_class: ProbeExitClass,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReasonKind {
    NormalExit,
    UserCancel,
    Timeout,
    Shutdown,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessStopFields {
    pub reason: StopReasonKind,
    pub root_reaped: bool,
    pub tree_confirmed: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyringOutcome {
    Ok,
    Empty,
    Timeout,
    Busy,
    SpawnFailed,
    Error,
    WorkerExited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyringFields {
    pub result: KeyringOutcome,
    pub elapsed_ms: u64,
    pub worker_busy: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateCheckOutcome {
    UpToDate,
    UpdateAvailable,
    SkippedCustomEndpoint,
    SkippedCached,
    OfflineOrTimeout,
    InvalidPayload,
    UntrustedUrl,
    UntrustedKey,
    SignatureInvalid,
    ManifestExpired,
    DowngradeBlocked,
}

impl UpdateCheckOutcome {
    pub fn is_problem(self) -> bool {
        matches!(
            self,
            Self::OfflineOrTimeout
                | Self::InvalidPayload
                | Self::UntrustedUrl
                | Self::UntrustedKey
                | Self::SignatureInvalid
                | Self::ManifestExpired
                | Self::DowngradeBlocked
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckDiagFields {
    pub outcome: UpdateCheckOutcome,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanicComponent {
    App,
    Ui,
    Worker,
    Diagnostics,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PanicPhase {
    Startup,
    Config,
    WindowInit,
    Runtime,
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanicFields {
    pub component: PanicComponent,
    pub phase: PanicPhase,
}

/// Non-blocking sink for typed diagnostic records.
pub trait DiagSink: Send + Sync {
    fn emit(&self, record: DiagRecord);
}

/// Default sink that discards all diagnostic events without allocating.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopDiagSink;

impl DiagSink for NoopDiagSink {
    fn emit(&self, _record: DiagRecord) {}
}

pub fn noop_diag_sink() -> Arc<dyn DiagSink> {
    Arc::new(NoopDiagSink)
}

/// Cloneable, `Debug`-safe bundle pairing a [`DiagSink`] with its [`DiagSequencer`].
#[derive(Clone)]
pub struct DiagHandle {
    sink: Arc<dyn DiagSink>,
    sequencer: Arc<DiagSequencer>,
}

impl DiagHandle {
    pub fn new(sink: Arc<dyn DiagSink>, sequencer: Arc<DiagSequencer>) -> Self {
        Self { sink, sequencer }
    }

    pub fn sequencer(&self) -> &DiagSequencer {
        &self.sequencer
    }

    pub fn next_operation_id(&self) -> OperationId {
        self.sequencer.next_operation_id()
    }

    pub fn emit(
        &self,
        turn_id: Option<u64>,
        correlation_id: Option<OperationId>,
        event: DiagEvent,
    ) {
        let record = self.sequencer.build(turn_id, correlation_id, event);
        self.sink.emit(record);
    }
}

impl std::fmt::Debug for DiagHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiagHandle")
            .field("run_id", &self.sequencer.run_id().to_hex())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonl_roundtrip_and_size_cap() {
        let run = RunNonce::from_bytes([0x12; 16]);
        let seq = DiagSequencer::new(run);
        let rec = seq.build(
            Some(6),
            Some(OperationId(12)),
            DiagEvent::HttpFinished(HttpFinishFields {
                status: Some(200),
                headers_ms: Some(410),
                first_event_ms: Some(500),
                total_ms: 892,
                delivery: DeliveryState::Unknown,
                error_kind: Some(DiagErrorKind::UnrecognizedStream),
                cancelled: false,
            }),
        );
        let line = rec.to_jsonl_line().expect("valid JSONL line");
        assert!(line.ends_with('\n'));
        assert!(line.len() <= MAX_DIAG_LINE_BYTES);
        let decoded = DiagRecord::from_jsonl_line(&line).expect("must decode");
        assert_eq!(decoded, rec);
        assert!(decoded.event.is_problem());
        assert!(decoded.event.is_support_relevant());
    }

    #[test]
    fn unknown_tool_names_collapse_to_unknown() {
        assert_eq!(ToolName::parse("system_snapshot"), ToolName::SystemSnapshot);
        assert_eq!(
            ToolName::parse("custom_dir/secret-tool?token=abc"),
            ToolName::Unknown
        );
    }

    #[test]
    fn invalid_or_oversized_jsonl_rejected() {
        let huge = format!("{{\"schema\":1,\"pad\":\"{}\"}}\n", "x".repeat(MAX_DIAG_LINE_BYTES));
        assert!(DiagRecord::from_jsonl_line(&huge).is_none());
        assert!(DiagRecord::from_jsonl_line("startup version=0.1.1").is_none());
        assert!(DiagRecord::from_jsonl_line("{\"schema\":99,\"timestamp_ms\":0,\"seq\":1,\"run_id\":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],\"event\":\"panic_observed\",\"component\":\"app\",\"phase\":\"runtime\"}").is_none());
    }
}
