use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use grep_regex::RegexMatcherBuilder;
use grep_searcher::{BinaryDetection, Searcher, SearcherBuilder, Sink, SinkMatch};
use ignore::WalkBuilder;
use serde_json::{Value, json};
use similar::TextDiff;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::watch;

use crate::csv_tool::analyze_csv;
use crate::dejavu::FailureCode;
use crate::governor::{
    RED_ZONE_MAX_READ_LINES, RED_ZONE_MAX_SEARCH_RESULTS, RED_ZONE_MAX_TOOL_OUTPUT_BYTES,
};
use crate::profiles::Profile;
use crate::project_map::{MapLimits, build_project_map, list_dir as list_dir_impl};
use crate::security::{
    ApprovalDecision, ApprovalRegistry, ApprovalView, CheckpointError, CheckpointManager,
    CommandSpec, Digest, Impact, JailError, PerFolderWriteLock, PrepareRequest, PreparedSpawn,
    Rev, SessionGrants, SpawnError, SpawnPermit, Surface, ToolKind, WorkspaceJail, WriteLease,
    detect_line_endings, digest_bytes, evaluate_tool_policy, evaluate_tool_policy_at,
    normalize_line_endings, prepare_spawn, redact_secrets, restore_line_endings, sha256_hex,
    spawn_authorized,
};
use crate::storage::Storage;
use crate::web_fetch::{WebFetchConfig, WebFetchError, fetch_web_document};

pub const ECO_MAX_READ_LINES: usize = 120;
pub const CODE_MAX_READ_LINES: usize = 400;
pub const ECO_MAX_LINE_CHARS: usize = 250;
pub const CODE_MAX_LINE_CHARS: usize = 500;
pub const GLOB_MAX_RESULTS: usize = 200;
pub const SEARCH_MAX_RESULTS: usize = 100;
pub const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 30;
pub const MAX_COMMAND_TIMEOUT_SECS: u64 = 120;
pub const MAX_TOOL_OUTPUT_BYTES: usize = 32 * 1024;
pub const MAX_DIFF_BYTES: usize = 64 * 1024;
const COMMAND_CAPTURE_MAX_BYTES: usize = 256 * 1024;
const COMMAND_HEAD_BYTES: usize = 32 * 1024;
const COMMAND_TAIL_BYTES: usize = 64 * 1024;
const COMMAND_DIAG_BYTES: usize = 64 * 1024;
const COMMAND_MODEL_SUCCESS_BYTES: usize = 600;
const COMMAND_MODEL_SUCCESS_ECO_BYTES: usize = 300;
const COMMAND_MODEL_FAILURE_BYTES: usize = 3_500;
const COMMAND_MODEL_FAILURE_ECO_BYTES: usize = 1_500;

static NEXT_IO_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolName {
    AnalyzeCsv,
    ApplyPatch,
    Glob,
    ListDir,
    ProjectMap,
    ReadFile,
    RunCommand,
    SearchText,
    SystemSnapshot,
    WebFetch,
    WriteFile,
}

impl ToolName {
    pub const ALL: [ToolName; 11] = [
        ToolName::AnalyzeCsv,
        ToolName::ApplyPatch,
        ToolName::Glob,
        ToolName::ListDir,
        ToolName::ProjectMap,
        ToolName::ReadFile,
        ToolName::RunCommand,
        ToolName::SearchText,
        ToolName::SystemSnapshot,
        ToolName::WebFetch,
        ToolName::WriteFile,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ToolName::AnalyzeCsv => "analyze_csv",
            ToolName::ApplyPatch => "apply_patch",
            ToolName::Glob => "glob",
            ToolName::ListDir => "list_dir",
            ToolName::ProjectMap => "project_map",
            ToolName::ReadFile => "read_file",
            ToolName::RunCommand => "run_command",
            ToolName::SearchText => "search_text",
            ToolName::SystemSnapshot => "system_snapshot",
            ToolName::WebFetch => "web_fetch",
            ToolName::WriteFile => "write_file",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|tool| tool.as_str() == name)
    }

    pub fn kind(self) -> ToolKind {
        match self {
            ToolName::AnalyzeCsv
            | ToolName::ReadFile
            | ToolName::ListDir
            | ToolName::ProjectMap
            | ToolName::SystemSnapshot
            | ToolName::WebFetch => ToolKind::Read,
            ToolName::Glob | ToolName::SearchText => ToolKind::Search,
            ToolName::ApplyPatch | ToolName::WriteFile => ToolKind::Write,
            ToolName::RunCommand => ToolKind::Shell,
        }
    }
}

/// Stable alphabetical subsets of tools exposed to preserve prompt-cache prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolPack {
    None,
    SystemRead,
    ReadOnly,
    Code,
    Web,
}

impl ToolPack {
    pub const fn as_str(self) -> &'static str {
        match self {
            ToolPack::None => "none",
            ToolPack::SystemRead => "system_read",
            ToolPack::Web => "web",
            ToolPack::ReadOnly => "read_only",
            ToolPack::Code => "code",
        }
    }

    pub const fn tools(self) -> &'static [ToolName] {
        match self {
            ToolPack::None => &[],
            ToolPack::SystemRead => &[ToolName::SystemSnapshot],
            ToolPack::Web => &[ToolName::WebFetch],
            ToolPack::ReadOnly => &[
                ToolName::AnalyzeCsv,
                ToolName::Glob,
                ToolName::ListDir,
                ToolName::ProjectMap,
                ToolName::ReadFile,
                ToolName::SearchText,
            ],
            ToolPack::Code => &ToolName::ALL,
        }
    }

    pub fn allows(self, tool: ToolName) -> bool {
        self.tools().contains(&tool)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolDefinition {
    pub name: ToolName,
    pub description: &'static str,
    pub parameters: Value,
}

impl ToolDefinition {
    pub fn to_json(&self) -> Value {
        json!({
            "type": "function",
            "function": {
                "name": self.name.as_str(),
                "description": self.description,
                "parameters": self.parameters,
            }
        })
    }
}

/// Returns OpenAI-compatible function definitions for a specific [`ToolPack`].
pub fn tool_definitions_for(pack: ToolPack) -> Vec<Value> {
    pack.tools()
        .iter()
        .map(|&name| definition(name).to_json())
        .collect()
}

/// Returns OpenAI-compatible function definitions in a stable alphabetical order.
pub fn tool_definitions() -> Vec<Value> {
    tool_definitions_for(ToolPack::Code)
}

fn definition(name: ToolName) -> ToolDefinition {
    match name {
        ToolName::AnalyzeCsv => ToolDefinition {
            name,
            description: "Analyze a CSV/TSV file locally: delimiter, schema, row/duplicate counts, numeric sums/min/max/avg, and up to 5 sample rows.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Workspace-relative CSV/TSV file path."}
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        },
        ToolName::ApplyPatch => ToolDefinition {
            name,
            description: "Apply one or multiple non-overlapping text edits atomically to an existing UTF-8 file, preserving line endings. Supports optional revision check and creates one checkpoint.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Workspace-relative file path."},
                    "revision": {"type": "string", "description": "Optional rev=<8hex> or full SHA-256 from read_file."},
                    "old_text": {"type": "string", "description": "Exact text to replace (single edit mode)."},
                    "new_text": {"type": "string", "description": "Replacement text (single edit mode)."},
                    "edits": {
                        "type": "array",
                        "description": "Multiple atomic edits against the initial snapshot.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "start_line": {"type": "integer", "minimum": 1, "description": "Optional 1-based start line hint."},
                                "old_text": {"type": "string"},
                                "new_text": {"type": "string"}
                            },
                            "required": ["old_text", "new_text"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        },
        ToolName::Glob => ToolDefinition {
            name,
            description: "List workspace files matching a simple glob pattern (*, **, ?). Respects ignore files, hides dotfiles, sorts paths, and caps results.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Workspace-relative glob pattern using forward slashes."},
                    "max_results": {"type": "integer", "minimum": 1, "maximum": GLOB_MAX_RESULTS, "description": "Maximum number of paths to return."}
                },
                "required": ["pattern"],
                "additionalProperties": false
            }),
        },
        ToolName::ListDir => ToolDefinition {
            name,
            description: "List files and folders inside a single workspace directory deterministically without spawning a shell.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Optional workspace-relative directory path; defaults to workspace root."},
                    "max_entries": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Maximum number of entries to return."}
                },
                "additionalProperties": false
            }),
        },
        ToolName::ProjectMap => ToolDefinition {
            name,
            description: "Build a compact deterministic tree overview of the workspace respecting ignore rules and build-directory exclusions.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "max_depth": {"type": "integer", "minimum": 1, "maximum": 4, "description": "Maximum directory depth to include (defaults to 3)."}
                },
                "additionalProperties": false
            }),
        },
        ToolName::ReadFile => ToolDefinition {
            name,
            description: "Read a UTF-8 workspace file by numbered lines. The maximum number of lines depends on the active profile.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Workspace-relative file path."},
                    "start_line": {"type": "integer", "minimum": 1, "description": "First 1-based line to return."},
                    "max_lines": {"type": "integer", "minimum": 1, "description": "Maximum number of lines to return."}
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        },
        ToolName::RunCommand => ToolDefinition {
            name,
            description: "Run a shell command in the workspace root with a bounded timeout. Requires approval; output is redacted and truncated.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Command line to execute."},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": MAX_COMMAND_TIMEOUT_SECS, "description": "Timeout in seconds."}
                },
                "required": ["command"],
                "additionalProperties": false
            }),
        },
        ToolName::SearchText => ToolDefinition {
            name,
            description: "Search workspace text files with a regular expression. Respects ignore files, hides dotfiles, caps results, and redacts detected secrets.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Regular expression to search for."},
                    "max_results": {"type": "integer", "minimum": 1, "maximum": SEARCH_MAX_RESULTS, "description": "Maximum number of matching lines to return."},
                    "case_sensitive": {"type": "boolean", "description": "Whether matching is case-sensitive; defaults to true."}
                },
                "required": ["query"],
                "additionalProperties": false
            }),
        },
        ToolName::SystemSnapshot => ToolDefinition {
            name,
            description: "Read a safe local snapshot of this computer: OS version, CPU (model/freq/usage), GPU (model, VRAM, GTT, utilization, temp, driver/power if available), temperature sensors, RAM/swap, anonymized disk sizes, and process names/CPU%/RAM MiB (on Windows also RAM sticks/speed, disk media types, power plan). No command lines, env vars, or personal file contents. Requires user approval. Call at most once per turn unless the user asks for another check.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "process_filter": {"type": "string", "description": "Optional process name substring to check (for example: dota2, chrome)."}
                },
                "additionalProperties": false
            }),
        },
        ToolName::WebFetch => ToolDefinition {
            name,
            description: "Fetch a public HTTPS web page and return sanitized plain text wrapped as untrusted external data.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Public HTTPS URL (port 443, no credentials)."}
                },
                "required": ["url"],
                "additionalProperties": false
            }),
        },
        ToolName::WriteFile => ToolDefinition {
            name,
            description: "Create or overwrite a UTF-8 workspace file while preserving an existing file's line ending style. Use mode=\"create\" to avoid overwriting existing files.",
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Workspace-relative file path."},
                    "content": {"type": "string", "description": "Complete new file content."},
                    "mode": {"type": "string", "enum": ["create", "replace"], "description": "Optional write guard: create fails if file exists; replace requires UTF-8 for existing files."}
                },
                "required": ["path", "content"],
                "additionalProperties": false
            }),
        },
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error(transparent)]
    Jail(#[from] JailError),
    #[error("tool policy denied request: {0}")]
    Denied(String),
    #[error(transparent)]
    Checkpoint(#[from] CheckpointError),
    #[error("unknown tool `{0}`")]
    UnknownTool(String),
    #[error("invalid arguments for `{tool}`: {message}")]
    InvalidArguments { tool: &'static str, message: String },
    #[error("file not found: {0}")]
    NotFound(String),
    #[error("path is not a regular file: {0}")]
    NotAFile(String),
    #[error("file is not valid UTF-8: {0}")]
    NotUtf8(String),
    #[error("EDIT_NOT_FOUND\nfile={path}\nClosest candidate:\n{hints}\nRetry using exact text from these lines.\nNo files changed.")]
    PatchNotFound { path: String, hints: String },
    #[error("EDIT_AMBIGUOUS\nmatches={matches}\nlines={lines}\nAdd one neighboring line.\nNo files changed.")]
    PatchAmbiguous {
        path: String,
        matches: usize,
        lines: String,
    },
    #[error("STALE_REVISION\nfile={path}\nexpected={expected}\ncurrent={current}\nRefresh this range before editing.\nNo files changed.")]
    StaleRevision {
        path: String,
        expected: String,
        current: String,
    },
    #[error("EDIT_OVERLAP\nfile={path}\nOverlapping edits at lines {lines}.\nMerge them into one edit.\nNo files changed.")]
    PatchOverlap { path: String, lines: String },
    #[error("command timed out after {0}s")]
    CommandTimeout(u64),
    #[error("command cancelled")]
    CommandCancelled,
    #[error("regex error: {0}")]
    Regex(String),
    #[error("invalid JSON arguments: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tool execution failed: {0}")]
    Other(String),
}

#[derive(Debug, Clone)]
pub struct Cancellation {
    tx: Arc<watch::Sender<bool>>,
}

impl Cancellation {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx: Arc::new(tx) }
    }

    pub fn cancel(&self) {
        self.tx.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }

    /// Waits asynchronously until cancellation is signaled (returns immediately if already cancelled).
    pub async fn cancelled(&self) {
        let mut rx = self.subscribe();
        if *rx.borrow() {
            return;
        }
        let _ = rx.wait_for(|cancelled| *cancelled).await;
    }

    fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }
}

impl Default for Cancellation {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
pub struct ToolContext<'a> {
    pub jail: &'a WorkspaceJail,
    pub storage: &'a Storage,
    pub session_id: i64,
    pub step_id: i64,
    pub profile: Profile,
    pub grants: &'a SessionGrants,
    pub tight_limits: bool,
    pub eco_mode: bool,
    pub expected_sha256: Option<&'a str>,
    pub change_set_id: Option<&'a str>,
    pub auto_write_budget:
        Option<&'a std::sync::Mutex<crate::security::WorkspaceAutoBudget>>,
    pub cancellation: Option<&'a Cancellation>,
    pub one_shot_approved: bool,
    pub now: Option<Instant>,
}

impl<'a> ToolContext<'a> {
    pub fn new(
        jail: &'a WorkspaceJail,
        storage: &'a Storage,
        session_id: i64,
        step_id: i64,
        profile: Profile,
        grants: &'a SessionGrants,
    ) -> Self {
        Self {
            jail,
            storage,
            session_id,
            step_id,
            profile,
            grants,
            tight_limits: false,
            eco_mode: profile == Profile::Eco,
            expected_sha256: None,
            change_set_id: None,
            auto_write_budget: None,
            cancellation: None,
            one_shot_approved: false,
            now: None,
        }
    }

    pub fn with_tight_limits(mut self, tight_limits: bool) -> Self {
        self.tight_limits = tight_limits;
        self
    }

    pub fn with_eco_mode(mut self, eco_mode: bool) -> Self {
        self.eco_mode = eco_mode;
        self
    }

    pub fn with_expected_sha256(mut self, expected_sha256: &'a str) -> Self {
        self.expected_sha256 = Some(expected_sha256);
        self
    }

    pub fn with_change_set_id(mut self, change_set_id: &'a str) -> Self {
        self.change_set_id = Some(change_set_id);
        self
    }

    pub fn with_auto_write_budget(
        mut self,
        auto_write_budget: &'a std::sync::Mutex<crate::security::WorkspaceAutoBudget>,
    ) -> Self {
        self.auto_write_budget = Some(auto_write_budget);
        self
    }

    pub fn with_cancellation(mut self, cancellation: &'a Cancellation) -> Self {
        self.cancellation = Some(cancellation);
        self
    }

    pub fn with_one_shot_approved(mut self, one_shot_approved: bool) -> Self {
        self.one_shot_approved = one_shot_approved;
        self
    }

    pub fn with_now(mut self, now: Instant) -> Self {
        self.now = Some(now);
        self
    }
}

/// Structured unified diff payload attached to approval requests and write tool outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffPayload {
    pub path: String,
    pub unified_diff: String,
    pub added: usize,
    pub removed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    pub text: String,
    pub checkpoint_id: Option<i64>,
    pub truncated: bool,
    pub diff: Option<DiffPayload>,
    pub failed: bool,
    pub failure: Option<FailureCode>,
}

impl ToolOutput {
    pub fn success(
        text: String,
        checkpoint_id: Option<i64>,
        truncated: bool,
        diff: Option<DiffPayload>,
    ) -> Self {
        Self {
            text,
            checkpoint_id,
            truncated,
            diff,
            failed: false,
            failure: None,
        }
    }

    pub fn failure(
        text: String,
        checkpoint_id: Option<i64>,
        truncated: bool,
        diff: Option<DiffPayload>,
        code: FailureCode,
    ) -> Self {
        Self {
            text,
            checkpoint_id,
            truncated,
            diff,
            failed: true,
            failure: Some(code),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub tool: &'static str,
    pub kind: ToolKind,
    pub target: String,
    pub preview: String,
    pub diff: Option<DiffPayload>,
    pub one_shot_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolOutcome {
    Completed(ToolOutput),
    ApprovalRequired(ApprovalRequest),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadFileResult {
    pub path: String,
    pub rev: String,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub truncated: bool,
    pub lines: Vec<String>,
}

impl ReadFileResult {
    pub fn render(&self) -> String {
        let mut out = format!(
            "{} rev={} (lines {}-{} of {}){}\n",
            self.path,
            self.rev,
            self.start_line,
            self.end_line,
            self.total_lines,
            if self.truncated { " [truncated]" } else { "" }
        );
        for (offset, line) in self.lines.iter().enumerate() {
            out.push_str(&format!("{}: {}\n", self.start_line + offset, line));
        }
        out
    }
}

/// Optional write guard for [`write_file_with_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WriteMode {
    #[default]
    Auto,
    Create,
    Replace,
}

/// One edit entry for [`apply_patch_multi`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchEdit {
    pub start_line: Option<usize>,
    pub old_text: String,
    pub new_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobResult {
    pub pattern: String,
    pub paths: Vec<String>,
    pub truncated: bool,
}

impl GlobResult {
    pub fn render(&self) -> String {
        let mut out = self.paths.join("\n");
        if self.truncated {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str("[truncated]");
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchMatch {
    pub path: String,
    pub line_number: usize,
    pub line: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchResult {
    pub matches: Vec<SearchMatch>,
    pub truncated: bool,
}

impl SearchResult {
    pub fn render(&self) -> String {
        let mut out = self
            .matches
            .iter()
            .map(|item| format!("{}:{}: {}", item.path, item.line_number, item.line))
            .collect::<Vec<_>>()
            .join("\n");
        if self.truncated {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str("[truncated]");
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandResult {
    pub exit_code: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

impl CommandResult {
    pub fn render(&self) -> String {
        let code = self
            .exit_code
            .map(|value| value.to_string())
            .unwrap_or_else(|| "none".to_owned());
        format!(
            "exit code: {code}\nstdout:\n{}\nstderr:\n{}",
            self.stdout, self.stderr
        )
    }
}

/// Counts inserted and deleted lines between `old_text` and `new_text`.
pub fn count_diff_lines(old_text: &str, new_text: &str) -> (usize, usize) {
    if old_text == new_text {
        return (0, 0);
    }
    let diff = TextDiff::from_lines(old_text, new_text);
    let mut added = 0usize;
    let mut removed = 0usize;
    for change in diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Insert => added += 1,
            similar::ChangeTag::Delete => removed += 1,
            similar::ChangeTag::Equal => {}
        }
    }
    (added, removed)
}

fn build_diff_payload(path: &str, old_text: &str, new_text: &str) -> DiffPayload {
    let (added, removed) = count_diff_lines(old_text, new_text);
    let diff = unified_diff(path, old_text, new_text);
    DiffPayload {
        path: path.to_owned(),
        unified_diff: diff,
        added,
        removed,
    }
}

/// Renders a unified diff with 3 context lines. Empty when texts are equal.
pub fn unified_diff(path: &str, old_text: &str, new_text: &str) -> String {
    if old_text == new_text {
        return String::new();
    }
    let old_header = format!("a/{path}");
    let new_header = format!("b/{path}");
    let text_diff = TextDiff::from_lines(old_text, new_text);
    let mut diff = text_diff.unified_diff();
    diff.context_radius(3);
    diff.header(&old_header, &new_header);
    let rendered = diff.to_string();
    let (rendered, _) = truncate_string(rendered, MAX_DIFF_BYTES);
    rendered
}

/// Computes the canonical relative path and SHA-256 hex digest for a readable workspace file.
pub fn read_file_digest(ctx: &ToolContext<'_>, path: &str) -> Result<(String, String), ToolError> {
    let (resolved, rel) = resolve_read_path(ctx, path)?;
    let metadata = fs::metadata(&resolved).map_err(|err| map_read_error(err, &rel))?;
    if !metadata.is_file() {
        return Err(ToolError::NotAFile(rel));
    }
    let raw_bytes = fs::read(&resolved).map_err(|err| map_read_error(err, &rel))?;
    Ok((rel, sha256_hex(&raw_bytes)))
}

pub fn read_file(
    ctx: &ToolContext<'_>,
    path: &str,
    start_line: Option<usize>,
    max_lines: Option<usize>,
) -> Result<ReadFileResult, ToolError> {
    let (resolved, rel) = resolve_read_path(ctx, path)?;
    let start_line = start_line.unwrap_or(1);
    if start_line == 0 {
        return Err(ToolError::InvalidArguments {
            tool: "read_file",
            message: "`start_line` must be at least 1".to_owned(),
        });
    }
    let mut profile_limit = match ctx.profile {
        Profile::Code => CODE_MAX_READ_LINES,
        Profile::Eco | Profile::Web => ECO_MAX_READ_LINES,
    };
    if ctx.tight_limits {
        profile_limit = profile_limit.min(RED_ZONE_MAX_READ_LINES);
    }
    let max_line_chars = if ctx.eco_mode || ctx.profile == Profile::Eco {
        ECO_MAX_LINE_CHARS
    } else {
        CODE_MAX_LINE_CHARS
    };
    let requested = max_lines.unwrap_or(profile_limit);
    if requested == 0 {
        return Err(ToolError::InvalidArguments {
            tool: "read_file",
            message: "`max_lines` must be at least 1".to_owned(),
        });
    }
    let limit = requested.min(profile_limit);

    let metadata = fs::metadata(&resolved).map_err(|err| map_read_error(err, &rel))?;
    if !metadata.is_file() {
        return Err(ToolError::NotAFile(rel));
    }
    let raw_bytes = fs::read(&resolved).map_err(|err| map_read_error(err, &rel))?;
    let rev: String = sha256_hex(&raw_bytes).chars().take(8).collect();
    let raw = String::from_utf8(raw_bytes).map_err(|_| ToolError::NotUtf8(rel.clone()))?;
    let normalized = normalize_line_endings(&raw);
    let all_lines = split_lines(&normalized);
    let total_lines = all_lines.len();
    let start_index = start_line - 1;
    let end_index = start_index.saturating_add(limit).min(total_lines);
    let mut line_truncated = false;
    let lines = if start_index < total_lines {
        all_lines[start_index..end_index]
            .iter()
            .map(|line| {
                let redacted = redact_secrets(line);
                let (capped, was_capped) = cap_line_chars(&redacted, max_line_chars);
                if was_capped {
                    line_truncated = true;
                }
                capped
            })
            .collect()
    } else {
        Vec::new()
    };
    let end_line = if lines.is_empty() {
        start_line.saturating_sub(1)
    } else {
        start_line + lines.len() - 1
    };
    Ok(ReadFileResult {
        path: rel,
        rev,
        start_line,
        end_line,
        total_lines,
        truncated: end_index < total_lines || line_truncated,
        lines,
    })
}

pub fn glob(
    ctx: &ToolContext<'_>,
    pattern: &str,
    max_results: Option<usize>,
) -> Result<GlobResult, ToolError> {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return Err(ToolError::InvalidArguments {
            tool: "glob",
            message: "`pattern` must not be empty".to_owned(),
        });
    }
    if let ApprovalDecision::Deny(message) =
        evaluate_tool_policy(ToolKind::Search, pattern, ctx.grants)
    {
        return Err(ToolError::Denied(message));
    }
    let normalized_pattern = pattern.replace('\\', "/");
    let normalized_pattern = normalized_pattern.trim_start_matches("./");
    let limit = max_results
        .unwrap_or(GLOB_MAX_RESULTS)
        .min(GLOB_MAX_RESULTS);
    let mut paths = Vec::new();
    for rel in workspace_files(ctx)? {
        if glob_matches(normalized_pattern, &rel) {
            paths.push(rel);
        }
    }
    paths.sort();
    let truncated = paths.len() > limit;
    paths.truncate(limit);
    Ok(GlobResult {
        pattern: pattern.to_owned(),
        paths,
        truncated,
    })
}

pub fn search_text(
    ctx: &ToolContext<'_>,
    query: &str,
    max_results: Option<usize>,
    case_sensitive: bool,
) -> Result<SearchResult, ToolError> {
    if query.is_empty() {
        return Err(ToolError::InvalidArguments {
            tool: "search_text",
            message: "`query` must not be empty".to_owned(),
        });
    }
    let mut builder = RegexMatcherBuilder::new();
    builder.case_insensitive(!case_sensitive);
    let matcher = builder
        .build(query)
        .map_err(|err| ToolError::Regex(err.to_string()))?;
    let max_cap = if ctx.tight_limits {
        SEARCH_MAX_RESULTS.min(RED_ZONE_MAX_SEARCH_RESULTS)
    } else {
        SEARCH_MAX_RESULTS
    };
    let limit = max_results.unwrap_or(max_cap).min(max_cap);
    let stop_at = limit.saturating_add(1);
    let mut searcher = SearcherBuilder::new()
        .line_number(true)
        .binary_detection(BinaryDetection::quit(b'\x00'))
        .build();
    let mut matches: Vec<SearchMatch> = Vec::new();

    for rel in workspace_files(ctx)? {
        if matches.len() >= stop_at {
            break;
        }
        let resolved = ctx.jail.resolve(&rel)?;
        let mut sink = GrepSink {
            path: &rel,
            matches: &mut matches,
            stop_at,
        };
        searcher
            .search_path(&matcher, &resolved, &mut sink)
            .map_err(ToolError::Io)?;
    }

    let truncated = matches.len() > limit;
    matches.truncate(limit);
    Ok(SearchResult { matches, truncated })
}

const AUTO_WRITE_BUDGET_BLOCK_RU: &str = "Превышен лимит автоматических правок за ход (20 файлов / 2 МиБ). Подтвердите эту правку отдельно.";

fn prewrite_snapshot_bytes(resolved: &Path, rel: &str) -> Result<usize, ToolError> {
    match fs::metadata(resolved) {
        Ok(metadata) => usize::try_from(metadata.len()).map_err(|_| {
            ToolError::Other(format!("file `{rel}` is too large for snapshot accounting"))
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(err) => Err(ToolError::Io(err)),
    }
}

fn lock_auto_write_budget(
    budget: &std::sync::Mutex<crate::security::WorkspaceAutoBudget>,
) -> std::sync::MutexGuard<'_, crate::security::WorkspaceAutoBudget> {
    match budget.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn auto_write_budget_can_admit(
    ctx: &ToolContext<'_>,
    rel: &str,
    written_bytes: usize,
    snapshot_bytes: usize,
) -> bool {
    let now = ctx.now.unwrap_or_else(Instant::now);
    if ctx.one_shot_approved
        || !ctx
            .grants
            .effective_trust_level_at(now)
            .allows_automatic_workspace_writes()
    {
        return true;
    }
    let Some(budget) = ctx.auto_write_budget else {
        return false;
    };
    lock_auto_write_budget(budget).can_admit(rel, written_bytes, snapshot_bytes)
}

fn auto_write_budget_consume(
    ctx: &ToolContext<'_>,
    rel: &str,
    written_bytes: usize,
    snapshot_bytes: usize,
) -> bool {
    let now = ctx.now.unwrap_or_else(Instant::now);
    if ctx.one_shot_approved
        || !ctx
            .grants
            .effective_trust_level_at(now)
            .allows_automatic_workspace_writes()
    {
        return true;
    }
    let Some(budget) = ctx.auto_write_budget else {
        return false;
    };
    lock_auto_write_budget(budget).try_consume(rel, written_bytes, snapshot_bytes)
}

fn ensure_not_cancelled_or_revoked(ctx: &ToolContext<'_>) -> Result<(), ToolError> {
    let now = ctx.now.unwrap_or_else(Instant::now);
    if ctx.cancellation.is_some_and(Cancellation::is_cancelled) {
        return Err(ToolError::CommandCancelled);
    }
    if !ctx.grants.live_guard_is_valid() {
        return Err(ToolError::Denied(
            "разрешения сессии отозваны или изменены; запись отменена".to_owned(),
        ));
    }
    if ctx.grants.is_elevated_expired_at(now) {
        return Err(ToolError::Denied(
            "срок расширенного доступа истёк; запись отменена".to_owned(),
        ));
    }
    Ok(())
}

fn ensure_write_still_authorized(ctx: &ToolContext<'_>, rel: &str) -> Result<(), ToolError> {
    let now = ctx.now.unwrap_or_else(Instant::now);
    ensure_not_cancelled_or_revoked(ctx)?;
    match evaluate_tool_policy_at(ToolKind::Write, rel, ctx.grants, now) {
        ApprovalDecision::Deny(reason) => Err(ToolError::Denied(reason)),
        ApprovalDecision::Ask => Err(ToolError::Denied(
            "разрешение на запись больше не активно".to_owned(),
        )),
        ApprovalDecision::Allow => Ok(()),
    }
}

fn budget_limit_preview(preview: &str) -> String {
    format!("{AUTO_WRITE_BUDGET_BLOCK_RU}\n\n{preview}")
}

pub fn write_file(
    ctx: &ToolContext<'_>,
    path: &str,
    content: &str,
) -> Result<ToolOutcome, ToolError> {
    write_file_with_mode(ctx, path, content, WriteMode::Auto)
}

pub fn write_file_with_mode(
    ctx: &ToolContext<'_>,
    path: &str,
    content: &str,
    mode: WriteMode,
) -> Result<ToolOutcome, ToolError> {
    let (resolved, rel, decision) = resolve_write_path(ctx, path)?;
    ensure_not_directory(&resolved, &rel)?;
    let expected_sha = current_file_sha256(&resolved)?;
    enforce_write_mode(&resolved, &rel, mode, expected_sha.as_deref(), ctx.expected_sha256)?;
    let (final_bytes, diff_payload, preview) = prepare_write_content(&resolved, &rel, content)?;
    if decision == ApprovalDecision::Ask {
        ensure_not_cancelled_or_revoked(ctx)?;
        return Ok(ToolOutcome::ApprovalRequired(ApprovalRequest {
            tool: ToolName::WriteFile.as_str(),
            kind: ToolKind::Write,
            target: rel,
            preview,
            diff: diff_payload,
            one_shot_only: false,
        }));
    }
    ensure_write_still_authorized(ctx, &rel)?;
    let snapshot_bytes = prewrite_snapshot_bytes(&resolved, &rel)?;
    if !auto_write_budget_can_admit(ctx, &rel, final_bytes.len(), snapshot_bytes) {
        ensure_not_cancelled_or_revoked(ctx)?;
        return Ok(ToolOutcome::ApprovalRequired(ApprovalRequest {
            tool: ToolName::WriteFile.as_str(),
            kind: ToolKind::Write,
            target: rel,
            preview: budget_limit_preview(&preview),
            diff: diff_payload,
            one_shot_only: true,
        }));
    }

    let _lease = acquire_write_lease(ctx.jail)?;
    ensure_not_directory(&resolved, &rel)?;
    let current_sha = current_file_sha256(&resolved)?;
    enforce_write_mode(&resolved, &rel, mode, current_sha.as_deref(), ctx.expected_sha256)?;
    if let Some(expected_from_ctx) = ctx.expected_sha256 {
        let actual = current_sha.as_deref().unwrap_or("");
        if actual != expected_from_ctx {
            return Err(ToolError::Other(format!(
                "file `{rel}` changed since approval preview; re-read and retry"
            )));
        }
    } else if current_sha != expected_sha {
        return Err(ToolError::Other(format!(
            "file `{rel}` changed concurrently before write; re-read and retry"
        )));
    }
    ensure_write_still_authorized(ctx, &rel)?;
    if !auto_write_budget_consume(ctx, &rel, final_bytes.len(), snapshot_bytes) {
        ensure_not_cancelled_or_revoked(ctx)?;
        return Ok(ToolOutcome::ApprovalRequired(ApprovalRequest {
            tool: ToolName::WriteFile.as_str(),
            kind: ToolKind::Write,
            target: rel,
            preview: budget_limit_preview(&preview),
            diff: diff_payload,
            one_shot_only: true,
        }));
    }
    ensure_write_still_authorized(ctx, &rel)?;
    let checkpoint_id = CheckpointManager::snapshot_before_write_in_change_set(
        ctx.storage,
        ctx.jail,
        ctx.session_id,
        ctx.step_id,
        format!("write_file: {rel}"),
        ctx.change_set_id,
        [resolved.as_path()],
    )?;
    run_after_snapshot_hook(&rel);
    if let Err(err) = atomic_write_authorized(ctx, &rel, &resolved, &final_bytes) {
        let _ = ctx.storage.delete_checkpoint(checkpoint_id);
        return Err(err);
    }
    let (added, removed) = diff_payload
        .as_ref()
        .map(|payload| (payload.added, payload.removed))
        .unwrap_or((0, 0));
    CheckpointManager::record_after_write_checked(
        ctx.storage,
        ctx.jail,
        checkpoint_id,
        &rel,
        digest_bytes(&final_bytes),
        (
            u32::try_from(added).unwrap_or(u32::MAX),
            u32::try_from(removed).unwrap_or(u32::MAX),
        ),
    )?;
    Ok(ToolOutcome::Completed(ToolOutput::success(
        format!("wrote {} bytes to {rel}", final_bytes.len()),
        Some(checkpoint_id),
        false,
        diff_payload,
    )))
}

pub fn apply_patch(
    ctx: &ToolContext<'_>,
    path: &str,
    old_text: &str,
    new_text: &str,
) -> Result<ToolOutcome, ToolError> {
    let edit = PatchEdit {
        start_line: None,
        old_text: old_text.to_owned(),
        new_text: new_text.to_owned(),
    };
    apply_patch_multi(ctx, path, None, &[edit])
}

/// Applies one or multiple non-overlapping edits atomically against a single
/// initial snapshot of `path`, optionally checking `revision` (`rev=<8hex>` or
/// full SHA-256) before editing and creating at most one checkpoint.
pub fn apply_patch_multi(
    ctx: &ToolContext<'_>,
    path: &str,
    revision: Option<&str>,
    edits: &[PatchEdit],
) -> Result<ToolOutcome, ToolError> {
    if edits.is_empty() {
        return Err(ToolError::InvalidArguments {
            tool: "apply_patch",
            message: "`edits` must not be empty".to_owned(),
        });
    }
    let (resolved, rel, decision) = resolve_write_path(ctx, path)?;
    ensure_not_directory(&resolved, &rel)?;
    let raw_bytes = fs::read(&resolved).map_err(|err| map_read_error(err, &rel))?;
    let expected_sha = sha256_hex(&raw_bytes);
    check_revision(&rel, &expected_sha, revision)?;
    let raw = String::from_utf8(raw_bytes.clone()).map_err(|_| ToolError::NotUtf8(rel.clone()))?;
    let ending = detect_line_endings(&raw);
    let old_file = normalize_line_endings(&raw);

    let mut spans: Vec<(usize, usize, usize, String)> = Vec::with_capacity(edits.len());
    for edit in edits {
        let patch_old = normalize_line_endings(&edit.old_text);
        if patch_old.is_empty() {
            return Err(ToolError::InvalidArguments {
                tool: "apply_patch",
                message: "`old_text` must not be empty".to_owned(),
            });
        }
        if let Some(hint) = edit.start_line
            && hint == 0
        {
            return Err(ToolError::InvalidArguments {
                tool: "apply_patch",
                message: "`start_line` must be at least 1".to_owned(),
            });
        }
        let patch_new = normalize_line_endings(&edit.new_text);
        let matches = find_patch_match_spans(&old_file, &patch_old);
        if matches.is_empty() {
            let hints = format_patch_miss_hints(&old_file, &patch_old);
            return Err(ToolError::PatchNotFound { path: rel, hints });
        }
        let chosen = if matches.len() == 1 {
            matches[0]
        } else if let Some(hint) = edit.start_line {
            let narrowed: Vec<(usize, usize, usize)> = matches
                .iter()
                .copied()
                .filter(|(_, _, line_no)| *line_no == hint)
                .collect();
            if narrowed.len() == 1 {
                narrowed[0]
            } else {
                let lines = matches
                    .iter()
                    .map(|(_, _, line_no)| line_no.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                return Err(ToolError::PatchAmbiguous {
                    path: rel,
                    matches: matches.len(),
                    lines,
                });
            }
        } else {
            let lines = matches
                .iter()
                .map(|(_, _, line_no)| line_no.to_string())
                .collect::<Vec<_>>()
                .join(",");
            return Err(ToolError::PatchAmbiguous {
                path: rel,
                matches: matches.len(),
                lines,
            });
        };
        spans.push((chosen.0, chosen.1, chosen.2, patch_new));
    }

    spans.sort_by_key(|(start, end, _, _)| (*start, *end));
    for pair in spans.windows(2) {
        let prev = &pair[0];
        let next = &pair[1];
        if next.0 < prev.1 {
            return Err(ToolError::PatchOverlap {
                path: rel,
                lines: format!("{},{}", prev.2, next.2),
            });
        }
    }

    let mut updated_file = old_file.clone();
    for (start, end, _, replacement) in spans.into_iter().rev() {
        updated_file.replace_range(start..end, &replacement);
    }
    let updated_raw = restore_line_endings(&updated_file, ending);
    let diff_payload = build_diff_payload(&rel, &old_file, &updated_file);
    if updated_raw.as_bytes() == raw_bytes.as_slice() {
        return Ok(ToolOutcome::Completed(ToolOutput::success(
            format!("no changes in {rel}"),
            None,
            false,
            Some(diff_payload),
        )));
    }
    let preview = if diff_payload.unified_diff.is_empty() {
        format!("patch {rel} (no textual changes)")
    } else {
        diff_payload.unified_diff.clone()
    };
    if decision == ApprovalDecision::Ask {
        ensure_not_cancelled_or_revoked(ctx)?;
        return Ok(ToolOutcome::ApprovalRequired(ApprovalRequest {
            tool: ToolName::ApplyPatch.as_str(),
            kind: ToolKind::Write,
            target: rel,
            preview,
            diff: Some(diff_payload),
            one_shot_only: false,
        }));
    }
    ensure_write_still_authorized(ctx, &rel)?;
    let snapshot_bytes = raw_bytes.len();
    if !auto_write_budget_can_admit(ctx, &rel, updated_raw.len(), snapshot_bytes) {
        ensure_not_cancelled_or_revoked(ctx)?;
        return Ok(ToolOutcome::ApprovalRequired(ApprovalRequest {
            tool: ToolName::ApplyPatch.as_str(),
            kind: ToolKind::Write,
            target: rel,
            preview: budget_limit_preview(&preview),
            diff: Some(diff_payload),
            one_shot_only: true,
        }));
    }

    let _lease = acquire_write_lease(ctx.jail)?;
    ensure_not_directory(&resolved, &rel)?;
    let fresh_bytes = fs::read(&resolved).map_err(|err| map_read_error(err, &rel))?;
    let fresh_sha = sha256_hex(&fresh_bytes);
    check_revision(&rel, &fresh_sha, revision)?;
    if let Some(expected_from_ctx) = ctx.expected_sha256 {
        if fresh_sha != expected_from_ctx {
            return Err(ToolError::Other(format!(
                "file `{rel}` changed since approval preview; re-read and retry"
            )));
        }
    } else if fresh_sha != expected_sha {
        return Err(ToolError::Other(format!(
            "file `{rel}` changed concurrently before patch; re-read and retry"
        )));
    }
    ensure_write_still_authorized(ctx, &rel)?;
    if !auto_write_budget_consume(ctx, &rel, updated_raw.len(), snapshot_bytes) {
        ensure_not_cancelled_or_revoked(ctx)?;
        return Ok(ToolOutcome::ApprovalRequired(ApprovalRequest {
            tool: ToolName::ApplyPatch.as_str(),
            kind: ToolKind::Write,
            target: rel,
            preview: budget_limit_preview(&preview),
            diff: Some(diff_payload),
            one_shot_only: true,
        }));
    }
    ensure_write_still_authorized(ctx, &rel)?;
    let checkpoint_id = CheckpointManager::snapshot_before_write_in_change_set(
        ctx.storage,
        ctx.jail,
        ctx.session_id,
        ctx.step_id,
        format!("apply_patch: {rel}"),
        ctx.change_set_id,
        [resolved.as_path()],
    )?;
    run_after_snapshot_hook(&rel);
    if let Err(err) = atomic_write_authorized(ctx, &rel, &resolved, updated_raw.as_bytes()) {
        let _ = ctx.storage.delete_checkpoint(checkpoint_id);
        return Err(err);
    }
    CheckpointManager::record_after_write_checked(
        ctx.storage,
        ctx.jail,
        checkpoint_id,
        &rel,
        digest_bytes(updated_raw.as_bytes()),
        (
            u32::try_from(diff_payload.added).unwrap_or(u32::MAX),
            u32::try_from(diff_payload.removed).unwrap_or(u32::MAX),
        ),
    )?;
    Ok(ToolOutcome::Completed(ToolOutput::success(
        format!("patched {rel}"),
        Some(checkpoint_id),
        false,
        Some(diff_payload),
    )))
}

/// User-facing RU warning shown for OS-impacting or unclassified shell commands.
pub const SYSTEM_IMPACT_WARNING_RU: &str = "Изменение настроек Windows / системной среды: откат ОС не гарантируется, разрешение только на один запуск";

const SCRIPT_REV_MAX_BYTES: u64 = 1024 * 1024;

pub(crate) enum PreparedCommand {
    Ready {
        plan: PreparedSpawn,
        permit: SpawnPermit,
    },
    NeedsApproval {
        plan: PreparedSpawn,
        view: ApprovalView,
    },
}

pub(crate) fn prepare_command_for_agent(
    ctx: &ToolContext<'_>,
    registry: &mut ApprovalRegistry,
    turn_id: u64,
    call_id: &str,
    command: &str,
    ttl: Duration,
    now: Instant,
) -> Result<PreparedCommand, ToolError> {
    let plan = prepare_spawn(PrepareRequest {
        jail: ctx.jail,
        grants: ctx.grants,
        session_id: ctx.session_id,
        turn_id,
        step_id: ctx.step_id,
        call_id,
        command,
        ttl,
        now,
    })
    .map_err(map_spawn_error)?;
    let requires_prompt = matches!(plan.impact(), Impact::ConfirmOnce(_))
        || *plan.policy_decision() == ApprovalDecision::Ask;
    if requires_prompt {
        let view = registry.register(&plan).map_err(map_spawn_error)?;
        Ok(PreparedCommand::NeedsApproval { plan, view })
    } else {
        let permit = registry
            .issue_ordinary_if_allowed(&plan, now)
            .map_err(map_spawn_error)?;
        Ok(PreparedCommand::Ready { plan, permit })
    }
}

pub(crate) fn spawn_prepared_command(
    plan: PreparedSpawn,
    permit: SpawnPermit,
    cancellation: Option<&Cancellation>,
) -> Result<crate::process_tree::ProcessTree, ToolError> {
    spawn_authorized(plan, permit, cancellation).map_err(map_spawn_error)
}

pub(crate) async fn wait_command_tree(
    ctx: &ToolContext<'_>,
    mut tree: crate::process_tree::ProcessTree,
    timeout_secs: Option<u64>,
    cancellation: Option<&Cancellation>,
    sink: Option<crate::command_stream::CommandSink>,
) -> Result<ToolOutcome, ToolError> {
    if cancellation.is_some_and(Cancellation::is_cancelled) {
        let _ = crate::process_tree::stop_tree(&mut tree, Duration::from_secs(2)).await;
        return Err(ToolError::CommandCancelled);
    }
    let timeout_secs = timeout_secs
        .unwrap_or(DEFAULT_COMMAND_TIMEOUT_SECS)
        .clamp(1, MAX_COMMAND_TIMEOUT_SECS);
    let stdout_pipe = tree.child_mut().stdout.take();
    let stderr_pipe = tree.child_mut().stderr.take();

    let outcome = {
        let out_sink = sink.clone();
        let err_sink = sink;
        let wait_all = async {
            let out_fut = async {
                match stdout_pipe {
                    Some(pipe) => {
                        read_stream_live(
                            pipe,
                            COMMAND_CAPTURE_MAX_BYTES,
                            crate::command_stream::Pipe::Stdout,
                            out_sink,
                        )
                        .await
                    }
                    None => (StreamCapture::default(), None),
                }
            };
            let err_fut = async {
                match stderr_pipe {
                    Some(pipe) => {
                        read_stream_live(
                            pipe,
                            COMMAND_CAPTURE_MAX_BYTES,
                            crate::command_stream::Pipe::Stderr,
                            err_sink,
                        )
                        .await
                    }
                    None => (StreamCapture::default(), None),
                }
            };
            let ((stdout_cap, out_err), (stderr_cap, err_err), status_res) =
                tokio::join!(out_fut, err_fut, tree.wait());
            let status = status_res?;
            Ok::<_, std::io::Error>((stdout_cap, out_err, stderr_cap, err_err, status))
        };
        tokio::pin!(wait_all);
        let timeout_future = tokio::time::sleep(Duration::from_secs(timeout_secs));
        tokio::pin!(timeout_future);
        tokio::select! {
            biased;
            _ = wait_for_cancel(cancellation) => Err(ToolError::CommandCancelled),
            _ = &mut timeout_future => Err(ToolError::CommandTimeout(timeout_secs)),
            result = &mut wait_all => result.map_err(ToolError::Io),
        }
    };
    let (stdout_cap, out_err, stderr_cap, err_err, status) = match outcome {
        Ok(value) => value,
        Err(err) => {
            let _ = crate::process_tree::stop_tree(&mut tree, Duration::from_secs(2)).await;
            return Err(err);
        }
    };
    if let Some(read_err) = out_err.or(err_err) {
        return Err(ToolError::Io(std::io::Error::other(format!(
            "command pipe read error: {read_err}"
        ))));
    }

    let success = status.success();
    let exit_code = status.code();
    let eco = ctx.eco_mode || ctx.profile == Profile::Eco;
    let byte_budget = match (success, eco) {
        (true, true) => COMMAND_MODEL_SUCCESS_ECO_BYTES,
        (true, false) => COMMAND_MODEL_SUCCESS_BYTES,
        (false, true) => COMMAND_MODEL_FAILURE_ECO_BYTES,
        (false, false) => COMMAND_MODEL_FAILURE_BYTES,
    }
    .min(effective_output_bytes(ctx.tight_limits));
    let (text, truncated) =
        format_command_for_model(exit_code, success, &stdout_cap, &stderr_cap, byte_budget);
    let output = if success {
        ToolOutput::success(text, None, truncated, None)
    } else {
        let code = failure_code_from_status(&status);
        ToolOutput::failure(text, None, truncated, None, code)
    };
    Ok(ToolOutcome::Completed(output))
}

fn map_spawn_error(err: SpawnError) -> ToolError {
    match err {
        SpawnError::EmptyCommand => ToolError::InvalidArguments {
            tool: "run_command",
            message: "`command` must not be empty".to_owned(),
        },
        SpawnError::Cancelled => ToolError::CommandCancelled,
        other => ToolError::Denied(other.user_message_ru()),
    }
}

pub async fn run_command(
    ctx: &ToolContext<'_>,
    command: &str,
    timeout_secs: Option<u64>,
    cancellation: Option<&Cancellation>,
) -> Result<ToolOutcome, ToolError> {
    run_command_live(ctx, command, timeout_secs, cancellation, None).await
}

/// Execute an allowed workspace/read-only shell command via [`PreparedSpawn`] and
/// [`spawn_authorized`], streaming sanitized live chunks to `sink`.
/// `ConfirmOnce`, `Refuse`, and `Unclassified` commands never spawn through this entry point.
pub async fn run_command_live(
    ctx: &ToolContext<'_>,
    command: &str,
    timeout_secs: Option<u64>,
    cancellation: Option<&Cancellation>,
    sink: Option<crate::command_stream::CommandSink>,
) -> Result<ToolOutcome, ToolError> {
    if command.trim().is_empty() {
        return Err(ToolError::InvalidArguments {
            tool: "run_command",
            message: "`command` must not be empty".to_owned(),
        });
    }
    let turn = u64::try_from(ctx.step_id).map_err(|_| {
        ToolError::Denied("некорректный номер шага для проверки системного доступа".to_owned())
    })?;
    let registry = ApprovalRegistry::new();
    let plan = match prepare_spawn(PrepareRequest {
        jail: ctx.jail,
        grants: ctx.grants,
        session_id: ctx.session_id,
        turn_id: turn,
        step_id: ctx.step_id,
        call_id: "direct",
        command,
        ttl: Duration::from_secs(60),
        now: Instant::now(),
    }) {
        Ok(plan) => plan,
        Err(SpawnError::EmptyCommand) => {
            return Err(ToolError::InvalidArguments {
                tool: "run_command",
                message: "`command` must not be empty".to_owned(),
            });
        }
        Err(err) => return Err(map_spawn_error(err)),
    };

    // System-impacting commands NEVER spawn via direct non-interactive callers or SessionGrants.
    if matches!(plan.impact(), Impact::ConfirmOnce(_)) {
        return Ok(shell_approval_required(command, plan.impact()));
    }
    if *plan.policy_decision() == ApprovalDecision::Ask {
        return Ok(shell_approval_required(command, plan.impact()));
    }
    if cancellation.is_some_and(Cancellation::is_cancelled) {
        return Err(ToolError::CommandCancelled);
    }

    let permit = registry
        .issue_ordinary_if_allowed(&plan, Instant::now())
        .map_err(map_spawn_error)?;
    let tree = spawn_prepared_command(plan, permit, cancellation)?;
    wait_command_tree(ctx, tree, timeout_secs, cancellation, sink).await
}

pub async fn execute_tool_for_pack(
    ctx: &ToolContext<'_>,
    allowed_pack: ToolPack,
    name: ToolName,
    arguments: &Value,
    cancellation: Option<&Cancellation>,
) -> Result<ToolOutcome, ToolError> {
    let ctx = if let (Some(cancellation), None) = (cancellation, ctx.cancellation) {
        (*ctx).with_cancellation(cancellation)
    } else {
        *ctx
    };
    let ctx = &ctx;
    if !allowed_pack.allows(name) {
        return Err(ToolError::Denied(format!(
            "tool `{}` is not allowed in the active mode",
            name.as_str()
        )));
    }
    let outcome = match name {
        ToolName::AnalyzeCsv => {
            let path = required_str(arguments, "path", name)?;
            let summary = analyze_csv(ctx, path)?;
            Ok(ToolOutcome::Completed(ToolOutput::success(
                summary.render(),
                None,
                summary.truncated_bytes,
                None,
            )))
        }
        ToolName::ReadFile => {
            let path = required_str(arguments, "path", name)?;
            let start_line = optional_usize(arguments, "start_line", name)?;
            let max_lines = optional_usize(arguments, "max_lines", name)?;
            let result = read_file(ctx, path, start_line, max_lines)?;
            Ok(ToolOutcome::Completed(ToolOutput::success(
                result.render(),
                None,
                result.truncated,
                None,
            )))
        }
        ToolName::Glob => {
            let pattern = required_str(arguments, "pattern", name)?;
            let max_results = optional_usize(arguments, "max_results", name)?;
            let result = glob(ctx, pattern, max_results)?;
            Ok(ToolOutcome::Completed(ToolOutput::success(
                result.render(),
                None,
                result.truncated,
                None,
            )))
        }
        ToolName::ListDir => {
            let path = arguments.get("path").and_then(Value::as_str);
            let max_entries = optional_usize(arguments, "max_entries", name)?.unwrap_or(100);
            let result =
                list_dir_impl(ctx.jail, ctx.grants, path, max_entries).map_err(ToolError::Other)?;
            Ok(ToolOutcome::Completed(ToolOutput::success(
                result.render(),
                None,
                result.truncated,
                None,
            )))
        }
        ToolName::ProjectMap => {
            let mut limits = MapLimits::default();
            if let Some(depth) = optional_usize(arguments, "max_depth", name)? {
                limits.max_depth = depth.clamp(1, 4);
            }
            if ctx.tight_limits {
                limits.max_chars = limits.max_chars.min(RED_ZONE_MAX_TOOL_OUTPUT_BYTES);
            }
            let map = build_project_map(ctx.jail, ctx.grants, limits);
            Ok(ToolOutcome::Completed(ToolOutput::success(
                map.text,
                None,
                map.truncated,
                None,
            )))
        }
        ToolName::SearchText => {
            let query = required_str(arguments, "query", name)?;
            let max_results = optional_usize(arguments, "max_results", name)?;
            let case_sensitive = optional_bool(arguments, "case_sensitive", name)?.unwrap_or(true);
            let result = search_text(ctx, query, max_results, case_sensitive)?;
            Ok(ToolOutcome::Completed(ToolOutput::success(
                result.render(),
                None,
                result.truncated,
                None,
            )))
        }
        ToolName::SystemSnapshot => {
            if !ctx.grants.allow_system_snapshot() {
                return Ok(ToolOutcome::ApprovalRequired(ApprovalRequest {
                    tool: "system_snapshot",
                    kind: ToolKind::Read,
                    target: "system_snapshot".to_owned(),
                    preview: crate::system_snapshot::SYSTEM_SNAPSHOT_PREVIEW_RU.to_owned(),
                    diff: None,
                    one_shot_only: false,
                }));
            }
            if cancellation.is_some_and(Cancellation::is_cancelled) {
                return Err(ToolError::CommandCancelled);
            }
            let filter = arguments
                .get("process_filter")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let rendered = tokio::task::spawn_blocking(move || {
                crate::system_snapshot::collect_system_snapshot(filter.as_deref())
            })
            .await
            .map_err(|err| ToolError::Other(format!("system_snapshot failed: {err}")))?;
            if cancellation.is_some_and(Cancellation::is_cancelled) {
                return Err(ToolError::CommandCancelled);
            }
            Ok(ToolOutcome::Completed(ToolOutput::success(
                rendered,
                None,
                false,
                None,
            )))
        }
        ToolName::WebFetch => {
            let url = required_str(arguments, "url", name)?;
            let doc = fetch_web_document(url, &WebFetchConfig::default(), cancellation)
                .await
                .map_err(|err| match err {
                    WebFetchError::BlockedScheme(_)
                    | WebFetchError::CredentialsNotAllowed
                    | WebFetchError::BlockedPort(_)
                    | WebFetchError::BlockedPrivateIp(_) => ToolError::Denied(err.to_string()),
                    WebFetchError::Cancelled => ToolError::CommandCancelled,
                    other => ToolError::Other(other.to_string()),
                })?;
            Ok(ToolOutcome::Completed(ToolOutput::success(
                doc.render_for_model(),
                None,
                doc.truncated,
                None,
            )))
        }
        ToolName::WriteFile => {
            let path = required_str(arguments, "path", name)?;
            let content = required_str(arguments, "content", name)?;
            let mode = match arguments.get("mode").and_then(Value::as_str) {
                None => WriteMode::Auto,
                Some("create") => WriteMode::Create,
                Some("replace") => WriteMode::Replace,
                Some(other) => {
                    return Err(ToolError::InvalidArguments {
                        tool: "write_file",
                        message: format!("invalid `mode`: `{other}` (expected \"create\" or \"replace\")"),
                    });
                }
            };
            write_file_with_mode(ctx, path, content, mode)
        }
        ToolName::ApplyPatch => {
            let path = required_str(arguments, "path", name)?;
            let revision = arguments.get("revision").and_then(Value::as_str);
            if let Some(raw_edits) = arguments.get("edits") {
                let arr = raw_edits.as_array().ok_or_else(|| ToolError::InvalidArguments {
                    tool: "apply_patch",
                    message: "`edits` must be an array".to_owned(),
                })?;
                let mut edits = Vec::with_capacity(arr.len());
                for item in arr {
                    let start_line = optional_usize(item, "start_line", name)?;
                    let old_text = required_str(item, "old_text", name)?.to_owned();
                    let new_text = required_str(item, "new_text", name)?.to_owned();
                    edits.push(PatchEdit {
                        start_line,
                        old_text,
                        new_text,
                    });
                }
                apply_patch_multi(ctx, path, revision, &edits)
            } else {
                let old_text = required_str(arguments, "old_text", name)?;
                let new_text = required_str(arguments, "new_text", name)?;
                let edit = PatchEdit {
                    start_line: None,
                    old_text: old_text.to_owned(),
                    new_text: new_text.to_owned(),
                };
                apply_patch_multi(ctx, path, revision, &[edit])
            }
        }
        ToolName::RunCommand => {
            let command = required_str(arguments, "command", name)?;
            let timeout_secs = optional_u64(arguments, "timeout_secs", name)?;
            run_command(ctx, command, timeout_secs, cancellation).await
        }
    }?;

    if ctx.tight_limits
        && let ToolOutcome::Completed(mut out) = outcome
    {
        let (text, cut) = truncate_output_with_limit(
            out.text.as_bytes(),
            effective_output_bytes(true),
        );
        out.text = text;
        out.truncated = out.truncated || cut;
        return Ok(ToolOutcome::Completed(out));
    }
    Ok(outcome)
}

pub async fn execute_tool(
    ctx: &ToolContext<'_>,
    name: ToolName,
    arguments: &Value,
    cancellation: Option<&Cancellation>,
) -> Result<ToolOutcome, ToolError> {
    execute_tool_for_pack(ctx, ToolPack::Code, name, arguments, cancellation).await
}

pub async fn execute_tool_json_for_pack(
    ctx: &ToolContext<'_>,
    allowed_pack: ToolPack,
    name: &str,
    arguments_json: &str,
    cancellation: Option<&Cancellation>,
) -> Result<ToolOutcome, ToolError> {
    let tool = ToolName::parse(name).ok_or_else(|| ToolError::UnknownTool(name.to_owned()))?;
    if !allowed_pack.allows(tool) {
        return Err(ToolError::Denied(format!(
            "tool `{}` is not allowed in the active mode",
            tool.as_str()
        )));
    }
    let arguments: Value = serde_json::from_str(arguments_json)?;
    execute_tool_for_pack(ctx, allowed_pack, tool, &arguments, cancellation).await
}

pub async fn execute_tool_json(
    ctx: &ToolContext<'_>,
    name: &str,
    arguments_json: &str,
    cancellation: Option<&Cancellation>,
) -> Result<ToolOutcome, ToolError> {
    execute_tool_json_for_pack(ctx, ToolPack::Code, name, arguments_json, cancellation).await
}

pub(crate) fn resolve_read_path_for_tool(
    ctx: &ToolContext<'_>,
    path: &str,
) -> Result<(PathBuf, String), ToolError> {
    resolve_read_path(ctx, path)
}

pub(crate) fn ensure_not_directory_for_read(path: &Path, rel: &str) -> Result<(), ToolError> {
    ensure_not_directory(path, rel)
}

fn resolve_read_path(ctx: &ToolContext<'_>, path: &str) -> Result<(PathBuf, String), ToolError> {
    if let ApprovalDecision::Deny(message) =
        evaluate_tool_policy(ToolKind::Read, path, ctx.grants)
    {
        return Err(ToolError::Denied(message));
    }
    let resolved = ctx.jail.resolve(path)?;
    let rel = relative_slash_path(ctx.jail.root(), &resolved)?;
    if let ApprovalDecision::Deny(message) =
        evaluate_tool_policy(ToolKind::Read, &rel, ctx.grants)
    {
        return Err(ToolError::Denied(message));
    }
    Ok((resolved, rel))
}

fn resolve_write_path(
    ctx: &ToolContext<'_>,
    path: &str,
) -> Result<(PathBuf, String, ApprovalDecision), ToolError> {
    let now = ctx.now.unwrap_or_else(Instant::now);
    let raw_decision = evaluate_tool_policy_at(ToolKind::Write, path, ctx.grants, now);
    if let ApprovalDecision::Deny(message) = raw_decision {
        return Err(ToolError::Denied(message));
    }
    let resolved = ctx.jail.resolve(path)?;
    let rel = relative_slash_path(ctx.jail.root(), &resolved)?;
    let decision = match evaluate_tool_policy_at(ToolKind::Write, &rel, ctx.grants, now) {
        ApprovalDecision::Deny(message) => return Err(ToolError::Denied(message)),
        ApprovalDecision::Allow => ApprovalDecision::Allow,
        ApprovalDecision::Ask => ApprovalDecision::Ask,
    };
    Ok((resolved, rel, decision))
}

fn ensure_not_directory(resolved: &Path, rel: &str) -> Result<(), ToolError> {
    match fs::symlink_metadata(resolved) {
        Ok(metadata) if metadata.is_dir() => Err(ToolError::NotAFile(rel.to_owned())),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ToolError::Io(err)),
    }
}

fn prepare_write_content(
    resolved: &Path,
    rel: &str,
    content: &str,
) -> Result<(Vec<u8>, Option<DiffPayload>, String), ToolError> {
    match fs::read(resolved) {
        Ok(existing) => match String::from_utf8(existing) {
            Ok(existing_text) => {
                let ending = detect_line_endings(&existing_text);
                let final_text = restore_line_endings(content, ending);
                let old_norm = normalize_line_endings(&existing_text);
                let new_norm = normalize_line_endings(&final_text);
                let payload = build_diff_payload(rel, &old_norm, &new_norm);
                let preview = if payload.unified_diff.is_empty() {
                    format!("write {rel} ({} bytes, no textual diff)", final_text.len())
                } else {
                    payload.unified_diff.clone()
                };
                Ok((final_text.into_bytes(), Some(payload), preview))
            }
            Err(_) => {
                let preview = format!(
                    "binary file {rel} will be replaced with {} bytes of UTF-8 text",
                    content.len()
                );
                Ok((content.as_bytes().to_vec(), None, preview))
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let new_norm = normalize_line_endings(content);
            let payload = build_diff_payload(rel, "", &new_norm);
            let preview = if payload.unified_diff.is_empty() {
                format!("write {rel} ({} bytes, no textual diff)", content.len())
            } else {
                payload.unified_diff.clone()
            };
            Ok((content.as_bytes().to_vec(), Some(payload), preview))
        }
        Err(err) => Err(ToolError::Io(err)),
    }
}

#[cfg(test)]
type AfterSnapshotHook = Box<dyn FnMut(&str)>;

#[cfg(test)]
thread_local! {
    static AFTER_SNAPSHOT_HOOK: std::cell::RefCell<Option<AfterSnapshotHook>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
struct AfterSnapshotHookGuard;

#[cfg(test)]
impl Drop for AfterSnapshotHookGuard {
    fn drop(&mut self) {
        AFTER_SNAPSHOT_HOOK.with(|cell| {
            if let Ok(mut hook) = cell.try_borrow_mut() {
                *hook = None;
            }
        });
    }
}

#[cfg(test)]
fn install_after_snapshot_hook(hook: AfterSnapshotHook) -> AfterSnapshotHookGuard {
    AFTER_SNAPSHOT_HOOK.with(|cell| {
        *cell.borrow_mut() = Some(hook);
    });
    AfterSnapshotHookGuard
}

#[cfg(test)]
fn run_after_snapshot_hook(rel: &str) {
    AFTER_SNAPSHOT_HOOK.with(|cell| {
        if let Ok(mut hook) = cell.try_borrow_mut()
            && let Some(callback) = hook.as_mut()
        {
            callback(rel);
        }
    });
}

#[cfg(not(test))]
fn run_after_snapshot_hook(_rel: &str) {}

fn atomic_write_authorized(
    ctx: &ToolContext<'_>,
    rel: &str,
    target: &Path,
    bytes: &[u8],
) -> Result<(), ToolError> {
    let parent = target.parent().ok_or_else(|| {
        ToolError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "write target has no parent directory",
        ))
    })?;
    fs::create_dir_all(parent)?;
    let mut temp_path = None;
    for _ in 0..128 {
        let id = NEXT_IO_ID.fetch_add(1, Ordering::Relaxed);
        let temp = parent.join(format!(".hubneuro-write-{}-{}.tmp", std::process::id(), id));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
        {
            Ok(mut file) => {
                let result = file
                    .write_all(bytes)
                    .and_then(|_| file.flush())
                    .and_then(|_| file.sync_all());
                drop(file);
                if let Err(err) = result {
                    let _ = fs::remove_file(&temp);
                    return Err(ToolError::Io(err));
                }
                temp_path = Some(temp);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(ToolError::Io(err)),
        }
    }
    let temp = temp_path.ok_or_else(|| {
        ToolError::Other("could not allocate a temporary file for atomic write".to_owned())
    })?;
    let commit_gate = ctx.grants.lock_live_commit();
    if let Err(err) = ensure_write_still_authorized(ctx, rel) {
        let _ = fs::remove_file(&temp);
        drop(commit_gate);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temp, target) {
        let _ = fs::remove_file(&temp);
        drop(commit_gate);
        return Err(ToolError::Io(err));
    }
    drop(commit_gate);
    Ok(())
}

fn workspace_files(ctx: &ToolContext<'_>) -> Result<Vec<String>, ToolError> {
    let mut builder = WalkBuilder::new(ctx.jail.root());
    builder
        .standard_filters(true)
        .hidden(true)
        .parents(false)
        .git_global(false)
        .require_git(false)
        .follow_links(false);
    let mut files = Vec::new();
    for entry in builder.build() {
        let entry = entry.map_err(|err| ToolError::Other(format!("workspace walk error: {err}")))?;
        let is_file = entry.file_type().is_some_and(|file_type| file_type.is_file());
        if !is_file {
            continue;
        }
        let rel = match relative_slash_path(ctx.jail.root(), entry.path()) {
            Ok(rel) => rel,
            Err(_) => continue,
        };
        if matches!(
            evaluate_tool_policy(ToolKind::Read, &rel, ctx.grants),
            ApprovalDecision::Deny(_)
        ) {
            continue;
        }
        files.push(rel);
    }
    files.sort();
    Ok(files)
}

fn relative_slash_path(root: &Path, path: &Path) -> Result<String, ToolError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| JailError::AccessDenied(path.to_path_buf()))?;
    let parts = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>();
    if parts.is_empty() {
        return Err(JailError::AccessDenied(path.to_path_buf()).into());
    }
    Ok(parts.join("/"))
}

fn split_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines = text.split('\n').collect::<Vec<_>>();
    if text.ends_with('\n') {
        lines.pop();
    }
    lines
}

fn map_read_error(err: std::io::Error, rel: &str) -> ToolError {
    if err.kind() == std::io::ErrorKind::NotFound {
        ToolError::NotFound(rel.to_owned())
    } else {
        ToolError::Io(err)
    }
}

fn glob_matches(pattern: &str, path: &str) -> bool {
    let pattern_segments = pattern
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    let path_segments = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    match_segments(&pattern_segments, &path_segments)
}

fn match_segments(pattern: &[&str], path: &[&str]) -> bool {
    if pattern.is_empty() {
        return path.is_empty();
    }
    if pattern[0] == "**" {
        if match_segments(&pattern[1..], path) {
            return true;
        }
        return !path.is_empty() && match_segments(pattern, &path[1..]);
    }
    if path.is_empty() {
        return false;
    }
    segment_matches(pattern[0], path[0]) && match_segments(&pattern[1..], &path[1..])
}

fn segment_matches(pattern: &str, text: &str) -> bool {
    let pattern_chars = pattern.chars().collect::<Vec<_>>();
    let text_chars = text.chars().collect::<Vec<_>>();
    let mut pattern_index = 0usize;
    let mut text_index = 0usize;
    let mut star_index: Option<usize> = None;
    let mut star_match = 0usize;

    while text_index < text_chars.len() {
        if pattern_index < pattern_chars.len()
            && (pattern_chars[pattern_index] == '?'
                || pattern_chars[pattern_index] == text_chars[text_index])
        {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern_chars.len() && pattern_chars[pattern_index] == '*' {
            star_index = Some(pattern_index);
            pattern_index += 1;
            star_match = text_index;
        } else if let Some(star) = star_index {
            pattern_index = star + 1;
            star_match += 1;
            text_index = star_match;
        } else {
            return false;
        }
    }
    while pattern_index < pattern_chars.len() && pattern_chars[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern_chars.len()
}

struct GrepSink<'a> {
    path: &'a str,
    matches: &'a mut Vec<SearchMatch>,
    stop_at: usize,
}

impl Sink for GrepSink<'_> {
    type Error = std::io::Error;

    fn matched(
        &mut self,
        _searcher: &Searcher,
        mat: &SinkMatch<'_>,
    ) -> Result<bool, Self::Error> {
        let line_number = mat.line_number().unwrap_or(0) as usize;
        let line = String::from_utf8_lossy(trim_line_terminator(mat.bytes())).into_owned();
        self.matches.push(SearchMatch {
            path: self.path.to_owned(),
            line_number,
            line: redact_secrets(&line),
        });
        Ok(self.matches.len() < self.stop_at)
    }
}

fn trim_line_terminator(mut bytes: &[u8]) -> &[u8] {
    if let Some(rest) = bytes.strip_suffix(b"\n") {
        bytes = rest;
    }
    if let Some(rest) = bytes.strip_suffix(b"\r") {
        bytes = rest;
    }
    bytes
}

fn cap_line_chars(line: &str, max_chars: usize) -> (String, bool) {
    if line.chars().count() <= max_chars {
        return (line.to_owned(), false);
    }
    let mut out: String = line.chars().take(max_chars).collect();
    out.push_str(" [truncated]");
    (out, true)
}

fn acquire_write_lease(jail: &WorkspaceJail) -> Result<WriteLease, ToolError> {
    let lock_dir = PerFolderWriteLock::effective_lock_dir();
    PerFolderWriteLock::shared()
        .try_acquire(jail, &lock_dir)
        .map_err(|err| ToolError::Other(err.to_string()))
}

fn current_file_sha256(path: &Path) -> Result<Option<String>, ToolError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(sha256_hex(&bytes))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ToolError::Io(err)),
    }
}

fn enforce_write_mode(
    resolved: &Path,
    rel: &str,
    mode: WriteMode,
    current_sha: Option<&str>,
    expected_from_ctx: Option<&str>,
) -> Result<(), ToolError> {
    match mode {
        WriteMode::Auto => Ok(()),
        WriteMode::Create => {
            if current_sha.is_some() || fs::symlink_metadata(resolved).is_ok() {
                return Err(ToolError::Other(format!(
                    "file already exists: `{rel}` (use mode=\"replace\" or apply_patch)"
                )));
            }
            Ok(())
        }
        WriteMode::Replace => {
            if current_sha.is_some() {
                let bytes = fs::read(resolved).map_err(|err| map_read_error(err, rel))?;
                if std::str::from_utf8(&bytes).is_err() {
                    return Err(ToolError::NotUtf8(rel.to_owned()));
                }
            }
            if let Some(expected) = expected_from_ctx {
                let actual = current_sha.unwrap_or("");
                if actual != expected {
                    return Err(ToolError::Other(format!(
                        "file `{rel}` changed since approval preview; re-read and retry"
                    )));
                }
            }
            Ok(())
        }
    }
}

fn check_revision(rel: &str, full_sha: &str, revision: Option<&str>) -> Result<(), ToolError> {
    let Some(expected_raw) = revision else {
        return Ok(());
    };
    let expected = expected_raw.trim().to_ascii_lowercase();
    let current: String = full_sha.chars().take(8).collect();
    if expected.is_empty() || !full_sha.starts_with(&expected) {
        return Err(ToolError::StaleRevision {
            path: rel.to_owned(),
            expected: expected_raw.to_owned(),
            current,
        });
    }
    Ok(())
}

fn find_patch_match_spans(old_file: &str, patch_old: &str) -> Vec<(usize, usize, usize)> {
    let mut spans = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = old_file[search_from..].find(patch_old) {
        let abs = search_from + rel;
        let end = abs + patch_old.len();
        let line_no = old_file[..abs].bytes().filter(|&b| b == b'\n').count() + 1;
        spans.push((abs, end, line_no));
        search_from = end;
    }
    spans
}

fn format_patch_miss_hints(old_file: &str, patch_old: &str) -> String {
    let file_lines = split_lines(old_file);
    if file_lines.is_empty() {
        return "(file is empty)".to_owned();
    }
    let needle_tokens: std::collections::BTreeSet<String> = patch_old
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let needle_first = patch_old.lines().next().unwrap_or(patch_old).trim().to_ascii_lowercase();

    let mut scored: Vec<(usize, usize)> = file_lines
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return (0, idx);
            }
            let lower = trimmed.to_ascii_lowercase();
            let mut score = 0usize;
            if !needle_first.is_empty() {
                if lower.contains(&needle_first) || needle_first.contains(&lower) {
                    score += 50;
                }
                let common_prefix = lower
                    .chars()
                    .zip(needle_first.chars())
                    .take_while(|(a, b)| a == b)
                    .count();
                score += common_prefix.min(20);
            }
            if !needle_tokens.is_empty() {
                let hits = lower
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|t| !t.is_empty() && needle_tokens.contains(*t))
                    .count();
                score += hits * 10;
            }
            (score, idx)
        })
        .collect();

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let best_idx: Vec<usize> = if scored.first().is_some_and(|(s, _)| *s > 0) {
        let mut chosen: Vec<usize> = scored
            .into_iter()
            .filter(|(s, _)| *s > 0)
            .take(6)
            .map(|(_, idx)| idx)
            .collect();
        chosen.sort_unstable();
        chosen
    } else {
        (0..file_lines.len().min(6)).collect()
    };

    let mut out = String::new();
    for idx in best_idx {
        let line = redact_secrets(file_lines[idx]);
        let (capped, _) = cap_line_chars(&line, 160);
        out.push_str(&format!("{}: {}\n", idx + 1, capped));
    }
    out.trim_end().to_owned()
}

#[derive(Debug, Default)]
struct StreamCapture {
    head: Vec<u8>,
    tail: std::collections::VecDeque<u8>,
    diag_lines: Vec<String>,
    diag_bytes: usize,
    total_bytes: usize,
    line_buf: Vec<u8>,
    overflowed: bool,
}

impl StreamCapture {
    fn push_chunk(&mut self, chunk: &[u8], max_total_bytes: usize) {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        if self.total_bytes > max_total_bytes {
            self.overflowed = true;
        }
        if self.head.len() < COMMAND_HEAD_BYTES {
            let take = (COMMAND_HEAD_BYTES - self.head.len()).min(chunk.len());
            self.head.extend_from_slice(&chunk[..take]);
        }
        if chunk.len() >= COMMAND_TAIL_BYTES {
            self.tail.clear();
            let start = chunk.len() - COMMAND_TAIL_BYTES;
            self.tail.extend(&chunk[start..]);
        } else {
            let drop_count = self
                .tail
                .len()
                .saturating_add(chunk.len())
                .saturating_sub(COMMAND_TAIL_BYTES);
            for _ in 0..drop_count {
                let _ = self.tail.pop_front();
            }
            self.tail.extend(chunk);
        }
        for &byte in chunk {
            if byte == b'\n' {
                self.flush_diag_line();
            } else if self.line_buf.len() < 1024 {
                self.line_buf.push(byte);
            }
        }
    }

    fn finish(&mut self) {
        if !self.line_buf.is_empty() {
            self.flush_diag_line();
        }
    }

    fn flush_diag_line(&mut self) {
        let raw = std::mem::take(&mut self.line_buf);
        if self.diag_bytes >= COMMAND_DIAG_BYTES {
            return;
        }
        let line = String::from_utf8_lossy(&raw).trim_end_matches('\r').to_owned();
        if is_diagnostic_line(&line) {
            let cleaned = redact_secrets(&line);
            let (capped, _) = cap_line_chars(&cleaned, 240);
            if !self.diag_lines.iter().any(|existing| existing == &capped) {
                self.diag_bytes = self.diag_bytes.saturating_add(capped.len() + 1);
                self.diag_lines.push(capped);
            }
        }
    }

    fn tail_text(&self) -> String {
        let bytes: Vec<u8> = self.tail.iter().copied().collect();
        redact_secrets(&String::from_utf8_lossy(&bytes))
    }

    fn head_text(&self) -> String {
        redact_secrets(&String::from_utf8_lossy(&self.head))
    }
}

fn is_diagnostic_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("error")
        || lower.contains("fail")
        || lower.contains("panic")
        || lower.contains("traceback")
        || lower.contains("exception")
        || lower.contains("errno")
    {
        return true;
    }
    // Match rough `file:line` patterns (e.g. src/main.rs:12).
    for token in trimmed.split_whitespace() {
        if let Some((file_part, line_part)) = token.rsplit_once(':')
            && file_part.contains('.')
            && !line_part.is_empty()
            && line_part.chars().take_while(|c| c.is_ascii_digit()).count() > 0
        {
            return true;
        }
    }
    false
}

fn collapse_repeated_lines(lines: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut idx = 0usize;
    while idx < lines.len() {
        let cur = &lines[idx];
        let mut count = 1usize;
        while idx + count < lines.len() && lines[idx + count] == *cur {
            count += 1;
        }
        out.push(cur.clone());
        if count > 1 {
            out.push(format!("... (repeated {} times)", count - 1));
        }
        idx += count;
    }
    out
}

fn format_command_for_model(
    exit_code: Option<i32>,
    success: bool,
    stdout: &StreamCapture,
    stderr: &StreamCapture,
    max_bytes: usize,
) -> (String, bool) {
    let code_str = exit_code
        .map(|v| v.to_string())
        .unwrap_or_else(|| "none".to_owned());
    if success {
        let out_raw = if stdout.total_bytes <= COMMAND_HEAD_BYTES {
            stdout.head_text()
        } else {
            stdout.tail_text()
        };
        let err_raw = if stderr.total_bytes <= COMMAND_HEAD_BYTES {
            stderr.head_text()
        } else {
            stderr.tail_text()
        };
        let out_lines: Vec<String> = out_raw.lines().map(str::to_owned).collect();
        let err_lines: Vec<String> = err_raw.lines().map(str::to_owned).collect();
        let out_col = collapse_repeated_lines(&out_lines);
        let err_col = collapse_repeated_lines(&err_lines);

        let mut summary = format!("exit code: {code_str}");
        if out_col.is_empty() && err_col.is_empty() {
            summary.push_str(" (no output)");
            return (summary, false);
        }
        if !out_col.is_empty() {
            summary.push_str("\nstdout:\n");
            summary.push_str(&out_col.join("\n"));
        }
        if !err_col.is_empty() {
            summary.push_str("\nstderr:\n");
            summary.push_str(&err_col.join("\n"));
        }
        let was_overflow = stdout.overflowed || stderr.overflowed || summary.len() > max_bytes;
        if summary.len() > max_bytes {
            let tail = tail_slice_utf8(&summary, max_bytes.saturating_sub(20));
            return (format!("exit code: {code_str}\n[truncated]\n{tail}"), true);
        }
        return (summary, was_overflow);
    }

    let mut sections: Vec<String> = vec![format!("exit code: {code_str} (failed)")];
    let mut diag_merged: Vec<String> = Vec::new();
    for line in stdout.diag_lines.iter().chain(stderr.diag_lines.iter()) {
        if !diag_merged.contains(line) {
            diag_merged.push(line.clone());
        }
        if diag_merged.len() >= 24 {
            break;
        }
    }
    if !diag_merged.is_empty() {
        sections.push(format!("diagnostics:\n{}", diag_merged.join("\n")));
    }

    let stderr_tail_lines: Vec<String> = stderr
        .tail_text()
        .lines()
        .rev()
        .take(25)
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let stderr_col = collapse_repeated_lines(&stderr_tail_lines);
    if !stderr_col.is_empty() {
        sections.push(format!("stderr tail:\n{}", stderr_col.join("\n")));
    }

    let stdout_tail_lines: Vec<String> = stdout
        .tail_text()
        .lines()
        .rev()
        .take(25)
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let stdout_col = collapse_repeated_lines(&stdout_tail_lines);
    if !stdout_col.is_empty() {
        sections.push(format!("stdout tail:\n{}", stdout_col.join("\n")));
    }

    let joined = sections.join("\n");
    if joined.len() <= max_bytes {
        return (joined, stdout.overflowed || stderr.overflowed);
    }
    let header = format!("exit code: {code_str} (failed)\n");
    let budget = max_bytes.saturating_sub(header.len() + 18);
    let body = joined
        .strip_prefix(&header)
        .unwrap_or(&joined);
    let cut = tail_slice_utf8(body, budget);
    (format!("{header}[tail truncated]\n{cut}"), true)
}

fn tail_slice_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len().saturating_sub(max_bytes);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

fn truncate_string(mut text: String, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut cut = max_bytes.min(text.len());
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
    text.push_str("\n... diff truncated ...\n");
    (text, true)
}

fn effective_output_bytes(tight_limits: bool) -> usize {
    if tight_limits {
        MAX_TOOL_OUTPUT_BYTES.min(RED_ZONE_MAX_TOOL_OUTPUT_BYTES)
    } else {
        MAX_TOOL_OUTPUT_BYTES
    }
}

fn truncate_output_with_limit(bytes: &[u8], max_bytes: usize) -> (String, bool) {
    if bytes.len() <= max_bytes {
        return (redact_secrets(&String::from_utf8_lossy(bytes)), false);
    }
    let mut text = redact_secrets(&String::from_utf8_lossy(&bytes[..max_bytes]));
    text.push_str("\n[output truncated]");
    (text, true)
}

/// Builds the canonical [`CommandSpec`] matching the shell used by `run_command_live`.
///
/// On Windows, the UTF-8 console encoding preamble is applied only when spawning
/// so ordinary commands are not misclassified as `$`-prefixed shell scripts.
pub fn build_shell_command_spec(command: &str, jail: &WorkspaceJail) -> CommandSpec {
    #[cfg(windows)]
    let (executable, argv) = (
        PathBuf::from("powershell.exe"),
        vec![
            std::ffi::OsString::from("-NoProfile"),
            std::ffi::OsString::from("-NonInteractive"),
            std::ffi::OsString::from("-Command"),
            std::ffi::OsString::from(command),
        ],
    );
    #[cfg(not(windows))]
    let (executable, argv) = (
        PathBuf::from("sh"),
        vec![
            std::ffi::OsString::from("-c"),
            std::ffi::OsString::from(command),
        ],
    );
    CommandSpec {
        executable,
        argv,
        cwd: jail.root().to_path_buf(),
        script_rev: compute_script_rev(command, jail),
        env_digest: compute_env_digest(),
    }
}

fn compute_env_digest() -> Digest {
    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = std::env::vars_os()
        .map(|(k, v)| {
            (
                k.as_encoded_bytes().to_vec(),
                v.as_encoded_bytes().to_vec(),
            )
        })
        .collect();
    entries.sort_unstable();
    let mut buf = Vec::new();
    buf.extend_from_slice(b"hubneuro.env.v1\0");
    for (k, v) in entries {
        buf.extend_from_slice(&(k.len() as u64).to_le_bytes());
        buf.extend_from_slice(&k);
        buf.extend_from_slice(&(v.len() as u64).to_le_bytes());
        buf.extend_from_slice(&v);
    }
    digest_bytes(&buf)
}

fn compute_script_rev(command: &str, jail: &WorkspaceJail) -> Option<Rev> {
    let token = first_command_token(command)?;
    let lower = token.to_ascii_lowercase();
    let is_script = [".ps1", ".bat", ".cmd", ".sh", ".zsh", ".fish"]
        .iter()
        .any(|ext| lower.ends_with(ext));
    if !is_script {
        return None;
    }
    let resolved = jail.resolve(&token).ok()?;
    let meta = match fs::symlink_metadata(&resolved) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Some(Rev::Missing),
        Err(_) => return None,
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > SCRIPT_REV_MAX_BYTES {
        return None;
    }
    let mut file = fs::File::open(&resolved).ok()?;
    let mut bytes = Vec::new();
    let mut taken = std::io::Read::take(&mut file, SCRIPT_REV_MAX_BYTES.saturating_add(1));
    std::io::Read::read_to_end(&mut taken, &mut bytes).ok()?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > SCRIPT_REV_MAX_BYTES {
        return None;
    }
    Some(Rev::Present(digest_bytes(&bytes)))
}

fn first_command_token(command: &str) -> Option<String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut chars = trimmed.chars();
    let first = chars.next()?;
    if first == '"' || first == '\'' {
        let mut out = String::new();
        for ch in chars {
            if ch == first {
                break;
            }
            out.push(ch);
        }
        (!out.is_empty()).then_some(out)
    } else {
        let token = trimmed.split_whitespace().next()?;
        (!token.is_empty()).then(|| token.to_owned())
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

fn shell_approval_required(command: &str, impact: Impact) -> ToolOutcome {
    let redacted = redact_secrets(command);
    let preview = match impact {
        Impact::ConfirmOnce(surface) => format!(
            "{SYSTEM_IMPACT_WARNING_RU}\nОбласть риска: {}.\n$ {redacted}",
            surface_label_ru(surface)
        ),
        Impact::Unclassified => format!("{SYSTEM_IMPACT_WARNING_RU}\n$ {redacted}"),
        _ => format!("$ {redacted}"),
    };
    ToolOutcome::ApprovalRequired(ApprovalRequest {
        tool: ToolName::RunCommand.as_str(),
        kind: ToolKind::Shell,
        target: command.to_owned(),
        preview,
        diff: None,
        one_shot_only: matches!(impact, Impact::ConfirmOnce(_) | Impact::Unclassified),
    })
}

async fn read_stream_live<R: AsyncRead + Unpin>(
    mut reader: R,
    max_total_bytes: usize,
    pipe: crate::command_stream::Pipe,
    sink: Option<crate::command_stream::CommandSink>,
) -> (StreamCapture, Option<String>) {
    let mut capture = StreamCapture::default();
    let mut sanitizer = crate::command_stream::StreamingSanitizer::new();
    let mut buf = [0u8; 4096];
    let mut read_err: Option<String> = None;
    let mut flush_tick = tokio::time::interval(crate::command_stream::COMMAND_CHUNK_FLUSH_INTERVAL);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume Tokio's immediate first tick so the first flush happens after one full interval.
    flush_tick.tick().await;
    loop {
        tokio::select! {
            result = reader.read(&mut buf) => {
                match result {
                    Ok(0) => break,
                    Ok(n) => {
                        let slice = &buf[..n];
                        capture.push_chunk(slice, max_total_bytes);
                        if let Some(s) = sink.as_ref()
                            && let Some(chunk) = sanitizer.push_bytes(slice, std::time::Instant::now())
                        {
                            s.try_emit(pipe, chunk);
                        }
                    }
                    Err(err) => {
                        read_err = Some(err.to_string());
                        break;
                    }
                }
            }
            _ = flush_tick.tick(), if sink.is_some() => {
                if let Some(s) = sink.as_ref()
                    && let Some(chunk) = sanitizer.flush_ready(std::time::Instant::now())
                {
                    s.try_emit(pipe, chunk);
                }
            }
        }
    }
    capture.finish();
    if let Some(s) = sink.as_ref()
        && let Some(tail) = sanitizer.finish()
    {
        s.try_emit(pipe, tail);
    }
    (capture, read_err)
}

async fn wait_for_cancel(cancellation: Option<&Cancellation>) {
    if let Some(cancellation) = cancellation {
        cancellation.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn failure_code_from_status(status: &std::process::ExitStatus) -> FailureCode {
    if let Some(code) = status.code() {
        return FailureCode::Exit(code);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(sig) = status.signal() {
            return FailureCode::Signal(sig);
        }
    }
    FailureCode::Other
}

fn required_str<'a>(
    arguments: &'a Value,
    key: &str,
    tool: ToolName,
) -> Result<&'a str, ToolError> {
    arguments
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::InvalidArguments {
            tool: tool.as_str(),
            message: format!("missing or non-string `{key}`"),
        })
}

fn optional_usize(
    arguments: &Value,
    key: &str,
    tool: ToolName,
) -> Result<Option<usize>, ToolError> {
    match arguments.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|number| usize::try_from(number).ok())
            .map(Some)
            .ok_or_else(|| ToolError::InvalidArguments {
                tool: tool.as_str(),
                message: format!("`{key}` must be a non-negative integer"),
            }),
    }
}

fn optional_u64(
    arguments: &Value,
    key: &str,
    tool: ToolName,
) -> Result<Option<u64>, ToolError> {
    match arguments.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| ToolError::InvalidArguments {
                tool: tool.as_str(),
                message: format!("`{key}` must be a non-negative integer"),
            }),
    }
}

fn optional_bool(
    arguments: &Value,
    key: &str,
    tool: ToolName,
) -> Result<Option<bool>, ToolError> {
    match arguments.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_bool()
            .map(Some)
            .ok_or_else(|| ToolError::InvalidArguments {
                tool: tool.as_str(),
                message: format!("`{key}` must be a boolean"),
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestWorkspace {
        path: PathBuf,
    }

    impl TestWorkspace {
        fn new(name: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "hubneuro-tools-test-{name}-{}-{nonce}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp workspace");
            Self { path }
        }

        fn write(&self, rel: &str, bytes: &[u8]) {
            let path = self.path.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent directory");
            }
            fs::write(&path, bytes).expect("write fixture file");
        }

        fn read(&self, rel: &str) -> Vec<u8> {
            fs::read(self.path.join(rel)).expect("read fixture file")
        }
    }

    impl Drop for TestWorkspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn setup(workspace: &TestWorkspace, profile: Profile) -> (WorkspaceJail, Storage, i64) {
        let jail = WorkspaceJail::new(&workspace.path).expect("workspace jail");
        let storage = Storage::in_memory().expect("in-memory storage");
        let session_id = storage
            .create_session(
                "test",
                &workspace.path.to_string_lossy(),
                profile.as_str(),
                "mock",
            )
            .expect("create session");
        (jail, storage, session_id)
    }

    fn context<'a>(
        jail: &'a WorkspaceJail,
        storage: &'a Storage,
        session_id: i64,
        profile: Profile,
        grants: &'a SessionGrants,
    ) -> ToolContext<'a> {
        ToolContext::new(jail, storage, session_id, 1, profile, grants)
    }

    #[test]
    fn tool_definitions_are_deterministic_and_alphabetical() {
        let first = tool_definitions();
        let second = tool_definitions();
        assert_eq!(first, second);
        let names = first
            .iter()
            .filter_map(|definition| definition["function"]["name"].as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            vec![
                "analyze_csv",
                "apply_patch",
                "glob",
                "list_dir",
                "project_map",
                "read_file",
                "run_command",
                "search_text",
                "system_snapshot",
                "web_fetch",
                "write_file"
            ]
        );
        assert!(tool_definitions_for(ToolPack::None).is_empty());
        let sys_defs = tool_definitions_for(ToolPack::SystemRead);
        assert_eq!(sys_defs.len(), 1);
        assert_eq!(sys_defs[0]["function"]["name"], "system_snapshot");
        let web_defs = tool_definitions_for(ToolPack::Web);
        let web_names: Vec<&str> = web_defs
            .iter()
            .filter_map(|d| d["function"]["name"].as_str())
            .collect();
        assert_eq!(web_names, vec!["web_fetch"]);
        let ro_defs = tool_definitions_for(ToolPack::ReadOnly);
        let ro_names: Vec<&str> = ro_defs
            .iter()
            .filter_map(|d| d["function"]["name"].as_str())
            .collect();
        assert_eq!(
            ro_names,
            vec![
                "analyze_csv",
                "glob",
                "list_dir",
                "project_map",
                "read_file",
                "search_text"
            ]
        );
        assert!(first.iter().all(|definition| definition["type"] == "function"));
        assert_eq!(ToolName::parse("analyze_csv"), Some(ToolName::AnalyzeCsv));
        assert_eq!(ToolName::parse("read_file"), Some(ToolName::ReadFile));
        assert_eq!(ToolName::parse("list_dir"), Some(ToolName::ListDir));
        assert_eq!(ToolName::parse("project_map"), Some(ToolName::ProjectMap));
        assert_eq!(ToolName::parse("missing"), None);
        assert_eq!(ToolName::WriteFile.kind(), ToolKind::Write);
        assert_eq!(ToolName::RunCommand.kind(), ToolKind::Shell);
    }

    #[test]
    fn unified_diff_is_empty_for_equal_text_and_truncates_large_diff() {
        assert_eq!(unified_diff("notes.txt", "a\n", "a\n"), "");
        let small = unified_diff("notes.txt", "old\n", "new\n");
        assert!(small.contains("--- a/notes.txt"));
        assert!(small.contains("+++ b/notes.txt"));
        assert!(small.contains("-old"));
        assert!(small.contains("+new"));

        let old = String::new();
        let new = (0..20000)
            .map(|index| format!("line {index} with enough content to exceed the diff limit\n"))
            .collect::<String>();
        let large = unified_diff("large.txt", &old, &new);
        assert!(large.len() <= MAX_DIFF_BYTES + 64);
        assert!(large.contains("diff truncated"));
    }

    #[test]
    fn read_file_slices_lines_and_enforces_profile_limit_and_path_policy() {
        let workspace = TestWorkspace::new("read");
        let content = (1..=130)
            .map(|index| format!("line {index}\n"))
            .collect::<String>();
        workspace.write("notes.txt", content.as_bytes());
        workspace.write(".ssh/id_rsa", b"secret");
        let (jail, storage, session_id) = setup(&workspace, Profile::Eco);
        let grants = SessionGrants::new();
        let ctx = context(&jail, &storage, session_id, Profile::Eco, &grants);

        let slice = read_file(&ctx, "notes.txt", Some(2), Some(2)).expect("read slice");
        assert_eq!(slice.path, "notes.txt");
        assert_eq!(slice.start_line, 2);
        assert_eq!(slice.end_line, 3);
        assert_eq!(slice.total_lines, 130);
        assert_eq!(slice.lines, vec!["line 2", "line 3"]);
        assert!(slice.truncated);
        assert!(slice.render().contains("2: line 2"));

        let capped = read_file(&ctx, "notes.txt", None, Some(500)).expect("capped read");
        assert_eq!(capped.lines.len(), ECO_MAX_READ_LINES);

        let code_ctx = context(&jail, &storage, session_id, Profile::Code, &grants);
        let code_read = read_file(&code_ctx, "notes.txt", None, None).expect("code read");
        assert_eq!(code_read.lines.len(), 130);
        assert!(!code_read.truncated);

        let traversal = read_file(&ctx, "../outside.txt", None, None);
        assert!(matches!(traversal, Err(ToolError::Jail(_))));
        let sensitive = read_file(&ctx, ".ssh/id_rsa", None, None);
        assert!(matches!(sensitive, Err(ToolError::Denied(_))));
    }

    #[test]
    fn glob_respects_ignores_sorting_and_cap() {
        let workspace = TestWorkspace::new("glob");
        workspace.write(".gitignore", b"ignored.rs\n");
        workspace.write("src/b.rs", b"b");
        workspace.write("a.rs", b"a");
        workspace.write("ignored.rs", b"ignored");
        workspace.write(".hidden.rs", b"hidden");
        workspace.write("secret.kdbx", b"secret");
        let (jail, storage, session_id) = setup(&workspace, Profile::Code);
        let grants = SessionGrants::new();
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);

        let all = glob(&ctx, "**/*.rs", None).expect("glob rust files");
        assert_eq!(all.paths, vec!["a.rs", "src/b.rs"]);
        assert!(!all.truncated);

        let root_only = glob(&ctx, "*.rs", None).expect("root glob");
        assert_eq!(root_only.paths, vec!["a.rs"]);

        let capped = glob(&ctx, "**/*.rs", Some(1)).expect("capped glob");
        assert_eq!(capped.paths, vec!["a.rs"]);
        assert!(capped.truncated);

        let secret = glob(&ctx, "**/*.kdbx", None);
        assert!(matches!(secret, Err(ToolError::Denied(_))));

        let everything = glob(&ctx, "**/*", None).expect("glob all");
        assert!(!everything.paths.iter().any(|path| path.ends_with(".kdbx")));
        assert!(!everything.paths.iter().any(|path| path.contains("ignored")));
    }

    #[test]
    fn search_text_finds_cyrillic_redacts_secrets_and_ignores_gitignored() {
        let workspace = TestWorkspace::new("search");
        workspace.write(".gitignore", b"ignored.txt\n");
        workspace.write("src/lib.rs", "// Привет мир\nfn main() {}\n".as_bytes());
        workspace.write("ignored.txt", "Привет из игнора\n".as_bytes());
        let secret_key = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
        workspace.write(
            "secrets.txt",
            format!("token = {secret_key}\n").as_bytes(),
        );
        let (jail, storage, session_id) = setup(&workspace, Profile::Code);
        let grants = SessionGrants::new();
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);

        let result = search_text(&ctx, "привет", None, false).expect("cyrillic search");
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].path, "src/lib.rs");
        assert_eq!(result.matches[0].line_number, 1);
        assert!(result.matches[0].line.contains("Привет"));
        assert!(!result.matches.iter().any(|item| item.path == "ignored.txt"));

        let redacted = search_text(&ctx, "hub_sk_", None, true).expect("secret search");
        let rendered = redacted.render();
        assert!(rendered.contains("hub_sk_[REDACTED]"));
        assert!(!rendered.contains(&secret_key));

        let capped = search_text(&ctx, "Привет|token", Some(1), false).expect("capped search");
        assert_eq!(capped.matches.len(), 1);
        assert!(capped.truncated);
    }

    #[test]
    fn write_file_requires_approval_then_checkpoints_and_undo_restores_crlf_and_new_file() {
        let workspace = TestWorkspace::new("write");
        workspace.write("notes.txt", b"one\r\ntwo\r\n");
        let (jail, storage, session_id) = setup(&workspace, Profile::Code);
        let mut grants = SessionGrants::new();
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);

        let pending = write_file(&ctx, "notes.txt", "one\ntwo changed\n").expect("pending write");
        match pending {
            ToolOutcome::ApprovalRequired(request) => {
                assert_eq!(request.target, "notes.txt");
                assert!(request.preview.contains("-two"));
                assert!(request.preview.contains("+two changed"));
                let diff = request.diff.expect("diff payload");
                assert_eq!(diff.path, "notes.txt");
                assert_eq!(diff.added, 1);
                assert_eq!(diff.removed, 1);
                assert!(diff.unified_diff.contains("+two changed"));
            }
            ToolOutcome::Completed(_) => panic!("write must require approval"),
        }
        assert_eq!(workspace.read("notes.txt"), b"one\r\ntwo\r\n");

        grants.set(ToolKind::Write, "notes.txt");
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);
        let completed = write_file(&ctx, "notes.txt", "one\ntwo changed\n").expect("approved write");
        let notes_checkpoint = match completed {
            ToolOutcome::Completed(output) => {
                let diff = output.diff.expect("completed diff payload");
                assert_eq!(diff.added, 1);
                assert_eq!(diff.removed, 1);
                output.checkpoint_id.expect("checkpoint id")
            }
            ToolOutcome::ApprovalRequired(_) => panic!("granted write must execute"),
        };
        assert_eq!(workspace.read("notes.txt"), b"one\r\ntwo changed\r\n");
        let files = storage
            .list_checkpoint_files(notes_checkpoint)
            .expect("list checkpoint files");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].lines_added, 1);
        assert_eq!(files[0].lines_removed, 1);
        assert_eq!(
            files[0].after_sha256.as_deref(),
            Some(crate::security::sha256_hex(b"one\r\ntwo changed\r\n").as_str())
        );

        grants.set(ToolKind::Write, "draft.txt");
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);
        let created = write_file(&ctx, "draft.txt", "draft\n").expect("create file");
        let draft_checkpoint = match created {
            ToolOutcome::Completed(output) => output.checkpoint_id.expect("checkpoint id"),
            ToolOutcome::ApprovalRequired(_) => panic!("granted create must execute"),
        };
        assert_eq!(workspace.read("draft.txt"), b"draft\n");

        let restored =
            CheckpointManager::undo_checkpoint(&storage, &jail, notes_checkpoint).expect("undo notes");
        assert_eq!(restored.restored, vec!["notes.txt"]);
        assert_eq!(workspace.read("notes.txt"), b"one\r\ntwo\r\n");

        let removed =
            CheckpointManager::undo_checkpoint(&storage, &jail, draft_checkpoint).expect("undo draft");
        assert_eq!(removed.deleted, vec!["draft.txt"]);
        assert!(!workspace.path.join("draft.txt").exists());
    }

    #[test]
    fn apply_patch_preserves_crlf_and_reports_missing_or_ambiguous_matches() {
        let workspace = TestWorkspace::new("patch");
        workspace.write("file.txt", b"line1\r\nline2\r\nline3\r\n");
        workspace.write("ambiguous.txt", b"line\r\nline\r\n");
        let (jail, storage, session_id) = setup(&workspace, Profile::Code);
        let mut grants = SessionGrants::new();
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);

        let pending =
            apply_patch(&ctx, "file.txt", "line2", "changed").expect("pending patch");
        match pending {
            ToolOutcome::ApprovalRequired(request) => {
                let diff = request.diff.expect("patch diff payload");
                assert_eq!(diff.path, "file.txt");
                assert_eq!(diff.added, 1);
                assert_eq!(diff.removed, 1);
            }
            ToolOutcome::Completed(_) => panic!("patch must require approval"),
        }
        assert_eq!(workspace.read("file.txt"), b"line1\r\nline2\r\nline3\r\n");

        grants.set(ToolKind::Write, "file.txt");
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);
        let patched = apply_patch(&ctx, "file.txt", "line2", "changed").expect("apply patch");
        let checkpoint_id = match patched {
            ToolOutcome::Completed(output) => {
                let diff = output.diff.expect("patched diff");
                assert_eq!(diff.added, 1);
                assert_eq!(diff.removed, 1);
                output.checkpoint_id.expect("checkpoint id")
            }
            ToolOutcome::ApprovalRequired(_) => panic!("granted patch must execute"),
        };
        assert_eq!(workspace.read("file.txt"), b"line1\r\nchanged\r\nline3\r\n");
        let patched_files = storage
            .list_checkpoint_files(checkpoint_id)
            .expect("list checkpoint files");
        assert_eq!(
            patched_files[0].after_sha256.as_deref(),
            Some(crate::security::sha256_hex(b"line1\r\nchanged\r\nline3\r\n").as_str())
        );
        CheckpointManager::undo_checkpoint(&storage, &jail, checkpoint_id).expect("undo patch");
        assert_eq!(workspace.read("file.txt"), b"line1\r\nline2\r\nline3\r\n");

        let missing = apply_patch(&ctx, "file.txt", "absent", "x");
        assert!(matches!(missing, Err(ToolError::PatchNotFound { .. })));

        grants.set(ToolKind::Write, "ambiguous.txt");
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);
        let ambiguous = apply_patch(&ctx, "ambiguous.txt", "line", "x");
        assert!(matches!(
            ambiguous,
            Err(ToolError::PatchAmbiguous { matches: 2, .. })
        ));
    }

    #[tokio::test]
    async fn run_command_requires_approval_redacts_output_and_enforces_timeout() {
        let workspace = TestWorkspace::new("command");
        let (jail, storage, session_id) = setup(&workspace, Profile::Code);
        let mut grants = SessionGrants::new();
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);
        let secret_key = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
        let command = format!("echo {secret_key}");

        let pending = run_command(&ctx, &command, None, None)
            .await
            .expect("command approval");
        match pending {
            ToolOutcome::ApprovalRequired(request) => {
                assert_eq!(request.kind, ToolKind::Shell);
                assert!(!request.preview.contains(&secret_key));
                assert!(request.preview.contains("hub_sk_[REDACTED]"));
            }
            ToolOutcome::Completed(_) => panic!("command must require approval"),
        }

        grants.set(ToolKind::Shell, &command);
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);
        let completed = run_command(&ctx, &command, None, None)
            .await
            .expect("approved command");
        match completed {
            ToolOutcome::Completed(output) => {
                assert!(!output.text.contains(&secret_key));
                assert!(output.text.contains("hub_sk_[REDACTED]"));
                assert!(output.text.contains("exit code: 0"));
            }
            ToolOutcome::ApprovalRequired(_) => panic!("granted command must execute"),
        }

        #[cfg(windows)]
        let sleep_command = "Start-Sleep -Seconds 5";
        #[cfg(not(windows))]
        let sleep_command = "sleep 5";
        grants.set(ToolKind::Shell, sleep_command);
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);
        let timed_out = run_command(&ctx, sleep_command, Some(1), None).await;
        assert!(matches!(timed_out, Err(ToolError::CommandTimeout(1))));

        let cancellation = Cancellation::new();
        cancellation.cancel();
        let cancelled = run_command(&ctx, sleep_command, Some(5), Some(&cancellation)).await;
        assert!(matches!(cancelled, Err(ToolError::CommandCancelled)));
    }

    #[tokio::test]
    async fn execute_tool_json_dispatches_and_rejects_unknown_tool() {
        let workspace = TestWorkspace::new("dispatch");
        workspace.write("hello.txt", b"hello\n");
        let (jail, storage, session_id) = setup(&workspace, Profile::Code);
        let grants = SessionGrants::new();
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);

        let outcome = execute_tool_json(&ctx, "read_file", r#"{"path":"hello.txt"}"#, None)
            .await
            .expect("dispatch read");
        match outcome {
            ToolOutcome::Completed(output) => assert!(output.text.contains("1: hello")),
            ToolOutcome::ApprovalRequired(_) => panic!("read must complete"),
        }

        let unknown = execute_tool_json(&ctx, "missing_tool", "{}", None).await;
        assert!(matches!(unknown, Err(ToolError::UnknownTool(_))));

        let invalid = execute_tool_json(&ctx, "read_file", "not json", None).await;
        assert!(matches!(invalid, Err(ToolError::InvalidJson(_))));
    }

    #[tokio::test]
    async fn system_impact_refuses_protected_surfaces_even_with_wildcard_grant() {
        let workspace = TestWorkspace::new("system_impact_refuse");
        let (jail, storage, session_id) = setup(&workspace, Profile::Code);
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Shell, "*");
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);

        let refused_commands = [
            "reg add HKCU\\Software\\Test /v Flag /d 1",
            "takeown /f somefile.txt",
            "chcp 65001",
            "setx /M PATH C:\\Extra",
            "pnputil /add-driver test.inf",
            "echo ok && reg delete HKCU\\Software\\Test",
        ];
        for command in refused_commands {
            let err = run_command_live(&ctx, command, Some(1), None, None)
                .await
                .expect_err("refused surface must not spawn");
            match err {
                ToolError::Denied(msg) => {
                    assert!(
                        msg.contains("администратора") && msg.contains("takeown"),
                        "expected clear RU refusal message, got: {msg}"
                    );
                }
                other => panic!("expected Denied for `{command}`, got: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn system_impact_never_inherits_session_grants_for_confirm_once_or_unclassified() {
        let workspace = TestWorkspace::new("system_impact_confirm");
        workspace.write("custom.sh", b"echo should-not-run\n");
        let (jail, storage, session_id) = setup(&workspace, Profile::Code);
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Shell, "*");
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants);

        // ConfirmOnce never inherits wildcard SessionGrants via direct non-interactive calls
        // or via ApprovalRegistry::issue_ordinary_if_allowed.
        let mut registry = ApprovalRegistry::new();
        let err_or_ask = prepare_command_for_agent(
            &ctx,
            &mut registry,
            1,
            "c-setx",
            "setx HUBNEURO_TEST_VAR 1",
            Duration::from_secs(60),
            Instant::now(),
        );
        let expected_pending = match err_or_ask {
            Ok(PreparedCommand::NeedsApproval { plan, view }) => {
                assert_eq!(
                    view.kind,
                    crate::security::ApprovalKind::SystemOnce(Surface::UserPath)
                );
                assert!(
                    view.safe_preview.contains(SYSTEM_IMPACT_WARNING_RU),
                    "missing RU warning banner: {}",
                    view.safe_preview
                );
                assert!(registry.issue_ordinary_if_allowed(&plan, Instant::now()).is_err());
                1
            }
            Ok(PreparedCommand::Ready { .. }) => {
                panic!("setx must never inherit wildcard SessionGrants")
            }
            Err(ToolError::Denied(msg)) => {
                // On hosts without `setx` in PATH, prepare fails closed before registering pending.
                assert!(
                    msg.contains("Программа не найдена") || msg.contains("заблокирована"),
                    "unexpected denial message: {msg}"
                );
                assert_eq!(registry.pending_len(), 0);
                0
            }
            Err(other) => panic!("unexpected error for setx: {other:?}"),
        };
        assert_eq!(registry.pending_len(), expected_pending);

        // Unclassified opaque script is strictly refused even with wildcard grant.
        let err = run_command_live(&ctx, "./custom.sh", Some(1), None, None)
            .await
            .expect_err("opaque script must fail closed");
        assert!(matches!(err, ToolError::Denied(_)), "got: {err:?}");

        // Script revision is captured deterministically for workspace scripts.
        let script_spec = build_shell_command_spec("./custom.sh", &jail);
        assert!(matches!(script_spec.script_rev, Some(Rev::Present(_))));
        let plain_spec = build_shell_command_spec("echo hello", &jail);
        assert_eq!(plain_spec.script_rev, None);

        // Unclassified opaque script must not register in ApprovalRegistry.
        let err = prepare_command_for_agent(
            &ctx,
            &mut registry,
            1,
            "c-script",
            "./custom.sh",
            Duration::from_secs(60),
            Instant::now(),
        );
        assert!(matches!(err, Err(ToolError::Denied(_))));
        assert_eq!(registry.pending_len(), expected_pending);
    }

    fn assert_no_orphaned_write_temps(workspace: &TestWorkspace) {
        for entry in fs::read_dir(&workspace.path).expect("read workspace entries") {
            let entry = entry.expect("workspace entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !(name.starts_with(".hubneuro-write-") && name.ends_with(".tmp")),
                "orphaned temp file left behind: {name}"
            );
        }
    }

    fn run_post_snapshot_revocation_write() {
        let workspace = TestWorkspace::new("revoke-post-snapshot-write");
        workspace.write("a.txt", b"old-write\n");
        let (jail, storage, session_id) = setup(&workspace, Profile::Code);
        let controller = crate::security::LiveGrantsController::new(1);
        let mut grants = SessionGrants::new();
        grants.set_trust_level(crate::security::TrustLevel::WorkspaceAuto);
        grants.attach_live_guard(controller.guard());
        let budget = std::sync::Mutex::new(crate::security::WorkspaceAutoBudget::default());
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants)
            .with_auto_write_budget(&budget);

        let wake = std::sync::Arc::new(std::sync::Barrier::new(2));
        let done = std::sync::Arc::new(std::sync::Barrier::new(2));
        let revoker_controller = controller.clone();
        let revoker_wake = std::sync::Arc::clone(&wake);
        let revoker_done = std::sync::Arc::clone(&done);
        let revoker = std::thread::spawn(move || {
            revoker_wake.wait();
            revoker_controller.bump();
            revoker_done.wait();
        });
        let hook_wake = std::sync::Arc::clone(&wake);
        let hook_done = std::sync::Arc::clone(&done);
        let hook_guard = install_after_snapshot_hook(Box::new(move |_rel| {
            hook_wake.wait();
            hook_done.wait();
        }));

        let err = write_file(&ctx, "a.txt", "new-write\n").expect_err("revoked write must fail");
        drop(hook_guard);
        revoker.join().expect("revoker thread joins");

        assert!(matches!(err, ToolError::Denied(_)), "got: {err:?}");
        assert_eq!(workspace.read("a.txt"), b"old-write\n");
        assert_no_orphaned_write_temps(&workspace);
        assert!(
            storage
                .list_checkpoints(session_id)
                .expect("list checkpoints")
                .is_empty(),
            "checkpoint must be removed after rejected atomic write"
        );
    }

    fn run_post_snapshot_revocation_patch() {
        let workspace = TestWorkspace::new("revoke-post-snapshot-patch");
        workspace.write("b.txt", b"old-patch\n");
        let (jail, storage, session_id) = setup(&workspace, Profile::Code);
        let controller = crate::security::LiveGrantsController::new(1);
        let mut grants = SessionGrants::new();
        grants.set_trust_level(crate::security::TrustLevel::WorkspaceAuto);
        grants.attach_live_guard(controller.guard());
        let budget = std::sync::Mutex::new(crate::security::WorkspaceAutoBudget::default());
        let ctx = context(&jail, &storage, session_id, Profile::Code, &grants)
            .with_auto_write_budget(&budget);

        let wake = std::sync::Arc::new(std::sync::Barrier::new(2));
        let done = std::sync::Arc::new(std::sync::Barrier::new(2));
        let revoker_controller = controller.clone();
        let revoker_wake = std::sync::Arc::clone(&wake);
        let revoker_done = std::sync::Arc::clone(&done);
        let revoker = std::thread::spawn(move || {
            revoker_wake.wait();
            revoker_controller.bump();
            revoker_done.wait();
        });
        let hook_wake = std::sync::Arc::clone(&wake);
        let hook_done = std::sync::Arc::clone(&done);
        let hook_guard = install_after_snapshot_hook(Box::new(move |_rel| {
            hook_wake.wait();
            hook_done.wait();
        }));

        let err = apply_patch(&ctx, "b.txt", "old-patch", "new-patch")
            .expect_err("revoked patch must fail");
        drop(hook_guard);
        revoker.join().expect("revoker thread joins");

        assert!(matches!(err, ToolError::Denied(_)), "got: {err:?}");
        assert_eq!(workspace.read("b.txt"), b"old-patch\n");
        assert_no_orphaned_write_temps(&workspace);
        assert!(
            storage
                .list_checkpoints(session_id)
                .expect("list checkpoints")
                .is_empty(),
            "checkpoint must be removed after rejected atomic patch"
        );
    }

    #[test]
    fn revoke_after_sqlite_snapshot_before_atomic_rename_blocks_write_and_patch() {
        run_post_snapshot_revocation_write();
        run_post_snapshot_revocation_patch();
    }

    #[test]
    fn commit_gate_serializes_in_flight_rename_and_concurrent_bump() {
        let controller = crate::security::LiveGrantsController::new(10);
        let guard = controller.guard();
        let commit_guard = guard.lock_for_commit();

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let bump_controller = controller.clone();
        let handle = std::thread::spawn(move || {
            let _ = entered_tx.send(());
            bump_controller.bump();
            let _ = done_tx.send(());
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("bump worker entered");
        assert!(
            done_rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "bump must wait while commit guard is held"
        );
        drop(commit_guard);
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("bump completes after commit guard drop");
        handle.join().expect("bump worker joins");
        assert_eq!(controller.current_epoch(), 11);
    }
}
