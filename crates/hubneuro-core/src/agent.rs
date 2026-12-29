use hubneuro_skills::{Applied, Omitted, Pick};
use tokio::sync::{mpsc, oneshot};

use crate::attempt::{AttemptTree, Extra};
use crate::dejavu::{
    Dejavu, FailureCode, FailureKey, Gate, is_previously_denied,
    looks_like_unstructured_tool_call, observe, record_success, validate_batch,
};
use crate::diagnostics::{
    ApprovalDecision as DiagApprovalDecision, ApprovalFields, ApprovalSource, DiagCapability,
    DiagEvent, DiagHandle, DiagMode, DiagRoute, DiagToolPack, ToolFinishFields,
    ToolOutcome as DiagToolOutcome, TurnFinishFields, TurnResultKind, TurnStartFields,
};
use crate::gateway::{
    ChatAttemptEvent, ChatEvent, ChatMessage, ChatRequest, GatePoll, GatewayClient, GatewayError,
    StreamFailure, ToolCall, Usage, next_chat_attempt_event,
};
use crate::protocol::{Api, ChatTerminal, HttpMode, RetryFloor, ServiceCode};
use crate::protocol::request::{
    MessageSpanSource, PrepareChatParams, authorize as authorize_chat, build_live_stamp,
    prepare_chat_with_sources, route_for_base_url, schemas_digest, serialize_chat_request,
};
use crate::governor::{
    MAX_GATEWAY_OUTPUT_TOKENS, QuotaZone, evaluate_quota_governor,
};
use crate::context::{
    ContextError, Pressure, assemble as assemble_context, classify_pressure,
    collect_with_options as collect_context_with_options, split_on_whole_tool_batch,
};
use crate::prewalk::{
    PrewalkFileTarget, PrewalkPhase, PrewalkPlan, extract_mentioned_files, should_use_prewalk,
};
use crate::profiles::Profile;
use crate::project_map::{MapLimits, build_file_list_response};
use crate::quota::{LiveQuotaSnapshot, QuotaHeaders, is_hubneuro_default_endpoint};
use crate::router::{TaskRoute, UserMode, detect_route};
use crate::security::{
    ApprovalRegistry, ApprovalReply, ApprovalView, Digest, Impact, Rev, SessionGrants, ToolKind,
    WorkspaceJail, digest_bytes, hex_to_digest, redact_secrets, sha256_hex,
};
use crate::storage::{Message, NewToolCall, Storage};
use crate::task_state::{
    CompletionStatus, TaskPhase, TaskStateRecord, compute_completion_status,
    compute_completion_status_from_report,
};
use crate::tools::{
    ApprovalRequest, CODE_MAX_READ_LINES, Cancellation, DiffPayload, ECO_MAX_READ_LINES,
    PreparedCommand, ToolContext, ToolError, ToolName, ToolOutcome, ToolOutput, ToolPack,
    execute_tool_json_for_pack, prepare_command_for_agent, read_file_digest,
    spawn_prepared_command, tool_definitions_for, wait_command_tree,
};
use crate::verify::{
    Finding, TargetRev, VerificationReport, covers_latest, normalize_safe_rel_path,
    verify_revisions,
};

/// Maximum characters kept for older tool outputs in `Eco` requests.
pub const ECO_TOOL_OUTPUT_CHARS: usize = 400;
/// Maximum characters kept for `system_snapshot` output in `Eco` requests.
pub const ECO_SYSTEM_SNAPSHOT_CHARS: usize = 1800;
/// Maximum characters kept for `system_snapshot` output in non-`Eco` profiles.
pub const DEFAULT_SYSTEM_SNAPSHOT_CHARS: usize = 2400;
/// Maximum characters shown in `ToolCompleted::output_preview`.
pub const TOOL_PREVIEW_CHARS: usize = 200;

/// Short dynamic-tail hint added in `Code` mode when a multi-file request
/// contains no explicit plan. Never appended to the stable system prefix.
pub const CODE_PLAN_HINT: &str = "Прежде чем менять несколько файлов, составь короткий явный план из 3–6 шагов со списком файлов и затем выполни его по порядку.";

/// User-selectable token budget for a single task turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TokenBudget {
    #[default]
    Auto,
    Economy,
    Balanced,
    Deep,
}

impl TokenBudget {
    pub const ALL: [TokenBudget; 4] = [
        TokenBudget::Auto,
        TokenBudget::Economy,
        TokenBudget::Balanced,
        TokenBudget::Deep,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            TokenBudget::Auto => "auto",
            TokenBudget::Economy => "economy",
            TokenBudget::Balanced => "balanced",
            TokenBudget::Deep => "deep",
        }
    }

    pub fn label_ru(self) -> &'static str {
        match self {
            TokenBudget::Auto => "Авто",
            TokenBudget::Economy => "Эконом",
            TokenBudget::Balanced => "Обычный",
            TokenBudget::Deep => "Макс",
        }
    }

    pub fn subtitle_ru(self) -> &'static str {
        match self {
            TokenBudget::Auto => "Подбирается сам под задачу",
            TokenBudget::Economy => "До 8k токенов — быстрые ответы",
            TokenBudget::Balanced => "До 20k токенов — для большинства задач",
            TokenBudget::Deep => "До 60k токенов — глубокий разбор",
        }
    }

    pub fn max_turn_tokens(self) -> Option<u32> {
        match self {
            TokenBudget::Auto => None,
            TokenBudget::Economy => Some(8_000),
            TokenBudget::Balanced => Some(20_000),
            TokenBudget::Deep => Some(60_000),
        }
    }

    pub fn max_response_tokens(self) -> Option<u32> {
        match self {
            TokenBudget::Auto => None,
            TokenBudget::Economy => Some(1_024),
            TokenBudget::Balanced => Some(2_048),
            TokenBudget::Deep => Some(4_096),
        }
    }

    pub fn max_steps(self, profile: Profile) -> u32 {
        match self {
            TokenBudget::Auto => profile.max_steps(),
            TokenBudget::Economy => 6.min(profile.max_steps()),
            TokenBudget::Balanced => 12.min(profile.max_steps()),
            TokenBudget::Deep => 24.max(profile.max_steps()),
        }
    }

    /// Returns a larger budget tier when the user chooses to continue a capped task.
    pub fn next_larger(self) -> Option<Self> {
        match self {
            TokenBudget::Economy => Some(TokenBudget::Balanced),
            TokenBudget::Balanced => Some(TokenBudget::Deep),
            TokenBudget::Auto | TokenBudget::Deep => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalChoice {
    ApproveOnce,
    ApproveForSession,
    Deny,
}

/// Lifecycle status of a tool invocation event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolExecutionStatus {
    Pending,
    InProgress,
    Completed,
    Failed,
    Denied,
}

/// Structured reason describing how an agent turn ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnStopReason {
    EndTurn,
    Cancelled,
    BudgetReached,
    MaxSteps,
    LoopDetected,
    Error,
    Other(String),
}

/// One step item reported via [`AgentEvent::PlanUpdated`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanEntry {
    pub title: String,
    pub status: String,
}

#[derive(Debug)]
pub enum AgentEvent {
    QuotaHeaders(QuotaHeaders),
    ResponseModel(String),
    PolicyAdjusted {
        zone: QuotaZone,
        effective_model: String,
        message: String,
    },
    TextDelta(String),
    ToolCallStarted {
        step_id: i64,
        call_id: String,
        tool_name: String,
        kind: ToolKind,
        target: String,
    },
    ApprovalRequired {
        step_id: i64,
        call_id: String,
        tool_name: String,
        request: ApprovalRequest,
        reply: oneshot::Sender<ApprovalChoice>,
    },
    ApprovalPrompt {
        step_id: i64,
        call_id: String,
        tool_name: String,
        view: ApprovalView,
        diff: Option<DiffPayload>,
        reply: oneshot::Sender<ApprovalReply>,
    },
    ProcessStarted {
        step_id: i64,
        call_id: String,
        tool_name: String,
    },
    ToolCompleted {
        step_id: i64,
        call_id: String,
        tool_name: String,
        kind: ToolKind,
        status: ToolExecutionStatus,
        checkpoint_id: Option<i64>,
        output_preview: String,
        truncated: bool,
        diff: Option<DiffPayload>,
    },
    ToolDenied {
        step_id: i64,
        call_id: String,
        tool_name: String,
        kind: ToolKind,
        reason: String,
    },
    PlanUpdated {
        entries: Vec<PlanEntry>,
    },
    TaskStatusChanged {
        phase: TaskPhase,
        status: Option<CompletionStatus>,
        change_set_id: Option<String>,
        summary: Option<String>,
        verification_cmd: Option<String>,
    },
    WriteUnconfirmed {
        checkpoint_id: i64,
        change_set_id: String,
    },
    SkillsApplied {
        items: Vec<Applied>,
        skipped: Vec<Omitted>,
        total_chars: usize,
    },
    Waiting {
        step: u32,
        elapsed_secs: u32,
    },
    ProgressResumed {
        step: u32,
    },
    Usage(crate::gateway::Usage),
    UsageReceipt(std::sync::Arc<crate::runtime::accounting::UsageReceipt>),
    BudgetReached {
        used_tokens: u32,
        limit_tokens: u32,
        checkpoint_ids: Vec<i64>,
    },
    Done {
        steps: u32,
        checkpoint_ids: Vec<i64>,
        stop_reason: TurnStopReason,
        assistant_message_id: Option<i64>,
    },
    Error(GatewayError),
    Cancelled,
}

/// Shared state for one agent turn inside an existing session.
pub struct AgentContext<'a> {
    pub client: &'a GatewayClient,
    pub storage: &'a Storage,
    pub jail: Option<&'a WorkspaceJail>,
    pub session_id: i64,
    pub profile: Profile,
    pub model: &'a str,
    pub grants: &'a mut SessionGrants,
    pub cancellation: Option<Cancellation>,
}

/// Additional routing and quota-governor inputs for a turn.
#[derive(Debug, Clone)]
pub struct TurnOptions {
    pub budget: TokenBudget,
    pub user_mode: UserMode,
    pub quota: LiveQuotaSnapshot,
    pub is_hubneuro: bool,
    pub auto_memory_enabled: bool,
    pub verify_after_edits: bool,
    pub force_write_tools: bool,
    pub forced_skill_id: Option<String>,
    pub disabled_skill_ids: std::collections::BTreeSet<String>,
    pub budgets: Option<std::sync::Arc<crate::ledger::TurnBudgets>>,
    pub attempts: Option<std::sync::Arc<std::sync::Mutex<AttemptTree>>>,
    pub root_turn: u64,
    pub diag: Option<DiagHandle>,
}

impl Default for TurnOptions {
    fn default() -> Self {
        Self {
            budget: TokenBudget::Auto,
            user_mode: UserMode::Auto,
            quota: LiveQuotaSnapshot::default(),
            is_hubneuro: false,
            auto_memory_enabled: true,
            verify_after_edits: true,
            force_write_tools: false,
            forced_skill_id: None,
            disabled_skill_ids: std::collections::BTreeSet::new(),
            budgets: None,
            attempts: None,
            root_turn: 0,
            diag: None,
        }
    }
}

struct HistoryEntry {
    message: ChatMessage,
    tool_step: Option<i64>,
}

#[derive(Clone, Copy)]
struct ToolExec<'a> {
    jail: &'a WorkspaceJail,
    storage: &'a Storage,
    session_id: i64,
    step_id: i64,
    profile: Profile,
    tool_pack: ToolPack,
    tight_limits: bool,
    eco_mode: bool,
    cancellation: Option<&'a Cancellation>,
    diag: Option<&'a DiagHandle>,
    diag_turn_id: Option<u64>,
    change_set_id: &'a str,
    auto_write_budget: &'a std::sync::Mutex<crate::security::WorkspaceAutoBudget>,
}

impl ToolExec<'_> {
    async fn run(
        &self,
        grants: &SessionGrants,
        call: &ToolCall,
        expected_sha256: Option<&str>,
    ) -> Result<ToolOutcome, ToolError> {
        self.run_with_one_shot(grants, call, expected_sha256, false)
            .await
    }

    async fn run_with_one_shot(
        &self,
        grants: &SessionGrants,
        call: &ToolCall,
        expected_sha256: Option<&str>,
        one_shot_approved: bool,
    ) -> Result<ToolOutcome, ToolError> {
        let mut ctx = ToolContext::new(
            self.jail,
            self.storage,
            self.session_id,
            self.step_id,
            self.profile,
            grants,
        )
        .with_tight_limits(self.tight_limits)
        .with_eco_mode(self.eco_mode)
        .with_change_set_id(self.change_set_id)
        .with_auto_write_budget(self.auto_write_budget)
        .with_one_shot_approved(one_shot_approved);
        if let Some(cancellation) = self.cancellation {
            ctx = ctx.with_cancellation(cancellation);
        }
        if let Some(expected) = expected_sha256 {
            ctx = ctx.with_expected_sha256(expected);
        }
        execute_tool_json_for_pack(
            &ctx,
            self.tool_pack,
            &call.name,
            &call.arguments,
            self.cancellation,
        )
        .await
    }
}

#[derive(Debug, Clone)]
struct CachedRead {
    rel_path: String,
    sha256: String,
    start_line: usize,
    end_line: usize,
    hit_eof: bool,
    step_id: i64,
}

#[derive(Debug, Default)]
struct TurnReadCache {
    reads: Vec<CachedRead>,
}

impl TurnReadCache {
    fn find_covered(
        &self,
        rel_path: &str,
        sha256: &str,
        req_start: usize,
        req_end: usize,
        active_steps: &std::collections::HashSet<i64>,
    ) -> Option<&CachedRead> {
        self.reads.iter().rev().find(|entry| {
            entry.rel_path == rel_path
                && entry.sha256 == sha256
                && active_steps.contains(&entry.step_id)
                && entry.start_line <= req_start
                && (entry.end_line >= req_end || entry.hit_eof)
        })
    }

    fn record(
        &mut self,
        rel_path: String,
        sha256: String,
        start_line: usize,
        end_line: usize,
        hit_eof: bool,
        step_id: i64,
    ) {
        self.reads.retain(|entry| {
            !(entry.rel_path == rel_path
                && entry.sha256 == sha256
                && entry.start_line == start_line
                && entry.end_line == end_line)
        });
        self.reads.push(CachedRead {
            rel_path,
            sha256,
            start_line,
            end_line,
            hit_eof,
            step_id,
        });
    }

    fn invalidate_file(&mut self, rel_path: &str) {
        let normalized = rel_path.replace('\\', "/");
        let normalized = normalized.trim_start_matches("./");
        self.reads.retain(|entry| entry.rel_path != normalized);
    }

    fn clear(&mut self) {
        self.reads.clear();
    }
}

enum CallResolution {
    Completed(ToolOutput),
    Denied(String),
    Failed(String),
    Cancelled,
}

fn duration_ms_u64(duration: std::time::Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

fn diag_mode_for(mode: UserMode) -> DiagMode {
    match mode {
        UserMode::Auto => DiagMode::Auto,
        UserMode::Code => DiagMode::Code,
        UserMode::Eco => DiagMode::Eco,
        UserMode::Web => DiagMode::Web,
    }
}

fn diag_route_for(route: TaskRoute) -> DiagRoute {
    match route {
        TaskRoute::Chat => DiagRoute::Chat,
        TaskRoute::FolderOverview | TaskRoute::FileList => DiagRoute::Eco,
        TaskRoute::FileExplanation
        | TaskRoute::CodeInvestigation
        | TaskRoute::CodeEdit => DiagRoute::Code,
        TaskRoute::SystemMonitor => DiagRoute::SystemRead,
        TaskRoute::WebResearch => DiagRoute::Web,
    }
}

fn diag_tool_pack_for(pack: ToolPack) -> DiagToolPack {
    match pack {
        ToolPack::None => DiagToolPack::None,
        ToolPack::SystemRead => DiagToolPack::SystemRead,
        ToolPack::ReadOnly => DiagToolPack::WorkspaceRead,
        ToolPack::Code => DiagToolPack::WorkspaceFull,
        ToolPack::Web => DiagToolPack::Web,
    }
}

fn diag_turn_result_for_error(err: &GatewayError) -> TurnResultKind {
    match err {
        GatewayError::RateLimited { .. } => TurnResultKind::RateLimited,
        GatewayError::Unauthorized => TurnResultKind::AuthError,
        GatewayError::PaymentRequired(_) => TurnResultKind::BudgetExhausted,
        GatewayError::ConnectionReset | GatewayError::Network(_) => TurnResultKind::NetworkError,
        GatewayError::Forbidden { .. }
        | GatewayError::TierRequired(_)
        | GatewayError::MultiIp { .. }
        | GatewayError::Preflight(_)
        | GatewayError::Upstream(_, _) => TurnResultKind::ProtocolError,
    }
}

fn diag_capability_for(tool_name: &str, kind: ToolKind) -> DiagCapability {
    if tool_name == ToolName::SystemSnapshot.as_str() {
        return DiagCapability::SnapshotBasic;
    }
    match kind {
        ToolKind::Read | ToolKind::Search => DiagCapability::WorkspaceRead,
        ToolKind::Write | ToolKind::Delete => DiagCapability::WorkspaceEdit,
        ToolKind::Shell => DiagCapability::CommandRun,
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_approval_for(
    diag: Option<&DiagHandle>,
    turn_id: Option<u64>,
    tool_name: &str,
    kind: ToolKind,
    decision: DiagApprovalDecision,
    source: ApprovalSource,
    wait: std::time::Duration,
) {
    if let Some(handle) = diag {
        handle.emit(
            turn_id,
            None,
            DiagEvent::Approval(ApprovalFields {
                tool_kind: crate::diagnostics::ToolName::parse(tool_name),
                capability: diag_capability_for(tool_name, kind),
                decision,
                source,
                wait_ms: duration_ms_u64(wait),
            }),
        );
    }
}

fn emit_approval_for_exec(
    exec: &ToolExec<'_>,
    tool_name: &str,
    kind: ToolKind,
    decision: DiagApprovalDecision,
    source: ApprovalSource,
    wait: std::time::Duration,
) {
    emit_approval_for(
        exec.diag,
        exec.diag_turn_id,
        tool_name,
        kind,
        decision,
        source,
        wait,
    );
}

fn emit_tool_finished(
    diag: Option<&DiagHandle>,
    turn_id: Option<u64>,
    tool_name: &str,
    outcome: DiagToolOutcome,
    duration: std::time::Duration,
    truncated: bool,
) {
    if let Some(handle) = diag {
        handle.emit(
            turn_id,
            None,
            DiagEvent::ToolFinished(ToolFinishFields {
                tool_kind: crate::diagnostics::ToolName::parse(tool_name),
                outcome,
                duration_ms: duration_ms_u64(duration),
                truncated,
            }),
        );
    }
}

fn snapshot_output_limit(profile: Profile) -> usize {
    if profile == Profile::Eco {
        ECO_SYSTEM_SNAPSHOT_CHARS
    } else {
        DEFAULT_SYSTEM_SNAPSHOT_CHARS
    }
}

fn compacted_for_tool(profile: Profile, tool_name: &str, raw: &str) -> Option<String> {
    if tool_name == ToolName::SystemSnapshot.as_str() {
        Some(compact_tool_output(raw, snapshot_output_limit(profile)))
    } else if profile == Profile::Eco {
        Some(compact_tool_output(raw, ECO_TOOL_OUTPUT_CHARS))
    } else {
        None
    }
}

/// Runs one model turn with [`TokenBudget::Auto`].
pub async fn run_agent_turn(
    ctx: AgentContext<'_>,
    prompt: &str,
    events: mpsc::Sender<AgentEvent>,
) -> Result<(), GatewayError> {
    run_agent_turn_with_budget(ctx, prompt, TokenBudget::Auto, events).await
}

/// Runs one model turn honoring the selected [`TokenBudget`].
pub async fn run_agent_turn_with_budget(
    ctx: AgentContext<'_>,
    prompt: &str,
    budget: TokenBudget,
    events: mpsc::Sender<AgentEvent>,
) -> Result<(), GatewayError> {
    let user_mode = match ctx.profile {
        Profile::Code => UserMode::Code,
        Profile::Eco => UserMode::Eco,
        Profile::Web => UserMode::Web,
    };
    let options = TurnOptions {
        budget,
        user_mode,
        quota: LiveQuotaSnapshot::default(),
        is_hubneuro: is_hubneuro_default_endpoint(ctx.client.base_url()),
        auto_memory_enabled: true,
        verify_after_edits: true,
        force_write_tools: false,
        forced_skill_id: None,
        disabled_skill_ids: std::collections::BTreeSet::new(),
        budgets: None,
        attempts: None,
        root_turn: 0,
        diag: None,
    };
    run_agent_turn_with_options(ctx, prompt, options, events).await
}

/// Runs one agent turn with full route detection and quota-governor enforcement.
pub async fn run_agent_turn_with_options(
    ctx: AgentContext<'_>,
    prompt: &str,
    options: TurnOptions,
    events: mpsc::Sender<AgentEvent>,
) -> Result<(), GatewayError> {
    ctx.grants.record_activity_at(std::time::Instant::now());
    let auto_write_budget =
        std::sync::Mutex::new(crate::security::WorkspaceAutoBudget::default());
    let diag = options.diag.clone();
    let diag_turn_id = Some(options.root_turn);
    let started = std::time::Instant::now();
    let cancellation = ctx.cancellation.clone();
    if let Some(handle) = diag.as_ref() {
        let route = detect_route(options.user_mode, prompt, ctx.jail.is_some());
        let prior_used_system_snapshot = options.user_mode == UserMode::Auto
            && route == TaskRoute::Chat
            && ctx.jail.is_none()
            && ctx
                .storage
                .list_tool_calls(ctx.session_id)
                .ok()
                .is_some_and(|calls| {
                    calls.iter().any(|c| {
                        c.tool_name == ToolName::SystemSnapshot.as_str()
                            && c.status == "completed"
                    })
                });
        let tool_pack = select_tool_pack_for_turn(
            options.user_mode,
            ctx.jail.is_some(),
            route,
            options.force_write_tools,
            prior_used_system_snapshot,
        );
        handle.emit(
            diag_turn_id,
            None,
            DiagEvent::TurnStarted(TurnStartFields {
                mode: diag_mode_for(options.user_mode),
                route: diag_route_for(route),
                tool_pack: diag_tool_pack_for(tool_pack),
                trust_level: ctx.grants.trust_level().to_diag(),
                has_workspace: ctx.jail.is_some(),
            }),
        );
    }
    let result = run_agent_turn_with_options_inner(
        ctx,
        prompt,
        options,
        &auto_write_budget,
        events,
    )
    .await;
    if let Some(handle) = diag.as_ref() {
        let result_kind = match &result {
            Ok(()) => {
                if cancellation
                    .as_ref()
                    .is_some_and(Cancellation::is_cancelled)
                {
                    TurnResultKind::Cancelled
                } else {
                    TurnResultKind::Completed
                }
            }
            Err(err) => diag_turn_result_for_error(err),
        };
        handle.emit(
            diag_turn_id,
            None,
            DiagEvent::TurnFinished(TurnFinishFields {
                result: result_kind,
                elapsed_ms: duration_ms_u64(started.elapsed()),
                steps: 0,
                retry_count: 0,
            }),
        );
    }
    result
}

async fn run_agent_turn_with_options_inner(
    ctx: AgentContext<'_>,
    prompt: &str,
    options: TurnOptions,
    auto_write_budget: &std::sync::Mutex<crate::security::WorkspaceAutoBudget>,
    events: mpsc::Sender<AgentEvent>,
) -> Result<(), GatewayError> {
    let diag = options.diag.clone();
    let diag_turn_id = Some(options.root_turn);
    if is_cancelled(&ctx.cancellation) {
        let _ = events.send(AgentEvent::Cancelled).await;
        return Ok(());
    }

    let route = detect_route(options.user_mode, prompt, ctx.jail.is_some());
    let sticky_workspace_code =
        options.user_mode == UserMode::Auto && route == TaskRoute::Chat && ctx.jail.is_some();
    let prior_used_system_snapshot = options.user_mode == UserMode::Auto
        && route == TaskRoute::Chat
        && ctx.jail.is_none()
        && ctx
            .storage
            .list_tool_calls(ctx.session_id)
            .ok()
            .is_some_and(|calls| {
                calls
                    .iter()
                    .any(|c| c.tool_name == ToolName::SystemSnapshot.as_str() && c.status == "completed")
            });
    let effective_profile = if options.force_write_tools || sticky_workspace_code {
        if sticky_workspace_code {
            Profile::Code
        } else {
            ctx.profile
        }
    } else {
        match route {
            TaskRoute::FolderOverview | TaskRoute::FileList => Profile::Eco,
            _ => ctx.profile,
        }
    };

    // Resolve and validate skills + unprivileged context BEFORE persisting the user message
    // so invalid forced selections never pollute session history or call the model.
    let pick = match options
        .forced_skill_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        Some(id) => Pick::Id(id.to_owned()),
        None => Pick::Auto,
    };
    let mut context_inv = match collect_context_with_options(
        ctx.storage,
        ctx.jail,
        None,
        ctx.session_id,
        effective_profile,
        route,
        prompt,
        options.auto_memory_enabled,
        options.force_write_tools,
        &pick,
        &options.disabled_skill_ids,
        ctx.grants,
        1,
    ) {
        Ok(inv) => inv,
        Err(ContextError::SkillOmitted(omitted)) => {
            let _ = events
                .send(AgentEvent::SkillsApplied {
                    items: Vec::new(),
                    skipped: vec![omitted.clone()],
                    total_chars: 0,
                })
                .await;
            let err = GatewayError::Network(format_skill_omitted_ru(&omitted));
            let _ = events.send(AgentEvent::Error(err.clone())).await;
            return Err(err);
        }
        Err(err) => {
            let gw_err = GatewayError::Network(err.to_string());
            let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
            return Err(gw_err);
        }
    };

    let stored = match ctx.storage.list_messages(ctx.session_id) {
        Ok(messages) => messages,
        Err(err) => {
            tracing::warn!(%err, "failed to load session history");
            Vec::new()
        }
    };

    if let Err(err) = ctx.storage.add_message(ctx.session_id, "user", prompt) {
        tracing::warn!(%err, "failed to persist user message");
    }

    let _ = events
        .send(AgentEvent::SkillsApplied {
            items: context_inv.skills.items.clone(),
            skipped: context_inv.skills.skipped.clone(),
            total_chars: context_inv.skills.total_chars(),
        })
        .await;

    if !options.force_write_tools
        && route == TaskRoute::FileList
        && let Some(jail) = ctx.jail
    {
        let listing = build_file_list_response(jail, ctx.grants, MapLimits::default());
        let assistant_message_id =
            match ctx
                .storage
                .add_local_message(ctx.session_id, "assistant", &listing)
            {
                Ok(id) => Some(id),
                Err(err) => {
                    tracing::warn!(%err, "failed to persist local file listing message");
                    None
                }
            };
        let _ = events.send(AgentEvent::TextDelta(listing)).await;
        let _ = events
            .send(AgentEvent::Done {
                steps: 0,
                checkpoint_ids: Vec::new(),
                stop_reason: TurnStopReason::EndTurn,
                assistant_message_id,
            })
            .await;
        return Ok(());
    }

    let mut live_quota = options.quota.clone();
    let mut plan = evaluate_quota_governor(
        options.is_hubneuro,
        &live_quota,
        ctx.model,
        options.budget,
        effective_profile,
        route,
        options.user_mode,
    );

    if let Some(notice) = plan.notice.clone() {
        let _ = events
            .send(AgentEvent::PolicyAdjusted {
                zone: plan.zone,
                effective_model: plan.effective_model.clone(),
                message: notice,
            })
            .await;
    }

    if plan.blocked {
        let err = GatewayError::RateLimited {
            retry_after_secs: None,
            code: plan.blocked_window.map(|w| w.error_code().to_owned()),
            message: plan
                .notice
                .unwrap_or_else(|| "Лимит квоты исчерпан.".to_owned()),
            quota_headers: None,
        };
        let _ = events.send(AgentEvent::Error(err.clone())).await;
        return Err(err);
    }

    let prior_history = if !options.force_write_tools && route == TaskRoute::FolderOverview {
        Vec::new()
    } else {
        compact_history_if_needed(effective_profile, &stored)
    };

    let tool_pack = select_tool_pack_for_turn(
        options.user_mode,
        ctx.jail.is_some(),
        route,
        options.force_write_tools,
        prior_used_system_snapshot,
    );
    tracing::info!(
        mode = options.user_mode.as_str(),
        route = route.as_str(),
        profile = effective_profile.as_str(),
        has_workspace = ctx.jail.is_some(),
        tool_pack = tool_pack.as_str(),
        "turn_route"
    );
    let tools = tool_definitions_for(tool_pack);
    let mut consent_generation: u64 = context_inv.consent_generation;
    let mut consent_stamp = crate::context::ConsentStamp::from_inventory(
        ctx.jail,
        hubneuro_skills::AUDIT_POLICY_REV,
        consent_generation,
        &context_inv,
    );
    let mut base_messages = match assemble_context(
        &context_inv,
        &prior_history,
        prompt,
        effective_profile,
        tool_pack,
    ) {
        Ok(msgs) => msgs,
        Err(err) => {
            let gw_err = GatewayError::Network(err.to_string());
            let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
            return Err(gw_err);
        }
    };
    let mut entries: Vec<HistoryEntry> = Vec::new();
    let change_set_id = next_change_set_id(ctx.session_id);
    let mut checkpoint_ids: Vec<i64> = Vec::new();
    let mut changed_files: Vec<String> = Vec::new();
    let mut system_snapshot_denied = false;
    let mut verify_failed = false;
    let mut last_verify_signature: Option<String> = None;
    let mut last_verify_summary: Option<String> = None;
    let mut last_verify_cmd: Option<String> = None;
    let mut repair_attempts: u32 = 0;
    let max_repairs: u32 = if effective_profile == Profile::Eco {
        1
    } else {
        2
    };
    let mut prewalk_plan: Option<(PrewalkPlan, Vec<String>)> = if let Some(jail) = ctx.jail
        && should_use_prewalk(effective_profile, route, prompt, &plan.effective_model)
    {
        let labels = extract_mentioned_files(prompt);
        let targets: Vec<PrewalkFileTarget> = labels
            .iter()
            .filter_map(|rel| PrewalkFileTarget::snapshot(jail, rel, "edit").ok())
            .collect();
        let prewalk = PrewalkPlan::new(prompt, targets, &plan.effective_model);
        let _ = events
            .send(AgentEvent::PlanUpdated {
                entries: build_prewalk_entries(&labels, PrewalkPhase::Planning, false),
            })
            .await;
        let _ = events
            .send(AgentEvent::TaskStatusChanged {
                phase: TaskPhase::Plan,
                status: None,
                change_set_id: Some(change_set_id.clone()),
                summary: Some("План правок составлен".to_owned()),
                verification_cmd: None,
            })
            .await;
        Some((prewalk, labels))
    } else {
        None
    };

    let mut max_steps = plan.max_steps;
    let mut turn_token_limit = plan.max_turn_tokens;
    let turn_budgets = options.budgets.clone().unwrap_or_else(|| {
        std::sync::Arc::new(crate::ledger::TurnBudgets::from_turn_limit(turn_token_limit))
    });
    let root_turn = options.root_turn;
    let mut accounting = crate::runtime::accounting::TurnAccounting::new(
        root_turn,
        std::sync::Arc::clone(&turn_budgets),
    );
    let mut mid_turn_hard_stop: Option<GatewayError> = None;
    let mut used_tokens: u32 = 0;
    let mut step_count: u32 = 0;
    let mut dejavu = Dejavu::default();
    let mut approval_registry = ApprovalRegistry::new();
    let turn_id = options.root_turn;
    let mut seen_call_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let attempt_tree = options.attempts.clone().unwrap_or_else(|| {
        AttemptTree::shared(tokio::time::Instant::now() + std::time::Duration::from_secs(300))
    });
    let initial_model_key = match route_for_base_url(
        ctx.client.base_url(),
        &plan.effective_model,
        Api::ChatCompletions,
    ) {
        Ok(route) => crate::attempt::ModelKey::direct(route.origin, route.deployment, route.model),
        Err(_) => crate::attempt::ModelKey::direct(
            ctx.client.base_url(),
            "",
            &plan.effective_model,
        ),
    };
    let mut route_state = crate::attempt::RouteState::new(initial_model_key);
    let mut latest_targets: std::collections::BTreeMap<String, TargetRev> =
        std::collections::BTreeMap::new();
    let mut last_verify_report: Option<VerificationReport> = None;
    let mut read_cache = TurnReadCache::default();
    let mut input_epoch: u64 = 0;

    loop {
        if is_cancelled(&ctx.cancellation) {
            persist_interrupted_checkpoints(ctx.storage, ctx.session_id, "", true, &checkpoint_ids);
            emit_paused_state(
                ctx.storage,
                ctx.session_id,
                prompt,
                &change_set_id,
                &changed_files,
                last_verify_summary.as_deref(),
                last_verify_cmd.as_deref(),
                verify_failed,
                TurnStopReason::Cancelled,
                &events,
            )
            .await;
            let _ = events.send(AgentEvent::Cancelled).await;
            return Ok(());
        }
        if step_count >= max_steps {
            let note = if checkpoint_ids.is_empty() {
                format!("Достигнут лимит шагов ({max_steps}).")
            } else {
                format!(
                    "Достигнут лимит шагов ({max_steps}). Выполненные правки сохранены — их можно проверить или откатить."
                )
            };
            let assistant_message_id = persist_assistant_and_attach(
                ctx.storage,
                ctx.session_id,
                &note,
                &checkpoint_ids,
            );
            emit_paused_state(
                ctx.storage,
                ctx.session_id,
                prompt,
                &change_set_id,
                &changed_files,
                last_verify_summary.as_deref(),
                last_verify_cmd.as_deref(),
                verify_failed,
                TurnStopReason::MaxSteps,
                &events,
            )
            .await;
            let _ = events
                .send(AgentEvent::Done {
                    steps: step_count,
                    checkpoint_ids,
                    stop_reason: TurnStopReason::MaxSteps,
                    assistant_message_id,
                })
                .await;
            return Ok(());
        }
        step_count += 1;
        let step_id = i64::from(step_count);

        // Re-verify external consents/SHA-256 before every subsequent step so
        // mid-turn revocations or 1-byte edits rotate the segment immediately.
        // Fail-closed: if re-verification or re-assembly fails, stop instead of
        // sending stale external context_data.
        if step_count > 1 && ctx.jail.is_some() {
            match collect_context_with_options(
                ctx.storage,
                ctx.jail,
                None,
                ctx.session_id,
                effective_profile,
                route,
                prompt,
                options.auto_memory_enabled,
                options.force_write_tools,
                &pick,
                &options.disabled_skill_ids,
                ctx.grants,
                context_inv.segment,
            ) {
                Ok(mut fresh) => {
                    if fresh.consent_digest != context_inv.consent_digest {
                        fresh.segment = context_inv.segment.saturating_add(1);
                        consent_generation = consent_generation.saturating_add(1);
                        fresh.consent_generation = consent_generation;
                        context_inv = fresh;
                        consent_stamp = crate::context::ConsentStamp::from_inventory(
                            ctx.jail,
                            hubneuro_skills::AUDIT_POLICY_REV,
                            consent_generation,
                            &context_inv,
                        );
                        base_messages = match assemble_context(
                            &context_inv,
                            &prior_history,
                            prompt,
                            effective_profile,
                            tool_pack,
                        ) {
                            Ok(msgs) => msgs,
                            Err(err) => {
                                let gw_err = GatewayError::Network(err.to_string());
                                let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                                return Err(gw_err);
                            }
                        };
                    }
                }
                Err(err) => {
                    let gw_err = GatewayError::Network(format!(
                        "Не удалось перепроверить разрешения контекста: {err}"
                    ));
                    let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                    return Err(gw_err);
                }
            }
        }

        let mut messages = Vec::with_capacity(base_messages.len() + entries.len());
        messages.extend(base_messages.iter().cloned());
        for entry in &entries {
            messages.push(entry.message.clone());
        }
        let mut request = ChatRequest::new(&plan.effective_model, messages);
        if !tools.is_empty() {
            request = request.with_tools(tools.clone());
        }

        let mut prompt_est = est_prompt_tokens(&request);
        if let Some(window) = turn_token_limit.filter(|&w| w > 0) {
            let pressure = classify_pressure(u64::from(prompt_est), u64::from(window));
            context_inv.pressure = pressure;
            if pressure == Pressure::Conserve {
                plan.tight_tool_limits = true;
            } else if pressure == Pressure::Seal && entries.len() > 2 {
                let raw_msgs: Vec<ChatMessage> =
                    entries.iter().map(|e| e.message.clone()).collect();
                let (_older, recent) = split_on_whole_tool_batch(&raw_msgs, 2);
                if !recent.is_empty() && recent.len() < entries.len() {
                    let drop_count = entries.len() - recent.len();
                    entries.drain(..drop_count);
                    context_inv.segment = context_inv.segment.saturating_add(1);
                    let rebuilt = {
                        let mut m = Vec::with_capacity(base_messages.len() + entries.len());
                        m.extend(base_messages.iter().cloned());
                        for entry in &entries {
                            m.push(entry.message.clone());
                        }
                        m
                    };
                    request = ChatRequest::new(&plan.effective_model, rebuilt);
                    if !tools.is_empty() {
                        request = request.with_tools(tools.clone());
                    }
                    // Recompute estimate and pressure from the post-Seal request so
                    // reservation, budget guard, and prepare_chat match outbound bytes.
                    prompt_est = est_prompt_tokens(&request);
                    context_inv.pressure = classify_pressure(u64::from(prompt_est), u64::from(window));
                }
            }
        }
        let model_max_out = live_quota
            .model_meta(&plan.effective_model)
            .and_then(|meta| meta.max_output_tokens)
            .filter(|&v| v > 0)
            .unwrap_or(MAX_GATEWAY_OUTPUT_TOKENS)
            .min(MAX_GATEWAY_OUTPUT_TOKENS);
        let effective_max_out = if let Some(limit) = turn_token_limit {
            let remaining = limit.saturating_sub(used_tokens);
            let plan_max = plan
                .max_response_tokens
                .unwrap_or(model_max_out)
                .min(model_max_out);
            let allowed_output = remaining
                .saturating_sub(prompt_est)
                .min(plan_max)
                .min(MAX_GATEWAY_OUTPUT_TOKENS);
            if used_tokens >= limit || remaining <= prompt_est || allowed_output == 0 {
                let note = format!(
                    "Остановился по бюджету задачи ({used_tokens} / {limit} токенов). Нажмите «Продолжить с большим бюджетом», чтобы закончить."
                );
                let _ = persist_assistant_and_attach(
                    ctx.storage,
                    ctx.session_id,
                    &note,
                    &checkpoint_ids,
                );
                emit_paused_state(
                    ctx.storage,
                    ctx.session_id,
                    prompt,
                    &change_set_id,
                    &changed_files,
                    last_verify_summary.as_deref(),
                    last_verify_cmd.as_deref(),
                    verify_failed,
                    TurnStopReason::BudgetReached,
                    &events,
                )
                .await;
                let _ = events
                    .send(AgentEvent::BudgetReached {
                        used_tokens,
                        limit_tokens: limit,
                        checkpoint_ids,
                    })
                    .await;
                return Ok(());
            }
            request = request.with_max_tokens(allowed_output);
            allowed_output
        } else {
            let cap = plan
                .max_response_tokens
                .unwrap_or(model_max_out)
                .min(model_max_out);
            request = request.with_max_tokens(cap);
            cap
        };

        let step_charge_id = match accounting.next_charge_id(0) {
            Ok(id) => id,
            Err(err) => {
                let gw_err = GatewayError::Network(err.to_string());
                let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                return Err(gw_err);
            }
        };
        let cap_tokens = crate::ledger::Tokens(u64::from(
            prompt_est.saturating_add(effective_max_out),
        ));
        let step_reserved = match accounting.reserve(
            step_charge_id,
            crate::ledger::Owner::Root,
            cap_tokens,
            None,
            None,
        ) {
            Ok(res) => Some(res),
            Err(crate::runtime::accounting::UsageFault::Budget(
                crate::ledger::BudgetError::RootLimitExceeded { .. },
            )) => {
                let limit = turn_token_limit.unwrap_or_else(|| {
                    turn_budgets
                        .tokens
                        .as_ref()
                        .map(|l| l.limit().0.min(u64::from(u32::MAX)) as u32)
                        .unwrap_or(0)
                });
                let note = format!(
                    "Остановился по бюджету задачи ({used_tokens} / {limit} токенов). Нажмите «Продолжить с большим бюджетом», чтобы закончить."
                );
                let _ = persist_assistant_and_attach(
                    ctx.storage,
                    ctx.session_id,
                    &note,
                    &checkpoint_ids,
                );
                emit_paused_state(
                    ctx.storage,
                    ctx.session_id,
                    prompt,
                    &change_set_id,
                    &changed_files,
                    last_verify_summary.as_deref(),
                    last_verify_cmd.as_deref(),
                    verify_failed,
                    TurnStopReason::BudgetReached,
                    &events,
                )
                .await;
                let _ = events
                    .send(AgentEvent::BudgetReached {
                        used_tokens,
                        limit_tokens: limit,
                        checkpoint_ids,
                    })
                    .await;
                return Ok(());
            }
            Err(err) => {
                let gw_err = GatewayError::Network(err.to_string());
                let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                return Err(gw_err);
            }
        };
        // Short synchronous SQLite consent check immediately before handing
        // off the request to transport (never holds a transaction across .await).
        if let Err(err) = crate::context::verify_consent_stamp(
            ctx.storage,
            ctx.jail,
            &context_inv,
            &consent_stamp,
        ) {
            if let Some(reserved) = step_reserved {
                let _ = accounting.release_unsent(reserved);
            }
            let gw_err = GatewayError::Network(format!(
                "Не удалось подтвердить действующее разрешение контекста: {err}"
            ));
            let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
            return Err(gw_err);
        }
        if is_cancelled(&ctx.cancellation) {
            if let Some(reserved) = step_reserved {
                let _ = accounting.release_unsent(reserved);
            }
            persist_interrupted_checkpoints(
                ctx.storage,
                ctx.session_id,
                "",
                true,
                &checkpoint_ids,
            );
            let _ = events.send(AgentEvent::Cancelled).await;
            return Ok(());
        }
        let mut active_flight = match step_reserved {
            Some(reserved) => match accounting.begin_io(reserved) {
                Ok(flight) => Some(flight),
                Err(err) => {
                    let gw_err = GatewayError::Network(format!(
                        "Не удалось зафиксировать начало отправки запроса: {err}"
                    ));
                    let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                    return Err(gw_err);
                }
            },
            None => None,
        };

        let step_base_used_tokens = used_tokens;
        let step_tariff = live_quota
            .model_meta(&plan.effective_model)
            .and_then(|meta| meta.exact_rate);
        let mut text = String::new();
        let mut tool_calls: Vec<ToolCall> = Vec::new();
        let mut stream_failure: Option<StreamFailure>;
        let mut saw_usage: bool;
        let mut saw_raw_usage: bool;
        let mut saw_length_finish: bool;
        let mut saw_filtered_finish: bool;
        let mut terminal: Option<ChatTerminal>;
        let mut observed_output: bool;
        let mut active_charge_id = step_charge_id;
        let mut last_raw_usage: Option<crate::protocol::RawUsagePresence>;
        let mut pending_retry_permit: Option<(crate::attempt::AttemptPermit, tokio::time::Instant)> =
            None;

        'attempt: loop {
            if is_cancelled(&ctx.cancellation) {
                release_pending_retry_permit(&attempt_tree, &mut pending_retry_permit);
                close_active_flight(
                    &mut active_flight,
                    &mut accounting,
                    crate::attempt::Delivery::NotSent,
                    step_tariff.as_ref(),
                    ctx.storage,
                    ctx.session_id,
                    &plan.effective_model,
                    &events,
                )
                .await;
                persist_interrupted_checkpoints(
                    ctx.storage,
                    ctx.session_id,
                    &text,
                    true,
                    &checkpoint_ids,
                );
                emit_paused_state(
                    ctx.storage,
                    ctx.session_id,
                    prompt,
                    &change_set_id,
                    &changed_files,
                    last_verify_summary.as_deref(),
                    last_verify_cmd.as_deref(),
                    verify_failed,
                    TurnStopReason::Cancelled,
                    &events,
                )
                .await;
                let _ = events.send(AgentEvent::Cancelled).await;
                return Ok(());
            }

            let route_key = match route_for_base_url(
                ctx.client.base_url(),
                &plan.effective_model,
                Api::ChatCompletions,
            ) {
                Ok(route_key) => route_key,
                Err(err) => {
                    release_pending_retry_permit(&attempt_tree, &mut pending_retry_permit);
                    close_active_flight(
                        &mut active_flight,
                        &mut accounting,
                        crate::attempt::Delivery::NotSent,
                        step_tariff.as_ref(),
                        ctx.storage,
                        ctx.session_id,
                        &plan.effective_model,
                        &events,
                    )
                    .await;
                    let gw_err = GatewayError::Network(err.to_string());
                    let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                    return Err(gw_err);
                }
            };
            let span_sources: Vec<MessageSpanSource> = request
                .messages
                .iter()
                .enumerate()
                .map(|(idx, msg)| {
                    let (kind, bucket, protected_reason) = if idx == 0 && msg.role == "system" {
                        (
                            1u8,
                            crate::context::cost::Bucket::System,
                            Some(crate::context::cost::ProtectedReason::Policy),
                        )
                    } else if msg.role == "tool" {
                        (7u8, crate::context::cost::Bucket::ToolResults, None)
                    } else if msg.role == "assistant" {
                        (2u8, crate::context::cost::Bucket::History, None)
                    } else if msg.content.starts_with(r#"{"kind":"context_data""#) {
                        (5u8, crate::context::cost::Bucket::Files, None)
                    } else {
                        (
                            9u8,
                            crate::context::cost::Bucket::Request,
                            Some(crate::context::cost::ProtectedReason::RequestPayload),
                        )
                    };
                    MessageSpanSource::plain(
                        msg.clone(),
                        crate::context::cost::SourceOwnerKey {
                            kind,
                            scope: "turn".to_owned(),
                            id: format!("msg_{idx}"),
                            revision: format!("seg_{}", context_inv.segment),
                            occurrence: idx as u32,
                        },
                        bucket,
                        protected_reason,
                    )
                })
                .collect();
            let prepared = match prepare_chat_with_sources(PrepareChatParams {
                route: route_key.clone(),
                model: &plan.effective_model,
                messages: &span_sources,
                temperature: request.temperature,
                max_tokens: request.max_tokens,
                tools: request.tools.as_deref(),
                draft_epoch: u64::from(context_inv.segment),
                consent: consent_stamp.approved,
                folder_generation: consent_generation,
                input_count: crate::context::cost::Count::Estimate(crate::ledger::Tokens(
                    u64::from(prompt_est),
                )),
                output_cap: request.max_tokens.map(|v| crate::ledger::Tokens(u64::from(v))),
                tariff: step_tariff.as_ref(),
                quote_valid_until: Some(
                    tokio::time::Instant::now().into_std() + std::time::Duration::from_secs(300),
                ),
            }) {
                Ok(prepared) => prepared,
                Err(err) => {
                    release_pending_retry_permit(&attempt_tree, &mut pending_retry_permit);
                    close_active_flight(
                        &mut active_flight,
                        &mut accounting,
                        crate::attempt::Delivery::NotSent,
                        step_tariff.as_ref(),
                        ctx.storage,
                        ctx.session_id,
                        &plan.effective_model,
                        &events,
                    )
                    .await;
                    let gw_err = GatewayError::Network(err.to_string());
                    let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                    return Err(gw_err);
                }
            };
            // Fast pre-check before serializing/authorizing; authoritative check runs
            // under DispatchGuard right before the first HTTP poll in dispatch_chat_gated.
            if let Err(err) = crate::context::verify_consent_stamp(
                ctx.storage,
                ctx.jail,
                &context_inv,
                &consent_stamp,
            ) {
                release_pending_retry_permit(&attempt_tree, &mut pending_retry_permit);
                close_active_flight(
                    &mut active_flight,
                    &mut accounting,
                    crate::attempt::Delivery::NotSent,
                    step_tariff.as_ref(),
                    ctx.storage,
                    ctx.session_id,
                    &plan.effective_model,
                    &events,
                )
                .await;
                let gw_err = GatewayError::Network(format!(
                    "Не удалось подтвердить действующее разрешение контекста: {err}"
                ));
                let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                return Err(gw_err);
            }
            let live_body = match serialize_chat_request(&request) {
                Ok(bytes) => bytes,
                Err(err) => {
                    release_pending_retry_permit(&attempt_tree, &mut pending_retry_permit);
                    close_active_flight(
                        &mut active_flight,
                        &mut accounting,
                        crate::attempt::Delivery::NotSent,
                        step_tariff.as_ref(),
                        ctx.storage,
                        ctx.session_id,
                        &plan.effective_model,
                        &events,
                    )
                    .await;
                    let gw_err = GatewayError::Network(err.to_string());
                    let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                    return Err(gw_err);
                }
            };
            let live_schemas = match schemas_digest(request.tools.as_deref()) {
                Ok(digest) => digest,
                Err(err) => {
                    release_pending_retry_permit(&attempt_tree, &mut pending_retry_permit);
                    close_active_flight(
                        &mut active_flight,
                        &mut accounting,
                        crate::attempt::Delivery::NotSent,
                        step_tariff.as_ref(),
                        ctx.storage,
                        ctx.session_id,
                        &plan.effective_model,
                        &events,
                    )
                    .await;
                    let gw_err = GatewayError::Network(err.to_string());
                    let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                    return Err(gw_err);
                }
            };
            let live_consent =
                crate::context::compute_approved_digest(&context_inv.approved_payloads);
            let live_stamp = build_live_stamp(
                u64::from(context_inv.segment),
                &route_key,
                live_consent,
                live_schemas,
                &live_body,
                step_tariff.as_ref(),
                consent_generation,
                std::time::Instant::now(),
            );
            let authorized = match authorize_chat(prepared, &live_stamp) {
                Ok(authorized) => authorized,
                Err(err) => {
                    release_pending_retry_permit(&attempt_tree, &mut pending_retry_permit);
                    close_active_flight(
                        &mut active_flight,
                        &mut accounting,
                        crate::attempt::Delivery::NotSent,
                        step_tariff.as_ref(),
                        ctx.storage,
                        ctx.session_id,
                        &plan.effective_model,
                        &events,
                    )
                    .await;
                    let gw_err = GatewayError::Network(err.to_string());
                    let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                    return Err(gw_err);
                }
            };
            let Some(flight_ref) = active_flight.as_mut() else {
                release_pending_retry_permit(&attempt_tree, &mut pending_retry_permit);
                let gw_err = GatewayError::Network(
                    "отсутствует активный резерв запроса перед отправкой".to_owned(),
                );
                let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                return Err(gw_err);
            };
            let dispatch_result = ctx
                .client
                .dispatch_chat_gated(authorized, flight_ref, || {
                    evaluate_agent_dispatch_gate(
                        ctx.storage,
                        ctx.jail,
                        ctx.cancellation.as_ref(),
                        &context_inv,
                        &consent_stamp,
                        &attempt_tree,
                        &route_key,
                        pending_retry_permit.as_ref(),
                    )
                })
                .await;
            let was_dispatched_before_err = flight_ref.was_dispatched();
            let mut stream = match dispatch_result {
                Ok(stream) => {
                    if pending_retry_permit.take().is_some() {
                        route_state.record_retry();
                    }
                    stream
                }
                Err(failure) => {
                    if failure.delivery == crate::attempt::Delivery::NotSent
                        && !was_dispatched_before_err
                    {
                        release_pending_retry_permit(&attempt_tree, &mut pending_retry_permit);
                    } else {
                        let _ = pending_retry_permit.take();
                    }
                    let fail_delivery = failure.delivery;
                    let gw_err = failure.error;
                    close_active_flight(
                        &mut active_flight,
                        &mut accounting,
                        fail_delivery,
                        step_tariff.as_ref(),
                        ctx.storage,
                        ctx.session_id,
                        &plan.effective_model,
                        &events,
                    )
                    .await;
                    if is_cancelled(&ctx.cancellation) {
                        persist_interrupted_checkpoints(
                            ctx.storage,
                            ctx.session_id,
                            "",
                            true,
                            &checkpoint_ids,
                        );
                        emit_paused_state(
                            ctx.storage,
                            ctx.session_id,
                            prompt,
                            &change_set_id,
                            &changed_files,
                            last_verify_summary.as_deref(),
                            last_verify_cmd.as_deref(),
                            verify_failed,
                            TurnStopReason::Cancelled,
                            &events,
                        )
                        .await;
                        let _ = events.send(AgentEvent::Cancelled).await;
                        return Ok(());
                    }
                    let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                    return Err(gw_err);
                }
            };
            used_tokens = step_base_used_tokens;
            text.clear();
            tool_calls.clear();
            stream_failure = None;
            saw_usage = false;
            saw_raw_usage = false;
            saw_length_finish = false;
            saw_filtered_finish = false;
            terminal = None;
            observed_output = false;
            last_raw_usage = None;
            let mut last_head = None;

            let step_started_at = tokio::time::Instant::now();
            let mut stall_deadline = step_started_at + std::time::Duration::from_secs(15);
            let mut waiting_emitted = false;
            loop {
                let next_item = tokio::select! {
                    biased;
                    _ = wait_for_cancel(ctx.cancellation.as_ref()) => {
                        let cancel_delivery = if observed_output {
                            crate::attempt::Delivery::Partial
                        } else {
                            crate::attempt::Delivery::Unknown
                        };
                        close_active_flight(
                            &mut active_flight,
                            &mut accounting,
                            cancel_delivery,
                            step_tariff.as_ref(),
                            ctx.storage,
                            ctx.session_id,
                            &plan.effective_model,
                            &events,
                        )
                        .await;
                        persist_interrupted_checkpoints(
                            ctx.storage,
                            ctx.session_id,
                            &text,
                            true,
                            &checkpoint_ids,
                        );
                        emit_paused_state(
                            ctx.storage,
                            ctx.session_id,
                            prompt,
                            &change_set_id,
                            &changed_files,
                            last_verify_summary.as_deref(),
                            last_verify_cmd.as_deref(),
                            verify_failed,
                            TurnStopReason::Cancelled,
                            &events,
                        )
                        .await;
                        let _ = events.send(AgentEvent::Cancelled).await;
                        return Ok(());
                    }
                    _ = tokio::time::sleep_until(stall_deadline), if !waiting_emitted => {
                        waiting_emitted = true;
                        let elapsed =
                            step_started_at.elapsed().as_secs().min(u32::MAX as u64) as u32;
                        let _ = events
                            .send(AgentEvent::Waiting {
                                step: step_count,
                                elapsed_secs: elapsed,
                            })
                            .await;
                        continue;
                    }
                    item = next_chat_attempt_event(&mut stream) => item,
                };
                let Some(item) = next_item else {
                    break;
                };
                let is_progress = matches!(
                    item,
                    ChatAttemptEvent::Head(_)
                        | ChatAttemptEvent::Event(
                            ChatEvent::Delta(_)
                                | ChatEvent::ToolCalls(_)
                                | ChatEvent::Usage(_)
                                | ChatEvent::RawUsage(_)
                                | ChatEvent::Progress
                                | ChatEvent::ResponseModel(_)
                                | ChatEvent::QuotaHeaders(_)
                                | ChatEvent::Terminal(_)
                        )
                );
                if is_progress {
                    if waiting_emitted {
                        waiting_emitted = false;
                        let _ = events
                            .send(AgentEvent::ProgressResumed { step: step_count })
                            .await;
                    }
                    stall_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
                }
                match item {
                    ChatAttemptEvent::Head(head) => {
                        last_head = Some(head);
                    }
                    ChatAttemptEvent::Failure(failure) => {
                        observed_output |= failure.observed_output;
                        stream_failure = Some(failure);
                        break;
                    }
                    ChatAttemptEvent::Event(ChatEvent::QuotaHeaders(headers)) => {
                        live_quota.apply_headers(headers);
                        let updated = evaluate_quota_governor(
                            options.is_hubneuro,
                            &live_quota,
                            &plan.effective_model,
                            options.budget,
                            effective_profile,
                            route,
                            options.user_mode,
                        );
                        let prev_max_resp = plan.max_response_tokens;
                        let prev_max_turn = turn_token_limit;
                        let prev_max_steps = max_steps;

                        plan.max_response_tokens =
                            match (plan.max_response_tokens, updated.max_response_tokens) {
                                (Some(curr), Some(next)) => Some(curr.min(next)),
                                (None, Some(next)) => Some(next),
                                (curr, None) => curr,
                            };
                        turn_token_limit = match (turn_token_limit, updated.max_turn_tokens) {
                            (Some(curr), Some(next)) => Some(curr.min(next)),
                            (None, Some(next)) => Some(next),
                            (curr, None) => curr,
                        };
                        max_steps = max_steps.min(updated.max_steps);
                        plan.max_turn_tokens = turn_token_limit;
                        plan.max_steps = max_steps;
                        plan.tight_tool_limits =
                            plan.tight_tool_limits || updated.tight_tool_limits;

                        let tightened = plan.max_response_tokens != prev_max_resp
                            || turn_token_limit != prev_max_turn
                            || max_steps != prev_max_steps;
                        if tightened && !updated.blocked {
                            plan.zone = updated.zone;
                            if let Some(ref notice) = updated.notice {
                                let _ = events
                                    .send(AgentEvent::PolicyAdjusted {
                                        zone: plan.zone,
                                        effective_model: plan.effective_model.clone(),
                                        message: notice.clone(),
                                    })
                                    .await;
                            }
                        }
                        let _ = events.send(AgentEvent::QuotaHeaders(headers)).await;
                        if updated.blocked {
                            plan.zone = QuotaZone::HardStop;
                            plan.blocked = true;
                            plan.blocked_window = updated.blocked_window;
                            mid_turn_hard_stop = Some(GatewayError::RateLimited {
                                retry_after_secs: None,
                                code: updated.blocked_window.map(|w| w.error_code().to_owned()),
                                message: updated
                                    .notice
                                    .unwrap_or_else(|| "Лимит квоты исчерпан.".to_owned()),
                                quota_headers: None,
                            });
                        }
                    }
                    ChatAttemptEvent::Event(ChatEvent::Delta(delta)) => {
                        // Irreversibly latch before any .await on UI queue delivery.
                        observed_output = true;
                        text.push_str(&delta);
                        if events.send(AgentEvent::TextDelta(delta)).await.is_err() {
                            close_active_flight(
                                &mut active_flight,
                                &mut accounting,
                                crate::attempt::Delivery::Partial,
                                step_tariff.as_ref(),
                                ctx.storage,
                                ctx.session_id,
                                &plan.effective_model,
                                &events,
                            )
                            .await;
                            persist_interrupted_checkpoints(
                                ctx.storage,
                                ctx.session_id,
                                &text,
                                true,
                                &checkpoint_ids,
                            );
                            return Ok(());
                        }
                    }
                    ChatAttemptEvent::Event(ChatEvent::ResponseModel(model)) => {
                        let _ = events.send(AgentEvent::ResponseModel(model)).await;
                    }
                    ChatAttemptEvent::Event(ChatEvent::Progress) => {}
                    ChatAttemptEvent::Event(ChatEvent::FinishReason(reason)) => {
                        if reason == "length" {
                            saw_length_finish = true;
                        } else if reason == "content_filter" {
                            saw_filtered_finish = true;
                        }
                    }
                    ChatAttemptEvent::Event(ChatEvent::ToolCalls(calls)) => {
                        observed_output = true;
                        tool_calls = calls;
                    }
                    ChatAttemptEvent::Event(ChatEvent::RawUsage(raw)) => {
                        saw_raw_usage = true;
                        let sample = crate::runtime::accounting::UsageSample {
                            charge: active_charge_id,
                            seq: None,
                            mode: crate::runtime::accounting::MeterMode::Cumulative,
                            origin: crate::runtime::accounting::SampleOrigin::Provider,
                            input: raw.prompt_tokens,
                            output: raw.completion_tokens,
                            total: raw.total_tokens,
                            cached_tokens: raw.cached_tokens,
                            final_sample: false,
                        };
                        if let Err(err) = accounting.observe(sample) {
                            tracing::warn!(%err, "failed to observe streamed cumulative usage");
                        }
                        let step_total = sample.total_resolved().unwrap_or(0);
                        let step_total_u32 = u32::try_from(step_total).unwrap_or(u32::MAX);
                        if step_total_u32 > 0 {
                            saw_usage = true;
                            used_tokens = step_base_used_tokens.saturating_add(step_total_u32);
                        }
                        last_raw_usage = Some(raw.clone());
                        let cached_u32 = raw
                            .cached_tokens
                            .and_then(|v| u32::try_from(v).ok())
                            .unwrap_or(0);
                        let _ = events
                            .send(AgentEvent::Usage(Usage {
                                prompt_tokens: raw
                                    .prompt_tokens
                                    .and_then(|v| u32::try_from(v).ok())
                                    .unwrap_or(0),
                                completion_tokens: raw
                                    .completion_tokens
                                    .and_then(|v| u32::try_from(v).ok())
                                    .unwrap_or(0),
                                total_tokens: step_total_u32,
                                cached_tokens: cached_u32,
                                prompt_cache_hit_tokens: cached_u32,
                            }))
                            .await;
                    }
                    ChatAttemptEvent::Event(ChatEvent::Usage(usage)) if !saw_raw_usage => {
                        let step_total = if usage.total_tokens > 0 {
                            usage.total_tokens
                        } else {
                            usage.prompt_tokens.saturating_add(usage.completion_tokens)
                        };
                        if step_total > 0 {
                            saw_usage = true;
                            used_tokens = step_base_used_tokens.saturating_add(step_total);
                        }
                        let _ = events.send(AgentEvent::Usage(usage)).await;
                    }
                    ChatAttemptEvent::Event(ChatEvent::Usage(_)) => {}
                    ChatAttemptEvent::Event(ChatEvent::Terminal(term)) => {
                        match &term {
                            ChatTerminal::Calls(calls) => {
                                observed_output = true;
                                tool_calls = calls.clone();
                            }
                            ChatTerminal::Truncated => {
                                tool_calls.clear();
                                saw_length_finish = true;
                            }
                            ChatTerminal::Filtered => {
                                tool_calls.clear();
                                saw_filtered_finish = true;
                            }
                            ChatTerminal::Text => {
                                tool_calls.clear();
                            }
                        }
                        terminal = Some(term);
                        break;
                    }
                    ChatAttemptEvent::Event(ChatEvent::Done) => break,
                }
            }

            if stream_failure.is_none() && terminal.is_none() {
                stream_failure = Some(StreamFailure {
                    error: GatewayError::Network(
                        "stream ended unexpectedly before terminal marker".to_owned(),
                    ),
                    head: last_head.clone(),
                    delivery: if observed_output {
                        crate::attempt::Delivery::Partial
                    } else {
                        crate::attempt::Delivery::Unknown
                    },
                    observed_output,
                    body_complete: false,
                });
            }

            if let Some(failure) = stream_failure.take() {
                let effective_delivery = if observed_output || failure.observed_output {
                    crate::attempt::Delivery::Partial
                } else if !failure.body_complete && failure.head.is_some() {
                    crate::attempt::Delivery::Unknown
                } else {
                    failure.delivery
                };
                let (fault, service, floor) = classify_stream_failure(&failure);
                let action = match attempt_tree.lock() {
                    Ok(mut tree) => crate::attempt::decide_action_at(
                        &route_state,
                        &mut tree,
                        fault,
                        effective_delivery,
                        service,
                        floor,
                        None,
                        crate::attempt::H2Evidence::NotApplicable,
                        HttpMode::H1Only,
                        Api::ChatCompletions,
                        tokio::time::Instant::now(),
                        0,
                    ),
                    Err(_) => crate::attempt::RetryAction::Stop(fault),
                };
                match action {
                    crate::attempt::RetryAction::Retry {
                        not_before, permit, ..
                    } => {
                        let cancelled_during_wait = tokio::select! {
                            biased;
                            _ = wait_for_cancel(ctx.cancellation.as_ref()) => true,
                            _ = tokio::time::sleep_until(not_before) => false,
                        };
                        if cancelled_during_wait {
                            if let Ok(mut tree) = attempt_tree.lock() {
                                tree.release_unsent(permit);
                            }
                            close_active_flight(
                                &mut active_flight,
                                &mut accounting,
                                effective_delivery,
                                step_tariff.as_ref(),
                                ctx.storage,
                                ctx.session_id,
                                &plan.effective_model,
                                &events,
                            )
                            .await;
                            persist_interrupted_checkpoints(
                                ctx.storage,
                                ctx.session_id,
                                &text,
                                true,
                                &checkpoint_ids,
                            );
                            let _ = events.send(AgentEvent::Cancelled).await;
                            return Ok(());
                        }
                        // Close previous failed leg while keeping `permit` alive until the
                        // final synchronized dispatch gate right before the retry POST poll.
                        close_active_flight(
                            &mut active_flight,
                            &mut accounting,
                            effective_delivery,
                            step_tariff.as_ref(),
                            ctx.storage,
                            ctx.session_id,
                            &plan.effective_model,
                            &events,
                        )
                        .await;
                        let next_id = match accounting.next_charge_id(0) {
                            Ok(id) => id,
                            Err(err) => {
                                if let Ok(mut tree) = attempt_tree.lock() {
                                    tree.release_unsent(permit);
                                }
                                let gw_err = GatewayError::Network(err.to_string());
                                let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                                return Err(gw_err);
                            }
                        };
                        let next_reserved = match accounting.reserve(
                            next_id,
                            crate::ledger::Owner::Root,
                            cap_tokens,
                            None,
                            None,
                        ) {
                            Ok(res) => res,
                            Err(err) => {
                                if let Ok(mut tree) = attempt_tree.lock() {
                                    tree.release_unsent(permit);
                                }
                                let gw_err = GatewayError::Network(err.to_string());
                                let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                                return Err(gw_err);
                            }
                        };
                        active_flight = match accounting.begin_io(next_reserved) {
                            Ok(flight) => Some(flight),
                            Err(err) => {
                                if let Ok(mut tree) = attempt_tree.lock() {
                                    tree.release_unsent(permit);
                                }
                                let gw_err = GatewayError::Network(err.to_string());
                                let _ = events.send(AgentEvent::Error(gw_err.clone())).await;
                                return Err(gw_err);
                            }
                        };
                        active_charge_id = next_id;
                        pending_retry_permit = Some((permit, not_before));
                        continue 'attempt;
                    }
                    crate::attempt::RetryAction::Pause { floor, .. } => {
                        let header_quota = failure
                            .head
                            .as_ref()
                            .and_then(|h| h.quota)
                            .map(Box::new);
                        let (orig_retry_after, orig_code, orig_quota) = match &failure.error {
                            GatewayError::RateLimited {
                                retry_after_secs,
                                code,
                                quota_headers,
                                ..
                            } => (
                                *retry_after_secs,
                                code.clone(),
                                quota_headers.clone(),
                            ),
                            _ => (None, None, None),
                        };
                        let (retry_after_secs, message) = match floor {
                            RetryFloor::After(wait) => {
                                let secs = wait.as_secs();
                                (
                                    Some(secs),
                                    format!(
                                        "Автоповтор приостановлен: сервер просит подождать минимум {secs} с."
                                    ),
                                )
                            }
                            RetryFloor::Manual => (
                                orig_retry_after,
                                "Автоповтор приостановлен: требуется ручной повтор запроса."
                                    .to_owned(),
                            ),
                            RetryFloor::Absent => (orig_retry_after, failure.error.to_string()),
                        };
                        stream_failure = Some(StreamFailure {
                            error: GatewayError::RateLimited {
                                retry_after_secs,
                                code: orig_code.or_else(|| Some("retry_paused".to_owned())),
                                message,
                                quota_headers: orig_quota.or(header_quota),
                            },
                            ..failure
                        });
                        break 'attempt;
                    }
                    crate::attempt::RetryAction::Stop(_) => {
                        stream_failure = Some(failure);
                        break 'attempt;
                    }
                }
            }
            if stream_failure.is_none()
                && terminal.is_some()
                && let Some(raw) = last_raw_usage.take()
            {
                let final_sample = crate::runtime::accounting::UsageSample {
                    charge: active_charge_id,
                    seq: None,
                    mode: crate::runtime::accounting::MeterMode::Cumulative,
                    origin: crate::runtime::accounting::SampleOrigin::Provider,
                    input: raw.prompt_tokens,
                    output: raw.completion_tokens,
                    total: raw.total_tokens,
                    cached_tokens: raw.cached_tokens,
                    final_sample: true,
                };
                if let Err(err) = accounting.observe(final_sample) {
                    tracing::warn!(%err, "failed to finalize cumulative usage sample");
                }
            }
            break 'attempt;
        }
        if let Some(failure) = stream_failure {
            let fail_delivery = if observed_output || failure.observed_output {
                crate::attempt::Delivery::Partial
            } else {
                failure.delivery
            };
            close_active_flight(
                &mut active_flight,
                &mut accounting,
                fail_delivery,
                step_tariff.as_ref(),
                ctx.storage,
                ctx.session_id,
                &plan.effective_model,
                &events,
            )
            .await;
            let err = failure.error;
            persist_interrupted_checkpoints(
                ctx.storage,
                ctx.session_id,
                &text,
                false,
                &checkpoint_ids,
            );
            emit_paused_state(
                ctx.storage,
                ctx.session_id,
                prompt,
                &change_set_id,
                &changed_files,
                last_verify_summary.as_deref(),
                last_verify_cmd.as_deref(),
                verify_failed,
                TurnStopReason::Error,
                &events,
            )
            .await;
            let _ = events.send(AgentEvent::Error(err.clone())).await;
            return Err(err);
        }
        if !saw_usage {
            let completion_est = est_completion_tokens(&text, &tool_calls);
            let total_est = prompt_est.saturating_add(completion_est);
            used_tokens = used_tokens.saturating_add(total_est);
            let _ = accounting.observe(crate::runtime::accounting::UsageSample {
                charge: active_charge_id,
                seq: None,
                mode: crate::runtime::accounting::MeterMode::Cumulative,
                origin: crate::runtime::accounting::SampleOrigin::LocalEstimate,
                input: Some(u64::from(prompt_est)),
                output: Some(u64::from(completion_est)),
                total: Some(u64::from(total_est)),
                cached_tokens: None,
                final_sample: true,
            });
            if let Some(flight) = active_flight.take()
                && let Ok(receipt) =
                    accounting.finish(flight, crate::attempt::Delivery::Started, step_tariff.as_ref())
            {
                let _ = accounting.persist_receipt_once(
                    ctx.storage,
                    Some(ctx.session_id),
                    &plan.effective_model,
                    &receipt,
                );
                let _ = events.send(AgentEvent::UsageReceipt(receipt)).await;
            }
            let _ = events
                .send(AgentEvent::Usage(crate::gateway::Usage {
                    prompt_tokens: prompt_est,
                    completion_tokens: completion_est,
                    total_tokens: total_est,
                    cached_tokens: 0,
                    prompt_cache_hit_tokens: 0,
                }))
                .await;
        } else if let Some(flight) = active_flight.take()
            && let Ok(receipt) =
                accounting.finish(flight, crate::attempt::Delivery::Started, step_tariff.as_ref())
        {
            let _ = accounting.persist_receipt_once(
                ctx.storage,
                Some(ctx.session_id),
                &plan.effective_model,
                &receipt,
            );
            let _ = events.send(AgentEvent::UsageReceipt(receipt)).await;
        }

        if let Some(err) = mid_turn_hard_stop.take() {
            persist_interrupted_checkpoints(
                ctx.storage,
                ctx.session_id,
                &text,
                false,
                &checkpoint_ids,
            );
            emit_paused_state(
                ctx.storage,
                ctx.session_id,
                prompt,
                &change_set_id,
                &changed_files,
                last_verify_summary.as_deref(),
                last_verify_cmd.as_deref(),
                verify_failed,
                TurnStopReason::Other("quota_hard_stop".to_owned()),
                &events,
            )
            .await;
            let _ = events.send(AgentEvent::Error(err.clone())).await;
            return Err(err);
        }

        if saw_length_finish && tool_calls.is_empty() {
            let suffix = "\n\n(Ответ оборвался по лимиту длины — напишите «Продолжи», чтобы дописать.)";
            text.push_str(suffix);
            let _ = events.send(AgentEvent::TextDelta(suffix.to_owned())).await;
        }
        if saw_filtered_finish && tool_calls.is_empty() {
            let suffix = "\n\n(Ответ остановлен фильтром безопасности провайдера.)";
            text.push_str(suffix);
            let _ = events.send(AgentEvent::TextDelta(suffix.to_owned())).await;
        }
        if !matches!(terminal, Some(ChatTerminal::Calls(_))) {
            tool_calls.clear();
        }
        if tool_calls.is_empty() || tools.is_empty() {
            if tool_calls.is_empty() && looks_like_unstructured_tool_call(&text) {
                let warn = "\n\n[Предупреждение: обнаружен текстовый шаблон вызова инструмента вместо структурированного вызова — действие не выполнялось.]";
                text.push_str(warn);
                let _ = events.send(AgentEvent::TextDelta(warn.to_owned())).await;
            }
            let latest_slice: Vec<TargetRev> = latest_targets.values().cloned().collect();
            if !latest_slice.is_empty()
                && options.verify_after_edits
                && let Some(jail) = ctx.jail
            {
                if let Some((prewalk, labels)) = prewalk_plan.as_mut() {
                    if prewalk.phase == PrewalkPhase::Planning {
                        let _ = prewalk.begin_editing(jail);
                    }
                    let _ = prewalk.begin_verifying();
                    let _ = events
                        .send(AgentEvent::PlanUpdated {
                            entries: build_prewalk_entries(labels, prewalk.phase, false),
                        })
                        .await;
                }
                let _ = events
                    .send(AgentEvent::TaskStatusChanged {
                        phase: TaskPhase::Verify,
                        status: None,
                        change_set_id: Some(change_set_id.clone()),
                        summary: Some("Проверяю изменённые файлы…".to_owned()),
                        verification_cmd: None,
                    })
                    .await;

                let verify_ctx = ToolContext::new(
                    jail,
                    ctx.storage,
                    ctx.session_id,
                    step_id,
                    effective_profile,
                    ctx.grants,
                );
                let mut report =
                    verify_revisions(&verify_ctx, &latest_slice, ctx.cancellation.as_ref()).await;
                apply_test_integrity_checks(ctx.storage, jail, &latest_slice, &mut report);
                if is_cancelled(&ctx.cancellation) {
                    persist_interrupted_checkpoints(
                        ctx.storage,
                        ctx.session_id,
                        &text,
                        true,
                        &checkpoint_ids,
                    );
                    emit_paused_state(
                        ctx.storage,
                        ctx.session_id,
                        prompt,
                        &change_set_id,
                        &changed_files,
                        last_verify_summary.as_deref(),
                        last_verify_cmd.as_deref(),
                        verify_failed,
                        TurnStopReason::Cancelled,
                        &events,
                    )
                    .await;
                    let _ = events.send(AgentEvent::Cancelled).await;
                    return Ok(());
                }

                let covered = covers_latest(&report, &latest_slice);
                let first_fail = report.rows.iter().find_map(|row| match &row.finding {
                    Finding::Fail {
                        signature,
                        safe_diag,
                    } => Some((row.target.rel.display().to_string(), *signature, safe_diag.clone())),
                    _ => None,
                });
                last_verify_report = Some(report.clone());

                if covered {
                    let props: Vec<&'static str> = report
                        .rows
                        .iter()
                        .filter_map(|r| r.property.as_ref().map(|p| p.label_ru()))
                        .collect();
                    let mut uniq_props = props;
                    uniq_props.sort_unstable();
                    uniq_props.dedup();
                    last_verify_summary = Some(format!(
                        "Проверено ({}): {}",
                        latest_slice.len(),
                        uniq_props.join(", ")
                    ));
                    last_verify_cmd = None;
                    if let Some((prewalk, labels)) = prewalk_plan.as_mut() {
                        let _ = prewalk.complete();
                        let _ = events
                            .send(AgentEvent::PlanUpdated {
                                entries: build_prewalk_entries(labels, prewalk.phase, false),
                            })
                            .await;
                    }
                } else if let Some((fail_path, sig, diag)) = first_fail {
                    let sig_hex = sha256_hex(&sig);
                    let summary = format!("Ошибка проверки `{fail_path}`");
                    verify_failed = true;
                    last_verify_summary = Some(summary.clone());
                    last_verify_cmd = None;
                    let same_failure = last_verify_signature.as_deref() == Some(sig_hex.as_str());
                    let has_budget = turn_token_limit.is_none_or(|limit| used_tokens < limit);
                    let should_repair = !same_failure
                        && repair_attempts < max_repairs
                        && step_count < max_steps
                        && has_budget;
                    let repair_claimed = should_repair
                        && attempt_tree.lock().ok().is_some_and(|mut tree| {
                            tree.claim(
                                Extra::Repair,
                                crate::attempt::ModelKey::direct(
                                    ctx.client.base_url(),
                                    "",
                                    &plan.effective_model,
                                ),
                                tokio::time::Instant::now(),
                            )
                            .is_ok()
                        });
                    if should_repair && repair_claimed {
                        repair_attempts += 1;
                        last_verify_signature = Some(sig_hex);
                        let repair_msg = format!(
                            "Автопроверка нашла ошибку ({summary}):\n{}\nИсправь ошибку и кратко подтверди готовность.",
                            compact_tool_output(&diag, 1_200)
                        );
                        if !text.trim().is_empty() {
                            entries.push(HistoryEntry {
                                message: ChatMessage::assistant(text),
                                tool_step: None,
                            });
                        }
                        entries.push(HistoryEntry {
                            message: ChatMessage::user(repair_msg),
                            tool_step: None,
                        });
                        let repair_summary = format!(
                            "Исправляю ошибку проверки ({repair_attempts}/{max_repairs}): {summary}"
                        );
                        let state = TaskStateRecord {
                            session_id: ctx.session_id,
                            goal: prompt.to_owned(),
                            phase: TaskPhase::Repair,
                            status: CompletionStatus::Partial,
                            change_set_id: Some(change_set_id.clone()),
                            changed_files: changed_files.clone(),
                            verification_summary: Some(repair_summary.clone()),
                            verification_cmd: None,
                            updated_at: 0,
                        };
                        if let Err(err) = ctx.storage.upsert_task_state(&state) {
                            tracing::warn!(%err, "failed to persist repair task state");
                        }
                        let _ = events
                            .send(AgentEvent::TaskStatusChanged {
                                phase: TaskPhase::Repair,
                                status: None,
                                change_set_id: Some(change_set_id.clone()),
                                summary: Some(repair_summary),
                                verification_cmd: None,
                            })
                            .await;
                        continue;
                    }
                    if let Some((_prewalk, labels)) = prewalk_plan.as_ref() {
                        let _ = events
                            .send(AgentEvent::PlanUpdated {
                                entries: build_prewalk_entries(labels, PrewalkPhase::Verifying, true),
                            })
                            .await;
                    }
                    let suffix = format!("\n\nАвтопроверка не пройдена: {summary}");
                    text.push_str(&suffix);
                    let _ = events.send(AgentEvent::TextDelta(suffix)).await;
                } else {
                    last_verify_summary = Some(
                        "Часть изменённых файлов не покрыта автопроверкой.".to_owned(),
                    );
                    if let Some((prewalk, labels)) = prewalk_plan.as_mut() {
                        let _ = prewalk.complete();
                        let _ = events
                            .send(AgentEvent::PlanUpdated {
                                entries: build_prewalk_entries(labels, prewalk.phase, false),
                            })
                            .await;
                    }
                }
            }

            let status = compute_completion_status_from_report(
                !changed_files.is_empty(),
                last_verify_report.as_ref(),
                &latest_slice,
                None,
            );
            let cs_opt = (!changed_files.is_empty()).then_some(change_set_id.clone());
            let state = TaskStateRecord {
                session_id: ctx.session_id,
                goal: prompt.to_owned(),
                phase: TaskPhase::Finish,
                status,
                change_set_id: cs_opt.clone(),
                changed_files: changed_files.clone(),
                verification_summary: last_verify_summary.clone(),
                verification_cmd: last_verify_cmd.clone(),
                updated_at: 0,
            };
            if let Err(err) = ctx.storage.upsert_task_state(&state) {
                tracing::warn!(%err, "failed to persist finished task state");
            }
            let _ = events
                .send(AgentEvent::TaskStatusChanged {
                    phase: TaskPhase::Finish,
                    status: Some(status),
                    change_set_id: cs_opt,
                    summary: last_verify_summary.clone(),
                    verification_cmd: last_verify_cmd.clone(),
                })
                .await;

            let assistant_message_id = persist_assistant_and_attach(
                ctx.storage,
                ctx.session_id,
                &text,
                &checkpoint_ids,
            );
            let _ = events
                .send(AgentEvent::Done {
                    steps: step_count,
                    checkpoint_ids,
                    stop_reason: TurnStopReason::EndTurn,
                    assistant_message_id,
                })
                .await;
            return Ok(());
        }

        if let Some(limit) = turn_token_limit
            && used_tokens >= limit
        {
            let note = if text.trim().is_empty() {
                format!(
                    "Остановился по бюджету задачи ({used_tokens} / {limit} токенов). Нажмите «Продолжить с большим бюджетом», чтобы закончить."
                )
            } else {
                format!("{text}\n\n(Остановился по бюджету задачи: {used_tokens} / {limit} токенов.)")
            };
            let _ = persist_assistant_and_attach(
                ctx.storage,
                ctx.session_id,
                &note,
                &checkpoint_ids,
            );
            emit_paused_state(
                ctx.storage,
                ctx.session_id,
                prompt,
                &change_set_id,
                &changed_files,
                last_verify_summary.as_deref(),
                last_verify_cmd.as_deref(),
                verify_failed,
                TurnStopReason::BudgetReached,
                &events,
            )
            .await;
            let _ = events
                .send(AgentEvent::BudgetReached {
                    used_tokens,
                    limit_tokens: limit,
                    checkpoint_ids,
                })
                .await;
            return Ok(());
        }

        let Some(jail) = ctx.jail else {
            if tool_pack == ToolPack::Web {
                let web_cfg = crate::web_fetch::WebFetchConfig::default();
                let batch_result = validate_batch(&tool_calls, &tool_pack, &seen_call_ids)
                    .map_err(|fault| fault.reason)
                    .and_then(|batch| {
                        validate_web_fetch_urls_in_batch(&tool_calls, &web_cfg)?;
                        Ok(batch)
                    });
                let validated_batch = match batch_result {
                    Ok(batch) => {
                        for item in &batch {
                            seen_call_ids.insert(item.call_id.clone());
                        }
                        batch
                    }
                    Err(reason) => {
                        let err = GatewayError::Network(format!(
                            "Некорректный пакет веб-вызовов: {reason}"
                        ));
                        persist_interrupted_checkpoints(
                            ctx.storage,
                            ctx.session_id,
                            &text,
                            false,
                            &checkpoint_ids,
                        );
                        emit_paused_state(
                            ctx.storage,
                            ctx.session_id,
                            prompt,
                            &change_set_id,
                            &changed_files,
                            last_verify_summary.as_deref(),
                            last_verify_cmd.as_deref(),
                            verify_failed,
                            TurnStopReason::Error,
                            &events,
                        )
                        .await;
                        let _ = events.send(AgentEvent::Error(err.clone())).await;
                        return Err(err);
                    }
                };
                let mut assistant_message = ChatMessage::assistant_tool_calls(tool_calls.clone());
                let saved_text = text.clone();
                if !text.is_empty() {
                    assistant_message.content = text;
                }
                entries.push(HistoryEntry {
                    message: assistant_message,
                    tool_step: None,
                });
                for (call_index, call) in tool_calls.iter().enumerate() {
                    if is_cancelled(&ctx.cancellation) {
                        let _ = events.send(AgentEvent::Cancelled).await;
                        return Ok(());
                    }
                    let call_id = validated_batch
                        .get(call_index)
                        .map(|v| v.call_id.clone())
                        .unwrap_or_else(|| call.id.clone());
                    let kind = tool_kind_for(&call.name);
                    let target = tool_target(&call.name, &call.arguments);
                    if events
                        .send(AgentEvent::ToolCallStarted {
                            step_id,
                            call_id: call_id.clone(),
                            tool_name: call.name.clone(),
                            kind,
                            target: target.clone(),
                        })
                        .await
                        .is_err()
                    {
                        return Ok(());
                    }
                    let parsed_url = validated_batch
                        .get(call_index)
                        .and_then(|v| v.arguments.get("url").and_then(serde_json::Value::as_str))
                        .map(str::to_owned);
                    let Some(url) = parsed_url else {
                        let raw = "Ошибка инструмента: missing or non-string `url`".to_owned();
                        record_call(ctx.storage, ctx.session_id, step_id, call, "error", Some(&raw), Some(&raw));
                        let _ = events
                            .send(AgentEvent::ToolCompleted {
                                step_id,
                                call_id,
                                tool_name: call.name.clone(),
                                kind,
                                status: ToolExecutionStatus::Failed,
                                checkpoint_id: None,
                                output_preview: raw.clone(),
                                truncated: false,
                                diff: None,
                            })
                            .await;
                        entries.push(HistoryEntry {
                            message: ChatMessage::tool_result(call.id.clone(), call.name.clone(), raw),
                            tool_step: Some(step_id),
                        });
                        continue;
                    };
                    match crate::web_fetch::fetch_web_document(
                        &url,
                        &web_cfg,
                        ctx.cancellation.as_ref(),
                    )
                    .await
                    {
                        Ok(doc) => {
                            let raw = doc.render_for_model();
                            let compacted = (effective_profile == Profile::Eco)
                                .then(|| compact_tool_output(&raw, ECO_TOOL_OUTPUT_CHARS));
                            record_call(
                                ctx.storage,
                                ctx.session_id,
                                step_id,
                                call,
                                "completed",
                                Some(&raw),
                                compacted.as_deref(),
                            );
                            let _ = events
                                .send(AgentEvent::ToolCompleted {
                                    step_id,
                                    call_id,
                                    tool_name: call.name.clone(),
                                    kind,
                                    status: ToolExecutionStatus::Completed,
                                    checkpoint_id: None,
                                    output_preview: compact_tool_output(&raw, TOOL_PREVIEW_CHARS),
                                    truncated: doc.truncated,
                                    diff: None,
                                })
                                .await;
                            entries.push(HistoryEntry {
                                message: ChatMessage::tool_result(
                                    call.id.clone(),
                                    call.name.clone(),
                                    compacted.unwrap_or(raw),
                                ),
                                tool_step: Some(step_id),
                            });
                        }
                        Err(crate::web_fetch::WebFetchError::Cancelled) => {
                            persist_interrupted_checkpoints(
                                ctx.storage,
                                ctx.session_id,
                                &saved_text,
                                true,
                                &checkpoint_ids,
                            );
                            let _ = events.send(AgentEvent::Cancelled).await;
                            return Ok(());
                        }
                        Err(err) => {
                            let raw = format!("Ошибка инструмента: {}", redact_secrets(&err.to_string()));
                            record_call(ctx.storage, ctx.session_id, step_id, call, "error", Some(&raw), Some(&raw));
                            let _ = events
                                .send(AgentEvent::ToolCompleted {
                                    step_id,
                                    call_id,
                                    tool_name: call.name.clone(),
                                    kind,
                                    status: ToolExecutionStatus::Failed,
                                    checkpoint_id: None,
                                    output_preview: compact_tool_output(&raw, TOOL_PREVIEW_CHARS),
                                    truncated: false,
                                    diff: None,
                                })
                                .await;
                            entries.push(HistoryEntry {
                                message: ChatMessage::tool_result(call.id.clone(), call.name.clone(), raw),
                                tool_step: Some(step_id),
                            });
                        }
                    }
                }
                continue;
            }
            if tool_pack == ToolPack::SystemRead {
                let Some(validated_batch) = validate_batch(&tool_calls, &tool_pack, &seen_call_ids)
                    .ok()
                    .inspect(|batch| {
                        for item in batch {
                            seen_call_ids.insert(item.call_id.clone());
                        }
                    })
                else {
                    let err = GatewayError::Network(
                        "Некорректный вызов проверки состояния ПК.".to_owned(),
                    );
                    persist_interrupted_checkpoints(
                        ctx.storage,
                        ctx.session_id,
                        &text,
                        false,
                        &checkpoint_ids,
                    );
                    emit_paused_state(
                        ctx.storage,
                        ctx.session_id,
                        prompt,
                        &change_set_id,
                        &changed_files,
                        last_verify_summary.as_deref(),
                        last_verify_cmd.as_deref(),
                        verify_failed,
                        TurnStopReason::Error,
                        &events,
                    )
                    .await;
                    let _ = events.send(AgentEvent::Error(err.clone())).await;
                    return Err(err);
                };
                let mut assistant_message = ChatMessage::assistant_tool_calls(tool_calls.clone());
                let saved_text = text.clone();
                if !text.is_empty() {
                    assistant_message.content = text;
                }
                entries.push(HistoryEntry {
                    message: assistant_message,
                    tool_step: None,
                });
                let completed = run_system_snapshot_batch(
                    ctx.storage,
                    ctx.session_id,
                    step_id,
                    effective_profile,
                    ctx.grants,
                    ctx.cancellation.as_ref(),
                    &mut system_snapshot_denied,
                    &tool_calls,
                    &validated_batch,
                    &events,
                    &mut entries,
                    diag.as_ref(),
                    diag_turn_id,
                )
                .await;
                if !completed {
                    persist_interrupted_checkpoints(
                        ctx.storage,
                        ctx.session_id,
                        &saved_text,
                        true,
                        &checkpoint_ids,
                    );
                    let _ = events.send(AgentEvent::Cancelled).await;
                    return Ok(());
                }
                continue;
            }
            let status = compute_completion_status(false, false, false, None);
            let state = TaskStateRecord {
                session_id: ctx.session_id,
                goal: prompt.to_owned(),
                phase: TaskPhase::Finish,
                status,
                change_set_id: None,
                changed_files: Vec::new(),
                verification_summary: None,
                verification_cmd: None,
                updated_at: 0,
            };
            if let Err(err) = ctx.storage.upsert_task_state(&state) {
                tracing::warn!(%err, "failed to persist finished task state");
            }
            let _ = events
                .send(AgentEvent::TaskStatusChanged {
                    phase: TaskPhase::Finish,
                    status: Some(status),
                    change_set_id: None,
                    summary: None,
                    verification_cmd: None,
                })
                .await;
            let assistant_message_id = persist_assistant_and_attach(
                ctx.storage,
                ctx.session_id,
                &text,
                &checkpoint_ids,
            );
            let _ = events
                .send(AgentEvent::Done {
                    steps: step_count,
                    checkpoint_ids,
                    stop_reason: TurnStopReason::EndTurn,
                    assistant_message_id,
                })
                .await;
            return Ok(());
        };

        let mut assistant_message = ChatMessage::assistant_tool_calls(tool_calls.clone());
        let saved_text = text.clone();
        if !text.is_empty() {
            assistant_message.content = text;
        }
        entries.push(HistoryEntry {
            message: assistant_message,
            tool_step: None,
        });

        let exec = ToolExec {
            jail,
            storage: ctx.storage,
            session_id: ctx.session_id,
            step_id,
            profile: effective_profile,
            tool_pack,
            tight_limits: plan.tight_tool_limits,
            eco_mode: effective_profile == Profile::Eco,
            cancellation: ctx.cancellation.as_ref(),
            diag: diag.as_ref(),
            diag_turn_id,
            change_set_id: &change_set_id,
            auto_write_budget,
        };

        let validated_batch = match validate_batch(&tool_calls, &tool_pack, &seen_call_ids)
            .map_err(|fault| fault.reason)
            .and_then(|batch| {
                validate_web_fetch_urls_in_batch(
                    &tool_calls,
                    &crate::web_fetch::WebFetchConfig::default(),
                )?;
                Ok(batch)
            }) {
            Ok(batch) => {
                for item in &batch {
                    seen_call_ids.insert(item.call_id.clone());
                }
                batch
            }
            Err(reason) => {
                let err = GatewayError::Network(format!(
                    "Некорректный пакет вызовов инструментов: {reason}"
                ));
                persist_interrupted_checkpoints(
                    ctx.storage,
                    ctx.session_id,
                    &saved_text,
                    false,
                    &checkpoint_ids,
                );
                emit_paused_state(
                    ctx.storage,
                    ctx.session_id,
                    prompt,
                    &change_set_id,
                    &changed_files,
                    last_verify_summary.as_deref(),
                    last_verify_cmd.as_deref(),
                    verify_failed,
                    TurnStopReason::Error,
                    &events,
                )
                .await;
                let _ = events.send(AgentEvent::Error(err.clone())).await;
                return Err(err);
            }
        };

        for (call_index, call) in tool_calls.iter().enumerate() {
            if is_cancelled(&ctx.cancellation) {
                persist_interrupted_checkpoints(
                    ctx.storage,
                    ctx.session_id,
                    &saved_text,
                    true,
                    &checkpoint_ids,
                );
                let _ = events.send(AgentEvent::Cancelled).await;
                return Ok(());
            }
            let call_id = validated_batch[call_index].call_id.clone();
            let args_digest = validated_batch[call_index].args_digest;
            let input_rev: Digest = digest_bytes(&input_epoch.to_le_bytes());
            let kind = tool_kind_for(&call.name);
            let target = tool_target(&call.name, &call.arguments);
            if events
                .send(AgentEvent::ToolCallStarted {
                    step_id,
                    call_id: call_id.clone(),
                    tool_name: call.name.clone(),
                    kind,
                    target: target.clone(),
                })
                .await
                .is_err()
            {
                return Ok(());
            }
            let call_started = std::time::Instant::now();

            // Enforce prewalk scope before write execution when planned targets exist.
            if kind == ToolKind::Write
                && let Some((prewalk, _)) = prewalk_plan.as_mut()
                && !prewalk.target_files.is_empty()
            {
                if let Err(err) = prewalk.check_target_in_scope(&target) {
                    let reason = err.to_string();
                    record_call(ctx.storage, ctx.session_id, step_id, call, "denied", Some(&reason), None);
                    let _ = events
                        .send(AgentEvent::ToolDenied {
                            step_id,
                            call_id,
                            tool_name: call.name.clone(),
                            kind,
                            reason: reason.clone(),
                        })
                        .await;
                    let gate = observe(
                        &mut dejavu,
                        FailureKey {
                            tool: call.name.clone(),
                            args: args_digest,
                            code: FailureCode::Denied,
                            input_rev,
                        },
                    );
                    if matches!(gate, Gate::StopLoop | Gate::StopProtocol) {
                        let note = loop_stop_message(&call.name);
                        let assistant_message_id = persist_assistant_and_attach(
                            ctx.storage,
                            ctx.session_id,
                            &note,
                            &checkpoint_ids,
                        );
                        let _ = events.send(AgentEvent::TextDelta(note)).await;
                        let _ = events
                            .send(AgentEvent::Done {
                                steps: step_count,
                                checkpoint_ids,
                                stop_reason: TurnStopReason::LoopDetected,
                                assistant_message_id,
                            })
                            .await;
                        return Ok(());
                    }
                    entries.push(HistoryEntry {
                        message: ChatMessage::tool_result(
                            call.id.clone(),
                            call.name.clone(),
                            format!("Отклонено: {reason}"),
                        ),
                        tool_step: Some(step_id),
                    });
                    continue;
                }
                if prewalk.phase == PrewalkPhase::Planning
                    && let Err(err) = prewalk.begin_editing(jail)
                {
                    let reason = err.to_string();
                    record_call(ctx.storage, ctx.session_id, step_id, call, "denied", Some(&reason), None);
                    let _ = events
                        .send(AgentEvent::ToolDenied {
                            step_id,
                            call_id,
                            tool_name: call.name.clone(),
                            kind,
                            reason: reason.clone(),
                        })
                        .await;
                    entries.push(HistoryEntry {
                        message: ChatMessage::tool_result(
                            call.id.clone(),
                            call.name.clone(),
                            format!("Отклонено: {reason}"),
                        ),
                        tool_step: Some(step_id),
                    });
                    continue;
                }
            }

            let read_meta = if call.name == "read_file" && tool_pack.allows(ToolName::ReadFile) {
                prepare_read_cache_lookup(&exec, ctx.grants, &call.arguments)
            } else {
                None
            };
            let active_steps: std::collections::HashSet<i64> = entries
                .iter()
                .filter_map(|entry| entry.tool_step)
                .collect();
            let resolution = if is_previously_denied(&dejavu, &call.name, args_digest, input_rev) {
                CallResolution::Denied(format!(
                    "повтор отклонённого вызова {} заблокирован в этом ходе",
                    call.name
                ))
            } else if call.name == ToolName::SystemSnapshot.as_str() && system_snapshot_denied {
                CallResolution::Denied(
                    "проверка состояния ПК уже отклонена в этом ходе".to_owned(),
                )
            } else if let Some((rel, sha, req_start, req_end)) = &read_meta
                && let Some(cached) =
                    read_cache.find_covered(rel, sha, *req_start, *req_end, &active_steps)
            {
                CallResolution::Completed(ToolOutput::success(
                    format!(
                        "unchanged ({} lines {}-{} already supplied in step {})",
                        cached.rel_path, cached.start_line, cached.end_line, cached.step_id
                    ),
                    None,
                    false,
                    None,
                ))
            } else {
                resolve_tool_call(
                    &exec,
                    &mut approval_registry,
                    turn_id,
                    ctx.grants,
                    call,
                    &call_id,
                    &events,
                    &mut system_snapshot_denied,
                )
                .await
            };
            match resolution {
                CallResolution::Cancelled => {
                    emit_tool_finished(
                        diag.as_ref(),
                        diag_turn_id,
                        &call.name,
                        DiagToolOutcome::Cancelled,
                        call_started.elapsed(),
                        false,
                    );
                    persist_interrupted_checkpoints(
                        ctx.storage,
                        ctx.session_id,
                        &saved_text,
                        true,
                        &checkpoint_ids,
                    );
                    emit_paused_state(
                        ctx.storage,
                        ctx.session_id,
                        prompt,
                        &change_set_id,
                        &changed_files,
                        last_verify_summary.as_deref(),
                        last_verify_cmd.as_deref(),
                        verify_failed,
                        TurnStopReason::Cancelled,
                        &events,
                    )
                    .await;
                    let _ = events.send(AgentEvent::Cancelled).await;
                    return Ok(());
                }
                CallResolution::Completed(output) => {
                    let is_failed = output.failed;
                    let failure_code = output.failure.unwrap_or(FailureCode::Other);
                    let output_truncated = output.truncated;
                    emit_tool_finished(
                        diag.as_ref(),
                        diag_turn_id,
                        &call.name,
                        if is_failed {
                            DiagToolOutcome::Failed
                        } else {
                            DiagToolOutcome::Ok
                        },
                        call_started.elapsed(),
                        output_truncated,
                    );
                    let raw = output.text;
                    let compacted = compacted_for_tool(effective_profile, &call.name, &raw);
                    let db_status = if is_failed { "error" } else { "completed" };
                    let model_was_compacted = compacted
                        .as_ref()
                        .is_some_and(|c| c.len() != raw.len());
                    if call.name == "write_file" || call.name == "apply_patch" {
                        input_epoch = input_epoch.saturating_add(1);
                        if let Some(diff) = output.diff.as_ref() {
                            read_cache.invalidate_file(&diff.path);
                        } else {
                            read_cache.invalidate_file(&target);
                        }
                    } else if call.name == "run_command" {
                        input_epoch = input_epoch.saturating_add(1);
                        read_cache.clear();
                    } else if !model_was_compacted
                        && let Some((rel, sha, _, _)) = read_meta
                        && let Some((actual_start, actual_end, hit_eof)) =
                            parse_read_result_header(&raw)
                    {
                        read_cache.record(rel, sha, actual_start, actual_end, hit_eof, step_id);
                    }
                    record_call(
                        ctx.storage,
                        ctx.session_id,
                        step_id,
                        call,
                        db_status,
                        Some(&raw),
                        compacted.as_deref(),
                    );
                    if let Some(id) = output.checkpoint_id {
                        checkpoint_ids.push(id);
                        if let Err(err) = ctx
                            .storage
                            .attach_change_set_to_checkpoints(&[id], &change_set_id)
                        {
                            tracing::warn!(%err, id, "failed to attach change_set_id to checkpoint");
                        }
                        // Collect ALL checkpoint_files entries, not just diff.path.
                        let mut recorded_any = false;
                        if let Ok(cp_files) = ctx.storage.list_checkpoint_files(id) {
                            for cp_file in cp_files {
                                if let Some(clean_rel) =
                                    normalize_safe_rel_path(std::path::Path::new(&cp_file.rel_path))
                                {
                                    let rel_str = clean_rel
                                        .components()
                                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                                        .collect::<Vec<_>>()
                                        .join("/");
                                    if !changed_files.contains(&rel_str) {
                                        changed_files.push(rel_str.clone());
                                    }
                                    let expected_rev = match cp_file
                                        .after_sha256
                                        .as_deref()
                                        .and_then(hex_to_digest)
                                    {
                                        Some(digest) => Rev::Present(digest),
                                        None => Rev::Missing,
                                    };
                                    latest_targets.insert(
                                        rel_str,
                                        TargetRev {
                                            rel: clean_rel,
                                            expected: expected_rev,
                                            checkpoint_id: id,
                                        },
                                    );
                                    recorded_any = true;
                                }
                            }
                        }
                        if !recorded_any {
                            let edited_path = output
                                .diff
                                .as_ref()
                                .map(|d| d.path.as_str())
                                .unwrap_or(&target);
                            if let Some(clean_rel) =
                                normalize_safe_rel_path(std::path::Path::new(edited_path))
                            {
                                let rel_str = clean_rel
                                    .components()
                                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                                    .collect::<Vec<_>>()
                                    .join("/");
                                if !changed_files.contains(&rel_str) {
                                    changed_files.push(rel_str);
                                }
                            }
                        }
                        verify_failed = false;
                        last_verify_report = None;
                        if let Some((prewalk, labels)) = prewalk_plan.as_mut()
                            && prewalk.phase == PrewalkPhase::Planning
                        {
                            let _ = prewalk.begin_editing(jail);
                            let _ = events
                                .send(AgentEvent::PlanUpdated {
                                    entries: build_prewalk_entries(labels, prewalk.phase, false),
                                })
                                .await;
                            let _ = events
                                .send(AgentEvent::TaskStatusChanged {
                                    phase: TaskPhase::Edit,
                                    status: None,
                                    change_set_id: Some(change_set_id.clone()),
                                    summary: Some("Выполняю правки файлов…".to_owned()),
                                    verification_cmd: None,
                                })
                                .await;
                        }
                    }
                    let event = AgentEvent::ToolCompleted {
                        step_id,
                        call_id,
                        tool_name: call.name.clone(),
                        kind,
                        status: if is_failed {
                            ToolExecutionStatus::Failed
                        } else {
                            ToolExecutionStatus::Completed
                        },
                        checkpoint_id: output.checkpoint_id,
                        output_preview: compact_tool_output(&raw, TOOL_PREVIEW_CHARS),
                        truncated: output.truncated,
                        diff: output.diff,
                    };
                    if events.send(event).await.is_err() {
                        return Ok(());
                    }
                    if is_failed {
                        let gate = observe(
                            &mut dejavu,
                            FailureKey {
                                tool: call.name.clone(),
                                args: args_digest,
                                code: failure_code,
                                input_rev,
                            },
                        );
                        if matches!(gate, Gate::StopLoop | Gate::StopProtocol) {
                            let note = loop_stop_message(&call.name);
                            let assistant_message_id = persist_assistant_and_attach(
                                ctx.storage,
                                ctx.session_id,
                                &note,
                                &checkpoint_ids,
                            );
                            emit_paused_state(
                                ctx.storage,
                                ctx.session_id,
                                prompt,
                                &change_set_id,
                                &changed_files,
                                last_verify_summary.as_deref(),
                                last_verify_cmd.as_deref(),
                                verify_failed,
                                TurnStopReason::LoopDetected,
                                &events,
                            )
                            .await;
                            let _ = events.send(AgentEvent::TextDelta(note)).await;
                            let _ = events
                                .send(AgentEvent::Done {
                                    steps: step_count,
                                    checkpoint_ids,
                                    stop_reason: TurnStopReason::LoopDetected,
                                    assistant_message_id,
                                })
                                .await;
                            return Ok(());
                        }
                    } else {
                        record_success(&mut dejavu);
                    }
                    // Compact Eco tool output once at insertion so prior messages stay
                    // byte-for-byte identical for prefix-cache reuse on later steps.
                    let model_view = compacted.unwrap_or(raw);
                    entries.push(HistoryEntry {
                        message: ChatMessage::tool_result(
                            call.id.clone(),
                            call.name.clone(),
                            model_view,
                        ),
                        tool_step: Some(step_id),
                    });
                }
                CallResolution::Denied(reason) => {
                    emit_tool_finished(
                        diag.as_ref(),
                        diag_turn_id,
                        &call.name,
                        DiagToolOutcome::Denied,
                        call_started.elapsed(),
                        false,
                    );
                    let compacted = (effective_profile == Profile::Eco)
                        .then(|| compact_tool_output(&reason, ECO_TOOL_OUTPUT_CHARS));
                    record_call(
                        ctx.storage,
                        ctx.session_id,
                        step_id,
                        call,
                        "denied",
                        Some(&reason),
                        compacted.as_deref(),
                    );
                    let event = AgentEvent::ToolDenied {
                        step_id,
                        call_id,
                        tool_name: call.name.clone(),
                        kind,
                        reason: reason.clone(),
                    };
                    if events.send(event).await.is_err() {
                        return Ok(());
                    }
                    let gate = observe(
                        &mut dejavu,
                        FailureKey {
                            tool: call.name.clone(),
                            args: args_digest,
                            code: FailureCode::Denied,
                            input_rev,
                        },
                    );
                    if matches!(gate, Gate::StopLoop | Gate::StopProtocol) {
                        let note = loop_stop_message(&call.name);
                        let assistant_message_id = persist_assistant_and_attach(
                            ctx.storage,
                            ctx.session_id,
                            &note,
                            &checkpoint_ids,
                        );
                        emit_paused_state(
                            ctx.storage,
                            ctx.session_id,
                            prompt,
                            &change_set_id,
                            &changed_files,
                            last_verify_summary.as_deref(),
                            last_verify_cmd.as_deref(),
                            verify_failed,
                            TurnStopReason::LoopDetected,
                            &events,
                        )
                        .await;
                        let _ = events.send(AgentEvent::TextDelta(note)).await;
                        let _ = events
                            .send(AgentEvent::Done {
                                steps: step_count,
                                checkpoint_ids,
                                stop_reason: TurnStopReason::LoopDetected,
                                assistant_message_id,
                            })
                            .await;
                        return Ok(());
                    }
                    let refusal = format!(
                        "Вызов инструмента {} отклонён: {reason}. Действие не выполнено.",
                        call.name
                    );
                    let refusal_model = compacted.unwrap_or(refusal);
                    entries.push(HistoryEntry {
                        message: ChatMessage::tool_result(
                            call.id.clone(),
                            call.name.clone(),
                            refusal_model,
                        ),
                        tool_step: Some(step_id),
                    });
                }
                CallResolution::Failed(message) => {
                    emit_tool_finished(
                        diag.as_ref(),
                        diag_turn_id,
                        &call.name,
                        DiagToolOutcome::Failed,
                        call_started.elapsed(),
                        false,
                    );
                    let raw = format!("Ошибка инструмента: {message}");
                    let compacted = (effective_profile == Profile::Eco)
                        .then(|| compact_tool_output(&raw, ECO_TOOL_OUTPUT_CHARS));
                    record_call(
                        ctx.storage,
                        ctx.session_id,
                        step_id,
                        call,
                        "error",
                        Some(&raw),
                        compacted.as_deref(),
                    );
                    let event = AgentEvent::ToolCompleted {
                        step_id,
                        call_id,
                        tool_name: call.name.clone(),
                        kind,
                        status: ToolExecutionStatus::Failed,
                        checkpoint_id: None,
                        output_preview: compact_tool_output(&raw, TOOL_PREVIEW_CHARS),
                        truncated: false,
                        diff: None,
                    };
                    if events.send(event).await.is_err() {
                        return Ok(());
                    }
                    let gate = observe(
                        &mut dejavu,
                        FailureKey {
                            tool: call.name.clone(),
                            args: args_digest,
                            code: FailureCode::Other,
                            input_rev,
                        },
                    );
                    if matches!(gate, Gate::StopLoop | Gate::StopProtocol) {
                        let note = loop_stop_message(&call.name);
                        let assistant_message_id = persist_assistant_and_attach(
                            ctx.storage,
                            ctx.session_id,
                            &note,
                            &checkpoint_ids,
                        );
                        emit_paused_state(
                            ctx.storage,
                            ctx.session_id,
                            prompt,
                            &change_set_id,
                            &changed_files,
                            last_verify_summary.as_deref(),
                            last_verify_cmd.as_deref(),
                            verify_failed,
                            TurnStopReason::LoopDetected,
                            &events,
                        )
                        .await;
                        let _ = events.send(AgentEvent::TextDelta(note)).await;
                        let _ = events
                            .send(AgentEvent::Done {
                                steps: step_count,
                                checkpoint_ids,
                                stop_reason: TurnStopReason::LoopDetected,
                                assistant_message_id,
                            })
                            .await;
                        return Ok(());
                    }
                    let model_view = compacted.unwrap_or(raw);
                    entries.push(HistoryEntry {
                        message: ChatMessage::tool_result(
                            call.id.clone(),
                            call.name.clone(),
                            model_view,
                        ),
                        tool_step: Some(step_id),
                    });
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn resolve_tool_call(
    exec: &ToolExec<'_>,
    registry: &mut ApprovalRegistry,
    turn_id: u64,
    grants: &mut SessionGrants,
    call: &ToolCall,
    call_id: &str,
    events: &mpsc::Sender<AgentEvent>,
    system_snapshot_denied: &mut bool,
) -> CallResolution {
    grants.enforce_ttl_at(std::time::Instant::now());
    if !grants.live_guard_is_valid() {
        return CallResolution::Cancelled;
    }
    if call.name == ToolName::RunCommand.as_str() {
        return resolve_command_call(exec, registry, turn_id, grants, call, call_id, events).await;
    }
    match exec.run(grants, call, None).await {
        Err(ToolError::CommandCancelled) => CallResolution::Cancelled,
        Err(ToolError::Denied(reason)) => CallResolution::Denied(redact_secrets(&reason)),
        Err(err) => CallResolution::Failed(redact_secrets(&err.to_string())),
        Ok(ToolOutcome::Completed(output)) => CallResolution::Completed(output),
        Ok(ToolOutcome::ApprovalRequired(request)) => {
            let approval_started = std::time::Instant::now();
            let expected_sha = if request.kind == ToolKind::Write {
                snapshot_file_sha256(exec.jail, &request.target)
            } else {
                None
            };
            let (reply_tx, reply_rx) = oneshot::channel();
            let event = AgentEvent::ApprovalRequired {
                step_id: exec.step_id,
                call_id: call_id.to_owned(),
                tool_name: call.name.clone(),
                request: request.clone(),
                reply: reply_tx,
            };
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
            let send_res = tokio::select! {
                biased;
                _ = wait_for_cancel(exec.cancellation) => {
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        request.kind,
                        DiagApprovalDecision::Cancelled,
                        ApprovalSource::SystemCancel,
                        approval_started.elapsed(),
                    );
                    return CallResolution::Cancelled;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        request.kind,
                        DiagApprovalDecision::Expired,
                        ApprovalSource::SystemCancel,
                        approval_started.elapsed(),
                    );
                    return CallResolution::Denied(
                        "время ожидания подтверждения истекло".to_owned(),
                    );
                }
                res = events.send(event) => res,
            };
            if send_res.is_err() {
                emit_approval_for_exec(
                    exec,
                    &call.name,
                    request.kind,
                    DiagApprovalDecision::Cancelled,
                    ApprovalSource::SystemCancel,
                    approval_started.elapsed(),
                );
                return CallResolution::Cancelled;
            }
            let choice = tokio::select! {
                biased;
                _ = wait_for_cancel(exec.cancellation) => {
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        request.kind,
                        DiagApprovalDecision::Cancelled,
                        ApprovalSource::SystemCancel,
                        approval_started.elapsed(),
                    );
                    return CallResolution::Cancelled;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        request.kind,
                        DiagApprovalDecision::Expired,
                        ApprovalSource::SystemCancel,
                        approval_started.elapsed(),
                    );
                    return CallResolution::Denied(
                        "время ожидания подтверждения истекло".to_owned(),
                    );
                }
                res = reply_rx => res.unwrap_or(ApprovalChoice::Deny),
            };
            if exec.cancellation.is_some_and(Cancellation::is_cancelled) {
                emit_approval_for_exec(
                    exec,
                    &call.name,
                    request.kind,
                    DiagApprovalDecision::Cancelled,
                    ApprovalSource::SystemCancel,
                    approval_started.elapsed(),
                );
                return CallResolution::Cancelled;
            }
            grants.enforce_ttl_at(std::time::Instant::now());
            if !grants.live_guard_is_valid() {
                emit_approval_for_exec(
                    exec,
                    &call.name,
                    request.kind,
                    DiagApprovalDecision::Cancelled,
                    ApprovalSource::SystemCancel,
                    approval_started.elapsed(),
                );
                return CallResolution::Cancelled;
            }
            let is_system_risk = request.kind == ToolKind::Shell && {
                let spec = crate::tools::build_shell_command_spec(&request.target, exec.jail);
                matches!(
                    crate::security::system_impact::classify(&spec, exec.jail),
                    crate::security::system_impact::Impact::ConfirmOnce(_)
                        | crate::security::system_impact::Impact::Unclassified
                        | crate::security::system_impact::Impact::Refuse(_)
                )
            };
            let result = match choice {
                ApprovalChoice::Deny => {
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        request.kind,
                        DiagApprovalDecision::Deny,
                        ApprovalSource::UserPrompt,
                        approval_started.elapsed(),
                    );
                    if call.name == ToolName::SystemSnapshot.as_str() {
                        *system_snapshot_denied = true;
                    }
                    return CallResolution::Denied(format!(
                        "пользователь отклонил вызов {}",
                        call.name
                    ));
                }
                ApprovalChoice::ApproveForSession => {
                    if is_system_risk || request.one_shot_only {
                        emit_approval_for_exec(
                            exec,
                            &call.name,
                            request.kind,
                            DiagApprovalDecision::PolicyRefused,
                            ApprovalSource::HardRule,
                            approval_started.elapsed(),
                        );
                        return CallResolution::Denied(
                            "для системной команды или разовой правки сверх лимита разрешение на сессию запрещено"
                                .to_owned(),
                        );
                    }
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        request.kind,
                        DiagApprovalDecision::AllowSession,
                        ApprovalSource::UserPrompt,
                        approval_started.elapsed(),
                    );
                    if call.name == ToolName::SystemSnapshot.as_str() {
                        grants.grant_system_snapshot();
                    } else {
                        grants.set(request.kind, request.target.clone());
                    }
                    exec.run(grants, call, expected_sha.as_deref()).await
                }
                ApprovalChoice::ApproveOnce => {
                    if is_system_risk {
                        emit_approval_for_exec(
                            exec,
                            &call.name,
                            request.kind,
                            DiagApprovalDecision::PolicyRefused,
                            ApprovalSource::HardRule,
                            approval_started.elapsed(),
                        );
                        return CallResolution::Denied(
                            "одноразовый запуск системной или непроверенной команды требует отдельного системного разрешения (SystemPermit) — действие не выполнено"
                                .to_owned(),
                        );
                    }
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        request.kind,
                        DiagApprovalDecision::AllowOnce,
                        ApprovalSource::UserPrompt,
                        approval_started.elapsed(),
                    );
                    let mut temporary = grants.clone();
                    if call.name == ToolName::SystemSnapshot.as_str() {
                        temporary.grant_system_snapshot();
                    } else {
                        temporary.set(request.kind, request.target.clone());
                    }
                    exec.run_with_one_shot(&temporary, call, expected_sha.as_deref(), true)
                        .await
                }
            };
            match result {
                Ok(ToolOutcome::Completed(output)) => CallResolution::Completed(output),
                Ok(ToolOutcome::ApprovalRequired(_)) => {
                    CallResolution::Denied("действие всё ещё требует подтверждения".to_owned())
                }
                Err(ToolError::CommandCancelled) => CallResolution::Cancelled,
                Err(ToolError::Denied(reason)) => CallResolution::Denied(redact_secrets(&reason)),
                Err(err) => CallResolution::Failed(redact_secrets(&err.to_string())),
            }
        }
    }
}

async fn resolve_command_call(
    exec: &ToolExec<'_>,
    registry: &mut ApprovalRegistry,
    turn_id: u64,
    grants: &mut SessionGrants,
    call: &ToolCall,
    call_id: &str,
    events: &mpsc::Sender<AgentEvent>,
) -> CallResolution {
    if !exec.tool_pack.allows(ToolName::RunCommand) {
        return CallResolution::Denied(
            "tool `run_command` is not allowed in the active mode".to_owned(),
        );
    }
    let parsed: serde_json::Value = match serde_json::from_str(&call.arguments) {
        Ok(val) => val,
        Err(err) => return CallResolution::Failed(redact_secrets(&err.to_string())),
    };
    let Some(command) = parsed.get("command").and_then(serde_json::Value::as_str) else {
        return CallResolution::Failed("missing or non-string `command`".to_owned());
    };
    let timeout_secs = match parsed.get("timeout_secs") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => match value.as_u64() {
            Some(secs) => Some(secs),
            None => return CallResolution::Failed("`timeout_secs` must be an integer".to_owned()),
        },
    };
    let tool_ctx = ToolContext::new(
        exec.jail,
        exec.storage,
        exec.session_id,
        exec.step_id,
        exec.profile,
        grants,
    )
    .with_tight_limits(exec.tight_limits)
    .with_eco_mode(exec.eco_mode);

    let prepared = match prepare_command_for_agent(
        &tool_ctx,
        registry,
        turn_id,
        call_id,
        command,
        std::time::Duration::from_secs(60),
        std::time::Instant::now(),
    ) {
        Ok(prepared) => prepared,
        Err(ToolError::CommandCancelled) => return CallResolution::Cancelled,
        Err(ToolError::Denied(reason)) => return CallResolution::Denied(redact_secrets(&reason)),
        Err(err) => return CallResolution::Failed(redact_secrets(&err.to_string())),
    };

    let (plan, permit) = match prepared {
        PreparedCommand::Ready { plan, permit } => (plan, permit),
        PreparedCommand::NeedsApproval { plan, view } => {
            let approval_id = plan.approval_id();
            let approval_started = std::time::Instant::now();
            let (reply_tx, reply_rx) = oneshot::channel();
            let event = AgentEvent::ApprovalPrompt {
                step_id: exec.step_id,
                call_id: call_id.to_owned(),
                tool_name: call.name.clone(),
                view,
                diff: None,
                reply: reply_tx,
            };
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
            let send_res = tokio::select! {
                biased;
                _ = wait_for_cancel(exec.cancellation) => {
                    registry.cancel_id(approval_id);
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        ToolKind::Shell,
                        DiagApprovalDecision::Cancelled,
                        ApprovalSource::SystemCancel,
                        approval_started.elapsed(),
                    );
                    return CallResolution::Cancelled;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    registry.cancel_id(approval_id);
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        ToolKind::Shell,
                        DiagApprovalDecision::Expired,
                        ApprovalSource::SystemCancel,
                        approval_started.elapsed(),
                    );
                    return CallResolution::Denied(
                        "время ожидания подтверждения истекло".to_owned(),
                    );
                }
                res = events.send(event) => res,
            };
            if send_res.is_err() {
                registry.cancel_id(approval_id);
                emit_approval_for_exec(
                    exec,
                    &call.name,
                    ToolKind::Shell,
                    DiagApprovalDecision::Cancelled,
                    ApprovalSource::SystemCancel,
                    approval_started.elapsed(),
                );
                return CallResolution::Cancelled;
            }
            let reply = tokio::select! {
                biased;
                _ = wait_for_cancel(exec.cancellation) => {
                    registry.cancel_id(approval_id);
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        ToolKind::Shell,
                        DiagApprovalDecision::Cancelled,
                        ApprovalSource::SystemCancel,
                        approval_started.elapsed(),
                    );
                    return CallResolution::Cancelled;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    registry.cancel_id(approval_id);
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        ToolKind::Shell,
                        DiagApprovalDecision::Expired,
                        ApprovalSource::SystemCancel,
                        approval_started.elapsed(),
                    );
                    return CallResolution::Denied(
                        "время ожидания подтверждения истекло".to_owned(),
                    );
                }
                res = reply_rx => match res {
                    Ok(reply) => reply,
                    Err(_) => {
                        registry.cancel_id(approval_id);
                        emit_approval_for_exec(
                            exec,
                            &call.name,
                            ToolKind::Shell,
                            DiagApprovalDecision::Cancelled,
                            ApprovalSource::SystemCancel,
                            approval_started.elapsed(),
                        );
                        return CallResolution::Denied(format!(
                            "пользователь отклонил вызов {}",
                            call.name
                        ));
                    }
                },
            };
            if exec.cancellation.is_some_and(Cancellation::is_cancelled) {
                registry.cancel_id(approval_id);
                emit_approval_for_exec(
                    exec,
                    &call.name,
                    ToolKind::Shell,
                    DiagApprovalDecision::Cancelled,
                    ApprovalSource::SystemCancel,
                    approval_started.elapsed(),
                );
                return CallResolution::Cancelled;
            }
            grants.enforce_ttl_at(std::time::Instant::now());
            if !grants.live_guard_is_valid() {
                registry.cancel_id(approval_id);
                emit_approval_for_exec(
                    exec,
                    &call.name,
                    ToolKind::Shell,
                    DiagApprovalDecision::Cancelled,
                    ApprovalSource::SystemCancel,
                    approval_started.elapsed(),
                );
                return CallResolution::Cancelled;
            }
            let is_session_reply = matches!(reply, ApprovalReply::Session(_));
            let approval_decision = match &reply {
                ApprovalReply::Deny(_) => DiagApprovalDecision::Deny,
                ApprovalReply::Once(_) => DiagApprovalDecision::AllowOnce,
                ApprovalReply::Session(_) => DiagApprovalDecision::AllowSession,
            };
            let permit = match registry.decide(&plan, reply, std::time::Instant::now()) {
                Ok(permit) => {
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        ToolKind::Shell,
                        approval_decision,
                        ApprovalSource::UserPrompt,
                        approval_started.elapsed(),
                    );
                    permit
                }
                Err(err) => {
                    registry.cancel_id(approval_id);
                    emit_approval_for_exec(
                        exec,
                        &call.name,
                        ToolKind::Shell,
                        DiagApprovalDecision::PolicyRefused,
                        ApprovalSource::HardRule,
                        approval_started.elapsed(),
                    );
                    return CallResolution::Denied(err.user_message_ru());
                }
            };
            if is_session_reply
                && matches!(
                    plan.impact(),
                    Impact::Workspace | Impact::ReadOnlySystem(_)
                )
            {
                grants.set(ToolKind::Shell, plan.command_grant_key());
            }
            (plan, permit)
        }
    };

    let mut tree = match spawn_prepared_command(plan, permit, exec.cancellation) {
        Ok(tree) => tree,
        Err(ToolError::CommandCancelled) => return CallResolution::Cancelled,
        Err(ToolError::Denied(reason)) => return CallResolution::Denied(redact_secrets(&reason)),
        Err(err) => return CallResolution::Failed(redact_secrets(&err.to_string())),
    };
    if exec.cancellation.is_some_and(Cancellation::is_cancelled) {
        let _ = crate::process_tree::stop_tree(&mut tree, std::time::Duration::from_secs(2)).await;
        return CallResolution::Cancelled;
    }
    if events
        .send(AgentEvent::ProcessStarted {
            step_id: exec.step_id,
            call_id: call_id.to_owned(),
            tool_name: call.name.clone(),
        })
        .await
        .is_err()
    {
        let _ = crate::process_tree::stop_tree(&mut tree, std::time::Duration::from_secs(2)).await;
        return CallResolution::Cancelled;
    }
    let tool_ctx = ToolContext::new(
        exec.jail,
        exec.storage,
        exec.session_id,
        exec.step_id,
        exec.profile,
        grants,
    )
    .with_tight_limits(exec.tight_limits)
    .with_eco_mode(exec.eco_mode);
    match wait_command_tree(&tool_ctx, tree, timeout_secs, exec.cancellation, None).await {
        Ok(ToolOutcome::Completed(output)) => CallResolution::Completed(output),
        Ok(ToolOutcome::ApprovalRequired(_)) => {
            CallResolution::Denied("действие всё ещё требует подтверждения".to_owned())
        }
        Err(ToolError::CommandCancelled) => CallResolution::Cancelled,
        Err(ToolError::Denied(reason)) => CallResolution::Denied(redact_secrets(&reason)),
        Err(err) => CallResolution::Failed(redact_secrets(&err.to_string())),
    }
}

fn classify_stream_failure(
    failure: &StreamFailure,
) -> (crate::attempt::Fault, Option<ServiceCode>, RetryFloor) {
    let service = failure.head.as_ref().map(|h| h.service);
    let floor = failure
        .head
        .as_ref()
        .map(|h| h.floor)
        .unwrap_or(RetryFloor::Absent);
    let fault = match &failure.error {
        GatewayError::Unauthorized => crate::attempt::Fault::Auth,
        GatewayError::PaymentRequired(_) => crate::attempt::Fault::Quota,
        GatewayError::TierRequired(_) | GatewayError::Forbidden { .. } => {
            crate::attempt::Fault::Policy
        }
        GatewayError::MultiIp { .. } => crate::attempt::Fault::MultiIp,
        GatewayError::ConnectionReset => crate::attempt::Fault::Reset,
        GatewayError::Preflight(_) => crate::attempt::Fault::Policy,
        GatewayError::RateLimited { code, .. } => match code.as_deref() {
            Some("rpm" | "gateway_queue_full" | "gateway_concurrency_limit") => {
                crate::attempt::Fault::Rpm
            }
            Some("upstream_rate_limited") => crate::attempt::Fault::UpstreamLimited,
            Some(
                "five_hour_budget"
                | "weekly_budget"
                | "global_daily_requests"
                | "global_daily_tokens"
                | "daily_requests"
                | "daily_tokens",
            ) => crate::attempt::Fault::Quota,
            _ => crate::attempt::Fault::Unknown,
        },
        GatewayError::Upstream(status, _) => match *status {
            429 => crate::attempt::Fault::Rpm,
            502..=504 => crate::attempt::Fault::Busy(*status),
            _ => crate::attempt::Fault::Protocol,
        },
        GatewayError::Network(_) => crate::attempt::Fault::Protocol,
    };
    (fault, service, floor)
}

fn snapshot_file_sha256(jail: &WorkspaceJail, rel: &str) -> Option<String> {
    let resolved = jail.resolve(rel).ok()?;
    match std::fs::read(&resolved) {
        Ok(bytes) => Some(sha256_hex(&bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(String::new()),
        Err(_) => None,
    }
}

fn release_pending_retry_permit(
    attempt_tree: &std::sync::Mutex<AttemptTree>,
    pending: &mut Option<(crate::attempt::AttemptPermit, tokio::time::Instant)>,
) {
    if let Some((permit, _)) = pending.take()
        && let Ok(mut tree) = attempt_tree.lock()
    {
        tree.release_unsent(permit);
    }
}

fn permit_matches_route(
    target: &crate::attempt::ModelKey,
    route: &crate::protocol::RouteKey,
) -> bool {
    target.origin == route.origin
        && target.deployment == route.deployment
        && target.canonical_id == route.model
}

#[allow(clippy::too_many_arguments)]
fn evaluate_agent_dispatch_gate(
    storage: &Storage,
    jail: Option<&WorkspaceJail>,
    cancellation: Option<&Cancellation>,
    context_inv: &crate::context::ContextInventory,
    consent_stamp: &crate::context::ConsentStamp,
    attempt_tree: &std::sync::Mutex<AttemptTree>,
    active_route: &crate::protocol::RouteKey,
    pending_retry_permit: Option<&(crate::attempt::AttemptPermit, tokio::time::Instant)>,
) -> GatePoll {
    let denied = |message: String| {
        GatePoll::Denied(StreamFailure {
            error: GatewayError::Network(message),
            head: None,
            delivery: crate::attempt::Delivery::NotSent,
            observed_output: false,
            body_complete: false,
        })
    };
    // Fast-path pre-checks to avoid contending on the gate unnecessarily.
    if cancellation.is_some_and(Cancellation::is_cancelled) {
        return denied("запрос отменён перед отправкой".to_owned());
    }
    if let Some((permit, not_before)) = pending_retry_permit {
        if !permit_matches_route(permit.target(), active_route) {
            return denied("разрешение автоповтора не совпадает с маршрутом запроса".to_owned());
        }
        if tokio::time::Instant::now() < *not_before {
            return GatePoll::Busy;
        }
    }
    let guard = match storage.try_acquire_dispatch_gate() {
        Ok(Some(guard)) => guard,
        Ok(None) => return GatePoll::Busy,
        Err(err) => {
            return denied(format!(
                "не удалось заблокировать проверку согласий перед отправкой: {err}"
            ));
        }
    };
    // Authoritative re-checks strictly inside DispatchGuard immediately before
    // the first transport poll(cx).
    if cancellation.is_some_and(Cancellation::is_cancelled) {
        drop(guard);
        return denied("запрос отменён перед отправкой".to_owned());
    }
    if let Some((permit, not_before)) = pending_retry_permit {
        if !permit_matches_route(permit.target(), active_route) {
            drop(guard);
            return denied("разрешение автоповтора не совпадает с маршрутом запроса".to_owned());
        }
        let now = tokio::time::Instant::now();
        if now < *not_before {
            drop(guard);
            return GatePoll::Busy;
        }
        let past_deadline = match attempt_tree.lock() {
            Ok(tree) => now >= tree.deadline(),
            Err(_) => true,
        };
        if past_deadline {
            drop(guard);
            return denied("срок автоповтора истёк перед отправкой".to_owned());
        }
    }
    if let Err(err) =
        crate::context::verify_consent_stamp(storage, jail, context_inv, consent_stamp)
    {
        drop(guard);
        return denied(format!(
            "Не удалось подтвердить действующее разрешение контекста: {err}"
        ));
    }
    if cancellation.is_some_and(Cancellation::is_cancelled) {
        drop(guard);
        return denied("запрос отменён перед отправкой".to_owned());
    }
    if pending_retry_permit.is_some() {
        let now = tokio::time::Instant::now();
        let past_deadline = match attempt_tree.lock() {
            Ok(tree) => now >= tree.deadline(),
            Err(_) => true,
        };
        if past_deadline {
            drop(guard);
            return denied("срок автоповтора истёк перед отправкой".to_owned());
        }
    }
    GatePoll::Ready { guard }
}

#[allow(clippy::too_many_arguments)]
async fn close_active_flight(
    active_flight: &mut Option<crate::runtime::accounting::InFlight>,
    accounting: &mut crate::runtime::accounting::TurnAccounting,
    delivery: crate::attempt::Delivery,
    tariff: Option<&crate::usage_view::RateCard>,
    storage: &Storage,
    session_id: i64,
    model: &str,
    events: &mpsc::Sender<AgentEvent>,
) {
    let Some(flight) = active_flight.take() else {
        return;
    };
    if delivery == crate::attempt::Delivery::NotSent && !flight.was_dispatched() {
        if let Err(err) =
            accounting.release_proven_unsent(flight, crate::ledger::NotSentProof::prove_unsent())
        {
            tracing::warn!(%err, "failed to release proven-unsent flight");
        }
        return;
    }
    match accounting.finish(flight, delivery, tariff) {
        Ok(receipt) => {
            if let Err(err) =
                accounting.persist_receipt_once(storage, Some(session_id), model, &receipt)
            {
                tracing::warn!(%err, "failed to persist usage receipt");
            }
            let _ = events.send(AgentEvent::UsageReceipt(receipt)).await;
        }
        Err(err) => {
            tracing::warn!(%err, "failed to finalize active flight");
        }
    }
}

fn validate_web_fetch_urls_in_batch(
    calls: &[ToolCall],
    config: &crate::web_fetch::WebFetchConfig,
) -> Result<(), String> {
    for call in calls {
        if call.name != "web_fetch" {
            continue;
        }
        let parsed = serde_json::from_str::<serde_json::Value>(&call.arguments)
            .map_err(|_| format!("invalid JSON arguments for call `{}`", call.id))?;
        let Some(raw_url) = parsed
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(format!("missing or non-string `url` in call `{}`", call.id));
        };
        let url = url::Url::parse(raw_url)
            .map_err(|_| format!("invalid URL in call `{}`", call.id))?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(format!("URL credentials are not allowed in call `{}`", call.id));
        }
        let scheme = url.scheme();
        if config.https_only && !config.allow_insecure_for_test {
            if scheme != "https" {
                return Err(format!("blocked scheme `{scheme}` in call `{}`", call.id));
            }
            if let Some(port) = url.port()
                && port != 443
            {
                return Err(format!("blocked port `{port}` in call `{}`", call.id));
            }
        } else if scheme != "https" && scheme != "http" {
            return Err(format!("blocked scheme `{scheme}` in call `{}`", call.id));
        }
        match url.host() {
            Some(url::Host::Ipv4(v4)) => {
                let ip = std::net::IpAddr::V4(v4);
                let allowed = crate::web_fetch::is_public_ip(ip)
                    || (config.allow_insecure_for_test && ip.is_loopback());
                if !allowed {
                    return Err(format!("blocked non-public IP in call `{}`", call.id));
                }
            }
            Some(url::Host::Ipv6(v6)) => {
                let ip = std::net::IpAddr::V6(v6);
                let allowed = crate::web_fetch::is_public_ip(ip)
                    || (config.allow_insecure_for_test && ip.is_loopback());
                if !allowed {
                    return Err(format!("blocked non-public IP in call `{}`", call.id));
                }
            }
            Some(url::Host::Domain(_)) => {}
            None => return Err(format!("missing host in call `{}`", call.id)),
        }
    }
    Ok(())
}

fn contains_rust_test_marker(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    text.contains("#[test]") || text.contains("#[tokio::test]") || text.contains("#[cfg(test)]")
}

fn apply_test_integrity_checks(
    storage: &Storage,
    jail: &WorkspaceJail,
    latest_slice: &[TargetRev],
    report: &mut VerificationReport,
) {
    const MAX_TEST_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
    for target in latest_slice {
        if !target
            .rel
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        {
            continue;
        }
        let target_norm = target
            .rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let Ok(cp_files) = storage.list_checkpoint_files(target.checkpoint_id) else {
            continue;
        };
        let Some(cp_file) = cp_files.iter().find(|f| {
            normalize_safe_rel_path(std::path::Path::new(&f.rel_path)).is_some_and(|clean| {
                clean
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/")
                    == target_norm
            })
        }) else {
            continue;
        };
        if !cp_file.existed {
            continue;
        }
        let Some(before) = cp_file.content_blob.as_deref() else {
            continue;
        };
        let after = match crate::context::read_workspace_file_bounded(
            jail,
            &target_norm,
            MAX_TEST_SNAPSHOT_BYTES,
        ) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => Vec::new(),
            Err(err) => {
                if target_norm.starts_with("tests/") || contains_rust_test_marker(before) {
                    let sig = digest_bytes(format!("test_integrity_read:{target_norm}").as_bytes());
                    report.rows.push(crate::verify::Evidence {
                        target: target.clone(),
                        before: Some(Rev::Present(digest_bytes(before))),
                        after: None,
                        property: None,
                        finding: Finding::Fail {
                            signature: sig,
                            safe_diag: redact_secrets(&format!(
                                "Не удалось прочитать файл тестов для проверки целостности: {err}"
                            )),
                        },
                    });
                }
                continue;
            }
        };
        if !target_norm.starts_with("tests/")
            && !contains_rust_test_marker(before)
            && !contains_rust_test_marker(&after)
        {
            continue;
        }
        let _ = crate::verify::verify_test_integrity(
            before,
            &after,
            crate::verify::TestLanguage::Rust,
            report,
        );
    }
}

fn persist_assistant_and_attach(
    storage: &Storage,
    session_id: i64,
    content: &str,
    checkpoint_ids: &[i64],
) -> Option<i64> {
    let message_id = match storage.add_message(session_id, "assistant", content) {
        Ok(id) => id,
        Err(err) => {
            tracing::warn!(%err, "failed to persist assistant message");
            return None;
        }
    };
    if !checkpoint_ids.is_empty()
        && let Err(err) = storage.attach_checkpoints_to_message(checkpoint_ids, message_id)
    {
        tracing::warn!(%err, message_id, "failed to attach checkpoints to assistant message");
    }
    Some(message_id)
}

fn persist_interrupted_checkpoints(
    storage: &Storage,
    session_id: i64,
    streamed_text: &str,
    cancelled: bool,
    checkpoint_ids: &[i64],
) {
    if checkpoint_ids.is_empty() {
        return;
    }
    let trimmed = streamed_text.trim();
    let note = if !trimmed.is_empty() {
        trimmed
    } else if cancelled {
        "Операция прервана, но часть файлов уже изменена — их можно откатить кнопкой ниже."
    } else {
        "Операция завершилась с ошибкой, но часть файлов уже изменена — их можно откатить кнопкой ниже."
    };
    let _ = persist_assistant_and_attach(storage, session_id, note, checkpoint_ids);
}

async fn wait_for_cancel(cancel: Option<&Cancellation>) {
    let Some(cancel) = cancel else {
        std::future::pending::<()>().await;
        return;
    };
    cancel.cancelled().await;
}

fn est_text_tokens(text: &str) -> u32 {
    u32::try_from(text.chars().count() / 3).unwrap_or(u32::MAX)
}

fn est_prompt_tokens(request: &ChatRequest) -> u32 {
    let mut chars = 0usize;
    for msg in &request.messages {
        chars = chars
            .saturating_add(msg.content.chars().count())
            .saturating_add(16);
        if let Some(calls) = &msg.tool_calls {
            for call in calls {
                chars = chars
                    .saturating_add(call.name.chars().count())
                    .saturating_add(call.arguments.chars().count())
                    .saturating_add(12);
            }
        }
    }
    if let Some(tools) = &request.tools {
        for tool in tools {
            chars = chars.saturating_add(tool.to_string().chars().count());
        }
    }
    u32::try_from(chars / 3).unwrap_or(u32::MAX).max(16)
}

fn est_completion_tokens(text: &str, tool_calls: &[ToolCall]) -> u32 {
    let mut total = est_text_tokens(text);
    for call in tool_calls {
        total = total
            .saturating_add(est_text_tokens(&call.name))
            .saturating_add(est_text_tokens(&call.arguments))
            .saturating_add(4);
    }
    total.max(1)
}

fn tool_kind_for(tool_name: &str) -> ToolKind {
    if tool_name == "delete_file" {
        return ToolKind::Delete;
    }
    ToolName::parse(tool_name)
        .map(ToolName::kind)
        .unwrap_or(ToolKind::Read)
}

fn loop_stop_message(tool_name: &str) -> String {
    format!(
        "Остановился, чтобы не повторять одно и то же: инструмент «{tool_name}» завершился с ошибкой или отказом два раза подряд с одинаковыми параметрами. Проверьте путь, параметры или уточните задачу."
    )
}

fn record_call(
    storage: &Storage,
    session_id: i64,
    step_id: i64,
    call: &ToolCall,
    status: &str,
    output_raw: Option<&str>,
    output_compacted: Option<&str>,
) {
    let record = NewToolCall::new(
        session_id,
        step_id,
        call.name.clone(),
        call.arguments.clone(),
        status,
    )
    .with_outputs(output_raw, output_compacted);
    if let Err(err) = storage.record_tool_call(&record) {
        tracing::warn!(%err, "failed to record tool call");
    }
    tracing::info!(tool = %call.name, status = status, "tool_outcome");
}

fn next_change_set_id(session_id: i64) -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("cs-{session_id}-{nanos}-{seq}")
}

fn build_prewalk_entries(
    labels: &[String],
    phase: PrewalkPhase,
    verify_failed: bool,
) -> Vec<PlanEntry> {
    let edit_title = if labels.is_empty() {
        "Внести правки в файлы".to_owned()
    } else {
        format!("Изменить: {}", labels.join(", "))
    };
    let (plan_status, edit_status, verify_status) = match phase {
        PrewalkPhase::Planning => ("in_progress", "pending", "pending"),
        PrewalkPhase::AwaitingApproval => ("completed", "pending", "pending"),
        PrewalkPhase::Editing => ("completed", "in_progress", "pending"),
        PrewalkPhase::Verifying if verify_failed => ("completed", "completed", "failed"),
        PrewalkPhase::Verifying => ("completed", "completed", "in_progress"),
        PrewalkPhase::Completed => ("completed", "completed", "completed"),
    };
    vec![
        PlanEntry {
            title: "Подготовить план правок".to_owned(),
            status: plan_status.to_owned(),
        },
        PlanEntry {
            title: edit_title,
            status: edit_status.to_owned(),
        },
        PlanEntry {
            title: "Проверить изменения".to_owned(),
            status: verify_status.to_owned(),
        },
    ]
}

#[allow(clippy::too_many_arguments)]
async fn emit_paused_state(
    storage: &Storage,
    session_id: i64,
    goal: &str,
    change_set_id: &str,
    changed_files: &[String],
    verification_summary: Option<&str>,
    verification_cmd: Option<&str>,
    verify_failed: bool,
    reason: TurnStopReason,
    events: &mpsc::Sender<AgentEvent>,
) {
    let status =
        compute_completion_status(!changed_files.is_empty(), false, verify_failed, Some(reason));
    let cs_opt = (!changed_files.is_empty()).then(|| change_set_id.to_owned());
    let state = TaskStateRecord {
        session_id,
        goal: goal.to_owned(),
        phase: TaskPhase::Paused,
        status,
        change_set_id: cs_opt.clone(),
        changed_files: changed_files.to_vec(),
        verification_summary: verification_summary.map(str::to_owned),
        verification_cmd: verification_cmd.map(str::to_owned),
        updated_at: 0,
    };
    if let Err(err) = storage.upsert_task_state(&state) {
        tracing::warn!(%err, "failed to persist paused task state");
    }
    let _ = events
        .send(AgentEvent::TaskStatusChanged {
            phase: TaskPhase::Paused,
            status: Some(status),
            change_set_id: cs_opt,
            summary: verification_summary.map(str::to_owned),
            verification_cmd: verification_cmd.map(str::to_owned),
        })
        .await;
}

fn is_cancelled(cancellation: &Option<Cancellation>) -> bool {
    cancellation
        .as_ref()
        .is_some_and(Cancellation::is_cancelled)
}

fn select_tool_pack_for_turn(
    mode: UserMode,
    has_workspace: bool,
    route: TaskRoute,
    force_write_tools: bool,
    prior_used_system_snapshot: bool,
) -> ToolPack {
    if route == TaskRoute::WebResearch && !force_write_tools {
        return ToolPack::Web;
    }
    if route == TaskRoute::SystemMonitor && !force_write_tools {
        return ToolPack::SystemRead;
    }
    if mode == UserMode::Auto && route == TaskRoute::Chat && !force_write_tools {
        if has_workspace {
            return ToolPack::Code;
        }
        if prior_used_system_snapshot {
            return ToolPack::SystemRead;
        }
    }
    if !has_workspace {
        return ToolPack::None;
    }
    if force_write_tools {
        return ToolPack::Code;
    }
    match route {
        TaskRoute::Chat | TaskRoute::FolderOverview | TaskRoute::FileList => ToolPack::None,
        TaskRoute::WebResearch => ToolPack::Web,
        TaskRoute::SystemMonitor => ToolPack::SystemRead,
        TaskRoute::FileExplanation | TaskRoute::CodeInvestigation => ToolPack::ReadOnly,
        TaskRoute::CodeEdit => ToolPack::Code,
    }
}

fn format_skill_omitted_ru(omitted: &Omitted) -> String {
    format!(
        "Навык «{}» не подключён: {}.",
        omitted.id,
        omitted.reason.label_ru()
    )
}

/// History budget per profile: `(max_messages, max_total_chars, max_message_chars)`.
pub const fn history_limits(profile: Profile) -> (usize, usize, usize) {
    match profile {
        Profile::Eco => (6, 1600, 400),
        Profile::Code => (20, 12000, 2000),
        Profile::Web => (10, 4000, 800),
    }
}

/// Picks recent user/assistant messages from stored session history within the
/// profile budget, newest first, and returns them oldest to newest.
pub fn select_history_messages(profile: Profile, messages: &[Message]) -> Vec<ChatMessage> {
    let (max_messages, max_total_chars, max_message_chars) = history_limits(profile);
    if max_messages == 0 || max_total_chars == 0 || max_message_chars == 0 {
        return Vec::new();
    }
    let mut selected: Vec<ChatMessage> = Vec::new();
    let mut total_chars = 0usize;
    for message in messages.iter().rev() {
        if selected.len() >= max_messages {
            break;
        }
        if message.local_only {
            continue;
        }
        if message.role != "user" && message.role != "assistant" {
            continue;
        }
        if message.content.trim().is_empty() {
            continue;
        }
        let remaining = max_total_chars.saturating_sub(total_chars);
        if remaining == 0 {
            break;
        }
        let compacted = compact_tool_output(&message.content, max_message_chars.min(remaining));
        if compacted.is_empty() {
            continue;
        }
        total_chars += compacted.chars().count();
        selected.push(ChatMessage::new(message.role.clone(), compacted));
    }
    selected.reverse();
    selected
}

/// Deterministic context compaction prefix emitted when session history exceeds 70% of budget.
pub const CONTEXT_SUMMARY_PREFIX: &str = "[Сводка предыдущего контекста]";

/// Compacts older session messages into a deterministic summary prefix when total
/// history length exceeds 70% of `history_limits(profile).1`.
pub fn compact_history_if_needed(profile: Profile, messages: &[Message]) -> Vec<ChatMessage> {
    let (max_messages, max_total_chars, max_message_chars) = history_limits(profile);
    if max_messages == 0 || max_total_chars == 0 || max_message_chars == 0 {
        return Vec::new();
    }
    let filtered: Vec<&Message> = messages
        .iter()
        .filter(|message| {
            !message.local_only
                && (message.role == "user" || message.role == "assistant")
                && !message.content.trim().is_empty()
        })
        .collect();
    let total_chars: usize = filtered
        .iter()
        .map(|message| message.content.chars().count())
        .sum();
    let threshold = max_total_chars.saturating_mul(7) / 10;
    if total_chars <= threshold || filtered.len() <= 2 {
        return select_history_messages(profile, messages);
    }

    let summary_budget = (max_total_chars / 3).clamp(160, 1_200).min(max_total_chars);
    let recent_budget = threshold
        .saturating_sub(summary_budget)
        .max(max_message_chars.min(threshold));
    let max_recent = max_messages.saturating_sub(1).max(1);

    let mut recent: Vec<ChatMessage> = Vec::new();
    let mut recent_chars = 0usize;
    let mut split_index = filtered.len();
    for (idx, message) in filtered.iter().enumerate().rev() {
        if recent.len() >= max_recent || (idx == 0 && !recent.is_empty()) {
            break;
        }
        let remaining = recent_budget.saturating_sub(recent_chars);
        if remaining == 0 {
            break;
        }
        let desired = message.content.chars().count().min(max_message_chars);
        if !recent.is_empty() && desired > remaining {
            break;
        }
        let compacted = compact_tool_output(&message.content, desired.min(remaining));
        if compacted.is_empty() {
            continue;
        }
        recent_chars += compacted.chars().count();
        recent.push(ChatMessage::new(message.role.clone(), compacted));
        split_index = idx;
    }
    recent.reverse();

    if split_index == 0 {
        return select_history_messages(profile, messages);
    }

    let summary = build_context_summary(&filtered[..split_index], summary_budget);
    let mut out = Vec::with_capacity(recent.len() + 1);
    out.push(ChatMessage::system(summary));
    out.extend(recent);
    out
}

fn build_context_summary(older: &[&Message], max_chars: usize) -> String {
    let mut lines: Vec<String> = vec![CONTEXT_SUMMARY_PREFIX.to_owned()];

    if let Some(goal) = older.iter().find(|message| message.role == "user") {
        let single = goal.content.replace(['\n', '\r'], " ");
        lines.push(format!(
            "Цель: {}",
            compact_tool_output(&redact_secrets(single.trim()), 160)
        ));
    }

    let files = collect_mentioned_files(older);
    if !files.is_empty() {
        lines.push(format!("Файлы: {}", files.join(", ")));
    }

    let tail_start = older.len().saturating_sub(3);
    for message in &older[tail_start..] {
        let label = if message.role == "user" {
            "Пользователь"
        } else {
            "Помощник"
        };
        let single = message.content.replace(['\n', '\r'], " ");
        lines.push(format!(
            "{label}: {}",
            compact_tool_output(&redact_secrets(single.trim()), 120)
        ));
    }

    compact_tool_output(&lines.join("\n"), max_chars)
}

fn collect_mentioned_files(messages: &[&Message]) -> Vec<String> {
    const FILE_EXTENSIONS: [&str; 16] = [
        "rs", "ts", "tsx", "js", "jsx", "vue", "py", "md", "json", "toml", "yaml", "yml", "sh",
        "css", "html", "sql",
    ];
    let mut files: Vec<String> = Vec::new();
    for message in messages {
        for token in message.content.split(|ch: char| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\'' | '`' | ':' | '!'
                )
        }) {
            let token = token.trim_matches(['.', '?']);
            if let Some((_, ext)) = token.rsplit_once('.')
                && FILE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
                && !files.iter().any(|existing| existing == token)
            {
                files.push(token.to_owned());
                if files.len() >= 10 {
                    return files;
                }
            }
        }
    }
    files
}

fn prepare_read_cache_lookup(
    exec: &ToolExec<'_>,
    grants: &SessionGrants,
    arguments_json: &str,
) -> Option<(String, String, usize, usize)> {
    let args: serde_json::Value = serde_json::from_str(arguments_json).ok()?;
    let path = args.get("path")?.as_str()?;
    let req_start = args
        .get("start_line")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(1);
    if req_start == 0 {
        return None;
    }
    let mut profile_limit = match exec.profile {
        Profile::Code => CODE_MAX_READ_LINES,
        Profile::Eco | Profile::Web => ECO_MAX_READ_LINES,
    };
    if exec.tight_limits {
        profile_limit = profile_limit.min(crate::governor::RED_ZONE_MAX_READ_LINES);
    }
    let requested = args
        .get("max_lines")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(profile_limit);
    if requested == 0 {
        return None;
    }
    let limit = requested.min(profile_limit);
    let req_end = req_start.saturating_add(limit).saturating_sub(1);
    let ctx = ToolContext::new(
        exec.jail,
        exec.storage,
        exec.session_id,
        exec.step_id,
        exec.profile,
        grants,
    )
    .with_tight_limits(exec.tight_limits);
    let (rel, sha) = read_file_digest(&ctx, path).ok()?;
    Some((rel, sha, req_start, req_end))
}

fn parse_read_result_header(text: &str) -> Option<(usize, usize, bool)> {
    let first = text.lines().next()?;
    let idx = first.rfind(" (lines ")?;
    let rest = &first[idx + " (lines ".len()..];
    let (range_part, after_range) = rest.split_once(" of ")?;
    let (start_s, end_s) = range_part.split_once('-')?;
    let total_s = after_range.split(')').next()?;
    let start = start_s.parse::<usize>().ok()?;
    let end = end_s.parse::<usize>().ok()?;
    let total = total_s.parse::<usize>().ok()?;
    if start == 0 || end < start {
        return None;
    }
    Some((start, end, end >= total))
}

/// Truncates text to at most `max_chars` Unicode scalar values, appending `…`.
pub fn compact_tool_output(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let mut out = String::new();
    out.extend(text.chars().take(max_chars.saturating_sub(1)));
    out.push('…');
    out
}

#[allow(clippy::too_many_arguments)]
async fn run_system_snapshot_batch(
    storage: &Storage,
    session_id: i64,
    step_id: i64,
    profile: Profile,
    grants: &mut SessionGrants,
    cancellation: Option<&Cancellation>,
    denied_in_turn: &mut bool,
    tool_calls: &[ToolCall],
    validated_batch: &[crate::dejavu::ValidatedCall],
    events: &mpsc::Sender<AgentEvent>,
    entries: &mut Vec<HistoryEntry>,
    diag: Option<&DiagHandle>,
    diag_turn_id: Option<u64>,
) -> bool {
    for (call_index, call) in tool_calls.iter().enumerate() {
        let call_started = std::time::Instant::now();
        if is_cancelled(&cancellation.cloned()) {
            emit_tool_finished(
                diag,
                diag_turn_id,
                &call.name,
                DiagToolOutcome::Cancelled,
                call_started.elapsed(),
                false,
            );
            return false;
        }
        let call_id = validated_batch
            .get(call_index)
            .map(|v| v.call_id.clone())
            .unwrap_or_else(|| call.id.clone());
        let kind = ToolKind::Read;
        let target = tool_target(&call.name, &call.arguments);
        if events
            .send(AgentEvent::ToolCallStarted {
                step_id,
                call_id: call_id.clone(),
                tool_name: call.name.clone(),
                kind,
                target,
            })
            .await
            .is_err()
        {
            emit_tool_finished(
                diag,
                diag_turn_id,
                &call.name,
                DiagToolOutcome::Cancelled,
                call_started.elapsed(),
                false,
            );
            return false;
        }
        let approved = if *denied_in_turn {
            Err("проверка состояния ПК уже отклонена в этом ходе".to_owned())
        } else if grants.allow_system_snapshot() {
            Ok(())
        } else {
            let approval_started = std::time::Instant::now();
            let (reply_tx, reply_rx) = oneshot::channel();
            let request = ApprovalRequest {
                tool: "system_snapshot",
                kind: ToolKind::Read,
                target: "system_snapshot".to_owned(),
                preview: crate::system_snapshot::SYSTEM_SNAPSHOT_PREVIEW_RU.to_owned(),
                diff: None,
                one_shot_only: false,
            };
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
            let sent = tokio::select! {
                biased;
                _ = wait_for_cancel(cancellation) => {
                    emit_approval_for(
                        diag,
                        diag_turn_id,
                        &call.name,
                        ToolKind::Read,
                        DiagApprovalDecision::Cancelled,
                        ApprovalSource::SystemCancel,
                        approval_started.elapsed(),
                    );
                    emit_tool_finished(
                        diag,
                        diag_turn_id,
                        &call.name,
                        DiagToolOutcome::Cancelled,
                        call_started.elapsed(),
                        false,
                    );
                    return false;
                }
                _ = tokio::time::sleep_until(deadline) => {
                    emit_approval_for(
                        diag,
                        diag_turn_id,
                        &call.name,
                        ToolKind::Read,
                        DiagApprovalDecision::Expired,
                        ApprovalSource::SystemCancel,
                        approval_started.elapsed(),
                    );
                    Err("время ожидания подтверждения истекло".to_owned())
                }
                res = events.send(AgentEvent::ApprovalRequired {
                    step_id,
                    call_id: call_id.clone(),
                    tool_name: call.name.clone(),
                    request,
                    reply: reply_tx,
                }) => {
                    if res.is_err() {
                        emit_approval_for(
                            diag,
                            diag_turn_id,
                            &call.name,
                            ToolKind::Read,
                            DiagApprovalDecision::Cancelled,
                            ApprovalSource::SystemCancel,
                            approval_started.elapsed(),
                        );
                        emit_tool_finished(
                            diag,
                            diag_turn_id,
                            &call.name,
                            DiagToolOutcome::Cancelled,
                            call_started.elapsed(),
                            false,
                        );
                        return false;
                    }
                    Ok(())
                }
            };
            match sent {
                Err(reason) => Err(reason),
                Ok(()) => tokio::select! {
                    biased;
                    _ = wait_for_cancel(cancellation) => {
                        emit_approval_for(
                            diag,
                            diag_turn_id,
                            &call.name,
                            ToolKind::Read,
                            DiagApprovalDecision::Cancelled,
                            ApprovalSource::SystemCancel,
                            approval_started.elapsed(),
                        );
                        emit_tool_finished(
                            diag,
                            diag_turn_id,
                            &call.name,
                            DiagToolOutcome::Cancelled,
                            call_started.elapsed(),
                            false,
                        );
                        return false;
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        emit_approval_for(
                            diag,
                            diag_turn_id,
                            &call.name,
                            ToolKind::Read,
                            DiagApprovalDecision::Expired,
                            ApprovalSource::SystemCancel,
                            approval_started.elapsed(),
                        );
                        Err("время ожидания подтверждения истекло".to_owned())
                    }
                    res = reply_rx => match res.unwrap_or(ApprovalChoice::Deny) {
                        ApprovalChoice::Deny => {
                            emit_approval_for(
                                diag,
                                diag_turn_id,
                                &call.name,
                                ToolKind::Read,
                                DiagApprovalDecision::Deny,
                                ApprovalSource::UserPrompt,
                                approval_started.elapsed(),
                            );
                            *denied_in_turn = true;
                            Err("пользователь отклонил проверку состояния ПК".to_owned())
                        }
                        ApprovalChoice::ApproveOnce => {
                            emit_approval_for(
                                diag,
                                diag_turn_id,
                                &call.name,
                                ToolKind::Read,
                                DiagApprovalDecision::AllowOnce,
                                ApprovalSource::UserPrompt,
                                approval_started.elapsed(),
                            );
                            Ok(())
                        }
                        ApprovalChoice::ApproveForSession => {
                            emit_approval_for(
                                diag,
                                diag_turn_id,
                                &call.name,
                                ToolKind::Read,
                                DiagApprovalDecision::AllowSession,
                                ApprovalSource::UserPrompt,
                                approval_started.elapsed(),
                            );
                            grants.grant_system_snapshot();
                            Ok(())
                        }
                    }
                },
            }
        };
        if let Err(reason) = approved {
            emit_tool_finished(
                diag,
                diag_turn_id,
                &call.name,
                DiagToolOutcome::Denied,
                call_started.elapsed(),
                false,
            );
            record_call(storage, session_id, step_id, call, "denied", Some(&reason), None);
            let _ = events
                .send(AgentEvent::ToolDenied {
                    step_id,
                    call_id,
                    tool_name: call.name.clone(),
                    kind,
                    reason: reason.clone(),
                })
                .await;
            entries.push(HistoryEntry {
                message: ChatMessage::tool_result(
                    call.id.clone(),
                    call.name.clone(),
                    format!("Вызов инструмента system_snapshot отклонён: {reason}."),
                ),
                tool_step: Some(step_id),
            });
            continue;
        }
        if is_cancelled(&cancellation.cloned()) {
            emit_tool_finished(
                diag,
                diag_turn_id,
                &call.name,
                DiagToolOutcome::Cancelled,
                call_started.elapsed(),
                false,
            );
            return false;
        }
        let filter = validated_batch
            .get(call_index)
            .and_then(|v| v.arguments.get("process_filter").and_then(serde_json::Value::as_str))
            .map(str::to_owned);
        let diag_for_probe = diag.cloned();
        let corr_id = diag.map(|handle| handle.next_operation_id());
        let snapshot = tokio::task::spawn_blocking(move || {
            crate::system_snapshot::collect_system_snapshot_with_diag(
                filter.as_deref(),
                diag_for_probe.as_ref(),
                diag_turn_id,
                corr_id,
            )
        })
        .await;
        match snapshot {
            Ok(raw) => {
                if is_cancelled(&cancellation.cloned()) {
                    emit_tool_finished(
                        diag,
                        diag_turn_id,
                        &call.name,
                        DiagToolOutcome::Cancelled,
                        call_started.elapsed(),
                        false,
                    );
                    return false;
                }
                let snapshot_limit = snapshot_output_limit(profile);
                let model_view = compact_tool_output(&raw, snapshot_limit);
                let snapshot_truncated = model_view.len() < raw.len();
                emit_tool_finished(
                    diag,
                    diag_turn_id,
                    &call.name,
                    DiagToolOutcome::Ok,
                    call_started.elapsed(),
                    snapshot_truncated,
                );
                record_call(
                    storage,
                    session_id,
                    step_id,
                    call,
                    "completed",
                    Some(&raw),
                    Some(&model_view),
                );
                let _ = events
                    .send(AgentEvent::ToolCompleted {
                        step_id,
                        call_id,
                        tool_name: call.name.clone(),
                        kind,
                        status: ToolExecutionStatus::Completed,
                        checkpoint_id: None,
                        output_preview: compact_tool_output(&raw, TOOL_PREVIEW_CHARS),
                        truncated: false,
                        diff: None,
                    })
                    .await;
                entries.push(HistoryEntry {
                    message: ChatMessage::tool_result(call.id.clone(), call.name.clone(), model_view),
                    tool_step: Some(step_id),
                });
            }
            Err(err) => {
                emit_tool_finished(
                    diag,
                    diag_turn_id,
                    &call.name,
                    DiagToolOutcome::Failed,
                    call_started.elapsed(),
                    false,
                );
                let raw = format!("Ошибка инструмента: {}", redact_secrets(&err.to_string()));
                record_call(storage, session_id, step_id, call, "error", Some(&raw), Some(&raw));
                let _ = events
                    .send(AgentEvent::ToolCompleted {
                        step_id,
                        call_id,
                        tool_name: call.name.clone(),
                        kind,
                        status: ToolExecutionStatus::Failed,
                        checkpoint_id: None,
                        output_preview: compact_tool_output(&raw, TOOL_PREVIEW_CHARS),
                        truncated: false,
                        diff: None,
                    })
                    .await;
                entries.push(HistoryEntry {
                    message: ChatMessage::tool_result(call.id.clone(), call.name.clone(), raw),
                    tool_step: Some(step_id),
                });
            }
        }
    }
    true
}

fn tool_target(tool_name: &str, arguments_json: &str) -> String {
    if tool_name == "system_snapshot" {
        let filter = serde_json::from_str::<serde_json::Value>(arguments_json)
            .ok()
            .and_then(|v| v.get("process_filter").and_then(|f| f.as_str()).map(str::to_owned))
            .and_then(|s| crate::system_snapshot::sanitize_process_filter(Some(&s)));
        return match filter {
            Some(name) => format!("system_snapshot:{name}"),
            None => "system_snapshot".to_owned(),
        };
    }
    let key = match tool_name {
        "analyze_csv" | "read_file" | "write_file" | "apply_patch" | "list_dir" => Some("path"),
        "run_command" => Some("command"),
        "glob" => Some("pattern"),
        "search_text" => Some("query"),
        "web_fetch" => Some("url"),
        _ => None,
    };
    let value = key
        .and_then(|key| {
            serde_json::from_str::<serde_json::Value>(arguments_json)
                .ok()
                .and_then(|value| value.get(key).and_then(|v| v.as_str()).map(str::to_owned))
        })
        .unwrap_or_else(|| arguments_json.to_owned());
    compact_tool_output(&redact_secrets(&value), 160)
}

pub(crate) fn code_plan_hint_needed(prompt: &str) -> bool {
    if prompt.trim().is_empty() || has_explicit_plan(prompt) {
        return false;
    }
    mentions_multiple_files(prompt)
}

fn has_explicit_plan(prompt: &str) -> bool {
    let lower = prompt.to_lowercase();
    if lower.contains("план") || lower.contains("plan") {
        return true;
    }
    let numbered = (1..=9u8)
        .filter(|n| {
            lower.contains(&format!("{n}.")) || lower.contains(&format!("{n})"))
        })
        .count();
    numbered >= 2
}

fn mentions_multiple_files(prompt: &str) -> bool {
    let lower = prompt.to_lowercase();
    if lower.contains("нескольк") && (lower.contains("файл") || lower.contains("file")) {
        return true;
    }
    const FILE_EXTENSIONS: [&str; 16] = [
        "rs", "ts", "tsx", "js", "jsx", "vue", "py", "md", "json", "toml", "yaml", "yml", "sh",
        "css", "html", "sql",
    ];
    let mut files: Vec<&str> = Vec::new();
    for token in lower.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\'' | '`' | ':' | '!'
            )
    }) {
        let token = token.trim_matches(['.', '?']);
        if let Some((_, ext)) = token.rsplit_once('.')
            && FILE_EXTENSIONS.contains(&ext)
            && !files.contains(&token)
        {
            files.push(token);
        }
    }
    files.len() >= 2
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::profiles::ECO_SYSTEM_PROMPT;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "hubneuro-agent-{label}-{}-{seq}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    struct MockResponse {
        status: &'static str,
        headers: Vec<(&'static str, &'static str)>,
        body: String,
    }

    impl MockResponse {
        fn sse(body: impl Into<String>) -> Self {
            Self {
                status: "200 OK",
                headers: vec![("Content-Type", "text/event-stream")],
                body: body.into(),
            }
        }

        fn error(status: &'static str, body: impl Into<String>) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: body.into(),
            }
        }

        fn header(mut self, name: &'static str, value: &'static str) -> Self {
            self.headers.push((name, value));
            self
        }
    }

    struct MockGateway {
        base_url: String,
        handle: Option<JoinHandle<Vec<String>>>,
    }

    impl MockGateway {
        fn start(responses: Vec<MockResponse>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = thread::spawn(move || {
                let mut requests = Vec::with_capacity(responses.len());
                for response in responses {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let request = read_request(&mut stream);
                    write_response(&mut stream, &response);
                    requests.push(request);
                }
                requests
            });
            Self {
                base_url: format!("http://{addr}/v1"),
                handle: Some(handle),
            }
        }

        fn finish(mut self) -> Vec<String> {
            self.handle.take().unwrap().join().unwrap()
        }
    }

    fn read_request(stream: &mut std::net::TcpStream) -> String {
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut header_end: Option<usize> = None;
        let mut content_length = 0usize;
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let headers = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers.lines() {
                            if let Some((name, value)) = line.split_once(':')
                                && name.eq_ignore_ascii_case("content-length")
                            {
                                content_length = value.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_length
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    fn write_response(stream: &mut std::net::TcpStream, response: &MockResponse) {
        let mut head = format!("HTTP/1.1 {}\r\n", response.status);
        let has_content_type = response
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
        if !has_content_type {
            head.push_str("Content-Type: application/json\r\n");
        }
        for (name, value) in &response.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            response.body.len()
        ));
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(response.body.as_bytes());
        let _ = stream.flush();
    }

    fn sse_content(text: &str) -> String {
        let chunk = serde_json::json!({
            "choices":[{"delta":{"content": text},"finish_reason":"stop"}]
        });
        format!("data: {chunk}\n\ndata: [DONE]\n\n")
    }

    fn sse_tool_call(id: &str, name: &str, arguments: &str) -> String {
        let chunk = serde_json::json!({
            "choices": [{
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "id": id,
                        "type": "function",
                        "function": {"name": name, "arguments": arguments}
                    }]
                }
            }]
        });
        let finish = serde_json::json!({
            "choices": [{"delta": {}, "finish_reason": "tool_calls"}]
        });
        format!("data: {chunk}\n\ndata: {finish}\n\ndata: [DONE]\n\n")
    }

    fn request_json(raw: &str) -> serde_json::Value {
        let body = raw
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or(raw);
        serde_json::from_str(body).expect("request body must be JSON")
    }

    fn sample_key() -> String {
        format!("hub_sk_{}", "0123456789abcdef".repeat(2))
    }

    async fn run_collect(
        ctx: AgentContext<'_>,
        prompt: &str,
        choice: ApprovalChoice,
    ) -> (Result<(), GatewayError>, Vec<AgentEvent>, usize) {
        let (tx, mut rx) = mpsc::channel(64);
        let run = run_agent_turn(ctx, prompt, tx);
        tokio::pin!(run);
        let mut result: Option<Result<(), GatewayError>> = None;
        let mut seen = Vec::new();
        let mut approvals = 0usize;
        let mut channel_open = true;
        while result.is_none() {
            tokio::select! {
                biased;
                res = &mut run => {
                    result = Some(res);
                }
                maybe = rx.recv(), if channel_open => {
                    match maybe {
                        Some(AgentEvent::ApprovalRequired { reply, .. }) => {
                            approvals += 1;
                            let _ = reply.send(choice);
                        }
                        Some(event) => seen.push(event),
                        None => channel_open = false,
                    }
                }
            }
        }
        while let Ok(event) = rx.try_recv() {
            match event {
                AgentEvent::ApprovalRequired { reply, .. } => {
                    approvals += 1;
                    let _ = reply.send(choice);
                }
                other => seen.push(other),
            }
        }
        (result.unwrap_or(Ok(())), seen, approvals)
    }

    struct Harness {
        temp: TempDir,
        storage: Storage,
        jail: WorkspaceJail,
        session_id: i64,
    }

    impl Harness {
        fn new(label: &str) -> Self {
            let temp = TempDir::new(label);
            let storage = Storage::in_memory().expect("in-memory storage");
            let jail = WorkspaceJail::new(&temp.path).expect("workspace jail");
            let session_id = storage
                .create_session("test", &temp.path.display().to_string(), "code", "deepseek")
                .expect("session");
            Self {
                temp,
                storage,
                jail,
                session_id,
            }
        }
        fn new_file(label: &str) -> Self {
            let temp = TempDir::new(label);
            let storage = Storage::open(temp.path.join("state.db")).expect("file storage");
            let jail = WorkspaceJail::new(&temp.path).expect("workspace jail");
            let session_id = storage
                .create_session("test", &temp.path.display().to_string(), "code", "deepseek")
                .expect("session");
            Self {
                temp,
                storage,
                jail,
                session_id,
            }
        }
    }

    #[test]
    fn auto_mode_keeps_tools_on_followup_with_workspace_and_after_snapshot() {
        assert_eq!(
            select_tool_pack_for_turn(UserMode::Auto, true, TaskRoute::Chat, false, false),
            ToolPack::Code
        );
        assert_eq!(
            select_tool_pack_for_turn(UserMode::Auto, false, TaskRoute::Chat, false, true),
            ToolPack::SystemRead
        );
        assert_eq!(
            select_tool_pack_for_turn(UserMode::Auto, false, TaskRoute::Chat, false, false),
            ToolPack::None
        );
        assert_eq!(
            select_tool_pack_for_turn(UserMode::Eco, true, TaskRoute::Chat, false, true),
            ToolPack::None
        );
    }

    #[tokio::test]
    async fn system_snapshot_ignores_read_wildcard_and_blocks_repeat_after_deny() {
        let harness = Harness::new("snapshot-deny-wildcard");
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Read, "*");
        let calls = vec![
            ToolCall::new("c1", "system_snapshot", r#"{"process_filter":"dota2"}"#),
            ToolCall::new("c2", "system_snapshot", r#"{}"#),
        ];
        let validated = validate_batch(&calls, &ToolPack::SystemRead, &std::collections::HashSet::new()).unwrap();
        let (tx, mut rx) = mpsc::channel(16);
        let responder = tokio::spawn(async move {
            let mut prompts = 0usize;
            while let Some(ev) = rx.recv().await {
                if let AgentEvent::ApprovalRequired { reply, .. } = ev {
                    prompts += 1;
                    let _ = reply.send(ApprovalChoice::Deny);
                }
            }
            prompts
        });
        let mut entries = Vec::new();
        let mut denied_in_turn = false;
        let ok = run_system_snapshot_batch(
            &harness.storage,
            harness.session_id,
            1,
            Profile::Eco,
            &mut grants,
            None,
            &mut denied_in_turn,
            &calls,
            &validated,
            &tx,
            &mut entries,
            None,
            None,
        )
        .await;
        drop(tx);
        let prompts = responder.await.unwrap();
        assert!(ok);
        assert!(denied_in_turn);
        assert_eq!(prompts, 1, "repeat call after Deny must not re-prompt");
        assert_eq!(entries.len(), 2);
        assert!(!grants.allow_system_snapshot());
    }

    #[tokio::test]
    async fn multi_turn_tool_call_reads_file_and_keeps_stable_prefix() {
        let harness = Harness::new("multi-turn");
        std::fs::write(harness.temp.path.join("notes.txt"), "hello from notes\n").unwrap();

        let gateway = MockGateway::start(vec![
            MockResponse::sse(sse_tool_call(
                "call_1",
                "read_file",
                r#"{"path":"notes.txt"}"#,
            )),
            MockResponse::sse(sse_content("Готово: прочитал notes.txt")),
        ]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };

        let (result, seen, approvals) = run_collect(ctx, "прочитай notes.txt", ApprovalChoice::Deny).await;
        assert!(result.is_ok());
        assert_eq!(approvals, 0);

        let mut text = String::new();
        let mut completed = false;
        let mut done = false;
        for event in &seen {
            match event {
                AgentEvent::TextDelta(delta) => text.push_str(delta),
                AgentEvent::ToolCompleted {
                    tool_name,
                    output_preview,
                    ..
                } => {
                    assert_eq!(tool_name, "read_file");
                    assert!(output_preview.contains("hello from notes"));
                    completed = true;
                }
                AgentEvent::Done { steps, .. } => {
                    assert_eq!(*steps, 2);
                    done = true;
                }
                _ => {}
            }
        }
        assert_eq!(text, "Готово: прочитал notes.txt");
        assert!(completed && done);

        let calls = harness.storage.list_tool_calls(harness.session_id).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].tool_name, "read_file");
        assert!(calls[0].output_raw.as_deref().unwrap().contains("hello from notes"));

        let requests = gateway.finish();
        assert_eq!(requests.len(), 2);
        let first = request_json(&requests[0]);
        let second = request_json(&requests[1]);

        let stable = crate::context::segment::static_system_message(Profile::Code).content;
        assert_eq!(first["messages"][0]["role"], "system");
        assert_eq!(first["messages"][0]["content"], stable);
        assert_eq!(second["messages"][0]["role"], "system");
        assert_eq!(second["messages"][0]["content"], stable);
        assert_eq!(first["tools"], second["tools"]);
        let tools = first["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 11);
        assert_eq!(tools[0]["function"]["name"], "analyze_csv");
        assert_eq!(tools[1]["function"]["name"], "apply_patch");
        assert_eq!(tools[8]["function"]["name"], "system_snapshot");
        assert_eq!(tools[9]["function"]["name"], "web_fetch");
        assert_eq!(tools[10]["function"]["name"], "write_file");

        // Second request carries the assistant tool_calls and the tool result.
        let second_messages = second["messages"].as_array().unwrap();
        assert!(second_messages.iter().any(|message| {
            message["role"] == "assistant"
                && message["tool_calls"][0]["function"]["name"] == "read_file"
        }));
        assert!(second_messages.iter().any(|message| {
            message["role"] == "tool"
                && message["tool_call_id"] == "call_1"
                && message["content"].as_str().unwrap().contains("hello from notes")
        }));
    }

    #[tokio::test]
    async fn eco_compacts_old_tool_outputs_in_request_but_keeps_raw_in_storage() {
        let harness = Harness::new("eco-compaction");
        let big_a = format!("start-{}-end-a", "a".repeat(700));
        let big_b = format!("start-{}-end-b", "b".repeat(700));
        std::fs::write(harness.temp.path.join("a.txt"), &big_a).unwrap();
        std::fs::write(harness.temp.path.join("b.txt"), &big_b).unwrap();

        let gateway = MockGateway::start(vec![
            MockResponse::sse(sse_tool_call(
                "call_a",
                "read_file",
                r#"{"path":"a.txt"}"#,
            )),
            MockResponse::sse(sse_tool_call(
                "call_b",
                "read_file",
                r#"{"path":"b.txt"}"#,
            )),
            MockResponse::sse(sse_content("всё прочитано")),
        ]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Eco,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };

        let (result, seen, _) =
            run_collect(ctx, "составь план и прочитай a.txt и b.txt", ApprovalChoice::Deny).await;
        assert!(result.is_ok());
        assert!(seen.iter().any(|event| matches!(event, AgentEvent::Done { steps: 3, .. })));

        let requests = gateway.finish();
        assert_eq!(requests.len(), 3);
        let second = request_json(&requests[1]);
        let third = request_json(&requests[2]);
        let stable = crate::context::segment::static_system_message(Profile::Eco).content;
        let second_messages = second["messages"].as_array().unwrap();
        let messages = third["messages"].as_array().unwrap();
        assert_eq!(messages[0]["content"], stable);
        assert!(stable.starts_with(ECO_SYSTEM_PROMPT));
        // Eco compacts each tool output once at insertion so prior messages stay append-only.
        assert_eq!(&messages[..second_messages.len()], second_messages.as_slice());

        // Dynamic context is strictly an unprivileged user JSON message (never a second system).
        assert_eq!(
            messages
                .iter()
                .filter(|message| message["role"] == "system")
                .count(),
            1
        );
        let tail = messages[1]["content"].as_str().unwrap();
        assert_eq!(messages[1]["role"], "user");
        let tail_json: serde_json::Value = serde_json::from_str(tail).expect("context_data json");
        assert_eq!(tail_json["kind"], "context_data");
        let builtins = tail_json["builtins"].as_array().expect("builtins array");
        assert_eq!(builtins.len(), 1);
        assert_eq!(builtins[0]["id"], "task-planning");

        let tool_messages: Vec<&str> = messages
            .iter()
            .filter(|message| message["role"] == "tool")
            .filter_map(|message| message["content"].as_str())
            .collect();
        assert_eq!(tool_messages.len(), 2);
        // Both tool outputs are compacted at insertion to <= ECO_TOOL_OUTPUT_CHARS.
        assert!(tool_messages[0].chars().count() <= ECO_TOOL_OUTPUT_CHARS);
        assert!(tool_messages[1].chars().count() <= ECO_TOOL_OUTPUT_CHARS);

        let calls = harness.storage.list_tool_calls(harness.session_id).unwrap();
        assert_eq!(calls.len(), 2);
        for call in &calls {
            let raw = call.output_raw.as_deref().unwrap();
            assert!(raw.contains("start-"));
            let compacted = call.output_compacted.as_deref().unwrap();
            assert!(compacted.chars().count() <= ECO_TOOL_OUTPUT_CHARS);
        }
    }

    #[tokio::test]
    async fn approval_approve_once_writes_file_and_creates_checkpoint() {
        let harness = Harness::new("approve-once");
        let gateway = MockGateway::start(vec![
            MockResponse::sse(sse_tool_call(
                "call_w",
                "write_file",
                r#"{"path":"new.txt","content":"approved"}"#,
            )),
            MockResponse::sse(sse_content("создал файл")),
        ]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };

        let (result, seen, approvals) =
            run_collect(ctx, "создай new.txt", ApprovalChoice::ApproveOnce).await;
        assert!(result.is_ok());
        assert_eq!(approvals, 1);

        let written = std::fs::read_to_string(harness.temp.path.join("new.txt")).unwrap();
        assert_eq!(written, "approved");
        assert!(grants.is_empty(), "one-time approval must not persist grants");

        let checkpoints = harness.storage.list_checkpoints(harness.session_id).unwrap();
        assert_eq!(checkpoints.len(), 1);
        let checkpoint_id = checkpoints[0].id;
        assert!(checkpoints[0].message_id.is_some());
        let assistant_message_id = checkpoints[0].message_id;
        assert!(seen.iter().any(|event| matches!(
            event,
            AgentEvent::ToolCompleted {
                checkpoint_id: Some(id),
                status: ToolExecutionStatus::Completed,
                diff: Some(_),
                ..
            } if *id == checkpoint_id
        )));
        assert!(seen.iter().any(|event| matches!(
            event,
            AgentEvent::Done {
                checkpoint_ids,
                stop_reason: TurnStopReason::EndTurn,
                assistant_message_id: msg_id,
                ..
            } if checkpoint_ids == &vec![checkpoint_id] && *msg_id == assistant_message_id
        )));
        let _ = gateway.finish();
    }

    #[tokio::test]
    async fn approval_deny_does_not_write_disk_and_tells_model() {
        let harness = Harness::new("approval-deny");
        let gateway = MockGateway::start(vec![
            MockResponse::sse(sse_tool_call(
                "call_w",
                "write_file",
                r#"{"path":"denied.txt","content":"nope"}"#,
            )),
            MockResponse::sse(sse_content("хорошо, не буду")),
        ]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };

        let (result, seen, approvals) =
            run_collect(ctx, "создай denied.txt", ApprovalChoice::Deny).await;
        assert!(result.is_ok());
        assert_eq!(approvals, 1);
        assert!(!harness.temp.path.join("denied.txt").exists());
        assert!(harness.storage.list_checkpoints(harness.session_id).unwrap().is_empty());
        assert!(seen.iter().any(|event| matches!(event, AgentEvent::ToolDenied { .. })));
        assert!(grants.is_empty());

        let requests = gateway.finish();
        assert_eq!(requests.len(), 2);
        let second = request_json(&requests[1]);
        let messages = second["messages"].as_array().unwrap();
        let refusal = messages
            .iter()
            .find(|message| message["role"] == "tool")
            .and_then(|message| message["content"].as_str())
            .expect("tool refusal message");
        assert!(refusal.contains("отклонён"), "refusal: {refusal}");
    }

    #[tokio::test]
    async fn approval_for_session_persists_grant_and_writes_file() {
        let harness = Harness::new("approve-session");
        let gateway = MockGateway::start(vec![
            MockResponse::sse(sse_tool_call(
                "call_w",
                "write_file",
                r#"{"path":"session.txt","content":"session grant"}"#,
            )),
            MockResponse::sse(sse_content("готово")),
        ]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };

        let (result, _, approvals) =
            run_collect(ctx, "создай session.txt", ApprovalChoice::ApproveForSession).await;
        assert!(result.is_ok());
        assert_eq!(approvals, 1);
        assert_eq!(
            std::fs::read_to_string(harness.temp.path.join("session.txt")).unwrap(),
            "session grant"
        );
        assert!(!grants.is_empty(), "session approval must persist the grant");
        let _ = gateway.finish();
    }

    #[tokio::test]
    async fn rate_limit_with_retry_after_is_emitted_as_error_event() {
        let harness = Harness::new("rate-limit");
        let gateway = MockGateway::start(vec![
            MockResponse::error("429 Too Many Requests", r#"{"error":{"message":"slow down"}}"#)
                .header("Retry-After", "7"),
        ]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };

        let (result, seen, _) = run_collect(ctx, "привет", ApprovalChoice::Deny).await;
        match result {
            Err(GatewayError::RateLimited {
                retry_after_secs, ..
            }) => assert_eq!(retry_after_secs, Some(7)),
            other => panic!("unexpected result: {other:?}"),
        }
        assert!(seen.iter().any(|event| matches!(
            event,
            AgentEvent::Error(GatewayError::RateLimited {
                retry_after_secs: Some(7),
                ..
            })
        )));
        let _ = gateway.finish();
    }

    #[tokio::test]
    async fn cancelled_before_start_emits_cancelled_without_request() {
        let harness = Harness::new("cancelled");
        let gateway = MockGateway::start(Vec::new());
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let cancellation = Cancellation::new();
        cancellation.cancel();
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: Some(cancellation),
        };

        let (result, seen, _) = run_collect(ctx, "привет", ApprovalChoice::Deny).await;
        assert!(result.is_ok());
        assert!(seen.iter().any(|event| matches!(event, AgentEvent::Cancelled)));
        let _ = gateway.finish();
    }

    #[test]
    fn compact_tool_output_respects_utf8_boundaries() {
        let text = "абвгд😀".repeat(50);
        for limit in [0usize, 1, 2, 400] {
            let compacted = compact_tool_output(&text, limit);
            assert!(compacted.chars().count() <= limit);
            assert!(std::str::from_utf8(compacted.as_bytes()).is_ok());
        }
        assert_eq!(compact_tool_output("short", 400), "short");
        assert_eq!(compact_tool_output("абвгд", 4), "абв…");
    }

    #[test]
    fn token_budget_limits_and_upgrades_are_consistent() {
        assert_eq!(TokenBudget::Auto.max_turn_tokens(), None);
        assert_eq!(TokenBudget::Economy.max_turn_tokens(), Some(8_000));
        assert_eq!(TokenBudget::Balanced.max_turn_tokens(), Some(20_000));
        assert_eq!(TokenBudget::Deep.max_turn_tokens(), Some(60_000));
        assert_eq!(TokenBudget::Economy.next_larger(), Some(TokenBudget::Balanced));
        assert_eq!(TokenBudget::Balanced.next_larger(), Some(TokenBudget::Deep));
        assert_eq!(TokenBudget::Deep.next_larger(), None);
        assert_eq!(TokenBudget::Auto.next_larger(), None);
    }

    #[tokio::test]
    async fn economy_budget_stops_before_next_tool_step() {
        let harness = Harness::new("budget-stop");
        std::fs::write(harness.temp.path.join("notes.txt"), "hello").unwrap();
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"notes.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":6000,\"completion_tokens\":2500,\"total_tokens\":8500}}\n\n",
            "data: [DONE]\n\n"
        );
        let gateway = MockGateway::start(vec![MockResponse::sse(sse.to_owned())]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let (tx, mut rx) = mpsc::channel(32);
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };
        run_agent_turn_with_budget(ctx, "прочитай notes.txt", TokenBudget::Economy, tx)
            .await
            .unwrap();
        let mut budget_event = false;
        while let Ok(event) = rx.try_recv() {
            if matches!(
                event,
                AgentEvent::BudgetReached {
                    used_tokens: 8500,
                    limit_tokens: 8000,
                    ..
                }
            ) {
                budget_event = true;
            }
        }
        assert!(budget_event);
        let requests = gateway.finish();
        assert_eq!(requests.len(), 1);
        let json = request_json(&requests[0]);
        assert_eq!(json["max_tokens"], 1024);
    }

    #[test]
    fn code_plan_hint_detects_multi_file_requests_without_plan() {
        assert!(code_plan_hint_needed(
            "исправь src/main.rs и src/lib.rs, чтобы сборка прошла"
        ));
        assert!(!code_plan_hint_needed("план: 1. main.rs 2. lib.rs"));
        assert!(!code_plan_hint_needed("исправь src/main.rs"));
        assert!(!code_plan_hint_needed(""));
    }

    #[tokio::test]
    async fn file_list_returns_local_tree_with_zero_requests() {
        let harness = Harness::new("file-list");
        std::fs::write(
            harness.temp.path.join("Cargo.toml"),
            "[package]\nname = \"d\"\n",
        )
        .unwrap();
        let gateway = MockGateway::start(Vec::new());
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let (tx, mut rx) = mpsc::channel(16);
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Eco,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };
        let options = TurnOptions {
            user_mode: UserMode::Auto,
            is_hubneuro: true,
            ..Default::default()
        };
        run_agent_turn_with_options(ctx, "Покажи список файлов", options, tx)
            .await
            .unwrap();
        let mut saw_text = false;
        let mut saw_done_zero = false;
        while let Ok(event) = rx.try_recv() {
            match event {
                AgentEvent::TextDelta(t) => {
                    assert!(t.contains("Cargo.toml"));
                    saw_text = true;
                }
                AgentEvent::Done { steps: 0, .. } => saw_done_zero = true,
                _ => {}
            }
        }
        assert!(saw_text && saw_done_zero);
        let requests = gateway.finish();
        assert!(requests.is_empty());
    }

    #[tokio::test]
    async fn folder_overview_runs_single_round_without_tools_and_caps_tokens() {
        let harness = Harness::new("folder-overview");
        std::fs::write(harness.temp.path.join("README.md"), "# Demo\n").unwrap();
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Это учебный проект.\"},\"finish_reason\":\"stop\"}]}\n\n\
                   data: [DONE]\n\n";
        let gateway = MockGateway::start(vec![MockResponse::sse(sse)]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let (tx, mut rx) = mpsc::channel(16);
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Eco,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };
        let options = TurnOptions {
            user_mode: UserMode::Auto,
            budget: TokenBudget::Deep,
            is_hubneuro: true,
            ..Default::default()
        };
        run_agent_turn_with_options(
            ctx,
            "Кратко объясни структуру файлов в этой папке.",
            options,
            tx,
        )
        .await
        .unwrap();
        let mut saw_done_one = false;
        while let Ok(event) = rx.try_recv() {
            if matches!(event, AgentEvent::Done { steps: 1, .. }) {
                saw_done_one = true;
            }
        }
        assert!(saw_done_one);
        let requests = gateway.finish();
        assert_eq!(requests.len(), 1);
        let json = request_json(&requests[0]);
        assert!(json.get("tools").is_none());
        assert_eq!(json["max_tokens"], 384);
    }

    #[tokio::test]
    async fn folderless_chat_sends_no_tools() {
        let harness = Harness::new("folderless");
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Обычный ответ.\"},\"finish_reason\":\"stop\"}]}\n\n\
                   data: [DONE]\n\n";
        let gateway = MockGateway::start(vec![MockResponse::sse(sse)]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let (tx, _rx) = mpsc::channel(16);
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: None,
            session_id: harness.session_id,
            profile: Profile::Eco,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };
        let options = TurnOptions {
            user_mode: UserMode::Auto,
            is_hubneuro: true,
            ..Default::default()
        };
        run_agent_turn_with_options(ctx, "Объясни что такое стек", options, tx)
            .await
            .unwrap();
        let requests = gateway.finish();
        assert_eq!(requests.len(), 1);
        let json = request_json(&requests[0]);
        assert!(json.get("tools").is_none());
    }

    fn stored_message(id: i64, role: &str, content: &str) -> Message {
        Message {
            id,
            session_id: 1,
            role: role.to_owned(),
            content: content.to_owned(),
            created_at: id,
            local_only: false,
        }
    }

    #[test]
    fn select_history_messages_keeps_chronology_and_skips_system_and_empty() {
        let messages = vec![
            stored_message(1, "user", "первый вопрос"),
            stored_message(2, "system", "служебное сообщение"),
            stored_message(3, "assistant", "первый ответ"),
            stored_message(4, "assistant", "   \n\t  "),
            stored_message(5, "tool", "результат инструмента"),
            stored_message(6, "user", "второй вопрос"),
        ];
        let selected = select_history_messages(Profile::Code, &messages);
        let roles: Vec<&str> = selected.iter().map(|m| m.role.as_str()).collect();
        assert_eq!(roles, vec!["user", "assistant", "user"]);
        let contents: Vec<&str> = selected.iter().map(|m| m.content.as_str()).collect();
        assert_eq!(
            contents,
            vec!["первый вопрос", "первый ответ", "второй вопрос"]
        );
    }

    #[test]
    fn select_history_messages_enforces_message_and_total_budgets() {
        // Code: 20 messages, 12000 chars total, 2000 per message.
        let many: Vec<Message> = (0..25)
            .map(|index| stored_message(index, "user", &format!("msg-{index}")))
            .collect();
        let selected = select_history_messages(Profile::Code, &many);
        assert_eq!(selected.len(), 20);
        assert_eq!(selected.first().unwrap().content, "msg-5");
        assert_eq!(selected.last().unwrap().content, "msg-24");

        // Web: 800 per message, 4000 total. Cyrillic content is cut safely.
        let big = "привет-мир-".repeat(500);
        let cyrillic = select_history_messages(Profile::Web, &[stored_message(1, "user", &big)]);
        assert_eq!(cyrillic.len(), 1);
        assert_eq!(cyrillic[0].content.chars().count(), 800);
        assert!(cyrillic[0].content.ends_with('…'));
        assert!(std::str::from_utf8(cyrillic[0].content.as_bytes()).is_ok());

        // Web: messages shorter than per-message cap still respect total 4000.
        let chunk = "x".repeat(700);
        let six: Vec<Message> = (0..6)
            .map(|index| stored_message(index, "user", &chunk))
            .collect();
        let trimmed = select_history_messages(Profile::Web, &six);
        assert_eq!(trimmed.len(), 6);
        let total: usize = trimmed.iter().map(|m| m.content.chars().count()).sum();
        assert_eq!(total, 4000);
        // Oldest message is clipped down to the remaining total budget.
        assert_eq!(trimmed[0].content.chars().count(), 500);
        assert!(trimmed[0].content.ends_with('…'));
        assert_eq!(trimmed[5].content, chunk);
    }

    #[test]
    fn eco_keeps_less_history_than_code() {
        let messages: Vec<Message> = (0..12)
            .map(|index| stored_message(index, "user", &format!("сообщение номер {index}")))
            .collect();
        let eco = select_history_messages(Profile::Eco, &messages);
        let code = select_history_messages(Profile::Code, &messages);
        assert_eq!(eco.len(), 6);
        assert_eq!(code.len(), 12);
        assert!(eco.len() < code.len());
        assert_eq!(eco.first().unwrap().content, "сообщение номер 6");
        assert_eq!(eco.last().unwrap().content, "сообщение номер 11");
        assert_eq!(code.first().unwrap().content, "сообщение номер 0");
        assert_eq!(code.last().unwrap().content, "сообщение номер 11");
    }

    #[tokio::test]
    async fn second_turn_in_same_session_sends_prior_history() {
        let harness = Harness::new("session-history");
        let gateway = MockGateway::start(vec![
            MockResponse::sse(sse_content("Первый ответ")),
            MockResponse::sse(sse_content("Второй ответ")),
        ]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();

        for prompt in ["Первый вопрос", "Второй вопрос"] {
            let ctx = AgentContext {
                client: &client,
                storage: &harness.storage,
                jail: Some(&harness.jail),
                session_id: harness.session_id,
                profile: Profile::Code,
                model: "deepseek",
                grants: &mut grants,
                cancellation: None,
            };
            let (result, _, _) = run_collect(ctx, prompt, ApprovalChoice::Deny).await;
            assert!(result.is_ok());
        }

        let requests = gateway.finish();
        assert_eq!(requests.len(), 2);
        let first = request_json(&requests[0]);
        let second = request_json(&requests[1]);

        assert_eq!(first["messages"][0]["role"], "system");
        assert_eq!(second["messages"][0]["role"], "system");
        assert_eq!(
            first["messages"][0]["content"],
            crate::context::segment::static_system_message(Profile::Code).content
        );
        assert_eq!(second["messages"][0]["content"], first["messages"][0]["content"]);
        assert_eq!(first["tools"], second["tools"]);

        let messages = second["messages"].as_array().unwrap();
        let index_of = |role: &str, content: &str| {
            messages
                .iter()
                .position(|m| m["role"] == role && m["content"] == content)
                .unwrap_or_else(|| panic!("missing {role}: {content}"))
        };
        let prior_user = index_of("user", "Первый вопрос");
        let prior_assistant = index_of("assistant", "Первый ответ");
        let new_user = index_of("user", "Второй вопрос");
        assert!(prior_user > 0);
        assert!(prior_user < prior_assistant);
        assert!(prior_assistant < new_user);
        assert_eq!(new_user, messages.len() - 1);
    }

    #[tokio::test]
    async fn loop_guard_stops_after_two_identical_failed_tool_calls() {
        let harness = Harness::new("loop-guard");
        // Model calls read_file on a missing file twice with reordered JSON keys.
        let gateway = MockGateway::start(vec![
            MockResponse::sse(sse_tool_call(
                "call_1",
                "read_file",
                r#"{"path":"missing.txt","start_line":1}"#,
            )),
            MockResponse::sse(sse_tool_call(
                "call_2",
                "read_file",
                r#"{"start_line":1,"path":"missing.txt"}"#,
            )),
        ]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let (result, seen, _) =
            run_collect(
                AgentContext {
                    client: &client,
                    storage: &harness.storage,
                    jail: Some(&harness.jail),
                    session_id: harness.session_id,
                    profile: Profile::Code,
                    model: "deepseek",
                    grants: &mut grants,
                    cancellation: None,
                },
                "прочитай missing.txt",
                ApprovalChoice::Deny,
            )
            .await;
        assert!(result.is_ok());
        assert!(seen.iter().any(|event| matches!(
            event,
            AgentEvent::Done {
                steps: 2,
                stop_reason: TurnStopReason::LoopDetected,
                assistant_message_id: Some(_),
                ..
            }
        )));
        let failed_count = seen
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    AgentEvent::ToolCompleted {
                        status: ToolExecutionStatus::Failed,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(failed_count, 2);
        let requests = gateway.finish();
        assert_eq!(requests.len(), 2);
    }

    #[test]
    fn compact_history_if_needed_summarizes_when_over_seventy_percent() {
        // Eco max_total_chars = 1600, 70% threshold = 1120.
        let messages = vec![
            stored_message(1, "user", &"исправим src/main.rs и README.md ".repeat(15)),
            stored_message(2, "assistant", &"проверил сборку ".repeat(25)),
            stored_message(3, "user", &"теперь обновим тесты ".repeat(15)),
            stored_message(4, "assistant", "Готово, тесты пройдены."),
        ];
        let compacted = compact_history_if_needed(Profile::Eco, &messages);
        assert!(compacted.len() >= 2);
        assert_eq!(compacted[0].role, "system");
        assert!(compacted[0].content.starts_with(CONTEXT_SUMMARY_PREFIX));
        assert!(compacted[0].content.contains("src/main.rs"));
        assert_eq!(
            compacted.last().unwrap().content,
            "Готово, тесты пройдены."
        );
        let total_chars: usize = compacted.iter().map(|m| m.content.chars().count()).sum();
        assert!(total_chars <= 1600, "total_chars={total_chars}");
    }

    #[test]
    fn local_only_messages_are_excluded_from_network_history_and_compaction() {
        let mut local_msg = stored_message(2, "assistant", "SECRET_LOCAL_LISTING_TREE");
        local_msg.local_only = true;
        let messages = vec![
            stored_message(1, "user", "вопрос один"),
            local_msg,
            stored_message(3, "assistant", &"обычный ответ ".repeat(100)),
            stored_message(4, "user", "свежий вопрос"),
        ];

        let selected = select_history_messages(Profile::Code, &messages);
        assert!(selected.iter().all(|m| !m.content.contains("SECRET_LOCAL_LISTING_TREE")));
        assert_eq!(selected.len(), 3);

        let compacted = compact_history_if_needed(Profile::Eco, &messages);
        assert!(compacted.iter().all(|m| !m.content.contains("SECRET_LOCAL_LISTING_TREE")));
    }

    #[tokio::test]
    async fn missing_usage_fallback_counts_tokens_and_clamps_next_max_tokens() {
        let harness = Harness::new("missing-usage-budget");
        std::fs::write(harness.temp.path.join("notes.txt"), "hello world").unwrap();
        let huge_delta = "а".repeat(3000);
        let step1_payload = serde_json::json!({
            "choices": [{
                "delta": {
                    "content": huge_delta,
                    "tool_calls": [{
                        "index": 0,
                        "id": "c1",
                        "type": "function",
                        "function": {
                            "name": "read_file",
                            "arguments": r#"{"path":"notes.txt"}"#,
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        });
        let step1_sse = format!("data: {step1_payload}\n\ndata: [DONE]\n\n");
        let step2_sse = "data: {\"choices\":[{\"delta\":{\"content\":\"done\"},\"finish_reason\":\"stop\"}]}\n\n\
                         data: [DONE]\n\n";
        let gateway = MockGateway::start(vec![
            MockResponse::sse(step1_sse),
            MockResponse::sse(step2_sse),
        ]);
        let client = GatewayClient::new(gateway.base_url.clone(), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        let (tx, mut rx) = mpsc::channel(32);
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };
        run_agent_turn_with_budget(ctx, "прочитай notes.txt", TokenBudget::Economy, tx)
            .await
            .unwrap();

        let mut saw_fallback_usage = false;
        while let Ok(event) = rx.try_recv() {
            if let AgentEvent::Usage(u) = event
                && u.total_tokens >= 1000
            {
                saw_fallback_usage = true;
            }
        }
        assert!(saw_fallback_usage, "expected conservative fallback usage event");
        let requests = gateway.finish();
        assert_eq!(requests.len(), 2);
        let req2 = request_json(&requests[1]);
        let clamped_max = req2["max_tokens"].as_u64().unwrap();
        assert!(clamped_max <= 1024);
    }

    #[tokio::test]
    async fn stalled_sse_cancels_promptly_and_attaches_partial_checkpoints() {
        use std::io::Write as _;

        let harness = Harness::new("stalled-sse-cancel");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop_server = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = std::sync::Arc::clone(&stop_server);
        let server_thread = thread::spawn(move || {
            // Step 1: request write_file
            let (mut s1, _) = listener.accept().unwrap();
            let _ = read_request(&mut s1);
            let sse1 = concat!(
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"w1\",\"type\":\"function\",\"function\":{\"name\":\"write_file\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\",\\\"content\\\":\\\"hello\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: [DONE]\n\n"
            );
            write_response(&mut s1, &MockResponse::sse(sse1.to_owned()));

            // Step 2: send SSE headers and stall without sending [DONE]
            let (mut s2, _) = listener.accept().unwrap();
            let _ = read_request(&mut s2);
            let _ = s2.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
            );
            let _ = s2.flush();
            while !stop_flag.load(std::sync::atomic::Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(20));
            }
        });

        let client = GatewayClient::new(format!("http://{addr}/v1"), sample_key()).unwrap();
        let cancellation = Cancellation::new();
        let cancel_trigger = cancellation.clone();
        let mut grants = SessionGrants::new();
        let (tx, mut rx) = mpsc::channel(64);
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: Some(cancellation),
        };

        let driver = tokio::spawn(async move {
            let mut saw_cancelled = false;
            while let Some(event) = rx.recv().await {
                match event {
                    AgentEvent::ApprovalRequired { reply, .. } => {
                        let _ = reply.send(ApprovalChoice::ApproveOnce);
                    }
                    AgentEvent::ToolCompleted { .. } => {
                        let trigger = cancel_trigger.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            trigger.cancel();
                        });
                    }
                    AgentEvent::Cancelled => saw_cancelled = true,
                    _ => {}
                }
            }
            saw_cancelled
        });

        let started = std::time::Instant::now();
        let res = run_agent_turn_with_options(
            ctx,
            "создай файл a.txt с текстом hello",
            TurnOptions::default(),
            tx,
        )
        .await;
        let elapsed = started.elapsed();
        stop_server.store(true, std::sync::atomic::Ordering::SeqCst);
        server_thread.join().unwrap();
        let saw_cancelled = driver.await.unwrap();

        assert!(res.is_ok());
        assert!(saw_cancelled, "expected Cancelled event");
        assert!(elapsed < Duration::from_secs(2), "cancel took {elapsed:?}");

        let checkpoints = harness.storage.list_checkpoints(harness.session_id).unwrap();
        assert_eq!(checkpoints.len(), 1);
        let msg_id = checkpoints[0]
            .message_id
            .expect("checkpoint must be attached to interrupted assistant message");
        let msg = harness.storage.get_message(msg_id).unwrap().unwrap();
        assert!(msg.content.contains("Операция прервана"));
    }

    #[tokio::test]
    async fn seal_compaction_keeps_consent_valid_and_recomputes_prompt_estimate() {
        let harness = Harness::new("seal-consent");
        // Seed two multi-line files under TokenBudget::Balanced (20k window, Conserve=14k, Seal=17k):
        // after step 1 (~10k tokens + base), request #2 stays under Budget and Conserve;
        // after step 2 (~7k tokens added), `entries` (len=4 > 2) crosses Pressure::Seal (>=17k)
        // and drops step 1's batch so request #3 shrinks and completes cleanly.
        let big_payload: String = (0..250)
            .map(|i| format!("line-{i:03}: {}\n", "alpha ".repeat(18)))
            .collect();
        let mid_payload: String = (0..180)
            .map(|i| format!("mid-{i:03}: {}\n", "bravo ".repeat(16)))
            .collect();
        std::fs::write(harness.temp.path.join("big.txt"), &big_payload).unwrap();
        std::fs::write(harness.temp.path.join("mid.txt"), &mid_payload).unwrap();
        let step1_sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"r1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"big.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":10,\"total_tokens\":110}}\n\n",
            "data: [DONE]\n\n"
        );
        let step2_sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"r2\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"mid.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":10,\"total_tokens\":110}}\n\n",
            "data: [DONE]\n\n"
        );
        let step3_sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"готово\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":5,\"total_tokens\":105}}\n\n",
            "data: [DONE]\n\n"
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = std::sync::Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let responses = [step1_sse, step2_sse, step3_sse];
            let mut reqs = Vec::new();
            listener.set_nonblocking(true).unwrap();
            let start = std::time::Instant::now();
            let mut idx = 0usize;
            while idx < responses.len()
                && !stop_bg.load(std::sync::atomic::Ordering::SeqCst)
                && start.elapsed() < Duration::from_secs(10)
            {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let req = read_request(&mut stream);
                        write_response(&mut stream, &MockResponse::sse(responses[idx].to_owned()));
                        reqs.push(req);
                        idx += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            reqs
        });
        let client = GatewayClient::new(format!("http://{addr}/v1"), sample_key()).unwrap();
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Read, "*");
        let ctx = AgentContext {
            client: &client,
            storage: &harness.storage,
            jail: Some(&harness.jail),
            session_id: harness.session_id,
            profile: Profile::Code,
            model: "deepseek",
            grants: &mut grants,
            cancellation: None,
        };
        let (tx, mut rx) = mpsc::channel(64);
        let options = TurnOptions {
            budget: TokenBudget::Balanced,
            ..TurnOptions::default()
        };
        let res = tokio::time::timeout(
            Duration::from_secs(10),
            run_agent_turn_with_options(ctx, "прочитай файлы", options, tx),
        )
        .await
        .expect("Seal regression test timed out");
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let requests = handle.join().unwrap();
        assert!(
            res.is_ok(),
            "Seal compaction must not fail with consent generation mismatch: {res:?}"
        );
        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        assert_eq!(
            requests.len(),
            3,
            "expected 3 gateway requests across Seal, got {}; events={events:?}",
            requests.len()
        );
        assert!(
            requests[2].len() < requests[1].len(),
            "expected post-Seal request to shrink: {} vs {}",
            requests[2].len(),
            requests[1].len()
        );
        assert!(
            !requests[2].contains("line-000: alpha"),
            "expected Seal to drop step 1 tool batch before request #3"
        );
        assert!(
            requests[2].contains("mid-000: bravo"),
            "expected Seal to keep recent step 2 tool batch in request #3"
        );
        assert!(
            events.iter().any(|ev| matches!(ev, AgentEvent::Done { .. })),
            "turn must complete cleanly after Seal: {events:?}"
        );
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn revoked_consent_before_dispatch_sends_zero_http_requests() {
        let harness = Harness::new("dispatch-gate-revoke");
        let rules = "# Rules\nAlways keep diffs minimal.\n";
        let rules_dir = harness.temp.path.join(".hubneuro");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(rules_dir.join("rules.md"), rules).unwrap();
        let folder = crate::memory::normalize_folder_id(harness.jail.root());
        let sha = sha256_hex(rules.as_bytes());
        harness
            .storage
            .grant_project_skill_consent(&folder, crate::context::CONSENT_SOURCE_RULES, &sha)
            .unwrap();
        let grants = SessionGrants::new();
        let inv = collect_context_with_options(
            &harness.storage,
            Some(&harness.jail),
            None,
            harness.session_id,
            Profile::Code,
            TaskRoute::CodeEdit,
            "привет",
            false,
            false,
            &Pick::Auto,
            &std::collections::BTreeSet::new(),
            &grants,
            1,
        )
        .unwrap();
        assert_eq!(inv.approved_count, 1);
        let stamp = crate::context::ConsentStamp::from_inventory(
            Some(&harness.jail),
            hubneuro_skills::AUDIT_POLICY_REV,
            inv.consent_generation,
            &inv,
        );
        // Simulate concurrent CLI revoke between prepare and first transport poll.
        assert!(
            harness
                .storage
                .revoke_source(&folder, crate::context::CONSENT_SOURCE_RULES)
                .unwrap()
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = GatewayClient::new(format!("http://{addr}/v1"), sample_key()).unwrap();
        let route = route_for_base_url(client.base_url(), "deepseek", Api::ChatCompletions).unwrap();
        let msg = ChatMessage::user("привет");
        let src = [MessageSpanSource::plain(
            msg.clone(),
            crate::context::cost::SourceOwnerKey {
                kind: 9,
                scope: "test".to_owned(),
                id: "m0".to_owned(),
                revision: "1".to_owned(),
                occurrence: 0,
            },
            crate::context::cost::Bucket::Request,
            Some(crate::context::cost::ProtectedReason::RequestPayload),
        )];
        let prepared = prepare_chat_with_sources(PrepareChatParams {
            route: route.clone(),
            model: "deepseek",
            messages: &src,
            temperature: None,
            max_tokens: Some(64),
            tools: None,
            draft_epoch: 1,
            consent: stamp.approved,
            folder_generation: inv.consent_generation,
            input_count: crate::context::cost::Count::Estimate(crate::ledger::Tokens(16)),
            output_cap: Some(crate::ledger::Tokens(64)),
            tariff: None,
            quote_valid_until: Some(std::time::Instant::now() + Duration::from_secs(60)),
        })
        .unwrap();
        let live_body = serialize_chat_request(&ChatRequest::new("deepseek", vec![msg]).with_max_tokens(64)).unwrap();
        let live_schemas = schemas_digest(None).unwrap();
        let live = build_live_stamp(
            u64::from(inv.segment),
            &route,
            stamp.approved,
            live_schemas,
            &live_body,
            None,
            inv.consent_generation,
            std::time::Instant::now(),
        );
        let authorized = authorize_chat(prepared, &live).unwrap();
        let mut acct = crate::runtime::accounting::TurnAccounting::new(
            1,
            std::sync::Arc::new(crate::ledger::TurnBudgets::default()),
        );
        let charge = acct.next_charge_id(0).unwrap();
        let reserved = acct
            .reserve(
                charge,
                crate::ledger::Owner::Root,
                crate::ledger::Tokens(80),
                None,
                None,
            )
            .unwrap();
        let mut flight = acct.begin_io(reserved).unwrap();
        let tree = AttemptTree::shared(tokio::time::Instant::now() + Duration::from_secs(30));

        let err = client
            .dispatch_chat_gated(authorized, &mut flight, || {
                evaluate_agent_dispatch_gate(
                    &harness.storage,
                    Some(&harness.jail),
                    None,
                    &inv,
                    &stamp,
                    &tree,
                    &route,
                    None,
                )
            })
            .await
            .err()
            .expect("revoked consent must deny dispatch before first poll");
        assert_eq!(err.delivery, crate::attempt::Delivery::NotSent);
        assert!(!flight.was_dispatched());
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "revoked consent must trigger zero TCP/HTTP requests"
        );
    }

    #[cfg(windows)]
    #[test]
    fn external_rules_fail_closed_before_dispatch_on_windows() {
        let harness = Harness::new("dispatch-gate-win");
        let rules = "# Rules\nAlways keep diffs minimal.\n";
        let rules_dir = harness.temp.path.join(".hubneuro");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(rules_dir.join("rules.md"), rules).unwrap();
        let folder = crate::memory::normalize_folder_id(harness.jail.root());
        let sha = sha256_hex(rules.as_bytes());
        harness
            .storage
            .grant_project_skill_consent(&folder, crate::context::CONSENT_SOURCE_RULES, &sha)
            .unwrap();
        let grants = SessionGrants::new();
        let inv = collect_context_with_options(
            &harness.storage,
            Some(&harness.jail),
            None,
            harness.session_id,
            Profile::Code,
            TaskRoute::CodeEdit,
            "привет",
            false,
            false,
            &Pick::Auto,
            &std::collections::BTreeSet::new(),
            &grants,
            1,
        )
        .unwrap();
        assert_eq!(inv.approved_count, 0);
        assert!(inv.approved_payloads.is_empty());
        assert!(
            inv.items.iter().any(|item| item
                .findings
                .iter()
                .any(|finding| finding.rule == "unsupported_guarantee")),
            "Windows must fail closed with unsupported_guarantee: {:?}",
            inv.items
        );
    }

    #[test]
    fn dispatch_gate_rechecks_cancel_deadline_and_permit_target_under_guard() {
        let harness = Harness::new_file("dispatch-gate-permit");
        let grants = SessionGrants::new();
        let inv = collect_context_with_options(
            &harness.storage,
            Some(&harness.jail),
            None,
            harness.session_id,
            Profile::Code,
            TaskRoute::CodeEdit,
            "привет",
            false,
            false,
            &Pick::Auto,
            &std::collections::BTreeSet::new(),
            &grants,
            1,
        )
        .unwrap();
        let stamp = crate::context::ConsentStamp::from_inventory(
            Some(&harness.jail),
            hubneuro_skills::AUDIT_POLICY_REV,
            inv.consent_generation,
            &inv,
        );
        let active_route =
            route_for_base_url("http://127.0.0.1:9/v1", "deepseek", Api::ChatCompletions).unwrap();
        let good_model = crate::attempt::ModelKey::direct(
            &active_route.origin,
            &active_route.deployment,
            &active_route.model,
        );
        let wrong_model = crate::attempt::ModelKey::direct(
            &active_route.origin,
            &active_route.deployment,
            "other-model",
        );
        let now = tokio::time::Instant::now();
        let tree = AttemptTree::shared(now + Duration::from_secs(30));

        // 1. Mismatched permit target is denied before acquiring/polling transport.
        let wrong_permit = tree
            .lock()
            .unwrap()
            .claim(Extra::Retry, wrong_model, now)
            .unwrap();
        let wrong_pending = (wrong_permit, now);
        assert!(matches!(
            evaluate_agent_dispatch_gate(
                &harness.storage,
                Some(&harness.jail),
                None,
                &inv,
                &stamp,
                &tree,
                &active_route,
                Some(&wrong_pending),
            ),
            GatePoll::Denied(ref failure) if failure.delivery == crate::attempt::Delivery::NotSent
        ));

        // 2. Cancelled token is denied under guard.
        let cancel = Cancellation::new();
        cancel.cancel();
        assert!(matches!(
            evaluate_agent_dispatch_gate(
                &harness.storage,
                Some(&harness.jail),
                Some(&cancel),
                &inv,
                &stamp,
                &tree,
                &active_route,
                None,
            ),
            GatePoll::Denied(ref failure) if failure.delivery == crate::attempt::Delivery::NotSent
        ));

        // 3. Expired retry deadline is denied under guard.
        let expired_tree = AttemptTree::shared(now + Duration::from_millis(50));
        let expiring_permit = expired_tree
            .lock()
            .unwrap()
            .claim(Extra::Retry, good_model.clone(), now)
            .unwrap();
        std::thread::sleep(Duration::from_millis(60));
        let expiring_pending = (expiring_permit, now);
        match evaluate_agent_dispatch_gate(
            &harness.storage,
            Some(&harness.jail),
            None,
            &inv,
            &stamp,
            &expired_tree,
            &active_route,
            Some(&expiring_pending),
        ) {
            GatePoll::Denied(ref failure) => {
                assert_eq!(failure.delivery, crate::attempt::Delivery::NotSent);
            }
            GatePoll::Busy => panic!("unexpected GatePoll::Busy under dispatch gate"),
            GatePoll::Ready { .. } => panic!("unexpected GatePoll::Ready for expired deadline"),
        }

        // 4. Matching permit target + live deadline + uncancelled passes.
        let ok_permit = tree
            .lock()
            .unwrap()
            .claim(Extra::Retry, good_model, now)
            .unwrap();
        let ok_pending = (ok_permit, now);
        assert!(matches!(
            evaluate_agent_dispatch_gate(
                &harness.storage,
                Some(&harness.jail),
                None,
                &inv,
                &stamp,
                &tree,
                &active_route,
                Some(&ok_pending),
            ),
            GatePoll::Ready { .. }
        ));
    }
}
