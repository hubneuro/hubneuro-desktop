use hubneuro_skills::{SkillMode, SkillRegistry, format_skills_context};
use tokio::sync::{mpsc, oneshot};

use crate::gateway::{
    ChatEvent, ChatMessage, ChatRequest, GatewayClient, GatewayError, ToolCall, next_chat_event,
};
use crate::governor::{
    MAX_GATEWAY_OUTPUT_TOKENS, QuotaZone, evaluate_quota_governor,
};
use crate::memory::{format_memory_tail, normalize_folder_id, select_relevant_memories};
use crate::prewalk::{PrewalkPhase, PrewalkPlan, extract_mentioned_files, should_use_prewalk};
use crate::profiles::{Profile, system_prompt};
use crate::project_map::{MapLimits, build_file_list_response, build_project_map};
use crate::quota::{LiveQuotaSnapshot, QuotaHeaders, is_hubneuro_default_endpoint};
use crate::router::{TaskRoute, UserMode, detect_route};
use crate::security::{SessionGrants, ToolKind, WorkspaceJail, redact_secrets, sha256_hex};
use crate::storage::{Message, NewToolCall, Storage};
use crate::task_state::{
    CompletionStatus, TaskPhase, TaskStateRecord, compute_completion_status,
};
use crate::tools::{
    ApprovalRequest, CODE_MAX_READ_LINES, Cancellation, DiffPayload, ECO_MAX_READ_LINES,
    ToolContext, ToolError, ToolName, ToolOutcome, ToolOutput, ToolPack,
    execute_tool_json_for_pack, read_file_digest, tool_definitions_for,
};
use crate::verify::{VerificationOutcome, verify_changes};

/// Maximum characters kept for older tool outputs in `Eco` requests.
pub const ECO_TOOL_OUTPUT_CHARS: usize = 400;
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
    Usage(crate::gateway::Usage),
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
}

impl ToolExec<'_> {
    async fn run(
        &self,
        grants: &SessionGrants,
        call: &ToolCall,
        expected_sha256: Option<&str>,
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
        .with_eco_mode(self.eco_mode);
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

    if is_cancelled(&ctx.cancellation) {
        let _ = events.send(AgentEvent::Cancelled).await;
        return Ok(());
    }

    let route = detect_route(options.user_mode, prompt, ctx.jail.is_some());
    let effective_profile = if options.force_write_tools {
        ctx.profile
    } else {
        match route {
            TaskRoute::FolderOverview | TaskRoute::FileList => Profile::Eco,
            _ => ctx.profile,
        }
    };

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

    let tool_pack = select_tool_pack(ctx.jail.is_some(), route, options.force_write_tools);
    let tools = tool_definitions_for(tool_pack);
    let dynamic_tail = build_dynamic_tail(
        effective_profile,
        route,
        ctx.session_id,
        ctx.storage,
        ctx.jail,
        ctx.grants,
        prompt,
        options.auto_memory_enabled,
        options.force_write_tools,
        options.forced_skill_id.as_deref(),
    );
    let mut entries: Vec<HistoryEntry> = vec![HistoryEntry {
        message: ChatMessage::user(prompt),
        tool_step: None,
    }];
    let change_set_id = next_change_set_id(ctx.session_id);
    let mut checkpoint_ids: Vec<i64> = Vec::new();
    let mut changed_files: Vec<String> = Vec::new();
    let mut verify_passed_after_last_write = false;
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
    let mut prewalk_plan: Option<(PrewalkPlan, Vec<String>)> = if ctx.jail.is_some()
        && should_use_prewalk(effective_profile, route, prompt, &plan.effective_model)
    {
        let labels = extract_mentioned_files(prompt);
        let prewalk = PrewalkPlan::new(prompt, Vec::new(), &plan.effective_model);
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
    let mut mid_turn_hard_stop: Option<GatewayError> = None;
    let mut used_tokens: u32 = 0;
    let mut step_count: u32 = 0;
    let mut last_failed_signature: Option<(String, String)> = None;
    let mut read_cache = TurnReadCache::default();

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

        let messages = build_messages(effective_profile, &prior_history, &dynamic_tail, &entries);
        let mut request = ChatRequest::new(&plan.effective_model, messages);
        if !tools.is_empty() {
            request = request.with_tools(tools.clone());
        }

        let prompt_est = est_prompt_tokens(&request);
        let model_max_out = live_quota
            .model_meta(&plan.effective_model)
            .and_then(|meta| meta.max_output_tokens)
            .filter(|&v| v > 0)
            .unwrap_or(MAX_GATEWAY_OUTPUT_TOKENS)
            .min(MAX_GATEWAY_OUTPUT_TOKENS);
        if let Some(limit) = turn_token_limit {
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
        } else {
            let cap = plan
                .max_response_tokens
                .unwrap_or(model_max_out)
                .min(model_max_out);
            request = request.with_max_tokens(cap);
        }

        let stream_res = tokio::select! {
            biased;
            _ = wait_for_cancel(ctx.cancellation.as_ref()) => {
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
            res = ctx.client.stream_chat(&request) => res,
        };
        let mut stream = match stream_res {
            Ok(stream) => stream,
            Err(err) => {
                persist_interrupted_checkpoints(
                    ctx.storage,
                    ctx.session_id,
                    "",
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

        let mut text = String::new();
        let mut tool_calls: Vec<ToolCall> = Vec::new();
        let mut stream_error: Option<GatewayError> = None;
        let mut saw_usage = false;
        let mut saw_length_finish = false;
        loop {
            let next_item = tokio::select! {
                biased;
                _ = wait_for_cancel(ctx.cancellation.as_ref()) => {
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
                item = next_chat_event(&mut stream) => item,
            };
            let Some(item) = next_item else {
                break;
            };
            match item {
                Ok(ChatEvent::QuotaHeaders(headers)) => {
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
                    plan.tight_tool_limits = plan.tight_tool_limits || updated.tight_tool_limits;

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
                Ok(ChatEvent::Delta(delta)) => {
                    text.push_str(&delta);
                    if events.send(AgentEvent::TextDelta(delta)).await.is_err() {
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
                Ok(ChatEvent::ResponseModel(model)) => {
                    let _ = events.send(AgentEvent::ResponseModel(model)).await;
                }
                Ok(ChatEvent::FinishReason(reason)) => {
                    if reason == "length" {
                        saw_length_finish = true;
                    }
                }
                Ok(ChatEvent::ToolCalls(calls)) => tool_calls.extend(calls),
                Ok(ChatEvent::Usage(usage)) => {
                    let step_total = if usage.total_tokens > 0 {
                        usage.total_tokens
                    } else {
                        usage.prompt_tokens.saturating_add(usage.completion_tokens)
                    };
                    if step_total > 0 {
                        saw_usage = true;
                        used_tokens = used_tokens.saturating_add(step_total);
                    }
                    let _ = events.send(AgentEvent::Usage(usage)).await;
                }
                Ok(ChatEvent::Done) => break,
                Err(err) => {
                    stream_error = Some(err);
                    break;
                }
            }
        }
        if let Some(err) = stream_error {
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
            let _ = events
                .send(AgentEvent::Usage(crate::gateway::Usage {
                    prompt_tokens: prompt_est,
                    completion_tokens: completion_est,
                    total_tokens: total_est,
                    cached_tokens: 0,
                    prompt_cache_hit_tokens: 0,
                }))
                .await;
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
        if tool_calls.is_empty() || tools.is_empty() {
            if !changed_files.is_empty()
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

                let outcome = verify_changes(
                    jail,
                    ctx.storage,
                    ctx.session_id,
                    step_id,
                    effective_profile,
                    ctx.grants,
                    &changed_files,
                    ctx.cancellation.as_ref(),
                )
                .await;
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

                match outcome {
                    VerificationOutcome::Passed { summary } => {
                        verify_passed_after_last_write = true;
                        verify_failed = false;
                        last_verify_summary = Some(summary);
                        last_verify_cmd = None;
                        if let Some((prewalk, labels)) = prewalk_plan.as_mut() {
                            let _ = prewalk.complete();
                            let _ = events
                                .send(AgentEvent::PlanUpdated {
                                    entries: build_prewalk_entries(labels, prewalk.phase, false),
                                })
                                .await;
                        }
                    }
                    VerificationOutcome::SkippedUnapproved {
                        suggested_command,
                        reason,
                    } => {
                        verify_passed_after_last_write = false;
                        verify_failed = false;
                        last_verify_summary = Some(reason);
                        last_verify_cmd = Some(suggested_command);
                        if let Some((prewalk, labels)) = prewalk_plan.as_mut() {
                            let _ = prewalk.complete();
                            let _ = events
                                .send(AgentEvent::PlanUpdated {
                                    entries: build_prewalk_entries(labels, prewalk.phase, false),
                                })
                                .await;
                        }
                    }
                    VerificationOutcome::NotNeeded => {
                        verify_passed_after_last_write = false;
                        verify_failed = false;
                        if let Some((prewalk, labels)) = prewalk_plan.as_mut() {
                            let _ = prewalk.complete();
                            let _ = events
                                .send(AgentEvent::PlanUpdated {
                                    entries: build_prewalk_entries(labels, prewalk.phase, false),
                                })
                                .await;
                        }
                    }
                    VerificationOutcome::Failed {
                        summary,
                        diagnostics,
                        signature,
                    } => {
                        verify_passed_after_last_write = false;
                        verify_failed = true;
                        last_verify_summary = Some(summary.clone());
                        last_verify_cmd = None;
                        let same_failure = last_verify_signature.as_deref() == Some(signature.as_str());
                        let has_budget =
                            turn_token_limit.is_none_or(|limit| used_tokens < limit);
                        if !same_failure && repair_attempts < max_repairs && step_count < max_steps && has_budget {
                            repair_attempts += 1;
                            last_verify_signature = Some(signature);
                            let repair_msg = format!(
                                "Автопроверка нашла ошибку ({summary}):\n{}\nИсправь ошибку и кратко подтверди готовность.",
                                compact_tool_output(&diagnostics, 1_200)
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
                    }
                }
            }

            let status = compute_completion_status(
                !changed_files.is_empty(),
                verify_passed_after_last_write,
                verify_failed,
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
                    let call_id = if call.id.trim().is_empty() {
                        format!("step-{step_id}-{}", call_index + 1)
                    } else {
                        call.id.clone()
                    };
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
                    if call.name != "web_fetch" {
                        let reason = "Без выбранной папки доступен только инструмент web_fetch."
                            .to_owned();
                        record_call(
                            ctx.storage,
                            ctx.session_id,
                            step_id,
                            call,
                            "denied",
                            Some(&reason),
                            Some(&reason),
                        );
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
                                reason,
                            ),
                            tool_step: Some(step_id),
                        });
                        continue;
                    }
                    let parsed_url = serde_json::from_str::<serde_json::Value>(&call.arguments)
                        .ok()
                        .and_then(|v| v.get("url").and_then(serde_json::Value::as_str).map(str::to_owned));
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
                        &crate::web_fetch::WebFetchConfig::default(),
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
            let call_id = if call.id.trim().is_empty() {
                format!("step-{step_id}-{}", call_index + 1)
            } else {
                call.id.clone()
            };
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

            let read_meta = if call.name == "read_file" && tool_pack.allows(ToolName::ReadFile) {
                prepare_read_cache_lookup(&exec, ctx.grants, &call.arguments)
            } else {
                None
            };
            let active_steps: std::collections::HashSet<i64> = entries
                .iter()
                .filter_map(|entry| entry.tool_step)
                .collect();
            let resolution = if let Some((rel, sha, req_start, req_end)) = &read_meta
                && let Some(cached) =
                    read_cache.find_covered(rel, sha, *req_start, *req_end, &active_steps)
            {
                CallResolution::Completed(ToolOutput {
                    text: format!(
                        "unchanged ({} lines {}-{} already supplied in step {})",
                        cached.rel_path, cached.start_line, cached.end_line, cached.step_id
                    ),
                    checkpoint_id: None,
                    truncated: false,
                    diff: None,
                    failed: false,
                })
            } else {
                resolve_tool_call(&exec, ctx.grants, call, &call_id, &events).await
            };
            match resolution {
                CallResolution::Cancelled => {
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
                    let raw = output.text;
                    let compacted = (effective_profile == Profile::Eco)
                        .then(|| compact_tool_output(&raw, ECO_TOOL_OUTPUT_CHARS));
                    let db_status = if is_failed { "error" } else { "completed" };
                    let model_was_compacted = compacted
                        .as_ref()
                        .is_some_and(|c| c.len() != raw.len());
                    if call.name == "write_file" || call.name == "apply_patch" {
                        if let Some(diff) = output.diff.as_ref() {
                            read_cache.invalidate_file(&diff.path);
                        } else {
                            read_cache.invalidate_file(&target);
                        }
                    } else if call.name == "run_command" {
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
                        let edited_path = output
                            .diff
                            .as_ref()
                            .map(|d| d.path.as_str())
                            .unwrap_or(&target);
                        let normalized = edited_path.replace('\\', "/");
                        let normalized = normalized.trim_start_matches("./").to_owned();
                        if !normalized.is_empty() && !changed_files.contains(&normalized) {
                            changed_files.push(normalized);
                        }
                        verify_passed_after_last_write = false;
                        verify_failed = false;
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
                        let signature = normalize_tool_signature(&call.name, &call.arguments);
                        if last_failed_signature.as_ref() == Some(&signature) {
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
                        last_failed_signature = Some(signature);
                    } else {
                        last_failed_signature = None;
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
                    let signature = normalize_tool_signature(&call.name, &call.arguments);
                    if last_failed_signature.as_ref() == Some(&signature) {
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
                    last_failed_signature = Some(signature);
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
                    let signature = normalize_tool_signature(&call.name, &call.arguments);
                    if last_failed_signature.as_ref() == Some(&signature) {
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
                    last_failed_signature = Some(signature);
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

async fn resolve_tool_call(
    exec: &ToolExec<'_>,
    grants: &mut SessionGrants,
    call: &ToolCall,
    call_id: &str,
    events: &mpsc::Sender<AgentEvent>,
) -> CallResolution {
    match exec.run(grants, call, None).await {
        Err(ToolError::CommandCancelled) => CallResolution::Cancelled,
        Err(ToolError::Denied(reason)) => CallResolution::Denied(redact_secrets(&reason)),
        Err(err) => CallResolution::Failed(redact_secrets(&err.to_string())),
        Ok(ToolOutcome::Completed(output)) => CallResolution::Completed(output),
        Ok(ToolOutcome::ApprovalRequired(request)) => {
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
            if events.send(event).await.is_err() {
                return CallResolution::Cancelled;
            }
            let choice = tokio::select! {
                biased;
                _ = wait_for_cancel(exec.cancellation) => return CallResolution::Cancelled,
                res = reply_rx => res.unwrap_or(ApprovalChoice::Deny),
            };
            let result = match choice {
                ApprovalChoice::Deny => {
                    return CallResolution::Denied(format!(
                        "пользователь отклонил вызов {}",
                        call.name
                    ));
                }
                ApprovalChoice::ApproveForSession => {
                    grants.set(request.kind, request.target.clone());
                    exec.run(grants, call, expected_sha.as_deref()).await
                }
                ApprovalChoice::ApproveOnce => {
                    let mut temporary = grants.clone();
                    temporary.set(request.kind, request.target.clone());
                    exec.run(&temporary, call, expected_sha.as_deref()).await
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

fn snapshot_file_sha256(jail: &WorkspaceJail, rel: &str) -> Option<String> {
    let resolved = jail.resolve(rel).ok()?;
    match std::fs::read(&resolved) {
        Ok(bytes) => Some(sha256_hex(&bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(String::new()),
        Err(_) => None,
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
    loop {
        if cancel.is_cancelled() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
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

fn normalize_tool_signature(tool_name: &str, arguments: &str) -> (String, String) {
    let normalized = serde_json::from_str::<serde_json::Value>(arguments)
        .map(|value| canonical_json_string(&value))
        .unwrap_or_else(|_| arguments.trim().to_owned());
    (tool_name.to_owned(), normalized)
}

fn canonical_json_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .filter_map(|key| {
                    let item = map.get(key)?;
                    let encoded_key = serde_json::to_string(key).unwrap_or_default();
                    Some(format!("{encoded_key}:{}", canonical_json_string(item)))
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        serde_json::Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json_string).collect();
            format!("[{}]", parts.join(","))
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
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

fn skill_mode_for(profile: Profile) -> SkillMode {
    match profile {
        Profile::Code => SkillMode::Code,
        Profile::Eco => SkillMode::Eco,
        Profile::Web => SkillMode::Web,
    }
}

fn select_tool_pack(has_workspace: bool, route: TaskRoute, force_write_tools: bool) -> ToolPack {
    if route == TaskRoute::WebResearch && !force_write_tools {
        return ToolPack::Web;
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
        TaskRoute::FileExplanation | TaskRoute::CodeInvestigation => ToolPack::ReadOnly,
        TaskRoute::CodeEdit => ToolPack::Code,
    }
}

const MAX_PROJECT_RULES_BYTES: u64 = 16 * 1024;
const PROJECT_RULES_SOURCE: &str = "rules.md";

fn load_approved_project_rules(storage: &Storage, jail: &WorkspaceJail) -> Option<String> {
    let resolved = jail.resolve(".hubneuro/rules.md").ok()?;
    let meta = std::fs::metadata(&resolved).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_PROJECT_RULES_BYTES {
        return None;
    }
    let bytes = std::fs::read(&resolved).ok()?;
    if bytes.is_empty() || (bytes.len() as u64) > MAX_PROJECT_RULES_BYTES {
        return None;
    }
    let text = String::from_utf8(bytes.clone()).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() || redact_secrets(trimmed) != trimmed {
        return None;
    }
    let digest = sha256_hex(&bytes);
    let folder_id = normalize_folder_id(jail.root());
    let consent = storage
        .get_project_skill_consent(&folder_id, PROJECT_RULES_SOURCE)
        .ok()??;
    if consent.content_sha256 != digest {
        return None;
    }
    Some(format!(
        "Правила проекта (.hubneuro/rules.md, одобрено):\n{trimmed}"
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_dynamic_tail(
    profile: Profile,
    route: TaskRoute,
    session_id: i64,
    storage: &Storage,
    jail: Option<&WorkspaceJail>,
    grants: &SessionGrants,
    prompt: &str,
    auto_memory_enabled: bool,
    force_write_tools: bool,
    forced_skill_id: Option<&str>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if force_write_tools
        && let Ok(Some(task_state)) = storage.get_task_state(session_id)
        && task_state.phase == TaskPhase::Paused
    {
        let files = if task_state.changed_files.is_empty() {
            "нет".to_owned()
        } else {
            task_state.changed_files.join(", ")
        };
        parts.push(format!(
            "Продолжение незавершённой задачи:\nЦель: {}\nУже изменённые файлы: {files}",
            compact_tool_output(&task_state.goal, 200)
        ));
    }
    if !force_write_tools
        && route == TaskRoute::FolderOverview
        && let Some(jail) = jail
    {
        let map = build_project_map(jail, grants, MapLimits::default());
        parts.push(format!(
            "Карта структуры рабочей папки (детерминированный снимок без вызова команд):\n{}\n\n\
             Кратко объясни назначение основных папок и ключевых файлов по этой карте.",
            map.text
        ));
    }
    if route == TaskRoute::CodeEdit && profile == Profile::Code && code_plan_hint_needed(prompt) {
        parts.push(CODE_PLAN_HINT.to_owned());
    }
    if route != TaskRoute::FolderOverview
        && auto_memory_enabled
        && let Some(jail) = jail
    {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
            .unwrap_or(0);
        let memories = select_relevant_memories(storage, jail, prompt, now_secs);
        let rendered = format_memory_tail(&memories);
        if !rendered.is_empty() {
            parts.push(rendered);
        }
    }
    if route != TaskRoute::FolderOverview
        && let Some(jail) = jail
        && let Some(rules) = load_approved_project_rules(storage, jail)
    {
        parts.push(rules);
    }
    if route != TaskRoute::FolderOverview {
        match SkillRegistry::bundled_cached() {
            Ok(registry) => {
                let mode = skill_mode_for(profile);
                let skills = if let Some(forced_id) =
                    forced_skill_id.map(str::trim).filter(|id| !id.is_empty())
                {
                    if let Some(skill) = registry.get(forced_id) {
                        format_skills_context(&[skill], mode.max_context_chars())
                    } else {
                        registry.match_skills_context(mode, prompt)
                    }
                } else {
                    registry.match_skills_context(mode, prompt)
                };
                if !skills.is_empty() {
                    parts.push(skills);
                }
            }
            Err(err) => tracing::warn!(%err, "failed to load bundled skills"),
        }
    }
    parts.join("\n\n")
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

fn build_messages(
    profile: Profile,
    prior_history: &[ChatMessage],
    dynamic_tail: &str,
    entries: &[HistoryEntry],
) -> Vec<ChatMessage> {
    let mut messages = Vec::with_capacity(entries.len() + prior_history.len() + 2);
    messages.push(ChatMessage::system(system_prompt(profile)));
    messages.extend(prior_history.iter().cloned());
    if !dynamic_tail.is_empty() {
        messages.push(ChatMessage::system(dynamic_tail.to_owned()));
    }
    for entry in entries {
        messages.push(entry.message.clone());
    }
    messages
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

fn tool_target(tool_name: &str, arguments_json: &str) -> String {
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

fn code_plan_hint_needed(prompt: &str) -> bool {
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
    use crate::profiles::{ECO_SYSTEM_PROMPT, system_prompt};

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
        let chunk = serde_json::json!({"choices":[{"delta":{"content": text}}]});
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

        let stable = system_prompt(Profile::Code);
        assert_eq!(first["messages"][0]["role"], "system");
        assert_eq!(first["messages"][0]["content"], stable);
        assert_eq!(second["messages"][0]["role"], "system");
        assert_eq!(second["messages"][0]["content"], stable);
        assert_eq!(first["tools"], second["tools"]);
        let tools = first["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 10);
        assert_eq!(tools[0]["function"]["name"], "analyze_csv");
        assert_eq!(tools[1]["function"]["name"], "apply_patch");
        assert_eq!(tools[8]["function"]["name"], "web_fetch");
        assert_eq!(tools[9]["function"]["name"], "write_file");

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
        let stable = system_prompt(Profile::Eco);
        let second_messages = second["messages"].as_array().unwrap();
        let messages = third["messages"].as_array().unwrap();
        assert_eq!(messages[0]["content"], stable);
        assert_eq!(stable, ECO_SYSTEM_PROMPT);
        // Eco compacts each tool output once at insertion so prior messages stay append-only.
        assert_eq!(&messages[..second_messages.len()], second_messages.as_slice());

        // Dynamic tail is a separate system message after the stable prefix and
        // carries at most one matched skill (task-planning, Eco).
        let tail = messages[1]["content"].as_str().unwrap();
        assert_eq!(messages[1]["role"], "system");
        assert!(tail.contains("План и декомпозиция задач"), "tail: {tail}");
        let injected_skills = messages
            .iter()
            .filter_map(|message| message["content"].as_str())
            .filter(|content| content.starts_with("## "))
            .count();
        assert_eq!(injected_skills, 1);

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
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Это учебный проект.\"}}]}\n\n\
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
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Обычный ответ.\"}}]}\n\n\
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
            system_prompt(Profile::Code)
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
        let step2_sse = "data: {\"choices\":[{\"delta\":{\"content\":\"done\"}}]}\n\n\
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
}
