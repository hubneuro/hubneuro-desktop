//! Isolated one-shot read-only micro-subagents with bounded reports and shared budget.

use std::fmt;
use std::fs;
use std::path::Component;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use grep_regex::RegexMatcherBuilder;
use grep_searcher::{BinaryDetection, Searcher, SearcherBuilder, Sink, SinkMatch};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::gateway::{
    ChatAttemptEvent, ChatEvent, ChatMessage, ChatRequest, GatewayClient, GatewayError,
    next_chat_attempt_event,
};
use crate::protocol::request::{
    MessageSpanSource, PrepareChatParams, authorize as authorize_chat, build_live_stamp,
    prepare_chat_with_sources, route_for_base_url, schemas_digest, serialize_chat_request,
};
use crate::protocol::{Api, ChatTerminal};
use crate::runtime::accounting::{MeterMode, SampleOrigin, TurnAccounting, UsageSample};
use crate::governor::QuotaZone;
use crate::ledger::{
    BudgetError, ChargeId, MicroCredits, MicroUsd, NotSentProof, Owner, Tokens,
    TurnBudgets, UsageLedger,
};
use crate::project_map::{ListDirResult, extract_symbol_outline, list_dir as list_dir_impl};
use crate::router::UserMode;
use crate::security::{
    ApprovalDecision, SessionGrants, ToolKind, WorkspaceJail, evaluate_tool_policy,
    normalize_line_endings, redact_secrets,
};
use crate::tools::{CODE_MAX_READ_LINES, Cancellation, ReadFileResult, SearchMatch, SearchResult};

/// Maximum completion tokens allowed for a micro-subagent report.
pub const MICRO_REPORT_MAX_TOKENS: u32 = 800;
/// Maximum number of micro-subagents running concurrently.
pub const MICRO_MAX_CONCURRENT: usize = 2;
/// Minimum total task budget required to spawn a micro-subagent.
pub const MICRO_MIN_TOTAL_BUDGET: u32 = 20_000;
/// Minimum remaining task budget required to spawn a micro-subagent.
pub const MICRO_MIN_REMAINING_TOKENS: u32 = 8_000;
/// Default character ceiling for bounded goal text passed to a micro-subagent.
pub const MICRO_BOUNDED_TEXT_MAX: usize = 512;

const MAX_CONTEXT_LINES_PER_FILE: usize = 120;
const MAX_CONTEXT_TOTAL_CHARS: usize = 8_000;
const MAX_REPORT_SUMMARY_CHARS: usize = 1_600;
const MAX_REPORT_FINDINGS: usize = 12;
const MAX_REPORT_UNCERTAINTIES: usize = 8;

/// Narrow read-only task types permitted for micro-subagents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MicroTask {
    Explore,
    Summarize,
    Verify,
    PlanSlice,
}

impl MicroTask {
    pub fn as_str(self) -> &'static str {
        match self {
            MicroTask::Explore => "explore",
            MicroTask::Summarize => "summarize",
            MicroTask::Verify => "verify",
            MicroTask::PlanSlice => "plan_slice",
        }
    }

    pub fn label_ru(self) -> &'static str {
        match self {
            MicroTask::Explore => "Разведка файлов",
            MicroTask::Summarize => "Краткая сводка",
            MicroTask::Verify => "Проверка гипотезы",
            MicroTask::PlanSlice => "План участка",
        }
    }
}

/// Errors produced by micro-subagent validation, gating, or execution.
#[derive(Debug, thiserror::Error)]
pub enum MicroError {
    #[error("недопустимые входные данные микрозадачи: {0}")]
    InvalidInput(String),
    #[error("в тексте микрозадачи обнаружены секретные данные")]
    SecretRejected,
    #[error("доступ к файлу запрещён: {0}")]
    AccessDenied(String),
    #[error("запуск вспомогательной задачи запрещён текущей политикой квоты")]
    PolicyBlocked,
    #[error("достигнут лимит одновременных вспомогательных задач ({MICRO_MAX_CONCURRENT})")]
    ConcurrencyLimitReached,
    #[error(transparent)]
    Budget(#[from] BudgetError),
    #[error(transparent)]
    Gateway(#[from] GatewayError),
    #[error("вспомогательная задача отменена")]
    Cancelled,
    #[error("ошибка чтения файла: {0}")]
    Io(#[from] std::io::Error),
}

/// Validated non-empty, secret-free text bounded by `MAX` Unicode scalar values.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BoundedText<const MAX: usize>(String);

impl<const MAX: usize> BoundedText<MAX> {
    pub fn new(raw: &str) -> Result<Self, MicroError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(MicroError::InvalidInput("текст не должен быть пустым".to_owned()));
        }
        let char_count = trimmed.chars().count();
        if char_count > MAX {
            return Err(MicroError::InvalidInput(format!(
                "длина текста {char_count} превышает лимит {MAX}"
            )));
        }
        if redact_secrets(trimmed) != trimmed {
            return Err(MicroError::SecretRejected);
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

impl<const MAX: usize> fmt::Display for BoundedText<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Relative workspace file identifier verified through [`WorkspaceJail`] and
/// read policy before construction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ScopedFileId(String);

impl ScopedFileId {
    pub fn new(
        jail: &WorkspaceJail,
        grants: &SessionGrants,
        rel_path: &str,
    ) -> Result<Self, MicroError> {
        let trimmed = rel_path.trim();
        if trimmed.is_empty() {
            return Err(MicroError::InvalidInput("путь к файлу не должен быть пустым".to_owned()));
        }
        if let ApprovalDecision::Deny(reason) =
            evaluate_tool_policy(ToolKind::Read, trimmed, grants)
        {
            return Err(MicroError::AccessDenied(reason));
        }
        let resolved = jail
            .resolve(trimmed)
            .map_err(|err| MicroError::AccessDenied(err.to_string()))?;
        let rel = relative_slash_path(jail.root(), &resolved)?;
        if let ApprovalDecision::Deny(reason) = evaluate_tool_policy(ToolKind::Read, &rel, grants) {
            return Err(MicroError::AccessDenied(reason));
        }
        Ok(Self(rel))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Strictly read-only workspace facet for micro-subagents.
///
/// Physically exposes only four inspection operations (`list`, `read_range`,
/// `search`, `outline`) with no write, patch, shell, database, or parent chat access.
#[derive(Debug, Clone)]
pub struct ReadOnlyWorkspaceAccess {
    jail: WorkspaceJail,
    grants: SessionGrants,
}

impl ReadOnlyWorkspaceAccess {
    pub fn new(jail: WorkspaceJail, grants: SessionGrants) -> Self {
        Self { jail, grants }
    }

    pub fn jail(&self) -> &WorkspaceJail {
        &self.jail
    }

    pub fn grants(&self) -> &SessionGrants {
        &self.grants
    }

    /// Lists entries in a workspace directory without spawning a shell.
    pub fn list(
        &self,
        rel_dir: Option<&str>,
        max_entries: usize,
    ) -> Result<ListDirResult, MicroError> {
        list_dir_impl(&self.jail, &self.grants, rel_dir, max_entries.clamp(1, 200))
            .map_err(MicroError::AccessDenied)
    }

    /// Reads a bounded line slice from a pre-validated [`ScopedFileId`].
    pub fn read_range(
        &self,
        file: &ScopedFileId,
        start_line: usize,
        max_lines: usize,
    ) -> Result<ReadFileResult, MicroError> {
        if start_line == 0 {
            return Err(MicroError::InvalidInput(
                "start_line должен быть >= 1".to_owned(),
            ));
        }
        let limit = max_lines.clamp(1, CODE_MAX_READ_LINES);
        let resolved = self
            .jail
            .resolve(file.as_str())
            .map_err(|err| MicroError::AccessDenied(err.to_string()))?;
        let meta = fs::metadata(&resolved)?;
        if !meta.is_file() {
            return Err(MicroError::AccessDenied(format!(
                "не является обычным файлом: {}",
                file.as_str()
            )));
        }
        let bytes = fs::read(&resolved)?;
        let rev: String = crate::security::sha256_hex(&bytes).chars().take(8).collect();
        let raw = String::from_utf8(bytes).map_err(|_| {
            MicroError::InvalidInput(format!("файл не в кодировке UTF-8: {}", file.as_str()))
        })?;
        let normalized = normalize_line_endings(&raw);
        let all_lines: Vec<&str> = if normalized.is_empty() {
            Vec::new()
        } else {
            let mut lines: Vec<&str> = normalized.split('\n').collect();
            if normalized.ends_with('\n') {
                lines.pop();
            }
            lines
        };
        let total_lines = all_lines.len();
        let start_idx = start_line - 1;
        let end_idx = start_idx.saturating_add(limit).min(total_lines);
        let lines = if start_idx < total_lines {
            all_lines[start_idx..end_idx]
                .iter()
                .map(|line| redact_secrets(line))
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
            path: file.as_str().to_owned(),
            rev,
            start_line,
            end_line,
            total_lines,
            truncated: end_idx < total_lines,
            lines,
        })
    }

    /// Searches workspace files using a regular expression and redacts matches.
    pub fn search(
        &self,
        query: &str,
        max_results: usize,
        case_sensitive: bool,
    ) -> Result<SearchResult, MicroError> {
        if query.is_empty() {
            return Err(MicroError::InvalidInput(
                "поисковый запрос не должен быть пустым".to_owned(),
            ));
        }
        let mut builder = RegexMatcherBuilder::new();
        builder.case_insensitive(!case_sensitive);
        let matcher = builder
            .build(query)
            .map_err(|err| MicroError::InvalidInput(format!("некорректный шаблон: {err}")))?;
        let limit = max_results.clamp(1, 100);
        let stop_at = limit.saturating_add(1);
        let mut searcher = SearcherBuilder::new()
            .line_number(true)
            .binary_detection(BinaryDetection::quit(b'\x00'))
            .build();
        let mut matches: Vec<SearchMatch> = Vec::new();

        let mut walker = WalkBuilder::new(self.jail.root());
        walker
            .standard_filters(true)
            .hidden(true)
            .parents(false)
            .git_global(false)
            .require_git(false)
            .follow_links(false);

        let mut files: Vec<String> = Vec::new();
        for entry in walker.build().flatten() {
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let Ok(rel) = relative_slash_path(self.jail.root(), entry.path()) else {
                continue;
            };
            if matches!(
                evaluate_tool_policy(ToolKind::Read, &rel, &self.grants),
                ApprovalDecision::Deny(_)
            ) {
                continue;
            }
            files.push(rel);
        }
        files.sort();

        for rel in files {
            if matches.len() >= stop_at {
                break;
            }
            let Ok(resolved) = self.jail.resolve(&rel) else {
                continue;
            };
            let mut sink = MicroGrepSink {
                path: &rel,
                matches: &mut matches,
                stop_at,
            };
            let _ = searcher.search_path(&matcher, &resolved, &mut sink);
        }

        let truncated = matches.len() > limit;
        matches.truncate(limit);
        Ok(SearchResult { matches, truncated })
    }

    /// Returns a compact top-level symbol outline of the workspace.
    pub fn outline(&self, max_files: usize, max_chars: usize) -> String {
        extract_symbol_outline(&self.jail, &self.grants, max_files, max_chars)
    }
}

struct MicroGrepSink<'a> {
    path: &'a str,
    matches: &'a mut Vec<SearchMatch>,
    stop_at: usize,
}

impl Sink for MicroGrepSink<'_> {
    type Error = std::io::Error;

    fn matched(
        &mut self,
        _searcher: &Searcher,
        mat: &SinkMatch<'_>,
    ) -> Result<bool, Self::Error> {
        let line_number = mat.line_number().unwrap_or(0) as usize;
        let mut bytes = mat.bytes();
        if let Some(rest) = bytes.strip_suffix(b"\n") {
            bytes = rest;
        }
        if let Some(rest) = bytes.strip_suffix(b"\r") {
            bytes = rest;
        }
        let line = String::from_utf8_lossy(bytes).into_owned();
        self.matches.push(SearchMatch {
            path: self.path.to_owned(),
            line_number,
            line: redact_secrets(&line),
        });
        Ok(self.matches.len() < self.stop_at)
    }
}

/// Gate determining whether spawning a child micro-subagent is permitted.
pub struct MicroAgentPolicy;

impl MicroAgentPolicy {
    /// Returns `true` strictly when quota is `Green`, mode is not `Eco`,
    /// `total_budget >= 20_000`, `remaining_tokens >= 8_000`, and `child_depth == 0`.
    pub fn can_spawn(
        zone: QuotaZone,
        mode: UserMode,
        total_budget: u32,
        remaining_tokens: u32,
        child_depth: u8,
    ) -> bool {
        zone == QuotaZone::Green
            && mode != UserMode::Eco
            && total_budget >= MICRO_MIN_TOTAL_BUDGET
            && remaining_tokens >= MICRO_MIN_REMAINING_TOKENS
            && child_depth == 0
    }
}

/// Structured input for one isolated micro-subagent call.
#[derive(Debug, Clone)]
pub struct MicroAgentRequest {
    pub task: MicroTask,
    pub goal: BoundedText<MICRO_BOUNDED_TEXT_MAX>,
    pub files: Vec<ScopedFileId>,
    pub model: String,
    pub max_output_tokens: u32,
    pub estimated_tokens: Tokens,
    pub estimated_credits: Option<MicroCredits>,
    pub estimated_usd: Option<MicroUsd>,
    pub charge_id: ChargeId,
}

static NEXT_STANDALONE_MICRO_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_standalone_charge_id() -> ChargeId {
    let seq = NEXT_STANDALONE_MICRO_SEQ
        .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current.checked_add(1)
        })
        .unwrap_or(1);
    ChargeId::new(u64::MAX, seq, 1)
}

impl MicroAgentRequest {
    pub fn new(
        task: MicroTask,
        goal: BoundedText<MICRO_BOUNDED_TEXT_MAX>,
        files: Vec<ScopedFileId>,
        model: impl Into<String>,
        estimated_tokens: Tokens,
    ) -> Self {
        Self {
            task,
            goal,
            files,
            model: model.into(),
            max_output_tokens: MICRO_REPORT_MAX_TOKENS,
            estimated_tokens,
            estimated_credits: None,
            estimated_usd: None,
            charge_id: next_standalone_charge_id(),
        }
    }

    pub fn with_credits(mut self, estimate: MicroCredits) -> Self {
        self.estimated_credits = Some(estimate);
        self
    }

    pub fn with_usd(mut self, estimate: MicroUsd) -> Self {
        self.estimated_usd = Some(estimate);
        self
    }

    pub fn with_charge_id(mut self, charge_id: ChargeId) -> Self {
        self.charge_id = charge_id;
        self
    }
}

/// One compact finding produced by a micro-subagent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroFinding {
    #[serde(default)]
    pub path: Option<String>,
    pub note: String,
}

/// Structured compact report returned by [`MicroAgentRunner::run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroReport {
    pub status: String,
    pub summary: String,
    #[serde(default)]
    pub findings: Vec<MicroFinding>,
    #[serde(default)]
    pub uncertainties: Vec<String>,
}

/// Runs isolated, non-recursive, read-only micro-subagents bounded by shared
/// typed [`TurnBudgets`] and a semaphore of [`MICRO_MAX_CONCURRENT`] slots.
#[derive(Clone)]
pub struct MicroAgentRunner {
    semaphore: Arc<Semaphore>,
    budgets: Arc<TurnBudgets>,
    workspace: Arc<ReadOnlyWorkspaceAccess>,
    client: GatewayClient,
}

impl MicroAgentRunner {
    pub fn new(
        client: GatewayClient,
        ledger: Arc<UsageLedger<Tokens>>,
        workspace: Arc<ReadOnlyWorkspaceAccess>,
    ) -> Self {
        Self::with_budgets(
            client,
            Arc::new(TurnBudgets {
                tokens: Some((*ledger).clone()),
                credits: None,
                usd: None,
            }),
            workspace,
        )
    }

    pub fn with_budgets(
        client: GatewayClient,
        budgets: Arc<TurnBudgets>,
        workspace: Arc<ReadOnlyWorkspaceAccess>,
    ) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(MICRO_MAX_CONCURRENT)),
            budgets,
            workspace,
            client,
        }
    }

    pub fn available_slots(&self) -> usize {
        self.semaphore.available_permits()
    }

    pub fn budgets(&self) -> &Arc<TurnBudgets> {
        &self.budgets
    }

    pub fn ledger(&self) -> Option<&UsageLedger<Tokens>> {
        self.budgets.tokens.as_ref()
    }

    pub fn workspace(&self) -> &Arc<ReadOnlyWorkspaceAccess> {
        &self.workspace
    }

    /// Executes a single one-shot request with zero parent history and zero tools,
    /// allocating its [`ChargeId`] and reservation from the shared root [`TurnAccounting`] owner.
    pub async fn run_with_accounting(
        &self,
        mut request: MicroAgentRequest,
        accounting: &Arc<Mutex<TurnAccounting>>,
        cancellation: Option<&Cancellation>,
    ) -> Result<MicroReport, MicroError> {
        let charge_id = {
            let mut guard = accounting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .next_charge_id(1)
                .map_err(|err| MicroError::InvalidInput(err.to_string()))?
        };
        request.charge_id = charge_id;
        self.run_against_accounting(request, accounting, cancellation)
            .await
    }

    /// Executes a single one-shot request with zero parent history and zero tools.
    pub async fn run(
        &self,
        request: MicroAgentRequest,
        cancellation: Option<&Cancellation>,
    ) -> Result<MicroReport, MicroError> {
        let local_accounting = Arc::new(Mutex::new(TurnAccounting::new(
            request.charge_id.root_turn,
            Arc::clone(&self.budgets),
        )));
        self.run_against_accounting(request, &local_accounting, cancellation)
            .await
    }

    async fn run_against_accounting(
        &self,
        request: MicroAgentRequest,
        accounting: &Arc<Mutex<TurnAccounting>>,
        cancellation: Option<&Cancellation>,
    ) -> Result<MicroReport, MicroError> {
        if cancellation.is_some_and(Cancellation::is_cancelled) {
            return Err(MicroError::Cancelled);
        }
        let model = request.model.trim();
        if model.is_empty() {
            return Err(MicroError::InvalidInput("имя модели не должно быть пустым".to_owned()));
        }

        let _permit = self
            .semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| MicroError::ConcurrencyLimitReached)?;

        let charge_id = request.charge_id;
        let reserved = {
            let mut guard = accounting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .reserve(
                    charge_id,
                    Owner::Child,
                    request.estimated_tokens,
                    request.estimated_credits,
                    request.estimated_usd,
                )
                .map_err(|err| MicroError::InvalidInput(err.to_string()))?
        };
        let context = self.build_read_only_context(&request);
        let system = format!(
            "Ты одноразовый помощник только для чтения ({}). \
             У тебя нет инструментов записи, оболочки и истории основного чата. \
             Отвечай кратко в JSON строго вида \
             {{\"status\":\"ok\",\"summary\":\"...\",\"findings\":[{{\"path\":\"...\",\"note\":\"...\"}}],\"uncertainties\":[\"...\"]}}.",
            request.task.label_ru()
        );
        let user_prompt = if context.is_empty() {
            format!("Задача: {}", request.goal.as_str())
        } else {
            format!("Задача: {}\n\nМатериалы (только чтение):\n{context}", request.goal.as_str())
        };
        let max_tokens = request.max_output_tokens.clamp(1, MICRO_REPORT_MAX_TOKENS);
        let chat_request = ChatRequest::new(
            model,
            vec![ChatMessage::system(system), ChatMessage::user(user_prompt)],
        )
        .with_max_tokens(max_tokens);

        let prep_result = (|| -> Result<crate::protocol::AuthorizedChat, MicroError> {
            let route_key = route_for_base_url(self.client.base_url(), model, Api::ChatCompletions)
                .map_err(|err| MicroError::Gateway(GatewayError::Network(err.to_string())))?;
            let span_sources = vec![
                MessageSpanSource::plain(
                    chat_request.messages[0].clone(),
                    crate::context::cost::SourceOwnerKey {
                        kind: 1,
                        scope: "micro".to_owned(),
                        id: "system".to_owned(),
                        revision: "r1".to_owned(),
                        occurrence: 0,
                    },
                    crate::context::cost::Bucket::System,
                    Some(crate::context::cost::ProtectedReason::Policy),
                ),
                MessageSpanSource::plain(
                    chat_request.messages[1].clone(),
                    crate::context::cost::SourceOwnerKey {
                        kind: 9,
                        scope: "micro".to_owned(),
                        id: "prompt".to_owned(),
                        revision: "r1".to_owned(),
                        occurrence: 1,
                    },
                    crate::context::cost::Bucket::Request,
                    Some(crate::context::cost::ProtectedReason::RequestPayload),
                ),
            ];
            let prepared = prepare_chat_with_sources(PrepareChatParams {
                route: route_key.clone(),
                model,
                messages: &span_sources,
                temperature: chat_request.temperature,
                max_tokens: chat_request.max_tokens,
                tools: None,
                draft_epoch: 1,
                consent: crate::security::digest_bytes(&[]),
                folder_generation: 1,
                input_count: crate::context::cost::Count::Estimate(Tokens(request.estimated_tokens.0)),
                output_cap: Some(Tokens(u64::from(max_tokens))),
                tariff: None,
                quote_valid_until: Some(
                    std::time::Instant::now() + std::time::Duration::from_secs(300),
                ),
            })
            .map_err(|err| MicroError::Gateway(GatewayError::Network(err.to_string())))?;
            let live_body = serialize_chat_request(&chat_request)
                .map_err(|err| MicroError::Gateway(GatewayError::Network(err.to_string())))?;
            let live_schemas = schemas_digest(None)
                .map_err(|err| MicroError::Gateway(GatewayError::Network(err.to_string())))?;
            let live = build_live_stamp(
                1,
                &route_key,
                crate::security::digest_bytes(&[]),
                live_schemas,
                &live_body,
                None,
                1,
                std::time::Instant::now(),
            );
            authorize_chat(prepared, &live)
                .map_err(|err| MicroError::Gateway(GatewayError::Network(err.to_string())))
        })();
        let authorized = match prep_result {
            Ok(auth) => auth,
            Err(err) => {
                let mut guard = accounting
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let _ = guard.release_unsent(reserved);
                return Err(err);
            }
        };
        if cancellation.is_some_and(Cancellation::is_cancelled) {
            let mut guard = accounting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _ = guard.release_unsent(reserved);
            return Err(MicroError::Cancelled);
        }
        let mut flight = {
            let mut guard = accounting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .begin_io(reserved)
                .map_err(|err| MicroError::InvalidInput(err.to_string()))?
        };
        let mut stream = self.client.send_chat(authorized, &mut flight);
        let mut raw_text = String::new();
        let mut terminal: Option<ChatTerminal> = None;
        let mut last_raw_usage: Option<crate::protocol::RawUsagePresence> = None;
        let mut saw_raw_usage = false;
        let mut stream_err: Option<(MicroError, crate::attempt::Delivery)> = None;
        let mut observed_output = false;

        while let Some(item) = next_chat_attempt_event(&mut stream).await {
            if cancellation.is_some_and(Cancellation::is_cancelled) {
                stream_err = Some((
                    MicroError::Cancelled,
                    if observed_output {
                        crate::attempt::Delivery::Partial
                    } else {
                        crate::attempt::Delivery::Unknown
                    },
                ));
                break;
            }
            match item {
                ChatAttemptEvent::Head(_) => {}
                ChatAttemptEvent::Failure(failure) => {
                    observed_output |= failure.observed_output;
                    let delivery = if observed_output {
                        crate::attempt::Delivery::Partial
                    } else {
                        failure.delivery
                    };
                    stream_err = Some((failure.error.into(), delivery));
                    break;
                }
                ChatAttemptEvent::Event(ChatEvent::Delta(delta)) => {
                    observed_output = true;
                    raw_text.push_str(&delta);
                }
                ChatAttemptEvent::Event(ChatEvent::RawUsage(raw)) => {
                    saw_raw_usage = true;
                    last_raw_usage = Some(raw.clone());
                    let sample = UsageSample {
                        charge: charge_id,
                        seq: None,
                        mode: MeterMode::Cumulative,
                        origin: SampleOrigin::Provider,
                        input: raw.prompt_tokens,
                        output: raw.completion_tokens,
                        total: raw.total_tokens,
                        cached_tokens: raw.cached_tokens,
                        final_sample: false,
                    };
                    let mut guard = accounting
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if let Err(err) = guard.observe(sample) {
                        tracing::warn!(%err, "failed to observe microagent streamed usage");
                    }
                }
                ChatAttemptEvent::Event(ChatEvent::Usage(usage)) if !saw_raw_usage => {
                    let total = if usage.total_tokens > 0 {
                        u64::from(usage.total_tokens)
                    } else {
                        u64::from(usage.prompt_tokens.saturating_add(usage.completion_tokens))
                    };
                    let sample = UsageSample {
                        charge: charge_id,
                        seq: None,
                        mode: MeterMode::Cumulative,
                        origin: SampleOrigin::Provider,
                        input: Some(u64::from(usage.prompt_tokens)),
                        output: Some(u64::from(usage.completion_tokens)),
                        total: Some(total),
                        cached_tokens: None,
                        final_sample: false,
                    };
                    let mut guard = accounting
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if let Err(err) = guard.observe(sample) {
                        tracing::warn!(%err, "failed to observe microagent legacy usage");
                    }
                }
                ChatAttemptEvent::Event(ChatEvent::Terminal(term)) => {
                    terminal = Some(term);
                    break;
                }
                ChatAttemptEvent::Event(_) => {}
            }
        }

        if let Some((err, delivery)) = stream_err {
            let mut guard = accounting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if delivery == crate::attempt::Delivery::NotSent && !flight.was_dispatched() {
                let _ = guard.release_proven_unsent(flight, NotSentProof::prove_unsent());
            } else if let Err(fin_err) = guard.finish(flight, delivery, None) {
                tracing::warn!(%fin_err, "failed to finish microagent flight on error");
            }
            return Err(err);
        }

        let Some(term) = terminal else {
            let delivery = if observed_output {
                crate::attempt::Delivery::Partial
            } else {
                crate::attempt::Delivery::Unknown
            };
            let mut guard = accounting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _ = guard.finish(flight, delivery, None);
            return Err(GatewayError::Network(
                "microagent stream ended without terminal marker".to_owned(),
            )
            .into());
        };
        if term != ChatTerminal::Text {
            let mut guard = accounting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _ = guard.finish(flight, crate::attempt::Delivery::Partial, None);
            return Err(GatewayError::Network(format!(
                "microagent stream ended with non-text terminal: {term:?}"
            ))
            .into());
        }

        {
            let mut guard = accounting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(raw) = last_raw_usage.take() {
                let final_sample = UsageSample {
                    charge: charge_id,
                    seq: None,
                    mode: MeterMode::Cumulative,
                    origin: SampleOrigin::Provider,
                    input: raw.prompt_tokens,
                    output: raw.completion_tokens,
                    total: raw.total_tokens,
                    cached_tokens: raw.cached_tokens,
                    final_sample: true,
                };
                if let Err(err) = guard.observe(final_sample) {
                    tracing::warn!(%err, "failed to finalize microagent usage");
                }
            }
            if let Err(err) = guard.finish(flight, crate::attempt::Delivery::Started, None) {
                tracing::warn!(%err, "failed to finish microagent flight");
            }
        }

        Ok(parse_micro_report(&raw_text))
    }

    fn build_read_only_context(&self, request: &MicroAgentRequest) -> String {
        let mut sections: Vec<String> = Vec::new();
        let mut used_chars = 0usize;

        if matches!(request.task, MicroTask::Explore | MicroTask::PlanSlice) {
            let outline = self.workspace.outline(12, 1_800);
            if !outline.trim().is_empty() {
                used_chars += outline.chars().count();
                sections.push(format!("Структура символов:\n{outline}"));
            }
        }

        for file in &request.files {
            if used_chars >= MAX_CONTEXT_TOTAL_CHARS {
                break;
            }
            if let Ok(result) = self.workspace.read_range(file, 1, MAX_CONTEXT_LINES_PER_FILE) {
                let rendered = result.render();
                let remaining = MAX_CONTEXT_TOTAL_CHARS.saturating_sub(used_chars);
                let clipped = clip_chars(&rendered, remaining);
                if !clipped.is_empty() {
                    used_chars += clipped.chars().count();
                    sections.push(clipped);
                }
            }
        }

        sections.join("\n\n")
    }
}

fn parse_micro_report(raw: &str) -> MicroReport {
    let trimmed = raw.trim();
    if let Some(json_slice) = extract_json_object(trimmed)
        && let Ok(mut parsed) = serde_json::from_str::<MicroReport>(json_slice)
    {
        parsed.status = if parsed.status.trim().is_empty() {
            "ok".to_owned()
        } else {
            clip_chars(&redact_secrets(parsed.status.trim()), 40)
        };
        parsed.summary = clip_chars(&redact_secrets(parsed.summary.trim()), MAX_REPORT_SUMMARY_CHARS);
        parsed.findings.truncate(MAX_REPORT_FINDINGS);
        for finding in &mut parsed.findings {
            finding.path = finding.path.take().map(|p| clip_chars(&redact_secrets(p.trim()), 200));
            finding.note = clip_chars(&redact_secrets(finding.note.trim()), 300);
        }
        parsed.uncertainties.truncate(MAX_REPORT_UNCERTAINTIES);
        for item in &mut parsed.uncertainties {
            *item = clip_chars(&redact_secrets(item.trim()), 240);
        }
        return parsed;
    }

    MicroReport {
        status: "ok".to_owned(),
        summary: clip_chars(&redact_secrets(trimmed), MAX_REPORT_SUMMARY_CHARS),
        findings: Vec::new(),
        uncertainties: Vec::new(),
    }
}

fn extract_json_object(text: &str) -> Option<&str> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if end > start {
        Some(&text[start..=end])
    } else {
        None
    }
}

fn clip_chars(text: &str, max_chars: usize) -> String {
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

fn relative_slash_path(
    root: &std::path::Path,
    resolved: &std::path::Path,
) -> Result<String, MicroError> {
    let relative = resolved
        .strip_prefix(root)
        .map_err(|_| MicroError::AccessDenied("путь выходит за пределы папки".to_owned()))?;
    let parts: Vec<String> = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return Err(MicroError::AccessDenied("недопустимый путь".to_owned()));
    }
    Ok(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "hubneuro-micro-{tag}-{}-{nonce}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn spawn_single_sse(body: &str) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = body.to_owned();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 16 * 1024];
            let read = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..read]).into_owned();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            req
        });
        (format!("http://{addr}/v1"), handle)
    }

    #[test]
    fn policy_gate_allows_only_green_non_eco_depth_zero_with_enough_budget() {
        assert!(MicroAgentPolicy::can_spawn(
            QuotaZone::Green,
            UserMode::Code,
            20_000,
            8_000,
            0
        ));
        assert!(MicroAgentPolicy::can_spawn(
            QuotaZone::Green,
            UserMode::Auto,
            60_000,
            20_000,
            0
        ));
        assert!(!MicroAgentPolicy::can_spawn(
            QuotaZone::Yellow,
            UserMode::Code,
            20_000,
            8_000,
            0
        ));
        assert!(!MicroAgentPolicy::can_spawn(
            QuotaZone::Red,
            UserMode::Code,
            20_000,
            8_000,
            0
        ));
        assert!(!MicroAgentPolicy::can_spawn(
            QuotaZone::Unknown,
            UserMode::Code,
            20_000,
            8_000,
            0
        ));
        assert!(!MicroAgentPolicy::can_spawn(
            QuotaZone::Green,
            UserMode::Eco,
            20_000,
            8_000,
            0
        ));
        assert!(!MicroAgentPolicy::can_spawn(
            QuotaZone::Green,
            UserMode::Code,
            19_999,
            8_000,
            0
        ));
        assert!(!MicroAgentPolicy::can_spawn(
            QuotaZone::Green,
            UserMode::Code,
            20_000,
            7_999,
            0
        ));
        assert!(!MicroAgentPolicy::can_spawn(
            QuotaZone::Green,
            UserMode::Code,
            20_000,
            8_000,
            1
        ));
    }

    #[test]
    fn bounded_text_and_scoped_file_id_reject_secrets_and_escapes() {
        let dir = TempDir::new("scope");
        fs::write(dir.0.join("lib.rs"), "pub fn ok() {}\n").unwrap();
        let jail = WorkspaceJail::new(&dir.0).unwrap();
        let grants = SessionGrants::new();

        assert!(BoundedText::<16>::new("").is_err());
        assert!(BoundedText::<4>::new("hello").is_err());
        let secret = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
        assert!(matches!(
            BoundedText::<128>::new(&secret),
            Err(MicroError::SecretRejected)
        ));
        assert!(ScopedFileId::new(&jail, &grants, "../etc/passwd").is_err());
        let ok = ScopedFileId::new(&jail, &grants, "lib.rs").unwrap();
        assert_eq!(ok.as_str(), "lib.rs");
    }

    #[tokio::test]
    async fn runner_builds_fresh_request_without_tools_or_parent_history() {
        let dir = TempDir::new("run");
        fs::write(dir.0.join("main.rs"), "fn main() {}\n").unwrap();
        let jail = WorkspaceJail::new(&dir.0).unwrap();
        let grants = SessionGrants::new();
        let file = ScopedFileId::new(&jail, &grants, "main.rs").unwrap();
        let access = Arc::new(ReadOnlyWorkspaceAccess::new(jail, grants));
        let ledger = Arc::new(UsageLedger::new(Tokens(4_000)));

        let payload = "{\"status\":\"ok\",\"summary\":\"Найден main\",\"findings\":[{\"path\":\"main.rs\",\"note\":\"точка входа\"}],\"uncertainties\":[]}";
        let escaped = serde_json::to_string(payload).unwrap();
        let sse = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":{escaped}}},\"finish_reason\":\"stop\"}}]}}\n\n\
             data: {{\"usage\":{{\"prompt_tokens\":100,\"completion_tokens\":40,\"total_tokens\":140}}}}\n\n\
             data: [DONE]\n\n"
        );
        let (base_url, handle) = spawn_single_sse(&sse);
        let key = format!("hub_sk_{}", "abcdef0123456789".repeat(2));
        let client = GatewayClient::new(base_url, key).unwrap();
        let runner = MicroAgentRunner::new(client, Arc::clone(&ledger), access);

        let goal = BoundedText::<MICRO_BOUNDED_TEXT_MAX>::new("Найди точку входа").unwrap();
        let req = MicroAgentRequest::new(
            MicroTask::Explore,
            goal,
            vec![file],
            "deepseek",
            Tokens(500),
        );
        let report = runner.run(req, None).await.unwrap();
        assert_eq!(report.status, "ok");
        assert_eq!(report.summary, "Найден main");
        assert_eq!(report.findings.len(), 1);
        assert_eq!(ledger.snapshot().child_spent, Tokens(140));
        assert_eq!(ledger.snapshot().child_reserved, Tokens(0));

        let raw_http = handle.join().unwrap();
        let body_part = raw_http.split("\r\n\r\n").nth(1).unwrap();
        let json: serde_json::Value = serde_json::from_str(body_part).unwrap();
        assert!(json.get("tools").is_none());
        assert_eq!(json["max_tokens"], MICRO_REPORT_MAX_TOKENS);
        assert_eq!(json["messages"].as_array().unwrap().len(), 2);
    }
}
