//! Single-terminal runtime coordinator and [`AgentEvent`] bridge.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;

use crate::agent::{
    AgentContext, AgentEvent, TurnOptions, TurnStopReason, run_agent_turn_with_options,
};
use crate::attempt::AttemptTree;
use crate::external_runtime::ExternalRuntimeError;
use crate::gateway::GatewayError;
use crate::ledger::TurnBudgets;
use crate::task_state::CompletionStatus;
use crate::tools::Cancellation;

use super::accounting::{UsageReceipt, summarize};
use super::outcome::{
    CachedUsagePresence, EngineEvent, EngineExit, PREMATURE_EOF_MESSAGE_RU,
    PROTOCOL_CONFLICT_MESSAGE_RU, RuntimeCapabilities, RuntimeId, TransportEnd, TurnEvent, TurnId,
    TurnOutcome, UsageSummary,
};

/// Bounded internal channel capacity between runtime engines and the coordinator.
pub const COORDINATOR_CHANNEL_CAPACITY: usize = 64;

/// Inputs supplied to one coordinated runtime turn.
pub struct RuntimeInput<'a> {
    pub id: TurnId,
    pub ctx: AgentContext<'a>,
    pub prompt: &'a str,
    pub options: TurnOptions,
    pub budgets: Arc<TurnBudgets>,
    pub attempts: Arc<Mutex<AttemptTree>>,
}

/// Boxed local future returned by [`RuntimeEngine::run_turn`] to keep the trait object-safe.
pub type RuntimeTurnFuture<'a> = Pin<Box<dyn Future<Output = EngineExit> + 'a>>;

/// Object-safe execution engine contract driven by [`coordinate`].
pub trait RuntimeEngine: Send + Sync {
    fn id(&self) -> RuntimeId;
    fn capabilities(&self) -> RuntimeCapabilities;
    fn run_turn<'a>(
        &'a self,
        input: RuntimeInput<'a>,
        tx: mpsc::Sender<EngineEvent>,
    ) -> RuntimeTurnFuture<'a>;
}

/// Default in-process engine backed by [`run_agent_turn_with_options`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeCoreEngine;

impl NativeCoreEngine {
    pub const fn new() -> Self {
        Self
    }
}

impl RuntimeEngine for NativeCoreEngine {
    fn id(&self) -> RuntimeId {
        RuntimeId::Native
    }

    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities::native()
    }

    fn run_turn<'a>(
        &'a self,
        input: RuntimeInput<'a>,
        tx: mpsc::Sender<EngineEvent>,
    ) -> RuntimeTurnFuture<'a> {
        Box::pin(async move {
            let mut options = input.options;
            options.budgets = Some(Arc::clone(&input.budgets));
            options.attempts = Some(Arc::clone(&input.attempts));
            options.root_turn = input.id.0;
            let (agent_tx, agent_rx) = mpsc::channel::<AgentEvent>(COORDINATOR_CHANNEL_CAPACITY);
            let turn_fut = run_agent_turn_with_options(input.ctx, input.prompt, options, agent_tx);
            run_agent_future_with_bridge(turn_fut, agent_rx, tx, reconcile_gateway_exit).await
        })
    }
}

/// Terminal event captured by the [`AgentEvent`] bridge before reconciliation.
#[derive(Debug, Clone)]
pub enum TerminalCandidate {
    Done {
        steps: u32,
        checkpoint_ids: Vec<i64>,
        stop_reason: TurnStopReason,
        assistant_message_id: Option<i64>,
    },
    BudgetReached {
        used_tokens: u32,
        limit_tokens: u32,
        checkpoint_ids: Vec<i64>,
    },
    Error(GatewayError),
    Cancelled,
}

/// Side-band tracking recorded while bridging [`AgentEvent`] into [`EngineEvent`].
#[derive(Debug, Default)]
pub struct BridgeMeta {
    pub protocol_conflict: bool,
    pub checkpoints: Vec<i64>,
    pub unconfirmed: Vec<(i64, String)>,
}

impl BridgeMeta {
    fn push_checkpoint(&mut self, id: i64) {
        if !self.checkpoints.contains(&id) {
            self.checkpoints.push(id);
        }
    }
}

/// Coordinates one turn on the caller's executor (compatible with `LocalSet`/current-thread SQLite).
///
/// Guarantees:
/// - Delivers only sequenced non-terminal [`TurnEvent`] values on `ui`.
/// - Switches to non-blocking delivery if `cancel` fires while `ui` is full (no `Esc` deadlock).
/// - Continues draining and accounting if `ui` is closed.
/// - Drains all buffered engine events before returning the single [`TurnOutcome`].
pub async fn coordinate(
    engine: &dyn RuntimeEngine,
    input: RuntimeInput<'_>,
    ui: mpsc::Sender<TurnEvent>,
) -> TurnOutcome {
    let turn_id = input.id;
    let engine_id = engine.id();
    let cancel_token = input.ctx.cancellation.clone();
    let budget_guaranteed = input.budgets.has_token_guarantee();

    if cancel_token.as_ref().is_some_and(Cancellation::is_cancelled) {
        return TurnOutcome {
            id: turn_id,
            engine: engine_id,
            exit: EngineExit::cancelled(),
            status: CompletionStatus::Cancelled,
            checkpoints: Vec::new(),
            verification: None,
            usage: UsageSummary {
                budget_guaranteed,
                ..UsageSummary::default()
            },
            cache: CachedUsagePresence::default(),
            unconfirmed_writes: Vec::new(),
        };
    }

    let (tx, mut rx) = mpsc::channel::<EngineEvent>(COORDINATOR_CHANNEL_CAPACITY);
    let turn_fut = engine.run_turn(input, tx);
    tokio::pin!(turn_fut);

    let mut state = CoordinatorState {
        budget_guaranteed,
        legacy_usage: UsageSummary {
            budget_guaranteed,
            ..UsageSummary::default()
        },
        ..CoordinatorState::default()
    };
    let mut seq: u64 = 0;
    let mut ui_closed = false;
    let mut cancel_triggered = false;
    let mut rx_closed = false;

    let exit = loop {
        tokio::select! {
            biased;
            exit = &mut turn_fut => break exit,
            maybe_event = rx.recv(), if !rx_closed => {
                match maybe_event {
                    Some(event) => {
                        state.observe(&event);
                        seq = seq.saturating_add(1);
                        forward_turn_event(
                            &ui,
                            &mut ui_closed,
                            cancel_token.as_ref(),
                            &mut cancel_triggered,
                            TurnEvent { turn_id, seq, event },
                        ).await;
                    }
                    None => {
                        rx_closed = true;
                    }
                }
            }
        }
    };

    // Drain every already-buffered event before returning the single terminal outcome.
    while let Ok(event) = rx.try_recv() {
        state.observe(&event);
        seq = seq.saturating_add(1);
        if !ui_closed {
            match ui.try_send(TurnEvent { turn_id, seq, event }) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => ui_closed = true,
                Err(mpsc::error::TrySendError::Full(_)) => {}
            }
        }
    }

    finalize_outcome(turn_id, engine_id, exit, state)
}

#[derive(Default)]
struct CoordinatorState {
    budget_guaranteed: bool,
    receipts: BTreeMap<(u64, u64, u16), Arc<UsageReceipt>>,
    legacy_usage: UsageSummary,
    checkpoints: Vec<i64>,
    last_status: Option<CompletionStatus>,
    unconfirmed_writes: Vec<(i64, String)>,
}

impl CoordinatorState {
    fn observe(&mut self, event: &EngineEvent) {
        match event {
            EngineEvent::UsageReceipt(receipt) => {
                let key = (
                    receipt.id.root_turn,
                    receipt.id.request_seq,
                    receipt.id.adapter_leg,
                );
                match self.receipts.get(&key) {
                    Some(existing) if existing.revision > receipt.revision => {}
                    _ => {
                        self.receipts.insert(key, Arc::clone(receipt));
                    }
                }
            }
            EngineEvent::Usage(usage) => {
                // Only accumulate legacy usage when no versioned receipts are emitted.
                if self.receipts.is_empty() {
                    self.legacy_usage.record(usage);
                }
            }
            EngineEvent::ToolCompleted {
                checkpoint_id: Some(id),
                ..
            } => {
                if !self.checkpoints.contains(id) {
                    self.checkpoints.push(*id);
                }
            }
            EngineEvent::WriteUnconfirmed {
                checkpoint_id,
                change_set_id,
            } => {
                if !self.checkpoints.contains(checkpoint_id) {
                    self.checkpoints.push(*checkpoint_id);
                }
                self.unconfirmed_writes
                    .push((*checkpoint_id, change_set_id.clone()));
            }
            EngineEvent::TaskStatusChanged {
                status: Some(status),
                ..
            } => {
                self.last_status = Some(*status);
            }
            _ => {}
        }
    }
}

fn finalize_outcome(
    turn_id: TurnId,
    engine_id: RuntimeId,
    mut exit: EngineExit,
    state: CoordinatorState,
) -> TurnOutcome {
    let mut checkpoints = state.checkpoints;
    for cp in &exit.checkpoints {
        if !checkpoints.contains(cp) {
            checkpoints.push(*cp);
        }
    }
    exit.checkpoints = checkpoints.clone();

    let status = if !state.unconfirmed_writes.is_empty() {
        CompletionStatus::Partial
    } else {
        match exit.transport {
            TransportEnd::Completed => {
                if let Some(reported) = state.last_status {
                    reported
                } else if exit.budget_reached.is_some()
                    || matches!(
                        exit.reason,
                        Some(TurnStopReason::BudgetReached | TurnStopReason::MaxSteps)
                    )
                {
                    if checkpoints.is_empty() {
                        CompletionStatus::Blocked
                    } else {
                        CompletionStatus::Partial
                    }
                } else if checkpoints.is_empty() {
                    CompletionStatus::Answered
                } else {
                    CompletionStatus::ChangedUnverified
                }
            }
            TransportEnd::Cancelled => CompletionStatus::Cancelled,
            TransportEnd::PrematureEof
            | TransportEnd::TimedOut
            | TransportEnd::SetupFailed
            | TransportEnd::ProtocolFailed
            | TransportEnd::RemoteFailed => {
                if checkpoints.is_empty() {
                    CompletionStatus::Failed
                } else {
                    CompletionStatus::Partial
                }
            }
        }
    };

    let (usage, cache) = if !state.receipts.is_empty() {
        summarize(
            state.receipts.values().map(Arc::as_ref),
            state.budget_guaranteed,
        )
    } else {
        (state.legacy_usage, CachedUsagePresence::default())
    };

    TurnOutcome {
        id: turn_id,
        engine: engine_id,
        exit,
        status,
        checkpoints,
        verification: None,
        usage,
        cache,
        unconfirmed_writes: state.unconfirmed_writes,
    }
}

async fn forward_turn_event(
    ui: &mpsc::Sender<TurnEvent>,
    ui_closed: &mut bool,
    cancel_token: Option<&Cancellation>,
    cancel_triggered: &mut bool,
    item: TurnEvent,
) {
    if *ui_closed {
        return;
    }
    if *cancel_triggered || cancel_token.is_some_and(Cancellation::is_cancelled) {
        *cancel_triggered = true;
        if matches!(ui.try_send(item), Err(mpsc::error::TrySendError::Closed(_))) {
            *ui_closed = true;
        }
        return;
    }
    tokio::select! {
        biased;
        _ = wait_for_cancel_opt(cancel_token), if cancel_token.is_some() => {
            *cancel_triggered = true;
            if matches!(ui.try_send(item), Err(mpsc::error::TrySendError::Closed(_))) {
                *ui_closed = true;
            }
        }
        res = ui.reserve() => {
            match res {
                Ok(permit) => permit.send(item),
                Err(_) => *ui_closed = true,
            }
        }
    }
}

async fn wait_for_cancel_opt(cancel: Option<&Cancellation>) {
    match cancel {
        Some(token) => token.cancelled().await,
        None => std::future::pending::<()>().await,
    }
}

/// Bridges an [`AgentEvent`] stream produced by `fut` into non-terminal
/// [`EngineEvent`] messages and reconciles the final [`EngineExit`].
///
/// Any second terminal event (`Done`, `BudgetReached`, `Error`, `Cancelled`)
/// marks a protocol conflict and produces [`TransportEnd::ProtocolFailed`].
pub async fn run_agent_future_with_bridge<F, T, E, M>(
    fut: F,
    mut agent_rx: mpsc::Receiver<AgentEvent>,
    engine_tx: mpsc::Sender<EngineEvent>,
    map_exit: M,
) -> EngineExit
where
    F: Future<Output = Result<T, E>>,
    M: FnOnce(Result<T, E>, Option<TerminalCandidate>, &BridgeMeta) -> EngineExit,
{
    tokio::pin!(fut);
    let mut terminal: Option<TerminalCandidate> = None;
    let mut meta = BridgeMeta::default();
    let mut rx_closed = false;

    let result = loop {
        tokio::select! {
            biased;
            maybe_ev = agent_rx.recv(), if !rx_closed => {
                match maybe_ev {
                    Some(ev) => {
                        handle_bridged_event(ev, &engine_tx, &mut terminal, &mut meta).await;
                    }
                    None => {
                        rx_closed = true;
                    }
                }
            }
            res = &mut fut => break res,
        }
    };

    while let Ok(ev) = agent_rx.try_recv() {
        handle_bridged_event(ev, &engine_tx, &mut terminal, &mut meta).await;
    }

    map_exit(result, terminal, &meta)
}

async fn handle_bridged_event(
    event: AgentEvent,
    engine_tx: &mpsc::Sender<EngineEvent>,
    terminal: &mut Option<TerminalCandidate>,
    meta: &mut BridgeMeta,
) {
    match event {
        AgentEvent::Done {
            steps,
            checkpoint_ids,
            stop_reason,
            assistant_message_id,
        } => {
            for cp in &checkpoint_ids {
                meta.push_checkpoint(*cp);
            }
            record_terminal(
                terminal,
                meta,
                TerminalCandidate::Done {
                    steps,
                    checkpoint_ids,
                    stop_reason,
                    assistant_message_id,
                },
            );
        }
        AgentEvent::BudgetReached {
            used_tokens,
            limit_tokens,
            checkpoint_ids,
        } => {
            for cp in &checkpoint_ids {
                meta.push_checkpoint(*cp);
            }
            record_terminal(
                terminal,
                meta,
                TerminalCandidate::BudgetReached {
                    used_tokens,
                    limit_tokens,
                    checkpoint_ids,
                },
            );
        }
        AgentEvent::Error(err) => {
            record_terminal(terminal, meta, TerminalCandidate::Error(err));
        }
        AgentEvent::Cancelled => {
            record_terminal(terminal, meta, TerminalCandidate::Cancelled);
        }
        other => {
            if let Some(non_terminal) = convert_non_terminal(other, meta) {
                let _ = engine_tx.send(non_terminal).await;
            }
        }
    }
}

fn record_terminal(
    slot: &mut Option<TerminalCandidate>,
    meta: &mut BridgeMeta,
    next: TerminalCandidate,
) {
    if slot.is_some() {
        meta.protocol_conflict = true;
    } else {
        *slot = Some(next);
    }
}

fn convert_non_terminal(event: AgentEvent, meta: &mut BridgeMeta) -> Option<EngineEvent> {
    Some(match event {
        AgentEvent::QuotaHeaders(h) => EngineEvent::QuotaHeaders(h),
        AgentEvent::ResponseModel(m) => EngineEvent::ResponseModel(m),
        AgentEvent::PolicyAdjusted {
            zone,
            effective_model,
            message,
        } => EngineEvent::PolicyAdjusted {
            zone,
            effective_model,
            message,
        },
        AgentEvent::TextDelta(t) => EngineEvent::TextDelta(t),
        AgentEvent::ToolCallStarted {
            step_id,
            call_id,
            tool_name,
            kind,
            target,
        } => EngineEvent::ToolCallStarted {
            step_id,
            call_id,
            tool_name,
            kind,
            target,
        },
        AgentEvent::ApprovalRequired {
            step_id,
            call_id,
            tool_name,
            request,
            reply,
        } => EngineEvent::ApprovalRequired {
            step_id,
            call_id,
            tool_name,
            request,
            reply,
        },
        AgentEvent::ApprovalPrompt {
            step_id,
            call_id,
            tool_name,
            view,
            diff,
            reply,
        } => EngineEvent::ApprovalPrompt {
            step_id,
            call_id,
            tool_name,
            view,
            diff,
            reply,
        },
        AgentEvent::ProcessStarted {
            step_id,
            call_id,
            tool_name,
        } => EngineEvent::ProcessStarted {
            step_id,
            call_id,
            tool_name,
        },
        AgentEvent::ToolCompleted {
            step_id,
            call_id,
            tool_name,
            kind,
            status,
            checkpoint_id,
            output_preview,
            truncated,
            diff,
        } => {
            if let Some(id) = checkpoint_id {
                meta.push_checkpoint(id);
            }
            EngineEvent::ToolCompleted {
                step_id,
                call_id,
                tool_name,
                kind,
                status,
                checkpoint_id,
                output_preview,
                truncated,
                diff,
            }
        }
        AgentEvent::ToolDenied {
            step_id,
            call_id,
            tool_name,
            kind,
            reason,
        } => EngineEvent::ToolDenied {
            step_id,
            call_id,
            tool_name,
            kind,
            reason,
        },
        AgentEvent::PlanUpdated { entries } => EngineEvent::PlanUpdated { entries },
        AgentEvent::TaskStatusChanged {
            phase,
            status,
            change_set_id,
            summary,
            verification_cmd,
        } => EngineEvent::TaskStatusChanged {
            phase,
            status,
            change_set_id,
            summary,
            verification_cmd,
        },
        AgentEvent::WriteUnconfirmed {
            checkpoint_id,
            change_set_id,
        } => {
            meta.push_checkpoint(checkpoint_id);
            meta.unconfirmed
                .push((checkpoint_id, change_set_id.clone()));
            EngineEvent::WriteUnconfirmed {
                checkpoint_id,
                change_set_id,
            }
        }
        AgentEvent::SkillsApplied {
            items,
            skipped,
            total_chars,
        } => EngineEvent::SkillsApplied {
            items,
            skipped,
            total_chars,
        },
        AgentEvent::Waiting { step, elapsed_secs } => EngineEvent::Waiting { step, elapsed_secs },
        AgentEvent::ProgressResumed { step } => EngineEvent::ProgressResumed { step },
        AgentEvent::Usage(u) => EngineEvent::Usage(u),
        AgentEvent::UsageReceipt(receipt) => EngineEvent::UsageReceipt(receipt),
        AgentEvent::BudgetReached { .. }
        | AgentEvent::Done { .. }
        | AgentEvent::Error(_)
        | AgentEvent::Cancelled => return None,
    })
}

/// Reconciles native `Result<(), GatewayError>` with the bridged terminal event.
pub fn reconcile_gateway_exit(
    result: Result<(), GatewayError>,
    terminal: Option<TerminalCandidate>,
    meta: &BridgeMeta,
) -> EngineExit {
    if meta.protocol_conflict {
        let mut exit = EngineExit::protocol_failed(PROTOCOL_CONFLICT_MESSAGE_RU);
        exit.checkpoints = meta.checkpoints.clone();
        return exit;
    }

    match (terminal, result) {
        (
            Some(TerminalCandidate::Done {
                steps,
                checkpoint_ids,
                stop_reason,
                assistant_message_id,
            }),
            Ok(()),
        ) => {
            let mut merged = meta.checkpoints.clone();
            for id in checkpoint_ids {
                if !merged.contains(&id) {
                    merged.push(id);
                }
            }
            EngineExit::completed(steps, stop_reason, merged, assistant_message_id)
        }
        (
            Some(TerminalCandidate::BudgetReached {
                used_tokens,
                limit_tokens,
                checkpoint_ids,
            }),
            Ok(()),
        ) => {
            let mut merged = meta.checkpoints.clone();
            for id in checkpoint_ids {
                if !merged.contains(&id) {
                    merged.push(id);
                }
            }
            EngineExit {
                transport: TransportEnd::Completed,
                reason: Some(TurnStopReason::BudgetReached),
                steps: 0,
                assistant_message_id: None,
                checkpoints: merged,
                error: None,
                message: None,
                budget_reached: Some((used_tokens, limit_tokens)),
            }
        }
        (Some(TerminalCandidate::Cancelled), Ok(())) => {
            let mut exit = EngineExit::cancelled();
            exit.checkpoints = meta.checkpoints.clone();
            exit
        }
        (Some(TerminalCandidate::Error(err)), Err(_)) => {
            let mut exit = EngineExit::remote_failed(err);
            exit.checkpoints = meta.checkpoints.clone();
            exit
        }
        (Some(TerminalCandidate::Done { .. } | TerminalCandidate::BudgetReached { .. } | TerminalCandidate::Cancelled), Err(_))
        | (Some(TerminalCandidate::Error(_)), Ok(())) => {
            let mut exit = EngineExit::protocol_failed(PROTOCOL_CONFLICT_MESSAGE_RU);
            exit.checkpoints = meta.checkpoints.clone();
            exit
        }
        (None, Ok(())) => {
            let mut exit = EngineExit::premature_eof(PREMATURE_EOF_MESSAGE_RU);
            exit.checkpoints = meta.checkpoints.clone();
            exit
        }
        (None, Err(err)) => {
            let mut exit = EngineExit::remote_failed(err);
            exit.checkpoints = meta.checkpoints.clone();
            exit
        }
    }
}

/// Reconciles external runtime `Result<Vec<i64>, ExternalRuntimeError>` with the bridged terminal event.
pub fn reconcile_external_exit(
    result: Result<Vec<i64>, ExternalRuntimeError>,
    terminal: Option<TerminalCandidate>,
    meta: &BridgeMeta,
) -> EngineExit {
    if meta.protocol_conflict {
        let mut exit = EngineExit::protocol_failed(PROTOCOL_CONFLICT_MESSAGE_RU);
        exit.checkpoints = meta.checkpoints.clone();
        return exit;
    }

    match (terminal, result) {
        (
            Some(TerminalCandidate::Done {
                steps,
                checkpoint_ids,
                stop_reason,
                assistant_message_id,
            }),
            Ok(extra_ids),
        ) => {
            let mut merged = meta.checkpoints.clone();
            for id in checkpoint_ids.into_iter().chain(extra_ids) {
                if !merged.contains(&id) {
                    merged.push(id);
                }
            }
            EngineExit::completed(steps, stop_reason, merged, assistant_message_id)
        }
        (Some(TerminalCandidate::Cancelled), Ok(_) | Err(ExternalRuntimeError::Cancelled)) => {
            let mut exit = EngineExit::cancelled();
            exit.checkpoints = meta.checkpoints.clone();
            exit
        }
        (Some(TerminalCandidate::Error(_)), Err(ExternalRuntimeError::PrematureEof))
        | (None, Err(ExternalRuntimeError::PrematureEof)) => {
            let mut exit = EngineExit::premature_eof(PREMATURE_EOF_MESSAGE_RU);
            exit.checkpoints = meta.checkpoints.clone();
            exit
        }
        (Some(TerminalCandidate::Error(_)), Err(ExternalRuntimeError::Timeout))
        | (None, Err(ExternalRuntimeError::Timeout)) => EngineExit {
            transport: TransportEnd::TimedOut,
            reason: Some(TurnStopReason::Error),
            steps: 0,
            assistant_message_id: None,
            checkpoints: meta.checkpoints.clone(),
            error: None,
            message: Some(ExternalRuntimeError::Timeout.user_message_ru()),
            budget_reached: None,
        },
        (Some(TerminalCandidate::Error(_)), Err(err)) | (None, Err(err)) => {
            let mut exit = map_external_error_exit(err);
            exit.checkpoints = meta.checkpoints.clone();
            exit
        }
        (
            Some(
                TerminalCandidate::Done { .. }
                | TerminalCandidate::BudgetReached { .. }
                | TerminalCandidate::Cancelled,
            ),
            Err(_),
        )
        | (Some(TerminalCandidate::Error(_)), Ok(_)) => {
            let mut exit = EngineExit::protocol_failed(PROTOCOL_CONFLICT_MESSAGE_RU);
            exit.checkpoints = meta.checkpoints.clone();
            exit
        }
        (
            Some(TerminalCandidate::BudgetReached {
                used_tokens,
                limit_tokens,
                checkpoint_ids,
            }),
            Ok(extra_ids),
        ) => {
            let mut merged = meta.checkpoints.clone();
            for id in checkpoint_ids.into_iter().chain(extra_ids) {
                if !merged.contains(&id) {
                    merged.push(id);
                }
            }
            EngineExit {
                transport: TransportEnd::Completed,
                reason: Some(TurnStopReason::BudgetReached),
                steps: 0,
                assistant_message_id: None,
                checkpoints: merged,
                error: None,
                message: None,
                budget_reached: Some((used_tokens, limit_tokens)),
            }
        }
        (None, Ok(extra_ids)) => {
            let mut merged = meta.checkpoints.clone();
            for id in extra_ids {
                if !merged.contains(&id) {
                    merged.push(id);
                }
            }
            let mut exit = EngineExit::premature_eof(PREMATURE_EOF_MESSAGE_RU);
            exit.checkpoints = merged;
            exit
        }
    }
}

fn map_external_error_exit(err: ExternalRuntimeError) -> EngineExit {
    match err {
        ExternalRuntimeError::Cancelled => EngineExit::cancelled(),
        ExternalRuntimeError::PrematureEof => EngineExit::premature_eof(PREMATURE_EOF_MESSAGE_RU),
        ExternalRuntimeError::Protocol(_) | ExternalRuntimeError::FrameTooLarge { .. } => {
            EngineExit::protocol_failed(err.user_message_ru())
        }
        ExternalRuntimeError::Timeout => EngineExit {
            transport: TransportEnd::TimedOut,
            reason: Some(TurnStopReason::Error),
            steps: 0,
            assistant_message_id: None,
            checkpoints: Vec::new(),
            error: None,
            message: Some(err.user_message_ru()),
            budget_reached: None,
        },
        ExternalRuntimeError::AdvancedModeDisabled
        | ExternalRuntimeError::InvalidManifest { .. }
        | ExternalRuntimeError::ManifestTooLarge { .. }
        | ExternalRuntimeError::ManifestNotFound(_)
        | ExternalRuntimeError::ExecutableNotFound(_)
        | ExternalRuntimeError::ExecutableNotFile(_)
        | ExternalRuntimeError::ConsentRequired { .. }
        | ExternalRuntimeError::Storage(_) => EngineExit::setup_failed(err.user_message_ru()),
        ExternalRuntimeError::Io(_) | ExternalRuntimeError::ProcessExited { .. } => EngineExit {
            transport: TransportEnd::RemoteFailed,
            reason: Some(TurnStopReason::Error),
            steps: 0,
            assistant_message_id: None,
            checkpoints: Vec::new(),
            error: None,
            message: Some(err.user_message_ru()),
            budget_reached: None,
        },
    }
}
