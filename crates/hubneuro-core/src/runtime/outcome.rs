//! Runtime outcome, event, capability honesty, and exit types.

use crate::agent::{
    ApprovalChoice, PlanEntry, ToolExecutionStatus, TurnStopReason,
};
use crate::gateway::{GatewayError, Usage};
use crate::governor::QuotaZone;
use crate::quota::QuotaHeaders;
use crate::security::ToolKind;
use crate::task_state::{CompletionStatus, TaskPhase};
use crate::tools::{ApprovalRequest, DiffPayload};
use crate::verify::VerificationReport;
use hubneuro_skills::{Applied, Omitted};
use tokio::sync::oneshot;

/// Approved Russian UI text when an external runtime ends at EOF without a terminal marker.
pub const PREMATURE_EOF_MESSAGE_RU: &str =
    "Внешний движок завершился без подтверждённого итога. Проверьте изменения в папке вручную.";

/// Approved Russian UI text when an engine reports conflicting terminal events.
pub const PROTOCOL_CONFLICT_MESSAGE_RU: &str =
    "Внешний движок прислал противоречивый итог работы. Сессия остановлена.";

/// Approved Russian UI text when a hard spending limit is unavailable for the turn.
pub const BUDGET_UNAVAILABLE_MESSAGE_RU: &str =
    "Точный лимит расходов недоступен для этого запуска.";

/// How a runtime capability is guaranteed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuaranteeLevel {
    EnforcedByCore,
    ReportedByRuntime,
    Unsupported,
    Unknown,
}

/// Backwards-compatible alias for [`GuaranteeLevel`].
pub type Enforcement = GuaranteeLevel;

/// Identifier of the active execution engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuntimeId {
    Native,
    Acp,
    ExternalCli,
}

impl RuntimeId {
    pub const fn as_str(self) -> &'static str {
        match self {
            RuntimeId::Native => "native",
            RuntimeId::Acp => "acp",
            RuntimeId::ExternalCli => "external_cli",
        }
    }
}

/// Monotonic identifier of one coordinated turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TurnId(pub u64);

/// Explicit capability matrix reported by a runtime engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeCapabilities {
    pub streaming: GuaranteeLevel,
    pub structured_events: GuaranteeLevel,
    pub workspace_jail: GuaranteeLevel,
    pub tool_approval: GuaranteeLevel,
    pub checkpoints: GuaranteeLevel,
    pub token_budget: GuaranteeLevel,
    pub quota_headers: GuaranteeLevel,
    pub cache_usage: GuaranteeLevel,
    pub cancellation: GuaranteeLevel,
    pub read_only: GuaranteeLevel,
}

impl RuntimeCapabilities {
    pub const fn native() -> Self {
        Self {
            streaming: GuaranteeLevel::EnforcedByCore,
            structured_events: GuaranteeLevel::EnforcedByCore,
            workspace_jail: GuaranteeLevel::EnforcedByCore,
            tool_approval: GuaranteeLevel::EnforcedByCore,
            checkpoints: GuaranteeLevel::EnforcedByCore,
            token_budget: GuaranteeLevel::EnforcedByCore,
            quota_headers: GuaranteeLevel::ReportedByRuntime,
            cache_usage: GuaranteeLevel::ReportedByRuntime,
            cancellation: GuaranteeLevel::EnforcedByCore,
            read_only: GuaranteeLevel::EnforcedByCore,
        }
    }

    /// Honest capabilities for an ACP adapter (host-mediated writes differ from external actions).
    pub fn acp(
        ext: &crate::external_runtime::ExternalCapabilities,
        uses_proxy: bool,
    ) -> Self {
        use crate::external_runtime::CapabilityEnforcement;
        let write_mediated = ext.write == CapabilityEnforcement::HostMediated;
        let write_disabled = ext.write == CapabilityEnforcement::Disabled;
        let read_mediated = ext.read == CapabilityEnforcement::HostMediated;
        let jail = if (write_mediated || write_disabled) && read_mediated {
            GuaranteeLevel::EnforcedByCore
        } else {
            GuaranteeLevel::Unknown
        };
        Self {
            streaming: GuaranteeLevel::ReportedByRuntime,
            structured_events: GuaranteeLevel::ReportedByRuntime,
            workspace_jail: jail,
            tool_approval: if write_mediated {
                GuaranteeLevel::EnforcedByCore
            } else {
                GuaranteeLevel::Unknown
            },
            checkpoints: if write_mediated {
                GuaranteeLevel::EnforcedByCore
            } else if write_disabled {
                GuaranteeLevel::Unsupported
            } else {
                GuaranteeLevel::Unknown
            },
            token_budget: if uses_proxy {
                GuaranteeLevel::EnforcedByCore
            } else {
                GuaranteeLevel::Unknown
            },
            quota_headers: if uses_proxy {
                GuaranteeLevel::ReportedByRuntime
            } else {
                GuaranteeLevel::Unknown
            },
            cache_usage: if uses_proxy {
                GuaranteeLevel::ReportedByRuntime
            } else {
                GuaranteeLevel::Unknown
            },
            cancellation: GuaranteeLevel::ReportedByRuntime,
            read_only: if write_disabled {
                GuaranteeLevel::EnforcedByCore
            } else {
                GuaranteeLevel::Unknown
            },
        }
    }

    /// Honest capabilities for a structured external CLI adapter.
    pub fn external_cli(uses_proxy: bool) -> Self {
        Self {
            streaming: GuaranteeLevel::ReportedByRuntime,
            structured_events: GuaranteeLevel::ReportedByRuntime,
            workspace_jail: GuaranteeLevel::Unsupported,
            tool_approval: GuaranteeLevel::Unsupported,
            checkpoints: GuaranteeLevel::Unsupported,
            token_budget: if uses_proxy {
                GuaranteeLevel::EnforcedByCore
            } else {
                GuaranteeLevel::Unknown
            },
            quota_headers: if uses_proxy {
                GuaranteeLevel::ReportedByRuntime
            } else {
                GuaranteeLevel::Unknown
            },
            cache_usage: if uses_proxy {
                GuaranteeLevel::ReportedByRuntime
            } else {
                GuaranteeLevel::Unknown
            },
            cancellation: GuaranteeLevel::ReportedByRuntime,
            read_only: GuaranteeLevel::Unknown,
        }
    }
}

/// Transport-level termination classification independent from verification status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportEnd {
    Completed,
    Cancelled,
    PrematureEof,
    TimedOut,
    SetupFailed,
    ProtocolFailed,
    RemoteFailed,
}

/// Exit summary returned once by a runtime future.
#[derive(Debug, Clone)]
pub struct EngineExit {
    pub transport: TransportEnd,
    pub reason: Option<TurnStopReason>,
    pub steps: u32,
    pub assistant_message_id: Option<i64>,
    pub checkpoints: Vec<i64>,
    pub error: Option<GatewayError>,
    pub message: Option<String>,
    pub budget_reached: Option<(u32, u32)>,
}

impl EngineExit {
    pub fn completed(
        steps: u32,
        reason: TurnStopReason,
        checkpoints: Vec<i64>,
        assistant_message_id: Option<i64>,
    ) -> Self {
        Self {
            transport: TransportEnd::Completed,
            reason: Some(reason),
            steps,
            assistant_message_id,
            checkpoints,
            error: None,
            message: None,
            budget_reached: None,
        }
    }

    pub fn cancelled() -> Self {
        Self {
            transport: TransportEnd::Cancelled,
            reason: Some(TurnStopReason::Cancelled),
            steps: 0,
            assistant_message_id: None,
            checkpoints: Vec::new(),
            error: None,
            message: None,
            budget_reached: None,
        }
    }

    pub fn premature_eof(message: impl Into<String>) -> Self {
        Self {
            transport: TransportEnd::PrematureEof,
            reason: Some(TurnStopReason::Error),
            steps: 0,
            assistant_message_id: None,
            checkpoints: Vec::new(),
            error: None,
            message: Some(message.into()),
            budget_reached: None,
        }
    }

    pub fn protocol_failed(message: impl Into<String>) -> Self {
        Self {
            transport: TransportEnd::ProtocolFailed,
            reason: Some(TurnStopReason::Error),
            steps: 0,
            assistant_message_id: None,
            checkpoints: Vec::new(),
            error: None,
            message: Some(message.into()),
            budget_reached: None,
        }
    }

    pub fn setup_failed(message: impl Into<String>) -> Self {
        Self {
            transport: TransportEnd::SetupFailed,
            reason: Some(TurnStopReason::Error),
            steps: 0,
            assistant_message_id: None,
            checkpoints: Vec::new(),
            error: None,
            message: Some(message.into()),
            budget_reached: None,
        }
    }

    pub fn remote_failed(error: GatewayError) -> Self {
        Self {
            transport: TransportEnd::RemoteFailed,
            reason: Some(TurnStopReason::Error),
            steps: 0,
            assistant_message_id: None,
            checkpoints: Vec::new(),
            error: Some(error),
            message: None,
            budget_reached: None,
        }
    }
}

/// Aggregated usage summary for a completed or interrupted turn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsageSummary {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub total_tokens: u64,
    pub steps_with_usage: u32,
    pub budget_guaranteed: bool,
}

impl UsageSummary {
    pub fn record(&mut self, usage: &Usage) {
        self.prompt_tokens = self.prompt_tokens.saturating_add(u64::from(usage.prompt_tokens));
        self.completion_tokens = self
            .completion_tokens
            .saturating_add(u64::from(usage.completion_tokens));
        self.cached_tokens = self.cached_tokens.saturating_add(u64::from(usage.cached_tokens));
        let total = if usage.total_tokens > 0 {
            u64::from(usage.total_tokens)
        } else {
            u64::from(usage.prompt_tokens.saturating_add(usage.completion_tokens))
        };
        self.total_tokens = self.total_tokens.saturating_add(total);
        self.steps_with_usage = self.steps_with_usage.saturating_add(1);
    }

    /// Records usage while returning `Some(cached)` only when the caller confirmed presence.
    pub fn record_with_cached_opt(
        &mut self,
        usage: &Usage,
        cached_opt: Option<u64>,
    ) -> Option<u64> {
        self.prompt_tokens = self.prompt_tokens.saturating_add(u64::from(usage.prompt_tokens));
        self.completion_tokens = self
            .completion_tokens
            .saturating_add(u64::from(usage.completion_tokens));
        if let Some(cached) = cached_opt {
            self.cached_tokens = self.cached_tokens.saturating_add(cached);
        }
        let total = if usage.total_tokens > 0 {
            u64::from(usage.total_tokens)
        } else {
            u64::from(usage.prompt_tokens.saturating_add(usage.completion_tokens))
        };
        self.total_tokens = self.total_tokens.saturating_add(total);
        self.steps_with_usage = self.steps_with_usage.saturating_add(1);
        cached_opt
    }
}

/// Presence-preserving cache token accumulator keeping `None` distinct from `Some(0)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CachedUsagePresence {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    /// `None` when no sample reported cache metrics or any sample omitted/conflicted.
    /// `Some(0)` strictly when every recorded sample explicitly reported `0`.
    pub cached_tokens: Option<u64>,
    pub samples: u32,
    pub incomplete: bool,
}

impl CachedUsagePresence {
    pub fn record(&mut self, prompt: Option<u64>, cached: Option<u64>, completion: Option<u64>) {
        self.samples = self.samples.saturating_add(1);
        if let Some(p) = prompt {
            self.prompt_tokens = self.prompt_tokens.saturating_add(p);
        }
        if let Some(comp) = completion {
            self.completion_tokens = self.completion_tokens.saturating_add(comp);
        }
        match (prompt, cached) {
            (Some(p), Some(c)) if c <= p => {
                if !self.incomplete {
                    self.cached_tokens = Some(self.cached_tokens.unwrap_or(0).saturating_add(c));
                }
            }
            _ => {
                self.incomplete = true;
                self.cached_tokens = None;
            }
        }
        self.total_tokens = self.prompt_tokens.saturating_add(self.completion_tokens);
    }

    pub fn cached_tokens_opt(&self) -> Option<u64> {
        if self.incomplete || self.samples == 0 {
            None
        } else {
            self.cached_tokens
        }
    }
}

/// Single authoritative terminal outcome emitted by [`super::coordinator::coordinate`].
#[derive(Debug, Clone)]
pub struct TurnOutcome {
    pub id: TurnId,
    pub engine: RuntimeId,
    pub exit: EngineExit,
    pub status: CompletionStatus,
    pub checkpoints: Vec<i64>,
    pub verification: Option<VerificationReport>,
    pub usage: UsageSummary,
    pub cache: CachedUsagePresence,
    pub unconfirmed_writes: Vec<(i64, String)>,
}

/// Non-terminal events forwarded by runtime engines during a turn.
#[derive(Debug)]
pub enum EngineEvent {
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
        view: crate::security::ApprovalView,
        diff: Option<DiffPayload>,
        reply: oneshot::Sender<crate::security::ApprovalReply>,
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
    Usage(Usage),
    UsageReceipt(std::sync::Arc<super::accounting::UsageReceipt>),
}

/// Sequenced non-terminal event delivered to frontends by the coordinator.
#[derive(Debug)]
pub struct TurnEvent {
    pub turn_id: TurnId,
    pub seq: u64,
    pub event: EngineEvent,
}

#[cfg(test)]
mod tests {
    use super::CachedUsagePresence;

    #[test]
    fn cached_usage_presence_keeps_prompt_and_completion_when_cache_missing_or_conflicting() {
        let mut omitted = CachedUsagePresence::default();
        omitted.record(Some(100), None, Some(10));
        assert_eq!(omitted.prompt_tokens, 100);
        assert_eq!(omitted.completion_tokens, 10);
        assert_eq!(omitted.total_tokens, 110);
        assert_eq!(omitted.cached_tokens_opt(), None);
        assert!(omitted.incomplete);

        let mut conflicting = CachedUsagePresence::default();
        conflicting.record(Some(100), Some(150), Some(10));
        assert_eq!(conflicting.prompt_tokens, 100);
        assert_eq!(conflicting.completion_tokens, 10);
        assert_eq!(conflicting.total_tokens, 110);
        assert_eq!(conflicting.cached_tokens_opt(), None);
        assert!(conflicting.incomplete);

        let mut explicit_zero = CachedUsagePresence::default();
        explicit_zero.record(Some(100), Some(0), Some(10));
        assert_eq!(explicit_zero.prompt_tokens, 100);
        assert_eq!(explicit_zero.completion_tokens, 10);
        assert_eq!(explicit_zero.total_tokens, 110);
        assert_eq!(explicit_zero.cached_tokens_opt(), Some(0));
        assert!(!explicit_zero.incomplete);

        let mut mixed = CachedUsagePresence::default();
        mixed.record(Some(100), Some(80), Some(5));
        mixed.record(Some(50), None, Some(7));
        assert_eq!(mixed.prompt_tokens, 150);
        assert_eq!(mixed.completion_tokens, 12);
        assert_eq!(mixed.total_tokens, 162);
        assert_eq!(mixed.cached_tokens_opt(), None);
        assert!(mixed.incomplete);
    }
}
