//! Runtime engine abstraction, capability honesty, and single-terminal coordination.

pub mod accounting;
pub mod coordinator;
pub mod outcome;

pub use accounting::{
    Booking, ChargePhase, InFlight, MeterMode, ReservedSend, SampleOrigin, TurnAccounting,
    UsageFault, UsageReceipt, UsageSample, cache_share_from_receipts, summarize,
};
pub use coordinator::{
    BridgeMeta, COORDINATOR_CHANNEL_CAPACITY, NativeCoreEngine, RuntimeEngine, RuntimeInput,
    RuntimeTurnFuture, TerminalCandidate, coordinate, reconcile_external_exit,
    reconcile_gateway_exit, run_agent_future_with_bridge,
};
pub use outcome::{
    BUDGET_UNAVAILABLE_MESSAGE_RU, CachedUsagePresence, Enforcement, EngineEvent, EngineExit,
    GuaranteeLevel, PREMATURE_EOF_MESSAGE_RU, PROTOCOL_CONFLICT_MESSAGE_RU, RuntimeCapabilities,
    RuntimeId, TransportEnd, TurnEvent, TurnId, TurnOutcome, UsageSummary,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_engine_is_object_safe_and_reports_capabilities() {
        let engine: Box<dyn RuntimeEngine> = Box::new(NativeCoreEngine::new());
        assert_eq!(engine.id(), RuntimeId::Native);
        assert_eq!(engine.id().as_str(), "native");
        let caps = engine.capabilities();
        assert_eq!(caps.streaming, GuaranteeLevel::EnforcedByCore);
        assert_eq!(caps.workspace_jail, GuaranteeLevel::EnforcedByCore);
        assert_eq!(caps.checkpoints, GuaranteeLevel::EnforcedByCore);
        assert_eq!(caps.quota_headers, GuaranteeLevel::ReportedByRuntime);
        assert_eq!(caps.cache_usage, GuaranteeLevel::ReportedByRuntime);
        assert_eq!(caps.read_only, GuaranteeLevel::EnforcedByCore);
    }
}
