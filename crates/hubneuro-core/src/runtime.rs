//! Runtime engine abstraction and capability reporting.

use std::future::Future;
use std::pin::Pin;

use tokio::sync::mpsc;

use crate::agent::{AgentContext, AgentEvent, TurnOptions, run_agent_turn_with_options};
use crate::gateway::GatewayError;

/// How a runtime capability is guaranteed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Enforcement {
    EnforcedByCore,
    ReportedByRuntime,
    Unsupported,
    Unknown,
}

/// Identifier of the active execution engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuntimeId {
    Native,
}

impl RuntimeId {
    pub fn as_str(self) -> &'static str {
        match self {
            RuntimeId::Native => "native",
        }
    }
}

/// Explicit capability matrix reported by a [`RuntimeEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeCapabilities {
    pub streaming: Enforcement,
    pub structured_events: Enforcement,
    pub workspace_jail: Enforcement,
    pub tool_approval: Enforcement,
    pub checkpoints: Enforcement,
    pub token_budget: Enforcement,
    pub quota_headers: Enforcement,
    pub cache_usage: Enforcement,
    pub cancellation: Enforcement,
    pub read_only: Enforcement,
}

impl RuntimeCapabilities {
    pub const fn native() -> Self {
        Self {
            streaming: Enforcement::EnforcedByCore,
            structured_events: Enforcement::EnforcedByCore,
            workspace_jail: Enforcement::EnforcedByCore,
            tool_approval: Enforcement::EnforcedByCore,
            checkpoints: Enforcement::EnforcedByCore,
            token_budget: Enforcement::EnforcedByCore,
            quota_headers: Enforcement::ReportedByRuntime,
            cache_usage: Enforcement::ReportedByRuntime,
            cancellation: Enforcement::EnforcedByCore,
            read_only: Enforcement::EnforcedByCore,
        }
    }
}

/// Boxed future returned by [`RuntimeEngine::run_turn`] to keep the trait object-safe.
pub type RuntimeTurnFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(), GatewayError>> + 'a>>;

/// Object-safe execution engine contract over [`AgentEvent`].
pub trait RuntimeEngine: Send + Sync {
    fn id(&self) -> RuntimeId;
    fn capabilities(&self) -> RuntimeCapabilities;
    fn run_turn<'a>(
        &'a self,
        ctx: AgentContext<'a>,
        prompt: &'a str,
        options: TurnOptions,
        events: mpsc::Sender<AgentEvent>,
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
        ctx: AgentContext<'a>,
        prompt: &'a str,
        options: TurnOptions,
        events: mpsc::Sender<AgentEvent>,
    ) -> RuntimeTurnFuture<'a> {
        Box::pin(run_agent_turn_with_options(ctx, prompt, options, events))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_engine_is_object_safe_and_reports_capabilities() {
        let engine: Box<dyn RuntimeEngine> = Box::new(NativeCoreEngine::new());
        assert_eq!(engine.id(), RuntimeId::Native);
        assert_eq!(engine.id().as_str(), "native");
        let caps = engine.capabilities();
        assert_eq!(caps.streaming, Enforcement::EnforcedByCore);
        assert_eq!(caps.workspace_jail, Enforcement::EnforcedByCore);
        assert_eq!(caps.checkpoints, Enforcement::EnforcedByCore);
        assert_eq!(caps.quota_headers, Enforcement::ReportedByRuntime);
        assert_eq!(caps.cache_usage, Enforcement::ReportedByRuntime);
        assert_eq!(caps.read_only, Enforcement::EnforcedByCore);
    }
}
