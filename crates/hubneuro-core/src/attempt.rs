//! Unified global attempt budget, cycle-free model routing, and retry policy.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;
use url::Url;

use crate::protocol::{
    Api, HttpMode, PAUSE_RETRY_THRESHOLD, RetryFloor, RouteKey, ServiceCode, should_pause_retry,
};

/// Maximum extra network sends permitted across an entire task tree
/// (shared across retries, fallbacks, repairs, and remote compaction).
pub const DEFAULT_EXTRA_ATTEMPTS: u8 = 2;
/// Maximum retry backoff jitter added on top of exponential base delay.
pub const MAX_BACKOFF_JITTER_MS: u64 = 250;
const MAX_ALIAS_HOPS: usize = 16;

/// Canonical model identity scoped to endpoint origin and deployment/base path.
#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub struct ModelKey {
    pub origin: String,
    pub deployment: String,
    pub canonical_id: String,
}

impl ModelKey {
    /// Builds a normalized [`ModelKey`], resolving static alias chains while
    /// preserving case, version tags, and suffixes. Rejects alias cycles and invalid URLs.
    pub fn new(
        origin_url: &str,
        deployment: &str,
        raw_id: &str,
        aliases: &BTreeMap<String, String>,
    ) -> Result<Self, Fault> {
        let origin = normalize_origin(origin_url).ok_or(Fault::Protocol)?;
        let dep = deployment.trim().trim_end_matches('/').to_owned();
        let canonical_id = resolve_alias_chain(raw_id, aliases)?;
        Ok(Self {
            origin,
            deployment: dep,
            canonical_id,
        })
    }

    /// Constructs a canonical key directly when origin and ID are already normalized.
    pub fn direct(
        origin: impl Into<String>,
        deployment: impl Into<String>,
        canonical_id: impl Into<String>,
    ) -> Self {
        Self {
            origin: origin.into(),
            deployment: deployment.into(),
            canonical_id: canonical_id.into(),
        }
    }
}

/// Reason consuming one slot from the shared [`AttemptTree`].
#[derive(Clone, Copy, Eq, PartialEq, Hash, Debug)]
pub enum Extra {
    Retry,
    Fallback,
    Repair,
    RemoteCompaction,
}

/// Delivery state known when a send or stream failed.
#[derive(Clone, Copy, Eq, PartialEq, Hash, Debug)]
pub enum Delivery {
    NotSent,
    Refused,
    Started,
    Partial,
    Unknown,
}

/// Normalized fault classification governing retry/fallback decisions.
#[derive(Clone, Copy, Eq, PartialEq, Hash, Debug)]
pub enum Fault {
    Rpm,
    UpstreamLimited,
    Busy(u16),
    Reset,
    Connect,
    Idle,
    MultiIp,
    Quota,
    Auth,
    Policy,
    Protocol,
    Cancelled,
    Unknown,
}

/// Action recommended by the legacy [`decide`] API.
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum Next {
    Wait(Duration),
    Switch(ModelKey),
    Stop(Fault),
}

/// Unified public retry decision with explicit pause and permit semantics.
#[derive(Debug)]
pub enum RetryAction {
    Stop(Fault),
    Pause { reason: Fault, floor: RetryFloor },
    Retry {
        route: RouteKey,
        mode: HttpMode,
        not_before: Instant,
        permit: AttemptPermit,
    },
}

/// Transport evidence for the single pre-delivery HTTP/2 -> HTTP/1.1 fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum H2Evidence {
    NotApplicable,
    NegotiationFailedBeforeRequest,
}

static NEXT_TREE_ID: AtomicU64 = AtomicU64::new(1);

/// Non-cloneable permit proving one extra attempt slot was claimed from [`AttemptTree`].
#[derive(Debug)]
pub struct AttemptPermit {
    tree_id: u64,
    kind: Extra,
    target: ModelKey,
}

impl AttemptPermit {
    pub fn kind(&self) -> Extra {
        self.kind
    }

    pub fn target(&self) -> &ModelKey {
        &self.target
    }
}

/// Task-wide extra-attempt budget shared by root turn and any child branches.
#[derive(Debug)]
pub struct AttemptTree {
    tree_id: u64,
    max_extra: u8,
    extra_left: u8,
    deadline: Instant,
    h2_fallback_used: bool,
}

impl AttemptTree {
    pub fn new(deadline: Instant) -> Self {
        Self::with_limit(DEFAULT_EXTRA_ATTEMPTS, deadline)
    }

    pub fn with_limit(extra_left: u8, deadline: Instant) -> Self {
        Self {
            tree_id: NEXT_TREE_ID.fetch_add(1, Ordering::Relaxed),
            max_extra: extra_left,
            extra_left,
            deadline,
            h2_fallback_used: false,
        }
    }

    pub fn shared(deadline: Instant) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self::new(deadline)))
    }

    pub fn extra_left(&self) -> u8 {
        self.extra_left
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Atomically claims one extra attempt slot.
    pub fn claim(
        &mut self,
        kind: Extra,
        target: ModelKey,
        now: Instant,
    ) -> Result<AttemptPermit, Fault> {
        if now >= self.deadline {
            return Err(Fault::Idle);
        }
        if self.extra_left == 0 {
            return Err(Fault::Quota);
        }
        self.extra_left -= 1;
        Ok(AttemptPermit {
            tree_id: self.tree_id,
            kind,
            target,
        })
    }

    /// Claims one shared `Extra::Retry` slot for a single pre-delivery H2 -> H1 fallback.
    ///
    /// Uses the same root `extra_left` budget (never an extra reserve) and can be
    /// consumed at most once per attempt tree.
    pub fn claim_h2_fallback(
        &mut self,
        target: ModelKey,
        now: Instant,
    ) -> Result<AttemptPermit, Fault> {
        if self.h2_fallback_used {
            return Err(Fault::Protocol);
        }
        let permit = self.claim(Extra::Retry, target, now)?;
        self.h2_fallback_used = true;
        Ok(permit)
    }

    pub fn h2_fallback_used(&self) -> bool {
        self.h2_fallback_used
    }

    /// Returns a permit strictly to its originating tree if the request was never sent over I/O.
    pub fn release_unsent(&mut self, permit: AttemptPermit) {
        if permit.tree_id != self.tree_id {
            return;
        }
        self.extra_left = self.extra_left.saturating_add(1).min(self.max_extra);
    }
}

/// Per-route visited-model history preventing `A -> B -> alias(A)` cycles.
#[derive(Clone, Debug)]
pub struct RouteState {
    pub active: ModelKey,
    pub visited: HashSet<ModelKey>,
    pub same_retries: u8,
}

impl RouteState {
    pub fn new(initial: ModelKey) -> Self {
        let mut visited = HashSet::new();
        visited.insert(initial.clone());
        Self {
            active: initial,
            visited,
            same_retries: 0,
        }
    }

    /// Forks a child branch that inherits the parent's `visited` set.
    pub fn child_branch(&self) -> Self {
        Self {
            active: self.active.clone(),
            visited: self.visited.clone(),
            same_retries: 0,
        }
    }

    /// True strictly when `candidate` shares origin and has not been visited yet.
    pub fn can_switch_to(&self, candidate: &ModelKey) -> bool {
        candidate.origin == self.active.origin
            && candidate.deployment == self.active.deployment
            && !self.visited.contains(candidate)
    }

    /// Commits a previously validated switch to `target`.
    pub fn commit_switch(&mut self, target: ModelKey) -> Result<(), Fault> {
        if !self.can_switch_to(&target) {
            return Err(Fault::Protocol);
        }
        self.visited.insert(target.clone());
        self.active = target;
        self.same_retries = 0;
        Ok(())
    }

    pub fn record_retry(&mut self) {
        self.same_retries = self.same_retries.saturating_add(1);
    }
}

/// Computes retry wait preserving the full server `Retry-After` interval.
pub fn retry_backoff_duration(
    same_retries: u8,
    retry_after: Option<Duration>,
    jitter_ms: u64,
) -> Duration {
    let base_ms: u64 = if same_retries == 0 { 500 } else { 1_000 };
    let local = Duration::from_millis(base_ms.saturating_add(jitter_ms.min(MAX_BACKOFF_JITTER_MS)));
    match retry_after {
        Some(server) if server > local => server,
        _ => local,
    }
}

/// Decides whether to retry, switch model, or stop based on fault, delivery, and remaining budget.
pub fn decide(
    route: &RouteState,
    tree: &AttemptTree,
    fault: Fault,
    delivery: Delivery,
    retry_after: Option<Duration>,
    candidate: Option<ModelKey>,
) -> Next {
    decide_at(
        route,
        tree,
        fault,
        delivery,
        retry_after,
        candidate,
        Instant::now(),
        0,
    )
}

/// Internal route-independent plan before permit claiming or legacy mapping.
#[derive(Clone, Debug)]
enum RetryPlan {
    Stop(Fault),
    Pause { reason: Fault, floor: RetryFloor },
    Retry { target: ModelKey, delay: Duration },
}

#[allow(clippy::too_many_arguments)]
fn evaluate_retry_plan(
    route: &RouteState,
    tree: &AttemptTree,
    fault: Fault,
    delivery: Delivery,
    service: Option<ServiceCode>,
    floor: RetryFloor,
    candidate: Option<ModelKey>,
    now: Instant,
    jitter_ms: u64,
) -> RetryPlan {
    if fault == Fault::Cancelled {
        return RetryPlan::Stop(fault);
    }
    // Never retry after partial/started/unknown delivery or fatal/policy faults.
    if !matches!(delivery, Delivery::NotSent | Delivery::Refused) {
        return RetryPlan::Stop(fault);
    }
    if service.is_some_and(|code| !service_allows_auto_retry(code)) {
        return RetryPlan::Stop(fault);
    }
    if !is_retryable_fault(fault) {
        return RetryPlan::Stop(fault);
    }
    if tree.extra_left == 0 || now >= tree.deadline {
        return RetryPlan::Stop(fault);
    }
    // 502/503 alone do not prove POST safety unless delivery explicitly proved refusal/non-send.
    if matches!(fault, Fault::Busy(502 | 503)) && delivery != Delivery::NotSent {
        return RetryPlan::Stop(fault);
    }

    let remaining = tree.deadline.saturating_duration_since(now);
    let retry_after = match floor {
        RetryFloor::Absent => None,
        RetryFloor::Manual => {
            return RetryPlan::Pause {
                reason: fault,
                floor: RetryFloor::Manual,
            };
        }
        RetryFloor::After(wait) if wait > PAUSE_RETRY_THRESHOLD => {
            return RetryPlan::Pause {
                reason: fault,
                floor: RetryFloor::After(wait),
            };
        }
        RetryFloor::After(wait) if wait >= remaining => {
            return RetryPlan::Stop(fault);
        }
        RetryFloor::After(wait) => Some(wait),
    };

    let delay = retry_backoff_duration(route.same_retries, retry_after, jitter_ms);
    if delay >= remaining {
        return RetryPlan::Stop(fault);
    }

    // First try one retry on the same model, then approved unseen fallback, then final retry.
    if route.same_retries == 0 {
        return RetryPlan::Retry {
            target: route.active.clone(),
            delay,
        };
    }
    if let Some(cand) = candidate
        && route.can_switch_to(&cand)
    {
        return RetryPlan::Retry {
            target: cand,
            delay,
        };
    }
    if route.same_retries < DEFAULT_EXTRA_ATTEMPTS {
        return RetryPlan::Retry {
            target: route.active.clone(),
            delay,
        };
    }
    RetryPlan::Stop(fault)
}

fn route_key_for(model: &ModelKey, api: Api) -> RouteKey {
    RouteKey {
        origin: model.origin.clone(),
        deployment: model.deployment.clone(),
        model: model.canonical_id.clone(),
        api,
        adapter_rev: 0,
        policy_rev: 0,
    }
}

/// Deterministic clock- and jitter-injected variant of [`decide`].
///
/// Legacy mapping: explicit pauses (`Manual`, >30s server wait) and expired
/// deadlines map to `Stop`; caller-facing code should use [`decide_action_at`]
/// to distinguish `Pause` from `Stop` and receive `not_before` with a permit.
#[allow(clippy::too_many_arguments)]
pub fn decide_at(
    route: &RouteState,
    tree: &AttemptTree,
    fault: Fault,
    delivery: Delivery,
    retry_after: Option<Duration>,
    candidate: Option<ModelKey>,
    now: Instant,
    jitter_ms: u64,
) -> Next {
    let floor = retry_after
        .map(RetryFloor::After)
        .unwrap_or(RetryFloor::Absent);
    let plan = evaluate_retry_plan(
        route, tree, fault, delivery, None, floor, candidate, now, jitter_ms,
    );
    match plan {
        RetryPlan::Stop(fault) | RetryPlan::Pause { reason: fault, .. } => Next::Stop(fault),
        RetryPlan::Retry { target, delay } => {
            if target == route.active {
                if route.same_retries == 0 || route.same_retries < DEFAULT_EXTRA_ATTEMPTS {
                    Next::Wait(delay)
                } else {
                    Next::Stop(fault)
                }
            } else {
                Next::Switch(target)
            }
        }
    }
}

/// Unified public decision carrying pause semantics, `not_before`, and one-shot permit.
#[allow(clippy::too_many_arguments)]
pub fn decide_action_at(
    route: &RouteState,
    tree: &mut AttemptTree,
    fault: Fault,
    delivery: Delivery,
    service: Option<ServiceCode>,
    floor: RetryFloor,
    candidate: Option<ModelKey>,
    h2_evidence: H2Evidence,
    current_mode: HttpMode,
    api: Api,
    now: Instant,
    jitter_ms: u64,
) -> RetryAction {
    let plan = evaluate_retry_plan(
        route, tree, fault, delivery, service, floor, candidate, now, jitter_ms,
    );
    match plan {
        RetryPlan::Stop(fault) => RetryAction::Stop(fault),
        RetryPlan::Pause { reason, floor } => RetryAction::Pause { reason, floor },
        RetryPlan::Retry { target, delay } => {
            let Some(not_before) = now.checked_add(delay) else {
                return RetryAction::Stop(fault);
            };
            let (mode, permit) = if h2_evidence == H2Evidence::NegotiationFailedBeforeRequest
                && current_mode == HttpMode::Negotiated
                && delivery == Delivery::NotSent
            {
                match tree.claim_h2_fallback(target.clone(), now) {
                    Ok(permit) => (HttpMode::H1Only, permit),
                    Err(error) => return RetryAction::Stop(error),
                }
            } else {
                let kind = if target != route.active {
                    Extra::Fallback
                } else {
                    Extra::Retry
                };
                match tree.claim(kind, target.clone(), now) {
                    Ok(permit) => (current_mode, permit),
                    Err(error) => return RetryAction::Stop(error),
                }
            };
            RetryAction::Retry {
                route: route_key_for(&target, api),
                mode,
                not_before,
                permit,
            }
        }
    }
}

/// Service codes that must never trigger automatic retries.
pub fn service_allows_auto_retry(code: ServiceCode) -> bool {
    !matches!(
        code,
        ServiceCode::Paused
            | ServiceCode::ClientNotAllowed
            | ServiceCode::InvalidPrompt
            | ServiceCode::ContextTooLong
            | ServiceCode::HtmlInsteadOfApi
    )
}

/// Retry decision honoring both `RetryFloor` and non-retryable service codes.
#[allow(clippy::too_many_arguments)]
pub fn decide_with_retry_floor(
    route: &RouteState,
    tree: &AttemptTree,
    fault: Fault,
    delivery: Delivery,
    service: Option<ServiceCode>,
    floor: RetryFloor,
    candidate: Option<ModelKey>,
    now: Instant,
    jitter_ms: u64,
) -> Next {
    let plan = evaluate_retry_plan(
        route, tree, fault, delivery, service, floor, candidate, now, jitter_ms,
    );
    match plan {
        RetryPlan::Stop(fault) | RetryPlan::Pause { reason: fault, .. } => Next::Stop(fault),
        RetryPlan::Retry { target, delay } => {
            if target == route.active {
                if route.same_retries == 0 || route.same_retries < DEFAULT_EXTRA_ATTEMPTS {
                    Next::Wait(delay)
                } else {
                    Next::Stop(fault)
                }
            } else {
                Next::Switch(target)
            }
        }
    }
}

/// One-shot pre-delivery HTTP/2 -> HTTP/1.1 fallback plan carrying its claimed permit.
#[derive(Debug)]
pub struct H2Fallback {
    pub http_mode: HttpMode,
    pub delay: Duration,
    permit: AttemptPermit,
}

impl H2Fallback {
    pub fn permit(&self) -> &AttemptPermit {
        &self.permit
    }

    pub fn into_permit(self) -> AttemptPermit {
        self.permit
    }
}

/// Plans the single allowed pre-delivery H2 -> H1 fallback using the shared attempt budget.
pub fn plan_h2_fallback(
    route: &RouteState,
    tree: &mut AttemptTree,
    current_mode: HttpMode,
    h2_negotiation_failed: bool,
    delivery: Delivery,
    floor: RetryFloor,
    now: Instant,
) -> Result<Option<H2Fallback>, Fault> {
    if !h2_negotiation_failed || current_mode != HttpMode::Negotiated {
        return Ok(None);
    }
    if !matches!(delivery, Delivery::NotSent | Delivery::Refused) {
        return Ok(None);
    }
    let remaining = tree.deadline.saturating_duration_since(now);
    let retry_after = match floor {
        RetryFloor::Absent => None,
        RetryFloor::Manual => return Ok(None),
        RetryFloor::After(wait) => {
            if should_pause_retry(floor, Some(remaining)).is_some() {
                return Ok(None);
            }
            Some(wait)
        }
    };
    let delay = retry_backoff_duration(route.same_retries, retry_after, 0);
    if delay >= remaining {
        return Ok(None);
    }
    let permit = tree.claim_h2_fallback(route.active.clone(), now)?;
    Ok(Some(H2Fallback {
        http_mode: HttpMode::H1Only,
        delay,
        permit,
    }))
}

pub fn is_retryable_fault(fault: Fault) -> bool {
    matches!(
        fault,
        Fault::Rpm
            | Fault::UpstreamLimited
            | Fault::Busy(429 | 502 | 503 | 504)
            | Fault::Reset
            | Fault::Connect
            | Fault::Idle
    )
}

fn normalize_origin(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port_part = match parsed.port() {
        Some(port) => {
            if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
                String::new()
            } else {
                format!(":{port}")
            }
        }
        None => String::new(),
    };
    Some(format!("{scheme}://{host}{port_part}"))
}

fn resolve_alias_chain(raw_id: &str, aliases: &BTreeMap<String, String>) -> Result<String, Fault> {
    let mut current = raw_id.trim().to_owned();
    if current.is_empty() {
        return Err(Fault::Protocol);
    }
    let mut seen = HashSet::new();
    seen.insert(current.clone());
    for _ in 0..MAX_ALIAS_HOPS {
        let Some(next) = aliases.get(&current) else {
            return Ok(current);
        };
        let next_trimmed = next.trim();
        if next_trimmed.is_empty() {
            return Err(Fault::Protocol);
        }
        if !seen.insert(next_trimmed.to_owned()) {
            return Err(Fault::Protocol);
        }
        current = next_trimmed.to_owned();
    }
    Err(Fault::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn model_key_normalizes_origin_preserves_case_and_blocks_alias_loops() {
        let mut aliases = BTreeMap::new();
        aliases.insert("alias-a".to_owned(), "Model-A-v2".to_owned());
        aliases.insert("alias-chain".to_owned(), "alias-a".to_owned());

        let k1 = ModelKey::new("HTTPS://API.EXAMPLE.COM:443", "/v1/", "alias-chain", &aliases)
            .expect("k1");
        let k2 = ModelKey::new("https://api.example.com", "/v1", "Model-A-v2", &aliases)
            .expect("k2");
        assert_eq!(k1, k2);
        assert_eq!(k1.canonical_id, "Model-A-v2");

        // Case in model ID stays significant.
        let k_lower = ModelKey::new("https://api.example.com", "/v1", "model-a-v2", &aliases)
            .expect("k_lower");
        assert_ne!(k1, k_lower);

        // Same model ID on a different origin is distinct and rejected for switch.
        let k_other = ModelKey::new("https://other.example.com", "/v1", "Model-A-v2", &aliases)
            .expect("k_other");
        assert_ne!(k1, k_other);

        // A -> B -> alias(A) cycle is stopped.
        let b = ModelKey::new("https://api.example.com", "/v1", "Model-B", &aliases).expect("b");
        let mut route = RouteState::new(k1.clone());
        assert!(route.can_switch_to(&b));
        assert!(!route.can_switch_to(&k_other));
        route.commit_switch(b).expect("switch to b");
        assert!(!route.can_switch_to(&k1));
        assert_eq!(route.commit_switch(k1), Err(Fault::Protocol));

        // Static alias cycle rejected.
        let mut loop_aliases = BTreeMap::new();
        loop_aliases.insert("x".to_owned(), "y".to_owned());
        loop_aliases.insert("y".to_owned(), "x".to_owned());
        assert_eq!(
            ModelKey::new("https://api.example.com", "/v1", "x", &loop_aliases),
            Err(Fault::Protocol)
        );
    }

    #[test]
    fn concurrent_claims_cannot_exceed_single_remaining_slot() {
        let tree = Arc::new(Mutex::new(AttemptTree::with_limit(
            1,
            Instant::now() + Duration::from_secs(30),
        )));
        let barrier = Arc::new(Barrier::new(2));
        let k = ModelKey::direct("https://api.example.com", "/v1", "m1");
        let mut handles = Vec::new();
        for _ in 0..2 {
            let t = Arc::clone(&tree);
            let b = Arc::clone(&barrier);
            let mk = k.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                let mut guard = t.lock().unwrap_or_else(|p| p.into_inner());
                guard.claim(Extra::Retry, mk, Instant::now()).is_ok()
            }));
        }
        let wins = handles
            .into_iter()
            .map(|h| h.join().expect("thread join"))
            .filter(|&won| won)
            .count();
        assert_eq!(wins, 1);
        assert_eq!(tree.lock().unwrap_or_else(|p| p.into_inner()).extra_left(), 0);
    }

    #[test]
    fn decide_blocks_partial_delivery_fatal_faults_and_preserves_retry_after() {
        let now = Instant::now();
        let a = ModelKey::direct("https://api.example.com", "/v1", "a");
        let b = ModelKey::direct("https://api.example.com", "/v1", "b");
        let route = RouteState::new(a.clone());
        let tree = AttemptTree::new(now + Duration::from_secs(120));

        assert_eq!(
            decide_at(
                &route,
                &tree,
                Fault::Reset,
                Delivery::Partial,
                None,
                Some(b.clone()),
                now,
                0
            ),
            Next::Stop(Fault::Reset)
        );
        for fatal in [
            Fault::MultiIp,
            Fault::Quota,
            Fault::Auth,
            Fault::Policy,
            Fault::Protocol,
            Fault::Cancelled,
            Fault::Unknown,
        ] {
            assert_eq!(
                decide_at(
                    &route,
                    &tree,
                    fatal,
                    Delivery::NotSent,
                    None,
                    Some(b.clone()),
                    now,
                    0
                ),
                Next::Stop(fatal)
            );
        }

        // 502 with Refused (not proven NotSent) stops instead of blind POST retry.
        assert_eq!(
            decide_at(
                &route,
                &tree,
                Fault::Busy(502),
                Delivery::Refused,
                None,
                Some(b.clone()),
                now,
                0
            ),
            Next::Stop(Fault::Busy(502))
        );

        // Legacy `Next` maps an explicit >30s pause to Stop (never Wait(45s)).
        assert_eq!(
            decide_at(
                &route,
                &tree,
                Fault::Rpm,
                Delivery::Refused,
                Some(Duration::from_secs(45)),
                Some(b.clone()),
                now,
                100
            ),
            Next::Stop(Fault::Rpm)
        );

        // Retry-After exceeding remaining deadline stops cleanly.
        assert_eq!(
            decide_at(
                &route,
                &tree,
                Fault::Rpm,
                Delivery::Refused,
                Some(Duration::from_secs(300)),
                Some(b.clone()),
                now,
                0
            ),
            Next::Stop(Fault::Rpm)
        );

        // After first retry, unseen fallback is chosen before second retry.
        let mut after_one = route;
        after_one.record_retry();
        assert_eq!(
            decide_at(
                &after_one,
                &tree,
                Fault::Rpm,
                Delivery::Refused,
                None,
                Some(b.clone()),
                now,
                0
            ),
            Next::Switch(b)
        );
    }

    #[test]
    fn h2_fallback_consumes_shared_budget_once_and_caps_at_two_extra_sends() {
        let now = Instant::now();
        let target = ModelKey::direct("https://api.example.com", "/v1", "m1");
        let route = RouteState::new(target.clone());
        let mut tree = AttemptTree::new(now + Duration::from_secs(120));

        let first = plan_h2_fallback(
            &route,
            &mut tree,
            HttpMode::Negotiated,
            true,
            Delivery::NotSent,
            RetryFloor::Absent,
            now,
        )
        .expect("first fallback plan");
        let plan = first.expect("fallback is allowed");
        assert_eq!(plan.http_mode, HttpMode::H1Only);
        assert_eq!(tree.extra_left(), 1);
        assert!(tree.h2_fallback_used());

        // A second H2 fallback is rejected even before the extra budget is exhausted.
        assert!(plan_h2_fallback(
            &route,
            &mut tree,
            HttpMode::Negotiated,
            true,
            Delivery::NotSent,
            RetryFloor::Absent,
            now,
        )
        .is_err());
        // Already H1 means no further H2 fallback is planned.
        assert!(plan_h2_fallback(
            &route,
            &mut tree,
            HttpMode::H1Only,
            true,
            Delivery::NotSent,
            RetryFloor::Absent,
            now,
        )
        .expect("H1 is a no-op")
        .is_none());

        // Remaining shared slot can still be used, and then the tree is exhausted.
        assert!(tree.claim(Extra::Retry, target.clone(), now).is_ok());
        assert_eq!(tree.extra_left(), 0);
        assert!(matches!(
            tree.claim(Extra::Retry, target, now),
            Err(Fault::Quota)
        ));
    }

    #[test]
    fn h2_fallback_requires_predelivery_and_respects_retry_floor() {
        let now = Instant::now();
        let target = ModelKey::direct("https://api.example.com", "/v1", "m1");
        let route = RouteState::new(target);
        let mut tree = AttemptTree::new(now + Duration::from_secs(120));
        assert!(plan_h2_fallback(
            &route,
            &mut tree,
            HttpMode::Negotiated,
            true,
            Delivery::Partial,
            RetryFloor::Absent,
            now,
        )
        .expect("partial delivery must not plan")
        .is_none());
        assert!(plan_h2_fallback(
            &route,
            &mut tree,
            HttpMode::Negotiated,
            false,
            Delivery::NotSent,
            RetryFloor::Absent,
            now,
        )
        .expect("bare NotSent without H2 negotiation failure must not plan")
        .is_none());
        assert!(plan_h2_fallback(
            &route,
            &mut tree,
            HttpMode::Negotiated,
            true,
            Delivery::NotSent,
            RetryFloor::After(Duration::from_secs(45)),
            now,
        )
        .expect("long floor pauses instead")
        .is_none());
        assert_eq!(tree.extra_left(), DEFAULT_EXTRA_ATTEMPTS);
    }

    #[test]
    fn service_pause_codes_never_auto_retry_and_long_floor_pauses() {
        let now = Instant::now();
        let target = ModelKey::direct("https://api.example.com", "/v1", "m1");
        let route = RouteState::new(target.clone());
        let tree = AttemptTree::new(now + Duration::from_secs(120));
        for code in [
            ServiceCode::Paused,
            ServiceCode::ClientNotAllowed,
            ServiceCode::InvalidPrompt,
            ServiceCode::ContextTooLong,
            ServiceCode::HtmlInsteadOfApi,
        ] {
            assert!(!service_allows_auto_retry(code));
            assert_eq!(
                decide_with_retry_floor(
                    &route,
                    &tree,
                    Fault::Busy(429),
                    Delivery::NotSent,
                    Some(code),
                    RetryFloor::After(Duration::from_secs(1)),
                    Some(target.clone()),
                    now,
                    0,
                ),
                Next::Stop(Fault::Busy(429))
            );
        }
        assert!(service_allows_auto_retry(ServiceCode::QueueFull));
        assert_eq!(
            decide_with_retry_floor(
                &route,
                &tree,
                Fault::Busy(429),
                Delivery::NotSent,
                Some(ServiceCode::QueueFull),
                RetryFloor::After(Duration::from_secs(45)),
                Some(target.clone()),
                now,
                0,
            ),
            Next::Stop(Fault::Busy(429))
        );
        assert_eq!(
            decide_with_retry_floor(
                &route,
                &tree,
                Fault::Busy(429),
                Delivery::Partial,
                Some(ServiceCode::QueueFull),
                RetryFloor::After(Duration::from_secs(1)),
                Some(target.clone()),
                now,
                0,
            ),
            Next::Stop(Fault::Busy(429))
        );
        assert_eq!(
            decide_with_retry_floor(
                &route,
                &tree,
                Fault::Cancelled,
                Delivery::NotSent,
                Some(ServiceCode::QueueFull),
                RetryFloor::Absent,
                Some(target.clone()),
                now,
                0,
            ),
            Next::Stop(Fault::Cancelled)
        );
        assert_eq!(
            decide_with_retry_floor(
                &route,
                &tree,
                Fault::Busy(429),
                Delivery::NotSent,
                Some(ServiceCode::QueueFull),
                RetryFloor::Manual,
                Some(target),
                now,
                0,
            ),
            Next::Stop(Fault::Busy(429))
        );
    }

    #[test]
    fn release_unsent_respects_origin_tree_and_with_limit_cap() {
        let now = Instant::now();
        let model = ModelKey::direct("https://api.example.com", "/v1", "deepseek");
        let mut tree_small = AttemptTree::with_limit(1, now + Duration::from_secs(30));
        let mut other = AttemptTree::with_limit(2, now + Duration::from_secs(30));

        let foreign = other.claim(Extra::Retry, model.clone(), now).unwrap();
        assert_eq!(other.extra_left(), 1);
        tree_small.release_unsent(foreign);
        assert_eq!(tree_small.extra_left(), 1, "foreign permit must not expand cap");

        let own = tree_small.claim(Extra::Retry, model, now).unwrap();
        assert_eq!(tree_small.extra_left(), 0);
        tree_small.release_unsent(own);
        assert_eq!(tree_small.extra_left(), 1, "own unsent permit restores up to max_extra=1");
    }
}
