//! Single-owner turn accounting and `ChargeBook` lifecycle (`D2`, `D3`, `D4`).
//!
//! Guarantees one monotonic `ChargeId` sequence across main turns, child
//! micro-agents, fallbacks, repairs, and retries; idempotent usage observation
//! for cumulative and sequence-tagged delta streams; honest `Held` vs `Settled`
//! transitions; and a single SQLite persistence sink inside core.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::attempt::Delivery;
use crate::ledger::{
    Actual, BudgetError, ChargeId, MicroCredits, MicroUsd, NotSentProof, Owner, PairedReservation,
    Tokens, TurnBudgets,
};
use crate::runtime::outcome::{CachedUsagePresence, UsageSummary};
use crate::storage::{Storage, StorageError};
use crate::usage_view::{
    CacheShare, PriceView, RateCard, UsageFrame, cache_share, estimate_with_cache,
};

/// Semantics of successive [`UsageSample`] frames emitted for one [`ChargeId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeterMode {
    Cumulative,
    DeltaWithSequence,
}

/// Provenance of a [`UsageSample`] record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleOrigin {
    Provider,
    LocalEstimate,
}

/// Presence-preserving usage frame keyed by [`ChargeId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageSample {
    pub charge: ChargeId,
    pub seq: Option<u64>,
    pub mode: MeterMode,
    pub origin: SampleOrigin,
    pub input: Option<u64>,
    pub output: Option<u64>,
    pub total: Option<u64>,
    pub cached_tokens: Option<u64>,
    pub final_sample: bool,
}

impl UsageSample {
    pub fn total_resolved(&self) -> Option<u64> {
        self.total.or_else(|| match (self.input, self.output) {
            (Some(p), Some(c)) => p.checked_add(c),
            _ => None,
        })
    }

    fn metrics_tuple(&self) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
        (self.input, self.output, self.total, self.cached_tokens)
    }
}

/// Lifecycle phase of one outbound request leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChargePhase {
    Reserved,
    InFlight,
    Released,
    Held,
    Settled,
}

/// Backing reservation state for one request leg.
#[derive(Debug)]
pub enum Booking {
    ObserveOnly,
    Limited(PairedReservation),
}

/// Pre-I/O reserved send token consumed by [`TurnAccounting::begin_io`] or
/// [`TurnAccounting::release_unsent`].
#[derive(Debug)]
pub struct ReservedSend {
    pub id: ChargeId,
    booking: Booking,
}

/// Active in-flight send token consumed by [`TurnAccounting::finish`] or
/// [`TurnAccounting::release_proven_unsent`].
#[derive(Debug)]
pub struct InFlight {
    pub id: ChargeId,
    booking: Booking,
    claimed: bool,
    dispatched: Arc<AtomicBool>,
}

impl InFlight {
    /// Marks this reservation as dispatched to transport at most once.
    pub(crate) fn mark_dispatched(&mut self) -> Result<(), UsageFault> {
        if self.claimed || self.dispatched.swap(true, Ordering::AcqRel) {
            return Err(UsageFault::AlreadyFinalized(self.id));
        }
        self.claimed = true;
        Ok(())
    }

    pub fn was_dispatched(&self) -> bool {
        self.dispatched.load(Ordering::Acquire)
    }

    pub(crate) fn claim_for_gated_dispatch(&mut self) -> Result<Arc<AtomicBool>, UsageFault> {
        if self.claimed || self.dispatched.load(Ordering::Acquire) {
            return Err(UsageFault::AlreadyFinalized(self.id));
        }
        self.claimed = true;
        Ok(Arc::clone(&self.dispatched))
    }
}

/// Immutable versioned receipt published after settling or holding a charge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageReceipt {
    pub id: ChargeId,
    pub revision: u32,
    pub phase: ChargePhase,
    pub sample: UsageSample,
    pub tokens: Actual<Tokens>,
    pub credits: Actual<MicroCredits>,
    pub usd: Actual<MicroUsd>,
}

/// Failure reported by [`TurnAccounting`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UsageFault {
    #[error("неизвестный идентификатор списания {0:?}")]
    UnknownCharge(ChargeId),
    #[error("некорректная последовательность учёта: {0}")]
    InvalidSequence(&'static str),
    #[error("конфликт данных для {charge:?} на seq={seq}")]
    SequenceConflict { charge: ChargeId, seq: u64 },
    #[error("конфликт финального списания для {0:?}")]
    FinalConflict(ChargeId),
    #[error("ошибка бюджета: {0}")]
    Budget(#[from] BudgetError),
    #[error("арифметическое переполнение учёта")]
    Overflow,
    #[error("списание {0:?} уже завершено")]
    AlreadyFinalized(ChargeId),
}

type ChargeKey = (u64, u64, u16);
type DeltaSampleTuple = (Option<u64>, Option<u64>, Option<u64>, Option<u64>);

fn charge_key(id: ChargeId) -> ChargeKey {
    (id.root_turn, id.request_seq, id.adapter_leg)
}

#[derive(Debug)]
struct ChargeRecord {
    phase: ChargePhase,
    revision: u32,
    last_sample: Option<UsageSample>,
    delta_seqs: HashMap<u64, DeltaSampleTuple>,
    delta_acc: UsageSample,
    has_delta: bool,
    final_sample: Option<UsageSample>,
}

impl ChargeRecord {
    fn new(id: ChargeId) -> Self {
        Self {
            phase: ChargePhase::Reserved,
            revision: 0,
            last_sample: None,
            delta_seqs: HashMap::new(),
            delta_acc: UsageSample {
                charge: id,
                seq: None,
                mode: MeterMode::DeltaWithSequence,
                origin: SampleOrigin::Provider,
                input: None,
                output: None,
                total: None,
                cached_tokens: None,
                final_sample: false,
            },
            has_delta: false,
            final_sample: None,
        }
    }

    fn effective_sample(&self, id: ChargeId) -> UsageSample {
        if let Some(final_s) = self.final_sample {
            final_s
        } else if self.has_delta {
            self.delta_acc
        } else if let Some(last) = self.last_sample {
            last
        } else {
            UsageSample {
                charge: id,
                seq: None,
                mode: MeterMode::Cumulative,
                origin: SampleOrigin::Provider,
                input: None,
                output: None,
                total: None,
                cached_tokens: None,
                final_sample: false,
            }
        }
    }
}

/// Single root owner tracking request IDs, reservations, idempotent samples,
/// receipts, and the one-shot SQLite sink for a turn tree.
#[derive(Debug)]
pub struct TurnAccounting {
    root_turn: u64,
    next_seq: u64,
    budgets: Arc<TurnBudgets>,
    records: HashMap<ChargeKey, ChargeRecord>,
    receipts: BTreeMap<ChargeKey, Arc<UsageReceipt>>,
    persisted: HashSet<ChargeKey>,
}

impl TurnAccounting {
    pub fn new(root_turn: u64, budgets: Arc<TurnBudgets>) -> Self {
        Self {
            root_turn,
            next_seq: 0,
            budgets,
            records: HashMap::new(),
            receipts: BTreeMap::new(),
            persisted: HashSet::new(),
        }
    }

    pub fn root_turn(&self) -> u64 {
        self.root_turn
    }

    pub fn budgets(&self) -> &Arc<TurnBudgets> {
        &self.budgets
    }

    /// Allocates the next checked monotonic [`ChargeId`] shared across main,
    /// child, fallback, repair, and retry requests for this root turn.
    pub fn next_charge_id(&mut self, adapter_leg: u16) -> Result<ChargeId, UsageFault> {
        let next = self.next_seq.checked_add(1).ok_or(UsageFault::Overflow)?;
        self.next_seq = next;
        Ok(ChargeId::new(self.root_turn, next, adapter_leg))
    }

    /// Reserves funds (or registers `ObserveOnly` when unbounded) for one request leg.
    pub fn reserve(
        &mut self,
        id: ChargeId,
        owner: Owner,
        token_cap: Tokens,
        credit_cap: Option<MicroCredits>,
        usd_cap: Option<MicroUsd>,
    ) -> Result<ReservedSend, UsageFault> {
        let key = charge_key(id);
        if self.records.contains_key(&key) {
            return Err(UsageFault::Budget(BudgetError::DuplicateCharge(id)));
        }
        let booking = if self.budgets.has_token_guarantee() {
            let paired =
                self.budgets
                    .reserve_pair(owner, id, token_cap, credit_cap, usd_cap)?;
            Booking::Limited(paired)
        } else {
            if self.budgets.credits.is_some() && credit_cap.is_none() {
                return Err(UsageFault::Budget(BudgetError::UnknownPricing));
            }
            if self.budgets.usd.is_some() && usd_cap.is_none() {
                return Err(UsageFault::Budget(BudgetError::UnknownPricing));
            }
            Booking::ObserveOnly
        };
        self.records.insert(key, ChargeRecord::new(id));
        Ok(ReservedSend { id, booking })
    }

    /// Marks the reservation as sent strictly BEFORE handing off to network I/O.
    /// Never called before cancellation checks.
    pub fn begin_io(&mut self, mut send: ReservedSend) -> Result<InFlight, UsageFault> {
        let key = charge_key(send.id);
        let record = self
            .records
            .get_mut(&key)
            .ok_or(UsageFault::UnknownCharge(send.id))?;
        if record.phase != ChargePhase::Reserved {
            return Err(UsageFault::AlreadyFinalized(send.id));
        }
        if let Booking::Limited(paired) = &mut send.booking {
            paired.mark_sent()?;
        }
        record.phase = ChargePhase::InFlight;
        Ok(InFlight {
            id: send.id,
            booking: send.booking,
            claimed: false,
            dispatched: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Releases a reservation that was never handed to I/O.
    pub fn release_unsent(&mut self, send: ReservedSend) -> Result<(), UsageFault> {
        let key = charge_key(send.id);
        let record = self
            .records
            .get_mut(&key)
            .ok_or(UsageFault::UnknownCharge(send.id))?;
        if record.phase != ChargePhase::Reserved {
            return Err(UsageFault::AlreadyFinalized(send.id));
        }
        if let Booking::Limited(paired) = send.booking {
            paired.cancel()?;
        }
        record.phase = ChargePhase::Released;
        Ok(())
    }

    /// Releases an in-flight booking strictly when the adapter proves pre-I/O non-delivery.
    pub fn release_proven_unsent(
        &mut self,
        flight: InFlight,
        proof: NotSentProof,
    ) -> Result<(), UsageFault> {
        let key = charge_key(flight.id);
        let record = self
            .records
            .get_mut(&key)
            .ok_or(UsageFault::UnknownCharge(flight.id))?;
        if !matches!(record.phase, ChargePhase::Reserved | ChargePhase::InFlight) {
            return Err(UsageFault::AlreadyFinalized(flight.id));
        }
        if let Booking::Limited(paired) = flight.booking {
            paired.release_proven_unsent(proof)?;
        }
        record.phase = ChargePhase::Released;
        Ok(())
    }

    /// Records a [`UsageSample`] idempotently without double-counting duplicates
    /// or silently overwriting conflicting sequences/finals.
    pub fn observe(&mut self, sample: UsageSample) -> Result<(), UsageFault> {
        let key = charge_key(sample.charge);
        let record = self
            .records
            .get_mut(&key)
            .ok_or(UsageFault::UnknownCharge(sample.charge))?;

        match sample.mode {
            MeterMode::Cumulative => {
                if let Some(existing_final) = record.final_sample {
                    if sample.final_sample {
                        if existing_final.metrics_tuple() == sample.metrics_tuple()
                            && existing_final.origin == sample.origin
                        {
                            return Ok(());
                        }
                        return Err(UsageFault::FinalConflict(sample.charge));
                    }
                    return Ok(());
                }
                record.last_sample = Some(sample);
                if sample.final_sample {
                    record.final_sample = Some(sample);
                }
                Ok(())
            }
            MeterMode::DeltaWithSequence => {
                let seq = sample
                    .seq
                    .ok_or(UsageFault::InvalidSequence("delta sample requires seq"))?;
                let tuple = sample.metrics_tuple();
                if let Some(&prev) = record.delta_seqs.get(&seq) {
                    if prev == tuple {
                        if sample.final_sample {
                            record.delta_acc.final_sample = true;
                            record.final_sample = Some(record.delta_acc);
                        }
                        return Ok(());
                    }
                    return Err(UsageFault::SequenceConflict {
                        charge: sample.charge,
                        seq,
                    });
                }
                record.delta_seqs.insert(seq, tuple);
                record.has_delta = true;
                record.delta_acc.origin = sample.origin;
                record.delta_acc.seq = Some(seq);
                record.delta_acc.input =
                    checked_add_opt(record.delta_acc.input, sample.input)?;
                record.delta_acc.output =
                    checked_add_opt(record.delta_acc.output, sample.output)?;
                record.delta_acc.total =
                    checked_add_opt(record.delta_acc.total, sample.total)?;
                if let Some(c) = sample.cached_tokens {
                    record.delta_acc.cached_tokens =
                        checked_add_opt(record.delta_acc.cached_tokens, Some(c))?;
                } else {
                    record.delta_acc.cached_tokens = None;
                }
                if sample.final_sample {
                    record.delta_acc.final_sample = true;
                    record.final_sample = Some(record.delta_acc);
                }
                Ok(())
            }
        }
    }

    /// Finalizes one in-flight charge exactly once and returns its versioned [`UsageReceipt`].
    pub fn finish(
        &mut self,
        flight: InFlight,
        delivery: Delivery,
        tariff: Option<&RateCard>,
    ) -> Result<Arc<UsageReceipt>, UsageFault> {
        let key = charge_key(flight.id);
        let (phase, sample, tokens, credits, usd, revision) = {
            let record = self
                .records
                .get_mut(&key)
                .ok_or(UsageFault::UnknownCharge(flight.id))?;
            if matches!(record.phase, ChargePhase::Settled | ChargePhase::Released) {
                return Err(UsageFault::AlreadyFinalized(flight.id));
            }
            let sample = record.effective_sample(flight.id);
            let has_confirmed_total = sample.total_resolved().is_some();
            let can_settle = match delivery {
                Delivery::NotSent | Delivery::Refused => has_confirmed_total,
                Delivery::Started | Delivery::Partial | Delivery::Unknown => {
                    sample.final_sample && has_confirmed_total
                }
            };
            let tokens = if can_settle {
                match (sample.origin, sample.total_resolved()) {
                    (SampleOrigin::Provider, Some(t)) => Actual::Measured(Tokens(t)),
                    (SampleOrigin::LocalEstimate, Some(t)) => Actual::Estimated(Tokens(t)),
                    _ => Actual::Unknown,
                }
            } else {
                Actual::Unknown
            };
            let (credits, usd) = if can_settle {
                compute_money_actual(&sample, tariff)
            } else {
                (Actual::Unknown, Actual::Unknown)
            };
            let phase = if matches!(tokens, Actual::Unknown) {
                ChargePhase::Held
            } else {
                ChargePhase::Settled
            };
            record.phase = phase;
            record.revision = record.revision.saturating_add(1);
            (phase, sample, tokens, credits, usd, record.revision)
        };

        if let Booking::Limited(paired) = flight.booking {
            paired.commit(tokens, credits, usd)?;
        }

        let receipt = Arc::new(UsageReceipt {
            id: flight.id,
            revision,
            phase,
            sample,
            tokens,
            credits,
            usd,
        });
        self.receipts.insert(key, Arc::clone(&receipt));
        Ok(receipt)
    }

    /// Reconciles a previously `Held` charge into `Settled` when confirmed usage arrives.
    /// Identical replay on an already `Settled` charge returns `Ok(None)` with 0 extra debits.
    pub fn reconcile(
        &mut self,
        confirmed: UsageSample,
        tariff: Option<&RateCard>,
    ) -> Result<Option<Arc<UsageReceipt>>, UsageFault> {
        let key = charge_key(confirmed.charge);
        let record = self
            .records
            .get_mut(&key)
            .ok_or(UsageFault::UnknownCharge(confirmed.charge))?;

        match record.phase {
            ChargePhase::Settled => {
                if let Some(prev) = record.final_sample
                    && prev.metrics_tuple() == confirmed.metrics_tuple()
                {
                    return Ok(None);
                }
                Err(UsageFault::FinalConflict(confirmed.charge))
            }
            ChargePhase::Released | ChargePhase::Reserved | ChargePhase::InFlight => Ok(None),
            ChargePhase::Held => {
                let mut sample = confirmed;
                sample.final_sample = true;
                let Some(total) = sample.total_resolved() else {
                    return Ok(None);
                };
                let tokens = match sample.origin {
                    SampleOrigin::Provider => Actual::Measured(Tokens(total)),
                    SampleOrigin::LocalEstimate => Actual::Estimated(Tokens(total)),
                };
                let (credits, usd) = compute_money_actual(&sample, tariff);
                if let Some(ref ledger) = self.budgets.tokens {
                    let _ = ledger.reconcile(confirmed.charge, tokens)?;
                }
                if let Some(ref ledger) = self.budgets.credits {
                    let _ = ledger.reconcile(confirmed.charge, credits)?;
                }
                if let Some(ref ledger) = self.budgets.usd {
                    let _ = ledger.reconcile(confirmed.charge, usd)?;
                }
                record.phase = ChargePhase::Settled;
                record.final_sample = Some(sample);
                record.revision = record.revision.saturating_add(1);
                let receipt = Arc::new(UsageReceipt {
                    id: confirmed.charge,
                    revision: record.revision,
                    phase: ChargePhase::Settled,
                    sample,
                    tokens,
                    credits,
                    usd,
                });
                self.receipts.insert(key, Arc::clone(&receipt));
                Ok(Some(receipt))
            }
        }
    }

    /// Single SQLite persistence sink in core: persists each settled charge at most once.
    /// Never writes fabricated rows for `Held` charges.
    pub fn persist_receipt_once(
        &mut self,
        storage: &Storage,
        session_id: Option<i64>,
        model: &str,
        receipt: &UsageReceipt,
    ) -> Result<bool, StorageError> {
        if receipt.phase != ChargePhase::Settled
            || receipt.sample.origin != SampleOrigin::Provider
        {
            return Ok(false);
        }
        let Some(total_u64) = receipt.sample.total_resolved() else {
            return Ok(false);
        };
        let Ok(total) = u32::try_from(total_u64) else {
            return Ok(false);
        };
        if total == 0 {
            return Ok(false);
        }
        let key = charge_key(receipt.id);
        if self.persisted.contains(&key) {
            return Ok(false);
        }
        let prompt = receipt
            .sample
            .input
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let completion = receipt
            .sample
            .output
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let cached = receipt
            .sample
            .cached_tokens
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let cost = match receipt.usd {
            Actual::Measured(v) | Actual::Estimated(v) => v.0,
            // Never coerce Credits into estimated_cost_micro_usd: Unknown/credit rows record 0.
            Actual::Unknown => 0,
        };
        storage.record_usage_event(session_id, model, prompt, completion, cached, total, cost)?;
        self.persisted.insert(key);
        Ok(true)
    }

    /// Latest versioned receipts tracked for this turn tree.
    pub fn receipts(&self) -> impl Iterator<Item = &Arc<UsageReceipt>> {
        self.receipts.values()
    }

    pub fn persisted_count(&self) -> usize {
        self.persisted.len()
    }

    pub fn summary(&self) -> (UsageSummary, CachedUsagePresence) {
        summarize(
            self.receipts.values().map(Arc::as_ref),
            self.budgets.has_token_guarantee(),
        )
    }
}

fn checked_add_opt(left: Option<u64>, right: Option<u64>) -> Result<Option<u64>, UsageFault> {
    match (left, right) {
        (Some(a), Some(b)) => a.checked_add(b).map(Some).ok_or(UsageFault::Overflow),
        (Some(a), None) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

fn compute_money_actual(
    sample: &UsageSample,
    tariff: Option<&RateCard>,
) -> (Actual<MicroCredits>, Actual<MicroUsd>) {
    let Some(card) = tariff else {
        return (Actual::Unknown, Actual::Unknown);
    };
    let (Some(input), Some(cached), Some(output)) =
        (sample.input, sample.cached_tokens, sample.output)
    else {
        return (Actual::Unknown, Actual::Unknown);
    };
    if cached > input {
        return (Actual::Unknown, Actual::Unknown);
    }
    // Weight uncached input and cached input separately when full breakdown + cache presence are known.
    match estimate_with_cache(Tokens(input), Tokens(cached), Tokens(output), card) {
        Ok(PriceView::Credits(c)) => (Actual::Estimated(c), Actual::Unknown),
        Ok(PriceView::Usd(u)) => (Actual::Unknown, Actual::Estimated(u)),
        _ => (Actual::Unknown, Actual::Unknown),
    }
}

/// Deduplicates receipts by [`ChargeId`] (keeping the highest revision) and
/// projects both [`UsageSummary`] and presence-preserving [`CachedUsagePresence`].
pub fn summarize<'a>(
    receipts: impl Iterator<Item = &'a UsageReceipt>,
    budget_guaranteed: bool,
) -> (UsageSummary, CachedUsagePresence) {
    let mut latest: BTreeMap<ChargeKey, &UsageReceipt> = BTreeMap::new();
    for receipt in receipts {
        let key = charge_key(receipt.id);
        match latest.get(&key) {
            Some(existing) if existing.revision > receipt.revision => {}
            _ => {
                latest.insert(key, receipt);
            }
        }
    }

    let mut summary = UsageSummary {
        budget_guaranteed,
        ..UsageSummary::default()
    };
    let mut cache = CachedUsagePresence::default();
    for receipt in latest.into_values() {
        if receipt.phase == ChargePhase::Released {
            continue;
        }
        let s = &receipt.sample;
        let prompt = s.input;
        let completion = s.output;
        let cached = s.cached_tokens;
        cache.record(prompt, cached, completion);

        if let Some(p) = prompt {
            summary.prompt_tokens = summary.prompt_tokens.saturating_add(p);
        }
        if let Some(comp) = completion {
            summary.completion_tokens = summary.completion_tokens.saturating_add(comp);
        }
        if let Some(c) = cached
            && let Some(p) = prompt
            && c <= p
        {
            summary.cached_tokens = summary.cached_tokens.saturating_add(c);
        }
        if let Some(total) = s.total_resolved() {
            summary.total_tokens = summary.total_tokens.saturating_add(total);
            summary.steps_with_usage = summary.steps_with_usage.saturating_add(1);
        }
    }
    (summary, cache)
}

/// Projects deduplicated finalized receipts into [`CacheShare`] via [`crate::usage_view::cache_share`].
pub fn cache_share_from_receipts<'a>(
    receipts: impl Iterator<Item = &'a UsageReceipt>,
) -> CacheShare {
    let mut latest: BTreeMap<ChargeKey, &UsageReceipt> = BTreeMap::new();
    for receipt in receipts {
        let key = charge_key(receipt.id);
        match latest.get(&key) {
            Some(existing) if existing.revision > receipt.revision => {}
            _ => {
                latest.insert(key, receipt);
            }
        }
    }
    let frames: Vec<UsageFrame> = latest
        .into_values()
        .filter(|receipt| receipt.phase == ChargePhase::Settled)
        .map(|receipt| UsageFrame {
            charge: receipt.id,
            input: receipt.sample.input.map(Tokens),
            cached: receipt.sample.cached_tokens.map(Tokens),
            output: receipt.sample.output.map(Tokens),
            final_sample: receipt.sample.final_sample,
        })
        .collect();
    cache_share(&frames)
}
