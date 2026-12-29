//! Strictly typed, unit-safe budget ledger with RAII reservations and
//! single-payer charge tracking.
//!
//! Units are sealed to [`Tokens`], [`MicroCredits`], and [`MicroUsd`] so token
//! counts, credits, and USD amounts can never be mixed at compile time.
//!
//! ```compile_fail
//! use hubneuro_core::ledger::{Actual, ChargeId, MicroCredits, Owner, Tokens, UsageLedger};
//!
//! let ledger = UsageLedger::new(MicroCredits(1_000));
//! let res = ledger.reserve(Owner::Root, MicroCredits(100), ChargeId::new(1, 1, 0)).unwrap();
//! let _ = res.commit(Actual::Measured(Tokens(10)));
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

mod sealed {
    pub trait Sealed {}
}

/// Sealed numeric unit supported by [`UsageLedger`].
pub trait Unit: sealed::Sealed + Copy + Ord + Default + Send + Sync + 'static {
    fn add_checked(self, rhs: Self) -> Option<Self>;
    fn sub_checked(self, rhs: Self) -> Option<Self>;
    fn quarter(self) -> Self;
    fn raw(self) -> u64;
    fn from_raw(value: u64) -> Self;
    fn saturating_add(self, rhs: Self) -> Self;
    fn saturating_sub(self, rhs: Self) -> Self;
    fn unit_name() -> &'static str;
}

/// Typed token count wrapper preventing accidental mixing with credits or USD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
pub struct Tokens(pub u64);

/// Typed micro-credit wrapper (`1 кр. = 1_000_000` micro-credits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
pub struct MicroCredits(pub u64);

/// Typed micro-USD wrapper (`$1 = 1_000_000` micro-USD).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
pub struct MicroUsd(pub u64);

macro_rules! impl_unit {
    ($ty:ty, $name:literal) => {
        impl sealed::Sealed for $ty {}

        impl Unit for $ty {
            #[inline]
            fn add_checked(self, rhs: Self) -> Option<Self> {
                self.0.checked_add(rhs.0).map(Self)
            }

            #[inline]
            fn sub_checked(self, rhs: Self) -> Option<Self> {
                self.0.checked_sub(rhs.0).map(Self)
            }

            #[inline]
            fn quarter(self) -> Self {
                Self(self.0 / 4)
            }

            #[inline]
            fn raw(self) -> u64 {
                self.0
            }

            #[inline]
            fn from_raw(value: u64) -> Self {
                Self(value)
            }

            #[inline]
            fn saturating_add(self, rhs: Self) -> Self {
                Self(self.0.saturating_add(rhs.0))
            }

            #[inline]
            fn saturating_sub(self, rhs: Self) -> Self {
                Self(self.0.saturating_sub(rhs.0))
            }

            #[inline]
            fn unit_name() -> &'static str {
                $name
            }
        }
    };
}

impl_unit!(Tokens, "tokens");
impl_unit!(MicroCredits, "micro_credits");
impl_unit!(MicroUsd, "micro_usd");

/// Estimates DeepSeek request cost in micro-credits (`1 кр. = 1_000_000`):
/// `30` cr / 1M uncached input, `0.6` cr / 1M cached input, `120` cr / 1M output.
///
/// Callers with an arbitrary model name MUST prefer
/// [`estimate_deepseek_cost_micro_credits_for_model`] so unknown tariffs are
/// never silently treated as DeepSeek or free.
pub fn estimate_deepseek_cost_micro_credits(
    uncached_input: Tokens,
    cached_input: Tokens,
    output: Tokens,
) -> MicroCredits {
    let numerator = 300u128
        .saturating_mul(u128::from(uncached_input.0))
        .saturating_add(6u128.saturating_mul(u128::from(cached_input.0)))
        .saturating_add(1_200u128.saturating_mul(u128::from(output.0)));
    let micro = numerator.div_ceil(10);
    MicroCredits(micro.min(u128::from(u64::MAX)) as u64)
}

/// Estimates DeepSeek request cost strictly when `model` matches the DeepSeek
/// tariff family and checked `u128` arithmetic fits into `u64`.
///
/// Returns `None` for any unknown or mismatched model so callers never treat
/// unpriced models as free.
pub fn estimate_deepseek_cost_micro_credits_for_model(
    model: &str,
    uncached_input: Tokens,
    cached_input: Tokens,
    output: Tokens,
) -> Option<MicroCredits> {
    let normalized = model.trim().to_ascii_lowercase();
    if normalized != "deepseek" && !normalized.starts_with("deepseek-") && !normalized.starts_with("deepseek/") {
        return None;
    }
    let uncached = 300u128.checked_mul(u128::from(uncached_input.0))?;
    let cached = 6u128.checked_mul(u128::from(cached_input.0))?;
    let out = 1_200u128.checked_mul(u128::from(output.0))?;
    let numerator = uncached.checked_add(cached)?.checked_add(out)?;
    let micro = numerator.div_ceil(10);
    u64::try_from(micro).ok().map(MicroCredits)
}

/// Single-payer identifier ensuring one charge per outbound request leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChargeId {
    pub root_turn: u64,
    pub request_seq: u64,
    pub adapter_leg: u16,
}

impl ChargeId {
    pub const fn new(root_turn: u64, request_seq: u64, adapter_leg: u16) -> Self {
        Self {
            root_turn,
            request_seq,
            adapter_leg,
        }
    }
}

/// Budget pool owner for a reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Owner {
    Root,
    Child,
}

/// Reported settlement amount for a [`Reservation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actual<U: Unit> {
    Measured(U),
    Estimated(U),
    Unknown,
}

/// Recorded usage source attached to a ledger entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UsageSource {
    Pending,
    Measured,
    Estimated,
    Unknown,
    Cancelled,
}

/// Lifecycle state of an entry in [`UsageLedger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryStatus {
    Reserved,
    Sent,
    Held,
    Settled,
}

/// Immutable point-in-time snapshot of [`UsageLedger`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetSnapshot<U: Unit> {
    pub limit: U,
    pub spent: U,
    pub reserved: U,
    pub held: U,
    pub overage: U,
    pub child_spent: U,
    pub child_reserved: U,
    pub child_held: U,
}

impl<U: Unit> BudgetSnapshot<U> {
    /// Combined quota ceiling shared by all child micro-agents (`floor(limit / 4)`).
    pub fn child_limit(self) -> U {
        self.limit.quarter()
    }

    /// Sum of root committed counters (`spent + reserved + held`).
    ///
    /// `overage` is intentionally NOT added again because `spent` already
    /// holds the full actual value.
    pub fn committed(self) -> U {
        self.spent
            .saturating_add(self.reserved)
            .saturating_add(self.held)
    }

    /// Remaining root budget after deducting `spent + reserved + held`.
    pub fn remaining(self) -> U {
        self.limit
            .saturating_sub(self.spent)
            .saturating_sub(self.reserved)
            .saturating_sub(self.held)
    }

    /// Remaining combined child budget after deducting `child_spent + child_reserved + child_held`.
    pub fn child_remaining(self) -> U {
        self.child_limit()
            .saturating_sub(self.child_spent)
            .saturating_sub(self.child_reserved)
            .saturating_sub(self.child_held)
    }

    /// Returns `true` when actual spend plus holds exceeds the configured limit.
    pub fn is_over_limit(self) -> bool {
        self.committed() > self.limit
    }
}

/// Failures returned when reserving or settling in [`UsageLedger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BudgetError {
    #[error("недостаточно общего бюджета задачи: запрошено {requested}, доступно {available} ({unit})")]
    RootLimitExceeded {
        requested: u64,
        available: u64,
        unit: &'static str,
    },
    #[error("недостаточно бюджета вспомогательных задач: запрошено {requested}, доступно {available} ({unit})")]
    ChildLimitExceeded {
        requested: u64,
        available: u64,
        unit: &'static str,
    },
    #[error("повторный резерв с тем же идентификатором списания")]
    DuplicateCharge(ChargeId),
    #[error("запрос уже отправлен; отмена без сверки невозможна")]
    AlreadySent,
    #[error("переполнение при расчёте бюджета")]
    Overflow,
    #[error("Точный лимит расходов недоступен для этого запуска.")]
    GuaranteeUnavailable,
    #[error("тариф модели неизвестен; денежная оценка невозможна")]
    UnknownPricing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry<U: Unit> {
    owner: Owner,
    cap: U,
    booked: U,
    source: UsageSource,
    status: EntryStatus,
}

#[derive(Debug)]
struct Book<U: Unit> {
    totals: BudgetSnapshot<U>,
    entries: HashMap<ChargeId, Entry<U>>,
}

/// Thread-safe, strictly typed budget ledger enforcing
/// `spent + reserved + held + cap <= limit` and collective child ceiling
/// `child_spent + child_reserved + child_held + cap <= floor(limit / 4)`.
#[derive(Debug)]
pub struct UsageLedger<U: Unit> {
    inner: Arc<Mutex<Book<U>>>,
}

impl<U: Unit> Clone for UsageLedger<U> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<U: Unit> UsageLedger<U> {
    /// Creates a new ledger with the given total limit.
    pub fn new(limit: U) -> Self {
        let zero = U::default();
        Self {
            inner: Arc::new(Mutex::new(Book {
                totals: BudgetSnapshot {
                    limit,
                    spent: zero,
                    reserved: zero,
                    held: zero,
                    overage: zero,
                    child_spent: zero,
                    child_reserved: zero,
                    child_held: zero,
                },
                entries: HashMap::new(),
            })),
        }
    }

    /// Returns the total budget limit.
    pub fn limit(&self) -> U {
        self.lock_book().totals.limit
    }

    /// Returns the combined child budget ceiling (`floor(limit / 4)`).
    pub fn child_limit(&self) -> U {
        self.limit().quarter()
    }

    /// Returns a consistent snapshot of all counters.
    pub fn snapshot(&self) -> BudgetSnapshot<U> {
        self.lock_book().totals
    }

    /// Returns recorded source metadata for a charge, if present.
    pub fn entry_source(&self, id: ChargeId) -> Option<UsageSource> {
        self.lock_book().entries.get(&id).map(|e| e.source)
    }

    /// Returns recorded lifecycle status for a charge, if present.
    pub fn entry_status(&self, id: ChargeId) -> Option<EntryStatus> {
        self.lock_book().entries.get(&id).map(|e| e.status)
    }

    /// Atomically reserves `cap` for `owner` under `id`.
    ///
    /// Duplicate [`ChargeId`] values are rejected so one real request can never
    /// be charged twice.
    pub fn reserve(
        &self,
        owner: Owner,
        cap: U,
        id: ChargeId,
    ) -> Result<Reservation<U>, BudgetError> {
        let mut book = self.lock_book();
        if book.entries.contains_key(&id) {
            return Err(BudgetError::DuplicateCharge(id));
        }

        let root_used = book
            .totals
            .spent
            .add_checked(book.totals.reserved)
            .ok_or(BudgetError::Overflow)?
            .add_checked(book.totals.held)
            .ok_or(BudgetError::Overflow)?;
        let root_projected = root_used.add_checked(cap).ok_or(BudgetError::Overflow)?;
        if root_projected > book.totals.limit {
            return Err(BudgetError::RootLimitExceeded {
                requested: cap.raw(),
                available: book.totals.limit.saturating_sub(root_used).raw(),
                unit: U::unit_name(),
            });
        }

        if owner == Owner::Child {
            let child_limit = book.totals.limit.quarter();
            let child_used = book
                .totals
                .child_spent
                .add_checked(book.totals.child_reserved)
                .ok_or(BudgetError::Overflow)?
                .add_checked(book.totals.child_held)
                .ok_or(BudgetError::Overflow)?;
            let child_projected = child_used.add_checked(cap).ok_or(BudgetError::Overflow)?;
            if child_projected > child_limit {
                return Err(BudgetError::ChildLimitExceeded {
                    requested: cap.raw(),
                    available: child_limit.saturating_sub(child_used).raw(),
                    unit: U::unit_name(),
                });
            }
            book.totals.child_reserved = book
                .totals
                .child_reserved
                .add_checked(cap)
                .ok_or(BudgetError::Overflow)?;
        }

        book.totals.reserved = book
            .totals
            .reserved
            .add_checked(cap)
            .ok_or(BudgetError::Overflow)?;

        book.entries.insert(
            id,
            Entry {
                owner,
                cap,
                booked: U::default(),
                source: UsageSource::Pending,
                status: EntryStatus::Reserved,
            },
        );

        Ok(Reservation {
            ledger: self.clone(),
            id,
            amount: cap,
            owner,
            status: ReservationStatus::Reserved,
        })
    }

    /// Reconciles a previously `Held` charge once final usage is known.
    ///
    /// Duplicate reconciliations on already-settled charges are ignored and
    /// return `Ok(false)` so spend is never double-counted.
    pub fn reconcile(&self, id: ChargeId, actual: Actual<U>) -> Result<bool, BudgetError> {
        let mut book = self.lock_book();
        let Some(entry) = book.entries.get_mut(&id) else {
            return Ok(false);
        };
        if entry.status != EntryStatus::Held {
            return Ok(false);
        }
        let (amount, source) = match actual {
            Actual::Measured(v) => (v, UsageSource::Measured),
            Actual::Estimated(v) => (v, UsageSource::Estimated),
            Actual::Unknown => return Ok(false),
        };
        let cap = entry.cap;
        let owner = entry.owner;
        entry.booked = amount;
        entry.source = source;
        entry.status = EntryStatus::Settled;

        book.totals.held = book.totals.held.saturating_sub(cap);
        book.totals.spent = book.totals.spent.saturating_add(amount);
        let over = amount.saturating_sub(cap);
        book.totals.overage = book.totals.overage.saturating_add(over);
        if owner == Owner::Child {
            book.totals.child_held = book.totals.child_held.saturating_sub(cap);
            book.totals.child_spent = book.totals.child_spent.saturating_add(amount);
        }
        Ok(true)
    }

    fn lock_book(&self) -> std::sync::MutexGuard<'_, Book<U>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReservationStatus {
    Reserved,
    Sent,
    Held,
    Settled,
}

/// Closed proof token indicating a request was definitely not transmitted over I/O.
/// Only internal transport/accounting layers may mint one.
#[derive(Debug)]
pub struct NotSentProof(());

impl NotSentProof {
    pub(crate) fn prove_unsent() -> Self {
        Self(())
    }
}

/// Non-cloneable RAII reservation against a [`UsageLedger`].
///
/// On `Drop`:
/// - Before [`Self::mark_sent`]: releases the reservation back to the pool.
/// - After [`Self::mark_sent`]: moves `amount` from `reserved` to `held` until
///   reconciled via [`UsageLedger::reconcile`].
#[derive(Debug)]
pub struct Reservation<U: Unit> {
    ledger: UsageLedger<U>,
    id: ChargeId,
    amount: U,
    owner: Owner,
    status: ReservationStatus,
}

impl<U: Unit> Reservation<U> {
    pub fn id(&self) -> ChargeId {
        self.id
    }

    pub fn amount(&self) -> U {
        self.amount
    }

    pub fn owner(&self) -> Owner {
        self.owner
    }

    pub fn is_child(&self) -> bool {
        self.owner == Owner::Child
    }

    pub fn is_sent(&self) -> bool {
        self.status == ReservationStatus::Sent
    }

    pub fn is_reserved(&self) -> bool {
        self.status == ReservationStatus::Reserved
    }

    fn is_open_for_commit(&self) -> bool {
        matches!(
            self.status,
            ReservationStatus::Reserved | ReservationStatus::Sent
        )
    }

    /// Marks the outbound request as sent; subsequent drop moves funds to `held`.
    pub fn mark_sent(&mut self) -> Result<(), BudgetError> {
        if self.status != ReservationStatus::Reserved {
            return Err(BudgetError::AlreadySent);
        }
        self.status = ReservationStatus::Sent;
        let mut book = self.ledger.lock_book();
        if let Some(entry) = book.entries.get_mut(&self.id) {
            entry.status = EntryStatus::Sent;
        }
        Ok(())
    }

    /// Settles the reservation according to [`Actual`].
    ///
    /// - `Measured(v)` / `Estimated(v)`: records the full `v` in `spent` and
    ///   tracks `v.saturating_sub(cap)` separately in `overage`.
    /// - `Unknown`: moves the full `cap` into `held` until reconciled.
    pub fn commit(mut self, actual: Actual<U>) -> Result<(), BudgetError> {
        if matches!(self.status, ReservationStatus::Settled | ReservationStatus::Held) {
            return Ok(());
        }
        let mut book = self.ledger.lock_book();
        book.totals.reserved = book.totals.reserved.saturating_sub(self.amount);
        if self.owner == Owner::Child {
            book.totals.child_reserved = book.totals.child_reserved.saturating_sub(self.amount);
        }

        match actual {
            Actual::Unknown => {
                book.totals.held = book.totals.held.saturating_add(self.amount);
                if self.owner == Owner::Child {
                    book.totals.child_held = book.totals.child_held.saturating_add(self.amount);
                }
                if let Some(entry) = book.entries.get_mut(&self.id) {
                    entry.source = UsageSource::Unknown;
                    entry.status = EntryStatus::Held;
                }
                self.status = ReservationStatus::Held;
            }
            Actual::Measured(val) | Actual::Estimated(val) => {
                let source = match actual {
                    Actual::Measured(_) => UsageSource::Measured,
                    Actual::Estimated(_) => UsageSource::Estimated,
                    Actual::Unknown => UsageSource::Unknown,
                };
                book.totals.spent = book.totals.spent.saturating_add(val);
                let over = val.saturating_sub(self.amount);
                book.totals.overage = book.totals.overage.saturating_add(over);
                if self.owner == Owner::Child {
                    book.totals.child_spent = book.totals.child_spent.saturating_add(val);
                }
                if let Some(entry) = book.entries.get_mut(&self.id) {
                    entry.booked = val;
                    entry.source = source;
                    entry.status = EntryStatus::Settled;
                }
                self.status = ReservationStatus::Settled;
            }
        }
        Ok(())
    }

    /// Releases a reservation strictly when the adapter proves the request never left for I/O.
    pub fn release_proven_unsent(mut self, _proof: NotSentProof) -> Result<(), BudgetError> {
        if matches!(
            self.status,
            ReservationStatus::Settled | ReservationStatus::Held
        ) {
            return Err(BudgetError::AlreadySent);
        }
        let mut book = self.ledger.lock_book();
        book.totals.reserved = book.totals.reserved.saturating_sub(self.amount);
        if self.owner == Owner::Child {
            book.totals.child_reserved = book.totals.child_reserved.saturating_sub(self.amount);
        }
        if let Some(entry) = book.entries.get_mut(&self.id) {
            entry.source = UsageSource::Cancelled;
            entry.status = EntryStatus::Settled;
        }
        self.status = ReservationStatus::Settled;
        Ok(())
    }

    /// Cancels an unsent reservation, releasing funds back to the pool.
    ///
    /// If already marked sent, returns [`BudgetError::AlreadySent`] and `Drop`
    /// transitions the full cap into `held`.
    pub fn cancel(mut self) -> Result<(), BudgetError> {
        if self.status != ReservationStatus::Reserved {
            return Err(BudgetError::AlreadySent);
        }
        let mut book = self.ledger.lock_book();
        book.totals.reserved = book.totals.reserved.saturating_sub(self.amount);
        if self.owner == Owner::Child {
            book.totals.child_reserved = book.totals.child_reserved.saturating_sub(self.amount);
        }
        if let Some(entry) = book.entries.get_mut(&self.id) {
            entry.source = UsageSource::Cancelled;
            entry.status = EntryStatus::Settled;
        }
        self.status = ReservationStatus::Settled;
        Ok(())
    }
}

impl<U: Unit> Drop for Reservation<U> {
    fn drop(&mut self) {
        if matches!(self.status, ReservationStatus::Settled | ReservationStatus::Held) {
            return;
        }
        let mut book = self.ledger.lock_book();
        book.totals.reserved = book.totals.reserved.saturating_sub(self.amount);
        if self.owner == Owner::Child {
            book.totals.child_reserved = book.totals.child_reserved.saturating_sub(self.amount);
        }
        if self.status == ReservationStatus::Sent {
            book.totals.held = book.totals.held.saturating_add(self.amount);
            if self.owner == Owner::Child {
                book.totals.child_held = book.totals.child_held.saturating_add(self.amount);
            }
            if let Some(entry) = book.entries.get_mut(&self.id) {
                entry.source = UsageSource::Unknown;
                entry.status = EntryStatus::Held;
            }
            self.status = ReservationStatus::Held;
        } else {
            if let Some(entry) = book.entries.get_mut(&self.id) {
                entry.source = UsageSource::Cancelled;
                entry.status = EntryStatus::Settled;
            }
            self.status = ReservationStatus::Settled;
        }
    }
}

/// Combined typed budgets for one turn without converting Credits <-> USD.
#[derive(Debug, Clone, Default)]
pub struct TurnBudgets {
    pub tokens: Option<UsageLedger<Tokens>>,
    pub credits: Option<UsageLedger<MicroCredits>>,
    pub usd: Option<UsageLedger<MicroUsd>>,
}

impl TurnBudgets {
    /// Creates an unbounded container explicitly reporting no guaranteed limit.
    pub fn unbounded() -> Self {
        Self::default()
    }

    /// Creates budgets enforcing a hard token ceiling only.
    pub fn tokens_only(limit: Tokens) -> Self {
        Self {
            tokens: Some(UsageLedger::new(limit)),
            credits: None,
            usd: None,
        }
    }

    /// Creates budgets from an optional turn token cap produced by the governor.
    pub fn from_turn_limit(limit: Option<u32>) -> Self {
        match limit {
            Some(cap) => Self::tokens_only(Tokens(u64::from(cap))),
            None => Self::unbounded(),
        }
    }

    pub fn with_credits(mut self, limit: MicroCredits) -> Self {
        self.credits = Some(UsageLedger::new(limit));
        self
    }

    pub fn with_usd(mut self, limit: MicroUsd) -> Self {
        self.usd = Some(UsageLedger::new(limit));
        self
    }

    pub fn has_token_guarantee(&self) -> bool {
        self.tokens.is_some()
    }

    pub fn has_money_guarantee(&self) -> bool {
        self.credits.is_some() || self.usd.is_some()
    }

    pub fn require_tokens(&self) -> Result<&UsageLedger<Tokens>, BudgetError> {
        self.tokens
            .as_ref()
            .ok_or(BudgetError::GuaranteeUnavailable)
    }

    /// Reserves `tokens` first and money second (`credits`, then `usd`).
    ///
    /// On any failure, earlier unsent reservations are dropped and rolled back
    /// automatically. Never converts Credits <-> USD.
    pub fn reserve_pair(
        &self,
        owner: Owner,
        id: ChargeId,
        token_cap: Tokens,
        credit_cap: Option<MicroCredits>,
        usd_cap: Option<MicroUsd>,
    ) -> Result<PairedReservation, BudgetError> {
        let token_ledger = self.require_tokens()?;
        if self.credits.is_some() && credit_cap.is_none() {
            return Err(BudgetError::UnknownPricing);
        }
        if self.usd.is_some() && usd_cap.is_none() {
            return Err(BudgetError::UnknownPricing);
        }
        if credit_cap.is_some() && self.credits.is_none() {
            return Err(BudgetError::GuaranteeUnavailable);
        }
        if usd_cap.is_some() && self.usd.is_none() {
            return Err(BudgetError::GuaranteeUnavailable);
        }

        let tokens = token_ledger.reserve(owner, token_cap, id)?;
        let credits = match (&self.credits, credit_cap) {
            (Some(ledger), Some(cap)) => Some(ledger.reserve(owner, cap, id)?),
            _ => None,
        };
        let usd = match (&self.usd, usd_cap) {
            (Some(ledger), Some(cap)) => Some(ledger.reserve(owner, cap, id)?),
            _ => None,
        };

        Ok(PairedReservation {
            tokens,
            credits,
            usd,
        })
    }
}

/// Non-cloneable paired reservation across `tokens` and optional money ledgers.
#[derive(Debug)]
pub struct PairedReservation {
    tokens: Reservation<Tokens>,
    credits: Option<Reservation<MicroCredits>>,
    usd: Option<Reservation<MicroUsd>>,
}

impl PairedReservation {
    /// Pre-validates that every ledger leg is still `Reserved` before transitioning any leg.
    pub fn mark_sent(&mut self) -> Result<(), BudgetError> {
        if !self.tokens.is_reserved()
            || self
                .credits
                .as_ref()
                .is_some_and(|credits| !credits.is_reserved())
            || self.usd.as_ref().is_some_and(|usd| !usd.is_reserved())
        {
            return Err(BudgetError::AlreadySent);
        }
        self.tokens.mark_sent()?;
        if let Some(credits) = self.credits.as_mut() {
            credits.mark_sent()?;
        }
        if let Some(usd) = self.usd.as_mut() {
            usd.mark_sent()?;
        }
        Ok(())
    }

    /// Pre-validates that every ledger leg is open before settling any leg.
    pub fn commit(
        self,
        tokens: Actual<Tokens>,
        credits: Actual<MicroCredits>,
        usd: Actual<MicroUsd>,
    ) -> Result<(), BudgetError> {
        if !self.tokens.is_open_for_commit()
            || self
                .credits
                .as_ref()
                .is_some_and(|res| !res.is_open_for_commit())
            || self.usd.as_ref().is_some_and(|res| !res.is_open_for_commit())
        {
            return Err(BudgetError::AlreadySent);
        }
        self.tokens.commit(tokens)?;
        if let Some(res) = self.credits {
            res.commit(credits)?;
        }
        if let Some(res) = self.usd {
            res.commit(usd)?;
        }
        Ok(())
    }

    /// Pre-validates that every ledger leg is still `Reserved` before cancelling any leg.
    pub fn cancel(self) -> Result<(), BudgetError> {
        if !self.tokens.is_reserved()
            || self
                .credits
                .as_ref()
                .is_some_and(|res| !res.is_reserved())
            || self.usd.as_ref().is_some_and(|res| !res.is_reserved())
        {
            return Err(BudgetError::AlreadySent);
        }
        self.tokens.cancel()?;
        if let Some(res) = self.credits {
            res.cancel()?;
        }
        if let Some(res) = self.usd {
            res.cancel()?;
        }
        Ok(())
    }

    /// Releases every leg of a reservation strictly when pre-I/O non-delivery is proven.
    pub fn release_proven_unsent(self, _proof: NotSentProof) -> Result<(), BudgetError> {
        if !self.tokens.is_open_for_commit()
            || self
                .credits
                .as_ref()
                .is_some_and(|res| !res.is_open_for_commit())
            || self.usd.as_ref().is_some_and(|res| !res.is_open_for_commit())
        {
            return Err(BudgetError::AlreadySent);
        }
        self.tokens.release_proven_unsent(NotSentProof::prove_unsent())?;
        if let Some(res) = self.credits {
            res.release_proven_unsent(NotSentProof::prove_unsent())?;
        }
        if let Some(res) = self.usd {
            res.release_proven_unsent(NotSentProof::prove_unsent())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn enforces_root_and_child_quarter_limits_and_held_on_sent_drop() {
        let ledger = UsageLedger::new(Tokens(1_000));
        assert_eq!(ledger.child_limit(), Tokens(250));

        let mut p = ledger
            .reserve(Owner::Root, Tokens(600), ChargeId::new(1, 1, 0))
            .expect("parent reserve");
        assert!(p.mark_sent().is_ok());
        assert_eq!(ledger.snapshot().reserved, Tokens(600));

        assert!(matches!(
            ledger.reserve(Owner::Child, Tokens(251), ChargeId::new(1, 2, 0)),
            Err(BudgetError::ChildLimitExceeded {
                requested: 251,
                available: 250,
                unit: "tokens",
            })
        ));

        let c1 = ledger
            .reserve(Owner::Child, Tokens(150), ChargeId::new(1, 3, 0))
            .expect("child 1");
        assert!(matches!(
            ledger.reserve(Owner::Child, Tokens(101), ChargeId::new(1, 4, 0)),
            Err(BudgetError::ChildLimitExceeded {
                requested: 101,
                available: 100,
                unit: "tokens",
            })
        ));
        let mut c2 = ledger
            .reserve(Owner::Child, Tokens(100), ChargeId::new(1, 5, 0))
            .expect("child 2");

        // Cancel unsent child reservation: released immediately.
        assert!(c1.cancel().is_ok());
        assert_eq!(ledger.snapshot().child_reserved, Tokens(100));
        assert_eq!(ledger.snapshot().child_spent, Tokens(0));

        // Sent child dropped without commit: moved to `held` until reconciled.
        assert!(c2.mark_sent().is_ok());
        let c2_id = c2.id();
        drop(c2);
        assert_eq!(ledger.snapshot().child_reserved, Tokens(0));
        assert_eq!(ledger.snapshot().child_held, Tokens(100));
        assert_eq!(ledger.snapshot().child_spent, Tokens(0));

        // Reconcile held charge once; duplicate reconcile is ignored.
        assert_eq!(
            ledger.reconcile(c2_id, Actual::Measured(Tokens(80))),
            Ok(true)
        );
        assert_eq!(
            ledger.reconcile(c2_id, Actual::Measured(Tokens(80))),
            Ok(false)
        );
        assert_eq!(ledger.snapshot().child_held, Tokens(0));
        assert_eq!(ledger.snapshot().child_spent, Tokens(80));

        // Commit parent for less than reserved: excess returned.
        assert!(p.commit(Actual::Measured(Tokens(400))).is_ok());
        let snap = ledger.snapshot();
        assert_eq!(snap.spent, Tokens(480));
        assert_eq!(snap.reserved, Tokens(0));
        assert_eq!(snap.held, Tokens(0));
        assert_eq!(snap.remaining(), Tokens(520));
        assert_eq!(snap.child_remaining(), Tokens(170));

        // Unsent drop returns reserve.
        let temp = ledger
            .reserve(Owner::Root, Tokens(520), ChargeId::new(1, 6, 0))
            .expect("temp reserve");
        drop(temp);
        assert_eq!(ledger.snapshot().reserved, Tokens(0));
        assert_eq!(ledger.snapshot().spent, Tokens(480));

        // Overflow rejected cleanly.
        assert!(matches!(
            ledger.reserve(Owner::Root, Tokens(u64::MAX), ChargeId::new(1, 7, 0)),
            Err(BudgetError::Overflow)
        ));
    }

    #[test]
    fn concurrent_parent_and_children_respect_invariants() {
        let ledger = UsageLedger::new(Tokens(4_000));
        let barrier = Arc::new(Barrier::new(3));

        let l_parent = ledger.clone();
        let b_parent = Arc::clone(&barrier);
        let t_parent = thread::spawn(move || {
            b_parent.wait();
            if let Ok(mut r) = l_parent.reserve(Owner::Root, Tokens(2_500), ChargeId::new(2, 1, 0))
            {
                let _ = r.mark_sent();
                let snap = l_parent.snapshot();
                assert!(snap.committed() <= snap.limit);
                let _ = r.commit(Actual::Measured(Tokens(2_000)));
            }
        });

        let l_c1 = ledger.clone();
        let b_c1 = Arc::clone(&barrier);
        let t_c1 = thread::spawn(move || {
            b_c1.wait();
            if let Ok(mut res) = l_c1.reserve(Owner::Child, Tokens(600), ChargeId::new(2, 2, 0)) {
                let _ = res.mark_sent();
                let snap = l_c1.snapshot();
                assert!(snap.committed() <= snap.limit);
                assert!(
                    snap.child_spent
                        .saturating_add(snap.child_reserved)
                        .saturating_add(snap.child_held)
                        <= snap.child_limit()
                );
                let _ = res.commit(Actual::Measured(Tokens(450)));
                return true;
            }
            false
        });

        let l_c2 = ledger.clone();
        let b_c2 = Arc::clone(&barrier);
        let t_c2 = thread::spawn(move || {
            b_c2.wait();
            if let Ok(res) = l_c2.reserve(Owner::Child, Tokens(600), ChargeId::new(2, 3, 0)) {
                let snap = l_c2.snapshot();
                assert!(snap.committed() <= snap.limit);
                assert!(
                    snap.child_spent
                        .saturating_add(snap.child_reserved)
                        .saturating_add(snap.child_held)
                        <= snap.child_limit()
                );
                let _ = res.cancel();
                return true;
            }
            false
        });

        assert!(t_parent.join().is_ok());
        let c1_ok = t_c1.join().unwrap_or(false);
        let c2_ok = t_c2.join().unwrap_or(false);
        assert!(c1_ok || c2_ok);

        let final_snap = ledger.snapshot();
        assert_eq!(final_snap.reserved, Tokens(0));
        assert_eq!(final_snap.held, Tokens(0));
        assert_eq!(final_snap.child_reserved, Tokens(0));
        assert_eq!(final_snap.child_held, Tokens(0));
        assert!(final_snap.spent <= final_snap.limit);
        assert!(final_snap.child_spent <= final_snap.child_limit());
    }
}
