//! Shared credit/token budget ledger with RAII reservations.

use std::sync::{Arc, Mutex};

/// Typed token count wrapper preventing accidental mixing with credits or USD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
pub struct Tokens(pub u64);

/// Typed micro-credit wrapper (`1 кр. = 1_000_000` micro-credits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
pub struct MicroCredits(pub u64);

/// Typed micro-USD wrapper (`$1 = 1_000_000` micro-USD).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
pub struct MicroUsd(pub u64);

/// Estimates DeepSeek request cost in micro-credits (`1 кр. = 1_000_000`):
/// `30` cr / 1M uncached input, `0.6` cr / 1M cached input, `120` cr / 1M output.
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

/// Immutable point-in-time snapshot of [`UsageLedger`] counters (micro-credits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetSnapshot {
    pub limit: u64,
    pub spent: u64,
    pub reserved: u64,
    pub overage: u64,
    pub child_spent: u64,
    pub child_reserved: u64,
}

impl BudgetSnapshot {
    /// Combined quota ceiling shared by all child micro-agents (`limit / 4`).
    pub fn child_limit(self) -> u64 {
        self.limit / 4
    }

    /// Remaining root budget after deducting spent, active reservations, and recorded overage.
    pub fn remaining(self) -> u64 {
        self.limit
            .saturating_sub(self.spent)
            .saturating_sub(self.reserved)
            .saturating_sub(self.overage)
    }

    /// Remaining combined child budget after deducting child spend and reservations.
    pub fn child_remaining(self) -> u64 {
        self.child_limit()
            .saturating_sub(self.child_spent)
            .saturating_sub(self.child_reserved)
    }
}

/// Failures returned when reserving credits in [`UsageLedger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BudgetError {
    #[error("недостаточно общего бюджета задачи: запрошено {requested}, доступно {available}")]
    RootLimitExceeded { requested: u64, available: u64 },
    #[error("недостаточно бюджета вспомогательных задач: запрошено {requested}, доступно {available}")]
    ChildLimitExceeded { requested: u64, available: u64 },
    #[error("переполнение при расчёте бюджета")]
    Overflow,
}

#[derive(Debug)]
struct BudgetState {
    limit: u64,
    spent: u64,
    reserved: u64,
    overage: u64,
    child_spent: u64,
    child_reserved: u64,
}

/// Thread-safe budget ledger enforcing `spent + reserved <= limit` and
/// `child_spent + child_reserved <= limit / 4` using checked integer arithmetic.
#[derive(Debug, Clone)]
pub struct UsageLedger {
    inner: Arc<Mutex<BudgetState>>,
}

impl UsageLedger {
    /// Creates a new ledger with the given total limit in micro-credits.
    pub fn new(limit: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BudgetState {
                limit,
                spent: 0,
                reserved: 0,
                overage: 0,
                child_spent: 0,
                child_reserved: 0,
            })),
        }
    }

    /// Returns the total budget limit in micro-credits.
    pub fn limit(&self) -> u64 {
        self.lock_state().limit
    }

    /// Returns the combined child budget ceiling (`limit / 4`) in micro-credits.
    pub fn child_limit(&self) -> u64 {
        self.limit() / 4
    }

    /// Returns a consistent snapshot of all counters.
    pub fn snapshot(&self) -> BudgetSnapshot {
        let state = self.lock_state();
        BudgetSnapshot {
            limit: state.limit,
            spent: state.spent,
            reserved: state.reserved,
            overage: state.overage,
            child_spent: state.child_spent,
            child_reserved: state.child_reserved,
        }
    }

    /// Reserves `cost` micro-credits for the parent task.
    pub fn reserve_parent(&self, cost: u64) -> Result<Reservation, BudgetError> {
        self.reserve(cost, false)
    }

    /// Reserves `cost` micro-credits for a child micro-agent.
    pub fn reserve_child(&self, cost: u64) -> Result<Reservation, BudgetError> {
        self.reserve(cost, true)
    }

    fn reserve(&self, cost: u64, is_child: bool) -> Result<Reservation, BudgetError> {
        let mut state = self.lock_state();
        let root_used = state
            .spent
            .checked_add(state.reserved)
            .ok_or(BudgetError::Overflow)?
            .checked_add(state.overage)
            .ok_or(BudgetError::Overflow)?;
        let root_projected = root_used.checked_add(cost).ok_or(BudgetError::Overflow)?;
        if root_projected > state.limit {
            return Err(BudgetError::RootLimitExceeded {
                requested: cost,
                available: state.limit.saturating_sub(root_used),
            });
        }

        if is_child {
            let child_limit = state.limit / 4;
            let child_used = state
                .child_spent
                .checked_add(state.child_reserved)
                .ok_or(BudgetError::Overflow)?;
            let child_projected = child_used.checked_add(cost).ok_or(BudgetError::Overflow)?;
            if child_projected > child_limit {
                return Err(BudgetError::ChildLimitExceeded {
                    requested: cost,
                    available: child_limit.saturating_sub(child_used),
                });
            }
            state.child_reserved = state
                .child_reserved
                .checked_add(cost)
                .ok_or(BudgetError::Overflow)?;
        }

        state.reserved = state
            .reserved
            .checked_add(cost)
            .ok_or(BudgetError::Overflow)?;

        Ok(Reservation {
            inner: Arc::clone(&self.inner),
            amount: cost,
            is_child,
            status: ReservationStatus::Reserved,
        })
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, BudgetState> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReservationStatus {
    Reserved,
    Sent,
    Settled,
}

/// Non-cloneable RAII reservation against a [`UsageLedger`].
///
/// On `Drop`:
/// - `Reserved`: releases the reservation back to the pool.
/// - `Sent`: conservatively books `amount` as spent so uncertain outcomes
///   after timeouts or cancellations never allow budget overruns.
#[derive(Debug)]
pub struct Reservation {
    inner: Arc<Mutex<BudgetState>>,
    amount: u64,
    is_child: bool,
    status: ReservationStatus,
}

impl Reservation {
    pub fn amount(&self) -> u64 {
        self.amount
    }

    pub fn is_child(&self) -> bool {
        self.is_child
    }

    pub fn is_sent(&self) -> bool {
        self.status == ReservationStatus::Sent
    }

    /// Marks the request as transmitted to the gateway.
    pub fn mark_sent(&mut self) {
        if self.status == ReservationStatus::Reserved {
            self.status = ReservationStatus::Sent;
        }
    }

    /// Settles the reservation with the actual measured cost in micro-credits.
    pub fn commit(mut self, actual_cost: u64) {
        if self.status == ReservationStatus::Settled {
            return;
        }
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.reserved = state.reserved.saturating_sub(self.amount);
        let booked = actual_cost.min(self.amount);
        let over = actual_cost.saturating_sub(self.amount);
        state.spent = state.spent.saturating_add(booked);
        state.overage = state.overage.saturating_add(over);
        if self.is_child {
            state.child_reserved = state.child_reserved.saturating_sub(self.amount);
            state.child_spent = state.child_spent.saturating_add(booked);
        }
        self.status = ReservationStatus::Settled;
    }

    /// Cancels an unsent reservation, returning its amount to the pool.
    /// If already marked sent, the reservation is conservatively booked on drop.
    pub fn cancel(mut self) {
        if self.status != ReservationStatus::Reserved {
            return;
        }
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.reserved = state.reserved.saturating_sub(self.amount);
        if self.is_child {
            state.child_reserved = state.child_reserved.saturating_sub(self.amount);
        }
        self.status = ReservationStatus::Settled;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.status == ReservationStatus::Settled {
            return;
        }
        let mut state = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.reserved = state.reserved.saturating_sub(self.amount);
        if self.is_child {
            state.child_reserved = state.child_reserved.saturating_sub(self.amount);
        }
        if self.status == ReservationStatus::Sent {
            state.spent = state.spent.saturating_add(self.amount);
            if self.is_child {
                state.child_spent = state.child_spent.saturating_add(self.amount);
            }
        }
        self.status = ReservationStatus::Settled;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn enforces_root_and_child_quarter_limits_and_drop_semantics() {
        let ledger = UsageLedger::new(1_000);
        assert_eq!(ledger.child_limit(), 250);

        let mut p = ledger.reserve_parent(600).unwrap();
        p.mark_sent();
        assert_eq!(ledger.snapshot().reserved, 600);

        // Exceeds combined child ceiling (250).
        assert!(matches!(
            ledger.reserve_child(251),
            Err(BudgetError::ChildLimitExceeded {
                requested: 251,
                available: 250
            })
        ));

        let c1 = ledger.reserve_child(150).unwrap();
        assert!(matches!(
            ledger.reserve_child(101),
            Err(BudgetError::ChildLimitExceeded {
                requested: 101,
                available: 100
            })
        ));
        let mut c2 = ledger.reserve_child(100).unwrap();

        // Cancel unsent child reservation: released immediately.
        c1.cancel();
        assert_eq!(ledger.snapshot().child_reserved, 100);
        assert_eq!(ledger.snapshot().child_spent, 0);

        // Sent child dropped without commit: conservatively charged.
        c2.mark_sent();
        drop(c2);
        assert_eq!(ledger.snapshot().child_reserved, 0);
        assert_eq!(ledger.snapshot().child_spent, 100);

        // Commit parent for less than reserved: excess returned.
        p.commit(400);
        let snap = ledger.snapshot();
        assert_eq!(snap.spent, 500);
        assert_eq!(snap.reserved, 0);
        assert_eq!(snap.remaining(), 500);
        assert_eq!(snap.child_remaining(), 150);

        // Unsent drop returns reserve.
        let temp = ledger.reserve_parent(500).unwrap();
        drop(temp);
        assert_eq!(ledger.snapshot().reserved, 0);
        assert_eq!(ledger.snapshot().spent, 500);

        // Overflow rejected cleanly.
        assert!(matches!(
            ledger.reserve_parent(u64::MAX),
            Err(BudgetError::Overflow)
        ));
    }

    #[test]
    fn concurrent_parent_and_children_respect_invariants() {
        let ledger = UsageLedger::new(4_000);
        let barrier = Arc::new(Barrier::new(3));

        let l_parent = ledger.clone();
        let b_parent = Arc::clone(&barrier);
        let t_parent = thread::spawn(move || {
            b_parent.wait();
            let mut r = l_parent.reserve_parent(2_500).unwrap();
            r.mark_sent();
            let snap = l_parent.snapshot();
            assert!(snap.spent + snap.reserved <= snap.limit);
            r.commit(2_000);
        });

        let l_c1 = ledger.clone();
        let b_c1 = Arc::clone(&barrier);
        let t_c1 = thread::spawn(move || {
            b_c1.wait();
            let r = l_c1.reserve_child(600);
            if let Ok(mut res) = r {
                res.mark_sent();
                let snap = l_c1.snapshot();
                assert!(snap.spent + snap.reserved <= snap.limit);
                assert!(snap.child_spent + snap.child_reserved <= snap.child_limit());
                res.commit(450);
                return true;
            }
            false
        });

        let l_c2 = ledger.clone();
        let b_c2 = Arc::clone(&barrier);
        let t_c2 = thread::spawn(move || {
            b_c2.wait();
            let r = l_c2.reserve_child(600);
            if let Ok(res) = r {
                let snap = l_c2.snapshot();
                assert!(snap.spent + snap.reserved <= snap.limit);
                assert!(snap.child_spent + snap.child_reserved <= snap.child_limit());
                res.cancel();
                return true;
            }
            false
        });

        t_parent.join().unwrap();
        let c1_ok = t_c1.join().unwrap();
        let c2_ok = t_c2.join().unwrap();
        // Combined child ceiling is 1_000, so both 600-unit child reserves can never hold simultaneously.
        assert!(c1_ok || c2_ok);

        let final_snap = ledger.snapshot();
        assert_eq!(final_snap.reserved, 0);
        assert_eq!(final_snap.child_reserved, 0);
        assert!(final_snap.spent <= final_snap.limit);
        assert!(final_snap.child_spent <= final_snap.child_limit());
    }
}
