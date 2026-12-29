//! Unit-safe usage frames, exact scaled rate estimation, deduplicated weighted
//! cache share, and honest pace calculations for fixed and rolling quota windows.

use std::collections::HashMap;

use crate::ledger::{ChargeId, MicroCredits, MicroUsd, Tokens, Unit};

/// Rate denominator (`per 1,000,000 tokens`).
pub const TOKENS_PER_RATE_UNIT: u128 = 1_000_000;
/// Lookback window for burn-rate measurement (30 minutes).
pub const PACE_WINDOW_SECS: u64 = 30 * 60;
/// Minimum observation span required before showing burn rate (10 minutes).
pub const PACE_MIN_COVERAGE_SECS: u64 = 10 * 60;
/// Minimum number of unique finalized charges required before showing burn rate.
pub const PACE_MIN_COMPLETED_CHARGES: usize = 3;
/// Default rolling quota window duration (5 hours).
pub const ROLLING_FIVE_HOUR_SECS: u64 = 5 * 3600;

/// Explicit field-presence usage record for one request leg.
///
/// Missing provider metrics stay `None` and are never collapsed to `0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageFrame {
    pub charge: ChargeId,
    pub input: Option<Tokens>,
    pub cached: Option<Tokens>,
    pub output: Option<Tokens>,
    pub final_sample: bool,
}

/// Weighted cache-hit share distinguishing missing data, explicit zero, and `<1%`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheShare {
    Unknown,
    Zero,
    BelowOne,
    Percent(u8),
}

/// Per-1M-token tariff typed by a sealed ledger unit (`MicroCredits` or `MicroUsd`)
/// with an explicit decimal scale `s` (values are measured in `1 / 10^s` of unit `U`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rates<U: Unit> {
    pub input_per_1m: U,
    pub cached_input_per_1m: U,
    pub output_per_1m: U,
    pub scale: u32,
}

impl<U: Unit> Rates<U> {
    pub const fn unscaled(input_per_1m: U, cached_input_per_1m: U, output_per_1m: U) -> Self {
        Self {
            input_per_1m,
            cached_input_per_1m,
            output_per_1m,
            scale: 0,
        }
    }

    pub const fn scaled(
        input_per_1m: U,
        cached_input_per_1m: U,
        output_per_1m: U,
        scale: u32,
    ) -> Self {
        Self {
            input_per_1m,
            cached_input_per_1m,
            output_per_1m,
            scale,
        }
    }
}

/// Tariff wrapper keeping credits and USD strictly separated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateCard {
    Credits(Rates<MicroCredits>),
    Usd(Rates<MicroUsd>),
}

/// Reliability classification for a displayed cost quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuoteBasis {
    Estimate,
    VerifiedCeiling,
    Unavailable,
}

/// Unit-tagged monetary quote preventing accidental mixing of credits and USD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceView {
    Unknown,
    Credits(MicroCredits),
    Usd(MicroUsd),
}

/// Arithmetic failure when computing a conservative price ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PriceError {
    #[error("арифметическое переполнение при расчёте оценки стоимости")]
    Overflow,
}

/// Unit discriminator for spend samples and quota windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendUnit {
    Credits,
    Usd,
}

/// Timestamped charge sample used by [`pace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendSample {
    pub charge: ChargeId,
    pub at_secs: u64,
    pub amount: Option<u64>,
    pub unit: SpendUnit,
    pub final_sample: bool,
}

/// Distinguishes fixed reset windows from rolling partial-release windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowKind {
    Fixed {
        reset_at_utc: Option<u64>,
    },
    Rolling {
        width_secs: u64,
        next_release_at: Option<u64>,
        next_release_amount: Option<u64>,
    },
}

/// Quota window snapshot consumed by [`pace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowState {
    pub unit: SpendUnit,
    pub limit: Option<u64>,
    pub remaining: Option<u64>,
    pub kind: WindowKind,
}

/// Computed burn rate, sustainable spend rate, and estimated time to exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pace {
    pub burn_per_hour: Option<u64>,
    pub sustainable_per_hour: Option<u64>,
    pub eta_secs: Option<u64>,
}

/// Computes a conservative upper-bound price using checked `u128` arithmetic:
/// `ceil((input * max(input_rate, cached_rate) + output_cap * output_rate) / (1_000_000 * 10^scale))`.
///
/// Never assumes a cache discount, never zeroes out positive fractional charges,
/// and never mixes `MicroCredits` with `MicroUsd`.
pub fn estimate(
    input: Tokens,
    output_cap: Tokens,
    rates: &RateCard,
) -> Result<PriceView, PriceError> {
    match rates {
        RateCard::Credits(r) => estimate_typed(input, output_cap, r).map(PriceView::Credits),
        RateCard::Usd(r) => estimate_typed(input, output_cap, r).map(PriceView::Usd),
    }
}

/// Computes an exact checked upper-bound price when cached vs uncached input
/// tokens are explicitly known:
/// `ceil(((input - cached) * input_rate + cached * cached_rate + output * output_rate) / (1_000_000 * 10^scale))`.
///
/// Returns [`PriceError::Overflow`] if `cached > input` or arithmetic overflows.
pub fn estimate_with_cache(
    input: Tokens,
    cached: Tokens,
    output: Tokens,
    rates: &RateCard,
) -> Result<PriceView, PriceError> {
    match rates {
        RateCard::Credits(r) => {
            estimate_with_cache_typed(input, cached, output, r).map(PriceView::Credits)
        }
        RateCard::Usd(r) => estimate_with_cache_typed(input, cached, output, r).map(PriceView::Usd),
    }
}

fn estimate_with_cache_typed<U: Unit>(
    input: Tokens,
    cached: Tokens,
    output: Tokens,
    rates: &Rates<U>,
) -> Result<U, PriceError> {
    let uncached = input.0.checked_sub(cached.0).ok_or(PriceError::Overflow)?;
    let scale_pow = 10u128.checked_pow(rates.scale).ok_or(PriceError::Overflow)?;
    let denom = TOKENS_PER_RATE_UNIT
        .checked_mul(scale_pow)
        .ok_or(PriceError::Overflow)?;
    let uncached_num = u128::from(uncached)
        .checked_mul(u128::from(rates.input_per_1m.raw()))
        .ok_or(PriceError::Overflow)?;
    let cached_num = u128::from(cached.0)
        .checked_mul(u128::from(rates.cached_input_per_1m.raw()))
        .ok_or(PriceError::Overflow)?;
    let output_num = u128::from(output.0)
        .checked_mul(u128::from(rates.output_per_1m.raw()))
        .ok_or(PriceError::Overflow)?;
    let total_num = uncached_num
        .checked_add(cached_num)
        .and_then(|sum| sum.checked_add(output_num))
        .ok_or(PriceError::Overflow)?;
    let ceiled = total_num.div_ceil(denom);
    let raw = u64::try_from(ceiled).map_err(|_| PriceError::Overflow)?;
    Ok(U::from_raw(raw))
}

fn estimate_typed<U: Unit>(
    input: Tokens,
    output_cap: Tokens,
    rates: &Rates<U>,
) -> Result<U, PriceError> {
    let scale_pow = 10u128.checked_pow(rates.scale).ok_or(PriceError::Overflow)?;
    let denom = TOKENS_PER_RATE_UNIT
        .checked_mul(scale_pow)
        .ok_or(PriceError::Overflow)?;
    let worst_input_rate =
        u128::from(rates.input_per_1m.raw().max(rates.cached_input_per_1m.raw()));
    let output_rate = u128::from(rates.output_per_1m.raw());
    let input_num = u128::from(input.0)
        .checked_mul(worst_input_rate)
        .ok_or(PriceError::Overflow)?;
    let output_num = u128::from(output_cap.0)
        .checked_mul(output_rate)
        .ok_or(PriceError::Overflow)?;
    let total_num = input_num.checked_add(output_num).ok_or(PriceError::Overflow)?;
    let ceiled = total_num.div_ceil(denom);
    let raw = u64::try_from(ceiled).map_err(|_| PriceError::Overflow)?;
    Ok(U::from_raw(raw))
}

/// Computes deduplicated weighted cache hit share across finalized frames of one scope.
///
/// - Deduplicates identical repeats of the same [`ChargeId`].
/// - Returns [`CacheShare::Unknown`] on conflicting final metrics for the same
///   [`ChargeId`], empty input, any non-final frame, any missing `input`/`cached`,
///   any `cached > input`, or `sum(input) == 0`.
/// - Missing `output` does not block input cache share once `final_sample == true`.
/// - Returns [`CacheShare::Zero`] strictly when `sum(input) > 0` and `sum(cached) == 0`.
/// - Returns [`CacheShare::BelowOne`] when `0 < sum(cached) * 100 < sum(input)`
///   so `1 / 1000` is never misreported as `0%`.
pub fn cache_share(samples: &[UsageFrame]) -> CacheShare {
    if samples.is_empty() {
        return CacheShare::Unknown;
    }
    let mut unique: HashMap<ChargeId, (u64, u64)> = HashMap::new();
    for sample in samples {
        if !sample.final_sample {
            return CacheShare::Unknown;
        }
        let (Some(input), Some(cached)) = (sample.input, sample.cached) else {
            return CacheShare::Unknown;
        };
        if cached.0 > input.0 {
            return CacheShare::Unknown;
        }
        if let Some(&existing) = unique.get(&sample.charge) {
            if existing != (input.0, cached.0) {
                return CacheShare::Unknown;
            }
        } else {
            unique.insert(sample.charge, (input.0, cached.0));
        }
    }

    let mut sum_input: u128 = 0;
    let mut sum_cached: u128 = 0;
    for (input, cached) in unique.into_values() {
        let Some(next_in) = sum_input.checked_add(u128::from(input)) else {
            return CacheShare::Unknown;
        };
        let Some(next_cached) = sum_cached.checked_add(u128::from(cached)) else {
            return CacheShare::Unknown;
        };
        sum_input = next_in;
        sum_cached = next_cached;
    }
    if sum_input == 0 {
        return CacheShare::Unknown;
    }
    if sum_cached == 0 {
        return CacheShare::Zero;
    }
    let Some(scaled) = sum_cached.checked_mul(100) else {
        return CacheShare::Unknown;
    };
    let pct = scaled / sum_input;
    if pct == 0 {
        CacheShare::BelowOne
    } else {
        match u8::try_from(pct) {
            Ok(v) => CacheShare::Percent(v),
            Err(_) => CacheShare::Unknown,
        }
    }
}

/// Computes honest burn rate, sustainable rate, and ETA for `window`.
///
/// Interval rule is strictly half-open `(now_secs - 1800, now_secs]`.
/// `burn_per_hour` requires `>= 3` unique finalized known charges of the matching
/// unit spanning `>= 600` seconds up to `now_secs` (conflicting amounts for the
/// same [`ChargeId`] disable burn calculation).
///
/// For [`WindowKind::Rolling`], `sustainable_per_hour` and `eta_secs` stay `None`
/// so partial upcoming releases never masquerade as a full instant reset.
pub fn pace(samples: &[SpendSample], now_secs: u64, window: &WindowState) -> Pace {
    let window_start = now_secs.saturating_sub(PACE_WINDOW_SECS);
    let mut deduped: HashMap<ChargeId, (u64, u64)> = HashMap::new();
    let mut conflict = false;

    for sample in samples {
        if !sample.final_sample || sample.unit != window.unit {
            continue;
        }
        let Some(amount) = sample.amount else {
            continue;
        };
        if sample.at_secs > now_secs {
            continue;
        }
        if now_secs >= PACE_WINDOW_SECS && sample.at_secs <= window_start {
            continue;
        }
        if let Some(&existing) = deduped.get(&sample.charge) {
            if existing.1 != amount {
                conflict = true;
                break;
            }
        } else {
            deduped.insert(sample.charge, (sample.at_secs, amount));
        }
    }

    let burn_per_hour = if !conflict && deduped.len() >= PACE_MIN_COMPLETED_CHARGES {
        let mut earliest = now_secs;
        let mut total_spent: u128 = 0;
        let mut overflow = false;
        for &(at_secs, amount) in deduped.values() {
            if at_secs < earliest {
                earliest = at_secs;
            }
            match total_spent.checked_add(u128::from(amount)) {
                Some(sum) => total_spent = sum,
                None => {
                    overflow = true;
                    break;
                }
            }
        }
        let coverage_secs = now_secs.saturating_sub(earliest);
        if !overflow && coverage_secs >= PACE_MIN_COVERAGE_SECS && coverage_secs > 0 {
            total_spent
                .checked_mul(3_600)
                .and_then(|num| num.checked_div(u128::from(coverage_secs)))
                .and_then(|val| u64::try_from(val).ok())
        } else {
            None
        }
    } else {
        None
    };

    let (sustainable_per_hour, eta_secs) = match window.kind {
        WindowKind::Fixed { reset_at_utc } => {
            let sustainable = match (window.remaining, reset_at_utc) {
                (Some(remaining), Some(reset_at)) if reset_at > now_secs => {
                    let secs_left = reset_at.saturating_sub(now_secs);
                    u128::from(remaining)
                        .checked_mul(3_600)
                        .and_then(|num| num.checked_div(u128::from(secs_left)))
                        .and_then(|val| u64::try_from(val).ok())
                }
                _ => None,
            };
            let eta = match (window.remaining, burn_per_hour) {
                (Some(0), _) => Some(0),
                (Some(remaining), Some(burn)) if burn > 0 => u128::from(remaining)
                    .checked_mul(3_600)
                    .and_then(|num| num.checked_div(u128::from(burn)))
                    .and_then(|val| u64::try_from(val).ok()),
                _ => None,
            };
            (sustainable, eta)
        }
        WindowKind::Rolling { .. } => (None, None),
    };

    Pace {
        burn_per_hour,
        sustainable_per_hour,
        eta_secs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(seq: u64) -> ChargeId {
        ChargeId::new(1, seq, 0)
    }

    #[test]
    fn estimate_handles_scaled_fractional_rates_and_overflow() {
        // 0.6 micro-unit per 1M tokens * 2M input tokens = 1.2 -> ceil = 2.
        let frac = RateCard::Credits(Rates::scaled(
            MicroCredits(6),
            MicroCredits(0),
            MicroCredits(0),
            1,
        ));
        assert_eq!(
            estimate(Tokens(2_000_000), Tokens(0), &frac),
            Ok(PriceView::Credits(MicroCredits(2)))
        );

        // $0.125 per 1M tokens (125_000 microUSD) * 8 tokens = exactly 1 microUSD.
        let usd = RateCard::Usd(Rates::unscaled(
            MicroUsd(125_000),
            MicroUsd(0),
            MicroUsd(0),
        ));
        assert_eq!(
            estimate(Tokens(8), Tokens(0), &usd),
            Ok(PriceView::Usd(MicroUsd(1)))
        );

        // Higher cached rate wins (no assumed cache discount).
        let cached_higher = RateCard::Usd(Rates::unscaled(
            MicroUsd(1),
            MicroUsd(50),
            MicroUsd(0),
        ));
        assert_eq!(
            estimate(Tokens(1), Tokens(0), &cached_higher),
            Ok(PriceView::Usd(MicroUsd(1)))
        );

        // Overflow returns Err instead of saturating or wrapping.
        let huge_scale = RateCard::Credits(Rates::scaled(
            MicroCredits(1),
            MicroCredits(0),
            MicroCredits(0),
            40,
        ));
        assert_eq!(
            estimate(Tokens(10), Tokens(0), &huge_scale),
            Err(PriceError::Overflow)
        );
    }

    #[test]
    fn cache_share_dedupes_rejects_conflicts_and_reports_below_one() {
        // 100/80 duplicated + 900/0 => still 80/1000 = 8% (NOT 14.55% and NOT 40%).
        let deduped = [
            UsageFrame {
                charge: cid(1),
                input: Some(Tokens(100)),
                cached: Some(Tokens(80)),
                output: None,
                final_sample: true,
            },
            UsageFrame {
                charge: cid(1),
                input: Some(Tokens(100)),
                cached: Some(Tokens(80)),
                output: None,
                final_sample: true,
            },
            UsageFrame {
                charge: cid(2),
                input: Some(Tokens(900)),
                cached: Some(Tokens(0)),
                output: None,
                final_sample: true,
            },
        ];
        assert_eq!(cache_share(&deduped), CacheShare::Percent(8));

        // Conflicting metrics for the same ChargeId => Unknown.
        let conflict = [
            UsageFrame {
                charge: cid(1),
                input: Some(Tokens(100)),
                cached: Some(Tokens(80)),
                output: None,
                final_sample: true,
            },
            UsageFrame {
                charge: cid(1),
                input: Some(Tokens(100)),
                cached: Some(Tokens(10)),
                output: None,
                final_sample: true,
            },
        ];
        assert_eq!(cache_share(&conflict), CacheShare::Unknown);

        // 1/1000 => BelowOne (never rounds down to Zero!).
        let below_one = [UsageFrame {
            charge: cid(3),
            input: Some(Tokens(1_000)),
            cached: Some(Tokens(1)),
            output: None,
            final_sample: true,
        }];
        assert_eq!(cache_share(&below_one), CacheShare::BelowOne);

        // 1000/0 => Zero.
        let zero = [UsageFrame {
            charge: cid(4),
            input: Some(Tokens(1_000)),
            cached: Some(Tokens(0)),
            output: None,
            final_sample: true,
        }];
        assert_eq!(cache_share(&zero), CacheShare::Zero);

        // Invalid / missing / non-final => Unknown.
        assert_eq!(cache_share(&[]), CacheShare::Unknown);
        assert_eq!(
            cache_share(&[UsageFrame {
                charge: cid(5),
                input: Some(Tokens(100)),
                cached: Some(Tokens(101)),
                output: None,
                final_sample: true,
            }]),
            CacheShare::Unknown
        );
        assert_eq!(
            cache_share(&[UsageFrame {
                charge: cid(6),
                input: Some(Tokens(100)),
                cached: None,
                output: None,
                final_sample: true,
            }]),
            CacheShare::Unknown
        );
    }

    #[test]
    fn pace_distinguishes_fixed_and_rolling_and_enforces_strict_bounds() {
        let rolling = WindowState {
            unit: SpendUnit::Credits,
            limit: Some(1_000),
            remaining: Some(100),
            kind: WindowKind::Rolling {
                width_secs: ROLLING_FIVE_HOUR_SECS,
                next_release_at: Some(2_060),
                next_release_amount: Some(20),
            },
        };
        // Remaining=100 and next_release in 60s MUST NOT report 6000/h!
        let p_roll = pace(&[], 2_000, &rolling);
        assert_eq!(p_roll.sustainable_per_hour, None);
        assert_eq!(p_roll.eta_secs, None);

        let fixed = WindowState {
            unit: SpendUnit::Credits,
            limit: Some(10_000),
            remaining: Some(5_000),
            kind: WindowKind::Fixed {
                reset_at_utc: Some(5_600),
            },
        };
        // 599s coverage => None.
        let s599 = [
            SpendSample {
                charge: cid(1),
                at_secs: 1_401,
                amount: Some(100),
                unit: SpendUnit::Credits,
                final_sample: true,
            },
            SpendSample {
                charge: cid(2),
                at_secs: 1_700,
                amount: Some(100),
                unit: SpendUnit::Credits,
                final_sample: true,
            },
            SpendSample {
                charge: cid(3),
                at_secs: 2_000,
                amount: Some(100),
                unit: SpendUnit::Credits,
                final_sample: true,
            },
        ];
        assert_eq!(pace(&s599, 2_000, &fixed).burn_per_hour, None);

        // Exactly at boundary `now - 1800 = 200` is excluded by `(now-1800, now]`.
        let boundary = [
            SpendSample {
                charge: cid(1),
                at_secs: 200,
                amount: Some(100),
                unit: SpendUnit::Credits,
                final_sample: true,
            },
            SpendSample {
                charge: cid(2),
                at_secs: 1_700,
                amount: Some(100),
                unit: SpendUnit::Credits,
                final_sample: true,
            },
            SpendSample {
                charge: cid(3),
                at_secs: 2_000,
                amount: Some(100),
                unit: SpendUnit::Credits,
                final_sample: true,
            },
        ];
        // Only 2 charges inside (200, 2000] => None.
        assert_eq!(pace(&boundary, 2_000, &fixed).burn_per_hour, None);

        // Reset in the past/now => sustainable_per_hour = None.
        let expired_fixed = WindowState {
            kind: WindowKind::Fixed {
                reset_at_utc: Some(2_000),
            },
            ..fixed
        };
        assert_eq!(pace(&s599, 2_000, &expired_fixed).sustainable_per_hour, None);

        // 3 charges spanning exactly 600s => burn = 300 * 3600 / 600 = 1800/h.
        let s600 = [
            SpendSample {
                charge: cid(1),
                at_secs: 1_400,
                amount: Some(100),
                unit: SpendUnit::Credits,
                final_sample: true,
            },
            SpendSample {
                charge: cid(2),
                at_secs: 1_700,
                amount: Some(100),
                unit: SpendUnit::Credits,
                final_sample: true,
            },
            SpendSample {
                charge: cid(3),
                at_secs: 2_000,
                amount: Some(100),
                unit: SpendUnit::Credits,
                final_sample: true,
            },
        ];
        let p_ok = pace(&s600, 2_000, &fixed);
        assert_eq!(p_ok.burn_per_hour, Some(1_800));
        assert_eq!(p_ok.sustainable_per_hour, Some(5_000));
        assert_eq!(p_ok.eta_secs, Some(10_000));
    }

    #[test]
    fn estimate_with_cache_weights_uncached_and_cached_separately() {
        let card = RateCard::Usd(Rates::unscaled(
            MicroUsd(1_000_000),
            MicroUsd(100_000),
            MicroUsd(2_000_000),
        ));
        // 800k uncached * $1/1M + 200k cached * $0.1/1M + 100k out * $2/1M = 800k + 20k + 200k = 1_020_000.
        assert_eq!(
            estimate_with_cache(Tokens(1_000_000), Tokens(200_000), Tokens(100_000), &card),
            Ok(PriceView::Usd(MicroUsd(1_020_000)))
        );
        // When cached rate > input rate, split weighting still uses each exact rate.
        let inverted = RateCard::Usd(Rates::unscaled(
            MicroUsd(100_000),
            MicroUsd(1_000_000),
            MicroUsd(0),
        ));
        // 750k * 0.1 + 250k * 1.0 = 75k + 250k = 325k.
        assert_eq!(
            estimate_with_cache(Tokens(1_000_000), Tokens(250_000), Tokens(0), &inverted),
            Ok(PriceView::Usd(MicroUsd(325_000)))
        );
        assert_eq!(
            estimate_with_cache(Tokens(10), Tokens(11), Tokens(0), &card),
            Err(PriceError::Overflow)
        );
    }
}
