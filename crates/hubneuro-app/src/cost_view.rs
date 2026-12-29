//! Pure Russian formatters for the pre-send context cost indicator, expandable
//! source breakdown, honest cache share, outward-rounded upper bounds, and
//! fixed/rolling pace readouts.

use hubneuro_core::context::cost::{
    Bucket, CostLine, CostPlan, Count, Inclusion, ProtectedReason, can_disable_for_next_build,
};
use hubneuro_core::usage_view::{
    CacheShare, Pace, PriceView, QuoteBasis, SpendUnit, WindowKind, WindowState,
};
use hubneuro_core::{format_credits, format_usd};

const MICRO_PER_CENT: u128 = 10_000;

/// Display row for one entry in the expandable context breakdown.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CostBreakdownRow {
    pub bucket_label: &'static str,
    pub source_label: String,
    pub bytes: usize,
    pub tokens_label: String,
    pub inclusion_label: String,
    pub counts_in_total: bool,
    pub protected: bool,
    pub protected_reason: Option<ProtectedReason>,
    pub can_disable_next_build: bool,
}

/// Returns `false` whenever usage, window limit, or price is unknown so the UI
/// never draws a fabricated percentage ring.
pub fn should_render_percentage_ring(
    used_known: bool,
    limit_known: bool,
    price: &PriceView,
) -> bool {
    used_known && limit_known && !matches!(price, PriceView::Unknown)
}

/// Formats weighted cache hit share honestly:
/// `Unknown -> "нет данных"`, `Zero -> "0%"`, `BelowOne -> "<1%"`, `Percent(n) -> "{n}%"`.
pub fn format_cache_share_ru(share: CacheShare) -> String {
    match share {
        CacheShare::Unknown => "нет данных".to_owned(),
        CacheShare::Zero => "0%".to_owned(),
        CacheShare::BelowOne => "<1%".to_owned(),
        CacheShare::Percent(pct) => format!("{pct}%"),
    }
}

/// Formats an outward-rounded upper bound so positive sub-cent values never
/// display as `$0.00` or `0.00 кр.`.
pub fn format_upper_bound_ru(price: &PriceView) -> String {
    match price {
        PriceView::Unknown => "нет данных".to_owned(),
        PriceView::Usd(usd) => {
            if usd.0 == 0 {
                "$0.00".to_owned()
            } else if u128::from(usd.0) < MICRO_PER_CENT {
                "<$0.01".to_owned()
            } else {
                let cents = u128::from(usd.0).div_ceil(MICRO_PER_CENT);
                format!("≤${}.{:02}", cents / 100, cents % 100)
            }
        }
        PriceView::Credits(credits) => {
            if credits.0 == 0 {
                "0 кр.".to_owned()
            } else if u128::from(credits.0) < MICRO_PER_CENT {
                "<0.01 кр.".to_owned()
            } else {
                let hundredths = u128::from(credits.0).div_ceil(MICRO_PER_CENT);
                format!("≤{}.{:02} кр.", hundredths / 100, hundredths % 100)
            }
        }
    }
}

/// Formats a unit-safe price quote with its basis label.
pub fn format_price_ru(price: &PriceView, basis: QuoteBasis) -> String {
    if matches!(price, PriceView::Unknown) || basis == QuoteBasis::Unavailable {
        return "оценка: нет данных".to_owned();
    }
    match basis {
        QuoteBasis::Estimate => {
            let amount = match price {
                PriceView::Credits(credits) if credits.0 > 0 && u128::from(credits.0) < MICRO_PER_CENT => {
                    "<0.01 кр.".to_owned()
                }
                PriceView::Usd(usd) if usd.0 > 0 && u128::from(usd.0) < MICRO_PER_CENT => {
                    "<$0.01".to_owned()
                }
                PriceView::Credits(credits) => format_credits(credits.0),
                PriceView::Usd(usd) => format_usd(usd.0),
                PriceView::Unknown => return "оценка: нет данных".to_owned(),
            };
            format!("~{amount} (оценка)")
        }
        QuoteBasis::VerifiedCeiling => format!("{} (лимит)", format_upper_bound_ru(price)),
        QuoteBasis::Unavailable => "оценка: нет данных".to_owned(),
    }
}

/// Formats the compact one-line pre-send indicator:
/// `Оценка за запрос · окно · остаток`.
pub fn format_pre_send_line(
    price: &PriceView,
    basis: QuoteBasis,
    total_input: Count,
    window: &WindowState,
    now_secs: u64,
) -> String {
    let quote_part = format_price_ru(price, basis);
    let window_part = format_count_ru(total_input);
    let remaining_part = format_remaining_ru(window, now_secs);
    format!("{quote_part} · окно: {window_part} · остаток: {remaining_part}")
}

/// Formats a remaining quota balance without mixing credits and USD or
/// claiming a full instant reset on rolling windows.
pub fn format_remaining_ru(window: &WindowState, now_secs: u64) -> String {
    let Some(remaining) = window.remaining else {
        return "нет данных".to_owned();
    };
    let amount = format_spend_amount(window.unit, remaining);
    match window.kind {
        WindowKind::Rolling {
            width_secs,
            next_release_at,
            next_release_amount,
        } => {
            let hours = (width_secs / 3_600).max(1);
            match next_release_at.filter(|&ts| ts > now_secs) {
                Some(ts) => {
                    let wait = format_eta_ru(ts.saturating_sub(now_secs));
                    if let Some(release_amt) = next_release_amount {
                        format!(
                            "{amount} (плавное окно {hours} ч, +{} через {wait})",
                            format_spend_amount(window.unit, release_amt)
                        )
                    } else {
                        format!("{amount} (плавное окно {hours} ч, частичное обновление через {wait})")
                    }
                }
                None => format!("{amount} (плавное окно {hours} ч)"),
            }
        }
        WindowKind::Fixed { reset_at_utc } => match reset_at_utc.filter(|&ts| ts > now_secs) {
            Some(ts) => format!("{amount} (сброс через {})", format_eta_ru(ts.saturating_sub(now_secs))),
            None => amount,
        },
    }
}

/// Formats burn rate, sustainable rate, and ETA honestly without promising a
/// full instant reset on rolling windows.
pub fn format_pace_ru(pace: &Pace, window: &WindowState) -> String {
    let burn = match pace.burn_per_hour {
        Some(rate) => format!("~{}/ч (оценка)", format_spend_amount(window.unit, rate)),
        None => "нет данных (нужно ≥10 мин и ≥3 списания за 30 мин)".to_owned(),
    };
    match window.kind {
        WindowKind::Rolling { width_secs, .. } => {
            let hours = (width_secs / 3_600).max(1);
            format!(
                "Расход: {burn} · плавное обновление {hours} ч (без мгновенного сброса)"
            )
        }
        WindowKind::Fixed { .. } => {
            let sustainable = match pace.sustainable_per_hour {
                Some(rate) => format!("{}/ч", format_spend_amount(window.unit, rate)),
                None => "нет данных".to_owned(),
            };
            let eta = match pace.eta_secs {
                Some(secs) => format_eta_ru(secs),
                None => "нет данных".to_owned(),
            };
            format!("Расход: {burn} · ориентир: {sustainable} · хватит на: {eta}")
        }
    }
}

/// Formats a token count preserving the difference between exact, estimate, and unknown.
pub fn format_count_ru(count: Count) -> String {
    match count {
        Count::Exact(tokens) => format!("{} ток.", tokens.0),
        Count::Estimate(tokens) => format!("~{} ток. (оценка)", tokens.0),
        Count::Unknown => "нет данных".to_owned(),
    }
}

/// Russian label for each single-owner context bucket.
pub const fn bucket_label_ru(bucket: Bucket) -> &'static str {
    match bucket {
        Bucket::System => "Системные правила",
        Bucket::History => "История чата",
        Bucket::Goal => "Цель задачи",
        Bucket::Builtin => "Встроенные навыки",
        Bucket::External => "Внешние навыки",
        Bucket::Rules => "Правила проекта",
        Bucket::Memory => "Память папки",
        Bucket::Files => "Файлы проекта",
        Bucket::Tools => "Инструменты",
        Bucket::ToolResults => "Ответы инструментов",
        Bucket::Images => "Изображения",
        Bucket::Request => "Текущий запрос",
        Bucket::Framing => "Служебная разметка",
    }
}

/// Russian label describing whether a source was included or skipped.
#[allow(dead_code)]
pub fn inclusion_label_ru(inclusion: Inclusion) -> String {
    match inclusion {
        Inclusion::Available => "доступен (не включён)".to_owned(),
        Inclusion::Skipped(reason) => format!("пропущен: {}", reason.label_ru()),
        Inclusion::Packed => "включён".to_owned(),
        Inclusion::Sent => "отправлен".to_owned(),
        Inclusion::DeliveryUnknown => "доставка неизвестна".to_owned(),
    }
}

/// Converts a [`CostPlan`] into display rows for the expandable inspector panel.
#[allow(dead_code)]
pub fn build_cost_breakdown_rows(plan: &CostPlan) -> Vec<CostBreakdownRow> {
    plan.lines.iter().map(row_from_line).collect()
}

/// Builds next-build [`CostLine`] entries from the current draft, external byte total,
/// applied skill IDs, and excluded skill IDs so unprotected packed skills can be
/// toggled strictly for the next build while protected rows remain locked.
pub fn build_next_build_lines(
    draft_bytes: usize,
    external_bytes: usize,
    applied_skills: &[String],
    excluded_skills: &std::collections::BTreeSet<String>,
) -> Vec<CostLine> {
    let mut lines = vec![
        CostLine {
            kind: Bucket::System,
            source: Some("system".to_owned()),
            owner_key: None,
            bytes: 0,
            input: Count::Unknown,
            protected: true,
            protected_reason: Some(ProtectedReason::Policy),
            inclusion: Inclusion::Packed,
        },
        CostLine {
            kind: Bucket::Request,
            source: Some("draft".to_owned()),
            owner_key: None,
            bytes: draft_bytes,
            input: if draft_bytes > 0 {
                Count::Estimate(hubneuro_core::ledger::Tokens(
                    u64::try_from(draft_bytes).unwrap_or(u64::MAX).div_ceil(4),
                ))
            } else {
                Count::Unknown
            },
            protected: true,
            protected_reason: Some(ProtectedReason::RequestPayload),
            inclusion: Inclusion::Packed,
        },
    ];
    if external_bytes > 0 {
        lines.push(CostLine {
            kind: Bucket::External,
            source: Some("external".to_owned()),
            owner_key: None,
            bytes: external_bytes,
            input: Count::Estimate(hubneuro_core::ledger::Tokens(
                u64::try_from(external_bytes).unwrap_or(u64::MAX).div_ceil(4),
            )),
            protected: true,
            protected_reason: Some(ProtectedReason::Policy),
            inclusion: Inclusion::Packed,
        });
    }
    for skill_id in applied_skills {
        let excluded = excluded_skills.contains(skill_id);
        lines.push(CostLine {
            kind: Bucket::Builtin,
            source: Some(skill_id.clone()),
            owner_key: None,
            bytes: 0,
            input: Count::Unknown,
            protected: false,
            protected_reason: None,
            inclusion: if excluded {
                Inclusion::Skipped(hubneuro_skills::Skip::Disabled)
            } else {
                Inclusion::Packed
            },
        });
    }
    for skill_id in excluded_skills {
        if !applied_skills.contains(skill_id) {
            lines.push(CostLine {
                kind: Bucket::Builtin,
                source: Some(skill_id.clone()),
                owner_key: None,
                bytes: 0,
                input: Count::Unknown,
                protected: false,
                protected_reason: None,
                inclusion: Inclusion::Skipped(hubneuro_skills::Skip::Disabled),
            });
        }
    }
    lines
}

/// Converts a slice of [`CostLine`] items into UI rows.
pub fn build_rows_from_lines(lines: &[CostLine]) -> Vec<CostBreakdownRow> {
    lines.iter().map(row_from_line).collect()
}

#[allow(dead_code)]
fn row_from_line(line: &CostLine) -> CostBreakdownRow {
    let bucket_label = bucket_label_ru(line.kind);
    let source_label = line
        .source
        .clone()
        .unwrap_or_else(|| bucket_label.to_owned());
    CostBreakdownRow {
        bucket_label,
        source_label,
        bytes: line.bytes,
        tokens_label: format_count_ru(line.input),
        inclusion_label: inclusion_label_ru(line.inclusion),
        counts_in_total: line.inclusion.counts_in_total(),
        protected: line.protected,
        protected_reason: line.protected_reason,
        can_disable_next_build: can_disable_for_next_build(line),
    }
}

fn format_spend_amount(unit: SpendUnit, raw: u64) -> String {
    match unit {
        SpendUnit::Credits => format_credits(raw),
        SpendUnit::Usd => format_usd(raw),
    }
}

fn format_eta_ru(secs: u64) -> String {
    if secs == 0 {
        return "0 мин".to_owned();
    }
    let hours = secs / 3_600;
    let mins = (secs % 3_600) / 60;
    if hours > 0 {
        format!("{hours} ч {mins} мин")
    } else if mins > 0 {
        format!("{mins} мин")
    } else {
        format!("{secs} с")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubneuro_core::context::cost::PlanStamp;
    use hubneuro_core::ledger::{MicroCredits, MicroUsd, Tokens};
    use hubneuro_core::security::digest_bytes;
    use hubneuro_core::usage_view::ROLLING_FIVE_HOUR_SECS;
    use hubneuro_skills::Skip;

    #[test]
    fn cache_share_formats_unknown_zero_below_one_and_percent() {
        assert_eq!(format_cache_share_ru(CacheShare::Unknown), "нет данных");
        assert_eq!(format_cache_share_ru(CacheShare::Zero), "0%");
        assert_eq!(format_cache_share_ru(CacheShare::BelowOne), "<1%");
        assert_eq!(format_cache_share_ru(CacheShare::Percent(8)), "8%");
    }

    #[test]
    fn upper_bound_never_rounds_positive_fraction_down_to_zero() {
        assert_eq!(format_upper_bound_ru(&PriceView::Usd(MicroUsd(1))), "<$0.01");
        assert_eq!(format_upper_bound_ru(&PriceView::Usd(MicroUsd(10_001))), "≤$0.02");
        assert_eq!(
            format_upper_bound_ru(&PriceView::Credits(MicroCredits(1))),
            "<0.01 кр."
        );
        assert_eq!(
            format_price_ru(&PriceView::Usd(MicroUsd(1)), QuoteBasis::VerifiedCeiling),
            "<$0.01 (лимит)"
        );
        assert_eq!(
            format_price_ru(&PriceView::Usd(MicroUsd(1)), QuoteBasis::Estimate),
            "~<$0.01 (оценка)"
        );
    }

    #[test]
    fn percentage_ring_never_renders_when_unknown() {
        assert!(!should_render_percentage_ring(
            false,
            true,
            &PriceView::Credits(MicroCredits(10))
        ));
        assert!(!should_render_percentage_ring(
            true,
            false,
            &PriceView::Credits(MicroCredits(10))
        ));
        assert!(!should_render_percentage_ring(
            true,
            true,
            &PriceView::Unknown
        ));
        assert!(should_render_percentage_ring(
            true,
            true,
            &PriceView::Credits(MicroCredits(10))
        ));
    }

    #[test]
    fn rolling_and_fixed_lines_stay_honest() {
        let rolling = WindowState {
            unit: SpendUnit::Credits,
            limit: Some(200_000_000),
            remaining: Some(100_000_000),
            kind: WindowKind::Rolling {
                width_secs: ROLLING_FIVE_HOUR_SECS,
                next_release_at: Some(2_060),
                next_release_amount: Some(5_000_000),
            },
        };
        let line = format_pre_send_line(
            &PriceView::Credits(MicroCredits(1_500_000)),
            QuoteBasis::Estimate,
            Count::Estimate(Tokens(1_200)),
            &rolling,
            2_000,
        );
        assert!(line.contains("оценка"));
        assert!(line.contains("окно:"));
        assert!(line.contains("остаток:"));
        assert!(line.contains("плавное окно 5 ч"));
        assert!(line.contains("через 1 мин"));

        let pace_text = format_pace_ru(&Pace::default(), &rolling);
        assert!(pace_text.contains("без мгновенного сброса"));
        assert!(pace_text.contains("нет данных"));
        assert!(!pace_text.contains("ориентир:"));
    }

    #[test]
    fn breakdown_rows_only_allow_disabling_packed_unprotected_sources() {
        let stamp = PlanStamp {
            draft_epoch: 1,
            model: "m".to_owned(),
            recipient: digest_bytes(b"r"),
            consent: digest_bytes(b"c"),
            schemas: digest_bytes(b"s"),
            body: digest_bytes(b"b"),
            tariff: digest_bytes(b"t"),
        };
        let plan = CostPlan {
            stamp,
            lines: vec![
                CostLine {
                    kind: Bucket::System,
                    source: None,
                    owner_key: None,
                    bytes: 100,
                    input: Count::Estimate(Tokens(25)),
                    protected: true,
                    protected_reason: Some(ProtectedReason::Policy),
                    inclusion: Inclusion::Packed,
                },
                CostLine {
                    kind: Bucket::External,
                    source: Some("helper".to_owned()),
                    owner_key: None,
                    bytes: 400,
                    input: Count::Estimate(Tokens(100)),
                    protected: false,
                    protected_reason: None,
                    inclusion: Inclusion::Packed,
                },
                CostLine {
                    kind: Bucket::External,
                    source: Some("available-only".to_owned()),
                    owner_key: None,
                    bytes: 400,
                    input: Count::Estimate(Tokens(100)),
                    protected: false,
                    protected_reason: None,
                    inclusion: Inclusion::Available,
                },
                CostLine {
                    kind: Bucket::External,
                    source: Some("skipped-skill".to_owned()),
                    owner_key: None,
                    bytes: 800,
                    input: Count::Estimate(Tokens(200)),
                    protected: false,
                    protected_reason: None,
                    inclusion: Inclusion::Skipped(Skip::TooLarge),
                },
            ],
            total_bytes: 500,
            total_input: Count::Estimate(Tokens(125)),
            body: None,
            spans: Vec::new(),
        };

        let rows = build_cost_breakdown_rows(&plan);
        assert_eq!(rows.len(), 4);
        assert!(!rows[0].can_disable_next_build);
        assert_eq!(rows[0].protected_reason, Some(ProtectedReason::Policy));
        assert!(rows[1].can_disable_next_build);
        assert!(!rows[2].can_disable_next_build);
        assert!(!rows[3].can_disable_next_build);
    }
}
