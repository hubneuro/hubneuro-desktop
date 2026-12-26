//! Quota governor: maps live server balances (`1 кр. = 1_000_000` micro-units)
//! to conservation zones, rate-limit classifications, and safe turn plans.

use crate::agent::TokenBudget;
use crate::profiles::Profile;
use crate::quota::{LiveQuotaSnapshot, ModelPricing};
use crate::router::{TaskRoute, UserMode};

/// Hard ceiling enforced by the gateway on completion output tokens.
pub const MAX_GATEWAY_OUTPUT_TOKENS: u32 = 8_192;
/// Compact completion cap for deterministic single-round folder overviews.
pub const FOLDER_OVERVIEW_MAX_TOKENS: u32 = 384;
/// Turn token ceiling applied in the Red zone (`>0%..=10%` remaining).
pub const RED_ZONE_MAX_TURN_TOKENS: u32 = 4_000;
/// Tool output caps applied when operating in the Red zone.
pub const RED_ZONE_MAX_READ_LINES: usize = 80;
pub const RED_ZONE_MAX_SEARCH_RESULTS: usize = 25;
pub const RED_ZONE_MAX_TOOL_OUTPUT_BYTES: usize = 4 * 1024;
/// Default model alias forced for HubNeuro conservation modes.
pub const ECONOMY_MODEL_ALIAS: &str = "deepseek";

/// Remaining-quota conservation zone across the narrowest active window (5h / weekly).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaZone {
    Green,
    Yellow,
    Red,
    HardStop,
    Unknown,
}

impl QuotaZone {
    pub fn as_str(self) -> &'static str {
        match self {
            QuotaZone::Green => "green",
            QuotaZone::Yellow => "yellow",
            QuotaZone::Red => "red",
            QuotaZone::HardStop => "hard_stop",
            QuotaZone::Unknown => "unknown",
        }
    }
}

/// Structured classification of HTTP `429` gateway `error.code` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateLimitKind {
    Rpm,
    FiveHourBudget,
    WeeklyBudget,
    GlobalDaily,
    DailyKey,
    UpstreamTemporary,
    Unknown,
}

impl RateLimitKind {
    pub fn from_error_code(code: Option<&str>) -> Self {
        let Some(raw) = code else {
            return RateLimitKind::Unknown;
        };
        match raw.trim().to_ascii_lowercase().as_str() {
            "rpm" => RateLimitKind::Rpm,
            "five_hour_budget" => RateLimitKind::FiveHourBudget,
            "weekly_budget" => RateLimitKind::WeeklyBudget,
            "global_daily_requests" | "global_daily_tokens" => RateLimitKind::GlobalDaily,
            "daily_requests" | "daily_tokens" => RateLimitKind::DailyKey,
            "upstream_rate_limited" => RateLimitKind::UpstreamTemporary,
            _ => RateLimitKind::Unknown,
        }
    }

    pub fn is_temporary(self) -> bool {
        matches!(self, RateLimitKind::Rpm | RateLimitKind::UpstreamTemporary)
    }
}

/// Exhausted window hint reported when [`QuotaZone::HardStop`] blocks network calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockedWindow {
    FiveHour,
    Weekly,
}

impl BlockedWindow {
    pub fn error_code(self) -> &'static str {
        match self {
            BlockedWindow::FiveHour => "five_hour_budget",
            BlockedWindow::Weekly => "weekly_budget",
        }
    }
}

/// Effective execution plan computed before launching an agent turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernorPlan {
    pub zone: QuotaZone,
    pub effective_model: String,
    pub effective_budget: TokenBudget,
    pub max_turn_tokens: Option<u32>,
    pub max_response_tokens: Option<u32>,
    pub max_steps: u32,
    pub tight_tool_limits: bool,
    pub blocked: bool,
    pub blocked_window: Option<BlockedWindow>,
    pub notice: Option<String>,
    pub remaining_5h_micro: Option<u64>,
    pub remaining_week_micro: Option<u64>,
    pub worst_case_micro: Option<u64>,
}

/// Computes remaining ratio in permille (`0..=1000`) using exact integer math.
///
/// Any strictly positive balance below `0.1%` is clamped to `1` so non-zero
/// balances never map to `HardStop` (`0`).
pub fn remaining_permille(remaining: u64, limit: u64) -> u16 {
    if limit == 0 || remaining == 0 {
        return 0;
    }
    let clamped = remaining.min(limit) as u128;
    let denom = limit as u128;
    let scaled = clamped * 1000;
    let ceil_permille = scaled.div_ceil(denom);
    ceil_permille.clamp(1, 1000) as u16
}

/// Classifies a single quota window from remaining and limit micro-credits.
pub fn classify_window_zone(remaining: u64, limit: u64) -> QuotaZone {
    if limit == 0 {
        return QuotaZone::Unknown;
    }
    match remaining_permille(remaining, limit) {
        0 => QuotaZone::HardStop,
        1..=100 => QuotaZone::Red,
        101..=300 => QuotaZone::Yellow,
        _ => QuotaZone::Green,
    }
}

/// Worst-case turn cost estimate without prompt-cache discount, with a `+10%` margin.
///
/// `pricing` uses the same per-1M unit scale as `estimate_cost_micro_usd`
/// (`credits/1M == micro-credits/token`).
pub fn estimate_worst_case_micro_credits(
    input_tokens: u32,
    max_output_tokens: u32,
    pricing: &ModelPricing,
) -> u64 {
    let raw = (input_tokens as f64) * pricing.input_usd_per_1m
        + (max_output_tokens as f64) * pricing.output_usd_per_1m;
    if !raw.is_finite() || raw <= 0.0 {
        return 0;
    }
    // Apply +10% using exact integer math to avoid binary float drift (e.g. 90_000 * 1.1).
    (raw.ceil() as u64).saturating_mul(11).div_ceil(10)
}

/// Evaluates the quota zone and derives safe limits for a single task turn.
pub fn evaluate_quota_governor(
    is_hubneuro: bool,
    quota: &LiveQuotaSnapshot,
    requested_model: &str,
    requested_budget: TokenBudget,
    profile: Profile,
    route: TaskRoute,
    user_mode: UserMode,
) -> GovernorPlan {
    let base_model = if requested_model.trim().is_empty() {
        ECONOMY_MODEL_ALIAS.to_owned()
    } else {
        requested_model.trim().to_owned()
    };

    let (zone, blocked_window, rem_5h, rem_week) = if is_hubneuro {
        resolve_hubneuro_zone(quota)
    } else {
        (QuotaZone::Unknown, None, None, None)
    };

    let mut effective_model = base_model.clone();
    let mut effective_budget = requested_budget;
    let mut max_turn_tokens = requested_budget.max_turn_tokens();
    let mut max_response_tokens = requested_budget
        .max_response_tokens()
        .map(|limit| limit.min(MAX_GATEWAY_OUTPUT_TOKENS));
    let mut max_steps = requested_budget.max_steps(profile);
    let mut tight_tool_limits = false;
    let mut blocked = false;
    let mut notice: Option<String> = None;

    let economy_available = match quota.server_quota.as_ref() {
        Some(sq) if !sq.allowed_models.is_empty() => sq
            .allowed_models
            .iter()
            .any(|m| m.eq_ignore_ascii_case(ECONOMY_MODEL_ALIAS)),
        _ => true,
    };

    match zone {
        QuotaZone::Green | QuotaZone::Unknown => {}
        QuotaZone::Yellow => {
            let mut switched_model = false;
            if user_mode == UserMode::Auto
                && economy_available
                && is_expensive_model(&effective_model)
            {
                effective_model = ECONOMY_MODEL_ALIAS.to_owned();
                switched_model = true;
            }
            if requested_budget == TokenBudget::Auto {
                effective_budget = TokenBudget::Economy;
                max_turn_tokens = TokenBudget::Economy.max_turn_tokens();
                max_response_tokens = TokenBudget::Economy
                    .max_response_tokens()
                    .map(|limit| limit.min(MAX_GATEWAY_OUTPUT_TOKENS));
            }
            max_steps = max_steps.min(4);
            notice = Some(if switched_model {
                "Включена мягкая экономия (остаток лимита до 30%): переключил на экономичную модель и сократил шаги.".to_owned()
            } else {
                "Включена мягкая экономия (остаток лимита до 30%): ограничены шаги и объём ответа.".to_owned()
            });
        }
        QuotaZone::Red => {
            let mut switched_model = false;
            if is_hubneuro
                && economy_available
                && !effective_model.eq_ignore_ascii_case(ECONOMY_MODEL_ALIAS)
            {
                effective_model = ECONOMY_MODEL_ALIAS.to_owned();
                switched_model = true;
            }
            effective_budget = TokenBudget::Economy;
            max_turn_tokens = match max_turn_tokens {
                Some(user_limit) => Some(user_limit.min(RED_ZONE_MAX_TURN_TOKENS)),
                None => Some(RED_ZONE_MAX_TURN_TOKENS),
            };
            max_response_tokens = Some(
                max_response_tokens
                    .unwrap_or(1_024)
                    .min(1_024)
                    .min(MAX_GATEWAY_OUTPUT_TOKENS),
            );
            max_steps = max_steps.min(2);
            tight_tool_limits = true;
            notice = Some(if switched_model {
                "Включена строгая экономия (остаток лимита не выше 10%): переключил на экономичную модель, урезал вывод инструментов и лимит шагов.".to_owned()
            } else {
                "Включена строгая экономия (остаток лимита не выше 10%): урезаны вывод инструментов, лимит шагов и размер ответа.".to_owned()
            });
        }
        QuotaZone::HardStop => {
            if route != TaskRoute::FileList {
                blocked = true;
                max_steps = 0;
                notice = Some(match blocked_window {
                    Some(BlockedWindow::Weekly) => {
                        "Недельный лимит исчерпан. Дождитесь сброса окна или используйте локальный список файлов.".to_owned()
                    }
                    Some(BlockedWindow::FiveHour) | None => {
                        "5-часовой лимит исчерпан. Дождитесь сброса окна или используйте локальный список файлов.".to_owned()
                    }
                });
            }
        }
    }

    match route {
        TaskRoute::FileList => {
            blocked = false;
            max_steps = 0;
            max_response_tokens = Some(0);
            notice = None;
        }
        TaskRoute::FolderOverview => {
            max_steps = max_steps.min(1);
            max_response_tokens = Some(
                max_response_tokens
                    .unwrap_or(FOLDER_OVERVIEW_MAX_TOKENS)
                    .min(FOLDER_OVERVIEW_MAX_TOKENS)
                    .min(MAX_GATEWAY_OUTPUT_TOKENS),
            );
        }
        _ => {}
    }

    if let Some(tokens) = max_response_tokens.as_mut() {
        *tokens = (*tokens).min(MAX_GATEWAY_OUTPUT_TOKENS);
    }

    let worst_case_micro = if is_hubneuro && route != TaskRoute::FileList {
        quota.model_meta(&effective_model).and_then(|meta| {
            let pricing = meta.pricing.as_ref()?;
            let input_est = if route == TaskRoute::FolderOverview {
                1_400
            } else {
                max_turn_tokens.unwrap_or(4_000).min(8_000)
            };
            let output_est = max_response_tokens.unwrap_or(1_024);
            Some(estimate_worst_case_micro_credits(
                input_est,
                output_est,
                pricing,
            ))
        })
    } else {
        None
    };

    if !blocked
        && let Some(worst_case) = worst_case_micro
        && let Some(min_remaining) = min_optional(rem_5h, rem_week)
        && worst_case > min_remaining
    {
        let extra = "Остаток кредитов близок к стоимости этого запроса без скидки на кэш.";
        notice = Some(match notice {
            Some(existing) => format!("{existing} {extra}"),
            None => extra.to_owned(),
        });
    }

    GovernorPlan {
        zone,
        effective_model,
        effective_budget,
        max_turn_tokens,
        max_response_tokens,
        max_steps,
        tight_tool_limits,
        blocked,
        blocked_window,
        notice,
        remaining_5h_micro: rem_5h,
        remaining_week_micro: rem_week,
        worst_case_micro,
    }
}

fn resolve_hubneuro_zone(
    quota: &LiveQuotaSnapshot,
) -> (QuotaZone, Option<BlockedWindow>, Option<u64>, Option<u64>) {
    let Some(server) = quota.server_quota.as_ref() else {
        return (QuotaZone::Unknown, None, None, None);
    };
    let site_fallback = quota.active_budgets();
    let lim_5h = if server.five_hour_limit_micro_usd > 0 {
        server.five_hour_limit_micro_usd
    } else {
        site_fallback.as_ref().map(|(_, f, _, _)| *f).unwrap_or(0)
    };
    let lim_week = if server.week_limit_micro_usd > 0 {
        server.week_limit_micro_usd
    } else {
        site_fallback.as_ref().map(|(_, _, w, _)| *w).unwrap_or(0)
    };

    let rem_5h = (lim_5h > 0).then(|| {
        server
            .five_hour_remaining_micro_usd
            .unwrap_or_else(|| lim_5h.saturating_sub(server.five_hour_used_micro_usd))
    });
    let rem_week = (lim_week > 0).then(|| {
        server
            .week_remaining_micro_usd
            .unwrap_or_else(|| lim_week.saturating_sub(server.week_used_micro_usd))
    });

    let mut narrowest_permille: Option<u16> = None;
    let mut blocked_window: Option<BlockedWindow> = None;

    if let Some(rem) = rem_5h {
        let p = remaining_permille(rem, lim_5h);
        narrowest_permille = Some(p);
        if p == 0 {
            blocked_window = Some(BlockedWindow::FiveHour);
        }
    }
    if let Some(rem) = rem_week {
        let p = remaining_permille(rem, lim_week);
        if narrowest_permille.is_none_or(|current| p < current) {
            narrowest_permille = Some(p);
            if p == 0 {
                blocked_window = Some(BlockedWindow::Weekly);
            }
        }
    }

    let zone = match narrowest_permille {
        None => QuotaZone::Unknown,
        Some(0) => QuotaZone::HardStop,
        Some(1..=100) => QuotaZone::Red,
        Some(101..=300) => QuotaZone::Yellow,
        Some(_) => QuotaZone::Green,
    };
    (zone, blocked_window, rem_5h, rem_week)
}

fn is_expensive_model(model: &str) -> bool {
    let lower = model.trim().to_ascii_lowercase();
    lower.starts_with("glm")
}

fn min_optional(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quota::ServerQuotaSnapshot;

    fn snapshot_with_windows(
        rem_5h: u64,
        lim_5h: u64,
        rem_week: u64,
        lim_week: u64,
    ) -> LiveQuotaSnapshot {
        LiveQuotaSnapshot {
            server_quota: Some(ServerQuotaSnapshot {
                scope: Some("key".to_owned()),
                tier_name: Some("Test".to_owned()),
                tier_level: Some(1),
                rpm_limit: 20,
                five_hour_used_micro_usd: lim_5h.saturating_sub(rem_5h),
                five_hour_limit_micro_usd: lim_5h,
                five_hour_remaining_micro_usd: Some(rem_5h),
                five_hour_retry_after_secs: 0,
                week_used_micro_usd: lim_week.saturating_sub(rem_week),
                week_limit_micro_usd: lim_week,
                week_remaining_micro_usd: Some(rem_week),
                weekly_reset_at: None,
                daily_reset_at: None,
                allowed_models: vec![],
                models: Vec::new(),
                today_requests: 0,
                today_tokens: 0,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn exact_window_boundaries_across_all_tiers() {
        let tiers = [
            (200_000_000u64, 1_000_000_000u64),    // L1
            (800_000_000u64, 3_000_000_000u64),    // L2
            (2_400_000_000u64, 10_000_000_000u64), // L3
        ];

        for (lim_5h, lim_wk) in tiers {
            for limit in [lim_5h, lim_wk] {
                let ten_pct = limit / 10;
                let thirty_pct = limit * 3 / 10;
                assert_eq!(classify_window_zone(0, limit), QuotaZone::HardStop);
                assert_eq!(classify_window_zone(1, limit), QuotaZone::Red);
                assert_eq!(classify_window_zone(ten_pct, limit), QuotaZone::Red);
                assert_eq!(classify_window_zone(ten_pct + 1, limit), QuotaZone::Yellow);
                assert_eq!(classify_window_zone(thirty_pct, limit), QuotaZone::Yellow);
                assert_eq!(
                    classify_window_zone(thirty_pct + 1, limit),
                    QuotaZone::Green
                );
                assert_eq!(classify_window_zone(limit, limit), QuotaZone::Green);
            }
        }
    }

    #[test]
    fn narrowest_window_wins_between_five_hour_and_weekly() {
        // L1: 5h at 80%, week at 7% -> Red.
        let q = snapshot_with_windows(160_000_000, 200_000_000, 70_000_000, 1_000_000_000);
        let plan = evaluate_quota_governor(
            true,
            &q,
            "glm-5.3",
            TokenBudget::Balanced,
            Profile::Code,
            TaskRoute::CodeEdit,
            UserMode::Auto,
        );
        assert_eq!(plan.zone, QuotaZone::Red);
        assert_eq!(plan.effective_model, "deepseek");
        assert!(plan.tight_tool_limits);
        assert!(plan.max_steps <= 2);
        assert_eq!(plan.max_turn_tokens, Some(RED_ZONE_MAX_TURN_TOKENS));
        assert!(plan.max_response_tokens.unwrap() <= MAX_GATEWAY_OUTPUT_TOKENS);

        // Weekly 0% blocks networked turns even when 5h is full.
        let q_hard = snapshot_with_windows(200_000_000, 200_000_000, 0, 1_000_000_000);
        let blocked = evaluate_quota_governor(
            true,
            &q_hard,
            "deepseek",
            TokenBudget::Auto,
            Profile::Eco,
            TaskRoute::Chat,
            UserMode::Auto,
        );
        assert_eq!(blocked.zone, QuotaZone::HardStop);
        assert!(blocked.blocked);
        assert_eq!(blocked.blocked_window, Some(BlockedWindow::Weekly));

        // Local FileList stays allowed even in HardStop.
        let local = evaluate_quota_governor(
            true,
            &q_hard,
            "deepseek",
            TokenBudget::Auto,
            Profile::Eco,
            TaskRoute::FileList,
            UserMode::Auto,
        );
        assert!(!local.blocked);
        assert_eq!(local.max_steps, 0);
    }

    #[test]
    fn custom_endpoint_stays_unknown_and_never_forces_hubneuro_model() {
        let q = snapshot_with_windows(1_000, 200_000_000, 1_000, 1_000_000_000);
        let plan = evaluate_quota_governor(
            false,
            &q,
            "custom-model",
            TokenBudget::Deep,
            Profile::Code,
            TaskRoute::CodeEdit,
            UserMode::Auto,
        );
        assert_eq!(plan.zone, QuotaZone::Unknown);
        assert_eq!(plan.effective_model, "custom-model");
        assert!(!plan.blocked);
        assert!(!plan.tight_tool_limits);
        assert_eq!(plan.max_response_tokens, Some(4_096));
    }

    #[test]
    fn yellow_zone_softly_switches_glm_in_auto_mode() {
        let q = snapshot_with_windows(50_000_000, 200_000_000, 800_000_000, 1_000_000_000);
        let plan = evaluate_quota_governor(
            true,
            &q,
            "glm",
            TokenBudget::Auto,
            Profile::Code,
            TaskRoute::CodeEdit,
            UserMode::Auto,
        );
        assert_eq!(plan.zone, QuotaZone::Yellow);
        assert_eq!(plan.effective_model, "deepseek");
        assert_eq!(plan.effective_budget, TokenBudget::Economy);
        assert!(plan.max_steps <= 4);
        assert!(!plan.tight_tool_limits);
        assert!(plan.notice.is_some());
    }

    #[test]
    fn folder_overview_caps_output_and_steps() {
        let q = snapshot_with_windows(200_000_000, 200_000_000, 1_000_000_000, 1_000_000_000);
        let plan = evaluate_quota_governor(
            true,
            &q,
            "deepseek",
            TokenBudget::Deep,
            Profile::Eco,
            TaskRoute::FolderOverview,
            UserMode::Auto,
        );
        assert_eq!(plan.max_steps, 1);
        assert_eq!(plan.max_response_tokens, Some(FOLDER_OVERVIEW_MAX_TOKENS));
    }

    #[test]
    fn worst_case_estimate_adds_ten_percent_margin() {
        let deepseek = ModelPricing {
            input_usd_per_1m: 30.0,
            output_usd_per_1m: 120.0,
            cached_input_usd_per_1m: 0.6,
        };
        assert_eq!(estimate_worst_case_micro_credits(1_000, 500, &deepseek), 99_000);
    }

    #[test]
    fn rate_limit_kind_maps_all_known_codes() {
        assert_eq!(RateLimitKind::from_error_code(Some("rpm")), RateLimitKind::Rpm);
        assert_eq!(
            RateLimitKind::from_error_code(Some("five_hour_budget")),
            RateLimitKind::FiveHourBudget
        );
        assert_eq!(
            RateLimitKind::from_error_code(Some("weekly_budget")),
            RateLimitKind::WeeklyBudget
        );
        assert_eq!(
            RateLimitKind::from_error_code(Some("global_daily_requests")),
            RateLimitKind::GlobalDaily
        );
        assert_eq!(
            RateLimitKind::from_error_code(Some("global_daily_tokens")),
            RateLimitKind::GlobalDaily
        );
        assert_eq!(
            RateLimitKind::from_error_code(Some("daily_requests")),
            RateLimitKind::DailyKey
        );
        assert_eq!(
            RateLimitKind::from_error_code(Some("daily_tokens")),
            RateLimitKind::DailyKey
        );
        assert_eq!(
            RateLimitKind::from_error_code(Some("upstream_rate_limited")),
            RateLimitKind::UpstreamTemporary
        );
        assert_eq!(RateLimitKind::from_error_code(Some("other")), RateLimitKind::Unknown);
        assert_eq!(RateLimitKind::from_error_code(None), RateLimitKind::Unknown);
        assert!(RateLimitKind::UpstreamTemporary.is_temporary());
        assert!(!RateLimitKind::WeeklyBudget.is_temporary());
    }
}
