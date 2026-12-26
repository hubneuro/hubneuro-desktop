//! Floating anchored popover triggers, sleek menu rows, and live quota summary helpers.

use gpui::{
    App, ElementId, Hsla, InteractiveElement as _, IntoElement, ParentElement as _, RenderOnce,
    SharedString, StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _,
    px,
};
use gpui_component::{Icon, Selectable, StyledExt as _, h_flex, progress::Progress, v_flex};
use gpui_kit_assets::IconName;
use hubneuro_core::{
    FIVE_HOURS_SECS, LiveQuotaSnapshot, UsageWindowSummary, format_credits,
    format_reset_countdown_ru, format_usd, next_monday_utc_secs,
};

use crate::theme;

/// Sleek clickable composer chip that works natively as a `Popover` trigger.
#[derive(IntoElement)]
pub struct MenuTrigger {
    id: ElementId,
    icon: IconName,
    label: SharedString,
    highlighted: bool,
    selected: bool,
    open: bool,
}

impl MenuTrigger {
    pub fn new(
        id: impl Into<ElementId>,
        icon: IconName,
        label: impl Into<SharedString>,
        highlighted: bool,
    ) -> Self {
        Self {
            id: id.into(),
            icon,
            label: label.into(),
            highlighted,
            selected: false,
            open: false,
        }
    }
}

impl Selectable for MenuTrigger {
    fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    fn is_selected(&self) -> bool {
        self.selected
    }

    fn open(mut self, open: bool) -> Self {
        self.open = open;
        self
    }

    fn is_open(&self) -> bool {
        self.open
    }
}

impl RenderOnce for MenuTrigger {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let active = self.open || self.highlighted;
        h_flex()
            .id(self.id)
            .h(px(28.))
            .px(px(9.))
            .rounded(px(8.))
            .items_center()
            .gap(px(5.))
            .cursor_pointer()
            .border_1()
            .when(active, |s| {
                s.bg(theme::accent_soft())
                    .border_color(theme::accent_border())
            })
            .when(!active, |s| {
                s.border_color(gpui::transparent_black())
                    .hover(|h| h.bg(theme::bg_hover()).border_color(theme::border_subtle()))
            })
            .child(
                Icon::new(self.icon)
                    .size(px(13.))
                    .text_color(if active {
                        theme::accent()
                    } else {
                        theme::text_muted()
                    }),
            )
            .child(
                div()
                    .text_xs()
                    .font_medium()
                    .text_color(if active {
                        theme::text_primary()
                    } else {
                        theme::text_muted()
                    })
                    .child(self.label),
            )
            .child(
                Icon::new(IconName::ChevronDown)
                    .size(px(11.))
                    .text_color(if self.open {
                        theme::accent()
                    } else {
                        theme::text_dim()
                    }),
            )
    }
}

/// Generic `Selectable` wrapper so any custom pill or ring can trigger a `Popover`.
#[derive(IntoElement)]
pub struct PopoverChip<T: IntoElement + 'static> {
    id: ElementId,
    content: T,
    selected: bool,
    open: bool,
}

impl<T: IntoElement + 'static> PopoverChip<T> {
    pub fn new(id: impl Into<ElementId>, content: T) -> Self {
        Self {
            id: id.into(),
            content,
            selected: false,
            open: false,
        }
    }
}

impl<T: IntoElement + 'static> Selectable for PopoverChip<T> {
    fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    fn is_selected(&self) -> bool {
        self.selected
    }

    fn open(mut self, open: bool) -> Self {
        self.open = open;
        self
    }

    fn is_open(&self) -> bool {
        self.open
    }
}

impl<T: IntoElement + 'static> RenderOnce for PopoverChip<T> {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        div()
            .id(self.id)
            .rounded(px(999.))
            .cursor_pointer()
            .when(self.open, |s| s.bg(theme::bg_elevated()))
            .hover(|h| h.bg(theme::bg_hover()))
            .child(self.content)
    }
}

/// Metadata displayed per model inside the floating Model selection popover.
#[derive(Debug, Clone)]
pub struct ModelOptionView {
    pub id: String,
    pub display_name: String,
    pub description: Option<String>,
    pub price_label: Option<String>,
    pub status_ok: Option<bool>,
    pub status_label: Option<String>,
    pub tier_badge: Option<String>,
}

/// Compact vertical model row with live status dot, tier level badge, latency/price, and checkmark.
pub fn model_menu_row(
    id: impl Into<ElementId>,
    item: &ModelOptionView,
    active: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let dot_color = match item.status_ok {
        Some(true) => theme::success(),
        Some(false) => theme::warning(),
        None => theme::text_dim(),
    };
    h_flex()
        .id(id.into())
        .w_full()
        .px(px(10.))
        .py(px(8.))
        .rounded(px(8.))
        .items_center()
        .justify_between()
        .gap(px(10.))
        .cursor_pointer()
        .when(active, |s| s.bg(theme::accent_soft()))
        .when(!active, |s| s.hover(|h| h.bg(theme::bg_hover())))
        .on_click(on_click)
        .child(
            h_flex()
                .flex_1()
                .min_w_0()
                .items_start()
                .gap(px(9.))
                .child(
                    div().pt(px(5.)).flex_none().child(
                        div()
                            .w(px(7.))
                            .h(px(7.))
                            .rounded(px(999.))
                            .bg(dot_color),
                    ),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(
                            h_flex()
                                .items_center()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .truncate()
                                        .text_xs()
                                        .font_semibold()
                                        .text_color(theme::text_primary())
                                        .child(SharedString::from(item.display_name.clone())),
                                )
                                .when_some(item.tier_badge.clone(), |this, badge| {
                                    this.child(
                                        div()
                                            .flex_none()
                                            .px(px(5.))
                                            .py(px(1.))
                                            .rounded(px(4.))
                                            .bg(theme::bg_elevated())
                                            .border_1()
                                            .border_color(theme::border_subtle())
                                            .text_xs()
                                            .text_color(theme::text_muted())
                                            .child(SharedString::from(badge)),
                                    )
                                }),
                        )
                        .when_some(item.description.clone(), |this, sub| {
                            this.child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .child(SharedString::from(sub)),
                            )
                        })
                        .when(
                            item.status_label.is_some() || item.price_label.is_some(),
                            |this| {
                                this.child(
                                    h_flex()
                                        .items_center()
                                        .gap(px(8.))
                                        .when_some(item.status_label.clone(), |row, st| {
                                            row.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(dot_color)
                                                    .child(SharedString::from(st)),
                                            )
                                        })
                                        .when_some(item.price_label.clone(), |row, price| {
                                            row.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(theme::text_dim())
                                                    .child(SharedString::from(price)),
                                            )
                                        }),
                                )
                            },
                        ),
                ),
        )
        .child(
            div()
                .flex_none()
                .w(px(14.))
                .flex()
                .items_center()
                .justify_center()
                .when(active, |this| {
                    this.child(
                        Icon::new(IconName::Check)
                            .size(px(13.))
                            .text_color(theme::accent()),
                    )
                }),
        )
}

/// Compact vertical dropdown item with icon, title, subtitle, optional price/tag, and checkmark.
pub fn menu_row(
    id: impl Into<ElementId>,
    icon: IconName,
    title: impl Into<SharedString>,
    subtitle: Option<SharedString>,
    right_tag: Option<SharedString>,
    active: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    h_flex()
        .id(id.into())
        .w_full()
        .px(px(10.))
        .py(px(8.))
        .rounded(px(8.))
        .items_center()
        .justify_between()
        .gap(px(10.))
        .cursor_pointer()
        .when(active, |s| s.bg(theme::accent_soft()))
        .when(!active, |s| s.hover(|h| h.bg(theme::bg_hover())))
        .on_click(on_click)
        .child(
            h_flex()
                .flex_1()
                .min_w_0()
                .items_start()
                .gap(px(9.))
                .child(
                    div().pt(px(2.)).flex_none().child(
                        Icon::new(icon)
                            .size(px(14.))
                            .text_color(if active {
                                theme::accent()
                            } else {
                                theme::text_muted()
                            }),
                    ),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(1.))
                        .child(
                            h_flex()
                                .items_center()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .truncate()
                                        .text_xs()
                                        .font_semibold()
                                        .text_color(if active {
                                            theme::text_primary()
                                        } else {
                                            theme::text_primary().opacity(0.92)
                                        })
                                        .child(title.into()),
                                )
                                .when_some(right_tag, |this, tag| {
                                    this.child(
                                        div()
                                            .flex_none()
                                            .text_xs()
                                            .text_color(theme::text_dim())
                                            .child(tag),
                                    )
                                }),
                        )
                        .when_some(subtitle, |this, sub| {
                            this.child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .child(sub),
                            )
                        }),
                ),
        )
        .child(
            div()
                .flex_none()
                .w(px(14.))
                .flex()
                .items_center()
                .justify_center()
                .when(active, |this| {
                    this.child(
                        Icon::new(IconName::Check)
                            .size(px(13.))
                            .text_color(theme::accent()),
                    )
                }),
        )
}

pub fn quota_level_color(used_pct: f32) -> Hsla {
    if used_pct >= 95.0 {
        theme::danger()
    } else if used_pct >= 75.0 {
        theme::warning()
    } else {
        theme::accent()
    }
}

#[derive(Debug, Clone)]
pub struct QuotaSummary {
    pub is_hubneuro: bool,
    pub has_server_quota: bool,
    pub show_advanced: bool,
    pub tier_label: String,
    pub rpm_limit: Option<u32>,
    pub five_hour_used_pct: Option<f32>,
    pub five_hour_headline: String,
    pub five_hour_detail: String,
    pub five_hour_reset: String,
    pub week_used_pct: Option<f32>,
    pub week_headline: String,
    pub week_detail: String,
    pub week_reset: String,
    pub today_requests: u64,
    pub today_tokens: u64,
    pub five_hour_prompt_tokens: u64,
    pub five_hour_cached_tokens: u64,
    pub five_hour_cache_hit_pct: Option<u8>,
    pub week_prompt_tokens: u64,
    pub week_cached_tokens: u64,
    pub week_cache_hit_pct: Option<u8>,
    pub top_pill_label: String,
    pub source_note: String,
    pub gateway_ok: Option<bool>,
    pub gateway_label: Option<String>,
    pub updated_label: String,
}

/// Computes prompt-cache hit percentage (`0..=100`), or `None` when no prompt tokens exist.
pub fn compute_cache_hit_pct(prompt_tokens: u64, cached_tokens: u64) -> Option<u8> {
    if prompt_tokens == 0 {
        return None;
    }
    let clamped = cached_tokens.min(prompt_tokens) as f64;
    let pct = ((clamped / prompt_tokens as f64) * 100.0).round().clamp(0.0, 100.0);
    Some(pct as u8)
}

/// Computes an honest live quota summary from server data (when available) + local SQLite windows.
pub fn compute_quota_summary(
    quota: &LiveQuotaSnapshot,
    local: UsageWindowSummary,
    is_hubneuro: bool,
    now_secs: i64,
    show_advanced: bool,
) -> QuotaSummary {
    let server = quota.server_quota.as_ref();
    let has_server_quota = server.is_some();

    let (gateway_ok, gateway_label) = match quota.gateway_status.as_ref() {
        Some(st) => {
            let ok = st.overall.eq_ignore_ascii_case("operational");
            let label = match st.sla_24h {
                Some(sla) => format!("{} · SLA {:.0}%", st.overall_label, sla),
                None => st.overall_label.clone(),
            };
            (Some(ok), Some(label))
        }
        None => (None, None),
    };

    let updated_label = if quota.fetched_at_secs <= 0 {
        "не обновлялось".to_owned()
    } else {
        let age = now_secs.saturating_sub(quota.fetched_at_secs);
        if age < 60 {
            "обновлено только что".to_owned()
        } else if age < 3600 {
            format!("обновлено {} мин назад", age / 60)
        } else {
            format!("обновлено {} ч назад", age / 3600)
        }
    };

    let next_monday = server
        .and_then(|q| q.weekly_reset_at)
        .unwrap_or_else(|| next_monday_utc_secs(now_secs));
    let week_reset = format!(
        "Сброс через {}",
        format_reset_countdown_ru(next_monday.saturating_sub(now_secs))
    );

    let (tier_label, five_h_limit, week_limit, rpm_limit) = match quota.active_budgets() {
        Some((name, five_h, week, rpm)) => (name, five_h, week, (rpm > 0).then_some(rpm)),
        None => (
            if is_hubneuro {
                "Старт".to_owned()
            } else {
                "Свой API".to_owned()
            },
            0,
            0,
            None,
        ),
    };

    let (five_h_used, week_used, today_requests, today_tokens, five_h_reset) =
        if let Some(q) = server {
            let reset = if q.five_hour_retry_after_secs > 0 {
                format!(
                    "Сброс через {}",
                    format_reset_countdown_ru(q.five_hour_retry_after_secs as i64)
                )
            } else {
                "Скользящее окно 5 часов".to_owned()
            };
            (
                q.five_hour_used_micro_usd,
                q.week_used_micro_usd,
                q.today_requests,
                q.today_tokens,
                reset,
            )
        } else {
            let reset = match local.oldest_five_hour_ts {
                Some(oldest) => {
                    let left = (oldest + FIVE_HOURS_SECS).saturating_sub(now_secs);
                    format!("Сброс через {}", format_reset_countdown_ru(left))
                }
                None => "Окно свободно".to_owned(),
            };
            (
                local.five_hour_cost_micro_usd,
                local.week_cost_micro_usd,
                local.today_requests,
                local.today_tokens,
                reset,
            )
        };

    let format_amount = |micro: u64| {
        if is_hubneuro {
            format_credits(micro)
        } else {
            format_usd(micro)
        }
    };

    let (five_hour_used_pct, five_hour_headline, five_hour_detail, five_hour_rem) =
        if five_h_limit > 0 {
            let pct = ((five_h_used as f64 / five_h_limit as f64) * 100.0).clamp(0.0, 100.0) as f32;
            let rem = server
                .and_then(|q| q.five_hour_remaining_micro_usd)
                .unwrap_or_else(|| five_h_limit.saturating_sub(five_h_used));
            let headline = format!("{}%", pct.round() as u32);
            let detail = format!(
                "Осталось {} из {}",
                format_amount(rem),
                format_amount(five_h_limit)
            );
            (Some(pct), headline, detail, rem)
        } else {
            (
                None,
                format_tokens_short(local.five_hour_tokens),
                format!("Запросов за 5ч: {}", local.five_hour_requests),
                0,
            )
        };

    let (week_used_pct, week_headline, week_detail) = if week_limit > 0 {
        let pct = ((week_used as f64 / week_limit as f64) * 100.0).clamp(0.0, 100.0) as f32;
        let rem = server
            .and_then(|q| q.week_remaining_micro_usd)
            .unwrap_or_else(|| week_limit.saturating_sub(week_used));
        let headline = format!("{}%", pct.round() as u32);
        let detail = format!(
            "Осталось {} из {}",
            format_amount(rem),
            format_amount(week_limit)
        );
        (Some(pct), headline, detail)
    } else {
        (
            None,
            format_tokens_short(local.week_tokens),
            format!("Запросов за неделю: {}", local.week_requests),
        )
    };

    let top_pill_label = if five_h_limit > 0 {
        let prefix = if has_server_quota { "" } else { "≈ " };
        format!("{prefix}{} ост.", format_amount(five_hour_rem))
    } else if local.five_hour_tokens > 0 {
        format!("{} ток.", format_tokens_short(local.five_hour_tokens))
    } else {
        "Баланс".to_owned()
    };

    let source_note = if let Some(q) = server {
        let base = match q.scope.as_deref() {
            Some("key") => "Точные данные этого ключа с сервера",
            _ => "Точные данные аккаунта (бот · веб · приложение)",
        };
        if is_hubneuro {
            format!("{base} · 100 кр. = $1")
        } else {
            base.to_owned()
        }
    } else if is_hubneuro && five_h_limit > 0 {
        "Оценка по этому ПК · 100 кр. = $1 (бесплатный тариф)".to_owned()
    } else if is_hubneuro {
        "Локальный учёт · лимиты шлюза сейчас недоступны".to_owned()
    } else {
        "Локальный учёт для своего OpenAI-compatible API".to_owned()
    };

    let five_hour_cache_hit_pct =
        compute_cache_hit_pct(local.five_hour_prompt_tokens, local.five_hour_cached_tokens);
    let week_cache_hit_pct =
        compute_cache_hit_pct(local.week_prompt_tokens, local.week_cached_tokens);

    QuotaSummary {
        is_hubneuro,
        has_server_quota,
        show_advanced,
        tier_label,
        rpm_limit,
        five_hour_used_pct,
        five_hour_headline,
        five_hour_detail,
        five_hour_reset: five_h_reset,
        week_used_pct,
        week_headline,
        week_detail,
        week_reset,
        today_requests,
        today_tokens,
        five_hour_prompt_tokens: local.five_hour_prompt_tokens,
        five_hour_cached_tokens: local.five_hour_cached_tokens,
        five_hour_cache_hit_pct,
        week_prompt_tokens: local.week_prompt_tokens,
        week_cached_tokens: local.week_cached_tokens,
        week_cache_hit_pct,
        top_pill_label,
        source_note,
        gateway_ok,
        gateway_label,
        updated_label,
    }
}

pub fn format_tokens_short(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        let tenths = (tokens % 1_000_000) / 100_000;
        if tenths == 0 {
            format!("{}M", tokens / 1_000_000)
        } else {
            format!("{}.{}M", tokens / 1_000_000, tenths)
        }
    } else if tokens >= 10_000 {
        format!("{}k", tokens / 1_000)
    } else if tokens >= 1_000 {
        let tenths = (tokens % 1_000) / 100;
        if tenths == 0 {
            format!("{}k", tokens / 1_000)
        } else {
            format!("{}.{}k", tokens / 1_000, tenths)
        }
    } else {
        tokens.to_string()
    }
}

/// Compact Claude-style floating Usage & Balance card for popovers.
pub fn quota_popover_card(
    id_prefix: &'static str,
    summary: QuotaSummary,
    refreshing: bool,
    on_refresh: impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static,
    on_open_usage: impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let dot_color = match summary.gateway_ok {
        Some(true) => theme::success(),
        Some(false) => theme::warning(),
        None => theme::text_dim(),
    };
    let five_pct = summary.five_hour_used_pct.unwrap_or(0.0);
    let week_pct = summary.week_used_pct.unwrap_or(0.0);
    let five_color = quota_level_color(five_pct);
    let week_color = quota_level_color(week_pct);

    v_flex()
        .w(px(292.))
        .p(px(14.))
        .gap(px(12.))
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    v_flex()
                        .min_w_0()
                        .gap(px(2.))
                        .child(
                            h_flex()
                                .items_center()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_semibold()
                                        .text_color(theme::text_primary())
                                        .child("Баланс и лимиты"),
                                )
                                .child(
                                    div()
                                        .px(px(6.))
                                        .py(px(1.))
                                        .rounded(px(999.))
                                        .bg(theme::accent_soft())
                                        .border_1()
                                        .border_color(theme::accent_border())
                                        .text_xs()
                                        .font_medium()
                                        .text_color(theme::accent())
                                        .child(SharedString::from(summary.tier_label.clone())),
                                ),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_dim())
                                .child(SharedString::from(summary.updated_label.clone())),
                        ),
                )
                .child(
                    div()
                        .id(SharedString::from(format!("{id_prefix}-refresh")))
                        .w(px(26.))
                        .h(px(26.))
                        .rounded(px(6.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .hover(|s| s.bg(theme::bg_hover()))
                        .on_click(on_refresh)
                        .child(
                            Icon::new(IconName::RefreshCw)
                                .size(px(13.))
                                .text_color(if refreshing {
                                    theme::accent()
                                } else {
                                    theme::text_muted()
                                }),
                        ),
                ),
        )
        .child(
            v_flex()
                .w_full()
                .gap(px(5.))
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .font_medium()
                                .text_color(theme::text_primary())
                                .child("5-часовое окно"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .font_semibold()
                                .text_color(five_color)
                                .child(SharedString::from(summary.five_hour_headline.clone())),
                        ),
                )
                .when(summary.five_hour_used_pct.is_some(), |this| {
                    this.child(
                        div()
                            .w_full()
                            .h(px(6.))
                            .rounded(px(999.))
                            .bg(theme::bg_elevated())
                            .overflow_hidden()
                            .child(
                                Progress::new(SharedString::from(format!("{id_prefix}-5h-bar")))
                                    .value(five_pct)
                                    .color(five_color)
                                    .w_full()
                                    .h_full(),
                            ),
                    )
                })
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .text_xs()
                        .text_color(theme::text_dim())
                        .child(SharedString::from(summary.five_hour_detail.clone()))
                        .child(SharedString::from(summary.five_hour_reset.clone())),
                ),
        )
        .child(
            v_flex()
                .w_full()
                .gap(px(5.))
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .font_medium()
                                .text_color(theme::text_primary())
                                .child("Недельный лимит"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .font_semibold()
                                .text_color(week_color)
                                .child(SharedString::from(summary.week_headline.clone())),
                        ),
                )
                .when(summary.week_used_pct.is_some(), |this| {
                    this.child(
                        div()
                            .w_full()
                            .h(px(6.))
                            .rounded(px(999.))
                            .bg(theme::bg_elevated())
                            .overflow_hidden()
                            .child(
                                Progress::new(SharedString::from(format!("{id_prefix}-wk-bar")))
                                    .value(week_pct)
                                    .color(week_color)
                                    .w_full()
                                    .h_full(),
                            ),
                    )
                })
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .text_xs()
                        .text_color(theme::text_dim())
                        .child(SharedString::from(summary.week_detail.clone()))
                        .child(SharedString::from(summary.week_reset.clone())),
                ),
        )
        .when(summary.show_advanced, |card| {
            let five_hit = summary
                .five_hour_cache_hit_pct
                .map(|pct| format!("{pct}%"))
                .unwrap_or_else(|| "—".to_owned());
            let week_hit = summary
                .week_cache_hit_pct
                .map(|pct| format!("{pct}%"))
                .unwrap_or_else(|| "—".to_owned());
            let five_detail = format!(
                "{} / {}",
                format_tokens_short(summary.five_hour_cached_tokens),
                format_tokens_short(summary.five_hour_prompt_tokens)
            );
            let week_detail = format!(
                "{} / {}",
                format_tokens_short(summary.week_cached_tokens),
                format_tokens_short(summary.week_prompt_tokens)
            );
            card.child(
                v_flex()
                    .w_full()
                    .pt(px(8.))
                    .border_t_1()
                    .border_color(theme::border_subtle())
                    .gap(px(4.))
                    .child(
                        div()
                            .text_xs()
                            .font_medium()
                            .text_color(theme::text_primary())
                            .child("Эффективность кэша"),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .text_xs()
                            .child(div().text_color(theme::text_muted()).child("За 5 часов"))
                            .child(
                                div()
                                    .font_semibold()
                                    .text_color(
                                        if summary.five_hour_cache_hit_pct.unwrap_or(0) >= 50 {
                                            theme::success()
                                        } else {
                                            theme::text_primary()
                                        },
                                    )
                                    .child(SharedString::from(format!("{five_hit} ({five_detail})"))),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .text_xs()
                            .child(div().text_color(theme::text_muted()).child("За неделю"))
                            .child(
                                div()
                                    .font_semibold()
                                    .text_color(
                                        if summary.week_cache_hit_pct.unwrap_or(0) >= 50 {
                                            theme::success()
                                        } else {
                                            theme::text_primary()
                                        },
                                    )
                                    .child(SharedString::from(format!("{week_hit} ({week_detail})"))),
                            ),
                    ),
            )
        })
        .child(
            v_flex()
                .pt(px(8.))
                .border_t_1()
                .border_color(theme::border_subtle())
                .gap(px(6.))
                .when_some(summary.gateway_label.clone(), |this, label| {
                    this.child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap(px(6.))
                                    .child(div().w(px(6.)).h(px(6.)).rounded(px(999.)).bg(dot_color))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme::text_muted())
                                            .child(SharedString::from(format!("Шлюз: {label}"))),
                                    ),
                            )
                            .when_some(summary.rpm_limit, |row, rpm| {
                                row.child(
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_dim())
                                        .child(SharedString::from(format!("{rpm} зап/мин"))),
                                )
                            }),
                    )
                })
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_dim())
                        .child(SharedString::from(summary.source_note.clone())),
                )
                .child(
                    div()
                        .id(SharedString::from(format!("{id_prefix}-open-usage")))
                        .text_xs()
                        .font_medium()
                        .text_color(theme::accent())
                        .cursor_pointer()
                        .hover(|s| s.text_color(theme::accent_hover()))
                        .on_click(on_open_usage)
                        .child("Открыть всю статистику →"),
                ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubneuro_core::{SiteLimitsSnapshot, TierInfo};

    #[test]
    fn computes_local_estimate_against_public_free_tier() {
        let quota = LiveQuotaSnapshot {
            site_limits: Some(SiteLimitsSnapshot {
                rpm_limit: 20,
                five_hour_budget_micro_usd: 200_000_000,
                weekly_budget_micro_usd: 1_000_000_000,
                tiers: vec![TierInfo {
                    level: 1,
                    name: "Старт".to_owned(),
                    rpm_limit: 20,
                    five_hour_budget_micro_usd: 200_000_000,
                    weekly_budget_micro_usd: 1_000_000_000,
                }],
                models: vec![],
            }),
            gateway_status: None,
            server_quota: None,
            fetched_at_secs: 1_798_200_000,
        };
        let local = UsageWindowSummary {
            five_hour_requests: 3,
            five_hour_tokens: 12_000,
            five_hour_cost_micro_usd: 36_000_000,
            oldest_five_hour_ts: Some(1_798_195_000),
            week_cost_micro_usd: 180_000_000,
            today_requests: 3,
            today_tokens: 12_000,
            ..Default::default()
        };
        let s = compute_quota_summary(&quota, local, true, 1_798_200_010, false);
        assert_eq!(s.tier_label, "Старт");
        assert_eq!(s.five_hour_used_pct.map(|v| v.round() as u32), Some(18));
        assert_eq!(s.top_pill_label, "≈ 164 кр. ост.");
        assert_eq!(s.five_hour_detail, "Осталось 164 кр. из 200 кр.");
        assert_eq!(s.week_detail, "Осталось 820 кр. из 1 000 кр.");
        assert!(s.source_note.contains("100 кр. = $1"));
    }

    #[test]
    fn custom_endpoint_stays_local_and_honest() {
        let s = compute_quota_summary(
            &LiveQuotaSnapshot::default(),
            UsageWindowSummary {
                five_hour_tokens: 4_200,
                five_hour_requests: 2,
                ..Default::default()
            },
            false,
            1_798_200_000,
            false,
        );
        assert_eq!(s.tier_label, "Свой API");
        assert!(s.five_hour_used_pct.is_none());
        assert_eq!(s.top_pill_label, "4.2k ток.");
        assert!(s.source_note.contains("OpenAI-compatible"));
    }

    #[test]
    fn server_account_quota_overrides_local_estimate_and_reset() {
        let quota = LiveQuotaSnapshot {
            server_quota: Some(hubneuro_core::ServerQuotaSnapshot {
                scope: Some("account".to_owned()),
                tier_name: Some("Про".to_owned()),
                tier_level: Some(2),
                rpm_limit: 30,
                five_hour_used_micro_usd: 100_000_000,
                five_hour_limit_micro_usd: 800_000_000,
                five_hour_remaining_micro_usd: Some(700_000_000),
                five_hour_retry_after_secs: 0,
                week_used_micro_usd: 240_000_000,
                week_limit_micro_usd: 3_000_000_000,
                week_remaining_micro_usd: Some(2_760_000_000),
                weekly_reset_at: Some(1_798_500_000),
                daily_reset_at: None,
                allowed_models: vec!["deepseek".to_owned()],
                models: Vec::new(),
                today_requests: 9,
                today_tokens: 25_000,
            }),
            fetched_at_secs: 1_798_200_000,
            ..Default::default()
        };
        let s = compute_quota_summary(&quota, UsageWindowSummary::default(), true, 1_798_200_000, false);
        assert!(s.has_server_quota);
        assert_eq!(s.tier_label, "Про");
        assert_eq!(s.top_pill_label, "700 кр. ост.");
        assert_eq!(s.five_hour_detail, "Осталось 700 кр. из 800 кр.");
        assert_eq!(s.week_detail, "Осталось 2 760 кр. из 3 000 кр.");
        assert!(s.source_note.contains("бот · веб · приложение"));
        assert!(s.source_note.contains("100 кр. = $1"));
        assert!(s.week_reset.contains("3д 11ч"));
    }

    #[test]
    fn cache_hit_pct_handles_zero_partial_and_full_hits() {
        assert_eq!(compute_cache_hit_pct(0, 0), None);
        assert_eq!(compute_cache_hit_pct(1_000, 0), Some(0));
        assert_eq!(compute_cache_hit_pct(1_000, 333), Some(33));
        assert_eq!(compute_cache_hit_pct(1_000, 1_000), Some(100));
        assert_eq!(compute_cache_hit_pct(1_000, 1_500), Some(100));

        let local = UsageWindowSummary {
            five_hour_prompt_tokens: 10_000,
            five_hour_cached_tokens: 7_500,
            week_prompt_tokens: 40_000,
            week_cached_tokens: 20_000,
            ..Default::default()
        };
        let hidden = compute_quota_summary(&LiveQuotaSnapshot::default(), local, true, 1_798_200_000, false);
        assert!(!hidden.show_advanced);

        let shown = compute_quota_summary(&LiveQuotaSnapshot::default(), local, true, 1_798_200_000, true);
        assert!(shown.show_advanced);
        assert_eq!(shown.five_hour_cache_hit_pct, Some(75));
        assert_eq!(shown.week_cache_hit_pct, Some(50));
    }
}
