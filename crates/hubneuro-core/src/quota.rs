//! Live gateway status, free-tier limits, model pricing, and optional account quota.
//!
//! Fetches only public unauthenticated metadata (`/site/config` and `/api/status`)
//! for the HubNeuro default endpoint, plus probes `{api_base_url}/usage` with the
//! user's Bearer key (gracefully returning `None` when the endpoint is absent).
//! Custom OpenAI-compatible endpoints never contact HubNeuro hosts.

use std::time::Duration;

use reqwest::{Client, header::HeaderMap};
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::config::{AppConfig, DEFAULT_API_BASE_URL};
use crate::gateway::Usage;
use crate::ledger::{MicroCredits, MicroUsd, Unit};
use crate::usage_view::{RateCard, Rates};

const QUOTA_TIMEOUT: Duration = Duration::from_secs(6);
pub const MICRO_USD_PER_USD: u64 = 1_000_000;
pub const FIVE_HOURS_SECS: i64 = 5 * 3600;
const DAY_SECS: i64 = 86_400;

#[derive(Debug, Clone, PartialEq)]
pub struct ModelPricing {
    pub input_usd_per_1m: f64,
    pub output_usd_per_1m: f64,
    pub cached_input_usd_per_1m: f64,
}

/// Exact decimal rate: value = `coefficient * 10^exponent10`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecimalRate {
    pub coefficient: u128,
    pub exponent10: i32,
}

/// Why an exact tariff could not be constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RateFault {
    #[error("цена отсутствует или равна null")]
    Missing,
    #[error("цена не является корректным десятичным числом")]
    Invalid,
    #[error("цена отрицательная")]
    Negative,
    #[error("дробь имеет слишком много значащих цифр")]
    TooPrecise,
    #[error("переполнение при разборе или масштабировании цены")]
    Overflow,
    #[error("единица цены не поддерживается")]
    UnsupportedUnit,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ModelMeta {
    pub id: String,
    pub display_name: String,
    pub description: String,
    /// Legacy f64 projection derived only from a valid exact rate card.
    pub pricing: Option<ModelPricing>,
    /// Exact USD-per-1M tariff converted to scaled microUSD per 1M.
    pub exact_rate: Option<RateCard>,
    /// Reason the exact tariff is unavailable, if any.
    pub rate_fault: Option<RateFault>,
    pub max_output_tokens: Option<u32>,
    pub min_level: Option<u32>,
}

/// Separate verified capability record so `ModelMeta::max_output_tokens` keeps its meaning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelCapabilities {
    pub limits: crate::preflight::Limits,
    pub source: String,
}

/// Explicit unit tag for server-provided budgets and pricing snapshots.
///
/// On the live HubNeuro gateway (`e335418`/`fd6f1f6`), legacy `*Usd` / `*MicroUsd` /
/// `*UsdPer1M` fields already carry native credit units (`1 cr = 1_000_000 microcredits`).
/// Clients must never multiply credit values by `credits_per_reference_usd` again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetUnits {
    Credits,
    ReferenceUsd,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierInfo {
    pub level: u32,
    pub name: String,
    pub rpm_limit: u32,
    pub five_hour_budget_micro_usd: u64,
    pub weekly_budget_micro_usd: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SiteLimitsSnapshot {
    pub rpm_limit: u32,
    pub five_hour_budget_micro_usd: u64,
    pub weekly_budget_micro_usd: u64,
    /// Reference exchange rate reported by `/site/config` (e.g. `Some(100)` for `100 кр. = $1`).
    /// Informational display only — live budgets/rates are already expressed in credits.
    pub credits_per_reference_usd: Option<u32>,
    pub budget_units: BudgetUnits,
    pub tiers: Vec<TierInfo>,
    pub models: Vec<ModelMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    pub id: String,
    pub status: String,
    pub status_label: String,
    pub avg_latency_ms_24h: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GatewayStatusSnapshot {
    pub overall: String,
    pub overall_label: String,
    pub sla_24h: Option<f64>,
    pub services: Vec<ServiceStatus>,
}

/// Exact server-side quota payload when a Bearer `/v1/usage` (or compatible) endpoint is active.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerQuotaSnapshot {
    pub scope: Option<String>,
    pub tier_name: Option<String>,
    pub tier_level: Option<u32>,
    pub rpm_limit: u32,
    pub five_hour_used_micro_usd: u64,
    pub five_hour_limit_micro_usd: u64,
    pub five_hour_remaining_micro_usd: Option<u64>,
    pub five_hour_retry_after_secs: u64,
    pub week_used_micro_usd: u64,
    pub week_limit_micro_usd: u64,
    pub week_remaining_micro_usd: Option<u64>,
    pub weekly_reset_at: Option<i64>,
    pub daily_reset_at: Option<i64>,
    pub allowed_models: Vec<String>,
    pub models: Vec<ModelMeta>,
    pub today_requests: u64,
    pub today_tokens: u64,
}

/// Rate-limit and budget headers attached to `/v1/chat/completions` and `/v1/responses` replies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuotaHeaders {
    pub limit_requests: Option<u32>,
    pub remaining_requests: Option<u32>,
    pub five_hour_limit_micro_usd: Option<u64>,
    pub five_hour_remaining_micro_usd: Option<u64>,
    pub weekly_limit_micro_usd: Option<u64>,
    pub weekly_remaining_micro_usd: Option<u64>,
}

/// Parses `x-ratelimit-*` and `x-hubneuro-*` quota headers when present.
pub fn parse_quota_headers(headers: &HeaderMap) -> Option<QuotaHeaders> {
    let parse_u32 = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u32>().ok())
    };
    let parse_u64 = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
    };
    let parsed = QuotaHeaders {
        limit_requests: parse_u32("x-ratelimit-limit-requests"),
        remaining_requests: parse_u32("x-ratelimit-remaining-requests"),
        five_hour_limit_micro_usd: parse_u64("x-hubneuro-5h-limit-microusd"),
        five_hour_remaining_micro_usd: parse_u64("x-hubneuro-5h-remaining-microusd"),
        weekly_limit_micro_usd: parse_u64("x-hubneuro-weekly-limit-microusd"),
        weekly_remaining_micro_usd: parse_u64("x-hubneuro-weekly-remaining-microusd"),
    };
    if parsed == QuotaHeaders::default() {
        None
    } else {
        Some(parsed)
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LiveQuotaSnapshot {
    pub site_limits: Option<SiteLimitsSnapshot>,
    pub gateway_status: Option<GatewayStatusSnapshot>,
    pub server_quota: Option<ServerQuotaSnapshot>,
    pub fetched_at_secs: i64,
}

impl LiveQuotaSnapshot {
    /// Returns pricing and output-limit metadata for a model alias (case-insensitive),
    /// preferring `/site/config` and falling back to `/v1/usage` model metadata.
    pub fn model_meta(&self, model_id: &str) -> Option<&ModelMeta> {
        let needle = model_id.trim();
        self.site_limits
            .as_ref()
            .and_then(|s| s.models.iter().find(|m| m.id.eq_ignore_ascii_case(needle)))
            .or_else(|| {
                self.server_quota
                    .as_ref()
                    .and_then(|q| q.models.iter().find(|m| m.id.eq_ignore_ascii_case(needle)))
            })
    }

    /// Applies live `x-hubneuro-*` / `x-ratelimit-*` headers directly in memory.
    pub fn apply_headers(&mut self, headers: QuotaHeaders) {
        if headers == QuotaHeaders::default() {
            return;
        }
        let (fallback_name, fallback_5h, fallback_wk, fallback_rpm) = self
            .active_budgets()
            .unwrap_or_else(|| ("Старт".to_owned(), 0, 0, 0));

        let server = self.server_quota.get_or_insert_with(|| ServerQuotaSnapshot {
            scope: Some("key".to_owned()),
            tier_name: Some(fallback_name),
            tier_level: None,
            rpm_limit: fallback_rpm,
            five_hour_used_micro_usd: 0,
            five_hour_limit_micro_usd: fallback_5h,
            five_hour_remaining_micro_usd: None,
            five_hour_retry_after_secs: 0,
            week_used_micro_usd: 0,
            week_limit_micro_usd: fallback_wk,
            week_remaining_micro_usd: None,
            weekly_reset_at: None,
            daily_reset_at: None,
            allowed_models: Vec::new(),
            models: Vec::new(),
            today_requests: 0,
            today_tokens: 0,
        });

        if let Some(rpm) = headers.limit_requests
            && rpm > 0
        {
            server.rpm_limit = rpm;
        }
        if let Some(limit_5h) = headers.five_hour_limit_micro_usd
            && limit_5h > 0
        {
            server.five_hour_limit_micro_usd = limit_5h;
        }
        if let Some(rem_5h) = headers.five_hour_remaining_micro_usd {
            server.five_hour_remaining_micro_usd = Some(rem_5h);
            if server.five_hour_limit_micro_usd > 0 {
                server.five_hour_used_micro_usd =
                    server.five_hour_limit_micro_usd.saturating_sub(rem_5h);
            }
        }
        if let Some(limit_wk) = headers.weekly_limit_micro_usd
            && limit_wk > 0
        {
            server.week_limit_micro_usd = limit_wk;
        }
        if let Some(rem_wk) = headers.weekly_remaining_micro_usd {
            server.week_remaining_micro_usd = Some(rem_wk);
            if server.week_limit_micro_usd > 0 {
                server.week_used_micro_usd = server.week_limit_micro_usd.saturating_sub(rem_wk);
            }
        }
    }

    /// Returns the active tier limits: server-reported if present, otherwise public base tier.
    pub fn active_budgets(&self) -> Option<(String, u64, u64, u32)> {
        if let Some(q) = &self.server_quota
            && (q.five_hour_limit_micro_usd > 0 || q.week_limit_micro_usd > 0)
        {
            return Some((
                q.tier_name.clone().unwrap_or_else(|| "Бесплатный".to_owned()),
                q.five_hour_limit_micro_usd,
                q.week_limit_micro_usd,
                q.rpm_limit,
            ));
        }
        let site = self.site_limits.as_ref()?;
        let base_tier = site.tiers.iter().min_by_key(|t| t.level);
        let name = base_tier
            .map(|t| t.name.clone())
            .unwrap_or_else(|| "Старт".to_owned());
        let five_h = base_tier
            .map(|t| t.five_hour_budget_micro_usd)
            .filter(|&v| v > 0)
            .unwrap_or(site.five_hour_budget_micro_usd);
        let week = base_tier
            .map(|t| t.weekly_budget_micro_usd)
            .filter(|&v| v > 0)
            .unwrap_or(site.weekly_budget_micro_usd);
        let rpm = base_tier
            .map(|t| t.rpm_limit)
            .filter(|&v| v > 0)
            .unwrap_or(site.rpm_limit);
        if five_h == 0 && week == 0 {
            return None;
        }
        Some((name, five_h, week, rpm))
    }
}

pub fn is_hubneuro_default_endpoint(api_base_url: &str) -> bool {
    let trimmed = api_base_url.trim().trim_end_matches('/');
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case(DEFAULT_API_BASE_URL)
}

/// Parses `x-hubneuro-model` when the gateway reports the actual upstream model alias.
pub fn parse_response_model_header(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get("x-hubneuro-model")?.to_str().ok()?.trim();
    if raw.is_empty() || raw.len() > 128 {
        return None;
    }
    Some(raw.to_owned())
}

/// Fetches public HubNeuro status/limits and probes `{api_base_url}/usage`.
/// Returns an empty snapshot cleanly if offline or using a custom endpoint.
pub async fn fetch_live_quota(config: &AppConfig, now_secs: i64) -> LiveQuotaSnapshot {
    let Ok(client) = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(QUOTA_TIMEOUT)
        .build()
    else {
        return LiveQuotaSnapshot {
            fetched_at_secs: now_secs,
            ..Default::default()
        };
    };

    let raw_api_base = config.api_base_url.trim().trim_end_matches('/');
    let api_base = crate::gateway::validate_gateway_base_url(raw_api_base).ok();
    let is_hubneuro = is_hubneuro_default_endpoint(raw_api_base);

    let (site_limits, gateway_status, server_quota) = if is_hubneuro {
        let base = api_base.as_deref().unwrap_or(DEFAULT_API_BASE_URL);
        let site_url = format!(
            "{}/site/config",
            config.site_base_url.trim().trim_end_matches('/')
        );
        let origin = base
            .strip_suffix("/v1")
            .unwrap_or(base)
            .trim_end_matches('/');
        let status_url = format!("{origin}/api/status");
        let usage_url = format!("{base}/usage");

        let (site, status, usage) = tokio::join!(
            fetch_site_config(&client, &site_url),
            fetch_gateway_status(&client, &status_url),
            fetch_bearer_usage(&client, &usage_url, config.api_key.expose_secret()),
        );
        (site, status, usage)
    } else if let Some(base) = api_base {
        // Custom OpenAI-compatible server: never contact HubNeuro hosts or leak Bearer over plain HTTP/redirects.
        let usage_url = format!("{base}/usage");
        let usage = fetch_bearer_usage(&client, &usage_url, config.api_key.expose_secret()).await;
        (None, None, usage)
    } else {
        (None, None, None)
    };

    LiveQuotaSnapshot {
        site_limits,
        gateway_status,
        server_quota,
        fetched_at_secs: now_secs,
    }
}

async fn fetch_site_config(client: &Client, url: &str) -> Option<SiteLimitsSnapshot> {
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.text().await.ok()?;
    parse_site_config_json(&body)
}

async fn fetch_gateway_status(client: &Client, url: &str) -> Option<GatewayStatusSnapshot> {
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.text().await.ok()?;
    parse_gateway_status_json(&body)
}

async fn fetch_bearer_usage(
    client: &Client,
    url: &str,
    api_key: &str,
) -> Option<ServerQuotaSnapshot> {
    if api_key.trim().is_empty() {
        return None;
    }
    let resp = client
        .get(url)
        .bearer_auth(api_key.trim())
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.text().await.ok()?;
    parse_server_quota_json(&body)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSiteConfig {
    credits_per_reference_usd: Option<u32>,
    limits: Option<RawSiteLimits>,
    #[serde(default)]
    tiers: Vec<RawSiteTier>,
    #[serde(default)]
    models: Vec<RawSiteModel>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSiteLimits {
    rpm: Option<u32>,
    five_hour_budget_credits: Option<f64>,
    weekly_budget_credits: Option<f64>,
    five_hour_budget_usd: Option<f64>,
    weekly_budget_usd: Option<f64>,
    five_hour_budget_micro_usd: Option<u64>,
    weekly_budget_micro_usd: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSiteTier {
    level: u32,
    name: String,
    rpm_limit: Option<u32>,
    five_hour_budget_credits: Option<f64>,
    weekly_budget_credits: Option<f64>,
    five_hour_budget_usd: Option<f64>,
    weekly_budget_usd: Option<f64>,
    five_hour_budget_micro_usd: Option<u64>,
    weekly_budget_micro_usd: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSiteModel {
    id: String,
    display_name: Option<String>,
    description: Option<String>,
    pricing: Option<Box<RawValue>>,
    max_output_tokens: Option<u32>,
    min_level: Option<u32>,
}

/// Raw USD-per-1M tariff fields kept as unparsed JSON lexemes.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawPricing {
    #[serde(alias = "inputUsdPer1M")]
    pub input_usd_per_1m: Option<Box<RawValue>>,
    #[serde(alias = "outputUsdPer1M")]
    pub output_usd_per_1m: Option<Box<RawValue>>,
    #[serde(alias = "cachedInputUsdPer1M")]
    pub cached_input_usd_per_1m: Option<Box<RawValue>>,
}

const MAX_DECIMAL_LEXEME_LEN: usize = 48;
const MAX_RATE_OBJECT_LEN: usize = 256;
const MAX_SIGNIFICANT_DIGITS: usize = 18;
const MAX_DECIMAL_EXPONENT: i32 = 38;

/// Parses one JSON price lexeme into a normalized exact decimal rate.
///
/// Accepts only a JSON decimal number (optional exponent) or `null` (mapped to
/// [`RateFault::Missing`]). Locale commas, signs, non-number types and NaN are
/// rejected. Trailing zeros are removed from significant digits and leading
/// zeros are skipped without changing the mathematical value.
pub fn parse_decimal_rate(raw: &RawValue) -> Result<DecimalRate, RateFault> {
    let text = raw.get().trim();
    if text.is_empty() || text == "null" {
        return Err(RateFault::Missing);
    }
    if text.starts_with('{') {
        if text.len() > MAX_RATE_OBJECT_LEN {
            return Err(RateFault::TooPrecise);
        }
        return parse_rate_object(text);
    }
    if text.len() > MAX_DECIMAL_LEXEME_LEN {
        return Err(RateFault::TooPrecise);
    }
    if text.starts_with('-') {
        return Err(RateFault::Negative);
    }
    if text.starts_with('"')
        || text.starts_with('[')
        || text.starts_with('+')
        || text.eq_ignore_ascii_case("true")
        || text.eq_ignore_ascii_case("false")
    {
        return Err(RateFault::Invalid);
    }

    parse_decimal_lexeme(text)
}

fn parse_rate_object(text: &str) -> Result<DecimalRate, RateFault> {
    #[derive(Deserialize)]
    struct RateObjectRaw<'a> {
        unit: Option<String>,
        #[serde(borrow)]
        value: Option<&'a RawValue>,
    }

    let Ok(parsed) = serde_json::from_str::<RateObjectRaw<'_>>(text) else {
        return Err(RateFault::Invalid);
    };
    let Some(unit) = parsed.unit.as_deref() else {
        return Err(RateFault::UnsupportedUnit);
    };
    if !matches!(
        unit,
        "usd_per_1m" | "usd_per_1M" | "usdPer1M" | "USD/1M" | "usd_per_million"
    ) {
        return Err(RateFault::UnsupportedUnit);
    }
    let Some(raw_value) = parsed.value else {
        return Err(RateFault::Missing);
    };
    parse_decimal_rate(raw_value)
}

fn parse_decimal_lexeme(text: &str) -> Result<DecimalRate, RateFault> {
    let (mantissa, explicit_exp) = match text.split_once(['e', 'E']) {
        Some((mantissa, exponent_text)) => {
            if exponent_text.contains(['e', 'E']) {
                return Err(RateFault::Invalid);
            }
            let (negative, digits) = match exponent_text.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, exponent_text.strip_prefix('+').unwrap_or(exponent_text)),
            };
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(RateFault::Invalid);
            }
            let mut magnitude: i64 = 0;
            for byte in digits.bytes() {
                magnitude = magnitude
                    .checked_mul(10)
                    .and_then(|value| value.checked_add(i64::from(byte - b'0')))
                    .ok_or(RateFault::Overflow)?;
                if magnitude > i64::from(MAX_DECIMAL_EXPONENT) * 4 {
                    return Err(RateFault::Overflow);
                }
            }
            let exponent = if negative { -magnitude } else { magnitude };
            (mantissa, exponent)
        }
        None => (text, 0),
    };

    let (integer_part, fractional_part) = match mantissa.split_once('.') {
        Some((integer, fractional)) => {
            if fractional.contains('.') || fractional.is_empty() {
                return Err(RateFault::Invalid);
            }
            (integer, fractional)
        }
        None => (mantissa, ""),
    };
    if integer_part.is_empty()
        || !integer_part.bytes().all(|byte| byte.is_ascii_digit())
        || !fractional_part.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(RateFault::Invalid);
    }
    if integer_part.len() > 1 && integer_part.starts_with('0') {
        return Err(RateFault::Invalid);
    }

    let mut combined = String::with_capacity(integer_part.len() + fractional_part.len());
    combined.push_str(integer_part);
    combined.push_str(fractional_part);
    let trimmed_leading = combined.trim_start_matches('0');
    if trimmed_leading.is_empty() {
        return Ok(DecimalRate {
            coefficient: 0,
            exponent10: 0,
        });
    }
    let trimmed = trimmed_leading.trim_end_matches('0');
    let trailing_zeroes = i64::try_from(trimmed_leading.len() - trimmed.len())
        .map_err(|_| RateFault::Overflow)?;
    if trimmed.len() > MAX_SIGNIFICANT_DIGITS {
        return Err(RateFault::TooPrecise);
    }

    let fractional_digits =
        i64::try_from(fractional_part.len()).map_err(|_| RateFault::Overflow)?;
    let exponent = explicit_exp
        .checked_sub(fractional_digits)
        .and_then(|value| value.checked_add(trailing_zeroes))
        .ok_or(RateFault::Overflow)?;
    if exponent < -i64::from(MAX_DECIMAL_EXPONENT)
        || exponent > i64::from(MAX_DECIMAL_EXPONENT)
    {
        return Err(RateFault::Overflow);
    }
    let exponent10 = i32::try_from(exponent).map_err(|_| RateFault::Overflow)?;

    let mut coefficient: u128 = 0;
    for byte in trimmed.bytes() {
        coefficient = coefficient
            .checked_mul(10)
            .and_then(|value| value.checked_add(u128::from(byte - b'0')))
            .ok_or(RateFault::Overflow)?;
    }
    Ok(DecimalRate {
        coefficient,
        exponent10,
    })
}

fn raw_pricing_to_card(pricing: &RawPricing, credits: bool) -> Result<RateCard, RateFault> {
    let input_raw = pricing
        .input_usd_per_1m
        .as_deref()
        .ok_or(RateFault::Missing)?;
    let output_raw = pricing
        .output_usd_per_1m
        .as_deref()
        .ok_or(RateFault::Missing)?;
    let cached_raw = pricing
        .cached_input_usd_per_1m
        .as_deref()
        .ok_or(RateFault::Missing)?;

    let input = parse_decimal_rate(input_raw)?;
    let output = parse_decimal_rate(output_raw)?;
    let cached = parse_decimal_rate(cached_raw)?;

    let to_micro_exp = |rate: DecimalRate| -> Result<DecimalRate, RateFault> {
        let exponent10 = rate
            .exponent10
            .checked_add(6)
            .ok_or(RateFault::Overflow)?;
        Ok(DecimalRate {
            coefficient: rate.coefficient,
            exponent10,
        })
    };
    let input = to_micro_exp(input)?;
    let output = to_micro_exp(output)?;
    let cached = to_micro_exp(cached)?;

    let min_exp = input.exponent10.min(output.exponent10).min(cached.exponent10);
    let scale_i32 = if min_exp < 0 { -min_exp } else { 0 };
    let scale = u32::try_from(scale_i32).map_err(|_| RateFault::Overflow)?;

    let scale_one = |rate: DecimalRate| -> Result<MicroUsd, RateFault> {
        if rate.coefficient == 0 {
            return Ok(MicroUsd(0));
        }
        let shift = rate
            .exponent10
            .checked_add(scale_i32)
            .ok_or(RateFault::Overflow)?;
        if shift < 0 {
            return Err(RateFault::TooPrecise);
        }
        let shift_u32 = u32::try_from(shift).map_err(|_| RateFault::Overflow)?;
        let factor = 10u128
            .checked_pow(shift_u32)
            .ok_or(RateFault::Overflow)?;
        let scaled = rate
            .coefficient
            .checked_mul(factor)
            .ok_or(RateFault::Overflow)?;
        let raw = u64::try_from(scaled).map_err(|_| RateFault::Overflow)?;
        Ok(MicroUsd(raw))
    };

    let input = scale_one(input)?;
    let cached = scale_one(cached)?;
    let output = scale_one(output)?;
    if credits {
        Ok(RateCard::Credits(Rates::scaled(
            MicroCredits(input.0),
            MicroCredits(cached.0),
            MicroCredits(output.0),
            scale,
        )))
    } else {
        Ok(RateCard::Usd(Rates::scaled(input, cached, output, scale)))
    }
}

/// Converts raw USD-per-1M pricing into an exact scaled microUSD rate card.
///
/// Missing or null cached/input/output fields are errors, never silently zero.
pub fn raw_pricing_to_usd_card(pricing: &RawPricing) -> Result<RateCard, RateFault> {
    raw_pricing_to_card(pricing, false)
}

/// Converts live HubNeuro credit-per-1M pricing into an exact microcredit rate card.
///
/// HubNeuro pricing fields already carry credits per 1M tokens (`1 credit = 1_000_000`
/// microcredits), so there is no `creditsPerReferenceUsd` multiplication.
pub fn raw_pricing_to_credits_card(pricing: &RawPricing) -> Result<RateCard, RateFault> {
    raw_pricing_to_card(pricing, true)
}

fn legacy_pricing_from_card(card: &RateCard) -> ModelPricing {
    match card {
        RateCard::Usd(rates) => legacy_pricing_from_rates(rates),
        RateCard::Credits(rates) => legacy_pricing_from_rates(rates),
    }
}

fn legacy_pricing_from_rates<U: Unit>(rates: &Rates<U>) -> ModelPricing {
    let convert = |raw: u64| -> f64 {
        let mut value = raw as f64;
        let mut remaining = rates.scale;
        while remaining > 0 {
            value /= 10.0;
            remaining -= 1;
        }
        value / 1_000_000.0
    };
    ModelPricing {
        input_usd_per_1m: convert(rates.input_per_1m.raw()),
        output_usd_per_1m: convert(rates.output_per_1m.raw()),
        cached_input_usd_per_1m: convert(rates.cached_input_per_1m.raw()),
    }
}

fn model_meta_from_raw(
    id: String,
    display_name: Option<String>,
    description: Option<String>,
    raw_pricing: Option<&RawValue>,
    max_output_tokens: Option<u32>,
    min_level: Option<u32>,
    unit: BudgetUnits,
) -> ModelMeta {
    let (pricing, exact_rate, rate_fault) = match raw_pricing {
        None => (None, None, Some(RateFault::Missing)),
        Some(raw) => match serde_json::from_str::<RawPricing>(raw.get()) {
            Ok(parsed) => {
                let card_result = if unit == BudgetUnits::Credits {
                    raw_pricing_to_credits_card(&parsed)
                } else {
                    raw_pricing_to_usd_card(&parsed)
                };
                match card_result {
                    Ok(card) => {
                        let legacy = Some(legacy_pricing_from_card(&card));
                        (legacy, Some(card), None)
                    }
                    Err(fault) => (None, None, Some(fault)),
                }
            }
            Err(_) => (None, None, Some(RateFault::Invalid)),
        },
    };
    ModelMeta {
        display_name: display_name.unwrap_or_else(|| id.clone()),
        description: description.unwrap_or_default(),
        id,
        pricing,
        exact_rate,
        rate_fault,
        max_output_tokens,
        min_level,
    }
}

/// Resolves a budget field into micro-units (`1 credit = 1_000_000 microcredits`).
///
/// Priority:
/// 1. Explicit `*BudgetCredits` (scaled `× 1_000_000`, never `× 100`).
/// 2. Legacy `*BudgetMicroUsd` (already micro-units on HubNeuro).
/// 3. Legacy `*BudgetUsd` (already credits on live HubNeuro `e335418`, scaled `× 1_000_000`).
fn resolve_budget_micro(credits: Option<f64>, micro: Option<u64>, usd: Option<f64>) -> (u64, bool) {
    if let Some(c) = credits
        && c.is_finite()
        && c >= 0.0
    {
        return ((c * MICRO_USD_PER_USD as f64).round() as u64, true);
    }
    if let Some(m) = micro {
        return (m, false);
    }
    match usd {
        Some(v) if v.is_finite() && v > 0.0 => ((v * MICRO_USD_PER_USD as f64).round() as u64, false),
        _ => (0, false),
    }
}

pub fn parse_site_config_json(raw: &str) -> Option<SiteLimitsSnapshot> {
    let parsed: RawSiteConfig = serde_json::from_str(raw).ok()?;
    let limits = parsed.limits.as_ref();
    let mut saw_credit_field = false;
    let mut saw_usd_field = false;
    let tiers = parsed
        .tiers
        .into_iter()
        .map(|t| {
            let (five_h, h_is_cr) = resolve_budget_micro(
                t.five_hour_budget_credits,
                t.five_hour_budget_micro_usd,
                t.five_hour_budget_usd,
            );
            let (weekly, w_is_cr) = resolve_budget_micro(
                t.weekly_budget_credits,
                t.weekly_budget_micro_usd,
                t.weekly_budget_usd,
            );
            saw_credit_field |= h_is_cr || w_is_cr;
            saw_usd_field |= (!h_is_cr && (t.five_hour_budget_micro_usd.is_some() || t.five_hour_budget_usd.is_some()))
                || (!w_is_cr && (t.weekly_budget_micro_usd.is_some() || t.weekly_budget_usd.is_some()));
            TierInfo {
                level: t.level,
                name: t.name,
                rpm_limit: t.rpm_limit.unwrap_or(0),
                five_hour_budget_micro_usd: five_h,
                weekly_budget_micro_usd: weekly,
            }
        })
        .collect();
    let (five_hour_budget_micro_usd, weekly_budget_micro_usd) = if let Some(l) = limits {
        let (five_h, h_is_cr) = resolve_budget_micro(
            l.five_hour_budget_credits,
            l.five_hour_budget_micro_usd,
            l.five_hour_budget_usd,
        );
        let (weekly, w_is_cr) = resolve_budget_micro(
            l.weekly_budget_credits,
            l.weekly_budget_micro_usd,
            l.weekly_budget_usd,
        );
        saw_credit_field |= h_is_cr || w_is_cr;
        saw_usd_field |= (!h_is_cr && (l.five_hour_budget_micro_usd.is_some() || l.five_hour_budget_usd.is_some()))
            || (!w_is_cr && (l.weekly_budget_micro_usd.is_some() || l.weekly_budget_usd.is_some()));
        (five_h, weekly)
    } else {
        (0, 0)
    };
    let budget_units = if saw_credit_field || parsed.credits_per_reference_usd.is_some() {
        BudgetUnits::Credits
    } else if saw_usd_field {
        BudgetUnits::ReferenceUsd
    } else {
        BudgetUnits::Unknown
    };
    let models = parsed
        .models
        .into_iter()
        .map(|m| {
            model_meta_from_raw(
                m.id,
                m.display_name,
                m.description,
                m.pricing.as_deref(),
                m.max_output_tokens,
                m.min_level,
                budget_units,
            )
        })
        .collect();
    Some(SiteLimitsSnapshot {
        rpm_limit: limits.and_then(|l| l.rpm).unwrap_or(0),
        five_hour_budget_micro_usd,
        weekly_budget_micro_usd,
        credits_per_reference_usd: parsed.credits_per_reference_usd,
        budget_units,
        tiers,
        models,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawGatewayStatus {
    overall: String,
    overall_label: Option<String>,
    sla24h: Option<f64>,
    #[serde(default)]
    services: Vec<RawServiceStatus>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawServiceStatus {
    id: String,
    status: String,
    status_label: Option<String>,
    avg_latency_ms24h: Option<u64>,
}

pub fn parse_gateway_status_json(raw: &str) -> Option<GatewayStatusSnapshot> {
    let parsed: RawGatewayStatus = serde_json::from_str(raw).ok()?;
    let services = parsed
        .services
        .into_iter()
        .map(|s| ServiceStatus {
            id: s.id,
            status_label: s.status_label.unwrap_or_else(|| s.status.clone()),
            status: s.status,
            avg_latency_ms_24h: s.avg_latency_ms24h,
        })
        .collect();
    Some(GatewayStatusSnapshot {
        overall_label: parsed.overall_label.unwrap_or_else(|| parsed.overall.clone()),
        overall: parsed.overall,
        sla_24h: parsed.sla24h,
        services,
    })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawTierField {
    Object(RawQuotaTier),
    Name(String),
}


#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawQuotaRemaining {
    five_hour_budget_micro_credits: Option<u64>,
    five_hour_budget_micro_usd: Option<u64>,
    #[serde(alias = "fiveHourMicroUsd")]
    five_hour_micro_usd: Option<u64>,
    weekly_budget_micro_credits: Option<u64>,
    weekly_budget_micro_usd: Option<u64>,
    #[serde(alias = "weeklyMicroUsd")]
    weekly_micro_usd: Option<u64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawResetAt {
    Epoch(i64),
    Iso(String),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawQuotaReset {
    weekly_reset_epoch: Option<i64>,
    daily_reset_epoch: Option<i64>,
    weekly_reset_at: Option<RawResetAt>,
    daily_reset_at: Option<RawResetAt>,
    five_hour_retry_after_sec: Option<u64>,
}

fn parse_reset_timestamp(epoch: Option<i64>, at: Option<&RawResetAt>) -> Option<i64> {
    if let Some(ts) = epoch {
        return Some(ts);
    }
    match at? {
        RawResetAt::Epoch(ts) => Some(*ts),
        RawResetAt::Iso(raw) => parse_rfc3339_utc_secs(raw),
    }
}

fn parse_rfc3339_utc_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    let core = trimmed.strip_suffix('Z').or_else(|| trimmed.strip_suffix('z'))?;
    let (date, time) = core.split_once('T')?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let time_main = time.split('.').next()?;
    let mut t = time_main.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let min: i64 = t.next()?.parse().ok()?;
    let sec: i64 = t.next()?.parse().ok()?;
    if t.next().is_some() || hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }
    // Howard Hinnant's civil_from_days inverted (proleptic Gregorian to Unix days).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * DAY_SECS + hour * 3_600 + min * 60 + sec)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawServerQuotaRoot {
    object: Option<String>,
    scope: Option<String>,
    key: Option<RawQuotaKey>,
    tier: Option<RawTierField>,
    level: Option<u32>,
    rpm_limit: Option<u32>,
    limits: Option<RawQuotaLimits>,
    usage: Option<RawQuotaUsage>,
    remaining: Option<RawQuotaRemaining>,
    reset: Option<RawQuotaReset>,
    #[serde(default)]
    models: Vec<Box<RawValue>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawQuotaKey {
    limits: Option<RawQuotaLimits>,
    usage: Option<RawQuotaUsage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawQuotaTier {
    level: Option<u32>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawQuotaLimits {
    rpm: Option<u32>,
    rpm_limit: Option<u32>,
    five_hour_budget_micro_credits: Option<u64>,
    five_hour_budget_credits: Option<f64>,
    five_hour_budget_micro_usd: Option<u64>,
    weekly_budget_micro_credits: Option<u64>,
    weekly_budget_credits: Option<f64>,
    weekly_budget_micro_usd: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawQuotaUsage {
    today_requests: Option<u64>,
    today_tokens: Option<u64>,
    five_hour_cost_micro_credits: Option<u64>,
    five_hour_cost_micro_usd: Option<u64>,
    five_hour_retry_after_sec: Option<u64>,
    week_cost_micro_credits: Option<u64>,
    week_cost_micro_usd: Option<u64>,
}

/// Parses `{ key: { limits, usage }, tier }`, `{ limits, usage, tier }`, or full `hubneuro.usage`.
pub fn parse_server_quota_json(raw: &str) -> Option<ServerQuotaSnapshot> {
    let parsed: RawServerQuotaRoot = serde_json::from_str(raw).ok()?;
    let limits = parsed
        .key
        .as_ref()
        .and_then(|k| k.limits.as_ref())
        .or(parsed.limits.as_ref())?;
    let usage = parsed
        .key
        .as_ref()
        .and_then(|k| k.usage.as_ref())
        .or(parsed.usage.as_ref())?;

    let (five_hour_limit, _) = resolve_budget_micro(
        limits.five_hour_budget_credits,
        limits
            .five_hour_budget_micro_credits
            .or(limits.five_hour_budget_micro_usd),
        None,
    );
    let (week_limit, _) = resolve_budget_micro(
        limits.weekly_budget_credits,
        limits
            .weekly_budget_micro_credits
            .or(limits.weekly_budget_micro_usd),
        None,
    );
    if five_hour_limit == 0 && week_limit == 0 && usage.today_requests.is_none() {
        return None;
    }

    let (tier_name, tier_level) = match parsed.tier {
        Some(RawTierField::Object(t)) => (t.name, t.level.or(parsed.level)),
        Some(RawTierField::Name(name)) => (Some(name), parsed.level),
        None => (None, parsed.level),
    };

    let five_hour_remaining_micro_usd = parsed.remaining.as_ref().and_then(|r| {
        r.five_hour_budget_micro_credits
            .or(r.five_hour_budget_micro_usd)
            .or(r.five_hour_micro_usd)
    });
    let week_remaining_micro_usd = parsed.remaining.as_ref().and_then(|r| {
        r.weekly_budget_micro_credits
            .or(r.weekly_budget_micro_usd)
            .or(r.weekly_micro_usd)
    });
    let weekly_reset_at = parsed
        .reset
        .as_ref()
        .and_then(|r| parse_reset_timestamp(r.weekly_reset_epoch, r.weekly_reset_at.as_ref()));
    let daily_reset_at = parsed
        .reset
        .as_ref()
        .and_then(|r| parse_reset_timestamp(r.daily_reset_epoch, r.daily_reset_at.as_ref()));
    let five_hour_retry_after_secs = parsed
        .reset
        .as_ref()
        .and_then(|r| r.five_hour_retry_after_sec)
        .or(usage.five_hour_retry_after_sec)
        .unwrap_or(0);
    let has_credit_fields = limits.five_hour_budget_micro_credits.is_some()
        || limits.five_hour_budget_credits.is_some()
        || limits.weekly_budget_micro_credits.is_some()
        || limits.weekly_budget_credits.is_some()
        || usage.five_hour_cost_micro_credits.is_some()
        || usage.week_cost_micro_credits.is_some()
        || parsed.remaining.as_ref().is_some_and(|r| {
            r.five_hour_budget_micro_credits.is_some() || r.weekly_budget_micro_credits.is_some()
        });
    let model_units = if parsed.object.as_deref() == Some("hubneuro.usage") || has_credit_fields {
        BudgetUnits::Credits
    } else {
        BudgetUnits::ReferenceUsd
    };
    let mut allowed_models = Vec::with_capacity(parsed.models.len());
    let mut models = Vec::new();
    for entry in parsed.models {
        if let Ok(id) = serde_json::from_str::<String>(entry.get()) {
            allowed_models.push(id);
            continue;
        }
        if let Ok(m) = serde_json::from_str::<RawSiteModel>(entry.get()) {
            allowed_models.push(m.id.clone());
            models.push(model_meta_from_raw(
                m.id,
                m.display_name,
                m.description,
                m.pricing.as_deref(),
                m.max_output_tokens,
                m.min_level,
                model_units,
            ));
        }
    }

    Some(ServerQuotaSnapshot {
        scope: parsed.scope,
        tier_name,
        tier_level,
        rpm_limit: limits
            .rpm
            .or(limits.rpm_limit)
            .or(parsed.rpm_limit)
            .unwrap_or(0),
        five_hour_used_micro_usd: usage
            .five_hour_cost_micro_credits
            .or(usage.five_hour_cost_micro_usd)
            .unwrap_or(0),
        five_hour_limit_micro_usd: five_hour_limit,
        five_hour_remaining_micro_usd,
        five_hour_retry_after_secs,
        week_used_micro_usd: usage
            .week_cost_micro_credits
            .or(usage.week_cost_micro_usd)
            .unwrap_or(0),
        week_limit_micro_usd: week_limit,
        week_remaining_micro_usd,
        weekly_reset_at,
        daily_reset_at,
        allowed_models,
        models,
        today_requests: usage.today_requests.unwrap_or(0),
        today_tokens: usage.today_tokens.unwrap_or(0),
    })
}

/// Estimates cost in microUSD using exact model pricing and cached prompt tokens.
pub fn estimate_cost_micro_usd(usage: Usage, pricing: &ModelPricing) -> u64 {
    let cached = usage.cached_tokens.min(usage.prompt_tokens) as f64;
    let uncached_prompt = usage.prompt_tokens.saturating_sub(usage.cached_tokens) as f64;
    let completion = usage.completion_tokens as f64;
    // Pricing is USD per 1M tokens, which equals microUSD per single token.
    let micro = uncached_prompt * pricing.input_usd_per_1m
        + cached * pricing.cached_input_usd_per_1m
        + completion * pricing.output_usd_per_1m;
    if micro.is_finite() && micro > 0.0 {
        micro.round() as u64
    } else {
        0
    }
}

/// Unix timestamp of the start of the current UTC day (`00:00 UTC`).
pub fn start_of_utc_day_secs(now_secs: i64) -> i64 {
    now_secs.div_euclid(DAY_SECS) * DAY_SECS
}

/// Unix timestamp of the start of the current UTC week (Monday `00:00 UTC`).
pub fn start_of_utc_week_secs(now_secs: i64) -> i64 {
    let day = now_secs.div_euclid(DAY_SECS);
    // 1970-01-01 was Thursday (index 3 when Monday = 0).
    let days_since_monday = (day + 3).rem_euclid(7);
    (day - days_since_monday) * DAY_SECS
}

/// Unix timestamp of the next Monday `00:00 UTC` (gateway weekly reset boundary).
pub fn next_monday_utc_secs(now_secs: i64) -> i64 {
    start_of_utc_week_secs(now_secs) + 7 * DAY_SECS
}

/// Formats microUSD cleanly (`$0.00`, `$0.18`, `$1.00`, `$4.82`).
pub fn format_usd(micro_usd: u64) -> String {
    let cents = (micro_usd.saturating_add(5_000)) / 10_000;
    format!("${}.{:02}", cents / 100, cents % 100)
}

/// Formats HubNeuro bonus credits stored in micro-units (`100 кр. = $1`):
/// `0 кр.`, `0.4 кр.`, `18.5 кр.`, `200 кр.`, `1 000 кр.`.
pub fn format_credits(micro_credits: u64) -> String {
    if micro_credits == 0 {
        return "0 кр.".to_owned();
    }
    if micro_credits >= 100 * MICRO_USD_PER_USD {
        let whole = (micro_credits.saturating_add(MICRO_USD_PER_USD / 2)) / MICRO_USD_PER_USD;
        return format!("{} кр.", group_thousands(whole));
    }
    let tenths = (micro_credits.saturating_add(50_000)) / 100_000;
    if tenths == 0 {
        return "<0.1 кр.".to_owned();
    }
    let whole = tenths / 10;
    let frac = tenths % 10;
    if frac == 0 {
        format!("{whole} кр.")
    } else {
        format!("{whole}.{frac} кр.")
    }
}

/// Formats a per-1M token credit rate concisely (`30`, `120`, `0.6`).
pub fn format_credit_rate(rate: f64) -> String {
    if !rate.is_finite() || rate <= 0.0 {
        return "0".to_owned();
    }
    let rounded_tenth = (rate * 10.0).round() / 10.0;
    if (rounded_tenth.fract()).abs() < 1e-6 {
        format!("{}", rounded_tenth as u64)
    } else {
        format!("{rounded_tenth:.1}")
    }
}

fn group_thousands(value: u64) -> String {
    let raw = value.to_string();
    let mut out = String::with_capacity(raw.len() + raw.len() / 3);
    for (idx, ch) in raw.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(' ');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

/// Formats remaining countdown seconds concisely in Russian (`5д 4ч`, `1ч 34м`, `12м`).
pub fn format_reset_countdown_ru(seconds_left: i64) -> String {
    if seconds_left <= 60 {
        return "скоро".to_owned();
    }
    let total_mins = (seconds_left + 59) / 60;
    let days = total_mins / (24 * 60);
    let hours = (total_mins % (24 * 60)) / 60;
    let mins = total_mins % 60;
    if days > 0 {
        format!("{days}д {hours}ч")
    } else if hours > 0 {
        if mins == 0 {
            format!("{hours}ч")
        } else {
            format!("{hours}ч {mins}м")
        }
    } else {
        format!("{mins}м")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_live_site_config_and_gateway_status() {
        // Matches live GET /site/config contract (e335418 / fd6f1f6): budgets are already in credits.
        let cfg = r#"{
            "creditsPerReferenceUsd": 100,
            "limits":{"rpm":20,"fiveHourBudgetUsd":200,"weeklyBudgetUsd":1000,"fiveHourBudgetCredits":200,"weeklyBudgetCredits":1000},
            "tiers":[
                {"level":1,"name":"Старт","rpmLimit":20,"fiveHourBudgetUsd":200,"weeklyBudgetUsd":1000,"fiveHourBudgetCredits":200,"weeklyBudgetCredits":1000},
                {"level":2,"name":"Про","rpmLimit":30,"fiveHourBudgetUsd":800,"weeklyBudgetUsd":3000,"fiveHourBudgetCredits":800,"weeklyBudgetCredits":3000},
                {"level":3,"name":"Макс","rpmLimit":60,"fiveHourBudgetUsd":2400,"weeklyBudgetUsd":10000,"fiveHourBudgetCredits":2400,"weeklyBudgetCredits":10000}
            ],
            "models":[
                {"id":"deepseek","displayName":"DeepSeek V4.1","description":"Код и задачи","pricing":{"inputUsdPer1M":30,"outputUsdPer1M":120,"cachedInputUsdPer1M":0.6},"maxOutputTokens":8192,"minLevel":1},
                {"id":"glm","displayName":"GLM 5.4","description":"Анализ","pricing":{"inputUsdPer1M":140,"outputUsdPer1M":440,"cachedInputUsdPer1M":26},"maxOutputTokens":8192,"minLevel":3}
            ]
        }"#;
        let parsed = parse_site_config_json(cfg).unwrap();
        assert_eq!(parsed.credits_per_reference_usd, Some(100));
        assert_eq!(parsed.budget_units, BudgetUnits::Credits);
        assert_eq!(parsed.five_hour_budget_micro_usd, 200_000_000);
        assert_eq!(parsed.weekly_budget_micro_usd, 1_000_000_000);
        assert_eq!(parsed.tiers.len(), 3);
        assert_eq!(parsed.tiers[0].five_hour_budget_micro_usd, 200_000_000);
        assert_eq!(parsed.tiers[0].weekly_budget_micro_usd, 1_000_000_000);
        assert_eq!(parsed.tiers[1].five_hour_budget_micro_usd, 800_000_000);
        assert_eq!(parsed.tiers[1].weekly_budget_micro_usd, 3_000_000_000);
        assert_eq!(parsed.tiers[2].five_hour_budget_micro_usd, 2_400_000_000);
        assert_eq!(parsed.tiers[2].weekly_budget_micro_usd, 10_000_000_000);
        assert_eq!(format_credits(parsed.five_hour_budget_micro_usd), "200 кр.");
        assert_eq!(format_credits(parsed.weekly_budget_micro_usd), "1 000 кр.");
        assert_eq!(parsed.models[0].id, "deepseek");
        assert_eq!(parsed.models[0].display_name, "DeepSeek V4.1");

        // Explicit *BudgetCredits take priority over stale legacy *BudgetUsd without x100 multiplication.
        let priority_cfg = r#"{
            "creditsPerReferenceUsd": 100,
            "limits":{"rpm":20,"fiveHourBudgetUsd":2,"weeklyBudgetUsd":10,"fiveHourBudgetCredits":200,"weeklyBudgetCredits":1000},
            "tiers":[],
            "models":[]
        }"#;
        let priority = parse_site_config_json(priority_cfg).unwrap();
        assert_eq!(priority.five_hour_budget_micro_usd, 200_000_000);
        assert_eq!(priority.weekly_budget_micro_usd, 1_000_000_000);

        let status = r#"{"overall":"operational","overallLabel":"работает","sla24h":99.5,"services":[{"id":"deepseek","status":"operational","statusLabel":"работает","avgLatencyMs24h":1200}]}"#;
        let st = parse_gateway_status_json(status).unwrap();
        assert_eq!(st.overall_label, "работает");
        assert_eq!(st.services[0].avg_latency_ms_24h, Some(1200));
    }

    #[test]
    fn live_site_config_models_use_credit_cards_without_hundred_multiplier() {
        let cfg = r#"{
            "creditsPerReferenceUsd": 100,
            "limits":{"rpm":20,"fiveHourBudgetCredits":200,"weeklyBudgetCredits":1000},
            "tiers":[],
            "models":[
                {"id":"deepseek","pricing":{"inputUsdPer1M":30,"outputUsdPer1M":120,"cachedInputUsdPer1M":0.6}},
                {"id":"glm","pricing":{"inputUsdPer1M":140,"outputUsdPer1M":440,"cachedInputUsdPer1M":26}}
            ]
        }"#;
        let parsed = parse_site_config_json(cfg).expect("live config");
        assert_eq!(parsed.budget_units, BudgetUnits::Credits);
        assert_eq!(
            parsed.models[0].exact_rate,
            Some(RateCard::Credits(Rates::unscaled(
                MicroCredits(30_000_000),
                MicroCredits(600_000),
                MicroCredits(120_000_000),
            )))
        );
        assert_eq!(
            parsed.models[1].exact_rate,
            Some(RateCard::Credits(Rates::unscaled(
                MicroCredits(140_000_000),
                MicroCredits(26_000_000),
                MicroCredits(440_000_000),
            )))
        );
        let deepseek = parsed.models[0].pricing.as_ref().expect("legacy pricing");
        assert_eq!(deepseek.input_usd_per_1m, 30.0);
        assert_eq!(deepseek.cached_input_usd_per_1m, 0.6);
    }

    #[test]
    fn hubneuro_credit_usage_reads_credit_fields_and_credit_rates() {
        let raw = r#"{
            "object": "hubneuro.usage",
            "scope": "account",
            "key": {
                "limits": {"rpm": 30, "fiveHourBudgetMicroCredits": 4000000000, "weeklyBudgetMicroCredits": 15000000000},
                "usage": {"todayRequests": 9, "todayTokens": 25000, "fiveHourCostMicroCredits": 500000000, "weekCostMicroCredits": 1200000000}
            },
            "remaining": {"fiveHourBudgetMicroCredits": 3500000000, "weeklyBudgetMicroCredits": 13800000000},
            "models": [
                {"id": "deepseek", "pricing": {"inputUsdPer1M": 30, "outputUsdPer1M": 120, "cachedInputUsdPer1M": 0.6}}
            ]
        }"#;
        let q = parse_server_quota_json(raw).expect("credit usage");
        assert_eq!(q.five_hour_used_micro_usd, 500_000_000);
        assert_eq!(q.week_used_micro_usd, 1_200_000_000);
        assert_eq!(q.five_hour_limit_micro_usd, 4_000_000_000);
        assert_eq!(q.week_limit_micro_usd, 15_000_000_000);
        assert_eq!(q.five_hour_remaining_micro_usd, Some(3_500_000_000));
        assert_eq!(q.week_remaining_micro_usd, Some(13_800_000_000));
        assert_eq!(
            q.models[0].exact_rate,
            Some(RateCard::Credits(Rates::unscaled(
                MicroCredits(30_000_000),
                MicroCredits(600_000),
                MicroCredits(120_000_000),
            )))
        );
    }

    #[test]
    fn legacy_usd_usage_without_credit_fields_stays_usd() {
        let raw = r#"{
            "object": "usage",
            "limits": {"rpm": 20, "fiveHourBudgetMicroUsd": 1000000, "weeklyBudgetMicroUsd": 5000000},
            "usage": {"todayRequests": 2, "todayTokens": 10, "fiveHourCostMicroUsd": 180000, "weekCostMicroUsd": 920000},
            "models": [
                {"id": "legacy", "pricing": {"inputUsdPer1M": 0.3, "outputUsdPer1M": 1.2, "cachedInputUsdPer1M": 0.006}}
            ]
        }"#;
        let q = parse_server_quota_json(raw).expect("legacy usage");
        assert_eq!(q.five_hour_used_micro_usd, 180_000);
        assert_eq!(q.week_used_micro_usd, 920_000);
        assert_eq!(
            q.models[0].exact_rate,
            Some(RateCard::Usd(Rates::unscaled(
                MicroUsd(300_000),
                MicroUsd(6_000),
                MicroUsd(1_200_000),
            )))
        );
    }

    #[test]
    fn live_credit_pricing_has_no_double_hundred_multiplication() {
        let deepseek = ModelPricing {
            input_usd_per_1m: 30.0,
            output_usd_per_1m: 120.0,
            cached_input_usd_per_1m: 0.6,
        };
        let usage = Usage {
            prompt_tokens: 10_000,
            completion_tokens: 1_000,
            total_tokens: 11_000,
            cached_tokens: 8_000,
            prompt_cache_hit_tokens: 8_000,
        };
        // 2_000*30 + 8_000*0.6 + 1_000*120 = 60_000 + 4_800 + 120_000 = 184_800 microcredits.
        assert_eq!(estimate_cost_micro_usd(usage, &deepseek), 184_800);
        // 100 credits = $1 reference -> $2 corresponds to 200 cr. (200_000_000 microcredits).
        assert_eq!(format_credits(200_000_000), "200 кр.");
    }

    #[test]
    fn parses_nested_and_flat_server_quota() {
        let nested = r#"{
            "key":{"limits":{"rpm":20,"fiveHourBudgetMicroUsd":1000000,"weeklyBudgetMicroUsd":5000000},"usage":{"todayRequests":12,"todayTokens":45000,"fiveHourCostMicroUsd":180000,"fiveHourRetryAfterSec":0,"weekCostMicroUsd":920000}},
            "tier":{"level":1,"name":"Старт"}
        }"#;
        let q = parse_server_quota_json(nested).unwrap();
        assert_eq!(q.tier_name.as_deref(), Some("Старт"));
        assert_eq!(q.five_hour_used_micro_usd, 180_000);
        assert_eq!(q.week_limit_micro_usd, 5_000_000);
        assert_eq!(q.today_requests, 12);

        let full = r#"{
            "object": "hubneuro.usage",
            "scope": "account",
            "key": {"limits": {"rpm": 30, "fiveHourBudgetMicroUsd": 4000000, "weeklyBudgetMicroUsd": 15000000}, "usage": {"todayRequests": 9, "todayTokens": 25000, "fiveHourCostMicroUsd": 500000, "weekCostMicroUsd": 1200000}},
            "tier": {"level": 2, "name": "Про"},
            "remaining": {"fiveHourBudgetMicroUsd": 3500000, "weeklyBudgetMicroUsd": 13800000},
            "reset": {"weeklyResetAt": 1798502400, "dailyResetAt": 1798329600, "fiveHourRetryAfterSec": 420},
            "models": [{"id": "deepseek"}, "glm"]
        }"#;
        let f = parse_server_quota_json(full).unwrap();
        assert_eq!(f.scope.as_deref(), Some("account"));
        assert_eq!(f.tier_level, Some(2));
        assert_eq!(f.five_hour_remaining_micro_usd, Some(3_500_000));
        assert_eq!(f.week_remaining_micro_usd, Some(13_800_000));
        assert_eq!(f.weekly_reset_at, Some(1_798_502_400));
        assert_eq!(f.daily_reset_at, Some(1_798_329_600));
        assert_eq!(f.five_hour_retry_after_secs, 420);
        assert_eq!(f.allowed_models, vec!["deepseek", "glm"]);
    }

    #[test]
    fn parses_quota_response_headers() {
        let mut headers = HeaderMap::new();
        assert!(parse_quota_headers(&headers).is_none());
        headers.insert("x-ratelimit-limit-requests", "20".parse().unwrap());
        headers.insert("x-ratelimit-remaining-requests", "17".parse().unwrap());
        headers.insert("x-hubneuro-5h-limit-microusd", "1000000".parse().unwrap());
        headers.insert("x-hubneuro-5h-remaining-microusd", "820000".parse().unwrap());
        headers.insert("x-hubneuro-weekly-limit-microusd", "5000000".parse().unwrap());
        headers.insert("x-hubneuro-weekly-remaining-microusd", "4080000".parse().unwrap());
        let parsed = parse_quota_headers(&headers).unwrap();
        assert_eq!(parsed.limit_requests, Some(20));
        assert_eq!(parsed.remaining_requests, Some(17));
        assert_eq!(parsed.five_hour_remaining_micro_usd, Some(820_000));
        assert_eq!(parsed.weekly_remaining_micro_usd, Some(4_080_000));
    }

    #[test]
    fn cost_estimation_honors_cached_tokens() {
        let pricing = ModelPricing {
            input_usd_per_1m: 0.3,
            output_usd_per_1m: 1.2,
            cached_input_usd_per_1m: 0.006,
        };
        let usage = Usage {
            prompt_tokens: 10_000,
            completion_tokens: 1_000,
            total_tokens: 11_000,
            cached_tokens: 8_000,
            prompt_cache_hit_tokens: 8_000,
        };
        // 2000 * 0.3 + 8000 * 0.006 + 1000 * 1.2 = 600 + 48 + 1200 = 1848 microUSD
        assert_eq!(estimate_cost_micro_usd(usage, &pricing), 1_848);
    }

    #[test]
    fn utc_week_and_formatting_helpers_are_accurate() {
        // 2026-12-25 12:00:00 UTC is a Friday.
        let friday = 1_798_200_000i64;
        let week_start = start_of_utc_week_secs(friday);
        let next_monday = next_monday_utc_secs(friday);
        assert_eq!(next_monday - week_start, 7 * DAY_SECS);
        assert!(week_start <= friday && friday < next_monday);
        assert_eq!((week_start / DAY_SECS + 3).rem_euclid(7), 0);

        assert_eq!(format_usd(0), "$0.00");
        assert_eq!(format_usd(180_000), "$0.18");
        assert_eq!(format_usd(1_000_000), "$1.00");
        assert_eq!(format_credits(0), "0 кр.");
        assert_eq!(format_credits(400_000), "0.4 кр.");
        assert_eq!(format_credits(18_500_000), "18.5 кр.");
        assert_eq!(format_credits(200_000_000), "200 кр.");
        assert_eq!(format_credits(1_000_000_000), "1 000 кр.");
        assert_eq!(format_credits(10_000_000_000), "10 000 кр.");
        assert_eq!(format_credit_rate(30.0), "30");
        assert_eq!(format_credit_rate(0.6), "0.6");
        assert_eq!(format_reset_countdown_ru(30), "скоро");
        assert_eq!(format_reset_countdown_ru(3 * 3600 + 12 * 60), "3ч 12м");
        assert_eq!(format_reset_countdown_ru(5 * DAY_SECS + 4 * 3600), "5д 4ч");
    }

    #[test]
    fn apply_headers_updates_remaining_and_used_balances() {
        let mut snapshot = LiveQuotaSnapshot::default();
        snapshot.apply_headers(QuotaHeaders {
            limit_requests: Some(20),
            remaining_requests: Some(18),
            five_hour_limit_micro_usd: Some(200_000_000),
            five_hour_remaining_micro_usd: Some(140_000_000),
            weekly_limit_micro_usd: Some(1_000_000_000),
            weekly_remaining_micro_usd: Some(900_000_000),
        });
        let server = snapshot.server_quota.expect("server quota initialized");
        assert_eq!(server.rpm_limit, 20);
        assert_eq!(server.five_hour_limit_micro_usd, 200_000_000);
        assert_eq!(server.five_hour_remaining_micro_usd, Some(140_000_000));
        assert_eq!(server.five_hour_used_micro_usd, 60_000_000);
        assert_eq!(server.week_used_micro_usd, 100_000_000);
    }

    #[test]
    fn rate_object_preserves_exact_decimal_digits_without_f64_rounding() {
        let raw = serde_json::value::RawValue::from_string(
            r#"{"unit":"usd_per_1m","value":1.00000000000000001}"#.to_owned(),
        )
        .expect("raw");
        let rate = parse_decimal_rate(&raw).expect("exact rate");
        assert_eq!(rate.coefficient, 100_000_000_000_000_001u128);
        assert_eq!(rate.exponent10, -17);
    }
}
