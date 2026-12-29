//! Service error classification and honest Retry-After semantics.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

/// Upper bound on response prefix inspected for HTML/service markers.
pub const MAX_INSPECT_BYTES: usize = 2 * 1024;
/// Upper bound on a complete JSON error body inspected for `error.code` / `code`.
pub const MAX_ERROR_JSON_BYTES: usize = 64 * 1024;
/// Explicit server wait above this threshold pauses the turn instead of spinning.
pub const PAUSE_RETRY_THRESHOLD: Duration = Duration::from_secs(30);

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Distinct service-level failure codes returned by compatible gateways.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceCode {
    QueueFull,
    Paused,
    ClientNotAllowed,
    InvalidPrompt,
    ContextTooLong,
    HtmlInsteadOfApi,
    Other,
}

impl ServiceCode {
    /// Generic HTTP 403 refusal without a more specific gateway code.
    ///
    /// Kept as an associated constant for compatibility with exhaustive matches
    /// over the existing variants; semantically identical to [`Self::Other`].
    #[allow(non_upper_case_globals)]
    pub const Forbidden: Self = Self::Other;
}

/// Result of reading a bounded error response body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrorBodyRead {
    /// Full bounded body bytes were read.
    Complete(Vec<u8>),
    /// Reader stopped at the configured bound before EOF.
    Truncated,
    /// Transport/read failed before any complete body was available.
    ReadError,
}

impl ErrorBodyRead {
    /// Returns the captured bytes only for a complete body.
    pub fn complete_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Complete(bytes) => Some(bytes.as_slice()),
            Self::Truncated | Self::ReadError => None,
        }
    }
}

/// Decision of the byte-level response prefix sniffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrefixDecision {
    /// More bytes are required to decide safely (including a split UTF-8 BOM).
    NeedMore,
    /// Response is an HTML page, never an API stream.
    Html,
    /// Response starts with a recognized API/SSE payload.
    Api,
    /// Response is neither recognized API/SSE nor HTML.
    Unrecognized,
}

const HTML_NEEDLES: [&[u8]; 2] = [b"<!doctype html", b"<html"];
const API_NEEDLES: [&[u8]; 5] = [b"data:", b"event:", b"id:", b"retry:", b":"];

/// Incremental byte-level prefix analyzer with split-BOM safety.
#[derive(Clone, Debug)]
pub struct PrefixSniffer {
    html_content_type: bool,
    prefix: Vec<u8>,
    decided: Option<PrefixDecision>,
}

/// Backwards/ergonomically named alias for [`PrefixSniffer`].
pub type PrefixAnalyzer = PrefixSniffer;

impl PrefixSniffer {
    /// Creates an analyzer for the given response content type.
    pub fn new(content_type: Option<&str>) -> Self {
        let html_content_type = content_type.is_some_and(is_html_content_type);
        Self {
            html_content_type,
            prefix: Vec::new(),
            decided: html_content_type.then_some(PrefixDecision::Html),
        }
    }

    /// Creates an analyzer with an explicit initial HTML content-type flag.
    pub fn from_html_mime(is_html: bool) -> Self {
        Self {
            html_content_type: is_html,
            prefix: Vec::new(),
            decided: is_html.then_some(PrefixDecision::Html),
        }
    }

    /// Feeds more body bytes; the decision never depends on chunk boundaries.
    pub fn feed(&mut self, chunk: &[u8]) -> PrefixDecision {
        if let Some(decision) = self.decided {
            return decision;
        }
        if self.prefix.len() < MAX_INSPECT_BYTES {
            let take = MAX_INSPECT_BYTES.saturating_sub(self.prefix.len());
            self.prefix.extend_from_slice(&chunk[..chunk.len().min(take)]);
        }
        let decision = analyze_prefix_bytes(
            self.html_content_type,
            &self.prefix,
            false,
        );
        if decision != PrefixDecision::NeedMore {
            self.decided = Some(decision);
        }
        decision
    }

    /// Finalizes an open prefix; unresolved ambiguity becomes [`PrefixDecision::Unrecognized`].
    pub fn finish(&mut self) -> PrefixDecision {
        if let Some(decision) = self.decided {
            return decision;
        }
        let decision = analyze_prefix_bytes(
            self.html_content_type,
            &self.prefix,
            true,
        );
        self.decided = Some(decision);
        decision
    }

    /// Last decision; unresolved input reports [`PrefixDecision::NeedMore`].
    pub fn decision(&self) -> PrefixDecision {
        self.decided.unwrap_or(PrefixDecision::NeedMore)
    }

    /// Raw bytes retained for a later handoff to the SSE decoder.
    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    /// Whether the content type alone already decided HTML.
    pub fn is_html_mime(&self) -> bool {
        self.html_content_type
    }
}

/// One-shot prefix analysis (not final): partial candidates report `NeedMore`.
pub fn analyze_prefix(content_type: Option<&str>, body_prefix: &[u8]) -> PrefixDecision {
    analyze_prefix_bytes(
        content_type.is_some_and(is_html_content_type),
        body_prefix,
        false,
    )
}

/// One-shot final prefix analysis: unresolved ambiguity becomes `Unrecognized`.
pub fn analyze_prefix_final(content_type: Option<&str>, body_prefix: &[u8]) -> PrefixDecision {
    analyze_prefix_bytes(
        content_type.is_some_and(is_html_content_type),
        body_prefix,
        true,
    )
}

fn is_html_content_type(content_type: &str) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    mime.eq_ignore_ascii_case("text/html")
}

fn analyze_prefix_bytes(
    html_content_type: bool,
    body_prefix: &[u8],
    final_chunk: bool,
) -> PrefixDecision {
    if html_content_type {
        return PrefixDecision::Html;
    }
    let prefix = &body_prefix[..body_prefix.len().min(MAX_INSPECT_BYTES)];
    if prefix.is_empty() {
        return if final_chunk {
            PrefixDecision::Unrecognized
        } else {
            PrefixDecision::NeedMore
        };
    }

    let stripped = if prefix.starts_with(&UTF8_BOM) {
        &prefix[UTF8_BOM.len()..]
    } else if prefix.len() < UTF8_BOM.len()
        && UTF8_BOM.starts_with(prefix)
    {
        return if final_chunk {
            PrefixDecision::Unrecognized
        } else {
            PrefixDecision::NeedMore
        };
    } else {
        prefix
    };

    let mut rest = stripped;
    while let Some((first, tail)) = rest.split_first() {
        if !first.is_ascii_whitespace() {
            break;
        }
        rest = tail;
    }
    if rest.is_empty() {
        return if final_chunk || prefix.len() >= MAX_INSPECT_BYTES {
            PrefixDecision::Unrecognized
        } else {
            PrefixDecision::NeedMore
        };
    }

    // HTML candidates are matched on raw bytes, case-insensitively, without UTF-8 loss.
    if HTML_NEEDLES
        .iter()
        .any(|needle| starts_with_ignore_ascii_case(rest, needle))
    {
        return PrefixDecision::Html;
    }
    if HTML_NEEDLES
        .iter()
        .any(|needle| is_ascii_prefix_of_ignore_case(rest, needle))
    {
        return if final_chunk || prefix.len() >= MAX_INSPECT_BYTES {
            PrefixDecision::Unrecognized
        } else {
            PrefixDecision::NeedMore
        };
    }

    if rest.first().is_some_and(|first| *first == b'{' || *first == b'[') {
        return PrefixDecision::Api;
    }
    if API_NEEDLES
        .iter()
        .any(|needle| starts_with_ignore_ascii_case(rest, needle))
    {
        return PrefixDecision::Api;
    }
    if API_NEEDLES
        .iter()
        .any(|needle| is_ascii_prefix_of_ignore_case(rest, needle))
    {
        return if final_chunk || prefix.len() >= MAX_INSPECT_BYTES {
            PrefixDecision::Unrecognized
        } else {
            PrefixDecision::NeedMore
        };
    }
    PrefixDecision::Unrecognized
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len()
        && haystack[..needle.len()]
            .iter()
            .zip(needle)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}

fn is_ascii_prefix_of_ignore_case(candidate: &[u8], needle: &[u8]) -> bool {
    candidate.len() < needle.len()
        && candidate
            .iter()
            .zip(needle)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}

/// Minimum server-mandated wait before the next request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryFloor {
    Absent,
    After(Duration),
    Manual,
}

/// Parses `Retry-After` (decimal seconds or IMF-fixdate HTTP-date) without shortening fairness.
///
/// `date` is the response `Date` header; when absent `now` is used. An invalid `Date`
/// forces [`RetryFloor::Manual`] instead of risking a shorter interval due to clock skew.
pub fn retry_floor(value: Option<&str>, date: Option<&str>, now: SystemTime) -> RetryFloor {
    let Some(raw) = value else {
        return RetryFloor::Absent;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return RetryFloor::Manual;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let Ok(secs) = trimmed.parse::<u64>() else {
            return RetryFloor::Manual;
        };
        let wait = Duration::from_secs(secs);
        if now.checked_add(wait).is_none() {
            return RetryFloor::Manual;
        }
        return RetryFloor::After(wait);
    }
    let Some(target_secs) = parse_imf_fixdate(trimmed) else {
        return RetryFloor::Manual;
    };
    let reference_secs = match date {
        Some(date_raw) => match parse_imf_fixdate(date_raw.trim()) {
            Some(secs) => secs,
            None => return RetryFloor::Manual,
        },
        None => match system_time_unix_secs(now) {
            Some(secs) => secs,
            None => return RetryFloor::Manual,
        },
    };
    match target_secs.checked_sub(reference_secs) {
        Some(delta) if delta > 0 => {
            let Ok(secs) = u64::try_from(delta) else {
                return RetryFloor::Manual;
            };
            let wait = Duration::from_secs(secs);
            if now.checked_add(wait).is_none() {
                return RetryFloor::Manual;
            }
            RetryFloor::After(wait)
        }
        Some(_) => RetryFloor::After(Duration::ZERO),
        None => RetryFloor::Manual,
    }
}

/// True when the bounded prefix or content type is an HTML page rather than API JSON.
pub fn looks_like_html(content_type: Option<&str>, body_prefix: &[u8]) -> bool {
    analyze_prefix_final(content_type, body_prefix) == PrefixDecision::Html
}

/// Classifies an error response using at most [`MAX_INSPECT_BYTES`] for HTML/plain-text
/// prefix detection and up to [`MAX_ERROR_JSON_BYTES`] for complete JSON error payloads.
///
/// JSON responses are classified strictly by exact `error.code` or `code` fields;
/// free-form `message` text is never pattern-matched for service markers.
pub fn classify_service_code(
    status: u16,
    content_type: Option<&str>,
    body_prefix: &[u8],
) -> ServiceCode {
    let sample = &body_prefix[..body_prefix.len().min(MAX_INSPECT_BYTES)];
    if looks_like_html(content_type, sample) {
        return ServiceCode::HtmlInsteadOfApi;
    }
    if body_prefix.len() <= MAX_ERROR_JSON_BYTES
        && let Ok(full_text) = std::str::from_utf8(body_prefix)
    {
        let full_trimmed = trim_bom_ws(full_text);
        if let Ok(value) = serde_json::from_str::<Value>(full_trimmed) {
            let service = json_service_code(&value);
            if service == ServiceCode::Other && status == 403 {
                return ServiceCode::Forbidden;
            }
            return service;
        }
    }
    let Ok(text) = std::str::from_utf8(sample) else {
        return if status == 403 {
            ServiceCode::Forbidden
        } else {
            ServiceCode::Other
        };
    };
    let trimmed = trim_bom_ws(text);
    let service = map_service_code(trimmed);
    if service == ServiceCode::Other && status == 403 {
        ServiceCode::Forbidden
    } else {
        service
    }
}

/// Classifies a bounded error body represented with its read completeness.
pub fn classify_error_body(status: u16, content_type: Option<&str>, body: &ErrorBodyRead) -> ServiceCode {
    match body {
        ErrorBodyRead::Complete(bytes) => classify_service_code(status, content_type, bytes),
        ErrorBodyRead::Truncated | ErrorBodyRead::ReadError => {
            if status == 403 {
                ServiceCode::Forbidden
            } else {
                ServiceCode::Other
            }
        }
    }
}

fn trim_bom_ws(raw: &str) -> &str {
    let mut current = raw;
    loop {
        let next = current.trim_start();
        let next = next.strip_prefix('\u{feff}').unwrap_or(next);
        let next = next.trim_start();
        if next.len() == current.len() {
            return next;
        }
        current = next;
    }
}

fn json_service_code(value: &Value) -> ServiceCode {
    if let Some(raw) = value
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_str)
    {
        return map_service_code(raw);
    }
    if let Some(raw) = value.get("code").and_then(Value::as_str) {
        return map_service_code(raw);
    }
    if let Some(raw) = value.as_str() {
        return map_service_code(raw);
    }
    ServiceCode::Other
}

fn map_service_code(raw: &str) -> ServiceCode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "gateway_queue_full" | "gateway_concurrency_limit" => ServiceCode::QueueFull,
        "service_paused" => ServiceCode::Paused,
        "client_not_allowed" => ServiceCode::ClientNotAllowed,
        "invalid_prompt" => ServiceCode::InvalidPrompt,
        "context_length_exceeded" => ServiceCode::ContextTooLong,
        _ => ServiceCode::Other,
    }
}

/// Returns a pause duration when an explicit wait exceeds 30s or remaining turn deadline.
pub fn should_pause_retry(
    floor: RetryFloor,
    deadline_left: Option<Duration>,
) -> Option<Duration> {
    match floor {
        RetryFloor::After(wait) => {
            if wait > PAUSE_RETRY_THRESHOLD || deadline_left.is_some_and(|left| wait > left) {
                Some(wait)
            } else {
                None
            }
        }
        RetryFloor::Absent | RetryFloor::Manual => None,
    }
}

fn parse_imf_fixdate(raw: &str) -> Option<i64> {
    let mut parts = raw.split_ascii_whitespace();
    let weekday = parts.next()?;
    let day = parts.next()?;
    let month = parts.next()?;
    let year = parts.next()?;
    let time = parts.next()?;
    let zone = parts.next()?;
    if parts.next().is_some() || !zone.eq_ignore_ascii_case("GMT") {
        return None;
    }
    let weekday = parse_weekday(weekday)?;
    let day = parse_two_digits(day)?;
    let month = parse_month(month)?;
    let year = parse_year(year)?;
    let (hour, minute, second) = parse_time(time)?;
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }
    let unix_days = days_from_civil(year, month, day);
    if unix_days.rem_euclid(7).checked_add(4)? % 7 != weekday {
        return None;
    }
    let seconds = unix_days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?;
    Some(seconds)
}

fn parse_weekday(raw: &str) -> Option<i64> {
    let [a, b, c, comma] = raw.as_bytes() else {
        return None;
    };
    if *comma != b',' {
        return None;
    }
    match (a.to_ascii_lowercase(), b.to_ascii_lowercase(), c.to_ascii_lowercase()) {
        (b's', b'u', b'n') => Some(0),
        (b'm', b'o', b'n') => Some(1),
        (b't', b'u', b'e') => Some(2),
        (b'w', b'e', b'd') => Some(3),
        (b't', b'h', b'u') => Some(4),
        (b'f', b'r', b'i') => Some(5),
        (b's', b'a', b't') => Some(6),
        _ => None,
    }
}

fn parse_month(raw: &str) -> Option<i64> {
    match raw.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn parse_two_digits(raw: &str) -> Option<i64> {
    if raw.len() != 2 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<i64>().ok()
}

fn parse_year(raw: &str) -> Option<i64> {
    if raw.len() != 4 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<i64>().ok()
}

fn parse_time(raw: &str) -> Option<(i64, i64, i64)> {
    let bytes = raw.as_bytes();
    if bytes.len() != 8 || bytes[2] != b':' || bytes[5] != b':' {
        return None;
    }
    if !bytes
        .iter()
        .enumerate()
        .all(|(idx, byte)| matches!(idx, 2 | 5) || byte.is_ascii_digit())
    {
        return None;
    }
    let hour = i64::from(bytes[0] - b'0') * 10 + i64::from(bytes[1] - b'0');
    let minute = i64::from(bytes[3] - b'0') * 10 + i64::from(bytes[4] - b'0');
    let second = i64::from(bytes[6] - b'0') * 10 + i64::from(bytes[7] - b'0');
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some((hour, minute, second))
}

fn days_in_month(year: i64, month: i64) -> Option<i64> {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if leap { 29 } else { 28 }),
        _ => None,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let adjusted_month = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * adjusted_month + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn system_time_unix_secs(now: SystemTime) -> Option<i64> {
    match now.duration_since(UNIX_EPOCH) {
        Ok(delta) => i64::try_from(delta.as_secs()).ok(),
        Err(err) => {
            let delta = err.duration();
            let secs = i64::try_from(delta.as_secs()).ok()?;
            Some(-secs - i64::from(delta.subsec_nanos() > 0))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_floor_parses_decimal_and_limits_overflow() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert_eq!(retry_floor(None, None, now), RetryFloor::Absent);
        assert_eq!(retry_floor(Some(""), None, now), RetryFloor::Manual);
        assert_eq!(retry_floor(Some("   "), None, now), RetryFloor::Manual);
        assert_eq!(
            retry_floor(Some("10, 20"), None, now),
            RetryFloor::Manual
        );
        assert_eq!(
            retry_floor(Some("0"), None, now),
            RetryFloor::After(Duration::ZERO)
        );
        assert_eq!(
            retry_floor(Some("2280"), None, now),
            RetryFloor::After(Duration::from_secs(2280))
        );
        assert_eq!(
            retry_floor(Some("-1"), None, now),
            RetryFloor::Manual
        );
        assert_eq!(
            retry_floor(Some("18446744073709551616"), None, now),
            RetryFloor::Manual
        );
        assert_eq!(
            retry_floor(Some("18446744073709551615"), None, now),
            RetryFloor::Manual
        );
        assert_eq!(
            retry_floor(Some("not-a-retry-after"), None, now),
            RetryFloor::Manual
        );
        assert_eq!(
            retry_floor(Some("Mon, 06 Nov 1994 08:49:37 GMT, Tue, 07 Nov 1994 08:49:37 GMT"), None, now),
            RetryFloor::Manual
        );
        assert_eq!(
            retry_floor(Some("Sun, 06 Nov 1994 08:49:3\u{00e9} GMT"), None, now),
            RetryFloor::Manual
        );
    }

    #[test]
    fn retry_floor_http_date_uses_date_header_or_now_and_rejects_bad_date() {
        let now = UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(
            retry_floor(
                Some("Sun, 06 Nov 1994 08:49:37 GMT"),
                Some("Sun, 06 Nov 1994 08:49:00 GMT"),
                now
            ),
            RetryFloor::After(Duration::from_secs(37))
        );
        assert_eq!(
            retry_floor(
                Some("Thu, 01 Jan 1970 00:00:37 GMT"),
                None,
                UNIX_EPOCH
            ),
            RetryFloor::After(Duration::from_secs(37))
        );
        // Invalid Date header -> Manual, never shortened relative to now.
        assert_eq!(
            retry_floor(
                Some("Sun, 06 Nov 1994 08:49:37 GMT"),
                Some("not-a-date"),
                now
            ),
            RetryFloor::Manual
        );
        // Contradictory weekday / malformed calendar date -> Manual.
        assert_eq!(
            retry_floor(Some("Mon, 06 Nov 1994 08:49:37 GMT"), None, now),
            RetryFloor::Manual
        );
        assert_eq!(
            retry_floor(Some("Sun, 31 Feb 1994 08:49:37 GMT"), None, now),
            RetryFloor::Manual
        );
        // Past date means immediate retry is allowed.
        assert_eq!(
            retry_floor(
                Some("Sun, 06 Nov 1994 08:49:00 GMT"),
                Some("Sun, 06 Nov 1994 08:49:37 GMT"),
                now
            ),
            RetryFloor::After(Duration::ZERO)
        );
    }

    #[test]
    fn html_is_detected_at_any_status_and_service_codes_are_distinct() {
        assert_eq!(
            classify_service_code(200, Some("text/html; charset=utf-8"), b"{}"),
            ServiceCode::HtmlInsteadOfApi
        );
        assert_eq!(
            classify_service_code(403, None, b"  <!DOCTYPE html><html>blocked</html>"),
            ServiceCode::HtmlInsteadOfApi
        );
        assert_eq!(
            classify_service_code(200, None, b"<!doctype html><html>"),
            ServiceCode::HtmlInsteadOfApi
        );
        assert_eq!(
            classify_service_code(
                200,
                None,
                "\u{feff}  <!doctype html><html></html>".as_bytes()
            ),
            ServiceCode::HtmlInsteadOfApi
        );
        assert_eq!(
            classify_service_code(429, Some("application/json"), br#"{"error":{"code":"gateway_queue_full","message":"service_paused"}}"#),
            ServiceCode::QueueFull
        );
        assert_eq!(
            classify_service_code(429, Some("application/json"), br#"{"code":"gateway_queue_full"}"#),
            ServiceCode::QueueFull
        );
        assert_eq!(
            classify_service_code(503, Some("application/json"), br#"{"error":{"code":"service_paused"}}"#),
            ServiceCode::Paused
        );
        // Free-form message text must not be pattern-matched as a service code.
        assert_eq!(
            classify_service_code(503, Some("application/json"), br#"{"error":{"message":"service_paused"}}"#),
            ServiceCode::Other
        );
        assert_eq!(
            classify_service_code(503, Some("text/htmlx"), b"<html>"),
            ServiceCode::HtmlInsteadOfApi
        );
        assert_eq!(
            classify_service_code(503, None, b"gateway_concurrency_limit"),
            ServiceCode::QueueFull
        );
        assert_eq!(
            classify_service_code(503, None, b"service_paused"),
            ServiceCode::Paused
        );
        assert_eq!(
            classify_service_code(403, None, b"client_not_allowed"),
            ServiceCode::ClientNotAllowed
        );
        assert_eq!(
            classify_service_code(400, None, b"invalid_prompt"),
            ServiceCode::InvalidPrompt
        );
        assert_eq!(
            classify_service_code(400, None, b"context_length_exceeded"),
            ServiceCode::ContextTooLong
        );
        assert_eq!(
            classify_service_code(500, Some("application/json"), b"{}"),
            ServiceCode::Other
        );
    }

    #[test]
    fn pause_policy_uses_threshold_and_deadline() {
        assert_eq!(
            should_pause_retry(RetryFloor::After(Duration::from_secs(31)), None),
            Some(Duration::from_secs(31))
        );
        assert_eq!(
            should_pause_retry(RetryFloor::After(Duration::from_secs(30)), None),
            None
        );
        assert_eq!(
            should_pause_retry(
                RetryFloor::After(Duration::from_secs(10)),
                Some(Duration::from_secs(5))
            ),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            should_pause_retry(
                RetryFloor::After(Duration::from_secs(10)),
                Some(Duration::from_secs(10))
            ),
            None
        );
        assert_eq!(should_pause_retry(RetryFloor::Absent, None), None);
        assert_eq!(should_pause_retry(RetryFloor::Manual, None), None);
    }
}
