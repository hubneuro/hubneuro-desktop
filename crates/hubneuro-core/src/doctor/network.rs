//! Consent-gated staged network diagnostics (`Phase 13E`).
//!
//! Runs strictly on explicit user opt-in (`hub doctor --network` or UI button
//! showing the target origin). Issues only a single bounded `GET /models` check
//! with redirects disabled, zero cookies, zero `POST` chat calls, `10s` total
//! timeout, and a `32 KiB` body cap. Redacts queries, headers, IPs, paths, raw
//! HTML bodies, and certificate IDs.

use std::time::Duration;

use futures_util::StreamExt as _;
use reqwest::header::CONTENT_TYPE;
use url::Url;

use crate::doctor::{CheckStatus, DoctorCheck};
use crate::protocol::Api;
use crate::protocol::errors::{PrefixAnalyzer, PrefixDecision};
use crate::tools::Cancellation;

pub const MAX_PROBE_BODY_BYTES: usize = 32 * 1024;
pub const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Explicit user consent token binding a network probe to one displayed origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeConsent {
    approved_origin: String,
}

impl ProbeConsent {
    /// Creates consent after the caller explicitly showed `origin` to the user.
    pub fn for_origin(origin: impl Into<String>) -> Option<Self> {
        let normalized = canonical_probe_origin(&origin.into())?;
        Some(Self {
            approved_origin: normalized,
        })
    }

    pub fn approved_origin(&self) -> &str {
        &self.approved_origin
    }
}

/// Parameters for one consent-gated diagnostic probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbePlan {
    pub origin: String,
    pub route: Api,
    pub timeout: Duration,
}

fn canonical_probe_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme();
    let host = parsed.host_str()?;
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
    if scheme != "https" && !(scheme == "http" && loopback) {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Probes connectivity layers with strict caps, zero redirects, zero cookies,
/// zero auth credentials, and zero `POST` calls.
pub async fn diagnose_route(
    plan: &ProbePlan,
    consent: &ProbeConsent,
    stop: &Cancellation,
) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    let Some(origin) = canonical_probe_origin(&plan.origin) else {
        checks.push(DoctorCheck::new_public(
            "network_route",
            CheckStatus::Fail,
            "invalid_origin",
            "Адрес шлюза небезопасен или некорректен (нужен HTTPS или локальный loopback без пароля и query).",
            None,
        ));
        return checks;
    };
    if origin != consent.approved_origin {
        checks.push(DoctorCheck::new_public(
            "network_route",
            CheckStatus::Fail,
            "consent_mismatch",
            "Подтверждение не совпадает с целевым адресом проверки. Запрос не отправлялся.",
            None,
        ));
        return checks;
    }

    if stop.is_cancelled() {
        checks.push(DoctorCheck::new_public(
            "network_route",
            CheckStatus::Skipped,
            "cancelled",
            "Проверка соединения отменена до отправки запроса.",
            None,
        ));
        return checks;
    }

    let timeout = plan.timeout.min(MAX_PROBE_TIMEOUT).max(Duration::from_millis(100));
    let client = match reqwest::Client::builder()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .user_agent(concat!("HubNeuro-Desktop/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            checks.push(DoctorCheck::new_public(
                "network_route",
                CheckStatus::Fail,
                "tls_untrusted",
                "Не удалось инициализировать безопасный HTTP/TLS клиент.",
                None,
            ));
            return checks;
        }
    };

    let endpoint = format!("{origin}/models");
    let response = tokio::select! {
        biased;
        _ = stop.cancelled() => {
            checks.push(DoctorCheck::new_public(
                "network_route",
                CheckStatus::Skipped,
                "cancelled",
                "Проверка соединения отменена.",
                None,
            ));
            return checks;
        }
        res = client.get(&endpoint).send() => match res {
            Ok(resp) => resp,
            Err(err) => {
                checks.push(classify_transport_error(&err));
                return checks;
            }
        }
    };

    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    if status == 407 {
        checks.push(DoctorCheck::new_public(
            "network_route",
            CheckStatus::Warn,
            "proxy_auth_required",
            "Прокси требует авторизацию (HTTP 407). Проверьте настройки прокси в системе.",
            None,
        ));
        return checks;
    }

    let body_read = read_bounded_body(response, MAX_PROBE_BODY_BYTES, stop).await;
    let (body, truncated) = match body_read {
        BoundedBodyRead::Complete { body, truncated } => (body, truncated),
        BoundedBodyRead::Cancelled => {
            checks.push(DoctorCheck::new_public(
                "network_route",
                CheckStatus::Skipped,
                "cancelled",
                "Чтение диагностического ответа прервано.",
                None,
            ));
            return checks;
        }
        BoundedBodyRead::ReadFailed => {
            checks.push(body_read_failed_check());
            return checks;
        }
    };

    checks.push(classify_probe_response(
        status,
        content_type.as_deref(),
        &body,
        truncated,
    ));
    checks
}

enum BoundedBodyRead {
    Complete { body: Vec<u8>, truncated: bool },
    Cancelled,
    ReadFailed,
}

/// Fail check returned when the response stream breaks before a complete body.
pub fn body_read_failed_check() -> DoctorCheck {
    DoctorCheck::new_public(
        "network_route",
        CheckStatus::Fail,
        "body_read_failed",
        "Не удалось полностью прочитать ответ сервера; диагностический JSON не проверялся.",
        None,
    )
}

async fn read_bounded_body(
    response: reqwest::Response,
    cap: usize,
    stop: &Cancellation,
) -> BoundedBodyRead {
    let mut out = Vec::with_capacity(cap.min(4096));
    let mut stream = response.bytes_stream();
    let mut truncated = false;
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return BoundedBodyRead::Cancelled,
            item = stream.next() => match item {
                Some(Ok(chunk)) => {
                    let remaining = cap.saturating_sub(out.len());
                    if chunk.len() > remaining {
                        out.extend_from_slice(&chunk[..remaining]);
                        truncated = true;
                        break;
                    }
                    out.extend_from_slice(&chunk);
                }
                Some(Err(_)) => return BoundedBodyRead::ReadFailed,
                None => break,
            }
        }
    }
    BoundedBodyRead::Complete { body: out, truncated }
}

fn classify_transport_error(err: &reqwest::Error) -> DoctorCheck {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("dns") || msg.contains("resolve") || msg.contains("lookup") {
        DoctorCheck::new_public(
            "network_route",
            CheckStatus::Fail,
            "dns_failed",
            "Не удалось разрешить имя сервера (DNS). Проверьте интернет или VPN/прокси.",
            None,
        )
    } else if msg.contains("certificate") || msg.contains("tls") || msg.contains("ssl") {
        DoctorCheck::new_public(
            "network_route",
            CheckStatus::Fail,
            "tls_untrusted",
            "Ошибка проверки TLS-сертификата. Возможно вмешательство прокси или неверная дата системы.",
            None,
        )
    } else if msg.contains("proxy") || msg.contains("407") {
        DoctorCheck::new_public(
            "network_route",
            CheckStatus::Warn,
            "proxy_auth_required",
            "Прокси отклонил соединение или требует авторизацию.",
            None,
        )
    } else {
        DoctorCheck::new_public(
            "network_route",
            CheckStatus::Fail,
            "connect_failed",
            "Не удалось установить соединение с сервером (таймаут или отказ подключения).",
            None,
        )
    }
}

/// Redacted check returned when a user-supplied probe origin fails URL validation.
pub fn invalid_origin_check() -> DoctorCheck {
    DoctorCheck::new_public(
        "network_route",
        CheckStatus::Fail,
        "invalid_origin",
        "Адрес шлюза небезопасен или некорректен (нужен HTTPS или локальный loopback без пароля и query).",
        None,
    )
}

/// Pure classifier kept testable without network access.
pub fn classify_probe_response(
    status: u16,
    content_type: Option<&str>,
    body: &[u8],
    truncated: bool,
) -> DoctorCheck {
    let mut analyzer = PrefixAnalyzer::new(content_type);
    if matches!(analyzer.feed(body), PrefixDecision::Html)
        || (body.is_empty() && analyzer.decision() == PrefixDecision::Html)
    {
        return DoctorCheck::new_public(
            "network_route",
            CheckStatus::Fail,
            "html_instead_of_json",
            "Вместо JSON API получена веб-страница (возможно прокси, портал входа или фильтр). Тело страницы скрыто.",
            None,
        );
    }

    if status == 401 || status == 403 {
        if truncated {
            return DoctorCheck::new_public(
                "network_route",
                CheckStatus::Warn,
                "invalid_json",
                "Ответ превысил безопасный лимит 32 КиБ и был усечён; полный ответ не проверялся.",
                None,
            );
        }
        return DoctorCheck::new_public(
            "network_route",
            CheckStatus::Pass,
            "api_reachable_auth_required",
            "Сервер доступен по HTTP, но для этого маршрута требуется ключ (валидность ключа не проверялась).",
            None,
        );
    }

    if !(200..300).contains(&status) {
        return DoctorCheck::new_public(
            "network_route",
            CheckStatus::Warn,
            "http_unexpected_status",
            format!("Сервер ответил статусом HTTP {status}. Проверьте адрес маршрута."),
            None,
        );
    }

    if truncated {
        return DoctorCheck::new_public(
            "network_route",
            CheckStatus::Warn,
            "invalid_json",
            "Ответ превысил безопасный лимит 32 КиБ и был усечён; полный JSON не проверялся.",
            None,
        );
    }

    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(_) => DoctorCheck::new_public(
            "network_route",
            CheckStatus::Pass,
            "api_reachable_json",
            "Сервер доступен и вернул корректный JSON.",
            None,
        ),
        Err(_) => DoctorCheck::new_public(
            "network_route",
            CheckStatus::Fail,
            "invalid_json",
            "Сервер ответил успешным статусом, но тело не является корректным JSON.",
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_response_detected_without_leaking_body() {
        let html = b"\xef\xbb\xbf<!doctype html><html><body>SECRET_PORTAL_TOKEN</body></html>";
        let check = classify_probe_response(200, Some("text/plain"), html, false);
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(check.code, "html_instead_of_json");
        assert!(!check.message_ru.contains("SECRET_PORTAL_TOKEN"));
        assert!(!check.message_ru.to_ascii_lowercase().contains("<html"));
    }

    #[test]
    fn auth_status_and_truncated_json_classified_honestly() {
        let auth = classify_probe_response(401, Some("application/json"), br#"{"error":{}}"#, false);
        assert_eq!(auth.status, CheckStatus::Pass);
        assert_eq!(auth.code, "api_reachable_auth_required");

        let ok = classify_probe_response(200, Some("application/json"), br#"{"data":[]}"#, false);
        assert_eq!(ok.status, CheckStatus::Pass);
        assert_eq!(ok.code, "api_reachable_json");

        let trunc = classify_probe_response(200, Some("application/json"), br#"{"data":["#, true);
        assert_eq!(trunc.status, CheckStatus::Warn);
        assert_eq!(trunc.code, "invalid_json");

        let valid_prefix_trunc =
            classify_probe_response(200, Some("application/json"), br#"{"data":[]}"#, true);
        assert_eq!(valid_prefix_trunc.status, CheckStatus::Warn);
        assert_ne!(valid_prefix_trunc.code, "api_reachable_json");

        let failed_read = body_read_failed_check();
        assert_eq!(failed_read.status, CheckStatus::Fail);
        assert_eq!(failed_read.code, "body_read_failed");
    }

    #[test]
    fn consent_rejects_query_credentials_and_plain_http_remote() {
        assert!(ProbeConsent::for_origin("https://api.example.com/v1?key=abc").is_none());
        assert!(ProbeConsent::for_origin("http://api.example.com/v1").is_none());
        assert!(ProbeConsent::for_origin("https://user:pass@api.example.com/v1").is_none());
        assert!(ProbeConsent::for_origin("http://127.0.0.1:8080/v1").is_some());
    }
}
