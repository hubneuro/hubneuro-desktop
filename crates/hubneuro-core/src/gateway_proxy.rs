//! Secret-isolating local HTTP/1.1 proxy with streaming SSE forwarding.
//!
//! Binds strictly to `127.0.0.1:0`, authenticates external runtime requests with
//! an ephemeral 256-bit Bearer token compared in constant time, injects the real
//! upstream API key solely on outbound requests, and never returns raw upstream
//! error bodies.

use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::StreamExt;
use reqwest::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use url::{Host, Url};

use crate::config::SecretString;
use crate::ledger::{Actual, ChargeId, Owner, Tokens, UsageLedger};
use crate::quota::{QuotaHeaders, parse_quota_headers};
use crate::tools::Cancellation;

pub const PROXY_MAX_HEADER_BYTES: usize = 16 * 1024;
pub const PROXY_MAX_HEADERS: usize = 32;
pub const PROXY_MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
pub const PROXY_MAX_CONCURRENT: usize = 4;
pub const PROXY_HEADER_TIMEOUT_SECS: u64 = 5;

const PROXY_TOKEN_BYTES: usize = 32;
const USAGE_TAIL_BYTES: usize = 8 * 1024;
static NEXT_PROXY_TURN: AtomicU64 = AtomicU64::new(1);

/// Configuration for one per-session [`GatewayProxy`].
#[derive(Clone)]
pub struct GatewayProxyConfig {
    pub upstream_base_url: String,
    pub api_key: SecretString,
    pub one_time_token: bool,
    pub ledger: Option<UsageLedger<Tokens>>,
    /// Explicit escape hatch strictly for local loopback integration tests.
    pub allow_insecure_upstream_for_test: bool,
}

impl fmt::Debug for GatewayProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayProxyConfig")
            .field("upstream_base_url", &self.upstream_base_url)
            .field("api_key", &self.api_key)
            .field("one_time_token", &self.one_time_token)
            .field("has_ledger", &self.ledger.is_some())
            .field(
                "allow_insecure_upstream_for_test",
                &self.allow_insecure_upstream_for_test,
            )
            .finish()
    }
}

/// Typed errors returned when initializing [`GatewayProxy`].
/// Never embeds raw API keys or upstream response bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GatewayProxyError {
    #[error("некорректный адрес upstream-сервера")]
    InvalidUpstreamUrl,
    #[error("для upstream разрешён только HTTPS")]
    InsecureUpstreamBlocked,
    #[error("адрес upstream не должен содержать логин или пароль")]
    CredentialsInUrl,
    #[error("не удалось сгенерировать одноразовый токен прокси")]
    EntropyFailed,
    #[error("не удалось запустить локальный прокси: {0}")]
    BindFailed(String),
    #[error("не удалось создать HTTP-клиент прокси")]
    ClientInitFailed,
}

/// Live handle returned by [`GatewayProxy::start`].
pub struct GatewayProxyHandle {
    pub bind_addr: SocketAddr,
    /// Loopback origin URL (`http://127.0.0.1:<port>`).
    pub base_url: String,
    /// Ephemeral 256-bit Bearer token masked from `Debug`/`Display`.
    pub token: SecretString,
    pub shutdown: Cancellation,
    pub observed_headers: Arc<Mutex<Vec<QuotaHeaders>>>,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for GatewayProxyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayProxyHandle")
            .field("bind_addr", &self.bind_addr)
            .field("base_url", &self.base_url)
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

impl GatewayProxyHandle {
    pub fn last_quota_headers(&self) -> Option<QuotaHeaders> {
        self.observed_headers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .last()
            .copied()
    }

    /// Cancels the proxy accept loop and waits briefly for cleanup.
    pub async fn stop(mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }
}

impl Drop for GatewayProxyHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

struct ProxyState {
    expected_host: String,
    token: SecretString,
    one_time_token: bool,
    token_consumed: AtomicBool,
    upstream_origin: String,
    api_key: SecretString,
    client: reqwest::Client,
    ledger: Option<UsageLedger<Tokens>>,
    proxy_turn: u64,
    next_request_seq: AtomicU64,
    observed_headers: Arc<Mutex<Vec<QuotaHeaders>>>,
    shutdown: Cancellation,
    semaphore: Arc<Semaphore>,
}

/// Local loopback HTTP/1.1 proxy isolating the real API key from external runtimes.
pub struct GatewayProxy;

impl GatewayProxy {
    /// Starts the local proxy bound to `127.0.0.1:0`.
    pub async fn start(
        config: GatewayProxyConfig,
        cancellation: Cancellation,
    ) -> Result<GatewayProxyHandle, GatewayProxyError> {
        let upstream_origin = validate_and_normalize_upstream(
            &config.upstream_base_url,
            config.allow_insecure_upstream_for_test,
        )?;
        let mut raw_token = [0u8; PROXY_TOKEN_BYTES];
        getrandom::getrandom(&mut raw_token).map_err(|_| GatewayProxyError::EntropyFailed)?;
        let token_str = URL_SAFE_NO_PAD.encode(raw_token);
        let token = SecretString::new(token_str);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|err| GatewayProxyError::BindFailed(err.to_string()))?;
        let bind_addr = listener
            .local_addr()
            .map_err(|err| GatewayProxyError::BindFailed(err.to_string()))?;
        let base_url = format!("http://127.0.0.1:{}", bind_addr.port());
        let expected_host = format!("127.0.0.1:{}", bind_addr.port());

        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| GatewayProxyError::ClientInitFailed)?;

        let observed_headers = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::new(ProxyState {
            expected_host,
            token: token.clone(),
            one_time_token: config.one_time_token,
            token_consumed: AtomicBool::new(false),
            upstream_origin,
            api_key: config.api_key,
            client,
            ledger: config.ledger,
            proxy_turn: NEXT_PROXY_TURN.fetch_add(1, Ordering::Relaxed),
            next_request_seq: AtomicU64::new(1),
            observed_headers: Arc::clone(&observed_headers),
            shutdown: cancellation.clone(),
            semaphore: Arc::new(Semaphore::new(PROXY_MAX_CONCURRENT)),
        });

        let task = tokio::spawn(run_accept_loop(listener, state));
        Ok(GatewayProxyHandle {
            bind_addr,
            base_url,
            token,
            shutdown: cancellation,
            observed_headers,
            task: Some(task),
        })
    }
}

fn validate_and_normalize_upstream(
    raw: &str,
    allow_insecure_for_test: bool,
) -> Result<String, GatewayProxyError> {
    let parsed = Url::parse(raw.trim()).map_err(|_| GatewayProxyError::InvalidUpstreamUrl)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GatewayProxyError::CredentialsInUrl);
    }
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_for_test && is_loopback_url(&parsed) => {}
        _ => return Err(GatewayProxyError::InsecureUpstreamBlocked),
    }
    let mut normalized = parsed.as_str().trim_end_matches('/').to_owned();
    if let Some(stripped) = normalized.strip_suffix("/v1") {
        normalized = stripped.trim_end_matches('/').to_owned();
    }
    Ok(normalized)
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

async fn run_accept_loop(listener: TcpListener, state: Arc<ProxyState>) {
    loop {
        let accepted = tokio::select! {
            biased;
            _ = wait_for_cancel(&state.shutdown) => break,
            res = listener.accept() => res,
        };
        let Ok((stream, _addr)) = accepted else {
            continue;
        };
        let permit = match Arc::clone(&state.semaphore).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let mut stream = stream;
                let _ = write_json_error(
                    &mut stream,
                    429,
                    "Too Many Requests",
                    "too_many_connections",
                    "Превышено число одновременных запросов к прокси.",
                    &[],
                )
                .await;
                continue;
            }
        };
        let conn_state = Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_connection(stream, conn_state).await;
        });
    }
}

async fn handle_connection(mut stream: TcpStream, state: Arc<ProxyState>) -> std::io::Result<()> {
    let header_deadline = tokio::time::Instant::now() + Duration::from_secs(PROXY_HEADER_TIMEOUT_SECS);
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= PROXY_MAX_HEADER_BYTES {
            write_json_error(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "headers_too_large",
                "Заголовки запроса превышают допустимый размер.",
                &[],
            )
            .await?;
            return Ok(());
        }
        let mut chunk = [0u8; 2048];
        let n = tokio::select! {
            biased;
            _ = wait_for_cancel(&state.shutdown) => return Ok(()),
            _ = tokio::time::sleep_until(header_deadline) => {
                let _ = write_json_error(
                    &mut stream,
                    408,
                    "Request Timeout",
                    "header_timeout",
                    "Превышено время ожидания заголовков запроса.",
                    &[],
                ).await;
                return Ok(());
            }
            res = stream.read(&mut chunk) => res?,
        };
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    if header_end > PROXY_MAX_HEADER_BYTES {
        write_json_error(
            &mut stream,
            431,
            "Request Header Fields Too Large",
            "headers_too_large",
            "Заголовки запроса превышают допустимый размер.",
            &[],
        )
        .await?;
        return Ok(());
    }

    let head_bytes = &buf[..header_end];
    let already_read_body = buf[header_end..].to_vec();

    let mut headers = [httparse::EMPTY_HEADER; PROXY_MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    let parsed_status = match req.parse(head_bytes) {
        Ok(httparse::Status::Complete(len)) if len == header_end => Ok(()),
        Ok(_) | Err(_) => Err(()),
    };
    if parsed_status.is_err() || req.version != Some(1) {
        write_json_error(
            &mut stream,
            400,
            "Bad Request",
            "invalid_http_request",
            "Некорректный HTTP/1.1 запрос.",
            &[],
        )
        .await?;
        return Ok(());
    }

    let method = req.method.unwrap_or("");
    let path = req.path.unwrap_or("");

    // Reject absolute-form URIs, queries, fragments, or whitespace.
    if !path.starts_with('/')
        || path.contains('?')
        || path.contains('#')
        || path.bytes().any(|b| b.is_ascii_whitespace() || b < 0x21)
    {
        write_json_error(
            &mut stream,
            400,
            "Bad Request",
            "invalid_path",
            "Недопустимый путь запроса.",
            &[],
        )
        .await?;
        return Ok(());
    }

    let route = match (method, path) {
        ("GET", "/v1/models") => ProxyRoute::Models,
        ("POST", "/v1/chat/completions") => ProxyRoute::ChatCompletions,
        (_, "/v1/models") | (_, "/v1/chat/completions") => {
            write_json_error(
                &mut stream,
                405,
                "Method Not Allowed",
                "method_not_allowed",
                "HTTP-метод не разрешён для этого маршрута.",
                &[],
            )
            .await?;
            return Ok(());
        }
        _ => {
            write_json_error(
                &mut stream,
                404,
                "Not Found",
                "route_not_allowed",
                "Маршрут не поддерживается локальным прокси.",
                &[],
            )
            .await?;
            return Ok(());
        }
    };

    let mut host_header: Option<&str> = None;
    let mut auth_header: Option<&str> = None;
    let mut content_length_header: Option<&str> = None;

    for header in req.headers.iter() {
        let name = header.name;
        let Ok(value) = std::str::from_utf8(header.value) else {
            write_json_error(
                &mut stream,
                400,
                "Bad Request",
                "invalid_header",
                "Некорректная кодировка заголовка.",
                &[],
            )
            .await?;
            return Ok(());
        };
        if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("expect")
            || name.eq_ignore_ascii_case("upgrade")
            || name.eq_ignore_ascii_case("origin")
        {
            write_json_error(
                &mut stream,
                400,
                "Bad Request",
                "forbidden_header",
                "Запрос содержит запрещённый заголовок.",
                &[],
            )
            .await?;
            return Ok(());
        }
        if name.eq_ignore_ascii_case("host") {
            if host_header.replace(value.trim()).is_some() {
                write_json_error(
                    &mut stream,
                    400,
                    "Bad Request",
                    "duplicate_host",
                    "Повторяющийся заголовок Host запрещён.",
                    &[],
                )
                .await?;
                return Ok(());
            }
        } else if name.eq_ignore_ascii_case("authorization") {
            if auth_header.replace(value.trim()).is_some() {
                write_json_error(
                    &mut stream,
                    400,
                    "Bad Request",
                    "duplicate_authorization",
                    "Повторяющийся заголовок Authorization запрещён.",
                    &[],
                )
                .await?;
                return Ok(());
            }
        } else if name.eq_ignore_ascii_case("content-length")
            && content_length_header.replace(value.trim()).is_some()
        {
            write_json_error(
                &mut stream,
                400,
                "Bad Request",
                "duplicate_content_length",
                "Повторяющийся заголовок Content-Length запрещён.",
                &[],
            )
            .await?;
            return Ok(());
        }
    }

    if host_header != Some(state.expected_host.as_str()) {
        write_json_error(
            &mut stream,
            403,
            "Forbidden",
            "invalid_host",
            "Недопустимый заголовок Host.",
            &[],
        )
        .await?;
        return Ok(());
    }

    // Authenticate Bearer token BEFORE reading the request body.
    if !authorize_request(auth_header, &state) {
        write_json_error(
            &mut stream,
            401,
            "Unauthorized",
            "unauthorized",
            "Неверный или уже использованный токен локального прокси.",
            &[],
        )
        .await?;
        return Ok(());
    }

    let mut estimated_prompt: u64 = 0;
    let mut req_max_tokens: u64 = 0;
    let body = match route {
        ProxyRoute::Models => {
            if let Some(cl) = content_length_header
                && cl.parse::<usize>().ok() != Some(0)
            {
                write_json_error(
                    &mut stream,
                    400,
                    "Bad Request",
                    "unexpected_body",
                    "GET /v1/models не принимает тело запроса.",
                    &[],
                )
                .await?;
                return Ok(());
            }
            if !already_read_body.is_empty() {
                write_json_error(
                    &mut stream,
                    400,
                    "Bad Request",
                    "unexpected_body",
                    "GET /v1/models не принимает тело запроса.",
                    &[],
                )
                .await?;
                return Ok(());
            }
            None
        }
        ProxyRoute::ChatCompletions => {
            let Some(cl_raw) = content_length_header else {
                write_json_error(
                    &mut stream,
                    411,
                    "Length Required",
                    "content_length_required",
                    "Требуется заголовок Content-Length.",
                    &[],
                )
                .await?;
                return Ok(());
            };
            let Ok(content_length) = cl_raw.parse::<usize>() else {
                write_json_error(
                    &mut stream,
                    400,
                    "Bad Request",
                    "invalid_content_length",
                    "Некорректное значение Content-Length.",
                    &[],
                )
                .await?;
                return Ok(());
            };
            if content_length > PROXY_MAX_BODY_BYTES {
                write_json_error(
                    &mut stream,
                    413,
                    "Payload Too Large",
                    "body_too_large",
                    "Тело запроса превышает допустимый размер 8 МиБ.",
                    &[],
                )
                .await?;
                return Ok(());
            }
            let Some(mut body_bytes) = read_exact_body(
                &mut stream,
                already_read_body,
                content_length,
                &state.shutdown,
            )
            .await?
            else {
                return Ok(());
            };
            if body_bytes.len() > content_length {
                body_bytes.truncate(content_length);
            }
            let mut parsed: serde_json::Value = match serde_json::from_slice(&body_bytes) {
                Ok(val) => val,
                Err(_) => {
                    write_json_error(
                        &mut stream,
                        400,
                        "Bad Request",
                        "invalid_json",
                        "Тело запроса должно быть корректным JSON.",
                        &[],
                    )
                    .await?;
                    return Ok(());
                }
            };
            estimated_prompt = (body_bytes.len() as u64 / 4).max(16);
            req_max_tokens = parsed
                .get("max_tokens")
                .or_else(|| parsed.get("max_completion_tokens"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(1024)
                .min(u64::from(crate::governor::MAX_GATEWAY_OUTPUT_TOKENS));
            // Reserve atomically before mutating `max_tokens` so concurrent requests cannot
            // both observe the same remaining balance snapshot.
            let mut reserved_budget = req_max_tokens;
            if let Some(ledger) = &state.ledger {
                let remaining = ledger.snapshot().remaining().0;
                if remaining <= estimated_prompt {
                    write_json_error(
                        &mut stream,
                        429,
                        "Too Many Requests",
                        "budget_exhausted",
                        "Локальный бюджет задачи исчерпан.",
                        &[],
                    )
                    .await?;
                    return Ok(());
                }
                reserved_budget = req_max_tokens.min(remaining.saturating_sub(estimated_prompt));
            }
            req_max_tokens = reserved_budget;
            let effective_body = if let Some(obj) = parsed.as_object_mut() {
                obj.remove("max_completion_tokens");
                obj.insert("n".to_owned(), serde_json::json!(1));
                obj.insert("max_tokens".to_owned(), serde_json::json!(req_max_tokens));
                serde_json::to_vec(&parsed).unwrap_or(body_bytes)
            } else {
                body_bytes
            };
            Some(effective_body)
        }
    };

    let mut reservation = match (&state.ledger, route) {
        (Some(ledger), ProxyRoute::ChatCompletions) => {
            let reserve_tokens = estimated_prompt.saturating_add(req_max_tokens).max(1);
            let seq = state.next_request_seq.fetch_add(1, Ordering::Relaxed);
            let charge_id = ChargeId::new(state.proxy_turn, seq, 2);
            match ledger.reserve(Owner::Root, Tokens(reserve_tokens), charge_id) {
                Ok(res) => Some(res),
                Err(_) => {
                    write_json_error(
                        &mut stream,
                        429,
                        "Too Many Requests",
                        "budget_exhausted",
                        "Локальный бюджет задачи исчерпан.",
                        &[],
                    )
                    .await?;
                    return Ok(());
                }
            }
        }
        _ => None,
    };

    let upstream_url = format!("{}{path}", state.upstream_origin);
    let mut auth_val = match HeaderValue::from_str(&format!(
        "Bearer {}",
        state.api_key.expose_secret()
    )) {
        Ok(val) => val,
        Err(_) => {
            if let Some(res) = reservation.take() {
                let _ = res.cancel();
            }
            write_json_error(
                &mut stream,
                500,
                "Internal Server Error",
                "proxy_config_error",
                "Ключ доступа содержит недопустимые символы.",
                &[],
            )
            .await?;
            return Ok(());
        }
    };
    auth_val.set_sensitive(true);

    let builder = match (route, body) {
        (ProxyRoute::Models, _) => state
            .client
            .get(&upstream_url)
            .header(AUTHORIZATION, auth_val)
            .header(ACCEPT_ENCODING, "identity"),
        (ProxyRoute::ChatCompletions, Some(bytes)) => state
            .client
            .post(&upstream_url)
            .header(AUTHORIZATION, auth_val)
            .header(ACCEPT_ENCODING, "identity")
            .header(CONTENT_TYPE, "application/json")
            .body(bytes),
        (ProxyRoute::ChatCompletions, None) => {
            if let Some(res) = reservation.take() {
                let _ = res.cancel();
            }
            return Ok(());
        }
    };

    if let Some(res) = reservation.as_mut() {
        let _ = res.mark_sent();
    }

    let upstream_resp = tokio::select! {
        biased;
        _ = wait_for_cancel(&state.shutdown) => return Ok(()),
        res = builder.send() => match res {
            Ok(resp) => resp,
            Err(_) => {
                write_json_error(
                    &mut stream,
                    502,
                    "Bad Gateway",
                    "upstream_unreachable",
                    "Не удалось связаться с удалённым сервером.",
                    &[],
                )
                .await?;
                return Ok(());
            }
        }
    };

    let safe_headers = extract_safe_forward_headers(upstream_resp.headers());
    if let Some(parsed_quota) = parse_quota_headers(upstream_resp.headers()) {
        state
            .observed_headers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(parsed_quota);
    }

    let status = upstream_resp.status();
    if !status.is_success() {
        let code = status.as_u16();
        let reason = status.canonical_reason().unwrap_or("Upstream Error");
        // Never forward raw upstream error bodies (prevents accidental key echo).
        write_json_error(
            &mut stream,
            code,
            reason,
            "upstream_status",
            "Удалённый сервер отклонил запрос.",
            &safe_headers,
        )
        .await?;
        return Ok(());
    }

    let content_type = upstream_resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(sanitize_content_type)
        .unwrap_or("application/json");

    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {content_type}\r\nCache-Control: no-cache\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("OK"),
    );
    for (name, value) in &safe_headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;

    let mut byte_stream = upstream_resp.bytes_stream();
    let mut clean_eof = false;
    let mut response_bytes: u64 = 0;
    let mut usage_tail: Vec<u8> = Vec::new();
    let mut actual_total_tokens: Option<u64> = None;
    loop {
        let item = tokio::select! {
            biased;
            _ = wait_for_cancel(&state.shutdown) => {
                // Deliberately abort without terminating chunk so clients detect cancellation.
                return Ok(());
            }
            next = byte_stream.next() => next,
        };
        let Some(chunk_res) = item else {
            clean_eof = true;
            break;
        };
        let Ok(chunk) = chunk_res else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        if route == ProxyRoute::ChatCompletions {
            response_bytes = response_bytes.saturating_add(chunk.len() as u64);
            append_tail(&mut usage_tail, &chunk);
            if chunk.contains(&b'}')
                && let Some(total) = extract_last_usage_total_tokens(&usage_tail)
            {
                actual_total_tokens = Some(total);
            }
        }
        let prefix = format!("{:x}\r\n", chunk.len());
        stream.write_all(prefix.as_bytes()).await?;
        stream.write_all(&chunk).await?;
        stream.write_all(b"\r\n").await?;
        stream.flush().await?;
    }

    if clean_eof {
        stream.write_all(b"0\r\n\r\n").await?;
        stream.flush().await?;
        if let Some(res) = reservation.take() {
            let actual = match actual_total_tokens {
                Some(total) => Actual::Measured(Tokens(total)),
                None => Actual::Estimated(Tokens(
                    estimated_prompt.saturating_add((response_bytes / 4).max(1)),
                )),
            };
            let _ = res.commit(actual);
        }
    }
    Ok(())
}

fn append_tail(tail: &mut Vec<u8>, chunk: &[u8]) {
    if chunk.len() >= USAGE_TAIL_BYTES {
        tail.clear();
        tail.extend_from_slice(&chunk[chunk.len() - USAGE_TAIL_BYTES..]);
    } else {
        let overflow = (tail.len() + chunk.len()).saturating_sub(USAGE_TAIL_BYTES);
        if overflow > 0 {
            tail.drain(..overflow);
        }
        tail.extend_from_slice(chunk);
    }
}

fn extract_last_usage_total_tokens(tail: &[u8]) -> Option<u64> {
    let text = String::from_utf8_lossy(tail);
    let mut last = None;
    let mut search_from = 0usize;
    while let Some(rel) = text[search_from..].find("\"usage\"") {
        let key_pos = search_from + rel;
        search_from = key_pos + "\"usage\"".len();
        let Some(after_colon) = text[search_from..].trim_start().strip_prefix(':') else {
            continue;
        };
        let after_ws = after_colon.trim_start();
        if !after_ws.starts_with('{') {
            continue;
        }
        let obj_start = text.len() - after_ws.len();
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        let mut obj_end = None;
        for (offset, ch) in text[obj_start..].char_indices() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
                continue;
            }
            match ch {
                '"' => in_string = true,
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        obj_end = Some(obj_start + offset + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(end) = obj_end
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text[obj_start..end])
        {
            let total = val
                .get("total_tokens")
                .and_then(serde_json::Value::as_u64)
                .filter(|&v| v > 0)
                .or_else(|| {
                    let p = val.get("prompt_tokens").and_then(serde_json::Value::as_u64)?;
                    let c = val
                        .get("completion_tokens")
                        .and_then(serde_json::Value::as_u64)?;
                    let sum = p.saturating_add(c);
                    (sum > 0).then_some(sum)
                });
            if let Some(total) = total {
                last = Some(total);
            }
        }
    }
    last
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyRoute {
    Models,
    ChatCompletions,
}

fn authorize_request(auth_header: Option<&str>, state: &ProxyState) -> bool {
    let Some(raw) = auth_header else {
        return false;
    };
    let Some((scheme, presented)) = raw.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let presented = presented.trim();
    let expected = state.token.expose_secret();
    let matches = bool::from(presented.as_bytes().ct_eq(expected.as_bytes()));
    if !matches {
        return false;
    }
    if state.one_time_token && state.token_consumed.swap(true, Ordering::SeqCst) {
        return false;
    }
    true
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

async fn read_exact_body(
    stream: &mut TcpStream,
    initial: Vec<u8>,
    expected_len: usize,
    shutdown: &Cancellation,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut body = initial;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut chunk = [0u8; 8 * 1024];
    while body.len() < expected_len {
        let to_read = (expected_len - body.len()).min(chunk.len());
        let n = tokio::select! {
            biased;
            _ = wait_for_cancel(shutdown) => return Ok(None),
            _ = tokio::time::sleep_until(deadline) => return Ok(None),
            res = stream.read(&mut chunk[..to_read]) => res?,
        };
        if n == 0 {
            return Ok(None);
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(Some(body))
}

fn extract_safe_forward_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in headers {
        if !is_safe_forward_header_name(name) {
            continue;
        }
        let Ok(text) = value.to_str() else {
            continue;
        };
        if text.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            out.push((name.as_str().to_owned(), text.to_owned()));
        }
    }
    out
}

fn is_safe_forward_header_name(name: &HeaderName) -> bool {
    let lower = name.as_str();
    lower.starts_with("x-hubneuro-") || lower.starts_with("x-ratelimit-")
}

fn sanitize_content_type(raw: &str) -> &'static str {
    let base = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "text/event-stream" => "text/event-stream; charset=utf-8",
        "application/json" => "application/json; charset=utf-8",
        _ => "application/octet-stream",
    }
}

async fn write_json_error(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    code: &str,
    message: &str,
    extra_headers: &[(String, String)],
) -> std::io::Result<()> {
    let body = serde_json::json!({
        "error": {
            "code": code,
            "message": message
        }
    })
    .to_string();
    let mut resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        resp.push_str(name);
        resp.push_str(": ");
        resp.push_str(value);
        resp.push_str("\r\n");
    }
    resp.push_str("\r\n");
    resp.push_str(&body);
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

async fn wait_for_cancel(cancellation: &Cancellation) {
    loop {
        if cancellation.is_cancelled() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_url_validation_rejects_insecure_and_credentials() {
        assert!(validate_and_normalize_upstream("http://example.com/v1", false).is_err());
        assert!(validate_and_normalize_upstream("https://u:p@example.com/v1", false).is_err());
        assert_eq!(
            validate_and_normalize_upstream("https://example.com/v1/", false).unwrap(),
            "https://example.com"
        );
        assert_eq!(
            validate_and_normalize_upstream("http://127.0.0.1:8080/v1", true).unwrap(),
            "http://127.0.0.1:8080"
        );
    }

    #[tokio::test]
    async fn proxy_debug_hides_secrets_and_rejects_bad_auth() {
        let cancel = Cancellation::new();
        let canary = format!("canary_{}", "abcdef0123456789".repeat(2));
        let handle = GatewayProxy::start(
            GatewayProxyConfig {
                upstream_base_url: "https://example.com/v1".to_owned(),
                api_key: SecretString::new(canary.clone()),
                one_time_token: true,
                ledger: None,
                allow_insecure_upstream_for_test: false,
            },
            cancel,
        )
        .await
        .unwrap();

        let dbg = format!("{handle:?}");
        assert!(!dbg.contains(&canary));
        assert!(!dbg.contains(handle.token.expose_secret()));

        let mut stream = TcpStream::connect(handle.bind_addr).await.unwrap();
        let raw = format!(
            "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer wrong\r\n\r\n",
            handle.bind_addr.port()
        );
        stream.write_all(raw.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
        assert!(!resp.contains(&canary));
        handle.stop().await;
    }

    #[test]
    fn extract_last_usage_total_tokens_skips_null_and_reads_latest_total() {
        let sample = concat!(
            "data: {\"choices\":[],\"usage\":null}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":25,\"total_tokens\":125}}\n\n",
            "data: [DONE]\n\n"
        );
        assert_eq!(extract_last_usage_total_tokens(sample.as_bytes()), Some(125));
        let split_sum = r#"data: {"usage":{"prompt_tokens":30,"completion_tokens":12}}"#;
        assert_eq!(extract_last_usage_total_tokens(split_sum.as_bytes()), Some(42));
        assert_eq!(extract_last_usage_total_tokens(br#"data: {"usage":null}"#), None);
    }

    #[tokio::test]
    async fn proxy_models_skips_ledger_and_chat_enforces_token_budget() {
        use tokio::io::AsyncReadExt as _;
        use tokio::net::TcpListener as AsyncTcpListener;

        let upstream = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            // Serve 1: GET /v1/models
            let (mut s1, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s1.read(&mut buf).await.unwrap();
            let body1 = r#"{"data":[{"id":"demo"}]}"#;
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body1}",
                body1.len()
            );
            s1.write_all(resp1.as_bytes()).await.unwrap();

            // Serve 2: POST /v1/chat/completions with usage total_tokens=150
            let (mut s2, _) = upstream.accept().await.unwrap();
            let _ = s2.read(&mut buf).await.unwrap();
            let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n\
                       data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":50,\"total_tokens\":150}}\n\n\
                       data: [DONE]\n\n";
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                sse.len()
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();
        });

        let ledger = UsageLedger::new(Tokens(160));
        let cancel = Cancellation::new();
        let handle = GatewayProxy::start(
            GatewayProxyConfig {
                upstream_base_url: format!("http://{upstream_addr}/v1"),
                api_key: SecretString::new("upstream-secret"),
                one_time_token: false,
                ledger: Some(ledger.clone()),
                allow_insecure_upstream_for_test: true,
            },
            cancel,
        )
        .await
        .unwrap();

        let token = handle.token.expose_secret().to_owned();
        let port = handle.bind_addr.port();

        // 1. /v1/models must not spend tokens from UsageLedger.
        let mut c1 = TcpStream::connect(handle.bind_addr).await.unwrap();
        c1.write_all(
            format!("GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut r1 = String::new();
        c1.read_to_string(&mut r1).await.unwrap();
        assert!(r1.starts_with("HTTP/1.1 200"), "{r1}");
        assert_eq!(ledger.snapshot().spent, Tokens(0));

        // 2. /v1/chat/completions commits streamed usage.total_tokens (150).
        let chat_body = r#"{"model":"demo","messages":[{"role":"user","content":"hi"}],"max_tokens":100}"#;
        let mut c2 = TcpStream::connect(handle.bind_addr).await.unwrap();
        c2.write_all(
            format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{chat_body}",
                chat_body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut r2 = String::new();
        c2.read_to_string(&mut r2).await.unwrap();
        assert!(r2.starts_with("HTTP/1.1 200"), "{r2}");
        let snap = ledger.snapshot();
        assert_eq!(snap.spent, Tokens(150));
        assert_eq!(snap.overage, Tokens(31));
        assert_eq!(snap.remaining(), Tokens(10));

        // 3. Remaining is 10 (< estimated_prompt 16), so next chat returns 429 budget_exhausted.
        let mut c3 = TcpStream::connect(handle.bind_addr).await.unwrap();
        c3.write_all(
            format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{chat_body}",
                chat_body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut r3 = String::new();
        c3.read_to_string(&mut r3).await.unwrap();
        assert!(r3.starts_with("HTTP/1.1 429"), "{r3}");
        assert!(r3.contains("budget_exhausted"), "{r3}");

        handle.stop().await;
        upstream_task.await.unwrap();
    }
}
