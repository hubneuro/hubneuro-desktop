use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use futures_util::stream::{self, BoxStream, StreamExt};
use reqwest::Response;
use reqwest::header::{CONTENT_TYPE, DATE, HeaderMap, RETRY_AFTER};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::attempt::Delivery;
use crate::config::AppConfig;
use crate::diagnostics::{
    DeliveryState, DiagErrorKind, DiagEvent, DiagHandle, HttpFinishFields, HttpMode as DiagHttpMode,
    HttpOperation, HttpStartFields, OperationId, StreamPrefixKind, StreamRejectFields,
};
use crate::ledger::{ChargeId, Tokens};
use crate::preflight::PreflightError;
use crate::protocol::request::{AuthorizedChat, route_matches_base_url};
use crate::protocol::chat::{
    ChatSseDecoder, ChatTerminal, Decoded, RawUsagePresence,
};
use crate::protocol::errors::{
    ErrorBodyRead, PrefixAnalyzer, PrefixDecision, RetryFloor, ServiceCode, classify_error_body,
    looks_like_html, retry_floor,
};
use crate::quota::{QuotaHeaders, parse_quota_headers, parse_response_model_header};
use crate::secrets::normalize_api_key;
use crate::security::redact_secrets;
use crate::usage_view::UsageFrame;

/// Stream of typed SSE chat events.
pub type ChatStream = BoxStream<'static, Result<ChatEvent, GatewayError>>;

/// Structured response metadata preserved from gateway to outcome/UI without
/// recovering fields from error strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub service: ServiceCode,
    pub floor: RetryFloor,
    pub quota: Option<QuotaHeaders>,
}

/// Terminal error returned by [`GatewayClient::open_chat_attempt`] carrying
/// honest delivery, prefix, body-completeness, and `observed_output` state.
#[derive(Debug, Clone)]
pub struct StreamFailure {
    pub error: GatewayError,
    pub head: Option<ResponseHead>,
    pub delivery: Delivery,
    pub observed_output: bool,
    pub body_complete: bool,
}

/// Events yielded by the single Sending/Receiving/ReadingError state machine.
#[derive(Debug, Clone)]
pub enum ChatAttemptEvent {
    Head(ResponseHead),
    Event(ChatEvent),
    Failure(StreamFailure),
}

/// Stream of [`ChatAttemptEvent`] items backed by one lazily started POST.
pub type ChatAttemptStream = BoxStream<'static, ChatAttemptEvent>;

/// Awaits the next event from a [`ChatAttemptStream`].
pub async fn next_chat_attempt_event(
    stream: &mut ChatAttemptStream,
) -> Option<ChatAttemptEvent> {
    stream.next().await
}

/// Awaits the next event from a [`ChatStream`] without exposing the stream
/// trait to callers that do not depend on a futures executor crate.
pub async fn next_chat_event(
    stream: &mut ChatStream,
) -> Option<Result<ChatEvent, GatewayError>> {
    stream.next().await
}

/// A function call requested by the assistant, with JSON-encoded arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

impl ToolCall {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        arguments: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            arguments: arguments.into(),
        }
    }
}

impl Serialize for ToolCall {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct FunctionRef<'a> {
            name: &'a str,
            arguments: &'a str,
        }
        #[derive(Serialize)]
        struct WireToolCall<'a> {
            id: &'a str,
            #[serde(rename = "type")]
            kind: &'static str,
            function: FunctionRef<'a>,
        }
        WireToolCall {
            id: &self.id,
            kind: "function",
            function: FunctionRef {
                name: &self.name,
                arguments: &self.arguments,
            },
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ToolCall {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct WireFunction {
            #[serde(default)]
            name: String,
            #[serde(default)]
            arguments: String,
        }
        #[derive(Deserialize)]
        struct WireToolCall {
            #[serde(default)]
            id: String,
            #[serde(default)]
            name: Option<String>,
            #[serde(default)]
            arguments: Option<String>,
            #[serde(default)]
            function: Option<WireFunction>,
        }
        let wire = WireToolCall::deserialize(deserializer)?;
        Ok(match wire.function {
            Some(function) => ToolCall {
                id: wire.id,
                name: function.name,
                arguments: function.arguments,
            },
            None => ToolCall {
                id: wire.id,
                name: wire.name.unwrap_or_default(),
                arguments: wire.arguments.unwrap_or_default(),
            },
        })
    }
}

/// One message in an OpenAI-compatible chat request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCall>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl ChatMessage {
    pub fn new(role: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: content.into(),
            tool_calls: None,
            tool_call_id: None,
            name: None,
        }
    }

    pub fn system(content: impl Into<String>) -> Self {
        Self::new("system", content)
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self::new("user", content)
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self::new("assistant", content)
    }

    /// Assistant message that requests one or more tool calls (empty content).
    pub fn assistant_tool_calls(tool_calls: Vec<ToolCall>) -> Self {
        Self {
            role: "assistant".to_owned(),
            content: String::new(),
            tool_calls: Some(tool_calls),
            tool_call_id: None,
            name: None,
        }
    }

    /// Tool result message answering a prior assistant tool call.
    pub fn tool_result(
        tool_call_id: impl Into<String>,
        name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: "tool".to_owned(),
            content: content.into(),
            tool_calls: None,
            tool_call_id: Some(tool_call_id.into()),
            name: Some(name.into()),
        }
    }
}

/// Streaming chat request parameters.
#[derive(Debug, Clone, PartialEq)]
pub struct ChatRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    pub tools: Option<Vec<serde_json::Value>>,
}

impl ChatRequest {
    pub fn new(model: impl Into<String>, messages: Vec<ChatMessage>) -> Self {
        Self {
            model: model.into(),
            messages,
            temperature: None,
            max_tokens: None,
            tools: None,
        }
    }

    pub fn with_tools(mut self, tools: Vec<serde_json::Value>) -> Self {
        self.tools = Some(tools);
        self
    }

    pub fn with_system(mut self, prompt: impl Into<String>) -> Self {
        self.messages.insert(0, ChatMessage::system(prompt));
        self
    }

    pub fn with_temperature(mut self, temperature: f32) -> Self {
        self.temperature = Some(temperature);
        self
    }

    pub fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = Some(max_tokens);
        self
    }
}

/// Token usage reported by the gateway at the end of a stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
    /// Normalized cache-hit count from `cached_tokens` or `prompt_cache_hit_tokens`.
    pub cached_tokens: u32,
    /// Raw `prompt_cache_hit_tokens` value when the gateway reports it.
    pub prompt_cache_hit_tokens: u32,
}

/// Typed events yielded while streaming a chat completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatEvent {
    QuotaHeaders(QuotaHeaders),
    ResponseModel(String),
    Delta(String),
    ToolCalls(Vec<ToolCall>),
    Usage(Usage),
    RawUsage(RawUsagePresence),
    Progress,
    FinishReason(String),
    Terminal(ChatTerminal),
    Done,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum GatewayError {
    #[error("unauthorized: API key is missing or invalid")]
    Unauthorized,
    #[error("payment required: {0}")]
    PaymentRequired(String),
    #[error("forbidden: {message} (code: {code:?})")]
    Forbidden {
        code: Option<String>,
        message: String,
        quota_headers: Option<Box<QuotaHeaders>>,
    },
    #[error("tier required: {0}")]
    TierRequired(String),
    #[error("rate limited: {message} (code: {code:?}, retry after: {retry_after_secs:?}s)")]
    RateLimited {
        retry_after_secs: Option<u64>,
        code: Option<String>,
        message: String,
        quota_headers: Option<Box<QuotaHeaders>>,
    },
    #[error("access restricted due to multi-IP usage (resale_multi_ip_detected)")]
    MultiIp {
        quota_headers: Option<Box<QuotaHeaders>>,
    },
    #[error("connection reset by peer")]
    ConnectionReset,
    #[error(transparent)]
    Preflight(#[from] PreflightError),
    #[error("upstream error {0}: {1}")]
    Upstream(u16, String),
    #[error("network error: {0}")]
    Network(String),
}

/// OpenAI-compatible gateway client for the HubNeuro gateway.
#[derive(Clone)]
pub struct GatewayClient {
    http: reqwest::Client,
    base_url: String,
    api_key: String,
    diag: Option<DiagHandle>,
}

impl std::fmt::Debug for GatewayClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayClient")
            .field("base_url", &self.base_url)
            .field(
                "api_key",
                &if self.api_key.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .finish()
    }
}

const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const STREAM_IDLE_TIMEOUT_SECS: u64 = 120;

/// Validates a gateway API base URL before creating a client or sending credentials.
///
/// Permits `https://` for any host and `http://` strictly for loopback hosts
/// (`localhost`, `127.0.0.1`, `[::1]`). Rejects embedded credentials.
pub fn validate_gateway_base_url(base_url: &str) -> Result<String, GatewayError> {
    let trimmed = base_url.trim().trim_end_matches('/');
    crate::secrets::canonical_endpoint_origin(trimmed)
        .map_err(|err| GatewayError::Network(err.to_string()))?;
    Ok(trimmed.to_owned())
}

impl GatewayClient {
    pub fn new(
        base_url: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Result<Self, GatewayError> {
        let base_url = validate_gateway_base_url(&base_url.into())?;
        let raw_key = api_key.into();
        let normalized_key = if raw_key.is_empty() {
            String::new()
        } else {
            normalize_api_key(&raw_key)
                .map_err(|err| GatewayError::Network(err.to_string()))?
                .to_owned()
        };
        let http = reqwest::Client::builder()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(20))
            .read_timeout(Duration::from_secs(STREAM_IDLE_TIMEOUT_SECS))
            .user_agent(concat!("HubNeuro-Desktop/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| network_error(err, ""))?;
        Ok(Self {
            http,
            base_url,
            api_key: normalized_key,
            diag: None,
        })
    }

    pub fn with_diagnostics(mut self, diag: DiagHandle) -> Self {
        self.diag = Some(diag);
        self
    }

    pub fn with_optional_diagnostics(mut self, diag: Option<DiagHandle>) -> Self {
        self.diag = diag;
        self
    }

    /// Explicit constructor for local unauthenticated OpenAI-compatible servers.
    pub fn new_unauthenticated(base_url: impl Into<String>) -> Result<Self, GatewayError> {
        Self::new(base_url, "")
    }

    pub fn from_config(config: &AppConfig) -> Result<Self, GatewayError> {
        Self::new(
            config.api_base_url.clone(),
            config.api_key.expose_secret().to_owned(),
        )
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}/{}", self.base_url, path.trim_start_matches('/'))
    }

    /// Lists model aliases accessible with the configured key (`GET /v1/models`).
    pub async fn fetch_models(&self) -> Result<Vec<String>, GatewayError> {
        let response = self
            .http
            .get(self.endpoint("models"))
            .bearer_auth(&self.api_key)
            .send()
            .await
            .map_err(|err| network_error(err, &self.api_key))?;

        if !response.status().is_success() {
            return Err(classify_error_response(response, &self.api_key).await);
        }

        let status = response.status().as_u16();
        let body = response
            .text()
            .await
            .map_err(|err| network_error(err, &self.api_key))?;
        parse_models(&body).map_err(|message| GatewayError::Upstream(status, message))
    }

    /// Sends a single pre-authorized, frozen [`AuthorizedChat`] body directly with
    /// `Content-Type: application/json` (no re-serialization via `.json(&body)`).
    /// Requires an active, undispatched [`crate::runtime::accounting::InFlight`]
    /// reservation and fails closed with zero POST on origin mismatch or double dispatch.
    pub fn send_chat(
        &self,
        request: AuthorizedChat,
        flight: &mut crate::runtime::accounting::InFlight,
    ) -> ChatAttemptStream {
        if !route_matches_base_url(request.route(), &self.base_url) {
            let failure = StreamFailure {
                error: GatewayError::Network(
                    "route origin mismatch: authorized request does not match client base URL"
                        .to_owned(),
                ),
                head: None,
                delivery: Delivery::NotSent,
                observed_output: false,
                body_complete: false,
            };
            return stream::once(async move { ChatAttemptEvent::Failure(failure) }).boxed();
        }
        if let Err(err) = flight.mark_dispatched() {
            let failure = StreamFailure {
                error: GatewayError::Network(format!(
                    "reservation already dispatched: {err}"
                )),
                head: None,
                delivery: Delivery::NotSent,
                observed_output: false,
                body_complete: false,
            };
            return stream::once(async move { ChatAttemptEvent::Failure(failure) }).boxed();
        }
        self.open_chat_attempt_body(request.into_body())
    }

    /// Opens a single POST attempt lazily inside a unified Sending/ReadingError/Receiving
    /// stream state machine powered by [`PrefixAnalyzer`] and [`ChatSseDecoder`].
    /// Serializes through the single [`serialize_chat_request`] writer and never re-opens POST.
    #[cfg(test)]
    pub(crate) fn open_chat_attempt(&self, request: &ChatRequest) -> ChatAttemptStream {
        let payload = match crate::protocol::request::serialize_chat_request(request) {
            Ok(bytes) => bytes,
            Err(err) => {
                let failure = StreamFailure {
                    error: GatewayError::Network(format!("failed to serialize request: {err}")),
                    head: None,
                    delivery: Delivery::NotSent,
                    observed_output: false,
                    body_complete: false,
                };
                return stream::once(async move { ChatAttemptEvent::Failure(failure) }).boxed();
            }
        };
        self.open_chat_attempt_body(payload)
    }

    /// Acquires the caller's synchronous [`GatePoll`] immediately before creating
    /// and polling the underlying HTTP POST future **once** with the real task `Context`.
    /// Releases [`crate::storage::DispatchGuard`] strictly before returning `Pending` or `Ready`.
    /// On denial before poll, `flight.was_dispatched()` stays `false` and zero POST occurs.
    pub(crate) async fn dispatch_chat_gated<G>(
        &self,
        request: AuthorizedChat,
        flight: &mut crate::runtime::accounting::InFlight,
        mut gate_check: G,
    ) -> Result<ChatAttemptStream, Box<StreamFailure>>
    where
        G: FnMut() -> GatePoll,
    {
        if !route_matches_base_url(request.route(), &self.base_url) {
            return Err(Box::new(StreamFailure {
                error: GatewayError::Network(
                    "route origin mismatch: authorized request does not match client base URL"
                        .to_owned(),
                ),
                head: None,
                delivery: Delivery::NotSent,
                observed_output: false,
                body_complete: false,
            }));
        }
        let dispatched = flight.claim_for_gated_dispatch().map_err(|err| {
            Box::new(StreamFailure {
                error: GatewayError::Network(format!("reservation already dispatched: {err}")),
                head: None,
                delivery: Delivery::NotSent,
                observed_output: false,
                body_complete: false,
            })
        })?;
        let payload = request.into_body();
        let endpoint = self.endpoint("chat/completions");
        let api_key = self.api_key.clone();
        let diag = self.diag.clone();
        let wait_started = Instant::now();
        let mut busy_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let busy_deadline = wait_started + Duration::from_secs(2);
        let mut busy_delay_ms: u64 = 5;

        std::future::poll_fn(|cx| {
            if let Some(sleep) = busy_sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => busy_sleep = None,
                }
            }
            match gate_check() {
                GatePoll::Busy => {
                    let now = Instant::now();
                    if now >= busy_deadline {
                        if let Some(handle) = diag.as_ref() {
                            let corr = Some(handle.next_operation_id());
                            handle.emit(
                                None,
                                corr,
                                DiagEvent::HttpFinished(HttpFinishFields {
                                    status: None,
                                    headers_ms: None,
                                    first_event_ms: None,
                                    total_ms: wait_started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                                    delivery: DeliveryState::NotSent,
                                    error_kind: Some(DiagErrorKind::DispatchBusy),
                                    cancelled: false,
                                }),
                            );
                        }
                        return Poll::Ready(Err(Box::new(StreamFailure {
                            error: GatewayError::Network("dispatch gate busy timeout".to_owned()),
                            head: None,
                            delivery: Delivery::NotSent,
                            observed_output: false,
                            body_complete: false,
                        })));
                    }
                    let step = Duration::from_millis(busy_delay_ms)
                        .min(busy_deadline.saturating_duration_since(now));
                    busy_delay_ms = (busy_delay_ms.saturating_mul(2)).min(50);
                    let mut sleep = Box::pin(tokio::time::sleep(step));
                    if sleep.as_mut().poll(cx).is_pending() {
                        busy_sleep = Some(sleep);
                        return Poll::Pending;
                    }
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                GatePoll::Denied(failure) => {
                    if let Some(handle) = diag.as_ref() {
                        let corr = Some(handle.next_operation_id());
                        handle.emit(
                            None,
                            corr,
                            DiagEvent::HttpFinished(HttpFinishFields {
                                status: failure.head.as_ref().map(|h| h.status),
                                headers_ms: None,
                                first_event_ms: None,
                                total_ms: wait_started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                                delivery: DeliveryState::NotSent,
                                error_kind: Some(DiagErrorKind::Cancelled),
                                cancelled: true,
                            }),
                        );
                    }
                    Poll::Ready(Err(Box::new(failure)))
                }
                GatePoll::Ready { guard } => {
                    let (send_fut, first_poll) = admit_and_first_poll(
                        &self.http,
                        &endpoint,
                        &api_key,
                        &payload,
                        guard,
                        dispatched.as_ref(),
                        cx,
                    );
                    let tracker = HttpAttemptTracker::start(
                        diag.clone(),
                        HttpOperation::Chat,
                        DiagHttpMode::StreamSse,
                    );
                    let initial_state = match first_poll {
                        Poll::Pending => AttemptState::Sending {
                            fut: send_fut,
                            api_key: api_key.clone(),
                        },
                        Poll::Ready(result) => AttemptState::SendingReady {
                            result,
                            api_key: api_key.clone(),
                        },
                    };
                    Poll::Ready(Ok(drive_attempt_stream(initial_state, tracker)))
                }
            }
        })
        .await
    }

    fn open_chat_attempt_body(&self, payload: bytes::Bytes) -> ChatAttemptStream {
        let send_fut = Box::pin(
            self.http
                .post(self.endpoint("chat/completions"))
                .bearer_auth(&self.api_key)
                .header(CONTENT_TYPE, "application/json")
                .body(payload)
                .send(),
        );
        let api_key = self.api_key.clone();
        let tracker = HttpAttemptTracker::start(
            self.diag.clone(),
            HttpOperation::Chat,
            DiagHttpMode::StreamSse,
        );
        drive_attempt_stream(
            AttemptState::Sending {
                fut: send_fut,
                api_key,
            },
            tracker,
        )
    }

    /// Starts a streaming chat completion (`POST /v1/chat/completions`, `stream: true`)
    /// by delegating to the single [`Self::open_chat_attempt`] pipeline.
    #[cfg(test)]
    pub(crate) async fn stream_chat(&self, request: &ChatRequest) -> Result<ChatStream, GatewayError> {
        let mut attempt = self.open_chat_attempt(request);
        match attempt.next().await {
            Some(ChatAttemptEvent::Failure(failure)) => Err(failure.error),
            Some(ChatAttemptEvent::Head(_)) => {
                let events = stream::unfold(
                    (attempt, VecDeque::<Result<ChatEvent, GatewayError>>::new(), false),
                    |(mut attempt, mut pending, done)| async move {
                        loop {
                            if let Some(item) = pending.pop_front() {
                                return Some((item, (attempt, pending, done)));
                            }
                            if done {
                                return None;
                            }
                            match attempt.next().await {
                                Some(ChatAttemptEvent::Head(_)) => {}
                                Some(ChatAttemptEvent::Event(ev)) => {
                                    if matches!(
                                        ev,
                                        ChatEvent::RawUsage(_)
                                            | ChatEvent::Terminal(_)
                                            | ChatEvent::Progress
                                    ) {
                                        continue;
                                    }
                                    pending.push_back(Ok(ev));
                                }
                                Some(ChatAttemptEvent::Failure(failure)) => {
                                    return Some((Err(failure.error), (attempt, pending, true)));
                                }
                                None => return None,
                            }
                        }
                    },
                );
                Ok(events.boxed())
            }
            Some(ChatAttemptEvent::Event(first)) => {
                let mut initial = VecDeque::new();
                if !matches!(
                    first,
                    ChatEvent::RawUsage(_) | ChatEvent::Terminal(_) | ChatEvent::Progress
                ) {
                    initial.push_back(Ok(first));
                }
                let events = stream::unfold(
                    (attempt, initial, false),
                    |(mut attempt, mut pending, done)| async move {
                        loop {
                            if let Some(item) = pending.pop_front() {
                                return Some((item, (attempt, pending, done)));
                            }
                            if done {
                                return None;
                            }
                            match attempt.next().await {
                                Some(ChatAttemptEvent::Head(_)) => {}
                                Some(ChatAttemptEvent::Event(ev)) => {
                                    if matches!(
                                        ev,
                                        ChatEvent::RawUsage(_)
                                            | ChatEvent::Terminal(_)
                                            | ChatEvent::Progress
                                    ) {
                                        continue;
                                    }
                                    pending.push_back(Ok(ev));
                                }
                                Some(ChatAttemptEvent::Failure(failure)) => {
                                    return Some((Err(failure.error), (attempt, pending, true)));
                                }
                                None => return None,
                            }
                        }
                    },
                );
                Ok(events.boxed())
            }
            None => Err(GatewayError::Network(
                "stream ended unexpectedly before response headers".to_owned(),
            )),
        }
    }
}


/// Result of synchronous pre-dispatch authorization under the cross-process gate.
pub(crate) enum GatePoll {
    /// Gate or retry backoff is not ready yet; retry after a short timer without holding any lock.
    Busy,
    /// Gate acquired; [`crate::storage::DispatchGuard`] is dropped immediately after the first `poll(cx)`.
    Ready {
        guard: crate::storage::DispatchGuard,
    },
    /// Dispatch denied prior to transport polling (`NotSent`, zero HTTP POST).
    Denied(StreamFailure),
}

fn admit_and_first_poll(
    http: &reqwest::Client,
    endpoint: &str,
    api_key: &str,
    payload: &bytes::Bytes,
    guard: crate::storage::DispatchGuard,
    dispatched: &AtomicBool,
    cx: &mut Context<'_>,
) -> (SendFuture, Poll<Result<Response, reqwest::Error>>) {
    let mut send_fut: SendFuture = Box::pin(
        http.post(endpoint)
            .bearer_auth(api_key)
            .header(CONTENT_TYPE, "application/json")
            .body(payload.clone())
            .send(),
    );
    dispatched.store(true, Ordering::Release);
    let first_poll = send_fut.as_mut().poll(cx);
    // Explicitly release the cross-process dispatch lock BEFORE returning Pending or Ready.
    drop(guard);
    (send_fut, first_poll)
}

fn transition_after_send(
    result: Result<Response, reqwest::Error>,
    api_key: String,
) -> (Option<ChatAttemptEvent>, AttemptState) {
    match result {
        Err(err) => {
            let delivery = if err.is_connect() {
                Delivery::NotSent
            } else {
                Delivery::Unknown
            };
            let failure = StreamFailure {
                error: network_error(err, &api_key),
                head: None,
                delivery,
                observed_output: false,
                body_complete: false,
            };
            (Some(ChatAttemptEvent::Failure(failure)), AttemptState::Finished)
        }
        Ok(response) => {
            let quota = parse_quota_headers(response.headers());
            let response_model = parse_response_model_header(response.headers());
            let floor = parse_retry_floor(response.headers(), SystemTime::now());
            let status = response.status().as_u16();
            let content_type = response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if !response.status().is_success() {
                return (
                    None,
                    AttemptState::ReadingError {
                        response,
                        status,
                        content_type,
                        floor,
                        quota,
                        api_key,
                        buf: Vec::with_capacity(1024),
                        display_buf: Vec::with_capacity(1024),
                    },
                );
            }
            let mut sniffer = PrefixAnalyzer::new(content_type.as_deref());
            let mut head = ResponseHead {
                status,
                service: ServiceCode::Other,
                floor,
                quota,
            };
            if sniffer.decision() == PrefixDecision::Html {
                head.service = ServiceCode::HtmlInsteadOfApi;
                let mut pending = VecDeque::new();
                pending.push_back(ChatAttemptEvent::Head(head.clone()));
                pending.push_back(ChatAttemptEvent::Failure(StreamFailure {
                    error: GatewayError::Upstream(status, "html_instead_of_api".to_owned()),
                    head: Some(head),
                    delivery: Delivery::Refused,
                    observed_output: false,
                    body_complete: false,
                }));
                let _ = sniffer.finish();
                return (
                    None,
                    AttemptState::Draining {
                        pending,
                        next: Box::new(AttemptState::Finished),
                    },
                );
            }
            let mut pending = VecDeque::new();
            pending.push_back(ChatAttemptEvent::Head(head.clone()));
            if let Some(headers) = quota {
                pending.push_back(ChatAttemptEvent::Event(ChatEvent::QuotaHeaders(headers)));
            }
            if let Some(model) = response_model {
                pending.push_back(ChatAttemptEvent::Event(ChatEvent::ResponseModel(model)));
            }
            let next = AttemptState::Receiving {
                raw_stream: Box::pin(response.bytes_stream()),
                sniffer,
                decoder: ChatSseDecoder::new(),
                head,
                api_key,
                observed_output: false,
            };
            (
                None,
                AttemptState::Draining {
                    pending,
                    next: Box::new(next),
                },
            )
        }
    }
}

struct HttpAttemptTracker {
    diag: Option<DiagHandle>,
    corr_id: Option<OperationId>,
    started_at: Instant,
    status: Option<u16>,
    headers_ms: Option<u64>,
    first_event_ms: Option<u64>,
    observed_output: bool,
    finished: bool,
}

impl HttpAttemptTracker {
    fn start(diag: Option<DiagHandle>, operation: HttpOperation, http_mode: DiagHttpMode) -> Self {
        let corr_id = diag.as_ref().map(|h| h.next_operation_id());
        if let Some(handle) = diag.as_ref() {
            handle.emit(
                None,
                corr_id,
                DiagEvent::HttpStarted(HttpStartFields {
                    operation,
                    attempt_no: 1,
                    http_mode,
                }),
            );
        }
        Self {
            diag,
            corr_id,
            started_at: Instant::now(),
            status: None,
            headers_ms: None,
            first_event_ms: None,
            observed_output: false,
            finished: false,
        }
    }

    fn elapsed_ms(&self) -> u64 {
        self.started_at
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }

    fn note_headers(&mut self, status: u16) {
        self.status = Some(status);
        if self.headers_ms.is_none() {
            self.headers_ms = Some(self.elapsed_ms());
        }
    }

    fn note_event(&mut self, event: &ChatEvent) {
        if self.first_event_ms.is_none() {
            self.first_event_ms = Some(self.elapsed_ms());
        }
        if matches!(
            event,
            ChatEvent::Delta(_) | ChatEvent::ToolCalls(_) | ChatEvent::Done
        ) {
            self.observed_output = true;
        }
    }

    fn emit_stream_rejected(
        &self,
        status: Option<u16>,
        prefix: &[u8],
        observed_output: bool,
        delivery: Delivery,
    ) {
        let Some(handle) = self.diag.as_ref() else {
            return;
        };
        handle.emit(
            None,
            self.corr_id,
            DiagEvent::StreamRejected(StreamRejectFields {
                status,
                prefix_len: prefix.len().min(u32::MAX as usize) as u32,
                prefix_kind: classify_stream_prefix_kind(prefix),
                observed_output,
                delivery: map_delivery_state(delivery),
            }),
        );
    }

    fn finish_ok(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if let Some(handle) = self.diag.as_ref() {
            handle.emit(
                None,
                self.corr_id,
                DiagEvent::HttpFinished(HttpFinishFields {
                    status: self.status,
                    headers_ms: self.headers_ms,
                    first_event_ms: self.first_event_ms,
                    total_ms: self.elapsed_ms(),
                    delivery: DeliveryState::Complete,
                    error_kind: None,
                    cancelled: false,
                }),
            );
        }
    }

    fn finish_failure(&mut self, failure: &StreamFailure) {
        if self.finished {
            return;
        }
        self.finished = true;
        if let Some(head) = failure.head.as_ref() {
            self.note_headers(head.status);
        }
        if let Some(handle) = self.diag.as_ref() {
            handle.emit(
                None,
                self.corr_id,
                DiagEvent::HttpFinished(HttpFinishFields {
                    status: self.status,
                    headers_ms: self.headers_ms,
                    first_event_ms: self.first_event_ms,
                    total_ms: self.elapsed_ms(),
                    delivery: map_delivery_state(failure.delivery),
                    error_kind: Some(classify_diag_error(&failure.error)),
                    cancelled: false,
                }),
            );
        }
    }
}

impl Drop for HttpAttemptTracker {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if let Some(handle) = self.diag.as_ref() {
            let delivery = if self.observed_output {
                DeliveryState::Partial
            } else {
                DeliveryState::Unknown
            };
            handle.emit(
                None,
                self.corr_id,
                DiagEvent::HttpFinished(HttpFinishFields {
                    status: self.status,
                    headers_ms: self.headers_ms,
                    first_event_ms: self.first_event_ms,
                    total_ms: self.elapsed_ms(),
                    delivery,
                    error_kind: Some(DiagErrorKind::Cancelled),
                    cancelled: true,
                }),
            );
        }
    }
}

fn map_delivery_state(delivery: Delivery) -> DeliveryState {
    match delivery {
        Delivery::NotSent => DeliveryState::NotSent,
        Delivery::Refused => DeliveryState::Complete,
        Delivery::Started | Delivery::Unknown => DeliveryState::Unknown,
        Delivery::Partial => DeliveryState::Partial,
    }
}

fn classify_diag_error(err: &GatewayError) -> DiagErrorKind {
    match err {
        GatewayError::Unauthorized | GatewayError::Forbidden { .. } => DiagErrorKind::Unauthorized,
        GatewayError::RateLimited { .. } | GatewayError::MultiIp { .. } => {
            DiagErrorKind::RateLimited
        }
        GatewayError::ConnectionReset => DiagErrorKind::Connect,
        GatewayError::Upstream(_, msg) if msg == "unrecognized_stream_format" => {
            DiagErrorKind::UnrecognizedStream
        }
        GatewayError::Upstream(_, _)
        | GatewayError::PaymentRequired(_)
        | GatewayError::TierRequired(_) => DiagErrorKind::HttpStatus,
        GatewayError::Preflight(_) => DiagErrorKind::PolicyBlocked,
        GatewayError::Network(msg) => {
            if msg.contains("unrecognized_stream_format") {
                DiagErrorKind::UnrecognizedStream
            } else if msg.contains("stream ended unexpectedly") {
                DiagErrorKind::TruncatedStream
            } else if msg.contains("dispatch gate busy") {
                DiagErrorKind::DispatchBusy
            } else if msg.contains("timed out") || msg.contains("timeout") {
                DiagErrorKind::Timeout
            } else if msg.contains("dns") {
                DiagErrorKind::Dns
            } else if msg.contains("tls") || msg.contains("certificate") {
                DiagErrorKind::Tls
            } else if msg.contains("connect") {
                DiagErrorKind::Connect
            } else {
                DiagErrorKind::Other
            }
        }
    }
}

fn classify_stream_prefix_kind(bytes: &[u8]) -> StreamPrefixKind {
    let trimmed: Vec<u8> = bytes
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace())
        .collect();
    if trimmed.is_empty() {
        return StreamPrefixKind::Empty;
    }
    if trimmed.starts_with(b"data:") || trimmed.starts_with(b"event:") || trimmed[0] == b':' {
        return StreamPrefixKind::Sse;
    }
    match trimmed[0] {
        b'{' => StreamPrefixKind::JsonObject,
        b'[' => StreamPrefixKind::JsonArray,
        b'<' => StreamPrefixKind::Html,
        b if b.is_ascii_graphic() => StreamPrefixKind::PlainText,
        _ => StreamPrefixKind::Binary,
    }
}

struct AttemptRunner {
    state: AttemptState,
    tracker: HttpAttemptTracker,
}

fn drive_attempt_stream(initial: AttemptState, tracker: HttpAttemptTracker) -> ChatAttemptStream {
    let runner = AttemptRunner {
        state: initial,
        tracker,
    };
    stream::unfold(runner, |mut runner| async move {
        loop {
            match runner.state {
                AttemptState::Finished => {
                    runner.tracker.finish_ok();
                    return None;
                }
                AttemptState::Draining {
                    mut pending,
                    next,
                } => {
                    if let Some(item) = pending.pop_front() {
                        match &item {
                            ChatAttemptEvent::Head(h) => runner.tracker.note_headers(h.status),
                            ChatAttemptEvent::Event(ev) => runner.tracker.note_event(ev),
                            ChatAttemptEvent::Failure(f) => runner.tracker.finish_failure(f),
                        }
                        let resume = if pending.is_empty() {
                            *next
                        } else {
                            AttemptState::Draining { pending, next }
                        };
                        runner.state = resume;
                        return Some((item, runner));
                    }
                    runner.state = *next;
                }
                AttemptState::Sending { fut, api_key } => {
                    let (emitted, next_state) = transition_after_send(fut.await, api_key);
                    if let Some(ev) = emitted {
                        if let ChatAttemptEvent::Failure(ref f) = ev {
                            runner.tracker.finish_failure(f);
                        }
                        runner.state = next_state;
                        return Some((ev, runner));
                    }
                    runner.state = next_state;
                }
                AttemptState::SendingReady { result, api_key } => {
                    let (emitted, next_state) = transition_after_send(result, api_key);
                    if let Some(ev) = emitted {
                        if let ChatAttemptEvent::Failure(ref f) = ev {
                            runner.tracker.finish_failure(f);
                        }
                        runner.state = next_state;
                        return Some((ev, runner));
                    }
                    runner.state = next_state;
                }
                AttemptState::ReadingError {
                    mut response,
                    status,
                    content_type,
                    floor,
                    quota,
                    api_key,
                    mut buf,
                    mut display_buf,
                } => {
                    runner.tracker.note_headers(status);
                    match response.chunk().await {
                        Ok(Some(chunk)) => {
                            let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
                            if chunk.len() > remaining {
                                if remaining > 0 {
                                    display_buf.extend_from_slice(&chunk[..remaining]);
                                }
                                let body_read = ErrorBodyRead::Truncated;
                                let (error, head) = classify_error_body_with_head(
                                    status,
                                    content_type.as_deref(),
                                    floor,
                                    quota,
                                    &body_read,
                                    &display_buf,
                                    &api_key,
                                );
                                let failure = StreamFailure {
                                    error,
                                    head: Some(head),
                                    delivery: Delivery::Unknown,
                                    observed_output: false,
                                    body_complete: false,
                                };
                                runner.tracker.finish_failure(&failure);
                                runner.state = AttemptState::Finished;
                                return Some((ChatAttemptEvent::Failure(failure), runner));
                            }
                            buf.extend_from_slice(&chunk);
                            display_buf.extend_from_slice(&chunk);
                            runner.state = AttemptState::ReadingError {
                                response,
                                status,
                                content_type,
                                floor,
                                quota,
                                api_key,
                                buf,
                                display_buf,
                            };
                        }
                        Ok(None) => {
                            let body_read = ErrorBodyRead::Complete(buf);
                            let (error, head) = classify_error_body_with_head(
                                status,
                                content_type.as_deref(),
                                floor,
                                quota,
                                &body_read,
                                &display_buf,
                                &api_key,
                            );
                            let delivery =
                                if status == 429 || status == 401 || status == 402 || status == 403
                                {
                                    Delivery::Refused
                                } else {
                                    Delivery::Unknown
                                };
                            let failure = StreamFailure {
                                error,
                                head: Some(head),
                                delivery,
                                observed_output: false,
                                body_complete: true,
                            };
                            runner.tracker.finish_failure(&failure);
                            runner.state = AttemptState::Finished;
                            return Some((ChatAttemptEvent::Failure(failure), runner));
                        }
                        Err(_) => {
                            let body_read = ErrorBodyRead::ReadError;
                            let (error, head) = classify_error_body_with_head(
                                status,
                                content_type.as_deref(),
                                floor,
                                quota,
                                &body_read,
                                &display_buf,
                                &api_key,
                            );
                            let failure = StreamFailure {
                                error,
                                head: Some(head),
                                delivery: Delivery::Unknown,
                                observed_output: false,
                                body_complete: false,
                            };
                            runner.tracker.finish_failure(&failure);
                            runner.state = AttemptState::Finished;
                            return Some((ChatAttemptEvent::Failure(failure), runner));
                        }
                    }
                }
                AttemptState::Receiving {
                    mut raw_stream,
                    mut sniffer,
                    mut decoder,
                    mut head,
                    api_key,
                    mut observed_output,
                } => match raw_stream.next().await {
                    Some(Ok(chunk)) => {
                        let mut pending = VecDeque::new();
                        let mut failed: Option<StreamFailure> = None;
                        if sniffer.decision() == PrefixDecision::NeedMore {
                            let prev_len = sniffer.prefix().len();
                            let decision = sniffer.feed(&chunk);
                            let taken = sniffer.prefix().len().saturating_sub(prev_len);
                            let remainder = &chunk[taken..];
                            match decision {
                                PrefixDecision::NeedMore => {
                                    runner.state = AttemptState::Receiving {
                                        raw_stream,
                                        sniffer,
                                        decoder,
                                        head,
                                        api_key,
                                        observed_output,
                                    };
                                    continue;
                                }
                                PrefixDecision::Html => {
                                    head.service = ServiceCode::HtmlInsteadOfApi;
                                    runner.tracker.emit_stream_rejected(
                                        Some(head.status),
                                        sniffer.prefix(),
                                        observed_output,
                                        Delivery::Refused,
                                    );
                                    failed = Some(StreamFailure {
                                        error: GatewayError::Upstream(
                                            head.status,
                                            "html_instead_of_api".to_owned(),
                                        ),
                                        head: Some(head.clone()),
                                        delivery: Delivery::Refused,
                                        observed_output,
                                        body_complete: false,
                                    });
                                }
                                PrefixDecision::Unrecognized => {
                                    tracing::warn!(
                                        status = head.status,
                                        prefix_len = sniffer.prefix().len(),
                                        prefix_kind = classify_prefix_kind(sniffer.prefix()),
                                        "stream_unrecognized_prefix"
                                    );
                                    runner.tracker.emit_stream_rejected(
                                        Some(head.status),
                                        sniffer.prefix(),
                                        observed_output,
                                        Delivery::Unknown,
                                    );
                                    failed = Some(StreamFailure {
                                        error: GatewayError::Upstream(
                                            head.status,
                                            "unrecognized_stream_format".to_owned(),
                                        ),
                                        head: Some(head.clone()),
                                        delivery: Delivery::Unknown,
                                        observed_output,
                                        body_complete: false,
                                    });
                                }
                                PrefixDecision::Api => {
                                    push_decoded_slice(
                                        &mut decoder,
                                        sniffer.prefix(),
                                        &head,
                                        &mut observed_output,
                                        &mut pending,
                                        &mut failed,
                                    );
                                    if failed.is_none() && !remainder.is_empty() {
                                        push_decoded_slice(
                                            &mut decoder,
                                            remainder,
                                            &head,
                                            &mut observed_output,
                                            &mut pending,
                                            &mut failed,
                                        );
                                    }
                                }
                            }
                        } else {
                            push_decoded_slice(
                                &mut decoder,
                                &chunk,
                                &head,
                                &mut observed_output,
                                &mut pending,
                                &mut failed,
                            );
                        }
                        if let Some(failure) = failed {
                            pending.push_back(ChatAttemptEvent::Failure(failure));
                            runner.state = AttemptState::Draining {
                                pending,
                                next: Box::new(AttemptState::Finished),
                            };
                            continue;
                        }
                        let next = AttemptState::Receiving {
                            raw_stream,
                            sniffer,
                            decoder,
                            head,
                            api_key,
                            observed_output,
                        };
                        if pending.is_empty() {
                            runner.state = next;
                        } else {
                            runner.state = AttemptState::Draining {
                                pending,
                                next: Box::new(next),
                            };
                        }
                    }
                    Some(Err(err)) => {
                        observed_output |= decoder.observed_output();
                        let failure = StreamFailure {
                            error: network_error(err, &api_key),
                            head: Some(head),
                            delivery: if observed_output {
                                Delivery::Partial
                            } else {
                                Delivery::Unknown
                            },
                            observed_output,
                            body_complete: false,
                        };
                        runner.tracker.finish_failure(&failure);
                        runner.state = AttemptState::Finished;
                        return Some((ChatAttemptEvent::Failure(failure), runner));
                    }
                    None => {
                        let mut pending = VecDeque::new();
                        let mut failed: Option<StreamFailure> = None;
                        if sniffer.decision() == PrefixDecision::NeedMore {
                            match sniffer.finish() {
                                PrefixDecision::Html => {
                                    head.service = ServiceCode::HtmlInsteadOfApi;
                                    runner.tracker.emit_stream_rejected(
                                        Some(head.status),
                                        sniffer.prefix(),
                                        observed_output,
                                        Delivery::Refused,
                                    );
                                    failed = Some(StreamFailure {
                                        error: GatewayError::Upstream(
                                            head.status,
                                            "html_instead_of_api".to_owned(),
                                        ),
                                        head: Some(head.clone()),
                                        delivery: Delivery::Refused,
                                        observed_output,
                                        body_complete: false,
                                    });
                                }
                                PrefixDecision::Api => {
                                    push_decoded_slice(
                                        &mut decoder,
                                        sniffer.prefix(),
                                        &head,
                                        &mut observed_output,
                                        &mut pending,
                                        &mut failed,
                                    );
                                    if failed.is_none()
                                        && let Err(fault) = decoder.eof()
                                    {
                                        observed_output |= decoder.observed_output();
                                        failed = Some(StreamFailure {
                                            error: GatewayError::Network(format!(
                                                "stream ended unexpectedly: {}",
                                                fault.reason
                                            )),
                                            head: Some(head.clone()),
                                            delivery: if observed_output {
                                                Delivery::Partial
                                            } else {
                                                Delivery::Unknown
                                            },
                                            observed_output,
                                            body_complete: false,
                                        });
                                    }
                                }
                                PrefixDecision::Unrecognized | PrefixDecision::NeedMore => {
                                    tracing::warn!(
                                        status = head.status,
                                        prefix_len = sniffer.prefix().len(),
                                        prefix_kind = classify_prefix_kind(sniffer.prefix()),
                                        "stream_unrecognized_prefix"
                                    );
                                    runner.tracker.emit_stream_rejected(
                                        Some(head.status),
                                        sniffer.prefix(),
                                        observed_output,
                                        Delivery::Unknown,
                                    );
                                    failed = Some(StreamFailure {
                                        error: GatewayError::Network(
                                            "stream ended unexpectedly: unrecognized_stream_format"
                                                .to_owned(),
                                        ),
                                        head: Some(head.clone()),
                                        delivery: Delivery::Unknown,
                                        observed_output,
                                        body_complete: false,
                                    });
                                }
                            }
                        } else if let Err(fault) = decoder.eof() {
                            observed_output |= decoder.observed_output();
                            failed = Some(StreamFailure {
                                error: GatewayError::Network(format!(
                                    "stream ended unexpectedly: {}",
                                    fault.reason
                                )),
                                head: Some(head.clone()),
                                delivery: if observed_output {
                                    Delivery::Partial
                                } else {
                                    Delivery::Unknown
                                },
                                observed_output,
                                body_complete: false,
                            });
                        }
                        if let Some(failure) = failed {
                            pending.push_back(ChatAttemptEvent::Failure(failure));
                        }
                        if pending.is_empty() {
                            runner.tracker.finish_ok();
                            return None;
                        }
                        runner.state = AttemptState::Draining {
                            pending,
                            next: Box::new(AttemptState::Finished),
                        };
                    }
                },
            }
        }
    })
    .boxed()
}

type SendFuture = Pin<Box<dyn Future<Output = Result<Response, reqwest::Error>> + Send>>;
type RawBytesStream = BoxStream<'static, Result<bytes::Bytes, reqwest::Error>>;

enum AttemptState {
    Sending {
        fut: SendFuture,
        api_key: String,
    },
    SendingReady {
        result: Result<Response, reqwest::Error>,
        api_key: String,
    },
    ReadingError {
        response: Response,
        status: u16,
        content_type: Option<String>,
        floor: RetryFloor,
        quota: Option<QuotaHeaders>,
        api_key: String,
        buf: Vec<u8>,
        display_buf: Vec<u8>,
    },
    Receiving {
        raw_stream: RawBytesStream,
        sniffer: PrefixAnalyzer,
        decoder: ChatSseDecoder,
        head: ResponseHead,
        api_key: String,
        observed_output: bool,
    },
    Draining {
        pending: VecDeque<ChatAttemptEvent>,
        next: Box<AttemptState>,
    },
    Finished,
}

fn classify_prefix_kind(bytes: &[u8]) -> &'static str {
    let trimmed = bytes
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace())
        .collect::<Vec<_>>();
    if trimmed.is_empty() {
        return "empty";
    }
    match trimmed[0] {
        b'{' | b'[' => "json",
        b'<' => "markup",
        b if b.is_ascii_graphic() => "text",
        _ => "binary",
    }
}

fn push_decoded_slice(
    decoder: &mut ChatSseDecoder,
    bytes: &[u8],
    head: &ResponseHead,
    observed_output: &mut bool,
    pending: &mut VecDeque<ChatAttemptEvent>,
    failed: &mut Option<StreamFailure>,
) {
    let (batch, fault) = decoder.push_with_events(bytes);
    *observed_output |= batch.observed_output || decoder.observed_output();
    for decoded in batch.events {
        match decoded {
            Decoded::TextDelta(text) => {
                *observed_output = true;
                pending.push_back(ChatAttemptEvent::Event(ChatEvent::Delta(text)));
            }
            Decoded::Usage(raw) => {
                let legacy = raw_usage_to_legacy(&raw);
                pending.push_back(ChatAttemptEvent::Event(ChatEvent::RawUsage(raw)));
                pending.push_back(ChatAttemptEvent::Event(ChatEvent::Usage(legacy)));
            }
            Decoded::Progress => {
                pending.push_back(ChatAttemptEvent::Event(ChatEvent::Progress));
            }
            Decoded::Terminal(terminal) => {
                if matches!(terminal, ChatTerminal::Calls(_)) {
                    *observed_output = true;
                }
                pending.push_back(ChatAttemptEvent::Event(ChatEvent::Terminal(
                    terminal.clone(),
                )));
                match terminal {
                    ChatTerminal::Text => {
                        pending.push_back(ChatAttemptEvent::Event(ChatEvent::Done));
                    }
                    ChatTerminal::Calls(calls) => {
                        pending.push_back(ChatAttemptEvent::Event(ChatEvent::ToolCalls(calls)));
                        pending.push_back(ChatAttemptEvent::Event(ChatEvent::Done));
                    }
                    ChatTerminal::Truncated => {
                        pending.push_back(ChatAttemptEvent::Event(ChatEvent::FinishReason(
                            "length".to_owned(),
                        )));
                        pending.push_back(ChatAttemptEvent::Event(ChatEvent::Done));
                    }
                    ChatTerminal::Filtered => {
                        pending.push_back(ChatAttemptEvent::Event(ChatEvent::FinishReason(
                            "content_filter".to_owned(),
                        )));
                        pending.push_back(ChatAttemptEvent::Event(ChatEvent::Done));
                    }
                }
            }
        }
    }
    if let Some(fault) = fault {
        *observed_output |= decoder.observed_output();
        *failed = Some(StreamFailure {
            error: GatewayError::Network(format!("stream protocol error: {}", fault.reason)),
            head: Some(head.clone()),
            delivery: if *observed_output {
                Delivery::Partial
            } else {
                Delivery::Unknown
            },
            observed_output: *observed_output,
            body_complete: false,
        });
    }
}

fn raw_usage_to_legacy(raw: &RawUsagePresence) -> Usage {
    let prompt_tokens = raw
        .prompt_tokens
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let completion_tokens = raw
        .completion_tokens
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let total_tokens = raw
        .total_tokens
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let cached_tokens = raw
        .cached_tokens
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    Usage {
        prompt_tokens,
        completion_tokens,
        total_tokens,
        cached_tokens,
        prompt_cache_hit_tokens: cached_tokens,
    }
}

fn redact_gateway_text(text: &str, api_key: &str) -> String {
    let redacted = redact_secrets(text);
    if api_key.len() >= 8 && redacted.contains(api_key) {
        redacted.replace(api_key, "[REDACTED]")
    } else {
        redacted
    }
}

fn network_error(err: reqwest::Error, api_key: &str) -> GatewayError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&err);
    while let Some(current) = source {
        if let Some(io_err) = current.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::ConnectionReset
        {
            return GatewayError::ConnectionReset;
        }
        source = current.source();
    }
    GatewayError::Network(redact_gateway_text(&err.to_string(), api_key))
}

async fn read_error_body_bounded(mut response: Response, max_bytes: usize) -> (ErrorBodyRead, Vec<u8>) {
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes.saturating_sub(buf.len());
                if chunk.len() > remaining {
                    if remaining > 0 {
                        buf.extend_from_slice(&chunk[..remaining]);
                    }
                    return (ErrorBodyRead::Truncated, buf);
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => return (ErrorBodyRead::Complete(buf.clone()), buf),
            Err(_) => return (ErrorBodyRead::ReadError, buf),
        }
    }
}

/// Parses `Retry-After` and `Date` headers into a [`RetryFloor`].
///
/// Empty, non-UTF-8, or conflicting duplicate headers yield [`RetryFloor::Manual`]
/// rather than silently dropping server backpressure.
pub fn parse_retry_floor(headers: &HeaderMap, now: SystemTime) -> RetryFloor {
    let mut retry_value: Option<&str> = None;
    for raw in headers.get_all(RETRY_AFTER) {
        let Ok(text) = raw.to_str() else {
            return RetryFloor::Manual;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return RetryFloor::Manual;
        }
        if let Some(prev) = retry_value {
            if prev != trimmed {
                return RetryFloor::Manual;
            }
        } else {
            retry_value = Some(trimmed);
        }
    }
    let Some(retry_str) = retry_value else {
        return RetryFloor::Absent;
    };

    let mut date_value: Option<&str> = None;
    for raw in headers.get_all(DATE) {
        let Ok(text) = raw.to_str() else {
            return RetryFloor::Manual;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return RetryFloor::Manual;
        }
        if let Some(prev) = date_value {
            if prev != trimmed {
                return RetryFloor::Manual;
            }
        } else {
            date_value = Some(trimmed);
        }
    }
    retry_floor(Some(retry_str), date_value, now)
}

/// Maps a [`GatewayError`] back to its exact [`ServiceCode`] when present.
pub fn service_code_from_gateway_error(err: &GatewayError) -> ServiceCode {
    match err {
        GatewayError::RateLimited { code, .. } => match code.as_deref() {
            Some("gateway_queue_full" | "gateway_concurrency_limit") => ServiceCode::QueueFull,
            _ => ServiceCode::Other,
        },
        GatewayError::Forbidden { code, .. } => match code.as_deref() {
            Some("service_paused") => ServiceCode::Paused,
            Some("client_not_allowed") => ServiceCode::ClientNotAllowed,
            _ => ServiceCode::Other,
        },
        GatewayError::Upstream(_, message) => match message.trim() {
            "html_instead_of_api" => ServiceCode::HtmlInsteadOfApi,
            "invalid_prompt" => ServiceCode::InvalidPrompt,
            "context_length_exceeded" => ServiceCode::ContextTooLong,
            _ => ServiceCode::Other,
        },
        _ => ServiceCode::Other,
    }
}

fn retry_floor_secs(floor: RetryFloor) -> Option<u64> {
    match floor {
        RetryFloor::After(dur) => Some(dur.as_secs()),
        RetryFloor::Absent | RetryFloor::Manual => None,
    }
}

async fn classify_error_response(response: Response, api_key: &str) -> GatewayError {
    let status = response.status().as_u16();
    let floor = parse_retry_floor(response.headers(), SystemTime::now());
    let quota_headers = parse_quota_headers(response.headers());
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let (body_read, display_bytes) = read_error_body_bounded(response, MAX_ERROR_BODY_BYTES).await;
    let (err, _) = classify_error_body_with_head(
        status,
        content_type.as_deref(),
        floor,
        quota_headers,
        &body_read,
        &display_bytes,
        api_key,
    );
    err
}

fn classify_error_body_with_head(
    status: u16,
    content_type: Option<&str>,
    floor: RetryFloor,
    quota_headers: Option<QuotaHeaders>,
    body_read: &ErrorBodyRead,
    display_bytes: &[u8],
    api_key: &str,
) -> (GatewayError, ResponseHead) {
    let retry_after_secs = retry_floor_secs(floor);
    let service = if looks_like_html(content_type, display_bytes) {
        ServiceCode::HtmlInsteadOfApi
    } else {
        classify_error_body(status, content_type, body_read)
    };
    let head = ResponseHead {
        status,
        service,
        floor,
        quota: quota_headers,
    };
    if service == ServiceCode::HtmlInsteadOfApi {
        // Never leak raw HTML, cookies, or page fragments into UI/errors.
        return (
            GatewayError::Upstream(status, "html_instead_of_api".to_owned()),
            head,
        );
    }
    let body = String::from_utf8_lossy(display_bytes).into_owned();
    let code = if body_read.complete_bytes().is_some() {
        extract_error_code(&body)
    } else {
        None
    };
    if code.as_deref() == Some("resale_multi_ip_detected") {
        return (
            GatewayError::MultiIp {
                quota_headers: quota_headers.map(Box::new),
            },
            head,
        );
    }
    match service {
        ServiceCode::QueueFull => {
            let err = match status {
                401 => GatewayError::Unauthorized,
                402 => GatewayError::PaymentRequired("gateway_queue_full".to_owned()),
                403 => GatewayError::Forbidden {
                    code: Some("gateway_queue_full".to_owned()),
                    message: "gateway_queue_full".to_owned(),
                    quota_headers: quota_headers.map(Box::new),
                },
                _ => GatewayError::RateLimited {
                    retry_after_secs,
                    code: Some("gateway_queue_full".to_owned()),
                    message: "gateway_queue_full".to_owned(),
                    quota_headers: quota_headers.map(Box::new),
                },
            };
            return (err, head);
        }
        ServiceCode::Paused => {
            return (
                GatewayError::Forbidden {
                    code: Some("service_paused".to_owned()),
                    message: "service_paused".to_owned(),
                    quota_headers: quota_headers.map(Box::new),
                },
                head,
            );
        }
        ServiceCode::ClientNotAllowed => {
            return (
                GatewayError::Forbidden {
                    code: Some("client_not_allowed".to_owned()),
                    message: "client_not_allowed".to_owned(),
                    quota_headers: quota_headers.map(Box::new),
                },
                head,
            );
        }
        ServiceCode::InvalidPrompt => {
            return (
                GatewayError::Upstream(status, "invalid_prompt".to_owned()),
                head,
            );
        }
        ServiceCode::ContextTooLong => {
            return (
                GatewayError::Upstream(status, "context_length_exceeded".to_owned()),
                head,
            );
        }
        ServiceCode::HtmlInsteadOfApi | ServiceCode::Other => {}
    }

    let message = extract_error_message(&body, api_key);
    let err = match status {
        401 => GatewayError::Unauthorized,
        402 => GatewayError::PaymentRequired(message),
        403 => match code.as_deref() {
            Some("tier_required") => GatewayError::TierRequired(message),
            _ => GatewayError::Forbidden {
                code,
                message,
                quota_headers: quota_headers.map(Box::new),
            },
        },
        429 => GatewayError::RateLimited {
            retry_after_secs,
            code,
            message,
            quota_headers: quota_headers.map(Box::new),
        },
        code => GatewayError::Upstream(code, message),
    };
    (err, head)
}

fn extract_error_code(body: &str) -> Option<String> {
    let value = serde_json::from_str::<serde_json::Value>(body).ok()?;
    let raw = value
        .pointer("/error/code")
        .and_then(serde_json::Value::as_str)
        .or_else(|| value.get("code").and_then(serde_json::Value::as_str))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(80).collect())
}

fn extract_error_message(body: &str, api_key: &str) -> String {
    let from_json = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .pointer("/error/message")
                .and_then(serde_json::Value::as_str)
                .or_else(|| value.get("error").and_then(serde_json::Value::as_str))
                .or_else(|| value.get("message").and_then(serde_json::Value::as_str))
                .or_else(|| value.get("detail").and_then(serde_json::Value::as_str))
                .map(str::to_owned)
        });
    let raw = from_json.unwrap_or_else(|| body.trim().to_owned());
    let truncated: String = raw.trim().chars().take(400).collect();
    redact_gateway_text(&truncated, api_key)
}

fn parse_models(body: &str) -> Result<Vec<String>, String> {
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|err| format!("invalid /models JSON: {err}"))?;

    let entries: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(map) => {
            let list = map
                .get("data")
                .or_else(|| map.get("models"))
                .and_then(serde_json::Value::as_array);
            match list {
                Some(items) => items.iter().collect(),
                None => return Err("unexpected /models response shape".to_owned()),
            }
        }
        _ => return Err("unexpected /models response shape".to_owned()),
    };

    let mut models: Vec<String> = Vec::with_capacity(entries.len());
    for entry in entries {
        let id = match entry {
            serde_json::Value::String(id) => Some(id.clone()),
            serde_json::Value::Object(map) => map
                .get("id")
                .or_else(|| map.get("name"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
            _ => None,
        };
        if let Some(id) = id
            && !id.is_empty()
            && !models.contains(&id)
        {
            models.push(id);
        }
    }
    Ok(models)
}

#[derive(Debug, Deserialize)]
struct WireUsage {
    #[serde(default)]
    prompt_tokens: Option<u32>,
    #[serde(default)]
    completion_tokens: Option<u32>,
    #[serde(default)]
    total_tokens: Option<u32>,
    #[serde(default)]
    cached_tokens: Option<u32>,
    #[serde(default)]
    prompt_cache_hit_tokens: Option<u32>,
    #[serde(default)]
    prompt_tokens_details: Option<PromptTokensDetails>,
}

#[derive(Debug, Deserialize)]
struct PromptTokensDetails {
    #[serde(default)]
    cached_tokens: Option<u32>,
}

/// Resolves `cached_tokens` presence across compatible wire aliases without
/// collapsing missing metrics to `0` or accepting conflicting aliases.
pub fn resolve_cached_tokens_presence(
    detail_cached: Option<u32>,
    cached_tokens: Option<u32>,
    prompt_cache_hit_tokens: Option<u32>,
) -> Option<u64> {
    let mut resolved: Option<u32> = None;
    for candidate in [detail_cached, cached_tokens, prompt_cache_hit_tokens]
        .into_iter()
        .flatten()
    {
        if let Some(prev) = resolved {
            if prev != candidate {
                return None;
            }
        } else {
            resolved = Some(candidate);
        }
    }
    resolved.map(u64::from)
}

/// Wire usage paired with explicit `Option<u64>` presence for cache metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedUsage {
    pub usage: Usage,
    pub prompt_tokens_opt: Option<u64>,
    pub completion_tokens_opt: Option<u64>,
    pub cached_tokens_opt: Option<u64>,
}

impl WireUsage {
    fn into_parsed_usage(self) -> ParsedUsage {
        let detail_cached = self
            .prompt_tokens_details
            .and_then(|details| details.cached_tokens);
        let cached_tokens_opt = resolve_cached_tokens_presence(
            detail_cached,
            self.cached_tokens,
            self.prompt_cache_hit_tokens,
        );
        let cached_u32 = cached_tokens_opt
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let prompt_cache_hit_tokens = match (cached_tokens_opt, self.prompt_cache_hit_tokens) {
            (Some(_), Some(hit)) => hit,
            (Some(_), None) => cached_u32,
            (None, _) => 0,
        };
        let usage = Usage {
            prompt_tokens: self.prompt_tokens.unwrap_or(0),
            completion_tokens: self.completion_tokens.unwrap_or(0),
            total_tokens: self.total_tokens.unwrap_or(0),
            cached_tokens: cached_u32,
            prompt_cache_hit_tokens,
        };
        ParsedUsage {
            usage,
            prompt_tokens_opt: self.prompt_tokens.map(u64::from),
            completion_tokens_opt: self.completion_tokens.map(u64::from),
            cached_tokens_opt,
        }
    }

    #[allow(dead_code)]
    fn into_usage_frame(self, charge: ChargeId, final_sample: bool) -> UsageFrame {
        let parsed = self.into_parsed_usage();
        UsageFrame {
            charge,
            input: parsed.prompt_tokens_opt.map(Tokens),
            cached: parsed.cached_tokens_opt.map(Tokens),
            output: parsed.completion_tokens_opt.map(Tokens),
            final_sample,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::{self, JoinHandle};

    use super::*;

    const SSE_BODY: &str = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"Привет, \"}}]}\n\n",
        "data: {\"choices\":[{\"delta\":{\"content\":\"мир\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,",
        "\"total_tokens\":15,\"cached_tokens\":4}}\n\n",
        "data: [DONE]\n\n",
    );

    struct MockResponse {
        status: &'static str,
        headers: Vec<(&'static str, &'static str)>,
        body: String,
    }

    impl MockResponse {
        fn new(status: &'static str, body: impl Into<String>) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: body.into(),
            }
        }

        fn header(mut self, name: &'static str, value: &'static str) -> Self {
            self.headers.push((name, value));
            self
        }
    }

    struct MockServer {
        base_url: String,
        handle: Option<JoinHandle<String>>,
    }

    impl MockServer {
        fn start(response: MockResponse) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end: Option<usize> = None;
                let mut content_length = 0usize;
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if header_end.is_none()
                                && let Some(pos) =
                                    buf.windows(4).position(|window| window == b"\r\n\r\n")
                            {
                                header_end = Some(pos + 4);
                                let headers = String::from_utf8_lossy(&buf[..pos]);
                                for line in headers.lines() {
                                    if let Some((name, value)) = line.split_once(':')
                                        && name.eq_ignore_ascii_case("content-length")
                                    {
                                        content_length = value.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            if let Some(end) = header_end
                                && buf.len() >= end + content_length
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let request = String::from_utf8_lossy(&buf).to_string();
                let mut head = format!("HTTP/1.1 {}\r\n", response.status);
                let has_content_type = response
                    .headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
                if !has_content_type {
                    head.push_str("Content-Type: application/json\r\n");
                }
                for (name, value) in &response.headers {
                    head.push_str(&format!("{name}: {value}\r\n"));
                }
                head.push_str(&format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n",
                    response.body.len()
                ));
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(response.body.as_bytes());
                let _ = stream.flush();
                request
            });
            Self {
                base_url: format!("http://{addr}/v1"),
                handle: Some(handle),
            }
        }

        fn finish(mut self) -> String {
            self.handle.take().unwrap().join().unwrap()
        }
    }

    fn sample_key() -> String {
        format!("hub_sk_{}", "0123456789abcdef".repeat(2))
    }

    fn client(server: &MockServer) -> GatewayClient {
        GatewayClient::new(server.base_url.clone(), sample_key()).unwrap()
    }

    #[tokio::test]
    async fn fetch_models_returns_unique_aliases_and_sends_auth() {
        let body = r#"{"object":"list","data":[{"id":"deepseek"},{"id":"glm"},{"id":"deepseek"}]}"#;
        let server = MockServer::start(MockResponse::new("200 OK", body));
        let client = client(&server);

        let models = client.fetch_models().await.unwrap();
        assert_eq!(models, vec!["deepseek", "glm"]);

        let request = server.finish();
        assert!(request.starts_with("GET /v1/models HTTP/1.1"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {}", sample_key()))
        );
    }

    #[tokio::test]
    async fn fetch_models_accepts_bare_string_array() {
        let server = MockServer::start(MockResponse::new("200 OK", r#"["deepseek","glm"]"#));
        let client = client(&server);
        assert_eq!(client.fetch_models().await.unwrap(), vec!["deepseek", "glm"]);
        let _ = server.finish();
    }

    #[tokio::test]
    async fn stream_chat_parses_sse_deltas_usage_and_done() {
        let server = MockServer::start(
            MockResponse::new("200 OK", SSE_BODY).header("Content-Type", "text/event-stream"),
        );
        let client = client(&server);
        let request = ChatRequest::new("deepseek", vec![ChatMessage::user("Привет")]);
        let mut stream = client.stream_chat(&request).await.unwrap();

        let mut events = Vec::new();
        while let Some(event) = stream.next().await {
            events.push(event.unwrap());
        }

        assert_eq!(
            events,
            vec![
                ChatEvent::Delta("Привет, ".to_owned()),
                ChatEvent::Delta("мир".to_owned()),
                ChatEvent::Usage(Usage {
                    prompt_tokens: 10,
                    completion_tokens: 5,
                    total_tokens: 15,
                    cached_tokens: 4,
                    prompt_cache_hit_tokens: 4,
                }),
                ChatEvent::Done,
            ]
        );

        let request_text = server.finish();
        assert!(request_text.starts_with("POST /v1/chat/completions HTTP/1.1"));
        assert!(request_text.contains("\"stream\":true"));
        assert!(request_text.contains("Привет"));
        assert!(
            request_text
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {}", sample_key()))
        );
    }

    #[tokio::test]
    async fn stream_chat_reads_cached_tokens_from_prompt_details() {
        let body = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":20,\"completion_tokens\":1,",
            "\"total_tokens\":21,\"prompt_tokens_details\":{\"cached_tokens\":7}}}\n\n",
            "data: [DONE]\n\n",
        );
        let server = MockServer::start(
            MockResponse::new("200 OK", body).header("Content-Type", "text/event-stream"),
        );
        let client = client(&server);
        let request = ChatRequest::new("glm", vec![ChatMessage::user("hi")]);
        let mut stream = client.stream_chat(&request).await.unwrap();

        let mut usage = None;
        while let Some(event) = stream.next().await {
            if let ChatEvent::Usage(value) = event.unwrap() {
                usage = Some(value);
            }
        }
        let usage = usage.expect("usage event");
        assert_eq!(usage.cached_tokens, 7);
        assert_eq!(usage.prompt_cache_hit_tokens, 7);
        let _ = server.finish();
    }

    #[tokio::test]
    async fn unauthorized_maps_to_typed_error() {
        let server = MockServer::start(MockResponse::new(
            "401 Unauthorized",
            r#"{"error":{"message":"invalid key"}}"#,
        ));
        let client = client(&server);
        let err = client.fetch_models().await.unwrap_err();
        assert!(matches!(err, GatewayError::Unauthorized));
        let _ = server.finish();
    }

    #[tokio::test]
    async fn forbidden_unknown_maps_to_forbidden_and_tier_code_maps_to_tier_required() {
        let key = sample_key();
        let bearer = format!("tok_{}", "9876543210fedcba".repeat(2));
        let body = format!(
            r#"{{"error":{{"message":"access denied for {key} with Bearer {bearer}"}}}}"#
        );
        let server = MockServer::start(MockResponse::new("403 Forbidden", body));
        let gw_client = client(&server);
        let err = gw_client.fetch_models().await.unwrap_err();
        match err {
            GatewayError::Forbidden { message, .. } => {
                assert!(message.contains("access denied"));
                assert!(!message.contains(&key));
                assert!(!message.contains(&bearer));
                assert!(message.contains("[REDACTED]"));
            }
            other => panic!("unexpected error for unknown 403: {other:?}"),
        }
        let _ = server.finish();

        let tier_server = MockServer::start(MockResponse::new(
            "403 Forbidden",
            r#"{"error":{"code":"tier_required","message":"upgrade plan"}}"#,
        ));
        let tier_client = client(&tier_server);
        let tier_err = tier_client.fetch_models().await.unwrap_err();
        assert!(matches!(tier_err, GatewayError::TierRequired(_)));
        let _ = tier_server.finish();

        let qf_401 = MockServer::start(MockResponse::new(
            "401 Unauthorized",
            r#"{"error":{"code":"gateway_queue_full","message":"busy"}}"#,
        ));
        let qf_401_client = client(&qf_401);
        assert!(matches!(
            qf_401_client.fetch_models().await.unwrap_err(),
            GatewayError::Unauthorized
        ));
        let _ = qf_401.finish();

        let qf_403 = MockServer::start(MockResponse::new(
            "403 Forbidden",
            r#"{"error":{"code":"gateway_queue_full","message":"busy"}}"#,
        ));
        let qf_403_client = client(&qf_403);
        assert!(matches!(
            qf_403_client.fetch_models().await.unwrap_err(),
            GatewayError::Forbidden { .. }
        ));
        let _ = qf_403.finish();

        let qf_402 = MockServer::start(MockResponse::new(
            "402 Payment Required",
            r#"{"error":{"code":"gateway_queue_full","message":"busy"}}"#,
        ));
        let qf_402_client = client(&qf_402);
        assert!(matches!(
            qf_402_client.fetch_models().await.unwrap_err(),
            GatewayError::PaymentRequired(_)
        ));
        let _ = qf_402.finish();
    }

    #[tokio::test]
    async fn rate_limit_parses_retry_after_code_and_quota_headers() {
        let server = MockServer::start(
            MockResponse::new(
                "429 Too Many Requests",
                r#"{"error":{"code":"five_hour_budget","message":"slow down"}}"#,
            )
            .header("Retry-After", "120")
            .header("x-hubneuro-5h-limit-microusd", "200000000")
            .header("x-hubneuro-5h-remaining-microusd", "0")
            .header("x-hubneuro-weekly-limit-microusd", "1000000000")
            .header("x-hubneuro-weekly-remaining-microusd", "400000000"),
        );
        let client = client(&server);
        let request = ChatRequest::new("deepseek", vec![ChatMessage::user("hi")]);
        let err = match client.stream_chat(&request).await {
            Ok(_) => panic!("expected rate limit error"),
            Err(err) => err,
        };
        match err {
            GatewayError::RateLimited {
                retry_after_secs,
                code,
                message,
                quota_headers,
            } => {
                assert_eq!(retry_after_secs, Some(120));
                assert_eq!(code.as_deref(), Some("five_hour_budget"));
                assert_eq!(message, "slow down");
                let headers = quota_headers.expect("expected quota headers");
                assert_eq!(headers.five_hour_remaining_micro_usd, Some(0));
                assert_eq!(headers.weekly_remaining_micro_usd, Some(400_000_000));
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let _ = server.finish();
    }

    #[tokio::test]
    async fn stream_chat_emits_quota_headers_before_deltas() {
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Привет\"},\"finish_reason\":\"stop\"}]}\n\n\
                   data: [DONE]\n\n";
        let server = MockServer::start(
            MockResponse::new("200 OK", sse)
                .header("Content-Type", "text/event-stream")
                .header("x-ratelimit-limit-requests", "20")
                .header("x-ratelimit-remaining-requests", "19")
                .header("x-hubneuro-5h-limit-microusd", "200000000")
                .header("x-hubneuro-5h-remaining-microusd", "195000000"),
        );
        let client = client(&server);
        let request = ChatRequest::new("deepseek", vec![ChatMessage::user("hi")]);
        let mut stream = client.stream_chat(&request).await.unwrap();
        let mut events = Vec::new();
        while let Some(item) = next_chat_event(&mut stream).await {
            events.push(item.unwrap());
        }
        assert!(matches!(
            events.first(),
            Some(ChatEvent::QuotaHeaders(h))
                if h.five_hour_remaining_micro_usd == Some(195_000_000)
                    && h.remaining_requests == Some(19)
        ));
        assert!(matches!(events.get(1), Some(ChatEvent::Delta(s)) if s == "Привет"));
        assert!(matches!(events.last(), Some(ChatEvent::Done)));
        let _ = server.finish();
    }

    #[tokio::test]
    async fn rate_limit_without_retry_after_has_none() {
        let server = MockServer::start(MockResponse::new("429 Too Many Requests", "limited"));
        let client = client(&server);
        let err = client.fetch_models().await.unwrap_err();
        match err {
            GatewayError::RateLimited {
                retry_after_secs,
                code,
                ..
            } => {
                assert_eq!(retry_after_secs, None);
                assert_eq!(code, None);
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let _ = server.finish();
    }

    #[tokio::test]
    async fn server_errors_map_to_upstream_error() {
        let server = MockServer::start(MockResponse::new(
            "503 Service Unavailable",
            r#"{"error":{"message":"gateway restarting"}}"#,
        ));
        let client = client(&server);
        let err = client.fetch_models().await.unwrap_err();
        match err {
            GatewayError::Upstream(code, message) => {
                assert_eq!(code, 503);
                assert_eq!(message, "gateway restarting");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let _ = server.finish();
    }

    #[tokio::test]
    async fn connection_failure_maps_to_network_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let client = GatewayClient::new(format!("http://{addr}/v1"), sample_key()).unwrap();
        let err = client.fetch_models().await.unwrap_err();
        assert!(matches!(err, GatewayError::Network(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn invalid_models_json_maps_to_upstream_error() {
        let server = MockServer::start(MockResponse::new("200 OK", "not json"));
        let client = client(&server);
        let err = client.fetch_models().await.unwrap_err();
        match err {
            GatewayError::Upstream(code, message) => {
                assert_eq!(code, 200);
                assert!(message.contains("invalid /models JSON"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let _ = server.finish();
    }

    #[tokio::test]
    async fn stream_chat_assembles_fragmented_tool_calls() {
        let body = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",",
            "\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"pa\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,",
            "\"function\":{\"arguments\":\"th\\\":\\\"notes.txt\\\"}\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_2\",",
            "\"function\":{\"name\":\"glob\",\"arguments\":\"{\\\"pattern\\\":\\\"*.rs\\\"}\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n",
        );
        let server = MockServer::start(
            MockResponse::new("200 OK", body).header("Content-Type", "text/event-stream"),
        );
        let client = client(&server);
        let request = ChatRequest::new("deepseek", vec![ChatMessage::user("hi")]);
        let mut stream = client.stream_chat(&request).await.unwrap();

        let mut events = Vec::new();
        while let Some(event) = stream.next().await {
            events.push(event.unwrap());
        }

        assert_eq!(
            events,
            vec![
                ChatEvent::ToolCalls(vec![
                    ToolCall::new("call_1", "read_file", r#"{"path":"notes.txt"}"#),
                    ToolCall::new("call_2", "glob", r#"{"pattern":"*.rs"}"#),
                ]),
                ChatEvent::Done,
            ]
        );
        let _ = server.finish();
    }

    #[tokio::test]
    async fn stream_chat_rejects_tool_calls_without_finish_reason() {
        let body = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_9\",",
            "\"function\":{\"name\":\"glob\",\"arguments\":\"{\\\"pattern\\\":\\\"*\\\"}\"}}]}}]}\n\n",
            "data: [DONE]\n\n",
        );
        let server = MockServer::start(
            MockResponse::new("200 OK", body).header("Content-Type", "text/event-stream"),
        );
        let client = client(&server);
        let request = ChatRequest::new("deepseek", vec![ChatMessage::user("hi")]);
        let mut stream = client.stream_chat(&request).await.unwrap();

        let first = stream.next().await.expect("expected error event");
        assert!(matches!(first, Err(GatewayError::Network(_))));
        assert!(stream.next().await.is_none());
        let _ = server.finish();
    }

    #[tokio::test]
    async fn stream_chat_rejects_html_200_and_preserves_usage_presence() {
        let html_server = MockServer::start(
            MockResponse::new("200 OK", "<!DOCTYPE html><html><body>secret-cookie</body></html>")
                .header("Content-Type", "text/event-stream"),
        );
        let html_client = client(&html_server);
        let err = match html_client
            .stream_chat(&ChatRequest::new("deepseek", vec![ChatMessage::user("hi")]))
            .await
        {
            Err(err) => err,
            Ok(mut stream) => {
                let first = stream.next().await.expect("html 200 must yield error event");
                first.expect_err("html 200 event must be Err")
            }
        };
        assert_eq!(service_code_from_gateway_error(&err), ServiceCode::HtmlInsteadOfApi);
        assert!(!err.to_string().contains("secret-cookie"));
        let _ = html_server.finish();

        // Missing cached field stays None; explicit 0 stays Some(0); conflicting aliases yield None.
        let omitted: WireUsage =
            serde_json::from_str(r#"{"prompt_tokens":100,"completion_tokens":10}"#).unwrap();
        let omitted_frame = omitted.into_usage_frame(ChargeId::new(1, 1, 0), true);
        assert_eq!(omitted_frame.cached, None);

        let explicit_zero: WireUsage = serde_json::from_str(
            r#"{"prompt_tokens":100,"completion_tokens":10,"cached_tokens":0}"#,
        )
        .unwrap();
        let zero_frame = explicit_zero.into_usage_frame(ChargeId::new(1, 2, 0), true);
        assert_eq!(zero_frame.cached, Some(Tokens(0)));

        let conflicting: WireUsage = serde_json::from_str(
            r#"{"prompt_tokens":100,"cached_tokens":10,"prompt_cache_hit_tokens":20}"#,
        )
        .unwrap();
        let conflict_frame = conflicting.into_usage_frame(ChargeId::new(1, 3, 0), true);
        assert_eq!(conflict_frame.cached, None);

        // Retry-After empty/conflicting headers yield RetryFloor::Manual.
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, "".parse().unwrap());
        assert_eq!(parse_retry_floor(&headers, SystemTime::now()), RetryFloor::Manual);

        let mut dup = HeaderMap::new();
        dup.append(RETRY_AFTER, "10".parse().unwrap());
        dup.append(RETRY_AFTER, "20".parse().unwrap());
        assert_eq!(parse_retry_floor(&dup, SystemTime::now()), RetryFloor::Manual);
    }

    #[tokio::test]
    async fn stream_chat_serializes_tools_and_tool_messages() {
        let server = MockServer::start(
            MockResponse::new("200 OK", SSE_BODY).header("Content-Type", "text/event-stream"),
        );
        let client = client(&server);
        let messages = vec![
            ChatMessage::system("sys"),
            ChatMessage::user("hi"),
            ChatMessage::assistant_tool_calls(vec![ToolCall::new(
                "call_1",
                "read_file",
                r#"{"path":"a.txt"}"#,
            )]),
            ChatMessage::tool_result("call_1", "read_file", "file body"),
        ];
        let request = ChatRequest::new("deepseek", messages)
            .with_tools(vec![serde_json::json!({"type":"function"})]);
        let mut stream = client.stream_chat(&request).await.unwrap();
        while stream.next().await.is_some() {}
        let request_text = server.finish();

        assert!(request_text.contains("\"tools\":[{\"type\":\"function\"}]"));
        assert!(request_text.contains("\"tool_calls\":[{\"id\":\"call_1\",\"type\":\"function\""));
        assert!(request_text.contains("\"tool_call_id\":\"call_1\""));
        assert!(request_text.contains("\"role\":\"tool\""));
        // None fields must stay out of the wire payload.
        let body = request_text
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or("");
        assert!(!body.contains("\"tool_calls\":null"));
    }

    #[test]
    fn validate_gateway_base_url_blocks_remote_http_and_credentials() {
        assert!(validate_gateway_base_url("http://example.com/v1").is_err());
        assert!(validate_gateway_base_url("https://user:pass@example.com/v1").is_err());
        assert_eq!(
            validate_gateway_base_url("https://example.com/v1/").unwrap(),
            "https://example.com/v1"
        );
        assert_eq!(
            validate_gateway_base_url("http://127.0.0.1:8080/v1/").unwrap(),
            "http://127.0.0.1:8080/v1"
        );
        assert_eq!(
            validate_gateway_base_url("http://localhost:8080/v1").unwrap(),
            "http://localhost:8080/v1"
        );
        assert_eq!(
            validate_gateway_base_url("http://[::1]:8080/v1").unwrap(),
            "http://[::1]:8080/v1"
        );
        assert!(GatewayClient::new("http://remote.example.com/v1", sample_key()).is_err());
    }

    #[tokio::test]
    async fn gateway_client_does_not_follow_redirects() {
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        target_listener.set_nonblocking(true).unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let location = format!("http://{target_addr}/v1/models");
        let leaked_location: &'static str = Box::leak(location.into_boxed_str());

        let server = MockServer::start(
            MockResponse::new("302 Found", "")
                .header("Location", leaked_location),
        );
        let client = client(&server);
        let err = client.fetch_models().await.expect_err("302 must not be followed");
        assert!(matches!(err, GatewayError::Upstream(302, _)), "got {err:?}");
        assert!(
            matches!(target_listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "redirect target must never receive Authorization header"
        );
        let _ = server.finish();
    }

    #[tokio::test]
    async fn multi_ip_is_classified_before_403_and_429() {
        for status in ["403 Forbidden", "429 Too Many Requests"] {
            let body = r#"{"error":{"code":"resale_multi_ip_detected","message":"multi ip"}}"#;
            let server = MockServer::start(
                MockResponse::new(status, body).header("Content-Type", "application/json"),
            );
            let client = client(&server);
            let err = client.fetch_models().await.expect_err("must reject multi-ip");
            assert!(
                matches!(err, GatewayError::MultiIp { .. }),
                "status {status} yielded {err:?}"
            );
            let _ = server.finish();
        }
    }

    #[tokio::test]
    async fn retry_after_is_not_clamped_at_client_layer() {
        let server = MockServer::start(
            MockResponse::new("429 Too Many Requests", r#"{"error":{"code":"rpm"}}"#)
                .header("Content-Type", "application/json")
                .header("Retry-After", "900"),
        );
        let client = client(&server);
        let err = client.fetch_models().await.expect_err("expected 429");
        match err {
            GatewayError::RateLimited {
                retry_after_secs, ..
            } => assert_eq!(retry_after_secs, Some(900)),
            other => panic!("unexpected error: {other:?}"),
        }
        let _ = server.finish();
    }

    #[test]
    fn gateway_client_debug_redacts_api_key_and_rejects_bad_keys() {
        let secret = sample_key();
        let client = GatewayClient::new("https://api.example.com/v1", secret.clone()).unwrap();
        let dbg = format!("{client:?}");
        assert!(!dbg.contains(&secret), "Debug output leaked api key");
        assert!(dbg.contains("[REDACTED]"));

        assert!(GatewayClient::new("https://api.example.com/v1", "bad\r\nkey").is_err());
        assert!(GatewayClient::new("https://api.example.com/v1", "bad key").is_err());
        assert!(GatewayClient::new_unauthenticated("https://api.example.com/v1").is_ok());
    }

    #[test]
    fn http_attempt_tracker_drop_emits_cancelled_finished_once() {
        use std::sync::{Arc, Mutex};
        use crate::diagnostics::{DiagRecord, DiagSequencer, DiagSink, RunNonce};

        #[derive(Default)]
        struct CaptureSink(Mutex<Vec<DiagRecord>>);
        impl DiagSink for CaptureSink {
            fn emit(&self, record: DiagRecord) {
                self.0.lock().unwrap().push(record);
            }
        }

        let sink = Arc::new(CaptureSink::default());
        let seq = Arc::new(DiagSequencer::new(RunNonce::from_bytes([0x22; 16])));
        let handle = DiagHandle::new(sink.clone(), seq);
        {
            let mut tracker = HttpAttemptTracker::start(
                Some(handle),
                HttpOperation::Chat,
                DiagHttpMode::StreamSse,
            );
            tracker.note_headers(200);
        }
        let records = sink.0.lock().unwrap();
        assert_eq!(records.len(), 2);
        assert!(matches!(records[0].event, DiagEvent::HttpStarted(_)));
        match &records[1].event {
            DiagEvent::HttpFinished(f) => {
                assert_eq!(f.status, Some(200));
                assert!(f.cancelled);
                assert_eq!(f.error_kind, Some(DiagErrorKind::Cancelled));
                assert_eq!(f.delivery, DeliveryState::Unknown);
            }
            other => panic!("expected HttpFinished, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn dispatch_chat_gated_times_out_on_permanent_busy_without_post() {
        use std::sync::{Arc, Mutex};
        use crate::context::cost::{Bucket, Count, ProtectedReason, SourceOwnerKey};
        use crate::diagnostics::{DiagRecord, DiagSequencer, DiagSink, RunNonce};
        use crate::ledger::{Owner, Tokens, TurnBudgets};
        use crate::protocol::Api;
        use crate::protocol::request::{
            MessageSpanSource, PrepareChatParams, authorize as authorize_chat, build_live_stamp,
            prepare_chat_with_sources, route_for_base_url, schemas_digest, serialize_chat_request,
        };
        use crate::runtime::accounting::TurnAccounting;
        use crate::security::digest_bytes;

        #[derive(Default)]
        struct CaptureSink(Mutex<Vec<DiagRecord>>);
        impl DiagSink for CaptureSink {
            fn emit(&self, record: DiagRecord) {
                self.0.lock().unwrap().push(record);
            }
        }

        let sink = Arc::new(CaptureSink::default());
        let seq = Arc::new(DiagSequencer::new(RunNonce::from_bytes([0x33; 16])));
        let handle = DiagHandle::new(sink.clone(), seq);
        let client = GatewayClient::new_unauthenticated("http://127.0.0.1:9/v1")
            .unwrap()
            .with_diagnostics(handle);

        let route =
            route_for_base_url(client.base_url(), "deepseek", Api::ChatCompletions).unwrap();
        let msg = ChatMessage::user("hi");
        let src = [MessageSpanSource::plain(
            msg.clone(),
            SourceOwnerKey {
                kind: 9,
                scope: "test".to_owned(),
                id: "m0".to_owned(),
                revision: "1".to_owned(),
                occurrence: 0,
            },
            Bucket::Request,
            Some(ProtectedReason::RequestPayload),
        )];
        let consent = digest_bytes(b"test-consent");
        let prepared = prepare_chat_with_sources(PrepareChatParams {
            route: route.clone(),
            model: "deepseek",
            messages: &src,
            temperature: None,
            max_tokens: Some(32),
            tools: None,
            draft_epoch: 1,
            consent,
            folder_generation: 0,
            input_count: Count::Estimate(Tokens(8)),
            output_cap: Some(Tokens(32)),
            tariff: None,
            quote_valid_until: Some(Instant::now() + Duration::from_secs(60)),
        })
        .unwrap();
        let live_body =
            serialize_chat_request(&ChatRequest::new("deepseek", vec![msg]).with_max_tokens(32))
                .unwrap();
        let live_schemas = schemas_digest(None).unwrap();
        let live = build_live_stamp(
            1,
            &route,
            consent,
            live_schemas,
            &live_body,
            None,
            0,
            Instant::now(),
        );
        let authorized = authorize_chat(prepared, &live).unwrap();

        let mut acct = TurnAccounting::new(1, Arc::new(TurnBudgets::default()));
        let charge = acct.next_charge_id(0).unwrap();
        let reserved = acct
            .reserve(charge, Owner::Root, Tokens(40), None, None)
            .unwrap();
        let mut flight = acct.begin_io(reserved).unwrap();

        let started = Instant::now();
        let err = match client
            .dispatch_chat_gated(authorized, &mut flight, || GatePoll::Busy)
            .await
        {
            Ok(_) => panic!("permanent Busy must time out"),
            Err(err) => err,
        };
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(1800) && elapsed < Duration::from_secs(5),
            "expected ~2s bounded busy timeout, got {elapsed:?}"
        );
        assert_eq!(err.delivery, Delivery::NotSent);
        assert!(
            !flight.was_dispatched(),
            "zero HTTP POST allowed on Busy timeout"
        );

        let records = sink.0.lock().unwrap();
        assert_eq!(records.len(), 1);
        match &records[0].event {
            DiagEvent::HttpFinished(f) => {
                assert_eq!(f.delivery, DeliveryState::NotSent);
                assert_eq!(f.error_kind, Some(DiagErrorKind::DispatchBusy));
                assert!(!f.cancelled);
            }
            other => panic!("expected HttpFinished(DispatchBusy), got {other:?}"),
        }
    }
}
