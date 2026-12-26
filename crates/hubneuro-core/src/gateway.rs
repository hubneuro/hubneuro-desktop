use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use eventsource_stream::Eventsource;
use futures_util::stream::{self, BoxStream, StreamExt};
use reqwest::Response;
use reqwest::header::RETRY_AFTER;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::config::AppConfig;
use crate::quota::{QuotaHeaders, parse_quota_headers, parse_response_model_header};
use crate::security::redact_secrets;

/// Stream of typed SSE chat events.
pub type ChatStream = BoxStream<'static, Result<ChatEvent, GatewayError>>;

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

#[derive(Serialize)]
struct WireChatRequest<'a> {
    model: &'a str,
    messages: &'a [ChatMessage],
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<&'a [serde_json::Value]>,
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
    FinishReason(String),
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
    #[error("upstream error {0}: {1}")]
    Upstream(u16, String),
    #[error("network error: {0}")]
    Network(String),
}

/// OpenAI-compatible gateway client for the HubNeuro gateway.
#[derive(Debug, Clone)]
pub struct GatewayClient {
    http: reqwest::Client,
    base_url: String,
    api_key: String,
}

const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_RETRY_AFTER_SECS: u64 = 30 * 86_400;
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
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(20))
            .read_timeout(Duration::from_secs(STREAM_IDLE_TIMEOUT_SECS))
            .user_agent(concat!("HubNeuro-Desktop/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| network_error(err, ""))?;
        Ok(Self {
            http,
            base_url,
            api_key: api_key.into(),
        })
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

    /// Starts a streaming chat completion (`POST /v1/chat/completions`, `stream: true`).
    pub async fn stream_chat(&self, request: &ChatRequest) -> Result<ChatStream, GatewayError> {
        let body = WireChatRequest {
            model: &request.model,
            messages: &request.messages,
            stream: true,
            temperature: request.temperature,
            max_tokens: request.max_tokens,
            tools: request.tools.as_deref(),
        };

        let response = self
            .http
            .post(self.endpoint("chat/completions"))
            .bearer_auth(&self.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|err| network_error(err, &self.api_key))?;

        let quota_headers = parse_quota_headers(response.headers());
        let response_model = parse_response_model_header(response.headers());
        if !response.status().is_success() {
            return Err(classify_error_response(response, &self.api_key).await);
        }

        let api_key = self.api_key.clone();
        let mut preamble = Vec::new();
        if let Some(h) = quota_headers {
            preamble.push(Ok(ChatEvent::QuotaHeaders(h)));
        }
        if let Some(model) = response_model {
            preamble.push(Ok(ChatEvent::ResponseModel(model)));
        }
        let header_events = stream::iter(preamble);
        let inner = response.bytes_stream().eventsource();
        let events = stream::unfold(
            (inner, StreamState::default(), VecDeque::new(), api_key, false),
            |(mut inner, mut state, mut pending, api_key, finished)| async move {
                loop {
                    if let Some(item) = pending.pop_front() {
                        return Some((item, (inner, state, pending, api_key, finished)));
                    }
                    if finished {
                        return None;
                    }
                    match inner.next().await {
                        Some(Ok(event)) => {
                            let items = state.parse(&event.data);
                            pending.extend(items);
                        }
                        Some(Err(err)) => {
                            let msg = redact_gateway_text(&err.to_string(), &api_key);
                            return Some((
                                Err(GatewayError::Network(format!("stream error: {msg}"))),
                                (inner, state, pending, api_key, true),
                            ));
                        }
                        None => {
                            if !state.saw_done && state.has_pending_tool_calls() {
                                return Some((
                                    Err(GatewayError::Network(
                                        "stream ended unexpectedly before tool call completed"
                                            .to_owned(),
                                    )),
                                    (inner, state, pending, api_key, true),
                                ));
                            }
                            if !state.saw_done && !state.saw_finish {
                                return Some((
                                    Err(GatewayError::Network(
                                        "stream ended unexpectedly before completion".to_owned(),
                                    )),
                                    (inner, state, pending, api_key, true),
                                ));
                            }
                            return None;
                        }
                    }
                }
            },
        );

        Ok(header_events.chain(events).boxed())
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
    GatewayError::Network(redact_gateway_text(&err.to_string(), api_key))
}

async fn read_error_body_limited(mut response: Response, max_bytes: usize) -> String {
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    while let Ok(Some(chunk)) = response.chunk().await {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            break;
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

async fn classify_error_response(response: Response, api_key: &str) -> GatewayError {
    let status = response.status();
    let retry_after_secs = parse_retry_after_header(&response);
    let quota_headers = parse_quota_headers(response.headers());
    let body = read_error_body_limited(response, MAX_ERROR_BODY_BYTES).await;
    let code = extract_error_code(&body);
    let message = extract_error_message(&body, api_key);
    match status.as_u16() {
        401 => GatewayError::Unauthorized,
        402 => GatewayError::PaymentRequired(message),
        403 => match code.as_deref() {
            Some("owner_blocked" | "model_not_allowed") => GatewayError::Forbidden {
                code,
                message,
                quota_headers: quota_headers.map(Box::new),
            },
            _ => GatewayError::TierRequired(message),
        },
        429 => GatewayError::RateLimited {
            retry_after_secs,
            code,
            message,
            quota_headers: quota_headers.map(Box::new),
        },
        code => GatewayError::Upstream(code, message),
    }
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

fn parse_retry_after_header(response: &Response) -> Option<u64> {
    response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().trim_matches('"').parse::<u64>().ok())
        .map(|secs| secs.min(MAX_RETRY_AFTER_SECS))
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

#[derive(Debug, Default)]
struct StreamState {
    tool_calls: BTreeMap<usize, PartialToolCall>,
    saw_done: bool,
    saw_finish: bool,
    saw_length: bool,
}

#[derive(Debug, Default)]
struct PartialToolCall {
    id: String,
    name: String,
    arguments: String,
}

impl StreamState {
    fn has_pending_tool_calls(&self) -> bool {
        !self.tool_calls.is_empty()
    }

    fn parse(&mut self, data: &str) -> Vec<Result<ChatEvent, GatewayError>> {
        let trimmed = data.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        if trimmed == "[DONE]" {
            self.saw_done = true;
            let mut events = Vec::new();
            if self.saw_length {
                self.tool_calls.clear();
            } else if let Some(calls) = self.flush_tool_calls() {
                events.push(Ok(ChatEvent::ToolCalls(calls)));
            }
            events.push(Ok(ChatEvent::Done));
            return events;
        }

        let chunk: WireChatChunk = match serde_json::from_str(trimmed) {
            Ok(chunk) => chunk,
            Err(err) => {
                return vec![Err(GatewayError::Network(format!(
                    "invalid SSE payload: {err}"
                )))];
            }
        };

        let mut events = Vec::new();
        if let Some(content) = chunk
            .choices
            .iter()
            .filter_map(|choice| choice.delta.as_ref())
            .filter_map(|delta| delta.content.as_deref())
            .find(|content| !content.is_empty())
        {
            events.push(Ok(ChatEvent::Delta(content.to_owned())));
        }

        let mut finished_with_tool_calls = false;
        let mut finish_reason_emitted: Option<String> = None;
        for choice in &chunk.choices {
            if let Some(delta) = choice.delta.as_ref() {
                for delta_call in delta.tool_calls.iter().flatten() {
                    let entry = self.tool_calls.entry(delta_call.index).or_default();
                    if let Some(id) = delta_call.id.as_deref().filter(|id| !id.is_empty()) {
                        if entry.id.is_empty() {
                            entry.id = id.to_owned();
                        } else if entry.id != id {
                            entry.id.push_str(id);
                        }
                    }
                    if let Some(function) = delta_call.function.as_ref() {
                        if let Some(name) = function.name.as_deref().filter(|name| !name.is_empty())
                        {
                            if entry.name.is_empty() {
                                entry.name = name.to_owned();
                            } else if entry.name != name {
                                entry.name.push_str(name);
                            }
                        }
                        if let Some(arguments) = function.arguments.as_deref() {
                            entry.arguments.push_str(arguments);
                        }
                    }
                }
            }
            if let Some(reason) = choice
                .finish_reason
                .as_deref()
                .map(str::trim)
                .filter(|r| !r.is_empty())
            {
                self.saw_finish = true;
                if reason == "length" {
                    // Never execute truncated tool calls accumulated before finish_reason=length.
                    self.saw_length = true;
                    self.tool_calls.clear();
                    finish_reason_emitted = Some(reason.to_owned());
                } else if reason == "tool_calls" {
                    finished_with_tool_calls = true;
                } else {
                    finish_reason_emitted = Some(reason.to_owned());
                }
            }
        }

        if finished_with_tool_calls
            && let Some(calls) = self.flush_tool_calls()
        {
            events.push(Ok(ChatEvent::ToolCalls(calls)));
        }
        if let Some(usage) = chunk.usage {
            events.push(Ok(ChatEvent::Usage(usage.into_usage())));
        }
        if let Some(reason) = finish_reason_emitted {
            events.push(Ok(ChatEvent::FinishReason(reason)));
        }
        events
    }

    fn flush_tool_calls(&mut self) -> Option<Vec<ToolCall>> {
        if self.tool_calls.is_empty() {
            return None;
        }
        let calls = std::mem::take(&mut self.tool_calls)
            .into_values()
            .map(|partial| ToolCall::new(partial.id, partial.name, partial.arguments))
            .collect();
        Some(calls)
    }
}

#[derive(Debug, Deserialize)]
struct WireChatChunk {
    #[serde(default)]
    choices: Vec<WireChoice>,
    #[serde(default)]
    usage: Option<WireUsage>,
}

#[derive(Debug, Deserialize)]
struct WireChoice {
    #[serde(default)]
    delta: Option<WireDelta>,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WireDelta {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<WireToolCallDelta>>,
}

#[derive(Debug, Deserialize)]
struct WireToolCallDelta {
    #[serde(default)]
    index: usize,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    function: Option<WireFunctionDelta>,
}

#[derive(Debug, Deserialize)]
struct WireFunctionDelta {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arguments: Option<String>,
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

impl WireUsage {
    fn into_usage(self) -> Usage {
        let detail_cached = self
            .prompt_tokens_details
            .and_then(|details| details.cached_tokens);
        let cached_tokens = detail_cached
            .or(self.cached_tokens)
            .or(self.prompt_cache_hit_tokens)
            .unwrap_or(0);
        let prompt_cache_hit_tokens = self.prompt_cache_hit_tokens.unwrap_or(cached_tokens);
        Usage {
            prompt_tokens: self.prompt_tokens.unwrap_or(0),
            completion_tokens: self.completion_tokens.unwrap_or(0),
            total_tokens: self.total_tokens.unwrap_or(0),
            cached_tokens,
            prompt_cache_hit_tokens,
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
        "data: {\"choices\":[{\"delta\":{\"content\":\"мир\"}}]}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,",
        "\"total_tokens\":15,\"prompt_cache_hit_tokens\":4}}\n\n",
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
            "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n",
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
    async fn forbidden_maps_to_tier_required_and_redacts_secrets() {
        let key = sample_key();
        let bearer = format!("tok_{}", "9876543210fedcba".repeat(2));
        let body = format!(
            r#"{{"error":{{"message":"tier_required: upgrade for {key} with Bearer {bearer}"}}}}"#
        );
        let server = MockServer::start(MockResponse::new("403 Forbidden", body));
        let client = client(&server);
        let err = client.fetch_models().await.unwrap_err();
        match err {
            GatewayError::TierRequired(message) => {
                assert!(message.contains("tier_required"));
                assert!(!message.contains(&key));
                assert!(!message.contains(&bearer));
                assert!(message.contains("[REDACTED]"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let _ = server.finish();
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
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"Привет\"}}]}\n\n\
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
    async fn stream_chat_flushes_tool_calls_before_done_marker() {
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

        let mut events = Vec::new();
        while let Some(event) = stream.next().await {
            events.push(event.unwrap());
        }

        assert_eq!(
            events,
            vec![
                ChatEvent::ToolCalls(vec![ToolCall::new(
                    "call_9",
                    "glob",
                    r#"{"pattern":"*"}"#
                )]),
                ChatEvent::Done,
            ]
        );
        let _ = server.finish();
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
}
