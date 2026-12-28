//! Single-serializer request builder with exact byte-span ownership and
//! non-cloneable, single-use pre-send authorization (`D1`, `D7`).
//!
//! [`serialize_chat_request`] / [`prepare_chat_with_sources`] is the sole JSON
//! writer for Chat Completions bodies. [`AuthorizedChat`] cannot be cloned or
//! constructed directly, and [`crate::gateway::GatewayClient::send_chat`] sends
//! its exact frozen [`bytes::Bytes`] without re-serializing via `.json(&body)`.

use std::fmt;
use std::time::Instant;

use bytes::Bytes;
use serde::Serialize;

use crate::context::cost::{
    BodySpan, Bucket, Count, PlanStamp, ProtectedReason, SourceOwnerKey, SpanError,
    validate_body_spans,
};
use crate::gateway::{ChatMessage, ChatRequest};
use crate::ledger::Tokens;
use crate::protocol::{Api, RouteKey};
use crate::security::{Digest, digest_bytes};
use crate::usage_view::{PriceError, PriceView, QuoteBasis, RateCard, estimate};

/// Unit-safe pre-send cost quote bound to a [`PreparedChat`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    pub price: PriceView,
    pub basis: QuoteBasis,
    pub input: Count,
    pub output_cap: Option<Tokens>,
    pub valid_until: Option<Instant>,
}

impl Quote {
    pub fn unavailable(input: Count, output_cap: Option<Tokens>, valid_until: Option<Instant>) -> Self {
        Self {
            price: PriceView::Unknown,
            basis: QuoteBasis::Unavailable,
            input,
            output_cap,
            valid_until,
        }
    }
}

/// Live state checked immediately before admitting a [`PreparedChat`] to I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveStamp {
    pub stamp: PlanStamp,
    pub folder_generation: u64,
    pub now: Instant,
}

/// One message tagged with its single owner and optional nested JSON-escaped fragments
/// (used for `context_data` embedded as a JSON string inside a `user` message).
#[derive(Debug, Clone)]
pub struct MessageSpanSource {
    pub message: ChatMessage,
    pub owner: SourceOwnerKey,
    pub bucket: Bucket,
    pub protected_reason: Option<ProtectedReason>,
    pub nested_parts: Vec<NestedFragment>,
}

impl MessageSpanSource {
    pub fn plain(
        message: ChatMessage,
        owner: SourceOwnerKey,
        bucket: Bucket,
        protected_reason: Option<ProtectedReason>,
    ) -> Self {
        Self {
            message,
            owner,
            bucket,
            protected_reason,
            nested_parts: Vec::new(),
        }
    }
}

/// One owned fragment inside an embedded JSON-string field such as `context_data`.
#[derive(Debug, Clone)]
pub struct NestedFragment {
    pub text: String,
    pub owner: SourceOwnerKey,
    pub bucket: Bucket,
    pub protected_reason: Option<ProtectedReason>,
}

/// Validation failure while preparing or authorizing an outbound chat request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestPlanError {
    #[error("не удалось сериализовать тело запроса: {0}")]
    Serialize(String),
    #[error(transparent)]
    Span(#[from] SpanError),
    #[error(transparent)]
    Price(#[from] PriceError),
    #[error("снимок запроса устарел ({0}) — пересоберите план перед отправкой")]
    StampMismatch(&'static str),
    #[error("срок действия сметы истёк — пересоберите запрос")]
    QuoteExpired,
    #[error("поколение согласий рабочей папки изменилось — пересоберите запрос")]
    FolderChanged,
    #[error("тело запроса пусто")]
    EmptyBody,
    #[error("адрес маршрута не соответствует настроенному серверу")]
    RouteMismatch,
}

/// Builds a canonical [`RouteKey`] from a gateway `base_url` without losing origin or deployment path.
pub fn route_for_base_url(
    base_url: &str,
    model: &str,
    api: Api,
) -> Result<RouteKey, RequestPlanError> {
    let origin = crate::secrets::canonical_endpoint_origin(base_url)
        .map_err(|_| RequestPlanError::RouteMismatch)?;
    let parsed =
        url::Url::parse(base_url.trim()).map_err(|_| RequestPlanError::RouteMismatch)?;
    let deployment = parsed.path().trim_end_matches('/').to_owned();
    Ok(RouteKey {
        origin,
        deployment,
        model: model.to_owned(),
        api,
        adapter_rev: 1,
        policy_rev: hubneuro_skills::AUDIT_POLICY_REV,
    })
}

/// Verifies that `route`'s canonical origin and deployment path match `base_url`.
pub fn route_matches_base_url(route: &RouteKey, base_url: &str) -> bool {
    let Ok(route_origin) = crate::secrets::canonical_endpoint_origin(&route.origin) else {
        return false;
    };
    let Ok(client_origin) = crate::secrets::canonical_endpoint_origin(base_url) else {
        return false;
    };
    if route_origin != client_origin {
        return false;
    }
    let Ok(parsed) = url::Url::parse(base_url.trim()) else {
        return false;
    };
    let client_deployment = parsed.path().trim_end_matches('/');
    let route_deployment = route.deployment.trim_end_matches('/');
    route_deployment == client_deployment
}

/// Immutable prepared request carrying the exact outbound bytes and validated spans.
/// Diagnostic `Debug` intentionally omits body bytes, raw messages, and secrets.
pub struct PreparedChat {
    body: Bytes,
    spans: Box<[BodySpan]>,
    stamp: PlanStamp,
    route: RouteKey,
    quote: Quote,
    folder_generation: u64,
}

impl fmt::Debug for PreparedChat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedChat")
            .field("model", &self.route.model)
            .field("api", &self.route.api)
            .field("body_len", &self.body.len())
            .field("spans_len", &self.spans.len())
            .field("draft_epoch", &self.stamp.draft_epoch)
            .field("quote_basis", &self.quote.basis)
            .field("quote_price", &self.quote.price)
            .finish()
    }
}

impl PreparedChat {
    pub fn body_bytes(&self) -> &[u8] {
        self.body.as_ref()
    }

    pub fn body_len(&self) -> usize {
        self.body.len()
    }

    pub fn spans(&self) -> &[BodySpan] {
        &self.spans
    }

    pub fn stamp(&self) -> &PlanStamp {
        &self.stamp
    }

    pub fn route(&self) -> &RouteKey {
        &self.route
    }

    pub fn quote(&self) -> &Quote {
        &self.quote
    }

    pub fn folder_generation(&self) -> u64 {
        self.folder_generation
    }
}

/// Single-use authorization wrapper produced strictly by [`authorize`].
/// Deliberately non-`Clone` and without any public constructor.
pub struct AuthorizedChat(PreparedChat);

impl fmt::Debug for AuthorizedChat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedChat")
            .field("prepared", &self.0)
            .finish()
    }
}

impl AuthorizedChat {
    pub(crate) fn into_body(self) -> Bytes {
        self.0.body
    }

    pub fn route(&self) -> &RouteKey {
        &self.0.route
    }

    pub fn stamp(&self) -> &PlanStamp {
        &self.0.stamp
    }

    pub fn quote(&self) -> &Quote {
        &self.0.quote
    }

    pub fn spans(&self) -> &[BodySpan] {
        &self.0.spans
    }
}

/// Constructs a [`LiveStamp`] strictly from independently observed live state
/// (never cloned from [`PreparedChat::stamp`]).
#[allow(clippy::too_many_arguments)]
pub fn build_live_stamp(
    draft_epoch: u64,
    route: &RouteKey,
    consent: Digest,
    schemas: Digest,
    body_bytes: &[u8],
    tariff: Option<&RateCard>,
    folder_generation: u64,
    now: Instant,
) -> LiveStamp {
    LiveStamp {
        stamp: PlanStamp {
            draft_epoch,
            model: route.model.clone(),
            recipient: recipient_digest(route),
            consent,
            schemas,
            body: digest_bytes(body_bytes),
            tariff: tariff_digest(tariff),
        },
        folder_generation,
        now,
    }
}

/// Validates [`PreparedChat`] against [`LiveStamp`] and emits a single-use [`AuthorizedChat`].
pub fn authorize(chat: PreparedChat, live: &LiveStamp) -> Result<AuthorizedChat, RequestPlanError> {
    if chat.body.is_empty() {
        return Err(RequestPlanError::EmptyBody);
    }
    if chat.stamp.draft_epoch != live.stamp.draft_epoch {
        return Err(RequestPlanError::StampMismatch("draft_epoch"));
    }
    if chat.stamp.model != live.stamp.model {
        return Err(RequestPlanError::StampMismatch("model"));
    }
    if chat.stamp.recipient != live.stamp.recipient {
        return Err(RequestPlanError::StampMismatch("recipient"));
    }
    if chat.stamp.consent != live.stamp.consent {
        return Err(RequestPlanError::StampMismatch("consent"));
    }
    if chat.stamp.schemas != live.stamp.schemas {
        return Err(RequestPlanError::StampMismatch("schemas"));
    }
    if chat.stamp.body != live.stamp.body {
        return Err(RequestPlanError::StampMismatch("body"));
    }
    if chat.stamp.tariff != live.stamp.tariff {
        return Err(RequestPlanError::StampMismatch("tariff"));
    }
    if chat.folder_generation != live.folder_generation {
        return Err(RequestPlanError::FolderChanged);
    }
    if chat
        .quote
        .valid_until
        .is_some_and(|deadline| live.now >= deadline)
    {
        return Err(RequestPlanError::QuoteExpired);
    }
    if digest_bytes(chat.body.as_ref()) != chat.stamp.body {
        return Err(RequestPlanError::StampMismatch("body_digest"));
    }
    validate_body_spans(chat.body.len(), &chat.spans)?;
    Ok(AuthorizedChat(chat))
}

/// Deterministic length-prefixed digest of a routing recipient (no API key).
pub fn recipient_digest(route: &RouteKey) -> Digest {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"hubneuro.recipient.v1\0");
    push_field(&mut buf, route.origin.as_bytes());
    push_field(&mut buf, route.deployment.as_bytes());
    push_field(&mut buf, route.model.as_bytes());
    buf.push(match route.api {
        Api::ChatCompletions => 1,
        Api::Responses => 2,
    });
    buf.extend_from_slice(&route.adapter_rev.to_le_bytes());
    buf.extend_from_slice(&route.policy_rev.to_le_bytes());
    digest_bytes(&buf)
}

/// Deterministic length-prefixed digest of a [`RateCard`] (or explicit missing tariff).
pub fn tariff_digest(tariff: Option<&RateCard>) -> Digest {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"hubneuro.tariff.v1\0");
    match tariff {
        None => buf.push(0),
        Some(RateCard::Credits(r)) => {
            buf.push(1);
            buf.extend_from_slice(&r.scale.to_le_bytes());
            buf.extend_from_slice(&r.input_per_1m.0.to_le_bytes());
            buf.extend_from_slice(&r.cached_input_per_1m.0.to_le_bytes());
            buf.extend_from_slice(&r.output_per_1m.0.to_le_bytes());
        }
        Some(RateCard::Usd(r)) => {
            buf.push(2);
            buf.extend_from_slice(&r.scale.to_le_bytes());
            buf.extend_from_slice(&r.input_per_1m.0.to_le_bytes());
            buf.extend_from_slice(&r.cached_input_per_1m.0.to_le_bytes());
            buf.extend_from_slice(&r.output_per_1m.0.to_le_bytes());
        }
    }
    digest_bytes(&buf)
}

/// Length-prefixed digest over serialized tool schemas (or absent tools).
pub fn schemas_digest(tools: Option<&[serde_json::Value]>) -> Result<Digest, RequestPlanError> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"hubneuro.schemas.v1\0");
    match tools {
        None => buf.push(0),
        Some(items) => {
            buf.push(1);
            let json = serde_json::to_vec(items)
                .map_err(|err| RequestPlanError::Serialize(err.to_string()))?;
            push_field(&mut buf, &json);
        }
    }
    Ok(digest_bytes(&buf))
}

fn push_field(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn framing_owner(occurrence: u32) -> SourceOwnerKey {
    SourceOwnerKey {
        kind: 0,
        scope: "framing".to_owned(),
        id: "json".to_owned(),
        revision: "v1".to_owned(),
        occurrence,
    }
}

fn push_span(
    spans: &mut Vec<BodySpan>,
    start: usize,
    end: usize,
    owner: SourceOwnerKey,
    bucket: Bucket,
    protected_reason: Option<ProtectedReason>,
) {
    if end > start {
        spans.push(BodySpan {
            start,
            end,
            owner,
            bucket,
            protected_reason,
        });
    }
}

fn push_framing(spans: &mut Vec<BodySpan>, start: usize, end: usize, seq: &mut u32) {
    if end > start {
        let occ = *seq;
        *seq = seq.saturating_add(1);
        spans.push(BodySpan {
            start,
            end,
            owner: framing_owner(occ),
            bucket: Bucket::Framing,
            protected_reason: Some(ProtectedReason::Framing),
        });
    }
}

fn append_json<T: Serialize + ?Sized>(
    buf: &mut Vec<u8>,
    value: &T,
) -> Result<(usize, usize), RequestPlanError> {
    let start = buf.len();
    serde_json::to_writer(&mut *buf, value)
        .map_err(|err| RequestPlanError::Serialize(err.to_string()))?;
    Ok((start, buf.len()))
}

/// Appends the JSON-escaped inner bytes of `text` (without outer double quotes)
/// so embedded fragments such as `context_data` match `serde_json` byte-for-byte.
fn append_json_string_inner(
    buf: &mut Vec<u8>,
    text: &str,
) -> Result<(usize, usize), RequestPlanError> {
    let escaped =
        serde_json::to_vec(text).map_err(|err| RequestPlanError::Serialize(err.to_string()))?;
    if escaped.len() < 2 {
        return Err(RequestPlanError::Serialize("invalid escaped string".to_owned()));
    }
    let inner = &escaped[1..escaped.len() - 1];
    let start = buf.len();
    buf.extend_from_slice(inner);
    Ok((start, buf.len()))
}

/// Parameters supplied to [`prepare_chat_with_sources`].
pub struct PrepareChatParams<'a> {
    pub route: RouteKey,
    pub model: &'a str,
    pub messages: &'a [MessageSpanSource],
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    pub tools: Option<&'a [serde_json::Value]>,
    pub draft_epoch: u64,
    pub consent: Digest,
    pub folder_generation: u64,
    pub input_count: Count,
    pub output_cap: Option<Tokens>,
    pub tariff: Option<&'a RateCard>,
    pub quote_valid_until: Option<Instant>,
}

/// Sole compact JSON writer for Chat Completions requests, producing exact
/// `BodySpan` partitions validated via [`validate_body_spans`].
pub fn prepare_chat_with_sources(
    params: PrepareChatParams<'_>,
) -> Result<PreparedChat, RequestPlanError> {
    let mut buf = Vec::with_capacity(512);
    let mut spans = Vec::new();
    let mut frame_seq = 0u32;

    let open = buf.len();
    buf.extend_from_slice(br#"{"model":"#);
    let (_, _) = append_json(&mut buf, params.model)?;
    buf.extend_from_slice(br#","messages":["#);
    push_framing(&mut spans, open, buf.len(), &mut frame_seq);

    for (idx, source) in params.messages.iter().enumerate() {
        if idx > 0 {
            let comma_start = buf.len();
            buf.push(b',');
            push_framing(&mut spans, comma_start, buf.len(), &mut frame_seq);
        }
        if source.nested_parts.is_empty() {
            let (start, end) = append_json(&mut buf, &source.message)?;
            push_span(
                &mut spans,
                start,
                end,
                source.owner.clone(),
                source.bucket,
                source.protected_reason,
            );
        } else {
            // Serialize role/content with exact JSON-escaped spans for each nested fragment.
            let prefix_start = buf.len();
            buf.extend_from_slice(br#"{"role":"#);
            let _ = append_json(&mut buf, &source.message.role)?;
            buf.extend_from_slice(br#","content":""#);
            push_framing(&mut spans, prefix_start, buf.len(), &mut frame_seq);

            for part in &source.nested_parts {
                let (ps, pe) = append_json_string_inner(&mut buf, &part.text)?;
                push_span(
                    &mut spans,
                    ps,
                    pe,
                    part.owner.clone(),
                    part.bucket,
                    part.protected_reason,
                );
            }

            let suffix_start = buf.len();
            buf.push(b'"');
            if let Some(ref tool_calls) = source.message.tool_calls {
                buf.extend_from_slice(br#","tool_calls":"#);
                let _ = append_json(&mut buf, tool_calls)?;
            }
            if let Some(ref tool_call_id) = source.message.tool_call_id {
                buf.extend_from_slice(br#","tool_call_id":"#);
                let _ = append_json(&mut buf, tool_call_id)?;
            }
            if let Some(ref name) = source.message.name {
                buf.extend_from_slice(br#","name":"#);
                let _ = append_json(&mut buf, name)?;
            }
            buf.push(b'}');
            push_framing(&mut spans, suffix_start, buf.len(), &mut frame_seq);
        }
    }

    let mid_start = buf.len();
    buf.extend_from_slice(br#"],"stream":true"#);
    if let Some(temperature) = params.temperature {
        buf.extend_from_slice(br#","temperature":"#);
        let _ = append_json(&mut buf, &temperature)?;
    }
    if let Some(max_tokens) = params.max_tokens {
        buf.extend_from_slice(br#","max_tokens":"#);
        let _ = append_json(&mut buf, &max_tokens)?;
    }
    push_framing(&mut spans, mid_start, buf.len(), &mut frame_seq);

    if let Some(tools) = params.tools {
        let key_start = buf.len();
        buf.extend_from_slice(br#","tools":"#);
        push_framing(&mut spans, key_start, buf.len(), &mut frame_seq);

        let (ts, te) = append_json(&mut buf, tools)?;
        push_span(
            &mut spans,
            ts,
            te,
            SourceOwnerKey {
                kind: 8,
                scope: "tools".to_owned(),
                id: "schemas".to_owned(),
                revision: "v1".to_owned(),
                occurrence: 0,
            },
            Bucket::Tools,
            Some(ProtectedReason::ToolPair),
        );
    }

    let close_start = buf.len();
    buf.push(b'}');
    push_framing(&mut spans, close_start, buf.len(), &mut frame_seq);

    validate_body_spans(buf.len(), &spans)?;

    let body_digest = digest_bytes(&buf);
    let schemas = schemas_digest(params.tools)?;
    let recipient = recipient_digest(&params.route);
    let tariff_hash = tariff_digest(params.tariff);

    let quote = match (params.tariff, params.input_count.tokens(), params.output_cap) {
        (Some(card), Some(input_tokens), Some(output_cap)) => {
            let price = estimate(input_tokens, output_cap, card)?;
            Quote {
                price,
                basis: QuoteBasis::Estimate,
                input: params.input_count,
                output_cap: Some(output_cap),
                valid_until: params.quote_valid_until,
            }
        }
        _ => Quote::unavailable(
            params.input_count,
            params.output_cap,
            params.quote_valid_until,
        ),
    };

    Ok(PreparedChat {
        body: Bytes::from(buf),
        spans: spans.into_boxed_slice(),
        stamp: PlanStamp {
            draft_epoch: params.draft_epoch,
            model: params.model.to_owned(),
            recipient,
            consent: params.consent,
            schemas,
            body: body_digest,
            tariff: tariff_hash,
        },
        route: params.route,
        quote,
        folder_generation: params.folder_generation,
    })
}

/// Convenience wrapper serializing a [`ChatRequest`] through the exact same
/// single JSON writer and returning compact UTF-8 bytes.
pub fn serialize_chat_request(request: &ChatRequest) -> Result<Bytes, RequestPlanError> {
    let sources: Vec<MessageSpanSource> = request
        .messages
        .iter()
        .enumerate()
        .map(|(idx, msg)| {
            let (bucket, protected) = match msg.role.as_str() {
                "system" => (Bucket::System, Some(ProtectedReason::Policy)),
                "tool" => (Bucket::ToolResults, Some(ProtectedReason::ToolPair)),
                "assistant" => (Bucket::History, Some(ProtectedReason::History)),
                _ => (Bucket::Request, Some(ProtectedReason::RequestPayload)),
            };
            MessageSpanSource::plain(
                msg.clone(),
                SourceOwnerKey {
                    kind: 1,
                    scope: "message".to_owned(),
                    id: idx.to_string(),
                    revision: "v1".to_owned(),
                    occurrence: 0,
                },
                bucket,
                protected,
            )
        })
        .collect();
    let route = RouteKey {
        origin: String::new(),
        deployment: String::new(),
        model: request.model.clone(),
        api: Api::ChatCompletions,
        adapter_rev: 1,
        policy_rev: 1,
    };
    let prepared = prepare_chat_with_sources(PrepareChatParams {
        route,
        model: &request.model,
        messages: &sources,
        temperature: request.temperature,
        max_tokens: request.max_tokens,
        tools: request.tools.as_deref(),
        draft_epoch: 0,
        consent: [0u8; 32],
        folder_generation: 0,
        input_count: Count::Unknown,
        output_cap: request.max_tokens.map(|v| Tokens(u64::from(v))),
        tariff: None,
        quote_valid_until: None,
    })?;
    Ok(prepared.body)
}
