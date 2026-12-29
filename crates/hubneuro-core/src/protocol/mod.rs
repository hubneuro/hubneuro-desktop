//! Chat transport protocol vocabulary shared by gateway and attempt policy.

pub mod chat;
pub mod errors;
pub mod request;
pub mod responses;

pub use chat::{
    ChatSseDecoder, ChatSseOutcome, ChatTerminal, DecodeBatch, Decoded, MAX_SSE_BUFFER_BYTES,
    MAX_SSE_EVENT_BYTES, MAX_SSE_FRAME_BYTES, RawUsagePresence, ToolCall, decode_chat_sse,
};
pub use errors::{
    ErrorBodyRead, PAUSE_RETRY_THRESHOLD, PrefixAnalyzer, PrefixDecision, PrefixSniffer,
    RetryFloor, ServiceCode, analyze_prefix, analyze_prefix_final, classify_error_body,
    classify_service_code, looks_like_html, retry_floor, should_pause_retry,
};
pub use request::{
    AuthorizedChat, LiveStamp, MessageSpanSource, NestedFragment, PrepareChatParams, PreparedChat,
    Quote, RequestPlanError, authorize as authorize_chat, prepare_chat_with_sources,
    recipient_digest, schemas_digest, serialize_chat_request, tariff_digest,
};

/// Wire API dialect used by one route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Api {
    ChatCompletions,
    Responses,
}

/// HTTP version negotiation mode for a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpMode {
    Negotiated,
    H1Only,
}

/// Complete routing identity for a request; revisions invalidate cached plans.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RouteKey {
    pub origin: String,
    pub deployment: String,
    pub model: String,
    pub api: Api,
    pub adapter_rev: u16,
    pub policy_rev: u16,
}
