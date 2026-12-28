//! Dedicated `POST /v1/responses` protocol decoder and route-bound state (`Phase 13G`).
//!
//! Strictly separated from `ChatCompletions` (`13C`): `[DONE]`, `output_item.done`,
//! partial text, or EOF alone never mark completion or emit tool calls. Opaque
//! `encrypted_content` stays exclusively in memory bound to [`RouteKey`], never
//! formatted in `Debug`, persisted in SQLite, logged, or exported.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::protocol::{Api, RouteKey, ToolCall};
use crate::security::{Digest, digest_bytes};

const MAX_RESPONSE_EVENT_BYTES: usize = 256 * 1024;
const MAX_JSON_DEPTH: usize = 64;
const MAX_REASONING_BYTES: usize = 512 * 1024;
const MAX_SEEN_SEQ: usize = 4096;

/// Reasoning effort values allowed per route capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Effort {
    Minimal,
    Low,
    Medium,
    High,
    XHigh,
}

impl Effort {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
        }
    }
}

/// Verified per-route capability envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCapability {
    pub model_window: Option<u32>,
    pub configured_cap: Option<u32>,
    pub accepted_cap: Option<u32>,
    pub allowed_effort: Vec<Effort>,
    pub max_rounds: Option<u16>,
}

/// Computes the minimum positive verified window cap for the active route.
///
/// Zero values are rejected as invalid metadata. When no positive limit is
/// recorded, returns `Ok(None)` (`Unknown`).
pub fn effective_window(cap: &RouteCapability) -> Result<Option<u32>, &'static str> {
    let mut best: Option<u32> = None;
    for candidate in [cap.model_window, cap.configured_cap, cap.accepted_cap]
        .into_iter()
        .flatten()
    {
        if candidate == 0 {
            return Err("zero_window_limit");
        }
        best = Some(best.map_or(candidate, |cur| cur.min(candidate)));
    }
    Ok(best)
}

/// Checks whether `effort` is explicitly allowlisted for `cap`.
pub fn validate_effort(cap: &RouteCapability, effort: Option<Effort>) -> Result<(), &'static str> {
    let Some(requested) = effort else {
        return Ok(());
    };
    if cap.allowed_effort.contains(&requested) {
        Ok(())
    } else {
        Err("effort_not_supported_for_route")
    }
}

/// Verifies that a server-reported `response.model` matches the requested model.
///
/// A missing reported model carries no mismatch evidence; a different non-empty
/// or empty reported model is rejected so callers never silently apply another
/// model's tariff.
pub fn check_response_model_match(
    requested: &str,
    reported: Option<&str>,
) -> Result<(), &'static str> {
    match reported {
        Some(reported) if reported.trim() != requested.trim() => {
            Err("response_model_mismatch")
        }
        _ => Ok(()),
    }
}

/// Opaque per-session, per-route reasoning buffer (`encrypted_content`).
///
/// Intentionally redacts contents in `Debug` and drops state immediately when
/// the active [`RouteKey`] changes.
#[derive(Clone, PartialEq, Eq)]
pub struct OpaqueResponsesState {
    route: RouteKey,
    account_digest: Option<Digest>,
    previous_response_id: Option<String>,
    encrypted_content: Vec<u8>,
}

impl std::fmt::Debug for OpaqueResponsesState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpaqueResponsesState")
            .field("route", &self.route)
            .field("account_bound", &self.account_digest.is_some())
            .field("has_previous_response_id", &self.previous_response_id.is_some())
            .field("encrypted_bytes", &self.encrypted_content.len())
            .finish()
    }
}

impl OpaqueResponsesState {
    pub fn new(route: RouteKey) -> Self {
        Self {
            route,
            account_digest: None,
            previous_response_id: None,
            encrypted_content: Vec::new(),
        }
    }

    /// Clears opaque continuation state when the active account or API key digest changes.
    /// Returns `true` when state was wiped due to a different bound account.
    pub fn clear_on_account_change(&mut self, account_digest: Digest) -> bool {
        let changed = self
            .account_digest
            .is_some_and(|current| current != account_digest);
        if changed {
            self.previous_response_id = None;
            self.encrypted_content.clear();
        }
        self.account_digest = Some(account_digest);
        changed
    }

    /// Updates opaque state only when `route` matches; otherwise wipes state.
    pub fn set_for_route(
        &mut self,
        route: &RouteKey,
        previous_response_id: Option<String>,
        encrypted_content: Vec<u8>,
    ) -> Result<(), &'static str> {
        if route.api != Api::Responses || &self.route != route {
            self.clear_and_rebind(route.clone());
            return Err("route_mismatch_wiped");
        }
        if encrypted_content.len() > MAX_REASONING_BYTES {
            return Err("encrypted_content_too_large");
        }
        self.previous_response_id = previous_response_id;
        self.encrypted_content = encrypted_content;
        Ok(())
    }

    /// Clears `encrypted_content` and `previous_response_id` on any route change.
    pub fn clear_and_rebind(&mut self, next_route: RouteKey) {
        self.route = next_route;
        self.previous_response_id = None;
        self.encrypted_content.clear();
    }

    pub fn previous_response_id(&self) -> Option<&str> {
        self.previous_response_id.as_deref()
    }

    pub fn encrypted_len(&self) -> usize {
        self.encrypted_content.len()
    }
}

/// Terminal state produced by [`ResponsesSseDecoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponsesTerminal {
    Completed {
        response_id: String,
        model: Option<String>,
        text: String,
        calls: Vec<ToolCall>,
    },
    Incomplete {
        response_id: Option<String>,
        text: String,
    },
    Failed {
        response_id: Option<String>,
        code: String,
    },
    Cancelled {
        response_id: Option<String>,
    },
}

/// Error returned on malformed or inconsistent Responses SSE streams.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResponsesProtocolError {
    #[error("event exceeded safe size limit")]
    EventTooLarge,
    #[error("invalid JSON in responses stream")]
    InvalidJson,
    #[error("JSON nesting exceeded safe depth")]
    JsonTooDeep,
    #[error("conflicting duplicate event sequence `{0}`")]
    DuplicateConflict(u64),
    #[error("event sequence history limit exceeded")]
    SequenceLimitExceeded,
    #[error("response_id changed mid-stream")]
    ResponseIdMismatch,
    #[error("orphan or inconsistent tool call correlation")]
    CallCorrelationMismatch,
    #[error("invalid tool call arguments object")]
    InvalidToolArguments,
    #[error("missing explicit response.completed terminal event")]
    MissingCompletedTerminal,
}

#[derive(Clone, Default)]
struct PendingCall {
    item_id: Option<String>,
    call_id: Option<String>,
    name: Option<String>,
    arguments: String,
}

impl std::fmt::Debug for PendingCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingCall")
            .field("has_item_id", &self.item_id.is_some())
            .field("has_call_id", &self.call_id.is_some())
            .field("has_name", &self.name.is_some())
            .field("arguments_bytes", &self.arguments.len())
            .finish()
    }
}

/// Incremental Responses API event decoder (strict terminal semantics).
#[derive(Default)]
pub struct ResponsesSseDecoder {
    response_id: Option<String>,
    model: Option<String>,
    text: String,
    calls_by_index: BTreeMap<u64, PendingCall>,
    completed_call_ids: BTreeSet<String>,
    seen_seq: BTreeMap<u64, Digest>,
    terminal: Option<ResponsesTerminal>,
    observed_output: bool,
}

impl std::fmt::Debug for ResponsesSseDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponsesSseDecoder")
            .field("has_response_id", &self.response_id.is_some())
            .field("has_model", &self.model.is_some())
            .field("text_bytes", &self.text.len())
            .field("pending_calls", &self.calls_by_index.len())
            .field("completed_call_ids", &self.completed_call_ids.len())
            .field("seen_seq_count", &self.seen_seq.len())
            .field("has_terminal", &self.terminal.is_some())
            .field("observed_output", &self.observed_output)
            .finish()
    }
}

impl ResponsesSseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observed_output(&self) -> bool {
        self.observed_output
    }

    /// Processes one decoded SSE `data` payload (ignoring `[DONE]` as completion!).
    pub fn push_data(
        &mut self,
        event_name: Option<&str>,
        data: &str,
    ) -> Result<(), ResponsesProtocolError> {
        if data.len() > MAX_RESPONSE_EVENT_BYTES {
            return Err(ResponsesProtocolError::EventTooLarge);
        }
        let trimmed = data.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            // `[DONE]` alone NEVER completes a Responses stream.
            return Ok(());
        }
        if json_depth(trimmed) > MAX_JSON_DEPTH {
            return Err(ResponsesProtocolError::JsonTooDeep);
        }
        let payload: Value =
            serde_json::from_str(trimmed).map_err(|_| ResponsesProtocolError::InvalidJson)?;

        if let Some(seq) = payload.get("sequence_number").and_then(Value::as_u64) {
            let digest = digest_bytes(trimmed.as_bytes());
            if let Some(prev) = self.seen_seq.get(&seq) {
                if *prev == digest {
                    return Ok(());
                }
                return Err(ResponsesProtocolError::DuplicateConflict(seq));
            }
            if self.seen_seq.len() >= MAX_SEEN_SEQ {
                return Err(ResponsesProtocolError::SequenceLimitExceeded);
            }
            self.seen_seq.insert(seq, digest);
        }

        let event_type = payload
            .get("type")
            .and_then(Value::as_str)
            .or(event_name)
            .unwrap_or("");

        match event_type {
            "response.created" | "response.in_progress" => {
                if let Some(resp) = payload.get("response") {
                    self.capture_response_header(resp)?;
                }
            }
            "response.output_text.delta" => {
                self.capture_response_id_field(&payload)?;
                if let Some(delta) = payload.get("delta").and_then(Value::as_str) {
                    if !delta.is_empty() {
                        self.observed_output = true;
                    }
                    self.text.push_str(delta);
                }
            }
            "response.output_item.added" | "response.output_item.done" => {
                self.capture_response_id_field(&payload)?;
                if let Some(item) = payload.get("item")
                    && item.get("type").and_then(Value::as_str) == Some("function_call")
                {
                    let index = payload
                        .get("output_index")
                        .and_then(Value::as_u64)
                        .ok_or(ResponsesProtocolError::CallCorrelationMismatch)?;
                    self.merge_call_item(index, item, event_type == "response.output_item.done")?;
                }
            }
            "response.function_call_arguments.delta" => {
                self.capture_response_id_field(&payload)?;
                let index = payload
                    .get("output_index")
                    .and_then(Value::as_u64)
                    .ok_or(ResponsesProtocolError::CallCorrelationMismatch)?;
                let entry = self
                    .calls_by_index
                    .get_mut(&index)
                    .ok_or(ResponsesProtocolError::CallCorrelationMismatch)?;
                if let Some(item_id) = payload.get("item_id").and_then(Value::as_str) {
                    match entry.item_id.as_deref() {
                        Some(cur) if cur != item_id => {
                            return Err(ResponsesProtocolError::CallCorrelationMismatch);
                        }
                        Some(_) => {}
                        None => entry.item_id = Some(item_id.to_owned()),
                    }
                }
                if let Some(call_id) = payload.get("call_id").and_then(Value::as_str) {
                    match entry.call_id.as_deref() {
                        Some(cur) if cur != call_id => {
                            return Err(ResponsesProtocolError::CallCorrelationMismatch);
                        }
                        Some(_) => {}
                        None => entry.call_id = Some(call_id.to_owned()),
                    }
                }
                if let Some(delta) = payload.get("delta").and_then(Value::as_str) {
                    if !delta.is_empty() {
                        self.observed_output = true;
                    }
                    entry.arguments.push_str(delta);
                }
            }
            "response.completed" => {
                if self.terminal.is_some() {
                    return Ok(());
                }
                let resp = payload
                    .get("response")
                    .ok_or(ResponsesProtocolError::InvalidJson)?;
                self.capture_response_header(resp)?;
                let status = resp.get("status").and_then(Value::as_str).unwrap_or("");
                if status != "completed" {
                    self.terminal = Some(ResponsesTerminal::Incomplete {
                        response_id: self.response_id.clone(),
                        text: self.text.clone(),
                    });
                    return Ok(());
                }
                let calls = self.finalize_and_verify_calls(resp)?;
                let response_id = self
                    .response_id
                    .clone()
                    .ok_or(ResponsesProtocolError::MissingCompletedTerminal)?;
                self.terminal = Some(ResponsesTerminal::Completed {
                    response_id,
                    model: self.model.clone(),
                    text: self.text.clone(),
                    calls,
                });
            }
            "response.incomplete" => {
                if self.terminal.is_some() {
                    return Ok(());
                }
                if let Some(resp) = payload.get("response") {
                    self.capture_response_header(resp)?;
                }
                self.terminal = Some(ResponsesTerminal::Incomplete {
                    response_id: self.response_id.clone(),
                    text: self.text.clone(),
                });
            }
            "response.failed" | "error" => {
                if self.terminal.is_some() {
                    return Ok(());
                }
                let code = payload
                    .get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(Value::as_str)
                    .or_else(|| {
                        payload
                            .get("response")
                            .and_then(|r| r.get("error"))
                            .and_then(|e| e.get("code"))
                            .and_then(Value::as_str)
                    })
                    .unwrap_or("response_failed")
                    .to_owned();
                self.terminal = Some(ResponsesTerminal::Failed {
                    response_id: self.response_id.clone(),
                    code,
                });
            }
            "response.cancelled" if self.terminal.is_none() => {
                self.terminal = Some(ResponsesTerminal::Cancelled {
                    response_id: self.response_id.clone(),
                });
            }
            _ => {}
        }
        Ok(())
    }

    /// Finalizes the stream at EOF. Missing `response.completed` is always an error
    /// unless an explicit non-success terminal (`incomplete`/`failed`/`cancelled`) arrived.
    pub fn finish(self) -> Result<ResponsesTerminal, ResponsesProtocolError> {
        self.terminal
            .ok_or(ResponsesProtocolError::MissingCompletedTerminal)
    }

    fn capture_response_header(&mut self, resp: &Value) -> Result<(), ResponsesProtocolError> {
        if let Some(id) = resp.get("id").and_then(Value::as_str) {
            if let Some(existing) = &self.response_id {
                if existing != id {
                    return Err(ResponsesProtocolError::ResponseIdMismatch);
                }
            } else {
                self.response_id = Some(id.to_owned());
            }
        }
        if let Some(model) = resp.get("model").and_then(Value::as_str)
            && !model.is_empty()
        {
            self.model = Some(model.to_owned());
        }
        Ok(())
    }

    fn capture_response_id_field(&mut self, payload: &Value) -> Result<(), ResponsesProtocolError> {
        if let Some(id) = payload.get("response_id").and_then(Value::as_str) {
            if let Some(existing) = &self.response_id {
                if existing != id {
                    return Err(ResponsesProtocolError::ResponseIdMismatch);
                }
            } else {
                self.response_id = Some(id.to_owned());
            }
        }
        Ok(())
    }

    fn merge_call_item(
        &mut self,
        index: u64,
        item: &Value,
        is_done: bool,
    ) -> Result<(), ResponsesProtocolError> {
        let entry = self.calls_by_index.entry(index).or_default();
        if let Some(item_id) = item.get("id").and_then(Value::as_str) {
            if entry.item_id.as_deref().is_some_and(|cur| cur != item_id) {
                return Err(ResponsesProtocolError::CallCorrelationMismatch);
            }
            entry.item_id = Some(item_id.to_owned());
        }
        if let Some(call_id) = item.get("call_id").and_then(Value::as_str) {
            if entry.call_id.as_deref().is_some_and(|cur| cur != call_id) {
                return Err(ResponsesProtocolError::CallCorrelationMismatch);
            }
            entry.call_id = Some(call_id.to_owned());
            if is_done {
                self.completed_call_ids.insert(call_id.to_owned());
            }
        }
        if let Some(name) = item.get("name").and_then(Value::as_str) {
            if entry.name.as_deref().is_some_and(|cur| cur != name) {
                return Err(ResponsesProtocolError::CallCorrelationMismatch);
            }
            entry.name = Some(name.to_owned());
        }
        if let Some(args) = item.get("arguments").and_then(Value::as_str)
            && !args.is_empty()
        {
            if entry.arguments.is_empty() {
                entry.arguments = args.to_owned();
            } else if entry.arguments != args {
                return Err(ResponsesProtocolError::CallCorrelationMismatch);
            }
        }
        Ok(())
    }

    fn finalize_and_verify_calls(
        &self,
        resp: &Value,
    ) -> Result<Vec<ToolCall>, ResponsesProtocolError> {
        let mut expected_calls: BTreeMap<String, (Option<&str>, &str, &str)> = BTreeMap::new();
        if let Some(output) = resp.get("output").and_then(Value::as_array) {
            for item in output {
                if item.get("type").and_then(Value::as_str) == Some("function_call") {
                    let call_id = item
                        .get("call_id")
                        .and_then(Value::as_str)
                        .ok_or(ResponsesProtocolError::CallCorrelationMismatch)?;
                    let item_id = item.get("id").and_then(Value::as_str);
                    let name = item
                        .get("name")
                        .and_then(Value::as_str)
                        .ok_or(ResponsesProtocolError::CallCorrelationMismatch)?;
                    let args = item
                        .get("arguments")
                        .and_then(Value::as_str)
                        .ok_or(ResponsesProtocolError::CallCorrelationMismatch)?;
                    if expected_calls
                        .insert(call_id.to_owned(), (item_id, name, args))
                        .is_some()
                    {
                        return Err(ResponsesProtocolError::CallCorrelationMismatch);
                    }
                }
            }
        }

        if self.calls_by_index.is_empty() && expected_calls.is_empty() {
            return Ok(Vec::new());
        }
        if !self.calls_by_index.is_empty() && expected_calls.is_empty() {
            return Err(ResponsesProtocolError::CallCorrelationMismatch);
        }

        let mut finalized = Vec::with_capacity(self.calls_by_index.len());
        let mut seen_ids = BTreeSet::new();
        for pending in self.calls_by_index.values() {
            let call_id = pending
                .call_id
                .as_deref()
                .ok_or(ResponsesProtocolError::CallCorrelationMismatch)?;
            let name = pending
                .name
                .as_deref()
                .ok_or(ResponsesProtocolError::CallCorrelationMismatch)?;
            if !seen_ids.insert(call_id.to_owned()) {
                return Err(ResponsesProtocolError::CallCorrelationMismatch);
            }
            if !expected_calls.is_empty() {
                let Some(&(exp_item_id, exp_name, exp_args)) = expected_calls.get(call_id)
                else {
                    return Err(ResponsesProtocolError::CallCorrelationMismatch);
                };
                if exp_item_id != pending.item_id.as_deref()
                    || exp_name != name
                    || exp_args != pending.arguments
                {
                    return Err(ResponsesProtocolError::CallCorrelationMismatch);
                }
            }
            let parsed: Value = serde_json::from_str(pending.arguments.trim())
                .map_err(|_| ResponsesProtocolError::InvalidToolArguments)?;
            if !parsed.is_object() {
                return Err(ResponsesProtocolError::InvalidToolArguments);
            }
            finalized.push(ToolCall::new(
                call_id.to_owned(),
                name.to_owned(),
                pending.arguments.trim().to_owned(),
            ));
        }

        if !expected_calls.is_empty() && seen_ids.len() != expected_calls.len() {
            return Err(ResponsesProtocolError::CallCorrelationMismatch);
        }
        Ok(finalized)
    }
}

fn json_depth(src: &str) -> usize {
    let mut depth = 0usize;
    let mut max_depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for b in src.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                max_depth = max_depth.max(depth);
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    max_depth
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_route(model: &str) -> RouteKey {
        RouteKey {
            origin: "https://api.example.com/v1".to_owned(),
            deployment: "default".to_owned(),
            model: model.to_owned(),
            api: Api::Responses,
            adapter_rev: 1,
            policy_rev: 1,
        }
    }

    #[test]
    fn done_and_output_item_done_without_completed_fail() {
        let mut dec = ResponsesSseDecoder::new();
        dec.push_data(
            Some("response.output_item.done"),
            r#"{"type":"response.output_item.done","response_id":"r1","output_index":0,"item":{"type":"function_call","id":"i1","call_id":"c1","name":"read_file","arguments":"{}"}}"#,
        )
        .expect("item ok");
        dec.push_data(None, "[DONE]").expect("done ignored");
        assert_eq!(
            dec.finish(),
            Err(ResponsesProtocolError::MissingCompletedTerminal)
        );
    }

    #[test]
    fn route_change_wipes_opaque_state_and_debug_is_redacted() {
        let mut state = OpaqueResponsesState::new(sample_route("model-a"));
        state
            .set_for_route(
                &sample_route("model-a"),
                Some("resp_1".to_owned()),
                b"SECRET_ENCRYPTED".to_vec(),
            )
            .expect("stored");
        let dbg = format!("{state:?}");
        assert!(!dbg.contains("SECRET_ENCRYPTED"));
        assert!(!dbg.contains("resp_1"));

        let err = state.set_for_route(
            &sample_route("model-b"),
            Some("resp_2".to_owned()),
            b"NEXT".to_vec(),
        );
        assert!(err.is_err());
        assert_eq!(state.previous_response_id(), None);
        assert_eq!(state.encrypted_len(), 0);
    }

    #[test]
    fn effective_window_and_effort_enforce_strict_limits() {
        let cap = RouteCapability {
            model_window: Some(1_000_000),
            configured_cap: Some(500_000),
            accepted_cap: Some(320_000),
            allowed_effort: vec![Effort::Low, Effort::High],
            max_rounds: Some(20),
        };
        assert_eq!(effective_window(&cap), Ok(Some(320_000)));
        assert_eq!(validate_effort(&cap, Some(Effort::High)), Ok(()));
        assert!(validate_effort(&cap, Some(Effort::XHigh)).is_err());
    }
}
