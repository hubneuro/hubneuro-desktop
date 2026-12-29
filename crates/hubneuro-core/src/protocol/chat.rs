//! Strict Chat Completions SSE decoder with honest termination semantics.

#![allow(clippy::collapsible_if)]

use std::collections::BTreeMap;
use std::fmt;

use serde_json::{Map, Value};

pub use crate::gateway::ToolCall;
use crate::dejavu::ProtocolFault;

/// Hard cap for one unterminated SSE line or frame.
pub const MAX_SSE_FRAME_BYTES: usize = 256 * 1024;
/// Hard cap for accumulated multi-line `data:` payload of one SSE event.
pub const MAX_SSE_EVENT_BYTES: usize = 256 * 1024;
/// Hard cap for buffered bytes retained for compatibility with older callers.
pub const MAX_SSE_BUFFER_BYTES: usize = 512 * 1024;

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
const MAX_TOOL_CALLS: usize = 128;

/// Result of feeding bytes into [`ChatSseDecoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatSseOutcome {
    NeedMore,
    Completed,
    Incomplete,
    PrematureEof,
    FrameTooLarge,
    InvalidJson,
    InvalidUtf8,
}

impl ChatSseOutcome {
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::NeedMore)
    }

    pub fn is_complete(self) -> bool {
        matches!(self, Self::Completed)
    }
}

/// Raw usage fields with explicit presence (`None` vs `Some(0)`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RawUsagePresence {
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub cached_tokens: Option<u64>,
}

/// Successful terminal semantics of one Chat Completions stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChatTerminal {
    Text,
    Calls(Vec<ToolCall>),
    Truncated,
    Filtered,
}

/// One decoded incremental event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decoded {
    TextDelta(String),
    Usage(RawUsagePresence),
    Progress,
    Terminal(ChatTerminal),
}

/// Events produced by one `push` call plus the irreversible observed-output flag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeBatch {
    pub observed_output: bool,
    pub events: Vec<Decoded>,
}

#[derive(Default)]
struct PendingToolCall {
    id: Option<String>,
    kind: Option<String>,
    name: String,
    arguments: String,
}

impl PendingToolCall {
    fn is_empty(&self) -> bool {
        self.id.is_none()
            && self.kind.is_none()
            && self.name.is_empty()
            && self.arguments.is_empty()
    }
}

/// Incremental SSE decoder that never turns a bare `[DONE]` into a completed response.
#[derive(Default)]
pub struct ChatSseDecoder {
    pending_line: Vec<u8>,
    skip_lf: bool,
    bom_done: bool,
    bom_pending: Vec<u8>,
    event_data: String,
    event_lines: usize,
    content: String,
    finish_reason: Option<String>,
    pending_calls: BTreeMap<usize, PendingToolCall>,
    final_calls: Vec<ToolCall>,
    final_terminal: Option<ChatTerminal>,
    last_usage: Option<RawUsagePresence>,
    observed_output: bool,
    done_seen: bool,
    terminal_outcome: Option<ChatSseOutcome>,
    failure_reason: Option<String>,
}

impl fmt::Debug for ChatSseDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatSseDecoder")
            .field("pending_bytes", &self.pending_line.len())
            .field("data_bytes", &self.event_data.len())
            .field("data_lines", &self.event_lines)
            .field("content_chars", &self.content.chars().count())
            .field("tool_call_count", &self.tool_call_count())
            .field("observed_output", &self.observed_output)
            .field("done_seen", &self.done_seen)
            .field("finish_reason_present", &self.finish_reason.is_some())
            .field("terminal", &self.terminal_outcome)
            .finish()
    }
}

impl ChatSseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds an arbitrary byte chunk and returns all decoded events in order.
    pub fn push(&mut self, chunk: &[u8]) -> Result<DecodeBatch, ProtocolFault> {
        let (batch, fault) = self.push_with_events(chunk);
        match fault {
            Some(fault) => Err(fault),
            None => Ok(batch),
        }
    }

    /// Feeds an arbitrary byte chunk while preserving already-accepted events
    /// (such as [`Decoded::Usage`]) even if a later byte or line in the same chunk fails.
    pub fn push_with_events(&mut self, chunk: &[u8]) -> (DecodeBatch, Option<ProtocolFault>) {
        if let Some(outcome) = self.terminal_outcome {
            if outcome == ChatSseOutcome::Completed {
                return (
                    DecodeBatch {
                        observed_output: self.observed_output,
                        events: Vec::new(),
                    },
                    None,
                );
            }
            return (
                DecodeBatch {
                    observed_output: self.observed_output,
                    events: Vec::new(),
                },
                Some(self.failure_fault()),
            );
        }

        let mut events = Vec::new();
        let mut fault = None;
        for &byte in chunk {
            if !self.bom_done {
                self.bom_pending.push(byte);
                if UTF8_BOM.starts_with(&self.bom_pending) {
                    if self.bom_pending.len() == UTF8_BOM.len() {
                        self.bom_pending.clear();
                        self.bom_done = true;
                    }
                    continue;
                }
                self.bom_done = true;
                let pending = std::mem::take(&mut self.bom_pending);
                for pending_byte in pending {
                    if let Err(err) = self.process_byte(pending_byte, &mut events) {
                        fault = Some(err);
                        break;
                    }
                }
                if fault.is_some() {
                    break;
                }
                continue;
            }
            if let Err(err) = self.process_byte(byte, &mut events) {
                fault = Some(err);
                break;
            }
        }
        (
            DecodeBatch {
                observed_output: self.observed_output,
                events,
            },
            fault,
        )
    }

    /// Signals transport EOF. A stream without `[DONE]` is always an error.
    pub fn eof(&mut self) -> Result<(), ProtocolFault> {
        if self.terminal_outcome == Some(ChatSseOutcome::Completed) {
            return Ok(());
        }
        if self.terminal_outcome.is_some() {
            return Err(self.failure_fault());
        }
        let fault = self.fail("eof_without_done", ChatSseOutcome::Incomplete);
        Err(fault)
    }

    /// Irreversible flag proving at least one text or tool fragment was decoded.
    pub fn observed_output(&self) -> bool {
        self.observed_output
    }

    /// Compatibility API: returns terminal outcome of a feed call.
    pub fn feed(&mut self, chunk: &[u8]) -> ChatSseOutcome {
        if let Some(outcome) = self.terminal_outcome {
            return outcome;
        }
        match self.push(chunk) {
            Ok(batch) => {
                if batch
                    .events
                    .iter()
                    .any(|event| matches!(event, Decoded::Terminal(_)))
                {
                    ChatSseOutcome::Completed
                } else {
                    ChatSseOutcome::NeedMore
                }
            }
            Err(_) => self.terminal_outcome.unwrap_or(ChatSseOutcome::Incomplete),
        }
    }

    /// Finalizes at transport EOF. An unfinished event/line is never dispatched or completed.
    pub fn finish(&mut self) -> ChatSseOutcome {
        if let Some(outcome) = self.terminal_outcome {
            return outcome;
        }
        let _ = self.eof();
        self.terminal_outcome
            .unwrap_or(ChatSseOutcome::Incomplete)
    }

    /// Decoded assistant text delta accumulated so far.
    pub fn content(&self) -> &str {
        &self.content
    }

    pub fn finish_reason(&self) -> Option<&str> {
        self.finish_reason.as_deref()
    }

    pub fn has_partial_output(&self) -> bool {
        self.observed_output
    }

    pub fn has_output(&self) -> bool {
        self.observed_output
    }

    pub fn tool_call_count(&self) -> usize {
        if self.terminal_outcome == Some(ChatSseOutcome::Completed) {
            self.final_calls.len()
        } else if self.terminal_outcome.is_some() {
            0
        } else {
            self.pending_calls.values().filter(|call| !call.is_empty()).count()
        }
    }

    pub fn done_seen(&self) -> bool {
        self.done_seen
    }

    pub fn terminal_outcome(&self) -> Option<ChatSseOutcome> {
        self.terminal_outcome
    }

    pub fn terminal(&self) -> Option<&ChatTerminal> {
        self.final_terminal.as_ref()
    }

    pub fn tool_calls(&self) -> &[ToolCall] {
        &self.final_calls
    }

    pub fn usage(&self) -> Option<&RawUsagePresence> {
        self.last_usage.as_ref()
    }

    fn process_byte(&mut self, byte: u8, events: &mut Vec<Decoded>) -> Result<(), ProtocolFault> {
        if self.skip_lf {
            if byte == b'\n' {
                self.skip_lf = false;
                return Ok(());
            }
            self.skip_lf = false;
        }
        if byte == b'\r' || byte == b'\n' {
            let line = std::mem::take(&mut self.pending_line);
            if byte == b'\r' {
                self.skip_lf = true;
            }
            return self.process_line(&line, events);
        }
        if self.pending_line.len() >= MAX_SSE_FRAME_BYTES {
            return Err(self.fail("frame_too_large", ChatSseOutcome::FrameTooLarge));
        }
        self.pending_line.push(byte);
        Ok(())
    }

    fn process_line(&mut self, line: &[u8], events: &mut Vec<Decoded>) -> Result<(), ProtocolFault> {
        let Ok(text) = std::str::from_utf8(line) else {
            return Err(self.fail("invalid_utf8", ChatSseOutcome::InvalidUtf8));
        };
        if text.is_empty() {
            return self.dispatch_event(events);
        }
        if text.starts_with(':') {
            if self.terminal_outcome.is_none() {
                events.push(Decoded::Progress);
            }
            return Ok(());
        }
        let (field, value) = match text.find(':') {
            Some(idx) => {
                let rest = &text[idx + 1..];
                (&text[..idx], rest.strip_prefix(' ').unwrap_or(rest))
            }
            None => (text, ""),
        };
        if field == "data" {
            if self.event_lines > 0 {
                if self.event_data.len().saturating_add(1) > MAX_SSE_EVENT_BYTES {
                    return Err(self.fail("event_too_large", ChatSseOutcome::FrameTooLarge));
                }
                self.event_data.push('\n');
            }
            if self.event_data.len().saturating_add(value.len()) > MAX_SSE_EVENT_BYTES {
                return Err(self.fail("event_too_large", ChatSseOutcome::FrameTooLarge));
            }
            self.event_data.push_str(value);
            self.event_lines += 1;
        }
        Ok(())
    }

    fn dispatch_event(&mut self, events: &mut Vec<Decoded>) -> Result<(), ProtocolFault> {
        if self.event_lines == 0 {
            return Ok(());
        }
        let payload = std::mem::take(&mut self.event_data);
        self.event_lines = 0;
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed == "[DONE]" {
            return self.finalize_done(events);
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(_) => return Err(self.fail("invalid_json", ChatSseOutcome::InvalidJson)),
        };
        self.absorb_chunk(&parsed, events)
    }

    fn absorb_chunk(&mut self, value: &Value, events: &mut Vec<Decoded>) -> Result<(), ProtocolFault> {
        let Some(object) = value.as_object() else {
            return Err(self.fail("non_object_chunk", ChatSseOutcome::InvalidJson));
        };
        if object.get("error").is_some_and(|error| !error.is_null()) {
            return Err(self.fail("error_object_in_stream", ChatSseOutcome::Incomplete));
        }

        if let Some(usage_value) = object.get("usage") {
            if !usage_value.is_null() {
                let usage = match parse_usage_presence(usage_value) {
                    Some(usage) => usage,
                    None => return Err(self.fail("invalid_usage", ChatSseOutcome::InvalidJson)),
                };
                self.last_usage = Some(usage.clone());
                events.push(Decoded::Usage(usage));
            }
        }

        let Some(choices_value) = object.get("choices") else {
            if is_known_metadata_only(object) {
                return Ok(());
            }
            return Err(self.fail("missing_choices", ChatSseOutcome::Incomplete));
        };
        let Some(choices) = choices_value.as_array() else {
            return Err(self.fail("choices_not_array", ChatSseOutcome::InvalidJson));
        };
        if choices.len() > 1 {
            return Err(self.fail("multiple_choices", ChatSseOutcome::Incomplete));
        }
        if choices.is_empty() {
            return Ok(());
        }

        let Some(choice) = choices[0].as_object() else {
            return Err(self.fail("choice_not_object", ChatSseOutcome::InvalidJson));
        };
        if let Some(index_value) = choice.get("index") {
            if index_value.as_u64() != Some(0) {
                return Err(self.fail("nonzero_choice_index", ChatSseOutcome::Incomplete));
            }
        }

        let finished_before = self.finish_reason.is_some();
        let mut produced_content_or_calls = false;

        if let Some(delta_value) = choice.get("delta") {
            if !delta_value.is_null() {
                let Some(delta) = delta_value.as_object() else {
                    return Err(self.fail("delta_not_object", ChatSseOutcome::InvalidJson));
                };
                self.absorb_delta(delta, events, &mut produced_content_or_calls)?;
            }
        }
        if produced_content_or_calls && finished_before {
            return Err(self.fail("content_after_finish", ChatSseOutcome::Incomplete));
        }

        if let Some(reason_value) = choice.get("finish_reason") {
            if !reason_value.is_null() {
                let Some(reason) = reason_value.as_str() else {
                    return Err(self.fail("finish_reason_not_string", ChatSseOutcome::Incomplete));
                };
                let reason = reason.trim();
                if !matches!(reason, "stop" | "tool_calls" | "length" | "content_filter") {
                    return Err(self.fail("unknown_finish_reason", ChatSseOutcome::Incomplete));
                }
                match self.finish_reason.as_deref() {
                    Some(previous) if previous != reason => {
                        return Err(self.fail("conflicting_finish_reason", ChatSseOutcome::Incomplete));
                    }
                    None => self.finish_reason = Some(reason.to_owned()),
                    Some(_) => {}
                }
            }
        }
        Ok(())
    }

    fn absorb_delta(
        &mut self,
        delta: &Map<String, Value>,
        events: &mut Vec<Decoded>,
        produced: &mut bool,
    ) -> Result<(), ProtocolFault> {
        if let Some(content_value) = delta.get("content") {
            match content_value {
                Value::Null => {}
                Value::String(content) => {
                    if !content.is_empty() {
                        self.content.push_str(content);
                        self.observed_output = true;
                        *produced = true;
                        events.push(Decoded::TextDelta(content.clone()));
                    }
                }
                _ => return Err(self.fail("content_not_string", ChatSseOutcome::InvalidJson)),
            }
        }
        if let Some(calls_value) = delta.get("tool_calls") {
            match calls_value {
                Value::Null => {}
                Value::Array(calls) => {
                    if !calls.is_empty() {
                        *produced = true;
                        self.observed_output = true;
                        let count = calls.len();
                        let mut seen_indexes = Vec::with_capacity(count);
                        for call in calls {
                            let index = match resolve_call_index(&self.pending_calls, call, count) {
                                Ok(index) => index,
                                Err((reason, outcome)) => return Err(self.fail(reason, outcome)),
                            };
                            if seen_indexes.contains(&index) {
                                return Err(self.fail("duplicate_tool_index", ChatSseOutcome::Incomplete));
                            }
                            seen_indexes.push(index);
                            if let Err((reason, outcome)) =
                                merge_tool_delta(&mut self.pending_calls, index, call)
                            {
                                return Err(self.fail(reason, outcome));
                            }
                        }
                    }
                }
                _ => return Err(self.fail("tool_calls_not_array", ChatSseOutcome::InvalidJson)),
            }
        }
        if let Some(function_value) = delta.get("function_call") {
            if !function_value.is_null() {
                let wrapped = serde_json::json!({
                    "index": 0,
                    "type": "function",
                    "function": function_value,
                });
                *produced = true;
                self.observed_output = true;
                if let Err((reason, outcome)) =
                    merge_tool_delta(&mut self.pending_calls, 0, &wrapped)
                {
                    return Err(self.fail(reason, outcome));
                }
            }
        }
        Ok(())
    }

    fn finalize_done(&mut self, events: &mut Vec<Decoded>) -> Result<(), ProtocolFault> {
        if self.done_seen || self.terminal_outcome.is_some() {
            return Err(self.fail("duplicate_done", ChatSseOutcome::Incomplete));
        }
        self.done_seen = true;
        let Some(reason) = self.finish_reason.clone() else {
            let outcome = if self.observed_output {
                ChatSseOutcome::Incomplete
            } else {
                ChatSseOutcome::PrematureEof
            };
            return Err(self.fail("done_without_finish_reason", outcome));
        };

        let terminal = match reason.as_str() {
            "stop" => {
                if !self.pending_calls.is_empty() {
                    return Err(self.fail("tool_calls_with_stop_finish", ChatSseOutcome::Incomplete));
                }
                if self.content.is_empty() {
                    return Err(self.fail("empty_stop_response", ChatSseOutcome::PrematureEof));
                }
                ChatTerminal::Text
            }
            "tool_calls" => {
                if self.pending_calls.is_empty() {
                    return Err(self.fail("missing_tool_calls", ChatSseOutcome::PrematureEof));
                }
                let calls = match finalize_tool_calls(&self.pending_calls) {
                    Ok(calls) => calls,
                    Err((reason, outcome)) => return Err(self.fail(reason, outcome)),
                };
                self.final_calls = calls.clone();
                ChatTerminal::Calls(calls)
            }
            "length" => ChatTerminal::Truncated,
            "content_filter" => ChatTerminal::Filtered,
            _ => return Err(self.fail("unknown_finish_reason", ChatSseOutcome::Incomplete)),
        };

        self.terminal_outcome = Some(ChatSseOutcome::Completed);
        self.final_terminal = Some(terminal.clone());
        events.push(Decoded::Terminal(terminal));
        Ok(())
    }

    fn fail(&mut self, reason: &str, outcome: ChatSseOutcome) -> ProtocolFault {
        if self.terminal_outcome.is_none() {
            self.terminal_outcome = Some(outcome);
        }
        self.failure_reason = Some(reason.to_owned());
        ProtocolFault {
            reason: reason.to_owned(),
        }
    }

    fn failure_fault(&self) -> ProtocolFault {
        ProtocolFault {
            reason: self
                .failure_reason
                .clone()
                .unwrap_or_else(|| self.terminal_outcome.map(|o| o.to_string()).unwrap_or_default()),
        }
    }
}

type StreamError = (&'static str, ChatSseOutcome);

fn resolve_call_index(
    pending_calls: &BTreeMap<usize, PendingToolCall>,
    call: &Value,
    count: usize,
) -> Result<usize, StreamError> {
    let Some(object) = call.as_object() else {
        return Err(("tool_call_not_object", ChatSseOutcome::InvalidJson));
    };
    match object.get("index") {
        Some(index_value) => {
            let Some(index) = index_value
                .as_u64()
                .and_then(|value| usize::try_from(value).ok())
            else {
                return Err(("tool_index_invalid", ChatSseOutcome::InvalidJson));
            };
            Ok(index)
        }
        None if count == 1 => {
            if pending_calls.len() > 1 {
                return Err(("ambiguous_tool_index", ChatSseOutcome::Incomplete));
            }
            if let Some((index, _)) = pending_calls.iter().next() {
                Ok(*index)
            } else {
                Ok(0)
            }
        }
        None => Err(("missing_tool_index", ChatSseOutcome::Incomplete)),
    }
}

fn merge_tool_delta(
    pending_calls: &mut BTreeMap<usize, PendingToolCall>,
    index: usize,
    call: &Value,
) -> Result<(), StreamError> {
    let Some(object) = call.as_object() else {
        return Err(("tool_call_not_object", ChatSseOutcome::InvalidJson));
    };
    if !pending_calls.contains_key(&index) && pending_calls.len() >= MAX_TOOL_CALLS {
        return Err(("too_many_tool_calls", ChatSseOutcome::Incomplete));
    }

    if let Some(id_value) = object.get("id") {
        if !id_value.is_null() {
            let Some(id) = id_value.as_str() else {
                return Err(("tool_id_not_string", ChatSseOutcome::InvalidJson));
            };
            if id.trim().is_empty() {
                return Err(("empty_tool_id", ChatSseOutcome::Incomplete));
            }
            let existing = pending_calls.get(&index).and_then(|entry| entry.id.as_deref());
            if let Some(previous) = existing {
                if previous != id {
                    return Err(("tool_id_changed", ChatSseOutcome::Incomplete));
                }
            } else if pending_calls
                .iter()
                .any(|(other_index, other)| *other_index != index && other.id.as_deref() == Some(id))
            {
                return Err(("duplicate_tool_id", ChatSseOutcome::Incomplete));
            }
        }
    }

    if let Some(kind_value) = object.get("type") {
        if !kind_value.is_null() {
            let Some(kind) = kind_value.as_str() else {
                return Err(("tool_type_not_string", ChatSseOutcome::InvalidJson));
            };
            if kind != "function" {
                return Err(("unsupported_tool_type", ChatSseOutcome::Incomplete));
            }
            if let Some(previous) = pending_calls
                .get(&index)
                .and_then(|entry| entry.kind.as_deref())
            {
                if previous != kind {
                    return Err(("tool_type_changed", ChatSseOutcome::Incomplete));
                }
            }
        }
    }

    let mut new_name: Option<&str> = None;
    let mut new_arguments: Option<&str> = None;
    if let Some(function_value) = object.get("function") {
        if !function_value.is_null() {
            let Some(function) = function_value.as_object() else {
                return Err(("tool_function_not_object", ChatSseOutcome::InvalidJson));
            };
            if let Some(name_value) = function.get("name") {
                if !name_value.is_null() {
                    let Some(name) = name_value.as_str() else {
                        return Err(("tool_name_not_string", ChatSseOutcome::InvalidJson));
                    };
                    if !name.is_empty() {
                        let previous = pending_calls
                            .get(&index)
                            .map(|entry| entry.name.as_str())
                            .unwrap_or("");
                        if !previous.is_empty() && previous != name {
                            return Err(("tool_name_conflict", ChatSseOutcome::Incomplete));
                        }
                        new_name = Some(name);
                    }
                }
            }
            if let Some(arguments_value) = function.get("arguments") {
                if !arguments_value.is_null() {
                    let Some(arguments) = arguments_value.as_str() else {
                        return Err(("tool_arguments_not_string", ChatSseOutcome::InvalidJson));
                    };
                    let previous_len = pending_calls
                        .get(&index)
                        .map(|entry| entry.arguments.len())
                        .unwrap_or(0);
                    if previous_len.saturating_add(arguments.len()) > MAX_SSE_EVENT_BYTES {
                        return Err(("tool_arguments_too_large", ChatSseOutcome::FrameTooLarge));
                    }
                    new_arguments = Some(arguments);
                }
            }
        }
    }

    let entry = pending_calls.entry(index).or_default();
    if let Some(kind) = object.get("type").and_then(Value::as_str) {
        if entry.kind.is_none() {
            entry.kind = Some(kind.to_owned());
        }
    }
    if let Some(id) = object.get("id").and_then(Value::as_str) {
        if entry.id.is_none() {
            entry.id = Some(id.to_owned());
        }
    }
    if let Some(name) = new_name {
        if entry.name.is_empty() {
            entry.name = name.to_owned();
        }
    }
    if let Some(arguments) = new_arguments {
        entry.arguments.push_str(arguments);
    }
    Ok(())
}

fn finalize_tool_calls(
    pending_calls: &BTreeMap<usize, PendingToolCall>,
) -> Result<Vec<ToolCall>, StreamError> {
    let mut calls = Vec::with_capacity(pending_calls.len());
    let mut ids = Vec::with_capacity(pending_calls.len());
    for pending in pending_calls.values() {
        let Some(id) = pending
            .id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
        else {
            return Err(("missing_tool_id", ChatSseOutcome::Incomplete));
        };
        if ids.contains(&id) {
            return Err(("duplicate_tool_id", ChatSseOutcome::Incomplete));
        }
        ids.push(id.clone());
        let name = pending.name.trim();
        if name.is_empty() {
            return Err(("empty_tool_name", ChatSseOutcome::Incomplete));
        }
        let arguments = pending.arguments.trim();
        let Ok(parsed) = serde_json::from_str::<Value>(arguments) else {
            return Err(("invalid_tool_arguments", ChatSseOutcome::Incomplete));
        };
        if !parsed.is_object() {
            return Err(("tool_arguments_not_object", ChatSseOutcome::Incomplete));
        }
        calls.push(ToolCall::new(id, name.to_owned(), arguments.to_owned()));
    }
    Ok(calls)
}

fn is_known_metadata_only(object: &Map<String, Value>) -> bool {
    object.keys().all(|key| {
        matches!(
            key.as_str(),
            "id" | "object" | "created" | "model" | "system_fingerprint" | "usage" | "choices"
        )
    })
}

fn parse_usage_presence(value: &Value) -> Option<RawUsagePresence> {
    let object = value.as_object()?;
    let prompt_tokens = optional_u64(object, "prompt_tokens")?;
    let completion_tokens = optional_u64(object, "completion_tokens")?;
    let total_tokens = optional_u64(object, "total_tokens")?;
    let mut cached_tokens: Option<u64> = None;
    let mut conflict = false;
    for raw in [
        nested_cached_tokens(object, "prompt_tokens_details"),
        nested_cached_tokens(object, "input_tokens_details"),
        optional_u64(object, "cached_tokens"),
        optional_u64(object, "prompt_cache_hit_tokens"),
    ] {
        match raw {
            None => {
                // Present alias with invalid type/range poisons cache metric while
                // keeping valid prompt/completion/total counts intact.
                conflict = true;
                break;
            }
            Some(None) => {}
            Some(Some(candidate)) => match cached_tokens {
                None => cached_tokens = Some(candidate),
                Some(prev) if prev == candidate => {}
                Some(_) => {
                    conflict = true;
                    break;
                }
            },
        }
    }
    if conflict {
        cached_tokens = None;
    } else if let (Some(c), Some(p)) = (cached_tokens, prompt_tokens)
        && c > p
    {
        cached_tokens = None;
    }
    Some(RawUsagePresence {
        prompt_tokens,
        completion_tokens,
        total_tokens,
        cached_tokens,
    })
}

fn optional_u64(object: &Map<String, Value>, key: &str) -> Option<Option<u64>> {
    match object.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(value) => value.as_u64().map(Some),
    }
}

fn nested_cached_tokens(object: &Map<String, Value>, key: &str) -> Option<Option<u64>> {
    match object.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(value) => {
            let details = value.as_object()?;
            optional_u64(details, "cached_tokens")
        }
    }
}

/// Convenience decoder for a complete request split into arbitrary chunks.
pub fn decode_chat_sse<C: AsRef<[u8]>>(chunks: &[C]) -> ChatSseOutcome {
    let mut decoder = ChatSseDecoder::new();
    for chunk in chunks {
        let outcome = decoder.feed(chunk.as_ref());
        if outcome.is_terminal() {
            return outcome;
        }
    }
    decoder.finish()
}

/// Convenience decoder for one contiguous byte buffer.
pub fn decode_chat_sse_bytes(input: &[u8]) -> ChatSseOutcome {
    decode_chat_sse(&[input])
}

impl fmt::Display for ChatSseOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::NeedMore => "need_more",
            Self::Completed => "completed",
            Self::Incomplete => "incomplete",
            Self::PrematureEof => "premature_eof",
            Self::FrameTooLarge => "frame_too_large",
            Self::InvalidJson => "invalid_json",
            Self::InvalidUtf8 => "invalid_utf8",
        };
        f.write_str(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_utf8_split_crlf_multiline_data_and_done() {
        let stream = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":\ndata: {\"content\":\"Привет\"},\"finish_reason\":\"stop\"}]}\r\n\r\n",
            "data: [DONE]\r\n\r\n"
        );
        let bytes = stream.as_bytes();
        let mut decoder = ChatSseDecoder::new();
        for byte in bytes {
            let outcome = decoder.feed(std::slice::from_ref(byte));
            assert!(
                outcome == ChatSseOutcome::NeedMore || outcome == ChatSseOutcome::Completed,
                "unexpected outcome {outcome}"
            );
        }
        assert_eq!(decoder.terminal_outcome(), Some(ChatSseOutcome::Completed));
        assert_eq!(decoder.content(), "Привет");
        assert_eq!(decoder.finish_reason(), Some("stop"));
        assert!(decoder.has_output());
    }

    #[test]
    fn handles_cr_only_lines_and_leading_bom_once() {
        let mut stream = UTF8_BOM.to_vec();
        stream.extend_from_slice(
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\r\rdata: [DONE]\r\r",
        );
        let mut decoder = ChatSseDecoder::new();
        let outcome = decoder.feed(&stream);
        assert_eq!(outcome, ChatSseOutcome::Completed);
        assert_eq!(decoder.content(), "ok");

        let mut decoder = ChatSseDecoder::new();
        assert_eq!(decoder.feed(&UTF8_BOM[..1]), ChatSseOutcome::NeedMore);
        assert_eq!(decoder.feed(&UTF8_BOM[1..]), ChatSseOutcome::NeedMore);
        let rest = b"data: {\"choices\":[{\"delta\":{\"content\":\"z\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
        assert_eq!(decoder.feed(rest), ChatSseOutcome::Completed);
        stream.clear();
    }

    #[test]
    fn bare_done_is_never_complete() {
        let outcome = decode_chat_sse(&[b"data: [DONE]\n\n".as_slice()]);
        assert_eq!(outcome, ChatSseOutcome::PrematureEof);
        assert!(!outcome.is_complete());
    }

    #[test]
    fn truncated_stream_and_unfinished_event_are_incomplete() {
        let mut decoder = ChatSseDecoder::new();
        let o1 = decoder.feed(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"part\"},\"finish_reason\":null}]}\n\n",
        );
        assert_eq!(o1, ChatSseOutcome::NeedMore);
        assert_eq!(decoder.finish(), ChatSseOutcome::Incomplete);
        assert!(decoder.has_partial_output());

        let mut unfinished = ChatSseDecoder::new();
        let o = unfinished.feed(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n",
        );
        assert_eq!(o, ChatSseOutcome::NeedMore);
        assert_eq!(unfinished.finish(), ChatSseOutcome::Incomplete);
        assert_eq!(unfinished.content(), "");
        assert_eq!(unfinished.terminal_outcome(), Some(ChatSseOutcome::Incomplete));
    }

    #[test]
    fn finish_reason_must_be_allowed_and_unconflicted() {
        let base = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert_eq!(
            decode_chat_sse(&[base.as_bytes()]),
            ChatSseOutcome::Completed
        );
        for bad in ["length", "content_filter"] {
            let stream = format!(
                "data: {{\"choices\":[{{\"delta\":{{\"content\":\"x\"}},\"finish_reason\":\"{bad}\"}}]}}\n\ndata: [DONE]\n\n"
            );
            assert_eq!(
                decode_chat_sse(&[stream.as_bytes()]),
                ChatSseOutcome::Completed,
                "finish_reason {bad} should map to a terminal outcome"
            );
        }
        let weird = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"weird\"}]}\n\ndata: [DONE]\n\n";
        assert_eq!(
            decode_chat_sse(&[weird.as_bytes()]),
            ChatSseOutcome::Incomplete
        );
        let conflicting = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"y\"},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert_eq!(
            decode_chat_sse(&[conflicting.as_bytes()]),
            ChatSseOutcome::Incomplete
        );
        let no_reason = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":null}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert_eq!(
            decode_chat_sse(&[no_reason.as_bytes()]),
            ChatSseOutcome::Incomplete
        );
    }

    #[test]
    fn validates_tool_calls_and_clears_them_on_bad_finish_reason() {
        let stream = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"a.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let mut decoder = ChatSseDecoder::new();
        let outcome = decoder.feed(stream.as_bytes());
        assert_eq!(outcome, ChatSseOutcome::Completed);
        assert!(decoder.has_output());
        assert_eq!(decoder.tool_call_count(), 1);

        let bad_finish = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"x\",\"arguments\":\"{}\"}}]},\"finish_reason\":\"content_filter\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let mut decoder = ChatSseDecoder::new();
        let outcome = decoder.feed(bad_finish.as_bytes());
        assert_eq!(outcome, ChatSseOutcome::Completed);
        assert_eq!(decoder.tool_call_count(), 0);
        assert_eq!(decoder.terminal(), Some(&ChatTerminal::Filtered));
    }

    #[test]
    fn rejects_multiple_choices_and_nonzero_index() {
        let multi = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"},\"finish_reason\":\"stop\"},{\"index\":1,\"delta\":{\"content\":\"b\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert_eq!(
            decode_chat_sse(&[multi.as_bytes()]),
            ChatSseOutcome::Incomplete
        );
        let wrong_index = concat!(
            "data: {\"choices\":[{\"index\":1,\"delta\":{\"content\":\"a\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert_eq!(
            decode_chat_sse(&[wrong_index.as_bytes()]),
            ChatSseOutcome::Incomplete
        );
    }

    #[test]
    fn debug_does_not_leak_raw_content_arguments_or_reason() {
        let stream = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"SECRET_TEXT\",\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"op\",\"arguments\":\"{\\\"secret\\\":\\\"SECRET_ARG\\\"}\"}}]},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let mut decoder = ChatSseDecoder::new();
        let _ = decoder.feed(stream.as_bytes());
        let debug = format!("{decoder:?}");
        assert!(!debug.contains("SECRET_TEXT"));
        assert!(!debug.contains("SECRET_ARG"));
        assert!(debug.contains("content_chars"));
        assert!(debug.contains("tool_call_count"));
    }

    #[test]
    fn missing_tool_call_id_is_rejected_and_usage_survives_same_chunk_error() {
        let missing_id = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"op\",\"arguments\":\"{}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        assert_eq!(
            decode_chat_sse(&[missing_id.as_bytes()]),
            ChatSseOutcome::Incomplete
        );

        let usage_then_broken = concat!(
            "data: {\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\"total_tokens\":120}}\n\n",
            "data: {broken}\n\n"
        );
        let mut decoder = ChatSseDecoder::new();
        let (batch, fault) = decoder.push_with_events(usage_then_broken.as_bytes());
        assert!(fault.is_some());
        assert!(
            batch
                .events
                .iter()
                .any(|e| matches!(e, Decoded::Usage(u) if u.total_tokens == Some(120)))
        );
    }

    #[test]
    fn bounds_frame_size_and_invalid_utf8_json() {
        let big = vec![b'a'; MAX_SSE_FRAME_BYTES + 1];
        assert_eq!(
            decode_chat_sse(&[big.as_slice()]),
            ChatSseOutcome::FrameTooLarge
        );
        assert_eq!(
            decode_chat_sse(&[b"data: {broken}\n\n".as_slice()]),
            ChatSseOutcome::InvalidJson
        );
        assert_eq!(
            decode_chat_sse(&[b"data: \xff\n\n".as_slice()]),
            ChatSseOutcome::InvalidUtf8
        );
    }

    #[test]
    fn invalid_or_conflicting_cache_alias_clears_cache_but_keeps_prompt() {
        let bad_type = serde_json::json!({
            "prompt_tokens": 100,
            "completion_tokens": 10,
            "prompt_tokens_details": { "cached_tokens": 80 },
            "input_tokens_details": { "cached_tokens": "bad" }
        });
        let parsed = parse_usage_presence(&bad_type).expect("usage parsed");
        assert_eq!(parsed.prompt_tokens, Some(100));
        assert_eq!(parsed.completion_tokens, Some(10));
        assert_eq!(parsed.cached_tokens, None);

        let mismatch = serde_json::json!({
            "prompt_tokens": 100,
            "completion_tokens": 10,
            "cached_tokens": 40,
            "prompt_cache_hit_tokens": 41
        });
        let parsed = parse_usage_presence(&mismatch).expect("usage parsed");
        assert_eq!(parsed.prompt_tokens, Some(100));
        assert_eq!(parsed.cached_tokens, None);

        let matching = serde_json::json!({
            "prompt_tokens": 100,
            "completion_tokens": 10,
            "prompt_tokens_details": { "cached_tokens": 40 },
            "prompt_cache_hit_tokens": 40
        });
        let parsed = parse_usage_presence(&matching).expect("usage parsed");
        assert_eq!(parsed.cached_tokens, Some(40));

        let too_large = serde_json::json!({
            "prompt_tokens": 100,
            "cached_tokens": 120
        });
        let parsed = parse_usage_presence(&too_large).expect("usage parsed");
        assert_eq!(parsed.prompt_tokens, Some(100));
        assert_eq!(parsed.cached_tokens, None);
    }
}
