//! Machine-coded dejavu loop gates and atomic pre-execution tool-call batch validation.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Number, Value};

use crate::gateway::ToolCall;
use crate::security::{Digest, digest_bytes};
use crate::tools::{ToolName, ToolPack};

pub const MAX_DEJAVU_KEYS: usize = 64;
pub const MAX_BATCH_CALLS: usize = 16;
pub const MAX_CALL_ARGS_BYTES: usize = 64 * 1024;
pub const MAX_BATCH_ARGS_BYTES: usize = 512 * 1024;
pub const MAX_JSON_DEPTH: usize = 32;

/// Structured machine reason code carried on every failed [`crate::tools::ToolOutput`].
#[derive(Clone, Copy, Eq, PartialEq, Hash, Debug)]
pub enum FailureCode {
    Exit(i32),
    Signal(i32),
    Timeout,
    Denied,
    BadArgs,
    InvalidFormat,
    Io,
    Other,
}

/// Stable failure identity for loop and alternating-retry suppression.
#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub struct FailureKey {
    pub tool: String,
    pub args: Digest,
    pub code: FailureCode,
    pub input_rev: Digest,
}

/// Turn-scoped dejavu detector preserving both the 2-consecutive-identical stop
/// and the 3-total alternating failure stop across intervening successes.
#[derive(Debug, Default, Clone)]
pub struct Dejavu {
    counts: HashMap<FailureKey, u8>,
    denied: HashSet<FailureKey>,
    previous: Option<(String, Digest)>,
}

/// Decision returned by [`observe`].
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum Gate {
    Continue,
    Warn(u8),
    BlockAction,
    StopLoop,
    StopProtocol,
}

/// Observes one failed tool execution or policy denial and returns the gate action.
pub fn observe(g: &mut Dejavu, key: FailureKey) -> Gate {
    let consecutive_hit = g
        .previous
        .as_ref()
        .is_some_and(|(tool, args)| tool == &key.tool && args == &key.args);
    let already_denied = g.denied.contains(&key);

    if key.code == FailureCode::Denied && !already_denied {
        if g.denied.len() >= MAX_DEJAVU_KEYS {
            return Gate::StopProtocol;
        }
        g.denied.insert(key.clone());
    }

    if !g.counts.contains_key(&key) && g.counts.len() >= MAX_DEJAVU_KEYS {
        return Gate::StopProtocol;
    }

    let entry = g.counts.entry(key.clone()).or_insert(0);
    *entry = entry.saturating_add(1);
    let count = *entry;
    g.previous = Some((key.tool, key.args));

    if consecutive_hit || count >= 3 {
        Gate::StopLoop
    } else if already_denied {
        Gate::BlockAction
    } else {
        Gate::Warn(count)
    }
}

/// Checks whether the exact `(tool, args, input_rev)` was previously denied this turn.
pub fn is_previously_denied(g: &Dejavu, tool: &str, args: Digest, input_rev: Digest) -> bool {
    g.denied.contains(&FailureKey {
        tool: tool.to_owned(),
        args,
        code: FailureCode::Denied,
        input_rev,
    })
}

/// Resets only the consecutive failure streak; alternating counts and denied keys
/// persist until turn end.
pub fn record_success(g: &mut Dejavu) {
    g.previous = None;
}

/// Validated, deserialized tool call ready for execution after batch-wide approval.
#[derive(Debug, Clone)]
pub struct ValidatedCall {
    pub call_id: String,
    pub tool: ToolName,
    pub raw_arguments: String,
    pub arguments: Value,
    pub args_digest: Digest,
}

/// Fatal structural or schema error rejecting an entire tool batch before any side effect.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("protocol fault in tool call batch: {reason}")]
pub struct ProtocolFault {
    pub reason: String,
}

impl ProtocolFault {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

/// Validates an entire model-emitted tool batch atomically before executing any call.
pub fn validate_batch(
    calls: &[ToolCall],
    allowed: &ToolPack,
    seen_ids: &HashSet<String>,
) -> Result<Vec<ValidatedCall>, ProtocolFault> {
    if calls.len() > MAX_BATCH_CALLS {
        return Err(ProtocolFault::new(format!(
            "batch contains {} calls (max {MAX_BATCH_CALLS})",
            calls.len()
        )));
    }

    let mut batch_ids: HashSet<&str> = HashSet::with_capacity(calls.len());
    let mut total_bytes = 0usize;
    let mut validated = Vec::with_capacity(calls.len());

    for call in calls {
        let id = call.id.trim();
        if id.is_empty() {
            return Err(ProtocolFault::new("empty tool call_id"));
        }
        if seen_ids.contains(id) || !batch_ids.insert(id) {
            return Err(ProtocolFault::new(format!("duplicate tool call_id `{id}`")));
        }

        let Some(tool) = ToolName::parse(&call.name) else {
            return Err(ProtocolFault::new(format!(
                "unknown tool `{}` in call `{id}`",
                call.name
            )));
        };
        if !allowed.allows(tool) {
            return Err(ProtocolFault::new(format!(
                "tool `{}` is not allowed by active ToolPack",
                tool.as_str()
            )));
        }

        let arg_bytes = call.arguments.len();
        if arg_bytes > MAX_CALL_ARGS_BYTES {
            return Err(ProtocolFault::new(format!(
                "call `{id}` arguments exceed {MAX_CALL_ARGS_BYTES} bytes"
            )));
        }
        total_bytes = total_bytes
            .checked_add(arg_bytes)
            .filter(|&sum| sum <= MAX_BATCH_ARGS_BYTES)
            .ok_or_else(|| {
                ProtocolFault::new(format!(
                    "batch arguments exceed {MAX_BATCH_ARGS_BYTES} bytes"
                ))
            })?;

        let raw_args = if call.arguments.trim().is_empty() {
            "{}"
        } else {
            call.arguments.as_str()
        };
        let value = parse_json_strict_no_dups(raw_args, MAX_JSON_DEPTH)?;
        let Some(obj) = value.as_object() else {
            return Err(ProtocolFault::new(format!(
                "call `{id}` arguments must be a JSON object"
            )));
        };
        validate_tool_schema(tool, obj, id)?;
        let args_digest = canonical_value_digest(&value)?;

        validated.push(ValidatedCall {
            call_id: id.to_owned(),
            tool,
            raw_arguments: raw_args.to_owned(),
            arguments: value,
            args_digest,
        });
    }

    Ok(validated)
}

/// Computes a deterministic SHA-256 digest over canonical JSON (sorted object keys,
/// array element order, exact quotes/case preserved).
pub fn canonical_args_digest(raw_json: &str) -> Result<Digest, ProtocolFault> {
    let source = if raw_json.trim().is_empty() {
        "{}"
    } else {
        raw_json
    };
    let value = parse_json_strict_no_dups(source, MAX_JSON_DEPTH)?;
    canonical_value_digest(&value)
}

fn canonical_value_digest(value: &Value) -> Result<Digest, ProtocolFault> {
    let canonical = canonicalize_value(value);
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|err| ProtocolFault::new(format!("failed to canonicalize JSON: {err}")))?;
    Ok(digest_bytes(&bytes))
}

fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in sorted {
                out.insert(k.clone(), canonicalize_value(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

/// Parses JSON rejecting duplicate keys, nesting beyond `max_depth`, and trailing input.
pub fn parse_json_strict_no_dups(raw: &str, max_depth: usize) -> Result<Value, ProtocolFault> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let seed = StrictJsonSeed { depth: max_depth };
    let value = seed
        .deserialize(&mut de)
        .map_err(|err| ProtocolFault::new(format!("invalid JSON arguments: {err}")))?;
    de.end()
        .map_err(|err| ProtocolFault::new(format!("trailing JSON content: {err}")))?;
    Ok(value)
}

struct StrictJsonSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictJsonSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonVisitor { depth: self.depth })
    }
}

struct StrictJsonVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth == 0 {
            return Err(de::Error::custom("JSON nesting depth exceeded"));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonSeed {
            depth: self.depth - 1,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth == 0 {
            return Err(de::Error::custom("JSON nesting depth exceeded"));
        }
        let mut obj = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate JSON key `{key}`")));
            }
            let val = map.next_value_seed(StrictJsonSeed {
                depth: self.depth - 1,
            })?;
            obj.insert(key, val);
        }
        Ok(Value::Object(obj))
    }
}

fn validate_tool_schema(
    tool: ToolName,
    obj: &serde_json::Map<String, Value>,
    call_id: &str,
) -> Result<(), ProtocolFault> {
    let check_fields = |allowed: &[&str], required: &[&str]| -> Result<(), ProtocolFault> {
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(ProtocolFault::new(format!(
                    "call `{call_id}` ({}) has unknown field `{key}`",
                    tool.as_str()
                )));
            }
        }
        for req in required {
            if !obj.contains_key(*req) {
                return Err(ProtocolFault::new(format!(
                    "call `{call_id}` ({}) missing required field `{req}`",
                    tool.as_str()
                )));
            }
        }
        Ok(())
    };

    let require_str = |key: &str| -> Result<(), ProtocolFault> {
        match obj.get(key) {
            Some(Value::String(_)) => Ok(()),
            _ => Err(ProtocolFault::new(format!(
                "call `{call_id}` field `{key}` must be a string"
            ))),
        }
    };
    let opt_str = |key: &str| -> Result<(), ProtocolFault> {
        match obj.get(key) {
            None | Some(Value::String(_)) => Ok(()),
            _ => Err(ProtocolFault::new(format!(
                "call `{call_id}` field `{key}` must be a string"
            ))),
        }
    };
    let opt_pos_int = |key: &str| -> Result<(), ProtocolFault> {
        match obj.get(key) {
            None => Ok(()),
            Some(Value::Number(n)) if n.as_u64().is_some_and(|v| v >= 1) => Ok(()),
            _ => Err(ProtocolFault::new(format!(
                "call `{call_id}` field `{key}` must be a positive integer"
            ))),
        }
    };
    let opt_bool = |key: &str| -> Result<(), ProtocolFault> {
        match obj.get(key) {
            None | Some(Value::Bool(_)) => Ok(()),
            _ => Err(ProtocolFault::new(format!(
                "call `{call_id}` field `{key}` must be a boolean"
            ))),
        }
    };

    match tool {
        ToolName::AnalyzeCsv => {
            check_fields(&["path"], &["path"])?;
            require_str("path")
        }
        ToolName::ApplyPatch => {
            check_fields(&["path", "revision", "old_text", "new_text", "edits"], &["path"])?;
            require_str("path")?;
            opt_str("revision")?;
            opt_str("old_text")?;
            opt_str("new_text")?;
            if let Some(edits_val) = obj.get("edits") {
                let Some(arr) = edits_val.as_array() else {
                    return Err(ProtocolFault::new(format!(
                        "call `{call_id}` field `edits` must be an array"
                    )));
                };
                for item in arr {
                    let Some(edit_obj) = item.as_object() else {
                        return Err(ProtocolFault::new(format!(
                            "call `{call_id}` edit entry must be an object"
                        )));
                    };
                    for k in edit_obj.keys() {
                        if !matches!(k.as_str(), "start_line" | "old_text" | "new_text") {
                            return Err(ProtocolFault::new(format!(
                                "call `{call_id}` edit entry has unknown field `{k}`"
                            )));
                        }
                    }
                    if !matches!(edit_obj.get("old_text"), Some(Value::String(_)))
                        || !matches!(edit_obj.get("new_text"), Some(Value::String(_)))
                    {
                        return Err(ProtocolFault::new(format!(
                            "call `{call_id}` edit entry requires string `old_text` and `new_text`"
                        )));
                    }
                    if let Some(sl) = edit_obj.get("start_line")
                        && !sl.as_u64().is_some_and(|v| v >= 1)
                    {
                        return Err(ProtocolFault::new(format!(
                            "call `{call_id}` edit `start_line` must be >= 1"
                        )));
                    }
                }
            }
            Ok(())
        }
        ToolName::Glob => {
            check_fields(&["pattern", "max_results"], &["pattern"])?;
            require_str("pattern")?;
            opt_pos_int("max_results")
        }
        ToolName::ListDir => {
            check_fields(&["path", "max_entries"], &[])?;
            opt_str("path")?;
            opt_pos_int("max_entries")
        }
        ToolName::ProjectMap => {
            check_fields(&["max_depth"], &[])?;
            opt_pos_int("max_depth")
        }
        ToolName::ReadFile => {
            check_fields(&["path", "start_line", "max_lines"], &["path"])?;
            require_str("path")?;
            opt_pos_int("start_line")?;
            opt_pos_int("max_lines")
        }
        ToolName::RunCommand => {
            check_fields(&["command", "timeout_secs"], &["command"])?;
            require_str("command")?;
            opt_pos_int("timeout_secs")
        }
        ToolName::SearchText => {
            check_fields(&["query", "max_results", "case_sensitive"], &["query"])?;
            require_str("query")?;
            opt_pos_int("max_results")?;
            opt_bool("case_sensitive")
        }
        ToolName::SystemSnapshot => {
            check_fields(&["process_filter"], &[])?;
            opt_str("process_filter")
        }
        ToolName::WebFetch => {
            check_fields(&["url"], &["url"])?;
            require_str("url")
        }
        ToolName::WriteFile => {
            check_fields(&["path", "content", "mode"], &["path", "content"])?;
            require_str("path")?;
            require_str("content")?;
            if let Some(mode) = obj.get("mode") {
                match mode.as_str() {
                    Some("create" | "replace") => {}
                    _ => {
                        return Err(ProtocolFault::new(format!(
                            "call `{call_id}` field `mode` must be \"create\" or \"replace\""
                        )));
                    }
                }
            }
            Ok(())
        }
    }
}

/// Detects plain-text pseudo tool calls emitted outside code fences and quotes
/// so the UI warns instead of treating them as executed actions.
pub fn looks_like_unstructured_tool_call(text: &str) -> bool {
    let mut in_fence = false;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || trimmed.starts_with('>') {
            continue;
        }
        if trimmed.contains("<tool_call>") || trimmed.contains("<function_call>") {
            return true;
        }
        if trimmed.starts_with('{')
            && trimmed.contains("\"name\"")
            && trimmed.contains("\"arguments\"")
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_key(tool: &str, args: &str, code: FailureCode) -> FailureKey {
        FailureKey {
            tool: tool.to_owned(),
            args: canonical_args_digest(args).expect("digest"),
            code,
            input_rev: digest_bytes(b"rev1"),
        }
    }

    #[test]
    fn canonical_digest_ignores_key_order_but_keeps_array_order_and_case() {
        let d1 = canonical_args_digest(r#"{"a":1,"b":[1,2]}"#).expect("d1");
        let d2 = canonical_args_digest(r#"{"b":[1,2],"a":1}"#).expect("d2");
        let d_arr = canonical_args_digest(r#"{"a":1,"b":[2,1]}"#).expect("d_arr");
        let d_case = canonical_args_digest(r#"{"A":1,"b":[1,2]}"#).expect("d_case");
        assert_eq!(d1, d2);
        assert_ne!(d1, d_arr);
        assert_ne!(d1, d_case);
    }

    #[test]
    fn dejavu_stops_on_second_consecutive_and_third_alternating_and_blocks_denied() {
        let mut g = Dejavu::default();
        let k1 = mk_key("run_command", r#"{"command":"false"}"#, FailureCode::Exit(1));
        let k2 = mk_key("run_command", r#"{"command":"exit 2"}"#, FailureCode::Exit(2));

        // Alternating failures survive intervening successes: 1st Warn, 2nd Warn, 3rd StopLoop.
        assert_eq!(observe(&mut g, k1.clone()), Gate::Warn(1));
        record_success(&mut g);
        assert_eq!(observe(&mut g, k1.clone()), Gate::Warn(2));
        record_success(&mut g);
        assert_eq!(observe(&mut g, k1.clone()), Gate::StopLoop);

        // Two consecutive identical failures stop immediately.
        let mut g2 = Dejavu::default();
        assert_eq!(observe(&mut g2, k2.clone()), Gate::Warn(1));
        assert_eq!(observe(&mut g2, k2), Gate::StopLoop);

        // Two consecutive identical denials stop the loop immediately; non-consecutive repeat blocks.
        let mut g3 = Dejavu::default();
        let kd = mk_key("write_file", r#"{"path":"a.txt","content":"x"}"#, FailureCode::Denied);
        assert_eq!(observe(&mut g3, kd.clone()), Gate::Warn(1));
        assert_eq!(observe(&mut g3, kd.clone()), Gate::StopLoop);

        let mut g4 = Dejavu::default();
        assert_eq!(observe(&mut g4, kd.clone()), Gate::Warn(1));
        record_success(&mut g4);
        assert_eq!(observe(&mut g4, kd), Gate::BlockAction);
    }

    #[test]
    fn validate_batch_is_atomic_and_rejects_dups_depth_unknown_and_overflow() {
        let seen = HashSet::new();
        let valid = ToolCall::new("c1", "read_file", r#"{"path":"a.rs"}"#);
        let dup_key = ToolCall::new("c2", "read_file", r#"{"path":"a.rs","path":"b.rs"}"#);
        assert!(validate_batch(&[valid.clone(), dup_key], &ToolPack::Code, &seen).is_err());

        let disallowed = ToolCall::new("c3", "write_file", r#"{"path":"a.rs","content":"x"}"#);
        assert!(validate_batch(&[valid.clone(), disallowed], &ToolPack::ReadOnly, &seen).is_err());

        let dup_id = ToolCall::new("c1", "list_dir", "{}");
        assert!(validate_batch(&[valid.clone(), dup_id], &ToolPack::Code, &seen).is_err());

        let trailing = ToolCall::new("c4", "list_dir", r#"{} trailing"#);
        assert!(validate_batch(&[trailing], &ToolPack::Code, &seen).is_err());

        let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
        let deep_call = ToolCall::new("c5", "list_dir", deep);
        assert!(validate_batch(&[deep_call], &ToolPack::Code, &seen).is_err());

        let too_many: Vec<ToolCall> = (0..17)
            .map(|i| ToolCall::new(format!("c{i}"), "list_dir", "{}"))
            .collect();
        assert!(validate_batch(&too_many, &ToolPack::Code, &seen).is_err());

        let ok = validate_batch(&[valid], &ToolPack::ReadOnly, &seen).expect("valid batch");
        assert_eq!(ok.len(), 1);
    }

    #[test]
    fn detects_unstructured_tool_call_outside_fences_only() {
        assert!(looks_like_unstructured_tool_call("<tool_call>run</tool_call>"));
        assert!(looks_like_unstructured_tool_call(
            r#"{"name":"write_file","arguments":{"path":"a.txt"}}"#
        ));
        assert!(!looks_like_unstructured_tool_call(
            "```json\n{\"name\":\"write_file\",\"arguments\":{}}\n```"
        ));
        assert!(!looks_like_unstructured_tool_call("> <tool_call>quoted</tool_call>"));
    }
}
