//! Copy-based target payload preflight, context window budgeting, and strict vision gate.

use crate::attempt::ModelKey;
use crate::gateway::{ChatMessage, ChatRequest};
use crate::governor::MAX_GATEWAY_OUTPUT_TOKENS;
use crate::tools::ToolDefinition;

/// Stable error code returned when switching models fails even after local compaction.
pub const MODEL_SWITCH_COMPACTION_FAILED: &str = "MODEL_SWITCH_COMPACTION_FAILED";

/// Exact lead-approved Russian error when a model cannot inspect images.
pub const VISION_UNAVAILABLE_MESSAGE_RU: &str =
    "Эта модель не видит изображение. Выберите модель с поддержкой изображений или пришлите описание.";

/// Tri-state capability support (never guess support from model names).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Support {
    Yes,
    No,
    #[default]
    Unknown,
}

/// Verified per-model context and modality limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub window: Option<u32>,
    pub max_output: Option<u32>,
    pub vision: Support,
    pub tools: Support,
}

/// Token budget breakdown computed on the exact outgoing request copy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Demand {
    pub text: u32,
    pub tools: u32,
    pub images: u32,
    pub output: u32,
    pub safety: u32,
}

impl Demand {
    pub fn total_checked(self) -> Option<u32> {
        self.text
            .checked_add(self.tools)?
            .checked_add(self.images)?
            .checked_add(self.output)?
            .checked_add(self.safety)
    }

    pub fn total_u64(self) -> u64 {
        u64::from(self.text)
            + u64::from(self.tools)
            + u64::from(self.images)
            + u64::from(self.output)
            + u64::from(self.safety)
    }
}

/// Typed preflight failures emitted before any network I/O.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PreflightError {
    #[error("context window size is unknown for target model")]
    UnknownWindow,
    #[error("request exceeds context window ({needed} > {window} tokens)")]
    Overflow { needed: u64, window: u32 },
    #[error("vision is unavailable for target model or transport")]
    VisionUnavailable,
    #[error("target model does not support required tool definitions")]
    ToolMismatch,
    #[error("{MODEL_SWITCH_COMPACTION_FAILED}: {reason}")]
    ModelSwitchCompactionFailed { reason: String },
    #[error("model switch cycle detected")]
    Cycle,
    #[error("preflight cancelled")]
    Cancelled,
}

impl PreflightError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownWindow => "UNKNOWN_WINDOW",
            Self::Overflow { .. } => "CONTEXT_OVERFLOW",
            Self::VisionUnavailable => "VISION_UNAVAILABLE",
            Self::ToolMismatch => "TOOL_MISMATCH",
            Self::ModelSwitchCompactionFailed { .. } => MODEL_SWITCH_COMPACTION_FAILED,
            Self::Cycle => "MODEL_CYCLE",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn user_message_ru(&self) -> String {
        match self {
            Self::VisionUnavailable => VISION_UNAVAILABLE_MESSAGE_RU.to_owned(),
            Self::UnknownWindow => {
                "Для выбранной модели неизвестен размер контекстного окна; автоматическая смена остановлена."
                    .to_owned()
            }
            Self::Overflow { needed, window } => {
                format!("Запрос не помещается в окно модели (нужно ~{needed} из {window} токенов).")
            }
            Self::ToolMismatch => {
                "Выбранная модель не поддерживает нужные инструменты для этой задачи.".to_owned()
            }
            Self::ModelSwitchCompactionFailed { .. } => format!(
                "Не удалось безопасно ужать историю под выбранную модель ({MODEL_SWITCH_COMPACTION_FAILED}). Текущая модель и история сохранены — перенесите сводку в новый чат."
            ),
            Self::Cycle => "Обнаружен цикл переключения моделей; запрос остановлен.".to_owned(),
            Self::Cancelled => "Запрос отменён до отправки.".to_owned(),
        }
    }
}

/// Typed non-text attachment held before string serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attachment {
    Image {
        media_type: String,
        byte_len: usize,
        verified: bool,
        estimated_tokens: u32,
    },
}

/// Mutable draft copy of a request prior to target-model validation and serialization.
#[derive(Debug, Clone)]
pub struct ContextDraft {
    pub protected_goal: Option<String>,
    pub system_messages: Vec<ChatMessage>,
    pub history: Vec<ChatMessage>,
    pub turn_messages: Vec<ChatMessage>,
    pub tools: Vec<ToolDefinition>,
    pub attachments: Vec<Attachment>,
    pub requested_output: u32,
    pub encoder_supports_vision: bool,
}

impl ContextDraft {
    pub fn has_images(&self) -> bool {
        self.attachments
            .iter()
            .any(|a| matches!(a, Attachment::Image { .. }))
    }

    pub fn estimate_demand(&self, safety: u32, output: u32) -> Demand {
        let mut text = 0u32;
        if let Some(goal) = self.protected_goal.as_deref()
            && !goal.is_empty()
        {
            text = text.saturating_add(estimate_text_tokens(goal).saturating_add(8));
        }
        for msg in self
            .system_messages
            .iter()
            .chain(&self.history)
            .chain(&self.turn_messages)
        {
            text = text.saturating_add(estimate_message_tokens(msg));
        }

        let tools = if self.tools.is_empty() {
            0
        } else {
            let defs: Vec<serde_json::Value> = self.tools.iter().map(ToolDefinition::to_json).collect();
            serde_json::to_string(&defs)
                .map(|raw| estimate_text_tokens(&raw))
                .unwrap_or_else(|_| u32::try_from(self.tools.len() * 128).unwrap_or(u32::MAX))
        };

        let images = self.attachments.iter().fold(0u32, |acc, att| match att {
            Attachment::Image {
                estimated_tokens, ..
            } => acc.saturating_add(*estimated_tokens),
        });

        Demand {
            text,
            tools,
            images,
            output,
            safety,
        }
    }
}

/// Validated outgoing request ready to transmit to `model`.
#[derive(Debug, Clone)]
pub struct ReadyRequest {
    pub model: ModelKey,
    pub request: ChatRequest,
    pub demand: Demand,
    pub estimated_without_window: bool,
}

/// Computes `max(256, ceil(window / 20))` safety reserve tokens.
pub const fn safety_margin(window: u32) -> u32 {
    let pct5 = window.div_ceil(20);
    if pct5 > 256 { pct5 } else { 256 }
}

/// Performs copy-based preflight validation (vision, tool support, and exact
/// window budget with at most one local history compaction pass).
///
/// Never mutates `draft`; callers commit transitions only after `Ok(ReadyRequest)`.
pub fn preflight(
    target: ModelKey,
    limits: &Limits,
    draft: &ContextDraft,
    switch: bool,
) -> Result<ReadyRequest, PreflightError> {
    if draft.has_images() {
        let all_verified = draft.attachments.iter().all(|att| match att {
            Attachment::Image {
                byte_len, verified, ..
            } => *verified && *byte_len > 0,
        });
        if limits.vision != Support::Yes || !draft.encoder_supports_vision || !all_verified {
            return Err(PreflightError::VisionUnavailable);
        }
    }

    if !draft.tools.is_empty() && limits.tools == Support::No {
        return Err(PreflightError::ToolMismatch);
    }

    let max_out = limits
        .max_output
        .unwrap_or(MAX_GATEWAY_OUTPUT_TOKENS)
        .min(MAX_GATEWAY_OUTPUT_TOKENS);
    if max_out == 0 {
        return Err(PreflightError::Overflow {
            needed: 1,
            window: limits.window.unwrap_or(0),
        });
    }
    let output = draft.requested_output.min(max_out).max(1);

    let mut working = draft.clone();
    let (demand, estimated_without_window) = match limits.window {
        None => {
            if switch {
                return Err(PreflightError::UnknownWindow);
            }
            (working.estimate_demand(256, output), true)
        }
        Some(window) => {
            let safety = safety_margin(window);
            let mut demand = working.estimate_demand(safety, output);
            if demand.total_u64() > u64::from(window) {
                // Single local compaction pass on history copy: preserve protected goal,
                // attachments, and complete tool call/result pairs.
                let base_snapshot = working.clone();
                compact_history_copy(&mut working.history, window, &base_snapshot, safety, output);
                demand = working.estimate_demand(safety, output);
                let needed = demand.total_u64();
                if needed > u64::from(window) {
                    return if switch {
                        Err(PreflightError::ModelSwitchCompactionFailed {
                            reason: format!("needed ~{needed} tokens for window {window}"),
                        })
                    } else {
                        Err(PreflightError::Overflow { needed, window })
                    };
                }
            }
            (demand, false)
        }
    };

    let mut messages = Vec::with_capacity(
        working.system_messages.len() + working.history.len() + working.turn_messages.len() + 1,
    );
    messages.extend(working.system_messages);
    if let Some(goal) = working.protected_goal
        && !goal.is_empty()
    {
        messages.push(ChatMessage::system(format!("Цель задачи: {goal}")));
    }
    messages.extend(working.history);
    messages.extend(working.turn_messages);

    let mut request = ChatRequest::new(target.canonical_id.clone(), messages).with_max_tokens(output);
    if !working.tools.is_empty() {
        let defs: Vec<serde_json::Value> = working.tools.iter().map(ToolDefinition::to_json).collect();
        request = request.with_tools(defs);
    }

    Ok(ReadyRequest {
        model: target,
        request,
        demand,
        estimated_without_window,
    })
}

fn compact_history_copy(
    history: &mut Vec<ChatMessage>,
    window: u32,
    base_snapshot: &ContextDraft,
    safety: u32,
    output: u32,
) {
    let mut temp = base_snapshot.clone();
    while !history.is_empty() {
        // Compute atomic leading unit so a tool_calls assistant message is never
        // separated from its following `tool` result messages.
        let remove_len = atomic_leading_unit_len(history);
        history.drain(0..remove_len);
        temp.history = history.clone();
        if temp.estimate_demand(safety, output).total_u64() <= u64::from(window) {
            break;
        }
    }
}

fn atomic_leading_unit_len(history: &[ChatMessage]) -> usize {
    let Some(first) = history.first() else {
        return 0;
    };
    if let Some(calls) = first.tool_calls.as_ref()
        && !calls.is_empty()
    {
        let mut len = 1usize;
        while len < history.len() && history[len].role == "tool" {
            len += 1;
        }
        return len;
    }
    1
}

fn estimate_message_tokens(msg: &ChatMessage) -> u32 {
    // Role wrapper overhead + conservative text bound (Cyrillic ~1 token per 2 chars).
    let mut tokens = 6u32.saturating_add(estimate_text_tokens(&msg.content));
    if let Some(calls) = msg.tool_calls.as_ref() {
        for call in calls {
            tokens = tokens
                .saturating_add(8)
                .saturating_add(estimate_text_tokens(&call.name))
                .saturating_add(estimate_text_tokens(&call.arguments));
        }
    }
    tokens
}

fn estimate_text_tokens(text: &str) -> u32 {
    let chars = text.chars().count();
    let has_non_ascii = text.bytes().any(|b| b >= 0x80);
    let est = if has_non_ascii {
        chars.div_ceil(2)
    } else {
        chars.div_ceil(3)
    };
    u32::try_from(est).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::ToolCall;

    fn mk_draft(history: Vec<ChatMessage>, turn_text: &str) -> ContextDraft {
        ContextDraft {
            protected_goal: Some("Сохранить цель".to_owned()),
            system_messages: vec![ChatMessage::system("system")],
            history,
            turn_messages: vec![ChatMessage::user(turn_text)],
            tools: Vec::new(),
            attachments: Vec::new(),
            requested_output: 128,
            encoder_supports_vision: false,
        }
    }

    #[test]
    fn vision_gate_rejects_no_unknown_and_string_only_with_approved_message() {
        let mut draft = mk_draft(Vec::new(), "Что на картинке?");
        draft.attachments.push(Attachment::Image {
            media_type: "image/png".to_owned(),
            byte_len: 1024,
            verified: true,
            estimated_tokens: 256,
        });
        let target = ModelKey::direct("https://api.example.com", "/v1", "m");

        for vision in [Support::No, Support::Unknown] {
            let err = preflight(
                target.clone(),
                &Limits {
                    window: Some(8192),
                    max_output: Some(1024),
                    vision,
                    tools: Support::Yes,
                },
                &draft,
                false,
            )
            .unwrap_err();
            assert_eq!(err, PreflightError::VisionUnavailable);
            assert_eq!(err.user_message_ru(), VISION_UNAVAILABLE_MESSAGE_RU);
        }

        // Even with vision=Yes, String-only encoder must block images.
        let err = preflight(
            target,
            &Limits {
                window: Some(8192),
                max_output: Some(1024),
                vision: Support::Yes,
                tools: Support::Yes,
            },
            &draft,
            false,
        )
        .unwrap_err();
        assert_eq!(err, PreflightError::VisionUnavailable);
    }

    #[test]
    fn switch_compacts_atomic_pairs_and_reports_code_without_mutating_draft() {
        let target = ModelKey::direct("https://api.example.com", "/v1", "small-model");
        let assistant_call = ChatMessage::assistant_tool_calls(vec![ToolCall::new(
            "c1",
            "read_file",
            "{\"path\":\"a.rs\"}",
        )]);
        let tool_res = ChatMessage::tool_result("c1", "read_file", "a".repeat(600));
        let recent = ChatMessage::user("свежий вопрос");
        let draft = mk_draft(vec![assistant_call, tool_res, recent], "итог");

        // Enough after dropping the atomic tool pair, preserving protected goal.
        let ok = preflight(
            target.clone(),
            &Limits {
                window: Some(600),
                max_output: Some(128),
                vision: Support::No,
                tools: Support::Yes,
            },
            &draft,
            true,
        )
        .expect("compacted switch fits");
        assert_eq!(draft.history.len(), 3, "caller draft must not be mutated");
        assert!(ok.request.messages.iter().any(|m| m.content.contains("Сохранить цель")));
        assert!(ok.request.messages.iter().all(|m| m.role != "tool"));

        // Unrecoverable overflow on switch yields MODEL_SWITCH_COMPACTION_FAILED.
        let huge_draft = mk_draft(Vec::new(), &"я".repeat(2000));
        let err = preflight(
            target,
            &Limits {
                window: Some(500),
                max_output: Some(128),
                vision: Support::No,
                tools: Support::Yes,
            },
            &huge_draft,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code(), MODEL_SWITCH_COMPACTION_FAILED);
    }

    #[test]
    fn window_boundary_and_unknown_window_behavior() {
        let target = ModelKey::direct("https://api.example.com", "/v1", "m");
        let draft = mk_draft(Vec::new(), "hello");
        assert_eq!(
            preflight(target.clone(), &Limits::default(), &draft, true).unwrap_err(),
            PreflightError::UnknownWindow
        );
        let est = preflight(target.clone(), &Limits::default(), &draft, false)
            .expect("current text turn stays estimated");
        assert!(est.estimated_without_window);

        let safety = safety_margin(1000);
        assert_eq!(safety, 256);
        assert_eq!(safety_margin(10_000), 500);

        let d = draft.estimate_demand(safety, 128);
        let exact_win = d.total_checked().expect("sum");
        assert!(preflight(
            target.clone(),
            &Limits {
                window: Some(exact_win),
                max_output: Some(128),
                vision: Support::No,
                tools: Support::Yes,
            },
            &draft,
            false
        )
        .is_ok());
        assert!(matches!(
            preflight(
                target,
                &Limits {
                    window: Some(exact_win - 1),
                    max_output: Some(128),
                    vision: Support::No,
                    tools: Support::Yes,
                },
                &draft,
                false
            ),
            Err(PreflightError::Overflow { .. })
        ));
    }
}
