//! Observable task lifecycle phase, honest completion status, and persisted
//! task state records stored in SQLite (`task_states`).

use crate::agent::TurnStopReason;
use crate::verify::{Finding, TargetRev, VerificationReport, covers_latest};

/// High-level execution phase of a user turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TaskPhase {
    #[default]
    Discover,
    Plan,
    Edit,
    Verify,
    Repair,
    Finish,
    Paused,
}

impl TaskPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskPhase::Discover => "discover",
            TaskPhase::Plan => "plan",
            TaskPhase::Edit => "edit",
            TaskPhase::Verify => "verify",
            TaskPhase::Repair => "repair",
            TaskPhase::Finish => "finish",
            TaskPhase::Paused => "paused",
        }
    }

    pub fn from_str_lossy(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "plan" => TaskPhase::Plan,
            "edit" => TaskPhase::Edit,
            "verify" => TaskPhase::Verify,
            "repair" => TaskPhase::Repair,
            "finish" => TaskPhase::Finish,
            "paused" => TaskPhase::Paused,
            _ => TaskPhase::Discover,
        }
    }

    pub fn label_ru(self) -> &'static str {
        match self {
            TaskPhase::Discover => "Поиск",
            TaskPhase::Plan => "План",
            TaskPhase::Edit => "Правка",
            TaskPhase::Verify => "Проверка",
            TaskPhase::Repair => "Исправление",
            TaskPhase::Finish => "Готово",
            TaskPhase::Paused => "Пауза",
        }
    }
}

/// Honest outcome status for a finished or interrupted task turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompletionStatus {
    Answered,
    Verified,
    ChangedUnverified,
    Partial,
    Blocked,
    Cancelled,
    Failed,
}

impl CompletionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CompletionStatus::Answered => "answered",
            CompletionStatus::Verified => "verified",
            CompletionStatus::ChangedUnverified => "changed_unverified",
            CompletionStatus::Partial => "partial",
            CompletionStatus::Blocked => "blocked",
            CompletionStatus::Cancelled => "cancelled",
            CompletionStatus::Failed => "failed",
        }
    }

    pub fn from_str_lossy(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "verified" => CompletionStatus::Verified,
            "changed_unverified" => CompletionStatus::ChangedUnverified,
            "partial" => CompletionStatus::Partial,
            "blocked" => CompletionStatus::Blocked,
            "cancelled" => CompletionStatus::Cancelled,
            "failed" => CompletionStatus::Failed,
            _ => CompletionStatus::Answered,
        }
    }

    pub fn label_ru(self) -> &'static str {
        match self {
            CompletionStatus::Answered => "Отвечено",
            CompletionStatus::Verified => "Проверено",
            CompletionStatus::ChangedUnverified => "Изменено · не проверено",
            CompletionStatus::Partial => "Частично",
            CompletionStatus::Blocked => "Заблокировано",
            CompletionStatus::Cancelled => "Остановлено",
            CompletionStatus::Failed => "Ошибка",
        }
    }
}

/// Persistent snapshot of the latest task state for one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskStateRecord {
    pub session_id: i64,
    pub goal: String,
    pub phase: TaskPhase,
    pub status: CompletionStatus,
    pub change_set_id: Option<String>,
    pub changed_files: Vec<String>,
    pub verification_summary: Option<String>,
    pub verification_cmd: Option<String>,
    pub updated_at: i64,
}

/// Computes an honest [`CompletionStatus`].
///
/// When `has_changes` is `true`, [`CompletionStatus::Verified`] is returned
/// **strictly** when `verify_passed_after_last_write` is `true`,
/// `verify_failed` is `false`, and no interrupting stop reason occurred.
pub fn compute_completion_status(
    has_changes: bool,
    verify_passed_after_last_write: bool,
    verify_failed: bool,
    interrupted: Option<TurnStopReason>,
) -> CompletionStatus {
    if let Some(reason) = interrupted {
        match reason {
            TurnStopReason::EndTurn => {}
            TurnStopReason::Cancelled => return CompletionStatus::Cancelled,
            TurnStopReason::Error => {
                return if has_changes {
                    CompletionStatus::Partial
                } else {
                    CompletionStatus::Failed
                };
            }
            TurnStopReason::BudgetReached
            | TurnStopReason::MaxSteps
            | TurnStopReason::LoopDetected
            | TurnStopReason::Other(_) => {
                return if has_changes {
                    CompletionStatus::Partial
                } else {
                    CompletionStatus::Blocked
                };
            }
        }
    }

    if !has_changes {
        CompletionStatus::Answered
    } else if verify_failed {
        CompletionStatus::Partial
    } else if verify_passed_after_last_write {
        CompletionStatus::Verified
    } else {
        CompletionStatus::ChangedUnverified
    }
}

/// Computes an honest [`CompletionStatus`] directly from byte-bound [`VerificationReport`]
/// evidence. Returns [`CompletionStatus::Verified`] strictly when `covers_latest` is true.
pub fn compute_completion_status_from_report(
    has_changes: bool,
    report: Option<&VerificationReport>,
    latest: &[TargetRev],
    interrupted: Option<TurnStopReason>,
) -> CompletionStatus {
    if let Some(reason) = interrupted {
        return compute_completion_status(has_changes, false, false, Some(reason));
    }
    if !has_changes {
        return CompletionStatus::Answered;
    }
    let Some(rep) = report else {
        return CompletionStatus::ChangedUnverified;
    };
    if covers_latest(rep, latest) {
        return CompletionStatus::Verified;
    }
    let any_fail = rep.rows.iter().any(|r| matches!(r.finding, Finding::Fail { .. }));
    let any_pass = rep.rows.iter().any(|r| r.finding == Finding::Pass);
    if any_fail || any_pass {
        CompletionStatus::Partial
    } else {
        CompletionStatus::ChangedUnverified
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_status_never_marks_unverified_or_interrupted_edits_as_verified() {
        assert_eq!(
            compute_completion_status(false, false, false, None),
            CompletionStatus::Answered
        );
        assert_eq!(
            compute_completion_status(true, false, false, None),
            CompletionStatus::ChangedUnverified
        );
        assert_eq!(
            compute_completion_status(true, true, false, None),
            CompletionStatus::Verified
        );
        assert_eq!(
            compute_completion_status(true, true, true, None),
            CompletionStatus::Partial
        );
        assert_eq!(
            compute_completion_status(true, true, false, Some(TurnStopReason::BudgetReached)),
            CompletionStatus::Partial
        );
        assert_eq!(
            compute_completion_status(true, true, false, Some(TurnStopReason::Cancelled)),
            CompletionStatus::Cancelled
        );
        assert_eq!(
            compute_completion_status(false, false, false, Some(TurnStopReason::Error)),
            CompletionStatus::Failed
        );
        assert_eq!(
            compute_completion_status(false, false, false, Some(TurnStopReason::MaxSteps)),
            CompletionStatus::Blocked
        );
    }

    #[test]
    fn labels_and_roundtrip_strings_match_contract() {
        assert_eq!(CompletionStatus::Answered.label_ru(), "Отвечено");
        assert_eq!(CompletionStatus::Verified.label_ru(), "Проверено");
        assert_eq!(
            CompletionStatus::ChangedUnverified.label_ru(),
            "Изменено · не проверено"
        );
        assert_eq!(CompletionStatus::Partial.label_ru(), "Частично");
        assert_eq!(CompletionStatus::Blocked.label_ru(), "Заблокировано");
        assert_eq!(CompletionStatus::Cancelled.label_ru(), "Остановлено");
        assert_eq!(CompletionStatus::Failed.label_ru(), "Ошибка");

        for phase in [
            TaskPhase::Discover,
            TaskPhase::Plan,
            TaskPhase::Edit,
            TaskPhase::Verify,
            TaskPhase::Repair,
            TaskPhase::Finish,
            TaskPhase::Paused,
        ] {
            assert_eq!(TaskPhase::from_str_lossy(phase.as_str()), phase);
        }
        for status in [
            CompletionStatus::Answered,
            CompletionStatus::Verified,
            CompletionStatus::ChangedUnverified,
            CompletionStatus::Partial,
            CompletionStatus::Blocked,
            CompletionStatus::Cancelled,
            CompletionStatus::Failed,
        ] {
            assert_eq!(CompletionStatus::from_str_lossy(status.as_str()), status);
        }
    }
}
