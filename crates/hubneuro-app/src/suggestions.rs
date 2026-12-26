//! Local zero-token suggestions for beginner-friendly follow-up actions.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextActionKind {
    SendPrompt(String),
    VerifyChanges,
    ExplainChanges,
    ContinueWithBiggerBudget,
    ContinueTask,
    UndoLastCheckpoint,
    UndoChangeSet(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextAction {
    pub label: &'static str,
    pub kind: NextActionKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StarterCardKind {
    Explain,
    Build,
    Text,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StarterCard {
    pub kind: StarterCardKind,
    pub title: &'static str,
    pub description: &'static str,
    pub prompt: &'static str,
}

/// Returns 3 beginner-friendly editable starter cards for the empty chat screen.
///
/// Clicking a card fills the composer without sending a request (0 tokens until submit).
pub fn starter_task_cards(has_workspace: bool) -> Vec<StarterCard> {
    if has_workspace {
        vec![
            StarterCard {
                kind: StarterCardKind::Explain,
                title: "Разобрать проект",
                description: "Кратко покажу структуру файлов и найду главное без лишних шагов.",
                prompt: "Кратко объясни структуру файлов в этой папке и подскажи, с чего начать.",
            },
            StarterCard {
                kind: StarterCardKind::Build,
                title: "Скрипт или сайт",
                description: "Помогу собрать рабочий скрипт или простую страницу прямо в папке.",
                prompt: "Сделай простой одностраничный сайт или скрипт в этой папке для задачи: ",
            },
            StarterCard {
                kind: StarterCardKind::Text,
                title: "Текст или таблица",
                description: "Приведу заметки, описание или CSV-таблицу в понятный вид.",
                prompt: "Напиши понятный русский текст или аккуратную таблицу по задаче: ",
            },
        ]
    } else {
        vec![
            StarterCard {
                kind: StarterCardKind::Explain,
                title: "Разобрать файл или текст",
                description: "Выжму суть, найду риски и составлю короткий список выводов.",
                prompt: "Разбери этот текст простыми словами, выдели главное и риски:\n\n",
            },
            StarterCard {
                kind: StarterCardKind::Build,
                title: "Сделать скрипт или сайт",
                description: "Напишу понятный готовый код и объясню каждый шаг для новичка.",
                prompt: "Сделай простой одностраничный сайт / скрипт для задачи: ",
            },
            StarterCard {
                kind: StarterCardKind::Text,
                title: "Написать текст или таблицу",
                description: "Черновик письма, поста, плана или аккуратной таблицы за минуту.",
                prompt: "Напиши понятный текст или аккуратную таблицу по задаче: ",
            },
        ]
    }
}

/// Suggests 2–3 clickable next steps highlighted under the assistant's latest reply.
/// Runs locally with zero extra API tokens.
#[cfg(test)]
pub fn suggest_next_actions(
    last_assistant_text: &str,
    has_unreverted_checkpoint: bool,
    budget_reached: bool,
    can_upgrade_budget: bool,
) -> Vec<NextAction> {
    suggest_next_actions_v2(
        last_assistant_text,
        has_unreverted_checkpoint,
        None,
        0,
        budget_reached,
        can_upgrade_budget,
    )
}

/// Extended zero-token next-action suggestions with typed task intents and whole-step undo.
pub fn suggest_next_actions_v2(
    last_assistant_text: &str,
    has_unreverted_checkpoint: bool,
    active_change_set_id: Option<&str>,
    active_change_set_count: usize,
    budget_reached: bool,
    can_upgrade_budget: bool,
) -> Vec<NextAction> {
    if budget_reached {
        let mut items = Vec::new();
        if can_upgrade_budget {
            items.push(NextAction {
                label: "Продолжить с большим бюджетом",
                kind: NextActionKind::ContinueWithBiggerBudget,
            });
        } else if has_unreverted_checkpoint
            || active_change_set_id.is_some_and(|id| !id.trim().is_empty())
        {
            items.push(NextAction {
                label: "Продолжить задачу",
                kind: NextActionKind::ContinueTask,
            });
        }
        items.push(NextAction {
            label: "Сделай короткий итог",
            kind: NextActionKind::SendPrompt(
                "Коротко подведи итог: что уже сделано и что осталось.".to_owned(),
            ),
        });
        return items;
    }

    if has_unreverted_checkpoint {
        let undo_action = match active_change_set_id
            .map(str::trim)
            .filter(|id| !id.is_empty() && active_change_set_count >= 2)
        {
            Some(change_set_id) => NextAction {
                label: "Откатить весь шаг",
                kind: NextActionKind::UndoChangeSet(change_set_id.to_owned()),
            },
            None => NextAction {
                label: "Откатить последний шаг",
                kind: NextActionKind::UndoLastCheckpoint,
            },
        };
        return vec![
            NextAction {
                label: "Проверь сборку и тесты",
                kind: NextActionKind::VerifyChanges,
            },
            NextAction {
                label: "Объясни, что изменилось",
                kind: NextActionKind::ExplainChanges,
            },
            undo_action,
        ];
    }

    let trimmed = last_assistant_text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let lower = trimmed.to_lowercase();

    if has_numbered_plan(trimmed) {
        return vec![
            NextAction {
                label: "Выполни шаг 1",
                kind: NextActionKind::SendPrompt("Выполни шаг 1 из этого плана.".to_owned()),
            },
            NextAction {
                label: "Сделай всё по шагам",
                kind: NextActionKind::SendPrompt(
                    "Выполни весь план аккуратно шаг за шагом, проверяя результат.".to_owned(),
                ),
            },
            NextAction {
                label: "Упрости план",
                kind: NextActionKind::SendPrompt(
                    "Сократи и упрости план: оставь только самые важные шаги.".to_owned(),
                ),
            },
        ];
    }

    if trimmed.contains("```") {
        return vec![
            NextAction {
                label: "Объясни простыми словами",
                kind: NextActionKind::SendPrompt(
                    "Объясни этот код простыми словами, как для новичка.".to_owned(),
                ),
            },
            NextAction {
                label: "Добавь тесты",
                kind: NextActionKind::SendPrompt(
                    "Напиши короткие и понятные тесты для этого решения.".to_owned(),
                ),
            },
            NextAction {
                label: "Проверь на ошибки",
                kind: NextActionKind::SendPrompt(
                    "Проверь это решение на крайние случаи и возможные ошибки.".to_owned(),
                ),
            },
        ];
    }

    if lower.contains("ошибк") || lower.contains("сбой") || lower.contains("error") {
        return vec![
            NextAction {
                label: "Найди первопричину",
                kind: NextActionKind::SendPrompt(
                    "Объясни точную первопричину этой ошибки простыми словами.".to_owned(),
                ),
            },
            NextAction {
                label: "Предложи минимальный фикс",
                kind: NextActionKind::SendPrompt(
                    "Предложи самое простое и безопасное исправление.".to_owned(),
                ),
            },
            NextAction {
                label: "Что проверить дальше",
                kind: NextActionKind::SendPrompt(
                    "Подскажи, какую одну команду или проверку запустить следующей.".to_owned(),
                ),
            },
        ];
    }

    vec![
        NextAction {
            label: "Сделай короче и проще",
            kind: NextActionKind::SendPrompt(
                "Перепиши ответ короче и проще, без лишних терминов.".to_owned(),
            ),
        },
        NextAction {
            label: "Дай конкретный пример",
            kind: NextActionKind::SendPrompt(
                "Покажи на одном простом примере, как это выглядит на практике.".to_owned(),
            ),
        },
        NextAction {
            label: "Составь план действий",
            kind: NextActionKind::SendPrompt(
                "Преврати это в короткий пошаговый план действий.".to_owned(),
            ),
        },
    ]
}

fn has_numbered_plan(text: &str) -> bool {
    let lines_with_numbers = text
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            let digits = trimmed.chars().take_while(|ch| ch.is_ascii_digit()).count();
            digits > 0 && trimmed[digits..].starts_with(". ")
        })
        .count();
    lines_with_numbers >= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_cards_return_three_beginner_examples_for_both_modes() {
        let with_dir = starter_task_cards(true);
        let without_dir = starter_task_cards(false);
        assert_eq!(with_dir.len(), 3);
        assert_eq!(without_dir.len(), 3);
        assert_eq!(with_dir[0].kind, StarterCardKind::Explain);
        assert_eq!(with_dir[1].kind, StarterCardKind::Build);
        assert_eq!(with_dir[2].kind, StarterCardKind::Text);
        assert!(with_dir[0].prompt.contains("папке"));
        assert!(!without_dir[0].prompt.contains("в этой папке"));
        assert!(without_dir[0].prompt.ends_with("\n\n"));
        assert!(without_dir[1].prompt.ends_with(": "));
        assert!(without_dir[2].prompt.ends_with(": "));
        for card in with_dir.into_iter().chain(without_dir) {
            assert!(!card.title.is_empty());
            assert!(!card.description.is_empty());
            assert!(!card.prompt.is_empty());
        }
    }

    #[test]
    fn budget_stop_suggests_continue_and_summary() {
        let actions = suggest_next_actions("partial", false, true, true);
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[0].kind, NextActionKind::ContinueWithBiggerBudget);

        let no_upgrade = suggest_next_actions("partial", false, true, false);
        assert_eq!(no_upgrade.len(), 1);
    }

    #[test]
    fn checkpoint_suggests_verify_explain_and_undo() {
        let actions = suggest_next_actions("Готово", true, false, true);
        assert_eq!(actions.len(), 3);
        assert!(
            actions
                .iter()
                .any(|a| a.kind == NextActionKind::UndoLastCheckpoint)
        );
    }

    #[test]
    fn plan_and_code_and_plain_replies_yield_tailored_chips() {
        let plan = suggest_next_actions("1. Проверить\n2. Поправить", false, false, true);
        assert_eq!(plan[0].label, "Выполни шаг 1");

        let code = suggest_next_actions("Вот:\n```rust\nfn x() {}\n```", false, false, true);
        assert_eq!(code[0].label, "Объясни простыми словами");

        let err = suggest_next_actions("Возникла ошибка чтения файла.", false, false, true);
        assert_eq!(err[0].label, "Найди первопричину");

        let plain = suggest_next_actions("Всё работает отлично.", false, false, true);
        assert_eq!(plain[0].label, "Сделай короче и проще");

        assert!(suggest_next_actions("", false, false, true).is_empty());
    }

    #[test]
    fn v2_uses_typed_actions_and_whole_step_undo_for_multi_checkpoint_turns() {
        let multi = suggest_next_actions_v2("Готово", true, Some("cs-turn-1"), 3, false, true);
        assert_eq!(multi.len(), 3);
        assert_eq!(multi[0].kind, NextActionKind::VerifyChanges);
        assert_eq!(multi[1].kind, NextActionKind::ExplainChanges);
        assert_eq!(multi[2].label, "Откатить весь шаг");
        assert_eq!(
            multi[2].kind,
            NextActionKind::UndoChangeSet("cs-turn-1".to_owned())
        );

        let single = suggest_next_actions_v2("Готово", true, Some("cs-turn-1"), 1, false, true);
        assert_eq!(single[2].label, "Откатить последний шаг");
        assert_eq!(single[2].kind, NextActionKind::UndoLastCheckpoint);

        let missing_id = suggest_next_actions_v2("Готово", true, None, 2, false, true);
        assert_eq!(missing_id[2].kind, NextActionKind::UndoLastCheckpoint);
    }

    #[test]
    fn v2_budget_reached_offers_continue_task_when_upgrade_unavailable() {
        let paused_with_cs =
            suggest_next_actions_v2("Часть готова", false, Some("cs-9"), 1, true, false);
        assert_eq!(paused_with_cs.len(), 2);
        assert_eq!(paused_with_cs[0].label, "Продолжить задачу");
        assert_eq!(paused_with_cs[0].kind, NextActionKind::ContinueTask);

        let paused_with_cp = suggest_next_actions_v2("Часть готова", true, None, 0, true, false);
        assert_eq!(paused_with_cp.len(), 2);
        assert_eq!(paused_with_cp[0].kind, NextActionKind::ContinueTask);

        let upgradeable =
            suggest_next_actions_v2("Часть готова", true, Some("cs-9"), 2, true, true);
        assert_eq!(upgradeable[0].kind, NextActionKind::ContinueWithBiggerBudget);
    }
}
