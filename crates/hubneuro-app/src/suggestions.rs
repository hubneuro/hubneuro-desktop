//! Local zero-token suggestions for beginner-friendly follow-up actions.

use hubneuro_core::UndoTarget;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextActionKind {
    SendPrompt(String),
    VerifyChanges,
    ExplainChanges,
    ContinueWithBiggerBudget,
    ContinueTask,
    Undo(UndoTarget),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextAction {
    pub label: &'static str,
    pub kind: NextActionKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StarterCardKind {
    PcCheck,
    Network,
    DiskSpace,
    FilesCsv,
    CodeFix,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StarterCard {
    pub kind: StarterCardKind,
    pub title: &'static str,
    pub description: &'static str,
    pub prompt: &'static str,
}

/// Returns 5 beginner-friendly editable starter cards for the empty chat screen.
///
/// Clicking a card fills the composer without sending a request (0 tokens until submit).
pub fn starter_task_cards(has_workspace: bool) -> Vec<StarterCard> {
    vec![
        StarterCard {
            kind: StarterCardKind::PcCheck,
            title: "Почему тормозит ПК или игра?",
            description: "Проверю CPU, GPU/VRAM, температуры, память, диски и процессы (например, Dota 2) — только с вашего согласия.",
            prompt: "Проверь, почему тормозит ПК или игра (например, Dota 2): CPU, GPU (модель, видеопамять VRAM, загрузка, температура, питание), RAM, диски и процессы. Только с моего согласия. Определи главное узкое место и дай 3–5 конкретных шагов.",
        },
        StarterCard {
            kind: StarterCardKind::Network,
            title: "Проверить интернет и VPN",
            description: "Разберу ошибки сети, прокси, VPN и таймауты — без изменения настроек системы.",
            prompt: "Проверь интернет, прокси и VPN: найди причину ошибок сети и таймаутов. Ничего не меняй в настройках системы — только диагностика и рекомендации.",
        },
        StarterCard {
            kind: StarterCardKind::DiskSpace,
            title: "Найти, что занимает место",
            description: "Подскажу, какие папки и кэши заняли диск и что можно безопасно почистить.",
            prompt: "Найди, что занимает место на диске: какие папки и кэши весят больше всего и что можно безопасно почистить.",
        },
        StarterCard {
            kind: StarterCardKind::FilesCsv,
            title: "Обработать файлы и таблицы",
            description: "Разберу CSV, заметки или документы и подготовлю аккуратный результат.",
            prompt: "Разбери CSV, заметки или документ и подготовь аккуратный результат: ",
        },
        StarterCard {
            kind: StarterCardKind::CodeFix,
            title: "Исправить проект",
            description: if has_workspace {
                "Разберу структуру папки и внесу обратимые правки с общим Undo."
            } else {
                "Напишу готовый скрипт или страницу и объясню каждый шаг простыми словами."
            },
            prompt: if has_workspace {
                "Разбери структуру этой папки, найди проблему и внеси обратимые правки с общим Undo."
            } else {
                "Напиши готовый скрипт или страницу для задачи и объясни каждый шаг простыми словами: "
            },
        },
    ]
}

/// Suggests 2–3 clickable next steps highlighted under the assistant's latest reply.
/// Runs locally with zero extra API tokens.
#[cfg(test)]
pub fn suggest_next_actions(
    last_assistant_text: &str,
    undo_target: Option<UndoTarget>,
    budget_reached: bool,
    can_upgrade_budget: bool,
) -> Vec<NextAction> {
    suggest_next_actions_v2(
        last_assistant_text,
        undo_target,
        budget_reached,
        can_upgrade_budget,
    )
}

/// Extended zero-token next-action suggestions with strict last-reply [`UndoTarget`].
pub fn suggest_next_actions_v2(
    last_assistant_text: &str,
    undo_target: Option<UndoTarget>,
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
        } else if undo_target.is_some() {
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

    if let Some(target) = undo_target {
        let undo_label = match &target {
            UndoTarget::Group(_, _, _) => "Откатить весь шаг",
            UndoTarget::One(_, _) => "Откатить последний шаг",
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
            NextAction {
                label: undo_label,
                kind: NextActionKind::Undo(target),
            },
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
    fn starter_cards_return_five_beginner_examples_for_both_modes() {
        let with_dir = starter_task_cards(true);
        let without_dir = starter_task_cards(false);
        assert_eq!(with_dir.len(), 5);
        assert_eq!(without_dir.len(), 5);
        let expected = [
            StarterCardKind::PcCheck,
            StarterCardKind::Network,
            StarterCardKind::DiskSpace,
            StarterCardKind::FilesCsv,
            StarterCardKind::CodeFix,
        ];
        for (with_card, without_card) in with_dir.iter().zip(without_dir.iter()) {
            assert!(!with_card.title.is_empty());
            assert!(!with_card.description.is_empty());
            assert!(!with_card.prompt.is_empty());
            assert!(!without_card.title.is_empty());
            assert!(!without_card.description.is_empty());
            assert!(!without_card.prompt.is_empty());
        }
        assert_eq!(
            with_dir.iter().map(|card| card.kind).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            without_dir.iter().map(|card| card.kind).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(with_dir[0].title, "Почему тормозит ПК или игра?");
        assert_eq!(with_dir[1].title, "Проверить интернет и VPN");
        assert_eq!(with_dir[2].title, "Найти, что занимает место");
        assert_eq!(with_dir[3].title, "Обработать файлы и таблицы");
        assert_eq!(with_dir[4].title, "Исправить проект");
        assert_eq!(
            with_dir[4].description,
            "Разберу структуру папки и внесу обратимые правки с общим Undo."
        );
        assert_eq!(
            without_dir[4].description,
            "Напишу готовый скрипт или страницу и объясню каждый шаг простыми словами."
        );
        assert_eq!(
            hubneuro_core::detect_route(hubneuro_core::UserMode::Auto, with_dir[0].prompt, true),
            hubneuro_core::TaskRoute::SystemMonitor
        );
        assert!(with_dir[4].prompt.contains("папки"));
        assert!(!without_dir[4].prompt.contains("в этой папке"));
    }

    #[test]
    fn budget_stop_suggests_continue_and_summary() {
        let actions = suggest_next_actions("partial", None, true, true);
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[0].kind, NextActionKind::ContinueWithBiggerBudget);

        let no_upgrade = suggest_next_actions("partial", None, true, false);
        assert_eq!(no_upgrade.len(), 1);
    }

    #[test]
    fn checkpoint_suggests_verify_explain_and_undo() {
        let reply = hubneuro_core::ReplyRef {
            session: 1,
            message: 10,
            workspace: std::path::PathBuf::from("/tmp/ws"),
            epoch: 1,
        };
        let target = UndoTarget::One(reply, 42);
        let actions = suggest_next_actions("Готово", Some(target.clone()), false, true);
        assert_eq!(actions.len(), 3);
        assert!(actions.iter().any(|a| a.kind == NextActionKind::Undo(target.clone())));
    }

    #[test]
    fn plan_and_code_and_plain_replies_yield_tailored_chips() {
        let plan = suggest_next_actions("1. Проверить\n2. Поправить", None, false, true);
        assert_eq!(plan[0].label, "Выполни шаг 1");

        let code = suggest_next_actions("Вот:\n```rust\nfn x() {}\n```", None, false, true);
        assert_eq!(code[0].label, "Объясни простыми словами");

        let err = suggest_next_actions("Возникла ошибка чтения файла.", None, false, true);
        assert_eq!(err[0].label, "Найди первопричину");

        let plain = suggest_next_actions("Всё работает отлично.", None, false, true);
        assert_eq!(plain[0].label, "Сделай короче и проще");

        assert!(suggest_next_actions("", None, false, true).is_empty());
    }

    #[test]
    fn v2_uses_typed_actions_and_whole_step_undo_for_multi_checkpoint_turns() {
        let reply = hubneuro_core::ReplyRef {
            session: 1,
            message: 10,
            workspace: std::path::PathBuf::from("/tmp/ws"),
            epoch: 1,
        };
        let group = UndoTarget::Group(reply.clone(), "cs-turn-1".to_owned(), vec![1, 2, 3]);
        let multi = suggest_next_actions_v2("Готово", Some(group.clone()), false, true);
        assert_eq!(multi.len(), 3);
        assert_eq!(multi[0].kind, NextActionKind::VerifyChanges);
        assert_eq!(multi[1].kind, NextActionKind::ExplainChanges);
        assert_eq!(multi[2].label, "Откатить весь шаг");
        assert_eq!(multi[2].kind, NextActionKind::Undo(group));

        let single_target = UndoTarget::One(reply, 7);
        let single = suggest_next_actions_v2("Готово", Some(single_target.clone()), false, true);
        assert_eq!(single[2].label, "Откатить последний шаг");
        assert_eq!(single[2].kind, NextActionKind::Undo(single_target));

        let no_undo = suggest_next_actions_v2("Ответ B без правок", None, false, true);
        assert!(no_undo.iter().all(|a| !matches!(a.kind, NextActionKind::Undo(_))));
    }

    #[test]
    fn v2_budget_reached_offers_continue_task_when_upgrade_unavailable() {
        let reply = hubneuro_core::ReplyRef {
            session: 1,
            message: 10,
            workspace: std::path::PathBuf::from("/tmp/ws"),
            epoch: 1,
        };
        let target = UndoTarget::One(reply, 9);
        let paused_with_cp =
            suggest_next_actions_v2("Часть готова", Some(target.clone()), true, false);
        assert_eq!(paused_with_cp.len(), 2);
        assert_eq!(paused_with_cp[0].label, "Продолжить задачу");
        assert_eq!(paused_with_cp[0].kind, NextActionKind::ContinueTask);

        let upgradeable = suggest_next_actions_v2("Часть готова", Some(target), true, true);
        assert_eq!(upgradeable[0].kind, NextActionKind::ContinueWithBiggerBudget);
    }
}
