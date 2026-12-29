//! Persistent per-message file receipts (`Что изменилось`) and conflict-safe undo UI.

use std::collections::BTreeMap;

use gpui::{
    App, ClickEvent, IntoElement, ParentElement as _, SharedString, Styled, Window, div,
    prelude::FluentBuilder as _, px,
};
use gpui_component::{
    Disableable as _, Icon, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit_assets::IconName;
use hubneuro_core::{CompletionStatus, FileReceipt, FileReceiptEntry, ReplyRef, UndoTarget, redact_secrets};

use crate::helpers::{human_checkpoint_summary, ru_plural};
use crate::theme;

/// Chat message kept in UI state along with its SQLite row ID when persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiMessage {
    pub db_id: Option<i64>,
    pub role: String,
    pub content: String,
}

impl UiMessage {
    pub fn new(db_id: Option<i64>, role: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            db_id,
            role: role.into(),
            content: content.into(),
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self::new(None, "user", content)
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self::new(None, "assistant", content)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptStatus {
    Modified,
    Undone,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoConflict {
    pub rel_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionBadgeTone {
    Success,
    Warning,
    Danger,
    Neutral,
}

/// Returns a compact Russian verification badge for non-trivial task outcomes.
///
/// Ordinary text replies (`Answered`) return `None` so the chat stays uncluttered.
pub fn completion_status_badge(
    status: CompletionStatus,
) -> Option<(&'static str, CompletionBadgeTone)> {
    match status {
        CompletionStatus::Answered => None,
        CompletionStatus::Verified => Some((status.label_ru(), CompletionBadgeTone::Success)),
        CompletionStatus::ChangedUnverified => {
            Some((status.label_ru(), CompletionBadgeTone::Warning))
        }
        CompletionStatus::Partial => Some((status.label_ru(), CompletionBadgeTone::Warning)),
        CompletionStatus::Blocked | CompletionStatus::Failed => {
            Some((status.label_ru(), CompletionBadgeTone::Danger))
        }
        CompletionStatus::Cancelled => Some((status.label_ru(), CompletionBadgeTone::Neutral)),
    }
}

/// Formats a compact redacted detail line next to the completion status badge.
pub fn completion_badge_detail(
    status: CompletionStatus,
    verification_summary: Option<&str>,
    verification_cmd: Option<&str>,
) -> Option<String> {
    let summary = verification_summary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(redact_secrets);
    let cmd = verification_cmd
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(redact_secrets);

    let text = match (summary, cmd) {
        (Some(s), Some(c)) if status == CompletionStatus::ChangedUnverified && !s.contains(&c) => {
            format!("{s} · {c}")
        }
        (Some(s), _) => s,
        (None, Some(c)) => format!("Проверка: {c}"),
        (None, None) => return None,
    };

    const MAX_CHARS: usize = 120;
    if text.chars().count() > MAX_CHARS {
        let short: String = text.chars().take(MAX_CHARS).collect();
        Some(format!("{short}…"))
    } else {
        Some(text)
    }
}

/// Renders a compact honest completion status badge with optional verification note.
pub fn render_completion_badge(
    status: CompletionStatus,
    verification_summary: Option<&str>,
    verification_cmd: Option<&str>,
) -> Option<impl IntoElement> {
    let (label, tone) = completion_status_badge(status)?;
    let (fg, bg, icon) = match tone {
        CompletionBadgeTone::Success => (theme::success(), theme::success_soft(), IconName::Check),
        CompletionBadgeTone::Warning => {
            (theme::warning(), theme::warning_soft(), IconName::CircleAlert)
        }
        CompletionBadgeTone::Danger => {
            (theme::danger(), theme::danger_soft(), IconName::CircleAlert)
        }
        CompletionBadgeTone::Neutral => {
            (theme::text_muted(), theme::bg_elevated(), IconName::Square)
        }
    };
    let detail = completion_badge_detail(status, verification_summary, verification_cmd);

    Some(
        h_flex()
            .w_full()
            .flex_wrap()
            .items_center()
            .gap(px(8.))
            .child(
                h_flex()
                    .flex_none()
                    .items_center()
                    .gap(px(5.))
                    .px(px(8.))
                    .py(px(3.))
                    .rounded(px(999.))
                    .bg(bg)
                    .child(Icon::new(icon).size(px(11.)).text_color(fg))
                    .child(
                        div()
                            .text_xs()
                            .font_semibold()
                            .text_color(fg)
                            .child(label),
                    ),
            )
            .when_some(detail, |row, note| {
                row.child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .text_xs()
                        .text_color(theme::text_muted())
                        .child(SharedString::from(note)),
                )
            }),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptCardView {
    pub checkpoint_id: i64,
    pub change_set_id: Option<String>,
    pub summary: String,
    pub status: ReceiptStatus,
    pub files: Vec<FileReceiptEntry>,
    pub total_added: u32,
    pub total_removed: u32,
    pub conflict: Option<UndoConflict>,
}

/// Boxed click handler used for optional whole-step undo actions on receipt cards.
pub type ReceiptClickHandler = Box<dyn Fn(&ClickEvent, &mut Window, &mut App) + 'static>;

/// Maps each `change_set_id` with `>= 2` unreverted checkpoints to `(count, latest_checkpoint_id)`.
pub fn multi_checkpoint_change_sets(receipts: &[FileReceipt]) -> BTreeMap<String, (usize, i64)> {
    let mut stats: BTreeMap<String, (usize, i64)> = BTreeMap::new();
    for receipt in receipts {
        if receipt.undone {
            continue;
        }
        let Some(cs_id) = receipt
            .change_set_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        let entry = stats
            .entry(cs_id.to_owned())
            .or_insert((0, receipt.checkpoint_id));
        entry.0 += 1;
        if receipt.checkpoint_id > entry.1 {
            entry.1 = receipt.checkpoint_id;
        }
    }
    stats.retain(|_, (count, _)| *count >= 2);
    stats
}

/// Computes a strict last-reply Undo target from persisted receipts.
///
/// Only unreverted receipts matching `(reply.session, Some(reply.message))`
/// where every file has a confirmed `after_sha256` qualify. Returns `None`
/// when multiple groups exist, any matching group spans another message or
/// contains unattached receipts, or any receipt lacks a verified hash.
pub fn suggested_undo(reply: ReplyRef, receipts: &[FileReceipt]) -> Option<UndoTarget> {
    let matching: Vec<&FileReceipt> = receipts
        .iter()
        .filter(|r| !r.undone && r.session_id == reply.session && r.message_id == Some(reply.message))
        .collect();
    if matching.is_empty() {
        return None;
    }
    if matching
        .iter()
        .any(|r| r.files.is_empty() || r.files.iter().any(|f| f.after_sha256.is_none()))
    {
        return None;
    }

    if matching.len() == 1 {
        let single = matching[0];
        if let Some(cs_id) = single
            .change_set_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        {
            let foreign_member = receipts.iter().any(|r| {
                !r.undone
                    && r.change_set_id.as_deref().map(str::trim) == Some(cs_id)
                    && r.checkpoint_id != single.checkpoint_id
            });
            if foreign_member {
                return None;
            }
        }
        return Some(UndoTarget::One(reply, single.checkpoint_id));
    }

    let first_cs = matching[0]
        .change_set_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())?;
    if matching
        .iter()
        .any(|r| r.change_set_id.as_deref().map(str::trim) != Some(first_cs))
    {
        return None;
    }
    let has_foreign_or_unattached = receipts.iter().any(|r| {
        !r.undone
            && r.change_set_id.as_deref().map(str::trim) == Some(first_cs)
            && (r.session_id != reply.session || r.message_id != Some(reply.message))
    });
    if has_foreign_or_unattached {
        return None;
    }
    let mut ids: Vec<i64> = matching.iter().map(|r| r.checkpoint_id).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() < 2 {
        return None;
    }
    Some(UndoTarget::Group(reply, first_cs.to_owned(), ids))
}

/// Returns `(change_set_id, count)` for the newest `change_set_id` with `>= 2` unreverted checkpoints.
#[cfg(test)]
pub fn active_multi_checkpoint_change_set(receipts: &[FileReceipt]) -> Option<(String, usize)> {
    multi_checkpoint_change_sets(receipts)
        .into_iter()
        .max_by_key(|(id, (_, latest_cp_id))| (*latest_cp_id, id.clone()))
        .map(|(id, (count, _))| (id, count))
}

/// Receipts grouped by assistant `message_id`, plus legacy unattached checkpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupedReceipts {
    pub by_message: BTreeMap<i64, Vec<ReceiptCardView>>,
    pub unattached: Vec<ReceiptCardView>,
}

pub fn group_receipts(
    receipts: &[FileReceipt],
    conflicts: &BTreeMap<i64, UndoConflict>,
) -> GroupedReceipts {
    let mut grouped = GroupedReceipts::default();
    for receipt in receipts {
        let total_added: u32 = receipt
            .files
            .iter()
            .fold(0u32, |acc, f| acc.saturating_add(f.lines_added));
        let total_removed: u32 = receipt
            .files
            .iter()
            .fold(0u32, |acc, f| acc.saturating_add(f.lines_removed));
        let conflict = (!receipt.undone)
            .then(|| conflicts.get(&receipt.checkpoint_id).cloned())
            .flatten();
        let status = if receipt.undone {
            ReceiptStatus::Undone
        } else if conflict.is_some() {
            ReceiptStatus::Conflict
        } else {
            ReceiptStatus::Modified
        };
        let card = ReceiptCardView {
            checkpoint_id: receipt.checkpoint_id,
            change_set_id: receipt.change_set_id.clone(),
            summary: receipt.summary.clone(),
            status,
            files: receipt.files.clone(),
            total_added,
            total_removed,
            conflict,
        };
        match receipt.message_id {
            Some(msg_id) => grouped.by_message.entry(msg_id).or_default().push(card),
            None => grouped.unattached.push(card),
        }
    }
    grouped
}

/// Applies the outcome of an undo attempt to local receipt/conflict state.
#[cfg(test)]
pub fn apply_undo_transition(
    receipt: &mut FileReceipt,
    conflicts: &mut BTreeMap<i64, UndoConflict>,
    result: Result<(), UndoConflict>,
) {
    match result {
        Ok(()) => {
            receipt.undone = true;
            conflicts.remove(&receipt.checkpoint_id);
        }
        Err(conflict) => {
            conflicts.insert(receipt.checkpoint_id, conflict);
        }
    }
}

/// Renders one compact `Что изменилось` receipt card with conflict-safe undo controls.
#[allow(clippy::too_many_arguments)]
pub fn render_receipt_card(
    receipt: &ReceiptCardView,
    title: &'static str,
    busy: bool,
    undoing_this: bool,
    mono_font: SharedString,
    on_undo: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_undo_change_set: Option<(bool, ReceiptClickHandler)>,
    on_force_undo: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_keep_edits: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let cp_id = receipt.checkpoint_id;
    let file_count = receipt.files.len();
    let count_label = if file_count == 0 {
        human_checkpoint_summary(&receipt.summary)
    } else {
        format!(
            "{file_count} {}",
            ru_plural(file_count, "файл", "файла", "файлов")
        )
    };
    let (status_label, status_fg, status_bg, border_color) = match receipt.status {
        ReceiptStatus::Modified => (
            "Изменено",
            theme::accent(),
            theme::accent_soft(),
            theme::border_subtle(),
        ),
        ReceiptStatus::Undone => (
            "Откатано",
            theme::text_dim(),
            theme::bg_elevated(),
            theme::border_subtle(),
        ),
        ReceiptStatus::Conflict => (
            "Конфликт",
            theme::warning(),
            theme::danger_soft(),
            theme::warning(),
        ),
    };

    let mut card = v_flex()
        .w_full()
        .p(px(11.))
        .gap(px(8.))
        .rounded(px(10.))
        .bg(theme::bg_surface())
        .border_1()
        .border_color(border_color)
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    h_flex()
                        .min_w_0()
                        .flex_wrap()
                        .items_center()
                        .gap(px(7.))
                        .child(
                            Icon::new(if receipt.status == ReceiptStatus::Conflict {
                                IconName::CircleAlert
                            } else {
                                IconName::RotateCcw
                            })
                            .size(px(13.))
                            .text_color(if receipt.status == ReceiptStatus::Conflict {
                                theme::warning()
                            } else {
                                theme::text_muted()
                            }),
                        )
                        .child(
                            div()
                                .text_xs()
                                .font_semibold()
                                .text_color(theme::text_primary())
                                .child(title),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_muted())
                                .child(SharedString::from(count_label)),
                        )
                        .when(receipt.total_added > 0, |row| {
                            row.child(
                                div()
                                    .px(px(5.))
                                    .py(px(1.))
                                    .rounded(px(4.))
                                    .bg(theme::diff_add_soft())
                                    .text_xs()
                                    .font_semibold()
                                    .text_color(theme::success())
                                    .child(SharedString::from(format!("+{}", receipt.total_added))),
                            )
                        })
                        .when(receipt.total_removed > 0, |row| {
                            row.child(
                                div()
                                    .px(px(5.))
                                    .py(px(1.))
                                    .rounded(px(4.))
                                    .bg(theme::diff_remove_soft())
                                    .text_xs()
                                    .font_semibold()
                                    .text_color(theme::danger())
                                    .child(SharedString::from(format!(
                                        "-{}",
                                        receipt.total_removed
                                    ))),
                            )
                        })
                        .child(
                            div()
                                .px(px(6.))
                                .py(px(1.))
                                .rounded(px(999.))
                                .bg(status_bg)
                                .text_xs()
                                .font_medium()
                                .text_color(status_fg)
                                .child(status_label),
                        ),
                )
                .child(match receipt.status {
                    ReceiptStatus::Modified => {
                        let mut actions = h_flex().flex_none().items_center().gap(px(6.));
                        if let Some((undoing_cs, on_undo_cs)) = on_undo_change_set {
                            actions = actions.child(
                                Button::new(SharedString::from(format!(
                                    "receipt-undo-cs-{cp_id}"
                                )))
                                .outline()
                                .label(if undoing_cs {
                                    "Откатываю…"
                                } else {
                                    "Откатить весь шаг"
                                })
                                .disabled(busy)
                                .on_click(move |ev, window, cx| on_undo_cs(ev, window, cx)),
                            );
                        }
                        actions
                            .child(
                                Button::new(SharedString::from(format!("receipt-undo-{cp_id}")))
                                    .outline()
                                    .label(if undoing_this {
                                        "Откатываю…"
                                    } else {
                                        "Отменить правку"
                                    })
                                    .disabled(busy)
                                    .on_click(on_undo),
                            )
                            .into_any_element()
                    }
                    ReceiptStatus::Undone | ReceiptStatus::Conflict => {
                        div().flex_none().into_any_element()
                    }
                }),
        );

    if !receipt.files.is_empty() {
        let mut files_box = v_flex().w_full().gap(px(4.));
        for file in &receipt.files {
            let kind_label = if receipt.status == ReceiptStatus::Undone {
                "откатано"
            } else if !file.existed_before {
                "создан"
            } else {
                "изменён"
            };
            files_box = files_box.child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .px(px(8.))
                    .py(px(4.))
                    .rounded(px(6.))
                    .bg(theme::bg_canvas())
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono_font.clone())
                            .text_xs()
                            .text_color(theme::text_primary())
                            .child(SharedString::from(redact_secrets(&file.rel_path))),
                    )
                    .child(
                        h_flex()
                            .flex_none()
                            .items_center()
                            .gap(px(6.))
                            .when(file.lines_added > 0, |row| {
                                row.child(
                                    div()
                                        .text_xs()
                                        .font_medium()
                                        .text_color(theme::success())
                                        .child(SharedString::from(format!("+{}", file.lines_added))),
                                )
                            })
                            .when(file.lines_removed > 0, |row| {
                                row.child(
                                    div()
                                        .text_xs()
                                        .font_medium()
                                        .text_color(theme::danger())
                                        .child(SharedString::from(format!(
                                            "-{}",
                                            file.lines_removed
                                        ))),
                                )
                            })
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_dim())
                                    .child(kind_label),
                            ),
                    ),
            );
        }
        card = card.child(files_box);
    }

    if let Some(conflict) = receipt.conflict.as_ref() {
        let clean_path = redact_secrets(&conflict.rel_path);
        card = card.child(
            v_flex()
                .w_full()
                .p(px(10.))
                .gap(px(8.))
                .rounded(px(8.))
                .bg(theme::danger_soft())
                .border_1()
                .border_color(theme::warning())
                .child(
                    div()
                        .text_xs()
                        .font_semibold()
                        .text_color(theme::warning())
                        .child("Файл изменён вручную после правки"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_primary())
                        .child(SharedString::from(format!(
                            "{clean_path}: {}",
                            conflict.reason
                        ))),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            Button::new(SharedString::from(format!("receipt-keep-{cp_id}")))
                                .primary()
                                .label("Оставить мои правки")
                                .disabled(busy)
                                .on_click(on_keep_edits),
                        )
                        .child(
                            Button::new(SharedString::from(format!("receipt-force-{cp_id}")))
                                .outline()
                                .label("Всё равно откатить")
                                .disabled(busy)
                                .on_click(on_force_undo),
                        ),
                ),
        );
    }

    card
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubneuro_core::{CheckpointManager, Storage, WorkspaceJail};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn sample_receipt(id: i64, message_id: Option<i64>, undone: bool) -> FileReceipt {
        FileReceipt {
            checkpoint_id: id,
            session_id: 1,
            message_id,
            change_set_id: None,
            step_id: 1,
            summary: "apply_patch: src/lib.rs".to_owned(),
            undone,
            created_at: 100,
            files: vec![FileReceiptEntry {
                rel_path: "src/lib.rs".to_owned(),
                existed_before: true,
                after_sha256: Some("abc".to_owned()),
                lines_added: 5,
                lines_removed: 2,
            }],
        }
    }

    #[test]
    fn groups_receipts_by_message_id_and_keeps_legacy_unattached() {
        let r1 = sample_receipt(10, Some(42), false);
        let r2 = sample_receipt(11, Some(42), true);
        let r3 = sample_receipt(12, None, false);
        let grouped = group_receipts(&[r1, r2, r3], &BTreeMap::new());

        assert_eq!(grouped.by_message.get(&42).map(Vec::len), Some(2));
        assert_eq!(grouped.unattached.len(), 1);
        assert_eq!(grouped.by_message[&42][0].status, ReceiptStatus::Modified);
        assert_eq!(grouped.by_message[&42][0].total_added, 5);
        assert_eq!(grouped.by_message[&42][0].total_removed, 2);
        assert_eq!(grouped.by_message[&42][1].status, ReceiptStatus::Undone);
        assert_eq!(grouped.unattached[0].checkpoint_id, 12);
    }

    #[test]
    fn handles_modified_conflict_keep_and_force_undo_transitions() {
        let mut receipt = sample_receipt(7, Some(99), false);
        let mut conflicts = BTreeMap::new();

        apply_undo_transition(
            &mut receipt,
            &mut conflicts,
            Err(UndoConflict {
                rel_path: "src/lib.rs".to_owned(),
                reason: "файл изменён вручную после правки".to_owned(),
            }),
        );
        let grouped_conflict = group_receipts(&[receipt.clone()], &conflicts);
        assert_eq!(
            grouped_conflict.by_message[&99][0].status,
            ReceiptStatus::Conflict
        );

        // User chooses to keep manual edits.
        conflicts.remove(&7);
        let grouped_kept = group_receipts(&[receipt.clone()], &conflicts);
        assert_eq!(grouped_kept.by_message[&99][0].status, ReceiptStatus::Modified);

        // User chooses force undo -> succeeds and marks undone.
        apply_undo_transition(&mut receipt, &mut conflicts, Ok(()));
        let grouped_done = group_receipts(&[receipt], &conflicts);
        assert_eq!(grouped_done.by_message[&99][0].status, ReceiptStatus::Undone);
    }

    #[test]
    fn receipts_survive_sqlite_reload() {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root: PathBuf = std::env::temp_dir().join(format!(
            "hubneuro-receipts-test-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let file = root.join("notes.txt");
        fs::write(&file, b"old\r\n").unwrap();

        let db_path = root.join("state.db");
        let jail = WorkspaceJail::new(&root).unwrap();
        let (session_id, msg_id, cp_id) = {
            let storage = Storage::open(&db_path).unwrap();
            let sid = storage
                .create_session("chat", &root.display().to_string(), "code", "deepseek")
                .unwrap();
            let mid = storage.add_message(sid, "assistant", "Готово").unwrap();
            let cid = CheckpointManager::snapshot_before_write(
                &storage,
                &jail,
                sid,
                1,
                "apply_patch: notes.txt",
                ["notes.txt"],
            )
            .unwrap();
            fs::write(&file, b"new\r\nline2\r\n").unwrap();
            CheckpointManager::record_after_write(&storage, &jail, cid, "notes.txt", 2, 1)
                .unwrap();
            storage.attach_checkpoints_to_message(&[cid], mid).unwrap();
            (sid, mid, cid)
        };

        // Re-open database as after an application restart.
        let reloaded = Storage::open(&db_path).unwrap();
        let receipts = CheckpointManager::list_receipts(&reloaded, session_id).unwrap();
        assert_eq!(receipts.len(), 1);
        let grouped = group_receipts(&receipts, &BTreeMap::new());
        let card = &grouped.by_message[&msg_id][0];
        assert_eq!(card.checkpoint_id, cp_id);
        assert_eq!(card.total_added, 2);
        assert_eq!(card.total_removed, 1);
        assert_eq!(card.status, ReceiptStatus::Modified);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn finds_newest_multi_checkpoint_change_set_ignoring_undone_and_singles() {
        let mut r1 = sample_receipt(1, Some(10), false);
        r1.change_set_id = Some("cs-old".to_owned());
        let mut r2 = sample_receipt(2, Some(10), false);
        r2.change_set_id = Some("cs-old".to_owned());
        let mut r3 = sample_receipt(3, Some(11), false);
        r3.change_set_id = Some("cs-single".to_owned());
        let mut r4 = sample_receipt(4, Some(12), false);
        r4.change_set_id = Some("cs-undone".to_owned());
        let mut r5 = sample_receipt(5, Some(12), true);
        r5.change_set_id = Some("cs-undone".to_owned());
        let mut r6 = sample_receipt(6, Some(13), false);
        r6.change_set_id = Some("cs-new".to_owned());
        let mut r7 = sample_receipt(7, Some(13), false);
        r7.change_set_id = Some("cs-new".to_owned());
        let r8 = sample_receipt(8, Some(14), false);

        let all = vec![r1, r2, r3, r4, r5, r6, r7, r8];
        let groups = multi_checkpoint_change_sets(&all);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups.get("cs-old"), Some(&(2, 2)));
        assert_eq!(groups.get("cs-new"), Some(&(2, 7)));
        assert_eq!(
            active_multi_checkpoint_change_set(&all),
            Some(("cs-new".to_owned(), 2))
        );
    }

    #[test]
    fn maps_completion_statuses_to_honest_compact_badges() {
        assert_eq!(completion_status_badge(CompletionStatus::Answered), None);
        assert_eq!(
            completion_status_badge(CompletionStatus::Verified),
            Some(("Проверено", CompletionBadgeTone::Success))
        );
        assert_eq!(
            completion_status_badge(CompletionStatus::ChangedUnverified),
            Some(("Изменено · не проверено", CompletionBadgeTone::Warning))
        );
        assert_eq!(
            completion_status_badge(CompletionStatus::Partial),
            Some(("Частично", CompletionBadgeTone::Warning))
        );
        assert_eq!(
            completion_status_badge(CompletionStatus::Blocked),
            Some(("Заблокировано", CompletionBadgeTone::Danger))
        );
        assert_eq!(
            completion_status_badge(CompletionStatus::Failed),
            Some(("Ошибка", CompletionBadgeTone::Danger))
        );
        assert_eq!(
            completion_status_badge(CompletionStatus::Cancelled),
            Some(("Остановлено", CompletionBadgeTone::Neutral))
        );
    }

    #[test]
    fn formats_and_redacts_completion_badge_detail() {
        assert_eq!(
            completion_badge_detail(
                CompletionStatus::ChangedUnverified,
                Some("Нужно запустить проверку"),
                Some("cargo check --quiet"),
            ),
            Some("Нужно запустить проверку · cargo check --quiet".to_owned())
        );
        assert_eq!(
            completion_badge_detail(
                CompletionStatus::Verified,
                None,
                Some("python -m py_compile app.py"),
            ),
            Some("Проверка: python -m py_compile app.py".to_owned())
        );
        assert_eq!(
            completion_badge_detail(CompletionStatus::Verified, Some("   "), None),
            None
        );
    }

    #[test]
    fn suggested_undo_binds_strictly_to_last_reply_and_complete_groups() {
        let reply_a = ReplyRef {
            session: 1,
            message: 10,
            workspace: std::path::PathBuf::from("/tmp/ws"),
            epoch: 2,
        };
        let reply_b = ReplyRef {
            message: 11,
            ..reply_a.clone()
        };

        let mut a1 = sample_receipt(1, Some(10), false);
        a1.change_set_id = Some("cs-a".to_owned());
        let mut a2 = sample_receipt(2, Some(10), false);
        a2.change_set_id = Some("cs-a".to_owned());

        // Turn B without edits never inherits Turn A's Undo target.
        assert_eq!(suggested_undo(reply_b, &[a1.clone(), a2.clone()]), None);
        assert_eq!(
            suggested_undo(reply_a.clone(), &[a2.clone(), a1.clone()]),
            Some(UndoTarget::Group(reply_a.clone(), "cs-a".to_owned(), vec![1, 2]))
        );

        // Mixed message_id inside the same change_set invalidates suggestion Undo.
        let mut leaked = a2.clone();
        leaked.message_id = Some(99);
        assert_eq!(suggested_undo(reply_a.clone(), &[a1.clone(), leaked]), None);

        // Missing after_sha256 invalidates suggestion Undo.
        let mut incomplete = a1.clone();
        incomplete.files[0].after_sha256 = None;
        assert_eq!(suggested_undo(reply_a.clone(), &[incomplete]), None);

        // Two distinct groups under one reply are ambiguous -> None.
        let mut g2 = sample_receipt(3, Some(10), false);
        g2.change_set_id = Some("cs-b".to_owned());
        assert_eq!(suggested_undo(reply_a, &[a1, a2, g2]), None);
    }
}
