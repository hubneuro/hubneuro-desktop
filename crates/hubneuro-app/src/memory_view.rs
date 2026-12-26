//! Pure helpers and dark GPUI renderer for the «Что приложение помнит» screen.

use std::rc::Rc;

use gpui::{
    App, Entity, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, Window, div, prelude::*, px,
};
use gpui_component::{
    Disableable as _, Icon, StyledExt as _, button::Button, button::ButtonVariants as _, h_flex,
    input::Input, input::InputState, switch::Switch, v_flex,
};
use gpui_kit_assets::IconName;
use hubneuro_core::{
    MAX_MEMORY_BODY_CHARS, MAX_MEMORY_ENTRIES_PER_FOLDER, MAX_MEMORY_ENTRY_TOKENS, MemoryKind,
    MemoryOrigin, ProjectMemoryEntry, contains_memory_secret, estimate_memory_tokens,
};

use crate::theme;

pub type UiAction = Box<dyn Fn(&mut Window, &mut App)>;
pub type UiValueAction<T> = Box<dyn Fn(T, &mut Window, &mut App)>;

/// Ordered category options shown in the manual note composer.
pub const MEMORY_KINDS: [MemoryKind; 3] = [
    MemoryKind::Fact,
    MemoryKind::Convention,
    MemoryKind::Decision,
];

/// Exact Russian error shown when a user tries to store credentials in project memory.
pub const MEMORY_SECRET_ERROR_RU: &str =
    "Похоже на секрет или ключ — пароли и токены в память проекта не сохраняются.";

/// Returns the localized label for a memory entry category.
pub fn memory_kind_label_ru(kind: MemoryKind) -> &'static str {
    match kind {
        MemoryKind::Fact => "Факт",
        MemoryKind::Convention => "Соглашение",
        MemoryKind::Decision => "Решение",
    }
}

/// Returns the localized label for a memory entry origin.
pub fn memory_origin_label_ru(origin: MemoryOrigin) -> &'static str {
    match origin {
        MemoryOrigin::Auto => "Авто",
        MemoryOrigin::Manual => "Вручную",
    }
}

/// Counts total, pinned, and stale entries for a folder.
pub fn memory_counts(entries: &[ProjectMemoryEntry]) -> (usize, usize, usize) {
    let total = entries.len();
    let pinned = entries.iter().filter(|e| e.pinned).count();
    let stale = entries.iter().filter(|e| e.stale).count();
    (total, pinned, stale)
}

/// Formats the header summary line (`N из 100`, with optional pinned/stale counts).
pub fn format_memory_summary_line(total: usize, pinned: usize, stale: usize) -> String {
    let mut parts = vec![format!("{total} из {MAX_MEMORY_ENTRIES_PER_FOLDER}")];
    if pinned > 0 {
        parts.push(format!("закреплено: {pinned}"));
    }
    if stale > 0 {
        parts.push(format!("устарело: {stale}"));
    }
    parts.join(" · ")
}

/// Formats an approximate token count badge for one memory entry.
pub fn format_memory_tokens_badge(tokens: u32) -> String {
    format!("~{tokens} ток.")
}

/// Validates manual note input before persisting it to SQLite.
pub fn validate_new_memory_input(body: &str) -> Result<String, &'static str> {
    let cleaned = body.trim();
    if cleaned.is_empty() {
        return Err("Введите текст заметки.");
    }
    if contains_memory_secret(cleaned) {
        return Err(MEMORY_SECRET_ERROR_RU);
    }
    if cleaned.chars().count() > MAX_MEMORY_BODY_CHARS {
        return Err("Заметка слишком длинная — сократите текст (до 4096 символов).");
    }
    if estimate_memory_tokens(cleaned) > MAX_MEMORY_ENTRY_TOKENS {
        return Err("Заметка слишком объёмная — уложитесь примерно в 200 токенов (до ~600 символов).");
    }
    Ok(cleaned.to_owned())
}

/// Callbacks wired from `HubNeuroApp` into `render_memory_view`.
pub struct MemoryViewCallbacks {
    pub on_reopen_sidebar: UiAction,
    pub on_pick_folder: UiAction,
    pub on_toggle_auto_memory: UiValueAction<bool>,
    pub on_scan_project: UiAction,
    pub on_request_clear: UiAction,
    pub on_confirm_clear: UiAction,
    pub on_cancel_clear: UiAction,
    pub on_select_kind: UiValueAction<MemoryKind>,
    pub on_save_note: UiAction,
    pub on_toggle_pin: UiValueAction<(i64, bool)>,
    pub on_delete_entry: UiValueAction<i64>,
}

/// Renders the dark «Что приложение помнит» screen for the active workspace folder.
#[allow(clippy::too_many_arguments)]
pub fn render_memory_view(
    sidebar_open: bool,
    has_workspace: bool,
    workspace_name: &str,
    workspace_path: &str,
    auto_memory_enabled: bool,
    selected_kind: MemoryKind,
    entries: &[ProjectMemoryEntry],
    draft_input: &Entity<InputState>,
    draft_tokens: u32,
    status: Option<(&str, bool)>,
    confirm_clear: bool,
    cb: MemoryViewCallbacks,
) -> gpui::AnyElement {
    let (total, pinned, stale) = memory_counts(entries);
    let summary_line = format_memory_summary_line(total, pinned, stale);
    let over_token_limit = draft_tokens > MAX_MEMORY_ENTRY_TOKENS;

    let on_reopen_sidebar = cb.on_reopen_sidebar;
    let on_pick_folder = cb.on_pick_folder;
    let on_toggle_auto = cb.on_toggle_auto_memory;
    let on_scan = cb.on_scan_project;
    let on_request_clear = cb.on_request_clear;
    let on_confirm_clear = cb.on_confirm_clear;
    let on_cancel_clear = cb.on_cancel_clear;
    let on_select_kind = Rc::new(cb.on_select_kind);
    let on_save_note = cb.on_save_note;
    let on_toggle_pin = Rc::new(cb.on_toggle_pin);
    let on_delete_entry = Rc::new(cb.on_delete_entry);

    let header = h_flex()
        .w_full()
        .items_start()
        .justify_between()
        .gap(px(16.))
        .child(
            h_flex()
                .flex_1()
                .min_w_0()
                .items_start()
                .gap(px(10.))
                .when(!sidebar_open, |this| {
                    this.child(
                        div()
                            .id("memory-reopen-sidebar")
                            .w(px(28.))
                            .h(px(28.))
                            .mt(px(2.))
                            .rounded(px(6.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .hover(|s| s.bg(theme::bg_hover()))
                            .on_click(move |_, window, cx| on_reopen_sidebar(window, cx))
                            .child(
                                Icon::new(IconName::PanelLeft)
                                    .size(px(15.))
                                    .text_color(theme::text_muted()),
                            ),
                    )
                })
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(4.))
                        .child(
                            h_flex()
                                .flex_wrap()
                                .items_center()
                                .gap(px(10.))
                                .child(
                                    div()
                                        .text_2xl()
                                        .font_semibold()
                                        .text_color(theme::text_primary())
                                        .child("Что приложение помнит"),
                                )
                                .when(has_workspace, |row| {
                                    row.child(
                                        div()
                                            .px(px(8.))
                                            .py(px(3.))
                                            .rounded(px(999.))
                                            .bg(theme::bg_elevated())
                                            .border_1()
                                            .border_color(theme::border_subtle())
                                            .text_xs()
                                            .font_medium()
                                            .text_color(theme::text_muted())
                                            .child(SharedString::from(summary_line)),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(theme::text_muted())
                                .child(SharedString::from(if has_workspace {
                                    format!(
                                        "Локальные заметки папки «{workspace_name}» — до 3 актуальных записей подставляются в новые запросы."
                                    )
                                } else {
                                    "Память хранится отдельно для каждой папки проекта и не смешивается между чатами.".to_owned()
                                })),
                        )
                        .when(has_workspace && !workspace_path.trim().is_empty(), |col| {
                            col.child(
                                div()
                                    .truncate()
                                    .text_xs()
                                    .text_color(theme::text_dim())
                                    .child(SharedString::from(workspace_path.to_owned())),
                            )
                        }),
                ),
        )
        .child(
            h_flex()
                .flex_none()
                .px(px(12.))
                .py(px(10.))
                .rounded(px(10.))
                .bg(theme::bg_surface())
                .border_1()
                .border_color(theme::border_subtle())
                .items_center()
                .gap(px(12.))
                .child(
                    v_flex()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_xs()
                                .font_semibold()
                                .text_color(theme::text_primary())
                                .child("Автопамять проекта"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_dim())
                                .child("Учитывать в запросах"),
                        ),
                )
                .child(
                    Switch::new("auto-memory-switch")
                        .checked(auto_memory_enabled)
                        .accessibility_label("Автопамять проекта")
                        .on_change(move |checked, window, cx| {
                            on_toggle_auto(*checked, window, cx);
                        }),
                ),
        );

    let mut content = v_flex().w_full().max_w(px(900.)).gap(px(16.)).child(header);

    if let Some((message, is_error)) = status {
        content = content.child(
            div()
                .w_full()
                .px(px(12.))
                .py(px(9.))
                .rounded(px(10.))
                .bg(if is_error {
                    theme::danger_soft()
                } else {
                    theme::bg_elevated()
                })
                .border_1()
                .border_color(if is_error {
                    theme::danger()
                } else {
                    theme::border_subtle()
                })
                .text_xs()
                .text_color(if is_error {
                    theme::danger()
                } else {
                    theme::text_primary()
                })
                .child(SharedString::from(message.to_owned())),
        );
    }

    if !has_workspace {
        content = content.child(
            v_flex()
                .w_full()
                .p(px(24.))
                .gap(px(12.))
                .rounded(px(14.))
                .bg(theme::bg_surface())
                .border_1()
                .border_color(theme::border_subtle())
                .items_start()
                .child(
                    h_flex()
                        .items_center()
                        .gap(px(10.))
                        .child(
                            div()
                                .w(px(36.))
                                .h(px(36.))
                                .rounded(px(10.))
                                .bg(theme::accent_soft())
                                .border_1()
                                .border_color(theme::accent_border())
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(
                                    Icon::new(IconName::FolderOpen)
                                        .size(px(18.))
                                        .text_color(theme::accent()),
                                ),
                        )
                        .child(
                            v_flex()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_semibold()
                                        .text_color(theme::text_primary())
                                        .child("Выберите папку проекта, чтобы управлять её памятью"),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme::text_muted())
                                        .child("В обычном чате память не ведётся — откройте папку проекта, чтобы видеть, добавлять или удалять факты."),
                                ),
                        ),
                )
                .child(
                    Button::new("memory-pick-folder")
                        .primary()
                        .icon(IconName::FolderPlus)
                        .label("Выбрать папку")
                        .on_click(move |_, window, cx| on_pick_folder(window, cx)),
                ),
        );
    } else {
        // Action toolbar: scan project manifests + clear folder memory.
        let mut actions = h_flex()
            .w_full()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(10.))
            .child(
                h_flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        Button::new("memory-scan-btn")
                            .outline()
                            .icon(IconName::RefreshCw)
                            .label("Обновить из проекта")
                            .on_click(move |_, window, cx| on_scan(window, cx)),
                    )
                    .child(
                        Button::new("memory-clear-btn")
                            .outline()
                            .icon(IconName::Trash)
                            .label("Сбросить память папки")
                            .disabled(entries.is_empty())
                            .on_click(move |_, window, cx| on_request_clear(window, cx)),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme::text_dim())
                    .child("Лимит: до 100 записей на папку"),
            );

        if confirm_clear {
            actions = h_flex().w_full().flex_col().gap(px(10.)).child(actions).child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .px(px(12.))
                    .py(px(10.))
                    .rounded(px(10.))
                    .bg(theme::danger_soft())
                    .border_1()
                    .border_color(theme::danger())
                    .items_center()
                    .justify_between()
                    .gap(px(10.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(theme::text_primary())
                            .child(SharedString::from(format!(
                                "Удалить все записи памяти ({total}) для папки «{workspace_name}»?"
                            ))),
                    )
                    .child(
                        h_flex()
                            .flex_none()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                Button::new("memory-clear-confirm")
                                    .outline()
                                    .label("Да, сбросить")
                                    .on_click(move |_, window, cx| on_confirm_clear(window, cx)),
                            )
                            .child(
                                Button::new("memory-clear-cancel")
                                    .outline()
                                    .label("Отмена")
                                    .on_click(move |_, window, cx| on_cancel_clear(window, cx)),
                            ),
                    ),
            );
        }

        // Manual note form.
        let mut kind_chips = h_flex().flex_wrap().items_center().gap(px(6.));
        for kind in MEMORY_KINDS {
            let active = selected_kind == kind;
            let cb_kind = Rc::clone(&on_select_kind);
            kind_chips = kind_chips.child(
                div()
                    .id(SharedString::from(format!("memory-kind-{}", kind.as_str())))
                    .px(px(10.))
                    .py(px(5.))
                    .rounded(px(8.))
                    .cursor_pointer()
                    .border_1()
                    .when(active, |s| {
                        s.bg(theme::accent_soft())
                            .border_color(theme::accent_border())
                            .text_color(theme::text_primary())
                    })
                    .when(!active, |s| {
                        s.bg(theme::bg_elevated())
                            .border_color(theme::border_subtle())
                            .text_color(theme::text_muted())
                            .hover(|h| h.bg(theme::bg_hover()))
                    })
                    .text_xs()
                    .font_medium()
                    .on_click(move |_, window, cx| cb_kind(kind, window, cx))
                    .child(memory_kind_label_ru(kind)),
            );
        }

        let note_form = v_flex()
            .w_full()
            .p(px(16.))
            .gap(px(10.))
            .rounded(px(14.))
            .bg(theme::bg_surface())
            .border_1()
            .border_color(theme::border_subtle())
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(theme::text_primary())
                            .child("Добавить заметку"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(if over_token_limit {
                                theme::danger()
                            } else {
                                theme::text_dim()
                            })
                            .child(SharedString::from(format!(
                                "{draft_tokens} / {MAX_MEMORY_ENTRY_TOKENS} ток."
                            ))),
                    ),
            )
            .child(Input::new(draft_input).w_full())
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(10.))
                    .child(kind_chips)
                    .child(
                        Button::new("memory-save-btn")
                            .primary()
                            .label("Сохранить заметку")
                            .disabled(over_token_limit)
                            .on_click(move |_, window, cx| on_save_note(window, cx)),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme::text_dim())
                    .child("Пароли, токены, ключи и ссылки на .env в память не сохраняются."),
            );

        // Entries list.
        let mut list = v_flex().w_full().gap(px(10.));
        if entries.is_empty() {
            list = list.child(
                v_flex()
                    .w_full()
                    .p(px(22.))
                    .gap(px(6.))
                    .rounded(px(12.))
                    .bg(theme::bg_surface())
                    .border_1()
                    .border_color(theme::border_subtle())
                    .child(
                        div()
                            .text_sm()
                            .font_medium()
                            .text_color(theme::text_primary())
                            .child("Для этой папки пока нет записей памяти"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child("Нажмите «Обновить из проекта», чтобы считать безопасные факты, или добавьте заметку вручную."),
                    ),
            );
        } else {
            for entry in entries {
                let entry_id = entry.id;
                let next_pinned = !entry.pinned;
                let pin_cb = Rc::clone(&on_toggle_pin);
                let del_cb = Rc::clone(&on_delete_entry);
                let border_color = if entry.stale {
                    theme::warning()
                } else if entry.pinned {
                    theme::accent_border()
                } else {
                    theme::border_subtle()
                };
                let (status_label, status_bg, status_fg) = if entry.stale {
                    ("Устарело", theme::warning_soft(), theme::warning())
                } else {
                    ("Актуально", theme::success_soft(), theme::success())
                };

                list = list.child(
                    v_flex()
                        .w_full()
                        .p(px(14.))
                        .gap(px(10.))
                        .rounded(px(12.))
                        .bg(theme::bg_surface())
                        .border_1()
                        .border_color(border_color)
                        .child(
                            h_flex()
                                .w_full()
                                .items_start()
                                .justify_between()
                                .gap(px(12.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_sm()
                                        .text_color(if entry.stale {
                                            theme::text_muted()
                                        } else {
                                            theme::text_primary()
                                        })
                                        .child(SharedString::from(entry.body.clone())),
                                )
                                .child(
                                    h_flex()
                                        .flex_none()
                                        .items_center()
                                        .gap(px(6.))
                                        .child(
                                            h_flex()
                                                .id(SharedString::from(format!("memory-pin-{entry_id}")))
                                                .px(px(9.))
                                                .py(px(5.))
                                                .rounded(px(7.))
                                                .items_center()
                                                .gap(px(5.))
                                                .cursor_pointer()
                                                .border_1()
                                                .when(entry.pinned, |s| {
                                                    s.bg(theme::accent_soft())
                                                        .border_color(theme::accent_border())
                                                })
                                                .when(!entry.pinned, |s| {
                                                    s.bg(theme::bg_elevated())
                                                        .border_color(theme::border_subtle())
                                                        .hover(|h| h.bg(theme::bg_hover()))
                                                })
                                                .on_click(move |_, window, cx| {
                                                    pin_cb((entry_id, next_pinned), window, cx);
                                                })
                                                .child(
                                                    Icon::new(if entry.pinned {
                                                        IconName::PinOff
                                                    } else {
                                                        IconName::Pin
                                                    })
                                                    .size(px(12.))
                                                    .text_color(if entry.pinned {
                                                        theme::accent()
                                                    } else {
                                                        theme::text_muted()
                                                    }),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_medium()
                                                        .text_color(if entry.pinned {
                                                            theme::text_primary()
                                                        } else {
                                                            theme::text_muted()
                                                        })
                                                        .child(if entry.pinned {
                                                            "Открепить"
                                                        } else {
                                                            "Закрепить"
                                                        }),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .id(SharedString::from(format!("memory-del-{entry_id}")))
                                                .px(px(9.))
                                                .py(px(5.))
                                                .rounded(px(7.))
                                                .items_center()
                                                .gap(px(5.))
                                                .cursor_pointer()
                                                .bg(theme::bg_elevated())
                                                .border_1()
                                                .border_color(theme::border_subtle())
                                                .hover(|h| {
                                                    h.bg(theme::danger_soft())
                                                        .border_color(theme::danger())
                                                })
                                                .on_click(move |_, window, cx| {
                                                    del_cb(entry_id, window, cx);
                                                })
                                                .child(
                                                    Icon::new(IconName::Trash)
                                                        .size(px(12.))
                                                        .text_color(theme::text_muted()),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_medium()
                                                        .text_color(theme::text_muted())
                                                        .child("Удалить"),
                                                ),
                                        ),
                                ),
                        )
                        .child(
                            h_flex()
                                .flex_wrap()
                                .items_center()
                                .gap(px(6.))
                                .child(memory_badge(
                                    memory_kind_label_ru(entry.kind),
                                    theme::bg_elevated(),
                                    theme::text_primary(),
                                ))
                                .child(memory_badge(
                                    memory_origin_label_ru(entry.origin),
                                    theme::bg_elevated(),
                                    theme::text_muted(),
                                ))
                                .child(memory_badge(status_label, status_bg, status_fg))
                                .child(memory_badge(
                                    format_memory_tokens_badge(entry.tokens),
                                    theme::bg_elevated(),
                                    theme::text_dim(),
                                ))
                                .when(entry.pinned, |row| {
                                    row.child(memory_badge(
                                        "Закреплено",
                                        theme::accent_soft(),
                                        theme::accent(),
                                    ))
                                })
                                .when_some(entry.source_path.clone(), |row, path| {
                                    row.child(
                                        h_flex()
                                            .px(px(7.))
                                            .py(px(2.))
                                            .rounded(px(5.))
                                            .bg(theme::bg_elevated())
                                            .border_1()
                                            .border_color(theme::border_subtle())
                                            .items_center()
                                            .gap(px(4.))
                                            .child(
                                                Icon::new(IconName::FileText)
                                                    .size(px(11.))
                                                    .text_color(theme::text_dim()),
                                            )
                                            .child(
                                                div()
                                                    .max_w(px(260.))
                                                    .truncate()
                                                    .text_xs()
                                                    .text_color(theme::text_dim())
                                                    .child(SharedString::from(path)),
                                            ),
                                    )
                                }),
                        )
                        .when(entry.stale, |col| {
                            col.child(
                                div()
                                    .text_xs()
                                    .text_color(theme::warning())
                                    .child("Исходный файл изменился или удалён — запись не подставляется в запросы."),
                            )
                        }),
                );
            }
        }

        content = content.child(actions).child(note_form).child(list);
    }

    div()
        .id("memory-scroll")
        .flex_1()
        .w_full()
        .h_full()
        .min_w_0()
        .overflow_y_scroll()
        .bg(theme::bg_canvas())
        .p(px(28.))
        .child(content)
        .into_any_element()
}

fn memory_badge(
    label: impl Into<SharedString>,
    bg: gpui::Hsla,
    fg: gpui::Hsla,
) -> impl IntoElement {
    div()
        .px(px(7.))
        .py(px(2.))
        .rounded(px(5.))
        .bg(bg)
        .border_1()
        .border_color(theme::border_subtle())
        .text_xs()
        .font_medium()
        .text_color(fg)
        .child(label.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_kind_and_origin_labels_ru() {
        assert_eq!(memory_kind_label_ru(MemoryKind::Fact), "Факт");
        assert_eq!(memory_kind_label_ru(MemoryKind::Convention), "Соглашение");
        assert_eq!(memory_kind_label_ru(MemoryKind::Decision), "Решение");
        assert_eq!(memory_origin_label_ru(MemoryOrigin::Auto), "Авто");
        assert_eq!(memory_origin_label_ru(MemoryOrigin::Manual), "Вручную");
    }

    #[test]
    fn formats_summary_line_and_tokens() {
        assert_eq!(format_memory_summary_line(0, 0, 0), "0 из 100");
        assert_eq!(
            format_memory_summary_line(4, 1, 0),
            "4 из 100 · закреплено: 1"
        );
        assert_eq!(
            format_memory_summary_line(12, 2, 3),
            "12 из 100 · закреплено: 2 · устарело: 3"
        );
        assert_eq!(format_memory_tokens_badge(42), "~42 ток.");
    }

    #[test]
    fn validates_memory_input_empty_secret_and_limits() {
        assert_eq!(validate_new_memory_input("   "), Err("Введите текст заметки."));

        let hub_token = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
        assert_eq!(
            validate_new_memory_input(&hub_token),
            Err(MEMORY_SECRET_ERROR_RU)
        );
        assert_eq!(
            validate_new_memory_input("Bearer secretvalue1234"),
            Err(MEMORY_SECRET_ERROR_RU)
        );
        assert_eq!(
            validate_new_memory_input("Не забудь файл .env"),
            Err(MEMORY_SECRET_ERROR_RU)
        );

        let too_many_chars = "а".repeat(MAX_MEMORY_BODY_CHARS + 1);
        assert!(validate_new_memory_input(&too_many_chars).is_err());

        let too_many_tokens = "ф".repeat((MAX_MEMORY_ENTRY_TOKENS as usize) * 3 + 1);
        assert!(validate_new_memory_input(&too_many_tokens).is_err());

        assert_eq!(
            validate_new_memory_input("  Тесты запускать через cargo test  "),
            Ok("Тесты запускать через cargo test".to_owned())
        );
    }
}
