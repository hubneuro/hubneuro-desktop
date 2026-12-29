//! Structured unified-diff parser and collapsible dark `PatchPreview` card.

use gpui::{
    App, ClickEvent, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::{
    Disableable as _, Icon, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit_assets::IconName;
use hubneuro_core::tools::SYSTEM_IMPACT_WARNING_RU;
use hubneuro_core::{DiffPayload, redact_secrets};

use crate::theme;

/// Returns `true` when an approval preview carries the system-impact warning banner.
pub fn is_system_impact_preview(preview: &str) -> bool {
    preview.contains(SYSTEM_IMPACT_WARNING_RU)
}

/// Maximum rendered diff lines per preview card before truncating.
pub const MAX_PREVIEW_LINES: usize = 240;
/// Maximum rendered preview characters when falling back to plain text.
pub const MAX_PREVIEW_CHARS: usize = 16_000;
/// Line-count threshold for expanding a patch preview by default.
pub const AUTO_EXPAND_MAX_LINES: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffLineKind {
    Context,
    Add,
    Remove,
    Meta,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffHunk {
    pub header: String,
    pub lines: Vec<DiffLine>,
}

/// Parsed unified diff (or redacted fallback text) ready for GPUI rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDiff {
    pub path: String,
    pub hunks: Vec<DiffHunk>,
    pub added: usize,
    pub removed: usize,
    pub is_new: bool,
    pub is_deleted: bool,
    pub is_fallback: bool,
    pub truncated: bool,
    pub fallback_text: Option<String>,
}

impl ParsedDiff {
    pub fn total_lines(&self) -> usize {
        self.hunks.iter().map(|h| h.lines.len()).sum()
    }

    pub fn should_auto_expand(&self) -> bool {
        !self.is_fallback && self.total_lines() <= AUTO_EXPAND_MAX_LINES
    }
}

/// Parses a structured [`DiffPayload`] or falls back to parsing `fallback_preview`.
///
/// All displayed paths and lines are passed through secret redaction.
pub fn parse_patch_preview(
    payload: Option<&DiffPayload>,
    fallback_preview: &str,
    fallback_path: &str,
) -> ParsedDiff {
    if let Some(diff) = payload
        && !diff.unified_diff.trim().is_empty()
    {
        let mut parsed = parse_unified_diff(&diff.unified_diff, &diff.path);
        if !parsed.is_fallback {
            if parsed.added == 0 && parsed.removed == 0 {
                parsed.added = diff.added;
                parsed.removed = diff.removed;
            }
            return parsed;
        }
    }

    let trimmed = fallback_preview.trim();
    if trimmed.is_empty() {
        return ParsedDiff {
            path: redact_secrets(fallback_path),
            hunks: Vec::new(),
            added: 0,
            removed: 0,
            is_new: false,
            is_deleted: false,
            is_fallback: true,
            truncated: false,
            fallback_text: None,
        };
    }

    parse_unified_diff(trimmed, fallback_path)
}

/// Parses a unified diff string (`CRLF` or `LF`) with line caps and secret redaction.
pub fn parse_unified_diff(raw: &str, fallback_path: &str) -> ParsedDiff {
    let mut path = redact_secrets(fallback_path.trim());
    let mut is_new = false;
    let mut is_deleted = false;
    let mut hunks: Vec<DiffHunk> = Vec::new();
    let mut current_hunk: Option<DiffHunk> = None;
    let mut old_line: usize = 0;
    let mut new_line: usize = 0;
    let mut added: usize = 0;
    let mut removed: usize = 0;
    let mut rendered_lines: usize = 0;
    let mut truncated = false;
    let mut saw_hunk_header = false;

    for raw_line in raw.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if let Some(old_hdr) = line.strip_prefix("--- ") {
            if old_hdr.trim() == "/dev/null" {
                is_new = true;
            }
            continue;
        }
        if let Some(new_hdr) = line.strip_prefix("+++ ") {
            let trimmed = new_hdr.trim();
            if trimmed == "/dev/null" {
                is_deleted = true;
            } else {
                let clean = trimmed
                    .strip_prefix("b/")
                    .unwrap_or(trimmed);
                if !clean.is_empty() {
                    path = redact_secrets(clean);
                }
            }
            continue;
        }
        if line.starts_with("@@ ") {
            saw_hunk_header = true;
            if let Some(hunk) = current_hunk.take() {
                hunks.push(hunk);
            }
            if rendered_lines >= MAX_PREVIEW_LINES {
                truncated = true;
                break;
            }
            let (old_start, new_start) = parse_hunk_starts(line);
            old_line = old_start;
            new_line = new_start;
            current_hunk = Some(DiffHunk {
                header: redact_secrets(line),
                lines: Vec::new(),
            });
            continue;
        }

        let Some(hunk) = current_hunk.as_mut() else {
            continue;
        };

        if let Some(content) = line.strip_prefix('+') {
            added = added.saturating_add(1);
            if rendered_lines < MAX_PREVIEW_LINES {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Add,
                    old_line: None,
                    new_line: Some(new_line),
                    text: redact_secrets(content),
                });
                rendered_lines += 1;
            } else {
                truncated = true;
            }
            new_line = new_line.saturating_add(1);
        } else if let Some(content) = line.strip_prefix('-') {
            removed = removed.saturating_add(1);
            if rendered_lines < MAX_PREVIEW_LINES {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Remove,
                    old_line: Some(old_line),
                    new_line: None,
                    text: redact_secrets(content),
                });
                rendered_lines += 1;
            } else {
                truncated = true;
            }
            old_line = old_line.saturating_add(1);
        } else if let Some(content) = line.strip_prefix(' ') {
            if rendered_lines < MAX_PREVIEW_LINES {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Context,
                    old_line: Some(old_line),
                    new_line: Some(new_line),
                    text: redact_secrets(content),
                });
                rendered_lines += 1;
            } else {
                truncated = true;
            }
            old_line = old_line.saturating_add(1);
            new_line = new_line.saturating_add(1);
        } else if line.starts_with('\\') {
            if rendered_lines < MAX_PREVIEW_LINES {
                hunk.lines.push(DiffLine {
                    kind: DiffLineKind::Meta,
                    old_line: None,
                    new_line: None,
                    text: redact_secrets(line),
                });
                rendered_lines += 1;
            } else {
                truncated = true;
            }
        }
    }

    if let Some(hunk) = current_hunk {
        hunks.push(hunk);
    }

    if !saw_hunk_header {
        let redacted = redact_secrets(raw);
        let (text, cut) = truncate_chars(&redacted, MAX_PREVIEW_CHARS);
        return ParsedDiff {
            path,
            hunks: Vec::new(),
            added: 0,
            removed: 0,
            is_new,
            is_deleted,
            is_fallback: true,
            truncated: cut,
            fallback_text: Some(text),
        };
    }

    ParsedDiff {
        path,
        hunks,
        added,
        removed,
        is_new,
        is_deleted,
        is_fallback: false,
        truncated,
        fallback_text: None,
    }
}

fn parse_hunk_starts(header: &str) -> (usize, usize) {
    let mut old_start = 1usize;
    let mut new_start = 1usize;
    for part in header.split_whitespace() {
        if let Some(rest) = part.strip_prefix('-') {
            if let Some(num) = rest.split(',').next().and_then(|s| s.parse::<usize>().ok()) {
                old_start = num.max(1);
            }
        } else if let Some(rest) = part.strip_prefix('+')
            && let Some(num) = rest.split(',').next().and_then(|s| s.parse::<usize>().ok())
        {
            new_start = num.max(1);
        }
    }
    (old_start, new_start)
}

fn truncate_chars(text: &str, max_chars: usize) -> (String, bool) {
    if text.chars().count() <= max_chars {
        return (text.to_owned(), false);
    }
    let out: String = text.chars().take(max_chars).collect();
    (out, true)
}

/// Renders the dark collapsible `PatchPreview` approval card.
#[allow(clippy::too_many_arguments)]
pub fn render_patch_preview_card(
    call_id: &str,
    heading: &'static str,
    parsed: &ParsedDiff,
    is_shell: bool,
    allow_session: bool,
    allow_system_once: bool,
    note: Option<&'static str>,
    warning_banner: Option<&'static str>,
    expanded: bool,
    mono_font: SharedString,
    on_toggle: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_approve_once: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_approve_session: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_deny: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let has_body = !parsed.hunks.is_empty()
        || parsed
            .fallback_text
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty());
    let has_warning = warning_banner.is_some();
    let effective_allow_session = allow_session && !has_warning;

    let primary_label = if has_warning {
        "Разрешить один раз"
    } else if is_shell {
        "Разрешить"
    } else {
        "Применить изменения"
    };
    let deny_label = if has_warning {
        "Отказаться (Esc)"
    } else {
        "Отказаться"
    };

    v_flex()
        .w_full()
        .p(px(14.))
        .gap(px(10.))
        .rounded(px(12.))
        .bg(theme::bg_surface())
        .border_1()
        .border_color(if has_warning {
            theme::warning()
        } else {
            theme::accent_border()
        })
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(10.))
                .child(
                    h_flex()
                        .min_w_0()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            Icon::new(IconName::Shield)
                                .size(px(15.))
                                .text_color(theme::accent()),
                        )
                        .child(
                            div()
                                .text_sm()
                                .font_semibold()
                                .text_color(theme::text_primary())
                                .child(heading),
                        )
                        .when(parsed.is_new, |row| {
                            row.child(diff_badge("новый", theme::success(), theme::diff_add_soft()))
                        })
                        .when(parsed.is_deleted, |row| {
                            row.child(diff_badge(
                                "удалён",
                                theme::danger(),
                                theme::diff_remove_soft(),
                            ))
                        }),
                )
                .when(!parsed.is_fallback && (parsed.added > 0 || parsed.removed > 0), |row| {
                    row.child(
                        h_flex()
                            .flex_none()
                            .items_center()
                            .gap(px(5.))
                            .child(diff_badge(
                                SharedString::from(format!("+{}", parsed.added)),
                                theme::success(),
                                theme::diff_add_soft(),
                            ))
                            .child(diff_badge(
                                SharedString::from(format!("-{}", parsed.removed)),
                                theme::danger(),
                                theme::diff_remove_soft(),
                            )),
                    )
                }),
        )
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_family(mono_font.clone())
                        .text_xs()
                        .text_color(theme::text_muted())
                        .child(SharedString::from(parsed.path.clone())),
                )
                .when(has_body && !parsed.is_fallback, |row| {
                    row.child(
                        h_flex()
                            .id(SharedString::from(format!("toggle-diff-{call_id}")))
                            .flex_none()
                            .px(px(7.))
                            .py(px(3.))
                            .rounded(px(6.))
                            .items_center()
                            .gap(px(4.))
                            .cursor_pointer()
                            .hover(|s| s.bg(theme::bg_hover()))
                            .on_click(on_toggle)
                            .child(
                                Icon::new(if expanded {
                                    IconName::ChevronDown
                                } else {
                                    IconName::ChevronRight
                                })
                                .size(px(12.))
                                .text_color(theme::text_dim()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .child(if expanded {
                                        "Свернуть дифф"
                                    } else {
                                        "Показать дифф"
                                    }),
                            ),
                    )
                }),
        )
        .when_some(warning_banner, |this, text| {
            this.child(
                h_flex()
                    .w_full()
                    .px(px(10.))
                    .py(px(8.))
                    .rounded(px(8.))
                    .bg(theme::bg_elevated())
                    .border_1()
                    .border_color(theme::warning())
                    .items_center()
                    .gap(px(8.))
                    .child(
                        Icon::new(IconName::Shield)
                            .size(px(14.))
                            .text_color(theme::warning()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .font_semibold()
                            .text_color(theme::warning())
                            .child(text),
                    ),
            )
        })
        .when_some(note, |this, text| {
            this.child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(theme::text_muted())
                    .child(text),
            )
        })
        .when(has_body && (expanded || parsed.is_fallback), |this| {
            this.child(render_diff_body(call_id, parsed, mono_font))
        })
        .child({
            let row = h_flex().flex_wrap().items_center().gap(px(8.));
            if has_warning {
                v_flex()
                    .w_full()
                    .gap(px(6.))
                    .when(!allow_system_once, |col| {
                        col.child(
                            div()
                                .text_xs()
                                .text_color(theme::text_muted())
                                .child("Разовый запуск системных и непроверенных команд отключён в этой версии."),
                        )
                    })
                    .child(
                        h_flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                Button::new(SharedString::from(format!("deny-{call_id}")))
                                    .primary()
                                    .label(deny_label)
                                    .disabled(false)
                                    .on_click(on_deny),
                            )
                            .when(allow_system_once, |actions| {
                                actions.child(
                                    Button::new(SharedString::from(format!(
                                        "approve-once-{call_id}"
                                    )))
                                    .outline()
                                    .label(primary_label)
                                    .disabled(false)
                                    .on_click(on_approve_once),
                                )
                            }),
                    )
                    .into_any_element()
            } else {
                row.child(
                    Button::new(SharedString::from(format!("approve-once-{call_id}")))
                        .primary()
                        .label(primary_label)
                        .on_click(on_approve_once),
                )
                .when(effective_allow_session, |row| {
                    row.child(
                        Button::new(SharedString::from(format!("approve-session-{call_id}")))
                            .outline()
                            .label("Разрешить на сессию")
                            .on_click(on_approve_session),
                    )
                })
                .child(
                    Button::new(SharedString::from(format!("deny-{call_id}")))
                        .outline()
                        .label(deny_label)
                        .disabled(false)
                        .on_click(on_deny),
                )
                .into_any_element()
            }
        })
}

fn diff_badge(
    label: impl Into<SharedString>,
    fg: gpui::Hsla,
    bg: gpui::Hsla,
) -> impl IntoElement {
    div()
        .px(px(6.))
        .py(px(1.))
        .rounded(px(5.))
        .bg(bg)
        .text_xs()
        .font_semibold()
        .text_color(fg)
        .child(label.into())
}

fn render_diff_body(
    call_id: &str,
    parsed: &ParsedDiff,
    mono_font: SharedString,
) -> impl IntoElement {
    if parsed.is_fallback {
        let text = parsed.fallback_text.clone().unwrap_or_default();
        return div()
            .id(SharedString::from(format!("diff-fallback-{call_id}")))
            .w_full()
            .max_h(px(220.))
            .overflow_y_scroll()
            .p(px(10.))
            .rounded(px(8.))
            .bg(theme::bg_code())
            .border_1()
            .border_color(theme::border_subtle())
            .font_family(mono_font)
            .text_xs()
            .line_height(px(18.))
            .text_color(theme::text_primary())
            .child(SharedString::from(text))
            .into_any_element();
    }

    let mut body = v_flex()
        .id(SharedString::from(format!("diff-scroll-{call_id}")))
        .w_full()
        .max_h(px(300.))
        .overflow_y_scroll()
        .rounded(px(8.))
        .bg(theme::bg_code())
        .border_1()
        .border_color(theme::border_subtle())
        .font_family(mono_font)
        .text_xs()
        .line_height(px(18.));

    for hunk in &parsed.hunks {
        body = body.child(
            div()
                .w_full()
                .px(px(10.))
                .py(px(3.))
                .bg(theme::bg_sidebar())
                .border_b_1()
                .border_color(theme::border_subtle())
                .text_color(theme::accent())
                .child(SharedString::from(hunk.header.clone())),
        );
        for line in &hunk.lines {
            let (bg, marker, marker_color, text_color) = match line.kind {
                DiffLineKind::Add => (
                    Some(theme::diff_add_bg()),
                    "+",
                    theme::success(),
                    theme::text_primary(),
                ),
                DiffLineKind::Remove => (
                    Some(theme::diff_remove_bg()),
                    "-",
                    theme::danger(),
                    theme::text_primary(),
                ),
                DiffLineKind::Context => (None, " ", theme::text_dim(), theme::text_muted()),
                DiffLineKind::Meta => (None, " ", theme::text_dim(), theme::text_dim()),
            };
            let old_num = line
                .old_line
                .map(|n| n.to_string())
                .unwrap_or_default();
            let new_num = line
                .new_line
                .map(|n| n.to_string())
                .unwrap_or_default();

            body = body.child(
                h_flex()
                    .w_full()
                    .px(px(8.))
                    .gap(px(6.))
                    .when_some(bg, |row, color| row.bg(color))
                    .child(
                        div()
                            .flex_none()
                            .w(px(28.))
                            .text_color(theme::text_dim())
                            .child(SharedString::from(old_num)),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(28.))
                            .text_color(theme::text_dim())
                            .child(SharedString::from(new_num)),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(10.))
                            .font_semibold()
                            .text_color(marker_color)
                            .child(marker),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_color(text_color)
                            .child(if line.text.is_empty() {
                                SharedString::from(" ")
                            } else {
                                SharedString::from(line.text.clone())
                            }),
                    ),
            );
        }
    }

    if parsed.truncated {
        body = body.child(
            div()
                .w_full()
                .px(px(10.))
                .py(px(6.))
                .border_t_1()
                .border_color(theme::border_subtle())
                .text_color(theme::text_dim())
                .child("Показана часть изменений (длинный дифф усечён)."),
        );
    }

    body.into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_multi_hunk_unified_diff_with_crlf_and_counts() {
        let raw = "--- a/src/lib.rs\r\n\
                   +++ b/src/lib.rs\r\n\
                   @@ -1,3 +1,3 @@\r\n \
                    fn a() {}\r\n\
                   -fn old_b() {}\r\n\
                   +fn new_b() {}\r\n \
                    fn c() {}\r\n\
                   @@ -10,2 +10,3 @@\r\n \
                    let x = 1;\r\n\
                   +let y = 2;\r\n \
                    let z = 3;\r\n";
        let parsed = parse_unified_diff(raw, "fallback.rs");
        assert!(!parsed.is_fallback);
        assert_eq!(parsed.path, "src/lib.rs");
        assert_eq!(parsed.hunks.len(), 2);
        assert_eq!(parsed.added, 2);
        assert_eq!(parsed.removed, 1);
        assert!(!parsed.truncated);
        assert_eq!(parsed.hunks[0].lines[1].kind, DiffLineKind::Remove);
        assert_eq!(parsed.hunks[0].lines[1].old_line, Some(2));
        assert_eq!(parsed.hunks[0].lines[2].kind, DiffLineKind::Add);
        assert_eq!(parsed.hunks[0].lines[2].new_line, Some(2));
        assert_eq!(parsed.hunks[1].lines[1].new_line, Some(11));
        assert!(parsed.should_auto_expand());
    }

    #[test]
    fn detects_new_and_deleted_files() {
        let added = parse_unified_diff(
            "--- /dev/null\n+++ b/notes.md\n@@ -0,0 +1,2 @@\n+# Title\n+body\n",
            "notes.md",
        );
        assert!(added.is_new);
        assert!(!added.is_deleted);
        assert_eq!(added.added, 2);
        assert_eq!(added.removed, 0);

        let deleted = parse_unified_diff(
            "--- a/old.txt\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-bye\n",
            "old.txt",
        );
        assert!(deleted.is_deleted);
        assert!(!deleted.is_new);
        assert_eq!(deleted.added, 0);
        assert_eq!(deleted.removed, 1);
    }

    #[test]
    fn truncates_long_diffs_cleanly() {
        let mut raw = String::from("--- a/big.rs\n+++ b/big.rs\n@@ -1,1 +1,300 @@\n");
        for i in 0..300 {
            raw.push_str(&format!("+let v{i} = {i};\n"));
        }
        let parsed = parse_unified_diff(&raw, "big.rs");
        assert!(parsed.truncated);
        assert_eq!(parsed.added, 300);
        assert_eq!(parsed.total_lines(), MAX_PREVIEW_LINES);
        assert!(!parsed.should_auto_expand());
    }

    #[test]
    fn falls_back_gracefully_when_diff_is_missing_or_plain_text() {
        let plain = parse_patch_preview(None, "write app.txt (12 bytes, no textual diff)", "app.txt");
        assert!(plain.is_fallback);
        assert_eq!(plain.path, "app.txt");
        assert_eq!(
            plain.fallback_text.as_deref(),
            Some("write app.txt (12 bytes, no textual diff)")
        );

        let empty = parse_patch_preview(None, "   ", "empty.txt");
        assert!(empty.is_fallback);
        assert!(empty.fallback_text.is_none());
    }

    #[test]
    fn redacts_secrets_in_diff_and_fallback_preview() {
        let fake_key = format!("{}{}{}", "hub_", "sk_", "1234567890abcdef12345678");
        let diff = format!(
            "--- a/env.txt\n+++ b/env.txt\n@@ -1,1 +1,1 @@\n-OLD=1\n+KEY={fake_key}\n"
        );
        let parsed = parse_unified_diff(&diff, "env.txt");
        let line_text = &parsed.hunks[0].lines[1].text;
        assert!(!line_text.contains(&fake_key));
        assert!(line_text.contains("[REDACTED]"));

        let fallback = parse_patch_preview(None, &format!("$ echo {fake_key}"), "run_command");
        assert!(!fallback.fallback_text.unwrap_or_default().contains(&fake_key));
    }

    #[test]
    fn detects_system_impact_banner_without_claiming_os_undo() {
        let preview = format!("{SYSTEM_IMPACT_WARNING_RU}\n$ setx MY_VAR 1");
        assert!(is_system_impact_preview(&preview));
        assert!(!is_system_impact_preview("$ echo hello"));
        assert!(SYSTEM_IMPACT_WARNING_RU.contains("откат ОС не гарантируется"));
        assert!(SYSTEM_IMPACT_WARNING_RU.contains("один запуск"));
    }
}
