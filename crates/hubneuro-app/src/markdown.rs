//! Lightweight Markdown + fenced code block renderer with one-click copy.

use gpui::{
    App, ClipboardItem, HighlightStyle, InteractiveElement as _, IntoElement, ParentElement as _,
    SharedString, StatefulInteractiveElement as _, StyleRefinement, Styled, Window, div,
    prelude::FluentBuilder as _, px, rems, rgb, rgba,
};
use gpui_component::{
    Icon, StyledExt as _,
    h_flex,
    text::{TextView, TextViewStyle},
    v_flex,
};
use gpui_kit_assets::IconName;

use crate::theme;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkdownBlock {
    Prose(String),
    Code { lang: Option<String>, code: String },
}

/// Splits Markdown text into alternating prose blocks and fenced code blocks.
/// Handles CRLF line endings and unclosed fences during live streaming.
pub fn parse_markdown_blocks(input: &str) -> Vec<MarkdownBlock> {
    let mut blocks = Vec::new();
    let mut prose = String::new();
    let mut code = String::new();
    let mut in_code = false;
    let mut fence_lang: Option<String> = None;

    for raw_line in input.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_start();

        if !in_code {
            if let Some(rest) = trimmed.strip_prefix("```") {
                if !prose.trim().is_empty() {
                    blocks.push(MarkdownBlock::Prose(prose.trim_end().to_owned()));
                    prose.clear();
                } else {
                    prose.clear();
                }
                let lang = rest.split_whitespace().next().map(str::to_owned);
                fence_lang = lang.filter(|s| !s.is_empty());
                in_code = true;
            } else {
                if !prose.is_empty() {
                    prose.push('\n');
                }
                prose.push_str(line);
            }
        } else if trimmed.starts_with("```") && trimmed[3..].trim().is_empty() {
            blocks.push(MarkdownBlock::Code {
                lang: fence_lang.take(),
                code: code.clone(),
            });
            code.clear();
            in_code = false;
        } else {
            if !code.is_empty() {
                code.push('\n');
            }
            code.push_str(line);
        }
    }

    if in_code {
        blocks.push(MarkdownBlock::Code {
            lang: fence_lang,
            code,
        });
    } else if !prose.trim().is_empty() {
        blocks.push(MarkdownBlock::Prose(prose.trim_end().to_owned()));
    }

    blocks
}

fn readable_markdown_style() -> TextViewStyle {
    let mut style = TextViewStyle::default()
        .paragraph_gap(rems(1.0))
        .heading_font_size(|level, _| match level {
            1 => px(24.),
            2 => px(20.),
            3 => px(17.5),
            _ => px(16.),
        })
        .inline_code(HighlightStyle {
            background_color: Some(rgba(0xffffff12).into()),
            color: Some(rgb(0xd9e6f6).into()),
            ..Default::default()
        });
    style.heading_base_font_size = px(16.);
    style.is_dark = true;
    style
}

/// Renders an assistant reply as selectable Markdown with monospace copyable code cards.
pub fn render_markdown_message(
    msg_index: usize,
    content: &str,
    stream_fade: bool,
    mono_font: SharedString,
    on_copied: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> impl IntoElement {
    let blocks = parse_markdown_blocks(content);
    let mut container = v_flex().w_full().gap(px(14.));

    for (block_idx, block) in blocks.into_iter().enumerate() {
        match block {
            MarkdownBlock::Prose(text) => {
                let inline_code_refinement = StyleRefinement::default()
                    .font_family(mono_font.clone())
                    .bg(rgba(0xffffff12))
                    .text_color(rgb(0xd9e6f6))
                    .text_size(px(14.))
                    .px(px(4.))
                    .rounded(px(4.));
                let list_refinement = StyleRefinement::default().text_color(theme::text_dim());
                let blockquote_refinement = StyleRefinement::default()
                    .border_color(theme::accent_border())
                    .text_color(theme::text_muted());

                container = container.child(
                    div()
                        .w_full()
                        .text_size(px(16.))
                        .line_height(px(27.))
                        .text_color(rgb(0xeaf0f7))
                        .child(
                            TextView::markdown(
                                SharedString::from(format!("md-{msg_index}-{block_idx}")),
                                SharedString::from(text),
                            )
                            .style(readable_markdown_style())
                            .inline_code_style(inline_code_refinement)
                            .list_style(list_refinement)
                            .blockquote_style(blockquote_refinement)
                            .selectable(true)
                            .stream_fade(stream_fade),
                        ),
                );
            }
            MarkdownBlock::Code { lang, code } => {
                let copy_text = code.clone();
                let copied_cb = on_copied.clone();
                let lang_label = lang.unwrap_or_else(|| "код".to_owned());

                container = container.child(
                    v_flex()
                        .w_full()
                        .rounded(px(10.))
                        .bg(theme::bg_code())
                        .border_1()
                        .border_color(theme::border_subtle())
                        .overflow_hidden()
                        .child(
                            h_flex()
                                .w_full()
                                .h(px(32.))
                                .px(px(12.))
                                .items_center()
                                .justify_between()
                                .bg(theme::bg_sidebar())
                                .border_b_1()
                                .border_color(theme::border_subtle())
                                .child(
                                    div()
                                        .text_xs()
                                        .font_medium()
                                        .text_color(theme::text_muted())
                                        .child(SharedString::from(lang_label)),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!(
                                            "copy-code-{msg_index}-{block_idx}"
                                        )))
                                        .px(px(8.))
                                        .py(px(3.))
                                        .rounded(px(6.))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(theme::bg_hover()))
                                        .on_click(move |_, window, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                copy_text.clone(),
                                            ));
                                            copied_cb(window, cx);
                                        })
                                        .child(
                                            h_flex()
                                                .items_center()
                                                .gap(px(5.))
                                                .child(
                                                    Icon::new(IconName::Copy)
                                                        .size(px(12.))
                                                        .text_color(theme::text_muted()),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(theme::text_muted())
                                                        .child("Копировать"),
                                                ),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!(
                                    "code-scroll-{msg_index}-{block_idx}"
                                )))
                                .w_full()
                                .overflow_x_scroll()
                                .px(px(14.))
                                .py(px(12.))
                                .font_family(mono_font.clone())
                                .text_size(px(14.))
                                .line_height(px(22.))
                                .text_color(rgb(0xeaf0f7))
                                .when(code.is_empty(), |d| d.child(" "))
                                .when(!code.is_empty(), |d| d.child(SharedString::from(code))),
                        ),
                );
            }
        }
    }

    container
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_prose_and_fenced_code_with_crlf_and_unclosed_fence() {
        let input = "Привет!\r\n```rust\r\nfn main() {}\r\n```\r\nГотово.";
        let blocks = parse_markdown_blocks(input);
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0], MarkdownBlock::Prose("Привет!".to_owned()));
        assert_eq!(
            blocks[1],
            MarkdownBlock::Code {
                lang: Some("rust".to_owned()),
                code: "fn main() {}".to_owned(),
            }
        );
        assert_eq!(blocks[2], MarkdownBlock::Prose("Готово.".to_owned()));

        let streaming = "Смотри:\n```python\nprint('привет')";
        let sblocks = parse_markdown_blocks(streaming);
        assert_eq!(sblocks.len(), 2);
        assert_eq!(
            sblocks[1],
            MarkdownBlock::Code {
                lang: Some("python".to_owned()),
                code: "print('привет')".to_owned(),
            }
        );
    }

    #[test]
    fn handles_empty_and_plain_text() {
        assert!(parse_markdown_blocks("   ").is_empty());
        assert_eq!(
            parse_markdown_blocks("Обычный текст"),
            vec![MarkdownBlock::Prose("Обычный текст".to_owned())]
        );
    }
}
