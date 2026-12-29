//! Non-destructive local Russian prose and unexpected-script review (`Phase 13H`).
//!
//! Scans only ordinary prose spans, skipping code fences, diffs, inline code,
//! URLs, filesystem paths, and explicitly multilingual tasks. Never mutates
//! patches, tool outputs, or triggers paid LLM calls.

use std::ops::Range;

/// High-level intent controlling which prose checks apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LanguageIntent {
    #[default]
    RussianProse,
    Multilingual,
    CodeOrData,
}

/// Kind of non-destructive prose suggestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextIssue {
    Calque,
    Bureaucratic,
    UnexpectedScript,
}

/// Byte-range suggestion pointing into the original input text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    pub span: Range<usize>,
    pub kind: TextIssue,
    pub replacement: Option<String>,
    pub note_ru: &'static str,
}

const PHRASE_RULES: &[(&str, TextIssue, &str, &str)] = &[
    (
        "в целях ",
        TextIssue::Bureaucratic,
        "чтобы ",
        "Канцелярит: проще написать «чтобы».",
    ),
    (
        "имеет место быть",
        TextIssue::Bureaucratic,
        "есть",
        "Канцелярит: замените на «есть» или «происходит».",
    ),
    (
        "осуществляется ",
        TextIssue::Bureaucratic,
        "выполняется ",
        "Канцелярит: назовите действие прямым глаголом.",
    ),
    (
        "является возможным",
        TextIssue::Bureaucratic,
        "можно",
        "Канцелярит: проще написать «можно».",
    ),
    (
        "данный ",
        TextIssue::Bureaucratic,
        "этот ",
        "Канцелярит: замените «данный» на «этот» или уберите.",
    ),
    (
        "делать смысл",
        TextIssue::Calque,
        "иметь смысл",
        "Калька с английского (make sense).",
    ),
    (
        "делает смысл",
        TextIssue::Calque,
        "имеет смысл",
        "Калька с английского (makes sense).",
    ),
    (
        "в конце дня",
        TextIssue::Calque,
        "в итоге",
        "Калька с английского (at the end of the day).",
    ),
    (
        "быть в состоянии ",
        TextIssue::Calque,
        "мочь ",
        "Калька с английского (be able to).",
    ),
    (
        "на регулярной основе",
        TextIssue::Calque,
        "регулярно",
        "Калька/канцелярит: проще «регулярно».",
    ),
];

/// Reviews ordinary Russian prose without altering the source text.
pub fn review_prose(text: &str, intent: &LanguageIntent) -> Vec<Suggestion> {
    if matches!(intent, LanguageIntent::CodeOrData | LanguageIntent::Multilingual)
        || text.is_empty()
    {
        return Vec::new();
    }

    let masked = compute_masked_ranges(text);
    let mut out = Vec::new();
    let allow_cjk = mentions_cjk_task(text);

    // 1. Phrase rules (case-insensitive on ASCII/Cyrillic lowercase slice per char).
    let (lower, byte_map) = lowercase_with_byte_map(text);
    for &(needle, kind, replacement, note_ru) in PHRASE_RULES {
        let mut cursor = 0usize;
        while let Some(rel) = lower[cursor..].find(needle) {
            let start_lo = cursor + rel;
            let end_lo = start_lo + needle.len();
            if let (Some(&orig_start), Some(&orig_end)) = (byte_map.get(start_lo), byte_map.get(end_lo))
                && is_word_boundary(text, orig_start, orig_end)
                && !is_masked(&masked, orig_start, orig_end)
            {
                out.push(Suggestion {
                    span: orig_start..orig_end,
                    kind,
                    replacement: Some(replacement.to_owned()),
                    note_ru,
                });
            }
            cursor = end_lo;
        }
    }

    // 2. Unexpected CJK leakage inside non-multilingual Russian prose.
    if !allow_cjk {
        let mut run_start: Option<usize> = None;
        for (idx, ch) in text.char_indices() {
            let end = idx + ch.len_utf8();
            if is_cjk(ch) && !is_masked(&masked, idx, end) {
                if run_start.is_none() {
                    run_start = Some(idx);
                }
            } else if let Some(start) = run_start.take() {
                out.push(Suggestion {
                    span: start..idx,
                    kind: TextIssue::UnexpectedScript,
                    replacement: None,
                    note_ru: "В русском тексте попались символы CJK. Проверьте и исправьте вручную.",
                });
            }
        }
        if let Some(start) = run_start {
            out.push(Suggestion {
                span: start..text.len(),
                kind: TextIssue::UnexpectedScript,
                replacement: None,
                note_ru: "В русском тексте попались символы CJK. Проверьте и исправьте вручную.",
            });
        }
    }

    out.sort_by_key(|s| (s.span.start, s.span.end));
    out
}

fn is_cjk(ch: char) -> bool {
    matches!(
        ch,
        '\u{3040}'..='\u{30FF}' // Hiragana & Katakana
            | '\u{3400}'..='\u{4DBF}' // CJK Ext A
            | '\u{4E00}'..='\u{9FFF}' // CJK Unified Ideographs
            | '\u{AC00}'..='\u{D7AF}' // Hangul Syllables
            | '\u{F900}'..='\u{FAFF}' // CJK Compatibility Ideographs
    )
}

fn mentions_cjk_task(text: &str) -> bool {
    let lower = text.to_lowercase();
    [
        "перевед",
        "перевод на япон",
        "перевод на китай",
        "перевод на корей",
        "японск",
        "китайск",
        "корейск",
        "иероглиф",
        "japanese",
        "chinese",
        "korean",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_word_boundary(text: &str, start: usize, end: usize) -> bool {
    let prev_ok = text[..start]
        .chars()
        .next_back()
        .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_');
    let next_ok = text[end..]
        .chars()
        .next()
        .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_');
    // Rules ending with trailing space already guarantee right boundary.
    let ends_space = text[..end].ends_with(' ');
    prev_ok && (next_ok || ends_space)
}

fn lowercase_with_byte_map(text: &str) -> (String, Vec<usize>) {
    let mut lower = String::with_capacity(text.len());
    let mut map = Vec::with_capacity(text.len() + 1);
    for (orig_idx, ch) in text.char_indices() {
        for lc in ch.to_lowercase() {
            let start = lower.len();
            lower.push(lc);
            let added = lower.len() - start;
            for _ in 0..added {
                map.push(orig_idx);
            }
        }
    }
    map.push(text.len());
    (lower, map)
}

fn is_masked(masked: &[Range<usize>], start: usize, end: usize) -> bool {
    masked.iter().any(|r| start < r.end && end > r.start)
}

fn compute_masked_ranges(text: &str) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    let mut offset = 0usize;
    let mut fence_marker: Option<char> = None;
    let mut in_diff = false;

    for segment in text.split_inclusive('\n') {
        let line_start = offset;
        let line_end = offset + segment.len();
        offset = line_end;
        let trimmed = segment.trim_start();

        if let Some(marker) = fence_marker {
            ranges.push(line_start..line_end);
            let closing = if marker == '`' { "```" } else { "~~~" };
            if trimmed.starts_with(closing) {
                fence_marker = None;
            }
            continue;
        }
        if trimmed.starts_with("```") {
            fence_marker = Some('`');
            ranges.push(line_start..line_end);
            continue;
        }
        if trimmed.starts_with("~~~") {
            fence_marker = Some('~');
            ranges.push(line_start..line_end);
            continue;
        }
        if trimmed.starts_with('>') {
            ranges.push(line_start..line_end);
            continue;
        }

        if segment.starts_with("diff --git ")
            || segment.starts_with("@@ ")
            || segment.starts_with("--- ")
            || segment.starts_with("+++ ")
        {
            in_diff = true;
            ranges.push(line_start..line_end);
            continue;
        }
        if in_diff {
            if segment.starts_with('+')
                || segment.starts_with('-')
                || segment.starts_with(' ')
                || segment.trim().is_empty()
            {
                ranges.push(line_start..line_end);
                continue;
            }
            in_diff = false;
        }

        mask_inline_spans(segment, line_start, &mut ranges);
    }

    // Handle trailing text without '\n' already covered by split_inclusive.
    ranges.sort_by_key(|r| (r.start, r.end));
    ranges
}

fn mask_inline_spans(line: &str, base: usize, out: &mut Vec<Range<usize>>) {
    // Inline code `...`
    let mut in_code: Option<usize> = None;
    for (idx, ch) in line.char_indices() {
        if ch == '`' {
            match in_code.take() {
                Some(start) => out.push((base + start)..(base + idx + 1)),
                None => in_code = Some(idx),
            }
        }
    }
    if let Some(start) = in_code {
        out.push((base + start)..(base + line.len()));
    }

    // URLs and filesystem paths (whitespace-delimited tokens).
    let mut idx = 0usize;
    while idx < line.len() {
        while idx < line.len() {
            let Some(ch) = line[idx..].chars().next() else {
                break;
            };
            if ch.is_whitespace() {
                idx += ch.len_utf8();
            } else {
                break;
            }
        }
        let tok_start = idx;
        while idx < line.len() {
            let Some(ch) = line[idx..].chars().next() else {
                break;
            };
            if ch.is_whitespace() {
                break;
            }
            idx += ch.len_utf8();
        }
        if tok_start < idx {
            let token = &line[tok_start..idx];
            if looks_like_url_or_path(token) {
                out.push((base + tok_start)..(base + idx));
            }
        }
    }
}

fn looks_like_url_or_path(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | ',' | '.' | ';' | '"' | '\''));
    trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("file://")
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('/')
        || (trimmed.len() >= 3
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':'
            && (trimmed.as_bytes()[2] == b'\\' || trimmed.as_bytes()[2] == b'/'))
        || (trimmed.contains('/') && trimmed.contains('.') && !trimmed.contains(' '))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_bureaucratic_and_calques_in_russian_prose() {
        let text = "В целях ускорения данный модуль делает смысл проверять на регулярной основе.";
        let suggestions = review_prose(text, &LanguageIntent::RussianProse);
        assert!(suggestions.iter().any(|s| s.kind == TextIssue::Bureaucratic));
        assert!(suggestions.iter().any(|s| s.kind == TextIssue::Calque));
    }

    #[test]
    fn skips_cjk_inside_code_urls_diffs_and_multilingual_tasks() {
        let fenced = "Привет!\n```rust\nlet x = \"日本語\";\n```\n";
        assert!(review_prose(fenced, &LanguageIntent::RussianProse).is_empty());

        let url = "Ссылка https://example.com/日本語 работает.";
        assert!(review_prose(url, &LanguageIntent::RussianProse).is_empty());

        let diff = "diff --git a/a.txt b/a.txt\n@@ -1 +1 @@\n-старое\n+中文\n";
        assert!(review_prose(diff, &LanguageIntent::RussianProse).is_empty());

        let translate = "Сделай перевод на японский: 東京.";
        assert!(review_prose(translate, &LanguageIntent::RussianProse).is_empty());

        assert!(
            review_prose("Привет 世界!", &LanguageIntent::Multilingual).is_empty()
        );
        assert!(
            review_prose(
                "В целях теста 世界!",
                &LanguageIntent::Multilingual
            )
            .is_empty()
        );
        let quoted = "> В целях теста данный момент 世界.\nОбычный текст.";
        let suggestions = review_prose(quoted, &LanguageIntent::RussianProse);
        assert!(
            suggestions
                .iter()
                .all(|s| s.kind != TextIssue::Bureaucratic && s.kind != TextIssue::UnexpectedScript),
            "quoted lines must be skipped: {suggestions:?}"
        );
    }

    #[test]
    fn flags_stray_cjk_in_ordinary_russian_prose() {
        let text = "Готово, файл сохранён 成功.";
        let suggestions = review_prose(text, &LanguageIntent::RussianProse);
        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0].kind, TextIssue::UnexpectedScript);
        assert_eq!(&text[suggestions[0].span.clone()], "成功");
        assert!(suggestions[0].replacement.is_none());
    }
}
