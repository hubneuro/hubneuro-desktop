//! Единый детерминированный резолвер скиллов с проверкой резерва встроенных ID,
//! фильтрацией цитат/логов, лимитами символов после упаковки и явными причинами пропуска.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::{
    EXACT_WORD_SCORE, MIN_PREFIX_CHARS, NEGATIVE_PENALTY, PHRASE_SCORE, PREFIX_WORD_SCORE, Skill,
    SkillMode, SkillSource, format_skill_block, has_left_boundary, has_right_boundary,
    normalize_for_match,
};

/// Фиксированный набор из 15 зарезервированных встроенных ASCII ID.
pub const RESERVED_BUILTIN_IDS: [&str; 15] = [
    "app-starter",
    "coding-helper",
    "copywriting-ru",
    "docs-summary",
    "folder-organizer",
    "general-assistant",
    "media-creator",
    "script-automation",
    "sql-databases",
    "table-analysis",
    "task-planning",
    "telegram-bot",
    "testing-debug",
    "web-landing",
    "web-research",
];

/// Непрозрачная область происхождения скилла (без сырых путей ФС).
#[derive(Clone, Eq, PartialEq, Hash, Debug, Serialize)]
pub enum Scope {
    Bundle,
    User,
    Folder(String),
}

/// Стабильный ключ версии скилла.
#[derive(Clone, Eq, PartialEq, Hash, Debug, Serialize)]
pub struct SkillKey {
    pub source: SkillSource,
    pub scope: Scope,
    pub id: String,
    pub sha256: String,
}

/// Кандидат на включение в запрос.
#[derive(Debug, Clone)]
pub struct Candidate<'a> {
    pub key: SkillKey,
    pub skill: &'a Skill,
    pub approved: bool,
}

/// Способ выбора скилла пользователем.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum Pick {
    Auto,
    Id(String),
    Exact(SkillKey),
}

/// Входные параметры единого резолвера.
#[derive(Debug, Clone)]
pub struct ResolveInput<'a> {
    pub mode: SkillMode,
    pub intent: &'a str,
    pub pick: &'a Pick,
    pub disabled_skill_ids: &'a BTreeSet<String>,
    pub allow_second: bool,
}

/// Причина пропуска или отказа при подборе скилла.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Serialize)]
pub enum Skip {
    Unknown,
    Disabled,
    Collision,
    Unapproved,
    Changed,
    WrongMode,
    TooLarge,
    RouteExcluded,
    UnsupportedRuntime,
    InvalidBundle,
}

impl Skip {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Disabled => "disabled",
            Self::Collision => "collision",
            Self::Unapproved => "unapproved",
            Self::Changed => "changed",
            Self::WrongMode => "wrong_mode",
            Self::TooLarge => "too_large",
            Self::RouteExcluded => "route_excluded",
            Self::UnsupportedRuntime => "unsupported_runtime",
            Self::InvalidBundle => "invalid_bundle",
        }
    }

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Unknown => "навык не найден",
            Self::Disabled => "отключён",
            Self::Collision => "конфликт идентификаторов",
            Self::Unapproved => "нет согласия на проектный навык",
            Self::Changed => "файл навыка изменился",
            Self::WrongMode => "не подходит к текущему режиму",
            Self::TooLarge => "не помещается в бюджет режима",
            Self::RouteExcluded => "не используется для этого типа запроса",
            Self::UnsupportedRuntime => "внешние навыки пока недоступны в этом режиме",
            Self::InvalidBundle => "встроенный набор навыков повреждён",
        }
    }
}

/// Причина включения скилла в запрос.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
pub enum Why {
    Forced,
    Matched(i32),
}

/// Скилл, реально включённый в финальный запрос.
#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct Applied {
    pub key: SkillKey,
    pub why: Why,
    pub chars: usize,
}

/// Скилл, отклонённый или пропущенный с безопасным ID и кодом причины.
#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct Omitted {
    pub id: String,
    pub reason: Skip,
}

/// Итог разрешения и упаковки скиллов без усечения UTF-8.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct Resolution {
    pub blocks: Vec<String>,
    pub items: Vec<Applied>,
    pub skipped: Vec<Omitted>,
}

impl Resolution {
    /// Общая длина упакованного блока в символах Unicode (включая `\n\n` между блоками).
    pub fn total_chars(&self) -> usize {
        if self.blocks.is_empty() {
            return 0;
        }
        let body: usize = self.blocks.iter().map(|b| b.chars().count()).sum();
        body.saturating_add(self.blocks.len().saturating_sub(1) * 2)
    }

    /// Итоговый Markdown-текст для динамического хвоста запроса.
    pub fn rendered_context(&self) -> String {
        self.blocks.join("\n\n")
    }
}

/// Проверяет, что `id` входит в фиксированный резерв из 15 встроенных скиллов.
pub fn is_reserved_builtin_id(id: &str) -> bool {
    RESERVED_BUILTIN_IDS.contains(&id)
}

/// Проверяет целостность встроенного набора (ровно 15 уникальных зарезервированных ID).
pub fn validate_builtin_bundle(ids: &[&str]) -> bool {
    if ids.len() != RESERVED_BUILTIN_IDS.len() {
        return false;
    }
    let expected: BTreeSet<&str> = RESERVED_BUILTIN_IDS.iter().copied().collect();
    let actual: BTreeSet<&str> = ids.iter().copied().collect();
    actual == expected
}

/// Единая точка разрешения, фильтрации, ранжирования и упаковки скиллов.
pub fn resolve_skills(
    pool: &[Candidate<'_>],
    input: ResolveInput<'_>,
) -> Result<Resolution, Omitted> {
    match input.pick {
        Pick::Auto => Ok(resolve_auto(pool, &input)),
        Pick::Id(raw_id) => {
            let trimmed = raw_id.trim();
            if trimmed.is_empty() {
                return Ok(resolve_auto(pool, &input));
            }
            resolve_forced_id(pool, trimmed, &input)
        }
        Pick::Exact(exact_key) => resolve_forced_exact(pool, exact_key, &input),
    }
}

/// Выделяет явную просьбу пользователя без цитат `>`, fenced code blocks и явных логов.
pub fn extract_explicit_intent(prompt: &str) -> String {
    let mut out = Vec::new();
    let mut fence: Option<char> = None;

    for raw_line in prompt.lines() {
        let trimmed = raw_line.trim_start();
        if let Some(marker) = fence {
            if is_fence_close(trimmed, marker) {
                fence = None;
            }
            continue;
        }
        if let Some(marker) = fence_open_marker(trimmed) {
            fence = Some(marker);
            continue;
        }
        if trimmed.starts_with('>') || is_log_or_trace_line(trimmed) {
            continue;
        }
        out.push(raw_line);
    }

    out.join("\n")
}

/// Возвращает `true`, если в явной просьбе содержатся две самостоятельные цели.
pub fn has_multiple_intents(prompt: &str) -> bool {
    let explicit = extract_explicit_intent(prompt);
    let norm = normalize_for_match(&explicit);
    if norm.is_empty() {
        return false;
    }

    let action_lines = explicit
        .lines()
        .map(str::trim)
        .filter(|line| line.chars().count() >= 6)
        .count();
    if action_lines >= 2 {
        return true;
    }

    for sep in [
        " а также ",
        " и еще ",
        " и заодно ",
        " и потом ",
        " затем ",
        ";",
        " + ",
    ] {
        if let Some((left, right)) = norm.split_once(sep)
            && left.trim().chars().count() >= 4
            && right.trim().chars().count() >= 4
        {
            return true;
        }
    }

    false
}

fn fence_open_marker(trimmed: &str) -> Option<char> {
    if trimmed.starts_with("```") {
        Some('`')
    } else if trimmed.starts_with("~~~") {
        Some('~')
    } else {
        None
    }
}

fn is_fence_close(trimmed: &str, marker: char) -> bool {
    let count = trimmed.chars().take_while(|&ch| ch == marker).count();
    count >= 3
}

fn is_log_or_trace_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with("Traceback (most recent call last):")
        || trimmed.starts_with("File \"")
        || trimmed.starts_with("Caused by:")
        || trimmed.starts_with("error[E")
        || trimmed.starts_with("thread '") && trimmed.contains("panicked at")
        || trimmed.starts_with("at ") && (trimmed.contains(':') || trimmed.contains('('))
        || trimmed.starts_with('|')
    {
        return true;
    }
    // Типовые строки лога с уровнем + временем / датой.
    let bytes = trimmed.as_bytes();
    let looks_timestamped = bytes.len() >= 19
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && (bytes[10] == b'T' || bytes[10] == b' ');
    if looks_timestamped {
        return true;
    }
    for prefix in ["INFO ", "DEBUG ", "WARN ", "WARNING ", "ERROR ", "TRACE "] {
        if trimmed.starts_with(prefix) {
            return true;
        }
    }
    false
}

fn resolve_forced_id(
    pool: &[Candidate<'_>],
    id: &str,
    input: &ResolveInput<'_>,
) -> Result<Resolution, Omitted> {
    let matches: Vec<&Candidate<'_>> = pool.iter().filter(|c| c.skill.id == id).collect();
    if matches.is_empty() {
        return Err(Omitted {
            id: id.to_owned(),
            reason: Skip::Unknown,
        });
    }
    if matches.len() > 1 {
        return Err(Omitted {
            id: id.to_owned(),
            reason: Skip::Collision,
        });
    }
    let candidate = matches[0];
    if candidate.key.source != SkillSource::Builtin {
        if !candidate.approved {
            return Err(Omitted {
                id: id.to_owned(),
                reason: Skip::Unapproved,
            });
        }
        return Err(Omitted {
            id: id.to_owned(),
            reason: Skip::UnsupportedRuntime,
        });
    }
    if candidate.key.scope != Scope::Bundle {
        return Err(Omitted {
            id: id.to_owned(),
            reason: Skip::Collision,
        });
    }
    finalize_forced(candidate, input)
}

fn resolve_forced_exact(
    pool: &[Candidate<'_>],
    exact: &SkillKey,
    input: &ResolveInput<'_>,
) -> Result<Resolution, Omitted> {
    let same_identity: Vec<&Candidate<'_>> = pool
        .iter()
        .filter(|c| {
            c.key.source == exact.source && c.key.scope == exact.scope && c.key.id == exact.id
        })
        .collect();
    if same_identity.is_empty() {
        return Err(Omitted {
            id: exact.id.clone(),
            reason: Skip::Unknown,
        });
    }
    if same_identity.len() > 1 {
        return Err(Omitted {
            id: exact.id.clone(),
            reason: Skip::Collision,
        });
    }
    let candidate = same_identity[0];
    if !candidate.key.sha256.eq_ignore_ascii_case(&exact.sha256) {
        return Err(Omitted {
            id: exact.id.clone(),
            reason: Skip::Changed,
        });
    }
    if !candidate.approved {
        return Err(Omitted {
            id: exact.id.clone(),
            reason: Skip::Unapproved,
        });
    }
    if candidate.key.source != SkillSource::Builtin || candidate.key.scope != Scope::Bundle {
        return Err(Omitted {
            id: exact.id.clone(),
            reason: Skip::UnsupportedRuntime,
        });
    }
    finalize_forced(candidate, input)
}

fn finalize_forced(
    candidate: &Candidate<'_>,
    input: &ResolveInput<'_>,
) -> Result<Resolution, Omitted> {
    let id = &candidate.skill.id;
    if input.disabled_skill_ids.contains(id) {
        return Err(Omitted {
            id: id.clone(),
            reason: Skip::Disabled,
        });
    }
    if !candidate.skill.modes.contains(&input.mode) {
        return Err(Omitted {
            id: id.clone(),
            reason: Skip::WrongMode,
        });
    }
    let block = format_skill_block(candidate.skill);
    let chars = block.chars().count();
    if chars > input.mode.max_context_chars() {
        return Err(Omitted {
            id: id.clone(),
            reason: Skip::TooLarge,
        });
    }
    Ok(Resolution {
        blocks: vec![block],
        items: vec![Applied {
            key: candidate.key.clone(),
            why: Why::Forced,
            chars,
        }],
        skipped: Vec::new(),
    })
}

fn resolve_auto(pool: &[Candidate<'_>], input: &ResolveInput<'_>) -> Resolution {
    let mut skipped = Vec::new();
    let mut counts_by_id: BTreeMap<&str, usize> = BTreeMap::new();
    for candidate in pool {
        *counts_by_id
            .entry(candidate.skill.id.as_str())
            .or_insert(0) += 1;
    }

    let explicit = extract_explicit_intent(input.intent);
    let prompt_norm = normalize_for_match(&explicit);
    let mut eligible: Vec<(i32, &Candidate<'_>)> = Vec::new();

    for candidate in pool {
        let id = &candidate.skill.id;
        if input.disabled_skill_ids.contains(id) {
            skipped.push(Omitted {
                id: id.clone(),
                reason: Skip::Disabled,
            });
            continue;
        }
        if counts_by_id.get(id.as_str()).copied().unwrap_or(0) > 1 {
            skipped.push(Omitted {
                id: id.clone(),
                reason: Skip::Collision,
            });
            continue;
        }
        if candidate.key.source != SkillSource::Builtin || candidate.key.scope != Scope::Bundle {
            let reason = if !candidate.approved {
                Skip::Unapproved
            } else {
                Skip::UnsupportedRuntime
            };
            skipped.push(Omitted {
                id: id.clone(),
                reason,
            });
            continue;
        }
        if !candidate.skill.modes.contains(&input.mode) {
            continue;
        }
        let score = score_skill_resolved(candidate.skill, &prompt_norm);
        if score > 0 {
            eligible.push((score, candidate));
        }
    }

    eligible.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.skill.id.cmp(&b.1.skill.id)));

    let max_slots = match input.mode {
        SkillMode::Code if input.allow_second => 2,
        SkillMode::Code | SkillMode::Eco | SkillMode::Web => 1,
    };
    let max_chars = input.mode.max_context_chars();

    let mut blocks = Vec::new();
    let mut items = Vec::new();
    let mut used_chars = 0usize;

    for (score, candidate) in eligible {
        if items.len() >= max_slots {
            break;
        }
        let block = format_skill_block(candidate.skill);
        let sep_chars = if blocks.is_empty() { 0 } else { 2 };
        let block_chars = block.chars().count();
        if used_chars
            .saturating_add(sep_chars)
            .saturating_add(block_chars)
            > max_chars
        {
            skipped.push(Omitted {
                id: candidate.skill.id.clone(),
                reason: Skip::TooLarge,
            });
            continue;
        }
        blocks.push(block);
        items.push(Applied {
            key: candidate.key.clone(),
            why: Why::Matched(score),
            chars: block_chars,
        });
        used_chars = used_chars
            .saturating_add(sep_chars)
            .saturating_add(block_chars);
    }

    Resolution {
        blocks,
        items,
        skipped,
    }
}

#[derive(Clone)]
struct TriggerSpan {
    start: usize,
    end: usize,
    score: i32,
    char_len: usize,
}

/// Подсчёт оценки с приоритетом длинных фраз на пересекающихся позициях.
pub(crate) fn score_skill_resolved(skill: &Skill, prompt_norm: &str) -> i32 {
    if prompt_norm.is_empty() {
        return 0;
    }

    let mut seen_negative = BTreeSet::new();
    let mut score = 0i32;
    for raw in &skill.negative {
        let negative = normalize_for_match(raw);
        if negative.is_empty() || !seen_negative.insert(negative.clone()) {
            continue;
        }
        if !collect_trigger_spans(prompt_norm, &negative).is_empty() {
            score -= NEGATIVE_PENALTY;
        }
    }

    let mut seen_triggers = BTreeSet::new();
    let mut all_spans: Vec<TriggerSpan> = Vec::new();
    for raw in &skill.triggers {
        let trigger = normalize_for_match(raw);
        if trigger.is_empty() || !seen_triggers.insert(trigger.clone()) {
            continue;
        }
        // Одна лучшая позиция на уникальный триггер, чтобы повтор одного слова
        // внутри длинного запроса не накручивал очки.
        let mut best_for_trigger = collect_trigger_spans(prompt_norm, &trigger);
        best_for_trigger.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.char_len.cmp(&a.char_len))
                .then_with(|| a.start.cmp(&b.start))
        });
        if let Some(best) = best_for_trigger.into_iter().next() {
            all_spans.push(best);
        }
    }

    // Более специфичные фразы/длинные слова имеют приоритет над пересекающимися короткими.
    all_spans.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.char_len.cmp(&a.char_len))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut accepted: Vec<(usize, usize)> = Vec::new();
    for span in all_spans {
        let overlaps = accepted
            .iter()
            .any(|&(s, e)| span.start < e && span.end > s);
        if overlaps {
            continue;
        }
        accepted.push((span.start, span.end));
        score += span.score;
    }

    score
}

fn collect_trigger_spans(haystack: &str, needle: &str) -> Vec<TriggerSpan> {
    let mut spans = Vec::new();
    let char_len = needle.chars().count();
    if needle.contains(' ') {
        for (start, matched) in haystack.match_indices(needle) {
            let end = start + matched.len();
            if has_left_boundary(haystack, start) && has_right_boundary(haystack, end) {
                spans.push(TriggerSpan {
                    start,
                    end,
                    score: PHRASE_SCORE,
                    char_len,
                });
            }
        }
        return spans;
    }

    let allow_prefix = char_len >= MIN_PREFIX_CHARS;
    for (start, matched) in haystack.match_indices(needle) {
        if !has_left_boundary(haystack, start) {
            continue;
        }
        let end = start + matched.len();
        if has_right_boundary(haystack, end) {
            spans.push(TriggerSpan {
                start,
                end,
                score: EXACT_WORD_SCORE,
                char_len,
            });
        } else if allow_prefix {
            spans.push(TriggerSpan {
                start,
                end,
                score: PREFIX_WORD_SCORE,
                char_len,
            });
        }
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_skill(id: &str, modes: Vec<SkillMode>, triggers: &[&str], negative: &[&str], body: &str) -> Skill {
        Skill {
            id: id.to_owned(),
            title: format!("T-{id}"),
            description: "d".to_owned(),
            modes,
            triggers: triggers.iter().map(|s| (*s).to_owned()).collect(),
            negative: negative.iter().map(|s| (*s).to_owned()).collect(),
            body: body.to_owned(),
        }
    }

    fn builtin_cand<'a>(skill: &'a Skill, hash: &str) -> Candidate<'a> {
        Candidate {
            key: SkillKey {
                source: SkillSource::Builtin,
                scope: Scope::Bundle,
                id: skill.id.clone(),
                sha256: hash.to_owned(),
            },
            skill,
            approved: true,
        }
    }

    #[test]
    fn budget_boundaries_exact_plus_minus_one_and_separator() {
        let header_sample = "## T-alpha (`alpha`)\n";
        let eco_cap = SkillMode::Eco.max_context_chars();
        let exact_body_len = eco_cap - header_sample.chars().count();
        let exact_body = "а".repeat(exact_body_len);
        let over_body = "а".repeat(exact_body_len + 1);

        let exact_skill = mk_skill("alpha", vec![SkillMode::Eco], &["тест"], &[], &exact_body);
        let over_skill = mk_skill("alpha", vec![SkillMode::Eco], &["тест"], &[], &over_body);
        let disabled = BTreeSet::new();

        let ok = resolve_skills(
            &[builtin_cand(&exact_skill, "h1")],
            ResolveInput {
                mode: SkillMode::Eco,
                intent: "тест",
                pick: &Pick::Auto,
                disabled_skill_ids: &disabled,
                allow_second: false,
            },
        )
        .expect("exact fits");
        assert_eq!(ok.total_chars(), eco_cap);
        assert_eq!(ok.items.len(), 1);

        let over = resolve_skills(
            &[builtin_cand(&over_skill, "h1")],
            ResolveInput {
                mode: SkillMode::Eco,
                intent: "тест",
                pick: &Pick::Auto,
                disabled_skill_ids: &disabled,
                allow_second: false,
            },
        )
        .expect("auto skips oversized");
        assert!(over.items.is_empty());
        assert_eq!(over.skipped, vec![Omitted { id: "alpha".into(), reason: Skip::TooLarge }]);

        // Code separator boundary (4000 chars including "\n\n" between two blocks).
        let h1 = "## T-one (`one`)\n";
        let h2 = "## T-two (`two`)\n";
        let b1 = "б".repeat(2000 - h1.chars().count());
        let b2_exact = "в".repeat(1998 - h2.chars().count());
        let b2_over = "в".repeat(1999 - h2.chars().count());
        let s1 = mk_skill("one", vec![SkillMode::Code], &["альфа"], &[], &b1);
        let s2_fit = mk_skill("two", vec![SkillMode::Code], &["бета"], &[], &b2_exact);
        let s2_over = mk_skill("two", vec![SkillMode::Code], &["бета"], &[], &b2_over);

        let fit_res = resolve_skills(
            &[builtin_cand(&s1, "h1"), builtin_cand(&s2_fit, "h2")],
            ResolveInput {
                mode: SkillMode::Code,
                intent: "альфа; бета",
                pick: &Pick::Auto,
                disabled_skill_ids: &disabled,
                allow_second: true,
            },
        )
        .expect("both fit");
        assert_eq!(fit_res.items.len(), 2);
        assert_eq!(fit_res.total_chars(), 4000);

        let over_res = resolve_skills(
            &[builtin_cand(&s1, "h1"), builtin_cand(&s2_over, "h2")],
            ResolveInput {
                mode: SkillMode::Code,
                intent: "альфа; бета",
                pick: &Pick::Auto,
                disabled_skill_ids: &disabled,
                allow_second: true,
            },
        )
        .expect("second skipped without truncation");
        assert_eq!(over_res.items.len(), 1);
        assert_eq!(over_res.skipped, vec![Omitted { id: "two".into(), reason: Skip::TooLarge }]);
    }

    #[test]
    fn oversized_leader_falls_through_to_second_in_auto_but_fails_when_forced() {
        let big = mk_skill(
            "big",
            vec![SkillMode::Eco],
            &["большой запрос"],
            &[],
            &"я".repeat(1300),
        );
        let small = mk_skill("small", vec![SkillMode::Eco], &["запрос"], &[], "коротко");
        let disabled = BTreeSet::new();
        let pool = [builtin_cand(&big, "h1"), builtin_cand(&small, "h2")];

        let auto = resolve_skills(
            &pool,
            ResolveInput {
                mode: SkillMode::Eco,
                intent: "большой запрос",
                pick: &Pick::Auto,
                disabled_skill_ids: &disabled,
                allow_second: false,
            },
        )
        .expect("auto ok");
        assert_eq!(auto.items.len(), 1);
        assert_eq!(auto.items[0].key.id, "small");
        assert_eq!(auto.skipped, vec![Omitted { id: "big".into(), reason: Skip::TooLarge }]);

        let forced = resolve_skills(
            &pool,
            ResolveInput {
                mode: SkillMode::Eco,
                intent: "привет",
                pick: &Pick::Id("big".into()),
                disabled_skill_ids: &disabled,
                allow_second: false,
            },
        )
        .unwrap_err();
        assert_eq!(forced, Omitted { id: "big".into(), reason: Skip::TooLarge });
    }

    #[test]
    fn enforces_disabled_wrong_scope_changed_sha_and_collisions() {
        let s = mk_skill("coding-helper", vec![SkillMode::Code], &["код"], &[], "body");
        let ext = mk_skill("custom-one", vec![SkillMode::Code], &["код"], &[], "ext");
        let mut disabled = BTreeSet::new();
        disabled.insert("coding-helper".to_owned());

        let pool = [
            builtin_cand(&s, "aaa"),
            Candidate {
                key: SkillKey {
                    source: SkillSource::User,
                    scope: Scope::User,
                    id: "custom-one".into(),
                    sha256: "bbb".into(),
                },
                skill: &ext,
                approved: true,
            },
        ];

        assert_eq!(
            resolve_skills(
                &pool,
                ResolveInput {
                    mode: SkillMode::Code,
                    intent: "код",
                    pick: &Pick::Id("coding-helper".into()),
                    disabled_skill_ids: &disabled,
                    allow_second: false,
                }
            )
            .unwrap_err(),
            Omitted { id: "coding-helper".into(), reason: Skip::Disabled }
        );

        let empty = BTreeSet::new();
        assert_eq!(
            resolve_skills(
                &pool,
                ResolveInput {
                    mode: SkillMode::Code,
                    intent: "код",
                    pick: &Pick::Exact(SkillKey {
                        source: SkillSource::User,
                        scope: Scope::User,
                        id: "custom-one".into(),
                        sha256: "zzz".into(),
                    }),
                    disabled_skill_ids: &empty,
                    allow_second: false,
                }
            )
            .unwrap_err(),
            Omitted { id: "custom-one".into(), reason: Skip::Changed }
        );

        assert_eq!(
            resolve_skills(
                &pool,
                ResolveInput {
                    mode: SkillMode::Code,
                    intent: "код",
                    pick: &Pick::Exact(SkillKey {
                        source: SkillSource::User,
                        scope: Scope::User,
                        id: "custom-one".into(),
                        sha256: "bbb".into(),
                    }),
                    disabled_skill_ids: &empty,
                    allow_second: false,
                }
            )
            .unwrap_err(),
            Omitted { id: "custom-one".into(), reason: Skip::UnsupportedRuntime }
        );

        // Wrong scope for Builtin ID -> Collision.
        let bad_scope = [Candidate {
            key: SkillKey {
                source: SkillSource::Builtin,
                scope: Scope::Folder("folder-1".into()),
                id: "coding-helper".into(),
                sha256: "aaa".into(),
            },
            skill: &s,
            approved: true,
        }];
        assert_eq!(
            resolve_skills(
                &bad_scope,
                ResolveInput {
                    mode: SkillMode::Code,
                    intent: "код",
                    pick: &Pick::Id("coding-helper".into()),
                    disabled_skill_ids: &empty,
                    allow_second: false,
                }
            )
            .unwrap_err(),
            Omitted { id: "coding-helper".into(), reason: Skip::Collision }
        );
    }

    #[test]
    fn filters_quotes_fences_logs_and_checks_yo_negation_hyphens_ties_and_dual_intent() {
        let a = mk_skill("alpha", vec![SkillMode::Code], &["верстка", "план"], &["не пиши план"], "A");
        let b = mk_skill("beta", vec![SkillMode::Code], &["план"], &[], "B");
        let empty = BTreeSet::new();
        let pool = [builtin_cand(&b, "h2"), builtin_cand(&a, "h1")];

        // Quote and fenced code block must NOT trigger skills.
        let quoted = "> вёрстка и план\n```\nплан в коде\n```\nПривет!";
        let res_q = resolve_skills(
            &pool,
            ResolveInput {
                mode: SkillMode::Code,
                intent: quoted,
                pick: &Pick::Auto,
                disabled_skill_ids: &empty,
                allow_second: has_multiple_intents(quoted),
            },
        )
        .expect("ok");
        assert!(res_q.items.is_empty());

        // ё -> е normalization & tie break (alpha < beta).
        let tie = resolve_skills(
            &pool,
            ResolveInput {
                mode: SkillMode::Code,
                intent: "план-график",
                pick: &Pick::Auto,
                disabled_skill_ids: &empty,
                allow_second: false,
            },
        )
        .expect("tie ok");
        assert_eq!(tie.items.len(), 1, "single intent must cap Code to 1");
        assert_eq!(tie.items[0].key.id, "alpha");

        // Negation wins on alpha, beta still unaffected if no negative on beta.
        let neg = resolve_skills(
            &pool,
            ResolveInput {
                mode: SkillMode::Code,
                intent: "не пиши план",
                pick: &Pick::Auto,
                disabled_skill_ids: &empty,
                allow_second: false,
            },
        )
        .expect("neg ok");
        assert_eq!(neg.items[0].key.id, "beta");

        // Two distinct intents allow second skill in Code.
        let dual_prompt = "Нужна вёрстка; затем план";
        assert!(has_multiple_intents(dual_prompt));
        let dual = resolve_skills(
            &pool,
            ResolveInput {
                mode: SkillMode::Code,
                intent: dual_prompt,
                pick: &Pick::Auto,
                disabled_skill_ids: &empty,
                allow_second: has_multiple_intents(dual_prompt),
            },
        )
        .expect("dual ok");
        assert_eq!(dual.items.len(), 2);

        // Log lines filtered out.
        let log_prompt = "Traceback (most recent call last):\n  File \"a.py\", line 1\n2026-12-27 04:00:00 ERROR план\nСпасибо";
        assert!(!extract_explicit_intent(log_prompt).contains("план"));
    }

    #[test]
    fn exact_phrase_beats_overlapping_shorter_trigger() {
        let s = mk_skill("x", vec![SkillMode::Eco], &["исправь", "исправь опечатку"], &[], "X");
        let norm = normalize_for_match("исправь опечатку");
        // Must score 8 (phrase) once, NOT 8 + 6 = 14.
        assert_eq!(score_skill_resolved(&s, &norm), PHRASE_SCORE);
    }
}
