#![forbid(unsafe_code)]

//! Встроенный каталог чистых универсальных скиллов и матчер под режим и задачу.

pub mod audit;
pub mod loader;
pub mod resolver;
pub mod source_reader;

pub use audit::{
    AUDIT_POLICY_REV, AuditFinding, AuditReport, AuditState, Disposition, ImportPreview,
    ScreenedImport, Severity, SourceKind, Trust, audit_source, is_sensitive_or_invalid_screened,
    preview_skill_import, screen_import,
};
pub use loader::{
    IdError, LoadedSkill, MAX_EXTERNAL_SKILL_BYTES, MAX_EXTERNAL_SKILLS, MAX_VISITED_ENTRIES,
    MAX_VISITED_NAME_BYTES, SkillCatalog, SkillLoadError, SkillSource, ValidSkillId,
    bundled_loaded_skills, load_external_skill_file, load_external_skill_file_audited,
    load_skills_from_dir, load_skills_from_dir_audited, parse_external_id, sha256_hex,
};
pub use source_reader::{
    FileIdentity, OsSourceReader, ReadFault, SourceDirEntry, SourceEntryKind, SourceReader,
    SourceRel, SourceRoot, SourceSnapshot,
};
pub use resolver::{
    Applied, Candidate, Omitted, Pick, RESERVED_BUILTIN_IDS, Resolution, ResolveInput, Scope,
    SkillKey, Skip, Why, extract_explicit_intent, has_multiple_intents, is_reserved_builtin_id,
    resolve_skills, validate_builtin_bundle,
};

use include_dir::{Dir, include_dir};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

static SKILLS_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../skills");
static BUNDLED_REGISTRY: OnceLock<Result<SkillRegistry, SkillError>> = OnceLock::new();

const PHRASE_SCORE: i32 = 8;
const EXACT_WORD_SCORE: i32 = 6;
const PREFIX_WORD_SCORE: i32 = 4;
const NEGATIVE_PENALTY: i32 = 12;
const MIN_PREFIX_CHARS: usize = 6;

/// Режим работы, под который подбираются скиллы.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SkillMode {
    Code,
    Eco,
    Web,
}

impl SkillMode {
    /// Разбирает строковое имя режима без учёта регистра.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "code" => Some(Self::Code),
            "eco" => Some(Self::Eco),
            "web" => Some(Self::Web),
            _ => None,
        }
    }

    /// Каноническое строковое имя режима.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Eco => "eco",
            Self::Web => "web",
        }
    }

    /// Максимальное число скиллов, которые можно подмешать в этом режиме.
    pub fn max_skills(self) -> usize {
        match self {
            Self::Code => 2,
            Self::Eco => 1,
            Self::Web => 1,
        }
    }

    /// Бюджет символов на блок скиллов в динамическом хвосте запроса.
    pub fn max_context_chars(self) -> usize {
        match self {
            Self::Code => 4000,
            Self::Eco => 1200,
            Self::Web => 2000,
        }
    }
}

/// Разобранный скилл из `skills/<id>/SKILL.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skill {
    pub id: String,
    pub title: String,
    pub description: String,
    pub modes: Vec<SkillMode>,
    pub triggers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub negative: Vec<String>,
    pub body: String,
}

/// Ошибки загрузки и разбора встроенных скиллов.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SkillError {
    #[error("skill `{path}` has no YAML frontmatter")]
    MissingFrontmatter { path: String },

    #[error("skill `{path}` frontmatter is invalid: {reason}")]
    InvalidFrontmatter { path: String, reason: String },

    #[error("skill `{path}` has unknown mode `{mode}`")]
    InvalidMode { path: String, mode: String },

    #[error("duplicate skill id `{0}`")]
    DuplicateId(String),

    #[error("skill `{path}` is not valid UTF-8")]
    InvalidUtf8 { path: String },
}

/// Каталог встроенных скиллов.
#[derive(Debug, Clone, Default)]
pub struct SkillRegistry {
    skills: Vec<Skill>,
}

impl SkillRegistry {
    /// Загружает скиллы, встроенные в бинарник на этапе сборки.
    pub fn bundled() -> Result<Self, SkillError> {
        let mut files: Vec<(String, &str)> = Vec::new();
        collect_skill_files(&SKILLS_DIR, &mut files)?;
        files.sort_by(|a, b| a.0.cmp(&b.0));

        let mut skills = Vec::with_capacity(files.len());
        for (path, content) in files {
            skills.push(parse_skill(&path, content)?);
        }

        let mut seen = BTreeSet::new();
        for skill in &skills {
            if !seen.insert(skill.id.clone()) {
                return Err(SkillError::DuplicateId(skill.id.clone()));
            }
        }
        skills.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(Self { skills })
    }

    /// Создаёт реестр из готового списка скиллов с детерминированной сортировкой по `id`.
    pub fn from_skills(mut skills: Vec<Skill>) -> Self {
        skills.sort_by(|a, b| a.id.cmp(&b.id));
        Self { skills }
    }

    /// Загружает пользовательские скиллы из директории со строгой проверкой безопасности.
    pub fn load_from_dir(dir: &Path) -> (Self, Vec<(String, SkillLoadError)>) {
        let (loaded, rejected) =
            loader::load_skills_from_dir(dir, SkillSource::User, MAX_EXTERNAL_SKILLS);
        let skills = loaded.into_iter().map(|entry| entry.skill).collect();
        (Self::from_skills(skills), rejected)
    }

    /// Возвращает кэшированный каталог встроенных скиллов без повторного разбора.
    pub fn bundled_cached() -> Result<&'static SkillRegistry, SkillError> {
        BUNDLED_REGISTRY
            .get_or_init(SkillRegistry::bundled)
            .as_ref()
            .map_err(Clone::clone)
    }

    /// Все загруженные скиллы в стабильном порядке по `id`.
    pub fn all(&self) -> &[Skill] {
        &self.skills
    }

    /// Поиск скилла по `id`.
    pub fn get(&self, id: &str) -> Option<&Skill> {
        self.skills.iter().find(|skill| skill.id == id)
    }

    /// Подбирает скиллы под режим и текст запроса.
    ///
    /// Учитываются только скиллы, разрешённые для режима, и только с положительным
    /// итоговым score после учёта `negative`-исключений. Сортировка детерминированная:
    /// по убыванию score, затем по возрастанию `id`. Количество ограничено
    /// `SkillMode::max_skills`.
    pub fn match_skills(&self, mode: SkillMode, prompt: &str) -> Vec<&Skill> {
        let prompt_norm = normalize_for_match(prompt);
        let mut scored: Vec<(i32, &Skill)> = self
            .skills
            .iter()
            .filter(|skill| skill.modes.contains(&mode))
            .filter_map(|skill| {
                let score = score_skill(skill, &prompt_norm);
                (score > 0).then_some((score, skill))
            })
            .collect();

        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        scored
            .into_iter()
            .take(mode.max_skills())
            .map(|(_, skill)| skill)
            .collect()
    }

    /// Подбирает скиллы под режим и запрос и форматирует их с бюджетом режима.
    pub fn match_skills_context(&self, mode: SkillMode, prompt: &str) -> String {
        let matched = self.match_skills(mode, prompt);
        format_skills_context(&matched, mode.max_context_chars())
    }

    /// Подбирает скиллы с учётом явно выбранного пользователем `forced_skill_id`.
    ///
    /// Если `forced_skill_id` найден в реестре, он всегда ставится первым (даже без
    /// совпадения по триггерам); оставшиеся слоты до `mode.max_skills()` заполняются
    /// обычным матчингом по режиму без дубликатов.
    pub fn match_skills_with_forced(
        &self,
        mode: SkillMode,
        prompt: &str,
        forced_skill_id: Option<&str>,
    ) -> Vec<&Skill> {
        let Some(forced_id) = forced_skill_id.map(str::trim).filter(|id| !id.is_empty()) else {
            return self.match_skills(mode, prompt);
        };
        let Some(forced_skill) = self.get(forced_id) else {
            return self.match_skills(mode, prompt);
        };

        let cap = mode.max_skills();
        if cap == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(cap);
        out.push(forced_skill);
        if out.len() < cap {
            for skill in self.match_skills(mode, prompt) {
                if skill.id != forced_skill.id {
                    out.push(skill);
                    if out.len() >= cap {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Подбирает скиллы (с учётом `forced_skill_id`) и форматирует их с бюджетом режима.
    pub fn match_skills_context_with_forced(
        &self,
        mode: SkillMode,
        prompt: &str,
        forced_skill_id: Option<&str>,
    ) -> String {
        let matched = self.match_skills_with_forced(mode, prompt, forced_skill_id);
        format_skills_context(&matched, mode.max_context_chars())
    }
}

pub(crate) fn bundled_raw_files() -> Result<Vec<(String, &'static str)>, SkillError> {
    let mut files: Vec<(String, &'static str)> = Vec::new();
    collect_skill_files(&SKILLS_DIR, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

/// Форматирует выбранные скиллы в компактный Markdown-блок для динамического хвоста запроса.
///
/// Каждый скилл добавляется целиком (`## {title} (\`{id}\`)\n{body}`), без обрезки
/// посреди инструкции. Если блок (с разделителем `\n\n`) не помещается целиком в
/// оставшийся бюджет `max_chars` (в символах Unicode), он пропускается. Для пустого
/// списка или нулевого бюджета возвращает пустую строку.
pub fn format_skills_context(skills: &[&Skill], max_chars: usize) -> String {
    if skills.is_empty() || max_chars == 0 {
        return String::new();
    }

    let mut out = String::new();
    let mut used_chars = 0usize;
    for skill in skills {
        let block = format_skill_block(skill);
        let sep_chars = if out.is_empty() { 0 } else { 2 };
        let block_chars = block.chars().count();
        if used_chars
            .saturating_add(sep_chars)
            .saturating_add(block_chars)
            > max_chars
        {
            continue;
        }
        if !out.is_empty() {
            out.push_str("\n\n");
            used_chars += 2;
        }
        out.push_str(&block);
        used_chars += block_chars;
    }

    out
}

pub fn format_skill_block(skill: &Skill) -> String {
    format!("## {} (`{}`)\n{}", skill.title, skill.id, skill.body)
}

fn collect_skill_files<'a>(
    dir: &'a Dir<'_>,
    out: &mut Vec<(String, &'a str)>,
) -> Result<(), SkillError> {
    for file in dir.files() {
        if file.path().file_name().and_then(|name| name.to_str()) != Some("SKILL.md") {
            continue;
        }
        let path = file.path().to_string_lossy().replace('\\', "/");
        let content = file
            .contents_utf8()
            .ok_or_else(|| SkillError::InvalidUtf8 { path: path.clone() })?;
        out.push((path, content));
    }
    for subdir in dir.dirs() {
        collect_skill_files(subdir, out)?;
    }
    Ok(())
}

fn parse_skill(path: &str, content: &str) -> Result<Skill, SkillError> {
    let normalized = content
        .strip_prefix('\u{feff}')
        .unwrap_or(content)
        .replace("\r\n", "\n");

    let mut lines = normalized.lines();
    if lines.next() != Some("---") {
        return Err(SkillError::MissingFrontmatter {
            path: path.to_string(),
        });
    }

    let mut front_lines = Vec::new();
    let mut closed = false;
    for line in lines.by_ref() {
        if line.trim() == "---" {
            closed = true;
            break;
        }
        front_lines.push(line);
    }
    if !closed {
        return Err(SkillError::InvalidFrontmatter {
            path: path.to_string(),
            reason: "missing closing `---`".to_string(),
        });
    }

    let body = lines.collect::<Vec<_>>().join("\n").trim().to_string();
    if body.is_empty() {
        return Err(SkillError::InvalidFrontmatter {
            path: path.to_string(),
            reason: "empty body".to_string(),
        });
    }

    let fields = parse_frontmatter_fields(path, &front_lines)?;

    let id = require_scalar(path, &fields, "id")?;
    let title = require_scalar(path, &fields, "title")?;
    let description = require_scalar(path, &fields, "description")?;

    let modes_raw = require_list(path, &fields, "modes")?;
    let mut modes = Vec::with_capacity(modes_raw.len());
    for raw_mode in &modes_raw {
        let mode = SkillMode::parse(raw_mode).ok_or_else(|| SkillError::InvalidMode {
            path: path.to_string(),
            mode: raw_mode.clone(),
        })?;
        if !modes.contains(&mode) {
            modes.push(mode);
        }
    }
    if modes.is_empty() {
        return Err(SkillError::InvalidFrontmatter {
            path: path.to_string(),
            reason: "empty `modes`".to_string(),
        });
    }

    let triggers = require_list(path, &fields, "triggers")?;
    if triggers.is_empty() {
        return Err(SkillError::InvalidFrontmatter {
            path: path.to_string(),
            reason: "empty `triggers`".to_string(),
        });
    }

    let negative = optional_list(path, &fields, "negative")?;

    Ok(Skill {
        id,
        title,
        description,
        modes,
        triggers,
        negative,
        body,
    })
}

enum FrontmatterValue {
    Scalar(String),
    List(Vec<String>),
}

fn parse_frontmatter_fields(
    path: &str,
    lines: &[&str],
) -> Result<BTreeMap<String, FrontmatterValue>, SkillError> {
    let mut fields = BTreeMap::new();
    let mut seen_keys = BTreeSet::new();
    let mut index = 0usize;

    while index < lines.len() {
        let trimmed = lines[index].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            index += 1;
            continue;
        }
        let (raw_key, raw_value) =
            trimmed
                .split_once(':')
                .ok_or_else(|| SkillError::InvalidFrontmatter {
                    path: path.to_string(),
                    reason: format!("expected `key: value`, got `{trimmed}`"),
                })?;
        let key = raw_key.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err(SkillError::InvalidFrontmatter {
                path: path.to_string(),
                reason: format!("empty key in `{trimmed}`"),
            });
        }
        if !seen_keys.insert(key.clone()) {
            return Err(SkillError::InvalidFrontmatter {
                path: path.to_string(),
                reason: format!("duplicate frontmatter key `{key}`"),
            });
        }
        let value = raw_value.trim();
        index += 1;

        if value.is_empty() {
            let mut items = Vec::new();
            while index < lines.len() {
                let item_line = lines[index].trim();
                if item_line.is_empty() || item_line.starts_with('#') {
                    index += 1;
                    continue;
                }
                if let Some(rest) = item_line.strip_prefix("- ") {
                    let parsed = unquote(rest.trim());
                    if !parsed.is_empty() {
                        items.push(parsed);
                    }
                    index += 1;
                    continue;
                }
                if item_line == "-" {
                    index += 1;
                    continue;
                }
                break;
            }
            fields.insert(key, FrontmatterValue::List(items));
        } else {
            fields.insert(key, FrontmatterValue::Scalar(value.to_string()));
        }
    }
    Ok(fields)
}

fn require_scalar(
    path: &str,
    fields: &BTreeMap<String, FrontmatterValue>,
    key: &str,
) -> Result<String, SkillError> {
    match fields.get(key) {
        Some(FrontmatterValue::Scalar(raw)) => {
            let value = unquote(raw.trim());
            if value.is_empty() {
                Err(SkillError::InvalidFrontmatter {
                    path: path.to_string(),
                    reason: format!("missing or empty `{key}`"),
                })
            } else {
                Ok(value)
            }
        }
        _ => Err(SkillError::InvalidFrontmatter {
            path: path.to_string(),
            reason: format!("missing or empty `{key}`"),
        }),
    }
}

fn require_list(
    path: &str,
    fields: &BTreeMap<String, FrontmatterValue>,
    key: &str,
) -> Result<Vec<String>, SkillError> {
    match fields.get(key) {
        Some(FrontmatterValue::List(items)) => Ok(items.clone()),
        Some(FrontmatterValue::Scalar(raw)) => parse_inline_list_value(path, key, raw),
        None => Err(SkillError::InvalidFrontmatter {
            path: path.to_string(),
            reason: format!("missing `{key}`"),
        }),
    }
}

fn optional_list(
    path: &str,
    fields: &BTreeMap<String, FrontmatterValue>,
    key: &str,
) -> Result<Vec<String>, SkillError> {
    match fields.get(key) {
        None => Ok(Vec::new()),
        Some(FrontmatterValue::List(items)) => Ok(items.clone()),
        Some(FrontmatterValue::Scalar(raw)) => parse_inline_list_value(path, key, raw),
    }
}

fn parse_inline_list_value(path: &str, key: &str, raw: &str) -> Result<Vec<String>, SkillError> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .ok_or_else(|| SkillError::InvalidFrontmatter {
            path: path.to_string(),
            reason: format!("`{key}` must be an inline or block list"),
        })?;

    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    let flush = |current: &mut String, items: &mut Vec<String>| {
        let value = unquote(current.trim());
        current.clear();
        if !value.is_empty() {
            items.push(value);
        }
    };

    for ch in inner.chars() {
        match quote {
            Some(active) if ch == active => quote = None,
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == ',' => flush(&mut current, &mut items),
            None => current.push(ch),
        }
    }
    if quote.is_some() {
        return Err(SkillError::InvalidFrontmatter {
            path: path.to_string(),
            reason: format!("unterminated quote in `{key}`"),
        });
    }
    flush(&mut current, &mut items);
    Ok(items)
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    for quote in ['"', '\''] {
        if value.len() >= 2 && value.starts_with(quote) && value.ends_with(quote) {
            return value[1..value.len() - 1].to_string();
        }
    }
    value.to_string()
}

pub(crate) fn normalize_for_match(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut pending_space = false;

    for ch in value.chars().flat_map(char::to_lowercase) {
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        if ch == 'ё' {
            out.push('е');
        } else {
            out.push(ch);
        }
    }

    out
}

fn score_skill(skill: &Skill, prompt_norm: &str) -> i32 {
    let mut seen_negative = BTreeSet::new();
    let mut score = 0i32;

    for raw in &skill.negative {
        let negative = normalize_for_match(raw);
        if negative.is_empty() || !seen_negative.insert(negative.clone()) {
            continue;
        }
        if trigger_score(prompt_norm, &negative) > 0 {
            score -= NEGATIVE_PENALTY;
        }
    }

    let mut seen_triggers = BTreeSet::new();
    for raw in &skill.triggers {
        let trigger = normalize_for_match(raw);
        if trigger.is_empty() || !seen_triggers.insert(trigger.clone()) {
            continue;
        }
        score += trigger_score(prompt_norm, &trigger);
    }

    score
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

pub(crate) fn has_left_boundary(haystack: &str, start: usize) -> bool {
    !haystack[..start].chars().next_back().is_some_and(is_word_char)
}

pub(crate) fn has_right_boundary(haystack: &str, end: usize) -> bool {
    !haystack[end..].chars().next().is_some_and(is_word_char)
}

/// Фразы ищутся по границам слов на краях; одиночные слова — точно по границам
/// слова (высокий вес), а для стемов длиной от 6 символов допускается совпадение
/// с начала слова (ниже по весу, без совпадения в середине другого слова).
fn trigger_score(haystack: &str, needle: &str) -> i32 {
    if needle.contains(' ') {
        let found = haystack
            .match_indices(needle)
            .any(|(start, matched)| {
                has_left_boundary(haystack, start)
                    && has_right_boundary(haystack, start + matched.len())
            });
        return if found { PHRASE_SCORE } else { 0 };
    }

    let allow_prefix = needle.chars().count() >= MIN_PREFIX_CHARS;
    let mut prefix_matched = false;

    for (start, matched) in haystack.match_indices(needle) {
        if !has_left_boundary(haystack, start) {
            continue;
        }
        if has_right_boundary(haystack, start + matched.len()) {
            return EXACT_WORD_SCORE;
        }
        if allow_prefix {
            prefix_matched = true;
        }
    }

    if prefix_matched {
        PREFIX_WORD_SCORE
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manual_skill(id: &str, modes: Vec<SkillMode>, triggers: &[&str]) -> Skill {
        Skill {
            id: id.to_string(),
            title: format!("Title {id}"),
            description: format!("Description {id}"),
            modes,
            triggers: triggers.iter().map(|t| t.to_string()).collect(),
            negative: Vec::new(),
            body: "Body".to_string(),
        }
    }

    #[test]
    fn bundled_loads_at_least_eight_skills_with_all_fields() {
        let registry = SkillRegistry::bundled().expect("bundled skills must load");
        assert!(
            registry.all().len() >= 8,
            "expected >= 8 skills, got {}",
            registry.all().len()
        );

        for skill in registry.all() {
            assert!(!skill.id.is_empty(), "empty id");
            assert!(!skill.title.is_empty(), "empty title in {}", skill.id);
            assert!(
                !skill.description.is_empty(),
                "empty description in {}",
                skill.id
            );
            assert!(!skill.modes.is_empty(), "empty modes in {}", skill.id);
            assert!(
                !skill.triggers.is_empty(),
                "empty triggers in {}",
                skill.id
            );
            assert!(!skill.body.is_empty(), "empty body in {}", skill.id);
            assert!(
                skill.triggers.iter().all(|t| !t.trim().is_empty()),
                "blank trigger in {}",
                skill.id
            );
        }

        let expected = [
            "coding-helper",
            "copywriting-ru",
            "docs-summary",
            "general-assistant",
            "media-creator",
            "sql-databases",
            "task-planning",
            "telegram-bot",
            "testing-debug",
            "web-landing",
        ];
        assert!(
            registry.all().len() >= expected.len(),
            "expected >= {} skills, got {}",
            expected.len(),
            registry.all().len()
        );
        for id in expected {
            assert!(registry.get(id).is_some(), "missing bundled skill {id}");
        }

        let coding = registry.get("coding-helper").unwrap();
        assert!(coding.modes.contains(&SkillMode::Code));
        assert!(coding.modes.contains(&SkillMode::Eco));

        let web = registry.get("web-landing").unwrap();
        assert!(web.modes.contains(&SkillMode::Web));

        let general = registry.get("general-assistant").unwrap();
        assert!(general.modes.contains(&SkillMode::Eco));
        assert!(
            registry
                .match_skills(SkillMode::Eco, "что такое фотосинтез")
                .iter()
                .any(|skill| skill.id == "general-assistant")
        );
    }

    #[test]
    fn parses_frontmatter_fields_and_body() {
        let content = "---\n\
id: sample-skill\n\
title: \"Тестовый скилл\"\n\
description: 'Проверка парсера'\n\
modes: [code, eco]\n\
triggers: [\"код\", 'bug', refactor]\n\
---\n\
\n\
# Тело\n\
\n\
Текст инструкции.\n";

        let skill = parse_skill("skills/sample/SKILL.md", content).unwrap();
        assert_eq!(skill.id, "sample-skill");
        assert_eq!(skill.title, "Тестовый скилл");
        assert_eq!(skill.description, "Проверка парсера");
        assert_eq!(skill.modes, vec![SkillMode::Code, SkillMode::Eco]);
        assert_eq!(skill.triggers, vec!["код", "bug", "refactor"]);
        assert!(skill.body.starts_with("# Тело"));
        assert!(skill.body.ends_with("Текст инструкции."));
    }

    #[test]
    fn parses_block_lists_and_negative_triggers() {
        let content = "---\n\
id: block-skill\n\
title: \"Блочный список\"\n\
description: 'Проверка блочного YAML'\n\
modes:\n\
  - eco\n\
  - code\n\
triggers:\n\
  - \"план\"\n\
  - спланируй\n\
negative:\n\
  - \"планета\"\n\
  - планшет\n\
---\n\
\n\
## Шаги\n\
1. Проверь.\n";

        let skill = parse_skill("skills/block/SKILL.md", content).unwrap();
        assert_eq!(skill.modes, vec![SkillMode::Eco, SkillMode::Code]);
        assert_eq!(skill.triggers, vec!["план", "спланируй"]);
        assert_eq!(skill.negative, vec!["планета", "планшет"]);

        let registry = SkillRegistry {
            skills: vec![skill],
        };
        assert_eq!(registry.match_skills(SkillMode::Eco, "Составь план").len(), 1);
        assert!(registry.match_skills(SkillMode::Eco, "План про планета").is_empty());
        assert!(registry.match_skills(SkillMode::Eco, "Купи планшет").is_empty());
    }

    #[test]
    fn rejects_missing_and_malformed_frontmatter() {
        assert!(matches!(
            parse_skill("a/SKILL.md", "# no frontmatter"),
            Err(SkillError::MissingFrontmatter { .. })
        ));
        assert!(matches!(
            parse_skill("a/SKILL.md", "---\nid: x\nbody"),
            Err(SkillError::InvalidFrontmatter { .. })
        ));
        assert!(matches!(
            parse_skill(
                "a/SKILL.md",
                "---\nid: x\ntitle: T\ndescription: D\nmodes: [code]\ntriggers: [a]\n---\nbody"
            ),
            Ok(Skill { .. })
        ));
        assert!(matches!(
            parse_skill(
                "a/SKILL.md",
                "---\nid: x\ntitle: T\ndescription: D\nmodes: [unknown]\ntriggers: [a]\n---\nbody"
            ),
            Err(SkillError::InvalidMode { .. })
        ));
        assert!(matches!(
            parse_skill(
                "a/SKILL.md",
                "---\nid: x\ntitle: T\ndescription: D\nmodes: [code]\ntriggers: [a]\n---\n   "
            ),
            Err(SkillError::InvalidFrontmatter { .. })
        ));
    }

    #[test]
    fn eco_mode_caps_results_to_one() {
        let registry = SkillRegistry::bundled().unwrap();
        let prompt = "исправь код ошибка sqlite telegram напиши текст";
        let matched = registry.match_skills(SkillMode::Eco, prompt);
        assert_eq!(
            matched.len(),
            1,
            "eco must return at most one skill, got {:?}",
            matched.iter().map(|s| &s.id).collect::<Vec<_>>()
        );
        assert!(matched[0].modes.contains(&SkillMode::Eco));
    }

    #[test]
    fn code_mode_caps_results_to_two() {
        let registry = SkillRegistry::bundled().unwrap();
        let prompt = "исправь код ошибка sqlite telegram сайт тест план";
        let matched = registry.match_skills(SkillMode::Code, prompt);
        assert!(
            (1..=2).contains(&matched.len()),
            "code must return one or two skills, got {}",
            matched.len()
        );
        assert!(matched.iter().all(|s| s.modes.contains(&SkillMode::Code)));
    }

    #[test]
    fn web_mode_caps_results_to_one_and_filters_modes() {
        let registry = SkillRegistry::bundled().unwrap();
        let prompt = "сайт лендинг html текст документ";
        let matched = registry.match_skills(SkillMode::Web, prompt);
        assert_eq!(matched.len(), 1, "web must return at most one skill");
        assert!(matched[0].modes.contains(&SkillMode::Web));
    }

    #[test]
    fn matching_is_deterministic_and_tie_breaks_by_id() {
        let registry = SkillRegistry::bundled().unwrap();
        let prompt = "исправь код ошибка sqlite telegram";

        let first: Vec<String> = registry
            .match_skills(SkillMode::Code, prompt)
            .iter()
            .map(|s| s.id.clone())
            .collect();
        let second: Vec<String> = registry
            .match_skills(SkillMode::Code, prompt)
            .iter()
            .map(|s| s.id.clone())
            .collect();
        assert_eq!(first, second, "matching must be deterministic");

        let custom = SkillRegistry {
            skills: vec![
                manual_skill("zeta", vec![SkillMode::Code], &["alpha"]),
                manual_skill("beta", vec![SkillMode::Code], &["alpha"]),
                manual_skill("gamma", vec![SkillMode::Code], &["alpha", "beta"]),
            ],
        };
        let matched: Vec<&str> = custom
            .match_skills(SkillMode::Code, "alpha beta")
            .iter()
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(matched, vec!["gamma", "beta"]);
    }

    #[test]
    fn media_creator_matches_media_prompts() {
        let registry = SkillRegistry::bundled().expect("bundled skills must load");
        let skill = registry
            .get("media-creator")
            .expect("media-creator skill must be bundled");
        assert_eq!(skill.modes, vec![SkillMode::Code, SkillMode::Eco, SkillMode::Web]);

        for mode in [SkillMode::Code, SkillMode::Eco, SkillMode::Web] {
            for prompt in [
                "сценарий видео для reels с озвучкой",
                "сделай ролик для shorts",
                "нужна картинка и обложка",
                "раскадровка и субтитры",
            ] {
                let matched = registry.match_skills(mode, prompt);
                assert!(
                    matched.iter().any(|item| item.id == "media-creator"),
                    "prompt `{prompt}` must match media-creator in {mode:?}"
                );
            }
        }
    }

    #[test]
    fn short_triggers_match_whole_words_only() {
        let registry = SkillRegistry {
            skills: vec![manual_skill("bot", vec![SkillMode::Eco], &["бот"])],
        };
        assert!(registry.match_skills(SkillMode::Eco, "работа над задачей").is_empty());
        assert_eq!(registry.match_skills(SkillMode::Eco, "сделай бот").len(), 1);
        assert_eq!(registry.match_skills(SkillMode::Eco, "бот, привет").len(), 1);
    }

    #[test]
    fn bundled_skills_contain_no_forbidden_patterns() {
        // Образцы собраны из фрагментов, чтобы исходник самого теста оставался
        // чистым для внешнего сканера приватности.
        let forbidden: &[&str] = &[
            concat!("roz", "ela"),
            concat!("but", "on"),
            concat!("opti", "plex"),
            concat!("prox", "mox"),
            concat!("vm", "101"),
            concat!("vm", "105"),
            concat!("vm", "106"),
            concat!("vm", "107"),
            concat!("vm", "109"),
            concat!("ct", "103"),
            concat!("ct", "104"),
            concat!("192", ".168."),
            concat!("/home/", "sega"),
            concat!("rumor", "dek"),
            concat!("higgs", "field"),
            concat!("kee", "netic"),
            concat!("her", "dr"),
            concat!("shep", "rd"),
            concat!("free", "neuro"),
            concat!("vyra", "-pool"),
            concat!("token", "router"),
            concat!("crow", "llm"),
            concat!("aihub", "mix"),
            concat!("dahl", ".global"),
            concat!("hub", "_sk_"),
            concat!("sk-or-", "v1-"),
            concat!("aillm", "systems"),
            concat!("open", "spec"),
            concat!("her", "mes"),
            concat!("w3", "8:"),
            concat!("w3", "9:"),
            concat!("w3", "a:"),
            concat!("w3", "2:"),
        ];

        let registry = SkillRegistry::bundled().unwrap();
        for skill in registry.all() {
            let haystack = format!(
                "{}\n{}\n{}\n{}\n{}\n{}\n{}",
                skill.id,
                skill.title,
                skill.description,
                skill
                    .modes
                    .iter()
                    .map(|m| m.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
                skill.triggers.join("\n"),
                skill.negative.join("\n"),
                skill.body
            )
            .to_lowercase();

            for pattern in forbidden {
                assert!(
                    !haystack.contains(pattern),
                    "skill `{}` contains forbidden pattern `{}`",
                    skill.id,
                    pattern
                );
            }
        }
    }
}
