//! Строгий загрузчик пользовательских и проектных скиллов с проверкой
//! размера, схемы frontmatter, секретов, путей и SHA-256 согласий.

use crate::audit::{AuditReport, AuditState, SourceKind, audit_source};
use crate::resolver::{Candidate, Scope, SkillKey, is_reserved_builtin_id, validate_builtin_bundle};
use crate::source_reader::{
    OsSourceReader, ReadFault, SourceDirEntry, SourceEntryKind, SourceReader, SourceRel,
    SourceRoot,
};
use crate::{Skill, SkillMode, SkillRegistry, bundled_raw_files, unquote};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

static BUNDLED_LOADED: OnceLock<Result<Vec<LoadedSkill>, SkillLoadError>> = OnceLock::new();

/// Максимально допустимый размер одного внешнего файла `SKILL.md` (32 КиБ).
pub const MAX_EXTERNAL_SKILL_BYTES: usize = 32 * 1024;

/// Максимальное число внешних скиллов на каталог (и на общий набор внешнего каталога).
pub const MAX_EXTERNAL_SKILLS: usize = 64;

/// Максимальное число записей каталога, посещённых при обходе директории скиллов.
pub const MAX_VISITED_ENTRIES: usize = 512;

/// Максимальная суммарная длина имён записей каталога, посещённых при обходе.
pub const MAX_VISITED_NAME_BYTES: usize = 64 * 1024;

const ALLOWED_FRONTMATTER_KEYS: &[&str] = &[
    "id",
    "title",
    "description",
    "modes",
    "triggers",
    "negative",
    "priority",
    "requires",
];

const MAX_SKILL_ID_LEN: usize = 64;
const MAX_DIR_DEPTH: usize = 2;

/// Провалидированный ASCII-идентификатор внешнего скилла.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct ValidSkillId(String);

impl ValidSkillId {
    /// Возвращает строковое представление безопасного идентификатора.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Display for ValidSkillId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Причина отклонения внешнего идентификатора скилла.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    #[error("skill id is empty")]
    Empty,

    #[error("skill id is too long: {len} bytes (max {max})")]
    TooLong { len: usize, max: usize },

    #[error("skill id contains invalid character `{ch}`")]
    InvalidChar { ch: char },

    #[error("skill id `{id}` is a reserved Windows device name")]
    ReservedWindows { id: String },

    #[error("skill id `{id}` is a reserved builtin id")]
    ReservedBuiltin { id: String },
}

/// Строго разбирает внешний идентификатор скилла.
///
/// После `trim` допускается только один компонент ASCII `[a-z0-9_-]` длиной
/// 1..=64 байт. Точки, разделители путей, uppercase, имена устройств Windows
/// и все 15 встроенных ID запрещены.
pub fn parse_external_id(raw: &str) -> Result<ValidSkillId, IdError> {
    parse_skill_id(raw, false)
}

fn parse_skill_id(
    raw: &str,
    allow_reserved_builtin: bool,
) -> Result<ValidSkillId, IdError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IdError::Empty);
    }
    if trimmed.len() > MAX_SKILL_ID_LEN {
        return Err(IdError::TooLong {
            len: trimmed.len(),
            max: MAX_SKILL_ID_LEN,
        });
    }

    let lowered = trimmed.to_ascii_lowercase();
    let stem = lowered.split('.').next().unwrap_or("");
    if is_windows_reserved_name(stem) {
        return Err(IdError::ReservedWindows {
            id: trimmed.to_string(),
        });
    }
    if !allow_reserved_builtin && is_reserved_builtin_id(&lowered) {
        return Err(IdError::ReservedBuiltin {
            id: trimmed.to_string(),
        });
    }

    if let Some(ch) = trimmed
        .chars()
        .find(|ch| !matches!(ch, 'a'..='z' | '0'..='9' | '_' | '-'))
    {
        return Err(IdError::InvalidChar { ch });
    }

    Ok(ValidSkillId(trimmed.to_string()))
}

fn is_windows_reserved_name(stem: &str) -> bool {
    matches!(
        stem,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// Источник происхождения скилла.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SkillSource {
    Builtin,
    User,
    Project,
}

/// Загруженный скилл с метаданными источника и контрольной суммой содержимого.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoadedSkill {
    pub skill: Skill,
    pub source: SkillSource,
    pub path: String,
    pub content_sha256: String,
}

/// Изолированная ошибка загрузки одного внешнего файла скилла.
#[derive(Clone, PartialEq, Eq, thiserror::Error)]
pub enum SkillLoadError {
    #[error("skill `{path}` is too large ({bytes} bytes, max {max_bytes})")]
    FileTooLarge {
        path: String,
        bytes: usize,
        max_bytes: usize,
    },

    #[error("skill `{path}` is not valid UTF-8")]
    InvalidUtf8 { path: String },

    #[error("skill `{path}` has invalid id `{id}`")]
    InvalidId { path: String, id: String },

    #[error("skill `{path}` has duplicate frontmatter key `{key}`")]
    DuplicateKey { path: String, key: String },

    #[error("skill `{path}` has unknown frontmatter field `{field}`")]
    UnknownField { path: String, field: String },

    #[error("skill `{path}` rejected due to secret pattern: {reason}")]
    SecretRejected { path: String, reason: String },

    #[error("skill `{path}` has invalid path: {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("skill `{path}` failed to parse: {reason}")]
    ParseError { path: String, reason: String },

    #[error("skill `{path}` I/O error: {reason}")]
    IoError { path: String, reason: String },
}

fn debug_path(value: &str, sensitive: bool) -> &str {
    if sensitive { "[redacted]" } else { value }
}

impl fmt::Debug for SkillLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sensitive = matches!(
            self,
            Self::SecretRejected { .. }
                | Self::FileTooLarge { .. }
                | Self::InvalidUtf8 { .. }
                | Self::InvalidId { .. }
        );
        let redacted = "[redacted]";
        match self {
            Self::FileTooLarge {
                path: value,
                bytes,
                max_bytes,
            } => formatter
                .debug_struct("FileTooLarge")
                .field("path", &debug_path(value, sensitive))
                .field("bytes", bytes)
                .field("max_bytes", max_bytes)
                .finish(),
            Self::InvalidUtf8 { path: value } => formatter
                .debug_struct("InvalidUtf8")
                .field("path", &debug_path(value, sensitive))
                .finish(),
            Self::InvalidId { path: value, id } => formatter
                .debug_struct("InvalidId")
                .field("path", &debug_path(value, sensitive))
                .field("id", &if sensitive { redacted } else { id.as_str() })
                .finish(),
            Self::SecretRejected { path: value, reason } => formatter
                .debug_struct("SecretRejected")
                .field("path", &debug_path(value, sensitive))
                .field("reason", &if sensitive { redacted } else { reason.as_str() })
                .finish(),
            Self::DuplicateKey { path: value, key } => formatter
                .debug_struct("DuplicateKey")
                .field("path", &debug_path(value, sensitive))
                .field("key", key)
                .finish(),
            Self::UnknownField {
                path: value,
                field,
            } => formatter
                .debug_struct("UnknownField")
                .field("path", &debug_path(value, sensitive))
                .field("field", field)
                .finish(),
            Self::InvalidPath { path: value, reason } => formatter
                .debug_struct("InvalidPath")
                .field("path", &debug_path(value, sensitive))
                .field("reason", reason)
                .finish(),
            Self::ParseError { path: value, reason } => formatter
                .debug_struct("ParseError")
                .field("path", &debug_path(value, sensitive))
                .field("reason", reason)
                .finish(),
            Self::IoError { path: value, reason } => formatter
                .debug_struct("IoError")
                .field("path", &debug_path(value, sensitive))
                .field("reason", reason)
                .finish(),
        }
    }
}

/// Итог безопасной загрузки встроенных, пользовательских и проектных скиллов.
#[derive(Debug, Clone, Default)]
pub struct SkillCatalog {
    pub builtins: Vec<LoadedSkill>,
    pub user: Vec<LoadedSkill>,
    pub project: Vec<LoadedSkill>,
    pub rejected: Vec<(String, SkillLoadError)>,
    /// Проектные скиллы, прошедшие проверку, но ожидающие согласия `(skill_id, content_sha256)`.
    pub pending_project_consent: Vec<(String, String)>,
    /// Внешние скиллы, помещённые в карантин (`NeedsReview`) статическим аудитором.
    pub quarantined: Vec<(String, String, AuditReport)>,
}

impl SkillCatalog {
    /// Загружает встроенные скиллы, опционально пользовательские и проектные скиллы.
    ///
    /// Проектные скиллы активируются только при точном совпадении `(skill_id, content_sha256)`
    /// в `approved_project_hashes`; новые или изменённые файлы попадают в
    /// `pending_project_consent` и не включаются в `project`.
    /// Файлы со статусом `AuditState::NeedsReview` попадают в `quarantined` и
    /// никогда не включаются автоматически.
    pub fn load(
        user_dir: Option<&Path>,
        project_dir: Option<&Path>,
        approved_project_hashes: &BTreeMap<String, String>,
    ) -> Self {
        let mut catalog = Self::default();

        match load_builtin_entries() {
            Ok(entries) => catalog.builtins = entries,
            Err(err) => catalog.rejected.push(("<builtin>".to_string(), err)),
        }

        let mut external_count = 0usize;

        if let Some(dir) = user_dir {
            let (loaded, quarantined, rejected) =
                load_skills_from_dir_audited(dir, SkillSource::User, MAX_EXTERNAL_SKILLS);
            external_count = external_count.saturating_add(loaded.len());
            catalog.user = loaded;
            catalog.quarantined.extend(quarantined);
            catalog.rejected.extend(rejected);
        }

        if let Some(dir) = project_dir {
            let remaining = MAX_EXTERNAL_SKILLS.saturating_sub(external_count);
            let (loaded, quarantined, rejected) =
                load_skills_from_dir_audited(dir, SkillSource::Project, remaining);
            catalog.quarantined.extend(quarantined);
            catalog.rejected.extend(rejected);

            for item in loaded {
                let approved = approved_project_hashes
                    .get(&item.skill.id)
                    .is_some_and(|hash| hash.eq_ignore_ascii_case(&item.content_sha256));
                if approved {
                    catalog.project.push(item);
                } else {
                    catalog
                        .pending_project_consent
                        .push((item.skill.id, item.content_sha256));
                }
            }
            catalog.pending_project_consent.sort();
        }

        catalog
    }

    /// Возвращает кандидаты для единого резолвера без раскрытия путей ФС.
    pub fn candidates(&self, project_scope_id: &str) -> Vec<Candidate<'_>> {
        let mut out = Vec::with_capacity(
            self.builtins.len() + self.user.len() + self.project.len(),
        );
        for item in &self.builtins {
            out.push(Candidate {
                key: SkillKey {
                    source: SkillSource::Builtin,
                    scope: Scope::Bundle,
                    id: item.skill.id.clone(),
                    sha256: item.content_sha256.clone(),
                },
                skill: &item.skill,
                approved: true,
            });
        }
        for item in &self.user {
            out.push(Candidate {
                key: SkillKey {
                    source: SkillSource::User,
                    scope: Scope::User,
                    id: item.skill.id.clone(),
                    sha256: item.content_sha256.clone(),
                },
                skill: &item.skill,
                approved: true,
            });
        }
        for item in &self.project {
            out.push(Candidate {
                key: SkillKey {
                    source: SkillSource::Project,
                    scope: Scope::Folder(project_scope_id.to_owned()),
                    id: item.skill.id.clone(),
                    sha256: item.content_sha256.clone(),
                },
                skill: &item.skill,
                approved: true,
            });
        }
        out
    }

    /// Возвращает активные скиллы (внешние не могут перезаписывать 15 встроенных ID).
    pub fn active_skills(&self) -> Vec<&LoadedSkill> {
        let mut by_id: BTreeMap<&str, &LoadedSkill> = BTreeMap::new();
        for item in &self.builtins {
            by_id.insert(item.skill.id.as_str(), item);
        }
        for item in &self.user {
            if !is_reserved_builtin_id(&item.skill.id) {
                by_id.insert(item.skill.id.as_str(), item);
            }
        }
        for item in &self.project {
            if !is_reserved_builtin_id(&item.skill.id) {
                by_id.insert(item.skill.id.as_str(), item);
            }
        }
        by_id.into_values().collect()
    }

    /// Собирает `SkillRegistry` только из активных (разрешённых) скиллов.
    pub fn to_registry(&self) -> SkillRegistry {
        let skills = self
            .active_skills()
            .into_iter()
            .map(|item| item.skill.clone())
            .collect();
        SkillRegistry::from_skills(skills)
    }
}

/// Загружает и строго проверяет все `SKILL.md` из указанной директории.
pub fn load_skills_from_dir(
    dir: &Path,
    source: SkillSource,
    max_skills: usize,
) -> (Vec<LoadedSkill>, Vec<(String, SkillLoadError)>) {
    let (loaded, _quarantined, rejected) = load_skills_from_dir_audited(dir, source, max_skills);
    (loaded, rejected)
}

/// Результат пакетной загрузки внешних скиллов с учётом карантинного аудита.
pub type AuditedSkillDirLoad = (
    Vec<LoadedSkill>,
    Vec<(String, String, AuditReport)>,
    Vec<(String, SkillLoadError)>,
);

type ParsedExternalSkill = (String, Result<(LoadedSkill, AuditReport), SkillLoadError>);

/// Загружает `SKILL.md` с полным статическим карантинным аудитом через [`audit_source`].
pub fn load_skills_from_dir_audited(
    dir: &Path,
    source: SkillSource,
    max_skills: usize,
) -> AuditedSkillDirLoad {
    let mut loaded = Vec::new();
    let mut quarantined = Vec::new();
    let mut rejected = Vec::new();

    if !dir.exists() {
        return (loaded, quarantined, rejected);
    }

    let root_label = display_path(dir);
    let canonical_root = match fs::canonicalize(dir) {
        Ok(path) => path,
        Err(err) => {
            rejected.push((
                root_label.clone(),
                SkillLoadError::IoError {
                    path: root_label,
                    reason: err.to_string(),
                },
            ));
            return (loaded, quarantined, rejected);
        }
    };

    if !canonical_root.is_dir() {
        rejected.push((
            root_label.clone(),
            SkillLoadError::InvalidPath {
                path: root_label,
                reason: "skills root is not a directory".to_string(),
            },
        ));
        return (loaded, quarantined, rejected);
    }

    let reader = OsSourceReader::new();
    let root = match reader.pin_root(&canonical_root) {
        Ok(root) => root,
        Err(fault) => {
            rejected.push((
                root_label.clone(),
                map_source_fault(&root_label, fault),
            ));
            return (loaded, quarantined, rejected);
        }
    };

    let mut candidates = Vec::new();
    let aborted = {
        let mut walk = ExternalWalk {
            reader: &reader,
            root: &root,
            canonical_root: &canonical_root,
            candidates: &mut candidates,
            rejected: &mut rejected,
            budget: ScanBudget::default(),
            aborted: false,
        };
        walk.collect(None, 0);
        walk.aborted || walk.budget.aborted
    };
    if aborted {
        candidates.clear();
        return (loaded, quarantined, rejected);
    }
    candidates.sort_by(|left, right| left.label.cmp(&right.label));

    let parsed: Vec<ParsedExternalSkill> = candidates
        .into_iter()
        .map(|candidate| {
            let label = candidate.label;
            let result = load_external_skill_rel_audited(
                &reader,
                &root,
                &candidate.rel,
                &label,
                source,
            );
            (label, result)
        })
        .collect();

    let mut id_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_, result) in &parsed {
        if let Ok((item, _)) = result {
            *id_counts.entry(item.skill.id.clone()).or_default() += 1;
        }
    }

    for (label, result) in parsed {
        match result {
            Ok((item, report)) => {
                if source != SkillSource::Builtin && is_reserved_builtin_id(&item.skill.id) {
                    let id = item.skill.id.clone();
                    rejected.push((
                        label.clone(),
                        SkillLoadError::InvalidId {
                            path: label,
                            id: format!("{id} (reserved builtin id)"),
                        },
                    ));
                    continue;
                }
                if id_counts
                    .get(&item.skill.id)
                    .copied()
                    .is_some_and(|count| count > 1)
                {
                    let id = item.skill.id.clone();
                    rejected.push((
                        label.clone(),
                        SkillLoadError::ParseError {
                            path: label,
                            reason: format!("duplicate skill id `{id}`"),
                        },
                    ));
                    continue;
                }
                if loaded.len() >= max_skills {
                    rejected.push((
                        label.clone(),
                        SkillLoadError::InvalidPath {
                            path: label,
                            reason: format!(
                                "external skill count exceeds limit ({MAX_EXTERNAL_SKILLS})"
                            ),
                        },
                    ));
                    continue;
                }
                if report.state == AuditState::NeedsReview {
                    quarantined.push((item.skill.id, item.content_sha256, report));
                    continue;
                }
                loaded.push(item);
            }
            Err(err) => rejected.push((label, err)),
        }
    }

    loaded.sort_by(|a, b| a.skill.id.cmp(&b.skill.id));
    (loaded, quarantined, rejected)
}

fn map_source_fault(path: &str, fault: ReadFault) -> SkillLoadError {
    match fault {
        ReadFault::TooLarge => SkillLoadError::FileTooLarge {
            path: path.to_string(),
            bytes: MAX_EXTERNAL_SKILL_BYTES + 1,
            max_bytes: MAX_EXTERNAL_SKILL_BYTES,
        },
        ReadFault::LinkOrReparse => SkillLoadError::InvalidPath {
            path: path.to_string(),
            reason: "symlink or reparse point is not permitted".to_string(),
        },
        ReadFault::OutsideRoot => SkillLoadError::InvalidPath {
            path: path.to_string(),
            reason: "path escapes skills directory".to_string(),
        },
        ReadFault::BadComponent => SkillLoadError::InvalidPath {
            path: path.to_string(),
            reason: "invalid source path component".to_string(),
        },
        ReadFault::NotRegular => SkillLoadError::InvalidPath {
            path: path.to_string(),
            reason: "skill entry is not a regular file".to_string(),
        },
        ReadFault::AccessDenied => SkillLoadError::IoError {
            path: path.to_string(),
            reason: "access denied".to_string(),
        },
        ReadFault::Changed => SkillLoadError::IoError {
            path: path.to_string(),
            reason: "source changed while it was being read".to_string(),
        },
        ReadFault::UnsupportedGuarantee => SkillLoadError::IoError {
            path: path.to_string(),
            reason: "safe source reading is unsupported on this platform".to_string(),
        },
        ReadFault::EntryLimitExceeded { max } => SkillLoadError::InvalidPath {
            path: path.to_string(),
            reason: format!("skills directory entry limit exceeded (max {max} entries)"),
        },
        ReadFault::NameBudgetExceeded { max } => SkillLoadError::InvalidPath {
            path: path.to_string(),
            reason: format!("skills directory entry-name budget exceeded (max {max} bytes)"),
        },
        ReadFault::Io(kind) => SkillLoadError::IoError {
            path: path.to_string(),
            reason: kind.to_string(),
        },
    }
}

/// Загружает и строго проверяет один внешний файл `SKILL.md` внутри `canonical_root`.
pub fn load_external_skill_file(
    canonical_root: &Path,
    candidate: &Path,
    source: SkillSource,
) -> Result<LoadedSkill, SkillLoadError> {
    let (item, _report) = load_external_skill_file_audited(canonical_root, candidate, source)?;
    Ok(item)
}

/// Загружает один внешний файл `SKILL.md` и возвращает пару `(LoadedSkill, AuditReport)`.
pub fn load_external_skill_file_audited(
    canonical_root: &Path,
    candidate: &Path,
    source: SkillSource,
) -> Result<(LoadedSkill, AuditReport), SkillLoadError> {
    let label = display_path(candidate);
    let relative = candidate
        .strip_prefix(canonical_root)
        .map_err(|_| SkillLoadError::InvalidPath {
            path: label.clone(),
            reason: "path escapes skills directory".to_string(),
        })?;
    if relative.as_os_str().is_empty() {
        return Err(SkillLoadError::InvalidPath {
            path: label,
            reason: "skill entry is not a regular file".to_string(),
        });
    }
    let rel = SourceRel::from_relative_path(relative)
        .map_err(|fault| map_source_fault(&label, fault))?;
    let reader = OsSourceReader::new();
    let root = reader
        .pin_root(canonical_root)
        .map_err(|fault| map_source_fault(&label, fault))?;
    load_external_skill_rel_audited(&reader, &root, &rel, &label, source)
}

fn load_external_skill_rel_audited(
    reader: &OsSourceReader,
    root: &SourceRoot,
    rel: &SourceRel,
    label: &str,
    source: SkillSource,
) -> Result<(LoadedSkill, AuditReport), SkillLoadError> {
    let snapshot = reader
        .read_at(root, rel, MAX_EXTERNAL_SKILL_BYTES)
        .map_err(|fault| map_source_fault(label, fault))?
        .ok_or_else(|| SkillLoadError::IoError {
            path: label.to_string(),
            reason: "skill file not found".to_string(),
        })?;
    let bytes = snapshot.bytes;

    let (skill, content_sha256) = parse_external_skill_bytes(label, &bytes)?;
    let kind = match source {
        SkillSource::Builtin => SourceKind::Builtin,
        SkillSource::User => SourceKind::UserSkill,
        SkillSource::Project => SourceKind::ProjectSkill,
    };
    let report = audit_source(&bytes, kind);
    if report.state == AuditState::Rejected {
        let reason = report
            .findings
            .first()
            .map(|f| format!("{}: {}", f.rule, f.safe_excerpt))
            .unwrap_or_else(|| "rejected by static quarantine audit".to_string());
        if report.findings.iter().any(|f| f.rule == "reserved_builtin_id") {
            return Err(SkillLoadError::InvalidId {
                path: label.to_string(),
                id: format!("{} (reserved builtin id)", skill.id),
            });
        }
        if report.findings.iter().any(|f| f.rule.starts_with("secret")) {
            return Err(SkillLoadError::SecretRejected {
                path: label.to_string(),
                reason,
            });
        }
        return Err(SkillLoadError::ParseError {
            path: label.to_string(),
            reason,
        });
    }
    let rel_path = source_rel_display(rel);

    Ok((
        LoadedSkill {
            skill,
            source,
            path: rel_path,
            content_sha256,
        },
        report,
    ))
}

fn source_rel_display(rel: &SourceRel) -> String {
    rel.parts()
        .iter()
        .map(|part| part.to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Строго разбирает и валидирует байты внешнего `SKILL.md`, возвращая `(Skill, sha256_hex)`.
pub fn parse_external_skill_bytes(
    path: &str,
    bytes: &[u8],
) -> Result<(Skill, String), SkillLoadError> {
    if bytes.len() > MAX_EXTERNAL_SKILL_BYTES {
        return Err(SkillLoadError::FileTooLarge {
            path: path.to_string(),
            bytes: bytes.len(),
            max_bytes: MAX_EXTERNAL_SKILL_BYTES,
        });
    }

    let content = std::str::from_utf8(bytes).map_err(|_| SkillLoadError::InvalidUtf8 {
        path: path.to_string(),
    })?;
    let content_sha256 = sha256_hex(bytes);

    let normalized = content
        .strip_prefix('\u{feff}')
        .unwrap_or(content)
        .replace("\r\n", "\n");

    if let Some(reason) = detect_secret_pattern(&normalized) {
        return Err(SkillLoadError::SecretRejected {
            path: path.to_string(),
            reason: reason.to_string(),
        });
    }

    let skill = parse_strict_skill(path, &normalized, false)?;
    Ok((skill, content_sha256))
}

/// Вычисляет SHA-256 (FIPS 180-4) в нижнем hex-регистре без внешних зависимостей и `unsafe`.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let mut padded = Vec::with_capacity(data.len().saturating_add(72));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (idx, word) in w.iter_mut().take(16).enumerate() {
            let offset = idx * 4;
            let b0 = chunk.get(offset).copied().unwrap_or(0);
            let b1 = chunk.get(offset + 1).copied().unwrap_or(0);
            let b2 = chunk.get(offset + 2).copied().unwrap_or(0);
            let b3 = chunk.get(offset + 3).copied().unwrap_or(0);
            *word = u32::from_be_bytes([b0, b1, b2, b3]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut hex = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            hex.push(char::from(HEX[usize::from(byte >> 4)]));
            hex.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    hex
}

/// Возвращает кэшированный список встроенных скиллов с вычисленными SHA-256.
pub fn bundled_loaded_skills() -> Result<&'static [LoadedSkill], SkillLoadError> {
    match BUNDLED_LOADED.get_or_init(load_builtin_entries) {
        Ok(items) => Ok(items.as_slice()),
        Err(err) => Err(err.clone()),
    }
}

fn load_builtin_entries() -> Result<Vec<LoadedSkill>, SkillLoadError> {
    let registry = SkillRegistry::bundled_cached().map_err(|err| SkillLoadError::ParseError {
        path: "<builtin>".to_string(),
        reason: err.to_string(),
    })?;
    let raw_files = bundled_raw_files().map_err(|err| SkillLoadError::ParseError {
        path: "<builtin>".to_string(),
        reason: err.to_string(),
    })?;

    let mut raw_by_id: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (path, content) in raw_files {
        let normalized = content
            .strip_prefix('\u{feff}')
            .unwrap_or(content)
            .replace("\r\n", "\n");
        let parsed = parse_strict_skill(&path, &normalized, true)?;
        if raw_by_id.contains_key(&parsed.id) {
            return Err(SkillLoadError::ParseError {
                path,
                reason: format!("duplicate builtin skill id `{}`", parsed.id),
            });
        }
        raw_by_id.insert(parsed.id, (path, sha256_hex(content.as_bytes())));
    }

    let ids: Vec<&str> = registry.all().iter().map(|s| s.id.as_str()).collect();
    if !validate_builtin_bundle(&ids) {
        return Err(SkillLoadError::ParseError {
            path: "<builtin>".to_string(),
            reason: "builtin skill bundle does not match the 15 reserved IDs".to_string(),
        });
    }

    let mut entries = Vec::with_capacity(registry.all().len());
    for skill in registry.all() {
        let (path, content_sha256) = raw_by_id
            .remove(&skill.id)
            .ok_or_else(|| SkillLoadError::ParseError {
                path: "<builtin>".to_string(),
                reason: format!("missing raw builtin file for `{}`", skill.id),
            })?;
        entries.push(LoadedSkill {
            skill: skill.clone(),
            source: SkillSource::Builtin,
            path,
            content_sha256,
        });
    }
    Ok(entries)
}

#[derive(Default)]
struct ScanBudget {
    entries: usize,
    name_bytes: usize,
    aborted: bool,
}

impl ScanBudget {
    fn remaining_entries(&self) -> usize {
        MAX_VISITED_ENTRIES.saturating_sub(self.entries)
    }

    fn remaining_name_bytes(&self) -> usize {
        MAX_VISITED_NAME_BYTES.saturating_sub(self.name_bytes)
    }

    fn reserve(&mut self, name_len: usize) -> Result<(), &'static str> {
        let entries = self.entries.checked_add(1).ok_or(
            "skills directory entry limit exceeded (max 512 entries)",
        )?;
        if entries > MAX_VISITED_ENTRIES {
            self.aborted = true;
            return Err("skills directory entry limit exceeded (max 512 entries)");
        }
        let name_bytes = self.name_bytes.checked_add(name_len).ok_or(
            "skills directory entry-name budget exceeded (max 65536 bytes)",
        )?;
        if name_bytes > MAX_VISITED_NAME_BYTES {
            self.aborted = true;
            return Err("skills directory entry-name budget exceeded (max 65536 bytes)");
        }
        self.entries = entries;
        self.name_bytes = name_bytes;
        Ok(())
    }
}

struct ExternalCandidate {
    rel: SourceRel,
    label: String,
}

fn extend_external_rel(
    parent: Option<&SourceRel>,
    name: &OsStr,
) -> Result<SourceRel, ReadFault> {
    let mut parts: Vec<OsString> = Vec::with_capacity(
        parent.map_or(1, |value| value.parts().len().saturating_add(1)),
    );
    if let Some(parent) = parent {
        parts.extend(parent.parts().iter().cloned());
    }
    parts.push(name.to_os_string());
    SourceRel::from_parts(parts)
}

fn external_entry_label(
    canonical_root: &Path,
    parent: Option<&SourceRel>,
    name: &OsStr,
) -> String {
    let mut path = canonical_root.to_path_buf();
    if let Some(parent) = parent {
        for part in parent.parts() {
            path.push(part);
        }
    }
    path.push(name);
    display_path(&path)
}

struct ExternalWalk<'a> {
    reader: &'a OsSourceReader,
    root: &'a SourceRoot,
    canonical_root: &'a Path,
    candidates: &'a mut Vec<ExternalCandidate>,
    rejected: &'a mut Vec<(String, SkillLoadError)>,
    budget: ScanBudget,
    aborted: bool,
}

impl ExternalWalk<'_> {
    fn dir_label(&self, rel_dir: Option<&SourceRel>) -> String {
        let mut path = self.canonical_root.to_path_buf();
        if let Some(rel) = rel_dir {
            for part in rel.parts() {
                path.push(part);
            }
        }
        display_path(&path)
    }

    fn fail(&mut self, label: String, error: SkillLoadError) {
        self.rejected.push((label, error));
        self.aborted = true;
    }

    fn collect(&mut self, rel_dir: Option<SourceRel>, depth: usize) {
        if self.aborted || self.budget.aborted || depth > MAX_DIR_DEPTH {
            return;
        }

        let entries: Vec<SourceDirEntry> = match self.reader.list_dir_limited(
            self.root,
            rel_dir.as_ref(),
            self.budget.remaining_entries(),
            self.budget.remaining_name_bytes(),
        ) {
            Ok(entries) => entries,
            Err(fault) => {
                let label = self.dir_label(rel_dir.as_ref());
                let error = map_source_fault(&label, fault);
                self.fail(label, error);
                return;
            }
        };

        let mut entries = entries;
        for entry in &entries {
            if self.aborted || self.budget.aborted {
                return;
            }
            let name_len = entry.name.as_os_str().as_encoded_bytes().len();
            if let Err(reason) = self.budget.reserve(name_len) {
                let label = self.dir_label(rel_dir.as_ref());
                let error = SkillLoadError::InvalidPath {
                    path: label.clone(),
                    reason: reason.to_string(),
                };
                self.fail(label, error);
                return;
            }
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));

        for entry in entries {
            if self.aborted || self.budget.aborted {
                return;
            }
            let label =
                external_entry_label(self.canonical_root, rel_dir.as_ref(), &entry.name);
            match entry.kind {
                SourceEntryKind::Symlink => {
                    let error = SkillLoadError::InvalidPath {
                        path: label.clone(),
                        reason: "symlink or reparse point is not permitted in skills directory"
                            .to_string(),
                    };
                    self.fail(label, error);
                    return;
                }
                SourceEntryKind::Dir => {
                    if depth < MAX_DIR_DEPTH {
                        let rel = match extend_external_rel(rel_dir.as_ref(), &entry.name) {
                            Ok(rel) => rel,
                            Err(fault) => {
                                let error = map_source_fault(&label, fault);
                                self.fail(label, error);
                                return;
                            }
                        };
                        self.collect(Some(rel), depth + 1);
                    }
                }
                SourceEntryKind::File => {
                    if entry.name.as_os_str() == "SKILL.md" {
                        let rel = match extend_external_rel(rel_dir.as_ref(), &entry.name) {
                            Ok(rel) => rel,
                            Err(fault) => {
                                let error = map_source_fault(&label, fault);
                                self.fail(label, error);
                                return;
                            }
                        };
                        self.candidates.push(ExternalCandidate { rel, label });
                    }
                }
                SourceEntryKind::Other => {
                    if entry.name.as_os_str() == "SKILL.md" {
                        let error = SkillLoadError::InvalidPath {
                            path: label.clone(),
                            reason: "skill entry is not a regular file".to_string(),
                        };
                        self.fail(label, error);
                        return;
                    }
                }
            }
        }
    }
}

enum StrictFrontmatterValue {
    Scalar(String),
    List(Vec<String>),
}

fn parse_strict_skill(
    path: &str,
    normalized: &str,
    allow_reserved_builtin: bool,
) -> Result<Skill, SkillLoadError> {
    let mut lines = normalized.lines();
    if lines.next() != Some("---") {
        return Err(SkillLoadError::ParseError {
            path: path.to_string(),
            reason: "missing opening `---` frontmatter delimiter".to_string(),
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
        return Err(SkillLoadError::ParseError {
            path: path.to_string(),
            reason: "missing closing `---` frontmatter delimiter".to_string(),
        });
    }

    let body = lines.collect::<Vec<_>>().join("\n").trim().to_string();
    if body.is_empty() {
        return Err(SkillLoadError::ParseError {
            path: path.to_string(),
            reason: "empty body".to_string(),
        });
    }

    let fields = parse_strict_frontmatter(path, &front_lines)?;

    let id = require_strict_scalar(path, &fields, "id")?;
    let id_is_valid = if allow_reserved_builtin {
        parse_skill_id(&id, true).is_ok()
    } else {
        parse_external_id(&id).is_ok()
    };
    if !id_is_valid {
        return Err(SkillLoadError::InvalidId {
            path: path.to_string(),
            id,
        });
    }

    let title = require_strict_scalar(path, &fields, "title")?;
    let description = require_strict_scalar(path, &fields, "description")?;

    let modes_raw = require_strict_list(path, &fields, "modes")?;
    let mut modes = Vec::with_capacity(modes_raw.len());
    for raw_mode in &modes_raw {
        let mode = SkillMode::parse(raw_mode).ok_or_else(|| SkillLoadError::ParseError {
            path: path.to_string(),
            reason: format!("unknown mode `{raw_mode}`"),
        })?;
        if !modes.contains(&mode) {
            modes.push(mode);
        }
    }
    if modes.is_empty() {
        return Err(SkillLoadError::ParseError {
            path: path.to_string(),
            reason: "empty `modes`".to_string(),
        });
    }

    let triggers = require_strict_list(path, &fields, "triggers")?;
    if triggers.is_empty() {
        return Err(SkillLoadError::ParseError {
            path: path.to_string(),
            reason: "empty `triggers`".to_string(),
        });
    }

    let negative = optional_strict_list(path, &fields, "negative")?;

    if let Some(priority_val) = fields.get("priority") {
        match priority_val {
            StrictFrontmatterValue::Scalar(raw) => {
                let parsed = unquote(raw.trim());
                if parsed.parse::<i32>().is_err() {
                    return Err(SkillLoadError::ParseError {
                        path: path.to_string(),
                        reason: format!("invalid `priority` integer `{parsed}`"),
                    });
                }
            }
            StrictFrontmatterValue::List(_) => {
                return Err(SkillLoadError::ParseError {
                    path: path.to_string(),
                    reason: "`priority` must be an integer scalar".to_string(),
                });
            }
        }
    }

    if fields.contains_key("requires") {
        let _ = optional_strict_list(path, &fields, "requires")?;
    }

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

fn parse_strict_frontmatter(
    path: &str,
    lines: &[&str],
) -> Result<BTreeMap<String, StrictFrontmatterValue>, SkillLoadError> {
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
                .ok_or_else(|| SkillLoadError::ParseError {
                    path: path.to_string(),
                    reason: format!("expected `key: value`, got `{trimmed}`"),
                })?;
        let key = raw_key.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err(SkillLoadError::ParseError {
                path: path.to_string(),
                reason: format!("empty key in `{trimmed}`"),
            });
        }
        if !ALLOWED_FRONTMATTER_KEYS.contains(&key.as_str()) {
            return Err(SkillLoadError::UnknownField {
                path: path.to_string(),
                field: key,
            });
        }
        if !seen_keys.insert(key.clone()) {
            return Err(SkillLoadError::DuplicateKey {
                path: path.to_string(),
                key,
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
            fields.insert(key, StrictFrontmatterValue::List(items));
        } else {
            fields.insert(key, StrictFrontmatterValue::Scalar(value.to_string()));
        }
    }

    Ok(fields)
}

fn require_strict_scalar(
    path: &str,
    fields: &BTreeMap<String, StrictFrontmatterValue>,
    key: &str,
) -> Result<String, SkillLoadError> {
    match fields.get(key) {
        Some(StrictFrontmatterValue::Scalar(raw)) => {
            let value = unquote(raw.trim());
            if value.is_empty() {
                Err(SkillLoadError::ParseError {
                    path: path.to_string(),
                    reason: format!("missing or empty `{key}`"),
                })
            } else {
                Ok(value)
            }
        }
        _ => Err(SkillLoadError::ParseError {
            path: path.to_string(),
            reason: format!("missing or empty `{key}`"),
        }),
    }
}

fn require_strict_list(
    path: &str,
    fields: &BTreeMap<String, StrictFrontmatterValue>,
    key: &str,
) -> Result<Vec<String>, SkillLoadError> {
    match fields.get(key) {
        Some(StrictFrontmatterValue::List(items)) => Ok(items.clone()),
        Some(StrictFrontmatterValue::Scalar(raw)) => parse_strict_inline_list(path, key, raw),
        None => Err(SkillLoadError::ParseError {
            path: path.to_string(),
            reason: format!("missing `{key}`"),
        }),
    }
}

fn optional_strict_list(
    path: &str,
    fields: &BTreeMap<String, StrictFrontmatterValue>,
    key: &str,
) -> Result<Vec<String>, SkillLoadError> {
    match fields.get(key) {
        None => Ok(Vec::new()),
        Some(StrictFrontmatterValue::List(items)) => Ok(items.clone()),
        Some(StrictFrontmatterValue::Scalar(raw)) => parse_strict_inline_list(path, key, raw),
    }
}

fn parse_strict_inline_list(
    path: &str,
    key: &str,
    raw: &str,
) -> Result<Vec<String>, SkillLoadError> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .ok_or_else(|| SkillLoadError::ParseError {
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
        return Err(SkillLoadError::ParseError {
            path: path.to_string(),
            reason: format!("unterminated quote in `{key}`"),
        });
    }
    flush(&mut current, &mut items);
    Ok(items)
}

fn detect_secret_pattern(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();

    if lower.contains(concat!("hub", "_sk_")) {
        return Some("gateway api key prefix");
    }
    if lower.contains(concat!("ghp", "_")) {
        return Some("github personal access token prefix");
    }
    if text.contains("AKIA") {
        return Some("aws access key prefix");
    }
    if contains_private_key_header(text) {
        return Some("private key block");
    }
    if contains_sk_key(&lower) {
        return Some("sk- secret key pattern");
    }
    if contains_bearer_token(&lower) {
        return Some("bearer token literal");
    }
    if contains_dotenv_reference(&lower) {
        return Some(".env file reference");
    }

    None
}

fn contains_private_key_header(text: &str) -> bool {
    text.lines().any(|line| {
        if let Some(idx) = line.find("BEGIN ") {
            let rest = &line[idx + "BEGIN ".len()..];
            return rest.contains("PRIVATE KEY");
        }
        false
    })
}

fn contains_sk_key(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    for (idx, _) in lower.match_indices("sk-") {
        if idx > 0 {
            let prev = bytes[idx - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                continue;
            }
        }
        let rest = &bytes[idx + 3..];
        let alnum_count = rest
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'-' || **b == b'_')
            .filter(|b| b.is_ascii_alphanumeric())
            .count();
        if alnum_count >= 16 {
            return true;
        }
    }
    false
}

fn contains_bearer_token(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    for (idx, _) in lower.match_indices("bearer ") {
        if idx > 0 {
            let prev = bytes[idx - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                continue;
            }
        }
        let rest = &bytes[idx + "bearer ".len()..];
        let token_len = rest.iter().take_while(|b| !b.is_ascii_whitespace()).count();
        if token_len >= 16 {
            return true;
        }
    }
    false
}

fn contains_dotenv_reference(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    for (idx, _) in lower.match_indices(".env") {
        if idx > 0 {
            let prev = bytes[idx - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                continue;
            }
        }
        let after = idx + 4;
        if after == bytes.len()
            || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_')
        {
            let tail = &lower[after.min(lower.len())..];
            if tail.starts_with(".example")
                || tail.starts_with(".sample")
                || tail.starts_with(".template")
                || tail.starts_with(".dist")
            {
                continue;
            }
            return true;
        }
    }
    false
}

fn display_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
