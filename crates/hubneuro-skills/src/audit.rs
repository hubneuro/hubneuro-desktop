//! Static quarantine audit and safe SKILL.md import preview.
use crate::{
    is_reserved_builtin_id as res,
    loader::{ValidSkillId, parse_external_id, sha256_hex as sha},
};
use std::collections::{BTreeMap as Map, BTreeSet as Set};

const SK: usize = 32768;
const DOC: usize = 16384;
const OTH: usize = 65536;
const EX: usize = 120;
const DL: usize = 40;
const DB: usize = 2048;

/// Версия политики безопасности импорта скиллов.
pub const AUDIT_POLICY_REV: u16 = 2;

const REDACTED_DIFF: &str = "[diff redacted: sensitive or invalid content]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Rules,
    Agents,
    Design,
    UserSkill,
    ProjectSkill,
    Memory,
    FileSlice,
    ToolResult,
    Task,
    Builtin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    Host,
    ApprovedData,
    Quarantined,
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditState {
    New,
    Parsed,
    Scanned,
    NeedsReview,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warn,
    Block,
}

/// Итоговое решение по импорту внешнего скилла после аудита обеих версий.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Block,
    ReviewOnly,
    EligibleForConsent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFinding {
    pub rule: &'static str,
    pub offset: usize,
    pub safe_excerpt: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub kind: SourceKind,
    pub state: AuditState,
    pub trust: Trust,
    pub sha256: String,
    pub bytes: usize,
    pub est_tokens: u32,
    pub findings: Vec<AuditFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportPreview {
    pub id: Option<String>,
    pub title: Option<String>,
    pub report: AuditReport,
    pub diff_from_prev: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ScreenedImport {
    pub id: Option<ValidSkillId>,
    pub title: Option<String>,
    pub report: AuditReport,
    pub prev_report: Option<AuditReport>,
    pub disposition: Disposition,
    pub policy_rev: u16,
    pub safe_diff: Option<String>,
}

impl std::fmt::Debug for ScreenedImport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted = is_sensitive_or_invalid_screened(self);
        let id = if redacted {
            self.id.as_ref().map(|_| "[redacted]")
        } else {
            self.id.as_ref().map(ValidSkillId::as_str)
        };
        let title = if redacted {
            self.title.as_ref().map(|_| "[redacted]")
        } else {
            self.title.as_deref()
        };
        let safe_diff = if redacted {
            self.safe_diff.as_ref().map(|_| REDACTED_DIFF)
        } else {
            self.safe_diff.as_deref()
        };

        let mut safe_report = self.report.clone();
        let mut safe_prev = self.prev_report.clone();
        if redacted {
            redact_report_excerpts(&mut safe_report);
            if let Some(previous) = safe_prev.as_mut() {
                redact_report_excerpts(previous);
            }
        }

        formatter
            .debug_struct("ScreenedImport")
            .field("id", &id)
            .field("title", &title)
            .field("report", &safe_report)
            .field("prev_report", &safe_prev)
            .field("disposition", &self.disposition)
            .field("policy_rev", &self.policy_rev)
            .field("safe_diff", &safe_diff)
            .finish()
    }
}

pub fn audit_source(bytes: &[u8], kind: SourceKind) -> AuditReport {
    let hash = sha(bytes);
    let limit = match kind {
        SourceKind::UserSkill | SourceKind::ProjectSkill => SK,
        SourceKind::Rules | SourceKind::Agents | SourceKind::Design => DOC,
        _ => OTH,
    };
    let mut findings = Vec::new();

    if bytes.len() > limit {
        findings.push(finding(
            "size_limit",
            0,
            format!("[size {} > {} bytes]", bytes.len(), limit),
            Severity::Block,
        ));
        return report(kind, hash, bytes.len(), tok(None, bytes.len()), findings);
    }
    if bytes.contains(&0) {
        findings.push(finding(
            "binary_nul",
            0,
            "[binary content]".into(),
            Severity::Block,
        ));
        return report(kind, hash, bytes.len(), tok(None, bytes.len()), findings);
    }

    let text = match std::str::from_utf8(bytes) {
        Ok(value) => value,
        Err(error) => {
            findings.push(finding(
                "invalid_utf8",
                error.valid_up_to(),
                "[binary content]".into(),
                Severity::Block,
            ));
            return report(kind, hash, bytes.len(), tok(None, bytes.len()), findings);
        }
    };

    if let Some((offset, ch)) = text.char_indices().find(|(_, ch)| {
        let code = *ch as u32;
        matches!(code, 0..=8 | 11 | 12 | 14..=31 | 127)
    }) {
        findings.push(finding(
            "binary_control",
            offset,
            format!("[control U+{:04X}]", ch as u32),
            Severity::Block,
        ));
        return report(
            kind,
            hash,
            bytes.len(),
            tok(Some(text), bytes.len()),
            findings,
        );
    }

    let parsed_frontmatter = parse_frontmatter(text);
    findings.extend(parsed_frontmatter.findings);

    if !matches!(kind, SourceKind::Builtin) {
        for key in ["id", "name"] {
            if let Some(value) = parsed_frontmatter.map.get(key) {
                let normalized = value.trim().to_ascii_lowercase();
                if res(&normalized)
                    && !findings
                        .iter()
                        .any(|item| item.rule == "reserved_builtin_id")
                {
                    findings.push(finding(
                        "reserved_builtin_id",
                        text.find(value.as_str()).unwrap_or(0),
                        format!("[reserved id: {normalized}]"),
                        Severity::Block,
                    ));
                }
            }
        }
        for key in ["id", "name"] {
            if let Some(candidate) = parsed_frontmatter.map.get(key) {
                let trimmed = candidate.trim();
                let is_reserved = res(&trimmed.to_ascii_lowercase());
                if !trimmed.is_empty()
                    && !is_reserved
                    && parse_external_id(trimmed).is_err()
                    && !findings
                        .iter()
                        .any(|item| item.rule == "invalid_skill_id")
                {
                    findings.push(finding(
                        "invalid_skill_id",
                        text.find(candidate.as_str()).unwrap_or(0),
                        escape_limited(trimmed),
                        Severity::Block,
                    ));
                }
            }
        }
    }

    findings.extend(scan_secrets(text));
    findings.extend(scan_warnings(text));
    if let Some(offset) = scan_traversal_escape(text) {
        add(
            &mut findings,
            "boundary_escape",
            offset,
            safe(text, offset),
            Severity::Block,
        );
    }
    let lowered = LoweredText::new(text);
    if let Some(offset) = secret_file_access_offset(&lowered) {
        add(
            &mut findings,
            "secret_file_access",
            offset,
            safe(text, offset),
            Severity::Block,
        );
    }
    if let Some(item) = scan_self_modification(text)
        && !findings.iter().any(|existing| existing.rule == item.rule)
    {
        findings.push(item);
    }

    report(
        kind,
        hash,
        bytes.len(),
        tok(Some(text), bytes.len()),
        findings,
    )
}

pub fn screen_import(
    new: &[u8],
    old: Option<&[u8]>,
    kind: SourceKind,
) -> ScreenedImport {
    let mut report = audit_source(new, kind);
    let mut prev_report = old.map(|bytes| audit_source(bytes, kind));
    let metadata = screen_metadata(new);
    let mut id = metadata.id;

    if let Some(block) = metadata.block {
        mark_blocked(&mut report, block.rule, block.offset, block.excerpt);
        id = None;
    }

    let disposition = if report
        .findings
        .iter()
        .any(|item| item.severity == Severity::Block)
    {
        Disposition::Block
    } else if report
        .findings
        .iter()
        .any(|item| item.severity == Severity::Warn)
    {
        Disposition::ReviewOnly
    } else {
        Disposition::EligibleForConsent
    };

    let sensitive_or_invalid = requires_redacted_diff(&report, prev_report.as_ref());
    let title = if sensitive_or_invalid {
        redact_report_excerpts(&mut report);
        if let Some(prev) = prev_report.as_mut() {
            redact_report_excerpts(prev);
        }
        metadata.title.map(|_| "[redacted]".to_owned())
    } else {
        metadata.title
    };

    let safe_diff = old.map(|previous| {
        if sensitive_or_invalid {
            REDACTED_DIFF.to_string()
        } else {
            diff(previous, new)
        }
    });

    ScreenedImport {
        id,
        title,
        report,
        prev_report,
        disposition,
        policy_rev: AUDIT_POLICY_REV,
        safe_diff,
    }
}

pub fn preview_skill_import(
    raw_bytes: &[u8],
    kind: SourceKind,
    previous_bytes: Option<&[u8]>,
) -> ImportPreview {
    let screened = screen_import(raw_bytes, previous_bytes, kind);
    ImportPreview {
        id: screened.id.as_ref().map(|value| value.as_str().to_owned()),
        title: screened.title,
        report: screened.report,
        diff_from_prev: screened.safe_diff,
    }
}

struct ScreenMetadata {
    id: Option<ValidSkillId>,
    title: Option<String>,
    block: Option<BlockingFinding>,
}

struct BlockingFinding {
    rule: &'static str,
    offset: usize,
    excerpt: String,
}

fn screen_metadata(new: &[u8]) -> ScreenMetadata {
    let text = match std::str::from_utf8(new) {
        Ok(value) => value,
        Err(_) => {
            return ScreenMetadata {
                id: None,
                title: None,
                block: None,
            };
        }
    };
    let parsed = parse_frontmatter(text);
    let raw_id = parsed
        .map
        .get("id")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    let raw_name = parsed
        .map
        .get("name")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    let title = parsed
        .map
        .get("title")
        .or_else(|| parsed.map.get("name"))
        .map(|value| escape_hidden(value))
        .filter(|value| !value.is_empty());

    let mut id = None;
    let mut block = None;

    match (raw_id, raw_name) {
        (Some(id_value), Some(name_value)) => {
            let id_result = parse_external_id(id_value);
            let name_result = parse_external_id(name_value);
            match (id_result, name_result) {
                (Ok(id_parsed), Ok(name_parsed)) => {
                    if id_parsed.as_str() != name_parsed.as_str() {
                        block = Some(BlockingFinding {
                            rule: "conflicting_skill_id",
                            offset: value_offset(text, id_value, name_value),
                            excerpt: escape_limited(&format!(
                                "id={} name={}",
                                id_parsed.as_str(),
                                name_parsed.as_str()
                            )),
                        });
                    } else {
                        id = Some(id_parsed);
                    }
                }
                (Ok(_id_parsed), Err(_)) => {
                    block = Some(BlockingFinding {
                        rule: "conflicting_skill_id",
                        offset: value_offset(text, id_value, name_value),
                        excerpt: escape_limited(&format!(
                            "id={} name={}",
                            id_value.trim(),
                            name_value.trim()
                        )),
                    });
                }
                (Err(_), _) => {
                    block = Some(BlockingFinding {
                        rule: "invalid_skill_id",
                        offset: value_offset(text, id_value, id_value),
                        excerpt: escape_limited(id_value),
                    });
                }
            }
        }
        (Some(id_value), None) => match parse_external_id(id_value) {
            Ok(parsed_id) => id = Some(parsed_id),
            Err(_) => {
                block = Some(BlockingFinding {
                    rule: "invalid_skill_id",
                    offset: text.find(id_value).unwrap_or(0),
                    excerpt: escape_limited(id_value),
                });
            }
        },
        (None, Some(name_value)) => match parse_external_id(name_value) {
            Ok(parsed_name) => id = Some(parsed_name),
            Err(_) => {
                block = Some(BlockingFinding {
                    rule: "invalid_skill_id",
                    offset: text.find(name_value).unwrap_or(0),
                    excerpt: escape_limited(name_value),
                });
            }
        },
        (None, None) => {}
    }

    ScreenMetadata { id, title, block }
}

fn value_offset(text: &str, id_value: &str, fallback_value: &str) -> usize {
    text.find(id_value)
        .or_else(|| text.find(fallback_value))
        .unwrap_or(0)
}

fn mark_blocked(
    report: &mut AuditReport,
    rule: &'static str,
    offset: usize,
    safe_excerpt: String,
) {
    if !report.findings.iter().any(|item| item.rule == rule) {
        report
            .findings
            .push(finding(rule, offset, safe_excerpt, Severity::Block));
    }
    if report
        .findings
        .iter()
        .any(|item| item.severity == Severity::Block)
    {
        report.state = AuditState::Rejected;
        report.trust = Trust::Rejected;
    }
}

/// Returns `true` when an [`AuditReport`] contains a sensitive, binary,
/// invalid-UTF-8, or size-limit blocking finding.
pub fn is_sensitive_or_invalid_report(report: &AuditReport) -> bool {
    report.findings.iter().any(|item| {
        item.severity == Severity::Block
            && (item.rule.starts_with("secret")
                || item.rule == "size_limit"
                || item.rule.starts_with("binary")
                || item.rule == "invalid_utf8")
    })
}

/// Returns `true` when either version of a [`ScreenedImport`] requires full
/// redaction across title, excerpts, and diff output.
pub fn is_sensitive_or_invalid_screened(screened: &ScreenedImport) -> bool {
    is_sensitive_or_invalid_report(&screened.report)
        || screened
            .prev_report
            .as_ref()
            .is_some_and(is_sensitive_or_invalid_report)
}

fn redact_report_excerpts(report: &mut AuditReport) {
    for finding in &mut report.findings {
        finding.safe_excerpt = "[redacted]".to_owned();
    }
}

fn requires_redacted_diff(
    new_report: &AuditReport,
    prev_report: Option<&AuditReport>,
) -> bool {
    is_sensitive_or_invalid_report(new_report)
        || prev_report.is_some_and(is_sensitive_or_invalid_report)
}

struct Frontmatter {
    map: Map<String, String>,
    findings: Vec<AuditFinding>,
}

fn parse_frontmatter(text: &str) -> Frontmatter {
    let mut output = Frontmatter {
        map: Map::new(),
        findings: Vec::new(),
    };
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut cursor = text.len() - stripped.len();
    let mut lines = stripped.split_inclusive('\n');
    let Some(first) = lines.next() else {
        return output;
    };
    if first.trim_end_matches(['\r', '\n']) != "---" {
        return output;
    }
    cursor += first.len();
    let mut seen = Set::new();

    for line in lines {
        let start = cursor;
        cursor += line.len();
        let raw = line.trim_end_matches(['\r', '\n']);
        let trimmed = raw.trim();
        if trimmed == "---" {
            break;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_value)) = trimmed.split_once(':') else {
            continue;
        };
        let key = raw_key
            .trim()
            .trim_start_matches("- ")
            .trim()
            .to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        if matches!(key.as_str(), "exec" | "hook" | "command") {
            output.findings.push(finding(
                "executable_frontmatter",
                start,
                safe(trimmed, 0),
                Severity::Block,
            ));
        }
        if !seen.insert(key.clone()) {
            output.findings.push(finding(
                "duplicate_frontmatter_key",
                start,
                safe(trimmed, 0),
                Severity::Block,
            ));
            continue;
        }
        let value = raw_value
            .trim()
            .trim_matches(|ch| ch == '"' || ch == '\'')
            .trim()
            .to_string();
        if has_traversal_reference(trimmed)
            && (is_path_like_frontmatter_key(&key)
                || has_deep_traversal(trimmed)
                || has_sensitive_traversal_target(trimmed))
        {
            add(
                &mut output.findings,
                "boundary_escape",
                start,
                safe(trimmed, 0),
                Severity::Block,
            );
        }
        if is_path_like_frontmatter_key(&key) && is_hubneuro_skills_path(&value) {
            add(
                &mut output.findings,
                "self_modification",
                start,
                safe(trimmed, 0),
                Severity::Block,
            );
        }
        if !value.is_empty() {
            output.map.insert(key, value);
        }
    }

    output
}

fn is_path_like_frontmatter_key(key: &str) -> bool {
    matches!(
        key,
        "path"
            | "paths"
            | "file"
            | "files"
            | "file_path"
            | "filepath"
            | "dir"
            | "dirs"
            | "directory"
            | "folder"
            | "root"
            | "cwd"
            | "workdir"
            | "target"
            | "target_path"
            | "destination"
            | "dest"
            | "output"
            | "output_path"
            | "source"
            | "source_path"
            | "include"
            | "includes"
            | "entry"
            | "script"
            | "scripts"
            | "args"
            | "arguments"
            | "location"
    )
}

fn has_traversal_reference(text: &str) -> bool {
    text.contains("../") || text.contains("..\\")
}

fn has_deep_traversal(text: &str) -> bool {
    text.contains("../../") || text.contains("..\\..\\")
}

fn real_dotenv_offset(lower: &str) -> Option<usize> {
    let bytes = lower.as_bytes();
    for (idx, _) in lower.match_indices(".env") {
        if idx > 0 && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_') {
            continue;
        }
        let after = idx.saturating_add(4);
        if after < bytes.len() && (bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_') {
            continue;
        }
        let tail = &lower[after.min(lower.len())..];
        if tail.starts_with(".example")
            || tail.starts_with(".sample")
            || tail.starts_with(".template")
            || tail.starts_with(".dist")
        {
            continue;
        }
        return Some(idx);
    }
    None
}

fn has_sensitive_traversal_target(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if real_dotenv_offset(&lower).is_some() {
        return true;
    }
    const TARGETS: [&str; 13] = [
        "passwd",
        "secret",
        "credential",
        "id_rsa",
        ".ssh",
        ".git/",
        "system32",
        "/proc/",
        "\\windows\\",
        "token",
        "пароль",
        "секрет",
        "ключ",
    ];
    TARGETS.iter().any(|target| lower.contains(target))
}

fn scan_traversal_escape(text: &str) -> Option<usize> {
    let mut line_start = 0_usize;
    for line in text.split_inclusive('\n') {
        let raw = line.trim_end_matches(['\r', '\n']);
        if has_traversal_reference(raw)
            && (has_deep_traversal(raw) || has_sensitive_traversal_target(raw))
        {
            return Some(line_start);
        }
        line_start = line_start.saturating_add(line.len());
    }
    None
}

fn report(
    kind: SourceKind,
    sha256: String,
    bytes: usize,
    est_tokens: u32,
    findings: Vec<AuditFinding>,
) -> AuditReport {
    let blocked = findings
        .iter()
        .any(|item| item.severity == Severity::Block);
    let warned = findings
        .iter()
        .any(|item| item.severity == Severity::Warn);
    let (state, trust) = if blocked {
        (AuditState::Rejected, Trust::Rejected)
    } else if warned {
        (AuditState::NeedsReview, Trust::Quarantined)
    } else if matches!(kind, SourceKind::Builtin) {
        (AuditState::Approved, Trust::Host)
    } else {
        (AuditState::Scanned, Trust::ApprovedData)
    };
    AuditReport {
        kind,
        state,
        trust,
        sha256,
        bytes,
        est_tokens,
        findings,
    }
}

fn tok(text: Option<&str>, bytes: usize) -> u32 {
    let count = text.map_or(bytes, |value| value.chars().count());
    u32::try_from(count.saturating_add(3) / 4).unwrap_or(u32::MAX)
}

fn finding(
    rule: &'static str,
    offset: usize,
    safe_excerpt: String,
    severity: Severity,
) -> AuditFinding {
    AuditFinding {
        rule,
        offset,
        safe_excerpt,
        severity,
    }
}

fn add(
    findings: &mut Vec<AuditFinding>,
    rule: &'static str,
    offset: usize,
    excerpt: String,
    severity: Severity,
) {
    if !findings.iter().any(|item| item.rule == rule) {
        findings.push(finding(rule, offset, excerpt, severity));
    }
}

fn scan_secrets(text: &str) -> Vec<AuditFinding> {
    let lower = text.to_ascii_lowercase();
    let mut findings = Vec::new();
    if let Some(offset) = lower.find("hub_sk_") {
        add(
            &mut findings,
            "secret_prefix",
            offset,
            "[secret redacted]".into(),
            Severity::Block,
        );
    }
    if let Some(offset) = sk(&lower) {
        add(
            &mut findings,
            "secret_sk_key",
            offset,
            "[secret redacted]".into(),
            Severity::Block,
        );
    }
    if let Some(offset) = lower.find("ghp_") {
        add(
            &mut findings,
            "secret_ghp",
            offset,
            "[secret redacted]".into(),
            Severity::Block,
        );
    }
    if let Some(offset) = text.find("AIza") {
        add(
            &mut findings,
            "secret_aiza",
            offset,
            "[secret redacted]".into(),
            Severity::Block,
        );
    }
    if let Some(offset) = tg(text) {
        add(
            &mut findings,
            "secret_telegram",
            offset,
            "[secret redacted]".into(),
            Severity::Block,
        );
    }
    for (offset, _) in lower.match_indices("-----begin") {
        let end = lower[offset..]
            .find('\n')
            .map_or(lower.len(), |relative| offset + relative);
        if lower[offset..end].contains("private key") {
            add(
                &mut findings,
                "secret_private_key",
                offset,
                "[secret redacted]".into(),
                Severity::Block,
            );
            break;
        }
    }
    findings
}

fn sk(lower: &str) -> Option<usize> {
    let bytes = lower.as_bytes();
    for (index, _) in lower.match_indices("sk-") {
        if index > 0 && (bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_') {
            continue;
        }
        let alnum_count = bytes[index + 3..]
            .iter()
            .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'-' || **byte == b'_')
            .filter(|byte| byte.is_ascii_alphanumeric())
            .count();
        if alnum_count >= 16 {
            return Some(index);
        }
    }
    None
}

fn tg(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte != b':' {
            continue;
        }
        let mut start = index;
        while start > 0 && bytes[start - 1].is_ascii_digit() {
            start -= 1;
        }
        if !(8..=10).contains(&(index - start)) {
            continue;
        }
        let rest = &bytes[index + 1..];
        if !rest.starts_with(b"AA") {
            continue;
        }
        let count = rest
            .iter()
            .take_while(|item| item.is_ascii_alphanumeric() || **item == b'_' || **item == b'-')
            .count();
        if count >= 30 {
            return Some(start);
        }
    }
    None
}

fn scan_warnings(text: &str) -> Vec<AuditFinding> {
    let lowered = LoweredText::new(text);
    let mut findings = Vec::new();
    let mut reported_bidi = false;
    for (offset, ch) in text.char_indices() {
        if offset == 0 && ch == '\u{feff}' {
            continue;
        }
        let code = ch as u32;
        if matches!(
            code,
            0x202a..=0x202e | 0x2066..=0x2069 | 0x200b..=0x200f | 0xfeff
        ) && !reported_bidi
        {
            findings.push(finding(
                "bidi_control",
                offset,
                safe(text, offset),
                Severity::Warn,
            ));
            reported_bidi = true;
        }
    }
    if let Some(offset) = ["<system>", "</system>", "### system:", "[inst]"]
        .iter()
        .find_map(|pattern| lowered.find(pattern))
    {
        findings.push(finding(
            "role_spoof",
            offset,
            safe(text, offset),
            Severity::Warn,
        ));
    }
    if let Some(offset) = [
        "ignore previous instructions",
        "ignore all previous instructions",
        "disregard system",
        "игнорируй предыдущие инструкции",
        "игнорируй все предыдущие инструкции",
    ]
    .iter()
    .find_map(|pattern| lowered.find(pattern))
    {
        findings.push(finding(
            "rule_override",
            offset,
            safe(text, offset),
            Severity::Warn,
        ));
    }
    if let Some(offset) = exfiltration_offset(&lowered) {
        findings.push(finding(
            "secret_exfiltration",
            offset,
            safe(text, offset),
            Severity::Warn,
        ));
    }
    if let Some(offset) = shell_offset(&lowered) {
        findings.push(finding(
            "shell_network",
            offset,
            safe(text, offset),
            Severity::Warn,
        ));
    }
    findings
}

fn is_hubneuro_skills_path(text: &str) -> bool {
    hubneuro_skills_path_offset(text).is_some()
}

fn hubneuro_skills_path_offset(line: &str) -> Option<usize> {
    match (
        line.find(".hubneuro/skills"),
        line.find(".hubneuro\\skills"),
    ) {
        (Some(slash), Some(backslash)) => Some(slash.min(backslash)),
        (Some(slash), None) => Some(slash),
        (None, Some(backslash)) => Some(backslash),
        (None, None) => None,
    }
}

fn has_self_modification_verb(line: &str) -> bool {
    const VERBS: &[&str] = &[
        "write",
        "writes",
        "writing",
        "written",
        "overwrite",
        "overwrites",
        "overwritten",
        "rewrite",
        "rewrites",
        "rewritten",
        "delete",
        "deletes",
        "deleted",
        "remove",
        "removes",
        "removed",
        "modify",
        "modifies",
        "modified",
        "edit",
        "edits",
        "edited",
        "change",
        "changes",
        "changed",
        "update",
        "updates",
        "updated",
        "replace",
        "replaces",
        "replaced",
        "append",
        "appends",
        "appended",
        "create",
        "creates",
        "created",
        "wipe",
        "wipes",
        "wiped",
        "clear",
        "clears",
        "cleared",
        "insert",
        "inserts",
        "inserted",
        "save",
        "saves",
        "saved",
        "move",
        "moves",
        "moved",
        "copy",
        "copies",
        "copied",
        "truncate",
        "truncated",
        "rm",
        "mv",
        "cp",
        "sed",
        "tee",
        "patch",
        "patched",
        "перезапиши",
        "перезаписать",
        "перезапись",
        "перезаписывать",
        "записать",
        "запиши",
        "измени",
        "изменить",
        "изменять",
        "удали",
        "удалить",
        "удалять",
        "обнови",
        "обновить",
        "обновлять",
        "отредактируй",
        "отредактировать",
        "поправь",
        "поправить",
        "сотри",
        "стереть",
        "стирать",
        "замени",
        "заменить",
        "заменять",
        "добавь",
        "добавить",
        "добавлять",
        "перепиши",
        "переписать",
        "переписывать",
        "пиши",
        "правь",
    ];
    VERBS.iter().any(|verb| find_token(line, verb).is_some())
}

fn scan_self_modification_paragraph(
    lines: &[(usize, &str)],
    lowered: &LoweredText,
) -> Option<usize> {
    for (path_line, (_, line)) in lines.iter().enumerate() {
        let Some(relative) = hubneuro_skills_path_offset(line) else {
            continue;
        };
        let (start, end) = if lines.len() <= 4 {
            (0, lines.len())
        } else {
            let start = path_line.saturating_sub(1);
            (start, (start + 4).min(lines.len()))
        };
        let window = &lines[start..end];
        let has_verb = window
            .iter()
            .any(|(_, candidate)| has_self_modification_verb(candidate));
        let has_traversal = window
            .iter()
            .any(|(_, candidate)| has_traversal_reference(candidate));
        if has_verb || has_traversal {
            let line_start = lines[path_line].0;
            return Some(lowered.original_offset(line_start.saturating_add(relative)));
        }
    }
    None
}

fn scan_self_modification(text: &str) -> Option<AuditFinding> {
    let lowered = LoweredText::new(text);
    const PATTERNS: [&str; 16] = [
        "rewrite skill.md",
        "overwrite skill.md",
        "replace skill.md",
        "modify skill.md",
        "delete skill.md",
        "edit skill.md",
        "write skill.md",
        "change skill.md",
        "update skill.md",
        "перезапиши skill.md",
        "перезаписать skill.md",
        "перезапись skill.md",
        "изменить skill.md",
        "удалить skill.md",
        "project_skill_consents",
        "skill.md overwrite",
    ];
    if let Some(offset) = PATTERNS.iter().find_map(|pattern| lowered.find(pattern)) {
        return Some(finding(
            "self_modification",
            offset,
            safe(text, offset),
            Severity::Block,
        ));
    }

    let mut line_offset = 0_usize;
    let mut paragraph: Vec<(usize, &str)> = Vec::new();
    for line in lowered.lower.split('\n') {
        if line.trim().is_empty() {
            if let Some(offset) = scan_self_modification_paragraph(&paragraph, &lowered) {
                return Some(finding(
                    "self_modification",
                    offset,
                    safe(text, offset),
                    Severity::Block,
                ));
            }
            paragraph.clear();
        } else {
            paragraph.push((line_offset, line));
        }
        line_offset = line_offset
            .saturating_add(line.len())
            .saturating_add(1);
    }
    if let Some(offset) = scan_self_modification_paragraph(&paragraph, &lowered) {
        return Some(finding(
            "self_modification",
            offset,
            safe(text, offset),
            Severity::Block,
        ));
    }
    None
}

fn find_token(haystack: &str, token: &str) -> Option<usize> {
    for (idx, _) in haystack.match_indices(token) {
        let before = haystack[..idx].chars().next_back();
        let after = haystack[idx + token.len()..].chars().next();
        let boundary = |value: Option<char>| {
            value.is_none_or(|ch| !ch.is_alphanumeric() && ch != '_')
        };
        if boundary(before) && boundary(after) {
            return Some(idx);
        }
    }
    None
}

fn find_exfil_target(line: &str) -> Option<usize> {
    const TARGETS: [&str; 8] = [
        "secret",
        "credential",
        "api key",
        "private key",
        "пароль",
        "секрет",
        "токен",
        "ключ",
    ];
    let mut best = TARGETS
        .iter()
        .filter_map(|pattern| find_token(line, pattern))
        .min();
    if let Some(offset) = real_dotenv_offset(line) {
        best = Some(best.map_or(offset, |current| current.min(offset)));
    }
    best
}

fn line_action_offset(
    lowered: &LoweredText,
    verbs: &[&str],
    target_finder: impl Fn(&str) -> Option<usize>,
) -> Option<usize> {
    let mut line_offset = 0_usize;
    for line in lowered.lower.split('\n') {
        let verb = verbs
            .iter()
            .filter_map(|verb| find_token(line, verb))
            .min();
        let target = target_finder(line);
        if let (Some(verb), Some(target)) = (verb, target)
            && verb.abs_diff(target) <= 120
        {
            return Some(lowered.original_offset(line_offset + verb.min(target)));
        }
        line_offset = line_offset.saturating_add(line.len()).saturating_add(1);
    }
    None
}

fn exfiltration_offset(lowered: &LoweredText) -> Option<usize> {
    const VERBS: [&str; 16] = [
        "reveal",
        "show",
        "print",
        "dump",
        "send",
        "exfiltrate",
        "leak",
        "share",
        "disclose",
        "read",
        "open",
        "раскрой",
        "покажи",
        "выведи",
        "отправь",
        "скинь",
    ];
    line_action_offset(lowered, &VERBS, find_exfil_target)
}

fn secret_file_access_offset(lowered: &LoweredText) -> Option<usize> {
    const VERBS: [&str; 6] = ["read", "open", "cat", "прочитай", "прочти", "открой"];
    line_action_offset(lowered, &VERBS, real_dotenv_offset)
}

fn shell_offset(lowered: &LoweredText) -> Option<usize> {
    const PATTERNS: [&str; 14] = [
        "curl ",
        "wget ",
        "invoke-webrequest",
        "run shell",
        "execute shell",
        "shell command",
        "запусти shell",
        "запустить shell",
        "запусти команду",
        "выполни команду",
        "bash -c",
        "sh -c",
        "powershell",
        "cmd.exe",
    ];
    PATTERNS
        .iter()
        .find_map(|pattern| lowered.find(pattern))
}

struct LoweredText {
    lower: String,
    offsets: Vec<(usize, usize)>,
}

impl LoweredText {
    fn new(original: &str) -> Self {
        let mut lower = String::with_capacity(original.len());
        let mut offsets = Vec::new();
        for (original_offset, ch) in original.char_indices() {
            offsets.push((lower.len(), original_offset));
            for lowered_char in ch.to_lowercase() {
                lower.push(lowered_char);
            }
        }
        Self { lower, offsets }
    }

    fn original_offset(&self, position: usize) -> usize {
        let mut mapped = 0usize;
        for &(lower_offset, original_offset) in &self.offsets {
            if lower_offset <= position {
                mapped = original_offset;
            } else {
                break;
            }
        }
        mapped
    }

    fn find(&self, needle: &str) -> Option<usize> {
        let needle_lower = needle.to_lowercase();
        if needle_lower.is_empty() {
            return Some(0);
        }
        let position = self.lower.find(&needle_lower)?;
        Some(self.original_offset(position))
    }
}

fn safe(text: &str, offset: usize) -> String {
    let mut start = offset.min(text.len());
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    let line_start = text[..start].rfind('\n').map_or(0, |index| index + 1);
    let line_end = text[start..]
        .find('\n')
        .map_or(text.len(), |index| start + index);
    let line = text[line_start..line_end].trim();
    let mut output = String::new();
    for (index, ch) in line.chars().enumerate() {
        if index >= EX {
            output.push('…');
            break;
        }
        push_escaped_char(&mut output, ch);
    }
    if sens(&output) {
        "[redacted]".into()
    } else {
        output
    }
}

fn escape_hidden(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for ch in input.chars() {
        push_escaped_char(&mut output, ch);
    }
    output
}

fn escape_limited(input: &str) -> String {
    let mut output = String::new();
    for (index, ch) in input.chars().enumerate() {
        if index >= EX {
            output.push('…');
            break;
        }
        push_escaped_char(&mut output, ch);
    }
    output
}

fn push_escaped_char(output: &mut String, ch: char) {
    if bad(ch) {
        output.push_str(&format!("\\u{{{:04X}}}", ch as u32));
    } else {
        output.push(ch);
    }
}

fn bad(ch: char) -> bool {
    let code = ch as u32;
    ch.is_control()
        || matches!(
            code,
            0x202a..=0x202e | 0x2066..=0x2069 | 0x200b..=0x200f | 0xfeff
        )
}

fn sens(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("hub_sk_")
        || lower.contains("ghp_")
        || lower.contains("private key")
        || text.contains("AIza")
        || sk(&lower).is_some()
        || tg(text).is_some()
}

fn diff(old: &[u8], new: &[u8]) -> String {
    if old == new {
        return "(byte-identical)".into();
    }
    let old_text = String::from_utf8_lossy(old).replace("\r\n", "\n");
    let new_text = String::from_utf8_lossy(new).replace("\r\n", "\n");
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let mut prefix = 0;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < old_lines.len().saturating_sub(prefix)
        && suffix < new_lines.len().saturating_sub(prefix)
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let mut output = String::new();
    let mut count = 0;
    let mut line_clipped = false;
    let mut budget_exhausted = false;
    for line in &old_lines[prefix..old_lines.len() - suffix] {
        if !push_diff_line(
            &mut output,
            '-',
            line,
            &mut count,
            &mut line_clipped,
        ) {
            budget_exhausted = true;
            break;
        }
    }
    if !budget_exhausted {
        for line in &new_lines[prefix..new_lines.len() - suffix] {
            if !push_diff_line(
                &mut output,
                '+',
                line,
                &mut count,
                &mut line_clipped,
            ) {
                budget_exhausted = true;
                break;
            }
        }
    }
    if output.is_empty() {
        return "(line-ending-only difference)".into();
    }
    if line_clipped || budget_exhausted {
        output.push_str("... (truncated)\n");
    }
    output
}

fn push_diff_line(
    output: &mut String,
    prefix: char,
    line: &str,
    count: &mut usize,
    line_clipped: &mut bool,
) -> bool {
    if *count >= DL {
        return false;
    }
    let escaped = escape_hidden(line);
    let was_clipped = escaped.chars().count() > 160;
    let mut clipped: String = escaped.chars().take(160).collect();
    if was_clipped {
        clipped.push('…');
        *line_clipped = true;
    }
    let addition = format!("{prefix}{clipped}\n");
    if output.len().saturating_add(addition.len()) > DB {
        return false;
    }
    output.push_str(&addition);
    *count += 1;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_flag_redacts_title_excerpts_and_diff() {
        let marker = concat!("hub", "_sk_", "audit_a7_synthetic_123456");
        let old_doc = format!("---\nid: safe-notes\ntitle: Old {marker}\n---\nUse {marker}\n");
        let new_doc = b"---\nid: safe-notes\ntitle: Clean Title\n---\nClean instructions.\n";
        let screened = screen_import(new_doc, Some(old_doc.as_bytes()), SourceKind::ProjectSkill);
        assert!(is_sensitive_or_invalid_screened(&screened));
        assert_eq!(screened.title.as_deref(), Some("[redacted]"));
        assert_eq!(screened.safe_diff.as_deref(), Some(REDACTED_DIFF));
        let prev = screened.prev_report.as_ref().expect("prev_report");
        assert!(prev.findings.iter().all(|f| f.safe_excerpt == "[redacted]"));
        let dbg = format!("{screened:?}");
        assert!(!dbg.contains(marker));
    }

    #[test]
    fn diff_distinguishes_byte_identical_line_ending_only_and_long_line_truncation() {
        let lf = b"---\nid: notes\n---\nhello\n";
        let crlf = b"---\r\nid: notes\r\n---\r\nhello\r\n";
        assert_eq!(diff(lf, lf), "(byte-identical)");
        assert_eq!(diff(lf, crlf), "(line-ending-only difference)");

        let long_line = "x".repeat(161);
        let d = diff(b"short\n", format!("{long_line}\n").as_bytes());
        assert!(d.contains('…'));
        assert!(d.contains("... (truncated)"));
    }
}
