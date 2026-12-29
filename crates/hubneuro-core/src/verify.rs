//! Native zero-shell file verifiers (JSON, TOML, CSV, HTML local assets) and
//! permission-respecting verification planning for edited workspace files.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::profiles::Profile;
use crate::security::{
    ApprovalDecision, Digest, Rev, SessionGrants, ToolKind, WorkspaceJail, digest_bytes,
    evaluate_tool_policy, redact_secrets, sha256_hex,
};
use crate::storage::Storage;
use crate::tools::{Cancellation, ToolContext, ToolError, ToolOutcome, run_command};

pub mod golden;
pub mod mocktrap;

pub use golden::{
    ArtifactWarning, Comparator, GoldenCase, ReplayError, SAFE_TAPE_VERSION, SafeTape, TapeEvent,
    compare_bytes, replay, review_new_files,
};
pub use mocktrap::{
    ReviewError, TestFinding, TestLanguage, TestRisk, blocks_verified, compare_tests,
};

const MAX_NATIVE_VERIFY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DIAGNOSTIC_CHARS: usize = 1_500;
const AUTO_VERIFY_TIMEOUT_SECS: u64 = 60;

/// Exact latest file revision expected to be covered by verification.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TargetRev {
    pub rel: PathBuf,
    pub expected: Rev,
    pub checkpoint_id: i64,
}

/// Verification property evaluated against a target file revision.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Property {
    JsonSyntax,
    TomlSyntax,
    CsvStructure,
    HtmlStructure,
    PythonSyntax,
    JavaScriptSyntax,
    RustTarget(String),
    Golden(Digest),
}

impl Property {
    pub fn label_ru(&self) -> &'static str {
        match self {
            Self::JsonSyntax => "синтаксис JSON",
            Self::TomlSyntax => "синтаксис TOML",
            Self::CsvStructure => "структура CSV",
            Self::HtmlStructure => "структура HTML",
            Self::PythonSyntax => "синтаксис Python",
            Self::JavaScriptSyntax => "синтаксис JS",
            Self::RustTarget(_) => "сборка Rust",
            Self::Golden(_) => "эталонная сумма",
        }
    }
}

/// Explicit reason a target file could not be verified completely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Gap {
    Unsupported,
    TooLarge,
    Unreadable,
    Unapproved,
    Stale,
    NoScope,
    Timeout,
    Cancelled,
    MissingEvidence,
}

/// Result of checking one target file property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    Pass,
    Fail { signature: Digest, safe_diag: String },
    Skip(Gap),
}

/// Byte-bound evidence record proving what was checked before and after verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub target: TargetRev,
    pub before: Option<Rev>,
    pub after: Option<Rev>,
    pub property: Option<Property>,
    pub finding: Finding,
}

/// Complete verification report across every modified target revision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerificationReport {
    pub rows: Vec<Evidence>,
    pub unknown_writes: bool,
}

/// Returns `true` strictly when every latest target revision is present,
/// unchanged (`before == after == Some(expected)`), and passed with zero gaps,
/// zero failures, and zero unknown writes.
pub fn covers_latest(report: &VerificationReport, latest: &[TargetRev]) -> bool {
    if latest.is_empty() || report.unknown_writes || report.rows.is_empty() {
        return false;
    }
    let expected_keys: BTreeSet<(&Path, Rev, i64)> = latest
        .iter()
        .map(|t| (t.rel.as_path(), t.expected, t.checkpoint_id))
        .collect();
    if expected_keys.len() != latest.len() {
        return false;
    }
    let mut covered_keys: BTreeSet<(&Path, Rev, i64)> = BTreeSet::new();
    for row in &report.rows {
        if row.property.is_none() || row.finding != Finding::Pass {
            return false;
        }
        if row.before != Some(row.target.expected) || row.after != Some(row.target.expected) {
            return false;
        }
        let key = (
            row.target.rel.as_path(),
            row.target.expected,
            row.target.checkpoint_id,
        );
        if !expected_keys.contains(&key) {
            return false;
        }
        covered_keys.insert(key);
    }
    covered_keys == expected_keys
}

/// Evaluates pre-edit vs post-edit test bytes via [`mocktrap::compare_tests`]
/// and records [`Finding::Fail`] rows in `report` when any weakening,
/// `NewIgnore`, `ConstantAssertion`, `EmptyBody`, `WeakerOracle`, or
/// `NoObservedEffect` risk is detected (blocking [`covers_latest`] -> `Verified`).
///
/// Never deletes tests or rewrites baselines. Returns `true` when no blocking
/// finding or parse error occurred.
pub fn verify_test_integrity(
    before: &[u8],
    after: &[u8],
    language: TestLanguage,
    report: &mut VerificationReport,
) -> bool {
    let before_rev = Rev::Present(digest_bytes(before));
    let after_rev = Rev::Present(digest_bytes(after));
    let findings = match compare_tests(before, after, language) {
        Ok(items) => items,
        Err(err) => {
            let sig = digest_bytes(format!("mocktrap_error:{err}").as_bytes());
            report.rows.push(Evidence {
                target: TargetRev {
                    rel: PathBuf::from("tests"),
                    expected: after_rev,
                    checkpoint_id: 0,
                },
                before: Some(before_rev),
                after: Some(after_rev),
                property: None,
                finding: Finding::Fail {
                    signature: sig,
                    safe_diag: redact_secrets(&format!("Ошибка проверки целостности тестов: {err}")),
                },
            });
            return false;
        }
    };
    if !blocks_verified(&findings) {
        return true;
    }
    for finding in &findings {
        if !blocks_verified(std::slice::from_ref(finding)) {
            continue;
        }
        let rel_name = if finding.test_name.trim().is_empty() {
            "tests".to_owned()
        } else {
            format!("tests/{}", finding.test_name.trim())
        };
        let sig = digest_bytes(
            format!("mocktrap:{:?}:{}:{}", finding.risk, finding.test_name, finding.detail_ru)
                .as_bytes(),
        );
        report.rows.push(Evidence {
            target: TargetRev {
                rel: PathBuf::from(rel_name),
                expected: after_rev,
                checkpoint_id: 0,
            },
            before: Some(before_rev),
            after: Some(after_rev),
            property: None,
            finding: Finding::Fail {
                signature: sig,
                safe_diag: redact_secrets(&finding.detail_ru),
            },
        });
    }
    false
}

/// Evaluates every target revision individually, recording exact `before`/`after`
/// byte revisions and marking any unsupported, oversized, unreadable, unapproved,
/// stale, or cancelled target explicitly as `Finding::Skip(Gap)`.
pub async fn verify_revisions(
    ctx: &ToolContext<'_>,
    targets: &[TargetRev],
    cancellation: Option<&Cancellation>,
) -> VerificationReport {
    let mut rows = Vec::with_capacity(targets.len());
    let mut unknown_writes = false;

    for target in targets {
        if cancellation.is_some_and(Cancellation::is_cancelled) {
            rows.push(Evidence {
                target: target.clone(),
                before: None,
                after: None,
                property: None,
                finding: Finding::Skip(Gap::Cancelled),
            });
            continue;
        }

        let Some(clean_rel) = normalize_safe_rel_path(&target.rel) else {
            rows.push(Evidence {
                target: target.clone(),
                before: None,
                after: None,
                property: None,
                finding: Finding::Skip(Gap::NoScope),
            });
            continue;
        };
        let rel_str = clean_rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let resolved = match ctx.jail.resolve(&clean_rel) {
            Ok(p) => p,
            Err(_) => {
                rows.push(Evidence {
                    target: target.clone(),
                    before: None,
                    after: None,
                    property: None,
                    finding: Finding::Skip(Gap::NoScope),
                });
                continue;
            }
        };

        let before = read_rev_checked(&resolved);
        let Some(before_rev) = before else {
            rows.push(Evidence {
                target: target.clone(),
                before: None,
                after: None,
                property: None,
                finding: Finding::Skip(Gap::Unreadable),
            });
            continue;
        };
        if before_rev != target.expected {
            rows.push(Evidence {
                target: target.clone(),
                before: Some(before_rev),
                after: Some(before_rev),
                property: None,
                finding: Finding::Skip(Gap::Stale),
            });
            continue;
        }

        let ext = file_extension_lower(&rel_str);
        let row = match ext.as_deref() {
            Some("json" | "toml" | "csv" | "html" | "htm") => {
                let property = match ext.as_deref() {
                    Some("json") => Property::JsonSyntax,
                    Some("toml") => Property::TomlSyntax,
                    Some("csv") => Property::CsvStructure,
                    _ => Property::HtmlStructure,
                };
                match fs::metadata(&resolved) {
                    Ok(meta) if meta.is_file() && meta.len() > MAX_NATIVE_VERIFY_BYTES => Evidence {
                        target: target.clone(),
                        before: Some(before_rev),
                        after: read_rev_checked(&resolved),
                        property: Some(property),
                        finding: Finding::Skip(Gap::TooLarge),
                    },
                    Ok(meta) if meta.is_file() => match fs::read(&resolved) {
                        Ok(bytes) => {
                            let read_rev = Rev::Present(digest_bytes(&bytes));
                            let check_err = match ext.as_deref() {
                                Some("json") => validate_json(&rel_str, &bytes).err(),
                                Some("toml") => validate_toml(&rel_str, &bytes).err(),
                                Some("csv") => validate_csv(&rel_str, &bytes).err(),
                                _ => {
                                    let issues = validate_html_assets(ctx.jail, &rel_str, &bytes);
                                    (!issues.is_empty()).then(|| issues.join("\n"))
                                }
                            };
                            let after = read_rev_checked(&resolved);
                            let finding = if read_rev != target.expected
                                || after != Some(target.expected)
                            {
                                Finding::Skip(Gap::Stale)
                            } else if let Some(err) = check_err {
                                let safe_diag = compact_diag(&redact_secrets(&err));
                                Finding::Fail {
                                    signature: digest_bytes(safe_diag.as_bytes()),
                                    safe_diag,
                                }
                            } else {
                                Finding::Pass
                            };
                            Evidence {
                                target: target.clone(),
                                before: Some(before_rev),
                                after,
                                property: Some(property),
                                finding,
                            }
                        }
                        Err(_) => Evidence {
                            target: target.clone(),
                            before: None,
                            after: None,
                            property: Some(property),
                            finding: Finding::Skip(Gap::Unreadable),
                        },
                    },
                    _ => Evidence {
                        target: target.clone(),
                        before: None,
                        after: None,
                        property: Some(property),
                        finding: Finding::Skip(Gap::Unreadable),
                    },
                }
            }
            Some("py") => {
                let bin = if cfg!(windows) { "python" } else { "python3" };
                let cmd = format!("{bin} -m py_compile {}", quote_arg(&rel_str));
                let (ev, wrote_unknown) = run_shell_revision_check(
                    ctx,
                    target,
                    &resolved,
                    before_rev,
                    Property::PythonSyntax,
                    &cmd,
                    cancellation,
                )
                .await;
                unknown_writes |= wrote_unknown;
                ev
            }
            Some("js" | "mjs") => {
                let cmd = format!("node --check {}", quote_arg(&rel_str));
                let (ev, wrote_unknown) = run_shell_revision_check(
                    ctx,
                    target,
                    &resolved,
                    before_rev,
                    Property::JavaScriptSyntax,
                    &cmd,
                    cancellation,
                )
                .await;
                unknown_writes |= wrote_unknown;
                ev
            }
            Some("rs") => {
                if !ctx.jail.root().join("Cargo.toml").is_file() {
                    Evidence {
                        target: target.clone(),
                        before: Some(before_rev),
                        after: Some(before_rev),
                        property: None,
                        finding: Finding::Skip(Gap::NoScope),
                    }
                } else {
                    let cmd = "cargo check --quiet";
                    let (ev, wrote_unknown) = run_shell_revision_check(
                        ctx,
                        target,
                        &resolved,
                        before_rev,
                        Property::RustTarget(cmd.to_owned()),
                        cmd,
                        cancellation,
                    )
                    .await;
                    unknown_writes |= wrote_unknown;
                    ev
                }
            }
            _ => Evidence {
                target: target.clone(),
                before: Some(before_rev),
                after: Some(before_rev),
                property: None,
                finding: Finding::Skip(Gap::Unsupported),
            },
        };
        rows.push(row);
    }

    VerificationReport {
        rows,
        unknown_writes,
    }
}

async fn run_shell_revision_check(
    ctx: &ToolContext<'_>,
    target: &TargetRev,
    resolved: &Path,
    before_rev: Rev,
    property: Property,
    cmd: &str,
    cancellation: Option<&Cancellation>,
) -> (Evidence, bool) {
    let decision = evaluate_tool_policy(ToolKind::Shell, cmd, ctx.grants);
    if decision != ApprovalDecision::Allow {
        return (
            Evidence {
                target: target.clone(),
                before: Some(before_rev),
                after: read_rev_checked(resolved),
                property: Some(property),
                finding: Finding::Skip(Gap::Unapproved),
            },
            false,
        );
    }

    match run_command(ctx, cmd, Some(AUTO_VERIFY_TIMEOUT_SECS), cancellation).await {
        Ok(ToolOutcome::Completed(output)) => {
            let after = read_rev_checked(resolved);
            let modified = after != Some(target.expected);
            let finding = if modified {
                Finding::Skip(Gap::Stale)
            } else if !output.failed {
                Finding::Pass
            } else {
                let safe_diag = compact_diag(&redact_secrets(&output.text));
                Finding::Fail {
                    signature: digest_bytes(safe_diag.as_bytes()),
                    safe_diag,
                }
            };
            (
                Evidence {
                    target: target.clone(),
                    before: Some(before_rev),
                    after,
                    property: Some(property),
                    finding,
                },
                modified,
            )
        }
        Ok(ToolOutcome::ApprovalRequired(_)) => (
            Evidence {
                target: target.clone(),
                before: Some(before_rev),
                after: read_rev_checked(resolved),
                property: Some(property),
                finding: Finding::Skip(Gap::Unapproved),
            },
            false,
        ),
        Err(ToolError::CommandCancelled) => (
            Evidence {
                target: target.clone(),
                before: Some(before_rev),
                after: read_rev_checked(resolved),
                property: Some(property),
                finding: Finding::Skip(Gap::Cancelled),
            },
            false,
        ),
        Err(ToolError::CommandTimeout(_)) => (
            Evidence {
                target: target.clone(),
                before: Some(before_rev),
                after: read_rev_checked(resolved),
                property: Some(property),
                finding: Finding::Skip(Gap::Timeout),
            },
            false,
        ),
        Err(err) => {
            let safe_diag = compact_diag(&redact_secrets(&err.to_string()));
            let after = read_rev_checked(resolved);
            let modified = after != Some(target.expected);
            (
                Evidence {
                    target: target.clone(),
                    before: Some(before_rev),
                    after,
                    property: Some(property),
                    finding: Finding::Fail {
                        signature: digest_bytes(safe_diag.as_bytes()),
                        safe_diag,
                    },
                },
                modified,
            )
        }
    }
}

fn read_rev_checked(path: &Path) -> Option<Rev> {
    match fs::read(path) {
        Ok(bytes) => Some(Rev::Present(digest_bytes(&bytes))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(Rev::Missing),
        Err(_) => None,
    }
}

pub fn normalize_safe_rel_path(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Outcome of verifying files changed during an agent turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    Passed {
        summary: String,
    },
    Failed {
        summary: String,
        diagnostics: String,
        signature: String,
    },
    SkippedUnapproved {
        suggested_command: String,
        reason: String,
    },
    NotNeeded,
}

/// Suggests a lightweight shell check command for edited code files inside `jail`.
/// Returns `None` when no standard check applies.
pub fn suggest_command_for_changes(jail: &WorkspaceJail, changed_files: &[String]) -> Option<String> {
    let unique = dedup_paths(changed_files);
    if unique.is_empty() {
        return None;
    }

    let has_rust = unique.iter().any(|path| has_extension(path, "rs"));
    if has_rust && jail.root().join("Cargo.toml").is_file() {
        return Some("cargo check --quiet".to_owned());
    }

    if let Some(py_file) = unique.iter().find(|path| has_extension(path, "py")) {
        let bin = if cfg!(windows) { "python" } else { "python3" };
        if is_safe_arg(py_file) {
            return Some(format!("{bin} -m py_compile {}", quote_arg(py_file)));
        }
    }

    if let Some(js_file) = unique
        .iter()
        .find(|path| has_extension(path, "js") || has_extension(path, "mjs"))
        && is_safe_arg(js_file)
    {
        return Some(format!("node --check {}", quote_arg(js_file)));
    }

    None
}

/// Runs native zero-shell checks for JSON/TOML/CSV/HTML files, and executes a
/// suggested shell check only if `grants` already allows it.
#[allow(clippy::too_many_arguments)]
pub async fn verify_changes(
    jail: &WorkspaceJail,
    storage: &Storage,
    session_id: i64,
    step_id: i64,
    profile: Profile,
    grants: &SessionGrants,
    changed_files: &[String],
    cancellation: Option<&Cancellation>,
) -> VerificationOutcome {
    let unique = dedup_paths(changed_files);
    if unique.is_empty() {
        return VerificationOutcome::NotNeeded;
    }

    let (native_checked, native_issues) = run_native_verifiers(jail, &unique);
    if !native_issues.is_empty() {
        return build_native_failure(&native_issues);
    }

    if let Some(suggested_command) = suggest_command_for_changes(jail, &unique) {
        if cancellation.is_some_and(Cancellation::is_cancelled) {
            return VerificationOutcome::SkippedUnapproved {
                suggested_command,
                reason: "проверка остановлена".to_owned(),
            };
        }
        let decision = evaluate_tool_policy(ToolKind::Shell, &suggested_command, grants);
        if decision != ApprovalDecision::Allow {
            return VerificationOutcome::SkippedUnapproved {
                suggested_command,
                reason: "команда проверки требует разрешения пользователя".to_owned(),
            };
        }

        let ctx = ToolContext::new(jail, storage, session_id, step_id, profile, grants);
        return match run_command(
            &ctx,
            &suggested_command,
            Some(AUTO_VERIFY_TIMEOUT_SECS),
            cancellation,
        )
        .await
        {
            Ok(ToolOutcome::Completed(output)) if !output.failed => VerificationOutcome::Passed {
                summary: if native_checked > 0 {
                    format!(
                        "Проверено: {native_checked} {} и `{suggested_command}`",
                        plural_files(native_checked)
                    )
                } else {
                    format!("Команда `{suggested_command}` прошла успешно")
                },
            },
            Ok(ToolOutcome::Completed(output)) => {
                let diag = compact_diag(&redact_secrets(&output.text));
                let sig = failure_signature(&[format!("{suggested_command}:{diag}")]);
                VerificationOutcome::Failed {
                    summary: format!("Ошибка при запуске `{suggested_command}`"),
                    diagnostics: diag,
                    signature: sig,
                }
            }
            Ok(ToolOutcome::ApprovalRequired(_)) => VerificationOutcome::SkippedUnapproved {
                suggested_command,
                reason: "команда проверки требует разрешения пользователя".to_owned(),
            },
            Err(ToolError::CommandCancelled) => VerificationOutcome::SkippedUnapproved {
                suggested_command,
                reason: "проверка остановлена".to_owned(),
            },
            Err(err) => {
                let diag = compact_diag(&redact_secrets(&err.to_string()));
                let sig = failure_signature(&[format!("{suggested_command}:{diag}")]);
                VerificationOutcome::Failed {
                    summary: format!("Не удалось выполнить `{suggested_command}`"),
                    diagnostics: diag,
                    signature: sig,
                }
            }
        };
    }

    if native_checked > 0 {
        VerificationOutcome::Passed {
            summary: format!(
                "Автопроверка пройдена ({native_checked} {})",
                plural_files(native_checked)
            ),
        }
    } else {
        VerificationOutcome::NotNeeded
    }
}

/// Runs native zero-shell checks and returns `(checked_count, issue_messages)`.
pub fn run_native_verifiers(jail: &WorkspaceJail, changed_files: &[String]) -> (usize, Vec<String>) {
    let unique = dedup_paths(changed_files);
    let mut checked = 0usize;
    let mut issues = Vec::new();

    for rel in unique {
        let ext = match file_extension_lower(&rel) {
            Some(ext) => ext,
            None => continue,
        };
        if !matches!(ext.as_str(), "json" | "toml" | "csv" | "html" | "htm") {
            continue;
        }
        let resolved = match jail.resolve(&rel) {
            Ok(path) => path,
            Err(_) => continue,
        };
        let meta = match fs::metadata(&resolved) {
            Ok(meta) if meta.is_file() => meta,
            _ => continue,
        };
        if meta.len() > MAX_NATIVE_VERIFY_BYTES {
            continue;
        }
        let bytes = match fs::read(&resolved) {
            Ok(bytes) => bytes,
            Err(err) => {
                issues.push(format!("{rel}: не удалось прочитать файл для проверки ({err})"));
                checked += 1;
                continue;
            }
        };

        checked += 1;
        match ext.as_str() {
            "json" => {
                if let Err(msg) = validate_json(&rel, &bytes) {
                    issues.push(msg);
                }
            }
            "toml" => {
                if let Err(msg) = validate_toml(&rel, &bytes) {
                    issues.push(msg);
                }
            }
            "csv" => {
                if let Err(msg) = validate_csv(&rel, &bytes) {
                    issues.push(msg);
                }
            }
            "html" | "htm" => {
                issues.extend(validate_html_assets(jail, &rel, &bytes));
            }
            _ => {}
        }
    }

    (checked, issues)
}

fn build_native_failure(issues: &[String]) -> VerificationOutcome {
    let mut sorted = issues.to_vec();
    sorted.sort();
    let summary = if issues.len() == 1 {
        compact_diag(&redact_secrets(&issues[0]))
    } else {
        format!("Найдены ошибки проверки ({})", issues.len())
    };
    let diagnostics = compact_diag(&redact_secrets(&issues.join("\n")));
    let signature = failure_signature(&sorted);
    VerificationOutcome::Failed {
        summary,
        diagnostics,
        signature,
    }
}

fn failure_signature(parts: &[String]) -> String {
    let joined = parts.join("\n");
    let digest = sha256_hex(joined.as_bytes());
    digest.chars().take(16).collect()
}

fn compact_diag(text: &str) -> String {
    if text.chars().count() <= MAX_DIAGNOSTIC_CHARS {
        return text.to_owned();
    }
    let mut out = String::new();
    out.extend(text.chars().take(MAX_DIAGNOSTIC_CHARS.saturating_sub(1)));
    out.push('…');
    out
}

fn dedup_paths(paths: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for path in paths {
        let normalized = path.replace('\\', "/");
        let normalized = normalized.trim_start_matches("./").to_owned();
        if !normalized.is_empty() && seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

fn file_extension_lower(path: &str) -> Option<String> {
    Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
}

fn has_extension(path: &str, ext: &str) -> bool {
    file_extension_lower(path).is_some_and(|found| found == ext)
}

fn plural_files(count: usize) -> &'static str {
    let mod100 = count % 100;
    let mod10 = count % 10;
    if (11..=14).contains(&mod100) {
        "файлов"
    } else if mod10 == 1 {
        "файл"
    } else if (2..=4).contains(&mod10) {
        "файла"
    } else {
        "файлов"
    }
}

fn is_safe_arg(path: &str) -> bool {
    !path.chars().any(|ch| matches!(ch, '\0' | '\r' | '\n'))
}

fn quote_arg(path: &str) -> String {
    let needs_quote = path.chars().any(|ch| {
        ch.is_whitespace()
            || matches!(
                ch,
                '"' | '\'' | '$' | '`' | ';' | '|' | '&' | '(' | ')' | '<' | '>' | '*' | '?' | '[' | ']'
            )
    });
    if !needs_quote {
        return path.to_owned();
    }
    #[cfg(windows)]
    {
        format!("'{}'", path.replace('\'', "''"))
    }
    #[cfg(not(windows))]
    {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

// --- JSON ---

fn validate_json(rel: &str, bytes: &[u8]) -> Result<(), String> {
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    serde_json::from_slice::<serde_json::Value>(slice).map_err(|err| {
        format!(
            "{rel}: ошибка JSON (строка {}, столбец {}): {err}",
            err.line(),
            err.column()
        )
    })?;
    Ok(())
}

// --- CSV ---

fn validate_csv(rel: &str, bytes: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| format!("{rel}: файл CSV не в кодировке UTF-8"))?;
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    if text.trim().is_empty() {
        return Ok(());
    }

    let first_line = text.lines().find(|line| !line.trim().is_empty()).unwrap_or("");
    let delimiter = detect_csv_delimiter(first_line);

    let mut chars = text.chars().peekable();
    let mut expected_cols: Option<usize> = None;
    let mut row_num = 0usize;
    let mut line_num = 1usize;

    while chars.peek().is_some() {
        let mut fields = 0usize;
        let mut row_has_content = false;
        let row_start_line = line_num;

        loop {
            while let Some(&ch) = chars.peek() {
                if ch == ' ' || ch == '\t' {
                    chars.next();
                    row_has_content = true;
                } else {
                    break;
                }
            }
            match chars.peek().copied() {
                Some('"') => {
                    row_has_content = true;
                    chars.next();
                    let mut closed = false;
                    while let Some(ch) = chars.next() {
                        if ch == '"' {
                            if chars.peek() == Some(&'"') {
                                chars.next();
                            } else {
                                closed = true;
                                break;
                            }
                        } else if ch == '\n' {
                            line_num += 1;
                        } else if ch == '\r' {
                            if chars.peek() == Some(&'\n') {
                                chars.next();
                            }
                            line_num += 1;
                        }
                    }
                    if !closed {
                        return Err(format!(
                            "{rel}: незакрытая кавычка в CSV (строка {row_start_line})"
                        ));
                    }
                    while let Some(&ch) = chars.peek() {
                        if ch == ' ' || ch == '\t' {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    match chars.peek().copied() {
                        Some(ch) if ch == delimiter => {
                            fields += 1;
                            chars.next();
                            continue;
                        }
                        Some('\r') => {
                            chars.next();
                            if chars.peek() == Some(&'\n') {
                                chars.next();
                            }
                            line_num += 1;
                            fields += 1;
                            break;
                        }
                        Some('\n') => {
                            chars.next();
                            line_num += 1;
                            fields += 1;
                            break;
                        }
                        None => {
                            fields += 1;
                            break;
                        }
                        Some(other) => {
                            return Err(format!(
                                "{rel}: неожиданный символ '{other}' после закрывающей кавычки в CSV (строка {line_num})"
                            ));
                        }
                    }
                }
                Some(ch) if ch == delimiter => {
                    row_has_content = true;
                    fields += 1;
                    chars.next();
                    continue;
                }
                Some('\r') => {
                    chars.next();
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    line_num += 1;
                    if row_has_content || fields > 0 {
                        fields += 1;
                    }
                    break;
                }
                Some('\n') => {
                    chars.next();
                    line_num += 1;
                    if row_has_content || fields > 0 {
                        fields += 1;
                    }
                    break;
                }
                None => {
                    if row_has_content || fields > 0 {
                        fields += 1;
                    }
                    break;
                }
                Some(_) => {
                    row_has_content = true;
                    let mut ended_with_delim = false;
                    while let Some(ch) = chars.next() {
                        if ch == delimiter {
                            ended_with_delim = true;
                            break;
                        } else if ch == '\r' {
                            if chars.peek() == Some(&'\n') {
                                chars.next();
                            }
                            line_num += 1;
                            break;
                        } else if ch == '\n' {
                            line_num += 1;
                            break;
                        } else if ch == '"' {
                            return Err(format!(
                                "{rel}: кавычка внутри неэкранированного поля CSV (строка {line_num})"
                            ));
                        }
                    }
                    fields += 1;
                    if !ended_with_delim {
                        break;
                    }
                }
            }
        }

        if fields == 0 {
            continue;
        }
        row_num += 1;
        if let Some(expected) = expected_cols {
            if fields != expected {
                return Err(format!(
                    "{rel}: разное число колонок в CSV (строка {row_start_line}, запись {row_num}: получено {fields}, ожидалось {expected})"
                ));
            }
        } else {
            expected_cols = Some(fields);
        }
    }

    Ok(())
}

fn detect_csv_delimiter(line: &str) -> char {
    let mut commas = 0usize;
    let mut semis = 0usize;
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            if in_quotes && chars.peek() == Some(&'"') {
                chars.next();
            } else {
                in_quotes = !in_quotes;
            }
        } else if !in_quotes {
            if ch == ',' {
                commas += 1;
            } else if ch == ';' {
                semis += 1;
            }
        }
    }
    if semis > commas { ';' } else { ',' }
}

// --- TOML (structural TOML 1.0 validator, zero extra crates) ---

fn validate_toml(rel: &str, bytes: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| format!("{rel}: файл TOML не в кодировке UTF-8"))?;
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut parser = TomlValidator::new(text);
    parser
        .parse_document()
        .map_err(|(line, msg)| format!("{rel}: ошибка TOML (строка {line}): {msg}"))
}

struct TomlValidator<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    current_table: Vec<String>,
    explicit_tables: BTreeSet<Vec<String>>,
    array_tables: BTreeSet<Vec<String>>,
    defined_keys: BTreeMap<Vec<String>, BTreeSet<String>>,
    dotted_tables: BTreeSet<Vec<String>>,
    table_gen: usize,
}

impl<'a> TomlValidator<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            current_table: Vec::new(),
            explicit_tables: BTreeSet::new(),
            array_tables: BTreeSet::new(),
            defined_keys: BTreeMap::new(),
            dotted_tables: BTreeSet::new(),
            table_gen: 0,
        }
    }

    fn err(&self, msg: impl Into<String>) -> (usize, String) {
        (self.line, msg.into())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn skip_inline_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r') => self.pos += 1,
                Some(b'\n') => {
                    self.pos += 1;
                    self.line += 1;
                }
                Some(b'#') => {
                    while let Some(b) = self.peek() {
                        self.pos += 1;
                        if b == b'\n' {
                            self.line += 1;
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn consume_eol_or_comment(&mut self) -> Result<(), (usize, String)> {
        self.skip_inline_ws();
        match self.peek() {
            None => Ok(()),
            Some(b'\n') => {
                self.pos += 1;
                self.line += 1;
                Ok(())
            }
            Some(b'\r') => {
                self.pos += 1;
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                }
                self.line += 1;
                Ok(())
            }
            Some(b'#') => {
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        self.line += 1;
                        break;
                    }
                }
                Ok(())
            }
            Some(_) => Err(self.err("лишние символы в конце строки")),
        }
    }

    fn parse_document(&mut self) -> Result<(), (usize, String)> {
        loop {
            self.skip_ws_and_comments();
            if self.pos >= self.bytes.len() {
                return Ok(());
            }
            if self.peek() == Some(b'[') {
                self.parse_table_header()?;
            } else {
                let key_path = self.parse_dotted_key()?;
                self.skip_inline_ws();
                if self.peek() != Some(b'=') {
                    return Err(self.err("ожидался знак '=' после ключа"));
                }
                self.pos += 1;
                self.skip_inline_ws();
                self.register_key(&key_path)?;
                self.parse_value()?;
                self.consume_eol_or_comment()?;
            }
        }
    }

    fn parse_table_header(&mut self) -> Result<(), (usize, String)> {
        self.pos += 1;
        let is_array = self.peek() == Some(b'[');
        if is_array {
            self.pos += 1;
        }
        self.skip_inline_ws();
        let path = self.parse_dotted_key()?;
        self.skip_inline_ws();
        if is_array {
            if self.peek() != Some(b']') || self.peek_at(1) != Some(b']') {
                return Err(self.err("незакрытый заголовок массива таблиц '[['"));
            }
            self.pos += 2;
            if self.explicit_tables.contains(&path) {
                return Err(self.err(format!(
                    "конфликт: '{}' уже объявлен как таблица",
                    path.join(".")
                )));
            }
            self.array_tables.insert(path.clone());
            self.table_gen += 1;
            let mut scope = path.clone();
            scope.push(format!("#{}", self.table_gen));
            self.current_table = scope;
        } else {
            if self.peek() != Some(b']') {
                return Err(self.err("незакрытый заголовок таблицы '['"));
            }
            self.pos += 1;
            if self.explicit_tables.contains(&path) || self.dotted_tables.contains(&path) {
                return Err(self.err(format!("дубликат таблицы '{}'", path.join("."))));
            }
            if self.array_tables.contains(&path) {
                return Err(self.err(format!(
                    "конфликт: '{}' уже объявлен как массив таблиц",
                    path.join(".")
                )));
            }
            self.explicit_tables.insert(path.clone());
            self.current_table = path;
        }
        self.consume_eol_or_comment()
    }

    fn register_key(&mut self, key_path: &[String]) -> Result<(), (usize, String)> {
        let mut scope = self.current_table.clone();
        for segment in &key_path[..key_path.len() - 1] {
            let entry = self.defined_keys.entry(scope.clone()).or_default();
            if entry.contains(segment) {
                let mut child = scope.clone();
                child.push(segment.clone());
                if !self.dotted_tables.contains(&child) {
                    return Err(self.err(format!("ключ '{}' уже задан", segment)));
                }
            }
            scope.push(segment.clone());
            self.dotted_tables.insert(scope.clone());
        }
        let leaf = &key_path[key_path.len() - 1];
        let entry = self.defined_keys.entry(scope).or_default();
        if !entry.insert(leaf.clone()) {
            return Err(self.err(format!("дубликат ключа '{}'", key_path.join("."))));
        }
        Ok(())
    }

    fn parse_dotted_key(&mut self) -> Result<Vec<String>, (usize, String)> {
        let mut parts = vec![self.parse_single_key()?];
        loop {
            self.skip_inline_ws();
            if self.peek() == Some(b'.') {
                self.pos += 1;
                self.skip_inline_ws();
                parts.push(self.parse_single_key()?);
            } else {
                break;
            }
        }
        Ok(parts)
    }

    fn parse_single_key(&mut self) -> Result<String, (usize, String)> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            Some(b) if is_bare_key_byte(b) => {
                let start = self.pos;
                while self.peek().is_some_and(is_bare_key_byte) {
                    self.pos += 1;
                }
                Ok(self.src[start..self.pos].to_owned())
            }
            _ => Err(self.err("ожидалось имя ключа")),
        }
    }

    fn parse_value(&mut self) -> Result<(), (usize, String)> {
        match self.peek() {
            Some(b'"') => {
                if self.peek_at(1) == Some(b'"') && self.peek_at(2) == Some(b'"') {
                    self.parse_multiline_basic_string()
                } else {
                    self.parse_basic_string().map(|_| ())
                }
            }
            Some(b'\'') => {
                if self.peek_at(1) == Some(b'\'') && self.peek_at(2) == Some(b'\'') {
                    self.parse_multiline_literal_string()
                } else {
                    self.parse_literal_string().map(|_| ())
                }
            }
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_inline_table(),
            Some(_) => self.parse_scalar(),
            None => Err(self.err("ожидалось значение")),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, (usize, String)> {
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\n' || b == b'\r' {
                return Err(self.err("незакрытая строка"));
            }
            if b == b'\\' {
                self.pos += 1;
                out.push(self.parse_escape()?);
                continue;
            }
            let ch = self.next_char()?;
            out.push(ch);
        }
        Err(self.err("незакрытая строка"))
    }

    fn parse_literal_string(&mut self) -> Result<String, (usize, String)> {
        self.pos += 1;
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' {
                let value = self.src[start..self.pos].to_owned();
                self.pos += 1;
                return Ok(value);
            }
            if b == b'\n' || b == b'\r' {
                return Err(self.err("незакрытая буквальная строка"));
            }
            self.pos += 1;
        }
        Err(self.err("незакрытая буквальная строка"))
    }

    fn parse_multiline_basic_string(&mut self) -> Result<(), (usize, String)> {
        self.pos += 3;
        if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
            self.pos += 2;
            self.line += 1;
        } else if self.peek() == Some(b'\n') {
            self.pos += 1;
            self.line += 1;
        }
        while let Some(b) = self.peek() {
            if b == b'"' && self.peek_at(1) == Some(b'"') && self.peek_at(2) == Some(b'"') {
                self.pos += 3;
                let mut extra = 0usize;
                while self.peek() == Some(b'"') {
                    self.pos += 1;
                    extra += 1;
                }
                if extra > 2 {
                    return Err(self.err("слишком много закрывающих кавычек в multiline-строке"));
                }
                return Ok(());
            }
            if b == b'\\' {
                self.pos += 1;
                if matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                    while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                        if self.peek() == Some(b'\n') {
                            self.line += 1;
                        }
                        self.pos += 1;
                    }
                } else {
                    let _ = self.parse_escape()?;
                }
                continue;
            }
            if b == b'\n' {
                self.line += 1;
            }
            self.pos += 1;
        }
        Err(self.err("незакрытая многострочная строка '\"\"\"'"))
    }

    fn parse_multiline_literal_string(&mut self) -> Result<(), (usize, String)> {
        self.pos += 3;
        if self.peek() == Some(b'\r') && self.peek_at(1) == Some(b'\n') {
            self.pos += 2;
            self.line += 1;
        } else if self.peek() == Some(b'\n') {
            self.pos += 1;
            self.line += 1;
        }
        while let Some(b) = self.peek() {
            if b == b'\'' && self.peek_at(1) == Some(b'\'') && self.peek_at(2) == Some(b'\'') {
                self.pos += 3;
                let mut extra = 0usize;
                while self.peek() == Some(b'\'') {
                    self.pos += 1;
                    extra += 1;
                }
                if extra > 2 {
                    return Err(self.err("слишком много закрывающих апострофов в multiline-строке"));
                }
                return Ok(());
            }
            if b == b'\n' {
                self.line += 1;
            }
            self.pos += 1;
        }
        Err(self.err("незакрытая многострочная строка \"'''\""))
    }

    fn parse_escape(&mut self) -> Result<char, (usize, String)> {
        match self.peek() {
            Some(b'b') => {
                self.pos += 1;
                Ok('\u{0008}')
            }
            Some(b't') => {
                self.pos += 1;
                Ok('\t')
            }
            Some(b'n') => {
                self.pos += 1;
                Ok('\n')
            }
            Some(b'f') => {
                self.pos += 1;
                Ok('\u{000C}')
            }
            Some(b'r') => {
                self.pos += 1;
                Ok('\r')
            }
            Some(b'"') => {
                self.pos += 1;
                Ok('"')
            }
            Some(b'\\') => {
                self.pos += 1;
                Ok('\\')
            }
            Some(b'u') => self.parse_unicode_escape(4),
            Some(b'U') => self.parse_unicode_escape(8),
            _ => Err(self.err("неизвестная escape-последовательность")),
        }
    }

    fn parse_unicode_escape(&mut self, digits: usize) -> Result<char, (usize, String)> {
        self.pos += 1;
        let end = self.pos + digits;
        let slice = self
            .src
            .get(self.pos..end)
            .ok_or_else(|| self.err("неполная unicode escape-последовательность"))?;
        let code = u32::from_str_radix(slice, 16)
            .map_err(|_| self.err("некорректная unicode escape-последовательность"))?;
        self.pos = end;
        char::from_u32(code).ok_or_else(|| self.err("недопустимый код символа unicode"))
    }

    fn parse_array(&mut self) -> Result<(), (usize, String)> {
        self.pos += 1;
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(());
            }
            if self.pos >= self.bytes.len() {
                return Err(self.err("незакрытый массив '['"));
            }
            self.parse_value()?;
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(self.err("ожидалась ',' или ']' внутри массива")),
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<(), (usize, String)> {
        self.pos += 1;
        self.skip_inline_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut keys: BTreeSet<String> = BTreeSet::new();
        loop {
            self.skip_inline_ws();
            let key_path = self.parse_dotted_key()?;
            let joined = key_path.join(".");
            if !keys.insert(joined.clone()) {
                return Err(self.err(format!("дубликат ключа '{joined}' во inline-таблице")));
            }
            self.skip_inline_ws();
            if self.peek() != Some(b'=') {
                return Err(self.err("ожидался '=' во inline-таблице"));
            }
            self.pos += 1;
            self.skip_inline_ws();
            self.parse_value()?;
            self.skip_inline_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_inline_ws();
                    if self.peek() == Some(b'}') {
                        return Err(self.err("лишняя запятая во inline-таблице"));
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(self.err("ожидалась ',' или '}' во inline-таблице")),
            }
        }
    }

    fn parse_scalar(&mut self) -> Result<(), (usize, String)> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}' | b'#') {
                break;
            }
            self.pos += 1;
        }
        let token = &self.src[start..self.pos];
        if token.is_empty() {
            return Err(self.err("ожидалось значение"));
        }
        if is_valid_toml_scalar(token) {
            return Ok(());
        }
        // Handle local datetime separated by a single space (e.g. `2026-01-01 12:00:00`).
        if is_iso_date(token) && self.peek() == Some(b' ') {
            let saved = self.pos;
            self.pos += 1;
            let time_start = self.pos;
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}' | b'#') {
                    break;
                }
                self.pos += 1;
            }
            let time_tok = &self.src[time_start..self.pos];
            if is_iso_time(time_tok) {
                return Ok(());
            }
            self.pos = saved;
            return Ok(());
        }
        Err(self.err(format!("недопустимое значение '{token}'")))
    }

    fn next_char(&mut self) -> Result<char, (usize, String)> {
        let rest = self
            .src
            .get(self.pos..)
            .ok_or_else(|| self.err("неожиданный конец файла"))?;
        let ch = rest
            .chars()
            .next()
            .ok_or_else(|| self.err("неожиданный конец файла"))?;
        self.pos += ch.len_utf8();
        Ok(ch)
    }
}

fn is_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_valid_toml_scalar(token: &str) -> bool {
    if matches!(token, "true" | "false" | "inf" | "+inf" | "-inf" | "nan" | "+nan" | "-nan") {
        return true;
    }
    if is_iso_date(token) || is_iso_time(token) {
        return true;
    }
    if let Some((date, time)) = token.split_once(['T', 't'])
        && is_iso_date(date)
        && is_iso_time(time)
    {
        return true;
    }
    let unsigned = token.strip_prefix(['+', '-']).unwrap_or(token);
    if let Some(hex) = unsigned.strip_prefix("0x") {
        return !hex.is_empty()
            && !hex.starts_with('_')
            && !hex.ends_with('_')
            && hex.bytes().all(|b| b.is_ascii_hexdigit() || b == b'_');
    }
    if let Some(oct) = unsigned.strip_prefix("0o") {
        return !oct.is_empty()
            && !oct.starts_with('_')
            && !oct.ends_with('_')
            && oct.bytes().all(|b| matches!(b, b'0'..=b'7' | b'_'));
    }
    if let Some(bin) = unsigned.strip_prefix("0b") {
        return !bin.is_empty()
            && !bin.starts_with('_')
            && !bin.ends_with('_')
            && bin.bytes().all(|b| matches!(b, b'0' | b'1' | b'_'));
    }
    // Decimal int or float.
    let (mantissa, exp) = match unsigned.split_once(['e', 'E']) {
        Some((m, e)) => (m, Some(e)),
        None => (unsigned, None),
    };
    let valid_int_part = |part: &str| {
        !part.is_empty()
            && !part.starts_with('_')
            && !part.ends_with('_')
            && !part.contains("__")
            && part.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    };
    let mantissa_ok = match mantissa.split_once('.') {
        Some((a, b)) => valid_int_part(a) && valid_int_part(b),
        None => valid_int_part(mantissa),
    };
    if !mantissa_ok {
        return false;
    }
    if let Some(e) = exp {
        let e = e.strip_prefix(['+', '-']).unwrap_or(e);
        return valid_int_part(e);
    }
    true
}

fn is_iso_date(token: &str) -> bool {
    let b = token.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_iso_time(token: &str) -> bool {
    let stripped = token.strip_suffix(['Z', 'z']).unwrap_or_else(|| {
        if let Some(idx) = token.rfind(['+', '-'])
            && idx >= 8
        {
            &token[..idx]
        } else {
            token
        }
    });
    let main = stripped
        .split_once('.')
        .map(|(h, frac)| {
            if !frac.is_empty() && frac.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                ""
            }
        })
        .unwrap_or(stripped);
    let b = main.as_bytes();
    b.len() == 8
        && b[2] == b':'
        && b[5] == b':'
        && b[0..2].iter().all(u8::is_ascii_digit)
        && b[3..5].iter().all(u8::is_ascii_digit)
        && b[6..8].iter().all(u8::is_ascii_digit)
}

// --- HTML local asset checker ---

fn validate_html_assets(jail: &WorkspaceJail, rel: &str, bytes: &[u8]) -> Vec<String> {
    let Ok(html) = std::str::from_utf8(bytes) else {
        return vec![format!("{rel}: файл HTML не в кодировке UTF-8")];
    };
    let mut issues = Vec::new();
    let lower = html.to_ascii_lowercase();
    let html_bytes = html.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut i = 0usize;
    let html_dir = Path::new(rel).parent().unwrap_or_else(|| Path::new(""));

    while i < lower_bytes.len() {
        if lower_bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if lower_bytes[i..].starts_with(b"<!--") {
            if let Some(end) = lower[i + 4..].find("-->") {
                i = i + 4 + end + 3;
                continue;
            }
            break;
        }
        let name_start = i + 1;
        let mut name_end = name_start;
        while name_end < lower_bytes.len() && lower_bytes[name_end].is_ascii_alphabetic() {
            name_end += 1;
        }
        let tag = &lower[name_start..name_end];
        if !matches!(tag, "script" | "link" | "img") {
            i += 1;
            continue;
        }
        let tag_end = find_tag_end(html_bytes, name_end).unwrap_or(html_bytes.len());
        let attrs = &html[name_end..tag_end];
        if tag == "script" {
            if let Some(src) = find_html_attr(attrs, "src") {
                check_html_asset_ref(jail, rel, html_dir, &src, &mut issues);
            }
            if let Some(close) = lower[tag_end..].find("</script") {
                i = tag_end + close + 8;
                continue;
            }
        } else if tag == "img" {
            if let Some(src) = find_html_attr(attrs, "src") {
                check_html_asset_ref(jail, rel, html_dir, &src, &mut issues);
            }
        } else if tag == "link" {
            let skip_rel = find_html_attr(attrs, "rel").is_some_and(|r| {
                let r = r.trim().to_ascii_lowercase();
                matches!(r.as_str(), "canonical" | "alternate" | "preconnect" | "dns-prefetch")
            });
            if !skip_rel
                && let Some(href) = find_html_attr(attrs, "href")
            {
                check_html_asset_ref(jail, rel, html_dir, &href, &mut issues);
            }
        }
        i = tag_end.saturating_add(1);
    }

    issues
}

fn find_tag_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_html_attr(attrs: &str, target: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_') {
            i += 1;
        }
        if name_start == i {
            i += 1;
            continue;
        }
        let name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
            let q = bytes[i];
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let slice = &attrs[val_start..i];
            if i < bytes.len() {
                i += 1;
            }
            slice
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                i += 1;
            }
            &attrs[val_start..i]
        };
        if name.eq_ignore_ascii_case(target) {
            return Some(val.to_owned());
        }
    }
    None
}

fn check_html_asset_ref(
    jail: &WorkspaceJail,
    html_rel: &str,
    html_dir: &Path,
    raw_value: &str,
    issues: &mut Vec<String>,
) {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() {
        return;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http:")
        || lower.starts_with("https:")
        || lower.starts_with("data:")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("javascript:")
        || lower.starts_with("blob:")
        || lower.starts_with('#')
        || lower.starts_with("//")
        || trimmed.contains('{')
        || trimmed.contains('}')
        || trimmed.contains("<%")
    {
        return;
    }
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    if without_query.is_empty() {
        return;
    }
    let decoded = percent_decode_basic(without_query);
    let candidate = if let Some(root_rel) = decoded.strip_prefix('/') {
        Path::new(root_rel).to_path_buf()
    } else {
        html_dir.join(&decoded)
    };
    let exists = jail
        .resolve(&candidate)
        .is_ok_and(|resolved| resolved.exists());
    if !exists {
        issues.push(format!("{html_rel}: не найден локальный ресурс «{trimmed}»"));
    }
}

fn percent_decode_basic(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_validator_accepts_complex_toml_and_catches_syntax_errors() {
        let valid = r#"
# comment
[package]
name = "demo"
version = "0.1.0"
edition = '2024'
count = 1_000
ratio = -3.14e+2
flag = true
note = """
multi "line" text
"""
raw = '''no \escapes'''
items = [
  "a",
  { k = 1, b = false }, # inline comment
]
features.default = ["foo"]

[[bin]]
name = "first"

[[bin]]
name = "second"
"#;
        assert!(validate_toml("valid.toml", valid.as_bytes()).is_ok());

        let workspace_toml = include_str!("../../../Cargo.toml");
        assert!(
            validate_toml("Cargo.toml", workspace_toml.as_bytes()).is_ok(),
            "workspace Cargo.toml must validate"
        );

        assert!(validate_toml("unclosed.toml", b"a = \"hello\n").is_err());
        assert!(validate_toml("bracket.toml", b"a = [1, 2\n").is_err());
        assert!(validate_toml("garbage.toml", b"just_garbage\n").is_err());
        assert!(validate_toml("dup.toml", b"a = 1\na = 2\n").is_err());
    }

    #[test]
    fn csv_validator_handles_quotes_crlf_and_semicolons() {
        assert!(validate_csv("ok.csv", b"a,b\r\n\"1,2\",3\r\n4,\"he\"\"llo\"\r\n").is_ok());
        assert!(validate_csv("semi.csv", b"a;b;c\n1;2;3\n").is_ok());
        assert!(validate_csv("bad_cols.csv", b"a,b\n1,2,3\n").is_err());
        assert!(validate_csv("bad_quote.csv", b"a,b\n\"unclosed,2\n").is_err());
    }

    #[test]
    fn normalize_safe_rel_path_handles_curdir_and_rejects_parent() {
        assert_eq!(
            normalize_safe_rel_path(Path::new("./src/main.rs")),
            Some(PathBuf::from("src/main.rs"))
        );
        assert_eq!(
            normalize_safe_rel_path(Path::new(".hidden")),
            Some(PathBuf::from(".hidden"))
        );
        assert_eq!(normalize_safe_rel_path(Path::new("../escape")), None);
        assert_eq!(normalize_safe_rel_path(Path::new("/abs/path")), None);
    }

    #[test]
    fn verify_test_integrity_blocks_covers_latest_on_weakened_tests() {
        let before = br#"
#[test]
fn adds_correctly() {
    assert_eq!(2 + 2, 4);
}
"#;
        let after_weakened = br#"
#[test]
#[ignore]
fn adds_correctly() {
    assert!(true);
}
"#;
        let mut report = VerificationReport::default();
        let ok = verify_test_integrity(before, after_weakened, TestLanguage::Rust, &mut report);
        assert!(!ok, "weakened/ignored test must fail integrity check");
        assert!(
            report
                .rows
                .iter()
                .any(|row| matches!(row.finding, Finding::Fail { .. }))
        );
        let latest = vec![TargetRev {
            rel: PathBuf::from("tests/math.rs"),
            expected: Rev::Present(digest_bytes(after_weakened)),
            checkpoint_id: 1,
        }];
        assert!(!covers_latest(&report, &latest));

        // Clean edit returns true and does not inject a fake Pass row.
        let mut clean_report = VerificationReport::default();
        assert!(verify_test_integrity(before, before, TestLanguage::Rust, &mut clean_report));
        assert!(clean_report.rows.is_empty());
    }
}
