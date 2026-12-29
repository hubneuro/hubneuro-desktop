//! Deterministic, cache-friendly workspace map and directory listing.
//!
//! Never emits absolute host paths or timestamps, respects `.gitignore` and
//! [`WorkspaceJail`], ignores noisy build directories, and caps scanning work.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use ignore::WalkBuilder;

use crate::security::{ApprovalDecision, SessionGrants, ToolKind, WorkspaceJail, evaluate_tool_policy};

/// Directory names skipped during automatic scanning.
const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".cache",
    ".venv",
    "__pycache__",
    "vendor",
];

/// Priority root manifests surfaced first in [`ProjectMap`].
const KEY_MANIFESTS: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "README.md",
    "ARCHITECTURE.md",
];

/// Bounded scan limits for [`build_project_map`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapLimits {
    pub max_depth: usize,
    pub max_entries: usize,
    pub max_entries_per_dir: usize,
    pub max_scan_entries: usize,
    pub max_chars: usize,
    pub timeout_ms: u64,
}

impl Default for MapLimits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_entries: 120,
            max_entries_per_dir: 20,
            max_scan_entries: 5_000,
            max_chars: 4_400,
            timeout_ms: 500,
        }
    }
}

/// Compact deterministic workspace tree representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectMap {
    pub text: String,
    pub entries_shown: usize,
    pub truncated: bool,
}

/// One entry returned by [`list_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryInfo {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: Option<u64>,
}

/// Deterministic listing of a single workspace directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListDirResult {
    pub path: String,
    pub entries: Vec<DirEntryInfo>,
    pub truncated: bool,
}

impl ListDirResult {
    pub fn render(&self) -> String {
        let header = if self.path.is_empty() {
            "./".to_owned()
        } else {
            format!("{}/", self.path.trim_end_matches('/'))
        };
        if self.entries.is_empty() {
            return format!("{header}\n(пусто)");
        }
        let mut lines = Vec::with_capacity(self.entries.len() + 2);
        lines.push(header);
        for entry in &self.entries {
            if entry.is_dir {
                lines.push(format!("{}/", entry.name));
            } else {
                lines.push(entry.name.clone());
            }
        }
        if self.truncated {
            lines.push("... [truncated]".to_owned());
        }
        lines.join("\n")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeEntry {
    name: String,
    rel_path: String,
    is_dir: bool,
}

/// Returns `true` when `dir_name` matches a skipped build/VCS/cache directory.
pub fn is_ignored_dir_name(dir_name: &str) -> bool {
    IGNORED_DIRS
        .iter()
        .any(|ignored| dir_name.eq_ignore_ascii_case(ignored))
}

/// Builds a deterministic, sorted tree map of the workspace within `limits`.
pub fn build_project_map(
    jail: &WorkspaceJail,
    grants: &SessionGrants,
    limits: MapLimits,
) -> ProjectMap {
    let deadline = Instant::now() + Duration::from_millis(limits.timeout_ms);
    let root = jail.root();
    let mut children: BTreeMap<String, Vec<TreeEntry>> = BTreeMap::new();
    let mut dir_file_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut scanned = 0usize;
    let mut hit_scan_limit = false;

    let mut builder = WalkBuilder::new(root);
    builder
        .standard_filters(true)
        .hidden(true)
        .parents(false)
        .git_global(false)
        .require_git(false)
        .follow_links(false)
        .sort_by_file_name(|a, b| a.to_string_lossy().cmp(&b.to_string_lossy()))
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                let name = entry.file_name().to_string_lossy();
                if is_ignored_dir_name(&name) {
                    return false;
                }
            }
            true
        });

    for item in builder.build() {
        if scanned >= limits.max_scan_entries || Instant::now() >= deadline {
            hit_scan_limit = true;
            break;
        }
        let Ok(entry) = item else {
            continue;
        };
        if entry.depth() == 0 {
            continue;
        }
        scanned += 1;

        let Some(rel) = relative_slash_path(root, entry.path()) else {
            continue;
        };
        if matches!(
            evaluate_tool_policy(ToolKind::Read, &rel, grants),
            ApprovalDecision::Deny(_)
        ) {
            continue;
        }

        let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
        let depth = entry.depth();
        if !is_dir && let Some(top) = rel.split('/').next()
            && rel.contains('/')
        {
            *dir_file_counts.entry(top.to_owned()).or_insert(0) += 1;
        }
        if depth > limits.max_depth {
            continue;
        }
        let (parent, name) = split_parent(&rel);
        children.entry(parent).or_default().push(TreeEntry {
            name,
            rel_path: rel,
            is_dir,
        });
    }

    // Sort deterministically: key manifests first at root, then directories, then files.
    for (parent, list) in &mut children {
        let is_root = parent.is_empty();
        list.sort_by(|a, b| {
            if is_root {
                let am = manifest_rank(&a.name);
                let bm = manifest_rank(&b.name);
                if am != bm {
                    return am.cmp(&bm);
                }
            }
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.name.cmp(&b.name))
        });
    }

    let mut lines: Vec<String> = Vec::new();
    let mut entries_shown = 0usize;
    let mut truncated = hit_scan_limit;

    let root_entries = children.get("").cloned().unwrap_or_default();
    let manifests: Vec<&TreeEntry> = root_entries
        .iter()
        .filter(|e| !e.is_dir && manifest_rank(&e.name) < usize::MAX)
        .collect();
    if !manifests.is_empty() {
        let list = manifests
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("Ключевые файлы: {list}"));
    }

    let mut stack: Vec<(String, usize, usize, usize)> = children
        .get("")
        .map(|list| vec![(String::new(), 0, 0, list.len().min(limits.max_entries_per_dir))])
        .unwrap_or_default();
    while let Some((parent, depth, idx, limit_here)) = stack.last_mut() {
        let Some(list) = children.get(parent.as_str()) else {
            stack.pop();
            continue;
        };
        let indent = "  ".repeat(*depth);
        if *idx >= *limit_here {
            if list.len() > *limit_here && entries_shown < limits.max_entries {
                truncated = true;
                lines.push(format!("{indent}... (+{})", list.len() - *limit_here));
            }
            stack.pop();
            continue;
        }
        if entries_shown >= limits.max_entries {
            truncated = true;
            break;
        }
        let entry = &list[*idx];
        *idx += 1;
        if entry.is_dir {
            let count_suffix = if *depth == 0 {
                dir_file_counts
                    .get(&entry.name)
                    .filter(|&&c| c > 0)
                    .map(|c| format!(" ({c} ф.)"))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            lines.push(format!("{indent}{}/{count_suffix}", entry.name));
            entries_shown += 1;
            let next_depth = *depth + 1;
            if next_depth < limits.max_depth
                && let Some(child_list) = children.get(&entry.rel_path)
            {
                let child_limit = child_list.len().min(limits.max_entries_per_dir);
                stack.push((entry.rel_path.clone(), next_depth, 0, child_limit));
            }
        } else {
            lines.push(format!("{indent}{}", entry.name));
            entries_shown += 1;
        }
    }

    if truncated {
        lines.push("... (часть файлов скрыта лимитом обзора)".to_owned());
    }

    let mut text = lines.join("\n");
    if text.chars().count() > limits.max_chars {
        truncated = true;
        text = truncate_to_line_boundary(&text, limits.max_chars);
    }
    if text.trim().is_empty() {
        text = "(папка пуста или все файлы скрыты правилами игнорирования)".to_owned();
    }

    ProjectMap {
        text,
        entries_shown,
        truncated,
    }
}

/// Builds a direct zero-token Russian listing for `TaskRoute::FileList`.
pub fn build_file_list_response(
    jail: &WorkspaceJail,
    grants: &SessionGrants,
    limits: MapLimits,
) -> String {
    let map = build_project_map(jail, grants, limits);
    format!("Файлы в рабочей папке:\n\n{}", map.text)
}

/// Lists one directory inside `jail` deterministically without spawning a shell.
pub fn list_dir(
    jail: &WorkspaceJail,
    grants: &SessionGrants,
    rel_path: Option<&str>,
    max_entries: usize,
) -> Result<ListDirResult, String> {
    let cleaned = rel_path.unwrap_or("").trim().replace('\\', "/");
    let target = if cleaned.is_empty() || cleaned == "." || cleaned == "./" {
        jail.root().to_path_buf()
    } else {
        jail.resolve(&cleaned).map_err(|err| err.to_string())?
    };
    let rel_dir = relative_slash_path(jail.root(), &target).unwrap_or_default();
    if !rel_dir.is_empty()
        && let ApprovalDecision::Deny(msg) =
            evaluate_tool_policy(ToolKind::Read, &rel_dir, grants)
    {
        return Err(msg);
    }
    let meta = fs::metadata(&target).map_err(|err| err.to_string())?;
    if !meta.is_dir() {
        return Err(format!("path is not a directory: {}", if rel_dir.is_empty() { "." } else { &rel_dir }));
    }

    let cap = max_entries.clamp(1, 200);
    let mut entries = Vec::new();
    let rd = fs::read_dir(&target).map_err(|err| err.to_string())?;
    for item in rd {
        let Ok(entry) = item else {
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || is_ignored_dir_name(&name) {
            continue;
        }
        let child_rel = if rel_dir.is_empty() {
            name.clone()
        } else {
            format!("{rel_dir}/{name}")
        };
        if matches!(
            evaluate_tool_policy(ToolKind::Read, &child_rel, grants),
            ApprovalDecision::Deny(_)
        ) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let is_dir = ft.is_dir();
        let size_bytes = if is_dir {
            None
        } else {
            entry.metadata().ok().map(|m| m.len())
        };
        entries.push(DirEntryInfo {
            name,
            is_dir,
            size_bytes,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    let truncated = entries.len() > cap;
    entries.truncate(cap);
    Ok(ListDirResult {
        path: rel_dir,
        entries,
        truncated,
    })
}

fn manifest_rank(name: &str) -> usize {
    KEY_MANIFESTS
        .iter()
        .position(|candidate| candidate.eq_ignore_ascii_case(name))
        .unwrap_or(usize::MAX)
}

fn split_parent(rel: &str) -> (String, String) {
    match rel.rsplit_once('/') {
        Some((parent, name)) => (parent.to_owned(), name.to_owned()),
        None => (String::new(), rel.to_owned()),
    }
}

fn relative_slash_path(root: &Path, path: &Path) -> Option<String> {
    let relative = path.strip_prefix(root).ok()?;
    let parts: Vec<String> = relative
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn truncate_to_line_boundary(text: &str, max_chars: usize) -> String {
    let suffix = "\n... (усечено)";
    if max_chars <= suffix.chars().count() {
        return text.chars().take(max_chars).collect();
    }
    let budget = max_chars.saturating_sub(suffix.chars().count());
    let mut out = String::new();
    for line in text.lines() {
        let extra = if out.is_empty() { 0 } else { 1 } + line.chars().count();
        if out.chars().count() + extra > budget {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(line);
    }
    out.push_str(suffix);
    out
}

const MAX_OUTLINE_FILE_BYTES: u64 = 256 * 1024;
const MAX_OUTLINE_LINE_CHARS: usize = 120;
const MAX_OUTLINE_SCAN_ENTRIES: usize = 5_000;

/// Extracts a deterministic, compact outline of top-level declarations
/// (`fn`/`struct`/`enum`/`trait`/`impl`, `function`/`class`/`interface`/`export`,
/// `def`/`class`) from `.rs`, `.ts`, `.tsx`, `.js`, `.jsx`, and `.py` files.
/// Never emits absolute host paths.
pub fn extract_symbol_outline(
    jail: &WorkspaceJail,
    grants: &SessionGrants,
    max_files: usize,
    max_chars: usize,
) -> String {
    if max_files == 0 || max_chars == 0 {
        return String::new();
    }
    let candidates = collect_outline_candidates(jail, grants);

    let mut blocks: Vec<String> = Vec::new();
    let mut files_included = 0usize;
    for (rel, full_path) in candidates {
        if files_included >= max_files {
            break;
        }
        let Some(lang) = outline_language(&rel) else {
            continue;
        };
        let Ok(meta) = fs::metadata(&full_path) else {
            continue;
        };
        if meta.len() > MAX_OUTLINE_FILE_BYTES {
            continue;
        }
        let Ok(content) = fs::read_to_string(&full_path) else {
            continue;
        };
        let symbols = extract_file_symbols_with_lines(lang, &content);
        if symbols.is_empty() {
            continue;
        }
        files_included += 1;
        let mut block = String::with_capacity(rel.len() + symbols.len() * 32);
        block.push_str(&rel);
        block.push(':');
        for (_, sym) in symbols {
            block.push_str("\n  ");
            block.push_str(&sym);
        }
        blocks.push(block);
    }

    let joined = blocks.join("\n");
    if joined.chars().count() > max_chars {
        truncate_to_line_boundary(&joined, max_chars)
    } else {
        joined
    }
}

/// Extracts a symbol outline with 1-based line numbers ranked by relevance to `query`.
///
/// Files matching query tokens in their path/name or symbol signatures appear first
/// (ties broken deterministically by relative path). Respects [`evaluate_tool_policy`]
/// and `max_chars`.
pub fn extract_ranked_symbol_outline(
    jail: &WorkspaceJail,
    grants: &SessionGrants,
    query: &str,
    max_files: usize,
    max_chars: usize,
) -> String {
    if max_files == 0 || max_chars == 0 {
        return String::new();
    }
    let query_tokens = tokenize_outline_query(query);
    let candidates = collect_outline_candidates(jail, grants);

    struct RankedOutlineFile {
        score: usize,
        rel_path: String,
        symbols: Vec<(usize, String)>,
    }

    let mut scored: Vec<RankedOutlineFile> = Vec::new();
    for (rel, full_path) in candidates {
        let Some(lang) = outline_language(&rel) else {
            continue;
        };
        let Ok(meta) = fs::metadata(&full_path) else {
            continue;
        };
        if meta.len() > MAX_OUTLINE_FILE_BYTES {
            continue;
        }
        let Ok(content) = fs::read_to_string(&full_path) else {
            continue;
        };
        let symbols = extract_file_symbols_with_lines(lang, &content);
        if symbols.is_empty() {
            continue;
        }
        let score = score_outline_file(&rel, &symbols, &query_tokens);
        scored.push(RankedOutlineFile {
            score,
            rel_path: rel,
            symbols,
        });
    }

    scored.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.rel_path.cmp(&b.rel_path)));

    let mut blocks: Vec<String> = Vec::new();
    for item in scored.into_iter().take(max_files) {
        let mut block = String::with_capacity(item.rel_path.len() + item.symbols.len() * 40);
        block.push_str(&item.rel_path);
        block.push(':');
        for (line_no, sym) in item.symbols {
            block.push_str(&format!("\n  {line_no}  {sym}"));
        }
        blocks.push(block);
    }

    let joined = blocks.join("\n");
    if joined.chars().count() > max_chars {
        truncate_to_line_boundary(&joined, max_chars)
    } else {
        joined
    }
}

fn collect_outline_candidates(
    jail: &WorkspaceJail,
    grants: &SessionGrants,
) -> Vec<(String, std::path::PathBuf)> {
    let root = jail.root();
    let mut candidates: Vec<(String, std::path::PathBuf)> = Vec::new();
    let mut scanned = 0usize;

    let mut builder = WalkBuilder::new(root);
    builder
        .standard_filters(true)
        .hidden(true)
        .parents(false)
        .git_global(false)
        .require_git(false)
        .follow_links(false)
        .sort_by_file_name(|a, b| a.to_string_lossy().cmp(&b.to_string_lossy()))
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                let name = entry.file_name().to_string_lossy();
                if is_ignored_dir_name(&name) {
                    return false;
                }
            }
            true
        });

    for item in builder.build() {
        if scanned >= MAX_OUTLINE_SCAN_ENTRIES {
            break;
        }
        let Ok(entry) = item else {
            continue;
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        scanned += 1;
        let Some(rel) = relative_slash_path(root, entry.path()) else {
            continue;
        };
        if outline_language(&rel).is_none() {
            continue;
        }
        if matches!(
            evaluate_tool_policy(ToolKind::Read, &rel, grants),
            ApprovalDecision::Deny(_)
        ) {
            continue;
        }
        candidates.push((rel, entry.into_path()));
    }

    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates
}

fn tokenize_outline_query(query: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    for raw in query.split(|ch: char| !ch.is_alphanumeric() && ch != '_') {
        let lower = raw.trim_matches('_').to_lowercase();
        if lower.chars().count() >= 2 && !tokens.contains(&lower) {
            tokens.push(lower);
        }
    }
    tokens
}

fn score_outline_file(rel: &str, symbols: &[(usize, String)], tokens: &[String]) -> usize {
    if tokens.is_empty() {
        return 0;
    }
    let rel_lower = rel.to_lowercase();
    let file_name = rel_lower
        .rsplit_once('/')
        .map(|(_, name)| name)
        .unwrap_or(&rel_lower);
    let mut score = 0usize;
    for tok in tokens {
        if file_name.contains(tok.as_str()) {
            score = score.saturating_add(20);
        } else if rel_lower.contains(tok.as_str()) {
            score = score.saturating_add(10);
        }
        let mut hits = 0usize;
        for (_, sym) in symbols {
            if sym.to_lowercase().contains(tok.as_str()) {
                hits += 1;
            }
        }
        if hits > 0 {
            score = score.saturating_add(12 + hits.min(5).saturating_mul(2));
        }
    }
    score
}

#[derive(Clone, Copy)]
enum OutlineLang {
    Rust,
    JsTs,
    Python,
}

fn outline_language(rel_path: &str) -> Option<OutlineLang> {
    let (_, ext) = rel_path.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "rs" => Some(OutlineLang::Rust),
        "ts" | "tsx" | "js" | "jsx" => Some(OutlineLang::JsTs),
        "py" => Some(OutlineLang::Python),
        _ => None,
    }
}

fn extract_file_symbols_with_lines(lang: OutlineLang, content: &str) -> Vec<(usize, String)> {
    let mut symbols = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        // Focus strictly on top-level declarations to keep the outline compact.
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let matched = match lang {
            OutlineLang::Rust => is_rust_top_level(trimmed),
            OutlineLang::JsTs => is_jsts_top_level(trimmed),
            OutlineLang::Python => is_python_top_level(trimmed),
        };
        if matched {
            symbols.push((idx + 1, clean_symbol_line(trimmed)));
        }
    }
    symbols
}

fn is_rust_top_level(line: &str) -> bool {
    let mut rest = line;
    if let Some(after) = strip_rust_visibility(rest) {
        rest = after;
    }
    for kw in ["default ", "unsafe ", "async ", "const "] {
        if let Some(after) = rest.strip_prefix(kw) {
            rest = after;
        }
    }
    if let Some(after) = rest.strip_prefix("extern ") {
        // Skip `extern crate ...;` and handle `extern "C" fn ...`.
        if let Some((_, tail)) = after.split_once(' ')
            && tail.trim_start().starts_with("fn ")
        {
            rest = tail.trim_start();
        } else {
            return false;
        }
    }
    ["fn ", "struct ", "enum ", "trait ", "impl ", "impl<", "type ", "mod "]
        .iter()
        .any(|prefix| rest.starts_with(prefix))
}

fn strip_rust_visibility(line: &str) -> Option<&str> {
    if let Some(after) = line.strip_prefix("pub(") {
        let (_, tail) = after.split_once(')')?;
        return Some(tail.trim_start());
    }
    line.strip_prefix("pub ")
}

fn is_jsts_top_level(line: &str) -> bool {
    let mut rest = line;
    if let Some(after) = rest.strip_prefix("export ") {
        rest = after.trim_start();
        if let Some(after_default) = rest.strip_prefix("default ") {
            rest = after_default.trim_start();
        }
    }
    if let Some(after) = rest.strip_prefix("declare ") {
        rest = after.trim_start();
    }
    if let Some(after) = rest.strip_prefix("async ") {
        rest = after.trim_start();
    }
    if ["function ", "function*", "class ", "interface ", "enum ", "type "]
        .iter()
        .any(|prefix| rest.starts_with(prefix))
    {
        return true;
    }
    line.starts_with("export ")
        && (rest.starts_with("const ") || rest.starts_with("let "))
        && (rest.contains("=>") || rest.contains("function"))
}

fn is_python_top_level(line: &str) -> bool {
    line.starts_with("def ") || line.starts_with("async def ") || line.starts_with("class ")
}

fn clean_symbol_line(line: &str) -> String {
    let without_body = line
        .split_once('{')
        .map(|(head, _)| head)
        .unwrap_or(line)
        .trim_end();
    if without_body.chars().count() <= MAX_OUTLINE_LINE_CHARS {
        return without_body.to_owned();
    }
    let mut out = String::new();
    out.extend(
        without_body
            .chars()
            .take(MAX_OUTLINE_LINE_CHARS.saturating_sub(1)),
    );
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hubneuro-project-map-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn write(&self, rel: &str, content: &str) {
            let full = self.0.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, content).unwrap();
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn builds_deterministic_map_skipping_ignored_dirs_and_respecting_gitignore() {
        let dir = TempDir::new("basic");
        dir.write(".gitignore", "ignored_dir/\nsecret.log\n");
        dir.write("Cargo.toml", "[package]\nname = \"demo\"\n");
        dir.write("README.md", "# Demo\n");
        dir.write("src/main.rs", "fn main() {}\n");
        dir.write("src/lib.rs", "pub fn x() {}\n");
        dir.write("node_modules/pkg/index.js", "");
        dir.write("target/debug/app", "");
        dir.write(".git/HEAD", "");
        dir.write("ignored_dir/a.txt", "");
        dir.write("secret.log", "x");
        dir.write("vault.kdbx", "x");

        let jail = WorkspaceJail::new(&dir.0).unwrap();
        let grants = SessionGrants::new();
        let first = build_project_map(&jail, &grants, MapLimits::default());
        let second = build_project_map(&jail, &grants, MapLimits::default());
        assert_eq!(first, second);
        assert!(first.text.contains("Ключевые файлы: Cargo.toml, README.md"));
        assert!(first.text.contains("src/ (2 ф.)"));
        assert!(first.text.contains("main.rs"));
        assert!(!first.text.contains("node_modules"));
        assert!(!first.text.contains("target"));
        assert!(!first.text.contains(".git"));
        assert!(!first.text.contains("ignored_dir"));
        assert!(!first.text.contains("secret.log"));
        assert!(!first.text.contains("vault.kdbx"));
        assert!(!first.text.contains(&dir.0.display().to_string()));
    }

    #[test]
    fn respects_max_entries_per_dir_and_max_chars() {
        let dir = TempDir::new("limits");
        for i in 0..35 {
            dir.write(&format!("file_{i:02}.txt"), "x");
        }
        let jail = WorkspaceJail::new(&dir.0).unwrap();
        let grants = SessionGrants::new();
        let limits = MapLimits {
            max_entries_per_dir: 10,
            max_chars: 140,
            ..MapLimits::default()
        };
        let map = build_project_map(&jail, &grants, limits);
        assert!(map.truncated);
        assert!(map.text.chars().count() <= 140);
    }

    #[test]
    fn list_dir_sorts_dirs_first_and_skips_ignored() {
        let dir = TempDir::new("listdir");
        dir.write("b.txt", "1");
        dir.write("a.txt", "2");
        dir.write("src/lib.rs", "");
        dir.write("target/bin", "");
        dir.write(".ssh/id_rsa", "");
        let jail = WorkspaceJail::new(&dir.0).unwrap();
        let grants = SessionGrants::new();
        let result = list_dir(&jail, &grants, None, 50).unwrap();
        assert_eq!(result.entries.len(), 3);
        assert_eq!(result.entries[0].name, "src");
        assert!(result.entries[0].is_dir);
        assert_eq!(result.entries[1].name, "a.txt");
        assert_eq!(result.entries[2].name, "b.txt");
    }

    #[test]
    fn extract_symbol_outline_parses_top_level_declarations_deterministically() {
        let dir = TempDir::new("outline");
        dir.write(
            "src/lib.rs",
            "pub struct Engine {\n    x: i32,\n}\n\nfn helper(a: i32) -> i32 {\n    let inner = 1;\n    inner\n}\n\npub enum Mode { Auto }\nimpl Engine {\n    pub fn run(&self) {}\n}\n",
        );
        dir.write(
            "web/app.ts",
            "export interface User {\n  id: string;\n}\nexport function greet(u: User) {\n  return u.id;\n}\nexport const format = (s: string) => s;\n",
        );
        dir.write(
            "scripts/tool.py",
            "class Runner:\n    def inside(self):\n        pass\n\ndef main():\n    pass\n",
        );
        dir.write("target/gen.rs", "pub fn ignored() {}\n");
        dir.write("node_modules/pkg/index.js", "export function skip() {}\n");

        let jail = WorkspaceJail::new(&dir.0).unwrap();
        let grants = SessionGrants::new();
        let outline = extract_symbol_outline(&jail, &grants, 10, 2000);
        assert!(outline.contains("scripts/tool.py:"));
        assert!(outline.contains("class Runner:"));
        assert!(outline.contains("def main():"));
        assert!(!outline.contains("def inside"));
        assert!(outline.contains("src/lib.rs:"));
        assert!(outline.contains("pub struct Engine"));
        assert!(outline.contains("fn helper(a: i32) -> i32"));
        assert!(outline.contains("pub enum Mode"));
        assert!(outline.contains("impl Engine"));
        assert!(outline.contains("web/app.ts:"));
        assert!(outline.contains("export interface User"));
        assert!(outline.contains("export function greet(u: User)"));
        assert!(outline.contains("export const format"));
        assert!(!outline.contains("target/gen.rs"));
        assert!(!outline.contains("node_modules"));
        assert!(!outline.contains(&dir.0.display().to_string()));

        let capped = extract_symbol_outline(&jail, &grants, 10, 60);
        assert!(capped.chars().count() <= 60);
    }
}
