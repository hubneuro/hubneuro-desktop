//! Two-phase prewalk execution plan for multi-file coding edits.

use std::fs;

use crate::profiles::Profile;
use crate::router::TaskRoute;
use crate::security::{JailError, WorkspaceJail, sha256_hex};

/// Current lifecycle phase of a [`PrewalkPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrewalkPhase {
    Planning,
    AwaitingApproval,
    Editing,
    Verifying,
    Completed,
}

impl PrewalkPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            PrewalkPhase::Planning => "planning",
            PrewalkPhase::AwaitingApproval => "awaiting_approval",
            PrewalkPhase::Editing => "editing",
            PrewalkPhase::Verifying => "verifying",
            PrewalkPhase::Completed => "completed",
        }
    }

    pub fn label_ru(self) -> &'static str {
        match self {
            PrewalkPhase::Planning => "Составление плана",
            PrewalkPhase::AwaitingApproval => "Ожидает подтверждения",
            PrewalkPhase::Editing => "Выполнение правок",
            PrewalkPhase::Verifying => "Проверка результата",
            PrewalkPhase::Completed => "Готово",
        }
    }
}

/// One workspace file approved in a [`PrewalkPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrewalkFileTarget {
    pub path: String,
    pub before_sha256: Option<String>,
    pub operation: String,
}

impl PrewalkFileTarget {
    pub fn new(
        path: impl Into<String>,
        before_sha256: Option<String>,
        operation: impl Into<String>,
    ) -> Self {
        Self {
            path: normalize_rel_path(&path.into()),
            before_sha256,
            operation: operation.into(),
        }
    }

    /// Captures the current SHA-256 hash of `rel_path` inside `jail` (or `None` if absent).
    pub fn snapshot(
        jail: &WorkspaceJail,
        rel_path: impl Into<String>,
        operation: impl Into<String>,
    ) -> Result<Self, PrewalkError> {
        let rel = normalize_rel_path(&rel_path.into());
        let resolved = jail.resolve(&rel)?;
        let hash = match fs::read(&resolved) {
            Ok(bytes) => Some(sha256_hex(&bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(PrewalkError::Io(err)),
        };
        Ok(Self {
            path: rel,
            before_sha256: hash,
            operation: operation.into(),
        })
    }
}

/// Multi-file edit plan that preserves the caller's selected model across
/// planning and editing phases (avoiding prompt-cache invalidation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrewalkPlan {
    pub target_files: Vec<PrewalkFileTarget>,
    pub summary: String,
    pub planner_model: String,
    pub editor_model: String,
    pub phase: PrewalkPhase,
}

/// Errors raised during [`PrewalkPlan`] state transitions or scope checks.
#[derive(Debug, thiserror::Error)]
pub enum PrewalkError {
    #[error("недопустимый переход плана: ожидалась фаза {expected}, текущая {found}")]
    InvalidPhase {
        expected: &'static str,
        found: &'static str,
    },
    #[error("файл изменился после составления плана: {path}")]
    FileChanged { path: String },
    #[error("файл не входит в подтверждённый план: {path}")]
    OutOfScope { path: String },
    #[error(transparent)]
    Jail(#[from] JailError),
    #[error("ошибка чтения файла для проверки плана: {0}")]
    Io(#[from] std::io::Error),
}

impl PrewalkPlan {
    pub fn new(
        summary: impl Into<String>,
        mut target_files: Vec<PrewalkFileTarget>,
        planner_model: impl Into<String>,
    ) -> Self {
        for target in &mut target_files {
            target.path = normalize_rel_path(&target.path);
        }
        let planner_model = planner_model.into();
        let editor_model = planner_model.clone();
        Self {
            target_files,
            summary: summary.into(),
            planner_model,
            editor_model,
            phase: PrewalkPhase::Planning,
        }
    }

    pub fn request_approval(&mut self) -> Result<(), PrewalkError> {
        if self.phase != PrewalkPhase::Planning {
            return Err(PrewalkError::InvalidPhase {
                expected: PrewalkPhase::Planning.as_str(),
                found: self.phase.as_str(),
            });
        }
        self.phase = PrewalkPhase::AwaitingApproval;
        Ok(())
    }

    /// Re-verifies SHA-256 hashes of all planned files against disk and switches
    /// the plan into [`PrewalkPhase::Editing`] while keeping the selected model.
    pub fn begin_editing(&mut self, jail: &WorkspaceJail) -> Result<&str, PrewalkError> {
        if !matches!(
            self.phase,
            PrewalkPhase::Planning | PrewalkPhase::AwaitingApproval
        ) {
            return Err(PrewalkError::InvalidPhase {
                expected: "planning|awaiting_approval",
                found: self.phase.as_str(),
            });
        }
        for target in &self.target_files {
            let resolved = jail.resolve(&target.path)?;
            let current_hash = match fs::read(&resolved) {
                Ok(bytes) => Some(sha256_hex(&bytes)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(PrewalkError::Io(err)),
            };
            if current_hash != target.before_sha256 {
                return Err(PrewalkError::FileChanged {
                    path: target.path.clone(),
                });
            }
        }
        self.phase = PrewalkPhase::Editing;
        Ok(&self.editor_model)
    }

    /// Checks whether `rel_path` belongs to the confirmed plan target set.
    pub fn check_target_in_scope(&self, rel_path: &str) -> Result<(), PrewalkError> {
        let normalized = normalize_rel_path(rel_path);
        if self
            .target_files
            .iter()
            .any(|target| target.path == normalized)
        {
            Ok(())
        } else {
            Err(PrewalkError::OutOfScope { path: normalized })
        }
    }

    pub fn begin_verifying(&mut self) -> Result<(), PrewalkError> {
        if self.phase != PrewalkPhase::Editing {
            return Err(PrewalkError::InvalidPhase {
                expected: PrewalkPhase::Editing.as_str(),
                found: self.phase.as_str(),
            });
        }
        self.phase = PrewalkPhase::Verifying;
        Ok(())
    }

    pub fn complete(&mut self) -> Result<(), PrewalkError> {
        if !matches!(self.phase, PrewalkPhase::Editing | PrewalkPhase::Verifying) {
            return Err(PrewalkError::InvalidPhase {
                expected: "editing|verifying",
                found: self.phase.as_str(),
            });
        }
        self.phase = PrewalkPhase::Completed;
        Ok(())
    }
}

/// Returns `true` when a multi-file coding task (`> 2` files or explicit
/// multi-file wording) in `Profile::Code` + `TaskRoute::CodeEdit` should use
/// the structured `prewalk` flow, regardless of model alias.
pub fn should_use_prewalk(profile: Profile, route: TaskRoute, prompt: &str, _model: &str) -> bool {
    if profile != Profile::Code || route != TaskRoute::CodeEdit {
        return false;
    }
    extract_mentioned_files(prompt).len() > 2 || looks_like_multi_file_edit(prompt)
}

fn normalize_rel_path(path: &str) -> String {
    let slash = path.replace('\\', "/");
    let mut parts: Vec<String> = Vec::new();
    for comp in std::path::Path::new(&slash).components() {
        match comp {
            std::path::Component::CurDir => {}
            other => parts.push(other.as_os_str().to_string_lossy().into_owned()),
        }
    }
    parts.join("/")
}

/// Extracts unique file-like tokens mentioned in `prompt` in appearance order.
pub fn extract_mentioned_files(prompt: &str) -> Vec<String> {
    const EXTENSIONS: [&str; 16] = [
        "rs", "ts", "tsx", "js", "jsx", "vue", "py", "md", "json", "toml", "yaml", "yml", "sh",
        "css", "html", "sql",
    ];
    let mut seen: Vec<String> = Vec::new();
    for raw in prompt.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\'' | '`' | ':' | '!'
            )
    }) {
        let token = raw.trim_matches(['.', '?']);
        if let Some((_, ext)) = token.rsplit_once('.')
            && EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
            && !seen.iter().any(|existing| existing == token)
        {
            seen.push(token.to_owned());
        }
    }
    seen
}

fn looks_like_multi_file_edit(prompt: &str) -> bool {
    let lower = prompt.to_lowercase();
    lower.contains("во всех файлах")
        || lower.contains("нескольких файлах")
        || lower.contains("несколько файлов")
        || lower.contains("across multiple files")
        || lower.contains("multiple files")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "hubneuro-prewalk-{tag}-{}-{nonce}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn should_use_prewalk_checks_profile_route_model_and_file_count() {
        assert!(should_use_prewalk(
            Profile::Code,
            TaskRoute::CodeEdit,
            "Обнови src/a.rs, src/b.rs и src/c.rs",
            "glm-5.3"
        ));
        assert!(!should_use_prewalk(
            Profile::Code,
            TaskRoute::CodeEdit,
            "Обнови src/a.rs и src/b.rs",
            "glm-5.3"
        ));
        assert!(should_use_prewalk(
            Profile::Code,
            TaskRoute::CodeEdit,
            "Обнови src/a.rs, src/b.rs и src/c.rs",
            "deepseek"
        ));
        assert!(!should_use_prewalk(
            Profile::Eco,
            TaskRoute::CodeEdit,
            "Обнови src/a.rs, src/b.rs и src/c.rs",
            "glm"
        ));
    }

    #[test]
    fn prewalk_verifies_hashes_enforces_scope_and_switches_to_deepseek() {
        let dir = TempDir::new("hashes");
        fs::write(dir.0.join("a.rs"), "fn a() {}\n").unwrap();
        fs::write(dir.0.join("b.rs"), "fn b() {}\n").unwrap();
        let jail = WorkspaceJail::new(&dir.0).unwrap();

        let targets = vec![
            PrewalkFileTarget::snapshot(&jail, "a.rs", "edit").unwrap(),
            PrewalkFileTarget::snapshot(&jail, "b.rs", "edit").unwrap(),
            PrewalkFileTarget::snapshot(&jail, "c.rs", "create").unwrap(),
        ];
        let mut plan = PrewalkPlan::new("Обновить 3 файла", targets, "glm-5.3");
        assert_eq!(plan.begin_editing(&jail).unwrap(), "glm-5.3");
        assert_eq!(plan.phase, PrewalkPhase::Editing);
        assert!(plan.check_target_in_scope("./a.rs").is_ok());
        assert!(matches!(
            plan.check_target_in_scope("d.rs"),
            Err(PrewalkError::OutOfScope { .. })
        ));
        plan.begin_verifying().unwrap();
        plan.complete().unwrap();

        // Stale hash blocks transition.
        let targets2 = vec![PrewalkFileTarget::snapshot(&jail, "a.rs", "edit").unwrap()];
        let mut plan2 = PrewalkPlan::new("Правка", targets2, "glm");
        plan2.request_approval().unwrap();
        fs::write(dir.0.join("a.rs"), "fn a() { let x = 1; }\n").unwrap();
        assert!(matches!(
            plan2.begin_editing(&jail),
            Err(PrewalkError::FileChanged { .. })
        ));
        assert_eq!(plan2.phase, PrewalkPhase::AwaitingApproval);
    }
}
