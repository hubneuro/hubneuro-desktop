//! User-triggered `CONTINUITY.md` preview, clean `RelayParcel`, and read-only
//! `ExploreBranch` (`Phase 13F`).

use std::fs;
use std::path::{Path, PathBuf};

pub use crate::context::file_ops::{Continuity, OpKind, Proof, ResumeError};
use crate::security::{Digest, Rev, WorkspaceJail, digest_bytes, digest_to_hex, redact_secrets};

pub const CONTINUITY_FORMAT_VERSION: u32 = 1;
pub const MAX_RELAY_BYTES: usize = 128 * 1024;
const MAX_CONTINUITY_CHARS: usize = 8_000;

/// Target path paired with the exact base revision required before relay apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetBaseRev {
    pub rel: PathBuf,
    pub base: Rev,
}

/// Narrow artifact transferred across a clean "Начать чисто" relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Artifact {
    Patch {
        diff: String,
        bases: Vec<TargetBaseRev>,
    },
    File {
        rel: PathBuf,
        rev: Rev,
    },
}

/// Previewed, integrity-stamped package for a new clean session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayParcel {
    artifact: Artifact,
    digest: Digest,
}

impl RelayParcel {
    pub fn artifact(&self) -> &Artifact {
        &self.artifact
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }
}

/// Explicit user consent token required before starting a clean relay session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConsent {
    approved_digest: Digest,
}

impl RelayConsent {
    pub fn approve(parcel: &RelayParcel) -> Self {
        Self {
            approved_digest: parcel.digest(),
        }
    }
}

/// Prepared first turn of a clean relay session (no prior history/memory/skills).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanRelayTurn {
    pub intent: String,
    pub parcel: RelayParcel,
    pub auto_memory_enabled: bool,
    pub auto_external_skills_enabled: bool,
    pub host_rules_enabled: bool,
}

/// Validates and builds a sanitized user-editable `CONTINUITY.md` preview.
///
/// Never writes automatically to disk, skips any prior `CONTINUITY.md` entry,
/// and omits commands, arguments, absolute host paths, keys, `local_only` data,
/// and raw logs.
pub fn render_continuity_preview(continuity: &Continuity, next_step: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Continuity v{CONTINUITY_FORMAT_VERSION}\n\n"));
    let goal = continuity
        .task
        .as_ref()
        .map(|t| redact_secrets(&t.goal))
        .unwrap_or_else(|| "—".to_owned());
    out.push_str(&format!("## Цель\n{}\n\n", truncate_chars(&goal, 400)));

    out.push_str("## Файлы (подтверждённые и спорные)\n");
    for op in &continuity.ops {
        if op.rel.file_name().and_then(|s| s.to_str()) == Some("CONTINUITY.md") {
            continue;
        }
        let kind = match op.kind {
            OpKind::Read => "read",
            OpKind::Create => "create",
            OpKind::Edit => "edit",
            OpKind::Remove => "remove",
            OpKind::Undo => "undo",
            OpKind::Verify => "verify",
            OpKind::UnknownExternal => "unknown",
        };
        let proof = match op.proof {
            Proof::Confirmed => "confirmed",
            Proof::Conflict => "conflict",
            Proof::Unconfirmed => "unconfirmed",
            Proof::Historical => "historical",
        };
        let short_rev = match op.after {
            Some(Rev::Present(d)) => digest_to_hex(&d)[..12].to_owned(),
            Some(Rev::Missing) => "missing".to_owned(),
            None => "none".to_owned(),
        };
        let rel_display = sanitize_rel_display(&op.rel);
        out.push_str(&format!("- `{rel_display}` ({kind}, {proof}, rev `{short_rev}`)\n"));
        if out.chars().count() > MAX_CONTINUITY_CHARS {
            out.push_str("- ...(усечено по безопасному лимиту)\n");
            break;
        }
    }

    if !continuity.unresolved.is_empty() {
        out.push_str("\n## Открытые риски\n");
        out.push_str(&format!("- Неподтверждённых элементов: {}\n", continuity.unresolved.len()));
    }

    let safe_next = redact_secrets(next_step.trim());
    out.push_str(&format!(
        "\n## Следующий шаг\n{}\n",
        if safe_next.is_empty() {
            "—"
        } else {
            &safe_next
        }
    ));
    truncate_chars(&out, MAX_CONTINUITY_CHARS)
}

/// Validates artifact size, workspace containment, base revisions, and secret hygiene.
pub fn prepare_relay(item: Artifact, jail: &WorkspaceJail) -> Result<RelayParcel, ResumeError> {
    let payload_bytes = match &item {
        Artifact::Patch { diff, bases } => {
            if diff.len() > MAX_RELAY_BYTES {
                return Err(ResumeError::InvalidRelay("patch_too_large"));
            }
            if redact_secrets(diff) != *diff {
                return Err(ResumeError::SensitiveBlocked);
            }
            if bases.is_empty() {
                return Err(ResumeError::InvalidRelay("missing_base_revisions"));
            }
            for base in bases {
                verify_disk_rev(jail, &base.rel, base.base)?;
            }
            diff.as_bytes().to_vec()
        }
        Artifact::File { rel, rev } => {
            let resolved = jail
                .resolve(rel)
                .map_err(|_| ResumeError::OutsideWorkspace(rel.display().to_string()))?;
            let meta = fs::metadata(&resolved)
                .map_err(|_| ResumeError::InvalidRelay("file_unreadable"))?;
            if !meta.is_file() {
                return Err(ResumeError::InvalidRelay("file_unreadable"));
            }
            if meta.len() > MAX_RELAY_BYTES as u64 {
                return Err(ResumeError::InvalidRelay("file_too_large"));
            }
            verify_disk_rev(jail, rel, *rev)?;
            let bytes =
                fs::read(&resolved).map_err(|_| ResumeError::InvalidRelay("file_unreadable"))?;
            if bytes.len() > MAX_RELAY_BYTES {
                return Err(ResumeError::InvalidRelay("file_too_large"));
            }
            let scan_text = String::from_utf8_lossy(&bytes);
            if redact_secrets(&scan_text) != scan_text {
                return Err(ResumeError::SensitiveBlocked);
            }
            bytes
        }
    };
    let mut digest_input = Vec::new();
    let canonical_root = dunce::canonicalize(jail.root())
        .unwrap_or_else(|_| jail.root().to_path_buf());
    push_relay_digest_input(
        &mut digest_input,
        canonical_root.as_os_str().as_encoded_bytes(),
        &item,
        &payload_bytes,
    );
    let digest = digest_bytes(&digest_input);
    Ok(RelayParcel {
        artifact: item,
        digest,
    })
}

/// Starts a clean relay turn after checking consent digest and re-verifying base SHAs.
pub fn start_relay(
    parcel: RelayParcel,
    intent: &str,
    approval: RelayConsent,
    jail: &WorkspaceJail,
) -> Result<CleanRelayTurn, ResumeError> {
    if approval.approved_digest != parcel.digest() {
        return Err(ResumeError::InvalidRelay("consent_digest_mismatch"));
    }
    let trimmed = intent.trim();
    if trimmed.is_empty() {
        return Err(ResumeError::InvalidRelay("empty_intent"));
    }
    match parcel.artifact() {
        Artifact::Patch { bases, .. } => {
            for base in bases {
                verify_disk_rev(jail, &base.rel, base.base)?;
            }
        }
        Artifact::File { rel, rev } => {
            verify_disk_rev(jail, rel, *rev)?;
        }
    }
    Ok(CleanRelayTurn {
        intent: redact_secrets(trimmed),
        parcel,
        auto_memory_enabled: false,
        auto_external_skills_enabled: false,
        host_rules_enabled: true,
    })
}

/// Read/search-only exploration branch capped at `<= 1/4` of root budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExploreBranch {
    pub root_budget: u64,
    pub cap: u64,
    pub spent: u64,
    pub base_revs: Vec<TargetBaseRev>,
}

/// User choice when exiting an exploration branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExploreExit {
    Discard,
    KeepArtifact(Artifact),
}

impl ExploreBranch {
    pub fn start(root_budget: u64, base_revs: Vec<TargetBaseRev>) -> Self {
        Self {
            root_budget,
            cap: root_budget / 4,
            spent: 0,
            base_revs,
        }
    }

    /// Denies every mutating, shell, process, or network tool inside exploration.
    pub fn authorize_tool(&self, tool_name: &str) -> Result<(), ResumeError> {
        match tool_name {
            "read_file" | "search_text" | "list_files" => Ok(()),
            other => Err(ResumeError::ToolForbidden(other.to_owned())),
        }
    }

    /// Accounts spend honestly against the `<= 1/4` child cap.
    pub fn record_spend(&mut self, amount: u64) -> Result<(), ResumeError> {
        let next = self
            .spent
            .checked_add(amount)
            .ok_or(ResumeError::BudgetExceeded)?;
        if next > self.cap {
            return Err(ResumeError::BudgetExceeded);
        }
        self.spent = next;
        Ok(())
    }
}

/// Closes an exploration branch; `Discard` keeps spent usage intact and yields `None`.
pub fn finish_explore(
    branch: &ExploreBranch,
    exit: ExploreExit,
    jail: &WorkspaceJail,
) -> Result<(u64, Option<RelayParcel>), ResumeError> {
    match exit {
        ExploreExit::Discard => Ok((branch.spent, None)),
        ExploreExit::KeepArtifact(artifact) => {
            for base in &branch.base_revs {
                verify_disk_rev(jail, &base.rel, base.base)?;
            }
            let parcel = prepare_relay(artifact, jail)?;
            Ok((branch.spent, Some(parcel)))
        }
    }
}

/// Closes an exploration branch and explicitly charges its spent budget to the
/// parent budget. Insufficient parent budget fails closed before producing a parcel.
pub fn finish_explore_charged(
    branch: &ExploreBranch,
    exit: ExploreExit,
    jail: &WorkspaceJail,
    parent_remaining: &mut u64,
) -> Result<Option<RelayParcel>, ResumeError> {
    let next_parent = parent_remaining
        .checked_sub(branch.spent)
        .ok_or(ResumeError::BudgetExceeded)?;
    *parent_remaining = next_parent;
    finish_explore(branch, exit, jail).map(|(_, parcel)| parcel)
}

fn push_relay_digest_input(
    out: &mut Vec<u8>,
    workspace_root: &[u8],
    item: &Artifact,
    payload: &[u8],
) {
    fn push_bytes(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
        out.push(tag);
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(bytes);
    }
    fn push_rev(out: &mut Vec<u8>, rev: Rev) {
        match rev {
            Rev::Missing => out.push(0),
            Rev::Present(digest) => {
                out.push(1);
                out.extend_from_slice(&digest);
            }
        }
    }
    out.extend_from_slice(b"hubneuro.relay.v2\0");
    push_bytes(out, 5, workspace_root);
    match item {
        Artifact::Patch { .. } => {
            out.push(1);
            push_bytes(out, 2, payload);
            if let Artifact::Patch { bases, .. } = item {
                out.extend_from_slice(&(bases.len() as u64).to_le_bytes());
                for base in bases {
                    push_bytes(out, 3, base.rel.as_os_str().as_encoded_bytes());
                    push_rev(out, base.base);
                }
            }
        }
        Artifact::File { rel, rev } => {
            out.push(2);
            push_bytes(out, 4, rel.as_os_str().as_encoded_bytes());
            push_rev(out, *rev);
        }
    }
}

fn verify_disk_rev(jail: &WorkspaceJail, rel: &Path, expected: Rev) -> Result<(), ResumeError> {
    let resolved = jail
        .resolve(rel)
        .map_err(|_| ResumeError::OutsideWorkspace(rel.display().to_string()))?;
    let actual = match fs::read(&resolved) {
        Ok(bytes) => Rev::Present(digest_bytes(&bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Rev::Missing,
        Err(_) => return Err(ResumeError::BaseConflict(sanitize_rel_display(rel))),
    };
    if actual != expected {
        return Err(ResumeError::BaseConflict(sanitize_rel_display(rel)));
    }
    Ok(())
}

fn sanitize_rel_display(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    redact_secrets(raw.trim_start_matches('/'))
}

fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        text.chars().take(max).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explore_blocks_mutating_tools_and_caps_budget_at_quarter() {
        let mut branch = ExploreBranch::start(1_000, Vec::new());
        assert_eq!(branch.cap, 250);
        assert!(branch.authorize_tool("read_file").is_ok());
        assert!(branch.authorize_tool("search_text").is_ok());
        assert!(branch.authorize_tool("write_file").is_err());
        assert!(branch.authorize_tool("run_command").is_err());
        assert!(branch.authorize_tool("web_fetch").is_err());
        assert!(branch.record_spend(200).is_ok());
        assert!(branch.record_spend(51).is_err());
    }

    #[test]
    fn relay_rejects_stale_disk_revision_and_keeps_host_rules_only() {
        let dir = std::env::temp_dir().join(format!(
            "hubneuro-relay-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("note.txt");
        fs::write(&file, b"v1").expect("write");
        let jail = WorkspaceJail::new(&dir).expect("jail");
        let rev1 = Rev::Present(digest_bytes(b"v1"));

        let parcel = prepare_relay(
            Artifact::File {
                rel: PathBuf::from("note.txt"),
                rev: rev1,
            },
            &jail,
        )
        .expect("parcel");
        let consent = RelayConsent::approve(&parcel);

        // External drift invalidates relay without touching disk.
        fs::write(&file, b"v2").expect("drift");
        let err = start_relay(parcel, "Продолжить", consent, &jail);
        assert!(matches!(err, Err(ResumeError::BaseConflict(_))));
        assert_eq!(fs::read(&file).expect("read"), b"v2");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn relay_digest_binds_workspace_root_and_explore_charges_parent() {
        let root_a = std::env::temp_dir().join(format!(
            "hubneuro-relay-root-a-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let root_b = root_a.with_extension("b");
        let _ = fs::remove_dir_all(&root_a);
        let _ = fs::remove_dir_all(&root_b);
        fs::create_dir_all(&root_a).expect("mkdir a");
        fs::create_dir_all(&root_b).expect("mkdir b");
        let content = b"same";
        fs::write(root_a.join("note.txt"), content).expect("write a");
        fs::write(root_b.join("note.txt"), content).expect("write b");
        let jail_a = WorkspaceJail::new(&root_a).expect("jail a");
        let jail_b = WorkspaceJail::new(&root_b).expect("jail b");
        let rev = Rev::Present(digest_bytes(content));
        let item = Artifact::File {
            rel: PathBuf::from("note.txt"),
            rev,
        };
        let parcel_a = prepare_relay(item.clone(), &jail_a).expect("parcel a");
        let parcel_b = prepare_relay(item, &jail_b).expect("parcel b");
        assert_ne!(parcel_a.digest(), parcel_b.digest());

        let mut branch = ExploreBranch::start(1_000, Vec::new());
        branch.record_spend(120).expect("spend");
        let mut parent = 200;
        let parcel = finish_explore_charged(&branch, ExploreExit::Discard, &jail_a, &mut parent)
            .expect("charge");
        assert!(parcel.is_none());
        assert_eq!(parent, 80);
        let mut tight_parent = 50;
        assert!(matches!(
            finish_explore_charged(&branch, ExploreExit::Discard, &jail_a, &mut tight_parent),
            Err(ResumeError::BudgetExceeded)
        ));
        assert_eq!(tight_parent, 50);
        let _ = fs::remove_dir_all(&root_a);
        let _ = fs::remove_dir_all(&root_b);
    }
}
