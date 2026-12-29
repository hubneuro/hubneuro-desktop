//! Non-system segment assembly, exact pressure thresholds (`70%` / `85%`),
//! whole-batch compaction boundaries, and resolved-error projection purge.

use rusqlite::{OptionalExtension, params};
use serde_json::json;

use crate::gateway::ChatMessage;
use crate::profiles::{Profile, system_prompt};
use crate::security::Digest;
use crate::tools::ToolPack;

use super::inventory::{ContextError, ContextInventory, STATIC_DATA_BOUNDARY, source_kind_str};

/// Exact window pressure band computed via integer arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pressure {
    /// `< 70%` of model window.
    Normal,
    /// `70%..85%` of model window — tighten future slices and deduplicate.
    Conserve,
    /// `>= 85%` of model window — seal segment on whole tool-batch boundary.
    Seal,
}

impl Pressure {
    pub const fn label_ru(self) -> &'static str {
        match self {
            Pressure::Normal => "Норма",
            Pressure::Conserve => "Экономия",
            Pressure::Seal => "Сжатие",
        }
    }
}

/// Classifies window pressure using exact `u128` comparisons (no float drift).
///
/// - `< 70%` -> [`Pressure::Normal`]
/// - `>= 70% && < 85%` -> [`Pressure::Conserve`]
/// - `>= 85%` -> [`Pressure::Seal`]
pub fn classify_pressure(demand_tokens: u64, window_tokens: u64) -> Pressure {
    if window_tokens == 0 {
        return Pressure::Seal;
    }
    let lhs = u128::from(demand_tokens).saturating_mul(100);
    let win = u128::from(window_tokens);
    if lhs >= win.saturating_mul(85) {
        Pressure::Seal
    } else if lhs >= win.saturating_mul(70) {
        Pressure::Conserve
    } else {
        Pressure::Normal
    }
}

/// Cache-stability identity key for one prompt segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentKey {
    pub segment: u32,
    pub model: String,
    pub tool_pack: ToolPack,
    pub consent_digest: Digest,
    pub prefix_sha256: Digest,
}

/// Immutable consent state verified against SQLite immediately before sending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentStamp {
    pub folder: Digest,
    pub policy_rev: u16,
    pub generation: u64,
    pub approved: Digest,
}

impl ConsentStamp {
    pub fn from_inventory(
        jail: Option<&crate::security::WorkspaceJail>,
        policy_rev: u16,
        generation: u64,
        inv: &ContextInventory,
    ) -> Self {
        let folder = jail
            .map(super::import::folder_digest)
            .unwrap_or_else(|| crate::security::digest_bytes(&[]));
        Self {
            folder,
            policy_rev,
            generation,
            approved: compute_approved_digest(&inv.approved_payloads),
        }
    }
}

/// Length-prefixed digest over approved external payloads `(kind, scope, id, sha256)`.
pub fn compute_approved_digest(payloads: &[super::inventory::ApprovedSourcePayload]) -> Digest {
    let mut entries: Vec<(&str, String, &str, &str)> = payloads
        .iter()
        .map(|p| {
            (
                source_kind_str(p.kind),
                super::cost::scope_label(&p.scope),
                p.id.as_str(),
                p.sha256.as_str(),
            )
        })
        .collect();
    entries.sort_unstable();
    let mut buf = Vec::new();
    buf.extend_from_slice(b"hubneuro.consent.approved.v1\0");
    for (kind, scope, id, sha) in entries {
        for field in [kind.as_bytes(), scope.as_bytes(), id.as_bytes(), sha.as_bytes()] {
            buf.extend_from_slice(&(field.len() as u64).to_le_bytes());
            buf.extend_from_slice(field);
        }
    }
    crate::security::digest_bytes(&buf)
}

/// Short synchronous check that every approved external source in `inv` still
/// matches the current folder, policy revision, and SQLite v9 consent rows.
/// Never held across an `.await` point.
pub fn verify_consent_stamp(
    storage: &crate::storage::Storage,
    jail: Option<&crate::security::WorkspaceJail>,
    inv: &ContextInventory,
    expected: &ConsentStamp,
) -> Result<(), ContextError> {
    if expected.policy_rev != hubneuro_skills::AUDIT_POLICY_REV {
        return Err(ContextError::Io(
            "правила проверки согласий обновились — пересоберите запрос".to_owned(),
        ));
    }
    let live_generation = inv.consent_generation;
    if expected.generation == 0 || expected.generation != live_generation {
        return Err(ContextError::Io(
            "поколение согласий не совпадает с действующим — пересоберите запрос".to_owned(),
        ));
    }
    let current_folder = jail
        .map(super::import::folder_digest)
        .unwrap_or_else(|| crate::security::digest_bytes(&[]));
    if current_folder != expected.folder {
        return Err(ContextError::Io(
            "рабочая папка изменилась перед отправкой запроса".to_owned(),
        ));
    }
    let current_approved = compute_approved_digest(&inv.approved_payloads);
    if current_approved != expected.approved {
        return Err(ContextError::Io(
            "набор одобренных источников изменился перед отправкой запроса".to_owned(),
        ));
    }
    let Some(jail) = jail else {
        if !inv.approved_payloads.is_empty() {
            return Err(ContextError::Io(
                "внешние источники недоступны без открытой рабочей папки".to_owned(),
            ));
        }
        return Ok(());
    };
    let folder_id = crate::memory::normalize_folder_id(jail.root());
    let mut required: Vec<(String, String)> = Vec::new();
    for payload in &inv.approved_payloads {
        let key = match payload.kind {
            hubneuro_skills::SourceKind::Rules => super::inventory::CONSENT_SOURCE_RULES.to_owned(),
            hubneuro_skills::SourceKind::Agents => {
                super::inventory::CONSENT_SOURCE_AGENTS.to_owned()
            }
            hubneuro_skills::SourceKind::Design => {
                super::inventory::CONSENT_SOURCE_DESIGN.to_owned()
            }
            hubneuro_skills::SourceKind::ProjectSkill => {
                let valid_id = hubneuro_skills::parse_external_id(&payload.id).map_err(|_| {
                    ContextError::Io("некорректный идентификатор проектного навыка".to_owned())
                })?;
                super::import::consent_source_project_skill_v2(&valid_id)
            }
            hubneuro_skills::SourceKind::UserSkill => {
                let valid_id = hubneuro_skills::parse_external_id(&payload.id).map_err(|_| {
                    ContextError::Io("некорректный идентификатор пользовательского навыка".to_owned())
                })?;
                super::import::consent_source_user_skill_v2(&valid_id)
            }
            _ => {
                return Err(ContextError::Io(
                    "неизвестный тип внешнего источника".to_owned(),
                ));
            }
        };
        required.push((key, payload.sha256.clone()));
    }
    let all_match = storage
        .with_read_transaction(|conn| {
            let mut stmt = conn.prepare(
                "SELECT content_sha256 FROM project_skill_consents
                 WHERE folder_id = ?1 AND source = ?2",
            )?;
            for (key, expected_sha) in &required {
                let stored: Option<String> = stmt
                    .query_row(params![folder_id, key], |row| row.get(0))
                    .optional()?;
                match stored {
                    Some(sha) if sha.eq_ignore_ascii_case(expected_sha) => {}
                    _ => return Ok(false),
                }
            }
            Ok(true)
        })
        .map_err(|err| ContextError::Io(format!("не удалось проверить согласие: {err}")))?;
    if !all_match {
        return Err(ContextError::Io(
            "согласие на внешний источник отозвано или изменилось — пересоберите запрос"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Returns `true` whenever a new segment must be opened.
pub fn should_rotate_segment(prev: &SegmentKey, next: &SegmentKey) -> bool {
    prev.model != next.model
        || prev.tool_pack != next.tool_pack
        || prev.consent_digest != next.consent_digest
        || prev.prefix_sha256 != next.prefix_sha256
}

/// Builds the immutable static system prompt with the non-privilege boundary notice.
pub fn static_system_message(profile: Profile) -> ChatMessage {
    ChatMessage::system(format!("{}\n\n{STATIC_DATA_BOUNDARY}", system_prompt(profile)))
}

/// Serializes the unprivileged `context_data` payload as deterministic JSON.
///
/// Contains ZERO host paths, timestamps, quotas, UUIDs, or `local_only` markers.
pub fn render_context_data_json(inv: &ContextInventory) -> String {
    let task_val = inv.task.as_ref().map(|t| {
        json!({
            "goal": t.goal,
            "phase": t.phase.as_str(),
            "status": t.status.as_str(),
            "change_set_id": t.change_set_id,
            "changed_files": t.changed_files,
            "verification_summary": t.verification_summary,
            "verification_cmd": t.verification_cmd,
        })
    });

    let builtins: Vec<serde_json::Value> = inv
        .builtin_payloads
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "sha256": s.sha256,
                "content": s.content,
            })
        })
        .collect();

    let approved_sources: Vec<serde_json::Value> = inv
        .approved_payloads
        .iter()
        .map(|p| {
            json!({
                "kind": source_kind_str(p.kind),
                "scope": match &p.scope {
                    hubneuro_skills::Scope::Bundle => "bundle",
                    hubneuro_skills::Scope::User => "user",
                    hubneuro_skills::Scope::Folder(_) => "folder",
                },
                "id": p.id,
                "sha256": p.sha256,
                "content": p.content,
            })
        })
        .collect();

    let payload = json!({
        "kind": "context_data",
        "host_hints": inv.host_parts,
        "task": task_val,
        "builtins": builtins,
        "approved_sources": approved_sources,
        "slices": inv.slices,
    });
    serde_json::to_string(&payload).unwrap_or_else(|_| "{\"kind\":\"context_data\"}".to_owned())
}

/// Assembles the canonical segment message layout with zero second `system` message:
///
/// `messages[0] = system(static_profile + static_data_boundary)`
/// `messages[1..H] = prior history (user/assistant, no local_only)`
/// `messages[H+1] = user(JSON {kind:"context_data", ...})`
/// `messages[H+2] = user(actual_request)`
pub fn assemble(
    inv: &ContextInventory,
    history: &[ChatMessage],
    prompt: &str,
    profile: Profile,
    _pack: ToolPack,
) -> Result<Vec<ChatMessage>, ContextError> {
    let mut messages = Vec::with_capacity(history.len() + 3);
    messages.push(static_system_message(profile));
    for msg in history {
        // Never allow untrusted history entries to inject a second system role.
        if msg.role == "system" {
            continue;
        }
        messages.push(msg.clone());
    }
    messages.push(ChatMessage::user(render_context_data_json(inv)));
    messages.push(ChatMessage::user(prompt));
    Ok(messages)
}

/// Variant merging `context_data` and `request` into one `user` message for
/// providers that disallow adjacent `user` turns.
pub fn assemble_merged(
    inv: &ContextInventory,
    history: &[ChatMessage],
    prompt: &str,
    profile: Profile,
    _pack: ToolPack,
) -> Result<Vec<ChatMessage>, ContextError> {
    let mut messages = Vec::with_capacity(history.len() + 2);
    messages.push(static_system_message(profile));
    for msg in history {
        if msg.role == "system" {
            continue;
        }
        messages.push(msg.clone());
    }
    let context_data_raw = render_context_data_json(inv);
    let merged = json!({
        "context_data": serde_json::from_str::<serde_json::Value>(&context_data_raw)
            .unwrap_or_else(|_| json!({"kind": "context_data"})),
        "request": prompt,
    });
    messages.push(ChatMessage::user(
        serde_json::to_string(&merged).unwrap_or_else(|_| prompt.to_owned()),
    ));
    Ok(messages)
}

/// Deterministic serialized representation used to verify byte-identical prefixes.
pub fn serialized_prefix_bytes(messages: &[ChatMessage]) -> Vec<u8> {
    serde_json::to_vec(messages).unwrap_or_default()
}

/// Projection record representing one historical error before segment sealing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalErrorRecord {
    pub turn_index: u64,
    pub code: String,
    pub step_ref: String,
    pub resolved: bool,
    pub resolution_note: Option<String>,
    pub raw_detail: String,
}

/// Applies `purgeErrors(3 turns)` strictly inside a **new** segment projection.
///
/// Only errors that are BOTH `resolved == true` AND at least 3 completed user
/// turns old have `raw_detail` replaced by a compact preserved reference (`code`,
/// `step_ref`, `resolution_note`). Open errors and recent errors stay intact.
/// SQLite, receipts, consents, and grants are never mutated.
pub fn purge_resolved_errors_for_new_segment(
    records: &[HistoricalErrorRecord],
    completed_turns: u64,
) -> Vec<HistoricalErrorRecord> {
    records
        .iter()
        .map(|rec| {
            if rec.resolved && completed_turns.saturating_sub(rec.turn_index) >= 3 {
                let note = rec
                    .resolution_note
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("исправлено");
                HistoricalErrorRecord {
                    turn_index: rec.turn_index,
                    code: rec.code.clone(),
                    step_ref: rec.step_ref.clone(),
                    resolved: true,
                    resolution_note: rec.resolution_note.clone(),
                    raw_detail: format!("[purged: {} @ {} — {}]", rec.code, rec.step_ref, note),
                }
            } else {
                rec.clone()
            }
        })
        .collect()
}

/// Splits `entries` into `(older, recent)` without ever separating an
/// `assistant(tool_calls)` message from its following `tool` result messages.
pub fn split_on_whole_tool_batch(
    entries: &[ChatMessage],
    keep_recent: usize,
) -> (Vec<ChatMessage>, Vec<ChatMessage>) {
    if entries.len() <= keep_recent {
        return (Vec::new(), entries.to_vec());
    }
    let mut split_idx = entries.len().saturating_sub(keep_recent);
    // Walk backward if split lands inside a `tool` result run or immediately
    // after an `assistant` message carrying `tool_calls`.
    while split_idx > 0 {
        let at_tool = entries[split_idx].role == "tool";
        let prev_has_calls = entries[split_idx - 1]
            .tool_calls
            .as_ref()
            .is_some_and(|calls| !calls.is_empty());
        if at_tool || prev_has_calls {
            split_idx -= 1;
        } else {
            break;
        }
    }
    (entries[..split_idx].to_vec(), entries[split_idx..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::import::consent_source_project_skill_v2;
    use crate::context::inventory::ApprovedSourcePayload;
    use crate::memory::normalize_folder_id;
    use crate::security::{WorkspaceJail, digest_bytes};
    use crate::storage::Storage;
    use hubneuro_skills::{AUDIT_POLICY_REV, Resolution, Scope, SourceKind, parse_external_id};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn verify_consent_stamp_blocks_external_revoke_and_folder_change() {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir_a = std::env::temp_dir().join(format!("hubneuro_stamp_a_{}_{}", std::process::id(), n));
        let dir_b = std::env::temp_dir().join(format!("hubneuro_stamp_b_{}_{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        std::fs::create_dir_all(&dir_a).expect("dir a");
        std::fs::create_dir_all(&dir_b).expect("dir b");
        let jail_a = WorkspaceJail::new(&dir_a).expect("jail a");
        let jail_b = WorkspaceJail::new(&dir_b).expect("jail b");
        let db = Storage::in_memory().expect("db");
        let folder_id = normalize_folder_id(jail_a.root());
        let id = parse_external_id("clean-skill").expect("id");
        let key = consent_source_project_skill_v2(&id);
        let sha = "a".repeat(64);
        db.grant_project_skill_consent(&folder_id, &key, &sha)
            .expect("grant");

        let inv = ContextInventory {
            items: Vec::new(),
            task: None,
            segment: 1,
            consent_generation: 1,
            prefix_sha256: digest_bytes(b"p"),
            consent_digest: digest_bytes(b"c"),
            total_external_bytes: 10,
            approved_count: 1,
            quarantined_count: 0,
            rejected_count: 0,
            pressure: Pressure::Normal,
            skills: Resolution::default(),
            builtin_payloads: Vec::new(),
            approved_payloads: vec![ApprovedSourcePayload {
                kind: SourceKind::ProjectSkill,
                scope: Scope::Folder(folder_id.clone()),
                id: "clean-skill".to_owned(),
                sha256: sha,
                content: "body".to_owned(),
            }],
            host_parts: Vec::new(),
            slices: Vec::new(),
        };

        let stamp = ConsentStamp::from_inventory(Some(&jail_a), AUDIT_POLICY_REV, 1, &inv);
        assert!(verify_consent_stamp(&db, Some(&jail_a), &inv, &stamp).is_ok());
        assert!(verify_consent_stamp(&db, Some(&jail_b), &inv, &stamp).is_err());

        let zero_gen_stamp = ConsentStamp::from_inventory(Some(&jail_a), AUDIT_POLICY_REV, 0, &inv);
        assert!(verify_consent_stamp(&db, Some(&jail_a), &inv, &zero_gen_stamp).is_err());
        let stale_gen_stamp =
            ConsentStamp::from_inventory(Some(&jail_a), AUDIT_POLICY_REV, 2, &inv);
        assert!(verify_consent_stamp(&db, Some(&jail_a), &inv, &stale_gen_stamp).is_err());

        // Seal/packing increments `segment`, but the consent generation stays unchanged.
        let mut sealed = inv.clone();
        sealed.segment = 2;
        assert!(verify_consent_stamp(&db, Some(&jail_a), &sealed, &stamp).is_ok());
        // A changed consent generation still fails.
        let mut regen = sealed.clone();
        regen.consent_generation = 2;
        assert!(verify_consent_stamp(&db, Some(&jail_a), &regen, &stamp).is_err());

        assert!(db.revoke_source(&folder_id, &key).expect("revoke"));
        assert!(verify_consent_stamp(&db, Some(&jail_a), &inv, &stamp).is_err());
        assert!(verify_consent_stamp(&db, Some(&jail_a), &sealed, &stamp).is_err());

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }
}
