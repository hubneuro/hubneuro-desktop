use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(not(windows))]
use hubneuro_core::{
    CompletionStatus, TaskPhase, TaskStateRecord, ToolPack, assemble, assemble_merged,
    select_history_messages, serialized_prefix_bytes, should_rotate_segment, SegmentKey,
};
use hubneuro_core::{
    CONSENT_SOURCE_AGENTS, CONSENT_SOURCE_DESIGN, CONSENT_SOURCE_RULES, ChatMessage,
    GatewayToolCall, HistoricalErrorRecord, Pressure, Profile, SessionGrants, Storage,
    TaskRoute, WorkspaceJail, classify_pressure, collect_context_with_options,
    consent_source_project_skill_v2, consent_source_user_skill_v2, normalize_folder_id,
    purge_resolved_errors_for_new_segment, sha256_hex, split_on_whole_tool_batch,
};
use hubneuro_skills::{Pick, parse_external_id};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "hubneuro-ctx-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pressure_thresholds_are_exact_without_float_drift() {
    assert_eq!(classify_pressure(6_999, 10_000), Pressure::Normal);
    assert_eq!(classify_pressure(7_000, 10_000), Pressure::Conserve);
    assert_eq!(classify_pressure(8_499, 10_000), Pressure::Conserve);
    assert_eq!(classify_pressure(8_500, 10_000), Pressure::Seal);
    assert_eq!(classify_pressure(0, 0), Pressure::Seal);
}

#[cfg(not(windows))]
#[test]
fn prefix_is_byte_identical_before_append_and_has_zero_second_system_message() {
    let ws = TempDir::new("prefix");
    fs::create_dir_all(ws.0.join(".hubneuro").join("skills").join("custom")).expect("mkdir");
    let rules = b"# Rules\nPrefer minimal diffs.\n";
    let agents = b"# Agents\nCheck edge cases.\n";
    let design = b"# Design\nUse 12px spacing.\n";
    let proj_skill = b"---\nid: custom\ntitle: Custom\ndescription: Custom helper\nmodes: [code]\ntriggers: [custom]\n---\nUse small functions.\n";
    fs::write(ws.0.join(".hubneuro/rules.md"), rules).expect("write rules");
    fs::write(ws.0.join("AGENTS.md"), agents).expect("write agents");
    fs::write(ws.0.join("DESIGN.md"), design).expect("write design");
    fs::write(ws.0.join(".hubneuro/skills/custom/SKILL.md"), proj_skill).expect("write skill");

    let jail = WorkspaceJail::new(&ws.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("ctx", &ws.0.to_string_lossy(), "code", "deepseek")
        .expect("session");
    let folder = normalize_folder_id(jail.root());
    let grants = SessionGrants::new();

    // Before consent, zero external bytes enter context_data.
    let inv_none = collect_context_with_options(
        &storage,
        Some(&jail),
        None,
        sid,
        Profile::Code,
        TaskRoute::CodeEdit,
        "Поправь дизайн экрана",
        false,
        false,
        &Pick::Auto,
        &BTreeSet::new(),
        &grants,
        1,
    )
    .expect("collect unapproved");
    assert_eq!(inv_none.approved_count, 0);
    assert!(inv_none.approved_payloads.is_empty());
    assert!(inv_none.quarantined_count >= 4);

    // Grant ONLY rules.md — must NEVER unlock AGENTS.md, DESIGN.md, or custom skill!
    storage
        .grant_project_skill_consent(&folder, CONSENT_SOURCE_RULES, &sha256_hex(rules))
        .expect("grant rules");
    let inv_rules_only = collect_context_with_options(
        &storage,
        Some(&jail),
        None,
        sid,
        Profile::Code,
        TaskRoute::CodeEdit,
        "Поправь дизайн экрана",
        false,
        false,
        &Pick::Auto,
        &BTreeSet::new(),
        &grants,
        1,
    )
    .expect("collect rules only");
    assert_eq!(inv_rules_only.approved_count, 1);
    assert_eq!(inv_rules_only.approved_payloads[0].id, ".hubneuro/rules.md");

    // Grant AGENTS.md, DESIGN.md, and project skill with scoped keys.
    storage
        .grant_project_skill_consent(&folder, CONSENT_SOURCE_AGENTS, &sha256_hex(agents))
        .expect("grant agents");
    storage
        .grant_project_skill_consent(&folder, CONSENT_SOURCE_DESIGN, &sha256_hex(design))
        .expect("grant design");
    let custom_id = parse_external_id("custom").expect("valid custom id");
    storage
        .grant_project_skill_consent(
            &folder,
            &consent_source_project_skill_v2(&custom_id),
            &sha256_hex(proj_skill),
        )
        .expect("grant custom skill");

    // Non-UI prompt skips DESIGN.md automatically.
    let inv_non_ui = collect_context_with_options(
        &storage,
        Some(&jail),
        None,
        sid,
        Profile::Code,
        TaskRoute::CodeEdit,
        "Исправь расчёт суммы",
        false,
        false,
        &Pick::Auto,
        &BTreeSet::new(),
        &grants,
        1,
    )
    .expect("collect non-ui");
    assert!(
        inv_non_ui
            .approved_payloads
            .iter()
            .all(|p| p.id != "DESIGN.md")
    );

    // UI prompt includes DESIGN.md inside user context_data, NEVER in system!
    let inv_ui = collect_context_with_options(
        &storage,
        Some(&jail),
        None,
        sid,
        Profile::Code,
        TaskRoute::CodeEdit,
        "Поправь дизайн экрана",
        false,
        false,
        &Pick::Auto,
        &BTreeSet::new(),
        &grants,
        1,
    )
    .expect("collect ui");
    assert_eq!(inv_ui.approved_count, 4);

    let history = vec![ChatMessage::user("hi"), ChatMessage::assistant("hello")];
    let base = assemble(&inv_ui, &history, "Поправь дизайн экрана", Profile::Code, ToolPack::Code)
        .expect("assemble");
    assert_eq!(
        base.iter().filter(|m| m.role == "system").count(),
        1,
        "must have exactly ONE static system message"
    );
    assert!(!base[0].content.contains("Prefer minimal diffs."));
    assert!(!base[0].content.contains("Check edge cases."));
    assert!(!base[0].content.contains("Use 12px spacing."));

    let context_msg = &base[base.len() - 2];
    assert_eq!(context_msg.role, "user");
    let json: serde_json::Value = serde_json::from_str(&context_msg.content).expect("context json");
    assert_eq!(json["kind"], "context_data");
    assert!(context_msg.content.contains("Prefer minimal diffs."));
    assert!(context_msg.content.contains("Use 12px spacing."));

    // Byte-identical prefix before append.
    let prefix_before = serialized_prefix_bytes(&base);
    let mut appended = base.clone();
    appended.push(ChatMessage::assistant("ok"));
    let prefix_after = serialized_prefix_bytes(&appended[..base.len()]);
    assert_eq!(prefix_before, prefix_after);

    // Merged variant keeps escaped context_data + request in a single user turn.
    let merged = assemble_merged(
        &inv_ui,
        &history,
        "Поправь дизайн экрана",
        Profile::Code,
        ToolPack::Code,
    )
    .expect("assemble merged");
    assert_eq!(merged.iter().filter(|m| m.role == "system").count(), 1);
    let last_json: serde_json::Value =
        serde_json::from_str(&merged.last().expect("last").content).expect("merged json");
    assert_eq!(last_json["request"], "Поправь дизайн экрана");
    assert_eq!(last_json["context_data"]["kind"], "context_data");

    // 1-byte change invalidates exact SHA-256 consent and rotates segment.
    let mut changed_rules = rules.to_vec();
    changed_rules.push(b'!');
    fs::write(ws.0.join(".hubneuro/rules.md"), &changed_rules).expect("mutate rules");
    let inv_mutated = collect_context_with_options(
        &storage,
        Some(&jail),
        None,
        sid,
        Profile::Code,
        TaskRoute::CodeEdit,
        "Поправь дизайн экрана",
        false,
        false,
        &Pick::Auto,
        &BTreeSet::new(),
        &grants,
        1,
    )
    .expect("collect after 1-byte edit");
    assert_eq!(inv_mutated.approved_count, 3);
    assert!(
        inv_mutated
            .approved_payloads
            .iter()
            .all(|p| p.id != ".hubneuro/rules.md")
    );
    let key1 = SegmentKey {
        segment: 1,
        model: "deepseek".to_owned(),
        tool_pack: ToolPack::Code,
        consent_digest: inv_ui.consent_digest,
        prefix_sha256: inv_ui.prefix_sha256,
    };
    let key2 = SegmentKey {
        segment: 1,
        model: "deepseek".to_owned(),
        tool_pack: ToolPack::Code,
        consent_digest: inv_mutated.consent_digest,
        prefix_sha256: inv_mutated.prefix_sha256,
    };
    assert!(should_rotate_segment(&key1, &key2));

    // Revoking AGENTS.md excludes it immediately.
    assert!(
        storage
            .revoke_project_skill_consent(&folder, CONSENT_SOURCE_AGENTS)
            .expect("revoke")
    );
    let inv_revoked = collect_context_with_options(
        &storage,
        Some(&jail),
        None,
        sid,
        Profile::Code,
        TaskRoute::CodeEdit,
        "Поправь дизайн экрана",
        false,
        false,
        &Pick::Auto,
        &BTreeSet::new(),
        &grants,
        2,
    )
    .expect("collect after revoke");
    assert_eq!(inv_revoked.approved_count, 2);
}

#[cfg(not(windows))]
#[test]
fn user_skill_requires_per_folder_consent_and_long_goal_and_local_only_are_enforced() {
    let ws = TempDir::new("user-skill-ws");
    let user_dir = TempDir::new("user-skill-dir");
    let skill_folder = user_dir.0.join("notes");
    fs::create_dir_all(&skill_folder).expect("mkdir user skill");
    let skill_bytes = b"---\nid: notes\ntitle: Notes\ndescription: Helper\nmodes: [eco]\ntriggers: [notes]\n---\nKeep bullet points short.\n";
    fs::write(skill_folder.join("SKILL.md"), skill_bytes).expect("write user skill");

    let jail = WorkspaceJail::new(&ws.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("long-goal", &ws.0.to_string_lossy(), "eco", "deepseek")
        .expect("session");
    let folder = normalize_folder_id(jail.root());
    let grants = SessionGrants::new();

    // Long goal (> 200 chars) with amendment at end must NOT be truncated!
    let long_goal = format!(
        "{} — ПОПРАВКА: сохранить обратную совместимость",
        "Проверить все контракты модулей и аккуратно обновить тесты ".repeat(6)
    );
    assert!(long_goal.chars().count() > 250);
    storage
        .upsert_task_state(&TaskStateRecord {
            session_id: sid,
            goal: long_goal.clone(),
            phase: TaskPhase::Paused,
            status: CompletionStatus::Partial,
            change_set_id: Some("cs-1".to_owned()),
            changed_files: vec!["src/lib.rs".to_owned()],
            verification_summary: Some("2 pass".to_owned()),
            verification_cmd: Some("cargo test".to_owned()),
            updated_at: 1_700_000_000,
        })
        .expect("upsert task state");

    // Local-only canary message MUST leak 0 bytes into history / assembled context.
    let canary = "LOCAL_ONLY_CANARY_982734";
    storage
        .add_local_message(sid, "assistant", canary)
        .expect("add local message");
    storage
        .add_message(sid, "user", "обычный вопрос")
        .expect("add normal message");
    let messages = storage.list_messages(sid).expect("list messages");
    let history = select_history_messages(Profile::Eco, &messages);
    assert!(history.iter().all(|m| !m.content.contains(canary)));

    let inv_unapproved = collect_context_with_options(
        &storage,
        Some(&jail),
        Some(&user_dir.0),
        sid,
        Profile::Eco,
        TaskRoute::Chat,
        "продолжи",
        false,
        true,
        &Pick::Auto,
        &BTreeSet::new(),
        &grants,
        1,
    )
    .expect("collect");
    assert_eq!(inv_unapproved.approved_count, 0);

    // Approve user skill strictly for THIS folder via scoped key.
    let notes_id = parse_external_id("notes").expect("valid notes id");
    storage
        .grant_project_skill_consent(
            &folder,
            &consent_source_user_skill_v2(&notes_id),
            &sha256_hex(skill_bytes),
        )
        .expect("grant user skill");
    let inv_approved = collect_context_with_options(
        &storage,
        Some(&jail),
        Some(&user_dir.0),
        sid,
        Profile::Eco,
        TaskRoute::Chat,
        "продолжи",
        false,
        true,
        &Pick::Auto,
        &BTreeSet::new(),
        &grants,
        1,
    )
    .expect("collect approved user skill");
    assert_eq!(inv_approved.approved_count, 1);

    let assembled = assemble(&inv_approved, &history, "продолжи", Profile::Eco, ToolPack::Code)
        .expect("assemble");
    let wire = String::from_utf8_lossy(&serialized_prefix_bytes(&assembled)).into_owned();
    assert!(wire.contains("ПОПРАВКА: сохранить обратную совместимость"));
    assert!(!wire.contains(canary));
}

#[test]
fn purge_errors_after_three_turns_keeps_open_and_recent_errors_and_preserves_tool_batches() {
    let records = vec![
        HistoricalErrorRecord {
            turn_index: 1,
            code: "E0308".to_owned(),
            step_ref: "step-2".to_owned(),
            resolved: true,
            resolution_note: Some("типы согласованы".to_owned()),
            raw_detail: "VERY_LONG_STACKTRACE_RESOLVED_TURN_1".to_owned(),
        },
        HistoricalErrorRecord {
            turn_index: 1,
            code: "E0502".to_owned(),
            step_ref: "step-3".to_owned(),
            resolved: false,
            resolution_note: None,
            raw_detail: "STILL_OPEN_ERROR_TURN_1".to_owned(),
        },
        HistoricalErrorRecord {
            turn_index: 2,
            code: "E0433".to_owned(),
            step_ref: "step-5".to_owned(),
            resolved: true,
            resolution_note: Some("импорт добавлен".to_owned()),
            raw_detail: "RECENT_RESOLVED_TURN_2".to_owned(),
        },
    ];
    let purged = purge_resolved_errors_for_new_segment(&records, 4);
    assert!(purged[0].raw_detail.contains("[purged: E0308 @ step-2 — типы согласованы]"));
    assert!(!purged[0].raw_detail.contains("VERY_LONG_STACKTRACE"));
    assert_eq!(purged[1].raw_detail, "STILL_OPEN_ERROR_TURN_1");
    assert_eq!(purged[2].raw_detail, "RECENT_RESOLVED_TURN_2");

    // Tool batch split must never separate assistant(tool_calls) from its tool responses.
    let entries = vec![
        ChatMessage::user("task"),
        ChatMessage::assistant_tool_calls(vec![GatewayToolCall {
            id: "c1".to_owned(),
            name: "read_file".to_owned(),
            arguments: "{}".to_owned(),
        }]),
        ChatMessage::tool_result("c1", "read_file", "content"),
        ChatMessage::assistant("done"),
    ];
    let (older, recent) = split_on_whole_tool_batch(&entries, 2);
    assert_eq!(older.len(), 1);
    assert_eq!(recent.len(), 3);
    assert!(recent[0].tool_calls.is_some());
    assert_eq!(recent[1].role, "tool");
}

#[cfg(windows)]
#[test]
fn workspace_docs_and_project_skills_fail_closed_on_windows() {
    let ws = TempDir::new("prefix-win");
    fs::create_dir_all(ws.0.join(".hubneuro").join("skills").join("custom")).expect("mkdir");
    let rules = b"# Rules\nPrefer minimal diffs.\n";
    let agents = b"# Agents\nCheck edge cases.\n";
    let design = b"# Design\nUse 12px spacing.\n";
    let proj_skill = b"---\nid: custom\ntitle: Custom\ndescription: Custom helper\nmodes: [code]\ntriggers: [custom]\n---\nUse small functions.\n";
    fs::write(ws.0.join(".hubneuro/rules.md"), rules).expect("write rules");
    fs::write(ws.0.join("AGENTS.md"), agents).expect("write agents");
    fs::write(ws.0.join("DESIGN.md"), design).expect("write design");
    fs::write(ws.0.join(".hubneuro/skills/custom/SKILL.md"), proj_skill).expect("write skill");

    let jail = WorkspaceJail::new(&ws.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("ctx", &ws.0.to_string_lossy(), "code", "deepseek")
        .expect("session");
    let folder = normalize_folder_id(jail.root());
    let grants = SessionGrants::new();
    storage
        .grant_project_skill_consent(&folder, CONSENT_SOURCE_RULES, &sha256_hex(rules))
        .expect("grant rules");
    storage
        .grant_project_skill_consent(&folder, CONSENT_SOURCE_AGENTS, &sha256_hex(agents))
        .expect("grant agents");
    storage
        .grant_project_skill_consent(&folder, CONSENT_SOURCE_DESIGN, &sha256_hex(design))
        .expect("grant design");
    let custom_id = parse_external_id("custom").expect("valid custom id");
    storage
        .grant_project_skill_consent(
            &folder,
            &consent_source_project_skill_v2(&custom_id),
            &sha256_hex(proj_skill),
        )
        .expect("grant custom skill");

    let inv = collect_context_with_options(
        &storage,
        Some(&jail),
        None,
        sid,
        Profile::Code,
        TaskRoute::CodeEdit,
        "Поправь дизайн экрана",
        false,
        false,
        &Pick::Auto,
        &BTreeSet::new(),
        &grants,
        1,
    )
    .expect("collect fail-closed inventory");
    assert_eq!(inv.approved_count, 0);
    assert!(inv.approved_payloads.is_empty());
    assert!(inv.rejected_count >= 1);
    assert!(
        inv.items.iter().any(|item| item
            .findings
            .iter()
            .any(|finding| finding.rule == "unsupported_guarantee")),
        "Windows must report unsupported pinned reader: {:?}",
        inv.items
    );
}

#[cfg(windows)]
#[test]
fn user_skill_fails_closed_on_windows() {
    let ws = TempDir::new("user-skill-ws-win");
    let user_dir = TempDir::new("user-skill-dir-win");
    let skill_folder = user_dir.0.join("notes");
    fs::create_dir_all(&skill_folder).expect("mkdir user skill");
    let skill_bytes = b"---\nid: notes\ntitle: Notes\ndescription: Helper\nmodes: [eco]\ntriggers: [notes]\n---\nKeep bullet points short.\n";
    fs::write(skill_folder.join("SKILL.md"), skill_bytes).expect("write user skill");

    let jail = WorkspaceJail::new(&ws.0).expect("jail");
    let storage = Storage::in_memory().expect("storage");
    let sid = storage
        .create_session("long-goal", &ws.0.to_string_lossy(), "eco", "deepseek")
        .expect("session");
    let folder = normalize_folder_id(jail.root());
    let grants = SessionGrants::new();
    let notes_id = parse_external_id("notes").expect("valid notes id");
    storage
        .grant_project_skill_consent(
            &folder,
            &consent_source_user_skill_v2(&notes_id),
            &sha256_hex(skill_bytes),
        )
        .expect("grant user skill");

    let inv = collect_context_with_options(
        &storage,
        Some(&jail),
        Some(&user_dir.0),
        sid,
        Profile::Eco,
        TaskRoute::Chat,
        "продолжи",
        false,
        true,
        &Pick::Auto,
        &BTreeSet::new(),
        &grants,
        1,
    )
    .expect("collect fail-closed user skill inventory");
    assert_eq!(inv.approved_count, 0);
    assert!(inv.approved_payloads.is_empty());
    assert!(inv.rejected_count >= 1);
    assert!(
        inv.items.iter().any(|item| item
            .findings
            .iter()
            .any(|finding| finding.rule == "unsupported_guarantee")),
        "Windows must report unsupported pinned reader: {:?}",
        inv.items
    );
}
