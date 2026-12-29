//! Unprivileged context inventory, scoped SHA-256 consents, and stable segments.

pub mod cost;
pub mod file_ops;
pub mod handoff;
pub mod import;
pub mod inventory;
pub mod segment;

pub use cost::{
    ApprovedPlan, BodySpan, Bucket, CostLine, CostPlan, Count, Inclusion, InspectInput, PlanError,
    PlanStamp, ProtectedReason, SourceOwnerKey, SpanError, authorize, can_disable_for_next_build,
    inspect, scope_label, validate_body_spans,
};

pub use import::{
    CONSENT_SOURCE_PROJECT_SKILL_V2_PREFIX, CONSENT_SOURCE_USER_SKILL_V2_PREFIX, ImportBinding,
    ImportError, ImportSession, approve_installed, consent_source_keys_for_revoke,
    consent_source_project_skill_v2, consent_source_user_skill_v2, folder_digest, prepare_import,
    project_skill_rel_path, verify_installed_matches,
};
pub use inventory::{
    ApprovedSourcePayload, CONSENT_SOURCE_AGENTS, CONSENT_SOURCE_DESIGN, CONSENT_SOURCE_RULES,
    ContextError, ContextInventory, ContextInventorySummary, InventoryItem,
    MAX_EXTERNAL_DOC_BYTES, MAX_EXTERNAL_SKILL_BYTES, MAX_EXTERNAL_TOTAL_BYTES,
    STATIC_DATA_BOUNDARY, collect, collect_with_options, consent_source_project_skill,
    consent_source_user_skill, inspect_workspace_context_summary, is_design_task,
    read_file_bounded_no_symlink, read_workspace_file_bounded,
};
pub use segment::{
    ConsentStamp, HistoricalErrorRecord, Pressure, SegmentKey, assemble, assemble_merged,
    classify_pressure, compute_approved_digest, purge_resolved_errors_for_new_segment,
    serialized_prefix_bytes, should_rotate_segment, split_on_whole_tool_batch,
    verify_consent_stamp,
};
