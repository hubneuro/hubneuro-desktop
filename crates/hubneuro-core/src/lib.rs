#![forbid(unsafe_code)]

pub mod agent;
pub mod config;
pub mod csv_tool;
pub mod gateway;
pub mod governor;
pub mod ledger;
pub mod media;
pub mod memory;
pub mod microagent;
pub mod prewalk;
pub mod profiles;
pub mod project_map;
pub mod quota;
pub mod router;
pub mod runtime;
pub mod secrets;
pub mod security;
pub mod setup_plan;
pub mod storage;
pub mod task_state;
pub mod tools;
pub mod verify;
pub mod web_fetch;
pub mod doctor;
pub mod external_runtime;
pub mod gateway_proxy;

pub use config::{AppConfig, ConfigError, SecretString, DEFAULT_API_BASE_URL, DEFAULT_BOT_URL, DEFAULT_SITE_BASE_URL};
pub use quota::{
    FIVE_HOURS_SECS, GatewayStatusSnapshot, LiveQuotaSnapshot, MICRO_USD_PER_USD, ModelMeta,
    ModelPricing, QuotaHeaders, ServerQuotaSnapshot, ServiceStatus, SiteLimitsSnapshot, TierInfo,
    estimate_cost_micro_usd, fetch_live_quota, format_credit_rate, format_credits,
    format_reset_countdown_ru, format_usd, is_hubneuro_default_endpoint, next_monday_utc_secs,
    parse_gateway_status_json, parse_quota_headers, parse_response_model_header,
    parse_server_quota_json,
    parse_site_config_json, start_of_utc_day_secs, start_of_utc_week_secs,
};
pub use agent::{
    AgentContext, AgentEvent, ApprovalChoice, CODE_PLAN_HINT, CONTEXT_SUMMARY_PREFIX,
    ECO_TOOL_OUTPUT_CHARS, PlanEntry, TOOL_PREVIEW_CHARS, TokenBudget, ToolExecutionStatus,
    TurnOptions, TurnStopReason, compact_history_if_needed, compact_tool_output, history_limits,
    run_agent_turn, run_agent_turn_with_budget, run_agent_turn_with_options,
    select_history_messages,
};
pub use governor::{
    BlockedWindow, ECONOMY_MODEL_ALIAS, FOLDER_OVERVIEW_MAX_TOKENS, GovernorPlan,
    MAX_GATEWAY_OUTPUT_TOKENS, QuotaZone, RED_ZONE_MAX_READ_LINES,
    RED_ZONE_MAX_SEARCH_RESULTS, RED_ZONE_MAX_TOOL_OUTPUT_BYTES, RED_ZONE_MAX_TURN_TOKENS,
    RateLimitKind, classify_window_zone, estimate_worst_case_micro_credits,
    evaluate_quota_governor, remaining_permille,
};
pub use csv_tool::{
    CSV_MAX_BYTES, CSV_MAX_RENDER_CHARS, CSV_MAX_SAMPLE_ROWS, CsvColumnKind, CsvColumnStats,
    CsvSummary, analyze_csv, analyze_csv_bytes,
};
pub use ledger::{
    BudgetError, BudgetSnapshot, MicroCredits, MicroUsd, Reservation, Tokens, UsageLedger,
    estimate_deepseek_cost_micro_credits,
};
pub use memory::{
    MAX_INJECTED_MEMORIES, MAX_INJECTED_MEMORY_TOKENS, MAX_MEMORY_BODY_CHARS,
    MAX_MEMORY_ENTRIES_PER_FOLDER, MAX_MEMORY_ENTRY_TOKENS, MemoryError, MemoryKind, MemoryOrigin,
    MemorySelection, ProjectMemoryEntry, add_memory_entry, clear_folder_memory,
    contains_memory_secret, delete_memory_entry, estimate_memory_tokens, format_memory_tail,
    list_memory_entries, normalize_folder_id, scan_safe_project_facts, select_relevant_memories,
    set_memory_pinned, update_memory_body,
};
pub use microagent::{
    BoundedText, MICRO_BOUNDED_TEXT_MAX, MICRO_MAX_CONCURRENT, MICRO_MIN_REMAINING_TOKENS,
    MICRO_MIN_TOTAL_BUDGET, MICRO_REPORT_MAX_TOKENS, MicroAgentPolicy, MicroAgentRequest,
    MicroAgentRunner, MicroError, MicroFinding, MicroReport, MicroTask, ReadOnlyWorkspaceAccess,
    ScopedFileId,
};
pub use prewalk::{
    PrewalkError, PrewalkFileTarget, PrewalkPhase, PrewalkPlan, extract_mentioned_files,
    should_use_prewalk,
};
pub use web_fetch::{
    PinnedResolver, UntrustedWebDocument, WEB_FETCH_MAX_BYTES, WEB_FETCH_MAX_REDIRECTS,
    WEB_FETCH_MAX_TOKENS, WEB_FETCH_TIMEOUT_SECS, WebFetchConfig, WebFetchError,
    extract_plain_text_from_html, fetch_web_document, is_public_ip,
};
pub use project_map::{
    DirEntryInfo, ListDirResult, MapLimits, ProjectMap, build_file_list_response,
    build_project_map, extract_ranked_symbol_outline, extract_symbol_outline,
    is_ignored_dir_name, list_dir,
};
pub use gateway::{
    ChatEvent, ChatMessage, ChatRequest, ChatStream, GatewayClient, GatewayError,
    ToolCall as GatewayToolCall, Usage, next_chat_event, validate_gateway_base_url,
};
pub use media::{
    AspectRatio, DEFAULT_SCENE_DURATION_MS, DEFAULT_STORYBOARD_SCENES, EditOp, ExportBundleReport,
    FfmpegInfo, IMAGE_COOLDOWN_SECS, IMAGE_DAILY_LIMIT, ImageSize, MAX_AUDIO_RESPONSE_BYTES,
    MAX_IMAGE_PROMPT_CHARS, MAX_IMAGE_RESPONSE_BYTES, MAX_STORYBOARD_SCENES, MediaAsset,
    MediaClientConfig, MediaError, MediaJob, MediaJobState, MediaKind, MediaProject,
    MediaProjectBundle, MediaQuotaSnapshot, MediaQuotaTracker, MediaScene, NewMediaScene,
    PreparedEditCommand, RenderStagingPlan, SrtCue, StoryboardEstimate, TTS_CHUNK_TARGET_CHARS,
    TTS_DAILY_LIMIT, TTS_HARD_MAX_CHARS, TTS_RPM_LIMIT, VoicePreset, create_storyboard_project,
    default_media_root, default_storyboard_scenes, detect_ffmpeg, estimate_storyboard,
    export_storyboard_bundle, generate_image, generate_speech_chunk,
    generate_speech_chunks_resumable, invalidate_scene_audio, invalidate_scene_image,
    media_scope_key, render_srt, resolve_asset_path, split_speech_chunks, utc_day_key,
    MediaEndpointProfile, MediaProfileStore, build_pinned_client, canonical_origin,
    canonical_origin_with_options, media_profile_keychain_account, validate_media_profile_url,
};
pub use doctor::{
    CheckStatus, DOCTOR_SCHEMA_VERSION, DoctorCheck, DoctorInput, DoctorReport, run_doctor,
};
pub use external_runtime::{
    ACP_PROTOCOL_VERSION, AcpHostContext, AcpRuntimeAdapter, CANCEL_GRACE_MS,
    CapabilityEnforcement, CliRuntimeAdapter, ConsentStatus, ConsentStore, ExternalCapabilities,
    ExternalRuntimeError, GatewayMode, MANIFEST_SCHEMA_VERSION, MAX_INFLIGHT_RPC,
    MAX_MANIFEST_ARGS, MAX_MANIFEST_ARGS_BYTES, MAX_MANIFEST_BYTES, MAX_STDOUT_FRAME_BYTES,
    ManifestLoadOutcome, ProcessEnvConfig, ProfileMode, RuntimeConsent, RuntimeManifest,
    RuntimeProtocol, STDERR_RING_CAPACITY, StderrRingBuffer, SupervisedProcess, VerifiedExecutable,
    default_runtimes_dir, is_valid_runtime_id, isolated_profile_dir, load_manifest_file,
    load_manifests_from_dir, run_acp_turn, save_manifest_to_dir, verify_handshake,
};
pub use gateway_proxy::{
    GatewayProxy, GatewayProxyConfig, GatewayProxyError, GatewayProxyHandle,
    PROXY_HEADER_TIMEOUT_SECS, PROXY_MAX_BODY_BYTES, PROXY_MAX_CONCURRENT, PROXY_MAX_HEADER_BYTES,
    PROXY_MAX_HEADERS,
};
pub use setup_plan::{
    SETUP_PLAN_VERSION, SetupAction, SetupContext, SetupExecutionReport, SetupPlan,
    execute_setup_plan,
};
pub use profiles::{system_prompt, Profile};
pub use router::{TaskRoute, UserMode, detect_route, select_profile};
pub use runtime::{
    Enforcement, NativeCoreEngine, RuntimeCapabilities, RuntimeEngine, RuntimeId,
    RuntimeTurnFuture,
};
pub use security::{
    ApprovalDecision, CheckpointError, CheckpointManager, FileReceipt, FileReceiptEntry,
    FolderId, LineEnding, PerFolderWriteLock, SessionGrants, ToolKind, UndoReport, WorkspaceJail,
    WriteLease, WriteLockError, detect_line_endings, evaluate_tool_policy,
    is_windows_reserved_name, list_receipts, normalize_line_endings, record_after_write,
    redact_secrets, restore_line_endings, sha256_hex, snapshot_before_write, undo_checkpoint,
    undo_checkpoint_checked,
};
pub use secrets::{
    DEFAULT_ACCOUNT, DEFAULT_SERVICE, FallbackFileStore, KeyringStore, KeyringWithFallback,
    SecretError, SecretStorageKind, SecretStore, api_key_account_for_endpoint,
    canonical_endpoint_origin, get_api_key_for_endpoint, set_api_key_for_endpoint,
};
pub use storage::{
    Checkpoint, CheckpointFile, Message, NewCheckpointFile, NewToolCall, ProjectSkillConsent,
    SCHEMA_VERSION, Session, UsageWindowSummary, Storage, StorageError, ToolCall,
};
pub use task_state::{
    CompletionStatus, TaskPhase, TaskStateRecord, compute_completion_status,
};
pub use tools::{
    ApprovalRequest, CODE_MAX_LINE_CHARS, Cancellation, CommandResult, DiffPayload,
    ECO_MAX_LINE_CHARS, GlobResult, PatchEdit, ReadFileResult, SearchMatch, SearchResult,
    ToolContext, ToolDefinition, ToolError, ToolName, ToolOutcome, ToolOutput, ToolPack,
    WriteMode, apply_patch, apply_patch_multi, count_diff_lines, execute_tool,
    execute_tool_for_pack, execute_tool_json, execute_tool_json_for_pack, glob, read_file,
    read_file_digest, run_command, search_text, tool_definitions, tool_definitions_for,
    unified_diff, write_file, write_file_with_mode,
};
pub use verify::{
    VerificationOutcome, run_native_verifiers, suggest_command_for_changes, verify_changes,
};
