#![forbid(unsafe_code)]

pub mod agent;
pub mod attempt;
pub mod command_stream;
pub mod config;
pub mod context;
pub mod csv_tool;
pub mod dejavu;
pub mod diagnostics;
pub mod eval;
pub mod gateway;
pub mod governor;
pub mod ledger;
pub mod media;
pub mod memory;
pub mod microagent;
pub mod preflight;
pub mod prewalk;
pub mod process_tree;
pub mod profiles;
pub mod project_map;
pub mod protocol;
pub mod quota;
pub mod router;
pub mod runtime;
pub mod secrets;
pub mod security;
pub mod setup_plan;
pub mod storage;
pub mod system_snapshot;
pub mod task_state;
pub mod text_review;
pub mod tools;
pub mod update_check;
pub mod usage_view;
pub mod verify;
pub mod web_fetch;
pub mod doctor;
pub mod external_runtime;
pub mod gateway_proxy;

pub use config::{AppConfig, ConfigError, SecretString, DEFAULT_API_BASE_URL, DEFAULT_BOT_URL, DEFAULT_SITE_BASE_URL};
pub use context::{
    ApprovedSourcePayload, CONSENT_SOURCE_AGENTS, CONSENT_SOURCE_DESIGN,
    CONSENT_SOURCE_PROJECT_SKILL_V2_PREFIX, CONSENT_SOURCE_RULES,
    CONSENT_SOURCE_USER_SKILL_V2_PREFIX, ContextError, ContextInventory, ContextInventorySummary,
    HistoricalErrorRecord, ImportBinding, ImportError, ImportSession, InventoryItem,
    MAX_EXTERNAL_DOC_BYTES, MAX_EXTERNAL_SKILL_BYTES, MAX_EXTERNAL_TOTAL_BYTES, Pressure,
    STATIC_DATA_BOUNDARY, SegmentKey, approve_installed, assemble, assemble_merged,
    classify_pressure, collect as collect_context_inventory,
    collect_with_options as collect_context_with_options, consent_source_keys_for_revoke,
    consent_source_project_skill, consent_source_project_skill_v2, consent_source_user_skill,
    consent_source_user_skill_v2, folder_digest, inspect_workspace_context_summary, is_design_task,
    prepare_import, project_skill_rel_path, purge_resolved_errors_for_new_segment,
    read_file_bounded_no_symlink, read_workspace_file_bounded, serialized_prefix_bytes,
    should_rotate_segment, split_on_whole_tool_batch, verify_installed_matches,
    ApprovedPlan, BodySpan, Bucket, CostLine, CostPlan, Count, Inclusion, InspectInput,
    PlanError, PlanStamp, ProtectedReason, SourceOwnerKey, SpanError, authorize as authorize_cost_plan,
    can_disable_for_next_build, inspect as inspect_cost_plan, validate_body_spans,
};
pub use attempt::{
    AttemptPermit, AttemptTree, DEFAULT_EXTRA_ATTEMPTS, Delivery, Extra, Fault,
    MAX_BACKOFF_JITTER_MS, ModelKey, Next, RouteState, decide, decide_at, is_retryable_fault,
    retry_backoff_duration,
};
pub use dejavu::{
    Dejavu, FailureCode, FailureKey, Gate, MAX_BATCH_ARGS_BYTES, MAX_BATCH_CALLS,
    MAX_CALL_ARGS_BYTES, MAX_DEJAVU_KEYS, MAX_JSON_DEPTH, ProtocolFault, ValidatedCall,
    canonical_args_digest, is_previously_denied, looks_like_unstructured_tool_call, observe,
    parse_json_strict_no_dups, record_success, validate_batch,
};
pub use preflight::{
    Attachment, ContextDraft, Demand, Limits, MODEL_SWITCH_COMPACTION_FAILED, PreflightError,
    ReadyRequest, Support, VISION_UNAVAILABLE_MESSAGE_RU, preflight, safety_margin,
};
pub use quota::{
    BudgetUnits, FIVE_HOURS_SECS, GatewayStatusSnapshot, LiveQuotaSnapshot, MICRO_USD_PER_USD,
    ModelCapabilities, ModelMeta,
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
    Actual, BudgetError, BudgetSnapshot, ChargeId, EntryStatus, MicroCredits, MicroUsd,
    NotSentProof, Owner, PairedReservation, Reservation, Tokens, TurnBudgets, Unit, UsageLedger,
    UsageSource, estimate_deepseek_cost_micro_credits,
    estimate_deepseek_cost_micro_credits_for_model,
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
    APP_DEFAULT_MODEL_LABEL, APP_DEFAULT_PROFILE_ID, AspectRatio, DEFAULT_SCENE_DURATION_MS,
    DEFAULT_STORYBOARD_SCENES, EditOp, EndpointSnapshot, ExportBundleReport, FfmpegInfo,
    IMAGE_COOLDOWN_SECS, IMAGE_DAILY_LIMIT, ImageSize, MAX_AUDIO_RESPONSE_BYTES,
    MAX_IMAGE_PROMPT_CHARS, MAX_IMAGE_RESPONSE_BYTES, MAX_STORYBOARD_SCENES,
    MEDIA_ENDPOINT_ADAPTER_VERSION, MEDIA_PROFILE_UNAVAILABLE_RU,
    MEDIA_RECIPIENT_DEFAULT_LABEL_RU, MediaAsset, MediaClientConfig, MediaEndpointProfile,
    MediaError, MediaJob, MediaJobState, MediaKind, MediaProfileStore, MediaProject,
    MediaProjectBundle, MediaQuotaSnapshot, MediaQuotaTracker, MediaScene, NewMediaScene,
    PreparedEditCommand, Recipient, RenderStagingPlan, ResolvedMediaClient, SrtCue,
    StoryboardEstimate, TTS_CHUNK_TARGET_CHARS, TTS_DAILY_LIMIT, TTS_HARD_MAX_CHARS,
    TTS_RPM_LIMIT, VoicePreset, build_pinned_client, canonical_origin,
    canonical_origin_with_options, create_storyboard_project, default_media_root,
    default_storyboard_scenes, detect_ffmpeg, estimate_storyboard, export_storyboard_bundle,
    generate_image, generate_image_for_endpoint, generate_scene_speech_for_endpoint,
    generate_speech_chunk, generate_speech_chunk_for_endpoint, generate_speech_chunks_resumable,
    generate_speech_chunks_resumable_for_endpoint, invalidate_scene_audio, invalidate_scene_image,
    media_profile_keychain_account, media_scope_key, render_srt, resolve_asset_path,
    resolve_endpoint, resolve_endpoint_with_key, split_speech_chunks, utc_day_key,
    validate_media_profile_url,
};
pub use doctor::{
    CheckStatus, DOCTOR_SCHEMA_VERSION, DoctorCheck, DoctorInput, DoctorReport, run_doctor,
};
pub use external_runtime::{
    ACP_PROTOCOL_VERSION, AcpEngine, AcpHostContext, AcpRuntimeAdapter, CANCEL_GRACE_MS,
    CapabilityEnforcement, CliRuntimeAdapter, ConsentStatus, ConsentStore, ExternalCapabilities,
    ExternalCliEngine, ExternalRuntimeError, GatewayMode, MANIFEST_SCHEMA_VERSION,
    MAX_INFLIGHT_RPC,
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
    BUDGET_UNAVAILABLE_MESSAGE_RU, Booking, BridgeMeta, COORDINATOR_CHANNEL_CAPACITY,
    CachedUsagePresence, ChargePhase, Enforcement, EngineEvent, EngineExit, GuaranteeLevel,
    InFlight, MeterMode, NativeCoreEngine, PREMATURE_EOF_MESSAGE_RU, PROTOCOL_CONFLICT_MESSAGE_RU,
    ReservedSend, RuntimeCapabilities, RuntimeEngine, RuntimeId, RuntimeInput, RuntimeTurnFuture,
    SampleOrigin, TerminalCandidate, TransportEnd, TurnAccounting, TurnEvent, TurnId, TurnOutcome,
    UsageFault, UsageReceipt, UsageSample, UsageSummary, cache_share_from_receipts, coordinate,
    reconcile_external_exit, reconcile_gateway_exit, run_agent_future_with_bridge, summarize,
};
pub use security::{
    ApprovalDecision, CheckpointError, CheckpointManager, CommandSpec, Digest,
    EXTENDED_PC_IDLE_SECS, EXTENDED_PC_MAX_SECS, FileReceipt, FileReceiptEntry, FolderId, Impact,
    ImpactError, LineEnding, LiveGrantsCommitGuard, LiveGrantsController, LiveGrantsGuard,
    PerFolderWriteLock, ReplyRef, Rev, RunPermit, SessionGrants, Surface, SystemPermit, ToolKind,
    TrustLevel, UndoGuardError, UndoReport, UndoTarget, WORKSPACE_AUTO_MAX_FILES,
    WORKSPACE_AUTO_MAX_SNAPSHOT_BYTES, WORKSPACE_AUTO_MAX_WRITTEN_BYTES, WorkspaceAutoBudget,
    WorkspaceJail, WriteLease, WriteLockError, authorize_spawn, classify, command_binding,
    detect_line_endings, digest_bytes, digest_to_hex, evaluate_tool_policy,
    evaluate_tool_policy_at, hex_to_digest, is_windows_reserved_name, list_receipts,
    normalize_line_endings, recheck_undo, record_after_write, record_after_write_checked,
    redact_secrets, restore_line_endings, sha256_hex, snapshot_before_write,
    snapshot_before_write_in_change_set, undo_checkpoint, undo_checkpoint_checked,
    undo_target_checked,
};
pub use secrets::{
    ConsentError, CredentialError, DEFAULT_ACCOUNT, DEFAULT_SERVICE, FallbackChallenge,
    FallbackFileStore, FallbackGrant, KeyringStore, KeyringWithFallback, SecretError,
    SecretStorageKind, SecretStore, api_key_account_for_endpoint, canonical_endpoint_origin,
    confirm_fallback, get_api_key_for_endpoint, normalize_api_key, set_api_key_for_endpoint,
};
pub use storage::{
    Checkpoint, CheckpointFile, Message, NewCheckpointFile, NewToolCall, ProjectSkillConsent,
    SCHEMA_VERSION, Session, UsageWindowSummary, Storage, StorageError, ToolCall,
};
pub use task_state::{
    CompletionStatus, TaskPhase, TaskStateRecord, compute_completion_status,
    compute_completion_status_from_report,
};
pub use command_stream::{
    COMMAND_CHUNK_FLUSH_INTERVAL, COMMAND_CHUNK_MAX_BYTES, COMMAND_MAX_LINE_BYTES,
    COMMAND_STREAM_QUEUE_CAP, COMMAND_UI_RING_MAX_BYTES, COMMAND_UI_RING_MAX_LINES, CommandChunk,
    CommandRing, CommandSink, LivePipeCapture, Pipe, StreamingSanitizer, command_stream_channel,
    drain_pipe_live,
};
pub use eval::{
    CaseEvidence, EvalCaseResult, EvalReport, EvalSuite, EvalTotals, run_eval_offline,
    validate_manifest_ids,
};
pub use usage_view::{
    CacheShare, PACE_MIN_COMPLETED_CHARGES, PACE_MIN_COVERAGE_SECS, PACE_WINDOW_SECS, Pace,
    PriceError, PriceView, QuoteBasis, ROLLING_FIVE_HOUR_SECS, RateCard, Rates, SpendSample,
    SpendUnit, TOKENS_PER_RATE_UNIT, UsageFrame, WindowKind, WindowState, cache_share, estimate,
    pace,
};
pub use protocol::{
    Api, AuthorizedChat, ChatSseDecoder, ChatSseOutcome, HttpMode, LiveStamp,
    MAX_SSE_BUFFER_BYTES, MAX_SSE_EVENT_BYTES, MAX_SSE_FRAME_BYTES, MessageSpanSource,
    NestedFragment, PrepareChatParams, PreparedChat, Quote, RequestPlanError, RetryFloor,
    RouteKey, ServiceCode, authorize_chat, classify_service_code, decode_chat_sse,
    looks_like_html, prepare_chat_with_sources, recipient_digest, retry_floor, schemas_digest,
    serialize_chat_request, should_pause_retry, tariff_digest,
};
pub use process_tree::{ProcessTree, StopResult, stop_tree};
pub use tools::{
    ApprovalRequest, CODE_MAX_LINE_CHARS, Cancellation, CommandResult, DiffPayload,
    ECO_MAX_LINE_CHARS, GlobResult, PatchEdit, ReadFileResult, SearchMatch, SearchResult,
    ToolContext, ToolDefinition, ToolError, ToolName, ToolOutcome, ToolOutput, ToolPack,
    WriteMode, apply_patch, apply_patch_multi, count_diff_lines, execute_tool,
    execute_tool_for_pack, execute_tool_json, execute_tool_json_for_pack, glob, read_file,
    read_file_digest, run_command, run_command_live, search_text, tool_definitions,
    tool_definitions_for, unified_diff, write_file, write_file_with_mode,
};
pub use verify::{
    ArtifactWarning, Comparator, Evidence, Finding, Gap, GoldenCase, Property, ReplayError,
    ReviewError, SAFE_TAPE_VERSION, SafeTape, TapeEvent, TargetRev, TestFinding, TestLanguage,
    TestRisk, VerificationOutcome, VerificationReport, blocks_verified, compare_bytes,
    compare_tests, covers_latest, normalize_safe_rel_path, replay, review_new_files,
    run_native_verifiers, suggest_command_for_changes, verify_changes, verify_revisions,
    verify_test_integrity,
};
