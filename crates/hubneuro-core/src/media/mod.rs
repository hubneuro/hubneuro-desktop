pub mod assets;
pub mod edit;
pub mod endpoint;
pub mod export;
pub mod ffmpeg;
pub mod image;
pub mod profiles;
pub mod quota;
pub mod speech;
pub mod store;
pub mod storyboard;
pub mod subtitles;
pub mod types;

pub use endpoint::{
    APP_DEFAULT_MODEL_LABEL, APP_DEFAULT_PROFILE_ID, EndpointSnapshot,
    MEDIA_ENDPOINT_ADAPTER_VERSION, MEDIA_PROFILE_UNAVAILABLE_RU,
    MEDIA_RECIPIENT_DEFAULT_LABEL_RU, Recipient, ResolvedMediaClient, resolve_endpoint,
    resolve_endpoint_with_key,
};

pub use assets::{
    MAX_AUDIO_RESPONSE_BYTES, MAX_IMAGE_RESPONSE_BYTES, asset_file_valid, default_media_root,
    detect_audio_mime, detect_image_mime, find_asset_by_hash, read_image_dimensions,
    resolve_asset_path, save_asset_bytes,
};
pub use edit::{
    EditOp, PreparedEditCommand, prepare_edit_command, run_edit_command, suggest_edit_output_path,
    validate_edit_op,
};
pub use export::{ExportBundleReport, export_storyboard_bundle, export_storyboard_bundle_checked, validate_bundle};
pub use ffmpeg::{
    DEFAULT_FPS, DEFAULT_RENDER_TIMEOUT_SECS, DEFAULT_XFADE_SECS, FfmpegInfo,
    MAX_FFMPEG_STDERR_BYTES, RenderStagingPlan, SceneTiming, build_audio_filtergraph,
    build_audio_timeline_filtergraph, build_ffmpeg_render_args, build_storyboard_filtergraph,
    detect_ffmpeg, finalize_render_output, plan_timeline, prepare_storyboard_staging,
    run_ffmpeg_with_cancel,
};
pub use image::{
    IMAGE_REQUEST_TIMEOUT_SECS, MAX_IMAGE_PROMPT_CHARS, generate_image,
    generate_image_for_endpoint, generate_image_for_job, validate_image_prompt,
};
pub use profiles::{
    MediaEndpointProfile, MediaProfileStore, build_pinned_client, canonical_origin,
    canonical_origin_with_options, media_profile_keychain_account, validate_media_profile_url,
};
pub use quota::{
    IMAGE_COOLDOWN_SECS, IMAGE_DAILY_LIMIT, MediaQuotaTracker, QuotaReservation, TTS_DAILY_LIMIT,
    TTS_RPM_LIMIT, TTS_WINDOW_SECS, next_utc_day_start_secs, utc_day_key,
};
pub use speech::{
    MULTI_CHUNK_SCENE_ERROR_RU, TTS_CHUNK_TARGET_CHARS, TTS_DEFAULT_RETRY_BACKOFF_SECS,
    TTS_HARD_MAX_CHARS, TTS_REQUEST_TIMEOUT_SECS, ensure_scene_narration_single_chunk,
    generate_scene_speech, generate_scene_speech_for_endpoint, generate_speech_chunk,
    generate_speech_chunk_for_endpoint, generate_speech_chunks_resumable,
    generate_speech_chunks_resumable_for_endpoint, measure_mp3_ms, speech_chunk_input_hash,
    speech_chunk_input_hash_v2, split_speech_chunks,
};
pub use store::{
    add_job_dep, bind_asset_cas, create_job, create_storyboard_project,
    find_reusable_pending_job_by_hash, find_succeeded_job_by_hash, find_unresolved_job_by_scope,
    get_asset, get_job, get_project_with_scenes, get_scene, increment_job_attempts,
    invalidate_scene_audio, invalidate_scene_image, list_project_jobs, list_projects,
    list_recent_assets, save_scene_cas, set_scene_audio, set_scene_image, update_asset_duration,
    update_job_state, update_scene,
};
pub use storyboard::{
    DEFAULT_SCENE_DURATION_MS, DEFAULT_STORYBOARD_SCENES, MAX_STORYBOARD_SCENES, NewMediaScene,
    StoryboardEstimate, default_storyboard_scenes, estimate_storyboard,
};
pub use subtitles::{
    SrtCue, cues_from_scenes, cues_from_scenes_with_timeline, format_srt_timestamp, render_srt,
};
pub use types::{
    AppliedScene, AspectRatio, Attachment, ImageSize, MediaAsset, MediaClientConfig, MediaError,
    MediaJob, MediaJobState, MediaKind, MediaProject, MediaProjectBundle, MediaQuotaSnapshot,
    MediaQuotaState, MediaScene, ScenePatch, SceneRev, Slot, VerifiedBundle, VerifiedScene,
    VoicePreset, media_scope_key,
};
