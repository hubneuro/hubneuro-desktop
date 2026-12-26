#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod advanced_view;
mod diagnostics;
mod diff_view;
mod helpers;
mod markdown;
mod media_view;
mod memory_view;
mod popovers;
mod projects;
mod receipts;
mod suggestions;
mod theme;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use gpui::{
    Anchor, Animation, AnimationExt as _, App, AssetSource, Bounds, ClipboardItem, Context,
    InteractiveElement, IntoElement, KeyDownEvent, ParentElement, PathPromptOptions, Render,
    ScrollHandle, SharedString, StatefulInteractiveElement, Styled, Subscription, TitlebarOptions,
    WeakEntity, Window, WindowBounds, WindowOptions, div, prelude::*, px, size,
};
use gpui_component::{
    ActiveTheme as _, Disableable as _, Icon, Root, StyledExt as _, button::Button,
    button::ButtonVariants as _, checkbox::Checkbox, h_flex, input::Input, input::InputEvent,
    input::InputState, link::Link, popover::Popover, progress::Progress, progress::ProgressCircle,
    switch::Switch, v_flex,
};
use gpui_kit_assets::{Assets, IconName, icon_assets};
use hubneuro_core::media::{
    FfmpegInfo, MAX_STORYBOARD_SCENES, MediaAsset, MediaClientConfig, MediaKind, MediaProject,
    MediaProjectBundle, MediaQuotaSnapshot, MediaQuotaTracker, NewMediaScene,
    build_ffmpeg_render_args, create_storyboard_project, cues_from_scenes, default_media_root,
    detect_ffmpeg, export_storyboard_bundle, finalize_render_output, generate_image,
    generate_speech_chunks_resumable, get_asset, get_project_with_scenes, invalidate_scene_audio,
    invalidate_scene_image, list_projects, list_recent_assets, prepare_edit_command,
    prepare_storyboard_staging, render_srt, resolve_asset_path, run_edit_command,
    run_ffmpeg_with_cancel, set_scene_audio, set_scene_image, update_scene,
};
use hubneuro_core::{
    AcpHostContext, AgentContext, AgentEvent, AppConfig, ApprovalChoice, ApprovalRequest,
    Cancellation, ChatEvent, ChatMessage, ChatRequest, Checkpoint, CheckpointError,
    CheckpointManager, CliRuntimeAdapter, CompletionStatus, ConsentStore, DEFAULT_API_BASE_URL,
    DoctorInput, DoctorReport, ExternalRuntimeError, FileReceipt, GatewayClient, GatewayError,
    GatewayMode, GatewayProxy, GatewayProxyConfig, KeyringWithFallback, LiveQuotaSnapshot,
    MediaProfileStore, MemoryError, MemoryKind, MemoryOrigin, PerFolderWriteLock, PlanEntry,
    ProcessEnvConfig, Profile, ProfileMode, ProjectMemoryEntry, QuotaHeaders, QuotaZone,
    RuntimeManifest, RuntimeProtocol, SecretError, SecretStorageKind, SecretString, Session,
    SessionGrants, SetupAction, SetupContext, SetupExecutionReport, SetupPlan, Storage,
    StorageError, TaskPhase, TaskStateRecord, TokenBudget, ToolExecutionStatus, ToolKind,
    TurnOptions,
    TurnStopReason, UndoReport, Usage,
    UsageLedger, UsageWindowSummary, UserMode, VerifiedExecutable, WorkspaceJail,
    add_memory_entry, canonical_endpoint_origin, clear_folder_memory, default_runtimes_dir,
    delete_memory_entry, estimate_cost_micro_usd, estimate_memory_tokens, execute_setup_plan,
    fetch_live_quota, format_credit_rate, format_credits, get_api_key_for_endpoint,
    is_hubneuro_default_endpoint, isolated_profile_dir, list_memory_entries,
    load_manifests_from_dir, next_chat_event, normalize_folder_id, redact_secrets, run_acp_turn,
    run_agent_turn_with_options, run_doctor, scan_safe_project_facts, select_profile,
    set_memory_pinned, validate_gateway_base_url,
};
use hubneuro_skills::{Skill, SkillMode, SkillRegistry};
use tokio::sync::oneshot;

use crate::advanced_view::{
    AdvancedCallbacks, AdvancedInputs, AdvancedRuntimeItem, AdvancedState,
    render_advanced_view, render_external_session_banner, should_show_advanced_nav,
    validate_byok_profile_form, validate_manifest_form,
};

use crate::diff_view::{ParsedDiff, parse_patch_preview, render_patch_preview_card};
use crate::helpers::{
    AppShortcut, ErrorBannerAction, ErrorBannerTone, GatewayErrorBanner, MIN_WINDOW_HEIGHT,
    MIN_WINDOW_WIDTH, budget_chip_label, build_gateway_error_banner, ease_out,
    format_compact_tokens, format_gateway_error, format_stop_reason_notice, format_undo_status,
    is_default_endpoint, load_initial_config, match_app_shortcut, mode_chip_label,
    mode_subtitle_ru, remaining_secs, ru_plural, select_default_model_for_endpoint, session_title,
    tool_action_label,
};
use crate::markdown::render_markdown_message;
use crate::media_view::{
    IMPROVE_IMAGE_PROMPT_SYSTEM, StudioCallbacks, StudioState, StudioTab, looks_like_media_prompt,
    open_folder_in_os, parse_edit_op, render_studio_view, sanitize_improved_prompt,
};
use crate::memory_view::{
    MEMORY_SECRET_ERROR_RU, MemoryViewCallbacks, render_memory_view, validate_new_memory_input,
};
use crate::popovers::{
    MenuTrigger, ModelOptionView, PopoverChip, QuotaSummary, compute_cache_hit_pct,
    compute_quota_summary, format_tokens_short, menu_row, model_menu_row, quota_level_color,
    quota_popover_card,
};
use crate::projects::{
    ProjectGroup, UsageStats, compute_usage_stats, folder_display_name, format_relative_time,
    group_sessions_by_project, load_projects, normalize_project_key, now_unix_secs, save_projects,
};
use crate::receipts::{
    ReceiptStatus, UiMessage, UndoConflict, group_receipts,
    multi_checkpoint_change_sets, render_completion_badge, render_receipt_card,
};
use crate::suggestions::{
    NextActionKind, StarterCardKind, starter_task_cards, suggest_next_actions_v2,
};

const WINDOW_WIDTH: f32 = 1240.0;
const WINDOW_HEIGHT: f32 = 800.0;
const SIDEBAR_WIDTH: f32 = 272.0;
const CONTENT_MAX_WIDTH: f32 = 760.0;
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const TIMER_TICK: Duration = Duration::from_secs(1);
const QUOTA_REFRESH_TICK: Duration = Duration::from_secs(60);
const NETWORK_TIMEOUT: Duration = Duration::from_secs(30);

icon_assets!(
    AppIcons,
    [
        Activity,
        ArrowRight,
        ArrowUp,
        Blocks,
        Brain,
        ChartColumn,
        Check,
        ChevronDown,
        ChevronRight,
        CircleAlert,
        Clapperboard,
        Clock,
        Copy,
        Cpu,
        FileText,
        Folder,
        FolderOpen,
        FolderPlus,
        Gauge,
        Globe,
        Image,
        Layers,
        Lightbulb,
        Mic,
        PanelLeft,
        Pin,
        PinOff,
        Plus,
        RefreshCw,
        RotateCcw,
        Scissors,
        Settings,
        Shield,
        SlidersHorizontal,
        Sparkles,
        Square,
        SquarePen,
        Trash,
        TrendingUp,
        Wallet,
        X,
        Zap,
    ]
);

/// Combines app-specific Lucide icons with `gpui-component`'s default asset bundle.
struct CombinedAssets;

impl AssetSource for CombinedAssets {
    fn load(&self, path: &str) -> gpui::Result<Option<std::borrow::Cow<'static, [u8]>>> {
        if let Ok(Some(bytes)) = AppIcons.load(path) {
            return Ok(Some(bytes));
        }
        Assets.load(path)
    }

    fn list(&self, path: &str) -> gpui::Result<Vec<SharedString>> {
        let mut items = AppIcons.list(path).unwrap_or_default();
        if let Ok(defaults) = Assets.list(path) {
            items.extend(defaults);
        }
        Ok(items)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Chat,
    Studio,
    Skills,
    Memory,
    Usage,
    Advanced,
    Settings,
}

enum TurnOutcome {
    Done {
        checkpoint_ids: Vec<i64>,
        stop_reason: TurnStopReason,
        assistant_message_id: Option<i64>,
    },
    BudgetReached {
        used_tokens: u32,
        limit_tokens: u32,
        checkpoint_ids: Vec<i64>,
    },
    Cancelled,
    Failed(GatewayError),
    SetupFailed(String),
}

enum UndoFailure {
    Conflict(UndoConflict),
    Message(String),
}

struct LiveStep {
    step_id: i64,
    tool_name: String,
    label: String,
    done: bool,
    denied: bool,
}

enum BackendEvent {
    ModelsChecked {
        config: AppConfig,
        result: Result<Vec<String>, GatewayError>,
        saved: Result<(), String>,
        key_storage: Result<SecretStorageKind, SecretError>,
    },
    ModelsRefreshed {
        generation: u64,
        result: Result<Vec<String>, GatewayError>,
    },
    QuotaLoaded {
        generation: u64,
        snapshot: LiveQuotaSnapshot,
    },
    QuotaHeaders(QuotaHeaders),
    ResponseModel(String),
    PolicyAdjusted {
        zone: QuotaZone,
        effective_model: String,
        message: String,
    },
    Delta(String),
    Usage(Usage),
    ToolActivity {
        step_id: i64,
        tool_name: String,
        label: String,
    },
    ToolDone {
        step_id: i64,
        tool_name: String,
        denied: bool,
    },
    ToolDenied(String),
    PlanUpdated(Vec<PlanEntry>),
    TaskStatusChanged {
        phase: TaskPhase,
        status: Option<CompletionStatus>,
        change_set_id: Option<String>,
        summary: Option<String>,
        verification_cmd: Option<String>,
    },
    ApprovalRequired {
        call_id: String,
        tool_name: String,
        request: ApprovalRequest,
        reply: oneshot::Sender<ApprovalChoice>,
    },
    TurnFinished {
        session_id: i64,
        grants: SessionGrants,
        outcome: TurnOutcome,
    },
    UndoFinished {
        session_id: i64,
        checkpoint_id: i64,
        result: Result<UndoReport, UndoFailure>,
        checkpoints: Result<Vec<Checkpoint>, String>,
        receipts: Result<Vec<FileReceipt>, String>,
    },
    ChangeSetUndoFinished {
        session_id: i64,
        change_set_id: String,
        result: Result<UndoReport, UndoFailure>,
        checkpoints: Result<Vec<Checkpoint>, String>,
        receipts: Result<Vec<FileReceipt>, String>,
    },
    MediaStateLoaded {
        media_root: Option<PathBuf>,
        quota: Option<MediaQuotaSnapshot>,
        ffmpeg: Option<FfmpegInfo>,
        recent_images: Vec<MediaAsset>,
        recent_speech: Vec<MediaAsset>,
        projects: Vec<MediaProject>,
        active_project: Option<MediaProjectBundle>,
        error: Option<String>,
    },
    MediaPromptImproved {
        result: Result<String, String>,
    },
    MediaTaskDone {
        status: Result<String, String>,
        quota: Option<MediaQuotaSnapshot>,
        recent_images: Option<Vec<MediaAsset>>,
        recent_speech: Option<Vec<MediaAsset>>,
        projects: Option<Vec<MediaProject>>,
        active_project: Option<MediaProjectBundle>,
        export_dir: Option<PathBuf>,
        render_path: Option<PathBuf>,
    },
    DoctorFinished(DoctorReport),
    SupportDiagnosticsReady(String),
    SetupPlanFinished {
        report: SetupExecutionReport,
        installed_id: Option<String>,
    },
}

struct PendingApproval {
    call_id: String,
    tool_name: String,
    request: ApprovalRequest,
    parsed_diff: ParsedDiff,
    reply: Option<oneshot::Sender<ApprovalChoice>>,
}

struct WorkerTurn {
    config: AppConfig,
    session_id: i64,
    prompt: String,
    workspace: Option<PathBuf>,
    profile: Profile,
    user_mode: UserMode,
    budget: TokenBudget,
    quota: LiveQuotaSnapshot,
    is_hubneuro: bool,
    model: String,
    grants: SessionGrants,
    force_write_tools: bool,
    forced_skill_id: Option<String>,
    external_manifest: Option<RuntimeManifest>,
    cancellation: Cancellation,
    sender: Sender<BackendEvent>,
}

struct HubNeuroApp {
    runtime: Arc<tokio::runtime::Runtime>,
    event_tx: Sender<BackendEvent>,
    log_path: Option<PathBuf>,
    copy_diagnostics_busy: bool,
    storage_error: Option<String>,

    onboarded: bool,
    active_view: ActiveView,
    sidebar_open: bool,
    config: AppConfig,
    config_generation: u64,
    models: Vec<String>,
    quota: LiveQuotaSnapshot,
    quota_refreshing: bool,
    quota_dirty: bool,
    usage_windows: UsageWindowSummary,
    active_turn_model: String,

    mode: UserMode,
    token_budget: TokenBudget,
    turn_tokens_used: u32,
    session_tokens_used: u32,
    last_budget_reached: bool,
    last_budget_limit: Option<u32>,
    active_workspace: String,
    pinned_projects: Vec<String>,
    collapsed_projects: BTreeSet<String>,
    skills: Vec<Skill>,

    memory_entries: Vec<ProjectMemoryEntry>,
    memory_selected_kind: MemoryKind,
    memory_status: Option<(String, bool)>,
    memory_confirm_clear: bool,
    memory_draft_input: gpui::Entity<InputState>,

    messages: Vec<UiMessage>,
    chat_scroll: ScrollHandle,
    live_steps: Vec<LiveStep>,
    live_plan: Vec<PlanEntry>,
    turn_started_at: Option<Instant>,
    streaming: bool,
    cancelling: bool,
    validating: bool,
    allow_plaintext_fallback: bool,
    fallback_consent_required: Option<String>,
    last_endpoint_origin: Option<String>,
    pending_api_key_value: Option<String>,
    pending_model_value: Option<String>,
    status: Option<String>,
    status_is_error: bool,
    error_banner: Option<GatewayErrorBanner>,
    economy_notice: Option<(QuotaZone, String)>,

    storage: Option<Storage>,
    sessions: Vec<Session>,
    active_session_id: Option<i64>,
    checkpoints: Vec<Checkpoint>,
    receipts: Vec<FileReceipt>,
    undo_conflicts: BTreeMap<i64, UndoConflict>,
    undo_conflict_change_sets: BTreeMap<i64, String>,
    expanded_diff_keys: BTreeSet<String>,
    undoing_checkpoint: Option<i64>,
    undoing_change_set: Option<String>,
    last_task_state: Option<TaskStateRecord>,
    pending_skill_id: Option<String>,
    grants: SessionGrants,
    pending_approval: Option<PendingApproval>,
    cancellation: Option<Cancellation>,
    retry_until: Option<Instant>,

    endpoint_input: gpui::Entity<InputState>,
    api_key_input: gpui::Entity<InputState>,
    model_input: gpui::Entity<InputState>,
    prompt_input: gpui::Entity<InputState>,

    studio: StudioState,
    studio_improve_model: String,
    pending_studio_prompt: Option<String>,
    studio_photo_prompt: gpui::Entity<InputState>,
    studio_speech_text: gpui::Entity<InputState>,
    studio_project_title: gpui::Entity<InputState>,
    studio_scene_prompt: gpui::Entity<InputState>,
    studio_scene_narration: gpui::Entity<InputState>,
    studio_edit_input: gpui::Entity<InputState>,
    studio_edit_arg1: gpui::Entity<InputState>,
    studio_edit_arg2: gpui::Entity<InputState>,
    advanced: AdvancedState,
    adv_rt_id_input: gpui::Entity<InputState>,
    adv_rt_name_input: gpui::Entity<InputState>,
    adv_rt_exe_input: gpui::Entity<InputState>,
    adv_rt_args_input: gpui::Entity<InputState>,
    adv_byok_id_input: gpui::Entity<InputState>,
    adv_byok_name_input: gpui::Entity<InputState>,
    adv_byok_url_input: gpui::Entity<InputState>,
    adv_byok_model_input: gpui::Entity<InputState>,
    adv_byok_key_input: gpui::Entity<InputState>,
    _subscriptions: Vec<Subscription>,
}

impl HubNeuroApp {
    fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        config: AppConfig,
        initial_workspace: String,
        runtime: Arc<tokio::runtime::Runtime>,
        log_path: Option<PathBuf>,
    ) -> Self {
        window.set_rem_size(px(17.));
        let (event_tx, event_rx) = mpsc::channel();

        let (storage, sessions, storage_status) = match Storage::open_default() {
            Ok(storage) => match storage.list_sessions() {
                Ok(sessions) => (Some(storage), sessions, None),
                Err(err) => (
                    Some(storage),
                    Vec::new(),
                    Some(format!("Не удалось загрузить список чатов: {err}")),
                ),
            },
            Err(StorageError::UnsupportedSchemaVersion { found, supported }) => (
                None,
                Vec::new(),
                Some(format!(
                    "База истории создана более новой версией приложения (схема v{found}, эта версия поддерживает v{supported}). Файл не изменён — откройте актуальную версию или используйте отдельный профиль."
                )),
            ),
            Err(err) => (
                None,
                Vec::new(),
                Some(format!("Не удалось открыть историю чатов: {err}")),
            ),
        };

        let mut pinned_projects = load_projects();
        let initial_key = normalize_project_key(&initial_workspace);
        if !initial_key.is_empty() && !pinned_projects.contains(&initial_key) {
            pinned_projects.insert(0, initial_key.clone());
            save_projects(&pinned_projects);
        }

        let active_workspace = sessions
            .first()
            .map(|s| normalize_project_key(&s.workspace_root))
            .filter(|p| !p.is_empty())
            .or_else(|| pinned_projects.first().cloned())
            .unwrap_or(initial_key);

        let skills = SkillRegistry::bundled()
            .map(|registry| registry.all().to_vec())
            .unwrap_or_default();

        let endpoint_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(config.api_base_url.clone())
                .placeholder("https://…/v1")
        });
        let api_key_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder("hub_sk_...")
        });
        let is_hubneuro_initial = is_hubneuro_default_endpoint(&config.api_base_url);
        let initial_model = if is_hubneuro_initial {
            "deepseek"
        } else {
            ""
        };
        let last_endpoint_origin = canonical_endpoint_origin(&config.api_base_url).ok();
        let model_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(initial_model)
                .placeholder("Название модели")
        });
        let prompt_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Опишите задачу или задайте вопрос…")
        });

        let studio = StudioState::default();
        let initial_scene_prompt = studio
            .draft_scenes
            .first()
            .map(|s| s.prompt.clone())
            .unwrap_or_default();
        let initial_scene_narration = studio
            .draft_scenes
            .first()
            .map(|s| s.narration.clone())
            .unwrap_or_default();
        let studio_photo_prompt = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Например: уютная кофейня на рассвете, мягкий свет, чистый кадр…")
        });
        let studio_speech_text = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Введите текст на русском или английском…")
        });
        let studio_project_title = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Название ролика (например: Идея за 15 секунд)")
        });
        let studio_scene_prompt = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(initial_scene_prompt)
                .placeholder("Описание картинки для этой сцены (до 600 симв.)")
        });
        let studio_scene_narration = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(initial_scene_narration)
                .placeholder("Фраза для озвучки этой сцены")
        });
        let studio_edit_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("video.mp4 (путь внутри папки проекта)")
        });
        let studio_edit_arg1 = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Начало (сек) / путь / МБ")
        });
        let studio_edit_arg2 = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Конец (сек)")
        });
        let memory_draft_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Например: тесты запускать через cargo test --workspace")
        });
        let adv_rt_id_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("local-acp")
        });
        let adv_rt_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Локальный внешний движок")
        });
        let adv_rt_exe_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if cfg!(windows) {
                r"C:\Tools\engine.exe"
            } else {
                "/usr/local/bin/engine"
            })
        });
        let adv_rt_args_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("--stdio")
        });
        let adv_byok_id_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("my-media")
        });
        let adv_byok_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Мой медиа-сервер")
        });
        let adv_byok_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("https://media.example.com/v1")
        });
        let adv_byok_model_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("image-model")
        });
        let adv_byok_key_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("API-ключ (сохранится в хранилище ОС)")
                .masked(true)
        });

        let subscriptions = vec![
            cx.subscribe_in(
                &prompt_input,
                window,
                |this, _input, event: &InputEvent, window, cx| {
                    if matches!(
                        event,
                        InputEvent::PressEnter {
                            secondary: false,
                            shift: false
                        }
                    ) {
                        this.send_prompt(window, cx);
                    }
                },
            ),
            cx.subscribe_in(
                &endpoint_input,
                window,
                |this, input, event: &InputEvent, window, cx| match event {
                    InputEvent::Change => {
                        let value = input.read(cx).value().trim().to_string();
                        if canonical_endpoint_origin(&value).ok() != this.last_endpoint_origin {
                            this.allow_plaintext_fallback = false;
                            this.fallback_consent_required = None;
                        }
                    }
                    InputEvent::Blur => {
                        let value = input.read(cx).value().trim().to_string();
                        this.sync_api_key_for_endpoint_input(&value, window, cx);
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &api_key_input,
                window,
                |this, _input, event: &InputEvent, _window, cx| {
                    if matches!(
                        event,
                        InputEvent::PressEnter {
                            secondary: false,
                            shift: false
                        }
                    ) {
                        this.validate_api_key(cx);
                    }
                },
            ),
            cx.subscribe_in(
                &memory_draft_input,
                window,
                |this, _input, event: &InputEvent, window, cx| {
                    if matches!(
                        event,
                        InputEvent::PressEnter {
                            secondary: false,
                            shift: false
                        }
                    ) {
                        this.save_memory_note(window, cx);
                    }
                },
            ),
        ];

        let onboarded = config.has_api_key();
        let active_view = if onboarded {
            ActiveView::Chat
        } else {
            ActiveView::Settings
        };

        let usage_windows = storage
            .as_ref()
            .and_then(|s| s.summarize_usage_windows(now_unix_secs()).ok())
            .unwrap_or_default();

        spawn_event_pump(cx, event_rx);

        let mut app = Self {
            runtime,
            event_tx,
            log_path,
            copy_diagnostics_busy: false,
            storage_error: storage_status.clone(),
            onboarded,
            active_view,
            sidebar_open: true,
            config,
            config_generation: 0,
            models: Vec::new(),
            quota: LiveQuotaSnapshot::default(),
            quota_refreshing: false,
            quota_dirty: false,
            usage_windows,
            active_turn_model: initial_model.to_owned(),
            mode: UserMode::Auto,
            token_budget: TokenBudget::Auto,
            turn_tokens_used: 0,
            session_tokens_used: 0,
            last_budget_reached: false,
            last_budget_limit: None,
            active_workspace,
            pinned_projects,
            collapsed_projects: BTreeSet::new(),
            skills,
            memory_entries: Vec::new(),
            memory_selected_kind: MemoryKind::Convention,
            memory_status: None,
            memory_confirm_clear: false,
            memory_draft_input,
            messages: Vec::new(),
            chat_scroll: ScrollHandle::new(),
            live_steps: Vec::new(),
            live_plan: Vec::new(),
            turn_started_at: None,
            streaming: false,
            cancelling: false,
            validating: false,
            allow_plaintext_fallback: false,
            fallback_consent_required: None,
            last_endpoint_origin,
            pending_api_key_value: None,
            pending_model_value: None,
            status_is_error: storage_status.is_some(),
            status: storage_status,
            error_banner: None,
            economy_notice: None,
            storage,
            sessions,
            active_session_id: None,
            checkpoints: Vec::new(),
            receipts: Vec::new(),
            undo_conflicts: BTreeMap::new(),
            undo_conflict_change_sets: BTreeMap::new(),
            expanded_diff_keys: BTreeSet::new(),
            undoing_checkpoint: None,
            undoing_change_set: None,
            last_task_state: None,
            pending_skill_id: None,
            grants: SessionGrants::new(),
            pending_approval: None,
            cancellation: None,
            retry_until: None,
            endpoint_input,
            api_key_input,
            model_input,
            prompt_input,
            studio,
            studio_improve_model: initial_model.to_owned(),
            pending_studio_prompt: None,
            studio_photo_prompt,
            studio_speech_text,
            studio_project_title,
            studio_scene_prompt,
            studio_scene_narration,
            studio_edit_input,
            studio_edit_arg1,
            studio_edit_arg2,
            advanced: AdvancedState::new(),
            adv_rt_id_input,
            adv_rt_name_input,
            adv_rt_exe_input,
            adv_rt_args_input,
            adv_byok_id_input,
            adv_byok_name_input,
            adv_byok_url_input,
            adv_byok_model_input,
            adv_byok_key_input,
            _subscriptions: subscriptions,
        };
        app.refresh_quota(cx);
        if app.config.has_api_key() {
            app.spawn_models_refresh();
        }
        app.refresh_media_state(cx);
        app.refresh_memory_entries();
        if app.config.advanced_mode {
            app.refresh_advanced_state();
        }
        app
    }

    fn is_busy(&self) -> bool {
        self.streaming
            || self.undoing_checkpoint.is_some()
            || self.undoing_change_set.is_some()
    }

    fn set_status(&mut self, message: impl Into<String>, is_error: bool, cx: &mut Context<Self>) {
        self.status = Some(message.into());
        self.status_is_error = is_error;
        cx.notify();
    }

    fn pick_project_folder(&mut self, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Выберите папку проекта".into()),
        });
        cx.spawn(async move |this: WeakEntity<HubNeuroApp>, cx| {
            let Ok(Ok(Some(paths))) = receiver.await else {
                return;
            };
            let Some(folder) = paths.into_iter().next() else {
                return;
            };
            let key = normalize_project_key(&folder.display().to_string());
            if key.is_empty() {
                return;
            }
            let _ = this.update(cx, |app, cx| {
                app.add_project_folder(key, cx);
            });
        })
        .detach();
    }

    fn spawn_models_refresh(&self) {
        if !self.config.has_api_key() {
            return;
        }
        let config = self.config.clone();
        let generation = self.config_generation;
        let tx = self.event_tx.clone();
        self.runtime.spawn(async move {
            let result = match GatewayClient::from_config(&config) {
                Ok(client) => match tokio::time::timeout(NETWORK_TIMEOUT, client.fetch_models()).await
                {
                    Ok(res) => res,
                    Err(_) => Err(GatewayError::Network(
                        "превышено время ожидания списка моделей".to_owned(),
                    )),
                },
                Err(err) => Err(err),
            };
            let _ = tx.send(BackendEvent::ModelsRefreshed { generation, result });
        });
    }

    fn refresh_quota(&mut self, cx: &mut Context<Self>) {
        if self.quota_refreshing {
            return;
        }
        self.quota_refreshing = true;
        let config = self.config.clone();
        let generation = self.config_generation;
        let tx = self.event_tx.clone();
        let now = now_unix_secs();
        self.runtime.spawn(async move {
            let snapshot = fetch_live_quota(&config, now).await;
            let _ = tx.send(BackendEvent::QuotaLoaded {
                generation,
                snapshot,
            });
        });
        cx.notify();
    }

    fn refresh_usage_windows(&mut self) {
        if let Some(storage) = self.storage.as_ref()
            && let Ok(summary) = storage.summarize_usage_windows(now_unix_secs())
        {
            self.usage_windows = summary;
        }
    }

    fn quota_summary(&self) -> QuotaSummary {
        compute_quota_summary(
            &self.quota,
            self.usage_windows,
            is_hubneuro_default_endpoint(&self.config.api_base_url),
            now_unix_secs(),
            self.config.advanced_mode,
        )
    }

    fn save_config_preserving_keyring(&self) -> Result<(), String> {
        let mut to_save = self.config.clone();
        // Never persist API keys into config.json; credentials belong in the OS keyring.
        to_save.api_key = SecretString::default();
        to_save
            .save()
            .map(|_| ())
            .map_err(|err| format!("Не удалось сохранить настройку: {err}"))
    }

    fn sync_api_key_for_endpoint_input(
        &mut self,
        endpoint: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let new_origin = canonical_endpoint_origin(endpoint).ok();
        if new_origin == self.last_endpoint_origin {
            return;
        }
        self.last_endpoint_origin = new_origin.clone();
        self.allow_plaintext_fallback = false;
        self.fallback_consent_required = None;

        let saved_key = new_origin
            .as_ref()
            .and_then(|_| KeyringWithFallback::default_store())
            .and_then(|store| get_api_key_for_endpoint(&store, endpoint).ok().flatten())
            .filter(|secret| !secret.is_empty())
            .map(|secret| secret.expose_secret().to_owned())
            .unwrap_or_default();

        self.api_key_input.update(cx, |state, cx| {
            state.set_value(saved_key, window, cx);
        });
        cx.notify();
    }

    fn persist_advanced_mode(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.config.advanced_mode = enabled;
        if !enabled {
            let was_external = self.advanced.active_runtime_id.is_some();
            self.advanced.reset_to_native();
            if was_external && self.streaming {
                if let Some(cancellation) = &self.cancellation {
                    cancellation.cancel();
                }
                if let Some(mut approval) = self.pending_approval.take()
                    && let Some(reply) = approval.reply.take()
                {
                    let _ = reply.send(ApprovalChoice::Deny);
                }
                self.cancelling = true;
            }
            if self.active_view == ActiveView::Advanced {
                self.active_view = ActiveView::Chat;
            }
        } else {
            self.refresh_advanced_state();
        }
        if let Err(err) = self.save_config_preserving_keyring() {
            self.set_status(err, true, cx);
        } else {
            cx.notify();
        }
    }

    fn refresh_advanced_state(&mut self) {
        let runtimes_dir = default_runtimes_dir();
        let mut runtimes = Vec::new();
        if let Some(dir) = runtimes_dir.as_deref() {
            for outcome in load_manifests_from_dir(dir) {
                match outcome.result {
                    Ok(manifest) => {
                        let manifest_sha256 = Some(manifest.canonical_manifest_sha256());
                        let (consent_status, consent_error, exe_sha256) =
                            if let Some(storage) = self.storage.as_ref() {
                                match ConsentStore::check_consent_status(storage, &manifest) {
                                    Ok(status) => {
                                        let exe = match &status {
                                            hubneuro_core::ConsentStatus::Valid {
                                                exe_sha256,
                                                ..
                                            }
                                            | hubneuro_core::ConsentStatus::Missing {
                                                exe_sha256,
                                                ..
                                            }
                                            | hubneuro_core::ConsentStatus::ExecutableChanged {
                                                exe_sha256,
                                                ..
                                            }
                                            | hubneuro_core::ConsentStatus::ManifestChanged {
                                                exe_sha256,
                                                ..
                                            } => Some(exe_sha256.clone()),
                                        };
                                        (Some(status), None, exe)
                                    }
                                    Err(err) => (None, Some(err.user_message_ru()), None),
                                }
                            } else {
                                match VerifiedExecutable::open_and_hash(&manifest.executable) {
                                    Ok(verified) => (None, None, Some(verified.sha256().to_owned())),
                                    Err(err) => (None, Some(err.user_message_ru()), None),
                                }
                            };
                        runtimes.push(AdvancedRuntimeItem {
                            path: outcome.path,
                            manifest: Some(manifest),
                            load_error: None,
                            consent_status,
                            consent_error,
                            exe_sha256,
                            manifest_sha256,
                        });
                    }
                    Err(err) => runtimes.push(AdvancedRuntimeItem {
                        path: outcome.path,
                        manifest: None,
                        load_error: Some(err.user_message_ru()),
                        consent_status: None,
                        consent_error: None,
                        exe_sha256: None,
                        manifest_sha256: None,
                    }),
                }
            }
        }
        self.advanced.runtimes_dir = runtimes_dir;
        self.advanced.runtimes = runtimes;

        if let Some(active_id) = self.advanced.active_runtime_id.clone() {
            let still_valid = self.advanced.runtimes.iter().any(|item| {
                item.manifest
                    .as_ref()
                    .is_some_and(|m| m.id == active_id)
                    && matches!(
                        item.consent_status,
                        Some(hubneuro_core::ConsentStatus::Valid { .. })
                    )
            });
            if !still_valid {
                self.advanced.reset_to_native();
                self.advanced.status = Some((
                    format!(
                        "Внешний движок «{active_id}» отключён: файл или манифест изменился либо согласие отозвано. Активен встроенный движок."
                    ),
                    true,
                ));
            }
        }

        let profiles_path = MediaProfileStore::default_profiles_path();
        let profiles = profiles_path
            .as_deref()
            .and_then(|path| MediaProfileStore::load_profiles(path).ok())
            .unwrap_or_default();
        self.advanced.media_profiles_path = profiles_path;
        self.advanced.media_profiles = profiles;

        if self.advanced.setup_plan_preview.is_none() {
            self.advanced.setup_plan_preview = Some(SetupPlan::new(vec![
                SetupAction::BackupConfig,
                SetupAction::SwitchToNative,
            ]));
        }
    }

    fn switch_to_builtin_runtime(&mut self, cx: &mut Context<Self>) {
        let was_external = self.advanced.active_runtime_id.is_some();
        self.advanced.reset_to_native();
        if was_external && self.streaming {
            if let Some(cancellation) = &self.cancellation {
                cancellation.cancel();
            }
            if let Some(mut approval) = self.pending_approval.take()
                && let Some(reply) = approval.reply.take()
            {
                let _ = reply.send(ApprovalChoice::Deny);
            }
            self.cancelling = true;
        }
        self.advanced.status = Some((
            "Активен встроенный движок с полной защитой HubNeuro.".to_owned(),
            false,
        ));
        self.status = Some("Переключено на встроенный движок.".to_owned());
        self.status_is_error = false;
        cx.notify();
    }

    fn request_connect_runtime(&mut self, runtime_id: String, cx: &mut Context<Self>) {
        if !self.config.advanced_mode {
            return;
        }
        self.refresh_advanced_state();
        self.advanced.consent_pending_id = Some(runtime_id);
        self.advanced.consent_ack = false;
        self.advanced.status = None;
        cx.notify();
    }

    fn confirm_connect_runtime(&mut self, runtime_id: String, cx: &mut Context<Self>) {
        if !self.config.advanced_mode {
            self.advanced.reset_to_native();
            self.active_view = ActiveView::Chat;
            cx.notify();
            return;
        }
        if !self.advanced.consent_ack {
            self.advanced.status = Some((
                "Подтвердите чекбокс «Я понимаю ограничения внешнего движка».".to_owned(),
                true,
            ));
            cx.notify();
            return;
        }
        let Some(manifest) = self
            .advanced
            .runtimes
            .iter()
            .find_map(|item| item.manifest.as_ref().filter(|m| m.id == runtime_id))
            .cloned()
        else {
            self.advanced.status = Some((
                "Манифест выбранного движка не найден.".to_owned(),
                true,
            ));
            cx.notify();
            return;
        };
        let Some(storage) = self.storage.as_ref() else {
            self.advanced.status = Some((
                "Локальная база согласий недоступна.".to_owned(),
                true,
            ));
            cx.notify();
            return;
        };
        if let Err(err) = ConsentStore::grant_consent(storage, &manifest, now_unix_secs()) {
            self.advanced.status = Some((err.user_message_ru(), true));
            cx.notify();
            return;
        }
        if let Err(err) = ConsentStore::verify_before_spawn(storage, true, &manifest) {
            self.advanced.status = Some((err.user_message_ru(), true));
            cx.notify();
            return;
        }
        self.advanced.active_runtime_id = Some(manifest.id.clone());
        self.advanced.active_runtime_name = Some(manifest.display_name.clone());
        self.advanced.consent_pending_id = None;
        self.advanced.consent_ack = false;
        self.advanced.status = Some((
            format!(
                "Внешний движок «{}» подключён. Защита HubNeuro ограничена.",
                manifest.display_name
            ),
            false,
        ));
        self.refresh_advanced_state();
        cx.notify();
    }

    fn revoke_runtime_consent(&mut self, runtime_id: String, cx: &mut Context<Self>) {
        let Some(storage) = self.storage.as_ref() else {
            self.advanced.status = Some((
                "Локальная база согласий недоступна.".to_owned(),
                true,
            ));
            cx.notify();
            return;
        };
        match ConsentStore::revoke_consent(storage, &runtime_id) {
            Ok(_) => {
                if self.advanced.active_runtime_id.as_deref() == Some(runtime_id.as_str()) {
                    if self.streaming
                        && let Some(cancellation) = &self.cancellation
                    {
                        cancellation.cancel();
                        self.cancelling = true;
                    }
                    self.advanced.reset_to_native();
                } else if self.advanced.consent_pending_id.as_deref() == Some(runtime_id.as_str()) {
                    self.advanced.consent_pending_id = None;
                    self.advanced.consent_ack = false;
                }
                self.advanced.status = Some((
                    format!(
                        "Согласие для движка «{runtime_id}» отозвано. Активен встроенный движок."
                    ),
                    false,
                ));
                self.refresh_advanced_state();
            }
            Err(err) => {
                self.advanced.status = Some((err.user_message_ru(), true));
            }
        }
        cx.notify();
    }

    fn save_external_runtime_manifest(&mut self, cx: &mut Context<Self>) {
        if !self.config.advanced_mode || self.advanced.setup_plan_busy {
            return;
        }
        let id = self.adv_rt_id_input.read(cx).value().to_string();
        let name = self.adv_rt_name_input.read(cx).value().to_string();
        let exe = self.adv_rt_exe_input.read(cx).value().to_string();
        let args = self.adv_rt_args_input.read(cx).value().to_string();
        let manifest = match validate_manifest_form(
            &id,
            &name,
            &exe,
            &args,
            self.advanced.form_protocol,
            self.advanced.form_profile,
            self.advanced.form_gateway,
        ) {
            Ok(m) => m,
            Err(err) => {
                self.advanced.status = Some((err, true));
                cx.notify();
                return;
            }
        };

        let mut steps = vec![SetupAction::BackupConfig];
        if manifest.profile == ProfileMode::Isolated {
            steps.push(SetupAction::CreateProfile(manifest.id.clone()));
        }
        let installed_id = manifest.id.clone();
        steps.push(SetupAction::InstallManifest(manifest));
        let plan = SetupPlan::new(steps);
        self.advanced.setup_plan_preview = Some(plan.clone());
        self.spawn_setup_plan(plan, Some(installed_id), cx);
    }

    fn spawn_setup_plan(
        &mut self,
        plan: SetupPlan,
        installed_id: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if self.advanced.setup_plan_busy {
            return;
        }
        let Some(config_path) = AppConfig::config_path() else {
            self.advanced.status = Some((
                "Не удалось определить путь к файлу настроек.".to_owned(),
                true,
            ));
            cx.notify();
            return;
        };
        let Some(runtimes_dir) = default_runtimes_dir() else {
            self.advanced.status = Some((
                "Не удалось определить каталог манифестов внешних движков.".to_owned(),
                true,
            ));
            cx.notify();
            return;
        };
        let workspace_dir = if self.active_workspace.trim().is_empty() {
            runtimes_dir.clone()
        } else {
            PathBuf::from(self.active_workspace.trim())
        };
        let advanced_mode = self.config.advanced_mode;
        let runtime = Arc::clone(&self.runtime);
        let sender = self.event_tx.clone();
        self.advanced.setup_plan_busy = true;
        self.advanced.status = Some(("Выполняется безопасный план настройки…".to_owned(), false));
        cx.notify();

        std::thread::spawn(move || {
            let report = match Storage::open_default() {
                Ok(storage) => runtime.block_on(execute_setup_plan(
                    &plan,
                    &SetupContext {
                        config_path: &config_path,
                        runtimes_dir: &runtimes_dir,
                        storage: &storage,
                        advanced_mode,
                        workspace_dir: &workspace_dir,
                        handshake_timeout: Duration::from_secs(5),
                    },
                )),
                Err(err) => SetupExecutionReport {
                    applied_steps: Vec::new(),
                    rolled_back: false,
                    active_runtime_native: true,
                    error: Some(format!("Не удалось открыть локальную базу: {err}")),
                },
            };
            let _ = sender.send(BackendEvent::SetupPlanFinished {
                report,
                installed_id,
            });
        });
    }

    fn run_doctor_diagnostics(&mut self, cx: &mut Context<Self>) {
        if self.advanced.doctor_running {
            return;
        }
        self.advanced.doctor_running = true;
        self.advanced.status = Some(("Выполняется диагностика окружения…".to_owned(), false));
        let config = self.config.clone();
        let sender = self.event_tx.clone();
        cx.notify();

        std::thread::spawn(move || {
            let report = run_doctor(DoctorInput {
                config: Some(&config),
                ..DoctorInput::default()
            });
            let _ = sender.send(BackendEvent::DoctorFinished(report));
        });
    }

    fn copy_support_diagnostics(&mut self, cx: &mut Context<Self>) {
        if self.copy_diagnostics_busy {
            return;
        }
        self.copy_diagnostics_busy = true;
        let config = self.config.clone();
        let log_path = self.log_path.clone();
        let sender = self.event_tx.clone();
        let current_model = self.model_input.read(cx).value().trim().to_owned();
        let active_model = if !self.active_turn_model.trim().is_empty() {
            self.active_turn_model.trim().to_owned()
        } else {
            current_model
        };
        let gateway_status = self
            .quota
            .gateway_status
            .as_ref()
            .map(|st| st.overall_label.clone())
            .or_else(|| self.status.clone());
        let last_model_status = self.quota.gateway_status.as_ref().and_then(|st| {
            st.services
                .iter()
                .find(|s| s.id.eq_ignore_ascii_case(&active_model))
                .map(|s| match s.avg_latency_ms_24h {
                    Some(ms) if ms > 0 => format!("{} · {:.1}с", s.status_label, ms as f64 / 1000.0),
                    _ => s.status_label.clone(),
                })
        });
        let cached_doctor = self.advanced.doctor_report.clone();
        self.status = Some("Собираю безопасный отчёт диагностики…".to_owned());
        self.status_is_error = false;
        cx.notify();

        std::thread::spawn(move || {
            let doctor_report = cached_doctor.unwrap_or_else(|| {
                run_doctor(DoctorInput {
                    config: Some(&config),
                    ..DoctorInput::default()
                })
            });
            let ffmpeg_summary = match detect_ffmpeg(None) {
                Some(info) => format!("найден ({})", info.version),
                None => "не найден (экспорт комплекта работает без FFmpeg)".to_owned(),
            };
            let exact_key = (!config.api_key.is_empty()).then_some(config.api_key.expose_secret());
            let log_tail = log_path
                .as_deref()
                .map(|path| {
                    diagnostics::read_log_tail_redacted(
                        path,
                        diagnostics::DIAGNOSTICS_LOG_TAIL_LINES,
                        exact_key,
                    )
                })
                .unwrap_or_else(|| "Путь к app.log недоступен.".to_owned());
            let report = diagnostics::build_support_diagnostics_report(
                &diagnostics::SupportDiagnosticsInput {
                    version: env!("CARGO_PKG_VERSION"),
                    os: std::env::consts::OS,
                    arch: std::env::consts::ARCH,
                    backend: diagnostics::detect_graphics_backend(),
                    api_base_url: &config.api_base_url,
                    has_api_key: config.has_api_key(),
                    exact_api_key: exact_key,
                    gateway_status: gateway_status.as_deref(),
                    last_model: (!active_model.is_empty()).then_some(active_model.as_str()),
                    last_model_status: last_model_status.as_deref(),
                    ffmpeg_summary: &ffmpeg_summary,
                    proxy: diagnostics::ProxyEnvFlags::from_env(),
                    doctor_report: Some(&doctor_report),
                    log_tail: &log_tail,
                },
            );
            let _ = sender.send(BackendEvent::SupportDiagnosticsReady(report));
        });
    }

    fn copy_doctor_json(&mut self, cx: &mut Context<Self>) {
        let Some(report) = self.advanced.doctor_report.as_ref() else {
            return;
        };
        match report.to_json_pretty() {
            Ok(json) => {
                cx.write_to_clipboard(ClipboardItem::new_string(json));
                self.advanced.status = Some((
                    "JSON-отчёт диагностики скопирован (без секретов).".to_owned(),
                    false,
                ));
            }
            Err(err) => {
                self.advanced.status = Some((format!("Ошибка формирования JSON: {err}"), true));
            }
        }
        cx.notify();
    }

    fn apply_setup_plan_preview(&mut self, cx: &mut Context<Self>) {
        let plan = self.advanced.setup_plan_preview.clone().unwrap_or_else(|| {
            SetupPlan::new(vec![
                SetupAction::BackupConfig,
                SetupAction::SwitchToNative,
            ])
        });
        self.spawn_setup_plan(plan, None, cx);
    }

    fn save_byok_media_profile(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.config.advanced_mode {
            return;
        }
        let id = self.adv_byok_id_input.read(cx).value().to_string();
        let name = self.adv_byok_name_input.read(cx).value().to_string();
        let url = self.adv_byok_url_input.read(cx).value().to_string();
        let model = self.adv_byok_model_input.read(cx).value().to_string();
        let api_key = self.adv_byok_key_input.read(cx).value().to_string();

        let (clean_id, clean_name, _origin, clean_model) =
            match validate_byok_profile_form(&id, &name, &url, &model, &api_key) {
                Ok(parsed) => parsed,
                Err(err) => {
                    self.advanced.status = Some((err, true));
                    cx.notify();
                    return;
                }
            };
        if self.advanced.byok_modalities.is_empty() {
            self.advanced.status = Some((
                "Выберите хотя бы один формат (фото, озвучка или видео).".to_owned(),
                true,
            ));
            cx.notify();
            return;
        }
        let Some(path) = MediaProfileStore::default_profiles_path() else {
            self.advanced.status = Some((
                "Не удалось определить путь к файлу медиа-профилей.".to_owned(),
                true,
            ));
            cx.notify();
            return;
        };
        let Some(store) = KeyringWithFallback::default_store() else {
            self.advanced.status = Some((
                "Защищённое хранилище ключей ОС недоступно.".to_owned(),
                true,
            ));
            cx.notify();
            return;
        };

        let secret = SecretString::new(api_key.trim());
        match MediaProfileStore::upsert_profile(
            &path,
            &store,
            &clean_id,
            &clean_name,
            &url,
            &clean_model,
            self.advanced.byok_modalities.clone(),
            Some(&secret),
            false,
        ) {
            Ok(profile) => {
                for entity in [
                    &self.adv_byok_id_input,
                    &self.adv_byok_name_input,
                    &self.adv_byok_url_input,
                    &self.adv_byok_model_input,
                    &self.adv_byok_key_input,
                ] {
                    entity.update(cx, |state, cx| state.set_value("", window, cx));
                }
                self.advanced.status = Some((
                    format!(
                        "Медиа-профиль «{}» сохранён ({}). Ключ записан в хранилище ОС.",
                        profile.display_name, profile.origin
                    ),
                    false,
                ));
                self.refresh_advanced_state();
            }
            Err(err) => {
                self.advanced.status = Some((err.user_message_ru(), true));
            }
        }
        cx.notify();
    }

    fn delete_byok_media_profile(&mut self, id: String, cx: &mut Context<Self>) {
        let Some(path) = MediaProfileStore::default_profiles_path() else {
            self.advanced.status = Some((
                "Не удалось определить путь к файлу медиа-профилей.".to_owned(),
                true,
            ));
            cx.notify();
            return;
        };
        let Some(store) = KeyringWithFallback::default_store() else {
            self.advanced.status = Some((
                "Защищённое хранилище ключей ОС недоступно.".to_owned(),
                true,
            ));
            cx.notify();
            return;
        };
        match MediaProfileStore::delete_profile(&path, &store, &id) {
            Ok(_) => {
                self.advanced.status = Some((
                    format!("Медиа-профиль «{id}» и его ключ удалены."),
                    false,
                ));
                self.refresh_advanced_state();
            }
            Err(err) => {
                self.advanced.status = Some((err.user_message_ru(), true));
            }
        }
        cx.notify();
    }

    fn render_advanced_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.entity().downgrade();
        render_advanced_view(
            self.sidebar_open,
            &self.advanced,
            AdvancedInputs {
                rt_id: &self.adv_rt_id_input,
                rt_name: &self.adv_rt_name_input,
                rt_exe: &self.adv_rt_exe_input,
                rt_args: &self.adv_rt_args_input,
                byok_id: &self.adv_byok_id_input,
                byok_name: &self.adv_byok_name_input,
                byok_url: &self.adv_byok_url_input,
                byok_model: &self.adv_byok_model_input,
                byok_key: &self.adv_byok_key_input,
            },
            AdvancedCallbacks {
                on_reopen_sidebar: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.sidebar_open = true;
                                cx.notify();
                            });
                        }
                    }
                }),
                on_select_tab: Box::new({
                    let view = view.clone();
                    move |tab, _, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.advanced.tab = tab;
                                this.refresh_advanced_state();
                                cx.notify();
                            });
                        }
                    }
                }),
                on_select_builtin: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.switch_to_builtin_runtime(cx));
                        }
                    }
                }),
                on_request_connect: Box::new({
                    let view = view.clone();
                    move |id, _, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.request_connect_runtime(id, cx));
                        }
                    }
                }),
                on_toggle_consent_ack: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.advanced.consent_ack = !this.advanced.consent_ack;
                                cx.notify();
                            });
                        }
                    }
                }),
                on_confirm_connect: Box::new({
                    let view = view.clone();
                    move |id, _, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.confirm_connect_runtime(id, cx));
                        }
                    }
                }),
                on_cancel_consent: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.advanced.consent_pending_id = None;
                                this.advanced.consent_ack = false;
                                cx.notify();
                            });
                        }
                    }
                }),
                on_revoke_consent: Box::new({
                    let view = view.clone();
                    move |id, _, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.revoke_runtime_consent(id, cx));
                        }
                    }
                }),
                on_refresh_runtimes: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.refresh_advanced_state();
                                this.advanced.status = Some(("Список движков обновлён.".to_owned(), false));
                                cx.notify();
                            });
                        }
                    }
                }),
                on_select_protocol: Box::new({
                    let view = view.clone();
                    move |proto, _, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.advanced.form_protocol = proto;
                                cx.notify();
                            });
                        }
                    }
                }),
                on_select_profile: Box::new({
                    let view = view.clone();
                    move |profile, _, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.advanced.form_profile = profile;
                                cx.notify();
                            });
                        }
                    }
                }),
                on_select_gateway: Box::new({
                    let view = view.clone();
                    move |gateway, _, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.advanced.form_gateway = gateway;
                                cx.notify();
                            });
                        }
                    }
                }),
                on_save_manifest: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.save_external_runtime_manifest(cx));
                        }
                    }
                }),
                on_run_doctor: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.run_doctor_diagnostics(cx));
                        }
                    }
                }),
                on_copy_doctor_json: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.copy_doctor_json(cx));
                        }
                    }
                }),
                on_apply_setup_plan: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.apply_setup_plan_preview(cx));
                        }
                    }
                }),
                on_toggle_modality: Box::new({
                    let view = view.clone();
                    move |kind, _, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.advanced.toggle_modality(kind);
                                cx.notify();
                            });
                        }
                    }
                }),
                on_save_byok: Box::new({
                    let view = view.clone();
                    move |window, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.save_byok_media_profile(window, cx);
                            });
                        }
                    }
                }),
                on_delete_byok: Box::new(move |id, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.delete_byok_media_profile(id, cx));
                    }
                }),
            },
        )
    }

    fn persist_auto_memory(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.config.auto_memory_enabled = enabled;
        if let Err(err) = self.save_config_preserving_keyring() {
            self.memory_status = Some((err, true));
        } else {
            let msg = if enabled {
                "Автопамять проекта включена — до 3 актуальных заметок будут учитываться в новых запросах."
            } else {
                "Автопамять проекта выключена — сохранённые заметки остаются в списке, но не подставляются в запросы."
            };
            self.memory_status = Some((msg.to_owned(), false));
        }
        cx.notify();
    }

    fn active_memory_folder(&self) -> Option<(String, Option<WorkspaceJail>)> {
        let workspace = self.active_workspace.trim();
        if workspace.is_empty() {
            return None;
        }
        let path = PathBuf::from(workspace);
        let jail = WorkspaceJail::new(&path).ok();
        let folder_id = normalize_folder_id(
            jail.as_ref().map(WorkspaceJail::root).unwrap_or(&path),
        );
        Some((folder_id, jail))
    }

    fn refresh_memory_entries(&mut self) {
        let Some((folder_id, jail)) = self.active_memory_folder() else {
            self.memory_entries.clear();
            return;
        };
        let Some(storage) = self.storage.as_ref() else {
            self.memory_entries.clear();
            return;
        };
        match list_memory_entries(storage, &folder_id, jail.as_ref()) {
            Ok(entries) => {
                self.memory_entries = entries;
            }
            Err(err) => {
                self.memory_entries.clear();
                self.memory_status = Some((
                    format!("Не удалось загрузить память папки: {err}"),
                    true,
                ));
            }
        }
    }

    fn save_memory_note(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.memory_draft_input.read(cx).value().to_string();
        let cleaned = match validate_new_memory_input(&raw) {
            Ok(text) => text,
            Err(msg) => {
                self.memory_status = Some((msg.to_owned(), true));
                cx.notify();
                return;
            }
        };
        let Some((folder_id, _)) = self.active_memory_folder() else {
            self.memory_status = Some(("Сначала выберите папку проекта.".to_owned(), true));
            cx.notify();
            return;
        };
        let Some(storage) = self.storage.as_ref() else {
            self.memory_status = Some(("Локальное хранилище недоступно.".to_owned(), true));
            cx.notify();
            return;
        };
        match add_memory_entry(
            storage,
            &folder_id,
            self.memory_selected_kind,
            &cleaned,
            MemoryOrigin::Manual,
            None,
            None,
            false,
            now_unix_secs(),
        ) {
            Ok(_) => {
                self.memory_draft_input
                    .update(cx, |state, cx| state.set_value("", window, cx));
                self.memory_confirm_clear = false;
                self.memory_status = Some(("Заметка сохранена.".to_owned(), false));
                self.refresh_memory_entries();
            }
            Err(MemoryError::SecretRejected) => {
                self.memory_status = Some((MEMORY_SECRET_ERROR_RU.to_owned(), true));
            }
            Err(err) => {
                self.memory_status = Some((format!("Не удалось сохранить заметку: {err}"), true));
            }
        }
        cx.notify();
    }

    fn scan_project_memory(&mut self, cx: &mut Context<Self>) {
        let Some((_, jail_opt)) = self.active_memory_folder() else {
            self.memory_status = Some(("Сначала выберите папку проекта.".to_owned(), true));
            cx.notify();
            return;
        };
        let Some(jail) = jail_opt else {
            self.memory_status = Some(("Папка проекта недоступна на диске.".to_owned(), true));
            cx.notify();
            return;
        };
        let Some(storage) = self.storage.as_ref() else {
            self.memory_status = Some(("Локальное хранилище недоступно.".to_owned(), true));
            cx.notify();
            return;
        };
        match scan_safe_project_facts(storage, &jail, now_unix_secs()) {
            Ok(saved) => {
                self.memory_confirm_clear = false;
                let msg = if saved.is_empty() {
                    "Подходящих файлов проекта для автофактов не найдено.".to_owned()
                } else {
                    format!(
                        "Обновлено из проекта: {} {}.",
                        saved.len(),
                        ru_plural(saved.len(), "запись", "записи", "записей")
                    )
                };
                self.memory_status = Some((msg, false));
                self.refresh_memory_entries();
            }
            Err(err) => {
                self.memory_status = Some((format!("Не удалось обновить из проекта: {err}"), true));
            }
        }
        cx.notify();
    }

    fn toggle_memory_pin(&mut self, id: i64, pinned: bool, cx: &mut Context<Self>) {
        let Some(storage) = self.storage.as_ref() else {
            self.memory_status = Some(("Локальное хранилище недоступно.".to_owned(), true));
            cx.notify();
            return;
        };
        match set_memory_pinned(storage, id, pinned, now_unix_secs()) {
            Ok(true) => {
                self.memory_status = Some((
                    if pinned {
                        "Заметка закреплена."
                    } else {
                        "Заметка откреплена."
                    }
                    .to_owned(),
                    false,
                ));
                self.refresh_memory_entries();
            }
            Ok(false) => {
                self.memory_status = Some(("Запись не найдена.".to_owned(), true));
                self.refresh_memory_entries();
            }
            Err(err) => {
                self.memory_status = Some((format!("Не удалось изменить закрепление: {err}"), true));
            }
        }
        cx.notify();
    }

    fn delete_memory_item(&mut self, id: i64, cx: &mut Context<Self>) {
        let Some(storage) = self.storage.as_ref() else {
            self.memory_status = Some(("Локальное хранилище недоступно.".to_owned(), true));
            cx.notify();
            return;
        };
        match delete_memory_entry(storage, id) {
            Ok(_) => {
                self.memory_confirm_clear = false;
                self.memory_status = Some(("Запись удалена.".to_owned(), false));
                self.refresh_memory_entries();
            }
            Err(err) => {
                self.memory_status = Some((format!("Не удалось удалить запись: {err}"), true));
            }
        }
        cx.notify();
    }

    fn clear_active_folder_memory(&mut self, cx: &mut Context<Self>) {
        let Some((folder_id, _)) = self.active_memory_folder() else {
            self.memory_confirm_clear = false;
            return;
        };
        let Some(storage) = self.storage.as_ref() else {
            self.memory_status = Some(("Локальное хранилище недоступно.".to_owned(), true));
            self.memory_confirm_clear = false;
            cx.notify();
            return;
        };
        match clear_folder_memory(storage, &folder_id) {
            Ok(removed) => {
                self.memory_confirm_clear = false;
                self.memory_status = Some((
                    format!(
                        "Память папки очищена (удалено: {removed} {}).",
                        ru_plural(removed, "запись", "записи", "записей")
                    ),
                    false,
                ));
                self.refresh_memory_entries();
            }
            Err(err) => {
                self.memory_confirm_clear = false;
                self.memory_status = Some((format!("Не удалось сбросить память папки: {err}"), true));
            }
        }
        cx.notify();
    }

    fn render_memory_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.entity().downgrade();
        let has_workspace = !self.active_workspace.trim().is_empty();
        let workspace_name = if has_workspace {
            folder_display_name(&self.active_workspace)
        } else {
            "Обычный чат".to_owned()
        };
        let draft_tokens = estimate_memory_tokens(&self.memory_draft_input.read(cx).value());
        let status = self.memory_status.as_ref().map(|(msg, err)| (msg.as_str(), *err));

        render_memory_view(
            self.sidebar_open,
            has_workspace,
            &workspace_name,
            &self.active_workspace,
            self.config.auto_memory_enabled,
            self.memory_selected_kind,
            &self.memory_entries,
            &self.memory_draft_input,
            draft_tokens,
            status,
            self.memory_confirm_clear,
            MemoryViewCallbacks {
                on_reopen_sidebar: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.sidebar_open = true;
                                cx.notify();
                            });
                        }
                    }
                }),
                on_pick_folder: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.pick_project_folder(cx));
                        }
                    }
                }),
                on_toggle_auto_memory: Box::new({
                    let view = view.clone();
                    move |enabled, _, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.persist_auto_memory(enabled, cx));
                        }
                    }
                }),
                on_scan_project: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.scan_project_memory(cx));
                        }
                    }
                }),
                on_request_clear: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.memory_confirm_clear = !this.memory_confirm_clear;
                                cx.notify();
                            });
                        }
                    }
                }),
                on_confirm_clear: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.clear_active_folder_memory(cx));
                        }
                    }
                }),
                on_cancel_clear: Box::new({
                    let view = view.clone();
                    move |_, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.memory_confirm_clear = false;
                                cx.notify();
                            });
                        }
                    }
                }),
                on_select_kind: Box::new({
                    let view = view.clone();
                    move |kind, _, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.memory_selected_kind = kind;
                                cx.notify();
                            });
                        }
                    }
                }),
                on_save_note: Box::new({
                    let view = view.clone();
                    move |window, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.save_memory_note(window, cx));
                        }
                    }
                }),
                on_toggle_pin: Box::new({
                    let view = view.clone();
                    move |(id, pinned), _, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| this.toggle_memory_pin(id, pinned, cx));
                        }
                    }
                }),
                on_delete_entry: Box::new(move |id, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.delete_memory_item(id, cx));
                    }
                }),
            },
        )
    }

    fn reset_session_counters(&mut self) {
        self.turn_tokens_used = 0;
        self.session_tokens_used = 0;
        self.last_budget_reached = false;
        self.last_budget_limit = None;
        self.live_steps.clear();
        self.live_plan.clear();
        self.turn_started_at = None;
    }

    fn add_project_folder(&mut self, folder: String, cx: &mut Context<Self>) {
        let key = normalize_project_key(&folder);
        if key.is_empty() {
            return;
        }
        if !self.pinned_projects.contains(&key) {
            self.pinned_projects.insert(0, key.clone());
            save_projects(&self.pinned_projects);
        }
        self.collapsed_projects.remove(&key);
        self.active_workspace = key;
        self.memory_confirm_clear = false;
        self.memory_status = None;
        self.refresh_memory_entries();
        self.active_session_id = None;
        self.messages.clear();
        self.checkpoints.clear();
        self.receipts.clear();
        self.undo_conflicts.clear();
        self.undo_conflict_change_sets.clear();
        self.expanded_diff_keys.clear();
        self.last_task_state = None;
        self.grants.clear();
        self.pending_approval = None;
        self.reset_session_counters();
        self.active_view = ActiveView::Chat;
        self.status = None;
        self.status_is_error = false;
        self.economy_notice = None;
        cx.notify();
    }

    fn toggle_project_group(&mut self, path: String, cx: &mut Context<Self>) {
        if self.collapsed_projects.contains(&path) {
            self.collapsed_projects.remove(&path);
        } else {
            self.collapsed_projects.insert(path);
        }
        cx.notify();
    }

    fn new_chat_in(&mut self, workspace: Option<String>, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        if let Some(path) = workspace {
            let key = normalize_project_key(&path);
            if key.is_empty() || key == "Без папки" {
                self.active_workspace.clear();
            } else {
                self.active_workspace = key.clone();
                self.collapsed_projects.remove(&key);
            }
            self.memory_confirm_clear = false;
            self.memory_status = None;
            self.refresh_memory_entries();
        }
        self.active_session_id = None;
        self.messages.clear();
        self.checkpoints.clear();
        self.receipts.clear();
        self.undo_conflicts.clear();
        self.undo_conflict_change_sets.clear();
        self.expanded_diff_keys.clear();
        self.last_task_state = None;
        self.grants.clear();
        self.pending_approval = None;
        self.retry_until = None;
        self.error_banner = None;
        self.economy_notice = None;
        self.reset_session_counters();
        self.status = None;
        self.status_is_error = false;
        self.active_view = ActiveView::Chat;
        cx.notify();
    }

    fn validate_api_key(&mut self, cx: &mut Context<Self>) {
        if self.validating {
            return;
        }

        let raw_endpoint = self
            .endpoint_input
            .read(cx)
            .value()
            .trim()
            .trim_end_matches('/')
            .to_string();

        let endpoint = match validate_gateway_base_url(&raw_endpoint) {
            Ok(url) => url,
            Err(GatewayError::Network(message)) => {
                self.set_status(message, true, cx);
                return;
            }
            Err(err) => {
                self.set_status(format_gateway_error(&err, None), true, cx);
                return;
            }
        };

        let new_origin = canonical_endpoint_origin(&endpoint).ok();
        let key = if new_origin != self.last_endpoint_origin {
            // Never send a key entered or loaded for a previous origin to a new server.
            self.last_endpoint_origin = new_origin;
            self.allow_plaintext_fallback = false;
            self.fallback_consent_required = None;
            let stored = KeyringWithFallback::default_store()
                .and_then(|store| get_api_key_for_endpoint(&store, &endpoint).ok().flatten())
                .filter(|secret| !secret.is_empty())
                .map(|secret| secret.expose_secret().to_owned())
                .unwrap_or_default();
            self.pending_api_key_value = Some(stored.clone());
            stored
        } else {
            self.api_key_input.read(cx).value().trim().to_string()
        };

        if key.is_empty() {
            let message = if is_default_endpoint(&endpoint) {
                "Укажите API-ключ вида hub_sk_… — его можно получить у бота."
            } else {
                "Укажите API-ключ для выбранного сервера."
            };
            self.set_status(message, true, cx);
            return;
        }

        let allow_plaintext_fallback = self.allow_plaintext_fallback;
        let mut config = self.config.clone();
        config.api_base_url = endpoint;
        config.api_key = SecretString::new(key);

        self.validating = true;
        self.fallback_consent_required = None;
        self.status = Some("Проверяем ключ и список моделей…".to_owned());
        self.status_is_error = false;
        cx.notify();

        let tx = self.event_tx.clone();
        self.runtime.spawn(async move {
            let result = match GatewayClient::from_config(&config) {
                Ok(client) => {
                    match tokio::time::timeout(NETWORK_TIMEOUT, client.fetch_models()).await {
                        Ok(result) => result,
                        Err(_) => Err(GatewayError::Network(
                            "превышено время ожидания ответа".to_owned(),
                        )),
                    }
                }
                Err(err) => Err(err),
            };
            let (saved, key_storage) = if result.is_ok() {
                let secret = config.api_key.clone();
                let key_storage = match KeyringWithFallback::default_store() {
                    Some(store) => store.set_api_key_for_endpoint_with_consent(
                        &config.api_base_url,
                        &secret,
                        allow_plaintext_fallback,
                    ),
                    None => Err(SecretError::Unavailable(
                        "системное хранилище ключей недоступно".to_owned(),
                    )),
                };
                let mut file_config = config.clone();
                file_config.api_key = SecretString::default();
                let saved = if key_storage.is_ok() {
                    file_config.save().map(|_| ()).map_err(|err| err.to_string())
                } else {
                    Ok(())
                };
                (saved, key_storage)
            } else {
                (Ok(()), Ok(SecretStorageKind::OsKeychain))
            };
            let _ = tx.send(BackendEvent::ModelsChecked {
                config,
                result,
                saved,
                key_storage,
            });
        });
    }

    fn refresh_sessions(&mut self) {
        let Some(storage) = self.storage.as_ref() else {
            return;
        };
        if let Ok(sessions) = storage.list_sessions() {
            self.sessions = sessions;
        }
    }

    fn ensure_session(
        &self,
        prompt: &str,
        workspace: &str,
        mode: UserMode,
        model: &str,
    ) -> Result<i64, String> {
        if let Some(id) = self.active_session_id {
            return Ok(id);
        }
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| "История чатов недоступна: не удалось открыть базу данных.".to_owned())?;
        let title = session_title(prompt);
        storage
            .create_session(&title, workspace, mode.as_str(), model)
            .map_err(|err| format!("Не удалось создать чат: {err}"))
    }

    fn session_workspace(&self, session_id: i64) -> Option<String> {
        self.sessions
            .iter()
            .find(|session| session.id == session_id)
            .map(|session| session.workspace_root.clone())
            .or_else(|| {
                self.storage
                    .as_ref()
                    .and_then(|storage| storage.get_session(session_id).ok().flatten())
                    .map(|session| session.workspace_root)
            })
    }

    fn switch_session(&mut self, session_id: i64, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        let loaded = self.storage.as_ref().map(|storage| {
            (
                storage.list_messages(session_id),
                storage.list_checkpoints(session_id),
            )
        });
        let (messages, checkpoints) = match loaded {
            None => {
                self.set_status("История чатов недоступна.", true, cx);
                return;
            }
            Some((Ok(messages), Ok(checkpoints))) => (messages, checkpoints),
            Some((Err(err), _)) => {
                self.set_status(format!("Не удалось загрузить сообщения: {err}"), true, cx);
                return;
            }
            Some((_, Err(err))) => {
                self.set_status(format!("Не удалось загрузить историю правок: {err}"), true, cx);
                return;
            }
        };

        self.active_session_id = Some(session_id);
        match self.session_workspace(session_id) {
            Some(workspace) => {
                let key = normalize_project_key(&workspace);
                if key.is_empty() || key == "Без папки" {
                    self.active_workspace.clear();
                } else {
                    self.active_workspace = key.clone();
                    self.collapsed_projects.remove(&key);
                }
            }
            None => self.active_workspace.clear(),
        }
        self.memory_confirm_clear = false;
        self.memory_status = None;
        self.refresh_memory_entries();
        self.economy_notice = None;
        self.messages = messages
            .into_iter()
            .map(|message| UiMessage::new(Some(message.id), message.role, message.content))
            .collect();
        self.checkpoints = checkpoints;
        self.receipts = self
            .storage
            .as_ref()
            .and_then(|storage| CheckpointManager::list_receipts(storage, session_id).ok())
            .unwrap_or_default();
        self.last_task_state = self
            .storage
            .as_ref()
            .and_then(|storage| storage.get_task_state(session_id).ok().flatten());
        self.undo_conflicts.clear();
        self.undo_conflict_change_sets.clear();
        self.expanded_diff_keys.clear();
        self.grants.clear();
        self.pending_approval = None;
        self.retry_until = None;
        self.error_banner = None;
        self.reset_session_counters();
        self.chat_scroll.scroll_to_bottom();
        self.status = None;
        self.status_is_error = false;
        self.active_view = ActiveView::Chat;
        cx.notify();
    }

    fn delete_session(&mut self, session_id: i64, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        let result = match self.storage.as_ref() {
            Some(storage) => storage.delete_session(session_id),
            None => {
                self.set_status("История чатов недоступна.", true, cx);
                return;
            }
        };
        match result {
            Ok(_) => {
                if self.active_session_id == Some(session_id) {
                    self.active_session_id = None;
                    self.messages.clear();
                    self.checkpoints.clear();
                    self.receipts.clear();
                    self.undo_conflicts.clear();
                    self.undo_conflict_change_sets.clear();
                    self.last_task_state = None;
                    self.grants.clear();
                    self.pending_approval = None;
                    self.reset_session_counters();
                }
                self.refresh_sessions();
                self.status = None;
                self.status_is_error = false;
                cx.notify();
            }
            Err(err) => self.set_status(format!("Не удалось удалить чат: {err}"), true, cx),
        }
    }

    fn resolve_approval(&mut self, choice: ApprovalChoice, cx: &mut Context<Self>) {
        let Some(mut approval) = self.pending_approval.take() else {
            return;
        };
        if let Some(reply) = approval.reply.take() {
            let _ = reply.send(choice);
        }
        self.status = Some(match choice {
            ApprovalChoice::Deny => "Действие отменено.".to_owned(),
            ApprovalChoice::ApproveOnce | ApprovalChoice::ApproveForSession => {
                "Выполняю действие…".to_owned()
            }
        });
        self.status_is_error = false;
        cx.notify();
    }

    fn stop_generation(&mut self, cx: &mut Context<Self>) {
        if !self.streaming || self.cancelling {
            return;
        }
        if let Some(cancellation) = &self.cancellation {
            cancellation.cancel();
        }
        if let Some(mut approval) = self.pending_approval.take()
            && let Some(reply) = approval.reply.take()
        {
            let _ = reply.send(ApprovalChoice::Deny);
        }
        self.cancelling = true;
        self.status = Some("Останавливаю…".to_owned());
        self.status_is_error = false;
        cx.notify();
    }

    fn undo_checkpoint(&mut self, checkpoint_id: i64, force: bool, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        let Some(session_id) = self.active_session_id else {
            return;
        };
        let workspace = self
            .session_workspace(session_id)
            .filter(|path| !path.trim().is_empty())
            .unwrap_or_else(|| self.active_workspace.clone());
        if workspace.trim().is_empty() {
            self.set_status("Сначала выберите папку проекта.", true, cx);
            return;
        }

        self.undoing_checkpoint = Some(checkpoint_id);
        self.status = Some("Откатываю правки шага…".to_owned());
        self.status_is_error = false;
        cx.notify();

        let tx = self.event_tx.clone();
        std::thread::spawn(move || {
            let storage = match Storage::open_default() {
                Ok(storage) => storage,
                Err(err) => {
                    let _ = tx.send(BackendEvent::UndoFinished {
                        session_id,
                        checkpoint_id,
                        result: Err(UndoFailure::Message(format!(
                            "Не удалось открыть историю: {err}"
                        ))),
                        checkpoints: Ok(Vec::new()),
                        receipts: Ok(Vec::new()),
                    });
                    return;
                }
            };
            let result = match WorkspaceJail::new(&workspace) {
                Ok(jail) => CheckpointManager::undo_checkpoint_checked(
                    &storage,
                    &jail,
                    checkpoint_id,
                    force,
                )
                .map_err(|err| match err {
                    CheckpointError::Conflict { rel_path, reason } => {
                        UndoFailure::Conflict(UndoConflict { rel_path, reason })
                    }
                    other => UndoFailure::Message(other.to_string()),
                }),
                Err(err) => Err(UndoFailure::Message(format!(
                    "Папка проекта недоступна: {err}"
                ))),
            };
            let checkpoints = storage
                .list_checkpoints(session_id)
                .map_err(|err| err.to_string());
            let receipts = CheckpointManager::list_receipts(&storage, session_id)
                .map_err(|err| err.to_string());
            let _ = tx.send(BackendEvent::UndoFinished {
                session_id,
                checkpoint_id,
                result,
                checkpoints,
                receipts,
            });
        });
    }

    fn undo_change_set(&mut self, change_set_id: String, force: bool, cx: &mut Context<Self>) {
        if self.is_busy() || change_set_id.trim().is_empty() {
            return;
        }
        let Some(session_id) = self.active_session_id else {
            return;
        };
        let workspace = self
            .session_workspace(session_id)
            .filter(|path| !path.trim().is_empty())
            .unwrap_or_else(|| self.active_workspace.clone());
        if workspace.trim().is_empty() {
            self.set_status("Сначала выберите папку проекта.", true, cx);
            return;
        }

        self.undoing_change_set = Some(change_set_id.clone());
        self.status = Some("Откатываю весь шаг…".to_owned());
        self.status_is_error = false;
        cx.notify();

        let tx = self.event_tx.clone();
        std::thread::spawn(move || {
            let storage = match Storage::open_default() {
                Ok(storage) => storage,
                Err(err) => {
                    let _ = tx.send(BackendEvent::ChangeSetUndoFinished {
                        session_id,
                        change_set_id,
                        result: Err(UndoFailure::Message(format!(
                            "Не удалось открыть историю: {err}"
                        ))),
                        checkpoints: Ok(Vec::new()),
                        receipts: Ok(Vec::new()),
                    });
                    return;
                }
            };
            let result = match WorkspaceJail::new(&workspace) {
                Ok(jail) => CheckpointManager::undo_change_set_checked(
                    &storage,
                    &jail,
                    session_id,
                    &change_set_id,
                    force,
                )
                .map_err(|err| match err {
                    CheckpointError::Conflict { rel_path, reason } => {
                        UndoFailure::Conflict(UndoConflict { rel_path, reason })
                    }
                    other => UndoFailure::Message(other.to_string()),
                }),
                Err(err) => Err(UndoFailure::Message(format!(
                    "Папка проекта недоступна: {err}"
                ))),
            };
            let checkpoints = storage
                .list_checkpoints(session_id)
                .map_err(|err| err.to_string());
            let receipts = CheckpointManager::list_receipts(&storage, session_id)
                .map_err(|err| err.to_string());
            let _ = tx.send(BackendEvent::ChangeSetUndoFinished {
                session_id,
                change_set_id,
                result,
                checkpoints,
                receipts,
            });
        });
    }

    fn send_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let prompt = self.prompt_input.read(cx).value().trim().to_string();
        if prompt.is_empty() {
            return;
        }
        self.submit_prompt(prompt, window, cx);
    }

    fn submit_prompt(&mut self, prompt: String, window: &mut Window, cx: &mut Context<Self>) {
        self.submit_prompt_with_options(prompt, false, window, cx);
    }

    fn submit_prompt_with_options(
        &mut self,
        prompt: String,
        force_write_tools: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_busy() {
            return;
        }
        let external_manifest = if self.config.advanced_mode
            && let Some(active_id) = self.advanced.active_runtime_id.clone()
        {
            let active_manifest = self
                .advanced
                .runtimes
                .iter()
                .find_map(|item| item.manifest.as_ref().filter(|m| m.id == active_id))
                .cloned();
            let verified_ok = active_manifest.as_ref().is_some_and(|manifest| {
                self.storage.as_ref().is_some_and(|storage| {
                    ConsentStore::verify_before_spawn(storage, true, manifest).is_ok()
                })
            });
            if !verified_ok {
                self.refresh_advanced_state();
                self.advanced.reset_to_native();
                self.advanced.consent_pending_id = Some(active_id.clone());
                self.active_view = ActiveView::Advanced;
                self.advanced.status = Some((
                    format!(
                        "Запуск движка «{active_id}» заблокирован: файл или манифест изменился. Подтвердите согласие заново или останьтесь на встроенном."
                    ),
                    true,
                ));
                cx.notify();
                return;
            }
            active_manifest
        } else {
            None
        };

        let needs_api_key = external_manifest
            .as_ref()
            .is_none_or(|manifest| manifest.gateway == GatewayMode::LocalProxy);
        if needs_api_key && !self.config.has_api_key() {
            self.active_view = ActiveView::Settings;
            self.set_status("Сначала укажите и проверьте API-ключ.", true, cx);
            return;
        }

        if self.storage.is_none() {
            let msg = self
                .storage_error
                .clone()
                .unwrap_or_else(|| "История чатов недоступна: не удалось открыть базу данных.".to_owned());
            self.set_status(msg, true, cx);
            return;
        }

        let workspace = self
            .active_session_id
            .and_then(|id| self.session_workspace(id))
            .map(|path| path.trim().to_owned())
            .unwrap_or_else(|| self.active_workspace.trim().to_owned());
        let has_workspace = !workspace.is_empty() && workspace != "Без папки";

        let is_hubneuro = is_hubneuro_default_endpoint(&self.config.api_base_url);
        let raw_model = self.model_input.read(cx).value().trim().to_string();
        let model = select_default_model_for_endpoint(&raw_model, &self.models, is_hubneuro);
        if model.is_empty() {
            self.set_status(
                "Укажите модель в списке или перепроверьте сервер в Настройках.",
                true,
                cx,
            );
            return;
        }

        let mode = self.mode;
        let session_id = match self.ensure_session(&prompt, &workspace, mode, &model) {
            Ok(id) => id,
            Err(err) => {
                self.set_status(err, true, cx);
                return;
            }
        };
        if self.active_session_id.is_none() {
            self.active_session_id = Some(session_id);
            self.checkpoints.clear();
            self.receipts.clear();
            self.undo_conflicts.clear();
            self.undo_conflict_change_sets.clear();
            self.expanded_diff_keys.clear();
            self.grants.clear();
            if has_workspace {
                self.collapsed_projects.remove(&normalize_project_key(&workspace));
            }
            self.refresh_sessions();
        }

        let budget = self.token_budget;
        let low_budget = matches!(budget, TokenBudget::Economy);
        let profile = select_profile(mode, &prompt, has_workspace, low_budget);
        let cancellation = Cancellation::new();

        self.messages.push(UiMessage::user(prompt.clone()));
        self.messages.push(UiMessage::assistant(String::new()));
        self.prompt_input
            .update(cx, |state, cx| state.set_value("", window, cx));
        self.active_turn_model = model.clone();
        self.turn_tokens_used = 0;
        self.last_budget_reached = false;
        self.last_budget_limit = budget.max_turn_tokens();
        self.last_task_state = None;
        let forced_skill_id = self.pending_skill_id.take();
        self.live_steps.clear();
        self.live_plan.clear();
        self.economy_notice = None;
        self.turn_started_at = Some(Instant::now());
        self.chat_scroll.scroll_to_bottom();
        self.streaming = true;
        self.cancelling = false;
        self.pending_approval = None;
        self.cancellation = Some(cancellation.clone());
        self.retry_until = None;
        self.error_banner = None;
        self.status = Some(match &external_manifest {
            Some(manifest) => format!("Внешний движок «{}» отвечает…", manifest.display_name),
            None => format!(
                "Отвечаю… ({} · лимит: {})",
                profile.label_ru(),
                budget.label_ru()
            ),
        });
        self.status_is_error = false;
        self.active_view = ActiveView::Chat;

        let turn = WorkerTurn {
            config: self.config.clone(),
            session_id,
            prompt,
            workspace: has_workspace.then(|| PathBuf::from(workspace)),
            profile,
            user_mode: mode,
            budget,
            quota: self.quota.clone(),
            is_hubneuro,
            model,
            grants: self.grants.clone(),
            force_write_tools: force_write_tools && has_workspace,
            forced_skill_id,
            external_manifest,
            cancellation,
            sender: self.event_tx.clone(),
        };
        std::thread::spawn(move || run_agent_turn_worker(turn));

        cx.notify();
    }

    fn refresh_checkpoints_for(&mut self, session_id: i64, created_ids: &[i64]) {
        if self.active_session_id != Some(session_id) {
            return;
        }
        if let Some(storage) = self.storage.as_ref() {
            if let Ok(checkpoints) = storage.list_checkpoints(session_id) {
                self.checkpoints = checkpoints;
            } else if !created_ids.is_empty() {
                for id in created_ids {
                    if let Ok(Some(checkpoint)) = storage.get_checkpoint(*id) {
                        self.checkpoints.push(checkpoint);
                    }
                }
            }
            if let Ok(receipts) = CheckpointManager::list_receipts(storage, session_id) {
                self.receipts = receipts;
            }
        }
    }

    fn refresh_task_state_for(&mut self, session_id: i64) {
        if self.active_session_id != Some(session_id) {
            return;
        }
        if let Some(storage) = self.storage.as_ref()
            && let Ok(Some(state)) = storage.get_task_state(session_id)
        {
            self.last_task_state = Some(state);
        }
    }

    fn sync_interrupted_turn_receipts(
        &mut self,
        session_id: i64,
        remove_empty_if_no_attached: bool,
    ) {
        self.refresh_checkpoints_for(session_id, &[]);
        if self.active_session_id != Some(session_id) {
            return;
        }
        let mut attached_interrupted_message = false;
        if let Some(storage) = self.storage.as_ref()
            && !self.receipts.is_empty()
            && let Ok(stored) = storage.list_messages(session_id)
            && let Some(last_stored) = stored.last()
            && last_stored.role == "assistant"
            && self
                .receipts
                .iter()
                .any(|receipt| receipt.message_id == Some(last_stored.id))
            && !self.messages.iter().any(|msg| msg.db_id == Some(last_stored.id))
        {
            attached_interrupted_message = true;
            if let Some(last_ui) = self.messages.last_mut()
                && last_ui.role == "assistant"
                && last_ui.db_id.is_none()
            {
                last_ui.db_id = Some(last_stored.id);
                if last_ui.content.trim().is_empty() {
                    last_ui.content = last_stored.content.clone();
                }
            } else {
                self.messages.push(UiMessage::new(
                    Some(last_stored.id),
                    last_stored.role.clone(),
                    last_stored.content.clone(),
                ));
            }
        }
        if remove_empty_if_no_attached && !attached_interrupted_message {
            let remove_empty = self.messages.last().is_some_and(|message| {
                message.role == "assistant" && message.content.is_empty()
            });
            if remove_empty {
                self.messages.pop();
            }
        }
    }

    fn apply_models_checked(
        &mut self,
        current_model: &str,
        config: AppConfig,
        result: Result<Vec<String>, GatewayError>,
        saved: Result<(), String>,
        key_storage: Result<SecretStorageKind, SecretError>,
    ) {
        self.validating = false;
        match result {
            Ok(models) => {
                let is_hubneuro = is_hubneuro_default_endpoint(&config.api_base_url);
                let selected_model =
                    select_default_model_for_endpoint(current_model, &models, is_hubneuro);
                self.models = models;
                self.active_turn_model = selected_model.clone();
                if selected_model != current_model.trim() {
                    self.pending_model_value = Some(selected_model);
                }

                match key_storage {
                    Ok(storage_kind) => {
                        self.config = config;
                        self.config_generation = self.config_generation.wrapping_add(1);
                        self.quota = LiveQuotaSnapshot::default();
                        self.last_endpoint_origin =
                            canonical_endpoint_origin(&self.config.api_base_url).ok();
                        self.allow_plaintext_fallback = false;
                        self.fallback_consent_required = None;
                        self.onboarded = true;
                        self.active_view = ActiveView::Chat;
                        if let Err(err) = saved {
                            self.status = Some(format!(
                                "Ключ проверен, но настройки не сохранились: {err}"
                            ));
                            self.status_is_error = true;
                        } else if storage_kind == SecretStorageKind::PlaintextFallback {
                            self.status = Some(
                                "Ключ сохранён в локальный файл с ограниченными правами."
                                    .to_owned(),
                            );
                            self.status_is_error = false;
                        } else if let Some(ref db_err) = self.storage_error {
                            self.status = Some(db_err.clone());
                            self.status_is_error = true;
                        } else {
                            self.status = None;
                            self.status_is_error = false;
                        }
                        self.quota_refreshing = false;
                        self.quota_dirty = true;
                    }
                    Err(SecretError::FallbackConsentRequired(message)) => {
                        self.allow_plaintext_fallback = false;
                        self.fallback_consent_required = Some(message);
                        self.status = None;
                        self.status_is_error = false;
                    }
                    Err(err) => {
                        self.allow_plaintext_fallback = false;
                        self.fallback_consent_required = None;
                        self.status = Some(format!(
                            "Ключ проверен, но не удалось сохранить его в хранилище: {err}"
                        ));
                        self.status_is_error = true;
                    }
                }
            }
            Err(err) => {
                let bot_hint =
                    is_default_endpoint(&config.api_base_url).then_some(config.bot_url.as_str());
                self.status = Some(format_gateway_error(&err, bot_hint));
                self.status_is_error = true;
            }
        }
    }

    fn tick_retry_timer(&mut self) {
        if let Some(until) = self.retry_until
            && Instant::now() >= until
        {
            self.retry_until = None;
            if self
                .error_banner
                .as_ref()
                .is_some_and(|banner| banner.is_rate_limit)
            {
                self.error_banner = None;
            }
            if self.status_is_error {
                self.status = Some("Лимит запросов сброшен. Можно повторить.".to_owned());
                self.status_is_error = false;
            }
        }
    }

    fn apply_event(&mut self, event: BackendEvent) {
        match event {
            BackendEvent::ModelsChecked {
                config,
                result,
                saved,
                key_storage,
            } => {
                let fallback_model = self.active_turn_model.clone();
                self.apply_models_checked(&fallback_model, config, result, saved, key_storage);
            }
            BackendEvent::ModelsRefreshed {
                generation,
                result: Ok(models),
            } => {
                if generation == self.config_generation && !models.is_empty() {
                    let is_hubneuro = is_hubneuro_default_endpoint(&self.config.api_base_url);
                    let selected = select_default_model_for_endpoint(
                        &self.active_turn_model,
                        &models,
                        is_hubneuro,
                    );
                    if selected != self.active_turn_model {
                        self.active_turn_model = selected.clone();
                        self.pending_model_value = Some(selected);
                    }
                    self.models = models;
                }
            }
            BackendEvent::ModelsRefreshed { result: Err(_), .. } => {}
            BackendEvent::QuotaLoaded {
                generation,
                snapshot,
            } => {
                if generation != self.config_generation {
                    return;
                }
                self.quota_refreshing = false;
                if snapshot.site_limits.is_some() {
                    self.quota.site_limits = snapshot.site_limits;
                }
                if snapshot.gateway_status.is_some() {
                    self.quota.gateway_status = snapshot.gateway_status;
                }
                if snapshot.server_quota.is_some() {
                    self.quota.server_quota = snapshot.server_quota;
                }
                if snapshot.fetched_at_secs > 0 {
                    self.quota.fetched_at_secs = snapshot.fetched_at_secs;
                }
                self.refresh_usage_windows();
            }
            BackendEvent::QuotaHeaders(headers) => {
                self.quota.apply_headers(headers);
            }
            BackendEvent::ResponseModel(model) => {
                if !model.trim().is_empty() {
                    self.active_turn_model = model;
                }
            }
            BackendEvent::PolicyAdjusted {
                zone,
                effective_model,
                message,
            } => {
                if !effective_model.trim().is_empty() {
                    self.active_turn_model = effective_model;
                }
                self.economy_notice = Some((zone, message));
            }
            BackendEvent::Delta(chunk) => {
                if let Some(message) = self.messages.last_mut()
                    && message.role == "assistant"
                {
                    message.content.push_str(&chunk);
                }
                self.chat_scroll.scroll_to_bottom();
            }
            BackendEvent::Usage(usage) => {
                let delta = if usage.total_tokens > 0 {
                    usage.total_tokens
                } else {
                    usage.prompt_tokens.saturating_add(usage.completion_tokens)
                };
                self.turn_tokens_used = self.turn_tokens_used.saturating_add(delta);
                self.session_tokens_used = self.session_tokens_used.saturating_add(delta);
                let est_cost = self
                    .quota
                    .model_meta(&self.active_turn_model)
                    .and_then(|meta| meta.pricing.as_ref())
                    .map(|pricing| estimate_cost_micro_usd(usage, pricing))
                    .unwrap_or(0);
                if let Some(storage) = self.storage.as_ref() {
                    let _ = storage.record_usage_event(
                        self.active_session_id,
                        &self.active_turn_model,
                        usage.prompt_tokens,
                        usage.completion_tokens,
                        usage.cached_tokens,
                        delta,
                        est_cost,
                    );
                }
                self.refresh_usage_windows();
            }
            BackendEvent::ToolActivity {
                step_id,
                tool_name,
                label,
            } => {
                self.status = Some(label.clone());
                self.status_is_error = false;
                self.live_steps.push(LiveStep {
                    step_id,
                    tool_name,
                    label,
                    done: false,
                    denied: false,
                });
                self.chat_scroll.scroll_to_bottom();
            }
            BackendEvent::ToolDone {
                step_id,
                tool_name,
                denied,
            } => {
                if let Some(step) = self
                    .live_steps
                    .iter_mut()
                    .find(|s| !s.done && s.step_id == step_id && s.tool_name == tool_name)
                {
                    step.done = true;
                    step.denied = denied;
                }
            }
            BackendEvent::ToolDenied(reason) => {
                self.status = Some(format!("Действие отклонено: {reason}"));
                self.status_is_error = true;
            }
            BackendEvent::PlanUpdated(entries) => {
                self.live_plan = entries;
                self.chat_scroll.scroll_to_bottom();
            }
            BackendEvent::TaskStatusChanged {
                phase,
                status,
                change_set_id,
                summary,
                verification_cmd,
            } => {
                if let Some(session_id) = self.active_session_id {
                    let next_status = status
                        .or_else(|| self.last_task_state.as_ref().map(|s| s.status))
                        .unwrap_or(CompletionStatus::Answered);
                    let next_cs = if change_set_id.is_some() {
                        change_set_id
                    } else if status == Some(CompletionStatus::Answered) {
                        None
                    } else {
                        self.last_task_state
                            .as_ref()
                            .and_then(|s| s.change_set_id.clone())
                    };
                    let (goal, changed_files) = match self.last_task_state.as_ref() {
                        Some(prev) if prev.session_id == session_id => {
                            (prev.goal.clone(), prev.changed_files.clone())
                        }
                        _ => (String::new(), Vec::new()),
                    };
                    self.last_task_state = Some(TaskStateRecord {
                        session_id,
                        goal,
                        phase,
                        status: next_status,
                        change_set_id: next_cs,
                        changed_files,
                        verification_summary: summary,
                        verification_cmd,
                        updated_at: now_unix_secs(),
                    });
                }
                if self.streaming && status.is_none() {
                    match phase {
                        TaskPhase::Verify => {
                            self.status = Some("Проверяю изменения…".to_owned());
                            self.status_is_error = false;
                        }
                        TaskPhase::Repair => {
                            self.status = Some("Исправляю найденные замечания…".to_owned());
                            self.status_is_error = false;
                        }
                        _ => {}
                    }
                }
            }
            BackendEvent::ApprovalRequired {
                call_id,
                tool_name,
                request,
                reply,
            } => {
                if !self.streaming || self.cancelling {
                    let _ = reply.send(ApprovalChoice::Deny);
                    return;
                }
                let parsed_diff =
                    parse_patch_preview(request.diff.as_ref(), &request.preview, &request.target);
                if parsed_diff.should_auto_expand() {
                    self.expanded_diff_keys.insert(call_id.clone());
                } else {
                    self.expanded_diff_keys.remove(&call_id);
                }
                self.pending_approval = Some(PendingApproval {
                    call_id,
                    tool_name,
                    request,
                    parsed_diff,
                    reply: Some(reply),
                });
                self.status = Some("Нужно подтвердить действие.".to_owned());
                self.status_is_error = false;
            }
            BackendEvent::TurnFinished {
                session_id,
                grants,
                outcome,
            } => {
                self.streaming = false;
                self.cancelling = false;
                self.cancellation = None;
                self.pending_approval = None;
                self.expanded_diff_keys.clear();
                self.turn_started_at = None;
                if self.active_session_id == Some(session_id) {
                    self.grants = grants;
                }
                match outcome {
                    TurnOutcome::Done {
                        checkpoint_ids,
                        stop_reason,
                        assistant_message_id,
                    } => {
                        if let Some(msg_id) = assistant_message_id
                            && let Some(last) = self.messages.last_mut()
                            && last.role == "assistant"
                        {
                            last.db_id = Some(msg_id);
                        }
                        self.last_budget_reached = false;
                        self.quota_dirty = true;
                        if let Some(note) = format_stop_reason_notice(&stop_reason) {
                            self.status = Some(note.to_owned());
                            self.status_is_error = true;
                        } else {
                            self.status = None;
                            self.status_is_error = false;
                        }
                        self.refresh_sessions();
                        self.refresh_checkpoints_for(session_id, &checkpoint_ids);
                        self.refresh_task_state_for(session_id);
                    }
                    TurnOutcome::BudgetReached {
                        used_tokens,
                        limit_tokens,
                        checkpoint_ids,
                    } => {
                        self.last_budget_reached = true;
                        self.quota_dirty = true;
                        self.last_budget_limit = Some(limit_tokens);
                        self.turn_tokens_used = self.turn_tokens_used.max(used_tokens);
                        self.status = Some(format!(
                            "Достигнут лимит задачи: {} из {}. Нажмите подсказку ниже, чтобы продолжить.",
                            format_compact_tokens(used_tokens),
                            format_compact_tokens(limit_tokens)
                        ));
                        self.status_is_error = false;
                        self.refresh_sessions();
                        self.refresh_checkpoints_for(session_id, &checkpoint_ids);
                        self.refresh_task_state_for(session_id);
                    }
                    TurnOutcome::Cancelled => {
                        self.status = Some("Генерация остановлена.".to_owned());
                        self.status_is_error = false;
                        self.refresh_sessions();
                        self.sync_interrupted_turn_receipts(session_id, false);
                        self.refresh_task_state_for(session_id);
                    }
                    TurnOutcome::Failed(err) => {
                        self.sync_interrupted_turn_receipts(session_id, true);
                        self.refresh_task_state_for(session_id);
                        if let GatewayError::RateLimited {
                            retry_after_secs,
                            quota_headers,
                            ..
                        } = &err
                        {
                            if let Some(headers) = quota_headers {
                                self.quota.apply_headers(**headers);
                            }
                            if let Some(secs) = retry_after_secs {
                                self.retry_until = Instant::now()
                                    .checked_add(Duration::from_secs((*secs).min(30 * 86_400)));
                            }
                        } else if let GatewayError::Forbidden { quota_headers, .. } = &err
                            && let Some(headers) = quota_headers
                        {
                            self.quota.apply_headers(**headers);
                        } else if matches!(err, GatewayError::Upstream(404, _)) {
                            self.spawn_models_refresh();
                        }
                        let is_default = is_default_endpoint(&self.config.api_base_url);
                        let bot_hint = is_default.then_some(self.config.bot_url.as_str());
                        let site_hint = is_default.then_some(self.config.site_base_url.as_str());
                        self.error_banner =
                            Some(build_gateway_error_banner(&err, bot_hint, site_hint));
                        self.status = None;
                        self.status_is_error = true;
                        self.refresh_sessions();
                    }
                    TurnOutcome::SetupFailed(message) => {
                        self.sync_interrupted_turn_receipts(session_id, true);
                        self.status = Some(message);
                        self.status_is_error = true;
                        self.refresh_sessions();
                    }
                }
            }
            BackendEvent::UndoFinished {
                session_id,
                checkpoint_id,
                result,
                checkpoints,
                receipts,
            } => {
                if self.undoing_checkpoint == Some(checkpoint_id) {
                    self.undoing_checkpoint = None;
                }
                if self.active_session_id == Some(session_id) {
                    if let Ok(list) = checkpoints {
                        self.checkpoints = list;
                    }
                    if let Ok(list) = receipts {
                        self.receipts = list;
                    }
                }
                match result {
                    Ok(report) => {
                        self.undo_conflicts.remove(&checkpoint_id);
                        self.undo_conflict_change_sets.remove(&checkpoint_id);
                        self.status = Some(format_undo_status(&report));
                        self.status_is_error = false;
                    }
                    Err(UndoFailure::Conflict(conflict)) => {
                        self.undo_conflict_change_sets.remove(&checkpoint_id);
                        self.undo_conflicts.insert(checkpoint_id, conflict);
                        self.status = Some(
                            "Файл изменён вручную после правки — выберите действие в карточке."
                                .to_owned(),
                        );
                        self.status_is_error = true;
                    }
                    Err(UndoFailure::Message(message)) => {
                        self.status = Some(format!("Не удалось откатить правки шага: {message}"));
                        self.status_is_error = true;
                    }
                }
            }
            BackendEvent::ChangeSetUndoFinished {
                session_id,
                change_set_id,
                result,
                checkpoints,
                receipts,
            } => {
                if self.undoing_change_set.as_deref() == Some(change_set_id.as_str()) {
                    self.undoing_change_set = None;
                }
                if self.active_session_id == Some(session_id) {
                    if let Ok(list) = checkpoints {
                        self.checkpoints = list;
                    }
                    if let Ok(list) = receipts {
                        self.receipts = list;
                    }
                }
                match result {
                    Ok(report) => {
                        let matching_ids: Vec<i64> = self
                            .receipts
                            .iter()
                            .filter(|r| r.change_set_id.as_deref() == Some(change_set_id.as_str()))
                            .map(|r| r.checkpoint_id)
                            .chain(
                                self.undo_conflict_change_sets
                                    .iter()
                                    .filter(|(_, cs)| cs.as_str() == change_set_id.as_str())
                                    .map(|(cp_id, _)| *cp_id),
                            )
                            .collect();
                        for cp_id in matching_ids {
                            self.undo_conflicts.remove(&cp_id);
                            self.undo_conflict_change_sets.remove(&cp_id);
                        }
                        self.status = Some(format_undo_status(&report));
                        self.status_is_error = false;
                    }
                    Err(UndoFailure::Conflict(conflict)) => {
                        let target_cp_id = self
                            .receipts
                            .iter()
                            .rev()
                            .find(|r| {
                                !r.undone
                                    && r.change_set_id.as_deref() == Some(change_set_id.as_str())
                                    && r.files.iter().any(|f| f.rel_path == conflict.rel_path)
                            })
                            .or_else(|| {
                                self.receipts.iter().rev().find(|r| {
                                    !r.undone
                                        && r.change_set_id.as_deref()
                                            == Some(change_set_id.as_str())
                                })
                            })
                            .or_else(|| {
                                self.receipts.iter().rev().find(|r| {
                                    r.change_set_id.as_deref() == Some(change_set_id.as_str())
                                })
                            })
                            .map(|r| r.checkpoint_id);
                        if let Some(cp_id) = target_cp_id {
                            self.undo_conflict_change_sets
                                .insert(cp_id, change_set_id);
                            self.undo_conflicts.insert(cp_id, conflict);
                        }
                        self.status = Some(
                            "Файл изменён вручную после правки — ни один файл не откатан, выберите действие в карточке."
                                .to_owned(),
                        );
                        self.status_is_error = true;
                    }
                    Err(UndoFailure::Message(message)) => {
                        self.status = Some(format!("Не удалось откатить весь шаг: {message}"));
                        self.status_is_error = true;
                    }
                }
            }
            BackendEvent::MediaStateLoaded {
                media_root,
                quota,
                ffmpeg,
                recent_images,
                recent_speech,
                projects,
                active_project,
                error,
            } => {
                if media_root.is_some() {
                    self.studio.media_root = media_root;
                }
                if let Some(q) = quota {
                    self.studio.apply_quota(q, now_unix_secs());
                }
                self.studio.ffmpeg_info = ffmpeg;
                self.studio.recent_images = recent_images;
                self.studio.recent_speech = recent_speech;
                self.studio.projects = projects;
                if active_project.is_some() {
                    self.studio.active_project = active_project;
                }
                if let Some(err) = error {
                    self.studio.status = Some(err);
                    self.studio.status_is_error = true;
                }
            }
            BackendEvent::MediaPromptImproved { result } => {
                self.studio.improving_prompt = false;
                match result {
                    Ok(text) => {
                        let model = self.studio_improve_model.trim();
                        self.studio.status = Some(if model.is_empty() {
                            "Описание улучшено. Проверьте и нажмите «Создать фото».".to_owned()
                        } else {
                            format!(
                                "Описание улучшено через {model}. Проверьте и нажмите «Создать фото»."
                            )
                        });
                        self.studio.status_is_error = false;
                        // Applied cleanly via pending value handled by `pending_improved_prompt`
                        self.pending_studio_prompt = Some(text);
                    }
                    Err(err) => {
                        self.studio.status = Some(err);
                        self.studio.status_is_error = true;
                    }
                }
            }
            BackendEvent::MediaTaskDone {
                status,
                quota,
                recent_images,
                recent_speech,
                projects,
                active_project,
                export_dir,
                render_path,
            } => {
                self.studio.busy = false;
                if let Some(q) = quota {
                    self.studio.apply_quota(q, now_unix_secs());
                }
                if let Some(list) = recent_images {
                    self.studio.recent_images = list;
                }
                if let Some(list) = recent_speech {
                    self.studio.recent_speech = list;
                }
                if let Some(list) = projects {
                    self.studio.projects = list;
                }
                if let Some(bundle) = active_project {
                    self.studio.active_project = Some(bundle);
                }
                if export_dir.is_some() {
                    self.studio.last_export_dir = export_dir;
                }
                if render_path.is_some() {
                    self.studio.last_render_path = render_path;
                }
                match status {
                    Ok(msg) => {
                        self.studio.status = Some(msg);
                        self.studio.status_is_error = false;
                    }
                    Err(msg) => {
                        self.studio.status = Some(msg);
                        self.studio.status_is_error = true;
                    }
                }
            }
            BackendEvent::DoctorFinished(report) => {
                self.advanced.doctor_running = false;
                let failed = report.has_failures();
                self.advanced.doctor_report = Some(report);
                self.advanced.status = Some((
                    if failed {
                        "Диагностика завершена: есть ошибки, проверьте список ниже.".to_owned()
                    } else {
                        "Диагностика завершена без критических ошибок.".to_owned()
                    },
                    failed,
                ));
            }
            BackendEvent::SupportDiagnosticsReady(_) => {
                self.copy_diagnostics_busy = false;
            }
            BackendEvent::SetupPlanFinished {
                report,
                installed_id,
            } => {
                self.advanced.setup_plan_busy = false;
                if report.active_runtime_native {
                    self.advanced.reset_to_native();
                }
                if let Some(err) = report.error {
                    let msg = if report.rolled_back {
                        format!("{err} Выполнен откат настроек; активен встроенный движок.")
                    } else {
                        err
                    };
                    self.advanced.status = Some((msg, true));
                } else if let Some(id) = installed_id {
                    self.advanced.status = Some((
                        format!(
                            "Манифест «{id}» сохранён через безопасный план. Подтвердите согласие перед подключением."
                        ),
                        false,
                    ));
                } else {
                    self.advanced.status = Some((
                        format!(
                            "План настройки выполнен (шагов: {}).",
                            report.applied_steps.len()
                        ),
                        false,
                    ));
                }
                self.refresh_advanced_state();
            }
        }
    }

    fn render_sidebar(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.entity().downgrade();
        let busy = self.is_busy();
        let now = now_unix_secs();

        let collapse_view = view.clone();
        let header = h_flex()
            .w_full()
            .h(px(52.))
            .px(px(14.))
            .items_center()
            .justify_between()
            .child(
                h_flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .w(px(22.))
                            .h(px(22.))
                            .rounded(px(6.))
                            .bg(theme::accent_soft())
                            .border_1()
                            .border_color(theme::accent_border())
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(
                                Icon::new(IconName::Sparkles)
                                    .size(px(13.))
                                    .text_color(theme::accent()),
                            ),
                    )
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(theme::text_primary())
                            .child("HubNeuro"),
                    ),
            )
            .child(
                div()
                    .id("sidebar-collapse-btn")
                    .w(px(28.))
                    .h(px(28.))
                    .rounded(px(6.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .hover(|s| s.bg(theme::bg_hover()))
                    .on_click(move |_, _, cx| {
                        if let Some(view) = collapse_view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.sidebar_open = false;
                                cx.notify();
                            });
                        }
                    })
                    .child(
                        Icon::new(IconName::PanelLeft)
                            .size(px(15.))
                            .text_color(theme::text_muted()),
                    ),
            );

        let nav_new = sidebar_nav_item(
            "nav-new-chat",
            IconName::SquarePen,
            "Новый чат",
            false,
            busy,
            None,
            {
                let view = view.clone();
                move |_, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.new_chat_in(None, cx));
                    }
                }
            },
        );
        let nav_studio = sidebar_nav_item(
            "nav-studio",
            IconName::Clapperboard,
            "Студия",
            self.active_view == ActiveView::Studio,
            false,
            None,
            {
                let view = view.clone();
                move |_, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.active_view = ActiveView::Studio;
                            this.refresh_media_state(cx);
                            cx.notify();
                        });
                    }
                }
            },
        );
        let nav_skills = sidebar_nav_item(
            "nav-skills",
            IconName::Blocks,
            "Скиллы",
            self.active_view == ActiveView::Skills,
            false,
            None,
            {
                let view = view.clone();
                move |_, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.active_view = ActiveView::Skills;
                            cx.notify();
                        });
                    }
                }
            },
        );
        let nav_memory = sidebar_nav_item(
            "nav-memory",
            IconName::Brain,
            "Память",
            self.active_view == ActiveView::Memory,
            false,
            None,
            {
                let view = view.clone();
                move |_, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.memory_confirm_clear = false;
                            this.refresh_memory_entries();
                            this.active_view = ActiveView::Memory;
                            cx.notify();
                        });
                    }
                }
            },
        );
        let usage_badge = (self.session_tokens_used > 0)
            .then(|| format_compact_tokens(self.session_tokens_used));
        let nav_usage = sidebar_nav_item(
            "nav-usage",
            IconName::ChartColumn,
            "Использование",
            self.active_view == ActiveView::Usage,
            false,
            usage_badge,
            {
                let view = view.clone();
                move |_, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.refresh_sessions();
                            this.active_view = ActiveView::Usage;
                            cx.notify();
                        });
                    }
                }
            },
        );

        let add_folder_view = view.clone();
        let projects_header = h_flex()
            .w_full()
            .px(px(14.))
            .pt(px(14.))
            .pb(px(6.))
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_xs()
                    .font_medium()
                    .text_color(theme::text_dim())
                    .child("Проекты"),
            )
            .child(
                div()
                    .id("add-project-folder")
                    .w(px(26.))
                    .h(px(26.))
                    .rounded(px(6.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .hover(|s| s.bg(theme::bg_hover()))
                    .on_click(move |_, _, cx| {
                        if let Some(view) = add_folder_view.upgrade() {
                            view.update(cx, |this, cx| this.pick_project_folder(cx));
                        }
                    })
                    .child(
                        Icon::new(IconName::FolderPlus)
                            .size(px(15.))
                            .text_color(theme::text_muted()),
                    ),
            );

        let groups: Vec<ProjectGroup> = group_sessions_by_project(
            &self.pinned_projects,
            &self.sessions,
            &self.active_workspace,
        );
        let mut tree = v_flex().w_full().px(px(8.)).gap(px(2.));
        if groups.is_empty() {
            let pick_view = view.clone();
            tree = tree.child(
                div()
                    .id("empty-add-project")
                    .mx(px(4.))
                    .mt(px(4.))
                    .px(px(10.))
                    .py(px(8.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(theme::border_subtle())
                    .bg(theme::bg_surface())
                    .cursor_pointer()
                    .hover(|s| s.bg(theme::bg_hover()))
                    .on_click(move |_, _, cx| {
                        if let Some(view) = pick_view.upgrade() {
                            view.update(cx, |this, cx| this.pick_project_folder(cx));
                        }
                    })
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                Icon::new(IconName::FolderPlus)
                                    .size(px(14.))
                                    .text_color(theme::accent()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_primary())
                                    .child("Добавить папку проекта"),
                            ),
                    ),
            );
        } else {
            for (group_idx, group) in groups.into_iter().enumerate() {
                let is_collapsed = self.collapsed_projects.contains(&group.path);
                let is_active_project = self.active_workspace == group.path;
                let toggle_path = group.path.clone();
                let toggle_view = view.clone();
                let new_in_path = group.path.clone();
                let new_in_view = view.clone();

                let folder_row = h_flex()
                    .id(SharedString::from(format!("project-row-{group_idx}")))
                    .w_full()
                    .h(px(32.))
                    .px(px(8.))
                    .rounded(px(7.))
                    .items_center()
                    .gap(px(6.))
                    .cursor_pointer()
                    .when(is_active_project && self.active_session_id.is_none(), |s| {
                        s.bg(theme::bg_elevated())
                    })
                    .hover(|s| s.bg(theme::bg_hover()))
                    .child(
                        h_flex()
                            .id(SharedString::from(format!("project-toggle-{group_idx}")))
                            .flex_1()
                            .min_w_0()
                            .items_center()
                            .gap(px(6.))
                            .on_click(move |_, _, cx| {
                                if let Some(view) = toggle_view.upgrade() {
                                    view.update(cx, |this, cx| {
                                        this.toggle_project_group(toggle_path.clone(), cx);
                                    });
                                }
                            })
                            .child(
                                Icon::new(if is_collapsed {
                                    IconName::ChevronRight
                                } else {
                                    IconName::ChevronDown
                                })
                                .size(px(12.))
                                .text_color(theme::text_dim()),
                            )
                            .child(
                                Icon::new(if is_collapsed {
                                    IconName::Folder
                                } else {
                                    IconName::FolderOpen
                                })
                                .size(px(14.))
                                .text_color(if is_active_project {
                                    theme::accent()
                                } else {
                                    theme::text_muted()
                                }),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_sm()
                                    .font_medium()
                                    .text_color(if is_active_project {
                                        theme::text_primary()
                                    } else {
                                        theme::text_muted()
                                    })
                                    .child(SharedString::from(group.name)),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("project-new-{group_idx}")))
                            .w(px(22.))
                            .h(px(22.))
                            .rounded(px(5.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .hover(|s| s.bg(theme::border_strong()))
                            .on_click(move |_, _, cx| {
                                if let Some(view) = new_in_view.upgrade() {
                                    view.update(cx, |this, cx| {
                                        this.new_chat_in(Some(new_in_path.clone()), cx);
                                    });
                                }
                            })
                            .child(
                                Icon::new(IconName::Plus)
                                    .size(px(13.))
                                    .text_color(theme::text_dim()),
                            ),
                    );

                tree = tree.child(folder_row);

                if !is_collapsed {
                    if group.sessions.is_empty() {
                        tree = tree.child(
                            div()
                                .pl(px(30.))
                                .py(px(3.))
                                .text_xs()
                                .text_color(theme::text_dim())
                                .child("Нет чатов"),
                        );
                    } else {
                        for session in group.sessions {
                            let session_id = session.id;
                            let is_active = self.active_session_id == Some(session_id)
                                && self.active_view == ActiveView::Chat;
                            let open_view = view.clone();
                            let delete_view = view.clone();
                            let age = format_relative_time(session.updated_at, now);

                            let row = h_flex()
                                .id(SharedString::from(format!("session-row-{session_id}")))
                                .w_full()
                                .h(px(30.))
                                .pl(px(26.))
                                .pr(px(6.))
                                .rounded(px(7.))
                                .items_center()
                                .gap(px(6.))
                                .when(is_active, |s| s.bg(theme::bg_elevated()))
                                .hover(|s| s.bg(theme::bg_hover()))
                                .child(
                                    h_flex()
                                        .id(SharedString::from(format!(
                                            "session-open-{session_id}"
                                        )))
                                        .flex_1()
                                        .min_w_0()
                                        .items_center()
                                        .gap(px(6.))
                                        .cursor_pointer()
                                        .on_click(move |_, _, cx| {
                                            if let Some(view) = open_view.upgrade() {
                                                view.update(cx, |this, cx| {
                                                    this.switch_session(session_id, cx);
                                                });
                                            }
                                        })
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .text_sm()
                                                .text_color(if is_active {
                                                    theme::text_primary()
                                                } else {
                                                    theme::text_muted()
                                                })
                                                .child(SharedString::from(session.title)),
                                        )
                                        .child(
                                            div()
                                                .flex_none()
                                                .text_xs()
                                                .text_color(theme::text_dim())
                                                .child(SharedString::from(age)),
                                        ),
                                )
                                .child(
                                    div()
                                        .id(SharedString::from(format!("del-session-{session_id}")))
                                        .w(px(18.))
                                        .h(px(18.))
                                        .rounded(px(4.))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .cursor_pointer()
                                        .hover(|s| s.bg(theme::danger_soft()))
                                        .on_click(move |_, _, cx| {
                                            if let Some(view) = delete_view.upgrade() {
                                                view.update(cx, |this, cx| {
                                                    this.delete_session(session_id, cx);
                                                });
                                            }
                                        })
                                        .child(
                                            Icon::new(IconName::X)
                                                .size(px(11.))
                                                .text_color(theme::text_dim()),
                                        ),
                                );

                            tree = tree.child(row);
                        }
                    }
                }
            }
        }

        let settings_view = view.clone();
        let settings_active = self.active_view == ActiveView::Settings;
        let footer = div()
            .w_full()
            .p(px(8.))
            .border_t_1()
            .border_color(theme::border_subtle())
            .child(
                h_flex()
                    .id("nav-settings")
                    .w_full()
                    .h(px(36.))
                    .px(px(10.))
                    .rounded(px(8.))
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .when(settings_active, |s| {
                        s.bg(theme::bg_elevated())
                            .border_1()
                            .border_color(theme::border_subtle())
                    })
                    .hover(|s| s.bg(theme::bg_hover()))
                    .on_click(move |_, window, cx| {
                        if let Some(view) = settings_view.upgrade() {
                            view.update(cx, |this, cx| {
                                let endpoint = this.config.api_base_url.clone();
                                let endpoint_origin = canonical_endpoint_origin(&endpoint).ok();
                                this.endpoint_input.update(cx, |state, cx| {
                                    state.set_value(endpoint.clone(), window, cx);
                                });
                                this.last_endpoint_origin = endpoint_origin;
                                this.allow_plaintext_fallback = false;
                                this.fallback_consent_required = None;
                                let saved_key = KeyringWithFallback::default_store()
                                    .and_then(|store| {
                                        get_api_key_for_endpoint(&store, &endpoint).ok().flatten()
                                    })
                                    .filter(|s| !s.is_empty())
                                    .map(|s| s.expose_secret().to_owned())
                                    .unwrap_or_else(|| {
                                        if this.config.has_api_key() {
                                            this.config.api_key.expose_secret().to_owned()
                                        } else {
                                            String::new()
                                        }
                                    });
                                this.api_key_input.update(cx, |state, cx| {
                                    state.set_value(saved_key, window, cx);
                                });
                                this.active_view = ActiveView::Settings;
                                this.status = None;
                                this.status_is_error = false;
                                cx.notify();
                            });
                        }
                    })
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(9.))
                            .child(
                                Icon::new(IconName::Settings)
                                    .size(px(15.))
                                    .text_color(if settings_active {
                                        theme::accent()
                                    } else {
                                        theme::text_muted()
                                    }),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(if settings_active {
                                        theme::text_primary()
                                    } else {
                                        theme::text_muted()
                                    })
                                    .child("Настройки"),
                            ),
                    )
                    .child(
                        Icon::new(IconName::ChevronRight)
                            .size(px(14.))
                            .text_color(theme::text_dim()),
                    ),
            );

        v_flex()
            .flex_none()
            .w(px(SIDEBAR_WIDTH))
            .h_full()
            .bg(theme::bg_sidebar())
            .border_r_1()
            .border_color(theme::border_subtle())
            .child(header)
            .child(
                v_flex()
                    .w_full()
                    .px(px(8.))
                    .gap(px(2.))
                    .pb(px(10.))
                    .border_b_1()
                    .border_color(theme::border_subtle())
                    .child(nav_new)
                    .child(nav_studio)
                    .child(nav_skills)
                    .child(nav_memory)
                    .child(nav_usage)
                    .when(should_show_advanced_nav(self.config.advanced_mode), |col| {
                        let nav_advanced = sidebar_nav_item(
                            "nav-advanced",
                            IconName::SlidersHorizontal,
                            "Расширенные",
                            self.active_view == ActiveView::Advanced,
                            false,
                            None,
                            {
                                let view = view.clone();
                                move |_, _, cx| {
                                    if let Some(view) = view.upgrade() {
                                        view.update(cx, |this, cx| {
                                            if this.config.advanced_mode {
                                                this.refresh_advanced_state();
                                                this.active_view = ActiveView::Advanced;
                                                cx.notify();
                                            }
                                        });
                                    }
                                }
                            },
                        );
                        col.child(nav_advanced)
                    }),
            )
            .child(projects_header)
            .child(
                div()
                    .id("sidebar-projects-scroll")
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .overflow_y_scroll()
                    .pb(px(10.))
                    .child(tree),
            )
            .child(footer)
            .with_animation(
                "sidebar-enter",
                Animation::new(Duration::from_millis(180)).with_easing(ease_out),
                |el, delta| el.opacity(0.6 + 0.4 * delta),
            )
    }

    fn render_chat_view(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.entity().downgrade();
        let has_workspace = !self.active_workspace.trim().is_empty();
        let project_name = if has_workspace {
            folder_display_name(&self.active_workspace)
        } else {
            "Обычный чат".to_owned()
        };
        let active_title = self
            .active_session_id
            .and_then(|id| self.sessions.iter().find(|s| s.id == id))
            .map(|s| s.title.clone())
            .unwrap_or_else(|| "Новый чат".to_owned());
        let current_model = self.model_input.read(cx).value().trim().to_string();
        let current_model = if current_model.is_empty() {
            let resolved = select_default_model_for_endpoint(
                "",
                &self.models,
                is_hubneuro_default_endpoint(&self.config.api_base_url),
            );
            if resolved.is_empty() {
                "Модель".to_owned()
            } else {
                resolved
            }
        } else {
            current_model
        };

        // Clean top bar: optional reopen-sidebar button + breadcrumb left, live balance popover right.
        let quota_summary = self.quota_summary();
        let top_dot_color = match quota_summary.gateway_ok {
            Some(true) => theme::success(),
            Some(false) => theme::warning(),
            None if quota_summary.five_hour_used_pct.is_some() => {
                quota_level_color(quota_summary.five_hour_used_pct.unwrap_or(0.0))
            }
            None => theme::text_dim(),
        };
        let top_summary_clone = quota_summary.clone();
        let top_refresh_view = view.clone();
        let top_usage_view = view.clone();
        let top_refreshing = self.quota_refreshing;

        let top_quota_popover = Popover::new("topbar-quota-popover")
            .anchor(Anchor::TopRight)
            .offset(px(8.))
            .overlay_closable(true)
            .trigger(PopoverChip::new(
                "topbar-quota-trigger",
                h_flex()
                    .px(px(10.))
                    .py(px(5.))
                    .rounded(px(999.))
                    .bg(theme::bg_surface())
                    .border_1()
                    .border_color(theme::border_subtle())
                    .items_center()
                    .gap(px(6.))
                    .child(
                        div()
                            .w(px(6.))
                            .h(px(6.))
                            .rounded(px(999.))
                            .bg(top_dot_color),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_medium()
                            .text_color(theme::text_primary())
                            .child(SharedString::from(quota_summary.top_pill_label.clone())),
                    )
                    .child(
                        Icon::new(IconName::ChevronDown)
                            .size(px(11.))
                            .text_color(theme::text_dim()),
                    ),
            ))
            .content(move |_, _, cx| {
                let dismiss = cx.entity().downgrade();
                let refresh_view = top_refresh_view.clone();
                let usage_view = top_usage_view.clone();
                quota_popover_card(
                    "topbar-quota",
                    top_summary_clone.clone(),
                    top_refreshing,
                    move |_, _, cx| {
                        if let Some(view) = refresh_view.upgrade() {
                            view.update(cx, |this, cx| this.refresh_quota(cx));
                        }
                    },
                    move |_, window, cx| {
                        let _ = dismiss.update(cx, |s, cx| s.dismiss(window, cx));
                        if let Some(view) = usage_view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.refresh_sessions();
                                this.refresh_usage_windows();
                                this.active_view = ActiveView::Usage;
                                cx.notify();
                            });
                        }
                    },
                )
            });

        let top_bar = h_flex()
            .w_full()
            .h(px(52.))
            .px(px(18.))
            .flex_none()
            .items_center()
            .justify_between()
            .gap(px(12.))
            .border_b_1()
            .border_color(theme::border_subtle())
            .child(
                h_flex()
                    .min_w_0()
                    .flex_1()
                    .items_center()
                    .gap(px(8.))
                    .when(!self.sidebar_open, |this| {
                        this.child(reopen_sidebar_button(view.clone()))
                    })
                    .child(
                        Icon::new(if has_workspace {
                            IconName::FolderOpen
                        } else {
                            IconName::Sparkles
                        })
                        .size(px(14.))
                        .text_color(theme::accent()),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_sm()
                            .font_medium()
                            .text_color(theme::text_muted())
                            .child(SharedString::from(project_name.clone())),
                    )
                    .when(self.active_session_id.is_some(), |this| {
                        this.child(div().text_sm().text_color(theme::text_dim()).child("/"))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_sm()
                                    .font_semibold()
                                    .text_color(theme::text_primary())
                                    .child(SharedString::from(active_title)),
                            )
                    }),
            )
            .child(top_quota_popover);

        // Scrollable chat area (empty state or message feed + next-step chips + approvals + undo).
        let mut feed_inner = v_flex()
            .w_full()
            .max_w(px(CONTENT_MAX_WIDTH))
            .mx_auto()
            .gap(px(20.));

        if let Some((zone, notice)) = self.economy_notice.as_ref() {
            let is_urgent = matches!(zone, QuotaZone::Red | QuotaZone::HardStop);
            feed_inner = feed_inner.child(
                h_flex()
                    .w_full()
                    .px(px(12.))
                    .py(px(8.))
                    .rounded(px(10.))
                    .bg(if is_urgent {
                        theme::danger_soft()
                    } else {
                        theme::accent_soft()
                    })
                    .border_1()
                    .border_color(if is_urgent {
                        theme::warning()
                    } else {
                        theme::accent_border()
                    })
                    .items_center()
                    .gap(px(8.))
                    .child(
                        Icon::new(if is_urgent {
                            IconName::CircleAlert
                        } else {
                            IconName::Gauge
                        })
                        .size(px(13.))
                        .text_color(if is_urgent {
                            theme::warning()
                        } else {
                            theme::accent()
                        }),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(theme::text_primary())
                            .child(SharedString::from(notice.clone())),
                    ),
            );
        }

        if self.messages.is_empty() && self.pending_approval.is_none() {
            feed_inner = feed_inner.child(self.render_empty_chat(cx, &project_name));
        } else {
            let grouped_receipts = group_receipts(&self.receipts, &self.undo_conflicts);
            let multi_change_sets = multi_checkpoint_change_sets(&self.receipts);
            let mono_font = cx.theme().mono_font_family.clone();
            let total_msgs = self.messages.len();
            let last_assistant_idx = self.messages.iter().rposition(|msg| msg.role != "user");
            let mut status_badge_rendered = false;
            for (msg_idx, message) in self.messages.iter().enumerate() {
                let is_user = message.role == "user";
                if is_user {
                    feed_inner = feed_inner.child(
                        div().w_full().flex().justify_end().child(
                            div()
                                .max_w(px(620.))
                                .px(px(14.))
                                .py(px(10.))
                                .rounded(px(14.))
                                .bg(theme::bg_elevated())
                                .border_1()
                                .border_color(theme::border_subtle())
                                .text_size(px(16.))
                                .line_height(px(25.))
                                .text_color(theme::text_primary())
                                .child(SharedString::from(message.content.clone())),
                        ),
                    );
                } else {
                    let is_last = msg_idx + 1 == total_msgs;
                    let is_thinking_empty = message.content.is_empty() && self.streaming && is_last;
                    let is_streaming_last = self.streaming && is_last;
                    let copy_reply = message.content.clone();
                    let copy_view = view.clone();
                    let code_copied_view = view.clone();

                    feed_inner = feed_inner.child(
                        v_flex()
                            .w_full()
                            .gap(px(6.))
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap(px(6.))
                                            .child(
                                                Icon::new(IconName::Sparkles)
                                                    .size(px(12.))
                                                    .text_color(theme::accent()),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_medium()
                                                    .text_color(theme::text_dim())
                                                    .child("HubNeuro"),
                                            )
                                            .when(is_thinking_empty, |row| {
                                                row.child(
                                                    div()
                                                        .w(px(6.))
                                                        .h(px(6.))
                                                        .rounded(px(999.))
                                                        .bg(theme::accent())
                                                        .with_animation(
                                                            "thinking-pulse",
                                                            Animation::new(Duration::from_millis(
                                                                900,
                                                            ))
                                                            .repeat(),
                                                            |dot, delta| {
                                                                let pulse = (delta
                                                                    * std::f32::consts::TAU)
                                                                    .sin()
                                                                    * 0.5
                                                                    + 0.5;
                                                                dot.opacity(0.25 + 0.75 * pulse)
                                                            },
                                                        ),
                                                )
                                            }),
                                    )
                                    .when(
                                        !is_streaming_last && !message.content.trim().is_empty(),
                                        |row| {
                                            row.child(
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "copy-msg-{msg_idx}"
                                                    )))
                                                    .px(px(7.))
                                                    .py(px(2.))
                                                    .rounded(px(6.))
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(theme::bg_hover()))
                                                    .on_click(move |_, _, cx| {
                                                        cx.write_to_clipboard(
                                                            ClipboardItem::new_string(
                                                                copy_reply.clone(),
                                                            ),
                                                        );
                                                        if let Some(view) = copy_view.upgrade() {
                                                            view.update(cx, |this, cx| {
                                                                this.set_status(
                                                                    "Ответ скопирован.",
                                                                    false,
                                                                    cx,
                                                                );
                                                            });
                                                        }
                                                    })
                                                    .child(
                                                        h_flex()
                                                            .items_center()
                                                            .gap(px(4.))
                                                            .child(
                                                                Icon::new(IconName::Copy)
                                                                    .size(px(11.))
                                                                    .text_color(theme::text_dim()),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .text_color(theme::text_dim())
                                                                    .child("Копировать"),
                                                            ),
                                                    ),
                                            )
                                        },
                                    ),
                            )
                            .child(if is_thinking_empty {
                                let elapsed = self
                                    .turn_started_at
                                    .map(|t| t.elapsed().as_secs())
                                    .unwrap_or(0);
                                let heading = if elapsed >= 1 {
                                    format!("Работаю… {elapsed} с")
                                } else {
                                    "Думаю…".to_owned()
                                };
                                let mut progress = v_flex().w_full().gap(px(6.)).child(
                                    div()
                                        .text_sm()
                                        .text_color(theme::text_muted())
                                        .child(SharedString::from(heading)),
                                );
                                if !self.live_plan.is_empty() {
                                    let mut plan_box = v_flex()
                                        .w_full()
                                        .p(px(10.))
                                        .gap(px(4.))
                                        .rounded(px(10.))
                                        .bg(theme::bg_surface())
                                        .border_1()
                                        .border_color(theme::border_subtle())
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_medium()
                                                .text_color(theme::text_muted())
                                                .child("План работы"),
                                        );
                                    for item in &self.live_plan {
                                        let done = item.status.eq_ignore_ascii_case("completed")
                                            || item.status.eq_ignore_ascii_case("done");
                                        plan_box = plan_box.child(
                                            h_flex()
                                                .items_center()
                                                .gap(px(7.))
                                                .child(
                                                    Icon::new(if done {
                                                        IconName::Check
                                                    } else {
                                                        IconName::Clock
                                                    })
                                                    .size(px(12.))
                                                    .text_color(if done {
                                                        theme::success()
                                                    } else {
                                                        theme::accent()
                                                    }),
                                                )
                                                .child(
                                                    div()
                                                        .min_w_0()
                                                        .truncate()
                                                        .text_xs()
                                                        .text_color(if done {
                                                            theme::text_dim()
                                                        } else {
                                                            theme::text_primary()
                                                        })
                                                        .child(SharedString::from(
                                                            item.title.clone(),
                                                        )),
                                                ),
                                        );
                                    }
                                    progress = progress.child(plan_box);
                                }
                                if !self.live_steps.is_empty() {
                                    let mut steps_box = v_flex()
                                        .w_full()
                                        .p(px(10.))
                                        .gap(px(4.))
                                        .rounded(px(10.))
                                        .bg(theme::bg_surface())
                                        .border_1()
                                        .border_color(theme::border_subtle());
                                    for step in self.live_steps.iter().rev().take(6).rev() {
                                        let (icon, color) = if step.denied {
                                            (IconName::X, theme::danger())
                                        } else if step.done {
                                            (IconName::Check, theme::success())
                                        } else {
                                            (IconName::Clock, theme::accent())
                                        };
                                        steps_box = steps_box.child(
                                            h_flex()
                                                .items_center()
                                                .gap(px(7.))
                                                .child(
                                                    Icon::new(icon)
                                                        .size(px(12.))
                                                        .text_color(color),
                                                )
                                                .child(
                                                    div()
                                                        .min_w_0()
                                                        .truncate()
                                                        .text_xs()
                                                        .text_color(if step.done {
                                                            theme::text_dim()
                                                        } else {
                                                            theme::text_primary()
                                                        })
                                                        .child(SharedString::from(
                                                            step.label.clone(),
                                                        )),
                                                ),
                                        );
                                    }
                                    progress = progress.child(steps_box);
                                }
                                progress.into_any_element()
                            } else {
                                render_markdown_message(
                                    msg_idx,
                                    &message.content,
                                    is_streaming_last,
                                    cx.theme().mono_font_family.clone(),
                                    move |_, cx| {
                                        if let Some(view) = code_copied_view.upgrade() {
                                            view.update(cx, |this, cx| {
                                                this.set_status("Код скопирован.", false, cx);
                                            });
                                        }
                                    },
                                )
                                .into_any_element()
                            }),
                    );

                    if !self.streaming
                        && Some(msg_idx) == last_assistant_idx
                        && let Some(task_state) = self.last_task_state.as_ref()
                        && let Some(badge) = render_completion_badge(
                            task_state.status,
                            task_state.verification_summary.as_deref(),
                            task_state.verification_cmd.as_deref(),
                        )
                    {
                        status_badge_rendered = true;
                        feed_inner = feed_inner.child(badge);
                    }

                    if let Some(msg_id) = message.db_id
                        && let Some(msg_receipts) = grouped_receipts.by_message.get(&msg_id)
                    {
                        for receipt in msg_receipts {
                            let cp_id = receipt.checkpoint_id;
                            let undoing_this = self.undoing_checkpoint == Some(cp_id);
                            let force_cs_id = self.undo_conflict_change_sets.get(&cp_id).cloned();
                            let undo_cs_action = receipt.change_set_id.as_deref().and_then(|cs_id| {
                                let &(count, latest_cp_id) = multi_change_sets.get(cs_id)?;
                                if count >= 2
                                    && latest_cp_id == cp_id
                                    && receipt.status == ReceiptStatus::Modified
                                {
                                    let cs_id_owned = cs_id.to_owned();
                                    let undoing_cs =
                                        self.undoing_change_set.as_deref() == Some(cs_id);
                                    let cs_view = view.clone();
                                    Some((
                                        undoing_cs,
                                        Box::new(move |_: &gpui::ClickEvent, _: &mut Window, cx: &mut App| {
                                            if let Some(view) = cs_view.upgrade() {
                                                view.update(cx, |this, cx| {
                                                    this.undo_change_set(
                                                        cs_id_owned.clone(),
                                                        false,
                                                        cx,
                                                    );
                                                });
                                            }
                                        })
                                            as crate::receipts::ReceiptClickHandler,
                                    ))
                                } else {
                                    None
                                }
                            });
                            let undo_view = view.clone();
                            let force_view = view.clone();
                            let keep_view = view.clone();
                            feed_inner = feed_inner.child(render_receipt_card(
                                receipt,
                                "Что изменилось",
                                self.is_busy(),
                                undoing_this,
                                mono_font.clone(),
                                move |_, _, cx| {
                                    if let Some(view) = undo_view.upgrade() {
                                        view.update(cx, |this, cx| {
                                            this.undo_checkpoint(cp_id, false, cx);
                                        });
                                    }
                                },
                                undo_cs_action,
                                move |_, _, cx| {
                                    if let Some(view) = force_view.upgrade() {
                                        view.update(cx, |this, cx| {
                                            if let Some(cs_id) = force_cs_id.clone() {
                                                this.undo_change_set(cs_id, true, cx);
                                            } else {
                                                this.undo_checkpoint(cp_id, true, cx);
                                            }
                                        });
                                    }
                                },
                                move |_, _, cx| {
                                    if let Some(view) = keep_view.upgrade() {
                                        view.update(cx, |this, cx| {
                                            this.undo_conflicts.remove(&cp_id);
                                            this.undo_conflict_change_sets.remove(&cp_id);
                                            this.set_status("Ваши ручные правки сохранены.", false, cx);
                                        });
                                    }
                                },
                            ));
                        }
                    }
                }
            }

            if !self.streaming
                && !status_badge_rendered
                && let Some(task_state) = self.last_task_state.as_ref()
                && let Some(badge) = render_completion_badge(
                    task_state.status,
                    task_state.verification_summary.as_deref(),
                    task_state.verification_cmd.as_deref(),
                )
            {
                feed_inner = feed_inner.child(badge);
            }

            if !self.streaming
                && self.pending_approval.is_none()
                && let Some(last) = self.messages.last()
                && last.role == "assistant"
                && !last.content.trim().is_empty()
            {
                let latest_unreverted = self
                    .checkpoints
                    .iter()
                    .filter(|cp| !cp.undone)
                    .max_by_key(|cp| cp.id);
                let latest_unreverted_id = latest_unreverted.map(|cp| cp.id);
                let active_multi_cs = latest_unreverted
                    .and_then(|cp| cp.change_set_id.as_deref())
                    .and_then(|cs_id| {
                        let count = self
                            .receipts
                            .iter()
                            .filter(|r| !r.undone && r.change_set_id.as_deref() == Some(cs_id))
                            .count();
                        (count >= 2).then(|| (cs_id.to_owned(), count))
                    });
                let active_cs_id = active_multi_cs
                    .as_ref()
                    .map(|(id, _)| id.as_str())
                    .or_else(|| {
                        self.last_task_state
                            .as_ref()
                            .filter(|s| s.phase == TaskPhase::Paused)
                            .and_then(|s| s.change_set_id.as_deref())
                    });
                let active_cs_count = active_multi_cs.as_ref().map_or(0, |(_, count)| *count);
                let has_unreverted = latest_unreverted.is_some();
                let actions = suggest_next_actions_v2(
                    &last.content,
                    has_unreverted,
                    active_cs_id,
                    active_cs_count,
                    self.last_budget_reached,
                    self.token_budget.next_larger().is_some(),
                );
                if !actions.is_empty() {
                    let mut chips = h_flex().w_full().flex_wrap().items_center().gap(px(8.));
                    for (idx, action) in actions.into_iter().enumerate() {
                        let chip_view = view.clone();
                        let kind = action.kind;
                        let is_primary = idx == 0;
                        chips = chips.child(
                            div()
                                .id(SharedString::from(format!("next-action-{idx}")))
                                .px(px(12.))
                                .py(px(7.))
                                .rounded(px(999.))
                                .cursor_pointer()
                                .border_1()
                                .when(is_primary, |s| {
                                    s.bg(theme::accent_soft())
                                        .border_color(theme::accent_border())
                                        .hover(|h| h.bg(theme::bg_hover()).border_color(theme::accent()))
                                })
                                .when(!is_primary, |s| {
                                    s.bg(theme::bg_surface())
                                        .border_color(theme::border_strong())
                                        .hover(|h| {
                                            h.bg(theme::accent_soft())
                                                .border_color(theme::accent_border())
                                        })
                                })
                                .on_click(move |_, window, cx| {
                                    if let Some(view) = chip_view.upgrade() {
                                        view.update(cx, |this, cx| {
                                            let force_write =
                                                !this.active_workspace.trim().is_empty();
                                            match kind.clone() {
                                                NextActionKind::SendPrompt(prompt) => {
                                                    this.submit_prompt(prompt, window, cx);
                                                }
                                                NextActionKind::VerifyChanges => {
                                                    let prompt = match this
                                                        .last_task_state
                                                        .as_ref()
                                                        .and_then(|s| s.verification_cmd.as_deref())
                                                        .map(str::trim)
                                                        .filter(|cmd| !cmd.is_empty())
                                                    {
                                                        Some(cmd) => format!(
                                                            "Проверь изменения (например, `{cmd}`), что всё собирается и проверки проходят."
                                                        ),
                                                        None => "Проверь, что проект собирается и тесты проходят после этих правок.".to_owned(),
                                                    };
                                                    this.submit_prompt_with_options(
                                                        prompt,
                                                        force_write,
                                                        window,
                                                        cx,
                                                    );
                                                }
                                                NextActionKind::ExplainChanges => {
                                                    this.submit_prompt(
                                                        "Объясни простыми словами, что именно ты поменял и зачем."
                                                            .to_owned(),
                                                        window,
                                                        cx,
                                                    );
                                                }
                                                NextActionKind::ContinueWithBiggerBudget => {
                                                    if let Some(next) =
                                                        this.token_budget.next_larger()
                                                    {
                                                        this.token_budget = next;
                                                    }
                                                    this.submit_prompt_with_options(
                                                        "Продолжи с того места, где остановился."
                                                            .to_owned(),
                                                        force_write,
                                                        window,
                                                        cx,
                                                    );
                                                }
                                                NextActionKind::ContinueTask => {
                                                    this.submit_prompt_with_options(
                                                        "Продолжи с того места, где остановился."
                                                            .to_owned(),
                                                        force_write,
                                                        window,
                                                        cx,
                                                    );
                                                }
                                                NextActionKind::UndoLastCheckpoint => {
                                                    if let Some(cp_id) = latest_unreverted_id {
                                                        this.undo_checkpoint(cp_id, false, cx);
                                                    }
                                                }
                                                NextActionKind::UndoChangeSet(cs_id) => {
                                                    this.undo_change_set(cs_id, false, cx);
                                                }
                                            }
                                        });
                                    }
                                })
                                .child(
                                    h_flex()
                                        .items_center()
                                        .gap(px(6.))
                                        .child(
                                            Icon::new(IconName::ArrowRight)
                                                .size(px(12.))
                                                .text_color(if is_primary {
                                                    theme::accent()
                                                } else {
                                                    theme::text_muted()
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_medium()
                                                .text_color(theme::text_primary())
                                                .child(action.label),
                                        ),
                                ),
                        );
                    }
                    feed_inner = feed_inner.child(
                        v_flex()
                            .w_full()
                            .pt(px(6.))
                            .gap(px(8.))
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap(px(6.))
                                    .child(
                                        Icon::new(IconName::Lightbulb)
                                            .size(px(13.))
                                            .text_color(theme::accent()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_medium()
                                            .text_color(theme::accent())
                                            .child("Что дальше"),
                                    ),
                            )
                            .child(chips)
                            .with_animation(
                                SharedString::from(format!("next-actions-{}", self.messages.len())),
                                Animation::new(Duration::from_millis(220)).with_easing(ease_out),
                                |el, delta| el.opacity(delta).mt(px(6.0 * (1.0 - delta))),
                            ),
                    );
                }
            }
        }

        if let Some(approval) = self.pending_approval.as_ref() {
            feed_inner = feed_inner.child(self.render_approval_card(approval, cx));
        }

        let unattached_receipts = group_receipts(&self.receipts, &self.undo_conflicts).unattached;
        if !unattached_receipts.is_empty() {
            let multi_change_sets = multi_checkpoint_change_sets(&self.receipts);
            let mono_font = cx.theme().mono_font_family.clone();
            for receipt in &unattached_receipts {
                let cp_id = receipt.checkpoint_id;
                let undoing_this = self.undoing_checkpoint == Some(cp_id);
                let force_cs_id = self.undo_conflict_change_sets.get(&cp_id).cloned();
                let undo_cs_action = receipt.change_set_id.as_deref().and_then(|cs_id| {
                    let &(count, latest_cp_id) = multi_change_sets.get(cs_id)?;
                    if count >= 2
                        && latest_cp_id == cp_id
                        && receipt.status == ReceiptStatus::Modified
                    {
                        let cs_id_owned = cs_id.to_owned();
                        let undoing_cs = self.undoing_change_set.as_deref() == Some(cs_id);
                        let cs_view = view.clone();
                        Some((
                            undoing_cs,
                            Box::new(move |_: &gpui::ClickEvent, _: &mut Window, cx: &mut App| {
                                if let Some(view) = cs_view.upgrade() {
                                    view.update(cx, |this, cx| {
                                        this.undo_change_set(cs_id_owned.clone(), false, cx);
                                    });
                                }
                            }) as crate::receipts::ReceiptClickHandler,
                        ))
                    } else {
                        None
                    }
                });
                let undo_view = view.clone();
                let force_view = view.clone();
                let keep_view = view.clone();
                feed_inner = feed_inner.child(render_receipt_card(
                    receipt,
                    "Ранее изменённые файлы",
                    self.is_busy(),
                    undoing_this,
                    mono_font.clone(),
                    move |_, _, cx| {
                        if let Some(view) = undo_view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.undo_checkpoint(cp_id, false, cx);
                            });
                        }
                    },
                    undo_cs_action,
                    move |_, _, cx| {
                        if let Some(view) = force_view.upgrade() {
                            view.update(cx, |this, cx| {
                                if let Some(cs_id) = force_cs_id.clone() {
                                    this.undo_change_set(cs_id, true, cx);
                                } else {
                                    this.undo_checkpoint(cp_id, true, cx);
                                }
                            });
                        }
                    },
                    move |_, _, cx| {
                        if let Some(view) = keep_view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.undo_conflicts.remove(&cp_id);
                                this.undo_conflict_change_sets.remove(&cp_id);
                                this.set_status("Ваши ручные правки сохранены.", false, cx);
                            });
                        }
                    },
                ));
            }
        }

        // Build floating anchored Popover menus (ease_out slide + fade + click-outside / Esc).
        let model_items: Vec<ModelOptionView> = if let Some(site) = self.quota.site_limits.as_ref()
            && !site.models.is_empty()
        {
            site.models
                .iter()
                .take(10)
                .map(|m| {
                    let price_label = m.pricing.as_ref().map(|p| {
                        format!(
                            "{} / {} кр. за 1M",
                            format_credit_rate(p.input_usd_per_1m),
                            format_credit_rate(p.output_usd_per_1m)
                        )
                    });
                    let description =
                        (!m.description.trim().is_empty()).then(|| m.description.clone());
                    let svc = self
                        .quota
                        .gateway_status
                        .as_ref()
                        .and_then(|st| {
                            st.services
                                .iter()
                                .find(|s| s.id.eq_ignore_ascii_case(&m.id))
                        });
                    let status_ok = svc.map(|s| s.status.eq_ignore_ascii_case("operational"));
                    let status_label = svc.map(|s| match s.avg_latency_ms_24h {
                        Some(ms) if ms > 0 => {
                            format!("{} · {:.1}с", s.status_label, ms as f64 / 1000.0)
                        }
                        _ => s.status_label.clone(),
                    });
                    let tier_badge = m.min_level.map(|lvl| format!("Ур. {lvl}"));
                    ModelOptionView {
                        id: m.id.clone(),
                        display_name: m.display_name.clone(),
                        description,
                        price_label,
                        status_ok,
                        status_label,
                        tier_badge,
                    }
                })
                .collect()
        } else if !self.models.is_empty() {
            self.models
                .iter()
                .take(10)
                .map(|id| ModelOptionView {
                    id: id.clone(),
                    display_name: id.clone(),
                    description: None,
                    price_label: None,
                    status_ok: None,
                    status_label: None,
                    tier_badge: None,
                })
                .collect()
        } else {
            vec![
                ModelOptionView {
                    id: "deepseek".to_owned(),
                    display_name: "DeepSeek".to_owned(),
                    description: Some("Код, правки и общие задачи".to_owned()),
                    price_label: None,
                    status_ok: None,
                    status_label: None,
                    tier_badge: Some("Ур. 1".to_owned()),
                },
                ModelOptionView {
                    id: "glm-5.3".to_owned(),
                    display_name: "GLM 5.3".to_owned(),
                    description: Some("Безопасность и аудит кода".to_owned()),
                    price_label: None,
                    status_ok: None,
                    status_label: None,
                    tier_badge: Some("Ур. 2".to_owned()),
                },
                ModelOptionView {
                    id: "glm".to_owned(),
                    display_name: "GLM 5.4".to_owned(),
                    description: Some("Сложные задачи и длинный контекст".to_owned()),
                    price_label: None,
                    status_ok: None,
                    status_label: None,
                    tier_badge: Some("Ур. 3".to_owned()),
                },
            ]
        };

        let model_input_entity = self.model_input.clone();
        let current_model_cmp = current_model.clone();
        let model_popover_view = view.clone();
        let model_popover = Popover::new("composer-model-popover")
            .anchor(Anchor::BottomLeft)
            .offset(px(8.))
            .overlay_closable(true)
            .trigger(MenuTrigger::new(
                "composer-model-btn",
                IconName::Sparkles,
                current_model.clone(),
                false,
            ))
            .content(move |_, _, cx| {
                let dismiss = cx.entity().downgrade();
                let mut list = v_flex().w(px(312.)).p(px(6.)).gap(px(2.)).child(
                    div()
                        .px(px(10.))
                        .pt(px(4.))
                        .pb(px(6.))
                        .text_xs()
                        .font_medium()
                        .text_color(theme::text_dim())
                        .child("Выберите модель"),
                );
                for (idx, item) in model_items.iter().enumerate() {
                    let selected = item.id.eq_ignore_ascii_case(&current_model_cmp);
                    let pick_view = model_popover_view.clone();
                    let dismiss_row = dismiss.clone();
                    let chosen_id = item.id.clone();
                    list = list.child(model_menu_row(
                        SharedString::from(format!("model-opt-{idx}")),
                        item,
                        selected,
                        move |_, window, cx| {
                            let _ = dismiss_row.update(cx, |s, cx| s.dismiss(window, cx));
                            if let Some(view) = pick_view.upgrade() {
                                view.update(cx, |this, cx| {
                                    this.model_input.update(cx, |state, cx| {
                                        state.set_value(chosen_id.clone(), window, cx);
                                    });
                                    cx.notify();
                                });
                            }
                        },
                    ));
                }
                list.child(
                    div()
                        .mt(px(4.))
                        .pt(px(8.))
                        .px(px(6.))
                        .pb(px(4.))
                        .border_t_1()
                        .border_color(theme::border_subtle())
                        .child(Input::new(&model_input_entity).w_full()),
                )
            });

        let selected_budget = self.token_budget;
        let budget_popover_view = view.clone();
        let budget_active_cap = selected_budget != TokenBudget::Auto;
        let budget_popover = Popover::new("composer-budget-popover")
            .anchor(Anchor::BottomLeft)
            .offset(px(8.))
            .overlay_closable(true)
            .trigger(MenuTrigger::new(
                "composer-budget-btn",
                IconName::Gauge,
                budget_chip_label(selected_budget),
                budget_active_cap,
            ))
            .content(move |_, _, cx| {
                let dismiss = cx.entity().downgrade();
                let mut list = v_flex().w(px(284.)).p(px(6.)).gap(px(2.)).child(
                    div()
                        .px(px(10.))
                        .pt(px(4.))
                        .pb(px(6.))
                        .text_xs()
                        .font_medium()
                        .text_color(theme::text_dim())
                        .child("Лимит токенов на одну задачу"),
                );
                for (idx, budget) in TokenBudget::ALL.into_iter().enumerate() {
                    let icon = match budget {
                        TokenBudget::Auto => IconName::Sparkles,
                        TokenBudget::Economy => IconName::Zap,
                        TokenBudget::Balanced => IconName::Gauge,
                        TokenBudget::Deep => IconName::Layers,
                    };
                    let tag = budget
                        .max_turn_tokens()
                        .map(|limit| format!("{}k", limit / 1_000))
                        .map(SharedString::from);
                    let pick_view = budget_popover_view.clone();
                    let dismiss_row = dismiss.clone();
                    list = list.child(menu_row(
                        SharedString::from(format!("budget-opt-{idx}")),
                        icon,
                        budget.label_ru(),
                        Some(SharedString::from(budget.subtitle_ru())),
                        tag,
                        selected_budget == budget,
                        move |_, window, cx| {
                            let _ = dismiss_row.update(cx, |s, cx| s.dismiss(window, cx));
                            if let Some(view) = pick_view.upgrade() {
                                view.update(cx, |this, cx| {
                                    this.token_budget = budget;
                                    this.last_budget_limit = budget.max_turn_tokens();
                                    cx.notify();
                                });
                            }
                        },
                    ));
                }
                list
            });

        let selected_mode = self.mode;
        let selected_mode_icon = match selected_mode {
            UserMode::Auto => IconName::Shield,
            UserMode::Code => IconName::Cpu,
            UserMode::Eco => IconName::Zap,
            UserMode::Web => IconName::Globe,
        };
        let mode_popover_view = view.clone();
        let mode_popover = Popover::new("composer-mode-popover")
            .anchor(Anchor::BottomLeft)
            .offset(px(8.))
            .overlay_closable(true)
            .trigger(MenuTrigger::new(
                "composer-mode-btn",
                selected_mode_icon,
                mode_chip_label(selected_mode),
                false,
            ))
            .content(move |_, _, cx| {
                let dismiss = cx.entity().downgrade();
                let mut list = v_flex().w(px(284.)).p(px(6.)).gap(px(2.)).child(
                    div()
                        .px(px(10.))
                        .pt(px(4.))
                        .pb(px(6.))
                        .text_xs()
                        .font_medium()
                        .text_color(theme::text_dim())
                        .child("Режим работы и защита"),
                );
                for (idx, mode) in [UserMode::Auto, UserMode::Code, UserMode::Eco, UserMode::Web]
                    .into_iter()
                    .enumerate()
                {
                    let icon = match mode {
                        UserMode::Auto => IconName::Shield,
                        UserMode::Code => IconName::Cpu,
                        UserMode::Eco => IconName::Zap,
                        UserMode::Web => IconName::Globe,
                    };
                    let pick_view = mode_popover_view.clone();
                    let dismiss_row = dismiss.clone();
                    list = list.child(menu_row(
                        SharedString::from(format!("mode-opt-{idx}")),
                        icon,
                        mode.label_ru(),
                        Some(SharedString::from(mode_subtitle_ru(mode))),
                        None,
                        selected_mode == mode,
                        move |_, window, cx| {
                            let _ = dismiss_row.update(cx, |s, cx| s.dismiss(window, cx));
                            if let Some(view) = pick_view.upgrade() {
                                view.update(cx, |this, cx| {
                                    this.mode = mode;
                                    cx.notify();
                                });
                            }
                        },
                    ));
                }
                list
            });

        // Animated circular ring: shows task budget % when capped, else 5h rolling quota %.
        let (ring_pct, ring_label) = if let Some(limit) = self.token_budget.max_turn_tokens() {
            let pct = ((self.turn_tokens_used as f32 / limit as f32) * 100.0).clamp(0.0, 100.0);
            let label = format!(
                "{} / {}",
                format_compact_tokens(self.turn_tokens_used),
                format_compact_tokens(limit)
            );
            (pct, Some(label))
        } else if let Some(five_pct) = quota_summary.five_hour_used_pct {
            (five_pct, Some(format!("{}%", five_pct.round() as u32)))
        } else if self.session_tokens_used > 0 {
            (18.0, Some(format_compact_tokens(self.session_tokens_used)))
        } else {
            (0.0, None)
        };
        let ring_color = quota_level_color(ring_pct);
        let ring_summary_clone = quota_summary.clone();
        let ring_refresh_view = view.clone();
        let ring_usage_view = view.clone();
        let ring_refreshing = self.quota_refreshing;
        let ring_popover = Popover::new("composer-quota-popover")
            .anchor(Anchor::BottomRight)
            .offset(px(8.))
            .overlay_closable(true)
            .trigger(PopoverChip::new(
                "composer-token-ring",
                h_flex()
                    .h(px(28.))
                    .px(px(8.))
                    .items_center()
                    .gap(px(6.))
                    .child(
                        ProgressCircle::new("composer-progress-circle")
                            .value(ring_pct)
                            .loading(self.streaming)
                            .color(if ring_pct == 0.0 && !self.streaming {
                                theme::text_dim()
                            } else {
                                ring_color
                            })
                            .w(px(16.))
                            .h(px(16.)),
                    )
                    .when_some(ring_label, |this, text| {
                        this.child(
                            div()
                                .text_xs()
                                .font_medium()
                                .text_color(theme::text_muted())
                                .child(SharedString::from(text)),
                        )
                    }),
            ))
            .content(move |_, _, cx| {
                let dismiss = cx.entity().downgrade();
                let refresh_view = ring_refresh_view.clone();
                let usage_view = ring_usage_view.clone();
                quota_popover_card(
                    "composer-quota",
                    ring_summary_clone.clone(),
                    ring_refreshing,
                    move |_, _, cx| {
                        if let Some(view) = refresh_view.upgrade() {
                            view.update(cx, |this, cx| this.refresh_quota(cx));
                        }
                    },
                    move |_, window, cx| {
                        let _ = dismiss.update(cx, |s, cx| s.dismiss(window, cx));
                        if let Some(view) = usage_view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.refresh_sessions();
                                this.refresh_usage_windows();
                                this.active_view = ActiveView::Usage;
                                cx.notify();
                            });
                        }
                    },
                )
            });

        // Composer card anchored at bottom with floating dropdowns and animated ring.
        let send_view = view.clone();
        let stop_view = view.clone();
        let add_folder_view = view.clone();

        let composer = div()
            .w_full()
            .px(px(24.))
            .pt(px(8.))
            .pb(px(18.))
            .flex_none()
            .child(
                v_flex()
                    .w_full()
                    .max_w(px(CONTENT_MAX_WIDTH))
                    .mx_auto()
                    .gap(px(8.))
                    .when_some(self.storage_error.clone(), |this, db_err| {
                        this.child(
                            h_flex()
                                .w_full()
                                .items_start()
                                .gap(px(8.))
                                .px(px(12.))
                                .py(px(10.))
                                .rounded(px(10.))
                                .bg(theme::danger_soft())
                                .border_1()
                                .border_color(theme::danger().opacity(0.5))
                                .child(
                                    Icon::new(IconName::CircleAlert)
                                        .size(px(15.))
                                        .text_color(theme::danger()),
                                )
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .gap(px(2.))
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_semibold()
                                                .text_color(theme::text_primary())
                                                .child("История чатов недоступна"),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme::text_muted())
                                                .child(SharedString::from(db_err)),
                                        ),
                                ),
                        )
                    })
                    .when_some(self.error_banner.clone(), |this, banner| {
                        let banner_view = view.clone();
                        let dismiss_view = view.clone();
                        let banner_body = if banner.is_rate_limit {
                            if let Some(until) = self.retry_until {
                                let base = banner
                                    .body
                                    .split_once(" Повторите через ")
                                    .map(|(prefix, _)| prefix)
                                    .unwrap_or(&banner.body);
                                format!(
                                    "{base} Повторите через {} с.",
                                    remaining_secs(until, Instant::now())
                                )
                            } else {
                                banner.body.clone()
                            }
                        } else {
                            banner.body.clone()
                        };
                        let (bg_color, border_color, accent_color) = match banner.tone {
                            ErrorBannerTone::Danger => (
                                theme::danger_soft(),
                                theme::danger().opacity(0.45),
                                theme::danger(),
                            ),
                            ErrorBannerTone::Warning => (
                                theme::accent_soft(),
                                theme::accent_border(),
                                theme::warning(),
                            ),
                        };
                        this.child(
                            v_flex()
                                .w_full()
                                .gap(px(8.))
                                .px(px(12.))
                                .py(px(10.))
                                .rounded(px(10.))
                                .bg(bg_color)
                                .border_1()
                                .border_color(border_color)
                                .child(
                                    h_flex()
                                        .w_full()
                                        .items_start()
                                        .justify_between()
                                        .gap(px(8.))
                                        .child(
                                            h_flex()
                                                .items_start()
                                                .gap(px(8.))
                                                .flex_1()
                                                .min_w_0()
                                                .child(
                                                    Icon::new(IconName::CircleAlert)
                                                        .size(px(15.))
                                                        .text_color(accent_color),
                                                )
                                                .child(
                                                    v_flex()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .gap(px(2.))
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .font_semibold()
                                                                .text_color(theme::text_primary())
                                                                .child(banner.title),
                                                        )
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .text_color(theme::text_muted())
                                                                .child(SharedString::from(
                                                                    banner_body,
                                                                )),
                                                        ),
                                                ),
                                        )
                                        .child(
                                            Button::new("dismiss-error-banner")
                                                .ghost()
                                                .icon(IconName::X)
                                                .on_click(move |_, _, cx| {
                                                    if let Some(view) = dismiss_view.upgrade() {
                                                        view.update(cx, |this, cx| {
                                                            this.error_banner = None;
                                                            cx.notify();
                                                        });
                                                    }
                                                }),
                                        ),
                                )
                                .when(
                                    banner.primary_action.is_some() || banner.link_url.is_some(),
                                    |box_el| {
                                        box_el.child(
                                            h_flex()
                                                .items_center()
                                                .gap(px(10.))
                                                .when_some(
                                                    banner.primary_action.zip(banner.primary_label),
                                                    |row, (action, label)| {
                                                        let act_view = banner_view.clone();
                                                        row.child(
                                                            Button::new("error-banner-action")
                                                                .primary()
                                                                .label(label)
                                                                .on_click(move |_, window, cx| {
                                                                    if let Some(view) =
                                                                        act_view.upgrade()
                                                                    {
                                                                        view.update(
                                                                            cx,
                                                                            |this, cx| match action
                                                                            {
                                                                                ErrorBannerAction::UpdateKey => {
                                                                                    this.error_banner = None;
                                                                                    this.active_view = ActiveView::Settings;
                                                                                    this.status = Some("Вставьте новый API-ключ и нажмите «Сохранить».".to_owned());
                                                                                    this.status_is_error = false;
                                                                                    cx.notify();
                                                                                }
                                                                                ErrorBannerAction::SwitchToDeepSeek => {
                                                                                    this.error_banner = None;
                                                                                    let is_hub = is_hubneuro_default_endpoint(&this.config.api_base_url);
                                                                                    let fallback = select_default_model_for_endpoint("deepseek", &this.models, is_hub);
                                                                                    if !fallback.is_empty() {
                                                                                        this.active_turn_model = fallback.clone();
                                                                                        this.model_input.update(cx, |input, cx| {
                                                                                            input.set_value(fallback.clone(), window, cx);
                                                                                        });
                                                                                        this.status = Some(format!("Модель переключена на «{fallback}». Можно повторить запрос."));
                                                                                    } else {
                                                                                        this.status = Some("Нет доступных моделей в списке — проверьте ключ в Настройках.".to_owned());
                                                                                    }
                                                                                    this.status_is_error = false;
                                                                                    cx.notify();
                                                                                }
                                                                                ErrorBannerAction::SwitchToEco => {
                                                                                    this.mode = UserMode::Eco;
                                                                                    this.error_banner = None;
                                                                                    this.status = Some("Режим «Эконом» включён (таймер ограничения сохраняется).".to_owned());
                                                                                    this.status_is_error = false;
                                                                                    cx.notify();
                                                                                }
                                                                            },
                                                                        );
                                                                    }
                                                                }),
                                                        )
                                                    },
                                                )
                                                .when_some(
                                                    banner.link_url.clone().zip(banner.link_label),
                                                    |row, (url, label)| {
                                                        row.child(
                                                            Link::new("error-banner-link")
                                                                .href(url)
                                                                .child(SharedString::from(label)),
                                                        )
                                                    },
                                                ),
                                        )
                                    },
                                ),
                        )
                    })
                    .when_some(
                        self.error_banner
                            .is_none()
                            .then_some(self.retry_until)
                            .flatten(),
                        |this, until| {
                            let seconds = remaining_secs(until, Instant::now());
                            this.child(
                                h_flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(10.))
                                    .px(px(12.))
                                    .py(px(9.))
                                    .rounded(px(10.))
                                    .bg(theme::accent_soft())
                                    .border_1()
                                    .border_color(theme::accent_border())
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme::text_primary())
                                            .child(SharedString::from(format!(
                                                "Лимит запросов исчерпан. Повторите через {seconds} с."
                                            ))),
                                    ),
                            )
                        },
                    )
                    .when_some(
                        (!self.streaming)
                            .then(|| self.prompt_input.read(cx).value().to_string())
                            .and_then(|draft| looks_like_media_prompt(&draft).map(|h| (h, draft))),
                        |this, (hint, draft)| {
                            let open_view = view.clone();
                            this.child(
                                h_flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(10.))
                                    .px(px(12.))
                                    .py(px(7.))
                                    .rounded(px(10.))
                                    .bg(theme::accent_soft())
                                    .border_1()
                                    .border_color(theme::accent_border())
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme::text_primary())
                                            .child(SharedString::from(
                                                if is_hubneuro_default_endpoint(
                                                    &self.config.api_base_url,
                                                ) {
                                                    format!(
                                                        "Похоже на медиа-задачу ({}) — можно сделать в Студии бесплатно (0 кр.).",
                                                        hint.label
                                                    )
                                                } else {
                                                    format!(
                                                        "Похоже на медиа-задачу ({}) — можно открыть в Студии (тарифы вашего API).",
                                                        hint.label
                                                    )
                                                },
                                            )),
                                    )
                                    .child(
                                        Button::new("open-in-studio-hint")
                                            .outline()
                                            .label("Открыть в Студии")
                                            .on_click(move |_, window, cx| {
                                                if let Some(view) = open_view.upgrade() {
                                                    let draft = draft.clone();
                                                    view.update(cx, |this, cx| {
                                                        this.open_in_studio(
                                                            hint.tab, draft, window, cx,
                                                        );
                                                    });
                                                }
                                            }),
                                    ),
                            )
                        },
                    )
                    .when_some(self.status.clone(), |this, status| {
                        let color = if self.status_is_error {
                            theme::danger()
                        } else {
                            theme::text_muted()
                        };
                        this.child(
                            div()
                                .px(px(12.))
                                .py(px(7.))
                                .rounded(px(8.))
                                .bg(if self.status_is_error {
                                    theme::danger_soft()
                                } else {
                                    theme::bg_surface()
                                })
                                .border_1()
                                .border_color(if self.status_is_error {
                                    theme::danger().opacity(0.4)
                                } else {
                                    theme::border_subtle()
                                })
                                .text_xs()
                                .text_color(color)
                                .child(SharedString::from(status)),
                        )
                    })
                    .child(
                        v_flex()
                            .w_full()
                            .px(px(14.))
                            .pt(px(12.))
                            .pb(px(10.))
                            .gap(px(10.))
                            .rounded(px(16.))
                            .bg(theme::bg_surface())
                            .border_1()
                            .border_color(theme::border_strong())
                            .when_some(self.pending_skill_id.clone(), |this, skill_id| {
                                let label = self
                                    .skills
                                    .iter()
                                    .find(|s| s.id == skill_id)
                                    .map(|s| s.title.clone())
                                    .unwrap_or_else(|| skill_id.clone());
                                let clear_view = view.clone();
                                this.child(
                                    h_flex()
                                        .w_full()
                                        .items_center()
                                        .gap(px(6.))
                                        .child(
                                            h_flex()
                                                .items_center()
                                                .gap(px(6.))
                                                .px(px(8.))
                                                .py(px(3.))
                                                .rounded(px(6.))
                                                .bg(theme::accent_soft())
                                                .border_1()
                                                .border_color(theme::accent_border())
                                                .text_xs()
                                                .text_color(theme::accent())
                                                .child(SharedString::from(format!("Навык: {label}")))
                                                .child(
                                                    div()
                                                        .id("clear-pending-skill")
                                                        .px(px(2.))
                                                        .cursor_pointer()
                                                        .hover(|s| s.text_color(theme::text_primary()))
                                                        .on_click(move |_, _, cx| {
                                                            if let Some(view) = clear_view.upgrade() {
                                                                view.update(cx, |this, cx| {
                                                                    this.pending_skill_id = None;
                                                                    cx.notify();
                                                                });
                                                            }
                                                        })
                                                        .child("×"),
                                                ),
                                        ),
                                )
                            })
                            .child(Input::new(&self.prompt_input).appearance(false).w_full())
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(8.))
                                    .child(
                                        h_flex()
                                            .flex_wrap()
                                            .items_center()
                                            .gap(px(4.))
                                            .child(
                                                div()
                                                    .id("composer-add-folder")
                                                    .w(px(28.))
                                                    .h(px(28.))
                                                    .rounded(px(7.))
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(theme::bg_hover()))
                                                    .on_click(move |_, _, cx| {
                                                        if let Some(view) =
                                                            add_folder_view.upgrade()
                                                        {
                                                            view.update(cx, |this, cx| {
                                                                this.pick_project_folder(cx);
                                                            });
                                                        }
                                                    })
                                                    .child(
                                                        Icon::new(IconName::Plus)
                                                            .size(px(15.))
                                                            .text_color(theme::text_muted()),
                                                    ),
                                            )
                                            .child(model_popover)
                                            .child(budget_popover)
                                            .child(mode_popover),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_none()
                                            .items_center()
                                            .gap(px(8.))
                                            .child(ring_popover)
                                            .when(self.streaming, |this| {
                                                this.child(
                                                    div()
                                                        .id("stop-btn")
                                                        .px(px(10.))
                                                        .py(px(6.))
                                                        .rounded(px(999.))
                                                        .bg(theme::danger_soft())
                                                        .border_1()
                                                        .border_color(theme::danger().opacity(0.4))
                                                        .cursor_pointer()
                                                        .on_click(move |_, _, cx| {
                                                            if let Some(view) = stop_view.upgrade()
                                                            {
                                                                view.update(cx, |this, cx| {
                                                                    this.stop_generation(cx);
                                                                });
                                                            }
                                                        })
                                                        .child(
                                                            h_flex()
                                                                .items_center()
                                                                .gap(px(5.))
                                                                .child(
                                                                    Icon::new(IconName::Square)
                                                                        .size(px(10.))
                                                                        .text_color(theme::danger()),
                                                                )
                                                                .child(
                                                                    div()
                                                                        .text_xs()
                                                                        .text_color(theme::danger())
                                                                        .child(if self.cancelling {
                                                                            "Останавливаю…"
                                                                        } else {
                                                                            "Стоп"
                                                                        }),
                                                                ),
                                                        ),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .id("send-btn")
                                                    .w(px(32.))
                                                    .h(px(32.))
                                                    .rounded(px(999.))
                                                    .bg(if self.streaming {
                                                        theme::bg_elevated()
                                                    } else {
                                                        theme::accent()
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .cursor_pointer()
                                                    .when(!self.streaming, |s| {
                                                        s.hover(|h| h.bg(theme::accent_hover()))
                                                    })
                                                    .on_click(move |_, window, cx| {
                                                        if let Some(view) = send_view.upgrade() {
                                                            view.update(cx, |this, cx| {
                                                                this.send_prompt(window, cx);
                                                            });
                                                        }
                                                    })
                                                    .child(
                                                        Icon::new(IconName::ArrowUp)
                                                            .size(px(16.))
                                                            .text_color(if self.streaming {
                                                                theme::text_dim()
                                                            } else {
                                                                theme::accent_text()
                                                            }),
                                                    ),
                                            ),
                                    ),
                            ),
                    ),
            );

        let is_empty_chat = self.messages.is_empty() && self.pending_approval.is_none();
        let center_area = if is_empty_chat {
            div()
                .flex_1()
                .w_full()
                .min_h_0()
                .flex()
                .items_center()
                .justify_center()
                .px(px(24.))
                .child(self.render_empty_chat(cx, &project_name))
                .into_any_element()
        } else {
            div()
                .id("chat-feed-scroll")
                .flex_1()
                .w_full()
                .min_h_0()
                .overflow_y_scroll()
                .track_scroll(&self.chat_scroll)
                .px(px(24.))
                .py(px(20.))
                .child(feed_inner)
                .into_any_element()
        };

        let external_banner = if self.config.advanced_mode {
            let switch_view = view.clone();
            render_external_session_banner(
                self.advanced.active_runtime_name.as_deref(),
                Box::new(move |_, cx| {
                    if let Some(view) = switch_view.upgrade() {
                        view.update(cx, |this, cx| this.switch_to_builtin_runtime(cx));
                    }
                }),
            )
        } else {
            None
        };

        v_flex()
            .flex_1()
            .h_full()
            .min_w_0()
            .bg(theme::bg_canvas())
            .child(top_bar)
            .when_some(external_banner, |col, banner| col.child(banner))
            .child(center_area)
            .child(composer)
    }

    fn render_empty_chat(&self, cx: &mut Context<Self>, project_name: &str) -> impl IntoElement {
        let view = cx.entity().downgrade();
        let has_workspace = !self.active_workspace.trim().is_empty();
        let cards = starter_task_cards(has_workspace);

        let mut grid = h_flex().w_full().max_w(px(660.)).items_stretch().gap(px(10.));
        for (idx, card) in cards.into_iter().enumerate() {
            let prompt_view = view.clone();
            let prompt_text = card.prompt.to_owned();
            let icon = match card.kind {
                StarterCardKind::Explain => IconName::FolderOpen,
                StarterCardKind::Build => IconName::Layers,
                StarterCardKind::Text => IconName::SquarePen,
            };
            grid = grid.child(
                v_flex()
                    .id(SharedString::from(format!("starter-card-{idx}")))
                    .flex_1()
                    .min_w_0()
                    .p(px(14.))
                    .gap(px(8.))
                    .rounded(px(12.))
                    .bg(theme::bg_surface())
                    .border_1()
                    .border_color(theme::border_subtle())
                    .cursor_pointer()
                    .hover(|s| {
                        s.bg(theme::bg_elevated())
                            .border_color(theme::accent_border())
                    })
                    .on_click(move |_, window, cx| {
                        if let Some(view) = prompt_view.upgrade() {
                            view.update(cx, |this, cx| {
                                let text = prompt_text.clone();
                                this.prompt_input.update(cx, |state, cx| {
                                    state.set_value(text, window, cx);
                                    state.focus(window, cx);
                                });
                                this.set_status(
                                    "Подставил шаблон — добавьте детали и нажмите Enter (0 токенов до отправки).",
                                    false,
                                    cx,
                                );
                            });
                        }
                    })
                    .child(
                        div()
                            .w(px(30.))
                            .h(px(30.))
                            .rounded(px(8.))
                            .bg(theme::accent_soft())
                            .border_1()
                            .border_color(theme::accent_border())
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(Icon::new(icon).size(px(15.)).text_color(theme::accent())),
                    )
                    .child(
                        v_flex()
                            .gap(px(4.))
                            .child(
                                div()
                                    .text_sm()
                                    .font_medium()
                                    .text_color(theme::text_primary())
                                    .child(card.title),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .child(card.description),
                            ),
                    ),
            );
        }

        let pick_view = view.clone();
        let pick_view_empty = view.clone();
        v_flex()
            .w_full()
            .max_w(px(620.))
            .py(px(16.))
            .items_center()
            .gap(px(14.))
            .child(
                div()
                    .w(px(52.))
                    .h(px(52.))
                    .rounded(px(16.))
                    .bg(theme::accent_soft())
                    .border_1()
                    .border_color(theme::accent_border())
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        Icon::new(IconName::Sparkles)
                            .size(px(24.))
                            .text_color(theme::accent()),
                    ),
            )
            .child(
                v_flex()
                    .items_center()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_2xl()
                            .font_semibold()
                            .text_color(theme::text_primary())
                            .child("Давай сделаем"),
                    )
                    .child({
                        let clear_view = view.clone();
                        h_flex()
                            .items_center()
                            .gap(px(6.))
                            .when(has_workspace, |row| {
                                row.child(
                                    h_flex()
                                        .id("empty-project-picker")
                                        .px(px(10.))
                                        .py(px(4.))
                                        .rounded(px(8.))
                                        .items_center()
                                        .gap(px(4.))
                                        .cursor_pointer()
                                        .hover(|s| s.bg(theme::bg_elevated()))
                                        .on_click(move |_, _, cx| {
                                            if let Some(view) = pick_view.upgrade() {
                                                view.update(cx, |this, cx| {
                                                    this.pick_project_folder(cx)
                                                });
                                            }
                                        })
                                        .child(
                                            div()
                                                .text_base()
                                                .font_medium()
                                                .text_color(theme::text_muted())
                                                .child(SharedString::from(project_name.to_owned())),
                                        )
                                        .child(
                                            Icon::new(IconName::ChevronDown)
                                                .size(px(14.))
                                                .text_color(theme::text_dim()),
                                        ),
                                )
                                .child(
                                    div()
                                        .id("empty-clear-workspace")
                                        .px(px(8.))
                                        .py(px(4.))
                                        .rounded(px(8.))
                                        .cursor_pointer()
                                        .text_xs()
                                        .text_color(theme::text_dim())
                                        .hover(|s| {
                                            s.bg(theme::bg_elevated())
                                                .text_color(theme::text_muted())
                                        })
                                        .on_click(move |_, _, cx| {
                                            if let Some(view) = clear_view.upgrade() {
                                                view.update(cx, |this, cx| {
                                                    this.active_workspace.clear();
                                                    this.active_session_id = None;
                                                    this.memory_confirm_clear = false;
                                                    this.memory_status = None;
                                                    this.refresh_memory_entries();
                                                    cx.notify();
                                                });
                                            }
                                        })
                                        .child("Обычный чат"),
                                )
                            })
                            .when(!has_workspace, |row| {
                                row.child(
                                    div()
                                        .px(px(6.))
                                        .py(px(4.))
                                        .text_base()
                                        .font_medium()
                                        .text_color(theme::text_muted())
                                        .child("Обычный чат"),
                                )
                                .child(
                                    h_flex()
                                        .id("empty-pick-folder-btn")
                                        .px(px(10.))
                                        .py(px(4.))
                                        .rounded(px(8.))
                                        .bg(theme::bg_surface())
                                        .border_1()
                                        .border_color(theme::border_subtle())
                                        .items_center()
                                        .gap(px(5.))
                                        .cursor_pointer()
                                        .hover(|s| {
                                            s.bg(theme::bg_elevated())
                                                .border_color(theme::accent_border())
                                        })
                                        .on_click(move |_, _, cx| {
                                            if let Some(view) = pick_view_empty.upgrade() {
                                                view.update(cx, |this, cx| {
                                                    this.pick_project_folder(cx)
                                                });
                                            }
                                        })
                                        .child(
                                            Icon::new(IconName::FolderPlus)
                                                .size(px(13.))
                                                .text_color(theme::accent()),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_medium()
                                                .text_color(theme::text_primary())
                                                .child("Выбрать папку"),
                                        ),
                                )
                            })
                    })
                    .child(
                        div()
                            .pt(px(2.))
                            .text_xs()
                            .text_color(theme::text_dim())
                            .child(if has_workspace {
                                "Опишите задачу обычным языком — перед правками файлов спрошу подтверждение."
                            } else {
                                "Можно сразу общаться без папки или выбрать папку проекта для работы с файлами."
                            }),
                    ),
            )
            .child(div().pt(px(10.)).w_full().flex().justify_center().child(grid))
            .with_animation(
                "empty-hero-enter",
                Animation::new(Duration::from_millis(240)).with_easing(ease_out),
                |el, delta| el.opacity(delta).mt(px(8.0 * (1.0 - delta))),
            )
    }

    fn render_approval_card(
        &self,
        approval: &PendingApproval,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let view = cx.entity().downgrade();
        let toggle_key = approval.call_id.clone();
        let heading = tool_action_label(&approval.tool_name, approval.request.kind);
        let is_shell = approval.request.kind == ToolKind::Shell;
        let expanded = self.expanded_diff_keys.contains(&approval.call_id);

        let toggle_view = view.clone();
        let once_view = view.clone();
        let session_view = view.clone();
        let deny_view = view.clone();

        render_patch_preview_card(
            &approval.call_id,
            heading,
            &approval.parsed_diff,
            is_shell,
            expanded,
            cx.theme().mono_font_family.clone(),
            move |_, _, cx| {
                if let Some(view) = toggle_view.upgrade() {
                    view.update(cx, |this, cx| {
                        if !this.expanded_diff_keys.remove(&toggle_key) {
                            this.expanded_diff_keys.insert(toggle_key.clone());
                        }
                        cx.notify();
                    });
                }
            },
            move |_, _, cx| {
                if let Some(view) = once_view.upgrade() {
                    view.update(cx, |this, cx| {
                        this.resolve_approval(ApprovalChoice::ApproveOnce, cx);
                    });
                }
            },
            move |_, _, cx| {
                if let Some(view) = session_view.upgrade() {
                    view.update(cx, |this, cx| {
                        this.resolve_approval(ApprovalChoice::ApproveForSession, cx);
                    });
                }
            },
            move |_, _, cx| {
                if let Some(view) = deny_view.upgrade() {
                    view.update(cx, |this, cx| {
                        this.resolve_approval(ApprovalChoice::Deny, cx);
                    });
                }
            },
        )
    }

    fn render_skills_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.entity().downgrade();
        let mut grid = v_flex().w_full().gap(px(12.));
        let pairs: Vec<&[Skill]> = self.skills.chunks(2).collect();
        for (row_idx, pair) in pairs.into_iter().enumerate() {
            let mut row = h_flex().w_full().items_stretch().gap(px(12.));
            for (col_idx, skill) in pair.iter().enumerate() {
                let idx = row_idx * 2 + col_idx;
                let mut badges = h_flex().flex_none().gap(px(6.));
                for mode in &skill.modes {
                    let label = match mode {
                        SkillMode::Code => "Код",
                        SkillMode::Eco => "Эконом",
                        SkillMode::Web => "Веб",
                    };
                    badges = badges.child(
                        div()
                            .px(px(7.))
                            .py(px(2.))
                            .rounded(px(5.))
                            .bg(theme::bg_elevated())
                            .border_1()
                            .border_color(theme::border_subtle())
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child(label),
                    );
                }
                let sample = skill
                    .triggers
                    .first()
                    .map(|t| format!("Помоги с задачей: {t}"))
                    .unwrap_or_else(|| skill.title.clone());
                let skill_id = skill.id.clone();
                let try_view = view.clone();

                row = row.child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .p(px(16.))
                        .gap(px(8.))
                        .rounded(px(12.))
                        .bg(theme::bg_surface())
                        .border_1()
                        .border_color(theme::border_subtle())
                        .child(
                            h_flex()
                                .items_center()
                                .justify_between()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .min_w_0()
                                        .truncate()
                                        .text_sm()
                                        .font_semibold()
                                        .text_color(theme::text_primary())
                                        .child(SharedString::from(skill.title.clone())),
                                )
                                .child(badges),
                        )
                        .child(
                            div()
                                .flex_1()
                                .text_xs()
                                .text_color(theme::text_muted())
                                .child(SharedString::from(skill.description.clone())),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("try-skill-{idx}")))
                                .mt(px(4.))
                                .text_xs()
                                .font_medium()
                                .text_color(theme::accent())
                                .cursor_pointer()
                                .on_click(move |_, window, cx| {
                                    if let Some(view) = try_view.upgrade() {
                                        view.update(cx, |this, cx| {
                                            this.pending_skill_id = Some(skill_id.clone());
                                            this.prompt_input.update(cx, |state, cx| {
                                                state.set_value(sample.clone(), window, cx);
                                                state.focus(window, cx);
                                            });
                                            this.active_view = ActiveView::Chat;
                                            cx.notify();
                                        });
                                    }
                                })
                                .child("Попробовать в чате →"),
                        ),
                );
            }
            if pair.len() == 1 {
                row = row.child(div().flex_1());
            }
            grid = grid.child(row);
        }

        div()
            .id("skills-scroll")
            .flex_1()
            .w_full()
            .h_full()
            .min_w_0()
            .overflow_y_scroll()
            .bg(theme::bg_canvas())
            .p(px(28.))
            .child(
                v_flex()
                    .w_full()
                    .max_w(px(900.))
                    .gap(px(18.))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(10.))
                            .when(!self.sidebar_open, |this| {
                                this.child(reopen_sidebar_button(view.clone()))
                            })
                            .child(
                                v_flex()
                                    .gap(px(4.))
                                    .child(
                                        div()
                                            .text_2xl()
                                            .font_semibold()
                                            .text_color(theme::text_primary())
                                            .child("Скиллы"),
                                    )
                                    .child(
                                        div()
                                            .text_sm()
                                            .text_color(theme::text_muted())
                                            .child(SharedString::from(format!(
                                                "{} встроенных чистых {} — подключаются автоматически или по кнопке «Попробовать в чате».",
                                                self.skills.len(),
                                                ru_plural(self.skills.len(), "навык", "навыка", "навыков"),
                                            ))),
                                    ),
                            ),
                    )
                    .when_some(
                        (!self.active_workspace.trim().is_empty()).then(|| {
                            let base = std::path::Path::new(self.active_workspace.trim()).join(".hubneuro");
                            let has_rules = base.join("rules.md").is_file();
                            let skills_count = std::fs::read_dir(base.join("skills"))
                                .ok()
                                .map(|rd| {
                                    rd.flatten()
                                        .filter(|entry| entry.path().join("SKILL.md").is_file())
                                        .count()
                                })
                                .unwrap_or(0);
                            (has_rules, skills_count)
                        }).filter(|&(has_rules, count)| has_rules || count > 0),
                        |this, (has_rules, count)| {
                            let mut notes = Vec::new();
                            if has_rules {
                                notes.push("rules.md".to_owned());
                            }
                            if count > 0 {
                                notes.push(format!("{count} локал. {}", ru_plural(count, "навык", "навыка", "навыков")));
                            }
                            this.child(
                                div()
                                    .px(px(12.))
                                    .py(px(8.))
                                    .rounded(px(8.))
                                    .bg(theme::bg_surface())
                                    .border_1()
                                    .border_color(theme::border_subtle())
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .child(SharedString::from(format!(
                                        "В папке найдены неподтверждённые локальные инструкции ({}) — они не подключаются автоматически без вашего согласия.",
                                        notes.join(", ")
                                    ))),
                            )
                        },
                    )
                    .child(grid),
            )
    }

    fn render_usage_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.entity().downgrade();
        let refresh_view = view.clone();
        let stats: UsageStats = compute_usage_stats(
            self.storage.as_ref(),
            &self.pinned_projects,
            &self.sessions,
            now_unix_secs(),
        );
        let summary = self.quota_summary();
        let active_checkpoints = stats.checkpoints_count.saturating_sub(stats.undone_count);
        let five_pct = summary.five_hour_used_pct.unwrap_or(0.0);
        let week_pct = summary.week_used_pct.unwrap_or(0.0);
        let five_color = quota_level_color(five_pct);
        let week_color = quota_level_color(week_pct);

        let kpis = h_flex()
            .w_full()
            .gap(px(12.))
            .child(kpi_card("Проекты", stats.projects_count, theme::accent()))
            .child(kpi_card("Чаты", stats.sessions_count, theme::accent()))
            .child(kpi_card(
                "Запросы сегодня",
                summary.today_requests as usize,
                theme::success(),
            ))
            .child(kpi_card(
                "Токены (5ч)",
                self.usage_windows.five_hour_tokens as usize,
                theme::warning(),
            ));

        let bars = h_flex()
            .w_full()
            .gap(px(12.))
            .child(quota_dashboard_card(
                "usage-5h-bar",
                "5-часовое окно",
                "Скользящий лимит запросов",
                summary.five_hour_headline.clone(),
                five_pct,
                five_color,
                summary.five_hour_used_pct.is_some(),
                summary.five_hour_detail.clone(),
                summary.five_hour_reset.clone(),
            ))
            .child(quota_dashboard_card(
                "usage-wk-bar",
                "Недельный лимит",
                "Сброс в понедельник 00:00 UTC",
                summary.week_headline.clone(),
                week_pct,
                week_color,
                summary.week_used_pct.is_some(),
                summary.week_detail.clone(),
                summary.week_reset.clone(),
            ));

        let gateway_dot = match summary.gateway_ok {
            Some(true) => theme::success(),
            Some(false) => theme::warning(),
            None => theme::text_dim(),
        };
        let mut status_badges = h_flex()
            .flex_wrap()
            .items_center()
            .gap(px(8.))
            .child(status_pill(
                SharedString::from(summary.updated_label.clone()),
                None,
            ))
            .child(status_pill(
                SharedString::from(format!("Тариф: {}", summary.tier_label)),
                Some(theme::accent()),
            ));
        if let Some(label) = summary.gateway_label.clone() {
            status_badges = status_badges.child(status_pill(
                SharedString::from(format!("Шлюз: {label}")),
                Some(gateway_dot),
            ));
        }
        if stats.tool_calls_count > 0 {
            status_badges = status_badges.child(status_pill(
                SharedString::from(format!("Действий: {}", stats.tool_calls_count)),
                None,
            ));
        }
        if stats.checkpoints_count > 0 {
            status_badges = status_badges.child(status_pill(
                SharedString::from(format!(
                    "Точки отката: {active_checkpoints} акт. / {} отк.",
                    stats.undone_count
                )),
                None,
            ));
        }

        let source_banner = h_flex()
            .w_full()
            .px(px(14.))
            .py(px(10.))
            .rounded(px(10.))
            .bg(theme::bg_surface())
            .border_1()
            .border_color(theme::border_subtle())
            .items_center()
            .justify_between()
            .gap(px(12.))
            .child(
                h_flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        Icon::new(if summary.has_server_quota {
                            IconName::Check
                        } else {
                            IconName::Clock
                        })
                        .size(px(14.))
                        .text_color(if summary.has_server_quota {
                            theme::success()
                        } else {
                            theme::accent()
                        }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child(SharedString::from(summary.source_note.clone())),
                    ),
            )
            .when(!summary.has_server_quota && summary.is_hubneuro, |this| {
                this.child(
                    div()
                        .text_xs()
                        .text_color(theme::text_dim())
                        .child(SharedString::from(format!(
                            "Всего локально: {} · {}",
                            format_tokens_short(self.usage_windows.total_tokens),
                            format_credits(self.usage_windows.total_cost_micro_usd)
                        ))),
                )
            });

        // GitHub-style activity heatmap across HEATMAP_WEEKS × 7 days, filling the card width cleanly.
        let mut columns = h_flex().flex_1().min_w_0().gap(px(3.));
        for col in &stats.heatmap {
            let mut week = v_flex().flex_1().min_w_0().gap(px(3.));
            for &level in col {
                week = week.child(
                    div()
                        .w_full()
                        .h(px(15.))
                        .rounded(px(3.))
                        .bg(theme::heatmap_cell(level)),
                );
            }
            columns = columns.child(week);
        }

        let day_labels = v_flex()
            .flex_none()
            .h(px(7.0 * 15.0 + 6.0 * 3.0))
            .justify_between()
            .pr(px(8.))
            .child(div().text_xs().text_color(theme::text_dim()).child("Пн"))
            .child(div().text_xs().text_color(theme::text_dim()).child("Вс"));

        let heatmap_card = v_flex()
            .w_full()
            .p(px(18.))
            .gap(px(12.))
            .rounded(px(14.))
            .bg(theme::bg_surface())
            .border_1()
            .border_color(theme::border_subtle())
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(
                        v_flex()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_sm()
                                    .font_semibold()
                                    .text_color(theme::text_primary())
                                    .child("Активность по дням"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .child(SharedString::from(format!(
                                        "{} нед. · активных дней: {} · за 7 дн.: {} · всего сообщений: {}",
                                        crate::projects::HEATMAP_WEEKS,
                                        stats.active_days,
                                        stats.messages_7d,
                                        stats.messages_count
                                    ))),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(4.))
                            .child(div().text_xs().text_color(theme::text_dim()).child("Меньше"))
                            .children((0u8..=4).map(|level| {
                                div()
                                    .w(px(11.))
                                    .h(px(11.))
                                    .rounded(px(3.))
                                    .bg(theme::heatmap_cell(level))
                            }))
                            .child(div().text_xs().text_color(theme::text_dim()).child("Больше")),
                    ),
            )
            .child(h_flex().w_full().items_start().child(day_labels).child(columns));

        div()
            .id("usage-scroll")
            .flex_1()
            .w_full()
            .h_full()
            .min_w_0()
            .overflow_y_scroll()
            .bg(theme::bg_canvas())
            .p(px(28.))
            .child(
                v_flex()
                    .w_full()
                    .max_w(px(900.))
                    .gap(px(16.))
                    .child(
                        v_flex()
                            .gap(px(10.))
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(12.))
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap(px(10.))
                                            .when(!self.sidebar_open, |this| {
                                                this.child(reopen_sidebar_button(view))
                                            })
                                            .child(
                                                v_flex()
                                                    .gap(px(4.))
                                                    .child(
                                                        div()
                                                            .text_2xl()
                                                            .font_semibold()
                                                            .text_color(theme::text_primary())
                                                            .child("Использование"),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_sm()
                                                            .text_color(theme::text_muted())
                                                            .child(SharedString::from(format!(
                                                                "{} {} · {} {} · сегодня: {} {}",
                                                                stats.projects_count,
                                                                ru_plural(stats.projects_count, "проект", "проекта", "проектов"),
                                                                stats.sessions_count,
                                                                ru_plural(stats.sessions_count, "чат", "чата", "чатов"),
                                                                format_tokens_short(summary.today_tokens),
                                                                ru_plural(summary.today_tokens as usize, "токен", "токена", "токенов")
                                                            ))),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("usage-refresh-btn")
                                            .px(px(12.))
                                            .py(px(7.))
                                            .rounded(px(8.))
                                            .bg(theme::bg_surface())
                                            .border_1()
                                            .border_color(theme::border_subtle())
                                            .cursor_pointer()
                                            .hover(|s| s.bg(theme::bg_hover()))
                                            .on_click(move |_, _, cx| {
                                                if let Some(view) = refresh_view.upgrade() {
                                                    view.update(cx, |this, cx| {
                                                        this.refresh_usage_windows();
                                                        this.refresh_quota(cx);
                                                    });
                                                }
                                            })
                                            .child(
                                                h_flex()
                                                    .items_center()
                                                    .gap(px(6.))
                                                    .child(
                                                        Icon::new(IconName::RefreshCw)
                                                            .size(px(13.))
                                                            .text_color(if self.quota_refreshing {
                                                                theme::accent()
                                                            } else {
                                                                theme::text_muted()
                                                            }),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .font_medium()
                                                            .text_color(theme::text_primary())
                                                            .child(if self.quota_refreshing {
                                                                "Обновляю…"
                                                            } else {
                                                                "Обновить"
                                                            }),
                                                    ),
                                            ),
                                    ),
                            )
                            .child(status_badges),
                    )
                    .child(kpis)
                    .child(bars)
                    .child(source_banner)
                    .when(self.config.advanced_mode, |col| {
                        let windows = self.usage_windows;
                        let rows = [
                            (
                                "5 часов",
                                windows.five_hour_prompt_tokens,
                                windows.five_hour_cached_tokens,
                            ),
                            (
                                "Неделя",
                                windows.week_prompt_tokens,
                                windows.week_cached_tokens,
                            ),
                            (
                                "Всего",
                                windows.total_prompt_tokens,
                                windows.total_cached_tokens,
                            ),
                        ];
                        let mut grid = h_flex().w_full().gap(px(10.));
                        for (label, prompt, cached) in rows {
                            let hit = compute_cache_hit_pct(prompt, cached);
                            let pct_text = hit
                                .map(|p| format!("{p}%"))
                                .unwrap_or_else(|| "—".to_owned());
                            grid = grid.child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .p(px(12.))
                                    .gap(px(4.))
                                    .rounded(px(10.))
                                    .bg(theme::bg_canvas())
                                    .border_1()
                                    .border_color(theme::border_subtle())
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme::text_muted())
                                            .child(label),
                                    )
                                    .child(
                                        div()
                                            .text_lg()
                                            .font_semibold()
                                            .text_color(if hit.unwrap_or(0) >= 50 {
                                                theme::success()
                                            } else {
                                                theme::text_primary()
                                            })
                                            .child(SharedString::from(pct_text)),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme::text_dim())
                                            .child(SharedString::from(format!(
                                                "{} кэш / {} вход",
                                                format_tokens_short(cached),
                                                format_tokens_short(prompt)
                                            ))),
                                    ),
                            );
                        }
                        col.child(
                            v_flex()
                                .w_full()
                                .p(px(18.))
                                .gap(px(10.))
                                .rounded(px(14.))
                                .bg(theme::bg_surface())
                                .border_1()
                                .border_color(theme::border_subtle())
                                .child(
                                    div()
                                        .text_sm()
                                        .font_semibold()
                                        .text_color(theme::text_primary())
                                        .child("Эффективность кэша"),
                                )
                                .child(grid),
                        )
                    })
                    .child(heatmap_card),
            )
    }

    fn render_settings_card(&mut self, cx: &mut Context<Self>, standalone: bool) -> impl IntoElement {
        let view = cx.entity().downgrade();
        let current_endpoint = self.endpoint_input.read(cx).value().trim().to_string();
        let show_bot_link = is_default_endpoint(&current_endpoint);
        let bot_url = self.config.bot_url.clone();
        let validate_view = view.clone();
        let back_view = view.clone();

        let validate = Button::new("validate")
            .primary()
            .label(if self.validating {
                "Проверяем…"
            } else {
                "Проверить и сохранить"
            })
            .disabled(self.validating)
            .on_click(move |_, _, cx| {
                if let Some(view) = validate_view.upgrade() {
                    view.update(cx, |this, cx| this.validate_api_key(cx));
                }
            });

        let log_label = self
            .log_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "недоступен".to_owned());

        v_flex()
            .w_full()
            .max_w(px(640.))
            .gap(px(16.))
            .p(px(28.))
            .rounded(px(14.))
            .bg(theme::bg_surface())
            .border_1()
            .border_color(theme::border_subtle())
            .child(
                v_flex()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_xl()
                            .font_semibold()
                            .text_color(theme::text_primary())
                            .child(if standalone {
                                "HubNeuro — подключение"
                            } else {
                                "Настройки подключения"
                            }),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(theme::text_muted())
                            .child("Укажите адрес OpenAI-совместимого сервера и API-ключ. Ключ хранится локально в системном хранилище."),
                    ),
            )
            .child(
                v_flex()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_xs()
                            .font_medium()
                            .text_color(theme::text_primary())
                            .child("Адрес сервера (OpenAI-compatible API)"),
                    )
                    .child(Input::new(&self.endpoint_input).w_full())
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_dim())
                            .child("По умолчанию выбран шлюз HubNeuro. Поле можно изменить на любой другой OpenAI-совместимый адрес."),
                    ),
            )
            .child(
                v_flex()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_xs()
                            .font_medium()
                            .text_color(theme::text_primary())
                            .child("API-ключ"),
                    )
                    .child(Input::new(&self.api_key_input).mask_toggle().w_full()),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap(px(12.))
                    .child(validate)
                    .when(!standalone && self.onboarded, |this| {
                        this.child(
                            Button::new("back-to-chat")
                                .outline()
                                .label("Назад в чат")
                                .on_click(move |_, _, cx| {
                                    if let Some(view) = back_view.upgrade() {
                                        view.update(cx, |this, cx| {
                                            this.active_view = ActiveView::Chat;
                                            this.status = None;
                                            this.status_is_error = false;
                                            cx.notify();
                                        });
                                    }
                                }),
                        )
                    })
                    .when(!show_bot_link, |this| {
                        let reset_view = view.clone();
                        this.child(
                            Button::new("reset-endpoint")
                                .outline()
                                .label("Сбросить к HubNeuro")
                                .on_click(move |_, window, cx| {
                                    if let Some(view) = reset_view.upgrade() {
                                        view.update(cx, |this, cx| {
                                            this.endpoint_input.update(cx, |state, cx| {
                                                state.set_value(
                                                    DEFAULT_API_BASE_URL.to_owned(),
                                                    window,
                                                    cx,
                                                );
                                            });
                                            this.sync_api_key_for_endpoint_input(
                                                DEFAULT_API_BASE_URL,
                                                window,
                                                cx,
                                            );
                                            this.set_status(
                                                "Подставлен адрес шлюза HubNeuro. Нажмите «Проверить и сохранить».",
                                                false,
                                                cx,
                                            );
                                        });
                                    }
                                }),
                        )
                    })
                    .when(show_bot_link, |this| {
                        this.child(
                            Link::new("bot-link")
                                .href(bot_url.clone())
                                .child(SharedString::from("Получить ключ у бота")),
                        )
                    }),
            )
            .when_some(self.fallback_consent_required.clone(), |this, detail| {
                let checkbox_view = view.clone();
                let confirm_view = view.clone();
                this.child(
                    v_flex()
                        .w_full()
                        .p(px(12.))
                        .gap(px(8.))
                        .rounded(px(10.))
                        .bg(theme::bg_elevated())
                        .border_1()
                        .border_color(theme::warning())
                        .child(
                            div()
                                .text_xs()
                                .font_semibold()
                                .text_color(theme::warning())
                                .child("Защищённое хранилище ОС недоступно. Сохранить ключ в локальный файл с ограниченными правами?"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_muted())
                                .child(SharedString::from(detail)),
                        )
                        .child(
                            h_flex()
                                .flex_wrap()
                                .items_center()
                                .justify_between()
                                .gap(px(10.))
                                .child(
                                    Checkbox::new("allow-plaintext-fallback-checkbox")
                                        .checked(self.allow_plaintext_fallback)
                                        .label("Понимаю риск и разрешаю сохранить ключ в локальный файл")
                                        .on_change(move |checked, _, cx| {
                                            if let Some(view) = checkbox_view.upgrade() {
                                                view.update(cx, |this, cx| {
                                                    this.allow_plaintext_fallback = *checked;
                                                    cx.notify();
                                                });
                                            }
                                        }),
                                )
                                .child(
                                    Button::new("confirm-plaintext-fallback")
                                        .outline()
                                        .label("Разрешить локальный файл")
                                        .disabled(self.validating)
                                        .on_click(move |_, _, cx| {
                                            if let Some(view) = confirm_view.upgrade() {
                                                view.update(cx, |this, cx| {
                                                    this.allow_plaintext_fallback = true;
                                                    this.validate_api_key(cx);
                                                });
                                            }
                                        }),
                                ),
                        ),
                )
            })
            .when_some(self.status.clone(), |this, status| {
                let color = if self.status_is_error {
                    theme::danger()
                } else {
                    theme::text_muted()
                };
                this.child(
                    div()
                        .px(px(10.))
                        .py(px(8.))
                        .rounded(px(8.))
                        .bg(if self.status_is_error {
                            theme::danger_soft()
                        } else {
                            theme::bg_elevated()
                        })
                        .text_xs()
                        .text_color(color)
                        .child(SharedString::from(status)),
                )
            })
            .child({
                let adv_view = view.clone();
                h_flex()
                    .w_full()
                    .pt(px(12.))
                    .border_t_1()
                    .border_color(theme::border_subtle())
                    .items_center()
                    .justify_between()
                    .gap(px(12.))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(theme::text_primary())
                                    .child("Режим для опытных"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_dim())
                                    .child("Показывать эффективность кэша и статистику входных токенов."),
                            ),
                    )
                    .child(
                        Switch::new("advanced-mode-switch")
                            .checked(self.config.advanced_mode)
                            .accessibility_label("Режим для опытных")
                            .on_change(move |checked, _, cx| {
                                if let Some(view) = adv_view.upgrade() {
                                    view.update(cx, |this, cx| {
                                        this.persist_advanced_mode(*checked, cx);
                                    });
                                }
                            }),
                    )
            })
            .child({
                let copy_diag_view = view.clone();
                h_flex()
                    .w_full()
                    .pt(px(10.))
                    .border_t_1()
                    .border_color(theme::border_subtle())
                    .items_center()
                    .justify_between()
                    .gap(px(12.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(theme::text_dim())
                            .child(SharedString::from(format!("Лог диагностики: {log_label}"))),
                    )
                    .child(
                        Button::new("copy-support-diagnostics")
                            .outline()
                            .icon(IconName::Copy)
                            .label(if self.copy_diagnostics_busy {
                                "Собираю отчёт…"
                            } else {
                                "Скопировать диагностику (без ключа)"
                            })
                            .disabled(self.copy_diagnostics_busy)
                            .on_click(move |_, _, cx| {
                                if let Some(view) = copy_diag_view.upgrade() {
                                    view.update(cx, |this, cx| {
                                        this.copy_support_diagnostics(cx);
                                    });
                                }
                            }),
                    )
            })
    }
    fn open_in_studio(
        &mut self,
        tab: StudioTab,
        draft: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.studio.tab = tab;
        self.active_view = ActiveView::Studio;
        let trimmed = draft.trim().to_owned();
        if !trimmed.is_empty() {
            match tab {
                StudioTab::Photo => {
                    self.studio_photo_prompt
                        .update(cx, |s, cx| s.set_value(trimmed, window, cx));
                }
                StudioTab::Speech => {
                    self.studio_speech_text
                        .update(cx, |s, cx| s.set_value(trimmed, window, cx));
                }
                StudioTab::Storyboard => {
                    self.studio_project_title
                        .update(cx, |s, cx| s.set_value(trimmed, window, cx));
                }
                StudioTab::Edit => {}
            }
        }
        self.refresh_media_state(cx);
        cx.notify();
    }

    fn refresh_media_state(&mut self, cx: &mut Context<Self>) {
        let tx = self.event_tx.clone();
        let scope = MediaClientConfig::from_app_config(&self.config).scope_key();
        let active_pid = self.studio.active_project.as_ref().map(|b| b.project.id);
        std::thread::spawn(move || {
            let now = now_unix_secs();
            let ffmpeg = detect_ffmpeg(None);
            let media_root = default_media_root();
            let storage = match Storage::open_default() {
                Ok(s) => s,
                Err(err) => {
                    let _ = tx.send(BackendEvent::MediaStateLoaded {
                        media_root,
                        quota: None,
                        ffmpeg,
                        recent_images: Vec::new(),
                        recent_speech: Vec::new(),
                        projects: Vec::new(),
                        active_project: None,
                        error: Some(format!("Не удалось открыть хранилище медиа: {err}")),
                    });
                    return;
                }
            };
            let quota = MediaQuotaTracker::snapshot(&storage, &scope, now).ok();
            let recent_images =
                list_recent_assets(&storage, Some(MediaKind::Image), 20).unwrap_or_default();
            let recent_speech =
                list_recent_assets(&storage, Some(MediaKind::Speech), 20).unwrap_or_default();
            let projects = list_projects(&storage).unwrap_or_default();
            let active_project = active_pid
                .and_then(|pid| get_project_with_scenes(&storage, pid).ok().flatten())
                .or_else(|| {
                    projects
                        .first()
                        .and_then(|p| get_project_with_scenes(&storage, p.id).ok().flatten())
                });
            let _ = tx.send(BackendEvent::MediaStateLoaded {
                media_root,
                quota,
                ffmpeg,
                recent_images,
                recent_speech,
                projects,
                active_project,
                error: None,
            });
        });
        let _ = cx;
    }

    fn studio_improve_prompt(&mut self, cx: &mut Context<Self>) {
        if self.studio.improving_prompt || self.studio.busy {
            return;
        }
        let draft = self.studio_photo_prompt.read(cx).value().trim().to_owned();
        if draft.is_empty() {
            self.studio.status = Some("Сначала опишите идею картинки.".to_owned());
            self.studio.status_is_error = true;
            cx.notify();
            return;
        }
        if !self.config.has_api_key() {
            self.studio.status = Some("Сначала укажите API-ключ в Настройках.".to_owned());
            self.studio.status_is_error = true;
            cx.notify();
            return;
        }

        let is_hubneuro = is_hubneuro_default_endpoint(&self.config.api_base_url);
        let raw_model = self.model_input.read(cx).value().trim().to_owned();
        let model = select_default_model_for_endpoint(&raw_model, &self.models, is_hubneuro);
        if model.is_empty() {
            self.studio.status = Some(
                "Сначала выберите модель в чате или проверьте список моделей в Настройках."
                    .to_owned(),
            );
            self.studio.status_is_error = true;
            cx.notify();
            return;
        }

        self.studio.improving_prompt = true;
        self.studio_improve_model = model.clone();
        self.studio.status = Some(format!("Улучшаю описание через {model}…"));
        self.studio.status_is_error = false;
        cx.notify();

        let config = self.config.clone();
        let tx = self.event_tx.clone();
        self.runtime.spawn(async move {
            let result: Result<String, String> = async {
                let client = GatewayClient::from_config(&config)
                    .map_err(|err| format_gateway_error(&err, None))?;
                let req = ChatRequest::new(
                    model,
                    vec![
                        ChatMessage::system(IMPROVE_IMAGE_PROMPT_SYSTEM),
                        ChatMessage::user(draft),
                    ],
                )
                .with_max_tokens(260);
                let mut stream = client
                    .stream_chat(&req)
                    .await
                    .map_err(|err| format_gateway_error(&err, None))?;
                let mut text = String::new();
                while let Some(item) = next_chat_event(&mut stream).await {
                    match item {
                        Ok(ChatEvent::Delta(chunk)) => text.push_str(&chunk),
                        Ok(ChatEvent::Done) => break,
                        Err(err) => return Err(format_gateway_error(&err, None)),
                        _ => {}
                    }
                }
                let cleaned = sanitize_improved_prompt(&text);
                if cleaned.is_empty() {
                    Err("Модель вернула пустое описание.".to_owned())
                } else {
                    Ok(cleaned)
                }
            }
            .await;
            let _ = tx.send(BackendEvent::MediaPromptImproved { result });
        });
    }

    fn studio_generate_image(&mut self, cx: &mut Context<Self>) {
        if self.studio.busy {
            return;
        }
        let prompt = self.studio_photo_prompt.read(cx).value().trim().to_owned();
        if prompt.is_empty() {
            self.studio.status = Some("Введите описание картинки.".to_owned());
            self.studio.status_is_error = true;
            cx.notify();
            return;
        }
        if !self.config.has_api_key() {
            self.studio.status = Some("Сначала укажите API-ключ в Настройках.".to_owned());
            self.studio.status_is_error = true;
            cx.notify();
            return;
        }

        let size = self.studio.selected_size;
        let client_cfg = MediaClientConfig::from_app_config(&self.config);
        let scope = client_cfg.scope_key();
        let tx = self.event_tx.clone();
        self.studio.busy = true;
        self.studio.status = Some(
            if is_hubneuro_default_endpoint(&self.config.api_base_url) {
                "Создаю фото (0 кр.)…"
            } else {
                "Создаю фото через выбранный сервер…"
            }
            .to_owned(),
        );
        self.studio.status_is_error = false;
        cx.notify();

        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = tx.send(BackendEvent::MediaTaskDone {
                        status: Err(format!("Не удалось запустить задачу: {err}")),
                        quota: None,
                        recent_images: None,
                        recent_speech: None,
                        projects: None,
                        active_project: None,
                        export_dir: None,
                        render_path: None,
                    });
                    return;
                }
            };
            rt.block_on(async move {
                let now = now_unix_secs();
                let storage = match Storage::open_default() {
                    Ok(s) => s,
                    Err(err) => {
                        send_media_error(&tx, format!("Ошибка хранилища: {err}"));
                        return;
                    }
                };
                let media_root = match default_media_root() {
                    Some(r) => r,
                    None => {
                        send_media_error(
                            &tx,
                            "Не удалось определить каталог для сохранения медиа.".to_owned(),
                        );
                        return;
                    }
                };
                let res = generate_image(&client_cfg, &storage, &media_root, &scope, &prompt, size, now)
                    .await;
                let now_after = now_unix_secs();
                let quota = MediaQuotaTracker::snapshot(&storage, &scope, now_after).ok();
                let recent_images =
                    list_recent_assets(&storage, Some(MediaKind::Image), 20).ok();
                let status = match res {
                    Ok(asset) => Ok(format!("Фото сохранено: {}", asset.relative_path)),
                    Err(err) => Err(err.user_message_ru()),
                };
                let _ = tx.send(BackendEvent::MediaTaskDone {
                    status,
                    quota,
                    recent_images,
                    recent_speech: None,
                    projects: None,
                    active_project: None,
                    export_dir: None,
                    render_path: None,
                });
            });
        });
    }

    fn studio_generate_speech(&mut self, cx: &mut Context<Self>) {
        if self.studio.busy {
            return;
        }
        let text = self.studio_speech_text.read(cx).value().trim().to_owned();
        if text.is_empty() {
            self.studio.status = Some("Введите текст для озвучки.".to_owned());
            self.studio.status_is_error = true;
            cx.notify();
            return;
        }
        if !self.config.has_api_key() {
            self.studio.status = Some("Сначала укажите API-ключ в Настройках.".to_owned());
            self.studio.status_is_error = true;
            cx.notify();
            return;
        }

        let voice = self.studio.selected_voice;
        let client_cfg = MediaClientConfig::from_app_config(&self.config);
        let scope = client_cfg.scope_key();
        let tx = self.event_tx.clone();
        self.studio.busy = true;
        self.studio.status = Some(
            if is_hubneuro_default_endpoint(&self.config.api_base_url) {
                "Озвучиваю текст (0 кр.)…"
            } else {
                "Озвучиваю текст через выбранный сервер…"
            }
            .to_owned(),
        );
        self.studio.status_is_error = false;
        cx.notify();

        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    send_media_error(&tx, format!("Не удалось запустить задачу: {err}"));
                    return;
                }
            };
            rt.block_on(async move {
                let now = now_unix_secs();
                let storage = match Storage::open_default() {
                    Ok(s) => s,
                    Err(err) => {
                        send_media_error(&tx, format!("Ошибка хранилища: {err}"));
                        return;
                    }
                };
                let media_root = match default_media_root() {
                    Some(r) => r,
                    None => {
                        send_media_error(
                            &tx,
                            "Не удалось определить каталог для сохранения медиа.".to_owned(),
                        );
                        return;
                    }
                };
                let res = generate_speech_chunks_resumable(
                    &client_cfg,
                    &storage,
                    &media_root,
                    &scope,
                    &text,
                    voice,
                    None,
                    None,
                    &[2, 5, 12],
                    now,
                )
                .await;
                let now_after = now_unix_secs();
                let quota = MediaQuotaTracker::snapshot(&storage, &scope, now_after).ok();
                let recent_speech =
                    list_recent_assets(&storage, Some(MediaKind::Speech), 20).ok();
                let status = match res {
                    Ok(assets) => Ok(format!(
                        "Готово аудиофайлов: {} ({})",
                        assets.len(),
                        assets
                            .first()
                            .map(|a| a.relative_path.as_str())
                            .unwrap_or("")
                    )),
                    Err(err) => Err(err.user_message_ru()),
                };
                let _ = tx.send(BackendEvent::MediaTaskDone {
                    status,
                    quota,
                    recent_images: None,
                    recent_speech,
                    projects: None,
                    active_project: None,
                    export_dir: None,
                    render_path: None,
                });
            });
        });
    }

    fn studio_sync_scene_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let idx = self.studio.editing_scene_idx;
        let (prompt, narration) = if let Some(bundle) = self.studio.active_project.as_ref() {
            bundle
                .scenes
                .get(idx)
                .map(|s| (s.prompt.clone(), s.narration.clone()))
                .unwrap_or_default()
        } else {
            self.studio
                .draft_scenes
                .get(idx)
                .map(|s| (s.prompt.clone(), s.narration.clone()))
                .unwrap_or_default()
        };
        self.studio_scene_prompt
            .update(cx, |s, cx| s.set_value(prompt, window, cx));
        self.studio_scene_narration
            .update(cx, |s, cx| s.set_value(narration, window, cx));
    }

    fn studio_create_project(&mut self, cx: &mut Context<Self>) {
        if self.studio.busy {
            return;
        }
        let raw_title = self.studio_project_title.read(cx).value().trim().to_owned();
        let title = if raw_title.is_empty() {
            "Новый ролик".to_owned()
        } else {
            raw_title
        };
        let aspect = self.studio.selected_aspect;
        let voice = self.studio.selected_voice;
        let mut scenes = self.studio.draft_scenes.clone();
        for scene in &mut scenes {
            scene.voice = voice;
        }
        let scope = MediaClientConfig::from_app_config(&self.config).scope_key();
        let tx = self.event_tx.clone();
        self.studio.busy = true;
        self.studio.status = Some("Создаю проект ролика…".to_owned());
        self.studio.status_is_error = false;
        cx.notify();

        std::thread::spawn(move || {
            let now = now_unix_secs();
            let storage = match Storage::open_default() {
                Ok(s) => s,
                Err(err) => {
                    send_media_error(&tx, format!("Ошибка хранилища: {err}"));
                    return;
                }
            };
            match create_storyboard_project(&storage, &title, aspect, 30, &scenes, now) {
                Ok(bundle) => {
                    let projects = list_projects(&storage).ok();
                    let quota = MediaQuotaTracker::snapshot(&storage, &scope, now).ok();
                    let _ = tx.send(BackendEvent::MediaTaskDone {
                        status: Ok(format!(
                            "Проект «{}» создан ({} сцен).",
                            bundle.project.title,
                            bundle.scenes.len()
                        )),
                        quota,
                        recent_images: None,
                        recent_speech: None,
                        projects,
                        active_project: Some(bundle),
                        export_dir: None,
                        render_path: None,
                    });
                }
                Err(err) => send_media_error(&tx, err.user_message_ru()),
            }
        });
    }

    fn studio_select_project(&mut self, project_id: i64, _cx: &mut Context<Self>) {
        if self.studio.busy {
            return;
        }
        let tx = self.event_tx.clone();
        self.studio.editing_scene_idx = 0;
        self.studio.last_export_dir = None;
        self.studio.last_render_path = None;
        std::thread::spawn(move || {
            let storage = match Storage::open_default() {
                Ok(s) => s,
                Err(err) => {
                    send_media_error(&tx, format!("Ошибка хранилища: {err}"));
                    return;
                }
            };
            match get_project_with_scenes(&storage, project_id) {
                Ok(Some(bundle)) => {
                    let _ = tx.send(BackendEvent::MediaTaskDone {
                        status: Ok(format!("Открыт проект «{}».", bundle.project.title)),
                        quota: None,
                        recent_images: None,
                        recent_speech: None,
                        projects: None,
                        active_project: Some(bundle),
                        export_dir: None,
                        render_path: None,
                    });
                }
                Ok(None) => send_media_error(&tx, "Проект не найден.".to_owned()),
                Err(err) => send_media_error(&tx, err.user_message_ru()),
            }
        });
    }

    fn studio_save_scene(&mut self, cx: &mut Context<Self>) {
        let prompt = self.studio_scene_prompt.read(cx).value().trim().to_owned();
        let narration = self
            .studio_scene_narration
            .read(cx)
            .value()
            .trim()
            .to_owned();
        let idx = self.studio.editing_scene_idx;
        let voice = self.studio.selected_voice;

        if let Some(bundle) = self.studio.active_project.as_ref() {
            let Some(scene) = bundle.scenes.get(idx) else {
                return;
            };
            let scene_id = scene.id;
            let project_id = bundle.project.id;
            let duration_ms = scene.duration_ms;
            let tx = self.event_tx.clone();
            self.studio.busy = true;
            cx.notify();
            std::thread::spawn(move || {
                let now = now_unix_secs();
                let storage = match Storage::open_default() {
                    Ok(s) => s,
                    Err(err) => {
                        send_media_error(&tx, format!("Ошибка хранилища: {err}"));
                        return;
                    }
                };
                match update_scene(&storage, scene_id, &prompt, &narration, voice, duration_ms, now)
                {
                    Ok(_) => {
                        let reloaded = get_project_with_scenes(&storage, project_id)
                            .ok()
                            .flatten();
                        let _ = tx.send(BackendEvent::MediaTaskDone {
                            status: Ok(format!("Сцена {} сохранена.", idx + 1)),
                            quota: None,
                            recent_images: None,
                            recent_speech: None,
                            projects: None,
                            active_project: reloaded,
                            export_dir: None,
                            render_path: None,
                        });
                    }
                    Err(err) => send_media_error(&tx, err.user_message_ru()),
                }
            });
        } else if let Some(draft) = self.studio.draft_scenes.get_mut(idx) {
            draft.prompt = prompt;
            draft.narration = narration;
            draft.voice = voice;
            self.studio.status = Some(format!("Черновик сцены {} обновлён.", idx + 1));
            self.studio.status_is_error = false;
            cx.notify();
        }
    }

    fn studio_generate_missing_scenes(&mut self, cx: &mut Context<Self>) {
        if self.studio.busy {
            return;
        }
        let Some(bundle) = self.studio.active_project.clone() else {
            return;
        };
        if !self.config.has_api_key() {
            self.studio.status = Some("Сначала укажите API-ключ в Настройках.".to_owned());
            self.studio.status_is_error = true;
            cx.notify();
            return;
        }

        let client_cfg = MediaClientConfig::from_app_config(&self.config);
        let scope = client_cfg.scope_key();
        let img_size = bundle.project.aspect.default_image_size();
        let project_id = bundle.project.id;
        let tx = self.event_tx.clone();
        self.studio.busy = true;
        self.studio.status = Some(
            if is_hubneuro_default_endpoint(&self.config.api_base_url) {
                "Генерирую недостающие сцены (0 кр.)…"
            } else {
                "Генерирую недостающие сцены через выбранный сервер…"
            }
            .to_owned(),
        );
        self.studio.status_is_error = false;
        cx.notify();

        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    send_media_error(&tx, format!("Не удалось запустить задачу: {err}"));
                    return;
                }
            };
            rt.block_on(async move {
                let storage = match Storage::open_default() {
                    Ok(s) => s,
                    Err(err) => {
                        send_media_error(&tx, format!("Ошибка хранилища: {err}"));
                        return;
                    }
                };
                let media_root = match default_media_root() {
                    Some(r) => r,
                    None => {
                        send_media_error(
                            &tx,
                            "Не удалось определить каталог для сохранения медиа.".to_owned(),
                        );
                        return;
                    }
                };
                let mut generated = 0u32;
                let mut stop_msg: Option<String> = None;

                for scene in &bundle.scenes {
                    if scene.image_asset_id.is_none() && !scene.prompt.trim().is_empty() {
                        match generate_image(
                            &client_cfg,
                            &storage,
                            &media_root,
                            &scope,
                            &scene.prompt,
                            img_size,
                            now_unix_secs(),
                        )
                        .await
                        {
                            Ok(asset) => {
                                let _ = set_scene_image(
                                    &storage,
                                    scene.id,
                                    asset.id,
                                    now_unix_secs(),
                                );
                                generated += 1;
                            }
                            Err(err) => {
                                stop_msg = Some(err.user_message_ru());
                                break;
                            }
                        }
                    }
                    if scene.audio_asset_id.is_none() && !scene.narration.trim().is_empty() {
                        match generate_speech_chunks_resumable(
                            &client_cfg,
                            &storage,
                            &media_root,
                            &scope,
                            &scene.narration,
                            scene.voice,
                            Some(project_id),
                            Some(scene.id),
                            &[2, 5, 12],
                            now_unix_secs(),
                        )
                        .await
                        {
                            Ok(assets) => {
                                if let Some(first) = assets.first() {
                                    let _ = set_scene_audio(
                                        &storage,
                                        scene.id,
                                        first.id,
                                        first.duration_ms,
                                        now_unix_secs(),
                                    );
                                    generated += 1;
                                }
                            }
                            Err(err) => {
                                stop_msg = Some(err.user_message_ru());
                                break;
                            }
                        }
                    }
                }

                let now_after = now_unix_secs();
                let quota = MediaQuotaTracker::snapshot(&storage, &scope, now_after).ok();
                let active_project = get_project_with_scenes(&storage, project_id)
                    .ok()
                    .flatten();
                let recent_images =
                    list_recent_assets(&storage, Some(MediaKind::Image), 20).ok();
                let recent_speech =
                    list_recent_assets(&storage, Some(MediaKind::Speech), 20).ok();
                let status = match stop_msg {
                    Some(err) => Err(format!("Создано элементов: {generated}. Пауза: {err}")),
                    None => Ok(format!("Готово! Сгенерировано элементов: {generated}.")),
                };
                let _ = tx.send(BackendEvent::MediaTaskDone {
                    status,
                    quota,
                    recent_images,
                    recent_speech,
                    projects: None,
                    active_project,
                    export_dir: None,
                    render_path: None,
                });
            });
        });
    }

    fn studio_regenerate_scene_slot(
        &mut self,
        scene_id: i64,
        is_image: bool,
        cx: &mut Context<Self>,
    ) {
        if self.studio.busy {
            return;
        }
        let Some(project_id) = self.studio.active_project.as_ref().map(|b| b.project.id) else {
            return;
        };
        let tx = self.event_tx.clone();
        self.studio.busy = true;
        cx.notify();
        std::thread::spawn(move || {
            let now = now_unix_secs();
            let storage = match Storage::open_default() {
                Ok(s) => s,
                Err(err) => {
                    send_media_error(&tx, format!("Ошибка хранилища: {err}"));
                    return;
                }
            };
            let res = if is_image {
                invalidate_scene_image(&storage, scene_id, now)
            } else {
                invalidate_scene_audio(&storage, scene_id, now)
            };
            match res {
                Ok(scene) => {
                    let reloaded = get_project_with_scenes(&storage, project_id)
                        .ok()
                        .flatten();
                    let label = if is_image { "фото" } else { "озвучка" };
                    let _ = tx.send(BackendEvent::MediaTaskDone {
                        status: Ok(format!(
                            "Сцена {}: старое {label} сброшено. Нажмите «Сгенерировать недостающие сцены».",
                            scene.position + 1
                        )),
                        quota: None,
                        recent_images: None,
                        recent_speech: None,
                        projects: None,
                        active_project: reloaded,
                        export_dir: None,
                        render_path: None,
                    });
                }
                Err(err) => send_media_error(&tx, err.user_message_ru()),
            }
        });
    }

    fn studio_render_mp4(&mut self, cx: &mut Context<Self>) {
        if self.studio.busy {
            return;
        }
        let Some(bundle) = self.studio.active_project.clone() else {
            return;
        };
        let Some(ffmpeg) = self.studio.ffmpeg_info.clone() else {
            self.studio.status = Some(
                "FFmpeg не найден. Используйте «Экспортировать комплект».".to_owned(),
            );
            self.studio.status_is_error = true;
            cx.notify();
            return;
        };
        let tx = self.event_tx.clone();
        self.studio.busy = true;
        self.studio.status = Some("Собираю MP4 через FFmpeg…".to_owned());
        self.studio.status_is_error = false;
        cx.notify();

        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    send_media_error(&tx, format!("Не удалось запустить задачу: {err}"));
                    return;
                }
            };
            rt.block_on(async move {
                let storage = match Storage::open_default() {
                    Ok(s) => s,
                    Err(err) => {
                        send_media_error(&tx, format!("Ошибка хранилища: {err}"));
                        return;
                    }
                };
                let media_root = match default_media_root() {
                    Some(r) => r,
                    None => {
                        send_media_error(
                            &tx,
                            "Не удалось определить каталог для сохранения медиа.".to_owned(),
                        );
                        return;
                    }
                };
                let mut images = Vec::new();
                let mut audios = Vec::new();
                let mut durations = Vec::new();
                for scene in &bundle.scenes {
                    let Some(img_id) = scene.image_asset_id else {
                        send_media_error(
                            &tx,
                            format!("У сцены {} ещё нет фото.", scene.position + 1),
                        );
                        return;
                    };
                    let Ok(Some(img_asset)) = get_asset(&storage, img_id) else {
                        send_media_error(&tx, "Файл фото не найден в хранилище.".to_owned());
                        return;
                    };
                    let Ok(img_path) = resolve_asset_path(&media_root, &img_asset)
                    else {
                        send_media_error(&tx, "Путь к фото недоступен.".to_owned());
                        return;
                    };
                    let audio_path = scene.audio_asset_id.and_then(|aid| {
                        let asset = get_asset(&storage, aid).ok()??;
                        resolve_asset_path(&media_root, &asset).ok()
                    });
                    images.push(img_path);
                    audios.push(audio_path);
                    durations.push(scene.duration_ms);
                }
                let cues = cues_from_scenes(&bundle.scenes);
                let srt = render_srt(&cues);
                let final_out = media_root
                    .join("renders")
                    .join(format!("project-{}.mp4", bundle.project.id));
                let plan = match prepare_storyboard_staging(
                    &media_root,
                    bundle.project.id,
                    bundle.project.aspect,
                    &images,
                    &audios,
                    &durations,
                    Some(&srt),
                    final_out,
                ) {
                    Ok(p) => p,
                    Err(err) => {
                        send_media_error(&tx, err.user_message_ru());
                        return;
                    }
                };
                let args = build_ffmpeg_render_args(&plan, bundle.project.fps, &durations);
                if let Err(err) = run_ffmpeg_with_cancel(
                    &ffmpeg.ffmpeg_path,
                    &plan.staging_dir,
                    &args,
                    None,
                    300,
                )
                .await
                {
                    send_media_error(&tx, err.user_message_ru());
                    return;
                }
                match finalize_render_output(&plan) {
                    Ok(out) => {
                        let _ = tx.send(BackendEvent::MediaTaskDone {
                            status: Ok(format!("Ролик MP4 готов: {}", out.display())),
                            quota: None,
                            recent_images: None,
                            recent_speech: None,
                            projects: None,
                            active_project: None,
                            export_dir: None,
                            render_path: Some(out),
                        });
                    }
                    Err(err) => send_media_error(&tx, err.user_message_ru()),
                }
            });
        });
    }

    fn studio_export_bundle(&mut self, cx: &mut Context<Self>) {
        if self.studio.busy {
            return;
        }
        let Some(project_id) = self.studio.active_project.as_ref().map(|b| b.project.id) else {
            return;
        };
        let tx = self.event_tx.clone();
        self.studio.busy = true;
        self.studio.status = Some("Экспортирую комплект (PNG, MP3, SRT)…".to_owned());
        self.studio.status_is_error = false;
        cx.notify();

        std::thread::spawn(move || {
            let storage = match Storage::open_default() {
                Ok(s) => s,
                Err(err) => {
                    send_media_error(&tx, format!("Ошибка хранилища: {err}"));
                    return;
                }
            };
            let media_root = match default_media_root() {
                Some(r) => r,
                None => {
                    send_media_error(
                        &tx,
                        "Не удалось определить каталог для сохранения медиа.".to_owned(),
                    );
                    return;
                }
            };
            let export_dir = media_root
                .join("exports")
                .join(format!("project-{project_id}"));
            match export_storyboard_bundle(&storage, &media_root, project_id, &export_dir) {
                Ok(report) => {
                    let _ = tx.send(BackendEvent::MediaTaskDone {
                        status: Ok(format!(
                            "Комплект сохранён ({} ф.): {}",
                            report.files.len(),
                            report.export_dir.display()
                        )),
                        quota: None,
                        recent_images: None,
                        recent_speech: None,
                        projects: None,
                        active_project: None,
                        export_dir: Some(report.export_dir),
                        render_path: None,
                    });
                }
                Err(err) => send_media_error(&tx, err.user_message_ru()),
            }
        });
    }

    fn studio_preview_edit(&mut self, cx: &mut Context<Self>) {
        let workspace = self.active_workspace.trim().to_owned();
        if workspace.is_empty() {
            self.studio.status = Some("Сначала выберите папку проекта слева.".to_owned());
            self.studio.status_is_error = true;
            cx.notify();
            return;
        }
        let input = self.studio_edit_input.read(cx).value().trim().to_owned();
        if input.is_empty() {
            self.studio.status = Some("Укажите путь к исходному видеофайлу.".to_owned());
            self.studio.status_is_error = true;
            cx.notify();
            return;
        }
        let arg1 = self.studio_edit_arg1.read(cx).value().to_string();
        let arg2 = self.studio_edit_arg2.read(cx).value().to_string();
        let op = match parse_edit_op(
            self.studio.edit_op_kind,
            &arg1,
            &arg2,
            self.studio.edit_crop_aspect,
        ) {
            Ok(op) => op,
            Err(msg) => {
                self.studio.status = Some(msg);
                self.studio.status_is_error = true;
                self.studio.prepared_edit = None;
                self.studio.edit_preview = None;
                cx.notify();
                return;
            }
        };
        let jail = match WorkspaceJail::new(&workspace) {
            Ok(j) => j,
            Err(err) => {
                self.studio.status = Some(format!("Папка проекта недоступна: {err}"));
                self.studio.status_is_error = true;
                cx.notify();
                return;
            }
        };
        let media_root = match default_media_root() {
            Some(r) => r,
            None => {
                self.studio.status =
                    Some("Не удалось определить каталог для сохранения медиа.".to_owned());
                self.studio.status_is_error = true;
                cx.notify();
                return;
            }
        };
        match prepare_edit_command(&jail, &media_root, &input, &op, None, None) {
            Ok(prepared) => {
                self.studio.edit_preview = Some(format!(
                    "Выходной файл: {}\nАргументы: ffmpeg {}",
                    prepared.output_path.display(),
                    prepared.args.join(" ")
                ));
                self.studio.prepared_edit = Some(prepared);
                self.studio.status = Some(
                    "План монтажа проверен. Исходный файл не изменится — нажмите «Запустить монтаж»."
                        .to_owned(),
                );
                self.studio.status_is_error = false;
            }
            Err(err) => {
                self.studio.prepared_edit = None;
                self.studio.edit_preview = None;
                self.studio.status = Some(err.user_message_ru());
                self.studio.status_is_error = true;
            }
        }
        cx.notify();
    }

    fn studio_run_edit(&mut self, cx: &mut Context<Self>) {
        if self.studio.busy {
            return;
        }
        let Some(prepared) = self.studio.prepared_edit.clone() else {
            return;
        };
        let Some(ffmpeg) = self.studio.ffmpeg_info.clone() else {
            self.studio.status = Some("FFmpeg не найден.".to_owned());
            self.studio.status_is_error = true;
            cx.notify();
            return;
        };
        let tx = self.event_tx.clone();
        self.studio.busy = true;
        self.studio.status = Some("Выполняю локальный монтаж…".to_owned());
        self.studio.status_is_error = false;
        cx.notify();

        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    send_media_error(&tx, format!("Не удалось запустить задачу: {err}"));
                    return;
                }
            };
            rt.block_on(async move {
                match run_edit_command(&ffmpeg.ffmpeg_path, &prepared, None).await {
                    Ok(out) => {
                        let _ = tx.send(BackendEvent::MediaTaskDone {
                            status: Ok(format!("Монтаж готов: {}", out.display())),
                            quota: None,
                            recent_images: None,
                            recent_speech: None,
                            projects: None,
                            active_project: None,
                            export_dir: None,
                            render_path: Some(out),
                        });
                    }
                    Err(err) => send_media_error(&tx, err.user_message_ru()),
                }
            });
        });
    }

    fn render_studio_page(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        if let Some(text) = self.pending_studio_prompt.take() {
            let input = self.studio_photo_prompt.clone();
            window.defer(cx, move |window, cx| {
                input.update(cx, |state, cx| state.set_value(text, window, cx));
            });
        }

        let view = cx.entity().downgrade();
        let has_workspace = !self.active_workspace.trim().is_empty();
        let workspace_label = folder_display_name(&self.active_workspace);
        let photo_prompt_len = self
            .studio_photo_prompt
            .read(cx)
            .value()
            .trim()
            .chars()
            .count();
        let speech_text_value = self.studio_speech_text.read(cx).value().to_string();
        let mono_font = cx.theme().mono_font_family.clone();

        let callbacks = StudioCallbacks {
            on_select_tab: Box::new({
                let view = view.clone();
                move |tab, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.studio.tab = tab;
                            this.studio.status = None;
                            cx.notify();
                        });
                    }
                }
            }),
            on_refresh: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.refresh_media_state(cx));
                    }
                }
            }),
            on_open_media_root: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            let target = this
                                .studio
                                .media_root
                                .clone()
                                .or_else(default_media_root);
                            if let Some(dir) = target
                                && let Err(err) = open_folder_in_os(&dir)
                            {
                                this.studio.status = Some(err);
                                this.studio.status_is_error = true;
                                cx.notify();
                            }
                        });
                    }
                }
            }),
            on_select_size: Box::new({
                let view = view.clone();
                move |size, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.studio.selected_size = size;
                            cx.notify();
                        });
                    }
                }
            }),
            on_select_voice: Box::new({
                let view = view.clone();
                move |voice, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.studio.selected_voice = voice;
                            cx.notify();
                        });
                    }
                }
            }),
            on_select_aspect: Box::new({
                let view = view.clone();
                move |aspect, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.studio.selected_aspect = aspect;
                            cx.notify();
                        });
                    }
                }
            }),
            on_improve_prompt: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.studio_improve_prompt(cx));
                    }
                }
            }),
            on_generate_image: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.studio_generate_image(cx));
                    }
                }
            }),
            on_generate_speech: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.studio_generate_speech(cx));
                    }
                }
            }),
            on_create_project: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.studio_create_project(cx));
                    }
                }
            }),
            on_select_project: Box::new({
                let view = view.clone();
                move |pid, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.studio_select_project(pid, cx));
                    }
                }
            }),
            on_select_scene_idx: Box::new({
                let view = view.clone();
                move |idx, window, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.studio.editing_scene_idx = idx;
                            this.studio_sync_scene_inputs(window, cx);
                            cx.notify();
                        });
                    }
                }
            }),
            on_add_scene: Box::new({
                let view = view.clone();
                move |window, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            if this.studio.draft_scenes.len() < MAX_STORYBOARD_SCENES {
                                let num = this.studio.draft_scenes.len() + 1;
                                this.studio.draft_scenes.push(NewMediaScene {
                                    prompt: format!(
                                        "Сцена {num}: чистая композиция, мягкий свет, фокус на главном объекте"
                                    ),
                                    narration: format!("Короткая фраза для сцены {num}."),
                                    voice: this.studio.selected_voice,
                                    duration_ms: 4_000,
                                });
                                this.studio.editing_scene_idx = this.studio.draft_scenes.len() - 1;
                                this.studio_sync_scene_inputs(window, cx);
                                cx.notify();
                            }
                        });
                    }
                }
            }),
            on_save_scene: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.studio_save_scene(cx));
                    }
                }
            }),
            on_generate_missing_scenes: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.studio_generate_missing_scenes(cx));
                    }
                }
            }),
            on_regenerate_scene_image: Box::new({
                let view = view.clone();
                move |sid, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.studio_regenerate_scene_slot(sid, true, cx)
                        });
                    }
                }
            }),
            on_regenerate_scene_audio: Box::new({
                let view = view.clone();
                move |sid, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.studio_regenerate_scene_slot(sid, false, cx)
                        });
                    }
                }
            }),
            on_render_mp4: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.studio_render_mp4(cx));
                    }
                }
            }),
            on_export_bundle: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.studio_export_bundle(cx));
                    }
                }
            }),
            on_select_edit_kind: Box::new({
                let view = view.clone();
                move |kind, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.studio.edit_op_kind = kind;
                            this.studio.prepared_edit = None;
                            this.studio.edit_preview = None;
                            cx.notify();
                        });
                    }
                }
            }),
            on_select_edit_crop: Box::new({
                let view = view.clone();
                move |aspect, _, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| {
                            this.studio.edit_crop_aspect = aspect;
                            this.studio.prepared_edit = None;
                            this.studio.edit_preview = None;
                            cx.notify();
                        });
                    }
                }
            }),
            on_preview_edit: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.studio_preview_edit(cx));
                    }
                }
            }),
            on_run_edit: Box::new({
                let view = view.clone();
                move |_, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.studio_run_edit(cx));
                    }
                }
            }),
            on_open_path: std::rc::Rc::new({
                let view = view.clone();
                move |path, _, cx| {
                    if let Err(err) = open_folder_in_os(&path)
                        && let Some(view) = view.upgrade()
                    {
                        view.update(cx, |this, cx| {
                            this.studio.status = Some(err);
                            this.studio.status_is_error = true;
                            cx.notify();
                        });
                    }
                }
            }),
        };

        render_studio_view(
            &self.studio,
            now_unix_secs(),
            is_hubneuro_default_endpoint(&self.config.api_base_url),
            has_workspace,
            &workspace_label,
            photo_prompt_len,
            &speech_text_value,
            &self.studio_photo_prompt,
            &self.studio_speech_text,
            &self.studio_project_title,
            &self.studio_scene_prompt,
            &self.studio_scene_narration,
            &self.studio_edit_input,
            &self.studio_edit_arg1,
            &self.studio_edit_arg2,
            mono_font,
            callbacks,
        )
    }
}

fn send_media_error(tx: &Sender<BackendEvent>, message: String) {
    let _ = tx.send(BackendEvent::MediaTaskDone {
        status: Err(message),
        quota: None,
        recent_images: None,
        recent_speech: None,
        projects: None,
        active_project: None,
        export_dir: None,
        render_path: None,
    });
}

impl Render for HubNeuroApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(key_value) = self.pending_api_key_value.take() {
            let input = self.api_key_input.clone();
            window.defer(cx, move |window, cx| {
                input.update(cx, |state, cx| state.set_value(key_value, window, cx));
            });
        }
        if let Some(model_value) = self.pending_model_value.take() {
            let input = self.model_input.clone();
            window.defer(cx, move |window, cx| {
                input.update(cx, |state, cx| state.set_value(model_value, window, cx));
            });
        }

        if !self.onboarded {
            return div()
                .size_full()
                .bg(theme::bg_canvas())
                .flex()
                .items_center()
                .justify_center()
                .p(px(24.))
                .child(self.render_settings_card(cx, true))
                .into_any_element();
        }

        let main_pane = match self.active_view {
            ActiveView::Chat => self.render_chat_view(cx).into_any_element(),
            ActiveView::Studio => self.render_studio_page(window, cx).into_any_element(),
            ActiveView::Skills => self.render_skills_view(cx).into_any_element(),
            ActiveView::Memory => self.render_memory_page(cx).into_any_element(),
            ActiveView::Usage => self.render_usage_view(cx).into_any_element(),
            ActiveView::Advanced => {
                if self.config.advanced_mode {
                    self.render_advanced_page(cx).into_any_element()
                } else {
                    self.render_chat_view(cx).into_any_element()
                }
            }
            ActiveView::Settings => div()
                .id("settings-scroll")
                .flex_1()
                .h_full()
                .min_w_0()
                .overflow_y_scroll()
                .bg(theme::bg_canvas())
                .p(px(28.))
                .child(
                    v_flex()
                        .w_full()
                        .gap(px(14.))
                        .when(!self.sidebar_open, |this| {
                            this.child(reopen_sidebar_button(cx.entity().downgrade()))
                        })
                        .child(self.render_settings_card(cx, false)),
                )
                .into_any_element(),
        };

        let key_view = cx.entity().downgrade();
        h_flex()
            .id("hubneuro-root")
            .size_full()
            .items_stretch()
            .bg(theme::bg_canvas())
            .on_key_down(move |event: &KeyDownEvent, _window, cx| {
                let Some(view) = key_view.upgrade() else {
                    return;
                };
                let key = event.keystroke.key.as_str();
                let mods = &event.keystroke.modifiers;
                if let Some(shortcut) =
                    match_app_shortcut(key, mods.control, mods.platform, mods.shift, mods.alt)
                {
                    match shortcut {
                        AppShortcut::StopGeneration => {
                            view.update(cx, |this, cx| {
                                if this.streaming {
                                    this.stop_generation(cx);
                                }
                            });
                        }
                        AppShortcut::NewChat => {
                            view.update(cx, |this, cx| this.new_chat_in(None, cx));
                        }
                        AppShortcut::ToggleSidebar => {
                            view.update(cx, |this, cx| {
                                this.sidebar_open = !this.sidebar_open;
                                cx.notify();
                            });
                        }
                        AppShortcut::OpenFolder => {
                            view.update(cx, |this, cx| this.pick_project_folder(cx));
                        }
                    }
                }
            })
            .when(self.sidebar_open, |this| this.child(self.render_sidebar(cx)))
            .child(main_pane)
            .into_any_element()
    }
}

fn reopen_sidebar_button(view: WeakEntity<HubNeuroApp>) -> impl IntoElement {
    div()
        .id("sidebar-reopen-btn")
        .w(px(28.))
        .h(px(28.))
        .rounded(px(6.))
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .hover(|s| s.bg(theme::bg_hover()))
        .on_click(move |_, _, cx| {
            if let Some(view) = view.upgrade() {
                view.update(cx, |this, cx| {
                    this.sidebar_open = true;
                    cx.notify();
                });
            }
        })
        .child(
            Icon::new(IconName::PanelLeft)
                .size(px(15.))
                .text_color(theme::text_muted()),
        )
}

fn sidebar_nav_item(
    id: &'static str,
    icon: IconName,
    label: &'static str,
    active: bool,
    disabled: bool,
    badge: Option<String>,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    h_flex()
        .id(id)
        .w_full()
        .h(px(34.))
        .px(px(10.))
        .rounded(px(8.))
        .items_center()
        .justify_between()
        .gap(px(8.))
        .when(!disabled, |s| s.cursor_pointer())
        .when(active, |s| {
            s.bg(theme::bg_elevated())
                .border_1()
                .border_color(theme::border_subtle())
        })
        .when(!active && !disabled, |s| s.hover(|h| h.bg(theme::bg_hover())))
        .when(!disabled, |s| s.on_click(on_click))
        .child(
            h_flex()
                .items_center()
                .gap(px(9.))
                .child(
                    Icon::new(icon)
                        .size(px(15.))
                        .text_color(if active {
                            theme::accent()
                        } else {
                            theme::text_muted()
                        }),
                )
                .child(
                    div()
                        .text_sm()
                        .font_medium()
                        .text_color(if active {
                            theme::text_primary()
                        } else {
                            theme::text_muted()
                        })
                        .child(label),
                ),
        )
        .when_some(badge, |this, text| {
            this.child(
                div()
                    .px(px(7.))
                    .py(px(2.))
                    .rounded(px(999.))
                    .bg(theme::accent())
                    .text_xs()
                    .font_semibold()
                    .text_color(theme::accent_text())
                    .child(SharedString::from(text)),
            )
        })
}

fn kpi_card(label: &'static str, value: usize, dot_color: gpui::Hsla) -> impl IntoElement {
    v_flex()
        .flex_1()
        .min_w(px(140.))
        .p(px(16.))
        .gap(px(8.))
        .rounded(px(12.))
        .bg(theme::bg_surface())
        .border_1()
        .border_color(theme::border_subtle())
        .child(
            div()
                .text_2xl()
                .font_semibold()
                .text_color(theme::text_primary())
                .child(SharedString::from(value.to_string())),
        )
        .child(
            h_flex()
                .items_center()
                .gap(px(6.))
                .child(div().w(px(7.)).h(px(7.)).rounded(px(4.)).bg(dot_color))
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_muted())
                        .child(label),
                ),
        )
}

fn status_pill(label: SharedString, dot: Option<gpui::Hsla>) -> impl IntoElement {
    h_flex()
        .px(px(10.))
        .py(px(4.))
        .rounded(px(999.))
        .bg(theme::bg_surface())
        .border_1()
        .border_color(theme::border_subtle())
        .items_center()
        .gap(px(6.))
        .when_some(dot, |this, color| {
            this.child(div().w(px(6.)).h(px(6.)).rounded(px(999.)).bg(color))
        })
        .child(
            div()
                .text_xs()
                .text_color(theme::text_muted())
                .child(label),
        )
}

#[allow(clippy::too_many_arguments)]
fn quota_dashboard_card(
    bar_id: &'static str,
    title: &'static str,
    subtitle: &'static str,
    headline: String,
    pct: f32,
    color: gpui::Hsla,
    show_bar: bool,
    left_foot: String,
    right_foot: String,
) -> impl IntoElement {
    v_flex()
        .flex_1()
        .min_w_0()
        .p(px(18.))
        .gap(px(12.))
        .rounded(px(14.))
        .bg(theme::bg_surface())
        .border_1()
        .border_color(theme::border_subtle())
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .child(
                    v_flex()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_sm()
                                .font_semibold()
                                .text_color(theme::text_primary())
                                .child(title),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_muted())
                                .child(subtitle),
                        ),
                )
                .child(
                    div()
                        .text_2xl()
                        .font_semibold()
                        .text_color(color)
                        .child(SharedString::from(headline)),
                ),
        )
        .when(show_bar, |this| {
            this.child(
                div()
                    .w_full()
                    .h(px(8.))
                    .rounded(px(999.))
                    .bg(theme::bg_elevated())
                    .overflow_hidden()
                    .child(
                        Progress::new(bar_id)
                            .value(pct)
                            .color(color)
                            .w_full()
                            .h_full(),
                    ),
            )
        })
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .text_xs()
                .text_color(theme::text_dim())
                .child(SharedString::from(left_foot))
                .child(SharedString::from(right_foot)),
        )
}

fn spawn_event_pump(cx: &mut Context<HubNeuroApp>, receiver: Receiver<BackendEvent>) {
    cx.spawn(async move |this: WeakEntity<HubNeuroApp>, cx| {
        let mut last_tick = Instant::now();
        let mut last_quota = Instant::now();
        loop {
            cx.background_executor().timer(POLL_INTERVAL).await;
            let events: Vec<BackendEvent> = receiver.try_iter().collect();
            let tick_due = last_tick.elapsed() >= TIMER_TICK;
            let quota_due = last_quota.elapsed() >= QUOTA_REFRESH_TICK;
            if tick_due {
                last_tick = Instant::now();
            }
            if quota_due {
                last_quota = Instant::now();
            }
            if events.is_empty() && !tick_due && !quota_due {
                continue;
            }
            if this
                .update(cx, |app, cx| {
                    let mut changed = !events.is_empty();
                    for event in events {
                        match event {
                            BackendEvent::SupportDiagnosticsReady(report) => {
                                app.copy_diagnostics_busy = false;
                                cx.write_to_clipboard(ClipboardItem::new_string(report));
                                app.status = Some(
                                    "Диагностика скопирована (без ключей и паролей). Можно отправить в чат поддержки."
                                        .to_owned(),
                                );
                                app.status_is_error = false;
                            }
                            BackendEvent::ModelsChecked {
                                config,
                                result,
                                saved,
                                key_storage,
                            } => {
                                let current_model =
                                    app.model_input.read(cx).value().trim().to_owned();
                                app.apply_models_checked(
                                    &current_model,
                                    config,
                                    result,
                                    saved,
                                    key_storage,
                                );
                            }
                            other => app.apply_event(other),
                        }
                    }
                    if tick_due {
                        let now = now_unix_secs();
                        let media_ticking = app.active_view == ActiveView::Studio
                            && (app.studio.image_cooldown_left(now) > 0
                                || app.studio.tts_cooldown_left(now) > 0);
                        if app.retry_until.is_some() || app.streaming || media_ticking {
                            if app.retry_until.is_some() {
                                app.tick_retry_timer();
                            }
                            changed = true;
                        }
                    }
                    if quota_due || app.quota_dirty {
                        app.quota_dirty = false;
                        app.refresh_usage_windows();
                        app.refresh_quota(cx);
                        changed = true;
                    }
                    if changed {
                        cx.notify();
                    }
                })
                .is_err()
            {
                break;
            }
        }
    })
    .detach();
}

fn run_agent_turn_worker(turn: WorkerTurn) {
    let WorkerTurn {
        config,
        session_id,
        prompt,
        workspace,
        profile,
        user_mode,
        budget,
        quota,
        is_hubneuro,
        model,
        mut grants,
        force_write_tools,
        forced_skill_id,
        external_manifest,
        cancellation,
        sender,
    } = turn;

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            send_turn_finished(
                &sender,
                session_id,
                grants,
                TurnOutcome::SetupFailed(format!(
                    "Не удалось запустить фоновую задачу: {err}"
                )),
            );
            return;
        }
    };
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async move {
        let storage = match Storage::open_default() {
            Ok(storage) => storage,
            Err(err) => {
                send_turn_finished(
                    &sender,
                    session_id,
                    grants,
                    TurnOutcome::SetupFailed(format!("Не удалось открыть историю: {err}")),
                );
                return;
            }
        };
        let jail = match workspace {
            Some(ref path) => match WorkspaceJail::new(path) {
                Ok(jail) => Some(jail),
                Err(err) => {
                    send_turn_finished(
                        &sender,
                        session_id,
                        grants,
                        TurnOutcome::SetupFailed(format!("Папка проекта недоступна: {err}")),
                    );
                    return;
                }
            },
            None => None,
        };

        if let Some(manifest) = external_manifest {
            let outcome = run_external_runtime_turn(
                &config,
                &storage,
                jail.as_ref(),
                workspace.as_deref(),
                session_id,
                &prompt,
                budget,
                &manifest,
                &cancellation,
                &sender,
            )
            .await;
            send_turn_finished(&sender, session_id, grants, outcome);
            return;
        }

        let client = match GatewayClient::from_config(&config) {
            Ok(client) => client,
            Err(err) => {
                send_turn_finished(&sender, session_id, grants, TurnOutcome::Failed(err));
                return;
            }
        };

        let (events_tx, events_rx) = tokio::sync::mpsc::channel::<AgentEvent>(64);
        let forward = spawn_event_forwarder(events_rx, sender.clone());

        let result = {
            let ctx = AgentContext {
                client: &client,
                storage: &storage,
                jail: jail.as_ref(),
                session_id,
                profile,
                model: &model,
                grants: &mut grants,
                cancellation: Some(cancellation),
            };
            let options = TurnOptions {
                budget,
                user_mode,
                quota,
                is_hubneuro,
                auto_memory_enabled: config.auto_memory_enabled,
                verify_after_edits: true,
                force_write_tools,
                forced_skill_id,
            };
            run_agent_turn_with_options(ctx, &prompt, options, events_tx).await
        };
        let (captured, _) = forward.await.ok().unwrap_or((None, String::new()));
        let outcome = match captured {
            Some(outcome) => outcome,
            None => match result {
                Ok(()) => TurnOutcome::Done {
                    checkpoint_ids: Vec::new(),
                    stop_reason: TurnStopReason::EndTurn,
                    assistant_message_id: None,
                },
                Err(err) => TurnOutcome::Failed(err),
            },
        };
        send_turn_finished(&sender, session_id, grants, outcome);
    });
}

fn spawn_event_forwarder(
    mut events_rx: tokio::sync::mpsc::Receiver<AgentEvent>,
    ui_tx: Sender<BackendEvent>,
) -> tokio::task::JoinHandle<(Option<TurnOutcome>, String)> {
    tokio::task::spawn_local(async move {
        let mut terminal: Option<TurnOutcome> = None;
        let mut collected_text = String::new();
        while let Some(event) = events_rx.recv().await {
            match event {
                AgentEvent::QuotaHeaders(headers) => {
                    if ui_tx.send(BackendEvent::QuotaHeaders(headers)).is_err() {
                        break;
                    }
                }
                AgentEvent::ResponseModel(model) => {
                    if ui_tx.send(BackendEvent::ResponseModel(model)).is_err() {
                        break;
                    }
                }
                AgentEvent::PolicyAdjusted {
                    zone,
                    effective_model,
                    message,
                } => {
                    if ui_tx
                        .send(BackendEvent::PolicyAdjusted {
                            zone,
                            effective_model,
                            message,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                AgentEvent::TextDelta(text) => {
                    collected_text.push_str(&text);
                    if ui_tx.send(BackendEvent::Delta(text)).is_err() {
                        break;
                    }
                }
                AgentEvent::ToolCallStarted {
                    step_id,
                    tool_name,
                    kind,
                    target,
                    ..
                } => {
                    let action = tool_action_label(&tool_name, kind);
                    let clean_target = redact_secrets(target.trim());
                    let short_target: String = clean_target.chars().take(56).collect();
                    let label = if short_target.is_empty() {
                        action.to_owned()
                    } else if clean_target.chars().count() > 56 {
                        format!("{action}: {short_target}…")
                    } else {
                        format!("{action}: {short_target}")
                    };
                    if ui_tx
                        .send(BackendEvent::ToolActivity {
                            step_id,
                            tool_name,
                            label,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                AgentEvent::ApprovalRequired {
                    call_id,
                    tool_name,
                    request,
                    reply,
                    ..
                } => {
                    if ui_tx
                        .send(BackendEvent::ApprovalRequired {
                            call_id,
                            tool_name,
                            request,
                            reply,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                AgentEvent::ToolCompleted {
                    step_id,
                    tool_name,
                    status,
                    ..
                } => {
                    if ui_tx
                        .send(BackendEvent::ToolDone {
                            step_id,
                            tool_name,
                            denied: matches!(
                                status,
                                ToolExecutionStatus::Denied | ToolExecutionStatus::Failed
                            ),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                AgentEvent::PlanUpdated { entries } => {
                    if ui_tx.send(BackendEvent::PlanUpdated(entries)).is_err() {
                        break;
                    }
                }
                AgentEvent::TaskStatusChanged {
                    phase,
                    status,
                    change_set_id,
                    summary,
                    verification_cmd,
                } => {
                    if ui_tx
                        .send(BackendEvent::TaskStatusChanged {
                            phase,
                            status,
                            change_set_id,
                            summary,
                            verification_cmd,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                AgentEvent::Usage(usage) => {
                    if ui_tx.send(BackendEvent::Usage(usage)).is_err() {
                        break;
                    }
                }
                AgentEvent::BudgetReached {
                    used_tokens,
                    limit_tokens,
                    checkpoint_ids,
                } => {
                    terminal = Some(TurnOutcome::BudgetReached {
                        used_tokens,
                        limit_tokens,
                        checkpoint_ids,
                    });
                }
                AgentEvent::ToolDenied {
                    step_id,
                    tool_name,
                    reason,
                    ..
                } => {
                    let _ = ui_tx.send(BackendEvent::ToolDone {
                        step_id,
                        tool_name,
                        denied: true,
                    });
                    if ui_tx.send(BackendEvent::ToolDenied(reason)).is_err() {
                        break;
                    }
                }
                AgentEvent::Done {
                    checkpoint_ids,
                    stop_reason,
                    assistant_message_id,
                    ..
                } => {
                    terminal = Some(TurnOutcome::Done {
                        checkpoint_ids,
                        stop_reason,
                        assistant_message_id,
                    });
                }
                AgentEvent::Error(err) => {
                    terminal = Some(TurnOutcome::Failed(err));
                }
                AgentEvent::Cancelled => {
                    terminal = Some(TurnOutcome::Cancelled);
                }
            }
        }
        (terminal, collected_text)
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_external_runtime_turn(
    config: &AppConfig,
    storage: &Storage,
    jail: Option<&WorkspaceJail>,
    workspace: Option<&std::path::Path>,
    session_id: i64,
    prompt: &str,
    budget: TokenBudget,
    manifest: &RuntimeManifest,
    cancellation: &Cancellation,
    sender: &Sender<BackendEvent>,
) -> TurnOutcome {
    let verified = match ConsentStore::verify_before_spawn(storage, config.advanced_mode, manifest) {
        Ok(verified) => verified,
        Err(err) => return TurnOutcome::SetupFailed(err.user_message_ru()),
    };

    let cwd = workspace
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let runtimes_dir = default_runtimes_dir().unwrap_or_else(|| cwd.clone());
    let mut env_cfg = ProcessEnvConfig {
        profile_mode: manifest.profile,
        isolated_profile_dir: isolated_profile_dir(&runtimes_dir, &manifest.id),
        proxy_url: None,
        proxy_token: None,
    };

    let proxy_handle = if manifest.gateway == GatewayMode::LocalProxy {
        let ledger = budget
            .max_turn_tokens()
            .map(|limit| UsageLedger::new(limit as u64));
        let proxy_cfg = GatewayProxyConfig {
            upstream_base_url: config.api_base_url.clone(),
            api_key: config.api_key.clone(),
            one_time_token: false,
            ledger,
            allow_insecure_upstream_for_test: false,
        };
        match GatewayProxy::start(proxy_cfg, cancellation.clone()).await {
            Ok(handle) => {
                env_cfg = env_cfg.with_proxy(handle.base_url.clone(), handle.token.expose_secret());
                Some(handle)
            }
            Err(err) => return TurnOutcome::SetupFailed(err.to_string()),
        }
    } else {
        None
    };

    let _ = storage.add_message(session_id, "user", prompt);

    let (events_tx, events_rx) = tokio::sync::mpsc::channel::<AgentEvent>(64);
    let forward = spawn_event_forwarder(events_rx, sender.clone());

    let run_result: Result<Vec<i64>, ExternalRuntimeError> = match manifest.protocol {
        RuntimeProtocol::AcpStdio => {
            let lock_dir = PerFolderWriteLock::effective_lock_dir();
            let host = AcpHostContext {
                jail,
                storage: Some(storage),
                write_lock: Some(PerFolderWriteLock::shared()),
                lock_dir: Some(lock_dir.as_path()),
                session_id,
                capabilities: manifest.capabilities,
                cancellation: Some(cancellation),
            };
            run_acp_turn(verified, manifest, &cwd, &env_cfg, prompt, host, events_tx).await
        }
        RuntimeProtocol::JsonRpcStdio | RuntimeProtocol::NdjsonOneShot => {
            match CliRuntimeAdapter::new(manifest.clone()) {
                Ok(adapter) => adapter
                    .run_prompt(verified, &cwd, &env_cfg, prompt, Some(cancellation), events_tx)
                    .await
                    .map(|()| Vec::new()),
                Err(err) => {
                    drop(events_tx);
                    Err(err)
                }
            }
        }
    };

    if let Some(handle) = proxy_handle {
        if let Some(headers) = handle.last_quota_headers() {
            let _ = sender.send(BackendEvent::QuotaHeaders(headers));
        }
        handle.stop().await;
    }

    let (captured, collected_text) = forward.await.ok().unwrap_or((None, String::new()));
    let saved_assistant_id = if collected_text.trim().is_empty() {
        None
    } else {
        storage.add_message(session_id, "assistant", &collected_text).ok()
    };

    match captured {
        Some(TurnOutcome::Done {
            mut checkpoint_ids,
            stop_reason,
            assistant_message_id,
        }) => {
            if checkpoint_ids.is_empty()
                && let Ok(ref ids) = run_result
            {
                checkpoint_ids.extend_from_slice(ids);
            }
            let final_msg_id = assistant_message_id.or(saved_assistant_id);
            if let Some(msg_id) = final_msg_id {
                let _ = storage.attach_checkpoints_to_message(&checkpoint_ids, msg_id);
            }
            TurnOutcome::Done {
                checkpoint_ids,
                stop_reason,
                assistant_message_id: final_msg_id,
            }
        }
        Some(other) => other,
        None => match run_result {
            Ok(checkpoint_ids) => {
                if let Some(msg_id) = saved_assistant_id {
                    let _ = storage.attach_checkpoints_to_message(&checkpoint_ids, msg_id);
                }
                TurnOutcome::Done {
                    checkpoint_ids,
                    stop_reason: TurnStopReason::EndTurn,
                    assistant_message_id: saved_assistant_id,
                }
            }
            Err(ExternalRuntimeError::Cancelled) => TurnOutcome::Cancelled,
            Err(err) => TurnOutcome::SetupFailed(err.user_message_ru()),
        },
    }
}

fn send_turn_finished(
    sender: &Sender<BackendEvent>,
    session_id: i64,
    grants: SessionGrants,
    outcome: TurnOutcome,
) {
    let _ = sender.send(BackendEvent::TurnFinished {
        session_id,
        grants,
        outcome,
    });
}

fn main() {
    let log_path = diagnostics::init_diagnostics(env!("CARGO_PKG_VERSION"));
    let initial_config = load_initial_config();
    // Start folderless ("Без папки") so an install directory is never treated as a workspace.
    let initial_workspace = String::new();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .thread_name("hubneuro-io")
        .build()
    {
        Ok(runtime) => Arc::new(runtime),
        Err(err) => {
            eprintln!("Не удалось запустить фоновый обработчик: {err}");
            return;
        }
    };

    gpui_platform::application()
        .with_assets(CombinedAssets)
        .run(move |cx: &mut App| {
            gpui_component::init(cx);
            theme::apply_dark_theme(cx);

            let bounds = Bounds::centered(None, size(px(WINDOW_WIDTH), px(WINDOW_HEIGHT)), cx);
            let opened = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(MIN_WINDOW_WIDTH), px(MIN_WINDOW_HEIGHT))),
                    titlebar: Some(TitlebarOptions {
                        title: Some("HubNeuro".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                {
                    let config = initial_config;
                    let workspace = initial_workspace;
                    let runtime = runtime;
                    let log_path = log_path;
                    move |window, cx| {
                        let view = cx.new(|cx| {
                            HubNeuroApp::new(
                                window,
                                cx,
                                config.clone(),
                                workspace.clone(),
                                runtime.clone(),
                                log_path.clone(),
                            )
                        });
                        cx.new(|cx| Root::new(view, window, cx))
                    }
                },
            );
            cx.spawn(async move |_| match opened.await {
                Ok(_) => {
                    tracing::info!(
                        backend = diagnostics::detect_graphics_backend(),
                        "gpu_window_initialized"
                    );
                }
                Err(err) => {
                    tracing::error!(%err, "failed to open main window");
                }
            })
            .detach();
            cx.activate(true);
        });
}
