//! Studio tab (`Студия`): free images, Russian TTS, storyboard MP4/export, and local editing.

use std::path::{Path, PathBuf};

use gpui::{
    App, ClickEvent, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    StatefulInteractiveElement as _, Styled, Window, div, prelude::FluentBuilder as _, px,
};
use gpui_component::{
    Disableable as _, Icon, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputState},
    v_flex,
};
use gpui_kit_assets::IconName;
use hubneuro_core::media::{
    AspectRatio, EditOp, EndpointSnapshot, FfmpegInfo, IMAGE_DAILY_LIMIT, ImageSize,
    MAX_IMAGE_PROMPT_CHARS, MAX_STORYBOARD_SCENES, MEDIA_PROFILE_UNAVAILABLE_RU,
    MEDIA_RECIPIENT_DEFAULT_LABEL_RU, MediaAsset, MediaEndpointProfile, MediaProject,
    MediaProjectBundle, MediaQuotaSnapshot, NewMediaScene, PreparedEditCommand, Recipient, Slot,
    StoryboardEstimate, TTS_CHUNK_TARGET_CHARS, TTS_DAILY_LIMIT, VoicePreset,
    default_storyboard_scenes, estimate_storyboard, split_speech_chunks, validate_edit_op,
};

use crate::helpers::ru_plural;
use crate::studio_state::{
    CheckedEdit, Editor, OpKey, PendingStudioNav, QuotaView, paginate_projects,
};
use crate::theme;

pub const UNBIND_CONFIRM_RU: &str = "Отвязать файл от сцены? Файл останется в библиотеке.";
pub const DIRTY_SCENE_PROMPT_RU: &str =
    "В сцене есть несохранённые изменения. Сохранить перед переходом?";
pub const DRAFT_EXPORT_LABEL_RU: &str = "Черновой комплект (с перечнем пропусков)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StudioTab {
    #[default]
    Photo,
    Speech,
    Storyboard,
    Edit,
}

impl StudioTab {
    pub const ALL: [Self; 4] = [Self::Photo, Self::Speech, Self::Storyboard, Self::Edit];

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Photo => "Фото",
            Self::Speech => "Озвучка",
            Self::Storyboard => "Ролик",
            Self::Edit => "Изменить видео",
        }
    }

    pub const fn icon(self) -> IconName {
        match self {
            Self::Photo => IconName::Image,
            Self::Speech => IconName::Mic,
            Self::Storyboard => IconName::Clapperboard,
            Self::Edit => IconName::Scissors,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EditOpKind {
    #[default]
    Trim,
    Crop,
    ReplaceAudio,
    BurnSubtitles,
    Compress,
}

impl EditOpKind {
    pub const ALL: [Self; 5] = [
        Self::Trim,
        Self::Crop,
        Self::ReplaceAudio,
        Self::BurnSubtitles,
        Self::Compress,
    ];

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Trim => "Обрезать",
            Self::Crop => "Формат 9:16/16:9",
            Self::ReplaceAudio => "Заменить звук",
            Self::BurnSubtitles => "Вшить субтитры",
            Self::Compress => "Сжать до МБ",
        }
    }
}

/// Hint returned when a chat prompt looks better suited for the Studio view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaPromptHint {
    pub tab: StudioTab,
    pub label: &'static str,
}

/// Lightweight local detector for media prompts in the chat composer.
pub fn looks_like_media_prompt(prompt: &str) -> Option<MediaPromptHint> {
    let lower = prompt.trim().to_lowercase();
    if lower.chars().count() < 8 {
        return None;
    }

    let edit_triggers = [
        "обрежь видео",
        "обрезать видео",
        "сожми видео",
        "сжать видео",
        "замени звук",
        "вшить субтитр",
        "добавь субтитр",
        "переформатируй видео",
        "9:16 из видео",
    ];
    if edit_triggers.iter().any(|k| lower.contains(k)) {
        return Some(MediaPromptHint {
            tab: StudioTab::Edit,
            label: "Изменить видео",
        });
    }

    let video_triggers = [
        "reels",
        "shorts",
        "сториборд",
        "раскадровк",
        "сделай ролик",
        "создай ролик",
        "собери ролик",
        "видеоролик",
        "мини-ролик",
    ];
    if video_triggers.iter().any(|k| lower.contains(k)) {
        return Some(MediaPromptHint {
            tab: StudioTab::Storyboard,
            label: "Ролик",
        });
    }

    let speech_triggers = [
        "озвуч",
        "сделай голос",
        "прочитай вслух",
        "текст в речь",
        "mp3 голос",
        "дикция светлан",
        "голосом дмитр",
    ];
    if speech_triggers.iter().any(|k| lower.contains(k)) {
        return Some(MediaPromptHint {
            tab: StudioTab::Speech,
            label: "Озвучка",
        });
    }

    let photo_triggers = [
        "сгенерируй фото",
        "сгенерируй картин",
        "нарисуй",
        "создай фото",
        "создай картин",
        "сделай картин",
        "обложку для",
        "баннер для",
        "иллюстраци",
    ];
    if photo_triggers.iter().any(|k| lower.contains(k)) {
        return Some(MediaPromptHint {
            tab: StudioTab::Photo,
            label: "Фото",
        });
    }

    None
}

pub fn format_quota_slots_badge_for_endpoint(
    label: &str,
    remaining: u32,
    limit: u32,
    is_hubneuro_default: bool,
) -> String {
    if is_hubneuro_default {
        format!("{label}: {remaining}/{limit} · 0 кр.")
    } else {
        format!("{label}: {remaining}/{limit}")
    }
}

#[cfg(test)]
pub fn format_quota_slots_badge(label: &str, remaining: u32, limit: u32) -> String {
    format_quota_slots_badge_for_endpoint(label, remaining, limit, true)
}

pub fn format_remaining_today_for_endpoint(
    remaining: u32,
    limit: u32,
    is_hubneuro_default: bool,
) -> String {
    if is_hubneuro_default {
        format!("Осталось сегодня: {remaining} из {limit} · 0 кр.")
    } else {
        format!("Локальный счётчик сегодня: {remaining} из {limit}")
    }
}

#[cfg(test)]
pub fn format_remaining_today(remaining: u32, limit: u32) -> String {
    format_remaining_today_for_endpoint(remaining, limit, true)
}

pub fn format_speech_quota_line_for_endpoint(
    remaining: u32,
    limit: u32,
    is_hubneuro_default: bool,
) -> String {
    format_remaining_today_for_endpoint(remaining, limit, is_hubneuro_default)
}

pub fn studio_subtitle_ru(is_hubneuro_default: bool) -> &'static str {
    if is_hubneuro_default {
        "Бесплатные фото, русская озвучка, короткие ролики и локальный монтаж."
    } else {
        "Фото, русская озвучка, короткие ролики и локальный монтаж (по тарифам вашего API)."
    }
}

pub fn studio_photo_pricing_note(is_hubneuro_default: bool) -> &'static str {
    if is_hubneuro_default {
        "«Улучшить описание» — отдельный текстовый запрос (≤600 симв.). Генерация фото стоит 0 кр. по лимиту HubNeuro."
    } else {
        "Подключён сторонний сервер: генерация фото, озвучка и улучшение текста тарифицируются по правилам вашего API."
    }
}

pub fn format_cooldown_label(secs: u64) -> String {
    format!("Пауза {secs} с")
}

pub fn format_wait_duration_ru(secs: u64) -> String {
    if secs < 60 {
        format!("{secs} с")
    } else {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{mins} мин")
        } else {
            format!("{mins} мин {rem} с")
        }
    }
}

pub fn format_storyboard_estimate_for_endpoint(
    estimate: &StoryboardEstimate,
    is_hubneuro_default: bool,
) -> String {
    let wait = if estimate.min_wait_secs == 0 {
        "без ожидания".to_owned()
    } else {
        format!("ожидание от {}", format_wait_duration_ru(estimate.min_wait_secs))
    };
    let tail = if estimate.fits_today {
        wait
    } else {
        format!("{wait} · не хватает слотов на сегодня")
    };
    if is_hubneuro_default {
        format!(
            "Фото: {} из {} · Озвучка: {} из {} · 0 кр. · {tail}",
            estimate.images_needed,
            estimate.images_remaining_today,
            estimate.speech_chunks_needed,
            estimate.speech_remaining_today,
        )
    } else {
        format!(
            "Фото: {} из {} · Озвучка: {} из {} · тариф API · {tail}",
            estimate.images_needed,
            estimate.images_remaining_today,
            estimate.speech_chunks_needed,
            estimate.speech_remaining_today,
        )
    }
}

#[cfg(test)]
pub fn format_storyboard_estimate(estimate: &StoryboardEstimate) -> String {
    format_storyboard_estimate_for_endpoint(estimate, true)
}

pub fn format_file_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        let tenths = (bytes * 10) / (1024 * 1024);
        format!("{}.{} МБ", tenths / 10, tenths % 10)
    } else if bytes >= 1024 {
        format!("{} КБ", bytes.div_ceil(1024))
    } else {
        format!("{bytes} Б")
    }
}

pub fn format_duration_sec(duration_ms: u64) -> String {
    if duration_ms.is_multiple_of(1000) {
        format!("{} с", duration_ms / 1000)
    } else {
        let tenths = (duration_ms + 50) / 100;
        format!("{}.{} с", tenths / 10, tenths % 10)
    }
}

pub fn short_image_size_label(size: ImageSize) -> &'static str {
    match size {
        ImageSize::S1024 => "1:1 (1024)",
        ImageSize::Portrait9x16 => "9:16",
        ImageSize::Landscape16x9 => "16:9",
        ImageSize::S768 => "768",
        ImageSize::S512 => "512",
    }
}

pub fn short_voice_label(voice: VoicePreset) -> &'static str {
    match voice {
        VoicePreset::Svetlana => "Светлана",
        VoicePreset::Dmitry => "Дмитрий",
        VoicePreset::Alloy => "Alloy",
        VoicePreset::Nova => "Nova",
        VoicePreset::Shimmer => "Shimmer",
        VoicePreset::Coral => "Coral",
        VoicePreset::Onyx => "Onyx",
        VoicePreset::Echo => "Echo",
        VoicePreset::Fable => "Fable",
        VoicePreset::Ash => "Ash",
        VoicePreset::Aria => "Aria",
        VoicePreset::Guy => "Guy",
    }
}

/// System prompt for the explicit text request that rewrites an idea into `<= 600` chars.
pub const IMPROVE_IMAGE_PROMPT_SYSTEM: &str = "Ты редактор описаний для генерации изображений.\n\
Перепиши идею пользователя в одно чёткое, визуально богатое описание на русском языке (свет, композиция, стиль, детали, фон).\n\
Жёсткое ограничение: не длиннее 550 символов. Верни только итоговое описание без кавычек, списков и комментариев.";

/// Trims formatting noise and enforces the strict 600-character image prompt limit.
pub fn sanitize_improved_prompt(raw: &str) -> String {
    let cleaned = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '«' || c == '»' || c == '`')
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if cleaned.chars().count() <= MAX_IMAGE_PROMPT_CHARS {
        return cleaned;
    }
    cleaned.chars().take(MAX_IMAGE_PROMPT_CHARS).collect()
}

/// Validates UI input fields and builds a typed [`EditOp`].
pub fn parse_edit_op(
    kind: EditOpKind,
    arg1: &str,
    arg2: &str,
    crop_aspect: AspectRatio,
) -> Result<EditOp, String> {
    let op = match kind {
        EditOpKind::Trim => {
            let start_sec: f64 = arg1
                .trim()
                .replace(',', ".")
                .parse()
                .map_err(|_| "Укажите начало отрезка в секундах (например, 0).".to_owned())?;
            let end_sec: f64 = arg2
                .trim()
                .replace(',', ".")
                .parse()
                .map_err(|_| "Укажите конец отрезка в секундах (например, 15).".to_owned())?;
            if !start_sec.is_finite()
                || !end_sec.is_finite()
                || start_sec < 0.0
                || end_sec <= start_sec
            {
                return Err("Конец отрезка должен быть больше начала (в секундах).".to_owned());
            }
            EditOp::Trim {
                start_ms: (start_sec * 1000.0).round() as u64,
                end_ms: (end_sec * 1000.0).round() as u64,
            }
        }
        EditOpKind::Crop => EditOp::Crop {
            aspect: crop_aspect,
        },
        EditOpKind::ReplaceAudio => {
            let path = arg1.trim();
            if path.is_empty() {
                return Err("Укажите путь к аудиофайлу внутри папки проекта.".to_owned());
            }
            EditOp::ReplaceAudio {
                audio_path: path.to_owned(),
            }
        }
        EditOpKind::BurnSubtitles => {
            let path = arg1.trim();
            if path.is_empty() {
                return Err("Укажите путь к файлу субтитров .srt внутри папки проекта.".to_owned());
            }
            EditOp::BurnSubtitles {
                srt_path: path.to_owned(),
            }
        }
        EditOpKind::Compress => {
            let target_mb: u32 = arg1
                .trim()
                .parse()
                .map_err(|_| "Укажите целевой размер в МБ (целое число от 1 до 500).".to_owned())?;
            EditOp::Compress { target_mb }
        }
    };
    validate_edit_op(&op).map_err(|err| err.user_message_ru())?;
    Ok(op)
}

/// Opens a local folder using the OS file manager without invoking a shell.
pub fn open_folder_in_os(path: &Path) -> Result<(), String> {
    if !path.exists() {
        let _ = std::fs::create_dir_all(path);
    }
    #[cfg(target_os = "windows")]
    let mut cmd = std::process::Command::new("explorer");
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("open");
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let mut cmd = std::process::Command::new("xdg-open");

    cmd.arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("Не удалось открыть папку: {err}"))
}

/// Persistent UI state for the Studio view.
pub struct StudioState {
    pub tab: StudioTab,
    pub editor: Editor,
    pub studio_epoch: u64,
    pub next_op_seq: u64,
    pub active_op: Option<OpKey>,
    pub quota: Option<MediaQuotaSnapshot>,
    pub quota_view: QuotaView,
    pub ffmpeg_info: Option<FfmpegInfo>,
    pub media_root: Option<PathBuf>,
    pub recent_images: Vec<MediaAsset>,
    pub recent_speech: Vec<MediaAsset>,
    pub projects: Vec<MediaProject>,
    pub project_page: usize,
    pub projects_per_page: usize,
    pub active_project: Option<MediaProjectBundle>,
    pub selected_size: ImageSize,
    pub selected_voice: VoicePreset,
    pub selected_aspect: AspectRatio,
    pub edit_op_kind: EditOpKind,
    pub edit_crop_aspect: AspectRatio,
    pub edit_preview: Option<String>,
    pub prepared_edit: Option<PreparedEditCommand>,
    pub checked_edit: Option<CheckedEdit>,
    pub draft_scenes: Vec<NewMediaScene>,
    pub draft_scene_ids: Vec<u64>,
    pub next_draft_scene_id: u64,
    pub editing_scene_idx: usize,
    pub dirty_scene: bool,
    pub pending_unbind: Option<(i64, Slot)>,
    pub pending_nav_confirm: Option<PendingStudioNav>,
    pub incomplete_export_offered: bool,
    pub cooldown_until_epoch: i64,
    pub tts_cooldown_until_epoch: i64,
    pub busy: bool,
    pub improving_prompt: bool,
    pub status: Option<String>,
    pub status_is_error: bool,
    pub last_export_dir: Option<PathBuf>,
    pub last_render_path: Option<PathBuf>,
    pub image_recipient: Recipient,
    pub speech_recipient: Recipient,
    pub media_profiles: Vec<MediaEndpointProfile>,
    pub image_endpoint_status: Option<Result<EndpointSnapshot, String>>,
    pub speech_endpoint_status: Option<Result<EndpointSnapshot, String>>,
}

impl Default for StudioState {
    fn default() -> Self {
        let draft_scenes = default_storyboard_scenes();
        let draft_scene_ids: Vec<u64> = (1..=draft_scenes.len() as u64).collect();
        let next_draft_scene_id = draft_scene_ids.len() as u64 + 1;
        Self {
            tab: StudioTab::Photo,
            editor: Editor::Draft { id: 1, scene: 1 },
            studio_epoch: 0,
            next_op_seq: 0,
            active_op: None,
            quota: None,
            quota_view: QuotaView::Loading,
            ffmpeg_info: None,
            media_root: None,
            recent_images: Vec::new(),
            recent_speech: Vec::new(),
            projects: Vec::new(),
            project_page: 0,
            projects_per_page: 6,
            active_project: None,
            selected_size: ImageSize::S1024,
            selected_voice: VoicePreset::Svetlana,
            selected_aspect: AspectRatio::Portrait9x16,
            edit_op_kind: EditOpKind::Trim,
            edit_crop_aspect: AspectRatio::Portrait9x16,
            edit_preview: None,
            prepared_edit: None,
            checked_edit: None,
            draft_scenes,
            draft_scene_ids,
            next_draft_scene_id,
            editing_scene_idx: 0,
            dirty_scene: false,
            pending_unbind: None,
            pending_nav_confirm: None,
            incomplete_export_offered: false,
            cooldown_until_epoch: 0,
            tts_cooldown_until_epoch: 0,
            busy: false,
            improving_prompt: false,
            status: None,
            status_is_error: false,
            last_export_dir: None,
            last_render_path: None,
            image_recipient: Recipient::AppDefault,
            speech_recipient: Recipient::AppDefault,
            media_profiles: Vec::new(),
            image_endpoint_status: None,
            speech_endpoint_status: None,
        }
    }
}

impl StudioState {
    pub fn endpoint_status_for(&self, kind: hubneuro_core::media::MediaKind) -> Option<&Result<EndpointSnapshot, String>> {
        match kind {
            hubneuro_core::media::MediaKind::Image => self.image_endpoint_status.as_ref(),
            hubneuro_core::media::MediaKind::Speech => self.speech_endpoint_status.as_ref(),
            _ => None,
        }
    }

    pub fn is_endpoint_blocked(&self, kind: hubneuro_core::media::MediaKind) -> bool {
        let recipient = match kind {
            hubneuro_core::media::MediaKind::Image => &self.image_recipient,
            hubneuro_core::media::MediaKind::Speech => &self.speech_recipient,
            _ => return false,
        };
        if !recipient.is_saved() {
            return false;
        }
        !matches!(self.endpoint_status_for(kind), Some(Ok(_)))
    }

    pub fn recipient_is_hubneuro_default(
        &self,
        kind: hubneuro_core::media::MediaKind,
        app_is_hubneuro_default: bool,
    ) -> bool {
        let recipient = match kind {
            hubneuro_core::media::MediaKind::Image => &self.image_recipient,
            hubneuro_core::media::MediaKind::Speech => &self.speech_recipient,
            _ => return app_is_hubneuro_default,
        };
        !recipient.is_saved() && app_is_hubneuro_default
    }
    pub fn apply_quota(&mut self, quota: MediaQuotaSnapshot, now_secs: i64) {
        self.cooldown_until_epoch =
            now_secs.saturating_add(quota.image_cooldown_remaining_secs as i64);
        self.tts_cooldown_until_epoch =
            now_secs.saturating_add(quota.tts_cooldown_remaining_secs as i64);
        self.quota_view = QuotaView::Estimate(quota.clone());
        self.quota = Some(quota);
    }

    pub fn invalidate_edit_plan(&mut self) {
        self.prepared_edit = None;
        self.checked_edit = None;
        self.edit_preview = None;
    }

    pub fn image_cooldown_left(&self, now_secs: i64) -> u64 {
        self.cooldown_until_epoch.saturating_sub(now_secs).max(0) as u64
    }

    pub fn tts_cooldown_left(&self, now_secs: i64) -> u64 {
        self.tts_cooldown_until_epoch
            .saturating_sub(now_secs)
            .max(0) as u64
    }

    pub fn images_remaining(&self) -> u32 {
        self.quota
            .as_ref()
            .map(|q| q.images_remaining_today)
            .unwrap_or(IMAGE_DAILY_LIMIT)
    }

    pub fn speech_remaining(&self) -> u32 {
        self.quota
            .as_ref()
            .map(|q| q.speech_remaining_today)
            .unwrap_or(TTS_DAILY_LIMIT)
    }
}

pub type UiAction = Box<dyn Fn(&mut Window, &mut App)>;
pub type UiValueAction<T> = Box<dyn Fn(T, &mut Window, &mut App)>;
pub type OpenPathAction = std::rc::Rc<dyn Fn(PathBuf, &mut Window, &mut App)>;

/// Callback bundle passed from `HubNeuroApp` into the pure Studio renderer.
pub struct StudioCallbacks {
    pub on_select_tab: UiValueAction<StudioTab>,
    pub on_refresh: UiAction,
    pub on_open_media_root: UiAction,
    pub on_select_size: UiValueAction<ImageSize>,
    pub on_select_voice: UiValueAction<VoicePreset>,
    pub on_select_aspect: UiValueAction<AspectRatio>,
    pub on_select_image_recipient: UiValueAction<Recipient>,
    pub on_select_speech_recipient: UiValueAction<Recipient>,
    pub on_improve_prompt: UiAction,
    pub on_generate_image: UiAction,
    pub on_generate_speech: UiAction,
    pub on_create_project: UiAction,
    pub on_new_draft: UiAction,
    pub on_select_project: UiValueAction<i64>,
    pub on_project_page: UiValueAction<usize>,
    pub on_select_scene_idx: UiValueAction<usize>,
    pub on_add_scene: UiAction,
    pub on_save_scene: UiAction,
    pub on_confirm_nav_save: UiAction,
    pub on_confirm_nav_discard: UiAction,
    pub on_cancel_nav: UiAction,
    pub on_generate_missing_scenes: UiAction,
    pub on_regenerate_scene_image: UiValueAction<i64>,
    pub on_regenerate_scene_audio: UiValueAction<i64>,
    pub on_confirm_unbind: UiAction,
    pub on_cancel_unbind: UiAction,
    pub on_render_mp4: UiAction,
    pub on_export_bundle: UiAction,
    pub on_export_draft_bundle: UiAction,
    pub on_select_edit_kind: UiValueAction<EditOpKind>,
    pub on_select_edit_crop: UiValueAction<AspectRatio>,
    pub on_preview_edit: UiAction,
    pub on_run_edit: UiAction,
    pub on_open_path: OpenPathAction,
}

/// Renders the full dark `Студия` view with 4 subtabs and honest free-tier badges.
#[allow(clippy::too_many_arguments)]
pub fn render_studio_view(
    state: &StudioState,
    now_secs: i64,
    is_hubneuro_default: bool,
    has_workspace: bool,
    workspace_label: &str,
    photo_prompt_len: usize,
    speech_text_value: &str,
    photo_prompt_input: &gpui::Entity<InputState>,
    speech_text_input: &gpui::Entity<InputState>,
    project_title_input: &gpui::Entity<InputState>,
    scene_prompt_input: &gpui::Entity<InputState>,
    scene_narration_input: &gpui::Entity<InputState>,
    edit_input: &gpui::Entity<InputState>,
    edit_arg1: &gpui::Entity<InputState>,
    edit_arg2: &gpui::Entity<InputState>,
    mono_font: SharedString,
    cb: StudioCallbacks,
) -> gpui::AnyElement {
    let img_rem = state.images_remaining();
    let img_lim = state
        .quota
        .as_ref()
        .map(|q| q.images_limit_today)
        .unwrap_or(IMAGE_DAILY_LIMIT);
    let tts_rem = state.speech_remaining();
    let tts_lim = state
        .quota
        .as_ref()
        .map(|q| q.speech_limit_today)
        .unwrap_or(TTS_DAILY_LIMIT);

    let ffmpeg_ready = state.ffmpeg_info.is_some();
    let img_cooldown = state.image_cooldown_left(now_secs);
    let tts_cooldown = state.tts_cooldown_left(now_secs);

    let on_tab = std::rc::Rc::new(cb.on_select_tab);
    let on_refresh = cb.on_refresh;
    let on_open_media_root = cb.on_open_media_root;

    let mut tabs = h_flex().flex_wrap().items_center().gap(px(6.));
    for tab in StudioTab::ALL {
        let active = state.tab == tab;
        let tab_cb = std::rc::Rc::clone(&on_tab);
        tabs = tabs.child(
            h_flex()
                .id(SharedString::from(format!("studio-tab-{}", tab.label_ru())))
                .px(px(12.))
                .py(px(7.))
                .rounded(px(9.))
                .items_center()
                .gap(px(6.))
                .cursor_pointer()
                .border_1()
                .when(active, |s| {
                    s.bg(theme::accent_soft())
                        .border_color(theme::accent_border())
                })
                .when(!active, |s| {
                    s.bg(theme::bg_surface())
                        .border_color(theme::border_subtle())
                        .hover(|h| h.bg(theme::bg_hover()))
                })
                .on_click(move |_, window, cx| tab_cb(tab, window, cx))
                .child(
                    Icon::new(tab.icon())
                        .size(px(14.))
                        .text_color(if active {
                            theme::accent()
                        } else {
                            theme::text_muted()
                        }),
                )
                .child(
                    div()
                        .text_xs()
                        .font_semibold()
                        .text_color(if active {
                            theme::text_primary()
                        } else {
                            theme::text_muted()
                        })
                        .child(tab.label_ru()),
                ),
        );
    }

    let header = v_flex()
        .w_full()
        .gap(px(12.))
        .child(
            h_flex()
                .w_full()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(10.))
                .child(
                    v_flex()
                        .gap(px(3.))
                        .child(
                            div()
                                .text_2xl()
                                .font_semibold()
                                .text_color(theme::text_primary())
                                .child("Студия"),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(theme::text_muted())
                                .child(studio_subtitle_ru(is_hubneuro_default)),
                        ),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.))
                        .child(quota_badge(
                            match &state.quota_view {
                                QuotaView::Loading => "Фото: загрузка…".to_owned(),
                                QuotaView::Unknown => "Фото: лимит неизвестен".to_owned(),
                                QuotaView::Estimate(_) => format_quota_slots_badge_for_endpoint(
                                    "Фото",
                                    img_rem,
                                    img_lim,
                                    is_hubneuro_default,
                                ),
                            },
                            if matches!(state.quota_view, QuotaView::Estimate(_)) && img_rem == 0 {
                                theme::warning()
                            } else {
                                theme::accent()
                            },
                        ))
                        .child(quota_badge(
                            match &state.quota_view {
                                QuotaView::Loading => "Озвучка: загрузка…".to_owned(),
                                QuotaView::Unknown => "Озвучка: лимит неизвестен".to_owned(),
                                QuotaView::Estimate(_) => format_quota_slots_badge_for_endpoint(
                                    "Озвучка",
                                    tts_rem,
                                    tts_lim,
                                    is_hubneuro_default,
                                ),
                            },
                            if matches!(state.quota_view, QuotaView::Estimate(_)) && tts_rem == 0 {
                                theme::warning()
                            } else {
                                theme::success()
                            },
                        ))
                        .child(quota_badge(
                            if ffmpeg_ready {
                                "FFmpeg готов".to_owned()
                            } else {
                                "Без FFmpeg · экспорт комплекта".to_owned()
                            },
                            if ffmpeg_ready {
                                theme::success()
                            } else {
                                theme::text_muted()
                            },
                        ))
                        .child(
                            Button::new("studio-refresh")
                                .outline()
                                .label("Обновить")
                                .disabled(state.busy)
                                .on_click(move |_, window, cx| on_refresh(window, cx)),
                        ),
                ),
        )
        .child(tabs);

    let on_open_path = cb.on_open_path;
    let img_is_hubneuro = state.recipient_is_hubneuro_default(
        hubneuro_core::media::MediaKind::Image,
        is_hubneuro_default,
    );
    let tts_is_hubneuro = state.recipient_is_hubneuro_default(
        hubneuro_core::media::MediaKind::Speech,
        is_hubneuro_default,
    );
    let body = match state.tab {
        StudioTab::Photo => render_photo_tab(
            state,
            img_is_hubneuro,
            photo_prompt_len,
            img_rem,
            img_lim,
            img_cooldown,
            photo_prompt_input,
            mono_font,
            cb.on_select_size,
            cb.on_select_image_recipient,
            cb.on_improve_prompt,
            cb.on_generate_image,
            on_open_media_root,
            std::rc::Rc::clone(&on_open_path),
        )
        .into_any_element(),
        StudioTab::Speech => render_speech_tab(
            state,
            tts_is_hubneuro,
            speech_text_value,
            tts_rem,
            tts_lim,
            tts_cooldown,
            speech_text_input,
            mono_font,
            cb.on_select_voice,
            cb.on_select_speech_recipient,
            cb.on_generate_speech,
            on_open_media_root,
            std::rc::Rc::clone(&on_open_path),
        )
        .into_any_element(),
        StudioTab::Storyboard => render_storyboard_tab(
            state,
            img_is_hubneuro && tts_is_hubneuro,
            ffmpeg_ready,
            img_cooldown,
            project_title_input,
            scene_prompt_input,
            scene_narration_input,
            mono_font,
            cb.on_select_aspect,
            cb.on_select_voice,
            cb.on_select_image_recipient,
            cb.on_select_speech_recipient,
            cb.on_create_project,
            cb.on_new_draft,
            cb.on_select_project,
            cb.on_project_page,
            cb.on_select_scene_idx,
            cb.on_add_scene,
            cb.on_save_scene,
            cb.on_confirm_nav_save,
            cb.on_confirm_nav_discard,
            cb.on_cancel_nav,
            cb.on_generate_missing_scenes,
            cb.on_regenerate_scene_image,
            cb.on_regenerate_scene_audio,
            cb.on_confirm_unbind,
            cb.on_cancel_unbind,
            cb.on_render_mp4,
            cb.on_export_bundle,
            cb.on_export_draft_bundle,
            std::rc::Rc::clone(&on_open_path),
        )
        .into_any_element(),
        StudioTab::Edit => render_edit_tab(
            state,
            has_workspace,
            workspace_label,
            ffmpeg_ready,
            edit_input,
            edit_arg1,
            edit_arg2,
            mono_font,
            cb.on_select_edit_kind,
            cb.on_select_edit_crop,
            cb.on_preview_edit,
            cb.on_run_edit,
            std::rc::Rc::clone(&on_open_path),
        )
        .into_any_element(),
    };

    div()
        .id("studio-scroll")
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
                .max_w(px(920.))
                .gap(px(16.))
                .child(header)
                .when_some(state.status.clone(), |col, msg| {
                    col.child(
                        div()
                            .w_full()
                            .px(px(12.))
                            .py(px(9.))
                            .rounded(px(9.))
                            .bg(if state.status_is_error {
                                theme::danger_soft()
                            } else {
                                theme::bg_surface()
                            })
                            .border_1()
                            .border_color(if state.status_is_error {
                                theme::danger().opacity(0.45)
                            } else {
                                theme::border_subtle()
                            })
                            .text_xs()
                            .text_color(if state.status_is_error {
                                theme::danger()
                            } else {
                                theme::text_primary()
                            })
                            .child(SharedString::from(msg)),
                    )
                })
                .child(body),
        )
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn render_photo_tab(
    state: &StudioState,
    is_hubneuro_default: bool,
    prompt_len: usize,
    img_rem: u32,
    img_lim: u32,
    img_cooldown: u64,
    photo_prompt_input: &gpui::Entity<InputState>,
    mono_font: SharedString,
    on_select_size: UiValueAction<ImageSize>,
    on_select_image_recipient: UiValueAction<Recipient>,
    on_improve_prompt: UiAction,
    on_generate_image: UiAction,
    on_open_media_root: UiAction,
    on_open_path: OpenPathAction,
) -> impl IntoElement {
    let over_limit = prompt_len > MAX_IMAGE_PROMPT_CHARS;
    let endpoint_blocked = state.is_endpoint_blocked(hubneuro_core::media::MediaKind::Image);
    let on_size = std::rc::Rc::new(on_select_size);
    let mut size_chips = h_flex().flex_wrap().items_center().gap(px(6.));
    for &size in ImageSize::ALL {
        let active = state.selected_size == size;
        let cb = std::rc::Rc::clone(&on_size);
        size_chips = size_chips.child(chip_button(
            format!("studio-size-{}", size.as_api_str()),
            short_image_size_label(size),
            active,
            move |_, window, cx| cb(size, window, cx),
        ));
    }

    let gen_label = if state.busy {
        "Создаю фото…".to_owned()
    } else if img_cooldown > 0 {
        format_cooldown_label(img_cooldown)
    } else {
        "Создать фото".to_owned()
    };

    let can_generate =
        !state.busy && !endpoint_blocked && img_cooldown == 0 && img_rem > 0 && !over_limit;

    v_flex()
        .w_full()
        .gap(px(14.))
        .child(render_recipient_selector(
            "image",
            "Получатель для фото",
            &state.image_recipient,
            &state.media_profiles,
            state.image_endpoint_status.as_ref(),
            on_select_image_recipient,
        ))
        .child(
            v_flex()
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
                        .gap(px(8.))
                        .child(
                            div()
                                .text_sm()
                                .font_semibold()
                                .text_color(theme::text_primary())
                                .child("Описание картинки"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(if over_limit {
                                    theme::danger()
                                } else {
                                    theme::text_dim()
                                })
                                .child(SharedString::from(format!(
                                    "{prompt_len} / {MAX_IMAGE_PROMPT_CHARS} · {}",
                                    format_remaining_today_for_endpoint(
                                        img_rem,
                                        img_lim,
                                        is_hubneuro_default,
                                    )
                                ))),
                        ),
                )
                .child(Input::new(photo_prompt_input).w_full())
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(size_chips)
                        .child(
                            Button::new("studio-improve-prompt")
                                .outline()
                                .label(if state.improving_prompt {
                                    "Улучшаю…"
                                } else {
                                    "Улучшить описание"
                                })
                                .disabled(state.busy || state.improving_prompt)
                                .on_click(move |_, window, cx| on_improve_prompt(window, cx)),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_dim())
                        .child(studio_photo_pricing_note(is_hubneuro_default)),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            Button::new("studio-generate-image")
                                .primary()
                                .label(gen_label)
                                .disabled(!can_generate)
                                .on_click(move |_, window, cx| on_generate_image(window, cx)),
                        )
                        .child(
                            Button::new("studio-open-media-folder")
                                .outline()
                                .label("Открыть папку")
                                .on_click(move |_, window, cx| on_open_media_root(window, cx)),
                        ),
                ),
        )
        .child(render_asset_list(
            "Последние фото",
            "Пока нет созданных картинок.",
            &state.recent_images,
            state.media_root.as_deref(),
            mono_font,
            on_open_path,
        ))
}

#[allow(clippy::too_many_arguments)]
fn render_speech_tab(
    state: &StudioState,
    is_hubneuro_default: bool,
    speech_text: &str,
    tts_rem: u32,
    tts_lim: u32,
    tts_cooldown: u64,
    speech_text_input: &gpui::Entity<InputState>,
    mono_font: SharedString,
    on_select_voice: UiValueAction<VoicePreset>,
    on_select_speech_recipient: UiValueAction<Recipient>,
    on_generate_speech: UiAction,
    on_open_media_root: UiAction,
    on_open_path: OpenPathAction,
) -> impl IntoElement {
    let endpoint_blocked = state.is_endpoint_blocked(hubneuro_core::media::MediaKind::Speech);
    let char_count = speech_text.trim().chars().count();
    let chunks = if speech_text.trim().is_empty() {
        Vec::new()
    } else {
        split_speech_chunks(speech_text)
    };
    let chunk_note = if char_count > TTS_CHUNK_TARGET_CHARS {
        format!(
            "{char_count} симв. · разобьётся на {} {} (≤{TTS_CHUNK_TARGET_CHARS} симв.)",
            chunks.len(),
            ru_plural(chunks.len(), "часть", "части", "частей")
        )
    } else {
        format!(
            "{char_count} симв. · {}",
            format_speech_quota_line_for_endpoint(tts_rem, tts_lim, is_hubneuro_default)
        )
    };

    let on_voice = std::rc::Rc::new(on_select_voice);
    let mut voices = h_flex().flex_wrap().items_center().gap(px(6.));
    for &voice in VoicePreset::ALL {
        let active = state.selected_voice == voice;
        let cb = std::rc::Rc::clone(&on_voice);
        voices = voices.child(chip_button(
            format!("studio-voice-{}", voice.as_api_str()),
            short_voice_label(voice),
            active,
            move |_, window, cx| cb(voice, window, cx),
        ));
    }

    let speak_label = if state.busy {
        "Озвучиваю…".to_owned()
    } else if tts_cooldown > 0 {
        format_cooldown_label(tts_cooldown)
    } else {
        "Озвучить".to_owned()
    };

    v_flex()
        .w_full()
        .gap(px(14.))
        .child(render_recipient_selector(
            "speech",
            "Получатель для озвучки",
            &state.speech_recipient,
            &state.media_profiles,
            state.speech_endpoint_status.as_ref(),
            on_select_speech_recipient,
        ))
        .child(
            v_flex()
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
                        .gap(px(8.))
                        .child(
                            div()
                                .text_sm()
                                .font_semibold()
                                .text_color(theme::text_primary())
                                .child("Текст для озвучки"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_dim())
                                .child(SharedString::from(chunk_note)),
                        ),
                )
                .child(Input::new(speech_text_input).w_full())
                .child(
                    v_flex()
                        .gap(px(6.))
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_muted())
                                .child(SharedString::from(format!(
                                    "Голос: {}",
                                    state.selected_voice.label_ru()
                                ))),
                        )
                        .child(voices),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_dim())
                        .child("Длинный текст сохраняется по частям: при временной ошибке 502 повторяется только проблемная часть."),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            Button::new("studio-generate-speech")
                                .primary()
                                .label(speak_label)
                                .disabled(
                                    state.busy
                                        || endpoint_blocked
                                        || tts_cooldown > 0
                                        || tts_rem == 0,
                                )
                                .on_click(move |_, window, cx| on_generate_speech(window, cx)),
                        )
                        .child(
                            Button::new("studio-open-speech-folder")
                                .outline()
                                .label("Открыть папку")
                                .on_click(move |_, window, cx| on_open_media_root(window, cx)),
                        ),
                ),
        )
        .child(render_asset_list(
            "Последние озвучки",
            "Пока нет готовых аудиофайлов.",
            &state.recent_speech,
            state.media_root.as_deref(),
            mono_font,
            on_open_path,
        ))
}

#[allow(clippy::too_many_arguments)]
fn render_storyboard_tab(
    state: &StudioState,
    is_hubneuro_default: bool,
    ffmpeg_ready: bool,
    img_cooldown: u64,
    project_title_input: &gpui::Entity<InputState>,
    scene_prompt_input: &gpui::Entity<InputState>,
    scene_narration_input: &gpui::Entity<InputState>,
    mono_font: SharedString,
    on_select_aspect: UiValueAction<AspectRatio>,
    on_select_voice: UiValueAction<VoicePreset>,
    on_select_image_recipient: UiValueAction<Recipient>,
    on_select_speech_recipient: UiValueAction<Recipient>,
    on_create_project: UiAction,
    on_new_draft: UiAction,
    on_select_project: UiValueAction<i64>,
    on_project_page: UiValueAction<usize>,
    on_select_scene_idx: UiValueAction<usize>,
    on_add_scene: UiAction,
    on_save_scene: UiAction,
    on_confirm_nav_save: UiAction,
    on_confirm_nav_discard: UiAction,
    on_cancel_nav: UiAction,
    on_generate_missing_scenes: UiAction,
    on_regenerate_scene_image: UiValueAction<i64>,
    on_regenerate_scene_audio: UiValueAction<i64>,
    on_confirm_unbind: UiAction,
    on_cancel_unbind: UiAction,
    on_render_mp4: UiAction,
    on_export_bundle: UiAction,
    on_export_draft_bundle: UiAction,
    on_open_path: OpenPathAction,
) -> impl IntoElement {
    let on_aspect = std::rc::Rc::new(on_select_aspect);
    let aspect_row = h_flex()
        .flex_wrap()
        .items_center()
        .gap(px(6.))
        .child(chip_button(
            "studio-aspect-9x16",
            AspectRatio::Portrait9x16.label_ru(),
            state.selected_aspect == AspectRatio::Portrait9x16,
            {
                let cb = std::rc::Rc::clone(&on_aspect);
                move |_, window, cx| cb(AspectRatio::Portrait9x16, window, cx)
            },
        ))
        .child(chip_button(
            "studio-aspect-16x9",
            AspectRatio::Landscape16x9.label_ru(),
            state.selected_aspect == AspectRatio::Landscape16x9,
            {
                let cb = std::rc::Rc::clone(&on_aspect);
                move |_, window, cx| cb(AspectRatio::Landscape16x9, window, cx)
            },
        ));

    let on_voice = std::rc::Rc::new(on_select_voice);
    let mut voice_row = h_flex().flex_wrap().items_center().gap(px(6.));
    for &voice in &[
        VoicePreset::Svetlana,
        VoicePreset::Dmitry,
        VoicePreset::Aria,
        VoicePreset::Guy,
    ] {
        let cb = std::rc::Rc::clone(&on_voice);
        voice_row = voice_row.child(chip_button(
            format!("studio-sb-voice-{}", voice.as_api_str()),
            short_voice_label(voice),
            state.selected_voice == voice,
            move |_, window, cx| cb(voice, window, cx),
        ));
    }

    let scene_count = state
        .active_project
        .as_ref()
        .map(|b| b.scenes.len())
        .unwrap_or(state.draft_scenes.len());
    let on_idx = std::rc::Rc::new(on_select_scene_idx);
    let mut scene_tabs = h_flex().flex_wrap().items_center().gap(px(6.));
    for idx in 0..scene_count {
        let cb = std::rc::Rc::clone(&on_idx);
        scene_tabs = scene_tabs.child(chip_button(
            format!("studio-scene-tab-{idx}"),
            format!("Сцена {}", idx + 1),
            state.editing_scene_idx == idx,
            move |_, window, cx| cb(idx, window, cx),
        ));
    }

    let estimate_line = state.active_project.as_ref().and_then(|bundle| {
        state.quota.as_ref().map(|q| {
            format_storyboard_estimate_for_endpoint(
                &estimate_storyboard(&bundle.scenes, q),
                is_hubneuro_default,
            )
        })
    });

    let on_project = std::rc::Rc::new(on_select_project);
    let on_page = std::rc::Rc::new(on_project_page);
    let (page_slice, cur_page, total_pages) =
        paginate_projects(&state.projects, state.project_page, state.projects_per_page);
    let mut project_chips = h_flex().flex_wrap().items_center().gap(px(6.));
    for proj in page_slice {
        let active = state
            .active_project
            .as_ref()
            .is_some_and(|b| b.project.id == proj.id);
        let pid = proj.id;
        let cb = std::rc::Rc::clone(&on_project);
        project_chips = project_chips.child(chip_button(
            format!("studio-proj-{pid}"),
            proj.title.clone(),
            active,
            move |_, window, cx| cb(pid, window, cx),
        ));
    }
    if total_pages > 1 {
        let prev_cb = std::rc::Rc::clone(&on_page);
        let next_cb = std::rc::Rc::clone(&on_page);
        project_chips = project_chips
            .child(
                Button::new("studio-proj-prev")
                    .outline()
                    .label("‹")
                    .disabled(cur_page == 0)
                    .on_click(move |_, window, cx| prev_cb(cur_page.saturating_sub(1), window, cx)),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme::text_muted())
                    .child(SharedString::from(format!("{}/{}", cur_page + 1, total_pages))),
            )
            .child(
                Button::new("studio-proj-next")
                    .outline()
                    .label("›")
                    .disabled(cur_page + 1 >= total_pages)
                    .on_click(move |_, window, cx| next_cb(cur_page + 1, window, cx)),
            );
    }

    let missing_img_blocked = state
        .active_project
        .as_ref()
        .is_some_and(|b| {
            b.scenes
                .iter()
                .any(|s| s.image_asset_id.is_none() && !s.prompt.trim().is_empty())
        })
        && state.is_endpoint_blocked(hubneuro_core::media::MediaKind::Image);
    let missing_tts_blocked = state
        .active_project
        .as_ref()
        .is_some_and(|b| {
            b.scenes
                .iter()
                .any(|s| s.audio_asset_id.is_none() && !s.narration.trim().is_empty())
        })
        && state.is_endpoint_blocked(hubneuro_core::media::MediaKind::Speech);
    let storyboard_gen_blocked = missing_img_blocked || missing_tts_blocked;

    let mut root = v_flex()
        .w_full()
        .gap(px(14.))
        .child(render_recipient_selector(
            "sb-image",
            "Получатель для фото сцен",
            &state.image_recipient,
            &state.media_profiles,
            state.image_endpoint_status.as_ref(),
            on_select_image_recipient,
        ))
        .child(render_recipient_selector(
            "sb-speech",
            "Получатель для озвучки сцен",
            &state.speech_recipient,
            &state.media_profiles,
            state.speech_endpoint_status.as_ref(),
            on_select_speech_recipient,
        ))
        .child(
            v_flex()
            .w_full()
            .p(px(18.))
            .gap(px(12.))
            .rounded(px(14.))
            .bg(theme::bg_surface())
            .border_1()
            .border_color(theme::border_subtle())
            .child(
                div()
                    .text_sm()
                    .font_semibold()
                    .text_color(theme::text_primary())
                    .child("Новый ролик-раскадровка (по умолчанию 3 сцены)"),
            )
            .child(Input::new(project_title_input).w_full())
            .child(aspect_row)
            .child(voice_row)
            .child(
                h_flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        Button::new("studio-create-project")
                            .primary()
                            .label("Создать проект ролика")
                            .disabled(state.busy)
                            .on_click(move |_, window, cx| on_create_project(window, cx)),
                    )
                    .when(state.active_project.is_some(), |row| {
                        row.child(
                            Button::new("studio-new-draft")
                                .outline()
                                .label("Новый черновик")
                                .disabled(state.busy)
                                .on_click(move |_, window, cx| on_new_draft(window, cx)),
                        )
                    })
                    .when(
                        state.active_project.is_none()
                            && state.draft_scenes.len() < MAX_STORYBOARD_SCENES,
                        |row| {
                            row.child(
                                Button::new("studio-add-scene")
                                    .outline()
                                    .label("+ Сцена")
                                    .on_click(move |_, window, cx| on_add_scene(window, cx)),
                            )
                        },
                    ),
            )
            .when(!state.projects.is_empty(), |box_el| {
                box_el.child(
                    v_flex()
                        .pt(px(8.))
                        .border_t_1()
                        .border_color(theme::border_subtle())
                        .gap(px(6.))
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_dim())
                                .child("Сохранённые проекты"),
                        )
                        .child(project_chips),
                )
            }),
    );

    if let Some(note) = estimate_line {
        root = root.child(
            h_flex()
                .w_full()
                .px(px(14.))
                .py(px(10.))
                .rounded(px(10.))
                .bg(theme::accent_soft())
                .border_1()
                .border_color(theme::accent_border())
                .items_center()
                .justify_between()
                .gap(px(10.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_xs()
                        .text_color(theme::text_primary())
                        .child(SharedString::from(note)),
                ),
        );
    }

    root = root.child(
        v_flex()
            .w_full()
            .p(px(18.))
            .gap(px(12.))
            .rounded(px(14.))
            .bg(theme::bg_surface())
            .border_1()
            .border_color(theme::border_subtle())
            .child(
                h_flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(theme::text_primary())
                            .child("Редактор сцены"),
                    )
                    .child(scene_tabs),
            )
            .child(
                v_flex()
                    .gap(px(5.))
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child("Описание картинки сцены"),
                    )
                    .child(Input::new(scene_prompt_input).w_full()),
            )
            .child(
                v_flex()
                    .gap(px(5.))
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child("Текст озвучки сцены"),
                    )
                    .child(Input::new(scene_narration_input).w_full()),
            )
            .child(
                h_flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        Button::new("studio-save-scene")
                            .outline()
                            .label("Сохранить сцену")
                            .disabled(state.busy)
                            .on_click(move |_, window, cx| on_save_scene(window, cx)),
                    )
                    .when(state.active_project.is_some(), |row| {
                        let gen_label = if state.busy {
                            "Генерирую…".to_owned()
                        } else if img_cooldown > 0 {
                            format_cooldown_label(img_cooldown)
                        } else {
                            "Сгенерировать недостающие сцены".to_owned()
                        };
                        row.child(
                            Button::new("studio-gen-missing")
                                .primary()
                                .label(gen_label)
                                .disabled(state.busy || storyboard_gen_blocked)
                                .on_click(move |_, window, cx| {
                                    on_generate_missing_scenes(window, cx)
                                }),
                        )
                        .when(ffmpeg_ready, |r| {
                            r.child(
                                Button::new("studio-render-mp4")
                                    .outline()
                                    .label("Собрать MP4")
                                    .disabled(state.busy)
                                    .on_click(move |_, window, cx| on_render_mp4(window, cx)),
                            )
                        })
                        .child(
                            Button::new("studio-export-bundle")
                                .outline()
                                .label("Экспортировать комплект")
                                .disabled(state.busy)
                                .on_click(move |_, window, cx| on_export_bundle(window, cx)),
                        )
                        .when(state.incomplete_export_offered, |r| {
                            r.child(
                                Button::new("studio-export-draft-bundle")
                                    .outline()
                                    .label(DRAFT_EXPORT_LABEL_RU)
                                    .disabled(state.busy)
                                    .on_click(move |_, window, cx| {
                                        on_export_draft_bundle(window, cx)
                                    }),
                            )
                        })
                    }),
            )
            .when(state.pending_nav_confirm.is_some(), |box_el| {
                box_el.child(
                    h_flex()
                        .w_full()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .p(px(10.))
                        .rounded(px(9.))
                        .bg(theme::warning_soft())
                        .border_1()
                        .border_color(theme::warning())
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .text_color(theme::text_primary())
                                .child(DIRTY_SCENE_PROMPT_RU),
                        )
                        .child(
                            h_flex()
                                .flex_none()
                                .gap(px(6.))
                                .child(
                                    Button::new("studio-nav-save")
                                        .primary()
                                        .label("Сохранить")
                                        .on_click(move |_, window, cx| {
                                            on_confirm_nav_save(window, cx)
                                        }),
                                )
                                .child(
                                    Button::new("studio-nav-discard")
                                        .outline()
                                        .label("Отбросить")
                                        .on_click(move |_, window, cx| {
                                            on_confirm_nav_discard(window, cx)
                                        }),
                                )
                                .child(
                                    Button::new("studio-nav-stay")
                                        .outline()
                                        .label("Остаться")
                                        .on_click(move |_, window, cx| on_cancel_nav(window, cx)),
                                ),
                        ),
                )
            }),
    );

    if let Some(bundle) = state.active_project.as_ref() {
        let on_regen_img = std::rc::Rc::new(on_regenerate_scene_image);
        let on_regen_aud = std::rc::Rc::new(on_regenerate_scene_audio);
        let mut scenes_list = v_flex()
            .w_full()
            .p(px(16.))
            .gap(px(8.))
            .rounded(px(14.))
            .bg(theme::bg_surface())
            .border_1()
            .border_color(theme::border_subtle())
            .child(
                div()
                    .text_sm()
                    .font_semibold()
                    .text_color(theme::text_primary())
                    .child(SharedString::from(format!(
                        "Сцены проекта «{}»",
                        bundle.project.title
                    ))),
            );
        for scene in &bundle.scenes {
            let sid = scene.id;
            let img_cb = std::rc::Rc::clone(&on_regen_img);
            let aud_cb = std::rc::Rc::clone(&on_regen_aud);
            let img_badge = if scene.image_asset_id.is_some() {
                ("Фото готово", theme::success())
            } else {
                ("Фото не создано", theme::text_dim())
            };
            let aud_badge = if scene.audio_asset_id.is_some() {
                ("Озвучка готова", theme::success())
            } else {
                ("Озвучка не создана", theme::text_dim())
            };

            scenes_list = scenes_list.child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .p(px(10.))
                    .rounded(px(9.))
                    .bg(theme::bg_canvas())
                    .border_1()
                    .border_color(theme::border_subtle())
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.))
                            .child(
                                h_flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_semibold()
                                            .text_color(theme::text_primary())
                                            .child(SharedString::from(format!(
                                                "Сцена {} · {}",
                                                scene.position + 1,
                                                format_duration_sec(scene.duration_ms)
                                            ))),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(img_badge.1)
                                            .child(img_badge.0),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(aud_badge.1)
                                            .child(aud_badge.0),
                                    ),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .font_family(mono_font.clone())
                                    .text_xs()
                                    .text_color(theme::text_muted())
                                    .child(SharedString::from(scene.prompt.clone())),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_none()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                Button::new(SharedString::from(format!("regen-img-{sid}")))
                                    .outline()
                                    .label("Отвязать фото")
                                    .disabled(state.busy || scene.image_asset_id.is_none())
                                    .on_click(move |_, window, cx| img_cb(sid, window, cx)),
                            )
                            .child(
                                Button::new(SharedString::from(format!("regen-aud-{sid}")))
                                    .outline()
                                    .label("Отвязать озвучку")
                                    .disabled(state.busy || scene.audio_asset_id.is_none())
                                    .on_click(move |_, window, cx| aud_cb(sid, window, cx)),
                            ),
                    ),
            );
        }

        if let Some((unbind_sid, slot)) = state.pending_unbind {
            scenes_list = scenes_list.child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .p(px(10.))
                    .rounded(px(9.))
                    .bg(theme::warning_soft())
                    .border_1()
                    .border_color(theme::warning())
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(theme::text_primary())
                            .child(SharedString::from(format!(
                                "{UNBIND_CONFIRM_RU} (сцена #{unbind_sid}, {})",
                                slot.label_ru()
                            ))),
                    )
                    .child(
                        h_flex()
                            .flex_none()
                            .gap(px(6.))
                            .child(
                                Button::new("studio-unbind-cancel")
                                    .primary()
                                    .label("Отмена")
                                    .on_click(move |_, window, cx| on_cancel_unbind(window, cx)),
                            )
                            .child(
                                Button::new("studio-unbind-confirm")
                                    .outline()
                                    .label("Отвязать")
                                    .on_click(move |_, window, cx| on_confirm_unbind(window, cx)),
                            ),
                    ),
            );
        }

        if let Some(export_dir) = state.last_export_dir.clone() {
            let cb = std::rc::Rc::clone(&on_open_path);
            let label = export_dir.display().to_string();
            scenes_list = scenes_list.child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .pt(px(4.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono_font.clone())
                            .text_xs()
                            .text_color(theme::success())
                            .child(SharedString::from(format!("Комплект: {label}"))),
                    )
                    .child(
                        Button::new("studio-open-export")
                            .outline()
                            .label("Открыть папку")
                            .on_click(move |_, window, cx| cb(export_dir.clone(), window, cx)),
                    ),
            );
        }
        if let Some(render_path) = state.last_render_path.clone() {
            let parent = render_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| render_path.clone());
            let cb = std::rc::Rc::clone(&on_open_path);
            let label = render_path.display().to_string();
            scenes_list = scenes_list.child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .pt(px(4.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono_font)
                            .text_xs()
                            .text_color(theme::success())
                            .child(SharedString::from(format!("MP4 готов: {label}"))),
                    )
                    .child(
                        Button::new("studio-open-render")
                            .outline()
                            .label("Открыть папку")
                            .on_click(move |_, window, cx| cb(parent.clone(), window, cx)),
                    ),
            );
        }

        root = root.child(scenes_list);
    }

    root
}

#[allow(clippy::too_many_arguments)]
fn render_edit_tab(
    state: &StudioState,
    has_workspace: bool,
    workspace_label: &str,
    ffmpeg_ready: bool,
    edit_input: &gpui::Entity<InputState>,
    edit_arg1: &gpui::Entity<InputState>,
    edit_arg2: &gpui::Entity<InputState>,
    mono_font: SharedString,
    on_select_edit_kind: UiValueAction<EditOpKind>,
    on_select_edit_crop: UiValueAction<AspectRatio>,
    on_preview_edit: UiAction,
    on_run_edit: UiAction,
    on_open_path: OpenPathAction,
) -> impl IntoElement {
    let on_kind = std::rc::Rc::new(on_select_edit_kind);
    let mut ops = h_flex().flex_wrap().items_center().gap(px(6.));
    for &kind in &EditOpKind::ALL {
        let cb = std::rc::Rc::clone(&on_kind);
        ops = ops.child(chip_button(
            format!("studio-edit-op-{}", kind.label_ru()),
            kind.label_ru(),
            state.edit_op_kind == kind,
            move |_, window, cx| cb(kind, window, cx),
        ));
    }

    let on_crop = std::rc::Rc::new(on_select_edit_crop);
    let param_block = match state.edit_op_kind {
        EditOpKind::Trim => h_flex()
            .w_full()
            .gap(px(10.))
            .child(
                v_flex()
                    .flex_1()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child("Начало (сек)"),
                    )
                    .child(Input::new(edit_arg1).w_full()),
            )
            .child(
                v_flex()
                    .flex_1()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child("Конец (сек)"),
                    )
                    .child(Input::new(edit_arg2).w_full()),
            )
            .into_any_element(),
        EditOpKind::Crop => h_flex()
            .gap(px(6.))
            .child(chip_button(
                "studio-edit-crop-9x16",
                AspectRatio::Portrait9x16.label_ru(),
                state.edit_crop_aspect == AspectRatio::Portrait9x16,
                {
                    let cb = std::rc::Rc::clone(&on_crop);
                    move |_, window, cx| cb(AspectRatio::Portrait9x16, window, cx)
                },
            ))
            .child(chip_button(
                "studio-edit-crop-16x9",
                AspectRatio::Landscape16x9.label_ru(),
                state.edit_crop_aspect == AspectRatio::Landscape16x9,
                {
                    let cb = std::rc::Rc::clone(&on_crop);
                    move |_, window, cx| cb(AspectRatio::Landscape16x9, window, cx)
                },
            ))
            .into_any_element(),
        EditOpKind::ReplaceAudio => v_flex()
            .w_full()
            .gap(px(4.))
            .child(
                div()
                    .text_xs()
                    .text_color(theme::text_muted())
                    .child("Путь к новому аудиофайлу (внутри папки проекта)"),
            )
            .child(Input::new(edit_arg1).w_full())
            .into_any_element(),
        EditOpKind::BurnSubtitles => v_flex()
            .w_full()
            .gap(px(4.))
            .child(
                div()
                    .text_xs()
                    .text_color(theme::text_muted())
                    .child("Путь к файлу субтитров .srt (внутри папки проекта)"),
            )
            .child(Input::new(edit_arg1).w_full())
            .into_any_element(),
        EditOpKind::Compress => v_flex()
            .w_full()
            .gap(px(4.))
            .child(
                div()
                    .text_xs()
                    .text_color(theme::text_muted())
                    .child("Целевой размер файла (МБ, 1–500)"),
            )
            .child(Input::new(edit_arg1).w_full())
            .into_any_element(),
    };

    v_flex()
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
                .gap(px(8.))
                .child(
                    div()
                        .text_sm()
                        .font_semibold()
                        .text_color(theme::text_primary())
                        .child("Локальный монтаж (исходник не перезаписывается)"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(if has_workspace {
                            theme::text_muted()
                        } else {
                            theme::warning()
                        })
                        .child(SharedString::from(if has_workspace {
                            format!("Папка: {workspace_label}")
                        } else {
                            "Выберите папку проекта".to_owned()
                        })),
                ),
        )
        .when(!ffmpeg_ready, |el| {
            el.child(
                div()
                    .px(px(10.))
                    .py(px(8.))
                    .rounded(px(8.))
                    .bg(theme::danger_soft())
                    .text_xs()
                    .text_color(theme::warning())
                    .child("FFmpeg не найден на компьютере. Для локального монтажа установите FFmpeg."),
            )
        })
        .child(
            v_flex()
                .gap(px(4.))
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_muted())
                        .child("Исходное видео (относительный путь в папке проекта)"),
                )
                .child(Input::new(edit_input).w_full()),
        )
        .child(ops)
        .child(param_block)
        .child(
            h_flex()
                .flex_wrap()
                .items_center()
                .gap(px(8.))
                .child(
                    Button::new("studio-edit-preview")
                        .outline()
                        .label("Проверить план монтажа")
                        .disabled(state.busy || !has_workspace)
                        .on_click(move |_, window, cx| on_preview_edit(window, cx)),
                )
                .child(
                    Button::new("studio-edit-run")
                        .primary()
                        .label("Запустить монтаж")
                        .disabled(state.busy || !ffmpeg_ready || state.checked_edit.is_none())
                        .on_click(move |_, window, cx| on_run_edit(window, cx)),
                ),
        )
        .when_some(state.edit_preview.clone(), |el, preview| {
            el.child(
                div()
                    .w_full()
                    .p(px(10.))
                    .rounded(px(8.))
                    .bg(theme::bg_code())
                    .border_1()
                    .border_color(theme::border_subtle())
                    .font_family(mono_font.clone())
                    .text_xs()
                    .text_color(theme::text_primary())
                    .child(SharedString::from(preview)),
            )
        })
        .when_some(state.last_render_path.clone(), |el, out| {
            let parent = out
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| out.clone());
            let label = out.display().to_string();
            el.child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono_font)
                            .text_xs()
                            .text_color(theme::success())
                            .child(SharedString::from(format!("Готовый файл: {label}"))),
                    )
                    .child(
                        Button::new("studio-edit-open-out")
                            .outline()
                            .label("Открыть папку")
                            .on_click(move |_, window, cx| {
                                on_open_path(parent.clone(), window, cx)
                            }),
                    ),
            )
        })
}

fn render_asset_list(
    title: &'static str,
    empty_label: &'static str,
    assets: &[MediaAsset],
    media_root: Option<&Path>,
    mono_font: SharedString,
    on_open_path: OpenPathAction,
) -> impl IntoElement {
    let mut card = v_flex()
        .w_full()
        .p(px(16.))
        .gap(px(8.))
        .rounded(px(14.))
        .bg(theme::bg_surface())
        .border_1()
        .border_color(theme::border_subtle())
        .child(
            div()
                .text_sm()
                .font_semibold()
                .text_color(theme::text_primary())
                .child(title),
        );

    if assets.is_empty() {
        return card.child(
            div()
                .text_xs()
                .text_color(theme::text_dim())
                .child(empty_label),
        );
    }

    for asset in assets.iter().take(12) {
        let aid = asset.id;
        let full_path = media_root
            .map(|r| r.join(&asset.relative_path))
            .unwrap_or_else(|| PathBuf::from(&asset.relative_path));
        let open_dir = full_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| full_path.clone());
        let cb = std::rc::Rc::clone(&on_open_path);
        let dims = match (asset.width, asset.height) {
            (Some(w), Some(h)) => format!(" · {w}×{h}"),
            _ => String::new(),
        };

        card = card.child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .px(px(10.))
                .py(px(7.))
                .rounded(px(8.))
                .bg(theme::bg_canvas())
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.))
                        .child(
                            div()
                                .truncate()
                                .font_family(mono_font.clone())
                                .text_xs()
                                .text_color(theme::text_primary())
                                .child(SharedString::from(asset.relative_path.clone())),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_dim())
                                .child(SharedString::from(format!(
                                    "{}{dims}",
                                    format_file_size(asset.bytes)
                                ))),
                        ),
                )
                .child(
                    Button::new(SharedString::from(format!("studio-asset-open-{aid}")))
                        .outline()
                        .label("Открыть папку")
                        .on_click(move |_, window, cx| cb(open_dir.clone(), window, cx)),
                ),
        );
    }

    card
}

fn quota_badge(label: String, color: gpui::Hsla) -> impl IntoElement {
    div()
        .px(px(9.))
        .py(px(4.))
        .rounded(px(999.))
        .bg(theme::bg_surface())
        .border_1()
        .border_color(theme::border_subtle())
        .text_xs()
        .font_medium()
        .text_color(color)
        .child(SharedString::from(label))
}

fn render_recipient_selector(
    id_prefix: &str,
    label: &str,
    selected: &Recipient,
    profiles: &[MediaEndpointProfile],
    status: Option<&Result<EndpointSnapshot, String>>,
    on_select: UiValueAction<Recipient>,
) -> impl IntoElement {
    let on_select = std::rc::Rc::new(on_select);
    let mut chips = h_flex().flex_wrap().items_center().gap(px(6.));
    chips = chips.child(chip_button(
        format!("studio-rcpt-{id_prefix}-default"),
        MEDIA_RECIPIENT_DEFAULT_LABEL_RU,
        !selected.is_saved(),
        {
            let cb = std::rc::Rc::clone(&on_select);
            move |_, window, cx| cb(Recipient::AppDefault, window, cx)
        },
    ));
    for profile in profiles {
        let active = selected.saved_id() == Some(profile.id.as_str());
        let pid = profile.id.clone();
        let cb = std::rc::Rc::clone(&on_select);
        chips = chips.child(chip_button(
            format!("studio-rcpt-{id_prefix}-{}", profile.id),
            profile.display_name.clone(),
            active,
            move |_, window, cx| cb(Recipient::Saved(pid.clone()), window, cx),
        ));
    }

    let badge_line = match status {
        Some(Ok(snap)) => Some((snap.recipient_badge_ru(), false)),
        Some(Err(_)) if selected.is_saved() => {
            Some((MEDIA_PROFILE_UNAVAILABLE_RU.to_owned(), true))
        }
        Some(Err(msg)) => Some((msg.clone(), true)),
        None if selected.is_saved() => Some((MEDIA_PROFILE_UNAVAILABLE_RU.to_owned(), true)),
        None => None,
    };

    v_flex()
        .w_full()
        .p(px(12.))
        .gap(px(8.))
        .rounded(px(12.))
        .bg(theme::bg_surface())
        .border_1()
        .border_color(if matches!(badge_line, Some((_, true))) {
            theme::warning()
        } else {
            theme::border_subtle()
        })
        .child(
            h_flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    div()
                        .text_xs()
                        .font_semibold()
                        .text_color(theme::text_muted())
                        .child(SharedString::from(label.to_owned())),
                )
                .child(chips),
        )
        .when_some(badge_line, |col, (text, is_warn)| {
            col.child(
                div()
                    .w_full()
                    .px(px(10.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .bg(if is_warn {
                        theme::warning_soft()
                    } else {
                        theme::bg_canvas()
                    })
                    .border_1()
                    .border_color(if is_warn {
                        theme::warning()
                    } else {
                        theme::border_subtle()
                    })
                    .text_xs()
                    .text_color(if is_warn {
                        theme::text_primary()
                    } else {
                        theme::text_muted()
                    })
                    .child(SharedString::from(text)),
            )
        })
}

fn chip_button(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id.into())
        .px(px(10.))
        .py(px(5.))
        .rounded(px(8.))
        .cursor_pointer()
        .border_1()
        .when(active, |s| {
            s.bg(theme::accent_soft())
                .border_color(theme::accent_border())
                .text_color(theme::text_primary())
        })
        .when(!active, |s| {
            s.bg(theme::bg_canvas())
                .border_color(theme::border_subtle())
                .text_color(theme::text_muted())
                .hover(|h| h.bg(theme::bg_hover()))
        })
        .text_xs()
        .font_medium()
        .on_click(on_click)
        .child(label.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubneuro_core::MediaScene;

    #[test]
    fn formats_quota_badges_cooldown_and_sizes() {
        assert_eq!(format_quota_slots_badge("Фото", 5, 5), "Фото: 5/5 · 0 кр.");
        assert_eq!(
            format_remaining_today(18, 20),
            "Осталось сегодня: 18 из 20 · 0 кр."
        );
        assert_eq!(format_cooldown_label(46), "Пауза 46 с");
        assert_eq!(format_wait_duration_ru(92), "1 мин 32 с");
        assert_eq!(format_file_size(512), "512 Б");
        assert_eq!(format_file_size(2048), "2 КБ");
        assert_eq!(format_duration_sec(4000), "4 с");
        assert_eq!(format_duration_sec(4500), "4.5 с");
    }

    #[test]
    fn formats_storyboard_estimate_honestly() {
        let quota = MediaQuotaSnapshot {
            scope: "s".to_owned(),
            utc_day: "2026-12-26".to_owned(),
            images_used_today: 0,
            images_limit_today: 5,
            images_remaining_today: 5,
            image_cooldown_remaining_secs: 0,
            image_blocked_until: 0,
            speech_used_today: 0,
            speech_limit_today: 20,
            speech_remaining_today: 20,
            tts_rpm_limit: 6,
            tts_rpm_remaining: 6,
            tts_cooldown_remaining_secs: 0,
            tts_blocked_until: 0,
        };
        let scenes: Vec<MediaScene> = (0..3)
            .map(|i| MediaScene {
                id: i + 1,
                project_id: 1,
                position: i as u32,
                prompt: "Сцена".to_owned(),
                narration: "Короткий текст".to_owned(),
                voice: VoicePreset::Svetlana,
                image_asset_id: None,
                audio_asset_id: None,
                duration_ms: 4_000,
                revision: 1,
            })
            .collect();
        let est = estimate_storyboard(&scenes, &quota);
        let text = format_storyboard_estimate(&est);
        assert!(text.contains("Фото: 3 из 5"));
        assert!(text.contains("Озвучка: 3 из 20"));
        assert!(text.contains("0 кр."));
        assert!(text.contains("ожидание от"));

        let custom_badge = format_quota_slots_badge_for_endpoint("Фото", 5, 5, false);
        assert_eq!(custom_badge, "Фото: 5/5");
        assert!(!custom_badge.contains("0 кр."));

        let custom_speech = format_speech_quota_line_for_endpoint(18, 20, false);
        assert!(!custom_speech.contains("0 кр."));
        assert!(format_speech_quota_line_for_endpoint(18, 20, true).contains("0 кр."));

        let custom_est = format_storyboard_estimate_for_endpoint(&est, false);
        assert!(!custom_est.contains("0 кр."));
        assert!(custom_est.contains("тариф API"));

        let custom_note = studio_photo_pricing_note(false);
        assert!(!custom_note.contains("0 кр."));
        assert!(!custom_note.contains("0 кредитов"));
        assert!(!custom_note.contains("deepseek"));
        assert!(studio_photo_pricing_note(true).contains("0 кр."));
        assert!(!studio_photo_pricing_note(true).contains("deepseek"));
        assert!(!studio_subtitle_ru(false).to_lowercase().contains("бесплатн"));
    }

    #[test]
    fn detects_media_prompts_without_hijacking_coding() {
        assert_eq!(
            looks_like_media_prompt("Сгенерируй фото уютной кофейни утром").map(|h| h.tab),
            Some(StudioTab::Photo)
        );
        assert_eq!(
            looks_like_media_prompt("Озвучь этот текст спокойным голосом").map(|h| h.tab),
            Some(StudioTab::Speech)
        );
        assert_eq!(
            looks_like_media_prompt("Сделай ролик для shorts из 3 сцен").map(|h| h.tab),
            Some(StudioTab::Storyboard)
        );
        assert_eq!(
            looks_like_media_prompt("Обрежь видео с 5 по 15 секунду").map(|h| h.tab),
            Some(StudioTab::Edit)
        );
        assert!(looks_like_media_prompt("Исправь ошибку в src/main.rs").is_none());
        assert!(looks_like_media_prompt("ок").is_none());
    }

    #[test]
    fn validates_all_edit_op_variants_and_sanitizes_prompt() {
        assert!(matches!(
            parse_edit_op(EditOpKind::Trim, "2", "10.5", AspectRatio::Portrait9x16),
            Ok(EditOp::Trim {
                start_ms: 2_000,
                end_ms: 10_500
            })
        ));
        assert!(parse_edit_op(EditOpKind::Trim, "10", "5", AspectRatio::Portrait9x16).is_err());
        assert!(matches!(
            parse_edit_op(EditOpKind::Crop, "", "", AspectRatio::Landscape16x9),
            Ok(EditOp::Crop {
                aspect: AspectRatio::Landscape16x9
            })
        ));
        assert!(parse_edit_op(EditOpKind::ReplaceAudio, "", "", AspectRatio::Portrait9x16).is_err());
        assert!(
            parse_edit_op(
                EditOpKind::BurnSubtitles,
                "subs.srt",
                "",
                AspectRatio::Portrait9x16
            )
            .is_ok()
        );
        assert!(parse_edit_op(EditOpKind::Compress, "25", "", AspectRatio::Portrait9x16).is_ok());

        let long = format!("«{}»", "а".repeat(700));
        let sanitized = sanitize_improved_prompt(&long);
        assert_eq!(sanitized.chars().count(), MAX_IMAGE_PROMPT_CHARS);
        assert!(!sanitized.starts_with('«'));
    }

    #[test]
    fn studio_state_blocks_saved_recipient_without_verified_snapshot() {
        use hubneuro_core::media::MediaKind;

        let mut state = StudioState::default();
        assert!(!state.is_endpoint_blocked(MediaKind::Image));
        assert!(state.recipient_is_hubneuro_default(MediaKind::Image, true));

        state.image_recipient = Recipient::Saved("custom".to_owned());
        state.image_endpoint_status = None;
        assert!(state.is_endpoint_blocked(MediaKind::Image));
        assert!(!state.recipient_is_hubneuro_default(MediaKind::Image, true));
        assert!(state.recipient_is_hubneuro_default(MediaKind::Speech, true));

        state.image_endpoint_status = Some(Err(MEDIA_PROFILE_UNAVAILABLE_RU.to_owned()));
        assert!(state.is_endpoint_blocked(MediaKind::Image));

        state.image_endpoint_status = Some(Ok(EndpointSnapshot {
            profile_id: "custom".to_owned(),
            origin: "https://media.example.com:443".to_owned(),
            base_url: "https://media.example.com/v1".to_owned(),
            model: "img-v2".to_owned(),
            modality: MediaKind::Image,
            adapter_version: "openai-media-v1",
            profile_sha256: [0u8; 32],
        }));
        assert!(!state.is_endpoint_blocked(MediaKind::Image));
        assert_eq!(
            state
                .image_endpoint_status
                .as_ref()
                .and_then(|r| r.as_ref().ok())
                .map(|s| s.recipient_badge_ru()),
            Some("Получатель: https://media.example.com:443 · модель: img-v2".to_owned())
        );
    }
}
