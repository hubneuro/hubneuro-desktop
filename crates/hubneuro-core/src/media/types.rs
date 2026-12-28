use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::config::{AppConfig, SecretString};
use crate::security::{JailError, sha256_hex};
use crate::storage::StorageError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Image,
    Speech,
    Video,
    Subtitle,
}

impl MediaKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Speech => "speech",
            Self::Video => "video",
            Self::Subtitle => "subtitle",
        }
    }

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Image => "Фото",
            Self::Speech => "Озвучка",
            Self::Video => "Ролик",
            Self::Subtitle => "Субтитры",
        }
    }
}

impl fmt::Display for MediaKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MediaKind {
    type Err = MediaError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "image" | "photo" | "png" => Ok(Self::Image),
            "speech" | "audio" | "tts" => Ok(Self::Speech),
            "video" | "mp4" => Ok(Self::Video),
            "subtitle" | "subtitles" | "srt" => Ok(Self::Subtitle),
            other => Err(MediaError::InvalidInput(format!(
                "неизвестный тип медиа: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ImageSize {
    #[serde(rename = "512x512")]
    S512,
    #[serde(rename = "768x768")]
    S768,
    #[default]
    #[serde(rename = "1024x1024")]
    S1024,
    #[serde(rename = "1024x1536")]
    Portrait9x16,
    #[serde(rename = "1536x1024")]
    Landscape16x9,
}

impl ImageSize {
    pub const ALL: &'static [Self] = &[
        Self::S1024,
        Self::Portrait9x16,
        Self::Landscape16x9,
        Self::S768,
        Self::S512,
    ];

    pub const fn as_api_str(self) -> &'static str {
        match self {
            Self::S512 => "512x512",
            Self::S768 => "768x768",
            Self::S1024 => "1024x1024",
            Self::Portrait9x16 => "1024x1536",
            Self::Landscape16x9 => "1536x1024",
        }
    }

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::S512 => "512×512 (квадрат, компактно)",
            Self::S768 => "768×768 (квадрат)",
            Self::S1024 => "1024×1024 (квадрат HD)",
            Self::Portrait9x16 => "1024×1536 (вертикальное 9:16)",
            Self::Landscape16x9 => "1536×1024 (горизонтальное 16:9)",
        }
    }

    pub const fn dimensions(self) -> (u32, u32) {
        match self {
            Self::S512 => (512, 512),
            Self::S768 => (768, 768),
            Self::S1024 => (1024, 1024),
            Self::Portrait9x16 => (1024, 1536),
            Self::Landscape16x9 => (1536, 1024),
        }
    }
}

impl fmt::Display for ImageSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_api_str())
    }
}

impl FromStr for ImageSize {
    type Err = MediaError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().replace('×', "x").as_str() {
            "512x512" | "512" => Ok(Self::S512),
            "768x768" | "768" => Ok(Self::S768),
            "1024x1024" | "1024" | "square" => Ok(Self::S1024),
            "1024x1536" | "9:16" | "portrait" => Ok(Self::Portrait9x16),
            "1536x1024" | "16:9" | "landscape" => Ok(Self::Landscape16x9),
            other => Err(MediaError::InvalidInput(format!(
                "неподдерживаемый размер изображения: {other} (допустимы 512x512, 768x768, 1024x1024, 1024x1536, 1536x1024)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AspectRatio {
    #[default]
    #[serde(rename = "9:16")]
    Portrait9x16,
    #[serde(rename = "16:9")]
    Landscape16x9,
}

impl AspectRatio {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Portrait9x16 => "9:16",
            Self::Landscape16x9 => "16:9",
        }
    }

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Portrait9x16 => "9:16 (1080×1920, вертикальный)",
            Self::Landscape16x9 => "16:9 (1920×1080, горизонтальный)",
        }
    }

    pub const fn dimensions(self) -> (u32, u32) {
        match self {
            Self::Portrait9x16 => (1080, 1920),
            Self::Landscape16x9 => (1920, 1080),
        }
    }

    pub const fn default_image_size(self) -> ImageSize {
        match self {
            Self::Portrait9x16 => ImageSize::Portrait9x16,
            Self::Landscape16x9 => ImageSize::Landscape16x9,
        }
    }
}

impl fmt::Display for AspectRatio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AspectRatio {
    type Err = MediaError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "9:16" | "9x16" | "portrait" | "vertical" => Ok(Self::Portrait9x16),
            "16:9" | "16x9" | "landscape" | "horizontal" => Ok(Self::Landscape16x9),
            other => Err(MediaError::InvalidInput(format!(
                "неподдерживаемый формат кадра: {other} (допустимы 9:16 и 16:9)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoicePreset {
    #[default]
    Svetlana,
    Dmitry,
    Alloy,
    Nova,
    Shimmer,
    Coral,
    Onyx,
    Echo,
    Fable,
    Ash,
    Aria,
    Guy,
}

impl VoicePreset {
    pub const ALL: &'static [Self] = &[
        Self::Svetlana,
        Self::Dmitry,
        Self::Alloy,
        Self::Nova,
        Self::Shimmer,
        Self::Coral,
        Self::Onyx,
        Self::Echo,
        Self::Fable,
        Self::Ash,
        Self::Aria,
        Self::Guy,
    ];

    pub const fn as_api_str(self) -> &'static str {
        match self {
            Self::Svetlana => "svetlana",
            Self::Dmitry => "dmitry",
            Self::Alloy => "alloy",
            Self::Nova => "nova",
            Self::Shimmer => "shimmer",
            Self::Coral => "coral",
            Self::Onyx => "onyx",
            Self::Echo => "echo",
            Self::Fable => "fable",
            Self::Ash => "ash",
            Self::Aria => "aria",
            Self::Guy => "guy",
        }
    }

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Svetlana => "Светлана (RU, жен.)",
            Self::Dmitry => "Дмитрий (RU, муж.)",
            Self::Alloy => "Alloy (нейтральный)",
            Self::Nova => "Nova (живой, жен.)",
            Self::Shimmer => "Shimmer (мягкий, жен.)",
            Self::Coral => "Coral (тёплый, жен.)",
            Self::Onyx => "Onyx (глубокий, муж.)",
            Self::Echo => "Echo (спокойный, муж.)",
            Self::Fable => "Fable (рассказчик)",
            Self::Ash => "Ash (чистый, муж.)",
            Self::Aria => "Aria (EN, жен.)",
            Self::Guy => "Guy (EN, муж.)",
        }
    }
}

impl fmt::Display for VoicePreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_api_str())
    }
}

impl FromStr for VoicePreset {
    type Err = MediaError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "svetlana" | "светлана" => Ok(Self::Svetlana),
            "dmitry" | "dmitrii" | "дмитрий" => Ok(Self::Dmitry),
            "alloy" => Ok(Self::Alloy),
            "nova" => Ok(Self::Nova),
            "shimmer" => Ok(Self::Shimmer),
            "coral" => Ok(Self::Coral),
            "onyx" => Ok(Self::Onyx),
            "echo" => Ok(Self::Echo),
            "fable" => Ok(Self::Fable),
            "ash" => Ok(Self::Ash),
            "aria" => Ok(Self::Aria),
            "guy" => Ok(Self::Guy),
            other => Err(MediaError::InvalidInput(format!(
                "неизвестный голос: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaJobState {
    Planned,
    Queued,
    Running,
    RetryWait,
    BlockedQuota,
    Uncertain,
    Succeeded,
    Failed,
    Cancelled,
}

impl MediaJobState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Queued => "queued",
            Self::Running => "running",
            Self::RetryWait => "retry_wait",
            Self::BlockedQuota => "blocked_quota",
            Self::Uncertain => "uncertain",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for MediaJobState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MediaJobState {
    type Err = MediaError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "planned" => Ok(Self::Planned),
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "retry_wait" => Ok(Self::RetryWait),
            "blocked_quota" => Ok(Self::BlockedQuota),
            "uncertain" => Ok(Self::Uncertain),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(MediaError::InvalidInput(format!(
                "неизвестное состояние задачи: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaQuotaState {
    Reserved,
    Sent,
    Confirmed,
    Rejected,
    Uncertain,
}

impl MediaQuotaState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Sent => "sent",
            Self::Confirmed => "confirmed",
            Self::Rejected => "rejected",
            Self::Uncertain => "uncertain",
        }
    }
}

impl fmt::Display for MediaQuotaState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MediaQuotaState {
    type Err = MediaError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "reserved" => Ok(Self::Reserved),
            "sent" => Ok(Self::Sent),
            "confirmed" => Ok(Self::Confirmed),
            "rejected" => Ok(Self::Rejected),
            "uncertain" => Ok(Self::Uncertain),
            other => Err(MediaError::InvalidInput(format!(
                "неизвестное состояние квоты: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaAsset {
    pub id: i64,
    pub kind: MediaKind,
    pub sha256: String,
    pub relative_path: String,
    pub mime: String,
    pub bytes: u64,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaProject {
    pub id: i64,
    pub title: String,
    pub aspect: AspectRatio,
    pub fps: u32,
    pub render_spec_json: String,
    pub revision: u32,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaScene {
    pub id: i64,
    pub project_id: i64,
    pub position: u32,
    pub prompt: String,
    pub narration: String,
    pub voice: VoicePreset,
    pub image_asset_id: Option<i64>,
    pub audio_asset_id: Option<i64>,
    pub duration_ms: u64,
    pub revision: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaProjectBundle {
    pub project: MediaProject,
    pub scenes: Vec<MediaScene>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaJob {
    pub id: i64,
    pub project_id: Option<i64>,
    pub scene_id: Option<i64>,
    pub kind: MediaKind,
    pub state: MediaJobState,
    pub input_json: String,
    pub input_hash: String,
    pub output_asset_id: Option<i64>,
    pub attempts: u32,
    pub next_run_at: Option<i64>,
    pub lease_until: Option<i64>,
    pub error_code: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaQuotaSnapshot {
    pub scope: String,
    pub utc_day: String,
    pub images_used_today: u32,
    pub images_limit_today: u32,
    pub images_remaining_today: u32,
    pub image_cooldown_remaining_secs: u64,
    pub image_blocked_until: i64,
    pub speech_used_today: u32,
    pub speech_limit_today: u32,
    pub speech_remaining_today: u32,
    pub tts_rpm_limit: u32,
    pub tts_rpm_remaining: u32,
    pub tts_cooldown_remaining_secs: u64,
    pub tts_blocked_until: i64,
}

/// Endpoint and secret credentials for media generation requests.
#[derive(Debug, Clone)]
pub struct MediaClientConfig {
    pub api_base_url: String,
    pub api_key: SecretString,
}

impl MediaClientConfig {
    pub fn new(api_base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            api_base_url: api_base_url.into().trim().trim_end_matches('/').to_owned(),
            api_key: SecretString::new(api_key),
        }
    }

    pub fn from_app_config(config: &AppConfig) -> Self {
        Self {
            api_base_url: config.api_base_url.trim().trim_end_matches('/').to_owned(),
            api_key: config.api_key.clone(),
        }
    }

    /// Returns a privacy-safe quota scope key derived without storing raw API keys in SQLite.
    pub fn scope_key(&self) -> String {
        media_scope_key(&self.api_base_url, self.api_key.expose_secret())
    }
}

/// Computes a stable hashed quota scope for an `(api_base_url, api_key)` pair.
pub fn media_scope_key(api_base_url: &str, api_key: &str) -> String {
    let material = format!(
        "{}\0{}",
        api_base_url.trim().trim_end_matches('/').to_ascii_lowercase(),
        api_key.trim()
    );
    let digest = sha256_hex(material.as_bytes());
    let prefix: String = digest.chars().take(16).collect();
    format!("acct-{prefix}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SceneRev {
    pub project: i64,
    pub project_rev: u32,
    pub scene: i64,
    pub scene_rev: u32,
}

impl SceneRev {
    pub fn from_bundle(project: &MediaProject, scene: &MediaScene) -> Self {
        Self {
            project: project.id,
            project_rev: project.revision,
            scene: scene.id,
            scene_rev: scene.revision,
        }
    }
}

/// Editable media slot inside one storyboard scene.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Slot {
    Image,
    Speech,
}

impl Slot {
    pub const fn as_kind(self) -> MediaKind {
        match self {
            Self::Image => MediaKind::Image,
            Self::Speech => MediaKind::Speech,
        }
    }

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Image => "фото",
            Self::Speech => "озвучку",
        }
    }
}

/// Validated editable fields applied atomically via `save_scene_cas`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenePatch {
    pub prompt: String,
    pub narration: String,
    pub voice: VoicePreset,
    pub duration_ms: u64,
}

/// Updated scene row paired with its new optimistic revision token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedScene {
    pub scene: MediaScene,
    pub rev: SceneRev,
}

/// Explicit outcome of binding a generated asset to a scene slot via `bind_asset_cas`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attachment {
    Attached(AppliedScene),
    StoredOnly { asset_id: i64, cause: MediaError },
}

/// One verified scene ready for deterministic timeline assembly or export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedScene {
    pub scene: MediaScene,
    pub image_path: Option<std::path::PathBuf>,
    pub audio_path: Option<std::path::PathBuf>,
    pub audio_duration_ms: Option<u64>,
}

/// Verified storyboard bundle checked against disk paths, sizes, SHA-256 digests, and durations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundle {
    pub project: MediaProject,
    pub scenes: Vec<VerifiedScene>,
    pub total_duration_ms: u64,
    pub missing_items: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MediaError {
    #[error("дневной лимит ({kind}): {limit}, повтор через {retry_after_secs} с")]
    DailyLimit {
        kind: MediaKind,
        limit: u32,
        retry_after_secs: u64,
    },
    #[error("лимит частоты ({kind}): повтор через {retry_after_secs} с ({message})")]
    RateLimited {
        kind: MediaKind,
        retry_after_secs: u64,
        message: String,
    },
    #[error("описание отклонено правилами безопасности: {message}")]
    ContentPolicy { message: String },
    #[error("временная ошибка сервера ({status}): {message}")]
    TransientUpstream { status: u16, message: String },
    #[error("конфликт версии: {0}")]
    Conflict(String),
    #[error("некорректные входные данные: {0}")]
    InvalidInput(String),
    #[error("ffmpeg недоступен: {0}")]
    FfmpegUnavailable(String),
    #[error("доступ к пути запрещён: {0}")]
    Jail(String),
    #[error("ошибка хранилища: {0}")]
    Storage(String),
    #[error("ошибка ввода-вывода: {0}")]
    Io(String),
    #[error("ошибка сети: {0}")]
    Network(String),
    #[error("операция отменена")]
    Cancelled,
}

impl MediaError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::DailyLimit {
                kind: MediaKind::Image,
                ..
            } => "image_daily_limit",
            Self::DailyLimit {
                kind: MediaKind::Speech,
                ..
            } => "tts_daily_limit",
            Self::DailyLimit { .. } => "media_daily_limit",
            Self::RateLimited {
                kind: MediaKind::Image,
                ..
            } => "image_rate_limited",
            Self::RateLimited {
                kind: MediaKind::Speech,
                ..
            } => "tts_rate_limited",
            Self::RateLimited { .. } => "media_rate_limited",
            Self::ContentPolicy { .. } => "content_policy_violation",
            Self::TransientUpstream { .. } => "transient_upstream",
            Self::Conflict(_) => "conflict",
            Self::InvalidInput(_) => "invalid_input",
            Self::FfmpegUnavailable(_) => "ffmpeg_unavailable",
            Self::Jail(_) => "jail_denied",
            Self::Storage(_) => "storage_error",
            Self::Io(_) => "io_error",
            Self::Network(_) => "network_error",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn user_message_ru(&self) -> String {
        match self {
            Self::DailyLimit {
                kind,
                limit,
                retry_after_secs,
            } => format!(
                "Дневной лимит для «{}» исчерпан ({limit} за сутки UTC). Следующая попытка через {} мин.",
                kind.label_ru(),
                retry_after_secs.div_ceil(60).max(1)
            ),
            Self::RateLimited {
                kind,
                retry_after_secs,
                ..
            } => format!(
                "Нужна короткая пауза для «{}» — подождите {retry_after_secs} с и повторите.",
                kind.label_ru()
            ),
            Self::ContentPolicy { message } => {
                if message.trim().is_empty() {
                    "Запрос отклонён правилами безопасности. Переформулируйте описание нейтрально."
                        .to_owned()
                } else {
                    format!(
                        "Запрос отклонён правилами безопасности: {message}. Слот не потрачен — переформулируйте описание."
                    )
                }
            }
            Self::TransientUpstream { status, message } => {
                if message.trim().is_empty() {
                    format!("Сервис временно недоступен (код {status}). Повторите позже.")
                } else {
                    format!("Сервис временно недоступен (код {status}): {message}")
                }
            }
            Self::Conflict(msg) => msg.clone(),
            Self::InvalidInput(msg) => msg.clone(),
            Self::FfmpegUnavailable(msg) => {
                if msg.trim().is_empty() {
                    "FFmpeg не найден на компьютере. Можно экспортировать готовый комплект (PNG, MP3 и SRT) для любого видеоредактора.".to_owned()
                } else {
                    format!("FFmpeg недоступен: {msg}. Можно экспортировать готовый комплект (PNG, MP3 и SRT).")
                }
            }
            Self::Jail(msg) => format!("Нельзя обратиться к файлу вне рабочей папки: {msg}"),
            Self::Storage(msg) => format!("Не удалось сохранить данные медиа-студии: {msg}"),
            Self::Io(msg) => format!("Ошибка работы с файлом: {msg}"),
            Self::Network(msg) => format!("Не удалось связаться с сервисом: {msg}"),
            Self::Cancelled => "Операция остановлена.".to_owned(),
        }
    }
}

impl From<StorageError> for MediaError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<JailError> for MediaError {
    fn from(err: JailError) -> Self {
        Self::Jail(err.to_string())
    }
}

impl From<std::io::Error> for MediaError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}
