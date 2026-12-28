//! Safe environment diagnostics (`hub doctor`) without executing unverified binaries.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::external_runtime::{
    ConsentStatus, ConsentStore, default_runtimes_dir, load_manifests_from_dir,
};
use crate::media::{MediaProfileStore, canonical_origin, detect_ffmpeg};
use crate::secrets::{DEFAULT_ACCOUNT, KeyringWithFallback, SecretStore};
use crate::security::redact_secrets;
use crate::setup_plan::SetupAction;
use crate::storage::{SCHEMA_VERSION, Storage, StorageError};

pub mod access;
pub mod network;

pub use access::{AccessError, AccessEvidence, AccessProbe, SafeAccessProbe, check_workspace_access};
pub use network::{
    MAX_PROBE_BODY_BYTES, MAX_PROBE_TIMEOUT, ProbeConsent, ProbePlan, classify_probe_response,
    diagnose_route,
};

pub const DOCTOR_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skipped,
}

impl CheckStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
        }
    }

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Pass => "OK",
            Self::Warn => "Внимание",
            Self::Fail => "Ошибка",
            Self::Skipped => "Пропущено",
        }
    }
}

/// One diagnostic check result emitted by [`run_doctor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub id: String,
    pub status: CheckStatus,
    pub code: String,
    pub message_ru: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<SetupAction>,
}

impl DoctorCheck {
    pub(crate) fn new_public(
        id: impl Into<String>,
        status: CheckStatus,
        code: impl Into<String>,
        message_ru: impl Into<String>,
        remediation: Option<SetupAction>,
    ) -> Self {
        Self::new(id, status, code, message_ru, remediation)
    }

    fn new(
        id: impl Into<String>,
        status: CheckStatus,
        code: impl Into<String>,
        message_ru: impl Into<String>,
        remediation: Option<SetupAction>,
    ) -> Self {
        Self {
            id: id.into(),
            status,
            code: code.into(),
            message_ru: redact_secrets(&message_ru.into()),
            remediation,
        }
    }
}

/// Structured diagnostics report suitable for both CLI `--json` and GPUI rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    /// Exit code contract: `0` when no check failed, `1` when any check failed.
    pub fn exit_code(&self) -> i32 {
        if self.has_failures() { 1 } else { 0 }
    }

    /// Serializes the report as pretty JSON guaranteed to contain no raw API keys.
    pub fn to_json_pretty(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|err| err.to_string())
    }

    /// Formats a human-readable Russian summary of all diagnostic checks.
    pub fn render_human_ru(&self) -> String {
        let mut out = String::from("Диагностика HubNeuro:\n");
        for check in &self.checks {
            let tag = match check.status {
                CheckStatus::Pass => "OK",
                CheckStatus::Warn => "ВНИМАНИЕ",
                CheckStatus::Fail => "ОШИБКА",
                CheckStatus::Skipped => "ПРОПУЩЕНО",
            };
            out.push_str(&format!("[{tag}] {}: {}\n", check.id, check.message_ru));
        }
        out
    }
}

/// Inputs for [`run_doctor`]. All paths are optional and never leak secret values.
#[derive(Default)]
pub struct DoctorInput<'a> {
    pub config: Option<&'a AppConfig>,
    pub db_path: Option<&'a Path>,
    pub runtimes_dir: Option<&'a Path>,
    pub media_profiles_path: Option<&'a Path>,
    pub ffmpeg_override: Option<&'a Path>,
    pub secret_store: Option<&'a dyn SecretStore>,
}

/// Runs read-only diagnostics across config, keychain, SQLite, FFmpeg, external
/// runtime manifests (without executing them), and BYOK media profiles.
pub fn run_doctor(input: DoctorInput<'_>) -> DoctorReport {
    let mut checks = Vec::new();
    let loaded_config;
    let config = match input.config {
        Some(cfg) => Some(cfg),
        None => match AppConfig::load() {
            Ok(cfg) => {
                loaded_config = cfg;
                Some(&loaded_config)
            }
            Err(_) => {
                checks.push(DoctorCheck::new(
                    "api_config",
                    CheckStatus::Fail,
                    "config_load_failed",
                    "Не удалось прочитать настройки. Проверьте файл конфигурации.",
                    Some(SetupAction::RestoreConfig),
                ));
                None
            }
        },
    };

    let advanced_mode = config.is_some_and(|c| c.advanced_mode);

    if let Some(cfg) = config {
        checks.push(check_api_config(cfg));
    }

    let keychain_check = check_keychain(input.secret_store);
    let keychain_has_key = keychain_check.code == "keychain_ok";
    checks.push(keychain_check);

    let (db_check, opened_storage) = check_sqlite(input.db_path);
    checks.push(db_check);

    checks.push(check_ffmpeg(input.ffmpeg_override));
    checks.push(check_proxy_env());

    let adv_status = if advanced_mode {
        CheckStatus::Pass
    } else {
        CheckStatus::Skipped
    };
    let adv_msg = if advanced_mode {
        "Расширенный режим (P2) включён."
    } else {
        "Расширенный режим (P2) выключен — используются только встроенные функции."
    };
    checks.push(DoctorCheck::new(
        "advanced_mode",
        adv_status,
        if advanced_mode {
            "advanced_mode_on"
        } else {
            "advanced_mode_off"
        },
        adv_msg,
        None,
    ));

    let default_rt_dir = default_runtimes_dir();
    let rt_dir = input.runtimes_dir.or(default_rt_dir.as_deref());
    checks.extend(check_runtimes(rt_dir, opened_storage.as_ref(), advanced_mode));

    let default_mp_path = MediaProfileStore::default_profiles_path();
    let mp_path = input.media_profiles_path.or(default_mp_path.as_deref());
    checks.extend(check_media_profiles(mp_path));

    if let Some(cfg) = config
        && !cfg.has_api_key()
        && !keychain_has_key
    {
        checks.push(DoctorCheck::new(
            "auth_summary",
            CheckStatus::Warn,
            "no_api_key_configured",
            "Ключ доступа ещё не сохранён ни в настройках, ни в системном хранилище ключей.",
            None,
        ));
    }

    DoctorReport {
        schema_version: DOCTOR_SCHEMA_VERSION,
        checks,
    }
}

fn check_api_config(cfg: &AppConfig) -> DoctorCheck {
    let trimmed = cfg.api_base_url.trim();
    if trimmed.is_empty() || !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return DoctorCheck::new(
            "api_config",
            CheckStatus::Fail,
            "invalid_api_base_url",
            "Адрес сервера API должен начинаться с https:// или http://.",
            Some(SetupAction::RestoreConfig),
        );
    }
    if cfg.has_api_key() {
        DoctorCheck::new(
            "api_config",
            CheckStatus::Pass,
            "api_config_ok",
            "Конфигурация API корректна, ключ задан.",
            None,
        )
    } else {
        DoctorCheck::new(
            "api_config",
            CheckStatus::Warn,
            "api_key_missing_in_config",
            "Адрес API задан, ключ в config.json отсутствует (проверяется системное хранилище).",
            None,
        )
    }
}

fn check_keychain(override_store: Option<&dyn SecretStore>) -> DoctorCheck {
    let default_store;
    let store: Option<&dyn SecretStore> = match override_store {
        Some(s) => Some(s),
        None => {
            default_store = KeyringWithFallback::default_store();
            default_store.as_ref().map(|s| s as &dyn SecretStore)
        }
    };
    let Some(store) = store else {
        return DoctorCheck::new(
            "keychain",
            CheckStatus::Warn,
            "keychain_unavailable",
            "Системное хранилище ключей недоступно.",
            None,
        );
    };
    match store.get(DEFAULT_ACCOUNT) {
        Ok(Some(secret)) if !secret.is_empty() => DoctorCheck::new(
            "keychain",
            CheckStatus::Pass,
            "keychain_ok",
            "Хранилище ключей доступно, ключ найден.",
            None,
        ),
        Ok(_) => DoctorCheck::new(
            "keychain",
            CheckStatus::Warn,
            "keychain_empty",
            "Хранилище ключей доступно, но ключ доступа не сохранён.",
            None,
        ),
        Err(err) => DoctorCheck::new(
            "keychain",
            CheckStatus::Warn,
            "keychain_error",
            format!("Не удалось проверить хранилище ключей: {err}"),
            None,
        ),
    }
}

fn check_sqlite(db_path: Option<&Path>) -> (DoctorCheck, Option<Storage>) {
    let default_db = Storage::default_path();
    let Some(path) = db_path.or(default_db.as_deref()) else {
        return (
            DoctorCheck::new(
                "sqlite",
                CheckStatus::Skipped,
                "db_path_unavailable",
                "Не удалось определить путь к локальной базе SQLite.",
                None,
            ),
            None,
        );
    };
    if !path.is_file() {
        return (
            DoctorCheck::new(
                "sqlite",
                CheckStatus::Skipped,
                "db_missing",
                "База истории ещё не создана.",
                None,
            ),
            None,
        );
    }
    let storage = match Storage::open_read_only(path) {
        Ok(s) => s,
        Err(StorageError::UnsupportedSchemaVersion { found, supported }) => {
            return (
                DoctorCheck::new(
                    "sqlite",
                    CheckStatus::Fail,
                    "db_schema_mismatch",
                    format!(
                        "Версия схемы SQLite {found} не совпадает с ожидаемой {supported}."
                    ),
                    None,
                ),
                None,
            );
        }
        Err(_) => {
            return (
                DoctorCheck::new(
                    "sqlite",
                    CheckStatus::Fail,
                    "db_open_failed",
                    "Не удалось открыть базу SQLite в режиме только чтения.",
                    None,
                ),
                None,
            );
        }
    };
    let quick_ok = storage.quick_check().unwrap_or(false);
    let version = storage.schema_version().unwrap_or(0);
    if !quick_ok {
        return (
            DoctorCheck::new(
                "sqlite",
                CheckStatus::Fail,
                "db_integrity_failed",
                "Проверка целостности SQLite (PRAGMA quick_check) завершилась ошибкой.",
                None,
            ),
            None,
        );
    }
    if version != SCHEMA_VERSION {
        return (
            DoctorCheck::new(
                "sqlite",
                CheckStatus::Fail,
                "db_schema_mismatch",
                format!("Версия схемы SQLite {version} не совпадает с ожидаемой {SCHEMA_VERSION}."),
                None,
            ),
            Some(storage),
        );
    }
    (
        DoctorCheck::new(
            "sqlite",
            CheckStatus::Pass,
            "db_ok",
            format!("База SQLite исправна (схема v{version}, quick_check: ok)."),
            None,
        ),
        Some(storage),
    )
}

fn check_ffmpeg(explicit: Option<&Path>) -> DoctorCheck {
    match detect_ffmpeg(explicit) {
        Some(info) => DoctorCheck::new(
            "ffmpeg",
            CheckStatus::Pass,
            "ffmpeg_ok",
            format!(
                "FFmpeg найден ({}): zoompan={}, xfade={}, subtitles={}.",
                info.version, info.has_zoompan, info.has_xfade, info.has_subtitles
            ),
            None,
        ),
        None => DoctorCheck::new(
            "ffmpeg",
            CheckStatus::Warn,
            "ffmpeg_missing",
            "FFmpeg не найден (необязателен: комплект PNG/MP3/SRT экспортируется без него).",
            None,
        ),
    }
}

fn check_proxy_env() -> DoctorCheck {
    let flags = [
        ("HTTP_PROXY", env_proxy_present("HTTP_PROXY", "http_proxy")),
        ("HTTPS_PROXY", env_proxy_present("HTTPS_PROXY", "https_proxy")),
        ("ALL_PROXY", env_proxy_present("ALL_PROXY", "all_proxy")),
        ("NO_PROXY", env_proxy_present("NO_PROXY", "no_proxy")),
    ];
    let any_set = flags.iter().any(|(_, present)| *present);
    let summary = flags
        .iter()
        .map(|(name, present)| format!("{name}={}", if *present { "задан" } else { "нет" }))
        .collect::<Vec<_>>()
        .join(", ");
    if any_set {
        DoctorCheck::new(
            "proxy",
            CheckStatus::Pass,
            "proxy_configured",
            format!("Настройки прокси окружения (значения скрыты): {summary}."),
            None,
        )
    } else {
        DoctorCheck::new(
            "proxy",
            CheckStatus::Skipped,
            "proxy_not_set",
            format!("Прокси окружения не заданы: {summary}."),
            None,
        )
    }
}

fn env_proxy_present(upper: &str, lower: &str) -> bool {
    std::env::var_os(upper).is_some_and(|v| !v.is_empty())
        || std::env::var_os(lower).is_some_and(|v| !v.is_empty())
}

fn check_runtimes(
    runtimes_dir: Option<&Path>,
    storage: Option<&Storage>,
    advanced_mode: bool,
) -> Vec<DoctorCheck> {
    let Some(dir) = runtimes_dir else {
        return vec![DoctorCheck::new(
            "runtimes",
            CheckStatus::Skipped,
            "runtimes_dir_unavailable",
            "Каталог манифестов внешних движков недоступен.",
            None,
        )];
    };
    let outcomes = load_manifests_from_dir(dir);
    if outcomes.is_empty() {
        return vec![DoctorCheck::new(
            "runtimes",
            CheckStatus::Skipped,
            "runtimes_empty",
            "Внешние движки не зарегистрированы.",
            None,
        )];
    }
    let bad_status = if advanced_mode {
        CheckStatus::Fail
    } else {
        CheckStatus::Warn
    };

    let mut checks = Vec::with_capacity(outcomes.len());
    for outcome in outcomes {
        let name = outcome
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("manifest.json");
        let manifest = match outcome.result {
            Ok(m) => m,
            Err(err) => {
                checks.push(DoctorCheck::new(
                    format!("runtime:{name}"),
                    bad_status,
                    err.code(),
                    format!("Манифест {name}: {}", err.user_message_ru()),
                    Some(SetupAction::SwitchToNative),
                ));
                continue;
            }
        };
        let check_id = format!("runtime:{}", manifest.id);
        let Some(storage) = storage else {
            // Verify executable hash only without spawning.
            match crate::external_runtime::VerifiedExecutable::open_and_hash(&manifest.executable) {
                Ok(verified) => {
                    checks.push(DoctorCheck::new(
                        check_id,
                        CheckStatus::Warn,
                        "runtime_consent_unchecked",
                        format!(
                            "Движок «{}» найден (SHA-256: {}…), но база согласий не открыта.",
                            manifest.id,
                            &verified.sha256()[..12.min(verified.sha256().len())]
                        ),
                        None,
                    ));
                }
                Err(err) => {
                    checks.push(DoctorCheck::new(
                        check_id,
                        bad_status,
                        err.code(),
                        format!("Движок «{}»: {}", manifest.id, err.user_message_ru()),
                        Some(SetupAction::SwitchToNative),
                    ));
                }
            }
            continue;
        };

        match ConsentStore::check_consent_status(storage, &manifest) {
            Ok(ConsentStatus::Valid { exe_sha256, .. }) => {
                checks.push(DoctorCheck::new(
                    check_id,
                    CheckStatus::Pass,
                    "runtime_consent_valid",
                    format!(
                        "Движок «{}» готов (согласие актуально, SHA-256: {}…).",
                        manifest.id,
                        &exe_sha256[..12.min(exe_sha256.len())]
                    ),
                    None,
                ));
            }
            Ok(ConsentStatus::Missing { exe_sha256, .. }) => {
                checks.push(DoctorCheck::new(
                    check_id,
                    CheckStatus::Warn,
                    "runtime_consent_missing",
                    format!(
                        "Движок «{}» зарегистрирован (SHA-256: {}…), требуется согласие пользователя.",
                        manifest.id,
                        &exe_sha256[..12.min(exe_sha256.len())]
                    ),
                    Some(SetupAction::SwitchToNative),
                ));
            }
            Ok(ConsentStatus::ExecutableChanged { .. }) => {
                checks.push(DoctorCheck::new(
                    check_id,
                    bad_status,
                    "runtime_binary_changed",
                    format!(
                        "Исполняемый файл движка «{}» изменился — запуск заблокирован до повторного подтверждения.",
                        manifest.id
                    ),
                    Some(SetupAction::SwitchToNative),
                ));
            }
            Ok(ConsentStatus::ManifestChanged { .. }) => {
                checks.push(DoctorCheck::new(
                    check_id,
                    bad_status,
                    "runtime_manifest_changed",
                    format!(
                        "Манифест движка «{}» изменился — запуск заблокирован до повторного подтверждения.",
                        manifest.id
                    ),
                    Some(SetupAction::SwitchToNative),
                ));
            }
            Err(err) => {
                checks.push(DoctorCheck::new(
                    check_id,
                    bad_status,
                    err.code(),
                    format!("Движок «{}»: {}", manifest.id, err.user_message_ru()),
                    Some(SetupAction::SwitchToNative),
                ));
            }
        }
    }
    checks
}

fn check_media_profiles(path: Option<&Path>) -> Vec<DoctorCheck> {
    let Some(path) = path else {
        return Vec::new();
    };
    if !path.is_file() {
        return vec![DoctorCheck::new(
            "media_profiles",
            CheckStatus::Skipped,
            "media_profiles_empty",
            "Собственные BYOK медиа-профили не настроены.",
            None,
        )];
    }
    let profiles = match MediaProfileStore::load_profiles(path) {
        Ok(p) => p,
        Err(err) => {
            return vec![DoctorCheck::new(
                "media_profiles",
                CheckStatus::Fail,
                "media_profiles_invalid",
                format!("Ошибка чтения медиа-профилей: {}", err.user_message_ru()),
                None,
            )];
        }
    };
    if profiles.is_empty() {
        return vec![DoctorCheck::new(
            "media_profiles",
            CheckStatus::Skipped,
            "media_profiles_empty",
            "Собственные BYOK медиа-профили не настроены.",
            None,
        )];
    }
    let mut checks = Vec::new();
    for profile in profiles {
        let valid = url::Url::parse(&profile.base_url)
            .ok()
            .and_then(|u| canonical_origin(&u).ok())
            .is_some_and(|origin| origin == profile.origin);
        if valid {
            checks.push(DoctorCheck::new(
                format!("media_profile:{}", profile.id),
                CheckStatus::Pass,
                "media_profile_ok",
                format!("Медиа-профиль «{}» ({}) корректен.", profile.id, profile.origin),
                None,
            ));
        } else {
            checks.push(DoctorCheck::new(
                format!("media_profile:{}", profile.id),
                CheckStatus::Fail,
                "media_profile_invalid_origin",
                format!(
                    "Медиа-профиль «{}» содержит небезопасный или несовпадающий origin.",
                    profile.id
                ),
                None,
            ));
        }
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecretString;

    struct EmptyStore;
    impl SecretStore for EmptyStore {
        fn get(&self, _account: &str) -> Result<Option<SecretString>, crate::secrets::SecretError> {
            Ok(None)
        }
        fn set(
            &self,
            _account: &str,
            _secret: &SecretString,
        ) -> Result<(), crate::secrets::SecretError> {
            Ok(())
        }
        fn delete(&self, _account: &str) -> Result<(), crate::secrets::SecretError> {
            Ok(())
        }
    }

    #[test]
    fn doctor_never_leaks_api_key_in_json() {
        let canary = format!("canary_{}", "0123456789abcdef".repeat(2));
        let cfg = AppConfig::default().with_api_key(canary.clone());
        let report = run_doctor(DoctorInput {
            config: Some(&cfg),
            db_path: Some(Path::new("/nonexistent/hubneuro-doctor-db.sqlite")),
            runtimes_dir: Some(Path::new("/nonexistent/hubneuro-doctor-runtimes")),
            media_profiles_path: Some(Path::new("/nonexistent/hubneuro-doctor-media.json")),
            ffmpeg_override: Some(Path::new("/nonexistent/ffmpeg-bin")),
            secret_store: Some(&EmptyStore),
        });
        assert_eq!(report.schema_version, DOCTOR_SCHEMA_VERSION);
        assert_eq!(report.exit_code(), 0);
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(&canary), "doctor leaked canary secret: {json}");
    }
}
