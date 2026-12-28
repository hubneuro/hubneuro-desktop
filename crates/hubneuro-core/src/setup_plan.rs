//! Deterministic, rollbackable setup plan executor (no arbitrary shell scripts).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::external_runtime::{
    ConsentStore, ProcessEnvConfig, RuntimeManifest, is_valid_runtime_id, isolated_profile_dir,
    load_manifest_file, save_manifest_to_dir, verify_handshake,
};
use crate::storage::Storage;

pub const SETUP_PLAN_VERSION: u32 = 1;

/// Closed allowlist of deterministic setup steps executed by Rust code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", content = "value", rename_all = "snake_case")]
pub enum SetupAction {
    BackupConfig,
    CreateProfile(String),
    InstallManifest(RuntimeManifest),
    VerifyHandshake(String),
    RestoreConfig,
    SwitchToNative,
}

impl SetupAction {
    pub fn label_ru(&self) -> String {
        match self {
            Self::BackupConfig => "Создать резервную копию настроек".to_owned(),
            Self::CreateProfile(id) => format!("Создать изолированный профиль «{id}»"),
            Self::InstallManifest(m) => format!("Установить манифест движка «{}»", m.id),
            Self::VerifyHandshake(id) => format!("Проверить рукопожатие движка «{id}»"),
            Self::RestoreConfig => "Восстановить резервную копию настроек".to_owned(),
            Self::SwitchToNative => "Переключиться на встроенный движок".to_owned(),
        }
    }
}

/// Versioned setup plan presented to the user before execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupPlan {
    pub version: u32,
    pub steps: Vec<SetupAction>,
}

impl SetupPlan {
    pub fn new(steps: Vec<SetupAction>) -> Self {
        Self {
            version: SETUP_PLAN_VERSION,
            steps,
        }
    }
}

/// Outcome of running [`execute_setup_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupExecutionReport {
    pub applied_steps: Vec<String>,
    pub rolled_back: bool,
    pub active_runtime_native: bool,
    pub error: Option<String>,
}

/// Host directories and policy flags passed into [`execute_setup_plan`].
pub struct SetupContext<'a> {
    pub config_path: &'a Path,
    pub runtimes_dir: &'a Path,
    pub storage: &'a Storage,
    pub advanced_mode: bool,
    pub workspace_dir: &'a Path,
    pub handshake_timeout: Duration,
}

/// Executes a deterministic [`SetupPlan`] with automatic config/manifest rollback
/// and fallback to `NativeCoreEngine` if any step fails.
pub async fn execute_setup_plan(
    plan: &SetupPlan,
    ctx: &SetupContext<'_>,
) -> SetupExecutionReport {
    if plan.version != SETUP_PLAN_VERSION {
        return SetupExecutionReport {
            applied_steps: Vec::new(),
            rolled_back: false,
            active_runtime_native: true,
            error: Some(format!(
                "Неподдерживаемая версия плана настройки: {} (ожидается {SETUP_PLAN_VERSION}).",
                plan.version
            )),
        };
    }

    let original_config: Option<Vec<u8>> = fs::read(ctx.config_path).ok();
    let mut manifest_backups: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    let mut created_profiles: Vec<std::path::PathBuf> = Vec::new();
    let mut applied_steps: Vec<String> = Vec::new();
    let mut active_runtime_native = true;

    for step in &plan.steps {
        let res = match step {
            SetupAction::BackupConfig => backup_config_file(ctx.config_path, original_config.as_deref()),
            SetupAction::CreateProfile(id) => {
                if !is_valid_runtime_id(id) {
                    Err("Некорректный идентификатор профиля.".to_owned())
                } else {
                    let profile_dir = isolated_profile_dir(ctx.runtimes_dir, id);
                    let existed = profile_dir.exists();
                    if let Err(err) = fs::create_dir_all(&profile_dir) {
                        Err(format!("Не удалось создать профиль «{id}»: {err}"))
                    } else {
                        if !existed {
                            created_profiles.push(profile_dir);
                        }
                        Ok(())
                    }
                }
            }
            SetupAction::InstallManifest(manifest) => {
                let target = ctx.runtimes_dir.join(format!("{}.json", manifest.id));
                if !manifest_backups.contains_key(&manifest.id) {
                    manifest_backups.insert(manifest.id.clone(), fs::read(&target).ok());
                }
                save_manifest_to_dir(ctx.runtimes_dir, manifest)
                    .map(|_| ())
                    .map_err(|err| err.user_message_ru())
            }
            SetupAction::VerifyHandshake(id) => {
                if !is_valid_runtime_id(id) {
                    Err("Некорректный идентификатор движка.".to_owned())
                } else {
                    let path = ctx.runtimes_dir.join(format!("{id}.json"));
                    let manifest = match load_manifest_file(&path) {
                        Ok(m) => m,
                        Err(err) => {
                            return rollback(
                                ctx,
                                original_config.as_deref(),
                                &manifest_backups,
                                &created_profiles,
                                applied_steps,
                                err.user_message_ru(),
                            );
                        }
                    };
                    let verified = match ConsentStore::verify_before_spawn(
                        ctx.storage,
                        ctx.advanced_mode,
                        &manifest,
                    ) {
                        Ok(v) => v,
                        Err(err) => {
                            return rollback(
                                ctx,
                                original_config.as_deref(),
                                &manifest_backups,
                                &created_profiles,
                                applied_steps,
                                err.user_message_ru(),
                            );
                        }
                    };
                    let env_cfg = ProcessEnvConfig {
                        profile_mode: manifest.profile,
                        isolated_profile_dir: isolated_profile_dir(ctx.runtimes_dir, &manifest.id),
                        proxy_url: None,
                        proxy_token: None,
                    };
                    match verify_handshake(
                        verified,
                        &manifest,
                        ctx.workspace_dir,
                        &env_cfg,
                        ctx.handshake_timeout,
                    )
                    .await
                    {
                        Ok(_) => {
                            active_runtime_native = false;
                            Ok(())
                        }
                        Err(err) => Err(err.user_message_ru()),
                    }
                }
            }
            SetupAction::RestoreConfig => restore_config_file(ctx.config_path, original_config.as_deref()),
            SetupAction::SwitchToNative => {
                active_runtime_native = true;
                Ok(())
            }
        };

        match res {
            Ok(()) => applied_steps.push(step.label_ru()),
            Err(err_msg) => {
                return rollback(
                    ctx,
                    original_config.as_deref(),
                    &manifest_backups,
                    &created_profiles,
                    applied_steps,
                    err_msg,
                );
            }
        }
    }

    SetupExecutionReport {
        applied_steps,
        rolled_back: false,
        active_runtime_native,
        error: None,
    }
}

fn backup_config_file(config_path: &Path, snapshot: Option<&[u8]>) -> Result<(), String> {
    let Some(bytes) = snapshot else {
        return Ok(());
    };
    let backup_path = config_path.with_extension("json.bak");
    if let Some(parent) = backup_path.parent() {
        fs::create_dir_all(parent).map_err(|err| format!("Ошибка резервного каталога: {err}"))?;
    }
    fs::write(&backup_path, bytes).map_err(|err| format!("Не удалось создать бэкап настроек: {err}"))
}

fn restore_config_file(config_path: &Path, snapshot: Option<&[u8]>) -> Result<(), String> {
    match snapshot {
        Some(bytes) => {
            if let Some(parent) = config_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("Ошибка каталога настроек: {err}"))?;
            }
            fs::write(config_path, bytes)
                .map_err(|err| format!("Не удалось восстановить настройки: {err}"))
        }
        None => {
            if config_path.exists() {
                let _ = fs::remove_file(config_path);
            }
            Ok(())
        }
    }
}

fn rollback(
    ctx: &SetupContext<'_>,
    original_config: Option<&[u8]>,
    manifest_backups: &BTreeMap<String, Option<Vec<u8>>>,
    created_profiles: &[std::path::PathBuf],
    applied_steps: Vec<String>,
    error: String,
) -> SetupExecutionReport {
    let _ = restore_config_file(ctx.config_path, original_config);
    for (id, old_bytes) in manifest_backups {
        let target = ctx.runtimes_dir.join(format!("{id}.json"));
        match old_bytes {
            Some(bytes) => {
                let _ = fs::write(&target, bytes);
            }
            None => {
                let _ = fs::remove_file(&target);
            }
        }
    }
    for dir in created_profiles.iter().rev() {
        let _ = fs::remove_dir(dir);
    }
    SetupExecutionReport {
        applied_steps,
        rolled_back: true,
        active_runtime_native: true,
        error: Some(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_runtime::{
        ExternalCapabilities, GatewayMode, MANIFEST_SCHEMA_VERSION, ProfileMode, RuntimeProtocol,
    };

    #[tokio::test]
    async fn failed_handshake_rolls_back_manifest_and_keeps_native_active() {
        let dir = std::env::temp_dir().join(format!("hubneuro-setup-plan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.json");
        let runtimes_dir = dir.join("runtimes");
        fs::write(&config_path, b"{\"advanced_mode\":false}").unwrap();
        let storage = Storage::in_memory().unwrap();

        let manifest = RuntimeManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            id: "missing-rt".to_owned(),
            display_name: "Missing".to_owned(),
            executable: if cfg!(windows) {
                dir.join("missing.exe")
            } else {
                dir.join("missing")
            },
            args: Vec::new(),
            protocol: RuntimeProtocol::AcpStdio,
            profile: ProfileMode::Isolated,
            capabilities: ExternalCapabilities::default(),
            gateway: GatewayMode::LocalProxy,
        };
        let plan = SetupPlan::new(vec![
            SetupAction::BackupConfig,
            SetupAction::CreateProfile("missing-rt".to_owned()),
            SetupAction::InstallManifest(manifest),
            SetupAction::VerifyHandshake("missing-rt".to_owned()),
        ]);
        let ctx = SetupContext {
            config_path: &config_path,
            runtimes_dir: &runtimes_dir,
            storage: &storage,
            advanced_mode: false,
            workspace_dir: &dir,
            handshake_timeout: Duration::from_secs(2),
        };
        let report = execute_setup_plan(&plan, &ctx).await;
        assert!(report.rolled_back);
        assert!(report.active_runtime_native);
        assert!(report.error.is_some());
        assert!(!runtimes_dir.join("missing-rt.json").exists());
        assert_eq!(
            fs::read(&config_path).unwrap(),
            b"{\"advanced_mode\":false}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
