use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const DEFAULT_API_BASE_URL: &str = "https://api.aillmsystems.com/v1";
pub const DEFAULT_SITE_BASE_URL: &str = "https://hub.aillmsystems.com";
pub const DEFAULT_BOT_URL: &str = "https://t.me/hubneuroai_bot";

/// A string that never reveals its contents through `Debug` or `Display`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicit access to the secret; use only when building auth headers.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn redacted(&self) -> &'static str {
        if self.0.is_empty() { "" } else { "[REDACTED]" }
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.redacted())
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.redacted())
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_api_base_url")]
    pub api_base_url: String,
    #[serde(default = "default_site_base_url")]
    pub site_base_url: String,
    #[serde(default = "default_bot_url")]
    pub bot_url: String,
    #[serde(default)]
    pub api_key: SecretString,
    #[serde(default)]
    pub advanced_mode: bool,
    #[serde(default = "default_auto_memory_enabled")]
    pub auto_memory_enabled: bool,
    #[serde(default)]
    pub disabled_skill_ids: BTreeSet<String>,
}

fn default_api_base_url() -> String {
    DEFAULT_API_BASE_URL.to_owned()
}

fn default_site_base_url() -> String {
    DEFAULT_SITE_BASE_URL.to_owned()
}

fn default_bot_url() -> String {
    DEFAULT_BOT_URL.to_owned()
}

fn default_auto_memory_enabled() -> bool {
    true
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            api_base_url: default_api_base_url(),
            site_base_url: default_site_base_url(),
            bot_url: default_bot_url(),
            api_key: SecretString::default(),
            advanced_mode: false,
            auto_memory_enabled: default_auto_memory_enabled(),
            disabled_skill_ids: BTreeSet::new(),
        }
    }
}

impl AppConfig {
    pub fn with_api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = SecretString::new(key);
        self
    }

    pub fn has_api_key(&self) -> bool {
        !self.api_key.is_empty()
    }

    /// OS config path: `<config_dir>/hubneuro/config.json`.
    pub fn config_path() -> Option<PathBuf> {
        dirs::config_dir().map(|dir| dir.join("hubneuro").join("config.json"))
    }

    /// Loads the config from the OS config dir; a missing file yields defaults.
    pub fn load() -> Result<Self, ConfigError> {
        let path = Self::config_path().ok_or(ConfigError::NoConfigDir)?;
        Self::load_from(&path)
    }

    /// Saves the config to the OS config dir.
    pub fn save(&self) -> Result<PathBuf, ConfigError> {
        let path = Self::config_path().ok_or(ConfigError::NoConfigDir)?;
        self.save_to(&path)?;
        Ok(path)
    }

    /// Loads a config from an explicit path; a missing file yields defaults.
    pub fn load_from(path: &Path) -> Result<Self, ConfigError> {
        match fs::read_to_string(path) {
            Ok(raw) => {
                let config: Self = serde_json::from_str(&raw)?;
                Ok(config)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(ConfigError::Io(err)),
        }
    }

    /// Writes a config to an explicit path with owner-only permissions on Unix.
    ///
    /// Never persists `api_key` into `config.json`; credentials belong in the OS
    /// keychain (or explicitly consented secret fallback store).
    pub fn save_to(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut sanitized = self.clone();
        sanitized.api_key = SecretString::default();
        let json = serde_json::to_vec_pretty(&sanitized)?;
        write_private(path, &json)?;
        Ok(())
    }
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    // Tighten permissions even when the file already existed with wider access.
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("config I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("config JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("OS config directory is unavailable")]
    NoConfigDir,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hubneuro-config-test-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn defaults_point_to_public_gateway() {
        let config = AppConfig::default();
        assert_eq!(config.api_base_url, DEFAULT_API_BASE_URL);
        assert_eq!(config.site_base_url, DEFAULT_SITE_BASE_URL);
        assert_eq!(config.bot_url, "https://t.me/hubneuroai_bot");
        assert!(!config.has_api_key());
        assert!(!config.advanced_mode);
    }

    #[test]
    fn secret_string_masks_debug_and_display() {
        let raw = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
        let secret = SecretString::new(raw.clone());
        let debug = format!("{secret:?}");
        let display = format!("{secret}");
        assert!(!debug.contains(&raw));
        assert!(!display.contains(&raw));
        assert_eq!(debug, "[REDACTED]");
        assert_eq!(display, "[REDACTED]");
        assert_eq!(secret.expose_secret(), raw);
        assert_eq!(SecretString::default().to_string(), "");
    }

    #[test]
    fn config_roundtrips_and_missing_file_returns_defaults() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("nested").join("config.json");

        let defaults = AppConfig::load_from(&path).unwrap();
        assert_eq!(defaults, AppConfig::default());

        let raw_key = format!("hub_sk_{}", "abcdef0123456789".repeat(2));
        let mut saved = AppConfig::default().with_api_key(raw_key.clone());
        saved.advanced_mode = true;
        saved.save_to(&path).unwrap();

        let loaded = AppConfig::load_from(&path).unwrap();
        assert_eq!(loaded.api_key.expose_secret(), "");
        assert_eq!(loaded.api_base_url, DEFAULT_API_BASE_URL);
        assert!(loaded.advanced_mode);
        let raw_json = fs::read_to_string(&path).unwrap();
        assert!(!raw_json.contains(&raw_key), "config.json must never persist api_key");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Debug of the whole config must not leak the key either.
        assert!(!format!("{loaded:?}").contains(&raw_key));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn partial_json_uses_defaults_for_missing_fields() {
        let dir = temp_dir("partial");
        let path = dir.join("config.json");
        fs::write(&path, r#"{"api_key": "abc"}"#).unwrap();
        let loaded = AppConfig::load_from(&path).unwrap();
        assert_eq!(loaded.api_base_url, DEFAULT_API_BASE_URL);
        assert_eq!(loaded.site_base_url, DEFAULT_SITE_BASE_URL);
        assert_eq!(loaded.bot_url, DEFAULT_BOT_URL);
        assert_eq!(loaded.api_key.expose_secret(), "abc");
        assert!(!loaded.advanced_mode);
        assert!(loaded.auto_memory_enabled);
        fs::remove_dir_all(&dir).unwrap();
    }
}
