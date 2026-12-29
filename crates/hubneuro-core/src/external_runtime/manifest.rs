//! Strict manifest schema and disk loader for external runtimes.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::security::sha256_hex;

use super::ExternalRuntimeError;

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_MANIFEST_ARGS: usize = 64;
pub const MAX_MANIFEST_ARGS_BYTES: usize = 16 * 1024;

static MANIFEST_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Open stdio protocol spoken by an external runtime.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeProtocol {
    #[default]
    AcpStdio,
    JsonRpcStdio,
    NdjsonOneShot,
}

impl RuntimeProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AcpStdio => "acp_stdio",
            Self::JsonRpcStdio => "json_rpc_stdio",
            Self::NdjsonOneShot => "ndjson_one_shot",
        }
    }

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::AcpStdio => "ACP JSON-RPC (stdio)",
            Self::JsonRpcStdio => "JSON-RPC (stdio)",
            Self::NdjsonOneShot => "NDJSON (одиночный запуск)",
        }
    }
}

/// Environment isolation profile applied when launching an external runtime.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileMode {
    #[default]
    Isolated,
    SystemOptIn,
}

impl ProfileMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Isolated => "isolated",
            Self::SystemOptIn => "system_opt_in",
        }
    }

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Isolated => "Изолированный профиль",
            Self::SystemOptIn => "Системный профиль (явное согласие)",
        }
    }
}

/// Whether the external runtime receives a local secret-isolating proxy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayMode {
    Disabled,
    #[default]
    LocalProxy,
}

impl GatewayMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::LocalProxy => "local_proxy",
        }
    }
}

/// How an external runtime capability is enforced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityEnforcement {
    #[default]
    Disabled,
    HostMediated,
    ExternalUnverified,
}

impl CapabilityEnforcement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::HostMediated => "host_mediated",
            Self::ExternalUnverified => "external_unverified",
        }
    }
}

/// Capability declarations recorded in a [`RuntimeManifest`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalCapabilities {
    #[serde(default)]
    pub read: CapabilityEnforcement,
    #[serde(default)]
    pub write: CapabilityEnforcement,
    #[serde(default)]
    pub terminal: CapabilityEnforcement,
    #[serde(default)]
    pub network: CapabilityEnforcement,
}

/// Strict JSON manifest describing a user-registered external runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeManifest {
    pub schema_version: u32,
    pub id: String,
    pub display_name: String,
    pub executable: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub protocol: RuntimeProtocol,
    #[serde(default)]
    pub profile: ProfileMode,
    #[serde(default)]
    pub capabilities: ExternalCapabilities,
    #[serde(default)]
    pub gateway: GatewayMode,
}

/// Outcome of loading one manifest file from disk.
#[derive(Debug, Clone)]
pub struct ManifestLoadOutcome {
    pub path: PathBuf,
    pub result: Result<RuntimeManifest, ExternalRuntimeError>,
}

/// Validates a runtime identifier against `[a-z0-9_-]{1,64}`.
pub fn is_valid_runtime_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl RuntimeManifest {
    /// Validates schema version, identifier, executable path, and argument limits.
    pub fn validate_manifest(
        &self,
        expected_id: Option<&str>,
    ) -> Result<(), ExternalRuntimeError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(ExternalRuntimeError::InvalidManifest {
                reason: format!(
                    "неподдерживаемая версия схемы {} (ожидается {MANIFEST_SCHEMA_VERSION})",
                    self.schema_version
                ),
            });
        }
        if !is_valid_runtime_id(&self.id) {
            return Err(ExternalRuntimeError::InvalidManifest {
                reason: "id должен содержать только a-z, 0-9, _ или - (длина 1..64)".to_owned(),
            });
        }
        if let Some(expected) = expected_id
            && self.id != expected
        {
            return Err(ExternalRuntimeError::InvalidManifest {
                reason: format!(
                    "id в манифесте `{}` не совпадает с именем файла `{expected}.json`",
                    self.id
                ),
            });
        }
        let name = self.display_name.trim();
        if name.is_empty() || name.chars().count() > 128 || name.chars().any(char::is_control) {
            return Err(ExternalRuntimeError::InvalidManifest {
                reason: "display_name должен быть непустой строкой без управляющих символов (до 128 символов)".to_owned(),
            });
        }
        if self.executable.as_os_str().is_empty() || !self.executable.is_absolute() {
            return Err(ExternalRuntimeError::InvalidManifest {
                reason: "executable должен быть абсолютным путём".to_owned(),
            });
        }
        #[cfg(windows)]
        {
            let is_exe = self
                .executable
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
            if !is_exe {
                return Err(ExternalRuntimeError::InvalidManifest {
                    reason: "на Windows executable должен иметь расширение .exe".to_owned(),
                });
            }
        }
        if self.args.len() > MAX_MANIFEST_ARGS {
            return Err(ExternalRuntimeError::InvalidManifest {
                reason: format!(
                    "слишком много аргументов ({} > {MAX_MANIFEST_ARGS})",
                    self.args.len()
                ),
            });
        }
        let mut total_bytes = 0usize;
        for arg in &self.args {
            if arg.contains('\0') {
                return Err(ExternalRuntimeError::InvalidManifest {
                    reason: "аргументы не должны содержать нулевой байт".to_owned(),
                });
            }
            total_bytes = total_bytes.saturating_add(arg.len());
            if total_bytes > MAX_MANIFEST_ARGS_BYTES {
                return Err(ExternalRuntimeError::InvalidManifest {
                    reason: format!(
                        "суммарный размер аргументов превышает лимит {MAX_MANIFEST_ARGS_BYTES} байт"
                    ),
                });
            }
        }
        Ok(())
    }

    /// Computes a deterministic lowercase SHA-256 digest over all security-relevant fields.
    pub fn canonical_manifest_sha256(&self) -> String {
        #[derive(Serialize)]
        struct CanonicalCapabilities {
            network: &'static str,
            read: &'static str,
            terminal: &'static str,
            write: &'static str,
        }
        #[derive(Serialize)]
        struct CanonicalManifest<'a> {
            args: &'a [String],
            capabilities: CanonicalCapabilities,
            display_name: &'a str,
            executable: String,
            gateway: &'static str,
            id: &'a str,
            profile: &'static str,
            protocol: &'static str,
            schema_version: u32,
        }

        let canonical = CanonicalManifest {
            args: &self.args,
            capabilities: CanonicalCapabilities {
                network: self.capabilities.network.as_str(),
                read: self.capabilities.read.as_str(),
                terminal: self.capabilities.terminal.as_str(),
                write: self.capabilities.write.as_str(),
            },
            display_name: &self.display_name,
            executable: self.executable.to_string_lossy().into_owned(),
            gateway: self.gateway.as_str(),
            id: &self.id,
            profile: self.profile.as_str(),
            protocol: self.protocol.as_str(),
            schema_version: self.schema_version,
        };
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        sha256_hex(&bytes)
    }
}

/// Default directory storing user-registered runtime manifests: `<config_dir>/hubneuro/runtimes`.
pub fn default_runtimes_dir() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("hubneuro").join("runtimes"))
}

/// Computes the isolated profile directory owned by the host for `runtime_id`.
pub fn isolated_profile_dir(base_dir: &Path, runtime_id: &str) -> PathBuf {
    let safe: String = if is_valid_runtime_id(runtime_id) {
        runtime_id.to_owned()
    } else {
        let mapped: String = runtime_id
            .chars()
            .take(64)
            .map(|ch| {
                if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '-' {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        if mapped.is_empty() {
            "default".to_owned()
        } else {
            mapped
        }
    };
    base_dir.join("profiles").join(safe)
}

/// Reads and strictly validates one `<id>.json` manifest file with a 64 KiB cap.
pub fn load_manifest_file(path: &Path) -> Result<RuntimeManifest, ExternalRuntimeError> {
    let expected_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| ExternalRuntimeError::InvalidManifest {
            reason: "имя файла манифеста должно быть корректным UTF-8".to_owned(),
        })?;
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ExternalRuntimeError::ManifestNotFound(path.to_path_buf()));
        }
        Err(err) => return Err(ExternalRuntimeError::Io(err.to_string())),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ExternalRuntimeError::InvalidManifest {
            reason: "манифест должен быть обычным файлом".to_owned(),
        });
    }
    if meta.len() > MAX_MANIFEST_BYTES as u64 {
        return Err(ExternalRuntimeError::ManifestTooLarge {
            bytes: usize::try_from(meta.len()).unwrap_or(usize::MAX),
            max: MAX_MANIFEST_BYTES,
        });
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(MAX_MANIFEST_BYTES));
    file.take((MAX_MANIFEST_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_MANIFEST_BYTES {
        return Err(ExternalRuntimeError::ManifestTooLarge {
            bytes: buf.len(),
            max: MAX_MANIFEST_BYTES,
        });
    }
    let manifest: RuntimeManifest = serde_json::from_slice(&buf).map_err(|err| {
        ExternalRuntimeError::InvalidManifest {
            reason: err.to_string(),
        }
    })?;
    manifest.validate_manifest(Some(expected_id))?;
    Ok(manifest)
}

/// Loads all `*.json` manifests from `dir`, returning per-file outcomes sorted by path.
pub fn load_manifests_from_dir(dir: &Path) -> Vec<ManifestLoadOutcome> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return Vec::new(),
    };
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_json = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
        if is_json {
            paths.push(path);
        }
    }
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let result = load_manifest_file(&path);
            ManifestLoadOutcome { path, result }
        })
        .collect()
}

/// Atomically validates and writes `<dir>/<id>.json` with owner-only permissions on Unix.
pub fn save_manifest_to_dir(
    dir: &Path,
    manifest: &RuntimeManifest,
) -> Result<PathBuf, ExternalRuntimeError> {
    manifest.validate_manifest(None)?;
    fs::create_dir_all(dir)?;
    let json = serde_json::to_vec_pretty(manifest).map_err(|err| {
        ExternalRuntimeError::InvalidManifest {
            reason: err.to_string(),
        }
    })?;
    if json.len() > MAX_MANIFEST_BYTES {
        return Err(ExternalRuntimeError::ManifestTooLarge {
            bytes: json.len(),
            max: MAX_MANIFEST_BYTES,
        });
    }
    let dest = dir.join(format!("{}.json", manifest.id));
    let seq = MANIFEST_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{}.{}.{}.tmp", manifest.id, std::process::id(), seq));
    write_private(&tmp, &json)?;
    if let Err(err) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(ExternalRuntimeError::Io(err.to_string()));
    }
    Ok(dest)
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut options = fs::OpenOptions::new();
    options
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> RuntimeManifest {
        RuntimeManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            id: "mock-acp".to_owned(),
            display_name: "Тестовый ACP".to_owned(),
            executable: if cfg!(windows) {
                PathBuf::from(r"C:\tools\mock.exe")
            } else {
                PathBuf::from("/usr/bin/env")
            },
            args: vec!["--stdio".to_owned()],
            protocol: RuntimeProtocol::AcpStdio,
            profile: ProfileMode::Isolated,
            capabilities: ExternalCapabilities::default(),
            gateway: GatewayMode::LocalProxy,
        }
    }

    #[test]
    fn manifest_validation_and_canonical_hash_detect_arg_changes() {
        let mut m = sample_manifest();
        m.validate_manifest(Some("mock-acp")).unwrap();
        let h1 = m.canonical_manifest_sha256();
        assert_eq!(h1.len(), 64);

        m.args.push("--extra".to_owned());
        let h2 = m.canonical_manifest_sha256();
        assert_ne!(h1, h2);

        m.id = "../escape".to_owned();
        assert!(m.validate_manifest(None).is_err());

        m.id = "mock-acp".to_owned();
        m.schema_version = 2;
        assert!(m.validate_manifest(None).is_err());

        m.schema_version = 1;
        m.args = (0..=MAX_MANIFEST_ARGS).map(|i| format!("a{i}")).collect();
        assert!(m.validate_manifest(None).is_err());
    }

    #[test]
    fn deny_unknown_fields_and_filename_match_are_enforced() {
        let dir = std::env::temp_dir().join(format!("hubneuro-manifest-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bad = dir.join("mock.json");
        fs::write(
            &bad,
            r#"{"schema_version":1,"id":"mock","display_name":"x","executable":"/usr/bin/env","unknown_field":true}"#,
        )
        .unwrap();
        assert!(load_manifest_file(&bad).is_err());

        let m = sample_manifest();
        let saved = save_manifest_to_dir(&dir, &m).unwrap();
        assert_eq!(saved, dir.join("mock-acp.json"));
        let outcomes = load_manifests_from_dir(&dir);
        assert_eq!(outcomes.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
