//! Hash-bound user consent store backed by SQLite v6 `runtime_consents`.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::storage::Storage;

use super::ExternalRuntimeError;
use super::manifest::RuntimeManifest;

/// Persisted consent tying one external runtime to both executable and manifest hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeConsent {
    pub runtime_id: String,
    pub executable_sha256: String,
    pub manifest_sha256: String,
    pub granted_at: i64,
}

/// Result of comparing current disk state against stored consent without spawning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentStatus {
    Valid {
        consent: RuntimeConsent,
        exe_sha256: String,
        manifest_sha256: String,
    },
    Missing {
        exe_sha256: String,
        manifest_sha256: String,
    },
    ExecutableChanged {
        consent: RuntimeConsent,
        exe_sha256: String,
        manifest_sha256: String,
    },
    ManifestChanged {
        consent: RuntimeConsent,
        exe_sha256: String,
        manifest_sha256: String,
    },
}

/// Open, hash-verified executable handle kept open until `spawn` completes.
///
/// Holding the descriptor open prevents TOCTOU swap races (and on Windows sets
/// `FILE_SHARE_READ` to block concurrent writes or renames).
#[derive(Debug)]
pub struct VerifiedExecutable {
    path: PathBuf,
    sha256: String,
    _guard: File,
}

impl VerifiedExecutable {
    /// Opens `path` as a regular file, computes its SHA-256 over the open descriptor,
    /// and keeps the descriptor alive in the returned handle.
    pub fn open_and_hash(path: &Path) -> Result<Self, ExternalRuntimeError> {
        let mut file = open_for_verification(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(ExternalRuntimeError::ExecutableNotFile(path.to_path_buf()));
        }
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        loop {
            let read = file.read(&mut buf)?;
            if read == 0 {
                break;
            }
            hasher.update(&buf[..read]);
        }
        let _ = file.seek(SeekFrom::Start(0));
        let digest = hasher.finalize();
        let mut sha256 = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut sha256, "{byte:02x}");
        }
        Ok(Self {
            path: path.to_path_buf(),
            sha256,
            _guard: file,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

#[cfg(windows)]
fn open_for_verification(path: &Path) -> Result<File, ExternalRuntimeError> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_SHARE_READ: u32 = 1;
    let mut options = fs::OpenOptions::new();
    options.read(true).share_mode(FILE_SHARE_READ);
    match options.open(path) {
        Ok(file) => Ok(file),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err(ExternalRuntimeError::ExecutableNotFound(path.to_path_buf()))
        }
        Err(err) => Err(ExternalRuntimeError::Io(err.to_string())),
    }
}

#[cfg(not(windows))]
fn open_for_verification(path: &Path) -> Result<File, ExternalRuntimeError> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    match options.open(path) {
        Ok(file) => Ok(file),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err(ExternalRuntimeError::ExecutableNotFound(path.to_path_buf()))
        }
        Err(err) => Err(ExternalRuntimeError::Io(err.to_string())),
    }
}

/// Persists and enforces hash-bound runtime launch consents in SQLite v6.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConsentStore;

impl ConsentStore {
    /// Hashes the executable descriptor and manifest and records user consent.
    pub fn grant_consent(
        storage: &Storage,
        manifest: &RuntimeManifest,
        now_secs: i64,
    ) -> Result<RuntimeConsent, ExternalRuntimeError> {
        manifest.validate_manifest(None)?;
        let verified = VerifiedExecutable::open_and_hash(&manifest.executable)?;
        let manifest_sha256 = manifest.canonical_manifest_sha256();
        storage.conn().execute(
            "INSERT OR REPLACE INTO runtime_consents \
             (runtime_id, executable_sha256, manifest_sha256, granted_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![
                manifest.id,
                verified.sha256(),
                manifest_sha256,
                now_secs
            ],
        ).map_err(|err| ExternalRuntimeError::Storage(err.to_string()))?;
        Ok(RuntimeConsent {
            runtime_id: manifest.id.clone(),
            executable_sha256: verified.sha256().to_owned(),
            manifest_sha256,
            granted_at: now_secs,
        })
    }

    pub fn get_consent(
        storage: &Storage,
        runtime_id: &str,
    ) -> Result<Option<RuntimeConsent>, ExternalRuntimeError> {
        storage
            .conn()
            .query_row(
                "SELECT runtime_id, executable_sha256, manifest_sha256, granted_at \
                 FROM runtime_consents WHERE runtime_id = ?1",
                params![runtime_id],
                consent_from_row,
            )
            .optional()
            .map_err(|err| ExternalRuntimeError::Storage(err.to_string()))
    }

    pub fn list_consents(storage: &Storage) -> Result<Vec<RuntimeConsent>, ExternalRuntimeError> {
        let mut stmt = storage
            .conn()
            .prepare(
                "SELECT runtime_id, executable_sha256, manifest_sha256, granted_at \
                 FROM runtime_consents ORDER BY runtime_id ASC",
            )
            .map_err(|err| ExternalRuntimeError::Storage(err.to_string()))?;
        let rows = stmt
            .query_map([], consent_from_row)
            .map_err(|err| ExternalRuntimeError::Storage(err.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| ExternalRuntimeError::Storage(err.to_string()))?);
        }
        Ok(out)
    }

    pub fn revoke_consent(
        storage: &Storage,
        runtime_id: &str,
    ) -> Result<bool, ExternalRuntimeError> {
        let changed = storage
            .conn()
            .execute(
                "DELETE FROM runtime_consents WHERE runtime_id = ?1",
                params![runtime_id],
            )
            .map_err(|err| ExternalRuntimeError::Storage(err.to_string()))?;
        Ok(changed > 0)
    }

    /// Inspects current executable and manifest hashes against SQLite without spawning.
    pub fn check_consent_status(
        storage: &Storage,
        manifest: &RuntimeManifest,
    ) -> Result<ConsentStatus, ExternalRuntimeError> {
        manifest.validate_manifest(None)?;
        let verified = VerifiedExecutable::open_and_hash(&manifest.executable)?;
        let exe_sha256 = verified.sha256().to_owned();
        let manifest_sha256 = manifest.canonical_manifest_sha256();
        let Some(consent) = Self::get_consent(storage, &manifest.id)? else {
            return Ok(ConsentStatus::Missing {
                exe_sha256,
                manifest_sha256,
            });
        };
        if consent.executable_sha256 != exe_sha256 {
            return Ok(ConsentStatus::ExecutableChanged {
                consent,
                exe_sha256,
                manifest_sha256,
            });
        }
        if consent.manifest_sha256 != manifest_sha256 {
            return Ok(ConsentStatus::ManifestChanged {
                consent,
                exe_sha256,
                manifest_sha256,
            });
        }
        Ok(ConsentStatus::Valid {
            consent,
            exe_sha256,
            manifest_sha256,
        })
    }

    /// Mandatory gate before spawning any external runtime process.
    ///
    /// Rejects when `advanced_mode` is `false`, when consent is missing, or when
    /// either the executable bytes (hashed via open descriptor) or canonical
    /// manifest hash no longer matches the recorded consent.
    pub fn verify_before_spawn(
        storage: &Storage,
        advanced_mode: bool,
        manifest: &RuntimeManifest,
    ) -> Result<VerifiedExecutable, ExternalRuntimeError> {
        if !advanced_mode {
            return Err(ExternalRuntimeError::AdvancedModeDisabled);
        }
        manifest.validate_manifest(None)?;
        let verified = VerifiedExecutable::open_and_hash(&manifest.executable)?;
        let current_exe_sha256 = verified.sha256().to_owned();
        let current_manifest_sha256 = manifest.canonical_manifest_sha256();
        let Some(consent) = Self::get_consent(storage, &manifest.id)? else {
            return Err(ExternalRuntimeError::ConsentRequired {
                runtime_id: manifest.id.clone(),
                current_exe_sha256,
                current_manifest_sha256,
                reason: "согласие ещё не подтверждено".to_owned(),
            });
        };
        if consent.executable_sha256 != current_exe_sha256 {
            return Err(ExternalRuntimeError::ConsentRequired {
                runtime_id: manifest.id.clone(),
                current_exe_sha256,
                current_manifest_sha256,
                reason: "исполняемый файл изменился после подтверждения (SHA-256 не совпадает)"
                    .to_owned(),
            });
        }
        if consent.manifest_sha256 != current_manifest_sha256 {
            return Err(ExternalRuntimeError::ConsentRequired {
                runtime_id: manifest.id.clone(),
                current_exe_sha256,
                current_manifest_sha256,
                reason: "параметры манифеста изменились после подтверждения".to_owned(),
            });
        }
        Ok(verified)
    }
}

fn consent_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RuntimeConsent> {
    Ok(RuntimeConsent {
        runtime_id: row.get(0)?,
        executable_sha256: row.get(1)?,
        manifest_sha256: row.get(2)?,
        granted_at: row.get(3)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_runtime::manifest::{
        ExternalCapabilities, GatewayMode, MANIFEST_SCHEMA_VERSION, ProfileMode, RuntimeProtocol,
    };

    #[test]
    fn consent_blocks_advanced_off_binary_swap_and_manifest_change() {
        let dir = std::env::temp_dir().join(format!("hubneuro-consent-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let exe_path = dir.join(if cfg!(windows) { "tool.exe" } else { "tool" });
        fs::write(&exe_path, b"version-1").unwrap();

        let storage = Storage::in_memory().unwrap();
        let mut manifest = RuntimeManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            id: "demo".to_owned(),
            display_name: "Demo".to_owned(),
            executable: exe_path.clone(),
            args: vec!["--flag".to_owned()],
            protocol: RuntimeProtocol::AcpStdio,
            profile: ProfileMode::Isolated,
            capabilities: ExternalCapabilities::default(),
            gateway: GatewayMode::LocalProxy,
        };

        assert!(matches!(
            ConsentStore::verify_before_spawn(&storage, false, &manifest),
            Err(ExternalRuntimeError::AdvancedModeDisabled)
        ));
        assert!(matches!(
            ConsentStore::verify_before_spawn(&storage, true, &manifest),
            Err(ExternalRuntimeError::ConsentRequired { .. })
        ));

        let consent = ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).unwrap();
        assert_eq!(consent.executable_sha256.len(), 64);
        assert!(ConsentStore::verify_before_spawn(&storage, true, &manifest).is_ok());

        // Manifest argument change invalidates consent.
        manifest.args.push("--unsafe".to_owned());
        assert!(matches!(
            ConsentStore::verify_before_spawn(&storage, true, &manifest),
            Err(ExternalRuntimeError::ConsentRequired { .. })
        ));
        assert!(matches!(
            ConsentStore::check_consent_status(&storage, &manifest).unwrap(),
            ConsentStatus::ManifestChanged { .. }
        ));

        // Restore args, mutate executable bytes -> invalidates consent.
        manifest.args.pop();
        fs::write(&exe_path, b"version-2").unwrap();
        assert!(matches!(
            ConsentStore::verify_before_spawn(&storage, true, &manifest),
            Err(ExternalRuntimeError::ConsentRequired { .. })
        ));
        assert!(matches!(
            ConsentStore::check_consent_status(&storage, &manifest).unwrap(),
            ConsentStatus::ExecutableChanged { .. }
        ));

        assert!(ConsentStore::revoke_consent(&storage, "demo").unwrap());
        assert!(ConsentStore::list_consents(&storage).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
