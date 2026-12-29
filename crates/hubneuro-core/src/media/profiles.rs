//! BYOK media endpoint profiles bound to canonical HTTPS origins and OS Keychain.

use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::config::SecretString;
use crate::external_runtime::is_valid_runtime_id;
use crate::secrets::SecretStore;
use crate::security::{redact_secrets, sha256_hex};
use crate::web_fetch::{PinnedResolver, is_public_ip};

use super::types::{MediaError, MediaKind};

const MAX_PROFILES_BYTES: u64 = 64 * 1024;
static PROFILE_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// User-configured BYOK HTTPS media server profile.
///
/// The API key is never stored in this struct or JSON file; it lives in the OS
/// keychain under `keychain_account`, which embeds a hash of the canonical origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaEndpointProfile {
    pub id: String,
    pub display_name: String,
    pub base_url: String,
    pub origin: String,
    pub model: String,
    pub keychain_account: String,
    pub modalities: Vec<MediaKind>,
}

/// Computes the canonical `https://host:port` origin for a media profile URL.
/// Rejects non-HTTPS schemes and URLs containing embedded credentials.
pub fn canonical_origin(url: &Url) -> Result<String, MediaError> {
    canonical_origin_with_options(url, false)
}

/// Computes a canonical `scheme://host:effective_port` origin.
///
/// Non-HTTPS `http://` URLs are allowed exclusively when `allow_insecure_for_test`
/// is `true` and the host is loopback.
pub fn canonical_origin_with_options(
    url: &Url,
    allow_insecure_for_test: bool,
) -> Result<String, MediaError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(MediaError::InvalidInput(
            "адрес медиа-сервера не должен содержать логин или пароль".to_owned(),
        ));
    }
    let scheme = url.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "https" => {}
        "http" if allow_insecure_for_test && is_loopback_host(url) => {}
        _ => {
            return Err(MediaError::InvalidInput(
                "для BYOK медиа-профиля разрешён только HTTPS".to_owned(),
            ));
        }
    }
    let host_str = match url.host() {
        Some(Host::Domain(domain)) => domain.trim_end_matches('.').to_ascii_lowercase(),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => format!("[{v6}]"),
        None => {
            return Err(MediaError::InvalidInput(
                "в адресе медиа-сервера отсутствует хост".to_owned(),
            ));
        }
    };
    let port = url.port_or_known_default().unwrap_or(if scheme == "https" {
        443
    } else {
        80
    });
    Ok(format!("{scheme}://{host_str}:{port}"))
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Parses and validates a media endpoint URL, returning `(parsed_url, canonical_origin)`.
pub fn validate_media_profile_url(
    raw_url: &str,
    allow_insecure_for_test: bool,
) -> Result<(Url, String), MediaError> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|err| MediaError::InvalidInput(format!("некорректный URL профиля: {err}")))?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(MediaError::InvalidInput(
            "адрес медиа-сервера не должен содержать query-параметры или фрагмент #".to_owned(),
        ));
    }
    let origin = canonical_origin_with_options(&parsed, allow_insecure_for_test)?;
    Ok((parsed, origin))
}

/// Derives the keychain account identifier binding a profile ID to one canonical origin.
pub fn media_profile_keychain_account(id: &str, origin: &str) -> String {
    let hash = sha256_hex(origin.as_bytes());
    let prefix: String = hash.chars().take(16).collect();
    format!("media-byok:{id}:{prefix}")
}

/// Storage helper for BYOK [`MediaEndpointProfile`] metadata paired with [`SecretStore`].
#[derive(Debug, Clone, Copy, Default)]
pub struct MediaProfileStore;

impl MediaProfileStore {
    /// Default profiles file path: `<config_dir>/hubneuro/media_profiles.json`.
    pub fn default_profiles_path() -> Option<PathBuf> {
        dirs::config_dir().map(|dir| dir.join("hubneuro").join("media_profiles.json"))
    }

    /// Loads profiles from `path`; returns an empty list if the file does not exist.
    pub fn load_profiles(path: &Path) -> Result<Vec<MediaEndpointProfile>, MediaError> {
        let meta = match fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(MediaError::Io(err.to_string())),
        };
        if !meta.is_file() {
            return Err(MediaError::InvalidInput(
                "файл медиа-профилей должен быть обычным файлом".to_owned(),
            ));
        }
        if meta.len() > MAX_PROFILES_BYTES {
            return Err(MediaError::InvalidInput(
                "файл медиа-профилей превышает допустимый размер".to_owned(),
            ));
        }
        let raw = fs::read_to_string(path)?;
        let profiles: Vec<MediaEndpointProfile> = serde_json::from_str(&raw)
            .map_err(|err| MediaError::InvalidInput(format!("повреждён файл медиа-профилей: {err}")))?;
        Ok(profiles)
    }

    /// Atomically persists profiles with owner-only permissions on Unix.
    pub fn save_profiles(
        path: &Path,
        profiles: &[MediaEndpointProfile],
    ) -> Result<(), MediaError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec_pretty(profiles)
            .map_err(|err| MediaError::InvalidInput(err.to_string()))?;
        let seq = PROFILE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("media_profiles.json");
        let tmp = path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
        write_private(&tmp, &json)?;
        if let Err(err) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(MediaError::Io(err.to_string()));
        }
        Ok(())
    }

    /// Validates, inserts or updates a profile, and binds any provided API key to
    /// the canonical origin in `secrets`. Changing the origin deletes the prior
    /// origin's keychain binding so stale keys are never reused.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_profile(
        path: &Path,
        secrets: &dyn SecretStore,
        id: &str,
        display_name: &str,
        raw_base_url: &str,
        model: &str,
        modalities: Vec<MediaKind>,
        api_key: Option<&SecretString>,
        allow_insecure_for_test: bool,
    ) -> Result<MediaEndpointProfile, MediaError> {
        Self::upsert_profile_with_consent(
            path,
            secrets,
            id,
            display_name,
            raw_base_url,
            model,
            modalities,
            api_key,
            allow_insecure_for_test,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_profile_with_consent(
        path: &Path,
        secrets: &dyn SecretStore,
        id: &str,
        display_name: &str,
        raw_base_url: &str,
        model: &str,
        modalities: Vec<MediaKind>,
        api_key: Option<&SecretString>,
        allow_insecure_for_test: bool,
        allow_plaintext_fallback: bool,
    ) -> Result<MediaEndpointProfile, MediaError> {
        if allow_plaintext_fallback {
            return Err(MediaError::Storage(
                "BYOK медиа-профили сохраняют ключ только в защищённом хранилище ОС".to_owned(),
            ));
        }
        if !is_valid_runtime_id(id) {
            return Err(MediaError::InvalidInput(
                "id медиа-профиля должен содержать только a-z, 0-9, _ или - (1..64)".to_owned(),
            ));
        }
        let clean_name = display_name.trim();
        if clean_name.is_empty() || clean_name.chars().count() > 128 {
            return Err(MediaError::InvalidInput(
                "название медиа-профиля должно содержать от 1 до 128 символов".to_owned(),
            ));
        }
        let clean_model = model.trim();
        if clean_model.is_empty() || clean_model.chars().count() > 128 {
            return Err(MediaError::InvalidInput(
                "укажите модель для медиа-профиля".to_owned(),
            ));
        }
        if modalities.is_empty() {
            return Err(MediaError::InvalidInput(
                "выберите хотя бы один тип медиа (фото, озвучка или ролик)".to_owned(),
            ));
        }
        let (parsed_url, origin) = validate_media_profile_url(raw_base_url, allow_insecure_for_test)?;
        let base_url = parsed_url.as_str().trim_end_matches('/').to_owned();
        let keychain_account = media_profile_keychain_account(id, &origin);

        let mut profiles = Self::load_profiles(path)?;
        let stale_account = profiles
            .iter()
            .find(|p| p.id == id && p.origin != origin)
            .map(|p| p.keychain_account.clone());

        if let Some(secret) = api_key
            && !secret.is_empty()
        {
            secrets
                .set_with_consent(&keychain_account, secret, false)
                .map_err(|err| MediaError::Storage(err.to_string()))?;
        }

        let profile = MediaEndpointProfile {
            id: id.to_owned(),
            display_name: clean_name.to_owned(),
            base_url,
            origin,
            model: clean_model.to_owned(),
            keychain_account,
            modalities,
        };

        if let Some(slot) = profiles.iter_mut().find(|p| p.id == id) {
            *slot = profile.clone();
        } else {
            profiles.push(profile.clone());
        }
        Self::save_profiles(path, &profiles)?;
        if let Some(old_account) = stale_account {
            // Delete the previous origin binding only after the new profile and key succeed.
            let _ = secrets.delete(&old_account);
        }
        Ok(profile)
    }

    /// Removes a profile and deletes its bound secret from `secrets`.
    pub fn delete_profile(
        path: &Path,
        secrets: &dyn SecretStore,
        id: &str,
    ) -> Result<bool, MediaError> {
        let mut profiles = Self::load_profiles(path)?;
        let Some(pos) = profiles.iter().position(|p| p.id == id) else {
            return Ok(false);
        };
        let removed = profiles.remove(pos);
        let _ = secrets.delete(&removed.keychain_account);
        Self::save_profiles(path, &profiles)?;
        Ok(true)
    }

    /// Loads the profile's API key only if `keychain_account` matches the canonical origin.
    pub fn get_profile_api_key(
        secrets: &dyn SecretStore,
        profile: &MediaEndpointProfile,
    ) -> Result<Option<SecretString>, MediaError> {
        let expected = media_profile_keychain_account(&profile.id, &profile.origin);
        if profile.keychain_account != expected {
            return Err(MediaError::InvalidInput(
                "привязка ключа медиа-профиля не совпадает с origin; сохраните ключ заново"
                    .to_owned(),
            ));
        }
        secrets
            .get(&profile.keychain_account)
            .map_err(|err| MediaError::Storage(err.to_string()))
    }
}

/// Builds a redirect-free, DNS-pinned HTTP client for a validated BYOK media URL.
pub async fn build_pinned_client(
    raw_url: &str,
    allow_insecure_for_test: bool,
    timeout: Duration,
) -> Result<(reqwest::Client, Url), MediaError> {
    let (parsed, _origin) = validate_media_profile_url(raw_url, allow_insecure_for_test)?;
    let host_str = parsed
        .host_str()
        .ok_or_else(|| MediaError::InvalidInput("отсутствует хост".to_owned()))?
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| MediaError::InvalidInput("отсутствует порт".to_owned()))?;

    let addrs: Vec<SocketAddr> = match parsed.host() {
        Some(Host::Ipv4(v4)) => vec![SocketAddr::new(IpAddr::V4(v4), port)],
        Some(Host::Ipv6(v6)) => vec![SocketAddr::new(IpAddr::V6(v6), port)],
        Some(Host::Domain(_)) => tokio::time::timeout(
            timeout,
            tokio::net::lookup_host((host_str.as_str(), port)),
        )
        .await
        .map_err(|_| MediaError::Network("превышен лимит времени DNS".to_owned()))?
        .map_err(|err| MediaError::Network(redact_secrets(&err.to_string())))?
        .collect(),
        None => return Err(MediaError::InvalidInput("отсутствует хост".to_owned())),
    };

    if addrs.is_empty() {
        return Err(MediaError::Network("DNS не вернул ни одного адреса".to_owned()));
    }
    for addr in &addrs {
        let ip = addr.ip();
        let allowed = is_public_ip(ip) || (allow_insecure_for_test && ip.is_loopback());
        if !allowed {
            return Err(MediaError::InvalidInput(format!(
                "заблокирован приватный или служебный IP-адрес: {ip}"
            )));
        }
    }

    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(timeout)
        .connect_timeout(timeout);
    if !matches!(parsed.host(), Some(Host::Ipv4(_) | Host::Ipv6(_))) {
        builder = builder.dns_resolver(Arc::new(PinnedResolver::new(host_str, addrs[0])));
    }
    let client = builder
        .build()
        .map_err(|err| MediaError::Network(redact_secrets(&err.to_string())))?;
    Ok((client, parsed))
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
    use std::collections::HashMap;
    use std::sync::Mutex;
    use crate::secrets::{FallbackFileStore, SecretError, SecretStorageKind};

    #[derive(Default)]
    struct MockOsStore(Mutex<HashMap<String, SecretString>>);

    impl SecretStore for MockOsStore {
        fn get(&self, account: &str) -> Result<Option<SecretString>, SecretError> {
            Ok(self.0.lock().unwrap().get(account).cloned())
        }
        fn set(&self, account: &str, secret: &SecretString) -> Result<(), SecretError> {
            self.0.lock().unwrap().insert(account.to_owned(), secret.clone());
            Ok(())
        }
        fn delete(&self, account: &str) -> Result<(), SecretError> {
            self.0.lock().unwrap().remove(account);
            Ok(())
        }
        fn set_with_consent(
            &self,
            account: &str,
            secret: &SecretString,
            _allow: bool,
        ) -> Result<SecretStorageKind, SecretError> {
            self.set(account, secret)?;
            Ok(SecretStorageKind::OsKeychain)
        }
    }

    #[test]
    fn canonical_origin_and_origin_change_invalidate_key_binding() {
        let https_url = Url::parse("https://Media.Example.COM/v1/images").unwrap();
        assert_eq!(canonical_origin(&https_url).unwrap(), "https://media.example.com:443");

        let http_url = Url::parse("http://media.example.com/v1").unwrap();
        assert!(canonical_origin(&http_url).is_err());

        let creds_url = Url::parse("https://user:pass@media.example.com/v1").unwrap();
        assert!(canonical_origin(&creds_url).is_err());

        let dir = std::env::temp_dir().join(format!("hubneuro-media-prof-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let profiles_path = dir.join("media_profiles.json");
        let fb_secrets = FallbackFileStore::new(dir.join("secrets.json"));
        let secrets = MockOsStore::default();

        // Plaintext fallback store must be rejected even if allow_plaintext_fallback is true.
        assert!(
            MediaProfileStore::upsert_profile(
                &profiles_path,
                &fb_secrets,
                "my-server",
                "My Server",
                "https://one.example.com/v1",
                "img-model",
                vec![MediaKind::Image],
                Some(&SecretString::new("first-secret")),
                false,
            )
            .is_err()
        );
        assert!(
            MediaProfileStore::upsert_profile_with_consent(
                &profiles_path,
                &fb_secrets,
                "my-server",
                "My Server",
                "https://one.example.com/v1",
                "img-model",
                vec![MediaKind::Image],
                Some(&SecretString::new("first-secret")),
                false,
                true,
            )
            .is_err()
        );
        assert!(!dir.join("secrets.json").exists());

        let first = MediaProfileStore::upsert_profile(
            &profiles_path,
            &secrets,
            "my-server",
            "My Server",
            "https://one.example.com/v1",
            "img-model",
            vec![MediaKind::Image],
            Some(&SecretString::new("first-secret")),
            false,
        )
        .unwrap();
        assert_eq!(
            MediaProfileStore::get_profile_api_key(&secrets, &first)
                .unwrap()
                .unwrap()
                .expose_secret(),
            "first-secret"
        );

        // Changing origin must invalidate the old secret binding immediately.
        let moved = MediaProfileStore::upsert_profile(
            &profiles_path,
            &secrets,
            "my-server",
            "My Server",
            "https://two.example.com/v1",
            "img-model",
            vec![MediaKind::Image],
            None,
            false,
        )
        .unwrap();
        assert_ne!(first.keychain_account, moved.keychain_account);
        assert!(MediaProfileStore::get_profile_api_key(&secrets, &moved).unwrap().is_none());
        assert!(secrets.get(&first.keychain_account).unwrap().is_none());

        assert!(MediaProfileStore::delete_profile(&profiles_path, &secrets, "my-server").unwrap());
        let _ = fs::remove_dir_all(&dir);
    }
}
