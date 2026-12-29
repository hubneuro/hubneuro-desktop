//! Verified per-modality media endpoint resolution (SQLite `v9`, zero migrations).
//!
//! Binds each Image or Speech generation call to either the app's default gateway
//! (`Recipient::AppDefault`) or one saved BYOK HTTPS profile (`Recipient::Saved(id)`).
//! Saved profiles NEVER borrow the app API key and load credentials strictly from
//! the OS secret store at call time.

use std::fmt;
use std::time::Duration;

use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::{AppConfig, SecretString};
use crate::external_runtime::is_valid_runtime_id;
use crate::gateway::validate_gateway_base_url;
use crate::secrets::SecretStore;
use crate::security::{Digest, digest_bytes, digest_to_hex, redact_secrets};

use super::profiles::{
    MediaEndpointProfile, MediaProfileStore, build_pinned_client, canonical_origin_with_options,
    media_profile_keychain_account, validate_media_profile_url,
};
use super::types::{MediaClientConfig, MediaError, MediaKind};

pub const MEDIA_ENDPOINT_ADAPTER_VERSION: &str = "openai-media-v1";
pub const APP_DEFAULT_PROFILE_ID: &str = "app_default";
pub const APP_DEFAULT_MODEL_LABEL: &str = "по умолчанию сервера";
pub const MEDIA_RECIPIENT_DEFAULT_LABEL_RU: &str = "Из настроек приложения";
pub const MEDIA_PROFILE_UNAVAILABLE_RU: &str = "Для выбранного профиля не найден ключ в системном хранилище или не поддерживается этот формат. Генерация отключена.";

/// Per-modality recipient selection for Media Studio operations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "profile_id", rename_all = "snake_case")]
pub enum Recipient {
    #[default]
    AppDefault,
    Saved(String),
}

impl Recipient {
    pub fn is_saved(&self) -> bool {
        matches!(self, Self::Saved(_))
    }

    pub fn saved_id(&self) -> Option<&str> {
        match self {
            Self::AppDefault => None,
            Self::Saved(id) => Some(id.as_str()),
        }
    }
}

/// Non-secret immutable snapshot of the resolved endpoint for one media request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointSnapshot {
    pub profile_id: String,
    pub origin: String,
    pub base_url: String,
    pub model: String,
    pub modality: MediaKind,
    pub adapter_version: &'static str,
    pub profile_sha256: Digest,
}

impl EndpointSnapshot {
    pub fn is_saved(&self) -> bool {
        self.profile_id != APP_DEFAULT_PROFILE_ID
    }

    pub fn origin_digest(&self) -> Digest {
        digest_bytes(self.origin.as_bytes())
    }

    pub fn origin_sha256_hex(&self) -> String {
        digest_to_hex(&self.origin_digest())
    }

    pub fn profile_sha256_hex(&self) -> String {
        digest_to_hex(&self.profile_sha256)
    }

    pub fn recipient_badge_ru(&self) -> String {
        format!("Получатель: {} · модель: {}", self.origin, self.model)
    }
}

/// Verified endpoint snapshot paired with its live credential fetched at call time.
///
/// Implements a redacted manual `Debug` so API keys, headers, and URLs are never leaked.
pub struct ResolvedMediaClient {
    pub snapshot: EndpointSnapshot,
    api_key: SecretString,
    quota_scope: String,
    allow_insecure_for_test: bool,
}

impl fmt::Debug for ResolvedMediaClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedMediaClient")
            .field("profile_id", &self.snapshot.profile_id)
            .field("origin", &self.snapshot.origin)
            .field("model", &self.snapshot.model)
            .field("modality", &self.snapshot.modality)
            .field("adapter_version", &self.snapshot.adapter_version)
            .field("api_key", &"[REDACTED]")
            .field("allow_insecure_for_test", &self.allow_insecure_for_test)
            .finish()
    }
}

impl ResolvedMediaClient {
    pub fn is_saved(&self) -> bool {
        self.snapshot.is_saved()
    }

    /// Returns the privacy-safe quota scope key stored in SQLite (no raw URL or key hash for BYOK).
    pub fn scope_key(&self) -> &str {
        &self.quota_scope
    }

    pub fn has_key(&self) -> bool {
        !self.api_key.is_empty()
    }

    pub(crate) fn api_key(&self) -> &SecretString {
        &self.api_key
    }

    /// Returns the model string to serialize into the JSON payload (`Some` for saved BYOK profiles).
    pub(crate) fn serialized_model(&self) -> Option<&str> {
        if self.is_saved() {
            Some(self.snapshot.model.as_str())
        } else {
            None
        }
    }

    /// Builds a dedicated redirect-free HTTP client for this endpoint.
    ///
    /// Saved BYOK profiles use DNS pinning, block private/non-loopback IPs,
    /// disable proxies, and forbid redirects. App-default endpoints validate via
    /// `validate_gateway_base_url` and also forbid redirects.
    pub async fn build_http_client(&self, timeout: Duration) -> Result<(reqwest::Client, Url), MediaError> {
        if self.is_saved() {
            return build_pinned_client(&self.snapshot.base_url, self.allow_insecure_for_test, timeout)
                .await;
        }
        let clean = validate_gateway_base_url(&self.snapshot.base_url)
            .map_err(|err| MediaError::InvalidInput(format!("некорректный адрес API: {err}")))?;
        let parsed = Url::parse(&clean)
            .map_err(|err| MediaError::InvalidInput(format!("некорректный URL API: {err}")))?;
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(MediaError::InvalidInput(
                "адрес API не должен содержать query-параметры или фрагмент #".to_owned(),
            ));
        }
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(timeout)
            .connect_timeout(timeout)
            .build()
            .map_err(|err| MediaError::Network(redact_secrets(&err.to_string())))?;
        Ok((client, parsed))
    }
}

/// Validates the requested recipient metadata for `kind` without reading secrets.
///
/// Always enforces HTTPS (no `http://`, userinfo, query, or fragment) for saved profiles,
/// canonical origin equality, `keychain_account` origin binding, and modality support.
pub fn resolve_endpoint(
    selection: &Recipient,
    kind: MediaKind,
    config: &AppConfig,
    profiles: &[MediaEndpointProfile],
) -> Result<EndpointSnapshot, MediaError> {
    resolve_endpoint_snapshot(selection, kind, config, profiles, false)
}

/// Validates recipient metadata and fetches its live credential from the appropriate source:
/// - `Recipient::AppDefault`: reads `config.api_key`.
/// - `Recipient::Saved(id)`: reads strictly from `secrets` (OS keychain); NEVER borrows `config.api_key`.
///
/// Set `allow_insecure_for_test` to `true` solely in loopback integration tests.
pub fn resolve_endpoint_with_key(
    selection: &Recipient,
    kind: MediaKind,
    config: &AppConfig,
    profiles: &[MediaEndpointProfile],
    secrets: &dyn SecretStore,
    allow_insecure_for_test: bool,
) -> Result<ResolvedMediaClient, MediaError> {
    let snapshot =
        resolve_endpoint_snapshot(selection, kind, config, profiles, allow_insecure_for_test)?;

    match selection {
        Recipient::AppDefault => {
            if config.api_key.is_empty() {
                return Err(MediaError::InvalidInput(
                    "Сначала укажите API-ключ в Настройках.".to_owned(),
                ));
            }
            let quota_scope = MediaClientConfig::from_app_config(config).scope_key();
            Ok(ResolvedMediaClient {
                snapshot,
                api_key: config.api_key.clone(),
                quota_scope,
                allow_insecure_for_test,
            })
        }
        Recipient::Saved(id) => {
            let profile = profiles
                .iter()
                .find(|p| p.id == *id)
                .ok_or_else(|| MediaError::InvalidInput(MEDIA_PROFILE_UNAVAILABLE_RU.to_owned()))?;
            let secret = MediaProfileStore::get_profile_api_key(secrets, profile)?
                .filter(|s| !s.is_empty())
                .ok_or_else(|| MediaError::InvalidInput(MEDIA_PROFILE_UNAVAILABLE_RU.to_owned()))?;
            let prefix: String = snapshot.profile_sha256_hex().chars().take(16).collect();
            let quota_scope = format!("byok-{}-{}", snapshot.profile_id, prefix);
            Ok(ResolvedMediaClient {
                snapshot,
                api_key: secret,
                quota_scope,
                allow_insecure_for_test,
            })
        }
    }
}

fn resolve_endpoint_snapshot(
    selection: &Recipient,
    kind: MediaKind,
    config: &AppConfig,
    profiles: &[MediaEndpointProfile],
    allow_insecure_for_test: bool,
) -> Result<EndpointSnapshot, MediaError> {
    match selection {
        Recipient::AppDefault => {
            let clean_base = validate_gateway_base_url(&config.api_base_url).map_err(|err| {
                MediaError::InvalidInput(format!("некорректный адрес API приложения: {err}"))
            })?;
            let parsed = Url::parse(&clean_base).map_err(|err| {
                MediaError::InvalidInput(format!("некорректный URL API приложения: {err}"))
            })?;
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(MediaError::InvalidInput(
                    "адрес API приложения не должен содержать query-параметры или фрагмент #"
                        .to_owned(),
                ));
            }
            let origin = canonical_origin_with_options(&parsed, true)?;
            let base_url = parsed.as_str().trim_end_matches('/').to_owned();
            let profile_sha256 = compute_profile_sha256(
                APP_DEFAULT_PROFILE_ID,
                &origin,
                &base_url,
                APP_DEFAULT_MODEL_LABEL,
                kind,
                MEDIA_ENDPOINT_ADAPTER_VERSION,
            );
            Ok(EndpointSnapshot {
                profile_id: APP_DEFAULT_PROFILE_ID.to_owned(),
                origin,
                base_url,
                model: APP_DEFAULT_MODEL_LABEL.to_owned(),
                modality: kind,
                adapter_version: MEDIA_ENDPOINT_ADAPTER_VERSION,
                profile_sha256,
            })
        }
        Recipient::Saved(id) => {
            if !is_valid_runtime_id(id) {
                return Err(MediaError::InvalidInput(
                    "некорректный идентификатор медиа-профиля".to_owned(),
                ));
            }
            let profile = profiles
                .iter()
                .find(|p| p.id == *id)
                .ok_or_else(|| MediaError::InvalidInput(MEDIA_PROFILE_UNAVAILABLE_RU.to_owned()))?;
            let (parsed, recomputed_origin) =
                validate_media_profile_url(&profile.base_url, allow_insecure_for_test)?;
            if recomputed_origin != profile.origin {
                return Err(MediaError::InvalidInput(
                    "canonical origin профиля не совпадает с base_url; сохраните профиль заново"
                        .to_owned(),
                ));
            }
            let expected_account = media_profile_keychain_account(&profile.id, &recomputed_origin);
            if profile.keychain_account != expected_account {
                return Err(MediaError::InvalidInput(
                    "привязка ключа медиа-профиля не совпадает с origin; сохраните ключ заново"
                        .to_owned(),
                ));
            }
            if !profile.modalities.contains(&kind) {
                return Err(MediaError::InvalidInput(
                    MEDIA_PROFILE_UNAVAILABLE_RU.to_owned(),
                ));
            }
            let model = profile.model.trim();
            if model.is_empty() || model.chars().count() > 128 {
                return Err(MediaError::InvalidInput(
                    "укажите корректную модель для медиа-профиля".to_owned(),
                ));
            }
            let base_url = parsed.as_str().trim_end_matches('/').to_owned();
            let profile_sha256 = compute_profile_sha256(
                &profile.id,
                &recomputed_origin,
                &base_url,
                model,
                kind,
                MEDIA_ENDPOINT_ADAPTER_VERSION,
            );
            Ok(EndpointSnapshot {
                profile_id: profile.id.clone(),
                origin: recomputed_origin,
                base_url,
                model: model.to_owned(),
                modality: kind,
                adapter_version: MEDIA_ENDPOINT_ADAPTER_VERSION,
                profile_sha256,
            })
        }
    }
}

/// Length-prefixed SHA-256 digest of strictly non-secret endpoint metadata (no key bytes or hash).
fn compute_profile_sha256(
    profile_id: &str,
    origin: &str,
    base_url: &str,
    model: &str,
    modality: MediaKind,
    adapter_version: &str,
) -> Digest {
    let mod_str = modality.as_str();
    let material = format!(
        "media-endpoint:v1|{}:{}|{}:{}|{}:{}|{}:{}|{}:{}|{}:{}",
        adapter_version.len(),
        adapter_version,
        profile_id.len(),
        profile_id,
        origin.len(),
        origin,
        base_url.len(),
        base_url,
        model.len(),
        model,
        mod_str.len(),
        mod_str,
    );
    digest_bytes(material.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use crate::secrets::{SecretError, SecretStorageKind};

    #[derive(Default)]
    struct MockOsStore(Mutex<HashMap<String, SecretString>>);

    impl SecretStore for MockOsStore {
        fn get(&self, account: &str) -> Result<Option<SecretString>, SecretError> {
            Ok(self
                .0
                .lock()
                .map_err(|_| SecretError::Backend("lock".to_owned()))?
                .get(account)
                .cloned())
        }
        fn set(&self, account: &str, secret: &SecretString) -> Result<(), SecretError> {
            self.0
                .lock()
                .map_err(|_| SecretError::Backend("lock".to_owned()))?
                .insert(account.to_owned(), secret.clone());
            Ok(())
        }
        fn delete(&self, account: &str) -> Result<(), SecretError> {
            self.0
                .lock()
                .map_err(|_| SecretError::Backend("lock".to_owned()))?
                .remove(account);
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

    fn sample_profile(id: &str, url: &str, origin: &str, model: &str, mods: Vec<MediaKind>) -> MediaEndpointProfile {
        MediaEndpointProfile {
            id: id.to_owned(),
            display_name: "Custom Media".to_owned(),
            base_url: url.to_owned(),
            origin: origin.to_owned(),
            model: model.to_owned(),
            keychain_account: media_profile_keychain_account(id, origin),
            modalities: mods,
        }
    }

    #[test]
    fn redacted_debug_hides_key_and_base_url_query() {
        let cfg = AppConfig {
            api_key: SecretString::new("app-super-secret-token-123"),
            ..AppConfig::default()
        };
        let profile = sample_profile(
            "img-one",
            "https://media.example.com/v1",
            "https://media.example.com:443",
            "custom-img-v2",
            vec![MediaKind::Image],
        );
        let store = MockOsStore::default();
        store
            .set(
                &profile.keychain_account,
                &SecretString::new("byok-secret-token-987"),
            )
            .ok();

        let resolved = resolve_endpoint_with_key(
            &Recipient::Saved("img-one".to_owned()),
            MediaKind::Image,
            &cfg,
            &[profile],
            &store,
            false,
        )
        .ok();
        assert!(resolved.is_some());
        if let Some(client) = resolved {
            let dbg = format!("{client:?}");
            assert!(!dbg.contains("byok-secret-token-987"));
            assert!(!dbg.contains("app-super-secret-token-123"));
            assert!(dbg.contains("[REDACTED]"));
            assert_eq!(client.serialized_model(), Some("custom-img-v2"));
            assert!(!client.scope_key().contains("media.example.com"));
        }
    }
}
