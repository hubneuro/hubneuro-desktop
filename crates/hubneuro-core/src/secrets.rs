use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use url::{Host, Url};

use crate::config::SecretString;
use crate::security::{redact_secrets, sha256_hex};

/// Default keyring service name used by the desktop app.
pub const DEFAULT_SERVICE: &str = "hubneuro-desktop";
/// Default account name for the gateway API key.
pub const DEFAULT_ACCOUNT: &str = "api_key";

/// Backend used when persisting a secret via [`KeyringWithFallback::set_with_consent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretStorageKind {
    OsKeychain,
    PlaintextFallback,
}

/// Secret storage backend addressed by account name.
pub trait SecretStore: Send + Sync {
    fn get(&self, account: &str) -> Result<Option<SecretString>, SecretError>;
    fn set(&self, account: &str, secret: &SecretString) -> Result<(), SecretError>;
    fn delete(&self, account: &str) -> Result<(), SecretError>;

    /// Stores a secret requiring explicit consent before any plaintext file fallback.
    fn set_with_consent(
        &self,
        account: &str,
        secret: &SecretString,
        _allow_plaintext_fallback: bool,
    ) -> Result<SecretStorageKind, SecretError> {
        self.set(account, secret)?;
        Ok(SecretStorageKind::OsKeychain)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    #[error("secret storage is unavailable: {0}")]
    Unavailable(String),
    #[error("explicit consent required for plaintext secret fallback: {0}")]
    FallbackConsentRequired(String),
    #[error("secret storage error: {0}")]
    Backend(String),
    #[error("secret file error: {0}")]
    File(String),
    #[error("invalid secret file: {0}")]
    InvalidJson(String),
}

impl SecretError {
    /// True when the backend cannot be reached and a fallback store should be used.
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }

    fn sanitize(self) -> Self {
        match self {
            Self::Unavailable(message) => Self::Unavailable(redact_secrets(&message)),
            Self::FallbackConsentRequired(message) => {
                Self::FallbackConsentRequired(redact_secrets(&message))
            }
            Self::Backend(message) => Self::Backend(redact_secrets(&message)),
            Self::File(message) => Self::File(redact_secrets(&message)),
            Self::InvalidJson(message) => Self::InvalidJson(redact_secrets(&message)),
        }
    }
}

/// Explicit UI challenge binding plaintext secret fallback confirmation to one
/// endpoint origin, edit epoch, and consent request sequence.
/// Never stores a copy of the API key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackChallenge {
    pub origin: String,
    pub edit_epoch: u64,
    pub request: u64,
    pub checked: bool,
}

/// Proof that a current, checked [`FallbackChallenge`] was confirmed by the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackGrant {
    origin: String,
    edit_epoch: u64,
    request: u64,
}

impl FallbackGrant {
    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn edit_epoch(&self) -> u64 {
        self.edit_epoch
    }

    pub fn request(&self) -> u64 {
        self.request
    }
}

/// Failure reasons returned by [`confirm_fallback`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConsentError {
    #[error("подтвердите чекбокс согласия на сохранение ключа в файл")]
    NotChecked,
    #[error("адрес сервера изменился — подтвердите согласие заново")]
    OriginMismatch,
    #[error("ключ или адрес был изменён — подтвердите согласие заново")]
    StaleEpoch,
    #[error("запрос согласия устарел — подтвердите заново")]
    StaleRequest,
}

/// Validates that `pending` is checked and matches the current `(origin, epoch, request)`.
pub fn confirm_fallback(
    pending: &FallbackChallenge,
    origin: &str,
    epoch: u64,
    request: u64,
) -> Result<FallbackGrant, ConsentError> {
    if !pending.checked {
        return Err(ConsentError::NotChecked);
    }
    if pending.origin != origin {
        return Err(ConsentError::OriginMismatch);
    }
    if pending.edit_epoch != epoch {
        return Err(ConsentError::StaleEpoch);
    }
    if pending.request != request {
        return Err(ConsentError::StaleRequest);
    }
    Ok(FallbackGrant {
        origin: pending.origin.clone(),
        edit_epoch: pending.edit_epoch,
        request: pending.request,
    })
}

/// Normalizes an API endpoint URL to its canonical `scheme://host:port` origin.
///
/// Allows `https://` for any host and `http://` strictly for loopback hosts
/// (`localhost`, `127.0.0.1`, `[::1]`). Rejects embedded credentials.
pub fn canonical_endpoint_origin(base_url: &str) -> Result<String, SecretError> {
    let parsed = Url::parse(base_url.trim())
        .map_err(|_| SecretError::Backend("Некорректный адрес сервера.".to_owned()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecretError::Backend(
            "Адрес сервера не должен содержать логин или пароль.".to_owned(),
        ));
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "https" => {}
        "http" if is_loopback_host(&parsed) => {}
        _ => {
            return Err(SecretError::Backend(
                "Для удалённого сервера разрешён только HTTPS. HTTP допускается только для localhost, 127.0.0.1 или [::1]."
                    .to_owned(),
            ));
        }
    }
    let host_str = match parsed.host() {
        Some(Host::Domain(domain)) => domain.trim_end_matches('.').to_ascii_lowercase(),
        Some(Host::Ipv4(v4)) => v4.to_string(),
        Some(Host::Ipv6(v6)) => format!("[{v6}]"),
        None => {
            return Err(SecretError::Backend(
                "В адресе сервера отсутствует хост.".to_owned(),
            ));
        }
    };
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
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

/// Derives the origin-bound keyring account name (`api_key:<16-hex sha256>`).
pub fn api_key_account_for_endpoint(base_url: &str) -> Result<String, SecretError> {
    let origin = canonical_endpoint_origin(base_url)?;
    let digest = sha256_hex(origin.as_bytes());
    let prefix = digest.get(..16).unwrap_or(&digest);
    Ok(format!("api_key:{prefix}"))
}

/// Error returned when an API key cannot safely be sent in an HTTP Bearer header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    #[error("ключ доступа пустой")]
    Empty,
    #[error("ключ доступа содержит управляющие символы или перевод строки")]
    ControlChar,
    #[error("ключ доступа содержит пробелы внутри значения")]
    InternalWhitespace,
}

/// Validates and trims outer horizontal whitespace from an API key.
/// Rejects empty values, control characters (including CR/LF), and internal whitespace.
pub fn normalize_api_key(raw: &str) -> Result<&str, CredentialError> {
    if raw.chars().any(char::is_control) {
        return Err(CredentialError::ControlChar);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CredentialError::Empty);
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(CredentialError::InternalWhitespace);
    }
    Ok(trimmed)
}

/// Reads the API key scoped to `base_url`.
///
/// Falls back to legacy [`DEFAULT_ACCOUNT`] strictly when `base_url` is the
/// confirmed default HubNeuro endpoint.
pub fn get_api_key_for_endpoint(
    store: &dyn SecretStore,
    base_url: &str,
) -> Result<Option<SecretString>, SecretError> {
    let account = api_key_account_for_endpoint(base_url)?;
    let raw = if let Some(secret) = store.get(&account)? {
        Some(secret)
    } else if crate::quota::is_hubneuro_default_endpoint(base_url) {
        store.get(DEFAULT_ACCOUNT)?
    } else {
        None
    };
    match raw {
        Some(secret) if !secret.is_empty() => {
            let normalized = normalize_api_key(secret.expose_secret())
                .map_err(|err| SecretError::Backend(err.to_string()))?;
            Ok(Some(SecretString::new(normalized)))
        }
        other => Ok(other),
    }
}

/// Stores an API key bound to the canonical origin of `base_url` and returns the account name.
pub fn set_api_key_for_endpoint(
    store: &dyn SecretStore,
    base_url: &str,
    secret: &SecretString,
) -> Result<String, SecretError> {
    let normalized = normalize_api_key(secret.expose_secret())
        .map_err(|err| SecretError::Backend(err.to_string()))?;
    let account = api_key_account_for_endpoint(base_url)?;
    store.set(&account, &SecretString::new(normalized))?;
    Ok(account)
}

/// OS keychain-backed store using `keyring::Entry`.
#[derive(Debug, Clone)]
pub struct KeyringStore {
    service: String,
}

impl KeyringStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    pub fn service(&self) -> &str {
        &self.service
    }
}

impl Default for KeyringStore {
    fn default() -> Self {
        Self::new(DEFAULT_SERVICE)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn keyring_entry(service: &str, account: &str) -> Result<keyring::Entry, SecretError> {
    keyring::Entry::new(service, account).map_err(map_keyring_error)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn map_keyring_error(err: keyring::Error) -> SecretError {
    match err {
        keyring::Error::NoEntry => SecretError::Unavailable("entry not found".to_owned()),
        keyring::Error::NoStorageAccess(inner) => {
            SecretError::Unavailable(redact_secrets(&inner.to_string()))
        }
        keyring::Error::PlatformFailure(inner) => {
            SecretError::Unavailable(redact_secrets(&inner.to_string()))
        }
        other => SecretError::Backend(redact_secrets(&other.to_string())),
    }
}

impl SecretStore for KeyringStore {
    fn get(&self, account: &str) -> Result<Option<SecretString>, SecretError> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            let entry = keyring_entry(&self.service, account)?;
            match entry.get_password() {
                Ok(value) => Ok(Some(SecretString::new(value))),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(err) => Err(map_keyring_error(err).sanitize()),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = account;
            Err(SecretError::Unavailable(
                "OS keychain is not supported on this platform".to_owned(),
            ))
        }
    }

    fn set(&self, account: &str, secret: &SecretString) -> Result<(), SecretError> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            let entry = keyring_entry(&self.service, account)?;
            entry
                .set_password(secret.expose_secret())
                .map_err(|err| map_keyring_error(err).sanitize())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = (account, secret);
            Err(SecretError::Unavailable(
                "OS keychain is not supported on this platform".to_owned(),
            ))
        }
    }

    fn delete(&self, account: &str) -> Result<(), SecretError> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            let entry = keyring_entry(&self.service, account)?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(err) => Err(map_keyring_error(err).sanitize()),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = account;
            Err(SecretError::Unavailable(
                "OS keychain is not supported on this platform".to_owned(),
            ))
        }
    }
}

/// Owner-only (`0600` on Unix) JSON file fallback: `{ "account": "secret" }`.
///
/// The struct stores only the path; secrets are read and written on demand and
/// never appear in `Debug` output.
#[derive(Debug, Clone)]
pub struct FallbackFileStore {
    path: PathBuf,
}

impl FallbackFileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Default fallback path: `<config_dir>/hubneuro/secrets.json`.
    pub fn default_path() -> Option<PathBuf> {
        dirs::config_dir().map(|dir| dir.join("hubneuro").join("secrets.json"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_map(&self) -> Result<BTreeMap<String, String>, SecretError> {
        match fs::read_to_string(&self.path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|err| SecretError::InvalidJson(redact_secrets(&err.to_string()))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(err) => Err(SecretError::File(redact_secrets(&err.to_string()))),
        }
    }

    fn write_map(&self, map: &BTreeMap<String, String>) -> Result<(), SecretError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| SecretError::File(redact_secrets(&err.to_string())))?;
        }
        let json = serde_json::to_vec_pretty(map)
            .map_err(|err| SecretError::InvalidJson(redact_secrets(&err.to_string())))?;
        write_private(&self.path, &json)
            .map_err(|err| SecretError::File(redact_secrets(&err.to_string())))
    }
}

impl SecretStore for FallbackFileStore {
    fn get(&self, account: &str) -> Result<Option<SecretString>, SecretError> {
        let map = self.read_map()?;
        Ok(map.get(account).map(SecretString::new))
    }

    fn set(&self, account: &str, secret: &SecretString) -> Result<(), SecretError> {
        let mut map = self.read_map()?;
        map.insert(account.to_owned(), secret.expose_secret().to_owned());
        self.write_map(&map)
    }

    fn delete(&self, account: &str) -> Result<(), SecretError> {
        let mut map = self.read_map()?;
        if map.remove(account).is_none() {
            return Ok(());
        }
        self.write_map(&map)
    }

    fn set_with_consent(
        &self,
        account: &str,
        secret: &SecretString,
        allow_plaintext_fallback: bool,
    ) -> Result<SecretStorageKind, SecretError> {
        if !allow_plaintext_fallback {
            return Err(SecretError::FallbackConsentRequired(
                "Разрешите сохранение ключа в локальный файл с ограниченными правами."
                    .to_owned(),
            ));
        }
        self.set(account, secret)?;
        Ok(SecretStorageKind::PlaintextFallback)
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
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(windows)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    drop(file);
    harden_windows_owner_acl(path);
    Ok(())
}

#[cfg(windows)]
fn harden_windows_owner_acl(path: &Path) {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", "*S-1-3-4:(F)"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

#[cfg(not(any(unix, windows)))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}

/// Tries the OS keyring first and transparently degrades to [`FallbackFileStore`]
/// when the system Secret Service/Keychain is unavailable.
pub struct KeyringWithFallback {
    primary: Box<dyn SecretStore>,
    fallback: FallbackFileStore,
}

impl fmt::Debug for KeyringWithFallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyringWithFallback")
            .field("fallback_path", &self.fallback.path())
            .finish_non_exhaustive()
    }
}

impl KeyringWithFallback {
    pub fn new(primary: impl SecretStore + 'static, fallback: FallbackFileStore) -> Self {
        Self {
            primary: Box::new(primary),
            fallback,
        }
    }

    /// Builds the production store: system keyring with the given fallback file.
    pub fn system(fallback: FallbackFileStore) -> Self {
        Self::new(KeyringStore::default(), fallback)
    }

    /// Production store using `<config_dir>/hubneuro/secrets.json` as fallback.
    pub fn default_store() -> Option<Self> {
        FallbackFileStore::default_path()
            .map(|path| Self::system(FallbackFileStore::new(path)))
    }

    pub fn fallback(&self) -> &FallbackFileStore {
        &self.fallback
    }

    /// Persists a secret to the OS keychain first, only using the plaintext
    /// fallback file when `allow_plaintext_fallback` is explicitly `true`.
    pub fn set_with_consent(
        &self,
        account: &str,
        secret: &SecretString,
        allow_plaintext_fallback: bool,
    ) -> Result<SecretStorageKind, SecretError> {
        match self.primary.set(account, secret) {
            Ok(()) => {
                // Drop any stale fallback copy once the keyring accepted the secret.
                if let Err(err) = self.fallback.delete(account) {
                    tracing::warn!(%err, "failed to remove stale plaintext secret copy after OS keychain save");
                }
                Ok(SecretStorageKind::OsKeychain)
            }
            Err(err) if err.is_unavailable() => {
                if !allow_plaintext_fallback {
                    return Err(SecretError::FallbackConsentRequired(
                        "Системное хранилище ключей недоступно. Разрешите сохранение ключа в локальном файле с ограниченным доступом."
                            .to_owned(),
                    ));
                }
                self.fallback
                    .set(account, secret)
                    .map_err(SecretError::sanitize)?;
                Ok(SecretStorageKind::PlaintextFallback)
            }
            Err(err) => Err(err.sanitize()),
        }
    }

    /// Origin-bound counterpart to [`Self::set_with_consent`].
    pub fn set_api_key_for_endpoint_with_consent(
        &self,
        base_url: &str,
        secret: &SecretString,
        allow_plaintext_fallback: bool,
    ) -> Result<SecretStorageKind, SecretError> {
        let normalized = normalize_api_key(secret.expose_secret())
            .map_err(|err| SecretError::Backend(err.to_string()))?;
        let account = api_key_account_for_endpoint(base_url)?;
        self.set_with_consent(
            &account,
            &SecretString::new(normalized),
            allow_plaintext_fallback,
        )
    }
}

impl SecretStore for KeyringWithFallback {
    fn get(&self, account: &str) -> Result<Option<SecretString>, SecretError> {
        match self.primary.get(account) {
            Ok(Some(secret)) => Ok(Some(secret)),
            Ok(None) => self.fallback.get(account).map_err(SecretError::sanitize),
            Err(err) if err.is_unavailable() => {
                self.fallback.get(account).map_err(SecretError::sanitize)
            }
            Err(err) => Err(err.sanitize()),
        }
    }

    fn set(&self, account: &str, secret: &SecretString) -> Result<(), SecretError> {
        // Fail closed: plaintext fallback requires explicit consent via set_with_consent.
        self.set_with_consent(account, secret, false).map(|_| ())
    }

    fn delete(&self, account: &str) -> Result<(), SecretError> {
        match self.primary.delete(account) {
            Ok(()) => {
                let _ = self.fallback.delete(account);
                Ok(())
            }
            Err(err) if err.is_unavailable() => {
                self.fallback.delete(account).map_err(SecretError::sanitize)
            }
            Err(err) => Err(err.sanitize()),
        }
    }

    fn set_with_consent(
        &self,
        account: &str,
        secret: &SecretString,
        allow_plaintext_fallback: bool,
    ) -> Result<SecretStorageKind, SecretError> {
        KeyringWithFallback::set_with_consent(self, account, secret, allow_plaintext_fallback)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "hubneuro-secrets-{label}-{}-{seq}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct MockStore {
        available: bool,
        leak_on_error: Option<String>,
        entries: Mutex<BTreeMap<String, String>>,
    }

    impl MockStore {
        fn available() -> Self {
            Self {
                available: true,
                leak_on_error: None,
                entries: Mutex::new(BTreeMap::new()),
            }
        }

        fn unavailable() -> Self {
            Self {
                available: false,
                leak_on_error: None,
                entries: Mutex::new(BTreeMap::new()),
            }
        }

        fn failing(secret: String) -> Self {
            Self {
                available: true,
                leak_on_error: Some(secret),
                entries: Mutex::new(BTreeMap::new()),
            }
        }

        fn check(&self) -> Result<(), SecretError> {
            if !self.available {
                return Err(SecretError::Unavailable("mock backend offline".to_owned()));
            }
            if let Some(secret) = &self.leak_on_error {
                return Err(SecretError::Backend(format!("boom {secret}")));
            }
            Ok(())
        }
    }

    impl SecretStore for MockStore {
        fn get(&self, account: &str) -> Result<Option<SecretString>, SecretError> {
            self.check()?;
            let entries = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Ok(entries.get(account).map(SecretString::new))
        }

        fn set(&self, account: &str, secret: &SecretString) -> Result<(), SecretError> {
            self.check()?;
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            entries.insert(account.to_owned(), secret.expose_secret().to_owned());
            Ok(())
        }

        fn delete(&self, account: &str) -> Result<(), SecretError> {
            self.check()?;
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            entries.remove(account);
            Ok(())
        }
    }

    fn sample_secret() -> String {
        format!("hub_sk_{}", "0123456789abcdef".repeat(2))
    }

    #[test]
    fn mock_store_roundtrip_set_get_delete() {
        let store = MockStore::available();
        let secret = SecretString::new(sample_secret());

        assert_eq!(store.get(DEFAULT_ACCOUNT).unwrap(), None);
        store.set(DEFAULT_ACCOUNT, &secret).unwrap();
        assert_eq!(store.get(DEFAULT_ACCOUNT).unwrap(), Some(secret.clone()));
        store.delete(DEFAULT_ACCOUNT).unwrap();
        assert_eq!(store.get(DEFAULT_ACCOUNT).unwrap(), None);
        // Deleting a missing account stays idempotent.
        store.delete(DEFAULT_ACCOUNT).unwrap();
    }

    #[test]
    fn unavailable_primary_fails_closed_until_explicit_consent() {
        let temp = TempDir::new("fallback");
        let file_path = temp.path.join("secrets.json");
        let store = KeyringWithFallback::new(
            MockStore::unavailable(),
            FallbackFileStore::new(file_path.clone()),
        );
        let raw = sample_secret();
        let secret = SecretString::new(raw.clone());

        assert_eq!(store.get(DEFAULT_ACCOUNT).unwrap(), None);
        let err = store
            .set(DEFAULT_ACCOUNT, &secret)
            .expect_err("silent plaintext fallback must be refused");
        assert!(matches!(err, SecretError::FallbackConsentRequired(_)));
        assert!(!file_path.exists());

        let kind = store
            .set_with_consent(DEFAULT_ACCOUNT, &secret, true)
            .unwrap();
        assert_eq!(kind, SecretStorageKind::PlaintextFallback);
        assert_eq!(store.get(DEFAULT_ACCOUNT).unwrap(), Some(secret.clone()));

        let debug = format!("{store:?}");
        assert!(!debug.contains(&raw), "debug leaked secret: {debug}");
        assert!(!format!("{secret:?}").contains(&raw));
        assert!(!format!("{secret}").contains(&raw));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        store.delete(DEFAULT_ACCOUNT).unwrap();
        assert_eq!(store.get(DEFAULT_ACCOUNT).unwrap(), None);
    }

    #[test]
    fn primary_success_is_preferred_over_fallback() {
        let temp = TempDir::new("primary");
        let fallback = FallbackFileStore::new(temp.path.join("secrets.json"));
        let secret = SecretString::new("primary-secret");
        let store = KeyringWithFallback::new(MockStore::available(), fallback.clone());

        store.set(DEFAULT_ACCOUNT, &secret).unwrap();
        assert_eq!(store.get(DEFAULT_ACCOUNT).unwrap(), Some(secret));
        assert_eq!(fallback.get(DEFAULT_ACCOUNT).unwrap(), None);
    }

    #[test]
    fn errors_redact_secret_values() {
        let temp = TempDir::new("leak");
        let raw = sample_secret();
        let store = KeyringWithFallback::new(
            MockStore::failing(raw.clone()),
            FallbackFileStore::new(temp.path.join("secrets.json")),
        );
        let err = store
            .set(DEFAULT_ACCOUNT, &SecretString::new(raw.clone()))
            .expect_err("mock must fail");
        let rendered = err.to_string();
        assert!(!rendered.contains(&raw), "error leaked secret: {rendered}");
        assert!(rendered.contains("[REDACTED]"), "error: {rendered}");

        // A corrupt fallback file reports a path-free JSON error without contents.
        let bad_path = temp.path.join("bad.json");
        fs::write(&bad_path, format!("{{\"api_key\": \"{raw}\"")).unwrap();
        let bad = FallbackFileStore::new(bad_path);
        let read_err = bad.get(DEFAULT_ACCOUNT).expect_err("corrupt JSON must fail");
        assert!(!read_err.to_string().contains(&raw));
    }

    #[test]
    fn canonical_origin_normalizes_and_rejects_remote_http_and_creds() {
        assert_eq!(
            canonical_endpoint_origin("https://API.Example.com./v1/").unwrap(),
            "https://api.example.com:443"
        );
        assert_eq!(
            canonical_endpoint_origin("http://localhost/v1").unwrap(),
            "http://localhost:80"
        );
        assert_eq!(
            canonical_endpoint_origin("http://127.0.0.1:8080/v1").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            canonical_endpoint_origin("http://[::1]:9090/v1").unwrap(),
            "http://[::1]:9090"
        );
        assert!(canonical_endpoint_origin("http://remote.example.com/v1").is_err());
        assert!(canonical_endpoint_origin("https://user:pass@remote.example.com/v1").is_err());
    }

    #[test]
    fn origin_bound_keys_isolate_servers_and_scope_legacy_fallback() {
        let store = MockStore::available();
        let legacy = SecretString::new(sample_secret());
        let server_a_key = SecretString::new("key-server-a");
        let server_b_key = SecretString::new("key-server-b");
        let default_url = crate::config::DEFAULT_API_BASE_URL;
        let server_a = "https://a.example.com/v1";
        let server_b = "https://b.example.com/v1";

        store.set(DEFAULT_ACCOUNT, &legacy).unwrap();
        // Legacy fallback works strictly for the default HubNeuro endpoint.
        assert_eq!(
            get_api_key_for_endpoint(&store, default_url).unwrap(),
            Some(legacy.clone())
        );
        assert_eq!(get_api_key_for_endpoint(&store, server_a).unwrap(), None);
        assert_eq!(
            get_api_key_for_endpoint(&store, "http://127.0.0.1:8080/v1").unwrap(),
            None
        );

        let acc_a = set_api_key_for_endpoint(&store, server_a, &server_a_key).unwrap();
        let acc_b = set_api_key_for_endpoint(&store, server_b, &server_b_key).unwrap();
        assert_ne!(acc_a, acc_b);
        assert!(acc_a.starts_with("api_key:"));
        assert_eq!(
            get_api_key_for_endpoint(&store, server_a).unwrap(),
            Some(server_a_key)
        );
        assert_eq!(
            get_api_key_for_endpoint(&store, server_b).unwrap(),
            Some(server_b_key)
        );
    }

    #[test]
    fn set_with_consent_blocks_plaintext_fallback_until_explicitly_allowed() {
        let temp = TempDir::new("consent");
        let file_path = temp.path.join("secrets.json");
        let store = KeyringWithFallback::new(
            MockStore::unavailable(),
            FallbackFileStore::new(file_path.clone()),
        );
        let secret = SecretString::new(sample_secret());

        let err = store
            .set_api_key_for_endpoint_with_consent("https://api.example.com/v1", &secret, false)
            .expect_err("must require consent");
        assert!(matches!(err, SecretError::FallbackConsentRequired(_)));
        assert!(!file_path.exists());

        let kind = store
            .set_api_key_for_endpoint_with_consent("https://api.example.com/v1", &secret, true)
            .expect("explicit opt-in succeeds");
        assert_eq!(kind, SecretStorageKind::PlaintextFallback);
        assert!(file_path.exists());
        assert_eq!(
            get_api_key_for_endpoint(&store, "https://api.example.com/v1").unwrap(),
            Some(secret)
        );

        let primary_store = KeyringWithFallback::new(
            MockStore::available(),
            FallbackFileStore::new(temp.path.join("unused.json")),
        );
        let kind_primary = primary_store
            .set_api_key_for_endpoint_with_consent(
                "https://api.example.com/v1",
                &SecretString::new("in-keyring"),
                false,
            )
            .expect("keyring succeeds without fallback consent");
        assert_eq!(kind_primary, SecretStorageKind::OsKeychain);
    }

    #[test]
    fn normalize_api_key_trims_edges_and_rejects_control_or_internal_whitespace() {
        assert_eq!(normalize_api_key("  test-token  ").unwrap(), "test-token");
        assert!(normalize_api_key("\ttest-token\t").is_err());
        assert!(normalize_api_key("").is_err());
        assert!(normalize_api_key("   ").is_err());
        assert!(normalize_api_key("tok\nen").is_err());
        assert!(normalize_api_key("tok\ren").is_err());
        assert!(normalize_api_key("tok\r\nen").is_err());
        assert!(normalize_api_key("tok en").is_err());
        assert!(normalize_api_key("tok\u{0000}en").is_err());
    }
}
