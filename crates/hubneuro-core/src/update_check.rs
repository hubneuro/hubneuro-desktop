//! Privacy-preserving, cryptographically verified (Ed25519 + SHA-256) update check.
//!
//! Stage 1 (v0.1.2) security and privacy invariants:
//! - Fetches a signed `update-manifest.json` envelope over HTTPS from the trusted official
//!   downloads origin (`https://<official-host>/downloads/update-manifest.json`).
//! - Never accepts unsigned `/site/config` or unsigned JSON as an authoritative update notice.
//! - Verifies the raw Ed25519 signature over `UPDATE_MANIFEST_DOMAIN_SEP || payload_bytes`
//!   against pinned built-in release public keys BEFORE parsing the manifest JSON.
//! - Enforces channel match, strict SemVer, anti-freeze expiration (`expiresAtUnix`),
//!   monotonic per-channel anti-downgrade (`max_seen`), and valid per-artifact SHA-256 + size.
//! - Never sends API keys, cookies, OS, install ID, or current version in query strings.
//! - Skips background calls completely when a custom (non-HubNeuro) API endpoint is configured.
//! - Blocks redirects, non-default ports, credentials in origin URLs, and responses over 64 KiB.
//! - Never auto-downloads or executes unsigned binaries.

use std::time::Duration;

use base64::Engine as _;
use reqwest::Client;
use ring::signature::{ED25519, UnparsedPublicKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use url::Url;

use crate::config::{AppConfig, DEFAULT_SITE_BASE_URL};
use crate::diagnostics::UpdateCheckOutcome;
use crate::quota::is_hubneuro_default_endpoint;

pub const UPDATE_CHECK_CACHE_TTL_SECS: i64 = 24 * 60 * 60;
pub const UPDATE_CHECK_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
pub const UPDATE_CHECK_TOTAL_TIMEOUT: Duration = Duration::from_secs(5);
pub const UPDATE_CHECK_MAX_BYTES: usize = 64 * 1024;
pub const DESKTOP_UPDATE_SCHEMA_VERSION: u32 = 1;
pub const UPDATE_MANIFEST_ALGORITHM: &str = "ed25519-v1";
pub const UPDATE_MANIFEST_DOMAIN_SEP: &[u8] = b"hubneuro-update-manifest-v1\n";
pub const MAX_MANIFEST_LIFETIME_SECS: i64 = 90 * 24 * 60 * 60;
pub const MAX_MANIFEST_CLOCK_SKEW_SECS: i64 = 24 * 60 * 60;
pub const MAX_MANIFEST_ARTIFACTS: usize = 16;
pub const MAX_ARTIFACT_SIZE_BYTES: u64 = 512 * 1024 * 1024;

/// Pinned release signing public key (32-byte raw Ed25519 public key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedUpdateKey {
    pub key_id: &'static str,
    pub public_key: [u8; 32],
}

/// Built-in trusted release public keys (raw 32-byte Ed25519 public keys).
///
/// The corresponding offline private signing key is kept strictly outside all repositories.
pub const PINNED_UPDATE_KEYS: &[PinnedUpdateKey] = &[PinnedUpdateKey {
    key_id: "hn-release-2026-12",
    public_key: [
        0xb2, 0xd3, 0xf6, 0x3b, 0xd3, 0x26, 0x55, 0xf5, 0x75, 0xa5, 0xa2, 0x0e, 0x20, 0x0c,
        0x26, 0xc1, 0x84, 0x43, 0xd4, 0x5f, 0x2d, 0x45, 0x91, 0xf1, 0x09, 0xda, 0x7b, 0x2d,
        0xfc, 0xe4, 0x45, 0x9a,
    ],
}];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    Beta,
    Stable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactPlatform {
    Windows,
    Linux,
    Macos,
}

impl ArtifactPlatform {
    pub fn current() -> Option<Self> {
        match std::env::consts::OS {
            "windows" => Some(Self::Windows),
            "linux" => Some(Self::Linux),
            "macos" => Some(Self::Macos),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactArch {
    X86_64,
    Aarch64,
}

impl ArtifactArch {
    pub fn current() -> Option<Self> {
        match std::env::consts::ARCH {
            "x86_64" => Some(Self::X86_64),
            "aarch64" => Some(Self::Aarch64),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Installer,
    PortableGui,
    PortableCli,
}

/// How the current desktop app instance was installed on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallKind {
    Installer,
    PortableGui,
}

impl InstallKind {
    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Installer => "Установщик",
            Self::PortableGui => "Portable ZIP",
        }
    }
}

/// Infers whether the running binary belongs to an Inno Setup per-user installation
/// (`unins000.exe` next to the executable on Windows) or a portable archive.
pub fn detect_install_kind_for_platform(
    platform: ArtifactPlatform,
    exe_path: Option<&std::path::Path>,
) -> InstallKind {
    match platform {
        ArtifactPlatform::Windows => {
            if let Some(dir) = exe_path.and_then(|p| p.parent())
                && dir.join("unins000.exe").is_file()
            {
                return InstallKind::Installer;
            }
            InstallKind::PortableGui
        }
        ArtifactPlatform::Linux | ArtifactPlatform::Macos => InstallKind::PortableGui,
    }
}

/// Infers [`InstallKind`] for the current host OS and executable path.
pub fn detect_install_kind(exe_path: Option<&std::path::Path>) -> InstallKind {
    let Some(platform) = ArtifactPlatform::current() else {
        return InstallKind::PortableGui;
    };
    detect_install_kind_for_platform(platform, exe_path)
}

/// Pure helper normalizing a Cargo `X.Y.Z` version into the effective SemVer for `channel`
/// using an explicit optional prerelease override (`None` defaults to `"beta"` on the beta channel).
pub fn current_app_semver_with_override(
    pkg_version: &str,
    channel: UpdateChannel,
    prerelease_override: Option<&str>,
) -> String {
    let trimmed = pkg_version.trim();
    let Ok(mut ver) = Version::parse(trimmed) else {
        return trimmed.to_owned();
    };
    if channel == UpdateChannel::Beta && ver.pre.is_empty() {
        let pre_str = prerelease_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("beta");
        if let Ok(pre) = semver::Prerelease::new(pre_str) {
            ver.pre = pre;
        }
    }
    ver.to_string()
}

/// Normalizes the strict numeric Cargo `X.Y.Z` version into an effective SemVer for `channel`.
///
/// Windows PE VersionInfo and Inno Setup require strict `X.Y.Z` in `Cargo.toml`. On the beta
/// channel, a bare `X.Y.Z` package version maps to `X.Y.Z-beta` (or `X.Y.Z-<HUBNEURO_BUILD_PRERELEASE>`
/// when provided at compile time), ensuring `0.1.2-beta < 0.1.2-beta.1 < 0.1.2` under SemVer.
pub fn current_app_semver(pkg_version: &str, channel: UpdateChannel) -> String {
    current_app_semver_with_override(
        pkg_version,
        channel,
        option_env!("HUBNEURO_BUILD_PRERELEASE"),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedArtifact {
    pub platform: ArtifactPlatform,
    pub arch: ArtifactArch,
    pub kind: ArtifactKind,
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedUpdateManifest {
    pub schema: u32,
    pub channel: UpdateChannel,
    pub version: String,
    pub published_at: Option<String>,
    pub published_at_unix: i64,
    pub expires_at_unix: i64,
    pub minimum_supported_version: Option<String>,
    pub artifacts: Vec<SignedArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedUpdateEnvelope {
    pub schema: u32,
    pub key_id: String,
    pub algorithm: String,
    pub payload_base64: String,
    pub signature_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopReleaseMeta {
    pub channel: UpdateChannel,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_supported_version: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckCache {
    #[serde(default)]
    pub last_checked_at_secs: i64,
    #[serde(default)]
    pub last_verified_at_secs: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failed_at_secs: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_seen_beta: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_seen_stable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dismissed_version: Option<String>,
}

impl UpdateCheckCache {
    pub fn max_seen(&self, channel: UpdateChannel) -> Option<Version> {
        let raw = match channel {
            UpdateChannel::Beta => self.max_seen_beta.as_deref(),
            UpdateChannel::Stable => self.max_seen_stable.as_deref(),
        }?;
        Version::parse(raw).ok()
    }

    pub fn record_seen(&mut self, channel: UpdateChannel, version: &Version) {
        let slot = match channel {
            UpdateChannel::Beta => &mut self.max_seen_beta,
            UpdateChannel::Stable => &mut self.max_seen_stable,
        };
        let replace = slot
            .as_deref()
            .and_then(|raw| Version::parse(raw).ok())
            .is_none_or(|prev| *version > prev);
        if replace {
            *slot = Some(version.to_string());
        }
    }

    /// Stamps a cryptographically verified check result (`UpToDate` or `Available`),
    /// activating the 24-hour TTL window.
    pub fn record_verified(&mut self, now_secs: i64) {
        self.last_verified_at_secs = now_secs;
        self.last_checked_at_secs = now_secs;
        self.last_failed_at_secs = None;
    }

    /// Records a failed verification or network check without refreshing the 24-hour
    /// verified TTL cache.
    pub fn record_failed(&mut self, now_secs: i64) {
        self.last_failed_at_secs = Some(now_secs);
    }

    pub fn is_fresh(&self, now_secs: i64) -> bool {
        self.last_verified_at_secs > 0
            && now_secs >= self.last_verified_at_secs
            && now_secs.saturating_sub(self.last_verified_at_secs) < UPDATE_CHECK_CACHE_TTL_SECS
    }

    pub fn is_dismissed(&self, version: &str) -> bool {
        self.dismissed_version.as_deref() == Some(version)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateAvailable {
    pub channel: UpdateChannel,
    pub version: String,
    pub published_at: Option<String>,
    pub downloads_url: String,
    pub checksums_url: String,
    pub below_minimum_supported: bool,
    pub install_kind: InstallKind,
    pub artifact_filename: Option<String>,
    pub artifact_sha256: Option<String>,
    pub artifact_size_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckResult {
    UpToDate,
    Available(UpdateAvailable),
    SkippedCustomEndpoint,
    SkippedCached,
    Failed(UpdateCheckOutcome),
}

impl UpdateCheckResult {
    pub fn outcome(&self) -> UpdateCheckOutcome {
        match self {
            Self::UpToDate => UpdateCheckOutcome::UpToDate,
            Self::Available(_) => UpdateCheckOutcome::UpdateAvailable,
            Self::SkippedCustomEndpoint => UpdateCheckOutcome::SkippedCustomEndpoint,
            Self::SkippedCached => UpdateCheckOutcome::SkippedCached,
            Self::Failed(outcome) => *outcome,
        }
    }
}

#[derive(Debug, Deserialize)]
struct SiteConfigDesktopEnvelope {
    desktop: Option<DesktopSection>,
}

#[derive(Debug, Deserialize)]
struct DesktopSection {
    schema: u32,
    stable: Option<DesktopChannelJson>,
    beta: Option<DesktopChannelJson>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DesktopChannelJson {
    version: String,
    published_at: Option<String>,
    minimum_supported_version: Option<String>,
}

/// Validates and canonicalizes an official HTTPS origin (no path query/fragment, no credentials, no custom port).
pub fn canonical_trusted_site_origin(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.port().is_some() || parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    let host = parsed.host_str()?;
    let default_host = Url::parse(DEFAULT_SITE_BASE_URL)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))?;
    // Allow strictly the official HubNeuro site host or its apex domain.
    let apex = default_host.strip_prefix("hub.").unwrap_or(&default_host);
    if !host.eq_ignore_ascii_case(&default_host) && !host.eq_ignore_ascii_case(apex) {
        return None;
    }
    Some(format!("https://{host}"))
}

/// Builds trusted `/downloads/` and `/downloads/SHA256SUMS.txt` links from an approved HTTPS origin.
/// Never reads download URLs from server JSON.
pub fn build_trusted_downloads_urls(site_base_url: &str) -> Option<(String, String)> {
    let origin = canonical_trusted_site_origin(site_base_url)?;
    let parsed = Url::parse(&origin).ok()?;
    let host = parsed.host_str()?;
    let download_host = host.strip_prefix("hub.").unwrap_or(host);
    Some((
        format!("https://{download_host}/downloads/"),
        format!("https://{download_host}/downloads/SHA256SUMS.txt"),
    ))
}

/// Builds the canonical trusted HTTPS URL for the signed `update-manifest.json`.
pub fn build_trusted_manifest_url(site_base_url: &str) -> Option<String> {
    let (downloads_url, _) = build_trusted_downloads_urls(site_base_url)?;
    Some(format!("{downloads_url}update-manifest.json"))
}

fn is_safe_artifact_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if !is_valid_sha256_hex(hex) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + b - b'a'),
        _ => None,
    }
}

/// Constant-time SHA-256 and exact byte-length verification for a downloaded release artifact.
pub fn verify_artifact_bytes_sha256(
    bytes: &[u8],
    expected_sha256_hex: &str,
    expected_size_bytes: u64,
) -> bool {
    if bytes.len() as u64 != expected_size_bytes || expected_size_bytes == 0 {
        return false;
    }
    let Some(expected) = decode_hex_32(expected_sha256_hex) else {
        return false;
    };
    let actual = Sha256::digest(bytes);
    bool::from(actual.as_slice().ct_eq(&expected))
}

/// Verifies an Ed25519-signed `update-manifest.json` envelope against `trusted_keys` BEFORE
/// parsing the inner JSON payload, then validates channel, SemVer, expiration, and artifacts.
pub fn verify_signed_manifest_envelope(
    raw_envelope: &str,
    trusted_keys: &[PinnedUpdateKey],
    expected_channel: UpdateChannel,
    now_secs: i64,
) -> Result<SignedUpdateManifest, UpdateCheckOutcome> {
    if raw_envelope.len() > UPDATE_CHECK_MAX_BYTES {
        return Err(UpdateCheckOutcome::InvalidPayload);
    }
    let envelope: SignedUpdateEnvelope =
        serde_json::from_str(raw_envelope).map_err(|_| UpdateCheckOutcome::SignatureInvalid)?;
    if envelope.schema != DESKTOP_UPDATE_SCHEMA_VERSION
        || envelope.algorithm != UPDATE_MANIFEST_ALGORITHM
    {
        return Err(UpdateCheckOutcome::InvalidPayload);
    }
    let key = trusted_keys
        .iter()
        .find(|k| k.key_id == envelope.key_id)
        .ok_or(UpdateCheckOutcome::UntrustedKey)?;

    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(envelope.payload_base64.trim())
        .map_err(|_| UpdateCheckOutcome::SignatureInvalid)?;
    if payload_bytes.is_empty() || payload_bytes.len() > UPDATE_CHECK_MAX_BYTES {
        return Err(UpdateCheckOutcome::InvalidPayload);
    }
    let signature_bytes = base64::engine::general_purpose::STANDARD
        .decode(envelope.signature_base64.trim())
        .map_err(|_| UpdateCheckOutcome::SignatureInvalid)?;
    if signature_bytes.len() != 64 {
        return Err(UpdateCheckOutcome::SignatureInvalid);
    }

    let mut message = Vec::with_capacity(UPDATE_MANIFEST_DOMAIN_SEP.len() + payload_bytes.len());
    message.extend_from_slice(UPDATE_MANIFEST_DOMAIN_SEP);
    message.extend_from_slice(&payload_bytes);
    UnparsedPublicKey::new(&ED25519, &key.public_key)
        .verify(&message, &signature_bytes)
        .map_err(|_| UpdateCheckOutcome::SignatureInvalid)?;

    let mut manifest: SignedUpdateManifest =
        serde_json::from_slice(&payload_bytes).map_err(|_| UpdateCheckOutcome::InvalidPayload)?;
    if manifest.schema != DESKTOP_UPDATE_SCHEMA_VERSION || manifest.channel != expected_channel {
        return Err(UpdateCheckOutcome::InvalidPayload);
    }
    Version::parse(manifest.version.trim()).map_err(|_| UpdateCheckOutcome::InvalidPayload)?;
    if let Some(min) = manifest.minimum_supported_version.as_deref()
        && Version::parse(min.trim()).is_err()
    {
        return Err(UpdateCheckOutcome::InvalidPayload);
    }
    if manifest.published_at_unix <= 0
        || manifest.expires_at_unix <= manifest.published_at_unix
        || manifest.expires_at_unix - manifest.published_at_unix > MAX_MANIFEST_LIFETIME_SECS
        || manifest.published_at_unix > now_secs.saturating_add(MAX_MANIFEST_CLOCK_SKEW_SECS)
    {
        return Err(UpdateCheckOutcome::InvalidPayload);
    }
    if now_secs > manifest.expires_at_unix {
        return Err(UpdateCheckOutcome::ManifestExpired);
    }
    if manifest.artifacts.is_empty() || manifest.artifacts.len() > MAX_MANIFEST_ARTIFACTS {
        return Err(UpdateCheckOutcome::InvalidPayload);
    }
    for art in &manifest.artifacts {
        if !is_safe_artifact_filename(&art.filename)
            || art.size_bytes == 0
            || art.size_bytes > MAX_ARTIFACT_SIZE_BYTES
            || !is_valid_sha256_hex(&art.sha256)
        {
            return Err(UpdateCheckOutcome::InvalidPayload);
        }
    }
    manifest.published_at = manifest
        .published_at
        .map(|s| s.trim().to_owned())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.' | 'T' | 'Z' | '+'))
        });
    Ok(manifest)
}

fn select_artifact_for_host(
    manifest: &SignedUpdateManifest,
    platform: ArtifactPlatform,
    arch: ArtifactArch,
    install_kind: InstallKind,
) -> Option<&SignedArtifact> {
    let required_kind = match (platform, install_kind) {
        (ArtifactPlatform::Windows, InstallKind::Installer) => ArtifactKind::Installer,
        _ => ArtifactKind::PortableGui,
    };
    manifest
        .artifacts
        .iter()
        .find(|a| a.platform == platform && a.arch == arch && a.kind == required_kind)
}

/// Evaluates an already cryptographically verified [`SignedUpdateManifest`] against the running
/// version, host platform/arch, detected install kind, trusted downloads origin, and anti-downgrade cache.
pub fn evaluate_signed_manifest(
    current_version: &str,
    manifest: &SignedUpdateManifest,
    platform: ArtifactPlatform,
    arch: ArtifactArch,
    install_kind: InstallKind,
    site_base_url: &str,
    cache: &mut UpdateCheckCache,
) -> UpdateCheckResult {
    let Ok(current) = Version::parse(current_version.trim()) else {
        return UpdateCheckResult::Failed(UpdateCheckOutcome::InvalidPayload);
    };
    let Ok(candidate) = Version::parse(manifest.version.trim()) else {
        return UpdateCheckResult::Failed(UpdateCheckOutcome::InvalidPayload);
    };
    if let Some(max_seen) = cache.max_seen(manifest.channel)
        && candidate < max_seen
    {
        return UpdateCheckResult::Failed(UpdateCheckOutcome::DowngradeBlocked);
    }
    let Some(artifact) = select_artifact_for_host(manifest, platform, arch, install_kind) else {
        return UpdateCheckResult::Failed(UpdateCheckOutcome::InvalidPayload);
    };
    let Some((downloads_url, checksums_url)) = build_trusted_downloads_urls(site_base_url) else {
        return UpdateCheckResult::Failed(UpdateCheckOutcome::UntrustedUrl);
    };
    cache.record_seen(manifest.channel, &candidate);
    if candidate <= current {
        return UpdateCheckResult::UpToDate;
    }
    let below_minimum_supported = manifest
        .minimum_supported_version
        .as_deref()
        .and_then(|s| Version::parse(s).ok())
        .is_some_and(|min| current < min);
    let resolved_install_kind = match artifact.kind {
        ArtifactKind::Installer => InstallKind::Installer,
        ArtifactKind::PortableGui | ArtifactKind::PortableCli => InstallKind::PortableGui,
    };
    UpdateCheckResult::Available(UpdateAvailable {
        channel: manifest.channel,
        version: candidate.to_string(),
        published_at: manifest.published_at.clone(),
        downloads_url,
        checksums_url,
        below_minimum_supported,
        install_kind: resolved_install_kind,
        artifact_filename: Some(artifact.filename.clone()),
        artifact_sha256: Some(artifact.sha256.clone()),
        artifact_size_bytes: Some(artifact.size_bytes),
    })
}

/// Parses advisory `desktop` version metadata from `/site/config` (non-authoritative; never used
/// by [`fetch_desktop_update_check`] without Ed25519 signature verification).
pub fn parse_site_config_desktop_update(
    body: &str,
    channel: UpdateChannel,
) -> Result<Option<DesktopReleaseMeta>, UpdateCheckOutcome> {
    if body.len() > UPDATE_CHECK_MAX_BYTES {
        return Err(UpdateCheckOutcome::InvalidPayload);
    }
    let env: SiteConfigDesktopEnvelope =
        serde_json::from_str(body).map_err(|_| UpdateCheckOutcome::InvalidPayload)?;
    let Some(section) = env.desktop else {
        return Ok(None);
    };
    if section.schema != DESKTOP_UPDATE_SCHEMA_VERSION {
        return Err(UpdateCheckOutcome::InvalidPayload);
    }
    let entry = match channel {
        UpdateChannel::Beta => section.beta,
        UpdateChannel::Stable => section.stable,
    };
    let Some(entry) = entry else {
        return Ok(None);
    };
    let version = entry.version.trim();
    Version::parse(version).map_err(|_| UpdateCheckOutcome::InvalidPayload)?;
    if let Some(min) = entry.minimum_supported_version.as_deref()
        && Version::parse(min.trim()).is_err()
    {
        return Err(UpdateCheckOutcome::InvalidPayload);
    }
    let published_at = entry
        .published_at
        .map(|s| s.trim().to_owned())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.' | 'T' | 'Z' | '+'))
        });
    Ok(Some(DesktopReleaseMeta {
        channel,
        version: version.to_owned(),
        published_at,
        minimum_supported_version: entry
            .minimum_supported_version
            .map(|s| s.trim().to_owned()),
    }))
}

/// Evaluates advisory [`DesktopReleaseMeta`] (used for SemVer/cache policy tests; live network
/// checks always go through [`verify_signed_manifest_envelope`] + [`evaluate_signed_manifest`]).
pub fn evaluate_update(
    current_version: &str,
    meta: &DesktopReleaseMeta,
    site_base_url: &str,
    cache: &mut UpdateCheckCache,
) -> UpdateCheckResult {
    let Ok(current) = Version::parse(current_version.trim()) else {
        return UpdateCheckResult::Failed(UpdateCheckOutcome::InvalidPayload);
    };
    let Ok(candidate) = Version::parse(meta.version.trim()) else {
        return UpdateCheckResult::Failed(UpdateCheckOutcome::InvalidPayload);
    };
    if let Some(max_seen) = cache.max_seen(meta.channel)
        && candidate < max_seen
    {
        return UpdateCheckResult::Failed(UpdateCheckOutcome::DowngradeBlocked);
    }
    let Some((downloads_url, checksums_url)) = build_trusted_downloads_urls(site_base_url) else {
        return UpdateCheckResult::Failed(UpdateCheckOutcome::UntrustedUrl);
    };
    cache.record_seen(meta.channel, &candidate);
    if candidate <= current {
        return UpdateCheckResult::UpToDate;
    }
    let below_minimum_supported = meta
        .minimum_supported_version
        .as_deref()
        .and_then(|s| Version::parse(s).ok())
        .is_some_and(|min| current < min);
    UpdateCheckResult::Available(UpdateAvailable {
        channel: meta.channel,
        version: candidate.to_string(),
        published_at: meta.published_at.clone(),
        downloads_url,
        checksums_url,
        below_minimum_supported,
        install_kind: InstallKind::PortableGui,
        artifact_filename: None,
        artifact_sha256: None,
        artifact_size_bytes: None,
    })
}

/// Verifies and evaluates a downloaded signed manifest body, updating the 24h verified TTL
/// timestamp ONLY on cryptographically verified `UpToDate` / `Available` outcomes.
#[allow(clippy::too_many_arguments)]
pub fn apply_manifest_response(
    body: &str,
    trusted_keys: &[PinnedUpdateKey],
    current_version: &str,
    channel: UpdateChannel,
    platform: ArtifactPlatform,
    arch: ArtifactArch,
    install_kind: InstallKind,
    site_base_url: &str,
    cache: &mut UpdateCheckCache,
    now_secs: i64,
) -> UpdateCheckResult {
    let result = match verify_signed_manifest_envelope(body, trusted_keys, channel, now_secs) {
        Ok(manifest) => evaluate_signed_manifest(
            current_version,
            &manifest,
            platform,
            arch,
            install_kind,
            site_base_url,
            cache,
        ),
        Err(outcome) => UpdateCheckResult::Failed(outcome),
    };
    match &result {
        UpdateCheckResult::UpToDate | UpdateCheckResult::Available(_) => {
            cache.record_verified(now_secs);
        }
        UpdateCheckResult::Failed(_) => {
            cache.record_failed(now_secs);
        }
        UpdateCheckResult::SkippedCustomEndpoint | UpdateCheckResult::SkippedCached => {}
    }
    result
}

/// Performs an unauthenticated, redirect-free `GET /downloads/update-manifest.json` check and
/// verifies its Ed25519 signature against [`PINNED_UPDATE_KEYS`] before accepting any update.
///
/// Privacy invariants:
/// - Never attaches Authorization headers, cookies, OS, install ID, or current version query params.
/// - Returns [`UpdateCheckResult::SkippedCustomEndpoint`] when a custom API endpoint is configured.
pub async fn fetch_desktop_update_check(
    config: &AppConfig,
    current_version: &str,
    channel: UpdateChannel,
    cache: &mut UpdateCheckCache,
    now_secs: i64,
    force: bool,
) -> UpdateCheckResult {
    let install_kind = detect_install_kind(std::env::current_exe().ok().as_deref());
    fetch_desktop_update_check_with_keys(
        config,
        current_version,
        channel,
        install_kind,
        PINNED_UPDATE_KEYS,
        cache,
        now_secs,
        force,
    )
    .await
}

/// Performs [`fetch_desktop_update_check`] with an explicit keyring and [`InstallKind`]
/// so unit tests stay deterministic and offline even after production keys are pinned.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_desktop_update_check_with_keys(
    config: &AppConfig,
    current_version: &str,
    channel: UpdateChannel,
    install_kind: InstallKind,
    trusted_keys: &[PinnedUpdateKey],
    cache: &mut UpdateCheckCache,
    now_secs: i64,
    force: bool,
) -> UpdateCheckResult {
    if !is_hubneuro_default_endpoint(&config.api_base_url) {
        return UpdateCheckResult::SkippedCustomEndpoint;
    }
    if !force && cache.is_fresh(now_secs) {
        return UpdateCheckResult::SkippedCached;
    }
    if trusted_keys.is_empty() {
        cache.record_failed(now_secs);
        return UpdateCheckResult::Failed(UpdateCheckOutcome::UntrustedKey);
    }
    let (Some(platform), Some(arch)) = (ArtifactPlatform::current(), ArtifactArch::current())
    else {
        cache.record_failed(now_secs);
        return UpdateCheckResult::Failed(UpdateCheckOutcome::InvalidPayload);
    };
    let site_base = if config.site_base_url.trim().is_empty() {
        DEFAULT_SITE_BASE_URL
    } else {
        config.site_base_url.trim()
    };
    let Some(manifest_url) = build_trusted_manifest_url(site_base) else {
        cache.record_failed(now_secs);
        return UpdateCheckResult::Failed(UpdateCheckOutcome::UntrustedUrl);
    };
    let Ok(client) = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(UPDATE_CHECK_CONNECT_TIMEOUT)
        .timeout(UPDATE_CHECK_TOTAL_TIMEOUT)
        .build()
    else {
        cache.record_failed(now_secs);
        return UpdateCheckResult::Failed(UpdateCheckOutcome::OfflineOrTimeout);
    };
    let Ok(mut resp) = client.get(&manifest_url).send().await else {
        cache.record_failed(now_secs);
        return UpdateCheckResult::Failed(UpdateCheckOutcome::OfflineOrTimeout);
    };
    if !resp.status().is_success() {
        cache.record_failed(now_secs);
        return UpdateCheckResult::Failed(UpdateCheckOutcome::OfflineOrTimeout);
    }
    if let Some(len) = resp.content_length()
        && len as usize > UPDATE_CHECK_MAX_BYTES
    {
        cache.record_failed(now_secs);
        return UpdateCheckResult::Failed(UpdateCheckOutcome::InvalidPayload);
    }
    let mut buf = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len().saturating_add(chunk.len()) > UPDATE_CHECK_MAX_BYTES {
                    cache.record_failed(now_secs);
                    return UpdateCheckResult::Failed(UpdateCheckOutcome::InvalidPayload);
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => {
                cache.record_failed(now_secs);
                return UpdateCheckResult::Failed(UpdateCheckOutcome::OfflineOrTimeout);
            }
        }
    }
    let Ok(body) = std::str::from_utf8(&buf) else {
        cache.record_failed(now_secs);
        return UpdateCheckResult::Failed(UpdateCheckOutcome::InvalidPayload);
    };
    apply_manifest_response(
        body,
        trusted_keys,
        current_version,
        channel,
        platform,
        arch,
        install_kind,
        site_base,
        cache,
        now_secs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    fn sign_manifest(
        manifest: &SignedUpdateManifest,
        key_id: &str,
    ) -> (String, PinnedUpdateKey) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse pkcs8");
        let payload_bytes = serde_json::to_vec(manifest).expect("manifest json");
        let mut msg = Vec::with_capacity(UPDATE_MANIFEST_DOMAIN_SEP.len() + payload_bytes.len());
        msg.extend_from_slice(UPDATE_MANIFEST_DOMAIN_SEP);
        msg.extend_from_slice(&payload_bytes);
        let sig = pair.sign(&msg);
        let env = SignedUpdateEnvelope {
            schema: DESKTOP_UPDATE_SCHEMA_VERSION,
            key_id: key_id.to_owned(),
            algorithm: UPDATE_MANIFEST_ALGORITHM.to_owned(),
            payload_base64: base64::engine::general_purpose::STANDARD.encode(&payload_bytes),
            signature_base64: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
        };
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(pair.public_key().as_ref());
        let key_id_static: &'static str = Box::leak(key_id.to_owned().into_boxed_str());
        (
            serde_json::to_string(&env).expect("envelope json"),
            PinnedUpdateKey {
                key_id: key_id_static,
                public_key: pubkey,
            },
        )
    }

    fn sample_manifest(version: &str, published: i64, expires: i64) -> SignedUpdateManifest {
        let sample_bytes = b"hubneuro-signed-installer-bytes";
        let sha256 = Sha256::digest(sample_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        SignedUpdateManifest {
            schema: DESKTOP_UPDATE_SCHEMA_VERSION,
            channel: UpdateChannel::Beta,
            version: version.to_owned(),
            published_at: Some("2027-01-10T12:00:00Z".to_owned()),
            published_at_unix: published,
            expires_at_unix: expires,
            minimum_supported_version: Some("0.1.0-beta".to_owned()),
            artifacts: vec![SignedArtifact {
                platform: ArtifactPlatform::Windows,
                arch: ArtifactArch::X86_64,
                kind: ArtifactKind::Installer,
                filename: format!("HubNeuro-Desktop-{version}-setup-x64.exe"),
                size_bytes: sample_bytes.len() as u64,
                sha256,
            }],
        }
    }

    #[test]
    fn signed_manifest_verifies_ed25519_and_sha256_and_blocks_tamper_expiry_downgrade() {
        let now = 1_800_000_000;
        let manifest = sample_manifest("0.1.2-beta", now - 60, now + 86_400);
        let (raw_env, key) = sign_manifest(&manifest, "hn-test-2026");

        let verified =
            verify_signed_manifest_envelope(&raw_env, &[key], UpdateChannel::Beta, now)
                .expect("valid signed manifest");
        let mut cache = UpdateCheckCache::default();
        let apex_origin = DEFAULT_SITE_BASE_URL.replace("://hub.", "://");
        match evaluate_signed_manifest(
            "0.1.1-beta",
            &verified,
            ArtifactPlatform::Windows,
            ArtifactArch::X86_64,
            InstallKind::Installer,
            DEFAULT_SITE_BASE_URL,
            &mut cache,
        ) {
            UpdateCheckResult::Available(avail) => {
                assert_eq!(avail.version, "0.1.2-beta");
                assert_eq!(avail.install_kind, InstallKind::Installer);
                assert_eq!(avail.downloads_url, format!("{apex_origin}/downloads/"));
                assert_eq!(
                    avail.checksums_url,
                    format!("{apex_origin}/downloads/SHA256SUMS.txt")
                );
                let sha = avail.artifact_sha256.as_deref().expect("sha256 present");
                let size = avail.artifact_size_bytes.expect("size present");
                assert!(verify_artifact_bytes_sha256(
                    b"hubneuro-signed-installer-bytes",
                    sha,
                    size
                ));
                assert!(!verify_artifact_bytes_sha256(
                    b"hubneuro-tampered-installer-bytes",
                    sha,
                    size
                ));
            }
            other => panic!("expected Available, got {other:?}"),
        }

        // Tampered payload fails Ed25519 verification before JSON parse.
        let mut tampered_env: SignedUpdateEnvelope = serde_json::from_str(&raw_env).unwrap();
        let mut payload = base64::engine::general_purpose::STANDARD
            .decode(&tampered_env.payload_base64)
            .unwrap();
        payload[0] ^= 0x01;
        tampered_env.payload_base64 = base64::engine::general_purpose::STANDARD.encode(payload);
        let tampered_raw = serde_json::to_string(&tampered_env).unwrap();
        assert_eq!(
            verify_signed_manifest_envelope(&tampered_raw, &[key], UpdateChannel::Beta, now),
            Err(UpdateCheckOutcome::SignatureInvalid)
        );

        // Unsigned legacy /site/config JSON is rejected.
        let unsigned = r#"{"desktop":{"schema":1,"beta":{"version":"0.1.2-beta"}}}"#;
        assert_eq!(
            verify_signed_manifest_envelope(unsigned, &[key], UpdateChannel::Beta, now),
            Err(UpdateCheckOutcome::SignatureInvalid)
        );

        // Empty trusted key list fails closed.
        assert_eq!(
            verify_signed_manifest_envelope(&raw_env, &[], UpdateChannel::Beta, now),
            Err(UpdateCheckOutcome::UntrustedKey)
        );

        // Expired manifest rejected (anti-freeze).
        assert_eq!(
            verify_signed_manifest_envelope(&raw_env, &[key], UpdateChannel::Beta, now + 86_401),
            Err(UpdateCheckOutcome::ManifestExpired)
        );

        // Wrong channel rejected.
        assert_eq!(
            verify_signed_manifest_envelope(&raw_env, &[key], UpdateChannel::Stable, now),
            Err(UpdateCheckOutcome::InvalidPayload)
        );

        // Downgrade below max_seen rejected.
        let older = sample_manifest("0.1.1-beta", now - 60, now + 86_400);
        let (older_raw, older_key) = sign_manifest(&older, "hn-test-2026");
        let older_verified =
            verify_signed_manifest_envelope(&older_raw, &[older_key], UpdateChannel::Beta, now)
                .unwrap();
        assert_eq!(
            evaluate_signed_manifest(
                "0.1.0-beta",
                &older_verified,
                ArtifactPlatform::Windows,
                ArtifactArch::X86_64,
                InstallKind::Installer,
                DEFAULT_SITE_BASE_URL,
                &mut cache
            ),
            UpdateCheckResult::Failed(UpdateCheckOutcome::DowngradeBlocked)
        );
    }

    #[test]
    fn missing_desktop_section_is_graceful_noop() {
        let json = r#"{"apiUrl":"https://api.example/v1"}"#;
        assert_eq!(
            parse_site_config_desktop_update(json, UpdateChannel::Beta),
            Ok(None)
        );
    }

    #[test]
    fn untrusted_origins_and_invalid_schemas_rejected() {
        let http_origin = DEFAULT_SITE_BASE_URL.replace("https://", "http://");
        let port_origin = format!("{DEFAULT_SITE_BASE_URL}:8443");
        let userinfo_origin = DEFAULT_SITE_BASE_URL.replace("https://", "https://user:pass@");
        let query_origin = format!("{DEFAULT_SITE_BASE_URL}/?v=0.1.1");
        assert!(canonical_trusted_site_origin(&http_origin).is_none());
        assert!(canonical_trusted_site_origin(&port_origin).is_none());
        assert!(canonical_trusted_site_origin(&userinfo_origin).is_none());
        assert!(canonical_trusted_site_origin("https://evil.example").is_none());
        assert!(canonical_trusted_site_origin(&query_origin).is_none());
        assert_eq!(
            canonical_trusted_site_origin(DEFAULT_SITE_BASE_URL),
            Some(DEFAULT_SITE_BASE_URL.to_owned())
        );

        let bad_schema = r#"{"desktop":{"schema":2,"beta":{"version":"0.2.0"}}}"#;
        assert_eq!(
            parse_site_config_desktop_update(bad_schema, UpdateChannel::Beta),
            Err(UpdateCheckOutcome::InvalidPayload)
        );
        let bad_ver = r#"{"desktop":{"schema":1,"beta":{"version":"not-semver"}}}"#;
        assert_eq!(
            parse_site_config_desktop_update(bad_ver, UpdateChannel::Beta),
            Err(UpdateCheckOutcome::InvalidPayload)
        );
    }

    #[tokio::test]
    async fn custom_endpoint_skips_hubneuro_update_check() {
        let cfg = AppConfig {
            api_base_url: "https://custom.example/v1".to_owned(),
            ..AppConfig::default()
        };
        let mut cache = UpdateCheckCache::default();
        let res = fetch_desktop_update_check(
            &cfg,
            "0.1.1-beta",
            UpdateChannel::Beta,
            &mut cache,
            1000,
            true,
        )
        .await;
        assert_eq!(res, UpdateCheckResult::SkippedCustomEndpoint);
    }

    #[tokio::test]
    async fn default_endpoint_fails_closed_until_pinned_key_configured() {
        let cfg = AppConfig::default();
        let mut cache = UpdateCheckCache::default();
        let res = fetch_desktop_update_check_with_keys(
            &cfg,
            "0.1.2-beta",
            UpdateChannel::Beta,
            InstallKind::PortableGui,
            &[],
            &mut cache,
            1000,
            true,
        )
        .await;
        assert_eq!(res, UpdateCheckResult::Failed(UpdateCheckOutcome::UntrustedKey));
        assert_eq!(cache.last_verified_at_secs, 0);
        assert_eq!(cache.last_failed_at_secs, Some(1000));
        assert!(!cache.is_fresh(1001));
    }

    #[test]
    fn pinned_release_keys_are_configured_and_reject_forged_envelopes() {
        assert!(
            !PINNED_UPDATE_KEYS.is_empty(),
            "production pinned update key must be configured"
        );
        let pinned = PINNED_UPDATE_KEYS[0];
        assert_eq!(pinned.key_id, "hn-release-2026-12");
        assert_ne!(pinned.public_key, [0u8; 32]);

        let now = 1_800_000_000;
        let manifest = sample_manifest("0.1.2-beta", now - 60, now + 86_400);
        // Forge an envelope signed by a different key claiming the pinned key_id.
        let (forged_env, _other_key) = sign_manifest(&manifest, pinned.key_id);
        assert_eq!(
            verify_signed_manifest_envelope(
                &forged_env,
                PINNED_UPDATE_KEYS,
                UpdateChannel::Beta,
                now
            ),
            Err(UpdateCheckOutcome::SignatureInvalid)
        );

        let (unknown_key_env, _) = sign_manifest(&manifest, "unknown-release-key");
        assert_eq!(
            verify_signed_manifest_envelope(
                &unknown_key_env,
                PINNED_UPDATE_KEYS,
                UpdateChannel::Beta,
                now
            ),
            Err(UpdateCheckOutcome::UntrustedKey)
        );
    }

    #[test]
    fn invalid_signature_does_not_poison_24h_verified_cache() {
        let now = 1_800_000_000;
        let manifest = sample_manifest("0.1.2-beta.1", now - 60, now + 86_400);
        let (raw_env, key) = sign_manifest(&manifest, "hn-test-2026");

        let mut cache = UpdateCheckCache::default();
        let failed = apply_manifest_response(
            r#"{"schema":1,"keyId":"hn-test-2026","algorithm":"ed25519-v1","payloadBase64":"e30=","signatureBase64":"AAAA"}"#,
            &[key],
            "0.1.2-beta",
            UpdateChannel::Beta,
            ArtifactPlatform::Windows,
            ArtifactArch::X86_64,
            InstallKind::Installer,
            DEFAULT_SITE_BASE_URL,
            &mut cache,
            now,
        );
        assert_eq!(failed, UpdateCheckResult::Failed(UpdateCheckOutcome::SignatureInvalid));
        assert_eq!(cache.last_verified_at_secs, 0);
        assert_eq!(cache.last_failed_at_secs, Some(now));
        assert!(!cache.is_fresh(now + 1));

        let ok = apply_manifest_response(
            &raw_env,
            &[key],
            "0.1.2-beta",
            UpdateChannel::Beta,
            ArtifactPlatform::Windows,
            ArtifactArch::X86_64,
            InstallKind::Installer,
            DEFAULT_SITE_BASE_URL,
            &mut cache,
            now + 10,
        );
        assert!(matches!(ok, UpdateCheckResult::Available(_)));
        assert_eq!(cache.last_verified_at_secs, now + 10);
        assert_eq!(cache.last_failed_at_secs, None);
        assert!(cache.is_fresh(now + 11));
    }

    #[test]
    fn current_app_semver_aligns_beta_and_stable_channels() {
        let beta_default = current_app_semver_with_override("0.1.2", UpdateChannel::Beta, None);
        assert_eq!(beta_default, "0.1.2-beta");
        assert_eq!(
            current_app_semver_with_override("0.1.2", UpdateChannel::Beta, Some("beta")),
            "0.1.2-beta"
        );
        assert_eq!(
            current_app_semver_with_override("0.1.2", UpdateChannel::Beta, Some("beta.1")),
            "0.1.2-beta.1"
        );
        assert_eq!(
            current_app_semver_with_override("0.1.2", UpdateChannel::Beta, Some("  ")),
            "0.1.2-beta"
        );
        assert_eq!(
            current_app_semver_with_override("0.1.2", UpdateChannel::Stable, Some("beta.1")),
            "0.1.2"
        );
        assert_eq!(
            current_app_semver_with_override("0.1.2-beta.2", UpdateChannel::Beta, Some("beta.1")),
            "0.1.2-beta.2"
        );

        // Env-safe check matching whatever HUBNEURO_BUILD_PRERELEASE was set at compile time.
        let expected_env = current_app_semver_with_override(
            "0.1.2",
            UpdateChannel::Beta,
            option_env!("HUBNEURO_BUILD_PRERELEASE"),
        );
        assert_eq!(
            current_app_semver("0.1.2", UpdateChannel::Beta),
            expected_env
        );
        assert_eq!(current_app_semver("0.1.2", UpdateChannel::Stable), "0.1.2");

        let now = 1_800_000_000;
        let same = sample_manifest("0.1.2-beta", now - 60, now + 86_400);
        let newer_beta = sample_manifest("0.1.2-beta.1", now - 60, now + 86_400);
        let stable_promo = sample_manifest("0.1.2", now - 60, now + 86_400);

        let mut cache = UpdateCheckCache::default();
        assert_eq!(
            evaluate_signed_manifest(
                &beta_default,
                &same,
                ArtifactPlatform::Windows,
                ArtifactArch::X86_64,
                InstallKind::Installer,
                DEFAULT_SITE_BASE_URL,
                &mut cache,
            ),
            UpdateCheckResult::UpToDate
        );
        assert!(matches!(
            evaluate_signed_manifest(
                &beta_default,
                &newer_beta,
                ArtifactPlatform::Windows,
                ArtifactArch::X86_64,
                InstallKind::Installer,
                DEFAULT_SITE_BASE_URL,
                &mut cache,
            ),
            UpdateCheckResult::Available(ref avail) if avail.version == "0.1.2-beta.1"
        ));
        assert!(matches!(
            evaluate_signed_manifest(
                &beta_default,
                &stable_promo,
                ArtifactPlatform::Windows,
                ArtifactArch::X86_64,
                InstallKind::Installer,
                DEFAULT_SITE_BASE_URL,
                &mut cache,
            ),
            UpdateCheckResult::Available(ref avail) if avail.version == "0.1.2"
        ));
    }

    #[test]
    fn windows_install_kind_selects_portable_vs_installer_artifact() {
        let base = std::env::temp_dir().join(format!(
            "hubneuro-install-kind-test-{}",
            std::process::id()
        ));
        let portable_dir = base.join("portable");
        let installed_dir = base.join("installed");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&portable_dir).unwrap();
        std::fs::create_dir_all(&installed_dir).unwrap();
        std::fs::write(installed_dir.join("unins000.exe"), b"stub").unwrap();

        assert_eq!(
            detect_install_kind_for_platform(
                ArtifactPlatform::Windows,
                Some(&portable_dir.join("HubNeuro.exe"))
            ),
            InstallKind::PortableGui
        );
        assert_eq!(
            detect_install_kind_for_platform(
                ArtifactPlatform::Windows,
                Some(&installed_dir.join("HubNeuro.exe"))
            ),
            InstallKind::Installer
        );
        assert_eq!(
            detect_install_kind_for_platform(
                ArtifactPlatform::Linux,
                Some(&installed_dir.join("HubNeuro"))
            ),
            InstallKind::PortableGui
        );

        let now = 1_800_000_000;
        let installer_only = sample_manifest("0.1.3-beta", now - 60, now + 86_400);
        let mut cache_strict = UpdateCheckCache::default();
        assert_eq!(
            evaluate_signed_manifest(
                "0.1.2-beta",
                &installer_only,
                ArtifactPlatform::Windows,
                ArtifactArch::X86_64,
                InstallKind::PortableGui,
                DEFAULT_SITE_BASE_URL,
                &mut cache_strict,
            ),
            UpdateCheckResult::Failed(UpdateCheckOutcome::InvalidPayload)
        );

        let mut portable_only = installer_only.clone();
        portable_only.artifacts = vec![SignedArtifact {
            platform: ArtifactPlatform::Windows,
            arch: ArtifactArch::X86_64,
            kind: ArtifactKind::PortableGui,
            filename: "hubneuro-desktop-windows-x64.zip".to_owned(),
            size_bytes: 1234,
            sha256: "a".repeat(64),
        }];
        let mut cache_strict_i = UpdateCheckCache::default();
        assert_eq!(
            evaluate_signed_manifest(
                "0.1.2-beta",
                &portable_only,
                ArtifactPlatform::Windows,
                ArtifactArch::X86_64,
                InstallKind::Installer,
                DEFAULT_SITE_BASE_URL,
                &mut cache_strict_i,
            ),
            UpdateCheckResult::Failed(UpdateCheckOutcome::InvalidPayload)
        );

        let mut manifest = installer_only;
        manifest.artifacts.push(SignedArtifact {
            platform: ArtifactPlatform::Windows,
            arch: ArtifactArch::X86_64,
            kind: ArtifactKind::PortableGui,
            filename: "hubneuro-desktop-windows-x64.zip".to_owned(),
            size_bytes: 1234,
            sha256: "a".repeat(64),
        });

        let mut cache_p = UpdateCheckCache::default();
        match evaluate_signed_manifest(
            "0.1.2-beta",
            &manifest,
            ArtifactPlatform::Windows,
            ArtifactArch::X86_64,
            InstallKind::PortableGui,
            DEFAULT_SITE_BASE_URL,
            &mut cache_p,
        ) {
            UpdateCheckResult::Available(avail) => {
                assert_eq!(avail.install_kind, InstallKind::PortableGui);
                assert_eq!(
                    avail.artifact_filename.as_deref(),
                    Some("hubneuro-desktop-windows-x64.zip")
                );
            }
            other => panic!("expected PortableGui Available, got {other:?}"),
        }

        let mut cache_i = UpdateCheckCache::default();
        match evaluate_signed_manifest(
            "0.1.2-beta",
            &manifest,
            ArtifactPlatform::Windows,
            ArtifactArch::X86_64,
            InstallKind::Installer,
            DEFAULT_SITE_BASE_URL,
            &mut cache_i,
        ) {
            UpdateCheckResult::Available(avail) => {
                assert_eq!(avail.install_kind, InstallKind::Installer);
                assert_eq!(
                    avail.artifact_filename.as_deref(),
                    Some("HubNeuro-Desktop-0.1.3-beta-setup-x64.exe")
                );
            }
            other => panic!("expected Installer Available, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
