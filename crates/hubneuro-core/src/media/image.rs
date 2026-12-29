use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use serde::Deserialize;

use crate::gateway::validate_gateway_base_url;
use crate::security::redact_secrets;
use crate::storage::Storage;

use super::assets::{
    MAX_IMAGE_RESPONSE_BYTES, detect_image_mime, read_image_dimensions, save_asset_bytes,
};
use super::endpoint::ResolvedMediaClient;
use super::quota::{MediaQuotaTracker, next_utc_day_start_secs};
use super::types::{ImageSize, MediaAsset, MediaClientConfig, MediaError, MediaKind};

pub const MAX_IMAGE_PROMPT_CHARS: usize = 600;
pub const IMAGE_REQUEST_TIMEOUT_SECS: u64 = 50;
/// JSON wrapper around a 24 MB binary payload encoded as base64 is ~4/3x larger.
const MAX_IMAGE_HTTP_BODY_BYTES: usize = 34 * 1024 * 1024;

static IMAGE_ATTEMPT_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Deserialize)]
struct ImageGenerationResponse {
    #[serde(default)]
    data: Vec<ImageGenerationItem>,
}

#[derive(Debug, Deserialize)]
struct ImageGenerationItem {
    #[serde(default)]
    b64_json: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApiErrorEnvelope {
    #[serde(default)]
    error: ApiErrorDetail,
}

#[derive(Debug, Default, Deserialize)]
struct ApiErrorDetail {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

/// Validates and trims an image generation prompt (`1..=600` Unicode characters).
pub fn validate_image_prompt(prompt: &str) -> Result<String, MediaError> {
    let trimmed = prompt.trim();
    let chars = trimmed.chars().count();
    if chars == 0 {
        return Err(MediaError::InvalidInput(
            "описание картинки не может быть пустым".to_owned(),
        ));
    }
    if chars > MAX_IMAGE_PROMPT_CHARS {
        return Err(MediaError::InvalidInput(format!(
            "описание картинки слишком длинное: {chars} симв. (максимум {MAX_IMAGE_PROMPT_CHARS})"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Generates one image via `POST {api_base_url}/images/generations` with atomic quota reservation,
/// response size limit, Base64 decoding with immediate buffer release, and magic-byte validation.
pub async fn generate_image(
    client_cfg: &MediaClientConfig,
    storage: &Storage,
    media_root: &Path,
    scope: &str,
    prompt: &str,
    size: ImageSize,
    now_secs: i64,
) -> Result<MediaAsset, MediaError> {
    generate_image_for_job(client_cfg, storage, media_root, scope, None, prompt, size, now_secs)
        .await
}

/// Generates one image using a pre-verified [`ResolvedMediaClient`].
///
/// Uses a dedicated redirect-free client (DNS-pinned for saved BYOK profiles)
/// and serializes `resolved.snapshot.model` when targeting a saved BYOK profile.
#[allow(clippy::too_many_arguments)]
pub async fn generate_image_for_endpoint(
    resolved: &ResolvedMediaClient,
    storage: &Storage,
    media_root: &Path,
    job_id: Option<i64>,
    prompt: &str,
    size: ImageSize,
    now_secs: i64,
) -> Result<MediaAsset, MediaError> {
    if resolved.snapshot.modality != MediaKind::Image {
        return Err(MediaError::InvalidInput(
            "выбранный профиль не предназначен для генерации изображений".to_owned(),
        ));
    }
    let clean_prompt = validate_image_prompt(prompt)?;
    if !resolved.has_key() {
        return Err(MediaError::InvalidInput(
            "ключ доступа не указан для генерации изображений".to_owned(),
        ));
    }
    let (client, parsed_base) = resolved
        .build_http_client(Duration::from_secs(IMAGE_REQUEST_TIMEOUT_SECS))
        .await?;
    let endpoint = format!("{}/images/generations", parsed_base.as_str().trim_end_matches('/'));
    generate_image_request(
        client,
        endpoint,
        resolved.api_key(),
        resolved.scope_key(),
        resolved.serialized_model(),
        storage,
        media_root,
        job_id,
        &clean_prompt,
        size,
        now_secs,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn generate_image_for_job(
    client_cfg: &MediaClientConfig,
    storage: &Storage,
    media_root: &Path,
    scope: &str,
    job_id: Option<i64>,
    prompt: &str,
    size: ImageSize,
    now_secs: i64,
) -> Result<MediaAsset, MediaError> {
    let clean_prompt = validate_image_prompt(prompt)?;
    let api_base = validate_gateway_base_url(&client_cfg.api_base_url)
        .map_err(|err| MediaError::InvalidInput(format!("некорректный адрес API для генерации изображений: {err}")))?;
    if client_cfg.api_key.is_empty() {
        return Err(MediaError::InvalidInput(
            "ключ доступа не указан для генерации изображений".to_owned(),
        ));
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(IMAGE_REQUEST_TIMEOUT_SECS))
        .build()
        .map_err(|err| MediaError::Network(redact_secrets(&err.to_string())))?;
    let endpoint = format!("{api_base}/images/generations");
    generate_image_request(
        client,
        endpoint,
        &client_cfg.api_key,
        scope,
        None,
        storage,
        media_root,
        job_id,
        &clean_prompt,
        size,
        now_secs,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn generate_image_request(
    client: reqwest::Client,
    endpoint: String,
    api_key: &crate::config::SecretString,
    scope: &str,
    model: Option<&str>,
    storage: &Storage,
    media_root: &Path,
    job_id: Option<i64>,
    clean_prompt: &str,
    size: ImageSize,
    now_secs: i64,
) -> Result<MediaAsset, MediaError> {
    let seq = IMAGE_ATTEMPT_SEQ.fetch_add(1, Ordering::Relaxed);
    let attempt_id = format!("img-{now_secs}-{}-{seq}", std::process::id());
    let reservation =
        MediaQuotaTracker::reserve_image_slot(storage, scope, job_id, &attempt_id, now_secs)?;

    let mut body = serde_json::json!({
        "prompt": clean_prompt,
        "size": size.as_api_str(),
        "n": 1,
        "response_format": "b64_json",
    });
    if let Some(model_name) = model
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert(
            "model".to_owned(),
            serde_json::Value::String(model_name.to_owned()),
        );
    }

    if let Err(err) = MediaQuotaTracker::mark_sent(storage, &reservation.attempt_id) {
        let _ = MediaQuotaTracker::mark_rejected_and_release_cooldown(
            storage,
            scope,
            MediaKind::Image,
            &reservation.attempt_id,
            now_secs,
        );
        return Err(err);
    }

    let response = match client
        .post(&endpoint)
        .header(AUTHORIZATION, format!("Bearer {}", api_key.expose_secret()))
        .header(CONTENT_TYPE, "application/json")
        .json(&body)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
            return Err(MediaError::Network(redact_secrets(&err.to_string())));
        }
    };

    let status = response.status();
    let retry_after_secs = parse_retry_after_secs(response.headers());
    if !status.is_success() {
        let err_bytes = read_response_bytes_limited(response, 64 * 1024)
            .await
            .unwrap_or_default();
        let (code, message) = parse_api_error(&err_bytes);
        if status.as_u16() == 429 {
            let _ = MediaQuotaTracker::mark_rejected_and_release_cooldown(
                storage,
                scope,
                MediaKind::Image,
                &reservation.attempt_id,
                now_secs,
            );
            if code.eq_ignore_ascii_case("image_daily_limit") {
                let reset_at = retry_after_secs
                    .map(|secs| now_secs.saturating_add(secs.min(i64::MAX as u64) as i64))
                    .unwrap_or_else(|| next_utc_day_start_secs(now_secs));
                let _ = MediaQuotaTracker::record_server_rate_limit(
                    storage,
                    scope,
                    MediaKind::Image,
                    None,
                    Some(reset_at),
                    now_secs,
                );
                let wait = reset_at.saturating_sub(now_secs).max(1) as u64;
                return Err(MediaError::DailyLimit {
                    kind: MediaKind::Image,
                    limit: super::quota::IMAGE_DAILY_LIMIT,
                    retry_after_secs: wait,
                });
            }
            let wait = retry_after_secs
                .unwrap_or(super::quota::IMAGE_COOLDOWN_SECS as u64)
                .max(1);
            let _ = MediaQuotaTracker::record_server_rate_limit(
                storage,
                scope,
                MediaKind::Image,
                Some(wait),
                None,
                now_secs,
            );
            return Err(MediaError::RateLimited {
                kind: MediaKind::Image,
                retry_after_secs: wait,
                message: if message.is_empty() {
                    "превышена частота генерации фото".to_owned()
                } else {
                    message
                },
            });
        }
        if status.as_u16() == 400
            && (code.eq_ignore_ascii_case("content_policy_violation")
                || message.to_ascii_lowercase().contains("content_policy"))
        {
            let _ = MediaQuotaTracker::mark_rejected_and_release_cooldown(
                storage,
                scope,
                MediaKind::Image,
                &reservation.attempt_id,
                now_secs,
            );
            return Err(MediaError::ContentPolicy { message });
        }
        if status.is_client_error() {
            let _ = MediaQuotaTracker::mark_rejected_and_release_cooldown(
                storage,
                scope,
                MediaKind::Image,
                &reservation.attempt_id,
                now_secs,
            );
            return Err(MediaError::InvalidInput(if message.is_empty() {
                format!("запрос фото отклонён (код {})", status.as_u16())
            } else {
                message
            }));
        }
        let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
        return Err(MediaError::TransientUpstream {
            status: status.as_u16(),
            message,
        });
    }

    let raw_body = match read_response_bytes_limited(response, MAX_IMAGE_HTTP_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
            return Err(err);
        }
    };

    let mut parsed: ImageGenerationResponse = match serde_json::from_slice(&raw_body) {
        Ok(value) => value,
        Err(err) => {
            let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
            return Err(MediaError::TransientUpstream {
                status: status.as_u16(),
                message: format!("некорректный ответ генерации фото: {err}"),
            });
        }
    };
    drop(raw_body);

    let b64 = parsed
        .data
        .iter_mut()
        .find_map(|item| item.b64_json.take())
        .filter(|s| !s.trim().is_empty());
    drop(parsed);

    let Some(b64_payload) = b64 else {
        let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
        return Err(MediaError::TransientUpstream {
            status: status.as_u16(),
            message: "ответ сервера не содержит данных изображения".to_owned(),
        });
    };

    let decoded = base64::engine::general_purpose::STANDARD.decode(b64_payload.trim());
    // Release the Base64 string immediately before validation and disk I/O.
    drop(b64_payload);

    let image_bytes = match decoded {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
            return Err(MediaError::TransientUpstream {
                status: status.as_u16(),
                message: format!("не удалось декодировать изображение: {err}"),
            });
        }
    };

    if image_bytes.len() > MAX_IMAGE_RESPONSE_BYTES {
        let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
        return Err(MediaError::InvalidInput(format!(
            "изображение превышает максимальный размер ({} байт)",
            MAX_IMAGE_RESPONSE_BYTES
        )));
    }

    let Some((mime, ext)) = detect_image_mime(&image_bytes) else {
        let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
        return Err(MediaError::InvalidInput(
            "полученные данные не являются валидным PNG, JPEG или WebP".to_owned(),
        ));
    };
    let dimensions = read_image_dimensions(&image_bytes);
    let (width, height) = match dimensions {
        Some((w, h)) => (Some(w), Some(h)),
        None => (None, None),
    };

    let asset = match save_asset_bytes(
        storage,
        media_root,
        MediaKind::Image,
        &image_bytes,
        ext,
        mime,
        width,
        height,
        None,
        now_secs,
    ) {
        Ok(asset) => asset,
        Err(err) => {
            let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
            return Err(err);
        }
    };

    MediaQuotaTracker::mark_confirmed(storage, &reservation.attempt_id, now_secs)?;
    Ok(asset)
}

pub(crate) fn parse_retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|secs| secs.min(30 * 86_400))
}

pub(crate) fn parse_api_error(bytes: &[u8]) -> (String, String) {
    if let Ok(env) = serde_json::from_slice::<ApiErrorEnvelope>(bytes) {
        return (
            redact_secrets(env.error.code.trim()),
            redact_secrets(env.error.message.trim()),
        );
    }
    let fallback = String::from_utf8_lossy(bytes).trim().to_owned();
    let short: String = fallback.chars().take(240).collect();
    (String::new(), redact_secrets(&short))
}

pub(crate) async fn read_response_bytes_limited(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, MediaError> {
    if let Some(len) = response.content_length()
        && len > max_bytes as u64
    {
        return Err(MediaError::InvalidInput(format!(
            "ответ сервера превышает допустимый размер ({max_bytes} байт)"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| MediaError::Network(redact_secrets(&err.to_string())))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(MediaError::InvalidInput(format!(
                "ответ сервера превышает допустимый размер ({max_bytes} байт)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}
