use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};

use crate::gateway::validate_gateway_base_url;
use crate::security::{redact_secrets, sha256_hex};
use crate::storage::Storage;

use super::assets::{MAX_AUDIO_RESPONSE_BYTES, asset_file_valid, detect_audio_mime, save_asset_bytes};
use super::image::{parse_api_error, parse_retry_after_secs, read_response_bytes_limited};
use super::quota::{MediaQuotaTracker, TTS_DAILY_LIMIT, next_utc_day_start_secs};
use super::store::{
    create_job, find_reusable_pending_job_by_hash, find_succeeded_job_by_hash, get_asset,
    increment_job_attempts, update_job_state,
};
use super::types::{
    MediaAsset, MediaClientConfig, MediaError, MediaJobState, MediaKind, VoicePreset,
};

pub const TTS_CHUNK_TARGET_CHARS: usize = 1_800;
pub const TTS_HARD_MAX_CHARS: usize = 2_000;
pub const TTS_REQUEST_TIMEOUT_SECS: u64 = 50;
pub const TTS_DEFAULT_RETRY_BACKOFF_SECS: [u64; 3] = [2, 5, 12];

static SPEECH_ATTEMPT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Deterministic UTF-8-safe splitter for long narration text.
/// Splits at sentence/newline boundaries targeting `<= 1 800` chars (never exceeding `2 000`).
pub fn split_speech_chunks(text: &str) -> Vec<String> {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let segments = split_sentence_segments(trimmed);
    let mut chunks: Vec<String> = Vec::new();
    let mut current = String::new();

    for segment in segments {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }
        let seg_len = seg.chars().count();
        if seg_len > TTS_CHUNK_TARGET_CHARS {
            flush_current(&mut chunks, &mut current);
            for piece in split_oversized_segment(seg, TTS_CHUNK_TARGET_CHARS) {
                chunks.push(piece);
            }
            continue;
        }
        if current.is_empty() {
            current.push_str(seg);
        } else {
            let cur_len = current.chars().count();
            if cur_len + 1 + seg_len <= TTS_CHUNK_TARGET_CHARS {
                current.push(' ');
                current.push_str(seg);
            } else {
                flush_current(&mut chunks, &mut current);
                current.push_str(seg);
            }
        }
    }
    flush_current(&mut chunks, &mut current);
    chunks
}

fn flush_current(chunks: &mut Vec<String>, current: &mut String) {
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        chunks.push(trimmed.to_owned());
    }
    current.clear();
}

fn split_sentence_segments(text: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut buf = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\n' {
            let seg = buf.trim();
            if !seg.is_empty() {
                segments.push(seg.to_owned());
            }
            buf.clear();
            continue;
        }
        buf.push(ch);
        if matches!(ch, '.' | '!' | '?' | '…') {
            while let Some(&next) = chars.peek() {
                if matches!(next, '.' | '!' | '?' | '…' | '"' | '»' | ')') {
                    buf.push(next);
                    let _ = chars.next();
                } else {
                    break;
                }
            }
            let boundary = chars
                .peek()
                .map(|c| c.is_whitespace())
                .unwrap_or(true);
            if boundary {
                let seg = buf.trim();
                if !seg.is_empty() {
                    segments.push(seg.to_owned());
                }
                buf.clear();
            }
        }
    }
    let tail = buf.trim();
    if !tail.is_empty() {
        segments.push(tail.to_owned());
    }
    segments
}

fn split_oversized_segment(segment: &str, max_chars: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for word in segment.split_whitespace() {
        let word_len = word.chars().count();
        if word_len > max_chars {
            flush_current(&mut out, &mut current);
            let mut slice = String::new();
            let mut count = 0usize;
            for ch in word.chars() {
                slice.push(ch);
                count += 1;
                if count >= max_chars {
                    out.push(slice.clone());
                    slice.clear();
                    count = 0;
                }
            }
            if !slice.is_empty() {
                out.push(slice);
            }
            continue;
        }
        if current.is_empty() {
            current.push_str(word);
        } else if current.chars().count() + 1 + word_len <= max_chars {
            current.push(' ');
            current.push_str(word);
        } else {
            flush_current(&mut out, &mut current);
            current.push_str(word);
        }
    }
    flush_current(&mut out, &mut current);
    out
}

/// Stable cache/dedup key for a single speech chunk and voice preset.
pub fn speech_chunk_input_hash(voice: VoicePreset, chunk_text: &str) -> String {
    let material = format!("speech:v1:{}:{}", voice.as_api_str(), chunk_text.trim());
    sha256_hex(material.as_bytes())
}

/// Generates one speech chunk (`1..=2 000` chars) via `POST {api_base_url}/audio/speech`.
#[allow(clippy::too_many_arguments)]
pub async fn generate_speech_chunk(
    client_cfg: &MediaClientConfig,
    storage: &Storage,
    media_root: &Path,
    scope: &str,
    job_id: Option<i64>,
    text: &str,
    voice: VoicePreset,
    now_secs: i64,
) -> Result<MediaAsset, MediaError> {
    let clean_text = text.trim();
    let chars = clean_text.chars().count();
    if chars == 0 {
        return Err(MediaError::InvalidInput(
            "текст для озвучки не может быть пустым".to_owned(),
        ));
    }
    if chars > TTS_HARD_MAX_CHARS {
        return Err(MediaError::InvalidInput(format!(
            "фрагмент озвучки слишком длинный: {chars} симв. (максимум {TTS_HARD_MAX_CHARS})"
        )));
    }
    let api_base = validate_gateway_base_url(&client_cfg.api_base_url)
        .map_err(|err| MediaError::InvalidInput(format!("некорректный адрес API для озвучки: {err}")))?;
    if client_cfg.api_key.is_empty() {
        return Err(MediaError::InvalidInput(
            "ключ доступа не указан для озвучки".to_owned(),
        ));
    }

    let seq = SPEECH_ATTEMPT_SEQ.fetch_add(1, Ordering::Relaxed);
    let attempt_id = format!("tts-{now_secs}-{}-{seq}", std::process::id());
    let reservation =
        MediaQuotaTracker::reserve_speech_slot(storage, scope, job_id, &attempt_id, now_secs)?;

    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(TTS_REQUEST_TIMEOUT_SECS))
        .build()
    {
        Ok(client) => client,
        Err(err) => {
            let _ = MediaQuotaTracker::mark_rejected(storage, &reservation.attempt_id, now_secs);
            return Err(MediaError::Network(redact_secrets(&err.to_string())));
        }
    };

    let endpoint = format!("{api_base}/audio/speech");
    let body = serde_json::json!({
        "input": clean_text,
        "voice": voice.as_api_str(),
        "response_format": "mp3",
    });

    if let Err(err) = MediaQuotaTracker::mark_sent(storage, &reservation.attempt_id) {
        let _ = MediaQuotaTracker::mark_rejected(storage, &reservation.attempt_id, now_secs);
        return Err(err);
    }

    let response = match client
        .post(&endpoint)
        .header(
            AUTHORIZATION,
            format!("Bearer {}", client_cfg.api_key.expose_secret()),
        )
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
            let _ = MediaQuotaTracker::mark_rejected(storage, &reservation.attempt_id, now_secs);
            if code.eq_ignore_ascii_case("tts_daily_limit") {
                let reset_at = retry_after_secs
                    .map(|secs| now_secs.saturating_add(secs.min(i64::MAX as u64) as i64))
                    .unwrap_or_else(|| next_utc_day_start_secs(now_secs));
                let _ = MediaQuotaTracker::record_server_rate_limit(
                    storage,
                    scope,
                    MediaKind::Speech,
                    None,
                    Some(reset_at),
                    now_secs,
                );
                let wait = reset_at.saturating_sub(now_secs).max(1) as u64;
                return Err(MediaError::DailyLimit {
                    kind: MediaKind::Speech,
                    limit: TTS_DAILY_LIMIT,
                    retry_after_secs: wait,
                });
            }
            let wait = retry_after_secs.unwrap_or(10).max(1);
            let _ = MediaQuotaTracker::record_server_rate_limit(
                storage,
                scope,
                MediaKind::Speech,
                Some(wait),
                None,
                now_secs,
            );
            return Err(MediaError::RateLimited {
                kind: MediaKind::Speech,
                retry_after_secs: wait,
                message: if message.is_empty() {
                    "превышена частота озвучки".to_owned()
                } else {
                    message
                },
            });
        }
        if status.as_u16() == 400
            && (code.eq_ignore_ascii_case("content_policy_violation")
                || message.to_ascii_lowercase().contains("content_policy"))
        {
            let _ = MediaQuotaTracker::mark_rejected(storage, &reservation.attempt_id, now_secs);
            return Err(MediaError::ContentPolicy { message });
        }
        if status.is_client_error() {
            let _ = MediaQuotaTracker::mark_rejected(storage, &reservation.attempt_id, now_secs);
            return Err(MediaError::InvalidInput(if message.is_empty() {
                format!("запрос озвучки отклонён (код {})", status.as_u16())
            } else {
                message
            }));
        }
        // Explicit server failure (e.g. 502 tts_failed) did not deliver audio; release slot so
        // controlled retry of the failed chunk can run cleanly.
        let _ = MediaQuotaTracker::mark_rejected(storage, &reservation.attempt_id, now_secs);
        return Err(MediaError::TransientUpstream {
            status: status.as_u16(),
            message,
        });
    }

    let audio_bytes = match read_response_bytes_limited(response, MAX_AUDIO_RESPONSE_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
            return Err(err);
        }
    };

    let Some((mime, ext)) = detect_audio_mime(&audio_bytes) else {
        let _ = MediaQuotaTracker::mark_rejected(storage, &reservation.attempt_id, now_secs);
        return Err(MediaError::TransientUpstream {
            status: status.as_u16(),
            message: "полученные данные не являются валидным MP3".to_owned(),
        });
    };

    let asset = match save_asset_bytes(
        storage,
        media_root,
        MediaKind::Speech,
        &audio_bytes,
        ext,
        mime,
        None,
        None,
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

/// Splits long text into persistent per-chunk `media_jobs`, reuses already succeeded chunks
/// whose files remain valid on disk, and retries only failing chunks on transient `502`/`503`/`504`.
/// Never concatenates raw MP3 bytes.
#[allow(clippy::too_many_arguments)]
pub async fn generate_speech_chunks_resumable(
    client_cfg: &MediaClientConfig,
    storage: &Storage,
    media_root: &Path,
    scope: &str,
    text: &str,
    voice: VoicePreset,
    project_id: Option<i64>,
    scene_id: Option<i64>,
    retry_backoff_secs: &[u64],
    now_secs: i64,
) -> Result<Vec<MediaAsset>, MediaError> {
    let chunks = split_speech_chunks(text);
    if chunks.is_empty() {
        return Err(MediaError::InvalidInput(
            "текст для озвучки не может быть пустым".to_owned(),
        ));
    }

    let mut assets = Vec::with_capacity(chunks.len());
    let mut clock = now_secs;

    for (idx, chunk) in chunks.iter().enumerate() {
        let input_hash = speech_chunk_input_hash(voice, chunk);
        if let Some(done_job) = find_succeeded_job_by_hash(storage, MediaKind::Speech, &input_hash)?
            && let Some(asset_id) = done_job.output_asset_id
            && let Some(asset) = get_asset(storage, asset_id)?
            && asset_file_valid(media_root, &asset)
        {
            assets.push(asset);
            continue;
        }

        let job = match find_reusable_pending_job_by_hash(
            storage,
            project_id,
            scene_id,
            MediaKind::Speech,
            &input_hash,
        )? {
            Some(existing) => existing,
            None => {
                let input_json = serde_json::json!({
                    "voice": voice.as_api_str(),
                    "chunk_index": idx,
                    "chunk_total": chunks.len(),
                    "chars": chunk.chars().count(),
                })
                .to_string();
                create_job(
                    storage,
                    project_id,
                    scene_id,
                    MediaKind::Speech,
                    &input_json,
                    &input_hash,
                    clock,
                )?
            }
        };

        let mut retry_idx = 0usize;
        let asset = loop {
            update_job_state(
                storage,
                job.id,
                MediaJobState::Running,
                None,
                None,
                None,
                clock,
            )?;
            let _ = increment_job_attempts(storage, job.id, clock)?;

            match generate_speech_chunk(
                client_cfg,
                storage,
                media_root,
                scope,
                Some(job.id),
                chunk,
                voice,
                clock,
            )
            .await
            {
                Ok(asset) => {
                    update_job_state(
                        storage,
                        job.id,
                        MediaJobState::Succeeded,
                        Some(asset.id),
                        None,
                        None,
                        clock,
                    )?;
                    break asset;
                }
                Err(err @ MediaError::TransientUpstream { status, .. })
                    if matches!(status, 502..=504)
                        && retry_idx < retry_backoff_secs.len() =>
                {
                    let delay = retry_backoff_secs[retry_idx];
                    retry_idx += 1;
                    let next_run = clock.saturating_add(delay.min(i64::MAX as u64) as i64);
                    update_job_state(
                        storage,
                        job.id,
                        MediaJobState::RetryWait,
                        None,
                        Some(err.code()),
                        Some(next_run),
                        clock,
                    )?;
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                        clock = clock.saturating_add(delay.min(i64::MAX as u64) as i64);
                    }
                }
                Err(err @ MediaError::DailyLimit { retry_after_secs, .. })
                | Err(err @ MediaError::RateLimited { retry_after_secs, .. }) => {
                    let next_run =
                        clock.saturating_add(retry_after_secs.min(i64::MAX as u64) as i64);
                    update_job_state(
                        storage,
                        job.id,
                        MediaJobState::BlockedQuota,
                        None,
                        Some(err.code()),
                        Some(next_run),
                        clock,
                    )?;
                    return Err(err);
                }
                Err(err @ MediaError::Network(_)) => {
                    update_job_state(
                        storage,
                        job.id,
                        MediaJobState::Uncertain,
                        None,
                        Some(err.code()),
                        None,
                        clock,
                    )?;
                    return Err(err);
                }
                Err(err) => {
                    update_job_state(
                        storage,
                        job.id,
                        MediaJobState::Failed,
                        None,
                        Some(err.code()),
                        None,
                        clock,
                    )?;
                    return Err(err);
                }
            }
        };

        assets.push(asset);
    }

    Ok(assets)
}
