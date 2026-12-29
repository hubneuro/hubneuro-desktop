use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};

use crate::gateway::validate_gateway_base_url;
use crate::security::{redact_secrets, sha256_hex};
use crate::storage::Storage;

use super::assets::{MAX_AUDIO_RESPONSE_BYTES, asset_file_valid, detect_audio_mime, save_asset_bytes};
use super::endpoint::ResolvedMediaClient;
use super::image::{parse_api_error, parse_retry_after_secs, read_response_bytes_limited};
use super::quota::{MediaQuotaTracker, TTS_DAILY_LIMIT, next_utc_day_start_secs};
use super::store::{
    create_job, find_reusable_pending_job_by_hash, find_succeeded_job_by_hash,
    find_unresolved_job_by_scope, get_asset, increment_job_attempts, update_job_state,
};
use super::types::{
    MediaAsset, MediaClientConfig, MediaError, MediaJobState, MediaKind, VoicePreset,
};

pub const TTS_CHUNK_TARGET_CHARS: usize = 1_800;
pub const TTS_HARD_MAX_CHARS: usize = 2_000;
pub const TTS_REQUEST_TIMEOUT_SECS: u64 = 50;
pub const TTS_DEFAULT_RETRY_BACKOFF_SECS: [u64; 3] = [2, 5, 12];
pub const MULTI_CHUNK_SCENE_ERROR_RU: &str =
    "Текст озвучки слишком длинный для одной сцены. Сократите текст или разбейте на несколько сцен (до 5).";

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

/// Stable cache/dedup key for a single speech chunk and voice preset (legacy v1).
pub fn speech_chunk_input_hash(voice: VoicePreset, chunk_text: &str) -> String {
    let material = format!("speech:v1:{}:{}", voice.as_api_str(), chunk_text.trim());
    sha256_hex(material.as_bytes())
}

/// Collision-free length-prefixed v2 cache key scoped to origin, profile revision, model,
/// voice, output format, and exact narration text.
pub fn speech_chunk_input_hash_v2(
    origin: &str,
    profile_rev: u32,
    model: &str,
    voice: VoicePreset,
    format: &str,
    chunk_text: &str,
) -> String {
    let norm_origin = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    let norm_model = model.trim();
    let norm_voice = voice.as_api_str();
    let norm_format = format.trim().to_ascii_lowercase();
    let norm_text = chunk_text.trim();
    let material = format!(
        "speech:v2|{}:{}|{}|{}:{}|{}:{}|{}:{}|{}:{}",
        norm_origin.len(),
        norm_origin,
        profile_rev,
        norm_model.len(),
        norm_model,
        norm_voice.len(),
        norm_voice,
        norm_format.len(),
        norm_format,
        norm_text.len(),
        norm_text,
    );
    sha256_hex(material.as_bytes())
}

/// Ensures narration for a single storyboard scene fits inside one TTS request.
pub fn ensure_scene_narration_single_chunk(narration: &str) -> Result<String, MediaError> {
    let chunks = split_speech_chunks(narration);
    if chunks.len() > 1 {
        return Err(MediaError::InvalidInput(
            MULTI_CHUNK_SCENE_ERROR_RU.to_owned(),
        ));
    }
    Ok(chunks.into_iter().next().unwrap_or_default())
}

/// Pure-Rust MPEG audio (MP3) duration parser supporting CBR, frame-by-frame VBR, and Xing/Info
/// headers (with optional LAME gapless delay/padding). Rejects truncated or headerless inputs.
pub fn measure_mp3_ms(bytes: &[u8]) -> Result<u64, MediaError> {
    if bytes.is_empty() {
        return Err(MediaError::InvalidInput("пустой MP3-файл".to_owned()));
    }
    let mut start = 0usize;
    if bytes.len() >= 10 && &bytes[0..3] == b"ID3" {
        let flags = bytes[5];
        let b0 = u32::from(bytes[6] & 0x7F);
        let b1 = u32::from(bytes[7] & 0x7F);
        let b2 = u32::from(bytes[8] & 0x7F);
        let b3 = u32::from(bytes[9] & 0x7F);
        let tag_size = ((b0 << 21) | (b1 << 14) | (b2 << 7) | b3) as usize;
        let footer = if (flags & 0x10) != 0 { 10 } else { 0 };
        start = 10usize
            .checked_add(tag_size)
            .and_then(|v| v.checked_add(footer))
            .ok_or_else(|| MediaError::InvalidInput("некорректный заголовок ID3".to_owned()))?;
        if start >= bytes.len() {
            return Err(MediaError::InvalidInput(
                "MP3 содержит только заголовок ID3 без аудиокадров".to_owned(),
            ));
        }
    }
    let mut end = bytes.len();
    if end.saturating_sub(start) >= 128 && &bytes[end - 128..end - 125] == b"TAG" {
        end -= 128;
    }

    let mut pos = start;
    let mut total_samples: u128 = 0;
    let mut sample_rate_ref: Option<u32> = None;
    let mut frames_seen: u64 = 0;

    while pos + 4 <= end {
        let b0 = bytes[pos];
        let b1 = bytes[pos + 1];
        if b0 != 0xFF || (b1 & 0xE0) != 0xE0 {
            pos += 1;
            continue;
        }
        let header = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        let Some(frame) = parse_mpeg_header(header) else {
            pos += 1;
            continue;
        };
        if pos + frame.frame_len > end {
            // Truncated frame: only invalid if no complete frame preceded it.
            break;
        }

        if frames_seen == 0
            && let Some(xing_ms) = try_parse_xing_duration_ms(&bytes[pos..pos + frame.frame_len], &frame)
        {
            return Ok(xing_ms.max(1));
        }

        if sample_rate_ref.is_none() {
            sample_rate_ref = Some(frame.sample_rate);
        }
        total_samples = total_samples.saturating_add(u128::from(frame.samples_per_frame));
        frames_seen = frames_seen.saturating_add(1);
        pos += frame.frame_len;
    }

    let Some(sr) = sample_rate_ref else {
        return Err(MediaError::InvalidInput(
            "не удалось определить длительность MP3: аудиокадры не найдены".to_owned(),
        ));
    };
    if frames_seen == 0 || total_samples == 0 {
        return Err(MediaError::InvalidInput(
            "MP3-файл обрезан или повреждён".to_owned(),
        ));
    }
    let ms = ((total_samples * 1_000) + u128::from(sr / 2)) / u128::from(sr);
    Ok((ms.min(u128::from(u64::MAX)) as u64).max(1))
}

struct MpegFrameInfo {
    version_is_mpeg1: bool,
    mono: bool,
    sample_rate: u32,
    samples_per_frame: u32,
    frame_len: usize,
}

fn parse_mpeg_header(header: u32) -> Option<MpegFrameInfo> {
    let version_bits = (header >> 19) & 0x03; // 3=MPEG1, 2=MPEG2, 0=MPEG2.5
    let layer_bits = (header >> 17) & 0x03; // 3=I, 2=II, 1=III
    let bitrate_idx = ((header >> 12) & 0x0F) as usize;
    let sr_idx = ((header >> 10) & 0x03) as usize;
    let padding = ((header >> 9) & 0x01) as usize;
    let channel_mode = (header >> 6) & 0x03; // 3=mono

    if version_bits == 1 || layer_bits == 0 || bitrate_idx == 0 || bitrate_idx == 15 || sr_idx == 3 {
        return None;
    }

    let sr_table: [u32; 3] = match version_bits {
        3 => [44_100, 48_000, 32_000],
        2 => [22_050, 24_000, 16_000],
        _ => [11_025, 12_000, 8_000],
    };
    let sample_rate = sr_table[sr_idx];
    let version_is_mpeg1 = version_bits == 3;

    let bitrate_kbps: u32 = match (version_is_mpeg1, layer_bits) {
        (true, 3) => [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448][bitrate_idx],
        (true, 2) => [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384][bitrate_idx],
        (true, 1) => [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320][bitrate_idx],
        (false, 3) => [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256][bitrate_idx],
        (false, 1 | 2) => [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160][bitrate_idx],
        _ => return None,
    };
    let bitrate_bps = bitrate_kbps * 1_000;

    let (samples_per_frame, frame_len) = match layer_bits {
        3 => (384, ((12 * bitrate_bps / sample_rate) as usize + padding) * 4),
        2 => (1152, (144 * bitrate_bps / sample_rate) as usize + padding),
        _ if version_is_mpeg1 => (1152, (144 * bitrate_bps / sample_rate) as usize + padding),
        _ => (576, (72 * bitrate_bps / sample_rate) as usize + padding),
    };
    if frame_len < 4 {
        return None;
    }

    Some(MpegFrameInfo {
        version_is_mpeg1,
        mono: channel_mode == 3,
        sample_rate,
        samples_per_frame,
        frame_len,
    })
}

fn try_parse_xing_duration_ms(frame: &[u8], info: &MpegFrameInfo) -> Option<u64> {
    let side_info = match (info.version_is_mpeg1, info.mono) {
        (true, true) => 17,
        (true, false) => 32,
        (false, true) => 9,
        (false, false) => 17,
    };
    let offset = 4 + side_info;
    let tag = frame.get(offset..offset + 4)?;
    if tag != b"Xing" && tag != b"Info" {
        return None;
    }
    let flags_bytes: [u8; 4] = frame.get(offset + 4..offset + 8)?.try_into().ok()?;
    let flags = u32::from_be_bytes(flags_bytes);
    if (flags & 0x01) == 0 {
        return None;
    }
    let frames_bytes: [u8; 4] = frame.get(offset + 8..offset + 12)?.try_into().ok()?;
    let total_frames = u32::from_be_bytes(frames_bytes);
    if total_frames == 0 {
        return None;
    }

    let mut cursor = offset + 12;
    if (flags & 0x02) != 0 {
        cursor += 4;
    }
    if (flags & 0x04) != 0 {
        cursor += 100;
    }
    if (flags & 0x08) != 0 {
        cursor += 4;
    }

    // Optional LAME/Lavf gapless delay/padding (12-bit each at +21..+24 from tag).
    let mut trimmed_samples: u128 = 0;
    if let Some(ext) = frame.get(cursor..cursor + 24)
        && (ext.starts_with(b"LAME") || ext.starts_with(b"Lavf"))
    {
        let delay = (u32::from(ext[21]) << 4) | (u32::from(ext[22]) >> 4);
        let pad = (u32::from(ext[22] & 0x0F) << 8) | u32::from(ext[23]);
        trimmed_samples = u128::from(delay.saturating_add(pad));
    }

    let raw_samples = u128::from(total_frames) * u128::from(info.samples_per_frame);
    let net_samples = raw_samples.saturating_sub(trimmed_samples);
    if net_samples == 0 {
        return None;
    }
    let sr = u128::from(info.sample_rate);
    let ms = ((net_samples * 1_000) + (sr / 2)) / sr;
    Some(ms.min(u128::from(u64::MAX)) as u64)
}

/// Generates one speech chunk using a pre-verified [`ResolvedMediaClient`].
#[allow(clippy::too_many_arguments)]
pub async fn generate_speech_chunk_for_endpoint(
    resolved: &ResolvedMediaClient,
    storage: &Storage,
    media_root: &Path,
    job_id: Option<i64>,
    text: &str,
    voice: VoicePreset,
    now_secs: i64,
) -> Result<MediaAsset, MediaError> {
    if resolved.snapshot.modality != MediaKind::Speech {
        return Err(MediaError::InvalidInput(
            "выбранный профиль не предназначен для озвучки".to_owned(),
        ));
    }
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
    if !resolved.has_key() {
        return Err(MediaError::InvalidInput(
            "ключ доступа не указан для озвучки".to_owned(),
        ));
    }
    let (client, parsed_base) = resolved
        .build_http_client(Duration::from_secs(TTS_REQUEST_TIMEOUT_SECS))
        .await?;
    let endpoint = format!("{}/audio/speech", parsed_base.as_str().trim_end_matches('/'));
    generate_speech_chunk_request(
        client,
        endpoint,
        resolved.api_key(),
        resolved.scope_key(),
        resolved.serialized_model(),
        storage,
        media_root,
        job_id,
        clean_text,
        voice,
        now_secs,
    )
    .await
    .map_err(|(err, _)| err)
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
    generate_speech_chunk_inner(
        client_cfg, storage, media_root, scope, job_id, text, voice, now_secs,
    )
    .await
    .map_err(|(err, _)| err)
}

#[allow(clippy::too_many_arguments)]
async fn generate_speech_chunk_inner(
    client_cfg: &MediaClientConfig,
    storage: &Storage,
    media_root: &Path,
    scope: &str,
    job_id: Option<i64>,
    text: &str,
    voice: VoicePreset,
    now_secs: i64,
) -> Result<MediaAsset, (MediaError, bool)> {
    let clean_text = text.trim();
    let chars = clean_text.chars().count();
    if chars == 0 {
        return Err((
            MediaError::InvalidInput("текст для озвучки не может быть пустым".to_owned()),
            false,
        ));
    }
    if chars > TTS_HARD_MAX_CHARS {
        return Err((
            MediaError::InvalidInput(format!(
                "фрагмент озвучки слишком длинный: {chars} симв. (максимум {TTS_HARD_MAX_CHARS})"
            )),
            false,
        ));
    }
    let api_base = validate_gateway_base_url(&client_cfg.api_base_url).map_err(|err| {
        (
            MediaError::InvalidInput(format!("некорректный адрес API для озвучки: {err}")),
            false,
        )
    })?;
    if client_cfg.api_key.is_empty() {
        return Err((
            MediaError::InvalidInput("ключ доступа не указан для озвучки".to_owned()),
            false,
        ));
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(TTS_REQUEST_TIMEOUT_SECS))
        .build()
        .map_err(|err| (MediaError::Network(redact_secrets(&err.to_string())), false))?;
    let endpoint = format!("{api_base}/audio/speech");
    generate_speech_chunk_request(
        client,
        endpoint,
        &client_cfg.api_key,
        scope,
        None,
        storage,
        media_root,
        job_id,
        clean_text,
        voice,
        now_secs,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn generate_speech_chunk_request(
    client: reqwest::Client,
    endpoint: String,
    api_key: &crate::config::SecretString,
    scope: &str,
    model: Option<&str>,
    storage: &Storage,
    media_root: &Path,
    job_id: Option<i64>,
    clean_text: &str,
    voice: VoicePreset,
    now_secs: i64,
) -> Result<MediaAsset, (MediaError, bool)> {
    let seq = SPEECH_ATTEMPT_SEQ.fetch_add(1, Ordering::Relaxed);
    let attempt_id = format!("tts-{now_secs}-{}-{seq}", std::process::id());
    let reservation =
        MediaQuotaTracker::reserve_speech_slot(storage, scope, job_id, &attempt_id, now_secs)
            .map_err(|err| (err, false))?;

    let mut body = serde_json::json!({
        "input": clean_text,
        "voice": voice.as_api_str(),
        "response_format": "mp3",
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
        let _ = MediaQuotaTracker::mark_rejected(storage, &reservation.attempt_id, now_secs);
        return Err((err, false));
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
            return Err((MediaError::Network(redact_secrets(&err.to_string())), false));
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
                return Err((
                    MediaError::DailyLimit {
                        kind: MediaKind::Speech,
                        limit: TTS_DAILY_LIMIT,
                        retry_after_secs: wait,
                    },
                    false,
                ));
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
            return Err((
                MediaError::RateLimited {
                    kind: MediaKind::Speech,
                    retry_after_secs: wait,
                    message: if message.is_empty() {
                        "превышена частота озвучки".to_owned()
                    } else {
                        message
                    },
                },
                false,
            ));
        }
        if status.as_u16() == 400
            && (code.eq_ignore_ascii_case("content_policy_violation")
                || message.to_ascii_lowercase().contains("content_policy"))
        {
            let _ = MediaQuotaTracker::mark_rejected(storage, &reservation.attempt_id, now_secs);
            return Err((MediaError::ContentPolicy { message }, false));
        }
        if status.is_client_error() {
            let _ = MediaQuotaTracker::mark_rejected(storage, &reservation.attempt_id, now_secs);
            return Err((
                MediaError::InvalidInput(if message.is_empty() {
                    format!("запрос озвучки отклонён (код {})", status.as_u16())
                } else {
                    message
                }),
                false,
            ));
        }
        // Explicit server rejection (`tts_failed`) proves no audio was delivered/billed;
        // unstructured 5xx responses remain Uncertain so paid work is never silently duplicated.
        if code.eq_ignore_ascii_case("tts_failed") {
            let _ = MediaQuotaTracker::mark_rejected(storage, &reservation.attempt_id, now_secs);
            return Err((
                MediaError::TransientUpstream {
                    status: status.as_u16(),
                    message,
                },
                true,
            ));
        } else {
            let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
            return Err((
                MediaError::TransientUpstream {
                    status: status.as_u16(),
                    message,
                },
                false,
            ));
        }
    }

    let audio_bytes = match read_response_bytes_limited(response, MAX_AUDIO_RESPONSE_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
            return Err((err, false));
        }
    };

    let Some((mime, ext)) = detect_audio_mime(&audio_bytes) else {
        let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
        return Err((
            MediaError::TransientUpstream {
                status: status.as_u16(),
                message: "полученные данные не являются валидным MP3".to_owned(),
            },
            false,
        ));
    };

    let measured_duration_ms = measure_mp3_ms(&audio_bytes).ok();
    let asset = match save_asset_bytes(
        storage,
        media_root,
        MediaKind::Speech,
        &audio_bytes,
        ext,
        mime,
        None,
        None,
        measured_duration_ms,
        now_secs,
    ) {
        Ok(asset) => asset,
        Err(err) => {
            let _ = MediaQuotaTracker::mark_uncertain(storage, &reservation.attempt_id, now_secs);
            return Err((err, false));
        }
    };

    MediaQuotaTracker::mark_confirmed(storage, &reservation.attempt_id, now_secs)
        .map_err(|err| (err, false))?;
    Ok(asset)
}

/// Generates speech strictly for a single storyboard scene using a verified [`ResolvedMediaClient`].
#[allow(clippy::too_many_arguments)]
pub async fn generate_scene_speech_for_endpoint(
    resolved: &ResolvedMediaClient,
    storage: &Storage,
    media_root: &Path,
    project_id: i64,
    scene_id: i64,
    narration: &str,
    voice: VoicePreset,
    now_secs: i64,
) -> Result<MediaAsset, MediaError> {
    let single = ensure_scene_narration_single_chunk(narration)?;
    if single.is_empty() {
        return Err(MediaError::InvalidInput(
            "текст озвучки сцены пуст".to_owned(),
        ));
    }
    let mut assets = generate_speech_chunks_resumable_for_endpoint(
        resolved,
        storage,
        media_root,
        &single,
        voice,
        Some(project_id),
        Some(scene_id),
        &[],
        now_secs,
    )
    .await?;
    if assets.len() != 1 {
        return Err(MediaError::InvalidInput(
            "ожидался ровно один аудиофайл для сцены".to_owned(),
        ));
    }
    Ok(assets.remove(0))
}

/// Resumable chunked speech generation bound to a pre-verified [`ResolvedMediaClient`].
///
/// Stores only non-secret `profile_sha256` and `origin_sha256` digests in SQLite `media_jobs`.
#[allow(clippy::too_many_arguments)]
pub async fn generate_speech_chunks_resumable_for_endpoint(
    resolved: &ResolvedMediaClient,
    storage: &Storage,
    media_root: &Path,
    text: &str,
    voice: VoicePreset,
    project_id: Option<i64>,
    scene_id: Option<i64>,
    retry_backoff_secs: &[u64],
    now_secs: i64,
) -> Result<Vec<MediaAsset>, MediaError> {
    if resolved.snapshot.modality != MediaKind::Speech {
        return Err(MediaError::InvalidInput(
            "выбранный профиль не предназначен для озвучки".to_owned(),
        ));
    }
    let chunks = split_speech_chunks(text);
    if chunks.is_empty() {
        return Err(MediaError::InvalidInput(
            "текст для озвучки не может быть пустым".to_owned(),
        ));
    }
    let (client, parsed_base) = resolved
        .build_http_client(Duration::from_secs(TTS_REQUEST_TIMEOUT_SECS))
        .await?;
    let endpoint = format!("{}/audio/speech", parsed_base.as_str().trim_end_matches('/'));
    let origin_digest = resolved.snapshot.origin_sha256_hex();
    let profile_digest = resolved.snapshot.profile_sha256_hex();
    let hash_model = if resolved.is_saved() {
        resolved.snapshot.model.as_str()
    } else {
        ""
    };

    let mut assets = Vec::with_capacity(chunks.len());
    let mut clock = now_secs;

    for (idx, chunk) in chunks.iter().enumerate() {
        let input_hash =
            speech_chunk_input_hash_v2(&origin_digest, 0, hash_model, voice, "mp3", chunk);
        if let Some(done_job) = find_succeeded_job_by_hash(storage, MediaKind::Speech, &input_hash)?
            && let Some(asset_id) = done_job.output_asset_id
            && let Some(asset) = get_asset(storage, asset_id)?
            && asset_file_valid(media_root, &asset)
        {
            assets.push(asset);
            continue;
        }
        if let Some(unresolved) = find_unresolved_job_by_scope(
            storage,
            project_id,
            scene_id,
            MediaKind::Speech,
            &input_hash,
        )? {
            return Err(MediaError::Conflict(format!(
                "Предыдущая попытка озвучки (#{}) завершилась с неизвестным результатом. Проверьте файлы перед повторным запуском.",
                unresolved.id
            )));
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
                    "origin_sha256": origin_digest,
                    "profile_sha256": profile_digest,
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

            match generate_speech_chunk_request(
                client.clone(),
                endpoint.clone(),
                resolved.api_key(),
                resolved.scope_key(),
                resolved.serialized_model(),
                storage,
                media_root,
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
                Err((err @ MediaError::TransientUpstream { status, .. }, true))
                    if matches!(status, 502..=504) && retry_idx < retry_backoff_secs.len() =>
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
                Err((err @ MediaError::DailyLimit { retry_after_secs, .. }, _))
                | Err((err @ MediaError::RateLimited { retry_after_secs, .. }, _)) => {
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
                Err((err @ MediaError::Network(_), _))
                | Err((err @ MediaError::TransientUpstream { .. }, false)) => {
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
                Err((err, _)) => {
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

/// Generates speech strictly for a single storyboard scene, blocking multi-chunk narration
/// before any network request occurs.
#[allow(clippy::too_many_arguments)]
pub async fn generate_scene_speech(
    client_cfg: &MediaClientConfig,
    storage: &Storage,
    media_root: &Path,
    scope: &str,
    project_id: i64,
    scene_id: i64,
    narration: &str,
    voice: VoicePreset,
    now_secs: i64,
) -> Result<MediaAsset, MediaError> {
    let single = ensure_scene_narration_single_chunk(narration)?;
    if single.is_empty() {
        return Err(MediaError::InvalidInput(
            "текст озвучки сцены пуст".to_owned(),
        ));
    }
    let mut assets = generate_speech_chunks_resumable(
        client_cfg,
        storage,
        media_root,
        scope,
        &single,
        voice,
        Some(project_id),
        Some(scene_id),
        &[],
        now_secs,
    )
    .await?;
    if assets.len() != 1 {
        return Err(MediaError::InvalidInput(
            "ожидался ровно один аудиофайл для сцены".to_owned(),
        ));
    }
    Ok(assets.remove(0))
}

/// Splits long text into persistent per-chunk `media_jobs`, reuses already succeeded chunks
/// whose files remain valid on disk, refuses duplicate creation while an `uncertain`/`running`
/// job exists for the same scope, and uses collision-free v2 input hashes.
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
        let input_hash = speech_chunk_input_hash_v2(
            &client_cfg.api_base_url,
            0,
            "",
            voice,
            "mp3",
            chunk,
        );
        if let Some(done_job) = find_succeeded_job_by_hash(storage, MediaKind::Speech, &input_hash)?
            && let Some(asset_id) = done_job.output_asset_id
            && let Some(asset) = get_asset(storage, asset_id)?
            && asset_file_valid(media_root, &asset)
        {
            assets.push(asset);
            continue;
        }
        if let Some(unresolved) = find_unresolved_job_by_scope(
            storage,
            project_id,
            scene_id,
            MediaKind::Speech,
            &input_hash,
        )? {
            return Err(MediaError::Conflict(format!(
                "Предыдущая попытка озвучки (#{}) завершилась с неизвестным результатом. Проверьте файлы перед повторным запуском.",
                unresolved.id
            )));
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

            match generate_speech_chunk_inner(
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
                Err((err @ MediaError::TransientUpstream { status, .. }, true))
                    if matches!(status, 502..=504) && retry_idx < retry_backoff_secs.len() =>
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
                Err((err @ MediaError::DailyLimit { retry_after_secs, .. }, _))
                | Err((err @ MediaError::RateLimited { retry_after_secs, .. }, _)) => {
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
                Err((err @ MediaError::Network(_), _))
                | Err((err @ MediaError::TransientUpstream { .. }, false)) => {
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
                Err((err, _)) => {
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
