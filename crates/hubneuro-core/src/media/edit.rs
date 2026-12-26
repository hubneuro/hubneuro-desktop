use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::security::WorkspaceJail;
use crate::tools::Cancellation;

use super::ffmpeg::{DEFAULT_RENDER_TIMEOUT_SECS, run_ffmpeg_with_cancel};
use super::types::{AspectRatio, MediaError};

static EDIT_STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// Typed, shell-free local video editing operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EditOp {
    Trim { start_ms: u64, end_ms: u64 },
    Crop { aspect: AspectRatio },
    ReplaceAudio { audio_path: String },
    BurnSubtitles { srt_path: String },
    Compress { target_mb: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedEditCommand {
    pub staging_dir: PathBuf,
    pub output_path: PathBuf,
    pub output_part_file: String,
    pub args: Vec<String>,
    pub filtergraph: Option<String>,
}

/// Validates numeric and path-presence bounds of a local video edit operation.
pub fn validate_edit_op(op: &EditOp) -> Result<(), MediaError> {
    match op {
        EditOp::Trim { start_ms, end_ms } => {
            if start_ms >= end_ms {
                return Err(MediaError::InvalidInput(
                    "начало обрезки должно быть меньше конца".to_owned(),
                ));
            }
            if end_ms - start_ms < 200 {
                return Err(MediaError::InvalidInput(
                    "длительность обрезанного фрагмента должна быть не менее 0.2 с".to_owned(),
                ));
            }
        }
        EditOp::Crop { .. } => {}
        EditOp::ReplaceAudio { audio_path } => {
            if audio_path.trim().is_empty() {
                return Err(MediaError::InvalidInput(
                    "путь к новой аудиодорожке не может быть пустым".to_owned(),
                ));
            }
        }
        EditOp::BurnSubtitles { srt_path } => {
            if srt_path.trim().is_empty() {
                return Err(MediaError::InvalidInput(
                    "путь к файлу субтитров не может быть пустым".to_owned(),
                ));
            }
        }
        EditOp::Compress { target_mb } => {
            if *target_mb < 1 {
                return Err(MediaError::InvalidInput(
                    "целевой размер сжатого видео должен быть не менее 1 МБ".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Generates a non-destructive output filename (`video.mp4` -> `video_edit.mp4`).
pub fn suggest_edit_output_path(input_path: &Path) -> PathBuf {
    let parent = input_path.parent().unwrap_or_else(|| Path::new(""));
    let stem = input_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("video");
    let first = parent.join(format!("{stem}_edit.mp4"));
    if !first.exists() {
        return first;
    }
    for idx in 2..=999 {
        let candidate = parent.join(format!("{stem}_edit_{idx}.mp4"));
        if !candidate.exists() {
            return candidate;
        }
    }
    parent.join(format!("{stem}_edit_{}.mp4", std::process::id()))
}

/// Validates all paths through `WorkspaceJail`, refuses overwriting the source video,
/// prepares an ASCII staging directory, and builds safe `Command::args` for FFmpeg.
pub fn prepare_edit_command(
    jail: &WorkspaceJail,
    media_root: &Path,
    input_path: &str,
    op: &EditOp,
    output_override: Option<&str>,
    source_duration_ms: Option<u64>,
) -> Result<PreparedEditCommand, MediaError> {
    validate_edit_op(op)?;

    let resolved_input = jail.resolve(input_path)?;
    if !resolved_input.is_file() {
        return Err(MediaError::InvalidInput(format!(
            "исходное видео не найдено: {input_path}"
        )));
    }

    let desired_output = match output_override {
        Some(raw) if !raw.trim().is_empty() => jail.resolve(raw)?,
        _ => {
            let suggested = suggest_edit_output_path(&resolved_input);
            jail.resolve(suggested)?
        }
    };
    if paths_refer_to_same_file(&resolved_input, &desired_output) {
        return Err(MediaError::InvalidInput(
            "нельзя перезаписывать исходный файл — выберите другое имя выходного видео".to_owned(),
        ));
    }

    let seq = EDIT_STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_dir = media_root
        .join("staging")
        .join(format!("edit-{}-{seq}", std::process::id()));
    fs::create_dir_all(&staging_dir)?;

    let staged_input = "input.mp4".to_owned();
    fs::copy(&resolved_input, staging_dir.join(&staged_input))?;
    let output_part_file = "output.part.mp4".to_owned();

    let mut args = vec![
        "-nostdin".to_owned(),
        "-hide_banner".to_owned(),
        "-y".to_owned(),
        "-protocol_whitelist".to_owned(),
        "file".to_owned(),
        "-i".to_owned(),
        staged_input,
    ];
    let mut filtergraph: Option<String> = None;

    match op {
        EditOp::Trim { start_ms, end_ms } => {
            let start_s = *start_ms as f64 / 1000.0;
            let dur_s = (*end_ms - *start_ms) as f64 / 1000.0;
            args.push("-ss".to_owned());
            args.push(format!("{start_s:.3}"));
            args.push("-t".to_owned());
            args.push(format!("{dur_s:.3}"));
            args.push("-c:v".to_owned());
            args.push("libx264".to_owned());
            args.push("-pix_fmt".to_owned());
            args.push("yuv420p".to_owned());
            args.push("-c:a".to_owned());
            args.push("aac".to_owned());
            args.push("-b:a".to_owned());
            args.push("128k".to_owned());
        }
        EditOp::Crop { aspect } => {
            let (w, h) = aspect.dimensions();
            let graph = format!(
                "[0:v]scale={w}:{h}:force_original_aspect_ratio=increase,crop={w}:{h},setsar=1,format=yuv420p[vout]"
            );
            fs::write(staging_dir.join("graph.txt"), graph.as_bytes())?;
            filtergraph = Some(graph);
            args.push("-filter_complex_script".to_owned());
            args.push("graph.txt".to_owned());
            args.push("-map".to_owned());
            args.push("[vout]".to_owned());
            args.push("-map".to_owned());
            args.push("0:a?".to_owned());
            args.push("-c:v".to_owned());
            args.push("libx264".to_owned());
            args.push("-pix_fmt".to_owned());
            args.push("yuv420p".to_owned());
            args.push("-c:a".to_owned());
            args.push("aac".to_owned());
            args.push("-b:a".to_owned());
            args.push("128k".to_owned());
        }
        EditOp::ReplaceAudio { audio_path } => {
            let resolved_audio = jail.resolve(audio_path)?;
            if !resolved_audio.is_file() {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(MediaError::InvalidInput(format!(
                    "аудиофайл не найден: {audio_path}"
                )));
            }
            let ext = ascii_ext(&resolved_audio, "mp3");
            let staged_audio = format!("audio.{ext}");
            fs::copy(&resolved_audio, staging_dir.join(&staged_audio))?;
            args.push("-i".to_owned());
            args.push(staged_audio);
            args.push("-map".to_owned());
            args.push("0:v:0".to_owned());
            args.push("-map".to_owned());
            args.push("1:a:0".to_owned());
            args.push("-c:v".to_owned());
            args.push("copy".to_owned());
            args.push("-c:a".to_owned());
            args.push("aac".to_owned());
            args.push("-b:a".to_owned());
            args.push("128k".to_owned());
            args.push("-shortest".to_owned());
        }
        EditOp::BurnSubtitles { srt_path } => {
            let resolved_srt = jail.resolve(srt_path)?;
            if !resolved_srt.is_file() {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(MediaError::InvalidInput(format!(
                    "файл субтитров не найден: {srt_path}"
                )));
            }
            fs::copy(&resolved_srt, staging_dir.join("subs.srt"))?;
            let graph = "[0:v]subtitles=filename=subs.srt:charenc=UTF-8,format=yuv420p[vout]".to_owned();
            fs::write(staging_dir.join("graph.txt"), graph.as_bytes())?;
            filtergraph = Some(graph);
            args.push("-filter_complex_script".to_owned());
            args.push("graph.txt".to_owned());
            args.push("-map".to_owned());
            args.push("[vout]".to_owned());
            args.push("-map".to_owned());
            args.push("0:a?".to_owned());
            args.push("-c:v".to_owned());
            args.push("libx264".to_owned());
            args.push("-pix_fmt".to_owned());
            args.push("yuv420p".to_owned());
            args.push("-c:a".to_owned());
            args.push("aac".to_owned());
            args.push("-b:a".to_owned());
            args.push("128k".to_owned());
        }
        EditOp::Compress { target_mb } => {
            let dur_secs = (source_duration_ms.unwrap_or(30_000) as f64 / 1000.0).max(1.0);
            let total_kbps = ((*target_mb as f64) * 8_192.0 / dur_secs).max(328.0);
            let video_kbps = (total_kbps - 128.0).clamp(200.0, 20_000.0).round() as u32;
            let buf_kbps = video_kbps.saturating_mul(2);
            args.push("-c:v".to_owned());
            args.push("libx264".to_owned());
            args.push("-b:v".to_owned());
            args.push(format!("{video_kbps}k"));
            args.push("-maxrate".to_owned());
            args.push(format!("{video_kbps}k"));
            args.push("-bufsize".to_owned());
            args.push(format!("{buf_kbps}k"));
            args.push("-pix_fmt".to_owned());
            args.push("yuv420p".to_owned());
            args.push("-c:a".to_owned());
            args.push("aac".to_owned());
            args.push("-b:a".to_owned());
            args.push("128k".to_owned());
        }
    }

    args.push("-movflags".to_owned());
    args.push("+faststart".to_owned());
    args.push(output_part_file.clone());

    Ok(PreparedEditCommand {
        staging_dir,
        output_path: desired_output,
        output_part_file,
        args,
        filtergraph,
    })
}

/// Executes a prepared edit command via `ffmpeg` and atomically writes the resulting file.
pub async fn run_edit_command(
    ffmpeg_abs: &Path,
    prepared: &PreparedEditCommand,
    cancellation: Option<&Cancellation>,
) -> Result<PathBuf, MediaError> {
    let run_res = run_ffmpeg_with_cancel(
        ffmpeg_abs,
        &prepared.staging_dir,
        &prepared.args,
        cancellation,
        DEFAULT_RENDER_TIMEOUT_SECS,
    )
    .await;
    if let Err(err) = run_res {
        let _ = fs::remove_dir_all(&prepared.staging_dir);
        return Err(err);
    }

    let part = prepared.staging_dir.join(&prepared.output_part_file);
    if let Some(parent) = prepared.output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    if fs::rename(&part, &prepared.output_path).is_err() {
        fs::copy(&part, &prepared.output_path)?;
        let _ = fs::remove_file(&part);
    }
    let _ = fs::remove_dir_all(&prepared.staging_dir);
    Ok(prepared.output_path.clone())
}

fn ascii_ext(path: &Path, fallback: &str) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or_else(|| fallback.to_owned())
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (dunce::canonicalize(a), dunce::canonicalize(b)) {
        return ca == cb;
    }
    false
}
