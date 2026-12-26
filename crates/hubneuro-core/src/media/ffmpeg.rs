use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::tools::Cancellation;

use super::assets::detect_image_mime;
use super::types::{AspectRatio, MediaError};

pub const DEFAULT_FPS: u32 = 30;
pub const DEFAULT_XFADE_SECS: f64 = 0.4;
pub const MAX_FFMPEG_STDERR_BYTES: usize = 64 * 1024;
pub const DEFAULT_RENDER_TIMEOUT_SECS: u64 = 300;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfmpegInfo {
    pub ffmpeg_path: PathBuf,
    pub ffprobe_path: Option<PathBuf>,
    pub version: String,
    pub has_zoompan: bool,
    pub has_xfade: bool,
    pub has_subtitles: bool,
    pub has_libx264: bool,
    pub has_aac: bool,
}

/// Private ASCII-only staging directory and deterministic filtergraph plan for FFmpeg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderStagingPlan {
    pub staging_dir: PathBuf,
    pub image_files: Vec<String>,
    pub audio_files: Vec<String>,
    pub subtitles_file: Option<String>,
    pub graph_file: String,
    pub output_part_file: String,
    pub final_output_path: PathBuf,
    pub filtergraph: String,
}

/// Discovers optional external `ffmpeg` and `ffprobe` binaries without invoking a shell.
pub fn detect_ffmpeg(explicit_path: Option<&Path>) -> Option<FfmpegInfo> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(explicit) = explicit_path
        && explicit.is_file()
    {
        candidates.push(explicit.to_path_buf());
    }

    for sys in known_ffmpeg_locations() {
        if sys.is_file() {
            candidates.push(sys);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        let bin_name = if cfg!(windows) {
            "ffmpeg.exe"
        } else {
            "ffmpeg"
        };
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                candidates.push(candidate);
            }
        }
    }

    for candidate in candidates {
        let abs = if candidate.is_absolute() {
            candidate
        } else {
            match dunce::canonicalize(&candidate) {
                Ok(p) => p,
                Err(_) => continue,
            }
        };
        if let Some(info) = probe_ffmpeg(&abs) {
            return Some(info);
        }
    }
    None
}

fn known_ffmpeg_locations() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if cfg!(windows) {
        if let Some(pf) = std::env::var_os("ProgramFiles") {
            let base = PathBuf::from(pf);
            paths.push(base.join("ffmpeg").join("bin").join("ffmpeg.exe"));
        }
        paths.push(PathBuf::from(r"C:\ffmpeg\bin\ffmpeg.exe"));
    } else {
        paths.push(PathBuf::from("/usr/bin/ffmpeg"));
        paths.push(PathBuf::from("/usr/local/bin/ffmpeg"));
        paths.push(PathBuf::from("/opt/homebrew/bin/ffmpeg"));
    }
    paths
}

fn find_sibling_ffprobe(ffmpeg_abs: &Path) -> Option<PathBuf> {
    let probe_name = if cfg!(windows) {
        "ffprobe.exe"
    } else {
        "ffprobe"
    };
    if let Some(parent) = ffmpeg_abs.parent() {
        let sibling = parent.join(probe_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(probe_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn new_ffmpeg_command(ffmpeg_abs: &Path) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = Command::new(ffmpeg_abs);
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    }
    #[cfg(not(windows))]
    {
        Command::new(ffmpeg_abs)
    }
}

fn probe_ffmpeg(ffmpeg_abs: &Path) -> Option<FfmpegInfo> {
    let version_out = new_ffmpeg_command(ffmpeg_abs)
        .args(["-hide_banner", "-version"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !version_out.status.success() {
        return None;
    }
    let version_text = String::from_utf8_lossy(&version_out.stdout);
    let version = version_text
        .lines()
        .next()
        .unwrap_or("ffmpeg")
        .trim()
        .to_owned();

    let filters_text = new_ffmpeg_command(ffmpeg_abs)
        .args(["-hide_banner", "-filters"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    let encoders_text = new_ffmpeg_command(ffmpeg_abs)
        .args(["-hide_banner", "-encoders"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    Some(FfmpegInfo {
        ffmpeg_path: ffmpeg_abs.to_path_buf(),
        ffprobe_path: find_sibling_ffprobe(ffmpeg_abs),
        version,
        has_zoompan: filters_text.contains(" zoompan "),
        has_xfade: filters_text.contains(" xfade "),
        has_subtitles: filters_text.contains(" subtitles "),
        has_libx264: encoders_text.contains("libx264"),
        has_aac: encoders_text.contains(" aac "),
    })
}

/// Builds a pure ASCII filtergraph (no host/user paths) for 9:16 or 16:9 storyboard videos.
/// Applies scale+crop, `setsar=1`, gentle Ken Burns `zoompan` (1.00..1.08), `xfade` fade,
/// and optional UTF-8 `subtitles=filename=subs.srt:charenc=UTF-8`.
pub fn build_storyboard_filtergraph(
    aspect: AspectRatio,
    scene_durations_ms: &[u64],
    has_subtitles: bool,
) -> String {
    let (width, height) = aspect.dimensions();
    let fps = DEFAULT_FPS;
    let count = scene_durations_ms.len();
    if count == 0 {
        return String::new();
    }

    let mut lines: Vec<String> = Vec::new();
    let durations_secs: Vec<f64> = scene_durations_ms
        .iter()
        .map(|ms| (*ms as f64 / 1000.0).max(1.0))
        .collect();
    let min_dur = durations_secs
        .iter()
        .copied()
        .fold(f64::INFINITY, f64::min);
    let fade_secs = DEFAULT_XFADE_SECS.min((min_dur * 0.4).max(0.1));

    let super_w = width.saturating_mul(2);
    let super_h = height.saturating_mul(2);
    for (idx, dur) in durations_secs.iter().enumerate() {
        let frames = (dur * f64::from(fps)).round().max(1.0) as u64;
        lines.push(format!(
            "[{idx}:v]scale={super_w}:{super_h}:force_original_aspect_ratio=increase,\
crop={super_w}:{super_h},setsar=1,\
zoompan=z='min(zoom+0.0007,1.08)':d={frames}:x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':s={width}x{height}:fps={fps},\
format=yuv420p,settb=AVTB,setpts=PTS-STARTPTS[v{idx}]"
        ));
    }

    let mut last_label = "v0".to_owned();
    if count > 1 {
        let mut cumulative = durations_secs[0];
        for (idx, dur) in durations_secs.iter().enumerate().skip(1) {
            let offset = (cumulative - fade_secs).max(0.0);
            let next_label = format!("xf{idx}");
            lines.push(format!(
                "[{last_label}][v{idx}]xfade=transition=fade:duration={fade_secs:.3}:offset={offset:.3}[{next_label}]"
            ));
            last_label = next_label;
            cumulative = cumulative + *dur - fade_secs;
        }
    }

    if has_subtitles {
        lines.push(format!(
            "[{last_label}]subtitles=filename=subs.srt:charenc=UTF-8,format=yuv420p[vout]"
        ));
    } else {
        lines.push(format!("[{last_label}]format=yuv420p[vout]"));
    }

    lines.join(";\n")
}

/// Builds a PCM-48kHz-based audio concatenation filtergraph so MP3 fragments are never raw-concatenated.
pub fn build_audio_filtergraph(image_input_count: usize, audio_input_count: usize) -> Option<String> {
    if audio_input_count == 0 {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    let mut labels: Vec<String> = Vec::new();
    for k in 0..audio_input_count {
        let input_idx = image_input_count + k;
        let label = format!("a{k}");
        parts.push(format!(
            "[{input_idx}:a]aresample=48000,aformat=sample_fmts=fltp:channel_layouts=stereo,asetpts=PTS-STARTPTS[{label}]"
        ));
        labels.push(format!("[{label}]"));
    }
    if audio_input_count == 1 {
        parts.push("[a0]anull[aout]".to_owned());
    } else {
        parts.push(format!(
            "{}concat=n={audio_input_count}:v=0:a=1[aout]",
            labels.join("")
        ));
    }
    Some(parts.join(";\n"))
}

/// Prepares an isolated ASCII-only staging directory under `media_root/staging/` and copies inputs.
/// Host paths with Cyrillic, spaces, or apostrophes never enter `graph.txt` or FFmpeg arguments.
#[allow(clippy::too_many_arguments)]
pub fn prepare_storyboard_staging(
    media_root: &Path,
    project_id: i64,
    aspect: AspectRatio,
    scene_images: &[PathBuf],
    scene_audios: &[Option<PathBuf>],
    scene_durations_ms: &[u64],
    srt_content: Option<&str>,
    final_output_path: PathBuf,
) -> Result<RenderStagingPlan, MediaError> {
    if scene_images.is_empty() || scene_images.len() != scene_durations_ms.len() {
        return Err(MediaError::InvalidInput(
            "список картинок и длительностей сцен должен совпадать и быть непустым".to_owned(),
        ));
    }

    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_dir = media_root
        .join("staging")
        .join(format!("render-{project_id}-{}-{seq}", std::process::id()));
    fs::create_dir_all(&staging_dir)?;

    let mut image_files = Vec::with_capacity(scene_images.len());
    for (idx, src) in scene_images.iter().enumerate() {
        let bytes = fs::read(src)?;
        let ext = detect_image_mime(&bytes).map(|(_, e)| e).unwrap_or("png");
        let name = format!("i{idx:03}.{ext}");
        fs::write(staging_dir.join(&name), bytes)?;
        image_files.push(name);
    }

    let mut audio_files = Vec::new();
    for src in scene_audios.iter().flatten() {
        let name = format!("a{:03}.mp3", audio_files.len());
        fs::copy(src, staging_dir.join(&name))?;
        audio_files.push(name);
    }

    let subtitles_file = match srt_content {
        Some(text) if !text.trim().is_empty() => {
            let name = "subs.srt".to_owned();
            fs::write(staging_dir.join(&name), text.as_bytes())?;
            Some(name)
        }
        _ => None,
    };

    let mut filtergraph =
        build_storyboard_filtergraph(aspect, scene_durations_ms, subtitles_file.is_some());
    if let Some(audio_graph) = build_audio_filtergraph(image_files.len(), audio_files.len()) {
        filtergraph.push_str(";\n");
        filtergraph.push_str(&audio_graph);
    }

    let graph_file = "graph.txt".to_owned();
    fs::write(staging_dir.join(&graph_file), filtergraph.as_bytes())?;

    let output_part_file = "output.part.mp4".to_owned();
    Ok(RenderStagingPlan {
        staging_dir,
        image_files,
        audio_files,
        subtitles_file,
        graph_file,
        output_part_file,
        final_output_path,
        filtergraph,
    })
}

/// Builds safe argv arguments referencing only relative ASCII filenames inside `staging_dir`.
pub fn build_ffmpeg_render_args(
    plan: &RenderStagingPlan,
    fps: u32,
    scene_durations_ms: &[u64],
) -> Vec<String> {
    let mut args = vec![
        "-nostdin".to_owned(),
        "-hide_banner".to_owned(),
        "-y".to_owned(),
        "-protocol_whitelist".to_owned(),
        "file".to_owned(),
    ];

    for (image_file, dur_ms) in plan.image_files.iter().zip(scene_durations_ms.iter()) {
        let secs = (*dur_ms as f64 / 1000.0).max(1.0);
        args.push("-loop".to_owned());
        args.push("1".to_owned());
        args.push("-t".to_owned());
        args.push(format!("{secs:.3}"));
        args.push("-i".to_owned());
        args.push(image_file.clone());
    }

    for audio_file in &plan.audio_files {
        args.push("-i".to_owned());
        args.push(audio_file.clone());
    }

    args.push("-filter_complex_script".to_owned());
    args.push(plan.graph_file.clone());
    args.push("-map".to_owned());
    args.push("[vout]".to_owned());
    if !plan.audio_files.is_empty() {
        args.push("-map".to_owned());
        args.push("[aout]".to_owned());
    }

    args.push("-r".to_owned());
    args.push(fps.clamp(15, 60).to_string());
    args.push("-c:v".to_owned());
    args.push("libx264".to_owned());
    args.push("-pix_fmt".to_owned());
    args.push("yuv420p".to_owned());
    if !plan.audio_files.is_empty() {
        args.push("-c:a".to_owned());
        args.push("aac".to_owned());
        args.push("-b:a".to_owned());
        args.push("128k".to_owned());
    } else {
        args.push("-an".to_owned());
    }
    args.push("-movflags".to_owned());
    args.push("+faststart".to_owned());
    args.push(plan.output_part_file.clone());
    args
}

struct ChildKillGuard {
    child: Option<Child>,
}

impl ChildKillGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    fn take(&mut self) -> Option<Child> {
        self.child.take()
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Executes `ffmpeg` directly via absolute path with `current_dir(staging_dir)`, bounded stderr
/// capture, timeout, kill-on-drop semantics, cancellation support, and `.part` cleanup on failure.
pub async fn run_ffmpeg_with_cancel(
    ffmpeg_abs: &Path,
    staging_dir: &Path,
    args: &[String],
    cancellation: Option<&Cancellation>,
    timeout_secs: u64,
) -> Result<(), MediaError> {
    if !ffmpeg_abs.is_absolute() {
        return Err(MediaError::FfmpegUnavailable(
            "путь к ffmpeg должен быть абсолютным".to_owned(),
        ));
    }
    if !ffmpeg_abs.is_file() {
        return Err(MediaError::FfmpegUnavailable(format!(
            "файл не найден: {}",
            ffmpeg_abs.display()
        )));
    }
    if cancellation.is_some_and(Cancellation::is_cancelled) {
        cleanup_part_files(staging_dir);
        return Err(MediaError::Cancelled);
    }

    let mut cmd = new_ffmpeg_command(ffmpeg_abs);
    cmd.current_dir(staging_dir)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|err| MediaError::FfmpegUnavailable(err.to_string()))?;

    let stderr_tail = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stderr_handle = child.stderr.take().map(|mut stderr| {
        let tail_ref = Arc::clone(&stderr_tail);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                match stderr.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut buf) = tail_ref.lock() {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.len() > MAX_FFMPEG_STDERR_BYTES {
                                let overflow = buf.len() - MAX_FFMPEG_STDERR_BYTES;
                                buf.drain(0..overflow);
                            }
                        }
                    }
                }
            }
        })
    });

    let mut guard = ChildKillGuard::new(child);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));

    let exit_status = loop {
        if cancellation.is_some_and(Cancellation::is_cancelled) {
            drop(guard);
            if let Some(handle) = stderr_handle {
                let _ = handle.join();
            }
            cleanup_part_files(staging_dir);
            return Err(MediaError::Cancelled);
        }
        if Instant::now() >= deadline {
            drop(guard);
            if let Some(handle) = stderr_handle {
                let _ = handle.join();
            }
            cleanup_part_files(staging_dir);
            return Err(MediaError::TransientUpstream {
                status: 504,
                message: "превышено время сборки видео".to_owned(),
            });
        }

        let poll = guard
            .as_mut()
            .ok_or_else(|| MediaError::Io("процесс ffmpeg неожиданно потерян".to_owned()))?
            .try_wait()
            .map_err(|err| MediaError::Io(err.to_string()))?;
        if let Some(status) = poll {
            let _ = guard.take();
            break status;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    if let Some(handle) = stderr_handle {
        let _ = handle.join();
    }

    if !exit_status.success() {
        cleanup_part_files(staging_dir);
        let tail_text = stderr_tail
            .lock()
            .map(|buf| String::from_utf8_lossy(&buf).trim().to_owned())
            .unwrap_or_default();
        let short: String = tail_text.chars().take(600).collect();
        return Err(MediaError::Io(if short.is_empty() {
            format!("ffmpeg завершился с ошибкой ({exit_status})")
        } else {
            format!("ffmpeg завершился с ошибкой ({exit_status}): {short}")
        }));
    }

    Ok(())
}

/// Moves `output.part.mp4` out of `staging_dir` to `final_output_path` atomically (with copy fallback
/// across filesystems) and removes the temporary staging directory.
pub fn finalize_render_output(plan: &RenderStagingPlan) -> Result<PathBuf, MediaError> {
    let part = plan.staging_dir.join(&plan.output_part_file);
    if !part.is_file() {
        return Err(MediaError::Io(
            "временный файл результата сборки отсутствует".to_owned(),
        ));
    }
    if let Some(parent) = plan.final_output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    if fs::rename(&part, &plan.final_output_path).is_err() {
        fs::copy(&part, &plan.final_output_path)?;
        let _ = fs::remove_file(&part);
    }
    let _ = fs::remove_dir_all(&plan.staging_dir);
    Ok(plan.final_output_path.clone())
}

pub(crate) fn cleanup_part_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.contains(".part")
        {
            let _ = fs::remove_file(&path);
        }
    }
}
