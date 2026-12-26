use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::storage::Storage;

use super::assets::resolve_asset_path;
use super::store::{get_asset, get_project_with_scenes};
use super::subtitles::{cues_from_scenes, render_srt};
use super::types::MediaError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportBundleReport {
    pub export_dir: PathBuf,
    pub files: Vec<PathBuf>,
    pub scene_count: usize,
    pub has_subtitles: bool,
    pub has_audio: bool,
}

#[derive(Debug, Serialize)]
struct TimelineManifest {
    project_id: i64,
    title: String,
    aspect: String,
    width: u32,
    height: u32,
    fps: u32,
    total_duration_ms: u64,
    subtitles_file: Option<String>,
    scenes: Vec<TimelineSceneEntry>,
}

#[derive(Debug, Serialize)]
struct TimelineSceneEntry {
    position: u32,
    duration_ms: u64,
    prompt: String,
    narration: String,
    voice: String,
    image_file: Option<String>,
    audio_file: Option<String>,
}

/// Exports a complete storyboard bundle (`01_scene.*`, `01_voice.mp3`, UTF-8 `subtitles.srt`,
/// `timeline.json`, `README_EXPORT.txt`) without requiring `ffmpeg`.
pub fn export_storyboard_bundle(
    storage: &Storage,
    media_root: &Path,
    project_id: i64,
    export_dir: &Path,
) -> Result<ExportBundleReport, MediaError> {
    if export_dir.as_os_str().is_empty() {
        return Err(MediaError::InvalidInput(
            "укажите папку для экспорта комплекта".to_owned(),
        ));
    }
    let bundle = get_project_with_scenes(storage, project_id)?
        .ok_or_else(|| MediaError::InvalidInput(format!("проект ролика #{project_id} не найден")))?;

    fs::create_dir_all(export_dir)?;

    let mut written_files: Vec<PathBuf> = Vec::new();
    let mut timeline_scenes: Vec<TimelineSceneEntry> = Vec::with_capacity(bundle.scenes.len());
    let mut total_duration_ms = 0u64;
    let mut has_audio = false;

    for (idx, scene) in bundle.scenes.iter().enumerate() {
        let num = idx + 1;
        let mut image_file: Option<String> = None;
        if let Some(asset_id) = scene.image_asset_id
            && let Some(asset) = get_asset(storage, asset_id)?
        {
            let src = resolve_asset_path(media_root, &asset)?;
            if src.is_file() {
                let ext = extension_for_mime(&asset.mime, &src);
                let name = format!("{num:02}_scene.{ext}");
                let dst = export_dir.join(&name);
                fs::copy(&src, &dst)?;
                written_files.push(dst);
                image_file = Some(name);
            }
        }

        let mut audio_file: Option<String> = None;
        if let Some(asset_id) = scene.audio_asset_id
            && let Some(asset) = get_asset(storage, asset_id)?
        {
            let src = resolve_asset_path(media_root, &asset)?;
            if src.is_file() {
                let name = format!("{num:02}_voice.mp3");
                let dst = export_dir.join(&name);
                fs::copy(&src, &dst)?;
                written_files.push(dst);
                audio_file = Some(name);
                has_audio = true;
            }
        }

        total_duration_ms = total_duration_ms.saturating_add(scene.duration_ms.max(1_000));
        timeline_scenes.push(TimelineSceneEntry {
            position: num as u32,
            duration_ms: scene.duration_ms.max(1_000),
            prompt: scene.prompt.clone(),
            narration: scene.narration.clone(),
            voice: scene.voice.as_api_str().to_owned(),
            image_file,
            audio_file,
        });
    }

    let cues = cues_from_scenes(&bundle.scenes);
    let srt = render_srt(&cues);
    let has_subtitles = !srt.is_empty();
    let subtitles_file = if has_subtitles {
        let name = "subtitles.srt".to_owned();
        let path = export_dir.join(&name);
        fs::write(&path, srt.as_bytes())?;
        written_files.push(path);
        Some(name)
    } else {
        None
    };

    let (width, height) = bundle.project.aspect.dimensions();
    let manifest = TimelineManifest {
        project_id: bundle.project.id,
        title: bundle.project.title.clone(),
        aspect: bundle.project.aspect.as_str().to_owned(),
        width,
        height,
        fps: bundle.project.fps,
        total_duration_ms,
        subtitles_file,
        scenes: timeline_scenes,
    };
    let timeline_path = export_dir.join("timeline.json");
    let timeline_json = serde_json::to_string_pretty(&manifest)
        .map_err(|err| MediaError::Io(err.to_string()))?;
    fs::write(&timeline_path, timeline_json.as_bytes())?;
    written_files.push(timeline_path);

    let readme_path = export_dir.join("README_EXPORT.txt");
    let readme = build_export_readme(&bundle.project.title, width, height, bundle.project.fps, has_subtitles);
    fs::write(&readme_path, readme.as_bytes())?;
    written_files.push(readme_path);

    Ok(ExportBundleReport {
        export_dir: export_dir.to_path_buf(),
        files: written_files,
        scene_count: bundle.scenes.len(),
        has_subtitles,
        has_audio,
    })
}

fn extension_for_mime(mime: &str, src: &Path) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        _ => match src
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("jpg") | Some("jpeg") => "jpg",
            Some("webp") => "webp",
            _ => "png",
        },
    }
}

fn build_export_readme(title: &str, width: u32, height: u32, fps: u32, has_subtitles: bool) -> String {
    let mut text = format!(
        "Комплект материалов для ролика: {title}\n\
Размер кадра: {width}x{height}, частота кадров: {fps} FPS\n\n\
Что внутри папки:\n\
- 01_scene.png, 02_scene.png, ... — готовые кадры по порядку сцен.\n\
- 01_voice.mp3, 02_voice.mp3, ... — отдельные файлы озвучки для каждой сцены.\n"
    );
    if has_subtitles {
        text.push_str("- subtitles.srt — готовые субтитры в кодировке UTF-8.\n");
    }
    text.push_str(&format!(
        "- timeline.json — порядок сцен, тексты и длительность в миллисекундах.\n\n\
Как собрать ролик в CapCut, Kdenlive или DaVinci Resolve:\n\
1. Создайте проект с размером кадра {width}×{height} и частотой {fps} FPS.\n\
2. Перетащите картинки 01_scene, 02_scene... на видеодорожку по порядку.\n\
3. Перетащите файлы озвучки 01_voice.mp3, 02_voice.mp3... на аудиодорожку под соответствующие сцены.\n\
4. Подгоните длительность каждого кадра под свою озвучку или ориентируйтесь на timeline.json.\n"
    ));
    if has_subtitles {
        text.push_str(
            "5. Импортируйте subtitles.srt через раздел «Субтитры» / «Текст» и проверьте стиль шрифта.\n",
        );
    }
    text.push_str("6. Добавьте плавные переходы (затухание ~0.4 с) и экспортируйте ролик в MP4.\n");
    text
}
