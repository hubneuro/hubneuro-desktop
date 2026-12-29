use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::security::{digest_bytes, digest_to_hex};
use crate::storage::Storage;

use super::assets::resolve_asset_path;
use super::ffmpeg::plan_timeline;
use super::speech::measure_mp3_ms;
use super::store::{get_asset, get_project_with_scenes, update_asset_duration};
use super::subtitles::{cues_from_scenes_with_timeline, render_srt};
use super::types::{
    MediaError, MediaKind, MediaProjectBundle, VerifiedBundle, VerifiedScene,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportBundleReport {
    pub export_dir: PathBuf,
    pub files: Vec<PathBuf>,
    pub scene_count: usize,
    pub has_subtitles: bool,
    pub has_audio: bool,
    pub is_draft: bool,
    pub missing_items: Vec<String>,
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
    is_draft: bool,
    missing_items: Vec<String>,
    scenes: Vec<TimelineSceneEntry>,
}

#[derive(Debug, Serialize)]
struct TimelineSceneEntry {
    position: u32,
    start_ms: u64,
    duration_ms: u64,
    prompt: String,
    narration: String,
    voice: String,
    image_file: Option<String>,
    audio_file: Option<String>,
}

/// Shared integrity gate for both MP4 rendering and final storyboard bundle export.
/// Verifies canonical containment inside `media_root`, regular file status, exact byte size,
/// SHA-256 digest, MP3 duration (with lazy backfill for legacy nulls), and speech-to-slot fit.
pub fn validate_bundle(
    storage: &Storage,
    media_root: &Path,
    bundle: &MediaProjectBundle,
    allow_incomplete: bool,
) -> Result<VerifiedBundle, MediaError> {
    if bundle.scenes.is_empty() {
        return Err(MediaError::InvalidInput(
            "в проекте нет ни одной сцены".to_owned(),
        ));
    }
    let root_canon = fs::canonicalize(media_root)
        .map_err(|err| MediaError::Jail(format!("каталог медиа недоступен: {err}")))?;
    let mut verified_scenes = Vec::with_capacity(bundle.scenes.len());
    let mut missing_items: Vec<String> = Vec::new();
    let timings = plan_timeline(&bundle.scenes, bundle.project.fps)?;

    for (scene, timing) in bundle.scenes.iter().zip(timings.iter()) {
        let num = scene.position + 1;
        let image_path = match scene.image_asset_id {
            Some(img_id) => match verify_asset_on_disk(storage, media_root, &root_canon, img_id, MediaKind::Image) {
                Ok((path, _, _)) => Some(path),
                Err(reason) => {
                    let msg = format!("Сцена {num}: фото недоступно ({reason})");
                    if !allow_incomplete {
                        return Err(MediaError::InvalidInput(msg));
                    }
                    missing_items.push(msg);
                    None
                }
            },
            None => {
                if !scene.prompt.trim().is_empty() {
                    let msg = format!("Сцена {num}: фото не создано");
                    if !allow_incomplete {
                        return Err(MediaError::InvalidInput(msg));
                    }
                    missing_items.push(msg);
                }
                None
            }
        };

        let (audio_path, audio_duration_ms) = match scene.audio_asset_id {
            Some(aud_id) => match verify_asset_on_disk(storage, media_root, &root_canon, aud_id, MediaKind::Speech) {
                Ok((path, asset_dur, bytes)) => {
                    let measured = match asset_dur {
                        Some(ms) => Some(ms),
                        None => match measure_mp3_ms(&bytes) {
                            Ok(ms) => {
                                let _ = update_asset_duration(storage, aud_id, ms);
                                Some(ms)
                            }
                            Err(_) => None,
                        },
                    };
                    if let Some(ms) = measured {
                        if ms > timing.duration_ms.saturating_add(50) {
                            let msg = format!(
                                "Сцена {num}: озвучка ({ms} мс) длиннее слота сцены ({} мс) — увеличьте длительность или сократите текст",
                                timing.duration_ms
                            );
                            if !allow_incomplete {
                                return Err(MediaError::InvalidInput(msg));
                            }
                            missing_items.push(msg);
                        }
                    } else {
                        let msg = format!("Сцена {num}: длительность озвучки не подтверждена");
                        if !allow_incomplete {
                            return Err(MediaError::InvalidInput(msg));
                        }
                        missing_items.push(msg);
                    }
                    (Some(path), measured)
                }
                Err(reason) => {
                    let msg = format!("Сцена {num}: озвучка недоступна ({reason})");
                    if !allow_incomplete {
                        return Err(MediaError::InvalidInput(msg));
                    }
                    missing_items.push(msg);
                    (None, None)
                }
            },
            None => {
                if !scene.narration.trim().is_empty() {
                    let msg = format!("Сцена {num}: озвучка не создана");
                    if !allow_incomplete {
                        return Err(MediaError::InvalidInput(msg));
                    }
                    missing_items.push(msg);
                }
                (None, None)
            }
        };

        verified_scenes.push(VerifiedScene {
            scene: scene.clone(),
            image_path,
            audio_path,
            audio_duration_ms,
        });
    }

    let total_duration_ms = timings
        .last()
        .map(|t| t.start_ms.saturating_add(t.duration_ms))
        .unwrap_or(0);

    Ok(VerifiedBundle {
        project: bundle.project.clone(),
        scenes: verified_scenes,
        total_duration_ms,
        missing_items,
    })
}

fn verify_asset_on_disk(
    storage: &Storage,
    media_root: &Path,
    root_canon: &Path,
    asset_id: i64,
    expected_kind: MediaKind,
) -> Result<(PathBuf, Option<u64>, Vec<u8>), String> {
    let asset = get_asset(storage, asset_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("запись #{asset_id} отсутствует в базе"))?;
    if asset.kind != expected_kind {
        return Err("несоответствие типа файла".to_owned());
    }
    let candidate = resolve_asset_path(media_root, &asset).map_err(|e| e.to_string())?;
    let canon = fs::canonicalize(&candidate).map_err(|_| "файл отсутствует на диске".to_owned())?;
    if !canon.starts_with(root_canon) {
        return Err("путь файла выходит за пределы каталога медиа".to_owned());
    }
    let meta = fs::symlink_metadata(&candidate).map_err(|_| "файл недоступен".to_owned())?;
    if !meta.file_type().is_file() {
        return Err("ожидался обычный файл".to_owned());
    }
    if meta.len() != asset.bytes {
        return Err("размер файла не совпадает с записью".to_owned());
    }
    let bytes = fs::read(&canon).map_err(|_| "ошибка чтения файла".to_owned())?;
    if digest_to_hex(&digest_bytes(&bytes)) != asset.sha256 {
        return Err("контрольная сумма файла повреждена".to_owned());
    }
    Ok((canon, asset.duration_ms, bytes))
}

/// Exports a strictly verified complete storyboard bundle without requiring `ffmpeg`.
pub fn export_storyboard_bundle(
    storage: &Storage,
    media_root: &Path,
    project_id: i64,
    export_dir: &Path,
) -> Result<ExportBundleReport, MediaError> {
    export_storyboard_bundle_checked(storage, media_root, project_id, export_dir, false)
}

/// Exports a storyboard bundle validated by [`validate_bundle`].
/// Missing or corrupt assets block final export unless `allow_incomplete` is `true`
/// («Черновой комплект (с перечнем пропусков)»).
pub fn export_storyboard_bundle_checked(
    storage: &Storage,
    media_root: &Path,
    project_id: i64,
    export_dir: &Path,
    allow_incomplete: bool,
) -> Result<ExportBundleReport, MediaError> {
    if export_dir.as_os_str().is_empty() {
        return Err(MediaError::InvalidInput(
            "укажите папку для экспорта комплекта".to_owned(),
        ));
    }
    let bundle = get_project_with_scenes(storage, project_id)?
        .ok_or_else(|| MediaError::InvalidInput(format!("проект ролика #{project_id} не найден")))?;
    let verified = validate_bundle(storage, media_root, &bundle, allow_incomplete)?;
    let timings = plan_timeline(&bundle.scenes, bundle.project.fps)?;

    fs::create_dir_all(export_dir)?;

    let mut written_files: Vec<PathBuf> = Vec::new();
    let mut timeline_scenes: Vec<TimelineSceneEntry> = Vec::with_capacity(verified.scenes.len());
    let mut has_audio = false;

    for (idx, (vscene, timing)) in verified.scenes.iter().zip(timings.iter()).enumerate() {
        let num = idx + 1;
        let scene = &vscene.scene;
        let mut image_file: Option<String> = None;
        if let Some(src) = vscene.image_path.as_ref()
            && let Some(asset_id) = scene.image_asset_id
            && let Some(asset) = get_asset(storage, asset_id)?
        {
            let ext = extension_for_mime(&asset.mime, src);
            let name = format!("{num:02}_scene.{ext}");
            let dst = export_dir.join(&name);
            fs::copy(src, &dst)?;
            written_files.push(dst);
            image_file = Some(name);
        }

        let mut audio_file: Option<String> = None;
        if let Some(src) = vscene.audio_path.as_ref() {
            let name = format!("{num:02}_voice.mp3");
            let dst = export_dir.join(&name);
            fs::copy(src, &dst)?;
            written_files.push(dst);
            audio_file = Some(name);
            has_audio = true;
        }

        timeline_scenes.push(TimelineSceneEntry {
            position: num as u32,
            start_ms: timing.start_ms,
            duration_ms: timing.duration_ms,
            prompt: scene.prompt.clone(),
            narration: scene.narration.clone(),
            voice: scene.voice.as_api_str().to_owned(),
            image_file,
            audio_file,
        });
    }

    let cues = cues_from_scenes_with_timeline(&bundle.scenes, &timings);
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

    let is_draft = allow_incomplete && !verified.missing_items.is_empty();
    let (width, height) = bundle.project.aspect.dimensions();
    let manifest = TimelineManifest {
        project_id: bundle.project.id,
        title: bundle.project.title.clone(),
        aspect: bundle.project.aspect.as_str().to_owned(),
        width,
        height,
        fps: bundle.project.fps,
        total_duration_ms: verified.total_duration_ms,
        subtitles_file,
        is_draft,
        missing_items: verified.missing_items.clone(),
        scenes: timeline_scenes,
    };
    let timeline_path = export_dir.join("timeline.json");
    let timeline_json = serde_json::to_string_pretty(&manifest)
        .map_err(|err| MediaError::Io(err.to_string()))?;
    fs::write(&timeline_path, timeline_json.as_bytes())?;
    written_files.push(timeline_path);

    let readme_path = export_dir.join("README_EXPORT.txt");
    let mut readme = build_export_readme(&bundle.project.title, width, height, bundle.project.fps, has_subtitles);
    if is_draft {
        readme.push_str("\nЧЕРНОВОЙ КОМПЛЕКТ — пропущенные или требующие проверки элементы:\n");
        for item in &verified.missing_items {
            readme.push_str(&format!("- {item}\n"));
        }
    }
    fs::write(&readme_path, readme.as_bytes())?;
    written_files.push(readme_path);

    Ok(ExportBundleReport {
        export_dir: export_dir.to_path_buf(),
        files: written_files,
        scene_count: bundle.scenes.len(),
        has_subtitles,
        has_audio,
        is_draft,
        missing_items: verified.missing_items,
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
