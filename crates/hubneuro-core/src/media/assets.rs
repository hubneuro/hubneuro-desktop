use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{OptionalExtension, params};

use crate::security::sha256_hex;
use crate::storage::Storage;

use super::types::{MediaAsset, MediaError, MediaKind};

pub const MAX_IMAGE_RESPONSE_BYTES: usize = 24 * 1024 * 1024;
pub const MAX_AUDIO_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

static PART_SEQ: AtomicU64 = AtomicU64::new(0);

/// Default managed media directory: `<data_dir>/hubneuro/media`.
/// Works even when no workspace folder is open.
pub fn default_media_root() -> Option<PathBuf> {
    dirs::data_dir().map(|dir| dir.join("hubneuro").join("media"))
}

/// Validates PNG, JPEG, or WebP magic bytes and returns `(mime, extension)`.
pub fn detect_image_mime(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.len() >= 8 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(("image/png", "png"));
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some(("image/jpeg", "jpg"));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("image/webp", "webp"));
    }
    None
}

/// Validates MP3 magic bytes (`ID3` tag or MPEG audio frame sync) and returns `(mime, extension)`.
pub fn detect_audio_mime(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.len() >= 3 && &bytes[0..3] == b"ID3" {
        return Some(("audio/mpeg", "mp3"));
    }
    if bytes.len() >= 2
        && bytes[0] == 0xFF
        && matches!(bytes[1], 0xFB | 0xF3 | 0xF2 | 0xFA | 0xE3 | 0xE2)
    {
        return Some(("audio/mpeg", "mp3"));
    }
    None
}

/// Parses width and height from a PNG IHDR chunk without extra dependencies.
pub fn read_image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() >= 24
        && bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        && &bytes[12..16] == b"IHDR"
    {
        let width_bytes: [u8; 4] = bytes.get(16..20)?.try_into().ok()?;
        let height_bytes: [u8; 4] = bytes.get(20..24)?.try_into().ok()?;
        let width = u32::from_be_bytes(width_bytes);
        let height = u32::from_be_bytes(height_bytes);
        if width > 0 && height > 0 {
            return Some((width, height));
        }
    }
    None
}

/// Saves asset bytes atomically via `.part` -> SHA-256 -> rename with deduplication by `(kind, sha256)`.
#[allow(clippy::too_many_arguments)]
pub fn save_asset_bytes(
    storage: &Storage,
    media_root: &Path,
    kind: MediaKind,
    bytes: &[u8],
    ext: &str,
    mime: &str,
    width: Option<u32>,
    height: Option<u32>,
    duration_ms: Option<u64>,
    now_secs: i64,
) -> Result<MediaAsset, MediaError> {
    if bytes.is_empty() {
        return Err(MediaError::InvalidInput(
            "пустой медиафайл не может быть сохранён".to_owned(),
        ));
    }
    let max_bytes = match kind {
        MediaKind::Image => MAX_IMAGE_RESPONSE_BYTES,
        MediaKind::Speech => MAX_AUDIO_RESPONSE_BYTES,
        MediaKind::Video | MediaKind::Subtitle => 512 * 1024 * 1024,
    };
    if bytes.len() > max_bytes {
        return Err(MediaError::InvalidInput(format!(
            "размер файла ({} байт) превышает лимит ({max_bytes} байт)",
            bytes.len()
        )));
    }
    let clean_ext = ext.trim().trim_start_matches('.').to_ascii_lowercase();
    if clean_ext.is_empty() || !clean_ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(MediaError::InvalidInput(format!(
            "недопустимое расширение файла: {ext}"
        )));
    }

    let sha256 = sha256_hex(bytes);
    if let Some(existing) = find_asset_by_hash(storage, kind, &sha256)? {
        if let Ok(path) = resolve_asset_path(media_root, &existing)
            && let Ok(meta) = fs::metadata(&path)
            && meta.is_file()
            && meta.len() == bytes.len() as u64
        {
            return Ok(existing);
        }
        // Row exists in SQLite but file was deleted or damaged on disk: restore atomically.
        let rel = existing.relative_path.clone();
        write_atomic_file(media_root, &rel, bytes)?;
        return Ok(existing);
    }

    let shard: String = sha256.chars().take(2).collect();
    let rel_path = format!("{}/{shard}/{sha256}.{clean_ext}", kind.as_str());
    write_atomic_file(media_root, &rel_path, bytes)?;

    storage
        .conn()
        .execute(
            "INSERT OR IGNORE INTO media_assets
                (kind, sha256, relative_path, mime, bytes, width, height, duration_ms, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                kind.as_str(),
                sha256,
                rel_path,
                mime,
                bytes.len() as i64,
                width.map(i64::from),
                height.map(i64::from),
                duration_ms.map(|v| v.min(i64::MAX as u64) as i64),
                now_secs,
            ],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;

    find_asset_by_hash(storage, kind, &sha256)?
        .ok_or_else(|| MediaError::Storage("не удалось перечитать сохранённый медиафайл".to_owned()))
}

pub fn find_asset_by_hash(
    storage: &Storage,
    kind: MediaKind,
    sha256: &str,
) -> Result<Option<MediaAsset>, MediaError> {
    storage
        .conn()
        .query_row(
            "SELECT id, kind, sha256, relative_path, mime, bytes, width, height, duration_ms, created_at
             FROM media_assets WHERE kind = ?1 AND sha256 = ?2",
            params![kind.as_str(), sha256],
            asset_from_row,
        )
        .optional()
        .map_err(|err| MediaError::Storage(err.to_string()))
}

/// Resolves an asset's relative path inside `media_root`, rejecting traversal or absolute paths.
pub fn resolve_asset_path(media_root: &Path, asset: &MediaAsset) -> Result<PathBuf, MediaError> {
    resolve_relative_media_path(media_root, &asset.relative_path)
}

pub(crate) fn resolve_relative_media_path(
    media_root: &Path,
    rel_path: &str,
) -> Result<PathBuf, MediaError> {
    if rel_path.trim().is_empty() || rel_path.contains('\\') {
        return Err(MediaError::Jail(format!(
            "некорректный относительный путь медиафайла: {rel_path}"
        )));
    }
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(MediaError::Jail(format!(
            "ожидался относительный путь медиафайла: {rel_path}"
        )));
    }
    for component in rel.components() {
        match component {
            Component::Normal(_) => {}
            _ => {
                return Err(MediaError::Jail(format!(
                    "небезопасный компонент пути медиафайла: {rel_path}"
                )));
            }
        }
    }
    Ok(media_root.join(rel))
}

/// Returns `true` when the asset file exists on disk with the recorded byte length.
pub fn asset_file_valid(media_root: &Path, asset: &MediaAsset) -> bool {
    let Ok(path) = resolve_asset_path(media_root, asset) else {
        return false;
    };
    fs::metadata(path)
        .map(|meta| meta.is_file() && meta.len() == asset.bytes)
        .unwrap_or(false)
}

pub(crate) fn asset_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MediaAsset> {
    let kind_raw: String = row.get(1)?;
    let kind = kind_raw.parse::<MediaKind>().map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let bytes: i64 = row.get(5)?;
    let width: Option<i64> = row.get(6)?;
    let height: Option<i64> = row.get(7)?;
    let duration_ms: Option<i64> = row.get(8)?;
    Ok(MediaAsset {
        id: row.get(0)?,
        kind,
        sha256: row.get(2)?,
        relative_path: row.get(3)?,
        mime: row.get(4)?,
        bytes: bytes.max(0) as u64,
        width: width.and_then(|v| u32::try_from(v.max(0)).ok()),
        height: height.and_then(|v| u32::try_from(v.max(0)).ok()),
        duration_ms: duration_ms.map(|v| v.max(0) as u64),
        created_at: row.get(9)?,
    })
}

fn write_atomic_file(media_root: &Path, rel_path: &str, bytes: &[u8]) -> Result<PathBuf, MediaError> {
    let target = resolve_relative_media_path(media_root, rel_path)?;
    let parent = target.parent().ok_or_else(|| {
        MediaError::Io("не удалось определить родительскую папку медиафайла".to_owned())
    })?;
    fs::create_dir_all(parent)?;

    let seq = PART_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| MediaError::Io("некорректное имя медиафайла".to_owned()))?;
    let part_path = parent.join(format!("{file_name}.part-{}-{seq}", std::process::id()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = File::create(&part_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&part_path);
        return Err(MediaError::Io(err.to_string()));
    }

    match fs::rename(&part_path, &target) {
        Ok(()) => Ok(target),
        Err(err) => {
            if let Ok(meta) = fs::metadata(&target)
                && meta.is_file()
                && meta.len() == bytes.len() as u64
            {
                let _ = fs::remove_file(&part_path);
                return Ok(target);
            }
            let _ = fs::remove_file(&part_path);
            Err(MediaError::Io(err.to_string()))
        }
    }
}
