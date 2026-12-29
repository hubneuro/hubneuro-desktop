use std::fs;
use std::path::Path;

use rusqlite::{OptionalExtension, params};

use crate::security::{digest_bytes, digest_to_hex};
use crate::storage::Storage;

use super::assets::{asset_from_row, resolve_asset_path};
use super::storyboard::{MAX_STORYBOARD_SCENES, NewMediaScene};
use super::types::{
    AppliedScene, AspectRatio, Attachment, MediaAsset, MediaError, MediaJob, MediaJobState,
    MediaKind, MediaProject, MediaProjectBundle, MediaScene, ScenePatch, SceneRev, Slot,
    VoicePreset,
};

/// Creates a storyboard project and its ordered scenes in one SQLite transaction.
pub fn create_storyboard_project(
    storage: &Storage,
    title: &str,
    aspect: AspectRatio,
    fps: u32,
    scenes: &[NewMediaScene],
    now_secs: i64,
) -> Result<MediaProjectBundle, MediaError> {
    let clean_title = title.trim();
    if clean_title.is_empty() {
        return Err(MediaError::InvalidInput(
            "название ролика не может быть пустым".to_owned(),
        ));
    }
    if scenes.is_empty() || scenes.len() > MAX_STORYBOARD_SCENES {
        return Err(MediaError::InvalidInput(format!(
            "количество сцен должно быть от 1 до {MAX_STORYBOARD_SCENES}"
        )));
    }
    let clean_fps = fps.clamp(15, 60);
    let render_spec = serde_json::json!({
        "aspect": aspect.as_str(),
        "width": aspect.dimensions().0,
        "height": aspect.dimensions().1,
        "fps": clean_fps,
        "transition": "fade",
        "transition_ms": 400
    })
    .to_string();

    let tx = storage
        .conn()
        .unchecked_transaction()
        .map_err(|err| MediaError::Storage(err.to_string()))?;

    tx.execute(
        "INSERT INTO media_projects (title, aspect, fps, render_spec_json, revision, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5)",
        params![clean_title, aspect.as_str(), i64::from(clean_fps), render_spec, now_secs],
    )
    .map_err(|err| MediaError::Storage(err.to_string()))?;
    let project_id = tx.last_insert_rowid();

    let mut inserted_scenes = Vec::with_capacity(scenes.len());
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO media_scenes
                    (project_id, position, prompt, narration, voice, image_asset_id, audio_asset_id, duration_ms, revision)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, ?6, 1)",
            )
            .map_err(|err| MediaError::Storage(err.to_string()))?;
        for (idx, scene) in scenes.iter().enumerate() {
            let duration_ms = scene.duration_ms.clamp(1_000, 60_000);
            stmt.execute(params![
                project_id,
                idx as i64,
                scene.prompt.trim(),
                scene.narration.trim(),
                scene.voice.as_api_str(),
                duration_ms as i64,
            ])
            .map_err(|err| MediaError::Storage(err.to_string()))?;
            inserted_scenes.push(MediaScene {
                id: tx.last_insert_rowid(),
                project_id,
                position: idx as u32,
                prompt: scene.prompt.trim().to_owned(),
                narration: scene.narration.trim().to_owned(),
                voice: scene.voice,
                image_asset_id: None,
                audio_asset_id: None,
                duration_ms,
                revision: 1,
            });
        }
    }
    tx.commit()
        .map_err(|err| MediaError::Storage(err.to_string()))?;

    Ok(MediaProjectBundle {
        project: MediaProject {
            id: project_id,
            title: clean_title.to_owned(),
            aspect,
            fps: clean_fps,
            render_spec_json: render_spec,
            revision: 1,
            created_at: now_secs,
            updated_at: now_secs,
        },
        scenes: inserted_scenes,
    })
}

pub fn list_projects(storage: &Storage) -> Result<Vec<MediaProject>, MediaError> {
    let mut stmt = storage
        .conn()
        .prepare(
            "SELECT id, title, aspect, fps, render_spec_json, revision, created_at, updated_at
             FROM media_projects ORDER BY updated_at DESC, id DESC",
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let rows = stmt
        .query_map([], project_from_row)
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let mut projects = Vec::new();
    for row in rows {
        projects.push(row.map_err(|err| MediaError::Storage(err.to_string()))?);
    }
    Ok(projects)
}

pub fn get_project_with_scenes(
    storage: &Storage,
    project_id: i64,
) -> Result<Option<MediaProjectBundle>, MediaError> {
    let project = storage
        .conn()
        .query_row(
            "SELECT id, title, aspect, fps, render_spec_json, revision, created_at, updated_at
             FROM media_projects WHERE id = ?1",
            params![project_id],
            project_from_row,
        )
        .optional()
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let Some(project) = project else {
        return Ok(None);
    };

    let mut stmt = storage
        .conn()
        .prepare(
            "SELECT id, project_id, position, prompt, narration, voice, image_asset_id, audio_asset_id, duration_ms, revision
             FROM media_scenes WHERE project_id = ?1 ORDER BY position ASC, id ASC",
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let rows = stmt
        .query_map(params![project_id], scene_from_row)
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let mut scenes = Vec::new();
    for row in rows {
        scenes.push(row.map_err(|err| MediaError::Storage(err.to_string()))?);
    }
    Ok(Some(MediaProjectBundle { project, scenes }))
}

pub fn get_scene(storage: &Storage, scene_id: i64) -> Result<Option<MediaScene>, MediaError> {
    storage
        .conn()
        .query_row(
            "SELECT id, project_id, position, prompt, narration, voice, image_asset_id, audio_asset_id, duration_ms, revision
             FROM media_scenes WHERE id = ?1",
            params![scene_id],
            scene_from_row,
        )
        .optional()
        .map_err(|err| MediaError::Storage(err.to_string()))
}

pub fn update_scene(
    storage: &Storage,
    scene_id: i64,
    prompt: &str,
    narration: &str,
    voice: VoicePreset,
    duration_ms: u64,
    now_secs: i64,
) -> Result<MediaScene, MediaError> {
    let duration_ms = duration_ms.clamp(1_000, 60_000);
    let tx = storage
        .conn()
        .unchecked_transaction()
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let changed = tx
        .execute(
            "UPDATE media_scenes
             SET prompt = ?1, narration = ?2, voice = ?3, duration_ms = ?4, revision = revision + 1
             WHERE id = ?5",
            params![
                prompt.trim(),
                narration.trim(),
                voice.as_api_str(),
                duration_ms as i64,
                scene_id
            ],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    if changed == 0 {
        return Err(MediaError::InvalidInput(format!(
            "сцена #{scene_id} не найдена"
        )));
    }
    let scene = tx
        .query_row(
            "SELECT id, project_id, position, prompt, narration, voice, image_asset_id, audio_asset_id, duration_ms, revision
             FROM media_scenes WHERE id = ?1",
            params![scene_id],
            scene_from_row,
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    tx.execute(
        "UPDATE media_projects SET revision = revision + 1, updated_at = ?1 WHERE id = ?2",
        params![now_secs, scene.project_id],
    )
    .map_err(|err| MediaError::Storage(err.to_string()))?;
    tx.commit()
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    Ok(scene)
}

pub fn set_scene_image(
    storage: &Storage,
    scene_id: i64,
    asset_id: i64,
    now_secs: i64,
) -> Result<(), MediaError> {
    let tx = storage
        .conn()
        .unchecked_transaction()
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let project_id: i64 = tx
        .query_row(
            "SELECT project_id FROM media_scenes WHERE id = ?1",
            params![scene_id],
            |row| row.get(0),
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    tx.execute(
        "UPDATE media_scenes SET image_asset_id = ?1, revision = revision + 1 WHERE id = ?2",
        params![asset_id, scene_id],
    )
    .map_err(|err| MediaError::Storage(err.to_string()))?;
    tx.execute(
        "UPDATE media_projects SET updated_at = ?1 WHERE id = ?2",
        params![now_secs, project_id],
    )
    .map_err(|err| MediaError::Storage(err.to_string()))?;
    tx.commit()
        .map_err(|err| MediaError::Storage(err.to_string()))
}

pub fn set_scene_audio(
    storage: &Storage,
    scene_id: i64,
    asset_id: i64,
    duration_ms: Option<u64>,
    now_secs: i64,
) -> Result<(), MediaError> {
    let tx = storage
        .conn()
        .unchecked_transaction()
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let project_id: i64 = tx
        .query_row(
            "SELECT project_id FROM media_scenes WHERE id = ?1",
            params![scene_id],
            |row| row.get(0),
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    if let Some(ms) = duration_ms {
        tx.execute(
            "UPDATE media_scenes SET audio_asset_id = ?1, duration_ms = ?2, revision = revision + 1 WHERE id = ?3",
            params![asset_id, ms.clamp(1_000, 60_000) as i64, scene_id],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    } else {
        tx.execute(
            "UPDATE media_scenes SET audio_asset_id = ?1, revision = revision + 1 WHERE id = ?2",
            params![asset_id, scene_id],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    }
    tx.execute(
        "UPDATE media_projects SET updated_at = ?1 WHERE id = ?2",
        params![now_secs, project_id],
    )
    .map_err(|err| MediaError::Storage(err.to_string()))?;
    tx.commit()
        .map_err(|err| MediaError::Storage(err.to_string()))
}

/// Clears `image_asset_id` on one scene only, preserving its audio and all other scenes.
/// Also cancels project assembly jobs so the final video will be rebuilt with the new image.
pub fn invalidate_scene_image(
    storage: &Storage,
    scene_id: i64,
    now_secs: i64,
) -> Result<MediaScene, MediaError> {
    invalidate_scene_slot(storage, scene_id, MediaKind::Image, now_secs)
}

/// Clears `audio_asset_id` on one scene only, preserving its image and all other scenes.
pub fn invalidate_scene_audio(
    storage: &Storage,
    scene_id: i64,
    now_secs: i64,
) -> Result<MediaScene, MediaError> {
    invalidate_scene_slot(storage, scene_id, MediaKind::Speech, now_secs)
}

fn invalidate_scene_slot(
    storage: &Storage,
    scene_id: i64,
    kind: MediaKind,
    now_secs: i64,
) -> Result<MediaScene, MediaError> {
    let tx = storage
        .conn()
        .unchecked_transaction()
        .map_err(|err| MediaError::Storage(err.to_string()))?;

    let sql = match kind {
        MediaKind::Image => {
            "UPDATE media_scenes SET image_asset_id = NULL, revision = revision + 1 WHERE id = ?1"
        }
        MediaKind::Speech => {
            "UPDATE media_scenes SET audio_asset_id = NULL, revision = revision + 1 WHERE id = ?1"
        }
        _ => {
            return Err(MediaError::InvalidInput(
                "сбрасывать можно только изображение или озвучку сцены".to_owned(),
            ));
        }
    };
    let changed = tx
        .execute(sql, params![scene_id])
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    if changed == 0 {
        return Err(MediaError::InvalidInput(format!(
            "сцена #{scene_id} не найдена"
        )));
    }
    let scene = tx
        .query_row(
            "SELECT id, project_id, position, prompt, narration, voice, image_asset_id, audio_asset_id, duration_ms, revision
             FROM media_scenes WHERE id = ?1",
            params![scene_id],
            scene_from_row,
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;

    tx.execute(
        "UPDATE media_jobs SET state = 'cancelled', updated_at = ?1
         WHERE scene_id = ?2 AND kind = ?3 AND state != 'cancelled'",
        params![now_secs, scene_id, kind.as_str()],
    )
    .map_err(|err| MediaError::Storage(err.to_string()))?;

    tx.execute(
        "UPDATE media_jobs SET state = 'cancelled', updated_at = ?1
         WHERE project_id = ?2 AND kind = 'video' AND state != 'cancelled'",
        params![now_secs, scene.project_id],
    )
    .map_err(|err| MediaError::Storage(err.to_string()))?;

    tx.execute(
        "UPDATE media_projects SET revision = revision + 1, updated_at = ?1 WHERE id = ?2",
        params![now_secs, scene.project_id],
    )
    .map_err(|err| MediaError::Storage(err.to_string()))?;

    tx.commit()
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    Ok(scene)
}

/// Atomically updates a scene only if `(project_id, project_rev, scene_id, scene_rev)` match `at`.
/// No-op patches preserve both revisions; changed prompts clear `image_asset_id`, and changed
/// narration or voice clear `audio_asset_id` without deleting underlying rows in `media_assets`.
pub fn save_scene_cas(
    storage: &Storage,
    at: SceneRev,
    patch: &ScenePatch,
    now_secs: i64,
) -> Result<AppliedScene, MediaError> {
    let clean_prompt = patch.prompt.trim();
    let clean_narration = patch.narration.trim();
    let clean_duration = patch.duration_ms.clamp(1_000, 60_000);

    let tx = storage
        .conn()
        .unchecked_transaction()
        .map_err(|err| MediaError::Storage(err.to_string()))?;

    let project_rev: i64 = tx
        .query_row(
            "SELECT revision FROM media_projects WHERE id = ?1",
            params![at.project],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| MediaError::Storage(err.to_string()))?
        .ok_or_else(|| MediaError::Conflict("проект не найден".to_owned()))?;
    if project_rev != i64::from(at.project_rev) {
        return Err(MediaError::Conflict(
            "проект уже изменился — обновите страницу и повторите сохранение".to_owned(),
        ));
    }

    let current = tx
        .query_row(
            "SELECT id, project_id, position, prompt, narration, voice, image_asset_id, audio_asset_id, duration_ms, revision
             FROM media_scenes WHERE id = ?1 AND project_id = ?2",
            params![at.scene, at.project],
            scene_from_row,
        )
        .optional()
        .map_err(|err| MediaError::Storage(err.to_string()))?
        .ok_or_else(|| MediaError::Conflict("сцена не найдена в текущем проекте".to_owned()))?;
    if current.revision != at.scene_rev {
        return Err(MediaError::Conflict(
            "сцена уже изменилась — обновите проект перед сохранением".to_owned(),
        ));
    }

    if current.prompt == clean_prompt
        && current.narration == clean_narration
        && current.voice == patch.voice
        && current.duration_ms == clean_duration
    {
        return Ok(AppliedScene {
            scene: current,
            rev: at,
        });
    }

    let new_scene_rev = at
        .scene_rev
        .checked_add(1)
        .ok_or_else(|| MediaError::Storage("переполнение версии сцены".to_owned()))?;
    let new_project_rev = at
        .project_rev
        .checked_add(1)
        .ok_or_else(|| MediaError::Storage("переполнение версии проекта".to_owned()))?;

    let clear_image = current.prompt != clean_prompt;
    let clear_audio = current.narration != clean_narration || current.voice != patch.voice;
    let next_image_id = if clear_image {
        None
    } else {
        current.image_asset_id
    };
    let next_audio_id = if clear_audio {
        None
    } else {
        current.audio_asset_id
    };

    let scene_changed = tx
        .execute(
            "UPDATE media_scenes
             SET prompt = ?1, narration = ?2, voice = ?3, duration_ms = ?4,
                 image_asset_id = ?5, audio_asset_id = ?6, revision = ?7
             WHERE id = ?8 AND project_id = ?9 AND revision = ?10",
            params![
                clean_prompt,
                clean_narration,
                patch.voice.as_api_str(),
                clean_duration as i64,
                next_image_id,
                next_audio_id,
                i64::from(new_scene_rev),
                at.scene,
                at.project,
                i64::from(at.scene_rev),
            ],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    if scene_changed != 1 {
        return Err(MediaError::Conflict(
            "конфликт версии сцены при сохранении".to_owned(),
        ));
    }

    let proj_changed = tx
        .execute(
            "UPDATE media_projects SET revision = ?1, updated_at = ?2 WHERE id = ?3 AND revision = ?4",
            params![
                i64::from(new_project_rev),
                now_secs,
                at.project,
                i64::from(at.project_rev),
            ],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    if proj_changed != 1 {
        return Err(MediaError::Conflict(
            "конфликт версии проекта при сохранении".to_owned(),
        ));
    }

    if clear_image {
        tx.execute(
            "UPDATE media_jobs SET state = 'cancelled', updated_at = ?1
             WHERE scene_id = ?2 AND kind = 'image' AND state != 'cancelled'",
            params![now_secs, at.scene],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    }
    if clear_audio {
        tx.execute(
            "UPDATE media_jobs SET state = 'cancelled', updated_at = ?1
             WHERE scene_id = ?2 AND kind = 'speech' AND state != 'cancelled'",
            params![now_secs, at.scene],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    }
    tx.execute(
        "UPDATE media_jobs SET state = 'cancelled', updated_at = ?1
         WHERE project_id = ?2 AND kind IN ('video', 'subtitle') AND state != 'cancelled'",
        params![now_secs, at.project],
    )
    .map_err(|err| MediaError::Storage(err.to_string()))?;

    let updated = tx
        .query_row(
            "SELECT id, project_id, position, prompt, narration, voice, image_asset_id, audio_asset_id, duration_ms, revision
             FROM media_scenes WHERE id = ?1 AND project_id = ?2",
            params![at.scene, at.project],
            scene_from_row,
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    tx.commit()
        .map_err(|err| MediaError::Storage(err.to_string()))?;

    Ok(AppliedScene {
        scene: updated,
        rev: SceneRev {
            project: at.project,
            project_rev: new_project_rev,
            scene: at.scene,
            scene_rev: new_scene_rev,
        },
    })
}

/// Binds a verified asset file to one scene slot with optimistic CAS on both scene and project.
/// Never overwrites `scene.duration_ms` silently; stale revisions return `Attachment::StoredOnly`
/// keeping the persisted asset available in the library.
pub fn bind_asset_cas(
    storage: &Storage,
    media_root: &Path,
    at: SceneRev,
    slot: Slot,
    asset: &MediaAsset,
    now_secs: i64,
) -> Attachment {
    if asset.kind != slot.as_kind() {
        return Attachment::StoredOnly {
            asset_id: asset.id,
            cause: MediaError::InvalidInput(format!(
                "неверный тип файла для слота «{}»",
                slot.label_ru()
            )),
        };
    }
    let resolved = match resolve_asset_path(media_root, asset) {
        Ok(p) => p,
        Err(cause) => {
            return Attachment::StoredOnly {
                asset_id: asset.id,
                cause,
            };
        }
    };
    let bytes = match fs::read(&resolved) {
        Ok(b) => b,
        Err(err) => {
            return Attachment::StoredOnly {
                asset_id: asset.id,
                cause: MediaError::Io(err.to_string()),
            };
        }
    };
    if bytes.len() as u64 != asset.bytes || digest_to_hex(&digest_bytes(&bytes)) != asset.sha256 {
        return Attachment::StoredOnly {
            asset_id: asset.id,
            cause: MediaError::InvalidInput(
                "контрольная сумма файла не совпадает — привязка отменена".to_owned(),
            ),
        };
    }

    let result = (|| -> Result<AppliedScene, MediaError> {
        let tx = storage
            .conn()
            .unchecked_transaction()
            .map_err(|err| MediaError::Storage(err.to_string()))?;
        let project_rev: i64 = tx
            .query_row(
                "SELECT revision FROM media_projects WHERE id = ?1",
                params![at.project],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| MediaError::Storage(err.to_string()))?
            .ok_or_else(|| MediaError::Conflict("проект не найден".to_owned()))?;
        if project_rev != i64::from(at.project_rev) {
            return Err(MediaError::Conflict(
                "проект изменился во время генерации — файл сохранён в библиотеке".to_owned(),
            ));
        }
        let new_scene_rev = at
            .scene_rev
            .checked_add(1)
            .ok_or_else(|| MediaError::Storage("переполнение версии сцены".to_owned()))?;
        let new_project_rev = at
            .project_rev
            .checked_add(1)
            .ok_or_else(|| MediaError::Storage("переполнение версии проекта".to_owned()))?;

        let sql = match slot {
            Slot::Image => {
                "UPDATE media_scenes SET image_asset_id = ?1, revision = ?2
                 WHERE id = ?3 AND project_id = ?4 AND revision = ?5"
            }
            Slot::Speech => {
                "UPDATE media_scenes SET audio_asset_id = ?1, revision = ?2
                 WHERE id = ?3 AND project_id = ?4 AND revision = ?5"
            }
        };
        let scene_changed = tx
            .execute(
                sql,
                params![
                    asset.id,
                    i64::from(new_scene_rev),
                    at.scene,
                    at.project,
                    i64::from(at.scene_rev),
                ],
            )
            .map_err(|err| MediaError::Storage(err.to_string()))?;
        if scene_changed != 1 {
            return Err(MediaError::Conflict(
                "сцена изменилась во время генерации — файл сохранён в библиотеке".to_owned(),
            ));
        }
        let proj_changed = tx
            .execute(
                "UPDATE media_projects SET revision = ?1, updated_at = ?2 WHERE id = ?3 AND revision = ?4",
                params![
                    i64::from(new_project_rev),
                    now_secs,
                    at.project,
                    i64::from(at.project_rev),
                ],
            )
            .map_err(|err| MediaError::Storage(err.to_string()))?;
        if proj_changed != 1 {
            return Err(MediaError::Conflict(
                "проект изменился во время генерации — файл сохранён в библиотеке".to_owned(),
            ));
        }
        tx.execute(
            "UPDATE media_jobs SET state = 'cancelled', updated_at = ?1
             WHERE project_id = ?2 AND kind IN ('video', 'subtitle') AND state != 'cancelled'",
            params![now_secs, at.project],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;

        let scene = tx
            .query_row(
                "SELECT id, project_id, position, prompt, narration, voice, image_asset_id, audio_asset_id, duration_ms, revision
                 FROM media_scenes WHERE id = ?1 AND project_id = ?2",
                params![at.scene, at.project],
                scene_from_row,
            )
            .map_err(|err| MediaError::Storage(err.to_string()))?;
        tx.commit()
            .map_err(|err| MediaError::Storage(err.to_string()))?;

        Ok(AppliedScene {
            scene,
            rev: SceneRev {
                project: at.project,
                project_rev: new_project_rev,
                scene: at.scene,
                scene_rev: new_scene_rev,
            },
        })
    })();

    match result {
        Ok(applied) => Attachment::Attached(applied),
        Err(cause) => Attachment::StoredOnly {
            asset_id: asset.id,
            cause,
        },
    }
}

/// Persists measured duration onto an existing `media_assets` row (lazy backfill for legacy nulls).
pub fn update_asset_duration(
    storage: &Storage,
    asset_id: i64,
    duration_ms: u64,
) -> Result<(), MediaError> {
    let changed = storage
        .conn()
        .execute(
            "UPDATE media_assets SET duration_ms = ?1 WHERE id = ?2",
            params![duration_ms.min(i64::MAX as u64) as i64, asset_id],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    if changed != 1 {
        return Err(MediaError::Storage(format!(
            "медиафайл #{asset_id} не найден для обновления длительности"
        )));
    }
    Ok(())
}

/// Detects an unresolved `uncertain` or `running` job for the same scope/input so paid retries
/// are never launched automatically on refresh or resume.
pub fn find_unresolved_job_by_scope(
    storage: &Storage,
    project_id: Option<i64>,
    scene_id: Option<i64>,
    kind: MediaKind,
    input_hash: &str,
) -> Result<Option<MediaJob>, MediaError> {
    storage
        .conn()
        .query_row(
            "SELECT id, project_id, scene_id, kind, state, input_json, input_hash, output_asset_id,
                    attempts, next_run_at, lease_until, error_code, created_at, updated_at
             FROM media_jobs
             WHERE project_id IS ?1 AND scene_id IS ?2 AND kind = ?3 AND input_hash = ?4
               AND state IN ('uncertain', 'running')
             ORDER BY id DESC LIMIT 1",
            params![project_id, scene_id, kind.as_str(), input_hash],
            job_from_row,
        )
        .optional()
        .map_err(|err| MediaError::Storage(err.to_string()))
}

pub fn get_asset(storage: &Storage, asset_id: i64) -> Result<Option<MediaAsset>, MediaError> {
    storage
        .conn()
        .query_row(
            "SELECT id, kind, sha256, relative_path, mime, bytes, width, height, duration_ms, created_at
             FROM media_assets WHERE id = ?1",
            params![asset_id],
            asset_from_row,
        )
        .optional()
        .map_err(|err| MediaError::Storage(err.to_string()))
}

pub fn list_recent_assets(
    storage: &Storage,
    kind: Option<MediaKind>,
    limit: usize,
) -> Result<Vec<MediaAsset>, MediaError> {
    let lim = limit.clamp(1, 500) as i64;
    let mut assets = Vec::new();
    match kind {
        Some(k) => {
            let mut stmt = storage
                .conn()
                .prepare(
                    "SELECT id, kind, sha256, relative_path, mime, bytes, width, height, duration_ms, created_at
                     FROM media_assets WHERE kind = ?1
                     ORDER BY created_at DESC, id DESC LIMIT ?2",
                )
                .map_err(|err| MediaError::Storage(err.to_string()))?;
            let rows = stmt
                .query_map(params![k.as_str(), lim], asset_from_row)
                .map_err(|err| MediaError::Storage(err.to_string()))?;
            for row in rows {
                assets.push(row.map_err(|err| MediaError::Storage(err.to_string()))?);
            }
        }
        None => {
            let mut stmt = storage
                .conn()
                .prepare(
                    "SELECT id, kind, sha256, relative_path, mime, bytes, width, height, duration_ms, created_at
                     FROM media_assets ORDER BY created_at DESC, id DESC LIMIT ?1",
                )
                .map_err(|err| MediaError::Storage(err.to_string()))?;
            let rows = stmt
                .query_map(params![lim], asset_from_row)
                .map_err(|err| MediaError::Storage(err.to_string()))?;
            for row in rows {
                assets.push(row.map_err(|err| MediaError::Storage(err.to_string()))?);
            }
        }
    }
    Ok(assets)
}

pub fn create_job(
    storage: &Storage,
    project_id: Option<i64>,
    scene_id: Option<i64>,
    kind: MediaKind,
    input_json: &str,
    input_hash: &str,
    now_secs: i64,
) -> Result<MediaJob, MediaError> {
    storage
        .conn()
        .execute(
            "INSERT INTO media_jobs
                (project_id, scene_id, kind, state, input_json, input_hash, output_asset_id,
                 attempts, next_run_at, lease_until, error_code, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, 0, NULL, NULL, NULL, ?7, ?7)",
            params![
                project_id,
                scene_id,
                kind.as_str(),
                MediaJobState::Queued.as_str(),
                input_json,
                input_hash,
                now_secs,
            ],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let id = storage.conn().last_insert_rowid();
    get_job(storage, id)?
        .ok_or_else(|| MediaError::Storage("не удалось перечитать созданную задачу".to_owned()))
}

pub fn add_job_dep(
    storage: &Storage,
    job_id: i64,
    depends_on_job_id: i64,
) -> Result<(), MediaError> {
    storage
        .conn()
        .execute(
            "INSERT OR IGNORE INTO media_job_deps (job_id, depends_on_job_id) VALUES (?1, ?2)",
            params![job_id, depends_on_job_id],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    Ok(())
}

pub fn get_job(storage: &Storage, job_id: i64) -> Result<Option<MediaJob>, MediaError> {
    storage
        .conn()
        .query_row(
            "SELECT id, project_id, scene_id, kind, state, input_json, input_hash, output_asset_id,
                    attempts, next_run_at, lease_until, error_code, created_at, updated_at
             FROM media_jobs WHERE id = ?1",
            params![job_id],
            job_from_row,
        )
        .optional()
        .map_err(|err| MediaError::Storage(err.to_string()))
}

pub fn find_succeeded_job_by_hash(
    storage: &Storage,
    kind: MediaKind,
    input_hash: &str,
) -> Result<Option<MediaJob>, MediaError> {
    storage
        .conn()
        .query_row(
            "SELECT id, project_id, scene_id, kind, state, input_json, input_hash, output_asset_id,
                    attempts, next_run_at, lease_until, error_code, created_at, updated_at
             FROM media_jobs
             WHERE kind = ?1 AND input_hash = ?2 AND state = 'succeeded' AND output_asset_id IS NOT NULL
             ORDER BY id DESC LIMIT 1",
            params![kind.as_str(), input_hash],
            job_from_row,
        )
        .optional()
        .map_err(|err| MediaError::Storage(err.to_string()))
}

pub fn find_reusable_pending_job_by_hash(
    storage: &Storage,
    project_id: Option<i64>,
    scene_id: Option<i64>,
    kind: MediaKind,
    input_hash: &str,
) -> Result<Option<MediaJob>, MediaError> {
    storage
        .conn()
        .query_row(
            "SELECT id, project_id, scene_id, kind, state, input_json, input_hash, output_asset_id,
                    attempts, next_run_at, lease_until, error_code, created_at, updated_at
             FROM media_jobs
             WHERE project_id IS ?1 AND scene_id IS ?2 AND kind = ?3 AND input_hash = ?4
               AND state IN ('planned', 'queued', 'retry_wait', 'blocked_quota')
             ORDER BY id DESC LIMIT 1",
            params![project_id, scene_id, kind.as_str(), input_hash],
            job_from_row,
        )
        .optional()
        .map_err(|err| MediaError::Storage(err.to_string()))
}

pub fn update_job_state(
    storage: &Storage,
    job_id: i64,
    state: MediaJobState,
    output_asset_id: Option<i64>,
    error_code: Option<&str>,
    next_run_at: Option<i64>,
    now_secs: i64,
) -> Result<(), MediaError> {
    storage
        .conn()
        .execute(
            "UPDATE media_jobs
             SET state = ?1,
                 output_asset_id = COALESCE(?2, output_asset_id),
                 error_code = ?3,
                 next_run_at = ?4,
                 updated_at = ?5
             WHERE id = ?6",
            params![
                state.as_str(),
                output_asset_id,
                error_code,
                next_run_at,
                now_secs,
                job_id,
            ],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    Ok(())
}

pub fn increment_job_attempts(
    storage: &Storage,
    job_id: i64,
    now_secs: i64,
) -> Result<u32, MediaError> {
    storage
        .conn()
        .execute(
            "UPDATE media_jobs SET attempts = attempts + 1, updated_at = ?1 WHERE id = ?2",
            params![now_secs, job_id],
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let attempts: i64 = storage
        .conn()
        .query_row(
            "SELECT attempts FROM media_jobs WHERE id = ?1",
            params![job_id],
            |row| row.get(0),
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    Ok(attempts.max(0).min(u32::MAX as i64) as u32)
}

pub fn list_project_jobs(
    storage: &Storage,
    project_id: i64,
) -> Result<Vec<MediaJob>, MediaError> {
    let mut stmt = storage
        .conn()
        .prepare(
            "SELECT id, project_id, scene_id, kind, state, input_json, input_hash, output_asset_id,
                    attempts, next_run_at, lease_until, error_code, created_at, updated_at
             FROM media_jobs WHERE project_id = ?1 ORDER BY id ASC",
        )
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let rows = stmt
        .query_map(params![project_id], job_from_row)
        .map_err(|err| MediaError::Storage(err.to_string()))?;
    let mut jobs = Vec::new();
    for row in rows {
        jobs.push(row.map_err(|err| MediaError::Storage(err.to_string()))?);
    }
    Ok(jobs)
}

fn project_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MediaProject> {
    let aspect_raw: String = row.get(2)?;
    let aspect = aspect_raw.parse::<AspectRatio>().map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let fps: i64 = row.get(3)?;
    let revision: i64 = row.get(5)?;
    Ok(MediaProject {
        id: row.get(0)?,
        title: row.get(1)?,
        aspect,
        fps: fps.max(1).min(u32::MAX as i64) as u32,
        render_spec_json: row.get(4)?,
        revision: revision.max(1).min(u32::MAX as i64) as u32,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

fn scene_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MediaScene> {
    let position: i64 = row.get(2)?;
    let voice_raw: String = row.get(5)?;
    let voice = voice_raw.parse::<VoicePreset>().map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let duration_ms: i64 = row.get(8)?;
    let revision: i64 = row.get(9)?;
    Ok(MediaScene {
        id: row.get(0)?,
        project_id: row.get(1)?,
        position: position.max(0).min(u32::MAX as i64) as u32,
        prompt: row.get(3)?,
        narration: row.get(4)?,
        voice,
        image_asset_id: row.get(6)?,
        audio_asset_id: row.get(7)?,
        duration_ms: duration_ms.max(0) as u64,
        revision: revision.max(1).min(u32::MAX as i64) as u32,
    })
}

fn job_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MediaJob> {
    let kind_raw: String = row.get(3)?;
    let kind = kind_raw.parse::<MediaKind>().map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let state_raw: String = row.get(4)?;
    let state = state_raw.parse::<MediaJobState>().map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let attempts: i64 = row.get(8)?;
    Ok(MediaJob {
        id: row.get(0)?,
        project_id: row.get(1)?,
        scene_id: row.get(2)?,
        kind,
        state,
        input_json: row.get(5)?,
        input_hash: row.get(6)?,
        output_asset_id: row.get(7)?,
        attempts: attempts.max(0).min(u32::MAX as i64) as u32,
        next_run_at: row.get(9)?,
        lease_until: row.get(10)?,
        error_code: row.get(11)?,
        created_at: row.get(12)?,
        updated_at: row.get(13)?,
    })
}
