//! Typed state-machine contracts for the Media Studio UI:
//! optimistic scene editor state, `OpKey` staleness isolation, quota view honesty,
//! and pre-spawn `EditFingerprint` verification for local FFmpeg edits.

use std::fs;
use std::path::{Path, PathBuf};

use hubneuro_core::media::{EditOp, MediaError, MediaQuotaSnapshot, PreparedEditCommand, SceneRev, Slot};
use hubneuro_core::{Digest, WorkspaceJail, digest_bytes};

/// Active editor binding for the Storyboard scene form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Editor {
    Draft { id: u64, scene: u64 },
    Loading(i64),
    Saved(SceneRev),
}

impl Default for Editor {
    fn default() -> Self {
        Self::Draft { id: 1, scene: 1 }
    }
}

/// Logical operation category tracked by [`OpKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    Load,
    Improve,
    Generate,
    Replace(Slot),
    Export,
    Render,
    Edit,
}

/// Correlation token isolating async Media Studio completions across project/scene/origin switches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpKey {
    pub seq: u64,
    pub epoch: u64,
    pub work: Work,
    pub scene: Option<SceneRev>,
    pub project: Option<(i64, u32)>,
    pub recipient: Digest,
    pub input: Digest,
}

/// Honest representation of Studio quota availability (never defaults to full daily limit when unknown).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum QuotaView {
    #[default]
    Loading,
    Estimate(MediaQuotaSnapshot),
    Unknown,
}

/// Full immutable fingerprint captured when a user previews a local FFmpeg edit command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditFingerprint {
    pub root: PathBuf,
    pub sources: Vec<(PathBuf, Digest)>,
    pub op: EditOp,
    pub staged: Vec<(PathBuf, Digest)>,
    pub args: Vec<String>,
    pub output: PathBuf,
    pub executable: (PathBuf, Digest),
    pub epoch: u64,
}

/// Previewed FFmpeg edit plan bound to its exact [`EditFingerprint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedEdit {
    pub stamp: EditFingerprint,
    pub plan: PreparedEditCommand,
}

/// Pending navigation action paused behind an unsaved saved-scene prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingStudioNav {
    SelectScene(usize),
    SelectProject(i64),
}

/// Returns `true` strictly when an async completion belongs to the current epoch, active operation,
/// and active project (when project-scoped).
pub fn op_key_is_current(
    completed: &OpKey,
    current_epoch: u64,
    expected_seq: Option<u64>,
    active_project_id: Option<i64>,
) -> bool {
    if completed.epoch != current_epoch {
        return false;
    }
    if let Some(seq) = expected_seq
        && completed.seq != seq
    {
        return false;
    }
    match (completed.work, completed.project, active_project_id) {
        (Work::Load, _, _) => true,
        (Work::Generate | Work::Replace(_) | Work::Export | Work::Render, Some((pid, _)), Some(active)) => {
            pid == active
        }
        (Work::Generate | Work::Replace(_) | Work::Export | Work::Render, Some(_), None) => false,
        _ => true,
    }
}

/// Computes the exact byte-level fingerprint of a prepared local edit command.
pub fn compute_edit_fingerprint(
    jail: &WorkspaceJail,
    input_path: &str,
    op: &EditOp,
    prepared: &PreparedEditCommand,
    ffmpeg_path: &Path,
    epoch: u64,
) -> Result<EditFingerprint, MediaError> {
    let root = fs::canonicalize(jail.root()).unwrap_or_else(|_| jail.root().to_path_buf());
    let mut sources = Vec::new();
    let main_src = jail.resolve(input_path)?;
    let main_bytes = fs::read(&main_src).map_err(|err| MediaError::Io(err.to_string()))?;
    sources.push((
        fs::canonicalize(&main_src).unwrap_or(main_src),
        digest_bytes(&main_bytes),
    ));

    match op {
        EditOp::ReplaceAudio { audio_path } => {
            let extra = jail.resolve(audio_path)?;
            let bytes = fs::read(&extra).map_err(|err| MediaError::Io(err.to_string()))?;
            sources.push((
                fs::canonicalize(&extra).unwrap_or(extra),
                digest_bytes(&bytes),
            ));
        }
        EditOp::BurnSubtitles { srt_path } => {
            let extra = jail.resolve(srt_path)?;
            let bytes = fs::read(&extra).map_err(|err| MediaError::Io(err.to_string()))?;
            sources.push((
                fs::canonicalize(&extra).unwrap_or(extra),
                digest_bytes(&bytes),
            ));
        }
        EditOp::Trim { .. } | EditOp::Crop { .. } | EditOp::Compress { .. } => {}
    }
    sources.sort_by(|a, b| a.0.cmp(&b.0));

    let mut staged = Vec::new();
    if let Ok(entries) = fs::read_dir(&prepared.staging_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                let bytes = fs::read(&p).map_err(|err| MediaError::Io(err.to_string()))?;
                staged.push((p, digest_bytes(&bytes)));
            }
        }
    }
    staged.sort_by(|a, b| a.0.cmp(&b.0));

    let exe_bytes = fs::read(ffmpeg_path).map_err(|err| MediaError::Io(err.to_string()))?;
    let exe_canon = fs::canonicalize(ffmpeg_path).unwrap_or_else(|_| ffmpeg_path.to_path_buf());

    Ok(EditFingerprint {
        root,
        sources,
        op: op.clone(),
        staged,
        args: prepared.args.clone(),
        output: prepared.output_path.clone(),
        executable: (exe_canon, digest_bytes(&exe_bytes)),
        epoch,
    })
}

/// Validates and consumes a previewed [`CheckedEdit`] against a fresh [`EditFingerprint`].
/// Any mismatch in root, inputs, staged files, args, output path, executable, or epoch rejects
/// execution with zero FFmpeg spawns.
pub fn consume_edit(
    plan: CheckedEdit,
    fresh: &EditFingerprint,
) -> Result<PreparedEditCommand, MediaError> {
    if &plan.stamp != fresh {
        return Err(MediaError::Conflict(
            "параметры или файлы изменились после проверки — нажмите «Проверить план монтажа» заново"
                .to_owned(),
        ));
    }
    if fresh.sources.iter().any(|(src, _)| src == &fresh.output) {
        return Err(MediaError::InvalidInput(
            "нельзя перезаписывать исходный файл — выберите другое имя выхода".to_owned(),
        ));
    }
    if fresh.output.exists() {
        return Err(MediaError::Conflict(
            "выходной файл уже появился на диске — проверьте план монтажа заново".to_owned(),
        ));
    }
    Ok(plan.plan)
}

/// Computes a slice of projects for the requested 0-based page without hiding projects past index 5.
pub fn paginate_projects<T>(items: &[T], page: usize, per_page: usize) -> (&[T], usize, usize) {
    let per = per_page.max(1);
    let total_pages = items.len().div_ceil(per).max(1);
    let clamped_page = page.min(total_pages - 1);
    let start = clamped_page * per;
    let end = (start + per).min(items.len());
    (&items[start..end], clamped_page, total_pages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubneuro_core::media::AspectRatio;

    fn sample_checked(output: PathBuf) -> CheckedEdit {
        let stamp = EditFingerprint {
            root: PathBuf::from("/tmp/ws"),
            sources: vec![(PathBuf::from("/tmp/ws/in.mp4"), digest_bytes(b"video-v1"))],
            op: EditOp::Trim {
                start_ms: 0,
                end_ms: 2_000,
            },
            staged: vec![(PathBuf::from("/tmp/stage/input.mp4"), digest_bytes(b"video-v1"))],
            args: vec!["-i".to_owned(), "input.mp4".to_owned()],
            output: output.clone(),
            executable: (PathBuf::from("/usr/bin/ffmpeg"), digest_bytes(b"ffmpeg-v1")),
            epoch: 4,
        };
        CheckedEdit {
            stamp,
            plan: PreparedEditCommand {
                staging_dir: PathBuf::from("/tmp/stage"),
                output_path: output,
                output_part_file: "output.part.mp4".to_owned(),
                args: vec!["-i".to_owned(), "input.mp4".to_owned()],
                filtergraph: None,
            },
        }
    }

    #[test]
    fn consume_edit_rejects_any_fingerprint_mismatch() {
        let out = PathBuf::from("/tmp/ws/nonexistent-out-hubneuro-test.mp4");
        let checked = sample_checked(out.clone());
        let ok_fresh = checked.stamp.clone();
        assert!(consume_edit(checked.clone(), &ok_fresh).is_ok());

        let mut changed_src = ok_fresh.clone();
        changed_src.sources[0].1 = digest_bytes(b"video-v2");
        assert!(consume_edit(checked.clone(), &changed_src).is_err());

        let mut changed_arg = ok_fresh.clone();
        changed_arg.args.push("-an".to_owned());
        assert!(consume_edit(checked.clone(), &changed_arg).is_err());

        let mut changed_exe = ok_fresh.clone();
        changed_exe.executable.1 = digest_bytes(b"ffmpeg-v2");
        assert!(consume_edit(checked.clone(), &changed_exe).is_err());

        let mut changed_epoch = ok_fresh.clone();
        changed_epoch.epoch = 5;
        assert!(consume_edit(checked.clone(), &changed_epoch).is_err());

        let mut changed_op = ok_fresh;
        changed_op.op = EditOp::Crop {
            aspect: AspectRatio::Landscape16x9,
        };
        assert!(consume_edit(checked, &changed_op).is_err());
    }

    #[test]
    fn op_key_filters_stale_completions_from_previous_project_or_epoch() {
        let key_a = OpKey {
            seq: 5,
            epoch: 2,
            work: Work::Generate,
            scene: None,
            project: Some((10, 1)),
            recipient: digest_bytes(b"https://a"),
            input: digest_bytes(b"in"),
        };
        assert!(op_key_is_current(&key_a, 2, Some(5), Some(10)));
        assert!(!op_key_is_current(&key_a, 3, Some(5), Some(10)));
        assert!(!op_key_is_current(&key_a, 2, Some(6), Some(10)));
        assert!(!op_key_is_current(&key_a, 2, Some(5), Some(20)));
        assert!(!op_key_is_current(&key_a, 2, Some(5), None));
    }

    #[test]
    fn paginate_projects_reaches_all_seven_items() {
        let items = [1, 2, 3, 4, 5, 6, 7];
        let (p0, idx0, total0) = paginate_projects(&items, 0, 6);
        assert_eq!(p0, &[1, 2, 3, 4, 5, 6]);
        assert_eq!((idx0, total0), (0, 2));
        let (p1, idx1, total1) = paginate_projects(&items, 1, 6);
        assert_eq!(p1, &[7]);
        assert_eq!((idx1, total1), (1, 2));
        let (p_oob, idx_oob, _) = paginate_projects(&items, 99, 6);
        assert_eq!(p_oob, &[7]);
        assert_eq!(idx_oob, 1);
    }
}
