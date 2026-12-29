use serde::{Deserialize, Serialize};

use super::ffmpeg::{DEFAULT_FPS, SceneTiming, plan_timeline};
use super::types::MediaScene;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrtCue {
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
}

/// Formats milliseconds as an SRT timestamp (`HH:MM:SS,mmm`).
pub fn format_srt_timestamp(ms: u64) -> String {
    let hours = ms / 3_600_000;
    let minutes = (ms % 3_600_000) / 60_000;
    let seconds = (ms % 60_000) / 1_000;
    let millis = ms % 1_000;
    format!("{hours:02}:{minutes:02}:{seconds:02},{millis:03}")
}

/// Renders UTF-8 SubRip (`.srt`) content from timed cues.
pub fn render_srt(cues: &[SrtCue]) -> String {
    let mut out = String::new();
    let mut index = 1usize;
    for cue in cues {
        let text = cue.text.trim();
        if text.is_empty() {
            continue;
        }
        let end_ms = cue.end_ms.max(cue.start_ms.saturating_add(500));
        out.push_str(&format!(
            "{index}\n{} --> {}\n{text}\n\n",
            format_srt_timestamp(cue.start_ms),
            format_srt_timestamp(end_ms),
        ));
        index += 1;
    }
    out
}

/// Builds sequential subtitle cues from ordered storyboard scenes using the
/// unified frame-aligned timeline.
pub fn cues_from_scenes(scenes: &[MediaScene]) -> Vec<SrtCue> {
    match plan_timeline(scenes, DEFAULT_FPS) {
        Ok(timings) => cues_from_scenes_with_timeline(scenes, &timings),
        Err(_) => Vec::new(),
    }
}

/// Builds subtitle cues strictly aligned to precomputed [`SceneTiming`] slots.
pub fn cues_from_scenes_with_timeline(
    scenes: &[MediaScene],
    timings: &[SceneTiming],
) -> Vec<SrtCue> {
    let mut cues = Vec::with_capacity(scenes.len());
    for (scene, timing) in scenes.iter().zip(timings.iter()) {
        let text = scene.narration.trim();
        if !text.is_empty() && timing.duration_ms > 0 {
            cues.push(SrtCue {
                start_ms: timing.start_ms,
                end_ms: timing.start_ms.saturating_add(timing.duration_ms),
                text: text.to_owned(),
            });
        }
    }
    cues
}
