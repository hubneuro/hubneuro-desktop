use serde::{Deserialize, Serialize};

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

/// Builds sequential subtitle cues from ordered storyboard scenes.
pub fn cues_from_scenes(scenes: &[MediaScene]) -> Vec<SrtCue> {
    let mut cues = Vec::with_capacity(scenes.len());
    let mut cursor_ms = 0u64;
    for scene in scenes {
        let duration_ms = scene.duration_ms.max(1_000);
        let text = scene.narration.trim();
        if !text.is_empty() {
            cues.push(SrtCue {
                start_ms: cursor_ms,
                end_ms: cursor_ms.saturating_add(duration_ms),
                text: text.to_owned(),
            });
        }
        cursor_ms = cursor_ms.saturating_add(duration_ms);
    }
    cues
}
