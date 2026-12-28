use serde::{Deserialize, Serialize};

use super::quota::{IMAGE_COOLDOWN_SECS, TTS_WINDOW_SECS};
use super::speech::split_speech_chunks;
use super::types::{MediaQuotaSnapshot, MediaScene, VoicePreset};

pub const DEFAULT_STORYBOARD_SCENES: usize = 3;
pub const MAX_STORYBOARD_SCENES: usize = 5;
pub const DEFAULT_SCENE_DURATION_MS: u64 = 4_000;

/// Draft input for creating one scene in a storyboard project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewMediaScene {
    pub prompt: String,
    pub narration: String,
    pub voice: VoicePreset,
    pub duration_ms: u64,
}

/// Pre-run cost, slot, and wait-time summary shown before starting storyboard generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoryboardEstimate {
    pub total_scenes: usize,
    pub images_needed: u32,
    pub images_remaining_today: u32,
    pub speech_chunks_needed: u32,
    pub speech_remaining_today: u32,
    pub text_credits_cost: u64,
    pub min_wait_secs: u64,
    pub fits_today: bool,
}

/// Computes remaining work for a storyboard, counting only missing/invalidated assets.
pub fn estimate_storyboard(scenes: &[MediaScene], quota: &MediaQuotaSnapshot) -> StoryboardEstimate {
    let mut images_needed = 0u32;
    let mut speech_chunks_needed = 0u32;

    for scene in scenes {
        if scene.image_asset_id.is_none() {
            images_needed = images_needed.saturating_add(1);
        }
        if scene.audio_asset_id.is_none() {
            let chunk_count = split_speech_chunks(&scene.narration).len() as u32;
            speech_chunks_needed = speech_chunks_needed.saturating_add(chunk_count);
        }
    }

    let image_wait_secs = if images_needed == 0 {
        0
    } else {
        let gap_waits = u64::from(images_needed.saturating_sub(1))
            .saturating_mul(IMAGE_COOLDOWN_SECS as u64);
        quota.image_cooldown_remaining_secs.saturating_add(gap_waits)
    };

    let tts_wait_secs = if speech_chunks_needed == 0 {
        0
    } else if speech_chunks_needed > quota.tts_rpm_remaining {
        quota
            .tts_cooldown_remaining_secs
            .max(TTS_WINDOW_SECS as u64)
    } else {
        quota.tts_cooldown_remaining_secs
    };

    let fits_today = images_needed <= quota.images_remaining_today
        && speech_chunks_needed <= quota.speech_remaining_today;

    StoryboardEstimate {
        total_scenes: scenes.len(),
        images_needed,
        images_remaining_today: quota.images_remaining_today,
        speech_chunks_needed,
        speech_remaining_today: quota.speech_remaining_today,
        text_credits_cost: 0,
        min_wait_secs: image_wait_secs.max(tts_wait_secs),
        fits_today,
    }
}

/// Default 3-scene storyboard draft (leaves 2 of 5 daily free images for revisions).
pub fn default_storyboard_scenes() -> Vec<NewMediaScene> {
    vec![
        NewMediaScene {
            prompt: "Минималистичная студийная сцена, мягкий утренний свет, тёплые нейтральные оттенки, чистый фон".to_owned(),
            narration: "Короткий ролик начинается с ясной идеи и первого сильного кадра.".to_owned(),
            voice: VoicePreset::Svetlana,
            duration_ms: DEFAULT_SCENE_DURATION_MS,
        },
        NewMediaScene {
            prompt: "Крупный план аккуратного рабочего стола с ноутбуком и блокнотом, естественный свет, кинематографичная глубина".to_owned(),
            narration: "Покажите главную мысль просто — без лишнего шума и длинных вступлений.".to_owned(),
            voice: VoicePreset::Svetlana,
            duration_ms: DEFAULT_SCENE_DURATION_MS,
        },
        NewMediaScene {
            prompt: "Чистая финальная композиция с мягким градиентом и пространством для акцента, современный стиль".to_owned(),
            narration: "Завершите ролик одним понятным действием для зрителя.".to_owned(),
            voice: VoicePreset::Svetlana,
            duration_ms: DEFAULT_SCENE_DURATION_MS,
        },
    ]
}
