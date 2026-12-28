#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hubneuro_core::media::{
    AspectRatio, Attachment, DEFAULT_FPS, MULTI_CHUNK_SCENE_ERROR_RU, MediaClientConfig,
    MediaError, MediaJobState, MediaKind, MediaQuotaTracker, NewMediaScene, ScenePatch, SceneRev,
    Slot, VoicePreset, bind_asset_cas, create_job, create_storyboard_project,
    cues_from_scenes_with_timeline, default_storyboard_scenes, ensure_scene_narration_single_chunk,
    export_storyboard_bundle_checked, generate_scene_speech, generate_speech_chunks_resumable,
    get_project_with_scenes, measure_mp3_ms, plan_timeline, save_asset_bytes, save_scene_cas,
    speech_chunk_input_hash_v2, update_job_state, validate_bundle,
};
use hubneuro_core::{Storage, digest_bytes};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "hubneuro-studio-int-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("mkdir temp");
        Self(root)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Builds a valid CBR MPEG1 Layer III 128 kbps 44.1 kHz stereo MP3 with `frames` complete frames
/// (each frame = 417 bytes, 1152 samples ≈ 26.122 ms).
fn synthetic_mp3_frames(frames: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(frames * 417);
    for _ in 0..frames {
        let mut frame = vec![0u8; 417];
        // Sync=0x7FF, MPEG1 (3), Layer III (1), no CRC (1) -> 0xFF 0xFB
        // Bitrate idx=9 (128kbps), SR idx=0 (44.1kHz), pad=0, priv=0 -> 0x90
        frame[0] = 0xFF;
        frame[1] = 0xFB;
        frame[2] = 0x90;
        frame[3] = 0x00;
        out.extend_from_slice(&frame);
    }
    out
}

fn valid_png_bytes(fill: u8) -> Vec<u8> {
    // Minimal 1x1 RGB PNG signature + IHDR + IDAT + IEND (exact CRC not checked by magic detector).
    let mut bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde".to_vec();
    bytes.push(fill);
    bytes.extend_from_slice(b"\x00\x00\x00\x00IEND\xaeB`\x82");
    bytes
}

fn read_http_request(stream: &mut TcpStream) {
    let mut buf = [0u8; 4096];
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.read(&mut buf);
}

#[test]
fn save_scene_cas_and_bind_asset_cas_reject_stale_revisions_and_preserve_assets() {
    let dir = TempDir::new("cas");
    let media_root = dir.0.join("media");
    let storage = Storage::in_memory().expect("storage");
    let t0 = 1_798_200_000;

    let bundle = create_storyboard_project(
        &storage,
        "CAS тест",
        AspectRatio::Portrait9x16,
        DEFAULT_FPS,
        &default_storyboard_scenes(),
        t0,
    )
    .expect("create project");
    let s0 = &bundle.scenes[0];
    let rev0 = SceneRev::from_bundle(&bundle.project, s0);

    // No-op save preserves both scene and project revisions.
    let noop = save_scene_cas(
        &storage,
        rev0,
        &ScenePatch {
            prompt: s0.prompt.clone(),
            narration: s0.narration.clone(),
            voice: s0.voice,
            duration_ms: s0.duration_ms,
        },
        t0 + 1,
    )
    .expect("noop cas");
    assert_eq!(noop.rev, rev0);

    // Attach image and speech assets cleanly at rev0.
    let img_bytes = valid_png_bytes(11);
    let img = save_asset_bytes(
        &storage,
        &media_root,
        MediaKind::Image,
        &img_bytes,
        "png",
        "image/png",
        Some(1),
        Some(1),
        None,
        t0 + 2,
    )
    .expect("save img");
    let attached_img = match bind_asset_cas(&storage, &media_root, rev0, Slot::Image, &img, t0 + 2) {
        Attachment::Attached(a) => a,
        Attachment::StoredOnly { cause, .. } => panic!("expected Attached, got {cause}"),
    };
    assert_eq!(attached_img.scene.image_asset_id, Some(img.id));
    assert_eq!(attached_img.rev.scene_rev, rev0.scene_rev + 1);
    assert_eq!(attached_img.rev.project_rev, rev0.project_rev + 1);

    // Stale rev0 bind must return StoredOnly without mutating scene or deleting asset.
    let img2 = save_asset_bytes(
        &storage,
        &media_root,
        MediaKind::Image,
        &valid_png_bytes(22),
        "png",
        "image/png",
        Some(1),
        Some(1),
        None,
        t0 + 3,
    )
    .expect("save img2");
    match bind_asset_cas(&storage, &media_root, rev0, Slot::Image, &img2, t0 + 3) {
        Attachment::StoredOnly { asset_id, cause } => {
            assert_eq!(asset_id, img2.id);
            assert!(matches!(cause, MediaError::Conflict(_)));
        }
        Attachment::Attached(_) => panic!("stale CAS bind must never succeed"),
    }

    // Editing prompt invalidates only image slot (asset stays in DB); narration stays untouched.
    let edited = save_scene_cas(
        &storage,
        attached_img.rev,
        &ScenePatch {
            prompt: "Новое описание сцены".to_owned(),
            narration: s0.narration.clone(),
            voice: s0.voice,
            duration_ms: s0.duration_ms,
        },
        t0 + 4,
    )
    .expect("edit prompt");
    assert!(edited.scene.image_asset_id.is_none());
    assert_eq!(edited.scene.narration, s0.narration);

    // Stale save with old revision fails with Conflict.
    let err = save_scene_cas(
        &storage,
        attached_img.rev,
        &ScenePatch {
            prompt: "Устаревшее".to_owned(),
            narration: s0.narration.clone(),
            voice: s0.voice,
            duration_ms: s0.duration_ms,
        },
        t0 + 5,
    )
    .expect_err("stale save must conflict");
    assert!(matches!(err, MediaError::Conflict(_)));
}

#[test]
fn measure_mp3_ms_and_three_scene_timeline_with_silent_middle_scene() {
    // 100 frames * 1152 samples / 44100 Hz = ~2612 ms.
    let mp3 = synthetic_mp3_frames(100);
    let ms = measure_mp3_ms(&mp3).expect("measure mp3");
    assert!((2_600..=2_625).contains(&ms), "unexpected mp3 duration: {ms}ms");
    assert!(measure_mp3_ms(b"ID3\x04\x00\x00\x00\x00\x00\x00").is_err());

    let dir = TempDir::new("timeline");
    let media_root = dir.0.join("media");
    let storage = Storage::in_memory().expect("storage");
    let t0 = 1_798_200_100;
    let scenes = vec![
        NewMediaScene {
            prompt: "Кадр 1".to_owned(),
            narration: "Первая реплика".to_owned(),
            voice: VoicePreset::Svetlana,
            duration_ms: 4_000,
        },
        NewMediaScene {
            prompt: "Кадр 2".to_owned(),
            narration: String::new(),
            voice: VoicePreset::Svetlana,
            duration_ms: 4_000,
        },
        NewMediaScene {
            prompt: "Кадр 3".to_owned(),
            narration: "Вторая реплика".to_owned(),
            voice: VoicePreset::Svetlana,
            duration_ms: 4_000,
        },
    ];
    let mut bundle = create_storyboard_project(
        &storage,
        "Шкала времени",
        AspectRatio::Portrait9x16,
        DEFAULT_FPS,
        &scenes,
        t0,
    )
    .expect("create project");

    let aud1 = save_asset_bytes(
        &storage,
        &media_root,
        MediaKind::Speech,
        &mp3,
        "mp3",
        "audio/mpeg",
        None,
        None,
        None, // legacy NULL duration -> validate_bundle backfills lazily
        t0,
    )
    .expect("save aud1");
    let aud3 = save_asset_bytes(
        &storage,
        &media_root,
        MediaKind::Speech,
        &synthetic_mp3_frames(110),
        "mp3",
        "audio/mpeg",
        None,
        None,
        Some(measure_mp3_ms(&synthetic_mp3_frames(110)).expect("dur3")),
        t0,
    )
    .expect("save aud3");

    for idx in 0..bundle.scenes.len() {
        let fresh = get_project_with_scenes(&storage, bundle.project.id)
            .expect("reload")
            .expect("present");
        let rev = SceneRev::from_bundle(&fresh.project, &fresh.scenes[idx]);
        let img = save_asset_bytes(
            &storage,
            &media_root,
            MediaKind::Image,
            &valid_png_bytes(idx as u8 + 1),
            "png",
            "image/png",
            Some(1),
            Some(1),
            None,
            t0,
        )
        .expect("save img");
        let _ = bind_asset_cas(&storage, &media_root, rev, Slot::Image, &img, t0);
        if idx == 0 {
            let fresh2 = get_project_with_scenes(&storage, bundle.project.id)
                .expect("reload")
                .expect("present");
            let rev2 = SceneRev::from_bundle(&fresh2.project, &fresh2.scenes[idx]);
            let _ = bind_asset_cas(&storage, &media_root, rev2, Slot::Speech, &aud1, t0);
        } else if idx == 2 {
            let fresh2 = get_project_with_scenes(&storage, bundle.project.id)
                .expect("reload")
                .expect("present");
            let rev2 = SceneRev::from_bundle(&fresh2.project, &fresh2.scenes[idx]);
            let _ = bind_asset_cas(&storage, &media_root, rev2, Slot::Speech, &aud3, t0);
        }
    }

    bundle = get_project_with_scenes(&storage, bundle.project.id)
        .expect("reload")
        .expect("present");
    let timings = plan_timeline(&bundle.scenes, DEFAULT_FPS).expect("plan timeline");
    assert_eq!(timings.len(), 3);
    assert_eq!(timings[0].audio_index, Some(0));
    assert_eq!(timings[1].audio_index, None);
    assert_eq!(timings[2].audio_index, Some(1));
    assert!((7_966..=8_034).contains(&timings[2].start_ms));
    let total_ms = timings[2].start_ms + timings[2].duration_ms;
    assert!((11_966..=12_034).contains(&total_ms));

    let cues = cues_from_scenes_with_timeline(&bundle.scenes, &timings);
    assert_eq!(cues.len(), 2);
    assert_eq!(cues[1].start_ms, timings[2].start_ms);

    let verified = validate_bundle(&storage, &media_root, &bundle, false).expect("valid bundle");
    assert_eq!(verified.scenes[0].audio_duration_ms, Some(ms));
    assert!(verified.missing_items.is_empty());

    // Corrupting audio file with exact same byte length must block final export.
    let aud1_path = verified.scenes[0].audio_path.clone().expect("aud1 path");
    let mut tampered = vec![b'X'; mp3.len()];
    tampered[..3].copy_from_slice(b"ID3");
    assert_ne!(digest_bytes(&tampered), digest_bytes(&mp3));
    fs::write(&aud1_path, &tampered).expect("tamper aud1");

    let export_dir = dir.0.join("export-final");
    assert!(
        export_storyboard_bundle_checked(&storage, &media_root, bundle.project.id, &export_dir, false)
            .is_err(),
        "corrupt same-size audio must block final export"
    );

    // Explicit draft export succeeds and records the missing/corrupt item.
    let draft_dir = dir.0.join("export-draft");
    let report = export_storyboard_bundle_checked(
        &storage,
        &media_root,
        bundle.project.id,
        &draft_dir,
        true,
    )
    .expect("draft export");
    assert!(report.is_draft);
    assert!(!report.missing_items.is_empty());
}

#[tokio::test]
async fn multi_chunk_scene_and_uncertain_job_block_before_network() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("addr");
    let cfg = MediaClientConfig::new(format!("http://{addr}/v1"), "synthetic-key");
    let scope = cfg.scope_key();
    let dir = TempDir::new("speech-guards");
    let media_root = dir.0.join("media");
    let storage = Storage::in_memory().expect("storage");
    let t0 = 1_798_200_200;

    // 1. Multi-chunk scene narration fails before any HTTP request.
    let long_narration = "Длинное предложение для проверки деления текста на части. ".repeat(60);
    assert_eq!(
        ensure_scene_narration_single_chunk(&long_narration).unwrap_err(),
        MediaError::InvalidInput(MULTI_CHUNK_SCENE_ERROR_RU.to_owned())
    );
    let err = generate_scene_speech(
        &cfg,
        &storage,
        &media_root,
        &scope,
        1,
        1,
        &long_narration,
        VoicePreset::Svetlana,
        t0,
    )
    .await
    .expect_err("multi-chunk scene must fail before network");
    assert!(err.to_string().contains("слишком длинный"));
    assert!(
        matches!(listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "zero network calls allowed"
    );

    // 2. Unresolved Uncertain job blocks duplicate paid creation on resume.
    let text = "Короткая фраза для проверки.";
    let hash_v2 = speech_chunk_input_hash_v2(&cfg.api_base_url, 0, "", VoicePreset::Svetlana, "mp3", text);
    let job = create_job(&storage, None, None, MediaKind::Speech, "{}", &hash_v2, t0).expect("job");
    update_job_state(
        &storage,
        job.id,
        MediaJobState::Uncertain,
        None,
        Some("network_error"),
        None,
        t0,
    )
    .expect("mark uncertain");

    let err = generate_speech_chunks_resumable(
        &cfg,
        &storage,
        &media_root,
        &scope,
        text,
        VoicePreset::Svetlana,
        None,
        None,
        &[],
        t0 + 1,
    )
    .await
    .expect_err("uncertain job must block silent retry");
    assert!(matches!(err, MediaError::Conflict(_)));
    assert!(
        matches!(listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "uncertain guard must perform zero network calls"
    );

    // 3. Unstructured 502 response stays Uncertain and does NOT retry or release quota.
    let listener2 = TcpListener::bind("127.0.0.1:0").expect("bind2");
    let addr2 = listener2.local_addr().expect("addr2");
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener2.accept().expect("accept");
        read_http_request(&mut stream);
        let body = "bad gateway";
        let resp = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    });
    let cfg2 = MediaClientConfig::new(format!("http://{addr2}/v1"), "synthetic-key");
    let scope2 = cfg2.scope_key();
    let err3 = generate_speech_chunks_resumable(
        &cfg2,
        &storage,
        &media_root,
        &scope2,
        "Проверка 502.",
        VoicePreset::Svetlana,
        None,
        None,
        &[0, 0],
        t0 + 10,
    )
    .await
    .expect_err("unstructured 502 must stop as Uncertain");
    assert!(matches!(err3, MediaError::TransientUpstream { status: 502, .. }));
    let snap = MediaQuotaTracker::snapshot(&storage, &scope2, t0 + 10).expect("snapshot");
    assert_eq!(snap.speech_used_today, 1, "uncertain 502 must hold quota slot");
    handle.join().expect("join");
}
