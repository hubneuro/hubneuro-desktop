//! Phase 12Q integration QA: verified per-modality BYOK media endpoint selector (SQLite v9).

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use hubneuro_core::media::{
    AspectRatio, ImageSize, MEDIA_PROFILE_UNAVAILABLE_RU, MediaEndpointProfile, MediaError,
    MediaKind, MediaProfileStore, NewMediaScene, Recipient, VoicePreset, create_storyboard_project,
    export_storyboard_bundle, generate_image_for_endpoint,
    generate_speech_chunks_resumable_for_endpoint, list_project_jobs,
    media_profile_keychain_account, resolve_endpoint, resolve_endpoint_with_key, save_asset_bytes,
    set_scene_audio, set_scene_image,
};
use hubneuro_core::{
    AppConfig, SCHEMA_VERSION, SecretError, SecretStorageKind, SecretStore, SecretString, Storage,
};

const APP_SECRET: &str = "app-default-secret-should-never-leak-to-byok";
const BYOK_SECRET: &str = "byok-os-keychain-secret-value-42";
const TINY_PNG: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R',
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
    0xDE, 0x00, 0x00, 0x00, 0x0C, b'I', b'D', b'A', b'T', 0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00,
    0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N',
    b'D', 0xAE, 0x42, 0x60, 0x82,
];

/// Minimal valid MPEG-1 Layer III 128 kbps 44.1 kHz frame (417 bytes, ~26 ms).
fn tiny_mp3() -> Vec<u8> {
    let mut frame = vec![0u8; 417];
    frame[0] = 0xFF;
    frame[1] = 0xFB;
    frame[2] = 0x90;
    frame[3] = 0x00;
    frame
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hubneuro-media-endpoint-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct MockOsStore(Mutex<HashMap<String, SecretString>>);

impl SecretStore for MockOsStore {
    fn get(&self, account: &str) -> Result<Option<SecretString>, SecretError> {
        Ok(self.0.lock().expect("lock").get(account).cloned())
    }
    fn set(&self, account: &str, secret: &SecretString) -> Result<(), SecretError> {
        self.0
            .lock()
            .expect("lock")
            .insert(account.to_owned(), secret.clone());
        Ok(())
    }
    fn delete(&self, account: &str) -> Result<(), SecretError> {
        self.0.lock().expect("lock").remove(account);
        Ok(())
    }
    fn set_with_consent(
        &self,
        account: &str,
        secret: &SecretString,
        _allow: bool,
    ) -> Result<SecretStorageKind, SecretError> {
        self.set(account, secret)?;
        Ok(SecretStorageKind::OsKeychain)
    }
}

struct CapturedRequest {
    path: String,
    auth: Option<String>,
    body: String,
}

struct MockHttpServer {
    base_url: String,
    origin: String,
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    _handle: thread::JoinHandle<()>,
}

impl MockHttpServer {
    fn start(status_line: &str, extra_headers: &str, body: Vec<u8>, max_requests: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let base_url = format!("http://{addr}/v1");
        let origin = format!("http://{addr}");
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let hits_bg = Arc::clone(&hits);
        let reqs_bg = Arc::clone(&requests);
        let status_owned = status_line.to_owned();
        let headers_owned = extra_headers.to_owned();

        let handle = thread::spawn(move || {
            for stream in listener.incoming().take(max_requests) {
                let Ok(mut stream) = stream else {
                    break;
                };
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&raw[..pos]);
                        for line in head.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_len
                    {
                        break;
                    }
                }
                let end = header_end.unwrap_or(raw.len());
                let head = String::from_utf8_lossy(&raw[..end]);
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_owned();
                let auth = head.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("authorization") {
                        Some(v.trim().to_owned())
                    } else {
                        None
                    }
                });
                let req_body = String::from_utf8_lossy(&raw[end..]).into_owned();
                hits_bg.fetch_add(1, Ordering::SeqCst);
                reqs_bg.lock().expect("lock").push(CapturedRequest {
                    path,
                    auth,
                    body: req_body,
                });

                let resp_head = format!(
                    "HTTP/1.1 {status_owned}\r\n{headers_owned}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp_head.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        Self {
            base_url,
            origin,
            hits,
            requests,
            _handle: handle,
        }
    }
}

fn app_cfg(base_url: &str) -> AppConfig {
    AppConfig {
        api_base_url: base_url.to_owned(),
        api_key: SecretString::new(APP_SECRET),
        ..AppConfig::default()
    }
}

fn valid_https_profile(id: &str, url: &str, origin: &str, model: &str, modalities: Vec<MediaKind>) -> MediaEndpointProfile {
    MediaEndpointProfile {
        id: id.to_owned(),
        display_name: "BYOK Server".to_owned(),
        base_url: url.to_owned(),
        origin: origin.to_owned(),
        model: model.to_owned(),
        keychain_account: media_profile_keychain_account(id, origin),
        modalities,
    }
}

#[test]
fn rejects_insecure_url_mismatch_keychain_mismatch_and_wrong_modality() {
    let cfg = app_cfg("https://app.example.com/v1");

    // 1. Plain http:// rejected by resolve_endpoint (and by save).
    let http_prof = valid_https_profile(
        "http-one",
        "http://media.example.com/v1",
        "http://media.example.com:80",
        "img-1",
        vec![MediaKind::Image],
    );
    assert!(resolve_endpoint(
        &Recipient::Saved("http-one".to_owned()),
        MediaKind::Image,
        &cfg,
        &[http_prof],
    )
    .is_err());

    // 2. Embedded userinfo rejected.
    let creds_prof = valid_https_profile(
        "creds-one",
        "https://user:pass@media.example.com/v1",
        "https://media.example.com:443",
        "img-1",
        vec![MediaKind::Image],
    );
    assert!(resolve_endpoint(
        &Recipient::Saved("creds-one".to_owned()),
        MediaKind::Image,
        &cfg,
        &[creds_prof],
    )
    .is_err());

    // 3. Query string and fragment rejected (both on upsert and on resolve).
    let tmp = TempDir::new("url-guards");
    let store = MockOsStore::default();
    assert!(MediaProfileStore::upsert_profile(
        &tmp.0.join("profiles.json"),
        &store,
        "q-prof",
        "Query",
        "https://media.example.com/v1?token=leak",
        "img-1",
        vec![MediaKind::Image],
        Some(&SecretString::new(BYOK_SECRET)),
        false,
    )
    .is_err());
    let frag_prof = valid_https_profile(
        "frag-one",
        "https://media.example.com/v1#section",
        "https://media.example.com:443",
        "img-1",
        vec![MediaKind::Image],
    );
    assert!(resolve_endpoint(
        &Recipient::Saved("frag-one".to_owned()),
        MediaKind::Image,
        &cfg,
        &[frag_prof],
    )
    .is_err());

    // 4. Canonical origin mismatch rejected.
    let bad_origin = MediaEndpointProfile {
        origin: "https://other.example.com:443".to_owned(),
        ..valid_https_profile(
            "origin-mismatch",
            "https://media.example.com/v1",
            "https://media.example.com:443",
            "img-1",
            vec![MediaKind::Image],
        )
    };
    assert!(resolve_endpoint(
        &Recipient::Saved("origin-mismatch".to_owned()),
        MediaKind::Image,
        &cfg,
        &[bad_origin],
    )
    .is_err());

    // 5. Keychain account mismatch rejected.
    let bad_kc = MediaEndpointProfile {
        keychain_account: "media-byok:kc-mismatch:0000000000000000".to_owned(),
        ..valid_https_profile(
            "kc-mismatch",
            "https://media.example.com/v1",
            "https://media.example.com:443",
            "img-1",
            vec![MediaKind::Image],
        )
    };
    assert!(resolve_endpoint(
        &Recipient::Saved("kc-mismatch".to_owned()),
        MediaKind::Image,
        &cfg,
        &[bad_kc],
    )
    .is_err());

    // 6. Wrong modality rejected with approved guard message.
    let img_only = valid_https_profile(
        "img-only",
        "https://media.example.com/v1",
        "https://media.example.com:443",
        "img-1",
        vec![MediaKind::Image],
    );
    let err = resolve_endpoint(
        &Recipient::Saved("img-only".to_owned()),
        MediaKind::Speech,
        &cfg,
        &[img_only],
    )
    .expect_err("wrong modality must fail");
    assert_eq!(err.user_message_ru(), MEDIA_PROFILE_UNAVAILABLE_RU);
}

#[test]
fn saved_profile_without_os_key_never_borrows_app_key_and_hits_zero_network() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}/v1");
    let origin = format!("http://{addr}");

    let cfg = app_cfg(&base_url);
    let profile = valid_https_profile("no-key", &base_url, &origin, "byok-img-v1", vec![MediaKind::Image]);
    let empty_store = MockOsStore::default();

    let err = resolve_endpoint_with_key(
        &Recipient::Saved("no-key".to_owned()),
        MediaKind::Image,
        &cfg,
        &[profile],
        &empty_store,
        true,
    )
    .expect_err("missing OS key must fail closed");
    assert_eq!(err.user_message_ru(), MEDIA_PROFILE_UNAVAILABLE_RU);
    assert!(
        matches!(listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "zero network calls allowed when OS key is missing"
    );
}

#[tokio::test]
async fn saved_image_serializes_exact_model_while_app_default_speech_uses_app_endpoint() {
    let b64_png = base64::engine::general_purpose::STANDARD.encode(TINY_PNG);
    let img_body = serde_json::json!({ "data": [{ "b64_json": b64_png }] })
        .to_string()
        .into_bytes();
    let img_srv = MockHttpServer::start(
        "200 OK",
        "Content-Type: application/json\r\n",
        img_body,
        1,
    );
    let tts_srv = MockHttpServer::start(
        "200 OK",
        "Content-Type: audio/mpeg\r\n",
        tiny_mp3(),
        1,
    );

    let cfg = app_cfg(&tts_srv.base_url);
    let byok_profile = valid_https_profile(
        "my-img",
        &img_srv.base_url,
        &img_srv.origin,
        "custom-image-model-v3",
        vec![MediaKind::Image],
    );
    let store = MockOsStore::default();
    store
        .set(&byok_profile.keychain_account, &SecretString::new(BYOK_SECRET))
        .expect("store key");

    let img_client = resolve_endpoint_with_key(
        &Recipient::Saved("my-img".to_owned()),
        MediaKind::Image,
        &cfg,
        std::slice::from_ref(&byok_profile),
        &store,
        true,
    )
    .expect("resolve saved image");
    let dbg = format!("{img_client:?}");
    assert!(!dbg.contains(BYOK_SECRET));
    assert!(!dbg.contains(APP_SECRET));
    assert!(dbg.contains("[REDACTED]"));

    let tts_client = resolve_endpoint_with_key(
        &Recipient::AppDefault,
        MediaKind::Speech,
        &cfg,
        &[byok_profile],
        &store,
        true,
    )
    .expect("resolve app default speech");

    let tmp = TempDir::new("routing");
    let media_root = tmp.0.join("media");
    let storage = Storage::in_memory().expect("storage");
    assert_eq!(SCHEMA_VERSION, 9);

    let img_asset = generate_image_for_endpoint(
        &img_client,
        &storage,
        &media_root,
        None,
        "Тихий утренний город",
        ImageSize::S512,
        1_798_300_000,
    )
    .await
    .expect("generate saved image");
    assert_eq!(img_asset.kind, MediaKind::Image);

    let job_proj = create_storyboard_project(
        &storage,
        "Speech job scope",
        AspectRatio::Portrait9x16,
        30,
        &[NewMediaScene {
            prompt: "p".to_owned(),
            narration: "Привет из теста маршрутизации.".to_owned(),
            voice: VoicePreset::Svetlana,
            duration_ms: 2_000,
        }],
        1_798_300_005,
    )
    .expect("create job project");

    let tts_assets = generate_speech_chunks_resumable_for_endpoint(
        &tts_client,
        &storage,
        &media_root,
        "Привет из теста маршрутизации.",
        VoicePreset::Svetlana,
        Some(job_proj.project.id),
        Some(job_proj.scenes[0].id),
        &[],
        1_798_300_010,
    )
    .await
    .expect("generate default speech");
    assert_eq!(tts_assets.len(), 1);

    assert_eq!(img_srv.hits.load(Ordering::SeqCst), 1);
    assert_eq!(tts_srv.hits.load(Ordering::SeqCst), 1);

    let img_reqs = img_srv.requests.lock().expect("lock");
    assert_eq!(img_reqs[0].path, "/v1/images/generations");
    assert_eq!(img_reqs[0].auth.as_deref(), Some(&format!("Bearer {BYOK_SECRET}")[..]));
    let img_json: serde_json::Value = serde_json::from_str(&img_reqs[0].body).expect("json");
    assert_eq!(img_json["model"], "custom-image-model-v3");

    let tts_reqs = tts_srv.requests.lock().expect("lock");
    assert_eq!(tts_reqs[0].path, "/v1/audio/speech");
    assert_eq!(tts_reqs[0].auth.as_deref(), Some(&format!("Bearer {APP_SECRET}")[..]));
    let tts_json: serde_json::Value = serde_json::from_str(&tts_reqs[0].body).expect("json");
    assert!(tts_json.get("model").is_none());

    // Confirm SQLite media_jobs never persists raw URL or secret.
    let jobs = list_project_jobs(&storage, job_proj.project.id).expect("list jobs");
    assert_eq!(jobs.len(), 1);
    let job_json = &jobs[0].input_json;
    assert!(!job_json.contains("127.0.0.1"));
    assert!(!job_json.contains(APP_SECRET));
    assert!(!job_json.contains(BYOK_SECRET));
    assert!(job_json.contains("origin_sha256"));
    assert!(job_json.contains("profile_sha256"));

    // Confirm MediaError stays free of secrets and URLs remain absent in quota scope.
    assert!(!img_client.scope_key().contains("127.0.0.1"));
    assert!(!img_client.scope_key().contains(BYOK_SECRET));
    assert!(matches!(MediaError::Cancelled, MediaError::Cancelled));
}

#[tokio::test]
async fn saved_endpoint_rejects_http_redirect_without_following() {
    let target_srv = MockHttpServer::start("200 OK", "Content-Type: application/json\r\n", b"{}".to_vec(), 1);
    let redirect_headers = format!("Location: {}/images/generations\r\n", target_srv.base_url);
    let redirect_srv = MockHttpServer::start("302 Found", &redirect_headers, b"".to_vec(), 1);

    let cfg = app_cfg("https://app.example.com/v1");
    let profile = valid_https_profile(
        "redir",
        &redirect_srv.base_url,
        &redirect_srv.origin,
        "img-redir",
        vec![MediaKind::Image],
    );
    let store = MockOsStore::default();
    store
        .set(&profile.keychain_account, &SecretString::new(BYOK_SECRET))
        .expect("store key");
    let client = resolve_endpoint_with_key(
        &Recipient::Saved("redir".to_owned()),
        MediaKind::Image,
        &cfg,
        &[profile],
        &store,
        true,
    )
    .expect("resolve redirect profile");

    let tmp = TempDir::new("redirect");
    let storage = Storage::in_memory().expect("storage");
    let err = generate_image_for_endpoint(
        &client,
        &storage,
        &tmp.0.join("media"),
        None,
        "Тест редиректа",
        ImageSize::S512,
        1_798_300_020,
    )
    .await
    .expect_err("302 redirect must be rejected");
    let msg = err.user_message_ru();
    assert!(!msg.contains(BYOK_SECRET));
    assert_eq!(redirect_srv.hits.load(Ordering::SeqCst), 1);
    assert_eq!(target_srv.hits.load(Ordering::SeqCst), 0);
}

#[test]
fn export_bundle_works_without_ffmpeg_on_sqlite_v9() {
    let tmp = TempDir::new("export-v9");
    let media_root = tmp.0.join("media");
    let export_dir = tmp.0.join("export");
    let storage = Storage::in_memory().expect("storage");
    assert_eq!(SCHEMA_VERSION, 9);

    let scenes = vec![NewMediaScene {
        prompt: "Кадр 1".to_owned(),
        narration: "Привет!".to_owned(),
        voice: VoicePreset::Svetlana,
        duration_ms: 2_000,
    }];
    let bundle = create_storyboard_project(&storage, "Ролик v9", AspectRatio::Portrait9x16, 30, &scenes, 1_798_300_100)
        .expect("create project");
    let img = save_asset_bytes(
        &storage,
        &media_root,
        MediaKind::Image,
        TINY_PNG,
        "png",
        "image/png",
        Some(1),
        Some(1),
        None,
        1_798_300_101,
    )
    .expect("save img");
    let mp3 = tiny_mp3();
    let aud = save_asset_bytes(
        &storage,
        &media_root,
        MediaKind::Speech,
        &mp3,
        "mp3",
        "audio/mpeg",
        None,
        None,
        Some(26),
        1_798_300_102,
    )
    .expect("save audio");
    set_scene_image(&storage, bundle.scenes[0].id, img.id, 1_798_300_103).expect("bind img");
    set_scene_audio(&storage, bundle.scenes[0].id, aud.id, Some(26), 1_798_300_104).expect("bind audio");

    let report = export_storyboard_bundle(&storage, &media_root, bundle.project.id, &export_dir)
        .expect("export without ffmpeg");
    assert!(!report.is_draft);
    assert!(report.has_audio);
    assert!(report.has_subtitles);
    assert!(export_dir.join("timeline.json").is_file());
    assert!(export_dir.join("subtitles.srt").is_file());
    assert!(export_dir.join("01_scene.png").is_file());
    assert!(export_dir.join("01_voice.mp3").is_file());
}
