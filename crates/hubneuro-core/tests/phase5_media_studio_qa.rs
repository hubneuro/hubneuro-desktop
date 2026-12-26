#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use hubneuro_core::media::{
    AspectRatio, EditOp, IMAGE_COOLDOWN_SECS, IMAGE_DAILY_LIMIT, ImageSize, MAX_IMAGE_PROMPT_CHARS,
    MediaClientConfig, MediaError, MediaJobState, MediaKind, MediaQuotaState, MediaQuotaTracker,
    TTS_CHUNK_TARGET_CHARS, TTS_DAILY_LIMIT, TTS_HARD_MAX_CHARS, TTS_RPM_LIMIT, TTS_WINDOW_SECS,
    VoicePreset, asset_file_valid, build_ffmpeg_render_args, create_job, create_storyboard_project,
    default_storyboard_scenes, detect_audio_mime, detect_image_mime, estimate_storyboard,
    export_storyboard_bundle, generate_image, generate_speech_chunks_resumable, get_asset, get_job,
    get_project_with_scenes, invalidate_scene_image, list_project_jobs, next_utc_day_start_secs,
    prepare_edit_command, prepare_storyboard_staging, read_image_dimensions, resolve_asset_path,
    save_asset_bytes, set_scene_audio, set_scene_image, split_speech_chunks,
    suggest_edit_output_path, utc_day_key, validate_edit_op, validate_image_prompt,
};
use hubneuro_core::{SCHEMA_VERSION, Storage, WorkspaceJail, sha256_hex};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

/// Fixed UTC midnight: 2026-06-15T00:00:00Z.
const BASE_UTC_DAY_START: i64 = 1_781_481_600;
const TEST_TOKEN: &str = "demo-media-token-001";

const LEGACY_SCHEMA_V3: &str = r#"
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    workspace_root TEXT NOT NULL,
    mode TEXT NOT NULL,
    model TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_messages_session ON messages(session_id, id);

CREATE TABLE tool_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    step_id INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    status TEXT NOT NULL,
    output_raw TEXT,
    output_compacted TEXT,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_tool_calls_session ON tool_calls(session_id, step_id, id);

CREATE TABLE checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    step_id INTEGER NOT NULL,
    summary TEXT NOT NULL,
    undone INTEGER NOT NULL DEFAULT 0 CHECK (undone IN (0, 1)),
    created_at INTEGER NOT NULL,
    message_id INTEGER REFERENCES messages(id) ON DELETE SET NULL
);

CREATE INDEX idx_checkpoints_session ON checkpoints(session_id, step_id, id);
CREATE INDEX idx_checkpoints_message ON checkpoints(message_id);

CREATE TABLE checkpoint_files (
    checkpoint_id INTEGER NOT NULL REFERENCES checkpoints(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    existed INTEGER NOT NULL CHECK (existed IN (0, 1)),
    content_blob BLOB,
    after_sha256 TEXT,
    lines_added INTEGER NOT NULL DEFAULT 0,
    lines_removed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (checkpoint_id, rel_path)
);

CREATE TABLE usage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER REFERENCES sessions(id) ON DELETE SET NULL,
    model TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    cached_tokens INTEGER NOT NULL,
    total_tokens INTEGER NOT NULL,
    estimated_cost_micro_usd INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_usage_events_created ON usage_events(created_at);
"#;

struct TempDir {
    root: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "hubneuro-phase5-qa-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp dir");
        Self { root }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct CapturedRequest {
    request_line: String,
    authorization: Option<String>,
    body: String,
}

struct MockResponse {
    status: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
}

impl MockResponse {
    fn json(status: &'static str, value: &Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(value).expect("serialize mock json"),
        }
    }

    fn mp3(bytes: Vec<u8>) -> Self {
        Self {
            status: "200 OK",
            content_type: "audio/mpeg",
            body: bytes,
        }
    }
}

struct MockMediaServer {
    addr: std::net::SocketAddr,
    base_url: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Vec<CapturedRequest>>>,
}

impl MockMediaServer {
    fn start(responses: Vec<MockResponse>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock media server");
        let addr = listener.local_addr().expect("mock local addr");
        let base_url = format!("http://{addr}/v1");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut captured = Vec::new();
            let mut iter = responses.into_iter();
            loop {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("set read timeout");
                let raw = read_http_request(&mut stream);
                if raw.is_empty() {
                    continue;
                }
                captured.push(parse_captured_request(&raw));

                let Some(response) = iter.next() else {
                    let err_body = r#"{"error":{"code":"unexpected","message":"extra request"}}"#;
                    let head = format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        err_body.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(err_body.as_bytes());
                    let _ = stream.flush();
                    continue;
                };

                let head = format!(
                    "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.status,
                    response.content_type,
                    response.body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&response.body);
                let _ = stream.flush();
            }
            captured
        });

        Self {
            addr,
            base_url,
            stop,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> Vec<CapturedRequest> {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        self.handle
            .take()
            .expect("mock handle")
            .join()
            .expect("join mock media server")
    }
}

fn read_http_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;

    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let headers_end = pos + 4;
                    let headers_text = String::from_utf8_lossy(&buf[..pos]);
                    let content_length = headers_text
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(headers_end + content_length);
                }
                if let Some(total) = expected_total
                    && buf.len() >= total
                {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => break,
            Err(err) => panic!("mock read error: {err}"),
        }
    }

    buf
}

fn parse_captured_request(raw: &[u8]) -> CapturedRequest {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default().to_owned();
    let authorization = lines.find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("authorization")
            .then(|| v.trim().to_owned())
    });
    CapturedRequest {
        request_line,
        authorization,
        body: body.to_owned(),
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn png_chunk(chunk_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(payload);
    let mut crc_input = Vec::with_capacity(4 + payload.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(payload);
    out.extend_from_slice(&crc32_ieee(&crc_input).to_be_bytes());
    out
}

/// Builds a valid minimal 1x1 RGB PNG with distinct pixel bytes so SHA-256 differs per image.
fn valid_png_1x1(rgb: [u8; 3]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&1u32.to_be_bytes()); // width
    ihdr.extend_from_slice(&1u32.to_be_bytes()); // height
    ihdr.push(8); // bit depth
    ihdr.push(2); // color type: RGB
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    out.extend_from_slice(&png_chunk(b"IHDR", &ihdr));

    // Uncompressed zlib stream for one filter byte (0) + RGB triplet.
    let raw_scanline = [0u8, rgb[0], rgb[1], rgb[2]];
    let mut zlib = vec![0x78, 0x01, 0x01, 0x04, 0x00, 0xFB, 0xFF];
    zlib.extend_from_slice(&raw_scanline);
    let (mut s1, mut s2) = (1u32, 0u32);
    for &b in &raw_scanline {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    zlib.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());
    out.extend_from_slice(&png_chunk(b"IDAT", &zlib));
    out.extend_from_slice(&png_chunk(b"IEND", &[]));
    out
}

fn valid_mp3_fixture(tag: &str) -> Vec<u8> {
    let mut bytes = b"ID3\x04\x00\x00\x00\x00\x00\x00".to_vec();
    bytes.extend_from_slice(tag.as_bytes());
    bytes.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x64, 0x00, 0x00, 0x00, 0x00]);
    bytes
}

fn list_media_tables(db_path: &Path) -> HashSet<String> {
    let conn = Connection::open(db_path).expect("inspect sqlite tables");
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'media_%'")
        .expect("prepare table query");
    stmt.query_map([], |row| row.get::<_, String>(0))
        .expect("query media tables")
        .map(|row| row.expect("table name"))
        .collect()
}

fn usage_event_count(db_path: &Path) -> i64 {
    let conn = Connection::open(db_path).expect("open db for usage count");
    conn.query_row("SELECT COUNT(*) FROM usage_events", [], |row| row.get(0))
        .expect("count usage_events")
}

fn quota_event_states(db_path: &Path, kind: MediaKind) -> Vec<String> {
    let conn = Connection::open(db_path).expect("open db for quota states");
    let mut stmt = conn
        .prepare("SELECT state FROM media_quota_events WHERE kind = ?1 ORDER BY id ASC")
        .expect("prepare quota state query");
    stmt.query_map(params![kind.as_str()], |row| row.get::<_, String>(0))
        .expect("query quota states")
        .map(|row| row.expect("quota state"))
        .collect()
}

fn find_files_containing(dir: &Path, needle: &str) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return hits;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            hits.extend(find_files_containing(&path, needle));
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.contains(needle)
        {
            hits.push(path);
        }
    }
    hits
}

fn long_russian_narration(min_chars: usize) -> String {
    let sentences = [
        "Первый кадр знакомит зрителя с идеей ролика и задаёт спокойный, ясный ритм повествования.",
        "Второй блок раскрывает практическую пользу: как сэкономить время на подготовке материалов без потери качества.",
        "Третий фрагмент показывает порядок действий шаг за шагом, чтобы новичок не запутался в настройках.",
        "Важно говорить короткими и живыми фразами, тогда озвучка звучит естественно и легко воспринимается на слух.",
        "Каждый абзац стоит привязывать к конкретному визуальному образу, чтобы звук и картинка усиливали друг друга.",
        "Перед финальным экспортом полезно перечитать текст вслух и убрать лишние канцеляризмы и длинные вводные.",
    ];
    let mut out = String::new();
    let mut idx = 0usize;
    while out.chars().count() < min_chars {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(sentences[idx % sentences.len()]);
        idx += 1;
    }
    out
}

#[test]
fn sqlite_v3_to_v4_migration_preserves_data_and_is_idempotent() {
    let tmp = TempDir::new("migrate-v3-v4");
    let db_path = tmp.join("state.db");

    {
        let conn = Connection::open(&db_path).expect("create v3 db");
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable fk");
        conn.execute_batch(LEGACY_SCHEMA_V3)
            .expect("apply v3 schema");
        conn.execute(
            "INSERT INTO sessions (id, title, workspace_root, mode, model, created_at, updated_at)
             VALUES (1, 'Старая сессия', '/tmp/demo', 'Code', 'auto', 1000, 1005)",
            [],
        )
        .expect("seed session");
        conn.execute(
            "INSERT INTO messages (id, session_id, role, content, created_at)
             VALUES (10, 1, 'user', 'Привет из v3', 1001)",
            [],
        )
        .expect("seed message");
        conn.execute(
            "INSERT INTO checkpoints (id, session_id, step_id, summary, undone, created_at, message_id)
             VALUES (20, 1, 1, 'Создан файл', 0, 1002, 10)",
            [],
        )
        .expect("seed checkpoint");
        conn.execute(
            "INSERT INTO checkpoint_files (checkpoint_id, rel_path, existed, content_blob, after_sha256, lines_added, lines_removed)
             VALUES (20, 'notes.md', 1, X'6869', 'deadbeef', 3, 1)",
            [],
        )
        .expect("seed checkpoint file");
        conn.execute(
            "INSERT INTO usage_events (session_id, model, prompt_tokens, completion_tokens, cached_tokens, total_tokens, estimated_cost_micro_usd, created_at)
             VALUES (1, 'auto', 100, 50, 20, 150, 500, 1003)",
            [],
        )
        .expect("seed usage event");
        conn.execute_batch("PRAGMA user_version = 3;")
            .expect("set user_version 3");
    }

    let expected_tables: HashSet<String> = [
        "media_assets",
        "media_projects",
        "media_scenes",
        "media_jobs",
        "media_job_deps",
        "media_quota_events",
        "media_rate_limits",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    for reopen_round in 0..2 {
        let storage = Storage::open(&db_path).expect("open migrated storage");
        assert_eq!(storage.schema_version().expect("version"), SCHEMA_VERSION);
        assert_eq!(SCHEMA_VERSION, 9);

        let media_tables = list_media_tables(&db_path);
        assert_eq!(
            media_tables, expected_tables,
            "round {reopen_round}: expected all 7 media tables"
        );

        let session = storage
            .get_session(1)
            .expect("get session")
            .expect("v3 session preserved");
        assert_eq!(session.title, "Старая сессия");

        let messages = storage.list_messages(1).expect("list messages");
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].content, "Привет из v3");

        let checkpoints = storage.list_checkpoints(1).expect("list checkpoints");
        assert_eq!(checkpoints.len(), 1);
        assert_eq!(checkpoints[0].summary, "Создан файл");
        assert_eq!(checkpoints[0].message_id, Some(10));

        let files = storage
            .list_checkpoint_files(20)
            .expect("list checkpoint files");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].rel_path, "notes.md");
        assert_eq!(files[0].after_sha256.as_deref(), Some("deadbeef"));
        assert_eq!(files[0].lines_added, 3);
        assert_eq!(files[0].lines_removed, 1);

        assert_eq!(usage_event_count(&db_path), 1);
        drop(storage);
    }
}

#[test]
fn quota_tracker_enforces_image_and_speech_limits_without_touching_usage_events() {
    let tmp = TempDir::new("quota-tracker");
    let db_path = tmp.join("state.db");
    let storage = Storage::open(&db_path).expect("open storage");
    let scope = "acct-qa-quota";
    let t0 = BASE_UTC_DAY_START + 100;

    // Images: 5/UTC day + 46s cooldown.
    let first = MediaQuotaTracker::reserve_image_slot(&storage, scope, None, "img-1", t0)
        .expect("slot 1 reserved");
    MediaQuotaTracker::mark_confirmed(&storage, &first.attempt_id, t0)
        .expect("confirm slot 1");

    let immediate = MediaQuotaTracker::reserve_image_slot(&storage, scope, None, "img-early", t0)
        .expect_err("must enforce cooldown immediately");
    assert_eq!(
        immediate,
        MediaError::RateLimited {
            kind: MediaKind::Image,
            retry_after_secs: IMAGE_COOLDOWN_SECS as u64,
            message: format!("пауза между фото {IMAGE_COOLDOWN_SECS} с"),
        }
    );

    let almost = MediaQuotaTracker::reserve_image_slot(
        &storage,
        scope,
        None,
        "img-almost",
        t0 + IMAGE_COOLDOWN_SECS - 1,
    )
    .expect_err("must enforce cooldown at 45s");
    assert!(matches!(
        almost,
        MediaError::RateLimited {
            kind: MediaKind::Image,
            retry_after_secs: 1,
            ..
        }
    ));

    for idx in 2..=IMAGE_DAILY_LIMIT {
        let ts = t0 + i64::from(idx - 1) * IMAGE_COOLDOWN_SECS;
        let res = MediaQuotaTracker::reserve_image_slot(
            &storage,
            scope,
            None,
            &format!("img-{idx}"),
            ts,
        )
        .expect("image slot within daily limit");
        MediaQuotaTracker::mark_confirmed(&storage, &res.attempt_id, ts)
            .expect("confirm image slot");
    }

    let after_five_ts = t0 + i64::from(IMAGE_DAILY_LIMIT) * IMAGE_COOLDOWN_SECS;
    let snap = MediaQuotaTracker::snapshot(&storage, scope, after_five_ts).expect("snapshot");
    assert_eq!(snap.images_used_today, IMAGE_DAILY_LIMIT);
    assert_eq!(snap.images_remaining_today, 0);

    let sixth = MediaQuotaTracker::reserve_image_slot(
        &storage,
        scope,
        None,
        "img-6",
        after_five_ts,
    )
    .expect_err("6th image in same UTC day must be blocked");
    let expected_wait = (next_utc_day_start_secs(after_five_ts) - after_five_ts) as u64;
    assert_eq!(
        sixth,
        MediaError::DailyLimit {
            kind: MediaKind::Image,
            limit: IMAGE_DAILY_LIMIT,
            retry_after_secs: expected_wait,
        }
    );

    // Next UTC day resets the daily image counter.
    let next_day_ts = next_utc_day_start_secs(after_five_ts);
    assert_ne!(utc_day_key(next_day_ts), utc_day_key(after_five_ts));
    let next_day_snap = MediaQuotaTracker::snapshot(&storage, scope, next_day_ts).expect("snap");
    assert_eq!(next_day_snap.images_used_today, 0);
    assert_eq!(next_day_snap.images_remaining_today, IMAGE_DAILY_LIMIT);
    let next_day_res =
        MediaQuotaTracker::reserve_image_slot(&storage, scope, None, "img-day2-1", next_day_ts)
            .expect("new UTC day resets image limit");
    MediaQuotaTracker::mark_confirmed(&storage, &next_day_res.attempt_id, next_day_ts)
        .expect("confirm day 2 slot");

    // Speech: 6 RPM window + 20/UTC day.
    let tts_scope = "acct-qa-tts";
    let mut tts_clock = BASE_UTC_DAY_START + 200;
    let mut used = 0u32;

    for i in 0..TTS_RPM_LIMIT {
        let res = MediaQuotaTracker::reserve_speech_slot(
            &storage,
            tts_scope,
            None,
            &format!("tts-burst1-{i}"),
            tts_clock + i64::from(i),
        )
        .expect("speech slot inside 6 RPM");
        MediaQuotaTracker::mark_confirmed(&storage, &res.attempt_id, tts_clock + i64::from(i))
            .expect("confirm speech");
        used += 1;
    }

    let seventh_in_minute = MediaQuotaTracker::reserve_speech_slot(
        &storage,
        tts_scope,
        None,
        "tts-rpm-block",
        tts_clock + 30,
    )
    .expect_err("7th speech inside 60s must be rate-limited");
    assert!(matches!(
        seventh_in_minute,
        MediaError::RateLimited {
            kind: MediaKind::Speech,
            retry_after_secs: 30,
            ..
        }
    ));

    while used < TTS_DAILY_LIMIT {
        tts_clock += TTS_WINDOW_SECS + 1;
        let batch = (TTS_DAILY_LIMIT - used).min(TTS_RPM_LIMIT);
        for i in 0..batch {
            let ts = tts_clock + i64::from(i);
            let res = MediaQuotaTracker::reserve_speech_slot(
                &storage,
                tts_scope,
                None,
                &format!("tts-{used}-{i}"),
                ts,
            )
            .expect("speech slot within daily limit");
            MediaQuotaTracker::mark_confirmed(&storage, &res.attempt_id, ts)
                .expect("confirm speech");
            used += 1;
        }
    }

    let over_daily_ts = tts_clock + TTS_WINDOW_SECS + 10;
    let twenty_first = MediaQuotaTracker::reserve_speech_slot(
        &storage,
        tts_scope,
        None,
        "tts-21",
        over_daily_ts,
    )
    .expect_err("21st speech in same UTC day must hit daily limit");
    assert!(matches!(
        twenty_first,
        MediaError::DailyLimit {
            kind: MediaKind::Speech,
            limit: TTS_DAILY_LIMIT,
            ..
        }
    ));

    // Free media slots must never touch text credit usage_events.
    assert_eq!(usage_event_count(&db_path), 0);
    let usage = storage
        .summarize_usage_windows(over_daily_ts)
        .expect("usage summary");
    assert_eq!(usage.total_requests, 0);
    assert_eq!(usage.total_tokens, 0);
    assert_eq!(usage.total_cost_micro_usd, 0);
}

#[tokio::test]
async fn generate_image_validates_prompt_deduplicates_and_handles_content_policy() {
    let tmp = TempDir::new("mock-image");
    let db_path = tmp.join("state.db");
    let media_root = tmp.join("media");
    let storage = Storage::open(&db_path).expect("open storage");

    let png_bytes = valid_png_1x1([12, 140, 220]);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
    let ok_payload = json!({
        "data": [{ "b64_json": b64 }]
    });
    let policy_payload = json!({
        "error": {
            "code": "content_policy_violation",
            "message": "blocked by policy"
        }
    });

    let server = MockMediaServer::start(vec![
        MockResponse::json("200 OK", &ok_payload),
        MockResponse::json("400 Bad Request", &policy_payload),
        MockResponse::json("200 OK", &ok_payload),
    ]);
    let cfg = MediaClientConfig::new(&server.base_url, TEST_TOKEN);
    let scope = cfg.scope_key();
    let t0 = BASE_UTC_DAY_START + 500;

    // Invalid prompts must fail locally without sending any HTTP request.
    assert!(matches!(
        generate_image(&cfg, &storage, &media_root, &scope, "   ", ImageSize::S512, t0).await,
        Err(MediaError::InvalidInput(_))
    ));
    let too_long = "Ж".repeat(MAX_IMAGE_PROMPT_CHARS + 1);
    assert!(matches!(
        generate_image(
            &cfg,
            &storage,
            &media_root,
            &scope,
            &too_long,
            ImageSize::S512,
            t0
        )
        .await,
        Err(MediaError::InvalidInput(_))
    ));
    let exact_limit = "Ф".repeat(MAX_IMAGE_PROMPT_CHARS);
    assert!(validate_image_prompt(&exact_limit).is_ok());

    // Request 1: valid b64_json PNG -> saved atomically without leftover .part files.
    let asset1 = generate_image(
        &cfg,
        &storage,
        &media_root,
        &scope,
        "Минималистичная кружка на столе",
        ImageSize::S1024,
        t0,
    )
    .await
    .expect("first image generation");
    assert_eq!(asset1.kind, MediaKind::Image);
    assert_eq!(asset1.mime, "image/png");
    assert_eq!(asset1.width, Some(1));
    assert_eq!(asset1.height, Some(1));
    assert_eq!(asset1.sha256, sha256_hex(&png_bytes));
    let disk_path = resolve_asset_path(&media_root, &asset1).expect("resolve saved image");
    let saved_bytes = fs::read(&disk_path).expect("read saved image");
    assert_eq!(saved_bytes, png_bytes);
    assert_eq!(detect_image_mime(&saved_bytes), Some(("image/png", "png")));
    assert_eq!(read_image_dimensions(&saved_bytes), Some((1, 1)));
    assert!(
        find_files_containing(&media_root, ".part").is_empty(),
        "no leftover .part files allowed"
    );

    let snap1 = MediaQuotaTracker::snapshot(&storage, &scope, t0).expect("snap after 1");
    assert_eq!(snap1.images_used_today, 1);

    // Request 2: 400 content_policy_violation -> rejected and does not consume daily limit.
    let t_policy = t0 + IMAGE_COOLDOWN_SECS;
    let policy_err = generate_image(
        &cfg,
        &storage,
        &media_root,
        &scope,
        "Запрещённый сюжет",
        ImageSize::S1024,
        t_policy,
    )
    .await
    .expect_err("content policy error");
    assert!(matches!(policy_err, MediaError::ContentPolicy { .. }));

    let snap_after_policy =
        MediaQuotaTracker::snapshot(&storage, &scope, t_policy).expect("snap after policy");
    assert_eq!(snap_after_policy.images_used_today, 1);
    assert_eq!(snap_after_policy.image_cooldown_remaining_secs, 0);

    // Request 3: immediately retryable at the same timestamp; identical PNG deduplicates by SHA-256.
    let asset2 = generate_image(
        &cfg,
        &storage,
        &media_root,
        &scope,
        "Чистый фон без людей",
        ImageSize::S1024,
        t_policy,
    )
    .await
    .expect("deduplicated image generation");
    assert_eq!(asset2.id, asset1.id);
    assert_eq!(asset2.sha256, asset1.sha256);

    let snap_final =
        MediaQuotaTracker::snapshot(&storage, &scope, t_policy).expect("snap after dedup");
    assert_eq!(snap_final.images_used_today, 2);
    assert_eq!(
        quota_event_states(&db_path, MediaKind::Image),
        vec![
            MediaQuotaState::Confirmed.as_str(),
            MediaQuotaState::Rejected.as_str(),
            MediaQuotaState::Confirmed.as_str(),
        ]
    );
    assert_eq!(usage_event_count(&db_path), 0);

    let requests = server.finish();
    assert_eq!(requests.len(), 3, "invalid prompts must not hit HTTP");
    assert!(requests[0].request_line.starts_with("POST /v1/images/generations "));
    assert_eq!(
        requests[0].authorization.as_deref(),
        Some("Bearer demo-media-token-001")
    );
    let req0_json: Value = serde_json::from_str(&requests[0].body).expect("parse image req");
    assert_eq!(req0_json["response_format"], "b64_json");
    assert_eq!(req0_json["size"], "1024x1024");
    assert_eq!(req0_json["n"], 1);
}

#[tokio::test]
async fn russian_tts_chunks_resume_after_502_without_regenerating_chunk_one() {
    let tmp = TempDir::new("mock-tts-502");
    let db_path = tmp.join("state.db");
    let media_root = tmp.join("media");
    let storage = Storage::open(&db_path).expect("open storage");

    let text = long_russian_narration(3_200);
    let chunks = split_speech_chunks(&text);
    assert!(chunks.len() >= 2, "expected >= 2 chunks for ~3200 chars");
    for chunk in &chunks {
        let len = chunk.chars().count();
        assert!(len > 0 && len <= TTS_CHUNK_TARGET_CHARS);
        assert!(len <= TTS_HARD_MAX_CHARS);
    }
    assert_eq!(chunks.len(), 2, "test fixture expects exactly 2 chunks");

    let mp3_chunk_1 = valid_mp3_fixture("chunk-one-russian");
    let mp3_chunk_2 = valid_mp3_fixture("chunk-two-russian");
    let err_502 = json!({
        "error": {
            "code": "tts_failed",
            "message": "temporary upstream failure"
        }
    });

    let server = MockMediaServer::start(vec![
        MockResponse::mp3(mp3_chunk_1.clone()),
        MockResponse::json("502 Bad Gateway", &err_502),
        MockResponse::mp3(mp3_chunk_2.clone()),
    ]);
    let cfg = MediaClientConfig::new(&server.base_url, TEST_TOKEN);
    let scope = cfg.scope_key();
    let t0 = BASE_UTC_DAY_START + 900;

    let project = create_storyboard_project(
        &storage,
        "Озвучка проверка",
        AspectRatio::Portrait9x16,
        30,
        &default_storyboard_scenes(),
        t0,
    )
    .expect("create project");

    let assets = generate_speech_chunks_resumable(
        &cfg,
        &storage,
        &media_root,
        &scope,
        &text,
        VoicePreset::Svetlana,
        Some(project.project.id),
        Some(project.scenes[0].id),
        &[0, 0],
        t0,
    )
    .await
    .expect("resumable russian tts");

    assert_eq!(assets.len(), 2);
    for (asset, expected) in assets.iter().zip([&mp3_chunk_1, &mp3_chunk_2]) {
        assert_eq!(asset.kind, MediaKind::Speech);
        assert_eq!(asset.mime, "audio/mpeg");
        let path = resolve_asset_path(&media_root, asset).expect("resolve mp3");
        let bytes = fs::read(path).expect("read mp3");
        assert_eq!(&bytes, expected);
        assert_eq!(detect_audio_mime(&bytes), Some(("audio/mpeg", "mp3")));
    }

    let jobs = list_project_jobs(&storage, project.project.id).expect("list project jobs");
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0].state, MediaJobState::Succeeded);
    assert_eq!(jobs[0].attempts, 1);
    assert_eq!(jobs[1].state, MediaJobState::Succeeded);
    assert_eq!(jobs[1].attempts, 2);

    assert_eq!(
        quota_event_states(&db_path, MediaKind::Speech),
        vec![
            MediaQuotaState::Confirmed.as_str(),
            MediaQuotaState::Rejected.as_str(),
            MediaQuotaState::Confirmed.as_str(),
        ]
    );
    let snap = MediaQuotaTracker::snapshot(&storage, &scope, t0).expect("speech snapshot");
    assert_eq!(snap.speech_used_today, 2);
    assert_eq!(usage_event_count(&db_path), 0);

    let requests = server.finish();
    assert_eq!(requests.len(), 3, "chunk 1 must run once; only chunk 2 retries");
    for req in &requests {
        assert!(req.request_line.starts_with("POST /v1/audio/speech "));
    }
    let body0: Value = serde_json::from_str(&requests[0].body).expect("req 0 json");
    let body1: Value = serde_json::from_str(&requests[1].body).expect("req 1 json");
    let body2: Value = serde_json::from_str(&requests[2].body).expect("req 2 json");
    assert_eq!(body0["input"], chunks[0]);
    assert_eq!(body1["input"], chunks[1]);
    assert_eq!(body2["input"], chunks[1]);
    assert_eq!(body0["voice"], "svetlana");
    assert_eq!(body0["response_format"], "mp3");
}

#[test]
fn restart_recovery_completes_scene_three_and_invalidates_only_scene_two_image() {
    let tmp = TempDir::new("restart-storyboard");
    let db_path = tmp.join("state.db");
    let media_root = tmp.join("media");
    let scope = "acct-restart-qa";
    let t0 = BASE_UTC_DAY_START + 1_200;

    let project_id;
    let scene_ids;
    let img1_id;
    let aud1_id;
    let img2_id;
    let aud2_id;
    let img1_job_id;
    let img2_job_id;
    let aud1_job_id;
    let aud2_job_id;

    {
        let storage = Storage::open(&db_path).expect("open storage");
        let bundle = create_storyboard_project(
            &storage,
            "Ролик из трёх сцен",
            AspectRatio::Portrait9x16,
            30,
            &default_storyboard_scenes(),
            t0,
        )
        .expect("create 3-scene storyboard");
        project_id = bundle.project.id;
        scene_ids = bundle.scenes.iter().map(|s| s.id).collect::<Vec<_>>();
        assert_eq!(scene_ids.len(), 3);

        let quota = MediaQuotaTracker::snapshot(&storage, scope, t0).expect("initial quota");
        let initial_est = estimate_storyboard(&bundle.scenes, &quota);
        assert_eq!(initial_est.images_needed, 3);
        assert_eq!(initial_est.speech_chunks_needed, 3);
        assert_eq!(initial_est.text_credits_cost, 0);
        assert!(initial_est.min_wait_secs >= (2 * IMAGE_COOLDOWN_SECS) as u64);
        assert!(initial_est.fits_today);

        // Complete scenes 1 and 2 before simulated restart.
        let img1 = save_asset_bytes(
            &storage,
            &media_root,
            MediaKind::Image,
            &valid_png_1x1([10, 20, 30]),
            "png",
            "image/png",
            Some(1),
            Some(1),
            None,
            t0,
        )
        .expect("save img1");
        let aud1 = save_asset_bytes(
            &storage,
            &media_root,
            MediaKind::Speech,
            &valid_mp3_fixture("s1"),
            "mp3",
            "audio/mpeg",
            None,
            None,
            Some(4_000),
            t0,
        )
        .expect("save aud1");
        let img2 = save_asset_bytes(
            &storage,
            &media_root,
            MediaKind::Image,
            &valid_png_1x1([40, 50, 60]),
            "png",
            "image/png",
            Some(1),
            Some(1),
            None,
            t0,
        )
        .expect("save img2");
        let aud2 = save_asset_bytes(
            &storage,
            &media_root,
            MediaKind::Speech,
            &valid_mp3_fixture("s2"),
            "mp3",
            "audio/mpeg",
            None,
            None,
            Some(4_000),
            t0,
        )
        .expect("save aud2");

        img1_id = img1.id;
        aud1_id = aud1.id;
        img2_id = img2.id;
        aud2_id = aud2.id;

        set_scene_image(&storage, scene_ids[0], img1_id, t0).expect("set s1 img");
        set_scene_audio(&storage, scene_ids[0], aud1_id, Some(4_000), t0).expect("set s1 aud");
        set_scene_image(&storage, scene_ids[1], img2_id, t0).expect("set s2 img");
        set_scene_audio(&storage, scene_ids[1], aud2_id, Some(4_000), t0).expect("set s2 aud");

        img1_job_id = create_job(
            &storage,
            Some(project_id),
            Some(scene_ids[0]),
            MediaKind::Image,
            "{}",
            "h-img-1",
            t0,
        )
        .expect("job img1")
        .id;
        aud1_job_id = create_job(
            &storage,
            Some(project_id),
            Some(scene_ids[0]),
            MediaKind::Speech,
            "{}",
            "h-aud-1",
            t0,
        )
        .expect("job aud1")
        .id;
        img2_job_id = create_job(
            &storage,
            Some(project_id),
            Some(scene_ids[1]),
            MediaKind::Image,
            "{}",
            "h-img-2",
            t0,
        )
        .expect("job img2")
        .id;
        aud2_job_id = create_job(
            &storage,
            Some(project_id),
            Some(scene_ids[1]),
            MediaKind::Speech,
            "{}",
            "h-aud-2",
            t0,
        )
        .expect("job aud2")
        .id;
        for (jid, aid) in [
            (img1_job_id, img1_id),
            (aud1_job_id, aud1_id),
            (img2_job_id, img2_id),
            (aud2_job_id, aud2_id),
        ] {
            hubneuro_core::media::update_job_state(
                &storage,
                jid,
                MediaJobState::Succeeded,
                Some(aid),
                None,
                None,
                t0,
            )
            .expect("mark succeeded");
        }
    }

    // Reopen SQLite to simulate application restart.
    let img3_id;
    let aud3_id;
    let video_job_id;
    {
        let storage = Storage::open(&db_path).expect("reopen storage after restart");
        let reloaded = get_project_with_scenes(&storage, project_id)
            .expect("load project")
            .expect("project exists");
        let quota = MediaQuotaTracker::snapshot(&storage, scope, t0 + 10).expect("quota");
        let after_restart = estimate_storyboard(&reloaded.scenes, &quota);
        assert_eq!(after_restart.images_needed, 1);
        assert_eq!(after_restart.speech_chunks_needed, 1);
        assert_eq!(after_restart.text_credits_cost, 0);

        let img3 = save_asset_bytes(
            &storage,
            &media_root,
            MediaKind::Image,
            &valid_png_1x1([70, 80, 90]),
            "png",
            "image/png",
            Some(1),
            Some(1),
            None,
            t0 + 10,
        )
        .expect("save img3");
        let aud3 = save_asset_bytes(
            &storage,
            &media_root,
            MediaKind::Speech,
            &valid_mp3_fixture("s3"),
            "mp3",
            "audio/mpeg",
            None,
            None,
            Some(4_000),
            t0 + 10,
        )
        .expect("save aud3");
        img3_id = img3.id;
        aud3_id = aud3.id;

        set_scene_image(&storage, scene_ids[2], img3_id, t0 + 10).expect("set s3 img");
        set_scene_audio(&storage, scene_ids[2], aud3_id, Some(4_000), t0 + 10).expect("set s3 aud");

        let ready_bundle = get_project_with_scenes(&storage, project_id)
            .expect("load ready project")
            .expect("ready project exists");
        let ready_est = estimate_storyboard(&ready_bundle.scenes, &quota);
        assert_eq!(ready_est.images_needed, 0);
        assert_eq!(ready_est.speech_chunks_needed, 0);
        assert_eq!(ready_est.min_wait_secs, 0);

        video_job_id = create_job(
            &storage,
            Some(project_id),
            None,
            MediaKind::Video,
            "{}",
            "h-video-1",
            t0 + 15,
        )
        .expect("create video job")
        .id;

        // Invalidate only scene 2's image.
        let updated_s2 =
            invalidate_scene_image(&storage, scene_ids[1], t0 + 20).expect("invalidate s2 img");
        assert_eq!(updated_s2.image_asset_id, None);
        assert_eq!(updated_s2.audio_asset_id, Some(aud2_id));
    }

    // Reopen again to confirm invalidation persisted.
    let storage = Storage::open(&db_path).expect("reopen storage after invalidation");
    let final_bundle = get_project_with_scenes(&storage, project_id)
        .expect("load final project")
        .expect("final project exists");
    let quota = MediaQuotaTracker::snapshot(&storage, scope, t0 + 25).expect("final quota");
    let regen_est = estimate_storyboard(&final_bundle.scenes, &quota);
    assert_eq!(regen_est.images_needed, 1);
    assert_eq!(regen_est.speech_chunks_needed, 0);

    assert_eq!(final_bundle.scenes[0].image_asset_id, Some(img1_id));
    assert_eq!(final_bundle.scenes[0].audio_asset_id, Some(aud1_id));
    assert_eq!(final_bundle.scenes[1].image_asset_id, None);
    assert_eq!(final_bundle.scenes[1].audio_asset_id, Some(aud2_id));
    assert_eq!(final_bundle.scenes[2].image_asset_id, Some(img3_id));
    assert_eq!(final_bundle.scenes[2].audio_asset_id, Some(aud3_id));

    for aid in [img1_id, aud1_id, img2_id, aud2_id, img3_id, aud3_id] {
        let asset = get_asset(&storage, aid)
            .expect("get asset")
            .expect("asset row remains intact");
        assert!(asset_file_valid(&media_root, &asset));
    }

    assert_eq!(
        get_job(&storage, img1_job_id).expect("j").unwrap().state,
        MediaJobState::Succeeded
    );
    assert_eq!(
        get_job(&storage, aud1_job_id).expect("j").unwrap().state,
        MediaJobState::Succeeded
    );
    assert_eq!(
        get_job(&storage, aud2_job_id).expect("j").unwrap().state,
        MediaJobState::Succeeded
    );
    assert_eq!(
        get_job(&storage, img2_job_id).expect("j").unwrap().state,
        MediaJobState::Cancelled
    );
    assert_eq!(
        get_job(&storage, video_job_id).expect("j").unwrap().state,
        MediaJobState::Cancelled
    );
}

#[test]
fn ffmpeg_staging_isolates_cyrillic_spaces_and_apostrophes_from_filtergraph() {
    let tmp = TempDir::new("ffmpeg-staging");
    let media_root = tmp.join("media");
    let host_dir = tmp.join("Мои ролики '2026'/Проект №1");
    fs::create_dir_all(&host_dir).expect("create cyrillic workspace path");

    let img_path = host_dir.join("Кадр 'первый' №1.png");
    let aud_path = host_dir.join("Озвучка 'сцены' 1.mp3");
    let final_out = host_dir.join("Итог '2026'.mp4");
    fs::write(&img_path, valid_png_1x1([200, 100, 50])).expect("write img");
    fs::write(&aud_path, valid_mp3_fixture("cyrillic-stage")).expect("write mp3");

    let srt = "1\n00:00:00,000 --> 00:00:04,000\nПривет, мир '2026'!\n\n";
    let durations = [4_000u64];
    let plan = prepare_storyboard_staging(
        &media_root,
        42,
        AspectRatio::Portrait9x16,
        &[img_path],
        &[Some(aud_path)],
        &durations,
        Some(srt),
        final_out.clone(),
    )
    .expect("prepare staging");

    assert_eq!(plan.image_files, vec!["i000.png"]);
    assert_eq!(plan.audio_files, vec!["a000.mp3"]);
    assert_eq!(plan.subtitles_file.as_deref(), Some("subs.srt"));
    assert_eq!(plan.graph_file, "graph.txt");

    let staged_subs = fs::read_to_string(plan.staging_dir.join("subs.srt")).expect("read subs");
    assert_eq!(staged_subs, srt);

    let graph_disk = fs::read_to_string(plan.staging_dir.join("graph.txt")).expect("read graph");
    assert_eq!(graph_disk, plan.filtergraph);
    assert!(graph_disk.contains("subtitles=filename=subs.srt:charenc=UTF-8"));
    assert!(graph_disk.is_ascii(), "graph.txt must be pure ASCII");

    let host_dir_str = host_dir.to_string_lossy();
    let final_out_str = final_out.to_string_lossy();
    assert!(!graph_disk.contains(host_dir_str.as_ref()));
    assert!(!graph_disk.contains(final_out_str.as_ref()));
    assert!(!graph_disk.contains("Мои ролики"));
    assert!(!graph_disk.contains("Проект"));
    assert!(!graph_disk.contains("'2026'"));
    assert!(!graph_disk.contains("/tmp/"));
    assert!(!graph_disk.contains("C:\\"));

    // Verify no single quotes leak into filename references (zoompan expressions wrap math in '...').
    let non_zoompan_lines: Vec<&str> = graph_disk
        .lines()
        .flat_map(|line| line.split(','))
        .filter(|segment| !segment.contains("zoompan=") && !segment.contains("iw/zoom") && !segment.contains("ih/zoom"))
        .collect();
    for seg in non_zoompan_lines {
        assert!(
            !seg.contains('\''),
            "unexpected apostrophe outside zoompan expression: {seg}"
        );
    }

    let args = build_ffmpeg_render_args(&plan, 30, &durations);
    let has_pair = |a: &str, b: &str| args.windows(2).any(|w| w[0] == a && w[1] == b);
    assert!(has_pair("-protocol_whitelist", "file"));
    assert!(has_pair("-filter_complex_script", "graph.txt"));
    assert!(args.iter().all(|arg| arg.is_ascii()));
    assert!(args.iter().all(|arg| !arg.contains("'2026'")));
    assert!(args.iter().all(|arg| !arg.contains(host_dir_str.as_ref())));
}

#[test]
fn typed_edit_ops_enforce_validation_workspace_jail_and_non_destructive_output() {
    let tmp = TempDir::new("edit-ops-jail");
    let ws = tmp.join("workspace");
    let media_root = tmp.join("media");
    fs::create_dir_all(&ws).expect("create workspace");
    let outside_video = tmp.join("outside.mp4");
    fs::write(&outside_video, b"outside").expect("write outside");
    let source_video = ws.join("clip.mp4");
    fs::write(&source_video, b"fake-mp4-data").expect("write source video");
    let audio_file = ws.join("voice.mp3");
    fs::write(&audio_file, valid_mp3_fixture("edit")).expect("write audio");
    let srt_file = ws.join("subs.srt");
    fs::write(&srt_file, "1\n00:00:00,000 --> 00:00:01,500\nТест\n\n").expect("write srt");

    let jail = WorkspaceJail::new(&ws).expect("create jail");

    // Valid Trim / Crop / Compress ops produce safe staging args and distinct *_edit.mp4 output.
    let trim = prepare_edit_command(
        &jail,
        &media_root,
        "clip.mp4",
        &EditOp::Trim {
            start_ms: 500,
            end_ms: 2_500,
        },
        None,
        Some(10_000),
    )
    .expect("prepare trim");
    let canonical_source = jail.root().join("clip.mp4");
    assert_ne!(trim.output_path, canonical_source);
    assert_eq!(trim.output_path, suggest_edit_output_path(&canonical_source));
    assert!(trim.output_path.ends_with("clip_edit.mp4"));
    assert!(trim.args.windows(2).any(|w| w[0] == "-protocol_whitelist" && w[1] == "file"));
    assert!(trim.args.windows(2).any(|w| w[0] == "-ss" && w[1] == "0.500"));
    assert!(trim.args.windows(2).any(|w| w[0] == "-t" && w[1] == "2.000"));

    let crop = prepare_edit_command(
        &jail,
        &media_root,
        "clip.mp4",
        &EditOp::Crop {
            aspect: AspectRatio::Landscape16x9,
        },
        None,
        Some(10_000),
    )
    .expect("prepare crop");
    assert_ne!(crop.output_path, source_video);
    let crop_graph = crop.filtergraph.expect("crop filtergraph");
    assert!(crop_graph.contains("1920:1080"));
    assert!(crop.staging_dir.join("graph.txt").is_file());
    assert!(
        crop.args
            .windows(2)
            .any(|w| w[0] == "-filter_complex_script" && w[1] == "graph.txt")
    );

    let compress = prepare_edit_command(
        &jail,
        &media_root,
        "clip.mp4",
        &EditOp::Compress { target_mb: 10 },
        None,
        Some(10_000),
    )
    .expect("prepare compress");
    assert_ne!(compress.output_path, source_video);
    assert!(compress.args.iter().any(|a| a == "-b:v"));
    assert!(compress.args.iter().any(|a| a == "-maxrate"));
    assert!(compress.args.iter().any(|a| a == "-bufsize"));

    // Invalid numeric bounds rejected.
    assert!(matches!(
        validate_edit_op(&EditOp::Trim {
            start_ms: 2_000,
            end_ms: 2_000
        }),
        Err(MediaError::InvalidInput(_))
    ));
    assert!(matches!(
        validate_edit_op(&EditOp::Trim {
            start_ms: 3_000,
            end_ms: 1_000
        }),
        Err(MediaError::InvalidInput(_))
    ));
    assert!(matches!(
        validate_edit_op(&EditOp::Trim {
            start_ms: 1_000,
            end_ms: 1_100
        }),
        Err(MediaError::InvalidInput(_))
    ));
    assert!(matches!(
        validate_edit_op(&EditOp::Compress { target_mb: 0 }),
        Err(MediaError::InvalidInput(_))
    ));

    // Overwriting source video is rejected.
    assert!(matches!(
        prepare_edit_command(
            &jail,
            &media_root,
            "clip.mp4",
            &EditOp::Crop {
                aspect: AspectRatio::Portrait9x16
            },
            Some("clip.mp4"),
            Some(10_000),
        ),
        Err(MediaError::InvalidInput(_))
    ));

    // Path traversal blocked by WorkspaceJail for input, output, audio, and subtitles.
    assert!(matches!(
        prepare_edit_command(
            &jail,
            &media_root,
            "../outside.mp4",
            &EditOp::Compress { target_mb: 5 },
            None,
            Some(10_000),
        ),
        Err(MediaError::Jail(_))
    ));
    assert!(matches!(
        prepare_edit_command(
            &jail,
            &media_root,
            "clip.mp4",
            &EditOp::Compress { target_mb: 5 },
            Some("../outside.mp4"),
            Some(10_000),
        ),
        Err(MediaError::Jail(_))
    ));
    assert!(matches!(
        prepare_edit_command(
            &jail,
            &media_root,
            "clip.mp4",
            &EditOp::ReplaceAudio {
                audio_path: "../outside.mp3".to_owned()
            },
            None,
            Some(10_000),
        ),
        Err(MediaError::Jail(_))
    ));
    assert!(matches!(
        prepare_edit_command(
            &jail,
            &media_root,
            "clip.mp4",
            &EditOp::BurnSubtitles {
                srt_path: "../outside.srt".to_owned()
            },
            None,
            Some(10_000),
        ),
        Err(MediaError::Jail(_))
    ));

    // Existing *_edit.mp4 advances suffix to avoid collision.
    fs::write(ws.join("clip_edit.mp4"), b"existing").expect("create existing edit");
    let next_suggested = suggest_edit_output_path(&source_video);
    assert!(next_suggested.ends_with("clip_edit_2.mp4"));
    assert_ne!(next_suggested, source_video);
}

#[test]
fn export_storyboard_bundle_succeeds_without_ffmpeg() {
    let tmp = TempDir::new("export-bundle");
    let db_path = tmp.join("state.db");
    let media_root = tmp.join("media");
    let export_dir = tmp.join("Экспорт комплекта");
    let storage = Storage::open(&db_path).expect("open storage");
    let t0 = BASE_UTC_DAY_START + 2_000;

    let scenes = default_storyboard_scenes();
    let bundle = create_storyboard_project(
        &storage,
        "Тестовый комплект",
        AspectRatio::Portrait9x16,
        30,
        &scenes,
        t0,
    )
    .expect("create project");

    let mut expected_pngs = Vec::new();
    let mut expected_mp3s = Vec::new();
    for (idx, scene) in bundle.scenes.iter().enumerate() {
        let png = valid_png_1x1([10 + idx as u8 * 40, 80, 180]);
        let mp3 = valid_mp3_fixture(&format!("export-scene-{idx}"));
        let img = save_asset_bytes(
            &storage,
            &media_root,
            MediaKind::Image,
            &png,
            "png",
            "image/png",
            Some(1),
            Some(1),
            None,
            t0,
        )
        .expect("save png");
        let aud = save_asset_bytes(
            &storage,
            &media_root,
            MediaKind::Speech,
            &mp3,
            "mp3",
            "audio/mpeg",
            None,
            None,
            Some(4_000),
            t0,
        )
        .expect("save mp3");
        set_scene_image(&storage, scene.id, img.id, t0).expect("attach img");
        set_scene_audio(&storage, scene.id, aud.id, Some(4_000), t0).expect("attach aud");
        expected_pngs.push(png);
        expected_mp3s.push(mp3);
    }

    let report = export_storyboard_bundle(&storage, &media_root, bundle.project.id, &export_dir)
        .expect("export bundle without ffmpeg");
    assert_eq!(report.scene_count, 3);
    assert!(report.has_subtitles);
    assert!(report.has_audio);

    for idx in 0..3 {
        let num = idx + 1;
        let png_bytes =
            fs::read(export_dir.join(format!("{num:02}_scene.png"))).expect("read exported png");
        assert_eq!(png_bytes, expected_pngs[idx]);
        assert_eq!(detect_image_mime(&png_bytes), Some(("image/png", "png")));

        let mp3_bytes =
            fs::read(export_dir.join(format!("{num:02}_voice.mp3"))).expect("read exported mp3");
        assert_eq!(mp3_bytes, expected_mp3s[idx]);
        assert_eq!(detect_audio_mime(&mp3_bytes), Some(("audio/mpeg", "mp3")));
    }

    let srt = fs::read_to_string(export_dir.join("subtitles.srt")).expect("read utf-8 srt");
    assert!(srt.contains("00:00:00,000 --> 00:00:04,000"));
    for scene in &scenes {
        assert!(srt.contains(&scene.narration));
    }

    let timeline_raw =
        fs::read_to_string(export_dir.join("timeline.json")).expect("read timeline.json");
    let timeline: Value = serde_json::from_str(&timeline_raw).expect("parse timeline json");
    assert_eq!(timeline["title"], "Тестовый комплект");
    assert_eq!(timeline["aspect"], "9:16");
    assert_eq!(timeline["width"], 1080);
    assert_eq!(timeline["height"], 1920);
    assert_eq!(timeline["fps"], 30);
    assert_eq!(timeline["total_duration_ms"], 12_000);
    assert_eq!(timeline["subtitles_file"], "subtitles.srt");
    let timeline_scenes = timeline["scenes"].as_array().expect("scenes array");
    assert_eq!(timeline_scenes.len(), 3);
    assert_eq!(timeline_scenes[0]["image_file"], "01_scene.png");
    assert_eq!(timeline_scenes[0]["audio_file"], "01_voice.mp3");

    let readme = fs::read_to_string(export_dir.join("README_EXPORT.txt")).expect("read readme");
    assert!(!readme.trim().is_empty());
    assert!(readme.contains("01_scene.png"));
    assert!(readme.contains("01_voice.mp3"));
    assert!(readme.contains("subtitles.srt"));
    assert!(readme.contains("timeline.json"));
}
