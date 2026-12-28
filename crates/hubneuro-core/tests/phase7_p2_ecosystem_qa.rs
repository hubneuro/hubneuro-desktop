#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hubneuro_core::{
    AcpHostContext, AcpRuntimeAdapter, AgentEvent, AppConfig, CANCEL_GRACE_MS,
    CapabilityEnforcement, CliRuntimeAdapter, ConsentStatus, ConsentStore, DOCTOR_SCHEMA_VERSION,
    DoctorInput, ExternalCapabilities, ExternalRuntimeError, GatewayMode,
    GatewayProxy, GatewayProxyConfig, GatewayProxyError, MANIFEST_SCHEMA_VERSION, MediaKind,
    MediaProfileStore, PerFolderWriteLock, ProcessEnvConfig, ProfileMode, RuntimeManifest,
    RuntimeProtocol, SCHEMA_VERSION, STDERR_RING_CAPACITY, SecretError, SecretStore, SecretString,
    SetupAction, SetupContext, SetupPlan, Storage, SupervisedProcess, TurnStopReason,
    WorkspaceJail, execute_setup_plan, isolated_profile_dir, media_profile_keychain_account,
    run_acp_turn, run_doctor, validate_media_profile_url,
};
use rusqlite::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};

const CANARY_UPSTREAM_SECRET: &str = "canary-upstream-secret-token-987654321";
const CANARY_MEDIA_SECRET: &str = "canary-media-byok-secret-123456789";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-phase7-qa-{tag}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct EmptySecretStore;

impl SecretStore for EmptySecretStore {
    fn get(&self, _account: &str) -> Result<Option<SecretString>, SecretError> {
        Ok(None)
    }

    fn set(&self, _account: &str, _secret: &SecretString) -> Result<(), SecretError> {
        Ok(())
    }

    fn delete(&self, _account: &str) -> Result<(), SecretError> {
        Ok(())
    }
}

const LEGACY_SCHEMA_V5: &str = r#"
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

CREATE TABLE media_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    mime TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    width INTEGER,
    height INTEGER,
    duration_ms INTEGER,
    created_at INTEGER NOT NULL,
    UNIQUE(kind, sha256)
);

CREATE INDEX idx_media_assets_kind_created ON media_assets(kind, created_at DESC, id DESC);

CREATE TABLE media_projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    aspect TEXT NOT NULL,
    fps INTEGER NOT NULL DEFAULT 30,
    render_spec_json TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE media_scenes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES media_projects(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    prompt TEXT NOT NULL,
    narration TEXT NOT NULL,
    voice TEXT NOT NULL,
    image_asset_id INTEGER REFERENCES media_assets(id) ON DELETE SET NULL,
    audio_asset_id INTEGER REFERENCES media_assets(id) ON DELETE SET NULL,
    duration_ms INTEGER NOT NULL DEFAULT 4000,
    revision INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX idx_media_scenes_project_pos ON media_scenes(project_id, position, id);

CREATE TABLE media_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER REFERENCES media_projects(id) ON DELETE CASCADE,
    scene_id INTEGER REFERENCES media_scenes(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    input_json TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    output_asset_id INTEGER REFERENCES media_assets(id) ON DELETE SET NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_run_at INTEGER,
    lease_until INTEGER,
    error_code TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX idx_media_jobs_state_next ON media_jobs(state, next_run_at, id);
CREATE INDEX idx_media_jobs_project_scene ON media_jobs(project_id, scene_id, kind, id);
CREATE INDEX idx_media_jobs_input_hash ON media_jobs(kind, input_hash, state);

CREATE TABLE media_job_deps (
    job_id INTEGER NOT NULL REFERENCES media_jobs(id) ON DELETE CASCADE,
    depends_on_job_id INTEGER NOT NULL REFERENCES media_jobs(id) ON DELETE CASCADE,
    PRIMARY KEY (job_id, depends_on_job_id)
);

CREATE TABLE media_quota_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    kind TEXT NOT NULL,
    job_id INTEGER REFERENCES media_jobs(id) ON DELETE SET NULL,
    attempt_id TEXT NOT NULL UNIQUE,
    utc_day TEXT NOT NULL,
    state TEXT NOT NULL,
    requested_at INTEGER NOT NULL,
    completed_at INTEGER
);

CREATE INDEX idx_media_quota_events_day ON media_quota_events(scope, kind, utc_day, state);

CREATE TABLE media_rate_limits (
    scope TEXT NOT NULL,
    kind TEXT NOT NULL,
    next_allowed_at INTEGER NOT NULL DEFAULT 0,
    blocked_until INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (scope, kind)
);

CREATE TABLE project_memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folder_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('fact', 'convention', 'decision')),
    body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 4096),
    tokens INTEGER NOT NULL CHECK (tokens BETWEEN 1 AND 200),
    origin TEXT NOT NULL CHECK (origin IN ('auto', 'manual')),
    source_path TEXT,
    source_hash TEXT,
    pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(folder_id, body)
);

CREATE INDEX idx_project_memory_folder ON project_memory(folder_id, updated_at DESC, id ASC);
"#;

fn find_python3() -> PathBuf {
    let candidates: &[&str] = if cfg!(windows) {
        &["python3.exe", "python.exe"]
    } else {
        &["python3"]
    };
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !dir.is_absolute() {
                continue;
            }
            for name in candidates {
                let candidate = dir.join(name);
                if !candidate.is_file() {
                    continue;
                }
                let ok = std::process::Command::new(&candidate)
                    .arg("--version")
                    .output()
                    .ok()
                    .is_some_and(|out| {
                        out.status.success()
                            && (String::from_utf8_lossy(&out.stdout).contains("Python 3")
                                || String::from_utf8_lossy(&out.stderr).contains("Python 3"))
                    });
                if ok {
                    return dunce::canonicalize(&candidate).unwrap_or(candidate);
                }
            }
        }
    }
    panic!("python3 executable not found in PATH");
}

fn manifest_for_python(
    id: &str,
    python: &Path,
    args: Vec<String>,
    protocol: RuntimeProtocol,
    capabilities: ExternalCapabilities,
) -> RuntimeManifest {
    RuntimeManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        id: id.to_owned(),
        display_name: format!("Mock {id}"),
        executable: python.to_path_buf(),
        args,
        protocol,
        profile: ProfileMode::Isolated,
        capabilities,
        gateway: GatewayMode::LocalProxy,
    }
}

async fn read_http_head_and_body(stream: &mut TcpStream) -> (String, String, Vec<u8>) {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).await.expect("read http headers");
        assert!(n > 0, "unexpected EOF reading HTTP headers");
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let request_line = head.lines().next().unwrap_or("").to_owned();
    let content_length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await.expect("read http body");
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    (request_line, head, body)
}

async fn send_raw_http(addr: std::net::SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect proxy");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write raw request");
    stream.flush().await.expect("flush raw request");
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut resp))
        .await
        .expect("proxy response timed out")
        .expect("read proxy response");
    String::from_utf8_lossy(&resp).into_owned()
}

fn parse_status_code(raw_response: &str) -> u16 {
    raw_response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("valid HTTP status line")
}

#[tokio::test]
async fn stderr_32mib_no_newline_does_not_deadlock_acp_handshake() {
    let tmp = TempDir::new("stderr-32m");
    let python = find_python3();
    let script_path = tmp.path().join("mock_stderr_32m.py");
    fs::write(
        &script_path,
        concat!(
            "import json\n",
            "import sys\n",
            "chunk = b'E' * 65536\n",
            "for _ in range(512):\n",
            "    sys.stderr.buffer.write(chunk)\n",
            "sys.stderr.buffer.flush()\n",
            "line = sys.stdin.readline()\n",
            "if line:\n",
            "    req = json.loads(line)\n",
            "    resp = {\n",
            "        'jsonrpc': '2.0',\n",
            "        'id': req['id'],\n",
            "        'result': {'protocolVersion': 1, 'agentCapabilities': {}},\n",
            "    }\n",
            "    sys.stdout.write(json.dumps(resp) + '\\n')\n",
            "    sys.stdout.flush()\n",
        ),
    )
    .expect("write mock script");

    let storage = Storage::in_memory().expect("storage");
    let manifest = manifest_for_python(
        "stderr-flood",
        &python,
        vec!["-u".to_owned(), script_path.to_string_lossy().into_owned()],
        RuntimeProtocol::AcpStdio,
        ExternalCapabilities::default(),
    );
    ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("grant consent");
    let verified = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("verified");
    let env_cfg = ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &manifest.id));

    let started = Instant::now();
    let mut adapter =
        AcpRuntimeAdapter::start_verified(verified, manifest, tmp.path(), &env_cfg)
            .expect("start adapter");
    let init_result = adapter
        .initialize(Duration::from_secs(5), None)
        .await
        .expect("handshake must succeed without deadlock");
    let elapsed = started.elapsed();

    assert_eq!(init_result["protocolVersion"], 1);
    assert!(
        elapsed < Duration::from_secs(5),
        "handshake took too long: {elapsed:?}"
    );
    let ring_len = adapter.stderr_len();
    assert!(ring_len > 0, "stderr ring should capture flushed bytes");
    assert!(
        ring_len <= STDERR_RING_CAPACITY,
        "stderr ring exceeded cap: {ring_len} > {STDERR_RING_CAPACITY}"
    );
    let tail = adapter.stderr_snapshot();
    assert!(!tail.contains('\n'), "unexpected newline in stderr tail");
    assert!(
        tail.bytes().all(|b| b == b'E'),
        "stderr tail should contain only mock payload bytes"
    );

    let _ = adapter
        .shutdown(Duration::from_millis(CANCEL_GRACE_MS))
        .await;
}

#[test]
fn consent_store_enforces_advanced_mode_and_blocks_tampered_binary_or_manifest() {
    let tmp = TempDir::new("consent-v6");
    let db_path = tmp.path().join("hubneuro.sqlite");
    let old_session_id: i64;
    {
        let conn = Connection::open(&db_path).expect("open raw v5 db");
        conn.execute_batch(LEGACY_SCHEMA_V5).expect("seed v5 schema");
        conn.execute_batch("PRAGMA user_version = 5;")
            .expect("set user_version=5");
        conn.execute(
            "INSERT INTO sessions (title, workspace_root, mode, model, created_at, updated_at) \
             VALUES ('legacy-v5', '/tmp/ws', 'auto', 'mock-model', 100, 100)",
            [],
        )
        .expect("insert v5 session");
        old_session_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO project_memory \
             (folder_id, kind, body, tokens, origin, pinned, created_at, updated_at) \
             VALUES ('folder-a', 'fact', 'keep-this-fact', 4, 'manual', 1, 100, 100)",
            [],
        )
        .expect("insert v5 memory");
    }

    let storage = Storage::open(&db_path).expect("migrate v5 -> v6");
    assert_eq!(storage.schema_version().expect("version"), SCHEMA_VERSION);
    assert_eq!(SCHEMA_VERSION, 9);
    assert!(storage.quick_check().expect("quick_check"));
    assert_eq!(
        storage
            .get_session(old_session_id)
            .expect("get session")
            .expect("session preserved")
            .title,
        "legacy-v5"
    );
    {
        let raw = Connection::open(&db_path).expect("inspect migrated db");
        let user_version: i64 = raw
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .expect("read user_version");
        assert_eq!(user_version, 9);
        let consents_exists: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'runtime_consents'",
                [],
                |row| row.get(0),
            )
            .expect("check runtime_consents");
        assert_eq!(consents_exists, 1);
        let memory_count: i64 = raw
            .query_row("SELECT COUNT(*) FROM project_memory", [], |row| row.get(0))
            .expect("check project_memory");
        assert_eq!(memory_count, 1);
    }

    let bin_path = tmp.path().join(if cfg!(windows) {
        "mock-runtime.exe"
    } else {
        "mock-runtime"
    });
    fs::write(&bin_path, b"mock-binary-v1").expect("write mock binary");

    let mut manifest = manifest_for_python(
        "consent-qa",
        &bin_path,
        vec!["--stdio".to_owned()],
        RuntimeProtocol::AcpStdio,
        ExternalCapabilities::default(),
    );
    let initial_manifest_hash = manifest.canonical_manifest_sha256();

    assert!(matches!(
        ConsentStore::verify_before_spawn(&storage, false, &manifest),
        Err(ExternalRuntimeError::AdvancedModeDisabled)
    ));
    assert!(matches!(
        ConsentStore::verify_before_spawn(&storage, true, &manifest),
        Err(ExternalRuntimeError::ConsentRequired { .. })
    ));

    let consent = ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("grant");
    assert_eq!(consent.manifest_sha256, initial_manifest_hash);
    assert_eq!(consent.executable_sha256.len(), 64);

    let verified = ConsentStore::verify_before_spawn(&storage, true, &manifest)
        .expect("valid consent should allow spawn verification");
    assert_eq!(verified.sha256(), consent.executable_sha256);
    // Release the open read-only guard handle before overwriting the binary on Windows.
    drop(verified);

    // Flip 1 byte in the executable on disk.
    fs::write(&bin_path, b"mock-binary-w1").expect("tamper binary");
    assert!(matches!(
        ConsentStore::verify_before_spawn(&storage, true, &manifest),
        Err(ExternalRuntimeError::ConsentRequired { .. })
    ));
    assert!(matches!(
        ConsentStore::check_consent_status(&storage, &manifest).expect("status"),
        ConsentStatus::ExecutableChanged { .. }
    ));

    // Restore original binary, then mutate manifest arguments.
    fs::write(&bin_path, b"mock-binary-v1").expect("restore binary");
    manifest.args.push("--extra-arg".to_owned());
    assert_ne!(manifest.canonical_manifest_sha256(), initial_manifest_hash);
    assert!(matches!(
        ConsentStore::verify_before_spawn(&storage, true, &manifest),
        Err(ExternalRuntimeError::ConsentRequired { .. })
    ));
    assert!(matches!(
        ConsentStore::check_consent_status(&storage, &manifest).expect("status"),
        ConsentStatus::ManifestChanged { .. }
    ));
}

#[tokio::test]
async fn gateway_proxy_isolates_canary_secret_enforces_one_time_token_and_blocks_redirects() {
    let tmp = TempDir::new("proxy-isolation");

    // Insecure loopback upstream must be rejected without the explicit test escape hatch.
    let blocked = GatewayProxy::start(
        GatewayProxyConfig {
            upstream_base_url: "http://127.0.0.1:1/v1".to_owned(),
            api_key: SecretString::new(CANARY_UPSTREAM_SECRET),
            one_time_token: true,
            ledger: None,
            allow_insecure_upstream_for_test: false,
        },
        hubneuro_core::Cancellation::new(),
    )
    .await;
    assert!(matches!(blocked, Err(GatewayProxyError::InsecureUpstreamBlocked)));

    // Trap HTTP server: must receive zero requests when upstream returns 302.
    let trap_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind trap");
    let trap_port = trap_listener.local_addr().expect("trap addr").port();
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_task = Arc::clone(&trap_hits);
    let trap_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = trap_listener.accept().await else {
                break;
            };
            trap_hits_task.fetch_add(1, Ordering::SeqCst);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    // Mock upstream HTTP server.
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
    let upstream_auths = Arc::new(Mutex::new(Vec::<String>::new()));
    let upstream_auths_task = Arc::clone(&upstream_auths);
    let redirect_mode = Arc::new(AtomicBool::new(false));
    let redirect_mode_task = Arc::clone(&redirect_mode);
    let upstream_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = upstream_listener.accept().await else {
                break;
            };
            let (_req_line, head, _body) = read_http_head_and_body(&mut stream).await;
            if let Some(auth) = head.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("authorization")
                    .then(|| value.trim().to_owned())
            }) {
                upstream_auths_task
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(auth);
            }
            if redirect_mode_task.load(Ordering::SeqCst) {
                let body = format!("leaked-error-body:{CANARY_UPSTREAM_SECRET}");
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{trap_port}/steal\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else {
                let body = r#"{"data":[{"id":"mock-model"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
            let _ = stream.flush().await;
        }
    });

    // Proxy 1: one-time token isolation.
    let proxy1 = GatewayProxy::start(
        GatewayProxyConfig {
            upstream_base_url: format!("http://{upstream_addr}/v1"),
            api_key: SecretString::new(CANARY_UPSTREAM_SECRET),
            one_time_token: true,
            ledger: None,
            allow_insecure_upstream_for_test: true,
        },
        hubneuro_core::Cancellation::new(),
    )
    .await
    .expect("start proxy1");
    let proxy1_token = proxy1.token.expose_secret().to_owned();
    let proxy1_dbg = format!("{proxy1:?}");
    assert!(!proxy1_dbg.contains(CANARY_UPSTREAM_SECRET));
    assert!(!proxy1_dbg.contains(&proxy1_token));

    let env_cfg = ProcessEnvConfig::isolated(tmp.path().join("iso"))
        .with_proxy(&proxy1.base_url, &proxy1_token);
    let env_pairs = env_cfg.build_env(Path::new("/usr/bin/env"));
    for (k, v) in &env_pairs {
        let key_str = k.to_string_lossy();
        let val_str = v.to_string_lossy();
        assert!(
            !key_str.contains(CANARY_UPSTREAM_SECRET) && !val_str.contains(CANARY_UPSTREAM_SECRET),
            "canary leaked into child env entry {key_str}"
        );
    }
    assert!(
        env_pairs
            .iter()
            .any(|(k, v)| k == "HUBNEURO_PROXY_TOKEN" && v == proxy1_token.as_str())
    );

    let host1 = format!("127.0.0.1:{}", proxy1.bind_addr.port());
    let models_req1 = format!(
        "GET /v1/models HTTP/1.1\r\nHost: {host1}\r\nAuthorization: Bearer {proxy1_token}\r\nConnection: close\r\n\r\n"
    );
    let first_resp = send_raw_http(proxy1.bind_addr, &models_req1).await;
    assert_eq!(parse_status_code(&first_resp), 200, "{first_resp}");
    assert!(first_resp.contains("mock-model"), "{first_resp}");
    assert!(!first_resp.contains(CANARY_UPSTREAM_SECRET));

    let expected_auth = format!("Bearer {CANARY_UPSTREAM_SECRET}");
    assert_eq!(
        upstream_auths
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_slice(),
        std::slice::from_ref(&expected_auth)
    );

    // Second request reusing the one-time token must fail with 401.
    let second_resp = send_raw_http(proxy1.bind_addr, &models_req1).await;
    assert_eq!(parse_status_code(&second_resp), 401, "{second_resp}");
    assert!(!second_resp.contains(CANARY_UPSTREAM_SECRET));
    proxy1.stop().await;

    // Proxy 2: host/origin/route filtering and redirect blocking.
    let proxy2 = GatewayProxy::start(
        GatewayProxyConfig {
            upstream_base_url: format!("http://{upstream_addr}/v1"),
            api_key: SecretString::new(CANARY_UPSTREAM_SECRET),
            one_time_token: false,
            ledger: None,
            allow_insecure_upstream_for_test: true,
        },
        hubneuro_core::Cancellation::new(),
    )
    .await
    .expect("start proxy2");
    let proxy2_token = proxy2.token.expose_secret().to_owned();
    let host2 = format!("127.0.0.1:{}", proxy2.bind_addr.port());

    let bad_host_req = format!(
        "GET /v1/models HTTP/1.1\r\nHost: evil.example:80\r\nAuthorization: Bearer {proxy2_token}\r\nConnection: close\r\n\r\n"
    );
    let bad_host_code = parse_status_code(&send_raw_http(proxy2.bind_addr, &bad_host_req).await);
    assert!(
        matches!(bad_host_code, 400 | 403 | 404),
        "unexpected bad Host status: {bad_host_code}"
    );

    let origin_req = format!(
        "GET /v1/models HTTP/1.1\r\nHost: {host2}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {proxy2_token}\r\nConnection: close\r\n\r\n"
    );
    let origin_code = parse_status_code(&send_raw_http(proxy2.bind_addr, &origin_req).await);
    assert!(
        matches!(origin_code, 400 | 403 | 404),
        "unexpected Origin status: {origin_code}"
    );

    let admin_req = format!(
        "GET /v1/admin HTTP/1.1\r\nHost: {host2}\r\nAuthorization: Bearer {proxy2_token}\r\nConnection: close\r\n\r\n"
    );
    let admin_code = parse_status_code(&send_raw_http(proxy2.bind_addr, &admin_req).await);
    assert!(
        matches!(admin_code, 400 | 403 | 404),
        "unexpected /v1/admin status: {admin_code}"
    );

    redirect_mode.store(true, Ordering::SeqCst);
    let redirect_req = format!(
        "GET /v1/models HTTP/1.1\r\nHost: {host2}\r\nAuthorization: Bearer {proxy2_token}\r\nConnection: close\r\n\r\n"
    );
    let redirect_resp = send_raw_http(proxy2.bind_addr, &redirect_req).await;
    assert_eq!(parse_status_code(&redirect_resp), 302, "{redirect_resp}");
    assert!(
        !redirect_resp.contains(CANARY_UPSTREAM_SECRET),
        "proxy leaked canary in redirect error body: {redirect_resp}"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "redirect trap server must never be contacted"
    );
    proxy2.stop().await;

    // Doctor JSON output must never expose the configured API key canary.
    let cfg = AppConfig::default().with_api_key(CANARY_UPSTREAM_SECRET);
    let doctor_report = run_doctor(DoctorInput {
        config: Some(&cfg),
        db_path: Some(&tmp.path().join("missing.sqlite")),
        runtimes_dir: Some(&tmp.path().join("missing-runtimes")),
        media_profiles_path: Some(&tmp.path().join("missing-media.json")),
        ffmpeg_override: Some(&tmp.path().join("missing-ffmpeg")),
        secret_store: Some(&EmptySecretStore),
    });
    assert_eq!(doctor_report.schema_version, DOCTOR_SCHEMA_VERSION);
    let doctor_json = doctor_report
        .to_json_pretty()
        .expect("serialize doctor report");
    assert!(
        !doctor_json.contains(CANARY_UPSTREAM_SECRET),
        "doctor JSON leaked canary secret: {doctor_json}"
    );

    upstream_task.abort();
    trap_task.abort();
}

#[tokio::test]
async fn gateway_proxy_hung_sse_and_supervised_process_cancel_within_three_seconds() {
    let release_upstream = Arc::new(Notify::new());
    let release_task = Arc::clone(&release_upstream);

    let sse_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind sse upstream");
    let sse_addr = sse_listener.local_addr().expect("sse addr");
    let upstream_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = sse_listener.accept().await {
            let _ = read_http_head_and_body(&mut stream).await;
            let first_event = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n";
            let chunk = format!("{:x}\r\n{first_event}\r\n", first_event.len());
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(chunk.as_bytes()).await;
            let _ = stream.flush().await;
            release_task.notified().await;
        }
    });

    let cancel = hubneuro_core::Cancellation::new();
    let proxy = GatewayProxy::start(
        GatewayProxyConfig {
            upstream_base_url: format!("http://{sse_addr}/v1"),
            api_key: SecretString::new(CANARY_UPSTREAM_SECRET),
            one_time_token: false,
            ledger: None,
            allow_insecure_upstream_for_test: true,
        },
        cancel.clone(),
    )
    .await
    .expect("start sse proxy");

    let mut client = TcpStream::connect(proxy.bind_addr)
        .await
        .expect("connect sse proxy");
    let payload = r#"{"model":"mock","stream":true,"messages":[]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        proxy.bind_addr.port(),
        proxy.token.expose_secret(),
        payload.len()
    );
    client
        .write_all(req.as_bytes())
        .await
        .expect("send chat completion request");
    client.flush().await.expect("flush request");

    let mut received = Vec::new();
    let mut buf = [0u8; 1024];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&received).contains("hi") {
            let n = client.read(&mut buf).await.expect("read sse chunk");
            assert!(n > 0, "SSE stream closed before first chunk arrived");
            received.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("first SSE chunk did not arrive in time");

    let sse_cancel_started = Instant::now();
    cancel.cancel();
    let drain_res = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match client.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(
        drain_res.is_ok(),
        "hung SSE client socket did not close within 3 seconds"
    );
    proxy.stop().await;
    assert!(
        sse_cancel_started.elapsed() <= Duration::from_secs(3),
        "SSE cancellation + proxy stop exceeded 3 seconds: {:?}",
        sse_cancel_started.elapsed()
    );

    release_upstream.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(1), upstream_task).await;

    // Separate check: sleeping SupervisedProcess terminates promptly on shutdown_with_cancel.
    let tmp = TempDir::new("supervised-cancel");
    let python = find_python3();
    let storage = Storage::in_memory().expect("storage");
    let manifest = manifest_for_python(
        "sleeper",
        &python,
        vec![
            "-u".to_owned(),
            "-c".to_owned(),
            "import time; time.sleep(60)".to_owned(),
        ],
        RuntimeProtocol::NdjsonOneShot,
        ExternalCapabilities::default(),
    );
    ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("grant sleeper");
    let verified = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("verified");
    let env_cfg = ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &manifest.id));
    let mut proc = SupervisedProcess::spawn_verified(verified, &manifest, tmp.path(), &env_cfg)
        .expect("spawn sleeper");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let proc_cancel_started = Instant::now();
    let exit_code = proc
        .shutdown_with_cancel(Duration::from_millis(200))
        .await
        .expect("shutdown sleeping process");
    let proc_elapsed = proc_cancel_started.elapsed();
    assert!(
        proc_elapsed <= Duration::from_secs(3),
        "sleeping process shutdown exceeded 3 seconds: {proc_elapsed:?}"
    );
    assert!(
        exit_code.is_none(),
        "expected force-kill (None exit code), got {exit_code:?}"
    );
}

#[tokio::test]
async fn acp_adapter_and_ndjson_cli_adapter_handle_events_and_host_mediated_fs() {
    let tmp = TempDir::new("acp-and-cli");
    let python = find_python3();
    let workspace = tmp.path().join("workspace");
    let lock_dir = tmp.path().join("locks");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::create_dir_all(&lock_dir).expect("create lock dir");

    let acp_script = tmp.path().join("mock_acp.py");
    fs::write(
        &acp_script,
        concat!(
            "import json\n",
            "import sys\n",
            "def send(obj):\n",
            "    sys.stdout.write(json.dumps(obj) + '\\n')\n",
            "    sys.stdout.flush()\n",
            "for line in sys.stdin:\n",
            "    line = line.strip()\n",
            "    if not line:\n",
            "        continue\n",
            "    msg = json.loads(line)\n",
            "    method = msg.get('method')\n",
            "    if method == 'initialize':\n",
            "        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': 1, 'agentCapabilities': {}}})\n",
            "    elif method == 'session/new':\n",
            "        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'sessionId': 'mock-sess-1'}})\n",
            "    elif method == 'session/prompt':\n",
            "        send({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': 'mock-sess-1', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': 'Привет из ACP'}}}})\n",
            "        send({'jsonrpc': '2.0', 'id': 100, 'method': 'fs/write_text_file', 'params': {'path': 'no-session.txt', 'content': 'blocked\\n'}})\n",
            "        no_sess_reply = json.loads(sys.stdin.readline())\n",
            "        no_session_denied = 'error' in no_sess_reply\n",
            "        send({'jsonrpc': '2.0', 'id': 101, 'method': 'fs/write_text_file', 'params': {'sessionId': 'mock-sess-1', 'path': 'note.txt', 'content': 'saved-by-acp\\n'}})\n",
            "        fs_reply = json.loads(sys.stdin.readline())\n",
            "        fs_ok = ('result' in fs_reply) and ('error' not in fs_reply)\n",
            "        send({'jsonrpc': '2.0', 'id': 102, 'method': 'terminal/create', 'params': {'sessionId': 'mock-sess-1', 'command': 'echo blocked'}})\n",
            "        term_reply = json.loads(sys.stdin.readline())\n",
            "        term_denied = 'error' in term_reply\n",
            "        send({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': 'mock-sess-1', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': f' | no_session_denied={no_session_denied};fs_ok={fs_ok};terminal_denied={term_denied}'}}}})\n",
            "        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'stopReason': 'end_turn'}})\n",
        ),
    )
    .expect("write acp script");

    let storage = Storage::in_memory().expect("storage");
    let session_id = storage
        .create_session(
            "acp-qa",
            &workspace.to_string_lossy(),
            "auto",
            "mock-model",
        )
        .expect("create session");
    let jail = WorkspaceJail::new(&workspace).expect("workspace jail");
    let write_lock = PerFolderWriteLock::new();

    let acp_caps = ExternalCapabilities {
        read: CapabilityEnforcement::HostMediated,
        write: CapabilityEnforcement::HostMediated,
        terminal: CapabilityEnforcement::Disabled,
        network: CapabilityEnforcement::Disabled,
    };
    let acp_manifest = manifest_for_python(
        "mock-acp",
        &python,
        vec![
            "-X".to_owned(),
            "utf8".to_owned(),
            "-u".to_owned(),
            acp_script.to_string_lossy().into_owned(),
        ],
        RuntimeProtocol::AcpStdio,
        acp_caps,
    );
    ConsentStore::grant_consent(&storage, &acp_manifest, 1_700_000_000).expect("grant acp");
    let acp_verified =
        ConsentStore::verify_before_spawn(&storage, true, &acp_manifest).expect("verify acp");
    let acp_env = ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &acp_manifest.id));

    let (tx, mut rx) = mpsc::channel(64);
    let consumer = tokio::spawn(async move {
        let mut combined_text = String::new();
        let mut done_stop_reason = None;
        let mut done_checkpoints = Vec::new();
        let mut saw_acp_write_approval = false;
        while let Some(event) = rx.recv().await {
            match event {
                AgentEvent::ApprovalRequired {
                    tool_name,
                    request,
                    reply,
                    ..
                } => {
                    assert_eq!(tool_name, "acp_write");
                    assert_eq!(request.tool, "acp_write");
                    assert!(request.diff.is_some(), "acp_write approval must include diff");
                    saw_acp_write_approval = true;
                    let _ = reply.send(hubneuro_core::ApprovalChoice::ApproveOnce);
                }
                AgentEvent::TextDelta(chunk) => combined_text.push_str(&chunk),
                AgentEvent::Done {
                    stop_reason,
                    checkpoint_ids,
                    ..
                } => {
                    done_stop_reason = Some(stop_reason);
                    done_checkpoints = checkpoint_ids;
                }
                _ => {}
            }
        }
        (
            combined_text,
            done_stop_reason,
            done_checkpoints,
            saw_acp_write_approval,
        )
    });

    let checkpoints = tokio::time::timeout(
        Duration::from_secs(10),
        run_acp_turn(
            acp_verified,
            &acp_manifest,
            &workspace,
            &acp_env,
            "write note",
            AcpHostContext {
                jail: Some(&jail),
                storage: Some(&storage),
                write_lock: Some(&write_lock),
                lock_dir: Some(&lock_dir),
                session_id,
                capabilities: acp_caps,
                cancellation: None,
                approval_timeout: Some(Duration::from_secs(5)),
            },
            tx,
        ),
    )
    .await
    .expect("acp turn timed out")
    .expect("acp turn failed");

    let (combined_text, done_stop_reason, done_checkpoints, saw_acp_write_approval) =
        consumer.await.expect("consumer task");

    assert!(saw_acp_write_approval, "expected explicit ApproveOnce for acp_write");
    assert!(
        !workspace.join("no-session.txt").exists(),
        "request without sessionId must not create files"
    );
    assert!(
        combined_text.contains("Привет из ACP"),
        "missing ACP greeting in {combined_text:?}"
    );
    assert!(
        combined_text.contains("no_session_denied=True;fs_ok=True;terminal_denied=True"),
        "unexpected ACP host mediation result: {combined_text:?}"
    );
    assert_eq!(done_stop_reason, Some(TurnStopReason::EndTurn));
    assert_eq!(checkpoints.len(), 1);
    assert_eq!(done_checkpoints, checkpoints);

    assert_eq!(
        fs::read_to_string(workspace.join("note.txt")).expect("read note.txt"),
        "saved-by-acp\n"
    );
    let stored_checkpoints = storage.list_checkpoints(session_id).expect("list checkpoints");
    assert_eq!(stored_checkpoints.len(), 1);
    assert_eq!(stored_checkpoints[0].id, checkpoints[0]);
    let cp_files = storage
        .list_checkpoint_files(checkpoints[0])
        .expect("list checkpoint files");
    assert_eq!(cp_files.len(), 1);
    assert_eq!(cp_files[0].rel_path, "note.txt");
    assert!(!cp_files[0].existed);
    assert!(cp_files[0].after_sha256.is_some(), "checked post-write hash must be recorded");

    // NdjsonOneShot must close stdin (EOF) so sys.stdin.read() returns immediately.
    let ndjson_script = tmp.path().join("mock_ndjson.py");
    fs::write(
        &ndjson_script,
        concat!(
            "import json\n",
            "import sys\n",
            "raw = sys.stdin.read()\n",
            "req = json.loads(raw)\n",
            "sys.stdout.write(json.dumps({'type': 'delta', 'text': 'eof-ok:' + req['prompt']}) + '\\n')\n",
            "sys.stdout.write(json.dumps({'type': 'done', 'stop_reason': 'end_turn'}) + '\\n')\n",
            "sys.stdout.flush()\n",
        ),
    )
    .expect("write ndjson script");

    let ndjson_manifest = manifest_for_python(
        "mock-ndjson",
        &python,
        vec![
            "-X".to_owned(),
            "utf8".to_owned(),
            "-u".to_owned(),
            ndjson_script.to_string_lossy().into_owned(),
        ],
        RuntimeProtocol::NdjsonOneShot,
        ExternalCapabilities::default(),
    );
    ConsentStore::grant_consent(&storage, &ndjson_manifest, 1_700_000_000).expect("grant ndjson");
    let ndjson_verified =
        ConsentStore::verify_before_spawn(&storage, true, &ndjson_manifest).expect("verify ndjson");
    let ndjson_env =
        ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &ndjson_manifest.id));
    let cli_adapter = CliRuntimeAdapter::new(ndjson_manifest).expect("cli adapter");

    let (cli_tx, mut cli_rx) = mpsc::channel(32);
    tokio::time::timeout(
        Duration::from_secs(5),
        cli_adapter.run_prompt(
            ndjson_verified,
            &workspace,
            &ndjson_env,
            "ping-ndjson",
            None,
            cli_tx,
        ),
    )
    .await
    .expect("ndjson turn timed out (stdin EOF missing?)")
    .expect("ndjson turn failed");

    let mut cli_text = String::new();
    let mut cli_done = false;
    while let Ok(event) = cli_rx.try_recv() {
        match event {
            AgentEvent::TextDelta(chunk) => cli_text.push_str(&chunk),
            AgentEvent::Done { stop_reason, .. } => {
                assert_eq!(stop_reason, TurnStopReason::EndTurn);
                cli_done = true;
            }
            _ => {}
        }
    }
    assert_eq!(cli_text, "eof-ok:ping-ndjson");
    assert!(cli_done, "missing AgentEvent::Done from NdjsonOneShot");
}

#[tokio::test]
async fn setup_plan_rolls_back_config_and_returns_to_native_on_failure() {
    let tmp = TempDir::new("setup-rollback");
    let config_path = tmp.path().join("config.json");
    let runtimes_dir = tmp.path().join("runtimes");
    fs::create_dir_all(&runtimes_dir).expect("create runtimes dir");

    let original_config = br#"{"advanced_mode":true,"marker":"keep-me"}"#;
    fs::write(&config_path, original_config).expect("write initial config");

    let storage = Storage::open(tmp.path().join("state.sqlite")).expect("open sqlite");
    let dummy_bin = tmp.path().join(if cfg!(windows) {
        "unconsented.exe"
    } else {
        "unconsented"
    });
    fs::write(&dummy_bin, b"dummy-bin").expect("write dummy bin");

    let manifest = manifest_for_python(
        "rollback-rt",
        &dummy_bin,
        vec!["--stdio".to_owned()],
        RuntimeProtocol::AcpStdio,
        ExternalCapabilities::default(),
    );

    let plan = SetupPlan::new(vec![
        SetupAction::BackupConfig,
        SetupAction::CreateProfile("rollback-rt".to_owned()),
        SetupAction::InstallManifest(manifest),
        SetupAction::VerifyHandshake("rollback-rt".to_owned()),
    ]);
    let ctx = SetupContext {
        config_path: &config_path,
        runtimes_dir: &runtimes_dir,
        storage: &storage,
        advanced_mode: true,
        workspace_dir: tmp.path(),
        handshake_timeout: Duration::from_secs(2),
    };

    // No consent granted -> VerifyHandshake fails predictably and rolls back.
    let report = execute_setup_plan(&plan, &ctx).await;
    assert!(report.rolled_back, "expected rollback report: {report:?}");
    assert!(report.active_runtime_native);
    assert!(report.error.is_some());
    assert_eq!(
        fs::read(&config_path).expect("read restored config"),
        original_config
    );
    assert!(
        !runtimes_dir.join("rollback-rt.json").exists(),
        "partially installed manifest must be removed by rollback"
    );
    assert!(
        !isolated_profile_dir(&runtimes_dir, "rollback-rt").exists(),
        "newly created profile dir must be removed by rollback"
    );
}

#[test]
fn byok_media_profile_binds_key_to_canonical_origin_and_rejects_insecure_urls() {
    assert!(validate_media_profile_url("http://example.com/v1", false).is_err());
    assert!(validate_media_profile_url("https://user:pass@example.com/v1", false).is_err());

    let (_url, origin) =
        validate_media_profile_url("https://Media.Example.COM/v1/images", false)
            .expect("valid https url");
    assert_eq!(origin, "https://media.example.com:443");

    #[derive(Default)]
    struct MockOsStore(Mutex<std::collections::HashMap<String, SecretString>>);
    impl SecretStore for MockOsStore {
        fn get(&self, account: &str) -> Result<Option<SecretString>, SecretError> {
            Ok(self.0.lock().unwrap().get(account).cloned())
        }
        fn set(&self, account: &str, secret: &SecretString) -> Result<(), SecretError> {
            self.0.lock().unwrap().insert(account.to_owned(), secret.clone());
            Ok(())
        }
        fn delete(&self, account: &str) -> Result<(), SecretError> {
            self.0.lock().unwrap().remove(account);
            Ok(())
        }
    }

    let tmp = TempDir::new("byok-media");
    let profiles_path = tmp.path().join("media_profiles.json");
    let secrets = MockOsStore::default();

    let profile = MediaProfileStore::upsert_profile(
        &profiles_path,
        &secrets,
        "studio-one",
        "Studio One",
        "https://Media.Example.COM/v1/images",
        "img-model-1",
        vec![MediaKind::Image],
        Some(&SecretString::new(CANARY_MEDIA_SECRET)),
        false,
    )
    .expect("upsert profile");

    let expected_account =
        media_profile_keychain_account("studio-one", "https://media.example.com:443");
    assert_eq!(profile.keychain_account, expected_account);
    assert!(profile.keychain_account.starts_with("media-byok:studio-one:"));

    let raw_json = fs::read_to_string(&profiles_path).expect("read profiles json");
    assert!(
        !raw_json.contains(CANARY_MEDIA_SECRET),
        "media profiles JSON must never persist raw secret"
    );
    assert_eq!(
        secrets
            .get(&expected_account)
            .expect("get secret")
            .expect("secret stored")
            .expose_secret(),
        CANARY_MEDIA_SECRET
    );
    assert_eq!(
        MediaProfileStore::get_profile_api_key(&secrets, &profile)
            .expect("get profile key")
            .expect("key present")
            .expose_secret(),
        CANARY_MEDIA_SECRET
    );

    // Changing only the port changes the canonical origin and invalidates the old key.
    let changed_port = MediaProfileStore::upsert_profile(
        &profiles_path,
        &secrets,
        "studio-one",
        "Studio One",
        "https://media.example.com:8443/v1/images",
        "img-model-1",
        vec![MediaKind::Image],
        None,
        false,
    )
    .expect("upsert changed port");
    assert_ne!(changed_port.keychain_account, profile.keychain_account);
    assert!(
        MediaProfileStore::get_profile_api_key(&secrets, &changed_port)
            .expect("get key after port change")
            .is_none()
    );
    assert!(secrets.get(&profile.keychain_account).expect("old key deleted").is_none());

    // Store a key on :8443, then change host and verify invalidation again.
    let on_alt_port = MediaProfileStore::upsert_profile(
        &profiles_path,
        &secrets,
        "studio-one",
        "Studio One",
        "https://media.example.com:8443/v1/images",
        "img-model-1",
        vec![MediaKind::Image],
        Some(&SecretString::new("canary-media-byok-second-987654321")),
        false,
    )
    .expect("upsert alt port key");
    let changed_host = MediaProfileStore::upsert_profile(
        &profiles_path,
        &secrets,
        "studio-one",
        "Studio One",
        "https://other.example.com:8443/v1/images",
        "img-model-1",
        vec![MediaKind::Image],
        None,
        false,
    )
    .expect("upsert changed host");
    assert_ne!(changed_host.keychain_account, on_alt_port.keychain_account);
    assert!(
        MediaProfileStore::get_profile_api_key(&secrets, &changed_host)
            .expect("get key after host change")
            .is_none()
    );
    assert!(
        secrets
            .get(&on_alt_port.keychain_account)
            .expect("alt port key deleted")
            .is_none()
    );

    assert!(MediaProfileStore::delete_profile(&profiles_path, &secrets, "studio-one").expect("del"));
}
