//! Integration QA suite for Phase 12B — ACP Write Guard, cancellation,
//! permission safety, and checked post-write checkpoint recording.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hubneuro_core::{
    AcpHostContext, AgentEvent, ApprovalChoice, Cancellation, CapabilityEnforcement,
    CheckpointError, CheckpointManager, ConsentStore, ExternalCapabilities, ExternalRuntimeError,
    GatewayMode, MANIFEST_SCHEMA_VERSION, PerFolderWriteLock, ProcessEnvConfig, ProfileMode,
    RuntimeManifest, RuntimeProtocol, Storage, StorageError, TurnStopReason, WorkspaceJail,
    digest_bytes, digest_to_hex, isolated_profile_dir, run_acp_turn,
};
use rusqlite::Connection;
use tokio::sync::mpsc;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-acp-guard-{prefix}-{}-{seq}",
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

fn find_python3() -> PathBuf {
    for name in ["python3", "python"] {
        if let Ok(output) = std::process::Command::new(name)
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            && output.status.success()
        {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if !path.is_empty() {
                return PathBuf::from(path);
            }
        }
    }
    panic!("python3 is required for ACP guard integration tests");
}

fn acp_caps() -> ExternalCapabilities {
    ExternalCapabilities {
        read: CapabilityEnforcement::HostMediated,
        write: CapabilityEnforcement::HostMediated,
        terminal: CapabilityEnforcement::Disabled,
        network: CapabilityEnforcement::Disabled,
    }
}

fn build_manifest(id: &str, python: &Path, script: &Path) -> RuntimeManifest {
    RuntimeManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        id: id.to_owned(),
        display_name: format!("ACP {id}"),
        executable: python.to_path_buf(),
        args: vec![
            "-X".to_owned(),
            "utf8".to_owned(),
            "-u".to_owned(),
            script.to_string_lossy().into_owned(),
        ],
        protocol: RuntimeProtocol::AcpStdio,
        profile: ProfileMode::Isolated,
        gateway: GatewayMode::Disabled,
        capabilities: acp_caps(),
    }
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write mock acp script");
    path
}

fn has_temp_files(dir: &Path) -> bool {
    fs::read_dir(dir)
        .expect("read workspace dir")
        .flatten()
        .any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .contains(".hubneuro-acp-")
        })
}

fn setup_env(name: &str) -> (TempDir, PathBuf, PathBuf, PathBuf, WorkspaceJail, Storage, i64) {
    let tmp = TempDir::new(name);
    let workspace = tmp.path().join("проект тест");
    let lock_dir = tmp.path().join("locks");
    let db_path = tmp.path().join("state.db");
    fs::create_dir_all(&workspace).expect("workspace");
    fs::create_dir_all(&lock_dir).expect("lock_dir");
    let jail = WorkspaceJail::new(&workspace).expect("jail");
    let storage = Storage::open(&db_path).expect("storage open");
    let session_id = storage
        .create_session("acp-guard", &workspace.to_string_lossy(), "Code", "model")
        .expect("session");
    (tmp, workspace, lock_dir, db_path, jail, storage, session_id)
}

#[tokio::test]
async fn ask_deny_and_approve_session_write_zero_bytes_and_suppress_repeat() {
    let (tmp, workspace, lock_dir, _db_path, jail, storage, session_id) =
        setup_env("deny-and-session");
    let python = find_python3();
    let script = write_script(
        tmp.path(),
        "mock_deny.py",
        r#"import json, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    m = msg.get('method')
    if m == 'initialize':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': 1}})
    elif m == 'session/new':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'sessionId': 's-deny'}})
    elif m == 'session/prompt':
        send({'jsonrpc': '2.0', 'id': 1, 'method': 'fs/write_text_file', 'params': {'sessionId': 's-deny', 'path': 'a.txt', 'content': 'blocked\n'}})
        r1 = json.loads(sys.stdin.readline())
        send({'jsonrpc': '2.0', 'id': 2, 'method': 'fs/write_text_file', 'params': {'sessionId': 's-deny', 'path': 'a.txt', 'content': 'blocked\n'}})
        r2 = json.loads(sys.stdin.readline())
        send({'jsonrpc': '2.0', 'id': 3, 'method': 'fs/write_text_file', 'params': {'sessionId': 's-deny', 'path': 'b.txt', 'content': 'session-no\n'}})
        r3 = json.loads(sys.stdin.readline())
        summary = f"r1={r1.get('error',{}).get('code')};r2={r2.get('error',{}).get('code')};r3={r3.get('error',{}).get('code')}"
        send({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': 's-deny', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': summary}}}})
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'stopReason': 'end_turn'}})
"#,
    );
    let manifest = build_manifest("guard-deny", &python, &script);
    ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("grant");
    let verified = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("verify");
    let env_cfg = ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &manifest.id));
    let write_lock = PerFolderWriteLock::new();

    let (tx, mut rx) = mpsc::channel(16);
    let consumer = tokio::spawn(async move {
        let mut prompts = Vec::new();
        let mut text = String::new();
        while let Some(ev) = rx.recv().await {
            match ev {
                AgentEvent::ApprovalRequired {
                    tool_name,
                    request,
                    reply,
                    ..
                } => {
                    assert_eq!(tool_name, "acp_write");
                    prompts.push(request.target.clone());
                    if request.target == "a.txt" {
                        let _ = reply.send(ApprovalChoice::Deny);
                    } else {
                        let _ = reply.send(ApprovalChoice::ApproveForSession);
                    }
                }
                AgentEvent::TextDelta(t) => text.push_str(&t),
                _ => {}
            }
        }
        (prompts, text)
    });

    let cps = run_acp_turn(
        verified,
        &manifest,
        &workspace,
        &env_cfg,
        "test",
        AcpHostContext {
            jail: Some(&jail),
            storage: Some(&storage),
            write_lock: Some(&write_lock),
            lock_dir: Some(&lock_dir),
            session_id,
            capabilities: acp_caps(),
            cancellation: None,
            approval_timeout: Some(Duration::from_secs(5)),
        },
        tx,
    )
    .await
    .expect("turn ok");

    let (prompts, text) = consumer.await.expect("consumer");
    assert_eq!(prompts, vec!["a.txt", "b.txt"], "repeated denied a.txt must not re-prompt");
    assert_eq!(text, "r1=-32001;r2=-32001;r3=-32001");
    assert!(cps.is_empty());
    assert!(!workspace.join("a.txt").exists());
    assert!(!workspace.join("b.txt").exists());
}

#[tokio::test]
async fn rejects_rpc_before_session_new_and_missing_or_wrong_session_id() {
    let (tmp, workspace, lock_dir, _db_path, jail, storage, session_id) =
        setup_env("session-gating");
    let python = find_python3();
    fs::write(workspace.join("secret.txt"), "ok\n").expect("seed");
    let script = write_script(
        tmp.path(),
        "mock_sid.py",
        r#"import json, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()
early_err = False
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    m = msg.get('method')
    if m == 'initialize':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': 1}})
    elif m == 'session/new':
        send({'jsonrpc': '2.0', 'id': 1, 'method': 'fs/write_text_file', 'params': {'path': 'early.txt', 'content': 'no\n'}})
        er = json.loads(sys.stdin.readline())
        early_err = 'error' in er
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'sessionId': 'real-sid'}})
    elif m == 'session/prompt':
        send({'jsonrpc': '2.0', 'id': 2, 'method': 'fs/read_text_file', 'params': {'sessionId': 'wrong', 'path': 'secret.txt'}})
        rr = json.loads(sys.stdin.readline())
        send({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': 'wrong', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': 'LEAK'}}}})
        send({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': 'real-sid', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': f"early={early_err};read_err={'error' in rr}"}}}})
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'stopReason': 'end_turn'}})
"#,
    );
    let manifest = build_manifest("guard-sid", &python, &script);
    ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("grant");
    let verified = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("verify");
    let env_cfg = ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &manifest.id));
    let write_lock = PerFolderWriteLock::new();
    let (tx, mut rx) = mpsc::channel(16);

    let consumer = tokio::spawn(async move {
        let mut text = String::new();
        while let Some(ev) = rx.recv().await {
            if let AgentEvent::TextDelta(t) = ev {
                text.push_str(&t);
            }
        }
        text
    });

    run_acp_turn(
        verified,
        &manifest,
        &workspace,
        &env_cfg,
        "sid check",
        AcpHostContext {
            jail: Some(&jail),
            storage: Some(&storage),
            write_lock: Some(&write_lock),
            lock_dir: Some(&lock_dir),
            session_id,
            capabilities: acp_caps(),
            cancellation: None,
            approval_timeout: Some(Duration::from_secs(5)),
        },
        tx,
    )
    .await
    .expect("turn ok");

    let text = consumer.await.expect("consumer");
    assert_eq!(text, "early=True;read_err=True");
    assert!(!text.contains("LEAK"));
    assert!(!workspace.join("early.txt").exists());
}

#[tokio::test]
async fn file_changed_during_approval_conflicts_and_busy_lock_fails_cleanly() {
    let (tmp, workspace, lock_dir, _db_path, jail, storage, session_id) =
        setup_env("conflict-and-busy");
    let python = find_python3();
    fs::write(workspace.join("app.txt"), "v1\n").expect("seed app");
    let script = write_script(
        tmp.path(),
        "mock_conflict.py",
        r#"import json, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    m = msg.get('method')
    if m == 'initialize':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': 1}})
    elif m == 'session/new':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'sessionId': 's-conf'}})
    elif m == 'session/prompt':
        send({'jsonrpc': '2.0', 'id': 1, 'method': 'fs/write_text_file', 'params': {'sessionId': 's-conf', 'path': 'app.txt', 'content': 'v2\n'}})
        r1 = json.loads(sys.stdin.readline())
        send({'jsonrpc': '2.0', 'id': 2, 'method': 'fs/write_text_file', 'params': {'sessionId': 's-conf', 'path': 'busy.txt', 'content': 'nope\n'}})
        r2 = json.loads(sys.stdin.readline())
        send({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': 's-conf', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': f"c={r1.get('error',{}).get('code')};b={r2.get('error',{}).get('code')}"}}}})
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'stopReason': 'end_turn'}})
"#,
    );
    let manifest = build_manifest("guard-conflict", &python, &script);
    ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("grant");
    let verified = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("verify");
    let env_cfg = ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &manifest.id));
    let write_lock = PerFolderWriteLock::new();
    let (tx, mut rx) = mpsc::channel(16);

    let ws_clone = workspace.clone();
    let lock_dir_clone = lock_dir.clone();
    let jail_clone = jail.clone();
    let consumer = tokio::spawn(async move {
        let mut text = String::new();
        while let Some(ev) = rx.recv().await {
            match ev {
                AgentEvent::ApprovalRequired {
                    request, reply, ..
                } => {
                    if request.target == "app.txt" {
                        // Mutate target while user dialog is open.
                        fs::write(ws_clone.join("app.txt"), "external\n").expect("external write");
                        let _ = reply.send(ApprovalChoice::ApproveOnce);
                    } else {
                        // Must be able to acquire write lock during approval (no lease held in dialog!).
                        let lease = PerFolderWriteLock::new()
                            .try_acquire(&jail_clone, &lock_dir_clone)
                            .expect("lock must NOT be held during approval dialog");
                        let _ = reply.send(ApprovalChoice::ApproveOnce);
                        // Hold briefly so commit observes Busy.
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        drop(lease);
                    }
                }
                AgentEvent::TextDelta(t) => text.push_str(&t),
                _ => {}
            }
        }
        text
    });

    let cps = run_acp_turn(
        verified,
        &manifest,
        &workspace,
        &env_cfg,
        "conflict",
        AcpHostContext {
            jail: Some(&jail),
            storage: Some(&storage),
            write_lock: Some(&write_lock),
            lock_dir: Some(&lock_dir),
            session_id,
            capabilities: acp_caps(),
            cancellation: None,
            approval_timeout: Some(Duration::from_secs(5)),
        },
        tx,
    )
    .await
    .expect("turn ok");

    let text = consumer.await.expect("consumer");
    assert_eq!(text, "c=-32006;b=-32005");
    assert!(cps.is_empty());
    assert_eq!(fs::read_to_string(workspace.join("app.txt")).expect("read"), "external\n");
    assert!(!workspace.join("busy.txt").exists());
    assert!(!has_temp_files(&workspace));
}

#[tokio::test]
async fn permission_request_never_fabricates_missing_option_id() {
    let (tmp, workspace, lock_dir, _db_path, jail, storage, session_id) =
        setup_env("permission-option");
    let python = find_python3();
    let script = write_script(
        tmp.path(),
        "mock_perm.py",
        r#"import json, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    m = msg.get('method')
    if m == 'initialize':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': 1}})
    elif m == 'session/new':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'sessionId': 's-perm'}})
    elif m == 'session/prompt':
        send({'jsonrpc': '2.0', 'id': 1, 'method': 'session/request_permission', 'params': {'sessionId': 's-perm', 'toolCall': {'toolCallId': 'tc1', 'title': 'run'}, 'options': [{'optionId': 'rej-1', 'kind': 'reject_once'}]}})
        pr = json.loads(sys.stdin.readline())
        outcome = pr.get('result', {}).get('outcome', {}).get('outcome')
        send({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': 's-perm', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': str(outcome)}}}})
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'stopReason': 'end_turn'}})
"#,
    );
    let manifest = build_manifest("guard-perm", &python, &script);
    ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("grant");
    let verified = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("verify");
    let env_cfg = ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &manifest.id));
    let write_lock = PerFolderWriteLock::new();
    let (tx, mut rx) = mpsc::channel(16);

    let consumer = tokio::spawn(async move {
        let mut text = String::new();
        while let Some(ev) = rx.recv().await {
            match ev {
                AgentEvent::ApprovalRequired { reply, .. } => {
                    let _ = reply.send(ApprovalChoice::ApproveOnce);
                }
                AgentEvent::TextDelta(t) => text.push_str(&t),
                _ => {}
            }
        }
        text
    });

    run_acp_turn(
        verified,
        &manifest,
        &workspace,
        &env_cfg,
        "perm",
        AcpHostContext {
            jail: Some(&jail),
            storage: Some(&storage),
            write_lock: Some(&write_lock),
            lock_dir: Some(&lock_dir),
            session_id,
            capabilities: acp_caps(),
            cancellation: None,
            approval_timeout: Some(Duration::from_secs(5)),
        },
        tx,
    )
    .await
    .expect("turn ok");

    assert_eq!(consumer.await.expect("consumer"), "cancelled");
}

#[tokio::test]
async fn cancel_under_full_queue_closed_ui_timeout_and_esc_race() {
    let (tmp, workspace, lock_dir, _db_path, jail, storage, session_id) =
        setup_env("cancel-timeout");
    let python = find_python3();
    let script = write_script(
        tmp.path(),
        "mock_wait.py",
        r#"import json, sys, time
def send(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    m = msg.get('method')
    if m == 'initialize':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': 1}})
    elif m == 'session/new':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'sessionId': 's-wait'}})
    elif m == 'session/prompt':
        send({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': 's-wait', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': 'fill'}}}})
        send({'jsonrpc': '2.0', 'id': 1, 'method': 'fs/write_text_file', 'params': {'sessionId': 's-wait', 'path': 'never.txt', 'content': 'bad\n'}})
        line2 = sys.stdin.readline()
        if not line2:
            time.sleep(30)
            break
        r1 = json.loads(line2)
        code = r1.get('error', {}).get('code')
        send({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': 's-wait', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': f"err={code}"}}}})
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'stopReason': 'end_turn'}})
"#,
    );
    let manifest = build_manifest("guard-wait", &python, &script);
    ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("grant");
    let env_cfg = ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &manifest.id));
    let write_lock = PerFolderWriteLock::new();

    // 1. Pre-cancelled turn.
    let pre_cancel = Cancellation::new();
    pre_cancel.cancel();
    let v1 = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("v1");
    let (tx1, _rx1) = mpsc::channel(4);
    let err1 = run_acp_turn(
        v1,
        &manifest,
        &workspace,
        &env_cfg,
        "pre",
        AcpHostContext {
            jail: Some(&jail),
            storage: Some(&storage),
            write_lock: Some(&write_lock),
            lock_dir: Some(&lock_dir),
            session_id,
            capabilities: acp_caps(),
            cancellation: Some(&pre_cancel),
            approval_timeout: Some(Duration::from_secs(5)),
        },
        tx1,
    )
    .await
    .unwrap_err();
    assert_eq!(err1, ExternalRuntimeError::Cancelled);

    // 2. Full event channel (capacity=1, never drained) + Esc cancellation.
    let full_cancel = Cancellation::new();
    let trigger = full_cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        trigger.cancel();
    });
    let v2 = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("v2");
    let (tx2, _rx2) = mpsc::channel(1);
    let started = Instant::now();
    let err2 = tokio::time::timeout(
        Duration::from_secs(5),
        run_acp_turn(
            v2,
            &manifest,
            &workspace,
            &env_cfg,
            "full",
            AcpHostContext {
                jail: Some(&jail),
                storage: Some(&storage),
                write_lock: Some(&write_lock),
                lock_dir: Some(&lock_dir),
                session_id,
                capabilities: acp_caps(),
                cancellation: Some(&full_cancel),
                approval_timeout: Some(Duration::from_secs(5)),
            },
            tx2,
        ),
    )
    .await
    .expect("cancel under full queue must not hang")
    .unwrap_err();
    assert_eq!(err2, ExternalRuntimeError::Cancelled);
    assert!(started.elapsed() < Duration::from_secs(4));

    // 3. Closed UI channel.
    let v3 = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("v3");
    let (tx3, rx3) = mpsc::channel(4);
    drop(rx3);
    let err3 = run_acp_turn(
        v3,
        &manifest,
        &workspace,
        &env_cfg,
        "closed",
        AcpHostContext {
            jail: Some(&jail),
            storage: Some(&storage),
            write_lock: Some(&write_lock),
            lock_dir: Some(&lock_dir),
            session_id,
            capabilities: acp_caps(),
            cancellation: None,
            approval_timeout: Some(Duration::from_secs(5)),
        },
        tx3,
    )
    .await
    .unwrap_err();
    assert_eq!(err3, ExternalRuntimeError::Cancelled);

    // 4. Timeout with silent UI (distinct from Denied/Cancelled).
    let v4 = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("v4");
    let (tx4, mut rx4) = mpsc::channel(16);
    let consumer4 = tokio::spawn(async move {
        let mut text = String::new();
        let mut _held_replies = Vec::new();
        while let Some(ev) = rx4.recv().await {
            match ev {
                AgentEvent::ApprovalRequired { reply, .. } => _held_replies.push(reply),
                AgentEvent::TextDelta(t) => text.push_str(&t),
                _ => {}
            }
        }
        text
    });
    run_acp_turn(
        v4,
        &manifest,
        &workspace,
        &env_cfg,
        "timeout",
        AcpHostContext {
            jail: Some(&jail),
            storage: Some(&storage),
            write_lock: Some(&write_lock),
            lock_dir: Some(&lock_dir),
            session_id,
            capabilities: acp_caps(),
            cancellation: None,
            approval_timeout: Some(Duration::from_millis(200)),
        },
        tx4,
    )
    .await
    .expect("timeout returns rpc error cleanly");
    assert!(consumer4.await.expect("c4").contains("err=-32008"));

    // 5. Esc/ApproveOnce race: cancel fired right as ApproveOnce arrives.
    let race_cancel = Cancellation::new();
    let rc = race_cancel.clone();
    let v5 = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("v5");
    let (tx5, mut rx5) = mpsc::channel(16);
    let consumer5 = tokio::spawn(async move {
        while let Some(ev) = rx5.recv().await {
            if let AgentEvent::ApprovalRequired { reply, .. } = ev {
                rc.cancel();
                let _ = reply.send(ApprovalChoice::ApproveOnce);
            }
        }
    });
    let err5 = run_acp_turn(
        v5,
        &manifest,
        &workspace,
        &env_cfg,
        "race",
        AcpHostContext {
            jail: Some(&jail),
            storage: Some(&storage),
            write_lock: Some(&write_lock),
            lock_dir: Some(&lock_dir),
            session_id,
            capabilities: acp_caps(),
            cancellation: Some(&race_cancel),
            approval_timeout: Some(Duration::from_secs(5)),
        },
        tx5,
    )
    .await
    .unwrap_err();
    consumer5.await.expect("c5");
    assert_eq!(err5, ExternalRuntimeError::Cancelled);
    assert!(!workspace.join("never.txt").exists());
}

#[tokio::test]
async fn snapshot_failure_and_checked_update_zero_rows() {
    let (tmp, workspace, lock_dir, db_path, jail, storage, session_id) =
        setup_env("snapshot-and-zero-rows");
    let python = find_python3();

    // Direct 0-row checked update test.
    let cp_id = CheckpointManager::snapshot_before_write(
        &storage,
        &jail,
        session_id,
        1,
        "seed",
        ["exists.txt"],
    )
    .expect("cp");
    let err = storage
        .update_checkpoint_file_after_checked(
            cp_id,
            "missing.txt",
            &digest_to_hex(&digest_bytes(b"x")),
            1,
            0,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        StorageError::CheckpointUpdateMismatch { rows: 0, .. }
    ));

    // Trigger snapshot failure via SQLite BEFORE INSERT trigger.
    let conn = Connection::open(&db_path).expect("raw sqlite");
    conn.execute_batch(
        "CREATE TRIGGER fail_cp_insert BEFORE INSERT ON checkpoints BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    )
    .expect("trigger");
    drop(conn);

    let script = write_script(
        tmp.path(),
        "mock_snap_fail.py",
        r#"import json, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    m = msg.get('method')
    if m == 'initialize':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': 1}})
    elif m == 'session/new':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'sessionId': 's-snap'}})
    elif m == 'session/prompt':
        send({'jsonrpc': '2.0', 'id': 1, 'method': 'fs/write_text_file', 'params': {'sessionId': 's-snap', 'path': 'fail.txt', 'content': 'no\n'}})
        r = json.loads(sys.stdin.readline())
        send({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': 's-snap', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': str(r.get('error',{}).get('code'))}}}})
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'stopReason': 'end_turn'}})
"#,
    );
    let manifest = build_manifest("guard-snap-fail", &python, &script);
    ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("grant");
    let verified = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("verify");
    let env_cfg = ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &manifest.id));
    let write_lock = PerFolderWriteLock::new();
    let (tx, mut rx) = mpsc::channel(16);

    let consumer = tokio::spawn(async move {
        let mut text = String::new();
        while let Some(ev) = rx.recv().await {
            match ev {
                AgentEvent::ApprovalRequired { reply, .. } => {
                    let _ = reply.send(ApprovalChoice::ApproveOnce);
                }
                AgentEvent::TextDelta(t) => text.push_str(&t),
                _ => {}
            }
        }
        text
    });

    run_acp_turn(
        verified,
        &manifest,
        &workspace,
        &env_cfg,
        "snap fail",
        AcpHostContext {
            jail: Some(&jail),
            storage: Some(&storage),
            write_lock: Some(&write_lock),
            lock_dir: Some(&lock_dir),
            session_id,
            capabilities: acp_caps(),
            cancellation: None,
            approval_timeout: Some(Duration::from_secs(5)),
        },
        tx,
    )
    .await
    .expect("turn ok");

    assert_eq!(consumer.await.expect("consumer"), "-32006");
    assert!(!workspace.join("fail.txt").exists());
    assert!(!has_temp_files(&workspace));
}

#[tokio::test]
async fn post_rename_failure_emits_unconfirmed_blocks_gate_and_persists_conflict() {
    let (tmp, workspace, lock_dir, db_path, jail, storage, session_id) =
        setup_env("post-rename-unconfirmed");
    let python = find_python3();

    // Fail the checked UPDATE on checkpoint_files AFTER rename succeeds.
    let conn = Connection::open(&db_path).expect("raw sqlite");
    conn.execute_batch(
        "CREATE TRIGGER fail_after_write BEFORE UPDATE ON checkpoint_files BEGIN SELECT RAISE(ABORT, 'simulated post-rename failure'); END;",
    )
    .expect("trigger");
    drop(conn);

    let script = write_script(
        tmp.path(),
        "mock_unconfirmed.py",
        r#"import json, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    m = msg.get('method')
    if m == 'initialize':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': 1}})
    elif m == 'session/new':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'sessionId': 's-unc'}})
    elif m == 'session/prompt':
        send({'jsonrpc': '2.0', 'id': 1, 'method': 'fs/write_text_file', 'params': {'sessionId': 's-unc', 'path': 'first.txt', 'content': 'written-once\n'}})
        r1 = json.loads(sys.stdin.readline())
        send({'jsonrpc': '2.0', 'id': 2, 'method': 'fs/write_text_file', 'params': {'sessionId': 's-unc', 'path': 'second.txt', 'content': 'must-block\n'}})
        r2 = json.loads(sys.stdin.readline())
        summary = f"r1={r1.get('error',{}).get('code')};r2={r2.get('error',{}).get('code')}"
        send({'jsonrpc': '2.0', 'method': 'session/update', 'params': {'sessionId': 's-unc', 'update': {'sessionUpdate': 'agent_message_chunk', 'content': {'type': 'text', 'text': summary}}}})
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'stopReason': 'end_turn'}})
"#,
    );
    let manifest = build_manifest("guard-unconfirmed", &python, &script);
    ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("grant");
    let verified = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("verify");
    let env_cfg = ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &manifest.id));
    let write_lock = PerFolderWriteLock::new();
    let (tx, mut rx) = mpsc::channel(16);

    let consumer = tokio::spawn(async move {
        let mut approval_count = 0usize;
        let mut unconfirmed = Vec::new();
        let mut text = String::new();
        let mut done_reason = None;
        let mut done_cps = Vec::new();
        while let Some(ev) = rx.recv().await {
            match ev {
                AgentEvent::ApprovalRequired { reply, .. } => {
                    approval_count += 1;
                    let _ = reply.send(ApprovalChoice::ApproveOnce);
                }
                AgentEvent::WriteUnconfirmed {
                    checkpoint_id,
                    change_set_id,
                } => unconfirmed.push((checkpoint_id, change_set_id)),
                AgentEvent::TextDelta(t) => text.push_str(&t),
                AgentEvent::Done {
                    stop_reason,
                    checkpoint_ids,
                    ..
                } => {
                    done_reason = Some(stop_reason);
                    done_cps = checkpoint_ids;
                }
                _ => {}
            }
        }
        (approval_count, unconfirmed, text, done_reason, done_cps)
    });

    let cps = run_acp_turn(
        verified,
        &manifest,
        &workspace,
        &env_cfg,
        "unconfirmed",
        AcpHostContext {
            jail: Some(&jail),
            storage: Some(&storage),
            write_lock: Some(&write_lock),
            lock_dir: Some(&lock_dir),
            session_id,
            capabilities: acp_caps(),
            cancellation: None,
            approval_timeout: Some(Duration::from_secs(5)),
        },
        tx,
    )
    .await
    .expect("turn ok");

    let (approval_count, unconfirmed, text, done_reason, done_cps) =
        consumer.await.expect("consumer");
    assert_eq!(approval_count, 1, "second write must be blocked before approval");
    assert_eq!(text, "r1=-32009;r2=-32009", "must return RPC errors, never success");
    assert_eq!(done_reason, Some(TurnStopReason::EndTurn));
    assert_eq!(cps.len(), 1);
    assert_eq!(done_cps, cps);
    assert_eq!(unconfirmed.len(), 1);
    assert_eq!(unconfirmed[0].0, cps[0]);
    assert_eq!(
        fs::read_to_string(workspace.join("first.txt")).expect("first written"),
        "written-once\n"
    );
    assert!(!workspace.join("second.txt").exists());
    assert!(!has_temp_files(&workspace));

    // Simulate restart by reopening SQLite from disk.
    drop(storage);
    let reopened = Storage::open(&db_path).expect("reopen storage");
    let receipts = CheckpointManager::list_receipts(&reopened, session_id).expect("receipts");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].checkpoint_id, cps[0]);
    assert!(
        receipts[0].files[0].after_sha256.is_none(),
        "unconfirmed checkpoint must not have a fabricated after_sha256"
    );
    let undo_err = CheckpointManager::undo_checkpoint_checked(&reopened, &jail, cps[0], false)
        .unwrap_err();
    assert!(matches!(undo_err, CheckpointError::Conflict { .. }));
}

#[tokio::test]
async fn excessive_rpc_ids_over_256_terminates_protocol() {
    let (tmp, workspace, lock_dir, _db_path, jail, storage, session_id) = setup_env("rpc-overflow");
    let python = find_python3();
    fs::write(workspace.join("small.txt"), "hi\n").expect("seed");
    let script = write_script(
        tmp.path(),
        "mock_overflow.py",
        r#"import json, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    msg = json.loads(line)
    m = msg.get('method')
    if m == 'initialize':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': 1}})
    elif m == 'session/new':
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'sessionId': 's-ovf'}})
    elif m == 'session/prompt':
        for i in range(1, 260):
            send({'jsonrpc': '2.0', 'id': i, 'method': 'fs/read_text_file', 'params': {'sessionId': 's-ovf', 'path': 'small.txt'}})
            resp = sys.stdin.readline()
            if not resp:
                break
        send({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'stopReason': 'end_turn'}})
"#,
    );
    let manifest = build_manifest("guard-overflow", &python, &script);
    ConsentStore::grant_consent(&storage, &manifest, 1_700_000_000).expect("grant");
    let verified = ConsentStore::verify_before_spawn(&storage, true, &manifest).expect("verify");
    let env_cfg = ProcessEnvConfig::isolated(isolated_profile_dir(tmp.path(), &manifest.id));
    let write_lock = PerFolderWriteLock::new();
    let (tx, _rx) = mpsc::channel(16);

    let err = tokio::time::timeout(
        Duration::from_secs(10),
        run_acp_turn(
            verified,
            &manifest,
            &workspace,
            &env_cfg,
            "overflow",
            AcpHostContext {
                jail: Some(&jail),
                storage: Some(&storage),
                write_lock: Some(&write_lock),
                lock_dir: Some(&lock_dir),
                session_id,
                capabilities: acp_caps(),
                cancellation: None,
                approval_timeout: Some(Duration::from_secs(5)),
            },
            tx,
        ),
    )
    .await
    .expect("overflow check must terminate")
    .unwrap_err();
    assert!(matches!(err, ExternalRuntimeError::Protocol(_)));
}
