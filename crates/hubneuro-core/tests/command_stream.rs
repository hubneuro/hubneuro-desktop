use std::path::PathBuf;
use std::time::{Duration, Instant};

use hubneuro_core::command_stream::{
    COMMAND_STREAM_QUEUE_CAP, CommandRing, Pipe, StreamingSanitizer, command_stream_channel,
};
#[cfg(unix)]
use hubneuro_core::process_tree::{ProcessTree, StopResult, stop_tree};
use hubneuro_core::security::{SessionGrants, ToolKind, WorkspaceJail};
use hubneuro_core::storage::Storage;
#[cfg(unix)]
use hubneuro_core::Cancellation;
use hubneuro_core::{Profile, ToolContext, ToolOutcome, run_command_live};
#[cfg(unix)]
use tokio::process::Command;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hubneuro_cmd_stream_{name}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[test]
fn sanitizer_handles_split_utf8_ansi_crlf_secret_and_oversized_line() {
    let mut san = StreamingSanitizer::new();
    let now = Instant::now();
    // Split Cyrillic UTF-8 "привет" and ANSI color + fake secret across reads.
    let p1 = b"\x1b[31m\xd0";
    let p2 = b"\xbf\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82\x1b[0m hub_sk_";
    let p3 = b"0123456789abcdef0123456789abcdef\r\n";
    let _ = san.push_bytes(p1, now);
    let _ = san.push_bytes(p2, now);
    let _ = san.push_bytes(p3, now);
    let flushed = san.finish().expect("should flush line");
    assert!(flushed.contains("привет"), "got: {flushed}");
    assert!(!flushed.contains("\x1b[31m"), "ANSI must be stripped: {flushed}");
    assert!(
        !flushed.contains("0123456789abcdef0123456789abcdef"),
        "secret must be redacted: {flushed}"
    );
    assert!(!flushed.contains('\r'), "CRLF must normalize to LF");

    // >16 KiB single line must be hidden completely until newline.
    let mut san2 = StreamingSanitizer::new();
    let big = vec![b'x'; 20 * 1024];
    let _ = san2.push_bytes(&big, now);
    let _ = san2.push_bytes(b"\n", now);
    let out2 = san2.finish().expect("should emit marker");
    assert!(out2.contains("скрыта"), "oversized line must be hidden: {out2}");
    assert!(!out2.contains("xxxxxxxxxx"), "raw oversized bytes must not leak");

    // Ring caps at 600 lines / 24 KiB while keeping last diagnostic line.
    let mut ring = CommandRing::default();
    let mut flood = String::new();
    for i in 0..700 {
        flood.push_str(&format!("line-{i}\n"));
    }
    ring.push_chunk(&flood);
    assert!(ring.lines().len() <= 600);
    assert!(ring.dropped_lines() > 0);
    assert_eq!(ring.last_diagnostic(), Some("line-699"));
}

#[tokio::test]
async fn live_chunk_arrives_before_exit_and_full_queue_never_blocks() {
    let ws = temp_dir("live");
    let storage = Storage::open(ws.join("state.db")).expect("db");
    let jail = WorkspaceJail::new(&ws).expect("jail");
    let mut grants = SessionGrants::default();
    grants.set(ToolKind::Shell, "*");
    let ctx = ToolContext {
        jail: &jail,
        storage: &storage,
        session_id: 1,
        step_id: 1,
        profile: Profile::Code,
        grants: &grants,
        tight_limits: false,
        eco_mode: false,
        expected_sha256: None,
        change_set_id: None,
        auto_write_budget: None,
        cancellation: None,
        one_shot_approved: false,
        now: None,
    };

    let (sink, mut rx) = command_stream_channel(1, "call-live");
    // Use a direct allowlisted command (no interpreter scripts or compound shell)
    // so live-stream testing stays compliant with Phase 13B B4 fail-closed policy.
    #[cfg(unix)]
    let cmd = "printf \"first-live-line\\nsecond-live-line\\n\"";
    #[cfg(windows)]
    let cmd = "where cmd.exe";

    let start = Instant::now();
    #[cfg(unix)]
    let wait_limit = Duration::from_secs(2);
    #[cfg(windows)]
    let wait_limit = Duration::from_secs(6);
    let cmd_fut = run_command_live(&ctx, cmd, Some(8), None, Some(sink));
    tokio::pin!(cmd_fut);
    let mut cmd_res = None;
    let first = tokio::time::timeout(wait_limit, async {
        loop {
            tokio::select! {
                res = &mut cmd_fut, if cmd_res.is_none() => {
                    cmd_res = Some(res);
                }
                chunk = rx.recv() => {
                    break chunk;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "first chunk timeout after {:?}; cmd_res={cmd_res:?}",
            start.elapsed()
        )
    })
    .unwrap_or_else(|| panic!("first chunk missing; cmd_res={cmd_res:?}"));
    let first_elapsed = start.elapsed();
    let res = match cmd_res {
        Some(res) => res,
        None => cmd_fut.await,
    };
    assert!(
        matches!(res, Ok(ToolOutcome::Completed(ref out)) if !out.failed),
        "unexpected command result: {res:?}"
    );
    #[cfg(unix)]
    assert!(first.safe_text.contains("first-live-line"), "got: {:?}", first);
    #[cfg(windows)]
    assert!(
        first.safe_text.to_ascii_lowercase().contains("cmd.exe"),
        "got: {:?}",
        first
    );
    assert!(
        first_elapsed < wait_limit,
        "first chunk arrived too late: {first_elapsed:?}"
    );

    // Flood test with no receiver draining past COMMAND_STREAM_QUEUE_CAP.
    let (flood_sink, _rx_full) = command_stream_channel(2, "call-flood");
    for i in 0..(COMMAND_STREAM_QUEUE_CAP + 20) {
        flood_sink.try_emit(Pipe::Stderr, format!("err-{i}\n"));
    }
    assert_eq!(flood_sink.dropped_count(), 20);
    let _ = std::fs::remove_dir_all(&ws);
}

#[cfg(unix)]
#[tokio::test]
async fn stop_tree_cancels_parent_and_grandchild_within_bounded_time() {
    let ws = temp_dir("tree");
    let pid_file = ws.join("grandchild.pid");
    let script = format!(
        "sleep 30 & echo $! > '{}'; sleep 30",
        pid_file.display()
    );
    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg(&script).process_group(0);
    let mut tree = ProcessTree::new(cmd.spawn().expect("spawn"));
    tokio::time::sleep(Duration::from_millis(120)).await;

    let start = Instant::now();
    let res = stop_tree(&mut tree, Duration::from_millis(150)).await;
    assert!(
        matches!(res, StopResult::Reaped | StopResult::Forced),
        "unexpected stop result: {res:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(4));

    if let Ok(raw_pid) = std::fs::read_to_string(&pid_file) {
        let gpid = raw_pid.trim();
        let alive = Command::new("kill")
            .args(["-0", gpid])
            .status()
            .await
            .expect("kill -0")
            .success();
        assert!(!alive, "grandchild pid {gpid} should be gone");
    }

    // Also confirm cancellation flag works promptly with run_command_live.
    let storage = Storage::open(ws.join("state.db")).expect("db");
    let jail = WorkspaceJail::new(&ws).expect("jail");
    let mut grants = SessionGrants::default();
    grants.set(ToolKind::Shell, "*");
    let ctx = ToolContext {
        jail: &jail,
        storage: &storage,
        session_id: 1,
        step_id: 1,
        profile: Profile::Code,
        grants: &grants,
        tight_limits: false,
        eco_mode: false,
        expected_sha256: None,
        change_set_id: None,
        auto_write_budget: None,
        cancellation: None,
        one_shot_approved: false,
        now: None,
    };
    let cancel = Cancellation::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        cancel_bg.cancel();
    });
    let cancel_start = Instant::now();
    let err = run_command_live(&ctx, "sleep 30", Some(20), Some(&cancel), None)
        .await
        .expect_err("should cancel");
    assert!(cancel_start.elapsed() < Duration::from_secs(4));
    assert!(err.to_string().to_lowercase().contains("cancel") || matches!(err, hubneuro_core::ToolError::CommandCancelled));
    let _ = std::fs::remove_dir_all(&ws);
}
