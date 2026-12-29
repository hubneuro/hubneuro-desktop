use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hubneuro_core::{
    Cancellation, CheckpointManager, Profile, SessionGrants, Storage, ToolContext, ToolError,
    ToolKind, ToolOutcome, WorkspaceJail, apply_patch, glob, read_file, run_command, search_text,
    tool_definitions, write_file,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-core-tools-qa-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct Workspace {
    _temp: TempDir,
    root: PathBuf,
    jail: WorkspaceJail,
    storage: Storage,
    session_id: i64,
}

impl Workspace {
    fn new(profile: Profile) -> Self {
        let temp = TempDir::new("кириллица и пробелы");
        let root = temp.path().join("рабочая папка");
        fs::create_dir_all(&root).unwrap();
        let jail = WorkspaceJail::new(&root).unwrap();
        let storage = Storage::in_memory().unwrap();
        let session_id = storage
            .create_session("QA", &root.to_string_lossy(), profile.as_str(), "mock")
            .unwrap();
        Self {
            _temp: temp,
            root,
            jail,
            storage,
            session_id,
        }
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    fn read(&self, rel: &str) -> Vec<u8> {
        fs::read(self.root.join(rel)).unwrap()
    }

    fn ctx<'a>(&'a self, profile: Profile, grants: &'a SessionGrants) -> ToolContext<'a> {
        ToolContext::new(
            &self.jail,
            &self.storage,
            self.session_id,
            1,
            profile,
            grants,
        )
    }
}

#[test]
fn tool_definitions_are_deterministic_and_alphabetical() {
    let first = tool_definitions();
    let second = tool_definitions();
    assert_eq!(first, second);
    assert_eq!(first.len(), 11);

    let names = first
        .iter()
        .filter_map(|definition| definition["function"]["name"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        vec![
            "analyze_csv",
            "apply_patch",
            "glob",
            "list_dir",
            "project_map",
            "read_file",
            "run_command",
            "search_text",
            "system_snapshot",
            "web_fetch",
            "write_file"
        ]
    );
    for definition in &first {
        assert_eq!(definition["type"], "function");
        assert!(
            definition["function"]["description"]
                .as_str()
                .is_some_and(|text| !text.is_empty())
        );
        assert_eq!(definition["function"]["parameters"]["type"], "object");
    }
}

#[test]
fn read_file_caps_lines_by_profile_and_rejects_traversal() {
    let ws = Workspace::new(Profile::Eco);
    let content = (1..=450)
        .map(|index| format!("строка {index}\n"))
        .collect::<String>();
    ws.write("длинный файл.txt", content.as_bytes());
    let grants = SessionGrants::new();

    // Eco: не больше 120 строк даже при явном запросе большего лимита.
    let eco = read_file(
        &ws.ctx(Profile::Eco, &grants),
        "длинный файл.txt",
        None,
        Some(999),
    )
    .unwrap();
    assert_eq!(eco.lines.len(), 120);
    assert_eq!(eco.total_lines, 450);
    assert_eq!(eco.end_line, 120);
    assert!(eco.truncated);

    // Code: до 400 строк.
    let code = read_file(
        &ws.ctx(Profile::Code, &grants),
        "длинный файл.txt",
        None,
        None,
    )
    .unwrap();
    assert_eq!(code.lines.len(), 400);
    assert_eq!(code.total_lines, 450);
    assert_eq!(code.end_line, 400);
    assert!(code.truncated);

    let traversal = read_file(
        &ws.ctx(Profile::Code, &grants),
        "../outside.txt",
        None,
        None,
    );
    assert!(matches!(traversal, Err(ToolError::Jail(_))), "{traversal:?}");

    let nested = read_file(
        &ws.ctx(Profile::Code, &grants),
        "папка/../../outside.txt",
        None,
        None,
    );
    assert!(matches!(nested, Err(ToolError::Jail(_))), "{nested:?}");
}

#[test]
fn glob_respects_ignore_hidden_and_sensitive_files_and_sorts_slashes() {
    let ws = Workspace::new(Profile::Code);
    ws.write(".gitignore", b"ignored.txt\n");
    ws.write("a.rs", b"a");
    ws.write("src/b.rs", b"b");
    ws.write("вложенная папка/файл с пробелом.txt", "текст".as_bytes());
    ws.write("ignored.txt", b"ignored");
    ws.write(".env", b"TOKEN=1");
    ws.write(".ssh/id_rsa", b"secret");
    ws.write("vault.kdbx", b"vault");
    let grants = SessionGrants::new();

    let all = glob(&ws.ctx(Profile::Code, &grants), "**/*", None).unwrap();
    assert_eq!(
        all.paths,
        vec!["a.rs", "src/b.rs", "вложенная папка/файл с пробелом.txt"]
    );
    assert!(!all.truncated);
    assert!(all.paths.iter().all(|path| !path.contains('\\')));
    assert!(
        all.paths
            .iter()
            .all(|path| !path.contains(".env")
                && !path.contains(".ssh")
                && !path.contains(".kdbx")
                && !path.contains("ignored"))
    );

    let rust = glob(&ws.ctx(Profile::Code, &grants), "**/*.rs", None).unwrap();
    assert_eq!(rust.paths, vec!["a.rs", "src/b.rs"]);

    let capped = glob(&ws.ctx(Profile::Code, &grants), "**/*.rs", Some(1)).unwrap();
    assert_eq!(capped.paths, vec!["a.rs"]);
    assert!(capped.truncated);

    let vault = glob(&ws.ctx(Profile::Code, &grants), "**/*.kdbx", None);
    assert!(matches!(vault, Err(ToolError::Denied(_))), "{vault:?}");
}

#[test]
fn search_text_finds_cyrillic_redacts_secrets_and_skips_kdbx() {
    let ws = Workspace::new(Profile::Code);
    // Секрет собирается динамически, чтобы не хранить готовую строку в исходниках.
    let secret_key = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
    ws.write(".gitignore", b"ignored.txt\n");
    ws.write("src/lib.rs", "// Привет мир\nfn main() {}\n".as_bytes());
    ws.write("ignored.txt", "Привет из игнора\n".as_bytes());
    ws.write("vault.kdbx", "Привет из хранилища\n".as_bytes());
    ws.write("secrets.txt", format!("token = {secret_key}\n").as_bytes());
    let grants = SessionGrants::new();

    let cyrillic = search_text(
        &ws.ctx(Profile::Code, &grants),
        "привет",
        None,
        false,
    )
    .unwrap();
    assert_eq!(cyrillic.matches.len(), 1);
    assert_eq!(cyrillic.matches[0].path, "src/lib.rs");
    assert_eq!(cyrillic.matches[0].line_number, 1);
    assert!(cyrillic.matches[0].line.contains("Привет"));

    let secret = search_text(
        &ws.ctx(Profile::Code, &grants),
        "hub_sk_",
        None,
        true,
    )
    .unwrap();
    let rendered = secret.render();
    assert!(rendered.contains("hub_sk_[REDACTED]"), "{rendered}");
    assert!(!rendered.contains(&secret_key), "{rendered}");
    assert!(rendered.contains("secrets.txt"), "{rendered}");
    assert!(!rendered.contains("vault.kdbx"), "{rendered}");
    assert!(!rendered.contains("ignored.txt"), "{rendered}");
}

#[test]
fn write_file_and_apply_patch_require_approval_then_checkpoint_and_undo() {
    let ws = Workspace::new(Profile::Code);
    assert!(!ws.root.join(".git").exists());

    let original_note = b"one\r\ntwo\r\n".to_vec();
    ws.write("заметка.txt", &original_note);
    let original_patch = b"line1\r\nline2\r\nline3\r\n".to_vec();
    ws.write("файл.txt", &original_patch);

    // Без грантов: только предпросмотр, диск не трогается.
    let pending_grants = SessionGrants::new();
    let pending_ctx = ws.ctx(Profile::Code, &pending_grants);

    let pending_write = write_file(&pending_ctx, "заметка.txt", "one\ntwo changed\n").unwrap();
    match pending_write {
        ToolOutcome::ApprovalRequired(request) => {
            assert_eq!(request.tool, "write_file");
            assert_eq!(request.kind, ToolKind::Write);
            assert_eq!(request.target, "заметка.txt");
            assert!(request.preview.contains("-two"), "{}", request.preview);
            assert!(
                request.preview.contains("+two changed"),
                "{}",
                request.preview
            );
        }
        other => panic!("write_file must require approval: {other:?}"),
    }
    assert_eq!(ws.read("заметка.txt"), original_note);

    let pending_patch = apply_patch(&pending_ctx, "файл.txt", "line2", "changed").unwrap();
    match pending_patch {
        ToolOutcome::ApprovalRequired(request) => {
            assert_eq!(request.tool, "apply_patch");
            assert_eq!(request.kind, ToolKind::Write);
            assert_eq!(request.target, "файл.txt");
            assert!(request.preview.contains("-line2"), "{}", request.preview);
            assert!(request.preview.contains("+changed"), "{}", request.preview);
        }
        other => panic!("apply_patch must require approval: {other:?}"),
    }
    assert_eq!(ws.read("файл.txt"), original_patch);

    // С грантом: CRLF сохраняется, чекпоинт восстанавливает байт-в-байт без Git.
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Write, "заметка.txt");
    let written = {
        let ctx = ws.ctx(Profile::Code, &grants);
        write_file(&ctx, "заметка.txt", "one\ntwo changed\n").unwrap()
    };
    let write_checkpoint = match written {
        ToolOutcome::Completed(output) => output.checkpoint_id.expect("write checkpoint"),
        other => panic!("granted write must complete: {other:?}"),
    };
    assert_eq!(ws.read("заметка.txt"), b"one\r\ntwo changed\r\n");
    let report =
        CheckpointManager::undo_checkpoint(&ws.storage, &ws.jail, write_checkpoint).unwrap();
    assert_eq!(report.restored, vec!["заметка.txt"]);
    assert_eq!(ws.read("заметка.txt"), original_note);

    grants.set(ToolKind::Write, "файл.txt");
    let patched = {
        let ctx = ws.ctx(Profile::Code, &grants);
        apply_patch(&ctx, "файл.txt", "line2", "changed").unwrap()
    };
    let patch_checkpoint = match patched {
        ToolOutcome::Completed(output) => output.checkpoint_id.expect("patch checkpoint"),
        other => panic!("granted patch must complete: {other:?}"),
    };
    assert_eq!(ws.read("файл.txt"), b"line1\r\nchanged\r\nline3\r\n");
    let report =
        CheckpointManager::undo_checkpoint(&ws.storage, &ws.jail, patch_checkpoint).unwrap();
    assert_eq!(report.restored, vec!["файл.txt"]);
    assert_eq!(ws.read("файл.txt"), original_patch);

    // Созданный файл при откате удаляется.
    grants.set(ToolKind::Write, "новый.txt");
    let created = {
        let ctx = ws.ctx(Profile::Code, &grants);
        write_file(&ctx, "новый.txt", "черновик\n").unwrap()
    };
    let create_checkpoint = match created {
        ToolOutcome::Completed(output) => output.checkpoint_id.expect("create checkpoint"),
        other => panic!("granted create must complete: {other:?}"),
    };
    assert_eq!(ws.read("новый.txt"), "черновик\n".as_bytes());
    let report =
        CheckpointManager::undo_checkpoint(&ws.storage, &ws.jail, create_checkpoint).unwrap();
    assert_eq!(report.deleted, vec!["новый.txt"]);
    assert!(!ws.root.join("новый.txt").exists());

    // Отсутствующий и неоднозначный old_text отклоняются.
    let missing = {
        let ctx = ws.ctx(Profile::Code, &grants);
        apply_patch(&ctx, "файл.txt", "отсутствует", "x")
    };
    assert!(
        matches!(missing, Err(ToolError::PatchNotFound { .. })),
        "{missing:?}"
    );

    ws.write("неоднозначный.txt", b"line\r\nline\r\n");
    grants.set(ToolKind::Write, "неоднозначный.txt");
    let ambiguous = {
        let ctx = ws.ctx(Profile::Code, &grants);
        apply_patch(&ctx, "неоднозначный.txt", "line", "x")
    };
    assert!(
        matches!(
            ambiguous,
            Err(ToolError::PatchAmbiguous { matches: 2, .. })
        ),
        "{ambiguous:?}"
    );
}

#[tokio::test]
async fn run_command_redacts_secrets_enforces_timeout_and_cancellation() {
    let ws = Workspace::new(Profile::Code);
    let secret_key = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
    let command = format!("echo {secret_key}");

    let pending_grants = SessionGrants::new();
    let pending_ctx = ws.ctx(Profile::Code, &pending_grants);
    let pending = run_command(&pending_ctx, &command, None, None)
        .await
        .unwrap();
    match pending {
        ToolOutcome::ApprovalRequired(request) => {
            assert_eq!(request.tool, "run_command");
            assert_eq!(request.kind, ToolKind::Shell);
            assert!(!request.preview.contains(&secret_key), "{}", request.preview);
            assert!(
                request.preview.contains("hub_sk_[REDACTED]"),
                "{}",
                request.preview
            );
        }
        other => panic!("run_command must require approval: {other:?}"),
    }

    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Shell, &command);
    let completed = {
        let ctx = ws.ctx(Profile::Code, &grants);
        run_command(&ctx, &command, None, None).await.unwrap()
    };
    match completed {
        ToolOutcome::Completed(output) => {
            assert!(!output.text.contains(&secret_key), "{}", output.text);
            assert!(
                output.text.contains("hub_sk_[REDACTED]"),
                "{}",
                output.text
            );
            assert!(output.text.contains("exit code: 0"), "{}", output.text);
        }
        other => panic!("granted command must complete: {other:?}"),
    }

    #[cfg(windows)]
    let sleep_command = "Start-Sleep -Seconds 5";
    #[cfg(not(windows))]
    let sleep_command = "sleep 5";
    grants.set(ToolKind::Shell, sleep_command);

    let timed_out = {
        let ctx = ws.ctx(Profile::Code, &grants);
        run_command(&ctx, sleep_command, Some(1), None).await
    };
    assert!(
        matches!(timed_out, Err(ToolError::CommandTimeout(1))),
        "{timed_out:?}"
    );

    let pre_cancelled_token = Cancellation::new();
    pre_cancelled_token.cancel();
    let pre_cancelled = {
        let ctx = ws.ctx(Profile::Code, &grants);
        run_command(&ctx, sleep_command, Some(5), Some(&pre_cancelled_token)).await
    };
    assert!(
        matches!(pre_cancelled, Err(ToolError::CommandCancelled)),
        "{pre_cancelled:?}"
    );

    // Отмена во время выполнения.
    let cancellation = Cancellation::new();
    let trigger = cancellation.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        trigger.cancel();
    });
    let mid_run = {
        let ctx = ws.ctx(Profile::Code, &grants);
        run_command(&ctx, sleep_command, Some(5), Some(&cancellation)).await
    };
    assert!(
        matches!(mid_run, Err(ToolError::CommandCancelled)),
        "{mid_run:?}"
    );
}
