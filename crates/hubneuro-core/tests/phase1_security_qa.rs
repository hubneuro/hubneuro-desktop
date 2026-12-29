use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hubneuro_core::security::JailError;
use hubneuro_core::{
    ApprovalDecision, CheckpointError, CheckpointManager, NewCheckpointFile, NewToolCall,
    SCHEMA_VERSION, SessionGrants, Storage, ToolKind, WorkspaceJail, evaluate_tool_policy,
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
            "hubneuro-core-qa-{label}-{}-{seq}-{nanos}",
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

#[test]
fn workspace_jail_handles_unicode_spaces_reserved_names_and_traversal() {
    let temp = TempDir::new("кириллица и пробелы");
    let root = temp.path().join("рабочая папка");
    fs::create_dir_all(root.join("проект")).unwrap();
    let jail = WorkspaceJail::new(&root).unwrap();

    // Кириллица и пробелы внутри рабочей папки разрешены.
    let inside = jail.resolve("проект/файл с пробелом.txt").unwrap();
    assert!(inside.starts_with(jail.root()));
    assert_eq!(inside.file_name().unwrap(), "файл с пробелом.txt");
    let absolute_inside = root.join("проект").join("файл с пробелом.txt");
    assert_eq!(jail.resolve(&absolute_inside).unwrap(), inside);

    // Зарезервированные имена Windows блокируются на любой платформе.
    for name in ["CON", "NUL", "COM1.txt", "lpt9 "] {
        let err = jail
            .resolve(name)
            .expect_err("reserved name must be rejected");
        assert!(
            matches!(err, JailError::ReservedName(_)),
            "unexpected error for {name:?}: {err:?}"
        );
    }

    // Выход через `..` запрещён.
    let err = jail.resolve("../../etc/passwd").unwrap_err();
    assert!(matches!(err, JailError::AccessDenied(_)), "{err:?}");

    // Абсолютный путь вне корня запрещён.
    let outside = TempDir::new("jail outside");
    let outside_file = outside.path().join("secret.txt");
    fs::write(&outside_file, "outside").unwrap();
    let err = jail.resolve(&outside_file).unwrap_err();
    assert!(matches!(err, JailError::AccessDenied(_)), "{err:?}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Симлинк наружу блокируется.
        symlink(outside.path(), root.join("наружу")).unwrap();
        let err = jail.resolve("наружу/secret.txt").unwrap_err();
        assert!(matches!(err, JailError::AccessDenied(_)), "{err:?}");

        // Симлинк внутрь корня разрешается.
        let real_dir = root.join("реальные");
        fs::create_dir_all(&real_dir).unwrap();
        fs::write(real_dir.join("data.txt"), "ok").unwrap();
        symlink(&real_dir, root.join("ссылка")).unwrap();
        let resolved = jail.resolve("ссылка/data.txt").unwrap();
        assert_eq!(resolved, jail.root().join("реальные").join("data.txt"));
    }
}

#[test]
fn tool_policy_denies_sensitive_paths_and_destructive_commands_even_with_wildcard_grants() {
    let mut grants = SessionGrants::new();
    for tool in [
        ToolKind::Read,
        ToolKind::Search,
        ToolKind::Write,
        ToolKind::Delete,
        ToolKind::Shell,
    ] {
        grants.set(tool, "*");
    }

    let sensitive_cases = [
        (
            ToolKind::Read,
            ".SSH/id_rsa",
            "case-obfuscated ssh key read",
        ),
        (
            ToolKind::Write,
            ".Aws\\credentials",
            "backslash-obfuscated aws credentials",
        ),
        (ToolKind::Read, "backup.KDBX", "uppercase kdbx vault"),
        (
            ToolKind::Read,
            "C:\\Users\\User\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data",
            "browser profile with mixed separators",
        ),
        (
            ToolKind::Delete,
            "C:\\Windows\\System32\\cmd.exe",
            "system binary with mixed case and backslashes",
        ),
        (ToolKind::Read, "/etc/shadow", "unix shadow file"),
        (
            ToolKind::Shell,
            "cat .SSH/id_rsa",
            "shell command reading sensitive path",
        ),
    ];

    for (tool, target, label) in sensitive_cases {
        let decision = evaluate_tool_policy(tool, target, &grants);
        assert!(
            matches!(decision, ApprovalDecision::Deny(_)),
            "{label}: expected Deny, got {decision:?}"
        );
    }

    let destructive_commands = [
        ("RM -RF /", "rm recursive root"),
        ("del /s /q C:\\", "windows del drive root"),
        (
            "Remove-Item -Recurse -Force C:\\",
            "powershell recursive force delete drive root",
        ),
        ("format D:", "format drive"),
        ("mkfs.ext4 /dev/sda", "mkfs device"),
        ("shutdown -h now", "shutdown"),
    ];

    for (command, label) in destructive_commands {
        let decision = evaluate_tool_policy(ToolKind::Shell, command, &grants);
        assert!(
            matches!(decision, ApprovalDecision::Deny(_)),
            "{label}: expected Deny, got {decision:?}"
        );
    }
}

#[test]
fn storage_persists_redacts_cascades_and_uses_schema_v1() {
    let temp = TempDir::new("storage");
    let db_path = temp.path().join("вложенная папка").join("state.db");
    // Секрет собирается динамически, чтобы не попадать в исходники.
    let secret = format!("hub_sk_{}", "0123456789abcdef01234567");

    let session_id;
    let message_id;
    let tool_call_id;
    let checkpoint_id;
    {
        let storage = Storage::open(&db_path).unwrap();
        assert_eq!(SCHEMA_VERSION, 9);
        assert_eq!(storage.schema_version().unwrap(), 9);

        session_id = storage
            .create_session("Чат на русском", "рабочая папка", "Code", "model-a")
            .unwrap();
        message_id = storage
            .add_message(session_id, "user", "Привет, проверка кириллицы")
            .unwrap();

        let call = NewToolCall::new(
            session_id,
            3,
            "run_command",
            format!("{{\"token\":\"{secret}\"}}"),
            "completed",
        )
        .with_outputs(
            Some(&format!("raw output with {secret}")),
            Some(&format!("compacted {secret}")),
        );
        tool_call_id = storage.record_tool_call(&call).unwrap();
        let stored_call = storage.get_tool_call(tool_call_id).unwrap().unwrap();
        assert!(!stored_call.arguments_json.contains(&secret));
        assert!(!stored_call.output_raw.as_deref().unwrap().contains(&secret));
        assert!(
            !stored_call
                .output_compacted
                .as_deref()
                .unwrap()
                .contains(&secret)
        );
        assert!(stored_call.arguments_json.contains("[REDACTED]"));

        checkpoint_id = storage
            .create_checkpoint(
                session_id,
                1,
                &format!("summary with {secret}"),
                &[
                    NewCheckpointFile::existing("файл.txt", b"old\r\n".to_vec()),
                    NewCheckpointFile::absent("новый.txt"),
                ],
            )
            .unwrap();
        assert!(storage.mark_checkpoint_undone(checkpoint_id).unwrap());
        assert!(
            !storage
                .get_checkpoint(checkpoint_id)
                .unwrap()
                .unwrap()
                .summary
                .contains(&secret)
        );
    }

    // Повторное открытие: данные пережили закрытие.
    {
        let storage = Storage::open(&db_path).unwrap();
        assert_eq!(storage.schema_version().unwrap(), 9);

        let session = storage.get_session(session_id).unwrap().unwrap();
        assert_eq!(session.title, "Чат на русском");
        assert_eq!(session.workspace_root, "рабочая папка");
        assert_eq!(session.mode, "Code");
        assert_eq!(session.model, "model-a");
        assert_eq!(storage.list_sessions().unwrap().len(), 1);

        let messages = storage.list_messages(session_id).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].id, message_id);
        assert_eq!(messages[0].content, "Привет, проверка кириллицы");

        let calls = storage.list_tool_calls(session_id).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id, tool_call_id);
        assert_eq!(calls[0].step_id, 3);
        assert!(!calls[0].arguments_json.contains(&secret));
        assert!(!calls[0].output_raw.as_deref().unwrap().contains(&secret));
        assert!(!calls[0].output_compacted.as_deref().unwrap().contains(&secret));

        let checkpoints = storage.list_checkpoints(session_id).unwrap();
        assert_eq!(checkpoints.len(), 1);
        assert_eq!(checkpoints[0].id, checkpoint_id);
        assert!(checkpoints[0].undone);
        let files = storage.list_checkpoint_files(checkpoint_id).unwrap();
        assert_eq!(files.len(), 2);

        // Каскадное удаление сессии чистит сообщения, tool_calls, чекпоинты и файлы.
        assert!(storage.delete_session(session_id).unwrap());
        assert!(storage.get_session(session_id).unwrap().is_none());
        assert!(storage.list_messages(session_id).unwrap().is_empty());
        assert!(storage.list_tool_calls(session_id).unwrap().is_empty());
        assert!(storage.list_checkpoints(session_id).unwrap().is_empty());
        assert!(storage.list_checkpoint_files(checkpoint_id).unwrap().is_empty());
        assert!(storage.get_message(message_id).unwrap().is_none());
        assert!(storage.get_tool_call(tool_call_id).unwrap().is_none());
        assert!(storage.get_checkpoint(checkpoint_id).unwrap().is_none());
    }
}

#[test]
fn checkpoint_manager_undo_restores_crlf_files_without_git() {
    let temp = TempDir::new("checkpoint");
    let workspace = temp.path().join("рабочая папка");
    fs::create_dir_all(&workspace).unwrap();
    assert!(!workspace.join(".git").exists());
    let jail = WorkspaceJail::new(&workspace).unwrap();

    let existing_name = "отчёт.txt";
    let created_name = "новый.txt";
    let deleted_name = "старый.txt";

    let original_existing = "строка один\r\nстрока два\r\n".as_bytes().to_vec();
    assert!(original_existing.windows(2).any(|w| w == b"\r\n"));
    let original_deleted = "старое содержимое\n".as_bytes().to_vec();

    fs::write(workspace.join(existing_name), &original_existing).unwrap();
    fs::write(workspace.join(deleted_name), &original_deleted).unwrap();
    assert!(!workspace.join(created_name).exists());

    let storage = Storage::open(temp.path().join("meta").join("state.db")).unwrap();
    let session_id = storage
        .create_session("undo test", "рабочая папка", "Code", "model-a")
        .unwrap();

    let checkpoint_id = CheckpointManager::snapshot_before_write(
        &storage,
        &jail,
        session_id,
        1,
        "step 1",
        [existing_name, created_name, deleted_name],
    )
    .unwrap();

    // Шаг: меняем существующий файл, создаём новый и удаляем третий.
    fs::write(workspace.join(existing_name), "изменённое содержимое\n").unwrap();
    fs::write(workspace.join(created_name), "появился на шаге").unwrap();
    fs::remove_file(workspace.join(deleted_name)).unwrap();

    let report = CheckpointManager::undo_checkpoint(&storage, &jail, checkpoint_id).unwrap();
    assert!(!report.already_undone);
    let mut restored = report.restored.clone();
    restored.sort();
    let mut expected_restored = vec![existing_name.to_string(), deleted_name.to_string()];
    expected_restored.sort();
    assert_eq!(restored, expected_restored);
    assert_eq!(report.deleted, vec![created_name.to_string()]);

    // Первый файл восстановлен байт-в-байт с исходными CRLF.
    let restored_bytes = fs::read(workspace.join(existing_name)).unwrap();
    assert_eq!(restored_bytes, original_existing);
    assert!(restored_bytes.windows(2).any(|w| w == b"\r\n"));
    // Второй файл удалён, третий восстановлен.
    assert!(!workspace.join(created_name).exists());
    assert_eq!(
        fs::read(workspace.join(deleted_name)).unwrap(),
        original_deleted
    );
    assert!(storage.get_checkpoint(checkpoint_id).unwrap().unwrap().undone);

    // Повторный undo идемпотентен.
    let again = CheckpointManager::undo_checkpoint(&storage, &jail, checkpoint_id).unwrap();
    assert!(again.already_undone);
    assert!(again.restored.is_empty());
    assert!(again.deleted.is_empty());
    assert_eq!(
        fs::read(workspace.join(existing_name)).unwrap(),
        original_existing
    );
    assert_eq!(
        fs::read(workspace.join(deleted_name)).unwrap(),
        original_deleted
    );

    // Path traversal отклоняется до создания записи в SQLite.
    let before = storage.list_checkpoints(session_id).unwrap().len();
    let err = CheckpointManager::snapshot_before_write(
        &storage,
        &jail,
        session_id,
        2,
        "escape attempt",
        [existing_name, "../escape.txt"],
    )
    .unwrap_err();
    assert!(
        matches!(err, CheckpointError::Jail(JailError::AccessDenied(_))),
        "unexpected error: {err:?}"
    );
    assert_eq!(storage.list_checkpoints(session_id).unwrap().len(), before);
    assert!(!workspace.join("..").join("escape.txt").exists());
}
