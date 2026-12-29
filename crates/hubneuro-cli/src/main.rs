#![forbid(unsafe_code)]

mod eval;

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand, ValueEnum};
use hubneuro_core::{
    AgentContext, AppConfig, ApprovalChoice, AttemptTree, CheckpointError, CheckpointManager,
    CheckStatus, ConsentStatus, ConsentStore, DEFAULT_API_BASE_URL, DoctorCheck, DoctorInput,
    EngineEvent, GatewayClient,
    GatewayError, ImageSize, KeyringStore, KeyringWithFallback, LiveQuotaSnapshot, MediaKind,
    MediaQuotaTracker, MemoryKind, MemoryOrigin, NativeCoreEngine, RateLimitKind, Recipient,
    RuntimeInput, SecretString, SessionGrants, Storage, StorageError, TokenBudget,
    ToolExecutionStatus, TransportEnd, TurnBudgets, TurnEvent, TurnId, TurnOptions, UserMode,
    VerifiedExecutable, VoicePreset, WorkspaceJail, add_memory_entry, canonical_endpoint_origin,
    clear_folder_memory, coordinate, default_media_root, default_runtimes_dir, delete_memory_entry,
    detect_ffmpeg, generate_image_for_endpoint, generate_speech_chunks_resumable_for_endpoint,
    get_api_key_for_endpoint, is_hubneuro_default_endpoint, is_valid_runtime_id,
    list_memory_entries, load_manifest_file, load_manifests_from_dir, media_scope_key,
    normalize_folder_id, resolve_asset_path, resolve_endpoint_with_key, run_doctor,
    scan_safe_project_facts, select_profile, set_memory_pinned, validate_gateway_base_url,
};
use hubneuro_skills::{Applied, Omitted, SkillRegistry};
use tokio::sync::mpsc;

#[derive(Parser)]
#[command(name = "hub", version, about = "HubNeuro CLI — проверка шлюза, чат и встроенные скиллы")]
struct Cli {
    /// Ключ доступа (по умолчанию используется сохранённый в настройках).
    #[arg(long, global = true)]
    api_key: Option<String>,

    /// Адрес OpenAI-совместимого API (по умолчанию из настроек или шлюз HubNeuro).
    #[arg(long, global = true)]
    api_base_url: Option<String>,

    /// Путь к локальной базе истории (по умолчанию используется стандартная папка данных).
    #[arg(long, global = true)]
    db_path: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

impl std::fmt::Debug for Cli {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cli")
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("api_base_url", &self.api_base_url)
            .field("db_path", &self.db_path)
            .field("command", &self.command)
            .finish()
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Проверить ключ и получить список доступных моделей.
    Check,
    /// Отправить запрос в чат и получить потоковый ответ.
    Chat {
        /// Текст запроса.
        prompt: String,
        /// Режим работы: авто, код или эконом.
        #[arg(long, value_enum, default_value_t = ModeArg::Auto)]
        mode: ModeArg,
        /// Лимит токенов на задачу: авто, эконом (8k), обычный (20k) или макс (60k).
        #[arg(long, value_enum, default_value_t = BudgetArg::Auto)]
        budget: BudgetArg,
        /// Алиас модели шлюза.
        #[arg(long, default_value = "deepseek")]
        model: String,
        /// Продолжить существующую сессию из локальной истории.
        #[arg(long)]
        session: Option<i64>,
        /// Рабочая папка для инструментов (по умолчанию текущая).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Автоматически разрешать подтверждаемые действия в этом запуске.
        #[arg(long)]
        yes: bool,
        /// Явно подключить встроенный навык по идентификатору.
        #[arg(long)]
        skill: Option<String>,
        /// Отключить навык для этого запуска (можно повторять).
        #[arg(long = "disable-skill")]
        disable_skill: Vec<String>,
    },
    /// Показать встроенные универсальные скиллы.
    Skills,
    /// Проверить локальный SKILL.md статическим карантином без включения.
    SkillAudit {
        /// Путь к локальному файлу SKILL.md.
        path: PathBuf,
    },
    /// Отозвать сохранённое согласие для внешнего навыка или документа папки.
    SkillRevoke {
        /// Папка проекта.
        #[arg(long)]
        workspace: PathBuf,
        /// Ключ источника (`rules.md`, `doc:agents`, `doc:design`, `skill:project:<id>`, `skill:user:<id>`).
        #[arg(long)]
        source: String,
    },
    /// Показать историю сессий или сообщения и точки отката одной сессии.
    History {
        /// Номер сессии для подробного просмотра.
        #[arg(long)]
        session: Option<i64>,
        /// Сколько последних записей показать.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Откатить файлы к состоянию перед указанным шагом или набором правок хода.
    Undo {
        /// Номер шага (точки отката) для отката.
        #[arg(required_unless_present = "change_set", conflicts_with = "change_set")]
        checkpoint_id: Option<i64>,
        /// Идентификатор набора правок одного хода (откатить весь шаг).
        #[arg(long, conflicts_with = "checkpoint_id")]
        change_set: Option<String>,
        /// Номер сессии (опционально для --change-set).
        #[arg(long)]
        session: Option<i64>,
        /// Рабочая папка (по умолчанию берётся из сессии).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Откатить даже если файл был изменён вручную после правки.
        #[arg(long)]
        force: bool,
    },
    /// Показать квитанции изменённых файлов и их статус.
    Receipts {
        /// Номер сессии (если не указан — показываются последние квитанции).
        #[arg(long)]
        session: Option<i64>,
        /// Сколько последних записей показать.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Медиа-студия: проверка слотов и FFmpeg, фото, озвучка и экспорт ролика.
    Media {
        #[command(subcommand)]
        action: MediaCommand,
    },
    /// Память проекта: просмотр, добавление, закрепление, удаление и автосканирование.
    Memory {
        #[command(subcommand)]
        action: MemoryCommand,
    },
    /// Диагностика конфигурации, хранилища ключей, SQLite, FFmpeg и внешних движков.
    Doctor {
        /// Вывести отчёт в формате JSON (без секретов).
        #[arg(long)]
        json: bool,
        /// Явный путь к исполняемому файлу ffmpeg.
        #[arg(long)]
        ffmpeg: Option<PathBuf>,
        /// Каталог манифестов внешних движков.
        #[arg(long)]
        runtimes_dir: Option<PathBuf>,
        /// Путь к файлу BYOK медиа-профилей.
        #[arg(long)]
        media_profiles: Option<PathBuf>,
        /// Проверить эффективные права доступа к указанной папке (без пробной записи).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Явно включить безопасную GET-проверку связи с настроенным шлюзом (без POST и ключа).
        #[arg(long)]
        network: bool,
    },
    /// Управление манифестами и согласиями внешних движков (P2).
    Runtime {
        /// Каталог манифестов внешних движков.
        #[arg(long)]
        runtimes_dir: Option<PathBuf>,
        #[command(subcommand)]
        action: RuntimeCommand,
    },
    /// Оффлайн-проверка эталонных наборов (`harness-v1`, `skills-v1`) без сети и правки файлов.
    Eval {
        /// Набор фикстур: `harness-v1` или `skills-v1`.
        suite: String,
        /// Оффлайн-режим (включён по умолчанию; сеть запрещена).
        #[arg(long, default_value_t = true)]
        offline: bool,
        /// Формат вывода: `json` или `text`.
        #[arg(long, default_value = "json")]
        format: String,
        /// Запустить только один указанный кейс по ID.
        #[arg(long)]
        case: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum RuntimeCommand {
    /// Показать зарегистрированные манифесты внешних движков и статус согласия.
    List,
    /// Проверить схему, SHA-256 файла и статус согласия (без запуска бинарника).
    Check {
        /// Идентификатор движка (`<id>.json`).
        id: String,
    },
    /// Отозвать ранее выданное согласие на запуск движка.
    Revoke {
        /// Идентификатор движка.
        id: String,
    },
}

#[derive(Debug, Subcommand)]
enum MemoryCommand {
    /// Показать сохранённые факты и заметки для рабочей папки.
    List {
        /// Рабочая папка проекта (по умолчанию текущая).
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
    /// Добавить заметку или правило в память проекта.
    Add {
        /// Текст заметки (без паролей, ключей и ссылок на .env).
        body: String,
        /// Категория записи: fact, convention или decision.
        #[arg(long, value_enum, default_value_t = MemoryKindArg::Fact)]
        kind: MemoryKindArg,
        /// Закрепить запись (повышает приоритет и защищает от вытеснения).
        #[arg(long)]
        pinned: bool,
        /// Рабочая папка проекта (по умолчанию текущая).
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
    /// Закрепить или открепить запись памяти по номеру.
    Pin {
        /// Номер записи памяти.
        id: i64,
        /// Снять закрепление вместо установки.
        #[arg(long)]
        unpin: bool,
    },
    /// Удалить запись памяти по номеру.
    Delete {
        /// Номер записи памяти.
        id: i64,
    },
    /// Очистить всю память для указанной папки.
    Clear {
        /// Рабочая папка проекта (по умолчанию текущая).
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
    /// Просканировать безопасные манифесты проекта (Cargo.toml, package.json, pyproject.toml, go.mod).
    Scan {
        /// Рабочая папка проекта (по умолчанию текущая).
        #[arg(long)]
        workspace: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum MemoryKindArg {
    Fact,
    Convention,
    Decision,
}

impl From<MemoryKindArg> for MemoryKind {
    fn from(value: MemoryKindArg) -> Self {
        match value {
            MemoryKindArg::Fact => MemoryKind::Fact,
            MemoryKindArg::Convention => MemoryKind::Convention,
            MemoryKindArg::Decision => MemoryKind::Decision,
        }
    }
}

#[derive(Debug, Subcommand)]
enum MediaCommand {
    /// Проверить оставшиеся бесплатные слоты фото/озвучки и доступность FFmpeg.
    Check {
        /// Явный путь к исполняемому файлу ffmpeg.
        #[arg(long)]
        ffmpeg: Option<PathBuf>,
    },
    /// Сгенерировать изображение (0 кр., лимит 5 фото за сутки UTC, пауза 46 с).
    Image {
        /// Описание картинки (до 600 символов).
        prompt: String,
        /// Размер изображения: 512x512, 768x768, 1024x1024, 1024x1536 или 1536x1024.
        #[arg(long, default_value = "1024x1024")]
        size: String,
        /// Путь для сохранения копии изображения.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Озвучить текст в MP3 (0 кр., лимит 20 озвучек за сутки UTC, 6 RPM).
    Speech {
        /// Текст для озвучки (длинные тексты автоматически делятся на части).
        text: String,
        /// Голос: svetlana, dmitry, alloy, nova, shimmer, coral, onyx, echo, fable, ash, aria, guy.
        #[arg(long, default_value = "svetlana")]
        voice: String,
        /// Путь для сохранения MP3 (для нескольких частей добавляется номер _01, _02, ...).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Экспортировать комплект проекта ролика (PNG + MP3 + SRT + timeline.json) без FFmpeg.
    Export {
        /// Номер проекта ролика.
        project_id: i64,
        /// Папка назначения.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ModeArg {
    Auto,
    Code,
    Eco,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BudgetArg {
    Auto,
    Economy,
    Balanced,
    Deep,
}

impl From<BudgetArg> for TokenBudget {
    fn from(value: BudgetArg) -> Self {
        match value {
            BudgetArg::Auto => TokenBudget::Auto,
            BudgetArg::Economy => TokenBudget::Economy,
            BudgetArg::Balanced => TokenBudget::Balanced,
            BudgetArg::Deep => TokenBudget::Deep,
        }
    }
}

impl From<ModeArg> for UserMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Auto => UserMode::Auto,
            ModeArg::Code => UserMode::Code,
            ModeArg::Eco => UserMode::Eco,
        }
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match run(cli).await {
        Ok(exit_code) => exit_code,
        Err(message) => {
            eprintln!("{message}");
            1
        }
    };
    if code != 0 {
        std::process::exit(code);
    }
}

async fn run(cli: Cli) -> Result<i32, String> {
    let api_key = cli.api_key.as_deref();
    let api_base_url = cli.api_base_url.as_deref();
    let db_path = cli.db_path.as_deref();
    match cli.command {
        Command::Check => run_check(api_key, api_base_url).await.map(|()| 0),
        Command::Chat {
            prompt,
            mode,
            budget,
            model,
            session,
            workspace,
            yes,
            skill,
            disable_skill,
        } => {
            let options = ChatOptions {
                prompt: &prompt,
                mode: mode.into(),
                budget: budget.into(),
                model: &model,
                session,
                workspace: workspace.as_deref(),
                yes,
                skill: skill.as_deref(),
                disable_skill,
            };
            run_chat(api_key, api_base_url, db_path, options)
                .await
                .map(|()| 0)
        }
        Command::Skills => run_skills().map(|()| 0),
        Command::SkillAudit { path } => run_skill_audit(&path).map(|()| 0),
        Command::SkillRevoke { workspace, source } => {
            let storage = open_storage(db_path)?;
            run_skill_revoke(&storage, &workspace, &source).map(|()| 0)
        }
        Command::History { session, limit } => {
            let storage = open_storage(db_path)?;
            let output = render_history(&storage, session, limit)?;
            print_stdout_line(&output).map(|()| 0)
        }
        Command::Undo {
            checkpoint_id,
            change_set,
            session,
            workspace,
            force,
        } => {
            let storage = open_storage(db_path)?;
            let output = if let Some(cs_id) = change_set.as_deref() {
                execute_undo_change_set(&storage, cs_id, session, workspace.as_deref(), force)?
            } else {
                let id = checkpoint_id
                    .ok_or_else(|| "Укажите номер шага или --change-set <ID>.".to_owned())?;
                execute_undo(&storage, id, workspace.as_deref(), force)?
            };
            print_stdout_line(&output).map(|()| 0)
        }
        Command::Receipts { session, limit } => {
            let storage = open_storage(db_path)?;
            let output = render_receipts(&storage, session, limit)?;
            print_stdout_line(&output).map(|()| 0)
        }
        Command::Media { action } => run_media_command(action, api_key, api_base_url, db_path)
            .await
            .map(|()| 0),
        Command::Memory { action } => {
            let storage = open_storage(db_path)?;
            let output = execute_memory_command(&storage, action)?;
            print_stdout_line(&output).map(|()| 0)
        }
        Command::Doctor {
            json,
            ffmpeg,
            runtimes_dir,
            media_profiles,
            workspace,
            network,
        } => Ok(execute_doctor_command(DoctorCommandArgs {
            json,
            db_path,
            api_base_url,
            ffmpeg: ffmpeg.as_deref(),
            runtimes_dir: runtimes_dir.as_deref(),
            media_profiles: media_profiles.as_deref(),
            workspace: workspace.as_deref(),
            network,
        })
        .await),
        Command::Runtime {
            runtimes_dir,
            action,
        } => execute_runtime_command(action, runtimes_dir.as_deref(), db_path),
        Command::Eval {
            suite,
            offline,
            format,
            case,
        } => Ok(eval::execute_eval_command(
            &suite,
            offline,
            &format,
            case.as_deref(),
        )),
    }
}

struct DoctorCommandArgs<'a> {
    json: bool,
    db_path: Option<&'a Path>,
    api_base_url: Option<&'a str>,
    ffmpeg: Option<&'a Path>,
    runtimes_dir: Option<&'a Path>,
    media_profiles: Option<&'a Path>,
    workspace: Option<&'a Path>,
    network: bool,
}

async fn execute_doctor_command(args: DoctorCommandArgs<'_>) -> i32 {
    let DoctorCommandArgs {
        json,
        db_path,
        api_base_url,
        ffmpeg,
        runtimes_dir,
        media_profiles,
        workspace,
        network,
    } = args;
    let mut config_for_report: Option<AppConfig> = None;
    let mut probe_origin: Option<String> = None;
    let mut override_error: Option<String> = None;
    match AppConfig::load() {
        Ok(mut cfg) => {
            if let Some(raw) = api_base_url {
                match validate_gateway_base_url(raw) {
                    Ok(validated) => {
                        cfg.api_base_url = validated.clone();
                        probe_origin = Some(validated);
                    }
                    Err(_) => {
                        override_error =
                            Some("Адрес API из --api-base-url некорректен.".to_owned());
                    }
                }
            } else {
                probe_origin = Some(cfg.api_base_url.clone());
            }
            config_for_report = Some(cfg);
        }
        Err(_) => {
            if let Some(raw) = api_base_url {
                match validate_gateway_base_url(raw) {
                    Ok(validated) => probe_origin = Some(validated),
                    Err(_) => {
                        override_error =
                            Some("Адрес API из --api-base-url некорректен.".to_owned());
                    }
                }
            }
        }
    }
    let mut report = run_doctor(DoctorInput {
        config: config_for_report.as_ref(),
        db_path,
        runtimes_dir,
        media_profiles_path: media_profiles,
        ffmpeg_override: ffmpeg,
        secret_store: None,
    });
    if let Some(message_ru) = override_error {
        report.checks.retain(|check| check.id != "api_config");
        report.checks.push(DoctorCheck {
            id: "api_config".to_owned(),
            status: CheckStatus::Fail,
            code: "invalid_api_base_url".to_owned(),
            message_ru,
            remediation: Some(hubneuro_core::setup_plan::SetupAction::RestoreConfig),
        });
    }
    if let Some(ws) = workspace {
        report.checks.push(hubneuro_core::doctor::check_workspace_access(
            ws,
            &hubneuro_core::doctor::SafeAccessProbe,
        ));
    }
    if network {
        if let Some(origin) = probe_origin {
            if let Some(consent) = hubneuro_core::doctor::ProbeConsent::for_origin(&origin) {
                let plan = hubneuro_core::doctor::ProbePlan {
                    origin,
                    route: hubneuro_core::protocol::Api::ChatCompletions,
                    timeout: std::time::Duration::from_secs(10),
                };
                let cancel = hubneuro_core::tools::Cancellation::default();
                let net_checks =
                    hubneuro_core::doctor::diagnose_route(&plan, &consent, &cancel).await;
                report.checks.extend(net_checks);
            } else {
                report
                    .checks
                    .push(hubneuro_core::doctor::network::invalid_origin_check());
            }
        } else if !report
            .checks
            .iter()
            .any(|check| check.id == "api_config" && check.status == CheckStatus::Fail)
        {
            report
                .checks
                .push(hubneuro_core::doctor::network::invalid_origin_check());
        }
    }
    let rendered = if json {
        match report.to_json_pretty() {
            Ok(text) => text,
            Err(err) => {
                eprintln!("Не удалось сформировать JSON-отчёт диагностики: {err}");
                return 2;
            }
        }
    } else {
        report.render_human_ru()
    };
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let mut broken = false;
    if let Err(err) = write_stdout(&mut handle, &mut broken, rendered.as_bytes()) {
        eprintln!("{err}");
        return 2;
    }
    if json
        && let Err(err) = write_stdout(&mut handle, &mut broken, b"\n")
    {
        eprintln!("{err}");
        return 2;
    }
    report.exit_code()
}

fn open_existing_storage_optional(db_path: Option<&Path>) -> Result<Option<Storage>, String> {
    let default_path = Storage::default_path();
    let Some(path) = db_path.or(default_path.as_deref()) else {
        return Ok(None);
    };
    if !path.is_file() {
        return Ok(None);
    }
    Storage::open(path)
        .map(Some)
        .map_err(|err| format!("Не удалось открыть историю: {err}"))
}

fn render_runtime_list(
    runtimes_dir: &Path,
    storage: Option<&Storage>,
) -> String {
    let outcomes = load_manifests_from_dir(runtimes_dir);
    if outcomes.is_empty() {
        return "Внешние движки не зарегистрированы.".to_owned();
    }
    let mut out = format!("Внешние движки ({}):\n", outcomes.len());
    for outcome in outcomes {
        match outcome.result {
            Ok(manifest) => {
                let consent_label = match storage {
                    Some(st) => match ConsentStore::check_consent_status(st, &manifest) {
                        Ok(ConsentStatus::Valid { .. }) => "согласие актуально",
                        Ok(ConsentStatus::Missing { .. }) => "требуется согласие",
                        Ok(ConsentStatus::ExecutableChanged { .. }) => {
                            "файл изменился (требуется новое согласие)"
                        }
                        Ok(ConsentStatus::ManifestChanged { .. }) => {
                            "манифест изменился (требуется новое согласие)"
                        }
                        Err(_) => "ошибка проверки бинарника",
                    },
                    None => "база согласий не найдена",
                };
                out.push_str(&format!(
                    "- {} — {} [{}, {}, {}]\n",
                    manifest.id,
                    manifest.display_name,
                    manifest.protocol.as_str(),
                    manifest.profile.as_str(),
                    consent_label
                ));
            }
            Err(err) => {
                let name = outcome
                    .path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("manifest.json");
                out.push_str(&format!("- {name}: ошибка — {}\n", err.user_message_ru()));
            }
        }
    }
    out
}

fn execute_runtime_command(
    action: RuntimeCommand,
    runtimes_dir_override: Option<&Path>,
    db_path: Option<&Path>,
) -> Result<i32, String> {
    let default_dir = default_runtimes_dir();
    let runtimes_dir = runtimes_dir_override
        .or(default_dir.as_deref())
        .ok_or_else(|| "Не удалось определить каталог манифестов внешних движков.".to_owned())?;

    match action {
        RuntimeCommand::List => {
            let storage = open_existing_storage_optional(db_path)?;
            let out = render_runtime_list(runtimes_dir, storage.as_ref());
            let stdout = io::stdout();
            let mut handle = stdout.lock();
            let mut broken = false;
            write_stdout(&mut handle, &mut broken, out.as_bytes())?;
            if !out.ends_with('\n') {
                write_stdout(&mut handle, &mut broken, b"\n")?;
            }
            Ok(0)
        }
        RuntimeCommand::Check { id } => {
            if !is_valid_runtime_id(&id) {
                return Err("Некорректный идентификатор движка.".to_owned());
            }
            let path = runtimes_dir.join(format!("{id}.json"));
            let manifest = load_manifest_file(&path).map_err(|err| err.user_message_ru())?;
            let verified = VerifiedExecutable::open_and_hash(&manifest.executable)
                .map_err(|err| err.user_message_ru())?;
            let manifest_sha = manifest.canonical_manifest_sha256();
            let storage = open_existing_storage_optional(db_path)?;
            let (status_text, exit_code) = match storage.as_ref() {
                Some(st) => match ConsentStore::check_consent_status(st, &manifest)
                    .map_err(|err| err.user_message_ru())?
                {
                    ConsentStatus::Valid { .. } => ("согласие актуально", 0),
                    ConsentStatus::Missing { .. } => ("требуется согласие пользователя", 1),
                    ConsentStatus::ExecutableChanged { .. } => {
                        ("исполняемый файл изменился — запуск заблокирован", 1)
                    }
                    ConsentStatus::ManifestChanged { .. } => {
                        ("манифест изменился — запуск заблокирован", 1)
                    }
                },
                None => ("база согласий ещё не создана", 1),
            };
            let text = format!(
                "Движок: {} ({})\nПротокол: {}\nПрофиль: {}\nEXE SHA-256: {}\nМанифест SHA-256: {}\nСтатус: {}\n",
                manifest.id,
                manifest.display_name,
                manifest.protocol.as_str(),
                manifest.profile.as_str(),
                verified.sha256(),
                manifest_sha,
                status_text
            );
            let stdout = io::stdout();
            let mut handle = stdout.lock();
            let mut broken = false;
            write_stdout(&mut handle, &mut broken, text.as_bytes())?;
            Ok(exit_code)
        }
        RuntimeCommand::Revoke { id } => {
            if !is_valid_runtime_id(&id) {
                return Err("Некорректный идентификатор движка.".to_owned());
            }
            let storage = open_storage(db_path)?;
            let revoked = ConsentStore::revoke_consent(&storage, &id)
                .map_err(|err| err.user_message_ru())?;
            let msg = if revoked {
                format!("Согласие для движка «{id}» отозвано.")
            } else {
                format!("Для движка «{id}» активное согласие не найдено.")
            };
            print_stdout_line(&msg)?;
            Ok(0)
        }
    }
}

fn is_default_endpoint(endpoint: &str) -> bool {
    let trimmed = endpoint.trim().trim_end_matches('/');
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case(DEFAULT_API_BASE_URL)
}

fn load_config(api_key: Option<&str>, api_base_url: Option<&str>) -> Result<AppConfig, String> {
    let mut config = AppConfig::load()
        .map_err(|err| format!("Не удалось прочитать настройки: {err}"))?;
    let saved_url = config.api_base_url.clone();
    if let Some(url) = api_base_url {
        let validated = validate_gateway_base_url(url)
            .map_err(|err| format_gateway_error(&err, None))?;
        let new_origin = canonical_endpoint_origin(&validated).ok();
        let saved_origin = canonical_endpoint_origin(&saved_url).ok();
        if new_origin != saved_origin {
            config.api_key = SecretString::new(String::new());
        }
        config.api_base_url = validated;
    } else {
        config.api_base_url = validate_gateway_base_url(&config.api_base_url)
            .map_err(|err| format_gateway_error(&err, None))?;
    }
    if let Some(key) = api_key {
        let normalized = hubneuro_core::normalize_api_key(key)
            .map_err(|err| format!("Некорректный ключ доступа: {err}"))?;
        config = config.with_api_key(normalized);
    }
    if api_key.is_none()
        && !config.has_api_key()
        && let Some(store) = KeyringWithFallback::default_store()
    {
        match get_api_key_for_endpoint(&store, &config.api_base_url) {
            Ok(Some(secret)) if !secret.is_empty() => {
                config.api_key = secret;
            }
            Ok(_) => {}
            Err(_) => {}
        }
    }
    if !config.has_api_key() {
        return Err(if is_default_endpoint(&config.api_base_url) {
            format!(
                "Ключ доступа не найден. Получите ключ в Telegram-боте {} и укажите его в приложении HubNeuro или через --api-key.",
                config.bot_url
            )
        } else {
            "Ключ доступа не найден. Укажите API-ключ для выбранного сервера в настройках или через --api-key."
                .to_owned()
        });
    }
    Ok(config)
}

async fn run_check(api_key: Option<&str>, api_base_url: Option<&str>) -> Result<(), String> {
    let config = load_config(api_key, api_base_url)?;
    let bot_hint = is_default_endpoint(&config.api_base_url).then_some(config.bot_url.as_str());
    let client = GatewayClient::from_config(&config)
        .map_err(|err| format_gateway_error(&err, bot_hint))?;
    let models = client
        .fetch_models()
        .await
        .map_err(|err| format_gateway_error(&err, bot_hint))?;

    print_stdout_line(&format!("Шлюз: {}", client.base_url()))?;
    if models.is_empty() {
        print_stdout_line("Модели: (список пуст)")
    } else {
        print_stdout_line(&format!("Модели: {}", models.join(", ")))
    }
}

fn print_stdout_line(text: &str) -> Result<(), String> {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let mut broken = false;
    write_stdout(&mut handle, &mut broken, text.as_bytes())?;
    write_stdout(&mut handle, &mut broken, b"\n")
}

const SESSION_TITLE_CHARS: usize = 40;

struct ChatOptions<'a> {
    prompt: &'a str,
    mode: UserMode,
    budget: TokenBudget,
    model: &'a str,
    session: Option<i64>,
    workspace: Option<&'a Path>,
    yes: bool,
    skill: Option<&'a str>,
    disable_skill: Vec<String>,
}

struct ChatIo<'a> {
    auto_yes: bool,
    interactive: bool,
    input: &'a mut dyn BufRead,
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
    out_broken: bool,
}

async fn run_chat(
    api_key: Option<&str>,
    api_base_url: Option<&str>,
    db_path: Option<&Path>,
    options: ChatOptions<'_>,
) -> Result<(), String> {
    if options.prompt.trim().is_empty() {
        return Err("Пустой запрос: передайте текст после `hub chat`.".to_owned());
    }

    let config = load_config(api_key, api_base_url)?;
    let bot_hint = is_default_endpoint(&config.api_base_url).then_some(config.bot_url.as_str());
    let client = GatewayClient::from_config(&config)
        .map_err(|err| format_gateway_error(&err, bot_hint))?;
    let storage = open_storage(db_path)?;

    let stdin = io::stdin();
    let interactive = stdin.is_terminal();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let stderr = io::stderr();
    let mut err = stderr.lock();
    let mut io_ctx = ChatIo {
        auto_yes: options.yes,
        interactive,
        input: &mut input,
        out: &mut out,
        err: &mut err,
        out_broken: false,
    };
    let mut options = options;
    for id in &config.disabled_skill_ids {
        options.disable_skill.push(id.clone());
    }
    run_chat_with_agent(&client, &storage, bot_hint, &options, &mut io_ctx).await
}

async fn run_chat_with_agent(
    client: &GatewayClient,
    storage: &Storage,
    bot_hint: Option<&str>,
    options: &ChatOptions<'_>,
    io_ctx: &mut ChatIo<'_>,
) -> Result<(), String> {
    let prompt = options.prompt.trim();
    if prompt.is_empty() {
        return Err("Пустой запрос: передайте текст после `hub chat`.".to_owned());
    }

    let (session_id, workspace_root) = resolve_chat_session(
        storage,
        options.session,
        options.workspace,
        prompt,
        options.mode,
        options.model,
    )?;
    let jail = WorkspaceJail::new(&workspace_root).map_err(|err| {
        format!(
            "Не удалось открыть рабочую папку {}: {err}",
            workspace_root.display()
        )
    })?;
    let low_budget = matches!(options.budget, TokenBudget::Economy);
    let profile = select_profile(options.mode, prompt, true, low_budget);
    let mut grants = SessionGrants::new();

    let (events_tx, mut events_rx) = mpsc::channel::<TurnEvent>(64);
    let is_hubneuro = is_hubneuro_default_endpoint(client.base_url());
    let turn_id = TurnId(1);
    let budgets = std::sync::Arc::new(TurnBudgets::from_turn_limit(options.budget.max_turn_tokens()));
    let attempts = std::sync::Arc::new(std::sync::Mutex::new(AttemptTree::new(
        tokio::time::Instant::now() + std::time::Duration::from_secs(300),
    )));
    let engine = NativeCoreEngine::new();
    let turn = async {
        let ctx = AgentContext {
            client,
            storage,
            jail: Some(&jail),
            session_id,
            profile,
            model: options.model,
            grants: &mut grants,
            cancellation: None,
        };
        let mut disabled_skill_ids = std::collections::BTreeSet::new();
        for id in &options.disable_skill {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                disabled_skill_ids.insert(trimmed.to_owned());
            }
        }
        let turn_options = TurnOptions {
            budget: options.budget,
            user_mode: options.mode,
            quota: LiveQuotaSnapshot::default(),
            is_hubneuro,
            auto_memory_enabled: true,
            verify_after_edits: true,
            force_write_tools: false,
            forced_skill_id: options.skill.map(str::to_owned),
            disabled_skill_ids,
            budgets: Some(std::sync::Arc::clone(&budgets)),
            attempts: Some(std::sync::Arc::clone(&attempts)),
            root_turn: turn_id.0,
            diag: None,
        };
        let input = RuntimeInput {
            id: turn_id,
            ctx,
            prompt,
            options: turn_options,
            budgets,
            attempts,
        };
        coordinate(&engine, input, events_tx).await
    };
    tokio::pin!(turn);

    let mut channel_closed = false;
    let outcome = loop {
        tokio::select! {
            biased;
            event = events_rx.recv(), if !channel_closed => {
                match event {
                    Some(turn_event) => {
                        handle_engine_event(turn_event.event, io_ctx)?;
                    }
                    None => channel_closed = true,
                }
            }
            outcome = &mut turn => {
                while let Ok(turn_event) = events_rx.try_recv() {
                    handle_engine_event(turn_event.event, io_ctx)?;
                }
                break outcome;
            }
        }
    };

    match outcome.exit.transport {
        TransportEnd::Cancelled => {
            let _ = writeln!(io_ctx.err, "Запрос отменён.");
            Ok(())
        }
        TransportEnd::Completed => {
            if let Some((used_tokens, limit_tokens)) = outcome.exit.budget_reached {
                write_stdout(&mut *io_ctx.out, &mut io_ctx.out_broken, b"\n")?;
                let _ = writeln!(
                    io_ctx.err,
                    "Остановился по бюджету задачи: {used_tokens} / {limit_tokens} токенов. Сессия #{session_id}."
                );
            } else {
                write_stdout(&mut *io_ctx.out, &mut io_ctx.out_broken, b"\n")?;
                let _ = writeln!(io_ctx.err, "Сессия #{session_id}");
            }
            if !outcome.checkpoints.is_empty() {
                let refs: Vec<String> = outcome
                    .checkpoints
                    .iter()
                    .map(|id| format!("#{id}"))
                    .collect();
                let _ = writeln!(
                    io_ctx.err,
                    "Точки отката: {}. Откатить шаг: hub undo <номер>.",
                    refs.join(", ")
                );
            }
            Ok(())
        }
        TransportEnd::RemoteFailed => {
            write_stdout(&mut *io_ctx.out, &mut io_ctx.out_broken, b"\n")?;
            if let Some(err) = outcome.exit.error {
                Err(format_gateway_error(&err, bot_hint))
            } else {
                Err(outcome
                    .exit
                    .message
                    .unwrap_or_else(|| "Запрос завершился с ошибкой.".to_owned()))
            }
        }
        TransportEnd::PrematureEof
        | TransportEnd::TimedOut
        | TransportEnd::SetupFailed
        | TransportEnd::ProtocolFailed => {
            write_stdout(&mut *io_ctx.out, &mut io_ctx.out_broken, b"\n")?;
            Err(outcome
                .exit
                .message
                .unwrap_or_else(|| hubneuro_core::PREMATURE_EOF_MESSAGE_RU.to_owned()))
        }
    }
}

fn resolve_chat_session(
    storage: &Storage,
    session: Option<i64>,
    workspace: Option<&Path>,
    prompt: &str,
    mode: UserMode,
    model: &str,
) -> Result<(i64, PathBuf), String> {
    if let Some(session_id) = session {
        let existing = storage
            .get_session(session_id)
            .map_err(storage_error)?
            .ok_or_else(|| {
                format!(
                    "Сессия с номером {session_id} не найдена. Проверьте номер в `hub history` или запустите `hub chat` без --session."
                )
            })?;
        let workspace_root = match workspace {
            Some(path) => path.to_path_buf(),
            None => PathBuf::from(existing.workspace_root),
        };
        return Ok((session_id, workspace_root));
    }

    let workspace_root = match workspace {
        Some(path) => path.to_path_buf(),
        None => std::env::current_dir()
            .map_err(|err| format!("Не удалось определить текущую папку: {err}"))?,
    };
    let title = session_title(prompt);
    let workspace_display = workspace_root.display().to_string();
    let session_id = storage
        .create_session(&title, &workspace_display, mode.as_str(), model)
        .map_err(storage_error)?;
    Ok((session_id, workspace_root))
}

fn session_title(prompt: &str) -> String {
    let single = single_line(prompt);
    let mut chars = single.chars();
    let prefix: String = chars.by_ref().take(SESSION_TITLE_CHARS).collect();
    if prefix.is_empty() {
        return "Новый чат".to_owned();
    }
    if chars.next().is_some() {
        format!("{}…", prefix.trim_end())
    } else {
        prefix
    }
}

fn handle_engine_event(
    event: EngineEvent,
    io_ctx: &mut ChatIo<'_>,
) -> Result<(), String> {
    match event {
        EngineEvent::QuotaHeaders(_) | EngineEvent::ResponseModel(_) => {}
        EngineEvent::PolicyAdjusted {
            effective_model,
            message,
            ..
        } => {
            if effective_model.trim().is_empty() {
                let _ = writeln!(io_ctx.err, "[экономия] {message}");
            } else {
                let _ = writeln!(io_ctx.err, "[экономия · {effective_model}] {message}");
            }
        }
        EngineEvent::TextDelta(text) => {
            write_stdout(&mut *io_ctx.out, &mut io_ctx.out_broken, text.as_bytes())?;
        }
        EngineEvent::ToolCallStarted {
            step_id,
            tool_name,
            target,
            ..
        } => {
            let _ = writeln!(
                io_ctx.err,
                "[шаг {step_id}] {}: {}",
                tool_action_label(&tool_name),
                single_line(&target)
            );
        }
        EngineEvent::ProcessStarted {
            step_id,
            tool_name,
            ..
        } => {
            let _ = writeln!(
                io_ctx.err,
                "[шаг {step_id}] Процесс запущен: {}",
                tool_action_label(&tool_name),
            );
        }
        EngineEvent::ApprovalPrompt {
            step_id,
            view,
            reply,
            ..
        } => {
            let safe_label = sanitize_terminal_text(&hubneuro_core::redact_secrets(&view.safe_label));
            let safe_preview =
                sanitize_terminal_text(&hubneuro_core::redact_secrets(view.safe_preview.trim()));
            let _ = writeln!(io_ctx.err);
            let _ = writeln!(io_ctx.err, "[шаг {step_id}] Требуется подтверждение: {safe_label}");
            if !safe_preview.is_empty() {
                let _ = writeln!(io_ctx.err, "{safe_preview}");
            }
            let decision = match view.kind {
                hubneuro_core::security::ApprovalKind::SystemOnce(_) => {
                    if io_ctx.auto_yes {
                        let _ = writeln!(
                            io_ctx.err,
                            "Автосогласие (--yes) не применяется к системным командам — действие отклонено."
                        );
                        hubneuro_core::security::ApprovalReply::Deny(view.id)
                    } else if io_ctx.interactive {
                        let _ = write!(io_ctx.err, "[y] разрешить один раз / [N] отмена: ");
                        let _ = io_ctx.err.flush();
                        let mut line = String::new();
                        match io_ctx.input.read_line(&mut line) {
                            Ok(0) | Err(_) => hubneuro_core::security::ApprovalReply::Deny(view.id),
                            Ok(_) => parse_system_once_reply(view.id, &line),
                        }
                    } else {
                        let _ = writeln!(
                            io_ctx.err,
                            "Подтверждение недоступно без терминала — системная команда отклонена."
                        );
                        hubneuro_core::security::ApprovalReply::Deny(view.id)
                    }
                }
                hubneuro_core::security::ApprovalKind::Workspace => {
                    if io_ctx.auto_yes {
                        hubneuro_core::security::ApprovalReply::Once(view.id)
                    } else if io_ctx.interactive {
                        let _ = write!(
                            io_ctx.err,
                            "[y] разрешить / [s] для сессии / [N] отмена: "
                        );
                        let _ = io_ctx.err.flush();
                        let mut line = String::new();
                        match io_ctx.input.read_line(&mut line) {
                            Ok(0) | Err(_) => hubneuro_core::security::ApprovalReply::Deny(view.id),
                            Ok(_) => parse_bound_approval_reply(view.id, &line),
                        }
                    } else {
                        let _ = writeln!(
                            io_ctx.err,
                            "Подтверждение недоступно без терминала — действие отклонено (для авторазрешения используйте --yes)."
                        );
                        hubneuro_core::security::ApprovalReply::Deny(view.id)
                    }
                }
                hubneuro_core::security::ApprovalKind::AcpWrite => {
                    if io_ctx.auto_yes || !io_ctx.interactive {
                        hubneuro_core::security::ApprovalReply::Deny(view.id)
                    } else {
                        let _ = write!(io_ctx.err, "[y] разрешить один раз / [N] отмена: ");
                        let _ = io_ctx.err.flush();
                        let mut line = String::new();
                        match io_ctx.input.read_line(&mut line) {
                            Ok(0) | Err(_) => hubneuro_core::security::ApprovalReply::Deny(view.id),
                            Ok(_) => parse_system_once_reply(view.id, &line),
                        }
                    }
                }
            };
            let _ = reply.send(decision);
        }
        EngineEvent::ApprovalRequired {
            step_id,
            tool_name,
            request,
            reply,
            ..
        } => {
            let label = tool_action_label(&tool_name);
            let safe_target =
                hubneuro_core::redact_secrets(&sanitize_terminal_text(&single_line(&request.target)));
            let is_system_snapshot = tool_name == "system_snapshot";
            let is_system_risk = request.kind == hubneuro_core::ToolKind::Shell && {
                request
                    .preview
                    .contains(hubneuro_core::tools::SYSTEM_IMPACT_WARNING_RU)
                    || std::env::current_dir()
                        .ok()
                        .and_then(|dir| hubneuro_core::WorkspaceJail::new(dir).ok())
                        .is_some_and(|jail| {
                            let spec = hubneuro_core::tools::build_shell_command_spec(
                                &request.target,
                                &jail,
                            );
                            matches!(
                                hubneuro_core::security::system_impact::classify(&spec, &jail),
                                hubneuro_core::security::system_impact::Impact::ConfirmOnce(_)
                                    | hubneuro_core::security::system_impact::Impact::Unclassified
                                    | hubneuro_core::security::system_impact::Impact::Refuse(_)
                            )
                        })
            };
            let _ = writeln!(io_ctx.err);
            let _ = writeln!(
                io_ctx.err,
                "[шаг {step_id}] Требуется подтверждение: {label}: {safe_target}"
            );
            let preview = sanitize_terminal_text(&hubneuro_core::redact_secrets(request.preview.trim()));
            if !preview.is_empty() {
                let _ = writeln!(io_ctx.err, "{preview}");
            }
            let choice = if is_system_risk {
                let _ = writeln!(
                    io_ctx.err,
                    "{}",
                    hubneuro_core::tools::SYSTEM_IMPACT_WARNING_RU
                );
                if io_ctx.auto_yes {
                    let _ = writeln!(
                        io_ctx.err,
                        "Автосогласие (--yes) не применяется к системным или непроверенным командам — действие отклонено."
                    );
                    ApprovalChoice::Deny
                } else if io_ctx.interactive {
                    let _ = writeln!(
                        io_ctx.err,
                        "Системная или непроверенная команда отклонена: сессионное и автоподтверждение запрещены в CLI."
                    );
                    ApprovalChoice::Deny
                } else {
                    let _ = writeln!(
                        io_ctx.err,
                        "Подтверждение недоступно без терминала — системная команда отклонена."
                    );
                    ApprovalChoice::Deny
                }
            } else if is_system_snapshot && io_ctx.auto_yes {
                let _ = writeln!(
                    io_ctx.err,
                    "Автосогласие (--yes) не применяется к проверке состояния ПК — действие отклонено."
                );
                ApprovalChoice::Deny
            } else if io_ctx.auto_yes {
                ApprovalChoice::ApproveOnce
            } else if io_ctx.interactive {
                let _ = write!(
                    io_ctx.err,
                    "[y] разрешить / [s] для сессии / [N] отмена: "
                );
                let _ = io_ctx.err.flush();
                let mut line = String::new();
                match io_ctx.input.read_line(&mut line) {
                    Ok(0) | Err(_) => ApprovalChoice::Deny,
                    Ok(_) => parse_approval_choice(&line),
                }
            } else {
                let _ = writeln!(
                    io_ctx.err,
                    "Подтверждение недоступно без терминала — действие отклонено (для авторазрешения используйте --yes)."
                );
                ApprovalChoice::Deny
            };
            let _ = reply.send(choice);
        }
        EngineEvent::ToolCompleted {
            step_id,
            tool_name,
            status,
            checkpoint_id,
            output_preview,
            diff,
            ..
        } => {
            if let Some(checkpoint_id) = checkpoint_id {
                let stats = diff
                    .as_ref()
                    .map(|payload| format!(" (+{}/-{})", payload.added, payload.removed))
                    .unwrap_or_default();
                let _ = writeln!(
                    io_ctx.err,
                    "Точка отката #{checkpoint_id}{stats} — откатить: hub undo {checkpoint_id}"
                );
            } else if status == ToolExecutionStatus::Failed {
                let _ = writeln!(
                    io_ctx.err,
                    "[шаг {step_id}] {}: ошибка — {}",
                    tool_action_label(&tool_name),
                    single_line(&output_preview)
                );
            }
        }
        EngineEvent::ToolDenied {
            step_id,
            tool_name,
            reason,
            ..
        } => {
            let _ = writeln!(
                io_ctx.err,
                "[шаг {step_id}] {}: отклонено — {}",
                tool_action_label(&tool_name),
                single_line(&reason)
            );
        }
        EngineEvent::PlanUpdated { entries } => {
            if !entries.is_empty() {
                let _ = writeln!(io_ctx.err, "План:");
                for entry in entries {
                    let _ = writeln!(
                        io_ctx.err,
                        "  [{}] {}",
                        single_line(&entry.status),
                        single_line(&entry.title)
                    );
                }
            }
        }
        EngineEvent::TaskStatusChanged {
            phase,
            status,
            summary,
            verification_cmd,
            ..
        } => {
            if let Some(final_status) = status {
                if final_status != hubneuro_core::CompletionStatus::Answered {
                    let _ = writeln!(io_ctx.err, "Статус: {}", final_status.label_ru());
                }
                if let Some(cmd) = verification_cmd {
                    let _ = writeln!(io_ctx.err, "Рекомендуемая проверка: {cmd}");
                }
            } else if phase == hubneuro_core::TaskPhase::Repair
                && let Some(msg) = summary
            {
                let _ = writeln!(io_ctx.err, "{}", single_line(&msg));
            }
        }
        EngineEvent::WriteUnconfirmed {
            checkpoint_id,
            change_set_id,
        } => {
            let _ = writeln!(
                io_ctx.err,
                "Запись файла могла выполниться, но контрольная точка отката не подтверждена (checkpoint #{checkpoint_id}). Проверьте файл вручную; авто-откат и повторные записи заблокированы. (change_set: {change_set_id})"
            );
        }
        EngineEvent::SkillsApplied {
            items,
            skipped,
            total_chars,
        } => {
            write_skills_applied_summary(io_ctx.err, &items, &skipped, total_chars);
        }
        EngineEvent::Waiting { elapsed_secs, .. } => {
            let _ = writeln!(
                io_ctx.err,
                "Ответ задерживается ({elapsed_secs} с). Можно остановить."
            );
        }
        EngineEvent::ProgressResumed { .. } => {}
        EngineEvent::Usage(_) | EngineEvent::UsageReceipt(_) => {}
    }
    Ok(())
}

fn write_skills_applied_summary(
    err: &mut dyn Write,
    items: &[Applied],
    skipped: &[Omitted],
    total_chars: usize,
) {
    if items.is_empty() && skipped.is_empty() {
        return;
    }
    let applied_ids: Vec<&str> = items.iter().map(|i| i.key.id.as_str()).collect();
    let skipped_codes: Vec<String> = skipped
        .iter()
        .map(|s| format!("{}:{}", s.id, s.reason.code()))
        .collect();
    if !applied_ids.is_empty() && !skipped_codes.is_empty() {
        let _ = writeln!(
            err,
            "[навыки] включены: {} ({total_chars} симв.); пропущены: {}",
            applied_ids.join(", "),
            skipped_codes.join(", ")
        );
    } else if !applied_ids.is_empty() {
        let _ = writeln!(
            err,
            "[навыки] включены: {} ({total_chars} симв.)",
            applied_ids.join(", ")
        );
    } else {
        let _ = writeln!(err, "[навыки] пропущены: {}", skipped_codes.join(", "));
    }
}

fn tool_action_label(tool_name: &str) -> &'static str {
    match tool_name {
        "read_file" => "Чтение файла",
        "write_file" => "Запись файла",
        "apply_patch" => "Правка файла",
        "run_command" => "Команда",
        "glob" => "Поиск файлов",
        "list_dir" => "Список файлов",
        "project_map" => "Обзор структуры",
        "search_text" => "Поиск по тексту",
        "system_snapshot" => "Проверка состояния ПК",
        "web_fetch" => "Загрузка страницы",
        "delete_file" => "Удаление файла",
        _ => "Инструмент",
    }
}

fn parse_approval_choice(input: &str) -> ApprovalChoice {
    match input.trim().to_lowercase().as_str() {
        "y" | "yes" | "д" | "да" => ApprovalChoice::ApproveOnce,
        "s" | "session" | "с" => ApprovalChoice::ApproveForSession,
        _ => ApprovalChoice::Deny,
    }
}

fn parse_bound_approval_reply(
    id: hubneuro_core::security::ApprovalId,
    input: &str,
) -> hubneuro_core::security::ApprovalReply {
    match input.trim().to_lowercase().as_str() {
        "y" | "yes" | "д" | "да" => hubneuro_core::security::ApprovalReply::Once(id),
        "s" | "session" | "с" => hubneuro_core::security::ApprovalReply::Session(id),
        _ => hubneuro_core::security::ApprovalReply::Deny(id),
    }
}

fn parse_system_once_reply(
    id: hubneuro_core::security::ApprovalId,
    input: &str,
) -> hubneuro_core::security::ApprovalReply {
    match input.trim().to_lowercase().as_str() {
        "y" | "yes" | "д" | "да" => hubneuro_core::security::ApprovalReply::Once(id),
        _ => hubneuro_core::security::ApprovalReply::Deny(id),
    }
}

fn write_stdout(out: &mut dyn Write, broken: &mut bool, bytes: &[u8]) -> Result<(), String> {
    if *broken {
        return Ok(());
    }
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
            *broken = true;
            Ok(())
        }
        Err(err) => Err(format!("Ошибка вывода: {err}")),
    }
}

fn run_skills() -> Result<(), String> {
    let registry = SkillRegistry::bundled()
        .map_err(|err| format!("Не удалось загрузить встроенные скиллы: {err}"))?;
    let skills = registry.all();
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let mut broken = false;
    write_stdout(
        &mut handle,
        &mut broken,
        format!("Встроенные скиллы ({}):\n", skills.len()).as_bytes(),
    )?;
    for skill in skills {
        if broken {
            break;
        }
        let modes: Vec<&str> = skill.modes.iter().map(|mode| mode.as_str()).collect();
        let line = format!(
            "- {} — {}\n  {}\n  Режимы: {}\n",
            skill.id,
            skill.title,
            skill.description,
            modes.join(", ")
        );
        write_stdout(&mut handle, &mut broken, line.as_bytes())?;
    }
    Ok(())
}

fn run_skill_audit(path: &Path) -> Result<(), String> {
    let bytes = hubneuro_core::read_file_bounded_no_symlink(
        path,
        hubneuro_core::MAX_EXTERNAL_SKILL_BYTES,
    )
    .map_err(|err| err.to_string())?;
    let screened = hubneuro_skills::screen_import(
        &bytes,
        None,
        hubneuro_skills::SourceKind::ProjectSkill,
    );
    let redacted_view = hubneuro_skills::audit::is_sensitive_or_invalid_screened(&screened);
    let id_label = if redacted_view {
        "(скрыто: чувствительное содержимое)"
    } else {
        screened
            .id
            .as_ref()
            .map(hubneuro_skills::ValidSkillId::as_str)
            .unwrap_or("(нет)")
    };
    let title_label = if redacted_view {
        "(скрыто: чувствительное содержимое)"
    } else {
        screened.title.as_deref().unwrap_or("(нет)")
    };
    let mut out = format!(
        "ID: {id_label}\nНазвание: {title_label}\nСтатус: {:?}\nДоверие: {:?}\nРазмер: {} Б\nОценка токенов: {}\nSHA-256: {}\n",
        screened.report.state,
        screened.report.trust,
        screened.report.bytes,
        screened.report.est_tokens,
        screened.report.sha256,
    );
    if screened.report.findings.is_empty() {
        out.push_str("Замечания: нет");
    } else {
        out.push_str("Замечания:\n");
        for f in &screened.report.findings {
            let excerpt = if redacted_view {
                "[скрыто]"
            } else {
                f.safe_excerpt.as_str()
            };
            out.push_str(&format!(
                "- [{:?}] {} @ {}: {}\n",
                f.severity, f.rule, f.offset, excerpt
            ));
        }
    }
    print_stdout_line(out.trim_end())
}

fn run_skill_revoke(storage: &Storage, workspace: &Path, source: &str) -> Result<(), String> {
    let folder_id = normalize_folder_id(workspace);
    let revoked = storage
        .revoke_source(&folder_id, source.trim())
        .map_err(storage_error)?;
    if revoked {
        print_stdout_line(&format!("Доступ отозван для `{source}`."))
    } else {
        print_stdout_line(&format!("Уже отключено (`{source}`)."))
    }
}

fn sanitize_terminal_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        if (ch.is_control() && ch != '\n')
            || matches!(
                code,
                0x202a..=0x202e | 0x2066..=0x2069 | 0x200b..=0x200f | 0xfeff
            )
        {
            out.push_str(&format!("\\u{{{:04X}}}", code));
        } else {
            out.push(ch);
        }
    }
    out
}

fn open_storage(db_path: Option<&Path>) -> Result<Storage, String> {
    match db_path {
        Some(path) => Storage::open(path),
        None => Storage::open_default(),
    }
    .map_err(|err| format!("Не удалось открыть историю: {err}"))
}

fn storage_error(err: StorageError) -> String {
    format!("Не удалось прочитать историю: {err}")
}

fn single_line(text: &str) -> String {
    text.replace(['\n', '\r'], " ").trim().to_owned()
}

fn role_label(role: &str) -> &str {
    match role {
        "user" => "пользователь",
        "assistant" => "помощник",
        other => other,
    }
}

fn render_history(
    storage: &Storage,
    session: Option<i64>,
    limit: usize,
) -> Result<String, String> {
    if let Some(session_id) = session {
        let session = storage
            .get_session(session_id)
            .map_err(storage_error)?
            .ok_or_else(|| {
                format!(
                    "Сессия с номером {session_id} не найдена. Проверьте номер или выполните `hub history` без --session."
                )
            })?;

        let mut out = String::new();
        out.push_str(&format!("Сессия #{} «{}»\n", session.id, session.title));
        out.push_str(&format!(
            "Режим: {} · Модель: {}\n",
            session.mode, session.model
        ));
        out.push_str(&format!("Папка: {}\n", session.workspace_root));

        let messages = storage.list_messages(session.id).map_err(storage_error)?;
        out.push_str(&format!("\nСообщения ({}):\n", messages.len()));
        if messages.is_empty() {
            out.push_str("  Пока нет сообщений.\n");
        } else {
            let start = messages.len().saturating_sub(limit);
            for message in &messages[start..] {
                out.push_str(&format!(
                    "  #{} [{}]: {}\n",
                    message.id,
                    role_label(&message.role),
                    single_line(&message.content)
                ));
            }
        }

        let checkpoints = storage
            .list_checkpoints(session.id)
            .map_err(storage_error)?;
        out.push_str(&format!("\nТочки отката ({}):\n", checkpoints.len()));
        if checkpoints.is_empty() {
            out.push_str("  Пока нет точек отката.\n");
        } else {
            let start = checkpoints.len().saturating_sub(limit);
            for checkpoint in &checkpoints[start..] {
                let status = if checkpoint.undone {
                    "откатан"
                } else {
                    "выполнен"
                };
                out.push_str(&format!(
                    "  #{} шаг {}: {} — {}\n",
                    checkpoint.id,
                    checkpoint.step_id,
                    single_line(&checkpoint.summary),
                    status
                ));
            }
        }
        return Ok(out.trim_end().to_owned());
    }

    let sessions = storage.list_sessions().map_err(storage_error)?;
    if sessions.is_empty() {
        return Ok("История пока пуста — сохранённых сессий нет.".to_owned());
    }

    let mut out = format!("Сессии ({}):\n", sessions.len());
    for session in sessions.iter().take(limit) {
        let message_count = storage.list_messages(session.id).map_err(storage_error)?.len();
        let checkpoint_count = storage
            .list_checkpoints(session.id)
            .map_err(storage_error)?
            .len();
        out.push_str(&format!(
            "- #{} «{}»\n  Режим: {} · Модель: {}\n  Папка: {}\n  Обновлена: {}\n  Сообщений: {} · Точек отката: {}\n",
            session.id,
            session.title,
            session.mode,
            session.model,
            session.workspace_root,
            session.updated_at,
            message_count,
            checkpoint_count
        ));
    }
    Ok(out.trim_end().to_owned())
}

fn render_receipts(
    storage: &Storage,
    session: Option<i64>,
    limit: usize,
) -> Result<String, String> {
    let receipts = if let Some(session_id) = session {
        let _ = storage
            .get_session(session_id)
            .map_err(storage_error)?
            .ok_or_else(|| {
                format!(
                    "Сессия с номером {session_id} не найдена. Проверьте номер или выполните `hub history` без --session."
                )
            })?;
        let mut items = CheckpointManager::list_receipts(storage, session_id)
            .map_err(|err| format!("Не удалось загрузить квитанции: {err}"))?;
        let start = items.len().saturating_sub(limit);
        items.split_off(start)
    } else {
        let sessions = storage.list_sessions().map_err(storage_error)?;
        let mut items = Vec::new();
        for s in sessions {
            let session_items = CheckpointManager::list_receipts(storage, s.id)
                .map_err(|err| format!("Не удалось загрузить квитанции: {err}"))?;
            items.extend(session_items);
        }
        items.sort_by_key(|a| std::cmp::Reverse(a.checkpoint_id));
        items.truncate(limit);
        items
    };

    if receipts.is_empty() {
        return Ok("Квитанций пока нет — изменённых файлов ещё не было.".to_owned());
    }

    let mut out = format!("Квитанции ({}):\n", receipts.len());
    for receipt in &receipts {
        let status = if receipt.undone {
            "откатано"
        } else {
            "изменено"
        };
        let msg_part = receipt
            .message_id
            .map(|id| format!(", сообщение #{id}"))
            .unwrap_or_default();
        let cs_part = receipt
            .change_set_id
            .as_deref()
            .map(|id| format!(", набор {id}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "#{} (шаг {}, {}{}{}): {}\n",
            receipt.checkpoint_id,
            receipt.step_id,
            status,
            msg_part,
            cs_part,
            single_line(&receipt.summary)
        ));
        if receipt.files.is_empty() {
            out.push_str("  (файлы не записаны)\n");
        } else {
            for file in &receipt.files {
                out.push_str(&format!(
                    "  {} (+{}/-{})\n",
                    file.rel_path, file.lines_added, file.lines_removed
                ));
            }
        }
    }
    Ok(out.trim_end().to_owned())
}

fn execute_undo(
    storage: &Storage,
    checkpoint_id: i64,
    workspace: Option<&Path>,
    force: bool,
) -> Result<String, String> {
    let checkpoint = storage
        .get_checkpoint(checkpoint_id)
        .map_err(storage_error)?
        .ok_or_else(|| {
            format!(
                "Шаг для отката №{checkpoint_id} не найден. Проверьте номер в `hub history`."
            )
        })?;

    let workspace_root = match workspace {
        Some(path) => path.to_path_buf(),
        None => {
            let session = storage
                .get_session(checkpoint.session_id)
                .map_err(storage_error)?
                .ok_or_else(|| format!("Не найдена сессия для шага №{checkpoint_id}."))?;
            PathBuf::from(session.workspace_root)
        }
    };

    let jail = WorkspaceJail::new(&workspace_root).map_err(|err| {
        format!(
            "Не удалось открыть рабочую папку {}: {err}",
            workspace_root.display()
        )
    })?;
    let report = CheckpointManager::undo_checkpoint_checked(storage, &jail, checkpoint_id, force)
        .map_err(|err| match err {
            CheckpointError::Conflict { rel_path, reason } => format!(
                "Не удалось откатить шаг №{checkpoint_id}: файл «{rel_path}» изменён вручную ({reason}). Диск не изменён. Чтобы всё равно откатить, выполните: hub undo {checkpoint_id} --force"
            ),
            other => format!("Не удалось откатить шаг №{checkpoint_id}: {other}"),
        })?;

    if report.already_undone {
        return Ok("Этот шаг уже был откатан ранее.".to_owned());
    }

    let mut out = format!("Шаг №{checkpoint_id} откатан.\n");
    if !report.restored.is_empty() {
        out.push_str("Восстановлены файлы:\n");
        for path in &report.restored {
            out.push_str(&format!("- {path}\n"));
        }
    }
    if !report.deleted.is_empty() {
        out.push_str("Удалены созданные файлы:\n");
        for path in &report.deleted {
            out.push_str(&format!("- {path}\n"));
        }
    }
    if report.restored.is_empty() && report.deleted.is_empty() {
        out.push_str("Изменений на диске не потребовалось.\n");
    }
    Ok(out.trim_end().to_owned())
}

fn execute_undo_change_set(
    storage: &Storage,
    change_set_id: &str,
    session_hint: Option<i64>,
    workspace: Option<&Path>,
    force: bool,
) -> Result<String, String> {
    let session = if let Some(session_id) = session_hint {
        let s = storage
            .get_session(session_id)
            .map_err(storage_error)?
            .ok_or_else(|| format!("Сессия №{session_id} не найдена."))?;
        let cps = storage
            .list_checkpoints_by_change_set(session_id, change_set_id)
            .map_err(storage_error)?;
        if cps.is_empty() {
            return Err(format!(
                "Набор правок «{change_set_id}» не найден в сессии №{session_id}."
            ));
        }
        s
    } else {
        let sessions = storage.list_sessions().map_err(storage_error)?;
        let mut found = None;
        for s in sessions {
            let cps = storage
                .list_checkpoints_by_change_set(s.id, change_set_id)
                .map_err(storage_error)?;
            if !cps.is_empty() {
                found = Some(s);
                break;
            }
        }
        found.ok_or_else(|| {
            format!(
                "Набор правок «{change_set_id}» не найден. Проверьте идентификатор в `hub receipts`."
            )
        })?
    };

    let workspace_root = match workspace {
        Some(path) => path.to_path_buf(),
        None => PathBuf::from(session.workspace_root),
    };
    let jail = WorkspaceJail::new(&workspace_root).map_err(|err| {
        format!(
            "Не удалось открыть рабочую папку {}: {err}",
            workspace_root.display()
        )
    })?;
    let report = CheckpointManager::undo_change_set_checked(
        storage,
        &jail,
        session.id,
        change_set_id,
        force,
    )
    .map_err(|err| match err {
        CheckpointError::Conflict { rel_path, reason } => format!(
            "Не удалось откатить набор правок «{change_set_id}»: файл «{rel_path}» изменён вручную ({reason}). Диск не изменён. Чтобы всё равно откатить, выполните: hub undo --change-set {change_set_id} --force"
        ),
        other => format!("Не удалось откатить набор правок «{change_set_id}»: {other}"),
    })?;

    if report.already_undone {
        return Ok("Этот набор правок уже был откатан ранее.".to_owned());
    }

    let mut out = format!("Набор правок «{change_set_id}» откатан.\n");
    if !report.restored.is_empty() {
        out.push_str("Восстановлены файлы:\n");
        for path in &report.restored {
            out.push_str(&format!("- {path}\n"));
        }
    }
    if !report.deleted.is_empty() {
        out.push_str("Удалены созданные файлы:\n");
        for path in &report.deleted {
            out.push_str(&format!("- {path}\n"));
        }
    }
    if report.restored.is_empty() && report.deleted.is_empty() {
        out.push_str("Изменений на диске не потребовалось.\n");
    }
    Ok(out.trim_end().to_owned())
}

fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

fn resolve_media_root(db_path: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = db_path {
        let base = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        return Ok(base.join("media"));
    }
    default_media_root().ok_or_else(|| {
        "Не удалось определить папку данных пользователя для хранения медиафайлов.".to_owned()
    })
}

fn resolve_optional_media_scope(api_key: Option<&str>, api_base_url: Option<&str>) -> String {
    if let Ok(cfg) = load_config(api_key, api_base_url) {
        return media_scope_key(&cfg.api_base_url, cfg.api_key.expose_secret());
    }
    "default".to_owned()
}

fn resolve_memory_workspace(workspace: Option<&Path>) -> Result<PathBuf, String> {
    match workspace {
        Some(path) => Ok(path.to_path_buf()),
        None => std::env::current_dir()
            .map_err(|err| format!("Не удалось определить текущую папку: {err}")),
    }
}

fn execute_memory_command(storage: &Storage, action: MemoryCommand) -> Result<String, String> {
    let now = now_unix_secs();
    match action {
        MemoryCommand::List { workspace } => {
            let ws = resolve_memory_workspace(workspace.as_deref())?;
            let jail = WorkspaceJail::new(&ws).ok();
            let folder_id = jail
                .as_ref()
                .map(|j| normalize_folder_id(j.root()))
                .unwrap_or_else(|| normalize_folder_id(&ws));
            let entries = list_memory_entries(storage, &folder_id, jail.as_ref())
                .map_err(|err| format!("Не удалось загрузить память: {err}"))?;
            if entries.is_empty() {
                return Ok("Память этой папки пока пуста.".to_owned());
            }
            let mut lines = vec![format!("Память проекта ({}):", entries.len())];
            for entry in entries {
                let pin_mark = if entry.pinned { " · закреплено" } else { "" };
                let stale_mark = if entry.stale { " · устарело" } else { "" };
                let src = entry
                    .source_path
                    .as_deref()
                    .map(|p| format!(" · источник: {p}"))
                    .unwrap_or_default();
                lines.push(format!(
                    "#{} [{} / {}{}{} · {} ток.]{}: {}",
                    entry.id,
                    entry.kind.label_ru(),
                    entry.origin.label_ru(),
                    pin_mark,
                    stale_mark,
                    entry.tokens,
                    src,
                    single_line(&entry.body)
                ));
            }
            Ok(lines.join("\n"))
        }
        MemoryCommand::Add {
            body,
            kind,
            pinned,
            workspace,
        } => {
            let ws = resolve_memory_workspace(workspace.as_deref())?;
            let folder_id = normalize_folder_id(&ws);
            let entry = add_memory_entry(
                storage,
                &folder_id,
                kind.into(),
                &body,
                MemoryOrigin::Manual,
                None,
                None,
                pinned,
                now,
            )
            .map_err(|err| format!("Не удалось сохранить запись: {err}"))?;
            Ok(format!(
                "Сохранено в память #{}: [{}] ({} ток.)",
                entry.id,
                entry.kind.label_ru(),
                entry.tokens
            ))
        }
        MemoryCommand::Pin { id, unpin } => {
            let updated = set_memory_pinned(storage, id, !unpin, now)
                .map_err(|err| format!("Не удалось обновить запись #{id}: {err}"))?;
            if !updated {
                return Err(format!("Запись памяти №{id} не найдена."));
            }
            Ok(if unpin {
                format!("Запись №{id} откреплена.")
            } else {
                format!("Запись №{id} закреплена.")
            })
        }
        MemoryCommand::Delete { id } => {
            let deleted = delete_memory_entry(storage, id)
                .map_err(|err| format!("Не удалось удалить запись #{id}: {err}"))?;
            if !deleted {
                return Err(format!("Запись памяти №{id} не найдена."));
            }
            Ok(format!("Запись №{id} удалена."))
        }
        MemoryCommand::Clear { workspace } => {
            let ws = resolve_memory_workspace(workspace.as_deref())?;
            let folder_id = normalize_folder_id(&ws);
            let removed = clear_folder_memory(storage, &folder_id)
                .map_err(|err| format!("Не удалось очистить память: {err}"))?;
            Ok(format!("Очищено записей памяти папки: {removed}."))
        }
        MemoryCommand::Scan { workspace } => {
            let ws = resolve_memory_workspace(workspace.as_deref())?;
            let jail = WorkspaceJail::new(&ws).map_err(|err| {
                format!("Не удалось открыть рабочую папку {}: {err}", ws.display())
            })?;
            let entries = scan_safe_project_facts(storage, &jail, now)
                .map_err(|err| format!("Не удалось просканировать проект: {err}"))?;
            Ok(format!("Сохранено фактов из манифестов: {}.", entries.len()))
        }
    }
}

fn render_media_check(
    storage: &Storage,
    scope: &str,
    explicit_ffmpeg: Option<&Path>,
    now_secs: i64,
) -> Result<String, String> {
    let snap = MediaQuotaTracker::snapshot(storage, scope, now_secs)
        .map_err(|err| err.user_message_ru())?;
    let mut out = String::new();
    out.push_str(&format!("Медиа-квоты на {} (UTC, 0 кр.):\n", snap.utc_day));
    let img_cooldown = if snap.image_cooldown_remaining_secs > 0 {
        format!("пауза {} с", snap.image_cooldown_remaining_secs)
    } else {
        "готово".to_owned()
    };
    out.push_str(&format!(
        "- Фото: осталось {} из {} (использовано {}, {})\n",
        snap.images_remaining_today,
        snap.images_limit_today,
        snap.images_used_today,
        img_cooldown
    ));
    let tts_status = if snap.tts_cooldown_remaining_secs > 0 {
        format!("пауза {} с", snap.tts_cooldown_remaining_secs)
    } else {
        format!(
            "в минуту осталось {} из {}",
            snap.tts_rpm_remaining, snap.tts_rpm_limit
        )
    };
    out.push_str(&format!(
        "- Озвучка: осталось {} из {} (использовано {}, {})\n",
        snap.speech_remaining_today,
        snap.speech_limit_today,
        snap.speech_used_today,
        tts_status
    ));

    match detect_ffmpeg(explicit_ffmpeg) {
        Some(info) => {
            out.push_str(&format!("- FFmpeg: найден ({})\n", info.version));
            out.push_str(&format!("  Путь: {}\n", info.ffmpeg_path.display()));
            match &info.ffprobe_path {
                Some(probe) => out.push_str(&format!("  FFprobe: {}\n", probe.display())),
                None => out.push_str("  FFprobe: не найден\n"),
            }
            out.push_str(&format!(
                "  Возможности: zoompan={}, xfade={}, subtitles={}, libx264={}, aac={}",
                yes_no(info.has_zoompan),
                yes_no(info.has_xfade),
                yes_no(info.has_subtitles),
                yes_no(info.has_libx264),
                yes_no(info.has_aac),
            ));
        }
        None => {
            out.push_str(
                "- FFmpeg: не найден (экспорт комплекта PNG + MP3 + SRT доступен без него)",
            );
        }
    }
    Ok(out)
}

fn yes_no(flag: bool) -> &'static str {
    if flag { "да" } else { "нет" }
}

fn numbered_output_path(out_path: &Path, index: usize, total: usize) -> PathBuf {
    if total <= 1 {
        return out_path.to_path_buf();
    }
    let parent = out_path.parent().unwrap_or_else(|| Path::new(""));
    let stem = out_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("speech");
    let ext = out_path
        .extension()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("mp3");
    parent.join(format!("{stem}_{:02}.{ext}", index + 1))
}

fn copy_asset_to_output(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("Не удалось создать папку для {}: {err}", dst.display()))?;
    }
    std::fs::copy(src, dst)
        .map(|_| ())
        .map_err(|err| format!("Не удалось сохранить файл {}: {err}", dst.display()))
}

fn render_media_export(
    storage: &Storage,
    media_root: &Path,
    project_id: i64,
    out_dir: &Path,
) -> Result<String, String> {
    render_media_export_checked(storage, media_root, project_id, out_dir, false)
}

fn render_media_export_checked(
    storage: &Storage,
    media_root: &Path,
    project_id: i64,
    out_dir: &Path,
    allow_incomplete: bool,
) -> Result<String, String> {
    let report = hubneuro_core::media::export_storyboard_bundle_checked(
        storage,
        media_root,
        project_id,
        out_dir,
        allow_incomplete,
    )
    .map_err(|err| err.user_message_ru())?;
    let mut out = if report.is_draft {
        format!(
            "Черновой комплект ролика #{project_id} экспортирован в {} (пропусков: {})\n",
            report.export_dir.display(),
            report.missing_items.len()
        )
    } else {
        format!(
            "Комплект ролика #{project_id} экспортирован в {}\n",
            report.export_dir.display()
        )
    };
    out.push_str(&format!(
        "Сцен: {} · Файлов: {} · Аудио: {} · Субтитры: {}",
        report.scene_count,
        report.files.len(),
        yes_no(report.has_audio),
        yes_no(report.has_subtitles),
    ));
    Ok(out)
}

async fn run_media_command(
    action: MediaCommand,
    api_key: Option<&str>,
    api_base_url: Option<&str>,
    db_path: Option<&Path>,
) -> Result<(), String> {
    match action {
        MediaCommand::Check { ffmpeg } => {
            let storage = open_storage(db_path)?;
            let scope = resolve_optional_media_scope(api_key, api_base_url);
            let output = render_media_check(&storage, &scope, ffmpeg.as_deref(), now_unix_secs())?;
            print_stdout_line(&output)
        }
        MediaCommand::Image { prompt, size, out } => {
            let parsed_size: ImageSize = size
                .parse()
                .map_err(|err: hubneuro_core::MediaError| err.user_message_ru())?;
            let config = load_config(api_key, api_base_url)?;
            let os_store = KeyringStore::default();
            let resolved = resolve_endpoint_with_key(
                &Recipient::AppDefault,
                MediaKind::Image,
                &config,
                &[],
                &os_store,
                false,
            )
            .map_err(|err| err.user_message_ru())?;
            let storage = open_storage(db_path)?;
            let media_root = resolve_media_root(db_path)?;
            let asset = generate_image_for_endpoint(
                &resolved,
                &storage,
                &media_root,
                None,
                &prompt,
                parsed_size,
                now_unix_secs(),
            )
            .await
            .map_err(|err| err.user_message_ru())?;
            let src = resolve_asset_path(&media_root, &asset)
                .map_err(|err| err.user_message_ru())?;
            let mut msg = format!(
                "Фото сохранено (#{}): {} ({} байт, 0 кр.)",
                asset.id,
                src.display(),
                asset.bytes
            );
            if let Some(target) = out.as_deref() {
                copy_asset_to_output(&src, target)?;
                msg.push_str(&format!("\nКопия: {}", target.display()));
            }
            print_stdout_line(&msg)
        }
        MediaCommand::Speech { text, voice, out } => {
            let parsed_voice: VoicePreset = voice
                .parse()
                .map_err(|err: hubneuro_core::MediaError| err.user_message_ru())?;
            let config = load_config(api_key, api_base_url)?;
            let os_store = KeyringStore::default();
            let resolved = resolve_endpoint_with_key(
                &Recipient::AppDefault,
                MediaKind::Speech,
                &config,
                &[],
                &os_store,
                false,
            )
            .map_err(|err| err.user_message_ru())?;
            let storage = open_storage(db_path)?;
            let media_root = resolve_media_root(db_path)?;
            let assets = generate_speech_chunks_resumable_for_endpoint(
                &resolved,
                &storage,
                &media_root,
                &text,
                parsed_voice,
                None,
                None,
                &hubneuro_core::media::TTS_DEFAULT_RETRY_BACKOFF_SECS,
                now_unix_secs(),
            )
            .await
            .map_err(|err| err.user_message_ru())?;

            let mut lines = vec![format!(
                "Озвучка готова ({} ч., голос {}, 0 кр.):",
                assets.len(),
                parsed_voice.as_api_str()
            )];
            for (idx, asset) in assets.iter().enumerate() {
                let src = resolve_asset_path(&media_root, asset)
                    .map_err(|err| err.user_message_ru())?;
                lines.push(format!(
                    "- Часть {}: #{} {} ({} байт)",
                    idx + 1,
                    asset.id,
                    src.display(),
                    asset.bytes
                ));
                if let Some(target_base) = out.as_deref() {
                    let target = numbered_output_path(target_base, idx, assets.len());
                    copy_asset_to_output(&src, &target)?;
                    lines.push(format!("  Копия: {}", target.display()));
                }
            }
            print_stdout_line(&lines.join("\n"))
        }
        MediaCommand::Export { project_id, out } => {
            let storage = open_storage(db_path)?;
            let media_root = resolve_media_root(db_path)?;
            let output = render_media_export(&storage, &media_root, project_id, &out)?;
            print_stdout_line(&output)
        }
    }
}

/// Turns typed gateway errors into short, actionable messages (approved UI copy).
fn format_gateway_error(err: &GatewayError, bot_url: Option<&str>) -> String {
    match err {
        GatewayError::Unauthorized => match bot_url {
            Some(url) => format!(
                "Ключ недействителен или истёк. Получите новый ключ в Telegram-боте {url}."
            ),
            None => "Ключ недействителен или истёк. Проверьте API-ключ для выбранного сервера."
                .to_owned(),
        },
        GatewayError::PaymentRequired(message) => format!(
            "Требуется оплата или пополнение баланса на сервере (402). Ответ шлюза: {message}"
        ),
        GatewayError::Forbidden { code, message, .. } => match code.as_deref() {
            Some("owner_blocked") => format!(
                "Аккаунт заблокирован на шлюзе (403). Ответ шлюза: {message}"
            ),
            Some("model_not_allowed") => format!(
                "Этому ключу не разрешена выбранная модель (403). Ответ шлюза: {message}"
            ),
            Some("gateway_queue_full" | "gateway_concurrency_limit") => {
                "Очередь шлюза временно переполнена (403). Повторите запрос чуть позже.".to_owned()
            }
            _ => format!("Доступ запрещён (403). Ответ шлюза: {message}"),
        },
        GatewayError::TierRequired(message) => format!(
            "Недостаточный уровень доступа для выбранной модели или режима. Ответ шлюза: {message}"
        ),
        GatewayError::MultiIp { .. } => {
            "Доступ ограничен из-за подключений с разных адресов. Проверьте, где используется ключ."
                .to_owned()
        }
        GatewayError::ConnectionReset => {
            "Соединение прервано. Ответ или списание не подтверждены.".to_owned()
        }
        GatewayError::Preflight(err) => err.user_message_ru(),
        GatewayError::RateLimited {
            retry_after_secs,
            code,
            message,
            ..
        } => {
            let kind = RateLimitKind::from_error_code(code.as_deref());
            let wait = match retry_after_secs {
                Some(secs) => format!(" Повторите через {secs} с."),
                None => " Повторите чуть позже.".to_owned(),
            };
            let prefix = match kind {
                RateLimitKind::Rpm => "Слишком частые запросы за минуту.",
                RateLimitKind::FiveHourBudget => "5-часовой лимит исчерпан.",
                RateLimitKind::WeeklyBudget => "Недельный лимит исчерпан.",
                RateLimitKind::GlobalDaily => "Общий дневной лимит шлюза временно исчерпан.",
                RateLimitKind::DailyKey => "Дневной лимит для этого ключа исчерпан.",
                RateLimitKind::UpstreamTemporary => {
                    "Модель временно перегружена (не ваш лимит)."
                }
                RateLimitKind::Unknown => "Превышен лимит запросов.",
            };
            if message.starts_with("Автоповтор приостановлен:") && retry_after_secs.is_some() {
                format!("{prefix}{wait}")
            } else {
                format!("{prefix}{wait} Ответ шлюза: {message}")
            }
        }
        GatewayError::Upstream(code, message) if message == "html_instead_of_api" => format!(
            "Сервер вернул веб-страницу вместо ответа API (код {code}). Проверьте VPN, прокси или запустите `hub doctor --network`."
        ),
        GatewayError::Upstream(code, message) if *code >= 500 => format!(
            "Сервис временно недоступен (код {code}). Повторите попытку чуть позже. Ответ шлюза: {message}"
        ),
        GatewayError::Upstream(code, message) => {
            format!("Шлюз отклонил запрос (код {code}): {message}")
        }
        GatewayError::Network(message) => {
            format!("Нет соединения со шлюзом. Проверьте интернет и повторите попытку. Детали: {message}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_arg_maps_to_user_mode() {
        assert_eq!(UserMode::from(ModeArg::Auto), UserMode::Auto);
        assert_eq!(UserMode::from(ModeArg::Code), UserMode::Code);
        assert_eq!(UserMode::from(ModeArg::Eco), UserMode::Eco);
    }

    #[test]
    fn cli_parses_chat_flags() {
        let cli = Cli::try_parse_from([
            "hub",
            "--api-base-url",
            "https://example.com/v1",
            "chat",
            "Исправь баг",
            "--mode",
            "code",
            "--model",
            "glm",
        ])
        .unwrap();
        assert_eq!(cli.api_key, None);
        assert_eq!(cli.api_base_url.as_deref(), Some("https://example.com/v1"));
        match cli.command {
            Command::Chat {
                prompt,
                mode,
                model,
                ..
            } => {
                assert_eq!(prompt, "Исправь баг");
                assert_eq!(mode, ModeArg::Code);
                assert_eq!(model, "glm");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn chat_defaults_to_auto_and_deepseek() {
        let cli = Cli::try_parse_from(["hub", "chat", "привет"]).unwrap();
        match cli.command {
            Command::Chat {
                mode,
                model,
                session,
                workspace,
                yes,
                ..
            } => {
                assert_eq!(mode, ModeArg::Auto);
                assert_eq!(model, "deepseek");
                assert_eq!(session, None);
                assert_eq!(workspace, None);
                assert!(!yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_chat_agent_flags() {
        let cli = Cli::try_parse_from([
            "hub",
            "chat",
            "сделай отчёт",
            "--session",
            "12",
            "--workspace",
            "work",
            "--yes",
            "--skill",
            "sql-databases",
            "--disable-skill",
            "web-landing",
            "--disable-skill",
            "media-creator",
        ])
        .unwrap();
        match cli.command {
            Command::Chat {
                prompt,
                session,
                workspace,
                yes,
                skill,
                disable_skill,
                ..
            } => {
                assert_eq!(prompt, "сделай отчёт");
                assert_eq!(session, Some(12));
                assert_eq!(workspace.as_deref(), Some(Path::new("work")));
                assert!(yes);
                assert_eq!(skill.as_deref(), Some("sql-databases"));
                assert_eq!(disable_skill, vec!["web-landing", "media-creator"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn approval_choice_parser_accepts_russian_and_english() {
        for input in ["y", "Y", " yes ", "д", "Да"] {
            assert_eq!(parse_approval_choice(input), ApprovalChoice::ApproveOnce, "{input}");
        }
        for input in ["s", "session", "С"] {
            assert_eq!(
                parse_approval_choice(input),
                ApprovalChoice::ApproveForSession,
                "{input}"
            );
        }
        for input in ["", "n", "нет", "no", "maybe"] {
            assert_eq!(parse_approval_choice(input), ApprovalChoice::Deny, "{input}");
        }
    }

    #[test]
    fn chat_session_flag_reuses_existing_session() {
        let temp = TempDir::new("session-reuse");
        let workspace = temp.path().join("work");
        std::fs::create_dir_all(&workspace).unwrap();
        let storage = open_storage(Some(&temp.path().join("state.db"))).unwrap();
        let session_id = storage
            .create_session("Старая сессия", "старая папка", "code", "deepseek")
            .unwrap();

        let (resolved_id, resolved_workspace) = resolve_chat_session(
            &storage,
            Some(session_id),
            Some(&workspace),
            "продолжим",
            UserMode::Code,
            "deepseek",
        )
        .unwrap();
        assert_eq!(resolved_id, session_id);
        assert_eq!(resolved_workspace, workspace);

        let from_session = resolve_chat_session(
            &storage,
            Some(session_id),
            None,
            "продолжим",
            UserMode::Code,
            "deepseek",
        )
        .unwrap();
        assert_eq!(from_session.1, PathBuf::from("старая папка"));

        let missing = resolve_chat_session(
            &storage,
            Some(session_id + 500),
            Some(&workspace),
            "продолжим",
            UserMode::Code,
            "deepseek",
        )
        .unwrap_err();
        assert!(missing.contains("не найдена"), "{missing}");
    }

    #[test]
    fn gateway_errors_have_actionable_messages() {
        let bot = "https://t.me/example_bot";

        let unauthorized = format_gateway_error(&GatewayError::Unauthorized, Some(bot));
        assert!(unauthorized.contains(bot));

        let unauthorized_custom = format_gateway_error(&GatewayError::Unauthorized, None);
        assert!(!unauthorized_custom.contains(bot));

        let tier = format_gateway_error(&GatewayError::TierRequired("upgrade".into()), Some(bot));
        assert!(tier.contains("upgrade"));

        let limited = format_gateway_error(
            &GatewayError::RateLimited {
                retry_after_secs: Some(42),
                code: Some("five_hour_budget".into()),
                message: "slow".into(),
                quota_headers: None,
            },
            Some(bot),
        );
        assert!(limited.contains("42"));
        assert!(limited.contains("5-часовой"));

        let limited_unknown = format_gateway_error(
            &GatewayError::RateLimited {
                retry_after_secs: None,
                code: None,
                message: "slow".into(),
                quota_headers: None,
            },
            Some(bot),
        );
        assert!(limited_unknown.contains("позже"));

        let unavailable =
            format_gateway_error(&GatewayError::Upstream(503, "down".into()), Some(bot));
        assert!(unavailable.contains("503"));

        let html_page = format_gateway_error(
            &GatewayError::Upstream(503, "html_instead_of_api".into()),
            Some(bot),
        );
        assert!(html_page.contains("веб-страницу"));
        assert!(!html_page.contains("html_instead_of_api"));

        let queue_full = format_gateway_error(
            &GatewayError::Forbidden {
                code: Some("gateway_queue_full".into()),
                message: "gateway_queue_full".into(),
                quota_headers: None,
            },
            Some(bot),
        );
        assert!(queue_full.contains("Очередь"));
        assert!(!queue_full.contains("gateway_queue_full"));

        let paused_rpm = format_gateway_error(
            &GatewayError::RateLimited {
                retry_after_secs: Some(45),
                code: Some("rpm".into()),
                message: "Автоповтор приостановлен: сервер просит подождать минимум 45 с.".into(),
                quota_headers: None,
            },
            Some(bot),
        );
        assert!(paused_rpm.contains("45 с."));
        assert!(!paused_rpm.contains("Ответ шлюза:"));

        let network =
            format_gateway_error(&GatewayError::Network("timeout".into()), Some(bot));
        assert!(network.contains("timeout"));
    }

    use hubneuro_core::NewCheckpointFile;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "hubneuro-cli-test-{label}-{}-{seq}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn cli_parses_history_flags_and_db_path() {
        let cli = Cli::try_parse_from([
            "hub",
            "--db-path",
            "state-test.db",
            "history",
            "--session",
            "7",
            "--limit",
            "5",
        ])
        .unwrap();
        assert_eq!(cli.db_path.as_deref(), Some(Path::new("state-test.db")));
        match cli.command {
            Command::History { session, limit } => {
                assert_eq!(session, Some(7));
                assert_eq!(limit, 5);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let defaults = Cli::try_parse_from(["hub", "history"]).unwrap();
        assert_eq!(defaults.db_path, None);
        match defaults.command {
            Command::History { session, limit } => {
                assert_eq!(session, None);
                assert_eq!(limit, 20);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_undo_flags_and_db_path() {
        let cli = Cli::try_parse_from([
            "hub",
            "--db-path",
            "state.db",
            "undo",
            "42",
            "--workspace",
            "work",
        ])
        .unwrap();
        assert_eq!(cli.db_path.as_deref(), Some(Path::new("state.db")));
        match cli.command {
            Command::Undo {
                checkpoint_id,
                change_set,
                session,
                workspace,
                force,
            } => {
                assert_eq!(checkpoint_id, Some(42));
                assert_eq!(change_set, None);
                assert_eq!(session, None);
                assert_eq!(workspace.as_deref(), Some(Path::new("work")));
                assert!(!force);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let forced = Cli::try_parse_from(["hub", "undo", "9", "--force"]).unwrap();
        assert_eq!(forced.db_path, None);
        match forced.command {
            Command::Undo {
                checkpoint_id,
                change_set,
                session,
                workspace,
                force,
            } => {
                assert_eq!(checkpoint_id, Some(9));
                assert_eq!(change_set, None);
                assert_eq!(session, None);
                assert_eq!(workspace, None);
                assert!(force);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cs = Cli::try_parse_from(["hub", "undo", "--change-set", "cs-1-99", "--force"]).unwrap();
        match cs.command {
            Command::Undo {
                checkpoint_id,
                change_set,
                session,
                workspace,
                force,
            } => {
                assert_eq!(checkpoint_id, None);
                assert_eq!(change_set.as_deref(), Some("cs-1-99"));
                assert_eq!(session, None);
                assert_eq!(workspace, None);
                assert!(force);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_receipts_flags_and_db_path() {
        let cli = Cli::try_parse_from([
            "hub",
            "--db-path",
            "state.db",
            "receipts",
            "--session",
            "3",
            "--limit",
            "10",
        ])
        .unwrap();
        assert_eq!(cli.db_path.as_deref(), Some(Path::new("state.db")));
        match cli.command {
            Command::Receipts { session, limit } => {
                assert_eq!(session, Some(3));
                assert_eq!(limit, 10);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn history_renders_sessions_and_details_with_statuses() {
        let temp = TempDir::new("history");
        let db_path = temp.path().join("state.db");
        let storage = open_storage(Some(&db_path)).unwrap();

        let empty = render_history(&storage, None, 20).unwrap();
        assert!(empty.contains("пуста"), "{empty}");

        let session_id = storage
            .create_session("Первая сессия", "рабочая папка", "Code", "model-a")
            .unwrap();
        storage
            .add_message(session_id, "user", "Привет, это вопрос")
            .unwrap();
        storage
            .add_message(session_id, "assistant", "Здравствуйте, это ответ")
            .unwrap();

        let first_checkpoint = storage
            .create_checkpoint(
                session_id,
                1,
                "первая правка",
                &[NewCheckpointFile::absent("файл.txt")],
            )
            .unwrap();
        let second_checkpoint = storage
            .create_checkpoint(
                session_id,
                2,
                "вторая правка",
                &[NewCheckpointFile::absent("другой.txt")],
            )
            .unwrap();
        assert!(storage.mark_checkpoint_undone(second_checkpoint).unwrap());

        let list = render_history(&storage, None, 20).unwrap();
        assert!(list.contains(&format!("#{session_id} «Первая сессия»")), "{list}");
        assert!(list.contains("Режим: Code · Модель: model-a"), "{list}");
        assert!(list.contains("Папка: рабочая папка"), "{list}");
        assert!(list.contains("Обновлена:"), "{list}");
        assert!(list.contains("Сообщений: 2 · Точек отката: 2"), "{list}");

        let details = render_history(&storage, Some(session_id), 20).unwrap();
        assert!(details.contains("Привет, это вопрос"), "{details}");
        assert!(details.contains("пользователь"), "{details}");
        assert!(details.contains("Здравствуйте, это ответ"), "{details}");
        assert!(details.contains("помощник"), "{details}");
        assert!(
            details.contains(&format!("#{first_checkpoint} шаг 1: первая правка — выполнен")),
            "{details}"
        );
        assert!(
            details.contains(&format!(
                "#{second_checkpoint} шаг 2: вторая правка — откатан"
            )),
            "{details}"
        );

        // --limit оставляет только последние записи.
        let limited = render_history(&storage, Some(session_id), 1).unwrap();
        assert!(!limited.contains("Привет, это вопрос"), "{limited}");
        assert!(limited.contains("Здравствуйте, это ответ"), "{limited}");
        assert!(!limited.contains("первая правка"), "{limited}");
        assert!(limited.contains("вторая правка"), "{limited}");

        let missing = render_history(&storage, Some(session_id + 1000), 20).unwrap_err();
        assert!(missing.contains("не найдена"), "{missing}");
    }

    struct MockResponse {
        status: &'static str,
        headers: Vec<(&'static str, &'static str)>,
        body: String,
    }

    impl MockResponse {
        fn sse(body: impl Into<String>) -> Self {
            Self {
                status: "200 OK",
                headers: vec![("Content-Type", "text/event-stream")],
                body: body.into(),
            }
        }
    }

    struct MockGateway {
        base_url: String,
        handle: Option<std::thread::JoinHandle<Vec<String>>>,
    }

    impl MockGateway {
        fn start(responses: Vec<MockResponse>) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = std::thread::spawn(move || {
                let mut requests = Vec::with_capacity(responses.len());
                for response in responses {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    let request = read_http_request(&mut stream);
                    write_http_response(&mut stream, &response);
                    requests.push(request);
                }
                requests
            });
            Self {
                base_url: format!("http://{addr}/v1"),
                handle: Some(handle),
            }
        }

        fn finish(mut self) -> Vec<String> {
            self.handle.take().unwrap().join().unwrap()
        }
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> String {
        use std::io::Read;
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut header_end: Option<usize> = None;
        let mut content_length = 0usize;
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let headers = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers.lines() {
                            if let Some((name, value)) = line.split_once(':')
                                && name.eq_ignore_ascii_case("content-length")
                            {
                                content_length = value.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_length
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    fn write_http_response(stream: &mut std::net::TcpStream, response: &MockResponse) {
        let mut head = format!("HTTP/1.1 {}\r\n", response.status);
        for (name, value) in &response.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            response.body.len()
        ));
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(response.body.as_bytes());
        let _ = stream.flush();
    }

    fn json_escape(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len() + 8);
        for ch in raw.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                other => out.push(other),
            }
        }
        out
    }

    fn sse_content(text: &str) -> String {
        format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: [DONE]\n\n",
            json_escape(text)
        )
    }

    fn sse_tool_call(id: &str, name: &str, arguments: &str) -> String {
        let arguments = json_escape(arguments);
        format!(
            "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"{id}\",\"type\":\"function\",\"function\":{{\"name\":\"{name}\",\"arguments\":\"{arguments}\"}}}}]}}}}]}}\n\ndata: {{\"choices\":[{{\"delta\":{{}},\"finish_reason\":\"tool_calls\"}}]}}\n\ndata: [DONE]\n\n"
        )
    }

    async fn run_chat_scenario(
        temp: &TempDir,
        responses: Vec<MockResponse>,
        prompt: &str,
        session: Option<i64>,
        yes: bool,
    ) -> (Result<(), String>, String, String, Storage, Vec<String>) {
        let workspace = temp.path().join("work");
        std::fs::create_dir_all(&workspace).unwrap();
        let db_path = temp.path().join("state.db");
        let storage = open_storage(Some(&db_path)).unwrap();
        let gateway = MockGateway::start(responses);
        let client = GatewayClient::new(gateway.base_url.clone(), "test-key").unwrap();
        let options = ChatOptions {
            prompt,
            mode: UserMode::Code,
            budget: TokenBudget::Auto,
            model: "deepseek",
            session,
            workspace: Some(&workspace),
            yes,
            skill: None,
            disable_skill: Vec::new(),
        };
        let mut out: Vec<u8> = Vec::new();
        let mut err: Vec<u8> = Vec::new();
        let mut input = io::empty();
        let mut io_ctx = ChatIo {
            auto_yes: yes,
            interactive: false,
            input: &mut input,
            out: &mut out,
            err: &mut err,
            out_broken: false,
        };
        let result = run_chat_with_agent(&client, &storage, None, &options, &mut io_ctx).await;
        let requests = gateway.finish();
        (
            result,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
            storage,
            requests,
        )
    }

    #[tokio::test]
    async fn chat_with_agent_creates_session_streams_and_saves_history() {
        let temp = TempDir::new("chat-basic");
        let (result, stdout, stderr, storage, requests) = run_chat_scenario(
            &temp,
            vec![MockResponse::sse(sse_content("Ответ агента"))],
            "привет, агент",
            None,
            false,
        )
        .await;
        result.unwrap();

        assert!(stdout.contains("Ответ агента"), "{stdout}");
        let sessions = storage.list_sessions().unwrap();
        assert_eq!(sessions.len(), 1);
        let session = &sessions[0];
        assert_eq!(session.title, "привет, агент");
        assert!(stderr.contains(&format!("Сессия #{}", session.id)), "{stderr}");

        let messages = storage.list_messages(session.id).unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].role, "user");
        assert_eq!(messages[0].content, "привет, агент");
        assert_eq!(messages[1].role, "assistant");
        assert_eq!(messages[1].content, "Ответ агента");
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("POST "), "{}", requests[0]);
    }

    #[tokio::test]
    async fn write_file_is_denied_without_tty_and_approved_with_yes() {
        let denied_temp = TempDir::new("chat-deny");
        let (denied_result, denied_stdout, denied_stderr, denied_storage, denied_requests) =
            run_chat_scenario(
                &denied_temp,
                vec![
                    MockResponse::sse(sse_tool_call(
                        "call_w",
                        "write_file",
                        r#"{"path":"created.txt","content":"approved"}"#,
                    )),
                    MockResponse::sse(sse_content("не буду создавать файл")),
                ],
                "создай created.txt",
                None,
                false,
            )
            .await;
        denied_result.unwrap();
        assert!(
            !denied_temp.path().join("work").join("created.txt").exists(),
            "file must not be written without approval"
        );
        assert!(denied_stdout.contains("не буду создавать файл"), "{denied_stdout}");
        assert!(denied_stderr.contains("Требуется подтверждение"), "{denied_stderr}");
        assert!(denied_stderr.contains("отклонено"), "{denied_stderr}");
        assert_eq!(denied_requests.len(), 2);
        let denied_session = denied_storage.list_sessions().unwrap().remove(0);
        assert!(denied_storage
            .list_checkpoints(denied_session.id)
            .unwrap()
            .is_empty());
        let calls = denied_storage.list_tool_calls(denied_session.id).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].status, "denied");

        let approved_temp = TempDir::new("chat-yes");
        let (approved_result, approved_stdout, approved_stderr, approved_storage, approved_requests) =
            run_chat_scenario(
                &approved_temp,
                vec![
                    MockResponse::sse(sse_tool_call(
                        "call_w",
                        "write_file",
                        r#"{"path":"created.txt","content":"approved"}"#,
                    )),
                    MockResponse::sse(sse_content("создал файл")),
                ],
                "создай created.txt",
                None,
                true,
            )
            .await;
        approved_result.unwrap();
        let written = approved_temp.path().join("work").join("created.txt");
        assert_eq!(std::fs::read_to_string(&written).unwrap(), "approved");
        assert!(approved_stdout.contains("создал файл"), "{approved_stdout}");
        assert!(approved_stderr.contains("Точка отката #"), "{approved_stderr}");
        assert!(approved_stderr.contains("hub undo"), "{approved_stderr}");
        assert_eq!(approved_requests.len(), 2);
        let approved_session = approved_storage.list_sessions().unwrap().remove(0);
        let checkpoints = approved_storage
            .list_checkpoints(approved_session.id)
            .unwrap();
        assert_eq!(checkpoints.len(), 1);
    }

    #[test]
    fn undo_restores_and_deletes_files_without_git() {
        let temp = TempDir::new("undo");
        let workspace = temp.path().join("проект без git");
        std::fs::create_dir_all(&workspace).unwrap();
        let db_path = temp.path().join("state.db");
        let storage = open_storage(Some(&db_path)).unwrap();

        let session_id = storage
            .create_session(
                "Откат без Git",
                &workspace.to_string_lossy(),
                "Code",
                "model-a",
            )
            .unwrap();
        let jail = WorkspaceJail::new(&workspace).unwrap();

        let existing = workspace.join("заметка.txt");
        let original = "первая строка\r\nвторая строка\r\n".as_bytes().to_vec();
        std::fs::write(&existing, &original).unwrap();

        let checkpoint_id = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            1,
            "правка заметки",
            ["заметка.txt", "черновик.txt"],
        )
        .unwrap();
        std::fs::write(&existing, "изменённый текст\n").unwrap();
        std::fs::write(workspace.join("черновик.txt"), "новый файл").unwrap();
        CheckpointManager::record_after_write(&storage, &jail, checkpoint_id, "заметка.txt", 1, 2)
            .unwrap();
        CheckpointManager::record_after_write(&storage, &jail, checkpoint_id, "черновик.txt", 1, 0)
            .unwrap();

        let output = execute_undo(&storage, checkpoint_id, None, false).unwrap();
        assert!(
            output.contains(&format!("Шаг №{checkpoint_id} откатан")),
            "{output}"
        );
        assert!(output.contains("Восстановлены файлы:"), "{output}");
        assert!(output.contains("заметка.txt"), "{output}");
        assert!(output.contains("Удалены созданные файлы:"), "{output}");
        assert!(output.contains("черновик.txt"), "{output}");
        assert_eq!(std::fs::read(&existing).unwrap(), original);
        assert!(!workspace.join("черновик.txt").exists());

        let again = execute_undo(&storage, checkpoint_id, None, false).unwrap();
        assert_eq!(again, "Этот шаг уже был откатан ранее.");

        // --workspace перекрывает путь из сессии.
        let override_session = storage
            .create_session("Другая папка", "папка которой нет", "Code", "model-a")
            .unwrap();
        std::fs::write(&existing, "состояние до второго шага").unwrap();
        let second_checkpoint = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            override_session,
            2,
            "вторая правка",
            ["заметка.txt"],
        )
        .unwrap();
        std::fs::write(&existing, "состояние после второго шага").unwrap();
        CheckpointManager::record_after_write(
            &storage,
            &jail,
            second_checkpoint,
            "заметка.txt",
            1,
            1,
        )
        .unwrap();

        let explicit =
            execute_undo(&storage, second_checkpoint, Some(&workspace), false).unwrap();
        assert!(
            explicit.contains(&format!("Шаг №{second_checkpoint} откатан")),
            "{explicit}"
        );
        assert_eq!(
            std::fs::read(&existing).unwrap(),
            "состояние до второго шага".as_bytes()
        );

        let missing = execute_undo(&storage, 999_999, None, false).unwrap_err();
        assert!(missing.contains("не найден"), "{missing}");
    }

    #[test]
    fn undo_reports_conflict_without_touching_disk_and_force_overrides() {
        let temp = TempDir::new("undo-conflict");
        let workspace = temp.path().join("work");
        std::fs::create_dir_all(&workspace).unwrap();
        let storage = open_storage(Some(&temp.path().join("state.db"))).unwrap();
        let session_id = storage
            .create_session("Конфликт", &workspace.to_string_lossy(), "Code", "m")
            .unwrap();
        let jail = WorkspaceJail::new(&workspace).unwrap();
        let file = workspace.join("app.txt");
        std::fs::write(&file, b"before\r\n").unwrap();

        let cp_id = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            1,
            "edit app",
            ["app.txt"],
        )
        .unwrap();
        std::fs::write(&file, b"agent\r\n").unwrap();
        CheckpointManager::record_after_write(&storage, &jail, cp_id, "app.txt", 1, 1).unwrap();
        std::fs::write(&file, b"manual edit\n").unwrap();

        let err = execute_undo(&storage, cp_id, None, false).unwrap_err();
        assert!(err.contains("--force"), "{err}");
        assert!(err.contains("app.txt"), "{err}");
        assert_eq!(std::fs::read(&file).unwrap(), b"manual edit\n");

        let forced = execute_undo(&storage, cp_id, None, true).unwrap();
        assert!(forced.contains("откатан"), "{forced}");
        assert_eq!(std::fs::read(&file).unwrap(), b"before\r\n");
    }

    #[test]
    fn receipts_render_line_counts_and_statuses() {
        let temp = TempDir::new("receipts");
        let workspace = temp.path().join("work");
        std::fs::create_dir_all(&workspace).unwrap();
        let storage = open_storage(Some(&temp.path().join("state.db"))).unwrap();
        let empty = render_receipts(&storage, None, 20).unwrap();
        assert!(empty.contains("пока нет"), "{empty}");

        let session_id = storage
            .create_session("Квитанции", &workspace.to_string_lossy(), "Code", "m")
            .unwrap();
        let jail = WorkspaceJail::new(&workspace).unwrap();
        let file = workspace.join("notes.txt");
        std::fs::write(&file, b"old\n").unwrap();
        let msg_id = storage.add_message(session_id, "assistant", "Готово").unwrap();
        let cp1 = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            1,
            "правка notes",
            ["notes.txt"],
        )
        .unwrap();
        std::fs::write(&file, b"new1\nnew2\n").unwrap();
        CheckpointManager::record_after_write(&storage, &jail, cp1, "notes.txt", 2, 1).unwrap();
        storage.attach_checkpoints_to_message(&[cp1], msg_id).unwrap();

        let cp2 = CheckpointManager::snapshot_before_write(
            &storage,
            &jail,
            session_id,
            2,
            "создание tmp",
            ["tmp.txt"],
        )
        .unwrap();
        std::fs::write(workspace.join("tmp.txt"), b"x\n").unwrap();
        CheckpointManager::record_after_write(&storage, &jail, cp2, "tmp.txt", 1, 0).unwrap();
        storage.mark_checkpoint_undone(cp2).unwrap();

        let rendered = render_receipts(&storage, Some(session_id), 20).unwrap();
        assert!(rendered.contains("notes.txt (+2/-1)"), "{rendered}");
        assert!(rendered.contains("изменено"), "{rendered}");
        assert!(rendered.contains(&format!("сообщение #{msg_id}")), "{rendered}");
        assert!(rendered.contains("tmp.txt (+1/-0)"), "{rendered}");
        assert!(rendered.contains("откатано"), "{rendered}");

        let missing = render_receipts(&storage, Some(session_id + 99), 20).unwrap_err();
        assert!(missing.contains("не найдена"), "{missing}");
    }

    #[test]
    fn cli_parses_media_subcommands() {
        let check = Cli::try_parse_from([
            "hub",
            "--db-path",
            "m.db",
            "media",
            "check",
            "--ffmpeg",
            "/usr/bin/ffmpeg",
        ])
        .unwrap();
        assert_eq!(check.db_path.as_deref(), Some(Path::new("m.db")));
        match check.command {
            Command::Media {
                action: MediaCommand::Check { ffmpeg },
            } => assert_eq!(ffmpeg.as_deref(), Some(Path::new("/usr/bin/ffmpeg"))),
            other => panic!("unexpected command: {other:?}"),
        }

        let image = Cli::try_parse_from([
            "hub",
            "media",
            "image",
            "Уютный кабинет",
            "--size",
            "1024x1536",
            "--out",
            "cover.png",
        ])
        .unwrap();
        match image.command {
            Command::Media {
                action: MediaCommand::Image { prompt, size, out },
            } => {
                assert_eq!(prompt, "Уютный кабинет");
                assert_eq!(size, "1024x1536");
                assert_eq!(out.as_deref(), Some(Path::new("cover.png")));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let speech = Cli::try_parse_from([
            "hub",
            "media",
            "speech",
            "Привет, мир!",
            "--voice",
            "dmitry",
            "--out",
            "voice.mp3",
        ])
        .unwrap();
        match speech.command {
            Command::Media {
                action: MediaCommand::Speech { text, voice, out },
            } => {
                assert_eq!(text, "Привет, мир!");
                assert_eq!(voice, "dmitry");
                assert_eq!(out.as_deref(), Some(Path::new("voice.mp3")));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let export = Cli::try_parse_from([
            "hub",
            "media",
            "export",
            "5",
            "--out",
            "bundle_dir",
        ])
        .unwrap();
        match export.command {
            Command::Media {
                action: MediaCommand::Export { project_id, out },
            } => {
                assert_eq!(project_id, 5);
                assert_eq!(out, PathBuf::from("bundle_dir"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn media_check_and_export_work_without_ffmpeg() {
        let temp = TempDir::new("media-cli");
        let db_path = temp.path().join("state.db");
        let media_root = temp.path().join("media");
        let storage = open_storage(Some(&db_path)).unwrap();

        let check_out = render_media_check(
            &storage,
            "test-scope",
            Some(Path::new("/nonexistent/ffmpeg-missing")),
            1_750_000_000,
        )
        .unwrap();
        assert!(check_out.contains("Фото: осталось 5 из 5"), "{check_out}");
        assert!(check_out.contains("Озвучка: осталось 20 из 20"), "{check_out}");
        assert!(check_out.contains("0 кр."), "{check_out}");

        let scenes = hubneuro_core::default_storyboard_scenes();
        let bundle = hubneuro_core::create_storyboard_project(
            &storage,
            "Тестовый ролик",
            hubneuro_core::AspectRatio::Portrait9x16,
            30,
            &scenes,
            1_750_000_000,
        )
        .unwrap();
        let fake_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00";
        let asset = hubneuro_core::media::save_asset_bytes(
            &storage,
            &media_root,
            hubneuro_core::MediaKind::Image,
            fake_png,
            "png",
            "image/png",
            Some(1),
            Some(1),
            None,
            1_750_000_000,
        )
        .unwrap();
        hubneuro_core::media::set_scene_image(&storage, bundle.scenes[0].id, asset.id, 1_750_000_000)
            .unwrap();

        let export_dir = temp.path().join("экспорт комплекта");
        let missing_err =
            render_media_export(&storage, &media_root, bundle.project.id, &export_dir)
                .expect_err("incomplete bundle must be rejected for final export");
        assert!(missing_err.contains("озвучка не создана"), "{missing_err}");

        let export_out = render_media_export_checked(
            &storage,
            &media_root,
            bundle.project.id,
            &export_dir,
            true,
        )
        .unwrap();
        assert!(export_out.contains("Черновой комплект"), "{export_out}");
        assert!(export_dir.join("01_scene.png").is_file());
        assert!(export_dir.join("subtitles.srt").is_file());
        assert!(export_dir.join("timeline.json").is_file());
        assert!(export_dir.join("README_EXPORT.txt").is_file());
    }

    #[test]
    fn cli_parses_and_executes_memory_commands() {
        let parsed = Cli::try_parse_from([
            "hub",
            "memory",
            "add",
            "Тесты запускаются через cargo test",
            "--kind",
            "convention",
            "--pinned",
        ])
        .unwrap();
        match parsed.command {
            Command::Memory {
                action:
                    MemoryCommand::Add {
                        body,
                        kind,
                        pinned,
                        ..
                    },
            } => {
                assert!(body.contains("cargo test"));
                assert_eq!(kind, MemoryKindArg::Convention);
                assert!(pinned);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let temp = TempDir::new("memory-cli");
        let db_path = temp.path().join("state.db");
        let ws = temp.path().join("project");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"cli-demo\"\nedition = \"2024\"\n",
        )
        .unwrap();
        let storage = open_storage(Some(&db_path)).unwrap();

        let scan_msg = execute_memory_command(
            &storage,
            MemoryCommand::Scan {
                workspace: Some(ws.clone()),
            },
        )
        .unwrap();
        assert!(scan_msg.contains("Сохранено фактов из манифестов: 1"), "{scan_msg}");

        let add_msg = execute_memory_command(
            &storage,
            MemoryCommand::Add {
                body: "Писать ошибки по-русски".to_owned(),
                kind: MemoryKindArg::Convention,
                pinned: false,
                workspace: Some(ws.clone()),
            },
        )
        .unwrap();
        assert!(add_msg.contains("Сохранено в память #"), "{add_msg}");

        let list_msg = execute_memory_command(
            &storage,
            MemoryCommand::List {
                workspace: Some(ws.clone()),
            },
        )
        .unwrap();
        assert!(list_msg.contains("cli-demo"), "{list_msg}");
        assert!(list_msg.contains("Писать ошибки по-русски"), "{list_msg}");

        // Reject secret
        let secret = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
        assert!(
            execute_memory_command(
                &storage,
                MemoryCommand::Add {
                    body: secret,
                    kind: MemoryKindArg::Fact,
                    pinned: false,
                    workspace: Some(ws.clone()),
                },
            )
            .is_err()
        );

        let entries = list_memory_entries(&storage, &normalize_folder_id(&ws), None).unwrap();
        let first_id = entries[0].id;
        assert!(
            execute_memory_command(
                &storage,
                MemoryCommand::Pin {
                    id: first_id,
                    unpin: false,
                },
            )
            .unwrap()
            .contains("закреплена")
        );
        assert!(
            execute_memory_command(&storage, MemoryCommand::Delete { id: first_id })
                .unwrap()
                .contains("удалена")
        );
        assert!(
            execute_memory_command(
                &storage,
                MemoryCommand::Clear {
                    workspace: Some(ws),
                },
            )
            .unwrap()
            .contains("Очищено записей")
        );
    }

    #[test]
    fn cli_parses_doctor_and_runtime_commands() {
        let doc = Cli::try_parse_from(["hub", "doctor", "--json", "--ffmpeg", "/tmp/ff"]).unwrap();
        match doc.command {
            Command::Doctor { json, ffmpeg, .. } => {
                assert!(json);
                assert_eq!(ffmpeg.as_deref(), Some(Path::new("/tmp/ff")));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let temp = TempDir::new("doctor-runtime-cli");
        let db_path = temp.path().join("state.db");
        let rt_dir = temp.path().join("runtimes");
        let exe_path = temp.path().join(if cfg!(windows) { "mock.exe" } else { "mock" });
        std::fs::write(&exe_path, b"mock-binary").unwrap();
        let storage = Storage::open(&db_path).unwrap();
        let manifest = hubneuro_core::RuntimeManifest {
            schema_version: hubneuro_core::MANIFEST_SCHEMA_VERSION,
            id: "cli-demo".to_owned(),
            display_name: "CLI Demo".to_owned(),
            executable: exe_path.clone(),
            args: Vec::new(),
            protocol: hubneuro_core::RuntimeProtocol::AcpStdio,
            profile: hubneuro_core::ProfileMode::Isolated,
            capabilities: hubneuro_core::ExternalCapabilities::default(),
            gateway: hubneuro_core::GatewayMode::LocalProxy,
        };
        hubneuro_core::save_manifest_to_dir(&rt_dir, &manifest).unwrap();

        struct EmptySecretStore;
        impl hubneuro_core::SecretStore for EmptySecretStore {
            fn get(
                &self,
                _account: &str,
            ) -> Result<Option<hubneuro_core::SecretString>, hubneuro_core::SecretError> {
                Ok(None)
            }
            fn set(
                &self,
                _account: &str,
                _secret: &hubneuro_core::SecretString,
            ) -> Result<(), hubneuro_core::SecretError> {
                Ok(())
            }
            fn delete(&self, _account: &str) -> Result<(), hubneuro_core::SecretError> {
                Ok(())
            }
        }
        let empty_store = EmptySecretStore;
        let report = run_doctor(DoctorInput {
            config: Some(&AppConfig::default()),
            db_path: Some(&db_path),
            runtimes_dir: Some(&rt_dir),
            media_profiles_path: Some(&temp.path().join("media_profiles.json")),
            ffmpeg_override: Some(Path::new("/nonexistent/ffmpeg")),
            secret_store: Some(&empty_store),
        });
        let json = report.to_json_pretty().unwrap();
        assert!(json.contains("\"schema_version\": 1"), "{json}");
        assert!(json.contains("cli-demo"), "{json}");

        let list_before = render_runtime_list(&rt_dir, Some(&storage));
        assert!(list_before.contains("требуется согласие"), "{list_before}");
        assert_eq!(
            execute_runtime_command(
                RuntimeCommand::Check {
                    id: "cli-demo".to_owned(),
                },
                Some(&rt_dir),
                Some(&db_path),
            )
            .unwrap(),
            1
        );

        ConsentStore::grant_consent(&storage, &manifest, 1_750_000_000).unwrap();
        let list_after = render_runtime_list(&rt_dir, Some(&storage));
        assert!(list_after.contains("согласие актуально"), "{list_after}");
        assert_eq!(
            execute_runtime_command(
                RuntimeCommand::Check {
                    id: "cli-demo".to_owned(),
                },
                Some(&rt_dir),
                Some(&db_path),
            )
            .unwrap(),
            0
        );
        assert_eq!(
            execute_runtime_command(
                RuntimeCommand::Revoke {
                    id: "cli-demo".to_owned(),
                },
                Some(&rt_dir),
                Some(&db_path),
            )
            .unwrap(),
            0
        );
        assert_eq!(
            execute_runtime_command(
                RuntimeCommand::Check {
                    id: "cli-demo".to_owned(),
                },
                Some(&rt_dir),
                Some(&db_path),
            )
            .unwrap(),
            1
        );
    }
}
