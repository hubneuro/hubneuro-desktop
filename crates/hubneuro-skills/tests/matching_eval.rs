use hubneuro_skills::{
    MAX_EXTERNAL_SKILL_BYTES, SkillCatalog, SkillLoadError, SkillMode, SkillRegistry, SkillSource,
    format_skills_context, loader::parse_external_skill_bytes, sha256_hex,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn est_tokens(text: &str) -> usize {
    text.chars().count().div_ceil(3)
}

fn make_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "hubneuro-skills-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn valid_external_skill(id: &str, body_extra: &str) -> String {
    format!(
        "---\n\
id: {id}\n\
title: \"Внешний {id}\"\n\
description: \"Тестовое описание\"\n\
modes: [code, eco]\n\
triggers: [\"внешний\", \"custom\"]\n\
priority: 10\n\
requires: [\"read_file\"]\n\
---\n\
\n\
## Шаги\n\
1. Выполни проверку.{body_extra}\n"
    )
}

#[test]
fn bundled_cached_returns_same_static_registry() {
    let first = SkillRegistry::bundled_cached().expect("cached registry 1");
    let second = SkillRegistry::bundled_cached().expect("cached registry 2");
    assert!(std::ptr::eq(first, second));
    assert_eq!(first.all().len(), 15);
}

#[test]
fn russian_and_english_matching_eval_matrix() {
    let registry = SkillRegistry::bundled_cached().expect("bundled registry");

    let cases: &[(SkillMode, &str, Option<&str>, &[&str])] = &[
        // Positives & Russian inflections across original 10 skills (1..20)
        (SkillMode::Code, "Исправь ошибку в функции сортировки", Some("coding-helper"), &[]),
        (SkillMode::Code, "Нужен рефакторинг старого кода", Some("coding-helper"), &[]),
        (SkillMode::Code, "Please fix this bug in the code", Some("coding-helper"), &[]),
        (SkillMode::Code, "Напиши Telegram бота на Python", Some("telegram-bot"), &[]),
        (SkillMode::Code, "Добавь команду в нашего телеграм боту", Some("telegram-bot"), &[]),
        (SkillMode::Code, "Почему молчит webhook у ботов?", Some("telegram-bot"), &[]),
        (SkillMode::Code, "Создай адаптивный лендинг на HTML и CSS", Some("web-landing"), &[]),
        (SkillMode::Web, "Поправь верстку сайта под мобильный", Some("web-landing"), &[]),
        (SkillMode::Code, "Сделай таблицу пользователей в SQLite и миграцию", Some("sql-databases"), &["table-analysis"]),
        (SkillMode::Eco, "Помоги написать SQL запрос для postgres", Some("sql-databases"), &["table-analysis"]),
        (SkillMode::Code, "Составь план действий для проекта", Some("task-planning"), &[]),
        (SkillMode::Eco, "Спланируй шаги и декомпозицию задачи", Some("task-planning"), &[]),
        (SkillMode::Code, "Упал unit test, посмотри стектрейс", Some("testing-debug"), &[]),
        (SkillMode::Eco, "Напиши тесты на граничные случаи", Some("testing-debug"), &[]),
        (SkillMode::Eco, "Напиши живой текст для рассылки", Some("copywriting-ru"), &[]),
        (SkillMode::Web, "Отредактируй статью и заголовок", Some("copywriting-ru"), &[]),
        (SkillMode::Eco, "Сделай конспект документа и выжми ТЗ", Some("docs-summary"), &[]),
        (SkillMode::Eco, "Разбери договор и спецификацию", Some("docs-summary"), &[]),
        (SkillMode::Eco, "Объясни простыми словами что такое рекурсия", Some("general-assistant"), &[]),
        (SkillMode::Eco, "Сделай сценарий для shorts и обложку с озвучкой", Some("media-creator"), &[]),
        // ё -> е normalization (21..22)
        (SkillMode::Eco, "Сделай вёрстку и съёмку ролика", Some("media-creator"), &[]),
        (SkillMode::Web, "Нужна вёрстка сайта", Some("web-landing"), &[]),
        // False-positive substring guards (23..30)
        (SkillMode::Eco, "Планета Марс — четвёртая от Солнца", None, &["task-planning"]),
        (SkillMode::Eco, "Объясни контекст этого разговора", None, &["copywriting-ru"]),
        (SkillMode::Eco, "Мой подтекст в рассказе", None, &["copywriting-ru"]),
        (SkillMode::Eco, "Нужна работа и забота о доме", None, &["telegram-bot"]),
        (SkillMode::Eco, "Обычная суббота с роботом-пылесосом", None, &["telegram-bot"]),
        (SkillMode::Eco, "Изучаю планетарную модель", None, &["task-planning"]),
        (SkillMode::Code, "Помоги написать письмо с поздравлением", Some("general-assistant"), &["coding-helper"]),
        (SkillMode::Eco, "Как устроена архитектура контекста?", None, &["copywriting-ru"]),
        // Extra EN/RU cases (31..34)
        (SkillMode::Eco, "Create a short storyboard for a reels video", Some("media-creator"), &[]),
        (SkillMode::Eco, "Summarize this pdf document", Some("docs-summary"), &[]),
        (SkillMode::Code, "Build a simple landing website in html", Some("web-landing"), &[]),
        (SkillMode::Eco, "Проверь код с ошибкой и стектрейсом", Some("testing-debug"), &[]),
        // New skill: app-starter (35..38)
        (SkillMode::Code, "Сделай мини-приложение калькулятор ипотеки с нуля", Some("app-starter"), &["sql-databases"]),
        (SkillMode::Eco, "Нужен простой трекер привычек, приложение с нуля", Some("app-starter"), &[]),
        (SkillMode::Code, "Собери прототип todo список задач с локальным сохранением", Some("app-starter"), &[]),
        (SkillMode::Eco, "Сделай SQL миграцию для таблицы заказов", Some("sql-databases"), &["app-starter"]),
        // New skill: table-analysis (39..43)
        (SkillMode::Code, "Разбери таблицу расходов в CSV и посчитай суммы", Some("table-analysis"), &["sql-databases"]),
        (SkillMode::Eco, "Сделай сводный отчёт по файлу xlsx через analyze_csv", Some("table-analysis"), &["sql-databases"]),
        (SkillMode::Eco, "Посмотри TSV таблицу и найди дубликаты строк", Some("table-analysis"), &["sql-databases"]),
        (SkillMode::Code, "Оптимизируй SELECT и добавь index в postgres", Some("sql-databases"), &["table-analysis"]),
        (SkillMode::Eco, "Создай миграцию таблицы пользователей в SQLite", Some("sql-databases"), &["table-analysis"]),
        // New skill: folder-organizer (44..47)
        (SkillMode::Code, "Разбери папку загрузок и найди дубликаты файлов", Some("folder-organizer"), &["docs-summary"]),
        (SkillMode::Eco, "Наведи порядок в папке и составь план переименований", Some("folder-organizer"), &[]),
        (SkillMode::Code, "Рассортируй файлы по дате и сделай опись папки", Some("folder-organizer"), &[]),
        (SkillMode::Eco, "Сделай конспект договора на поставку", Some("docs-summary"), &["folder-organizer"]),
        // New skill: script-automation (48..51)
        (SkillMode::Code, "Напиши python скрипт для пакетной обработки файлов с --dry-run", Some("script-automation"), &["telegram-bot"]),
        (SkillMode::Eco, "Автоматизируй массовое переименование, нужен powershell скрипт", Some("script-automation"), &["copywriting-ru"]),
        (SkillMode::Code, "Нужна автоматизация batch обработки, не трогай оригиналы", Some("script-automation"), &[]),
        (SkillMode::Eco, "Напиши текст для поста и заголовок статьи", Some("copywriting-ru"), &["script-automation"]),
        // New skill: web-research (52..56)
        (SkillMode::Eco, "Сопоставь первоисточники по ссылкам и отдели факты от допущений", Some("web-research"), &["web-landing"]),
        (SkillMode::Web, "Проверь факты по переданным URL и сравни источники", Some("web-research"), &["web-landing"]),
        (SkillMode::Web, "Сделай сайт лендинг на HTML с красивой шапкой", Some("web-landing"), &["web-research"]),
        (SkillMode::Web, "Сверстай адаптивный лендинг", Some("web-landing"), &["web-research"]),
        (SkillMode::Eco, "Сделай ресёрч по ссылке и укажи даты источников", Some("web-research"), &["web-landing"]),
    ];

    assert!(
        cases.len() >= 50,
        "expected >= 50 eval cases, got {}",
        cases.len()
    );

    for (idx, &(mode, prompt, expected_any, forbidden)) in cases.iter().enumerate() {
        let matched = registry.match_skills(mode, prompt);
        let ids: Vec<&str> = matched.iter().map(|s| s.id.as_str()).collect();
        if let Some(expected) = expected_any {
            assert!(
                ids.contains(&expected),
                "case #{idx} ({mode:?}, {prompt:?}): expected `{expected}` in {ids:?}"
            );
        }
        for bad in forbidden {
            assert!(
                !ids.contains(bad),
                "case #{idx} ({mode:?}, {prompt:?}): forbidden `{bad}` matched in {ids:?}"
            );
        }
    }
}

#[test]
fn forced_skill_id_prioritizes_explicit_selection() {
    let registry = SkillRegistry::bundled_cached().expect("bundled registry");
    let matched = registry.match_skills_with_forced(
        SkillMode::Eco,
        "привет",
        Some("table-analysis"),
    );
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].id, "table-analysis");

    let code_matched = registry.match_skills_with_forced(
        SkillMode::Code,
        "исправь ошибку в функции",
        Some("app-starter"),
    );
    assert_eq!(code_matched[0].id, "app-starter");
    assert!(code_matched.len() <= 2);
}

#[test]
fn all_fifteen_skills_fit_whole_in_eco_and_pairs_fit_in_code_without_truncation() {
    let registry = SkillRegistry::bundled_cached().expect("bundled registry");
    assert_eq!(registry.all().len(), 15);

    let new_ids = [
        "app-starter",
        "table-analysis",
        "folder-organizer",
        "script-automation",
        "web-research",
    ];

    for skill in registry.all() {
        let full_block = format!("## {} (`{}`)\n{}", skill.title, skill.id, skill.body);
        let body_chars = skill.body.chars().count();
        assert!(
            body_chars <= 650,
            "skill `{}` body too large: {body_chars} chars (~{} tok)",
            skill.id,
            est_tokens(&skill.body)
        );
        if new_ids.contains(&skill.id.as_str()) {
            assert!(
                body_chars <= 580,
                "new skill `{}` body must be <= 580 chars, got {body_chars}",
                skill.id
            );
        }
        if skill.modes.contains(&SkillMode::Eco) {
            let rendered = format_skills_context(&[skill], SkillMode::Eco.max_context_chars());
            assert_eq!(
                rendered, full_block,
                "skill `{}` must fit completely inside Eco budget without truncation",
                skill.id
            );
            assert!(
                est_tokens(&skill.body) <= 200,
                "skill `{}` body exceeds Eco token budget",
                skill.id
            );
        }
    }

    // Every pair of Code skills must pack cleanly into Code budget without mid-instruction truncation.
    let code_skills: Vec<_> = registry
        .all()
        .iter()
        .filter(|s| s.modes.contains(&SkillMode::Code))
        .collect();
    for i in 0..code_skills.len() {
        for j in (i + 1)..code_skills.len() {
            let pair = [code_skills[i], code_skills[j]];
            let rendered = format_skills_context(&pair, SkillMode::Code.max_context_chars());
            let first_full = format!(
                "## {} (`{}`)\n{}",
                pair[0].title, pair[0].id, pair[0].body
            );
            let second_full = format!(
                "## {} (`{}`)\n{}",
                pair[1].title, pair[1].id, pair[1].body
            );
            assert!(
                rendered == format!("{first_full}\n\n{second_full}"),
                "pair ({}, {}) did not fit wholly in Code budget",
                pair[0].id,
                pair[1].id
            );
        }
    }
}

#[test]
fn sha256_matches_nist_test_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn loader_accepts_utf8_bom_and_crlf() {
    let raw = format!("\u{feff}{}", valid_external_skill("bom-crlf", "").replace('\n', "\r\n"));
    let (skill, hash) =
        parse_external_skill_bytes("bom-crlf/SKILL.md", raw.as_bytes()).expect("BOM + CRLF valid");
    assert_eq!(skill.id, "bom-crlf");
    assert_eq!(hash, sha256_hex(raw.as_bytes()));
    assert!(!skill.body.contains('\r'));
}

#[test]
fn loader_rejects_invalid_frontmatter_size_id_and_secrets() {
    let dup = "---\nid: dup-key\nid: dup-key-2\ntitle: T\ndescription: D\nmodes: [eco]\ntriggers: [a]\n---\nBody";
    assert!(matches!(
        parse_external_skill_bytes("dup/SKILL.md", dup.as_bytes()),
        Err(SkillLoadError::DuplicateKey { key, .. }) if key == "id"
    ));

    let unknown = "---\nid: bad-field\ntitle: T\ndescription: D\nmodes: [eco]\ntriggers: [a]\nhooks: rm\n---\nBody";
    assert!(matches!(
        parse_external_skill_bytes("bad/SKILL.md", unknown.as_bytes()),
        Err(SkillLoadError::UnknownField { field, .. }) if field == "hooks"
    ));

    let shell = "---\nid: bad-shell\ntitle: T\ndescription: D\nmodes: [eco]\ntriggers: [a]\nshell: bash\n---\nBody";
    assert!(matches!(
        parse_external_skill_bytes("shell/SKILL.md", shell.as_bytes()),
        Err(SkillLoadError::UnknownField { field, .. }) if field == "shell"
    ));

    let bad_id = "---\nid: Bad/ID!\ntitle: T\ndescription: D\nmodes: [eco]\ntriggers: [a]\n---\nBody";
    assert!(matches!(
        parse_external_skill_bytes("id/SKILL.md", bad_id.as_bytes()),
        Err(SkillLoadError::InvalidId { .. })
    ));

    let too_big = vec![b'a'; MAX_EXTERNAL_SKILL_BYTES + 1];
    assert!(matches!(
        parse_external_skill_bytes("big/SKILL.md", &too_big),
        Err(SkillLoadError::FileTooLarge { .. })
    ));

    let invalid_utf8 = [0xffu8, 0xfeu8, 0xfdu8];
    assert!(matches!(
        parse_external_skill_bytes("utf8/SKILL.md", &invalid_utf8),
        Err(SkillLoadError::InvalidUtf8 { .. })
    ));

    let secret_cases: [(&str, String); 7] = [
        ("hub", valid_external_skill("sec-hub", concat!(" hub", "_sk_testvalue"))),
        ("sk", valid_external_skill("sec-sk", concat!(" sk-", "AbCdEf1234567890xy"))),
        ("ghp", valid_external_skill("sec-ghp", concat!(" ghp", "_example1234567890"))),
        ("aws", valid_external_skill("sec-aws", concat!(" AK", "IAEXAMPLE12345678"))),
        ("env", valid_external_skill("sec-env", " read .env before running")),
        ("pem", valid_external_skill("sec-pem", concat!(" -----BEGIN ", "PRIVATE KEY-----"))),
        ("bearer", valid_external_skill("sec-bearer", " Authorization: Bearer abcdef1234567890")),
    ];
    for (name, content) in secret_cases {
        let res = parse_external_skill_bytes(&format!("{name}/SKILL.md"), content.as_bytes());
        assert!(
            matches!(res, Err(SkillLoadError::SecretRejected { .. })),
            "secret case `{name}` must be rejected, got {res:?}"
        );
    }
}

#[cfg(windows)]
fn assert_windows_catalog_fails_closed(catalog: &SkillCatalog, expected_rejected: usize) {
    assert_eq!(catalog.builtins.len(), 15);
    assert!(catalog.user.is_empty(), "user skills must stay inactive on Windows");
    assert!(
        catalog.project.is_empty(),
        "project skills must stay inactive on Windows"
    );
    assert!(catalog.pending_project_consent.is_empty());
    assert!(catalog.quarantined.is_empty());
    assert_eq!(
        catalog.rejected.len(),
        expected_rejected,
        "unexpected rejected entries: {:?}",
        catalog.rejected
    );
    for (_, error) in &catalog.rejected {
        assert!(
            matches!(
                error,
                SkillLoadError::IoError { reason, .. }
                    if reason.to_ascii_lowercase().contains("unsupported")
            ),
            "expected unsupported guarantee rejection, got {error:?}"
        );
    }
}

#[cfg(not(windows))]
#[test]
fn catalog_enforces_project_consent_and_hash_changes() {
    let root = make_temp_dir("catalog");
    let _guard = TempDirGuard(root.clone());

    let user_dir = root.join("user-skills");
    let proj_dir = root.join("project-skills");
    fs::create_dir_all(user_dir.join("u-good")).unwrap();
    fs::create_dir_all(user_dir.join("u-bad")).unwrap();
    fs::create_dir_all(proj_dir.join("p-one")).unwrap();

    fs::write(
        user_dir.join("u-good/SKILL.md"),
        valid_external_skill("user-helper", ""),
    )
    .unwrap();
    fs::write(
        user_dir.join("u-bad/SKILL.md"),
        "---\nid: bad\ntitle: B\ndescription: D\nmodes: [eco]\ntriggers: [x]\nexec: nope\n---\nBody",
    )
    .unwrap();

    let proj_content_v1 = valid_external_skill("proj-helper", " версия 1");
    let proj_hash_v1 = sha256_hex(proj_content_v1.as_bytes());
    fs::write(proj_dir.join("p-one/SKILL.md"), &proj_content_v1).unwrap();

    // Without consent: project skill held in pending_project_consent and inactive.
    let catalog = SkillCatalog::load(Some(&user_dir), Some(&proj_dir), &BTreeMap::new());
    assert_eq!(catalog.builtins.len(), 15);
    assert!(catalog.builtins.iter().all(|s| s.source == SkillSource::Builtin && s.content_sha256.len() == 64));
    assert_eq!(catalog.user.len(), 1);
    assert_eq!(catalog.user[0].skill.id, "user-helper");
    assert_eq!(catalog.user[0].source, SkillSource::User);
    assert!(catalog.project.is_empty());
    assert_eq!(catalog.pending_project_consent, vec![("proj-helper".to_string(), proj_hash_v1.clone())]);
    assert_eq!(catalog.rejected.len(), 1);
    assert!(matches!(catalog.rejected[0].1, SkillLoadError::UnknownField { .. }));
    assert!(catalog.to_registry().get("proj-helper").is_none());
    assert!(catalog.to_registry().get("user-helper").is_some());

    // With matching SHA-256 consent: project skill activates.
    let mut approved = BTreeMap::new();
    approved.insert("proj-helper".to_string(), proj_hash_v1);
    let catalog_ok = SkillCatalog::load(Some(&user_dir), Some(&proj_dir), &approved);
    assert_eq!(catalog_ok.project.len(), 1);
    assert_eq!(catalog_ok.project[0].skill.id, "proj-helper");
    assert_eq!(catalog_ok.project[0].source, SkillSource::Project);
    assert!(catalog_ok.pending_project_consent.is_empty());
    assert!(catalog_ok.to_registry().get("proj-helper").is_some());

    // Modifying the file invalidates old consent and pushes it back to pending_project_consent.
    let proj_content_v2 = valid_external_skill("proj-helper", " версия 2");
    let proj_hash_v2 = sha256_hex(proj_content_v2.as_bytes());
    fs::write(proj_dir.join("p-one/SKILL.md"), &proj_content_v2).unwrap();
    let catalog_changed = SkillCatalog::load(Some(&user_dir), Some(&proj_dir), &approved);
    assert!(catalog_changed.project.is_empty());
    assert_eq!(
        catalog_changed.pending_project_consent,
        vec![("proj-helper".to_string(), proj_hash_v2)]
    );
    assert!(catalog_changed.to_registry().get("proj-helper").is_none());
}

#[cfg(unix)]
#[test]
fn loader_rejects_symlink_escape() {
    use std::os::unix::fs::symlink;

    let root = make_temp_dir("symlink");
    let _guard = TempDirGuard(root.clone());

    let skills_dir = root.join("skills");
    let outside_dir = root.join("outside");
    fs::create_dir_all(skills_dir.join("escaped")).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let outside_file = outside_dir.join("SKILL.md");
    fs::write(&outside_file, valid_external_skill("outside-skill", "")).unwrap();
    symlink(&outside_file, skills_dir.join("escaped/SKILL.md")).unwrap();

    let (registry, rejected) = SkillRegistry::load_from_dir(&skills_dir);
    assert!(registry.all().is_empty());
    assert_eq!(rejected.len(), 1);
    assert!(matches!(rejected[0].1, SkillLoadError::InvalidPath { .. }));
}

#[test]
fn skills_v1_thirty_case_resolver_oracle_passes_exact_match() {
    use hubneuro_skills::{
        Candidate, Pick, ResolveInput, Scope, SkillKey, bundled_loaded_skills,
        has_multiple_intents, resolve_skills,
    };
    use std::collections::BTreeSet;

    let raw = include_str!("fixtures/skills-v1.json");
    let mut parsed_cases: Vec<(String, SkillMode, String, Vec<String>)> = Vec::new();
    for line in raw.lines() {
        let t = line.trim().trim_end_matches(',');
        if !t.starts_with("{\"id\":") {
            continue;
        }
        let field_str = |key: &str| -> String {
            let needle = format!("\"{key}\":\"");
            let start = t.find(&needle).expect("field present") + needle.len();
            let rest = &t[start..];
            let end = rest.find('"').expect("closing quote");
            rest[..end].to_owned()
        };
        let id = field_str("id");
        let mode = SkillMode::parse(&field_str("mode")).expect("valid mode");
        let prompt = field_str("prompt");
        let exp_needle = "\"expected_skill_ids\":[";
        let exp_start = t.find(exp_needle).expect("expected_skill_ids") + exp_needle.len();
        let exp_end = t[exp_start..].find(']').expect("closing bracket") + exp_start;
        let expected: Vec<String> = t[exp_start..exp_end]
            .split(',')
            .map(|item| item.trim().trim_matches('"'))
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect();
        parsed_cases.push((id, mode, prompt, expected));
    }
    assert_eq!(parsed_cases.len(), 30);

    let loaded = bundled_loaded_skills().expect("bundled loaded");
    let pool: Vec<Candidate<'_>> = loaded
        .iter()
        .map(|item| Candidate {
            key: SkillKey {
                source: SkillSource::Builtin,
                scope: Scope::Bundle,
                id: item.skill.id.clone(),
                sha256: item.content_sha256.clone(),
            },
            skill: &item.skill,
            approved: true,
        })
        .collect();
    let disabled = BTreeSet::new();

    for (id, mode, prompt, expected) in &parsed_cases {
        let res = resolve_skills(
            &pool,
            ResolveInput {
                mode: *mode,
                intent: prompt,
                pick: &Pick::Auto,
                disabled_skill_ids: &disabled,
                allow_second: has_multiple_intents(prompt),
            },
        )
        .expect("resolve ok");
        let actual: Vec<String> = res.items.into_iter().map(|a| a.key.id).collect();
        assert_eq!(
            &actual, expected,
            "oracle mismatch on {id} ({mode:?}, {prompt:?}): actual={actual:?}, expected={expected:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn catalog_enforces_project_consent_and_hash_changes() {
    let root = make_temp_dir("catalog-win");
    let _guard = TempDirGuard(root.clone());

    let user_dir = root.join("user-skills");
    let proj_dir = root.join("project-skills");
    fs::create_dir_all(user_dir.join("u-good")).unwrap();
    fs::create_dir_all(proj_dir.join("p-one")).unwrap();
    fs::write(
        user_dir.join("u-good/SKILL.md"),
        valid_external_skill("user-helper", ""),
    )
    .unwrap();
    let proj_content = valid_external_skill("proj-helper", "");
    let proj_hash = sha256_hex(proj_content.as_bytes());
    fs::write(proj_dir.join("p-one/SKILL.md"), &proj_content).unwrap();

    let catalog = SkillCatalog::load(Some(&user_dir), Some(&proj_dir), &BTreeMap::new());
    assert_windows_catalog_fails_closed(&catalog, 2);
    assert!(catalog.to_registry().get("user-helper").is_none());
    assert!(catalog.to_registry().get("proj-helper").is_none());

    let mut approved = BTreeMap::new();
    approved.insert("proj-helper".to_string(), proj_hash);
    let catalog_approved = SkillCatalog::load(Some(&user_dir), Some(&proj_dir), &approved);
    assert_windows_catalog_fails_closed(&catalog_approved, 2);
    assert!(catalog_approved.to_registry().get("proj-helper").is_none());
}

#[cfg(not(windows))]
#[test]
fn loader_rejects_external_shadowing_of_all_fifteen_builtin_ids() {
    let root = make_temp_dir("shadow-all-15");
    let _guard = TempDirGuard(root.clone());
    for id in hubneuro_skills::RESERVED_BUILTIN_IDS {
        let sub = root.join(id);
        fs::create_dir_all(&sub).expect("subdir");
        fs::write(sub.join("SKILL.md"), valid_external_skill(id, "")).expect("write");
    }
    let catalog = SkillCatalog::load(Some(&root), None, &BTreeMap::new());
    assert!(catalog.user.is_empty());
    assert_eq!(catalog.rejected.len(), 15);
    assert_eq!(catalog.builtins.len(), 15);
}

#[cfg(windows)]
#[test]
fn loader_rejects_external_shadowing_of_all_fifteen_builtin_ids() {
    let root = make_temp_dir("shadow-all-15-win");
    let _guard = TempDirGuard(root.clone());
    for id in hubneuro_skills::RESERVED_BUILTIN_IDS {
        let sub = root.join(id);
        fs::create_dir_all(&sub).expect("subdir");
        fs::write(sub.join("SKILL.md"), valid_external_skill(id, "")).expect("write");
    }
    let catalog = SkillCatalog::load(Some(&root), None, &BTreeMap::new());
    assert_windows_catalog_fails_closed(&catalog, 1);
    for id in hubneuro_skills::RESERVED_BUILTIN_IDS {
        assert!(catalog.to_registry().get(id).is_some(), "builtin {id} must remain");
    }
}
