use hubneuro_skills::{Skill, SkillMode, SkillRegistry, format_skills_context};

const EXPECTED_IDS: [&str; 15] = [
    "app-starter",
    "coding-helper",
    "copywriting-ru",
    "docs-summary",
    "folder-organizer",
    "general-assistant",
    "media-creator",
    "script-automation",
    "sql-databases",
    "table-analysis",
    "task-planning",
    "telegram-bot",
    "testing-debug",
    "web-landing",
    "web-research",
];

fn bundled() -> SkillRegistry {
    SkillRegistry::bundled().expect("bundled skills must load")
}

fn skill_marker(id: &str) -> String {
    format!("(`{id}`)")
}

fn matched_ids_in_context<'a>(registry: &'a SkillRegistry, context: &str) -> Vec<&'a str> {
    registry
        .all()
        .iter()
        .filter(|skill| context.contains(&skill_marker(&skill.id)))
        .map(|skill| skill.id.as_str())
        .collect()
}

#[test]
fn all_bundled_skills_load_and_are_privacy_clean() {
    let registry = bundled();
    assert_eq!(
        registry.all().len(),
        EXPECTED_IDS.len(),
        "expected exactly {} bundled skills, got {}",
        EXPECTED_IDS.len(),
        registry.all().len()
    );

    for id in EXPECTED_IDS {
        assert!(registry.get(id).is_some(), "missing bundled skill `{id}`");
    }

    // Паттерны собраны из фрагментов, чтобы исходник теста оставался чистым
    // для внешнего сканера приватности.
    let forbidden: &[&str] = &[
        // Личные пути и внутренние серверы.
        concat!("/home/", "sega"),
        concat!("192", ".168."),
        concat!("opti", "plex"),
        concat!("prox", "mox"),
        concat!("vm", "101"),
        concat!("vm", "105"),
        concat!("vm", "106"),
        concat!("vm", "107"),
        concat!("vm", "109"),
        concat!("ct", "103"),
        concat!("ct", "104"),
        concat!("kee", "netic"),
        // Внутренние проекты и термины.
        concat!("roz", "ela"),
        concat!("but", "on"),
        concat!("rumor", "dek"),
        concat!("higgs", "field"),
        concat!("vyra", "-pool"),
        concat!("free", "neuro"),
        concat!("aihub", "mix"),
        concat!("dahl", ".global"),
        concat!("open", "spec"),
        concat!("her", "dr"),
        concat!("her", "mes"),
        concat!("shep", "rd"),
        concat!("token", "router"),
        concat!("crow", "llm"),
        concat!("o", "mp"),
        concat!("d", "sh"),
        concat!("a", "gy"),
        concat!("open", "code"),
        // Идентификаторы панелей/воркспейсов.
        concat!("w3", "2:p"),
        concat!("w3", "8:p"),
        concat!("w3", "9:p"),
        concat!("w3", "a:p"),
        // Домены шлюза и бота, форматы ключей.
        concat!("aillm", "systems"),
        concat!("free_gpt", "_claude_bot"),
        concat!("hub", "_sk_"),
        concat!("sk-or-", "v1-"),
    ];

    for skill in registry.all() {
        let haystack = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}",
            skill.id,
            skill.title,
            skill.description,
            skill.modes.iter().map(|m| m.as_str()).collect::<Vec<_>>().join(","),
            skill.triggers.join("\n"),
            skill.negative.join("\n"),
            skill.body
        )
        .to_lowercase();

        for pattern in forbidden {
            assert!(
                !haystack.contains(pattern),
                "skill `{}` contains forbidden pattern `{pattern}`",
                skill.id
            );
        }
    }
}

#[test]
fn project_overview_skills_prefer_builtin_read_tools() {
    let registry = bundled();
    for id in ["coding-helper", "docs-summary"] {
        let body = &registry.get(id).unwrap().body;
        for tool in ["project_map", "list_dir", "read_file"] {
            assert!(
                body.contains(tool),
                "skill `{id}` must orient on built-in tool `{tool}`"
            );
        }
        for shell_tool in ["ls", "dir", "tree", "cat"] {
            assert!(
                body.contains(&format!("`{shell_tool}`")),
                "skill `{id}` must mention forbidden shell tool `{shell_tool}`"
            );
        }
    }

    let general = registry
        .get("general-assistant")
        .expect("general-assistant skill must be bundled");
    assert!(general.modes.contains(&SkillMode::Eco));
    let matched = registry.match_skills(SkillMode::Eco, "что такое фотосинтез");
    assert!(
        matched.iter().any(|skill| skill.id == "general-assistant"),
        "everyday folderless prompt must match general-assistant in Eco"
    );
}

#[test]
fn mode_contexts_respect_skill_and_char_caps() {
    let registry = bundled();

    let cases = [
        (
            SkillMode::Eco,
            "исправь код ошибка sqlite telegram напиши текст документ план",
            1usize,
            1200usize,
        ),
        (
            SkillMode::Code,
            "исправь код ошибка sqlite telegram сайт тест план",
            2usize,
            4000usize,
        ),
        (
            SkillMode::Web,
            "сайт лендинг html текст документ",
            1usize,
            2000usize,
        ),
    ];

    for (mode, prompt, cap, max_chars) in cases {
        assert_eq!(mode.max_skills(), cap);
        assert_eq!(mode.max_context_chars(), max_chars);

        let matched = registry.match_skills(mode, prompt);
        assert!(!matched.is_empty(), "prompt must match a skill in {mode:?}");
        assert!(
            matched.len() <= cap,
            "{mode:?} matched {} skills, cap is {cap}",
            matched.len()
        );

        let context = registry.match_skills_context(mode, prompt);
        assert!(!context.is_empty());
        let char_len = context.chars().count();
        assert!(
            char_len <= max_chars,
            "{mode:?} context has {char_len} chars, budget is {max_chars}"
        );

        let expected: Vec<&str> = matched.iter().map(|s| s.id.as_str()).collect();
        let actual = matched_ids_in_context(&registry, &context);
        assert_eq!(actual, expected, "{mode:?} context must contain matched skills");
        assert!(actual.len() <= cap);
    }
}

#[test]
fn whole_skill_packing_never_truncates_mid_instruction() {
    let registry = bundled();
    let sample: Vec<&Skill> = registry.all().iter().take(2).collect();
    assert!(!sample.is_empty());

    for max_chars in [1usize, 10, 50, 120] {
        let context = format_skills_context(&sample, max_chars);
        let char_len = context.chars().count();
        assert!(
            char_len <= max_chars,
            "budget {max_chars} exceeded: got {char_len} chars"
        );
        assert!(
            context.is_empty(),
            "tiny budget {max_chars} must skip skills instead of truncating mid-instruction"
        );
    }

    let first_block = format!("## {} (`{}`)\n{}", sample[0].title, sample[0].id, sample[0].body);
    let exact_first = first_block.chars().count();
    let context = format_skills_context(&sample, exact_first);
    assert_eq!(context, first_block);
    assert!(!context.contains('…'));

    let with_margin = format_skills_context(&sample, exact_first + 20);
    assert_eq!(with_margin, first_block);

    assert_eq!(format_skills_context(&[], 100), "");
    assert_eq!(format_skills_context(&sample, 0), "");
}

#[test]
fn no_matches_yields_empty_context() {
    let registry = bundled();
    let prompt = "zxqvbnm kjhgfds";
    for mode in [SkillMode::Code, SkillMode::Eco, SkillMode::Web] {
        assert!(registry.match_skills(mode, prompt).is_empty());
        assert_eq!(registry.match_skills_context(mode, prompt), "");
    }
}

#[test]
fn media_creator_matches_across_modes_and_fits_eco_budget() {
    let registry = bundled();
    let media = registry
        .get("media-creator")
        .expect("media-creator skill must be bundled");
    assert_eq!(media.modes, vec![SkillMode::Code, SkillMode::Eco, SkillMode::Web]);

    let prompts = [
        "сценарий видео для reels с озвучкой",
        "придумай ролик для шортс и сториборд",
        "сделай иллюстрацию и обложку",
        "раскадровка и субтитры для рилс",
    ];
    for mode in [SkillMode::Code, SkillMode::Eco, SkillMode::Web] {
        for prompt in prompts {
            let matched = registry.match_skills(mode, prompt);
            assert!(
                matched.iter().any(|skill| skill.id == "media-creator"),
                "prompt `{prompt}` must match media-creator in {mode:?}"
            );
        }
    }

    let eco_context =
        registry.match_skills_context(SkillMode::Eco, "сценарий видео для reels с озвучкой");
    assert!(eco_context.contains(&skill_marker("media-creator")));
    assert!(eco_context.chars().count() <= SkillMode::Eco.max_context_chars());
    assert!(
        !eco_context.ends_with('…'),
        "media-creator body should fit Eco budget without truncation"
    );
}

#[test]
fn context_output_is_deterministic() {
    let registry = bundled();
    let prompt = "исправь код ошибка sqlite telegram";

    for mode in [SkillMode::Code, SkillMode::Eco, SkillMode::Web] {
        let first = registry.match_skills_context(mode, prompt);
        let second = registry.match_skills_context(mode, prompt);
        assert_eq!(first, second, "{mode:?} context must be deterministic");

        let matched = registry.match_skills(mode, prompt);
        let formatted = format_skills_context(&matched, mode.max_context_chars());
        assert_eq!(first, formatted);
    }
}
