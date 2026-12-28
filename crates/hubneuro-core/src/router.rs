use std::str::FromStr;

use crate::profiles::Profile;

/// User-visible mode selector. `Auto` delegates to the local router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum UserMode {
    #[default]
    Auto,
    Code,
    Eco,
    Web,
}

impl UserMode {
    pub fn as_str(self) -> &'static str {
        match self {
            UserMode::Auto => "auto",
            UserMode::Code => "code",
            UserMode::Eco => "eco",
            UserMode::Web => "web",
        }
    }

    /// Human-friendly Russian label (UI draft, pending product approval).
    pub fn label_ru(self) -> &'static str {
        match self {
            UserMode::Auto => "Авто",
            UserMode::Code => "Код",
            UserMode::Eco => "Эконом",
            UserMode::Web => "Веб",
        }
    }

    pub fn profile(self) -> Option<Profile> {
        match self {
            UserMode::Auto => None,
            UserMode::Code => Some(Profile::Code),
            UserMode::Eco => Some(Profile::Eco),
            UserMode::Web => Some(Profile::Web),
        }
    }
}

impl FromStr for UserMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" | "авто" => Ok(UserMode::Auto),
            "code" | "код" => Ok(UserMode::Code),
            "eco" | "эконом" => Ok(UserMode::Eco),
            "web" | "веб" => Ok(UserMode::Web),
            other => Err(format!(
                "unknown mode `{other}`; expected one of: auto, code, eco, web"
            )),
        }
    }
}

/// Structured task route selected locally with zero model tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskRoute {
    Chat,
    FolderOverview,
    FileList,
    FileExplanation,
    CodeInvestigation,
    CodeEdit,
    SystemMonitor,
    WebResearch,
}

impl TaskRoute {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskRoute::Chat => "chat",
            TaskRoute::FolderOverview => "folder_overview",
            TaskRoute::FileList => "file_list",
            TaskRoute::FileExplanation => "file_explanation",
            TaskRoute::CodeInvestigation => "code_investigation",
            TaskRoute::CodeEdit => "code_edit",
            TaskRoute::SystemMonitor => "system_monitor",
            TaskRoute::WebResearch => "web_research",
        }
    }
}

/// Deterministically detects the task route from mode, prompt, and workspace state.
///
/// Bare mentions of "файл", "папка", "проект", or "структура" without an explicit
/// edit verb no longer escalate to `CodeEdit`.
pub fn detect_route(mode: UserMode, prompt: &str, has_workspace: bool) -> TaskRoute {
    match mode {
        UserMode::Code => {
            if has_workspace {
                return TaskRoute::CodeEdit;
            }
            return TaskRoute::Chat;
        }
        UserMode::Eco => {
            let normalized = prompt.to_lowercase().replace('ё', "е");
            if looks_like_system_monitor(&normalized) {
                return TaskRoute::SystemMonitor;
            }
            if has_workspace {
                if looks_like_file_list(&normalized) && !looks_like_explanation_request(&normalized)
                {
                    return TaskRoute::FileList;
                }
                if looks_like_folder_overview(&normalized) {
                    return TaskRoute::FolderOverview;
                }
                if looks_like_file_explanation(&normalized) {
                    return TaskRoute::FileExplanation;
                }
            }
            return TaskRoute::Chat;
        }
        UserMode::Web => return TaskRoute::WebResearch,
        UserMode::Auto => {}
    }

    let normalized = prompt.to_lowercase().replace('ё', "е");
    let negated = looks_like_read_only_negation(&normalized);
    let edit_intent = !negated && (looks_like_edit_intent(&normalized) || looks_like_verify_intent(&normalized));
    let continuation_intent = !negated && looks_like_continuation(&normalized);
    let web_intent = !negated && looks_like_web(&normalized);

    if negated && has_workspace {
        if looks_like_file_explanation(&normalized) {
            return TaskRoute::FileExplanation;
        }
        return TaskRoute::CodeInvestigation;
    }
    if (edit_intent || continuation_intent) && has_workspace {
        return TaskRoute::CodeEdit;
    }
    if web_intent && !edit_intent && !continuation_intent {
        return TaskRoute::WebResearch;
    }
    if !negated && !edit_intent && !continuation_intent && looks_like_system_monitor(&normalized) {
        return TaskRoute::SystemMonitor;
    }
    if has_workspace {
        if looks_like_file_list(&normalized) && !looks_like_explanation_request(&normalized) {
            return TaskRoute::FileList;
        }
        if looks_like_folder_overview(&normalized) {
            return TaskRoute::FolderOverview;
        }
        if looks_like_file_explanation(&normalized) {
            return TaskRoute::FileExplanation;
        }
        if looks_like_code_investigation(&normalized) {
            return TaskRoute::CodeInvestigation;
        }
    }
    TaskRoute::Chat
}

/// Deterministically selects the hidden execution profile using local
/// heuristics only (zero model tokens, no network).
///
/// Rules:
/// - explicit user mode always wins;
/// - `low_budget` forces `Eco` in `Auto` mode;
/// - `CodeEdit` and `CodeInvestigation` with an open workspace select `Code`;
/// - `WebResearch` selects `Web`;
/// - `FolderOverview`, `FileList`, `FileExplanation`, and general chat select `Eco`.
pub fn select_profile(
    mode: UserMode,
    prompt: &str,
    has_workspace: bool,
    low_budget: bool,
) -> Profile {
    if let Some(profile) = mode.profile() {
        return profile;
    }
    if low_budget {
        return Profile::Eco;
    }
    match detect_route(mode, prompt, has_workspace) {
        TaskRoute::CodeEdit | TaskRoute::CodeInvestigation => Profile::Code,
        TaskRoute::WebResearch => Profile::Web,
        TaskRoute::Chat
        | TaskRoute::FolderOverview
        | TaskRoute::FileList
        | TaskRoute::FileExplanation
        | TaskRoute::SystemMonitor => Profile::Eco,
    }
}

fn looks_like_read_only_negation(prompt: &str) -> bool {
    const PHRASES: &[&str] = &[
        "не исправляй",
        "не меняй",
        "не правь",
        "не редактируй",
        "не трогай файл",
        "без правок",
        "без изменений",
        "только объясни",
        "только посмотри",
        "только проверь",
        "только прочитай",
        "without editing",
        "without changing",
        "read only",
        "read-only",
        "don't edit",
        "do not edit",
        "don't modify",
        "do not modify",
        "just explain",
    ];
    PHRASES.iter().any(|phrase| prompt.contains(phrase))
}

fn looks_like_verify_intent(prompt: &str) -> bool {
    const PHRASES: &[&str] = &[
        "проверь, что проект собирается",
        "проверь что проект собирается",
        "проект собирается",
        "проверь сборку",
        "проверить сборку",
        "запусти тест",
        "запустить тест",
        "проверь тест",
        "проверить тест",
        "тесты проходят",
        "собирается и тесты",
        "run tests",
        "run test",
        "check build",
        "verify build",
        "check tests",
    ];
    PHRASES.iter().any(|phrase| prompt.contains(phrase))
}

fn looks_like_continuation(prompt: &str) -> bool {
    const PHRASES: &[&str] = &[
        "продолжи с того места",
        "продолжай с того места",
        "continue from where",
    ];
    if PHRASES.iter().any(|phrase| prompt.contains(phrase)) {
        return true;
    }
    prompt
        .split(|ch: char| !ch.is_alphanumeric())
        .any(|word| matches!(word, "продолжи" | "продолжай" | "continue" | "resume"))
}

fn looks_like_edit_intent(prompt: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "исправ",
        "почини",
        "добав",
        "удал",
        "переимен",
        "реализуй",
        "рефактор",
        "выполни",
        "выполнить план",
        "следуй плану",
        "проверяя результат",
        "создай",
        "обнови",
        "сделай сайт",
        "сделай лендинг",
        "сделай бота",
        "сделай приложение",
        "сделай веб",
        "сделай скрипт",
        "сделай проект",
        "сделай страниц",
        "напиши сайт",
        "напиши лендинг",
        "напиши бота",
        "напиши приложение",
        "напиши веб",
        "напиши код",
        "напиши класс",
        "напиши функцию",
        "напиши тест",
        "напиши скрипт",
        "патч",
        "измени",
        "поменяй",
        "перепиши",
        "собери",
        "скомпилир",
        "запусти тест",
        "fix",
        "implement",
        "refactor",
        "edit",
        "create",
        "write a bot",
        "write a script",
        "write a website",
        "make a site",
        "make a website",
        "make a landing",
        "make a bot",
        "write",
        "rename",
        "delete",
        "remove",
        "update",
        "patch",
        "modify",
        "compile",
        "cargo test",
        "npm test",
        "pnpm test",
        "run test",
        "run cargo",
    ];
    if KEYWORDS.iter().any(|keyword| prompt.contains(keyword)) {
        return true;
    }
    // Keep bare "build" / "напиши" scoped to non-prose tasks so "напиши текст" stays Chat.
    prompt.contains("build ") && !prompt.contains("what is build")
}

fn looks_like_explanation_request(prompt: &str) -> bool {
    const WORDS: &[&str] = &[
        "объясн",
        "опиш",
        "расскаж",
        "структур",
        "обзор",
        "зачем",
        "почему",
        "как работа",
        "explain",
        "describe",
        "overview",
        "structure",
        "summarize",
    ];
    WORDS.iter().any(|word| prompt.contains(word))
}

fn looks_like_file_list(prompt: &str) -> bool {
    const PHRASES: &[&str] = &[
        "покажи список файлов",
        "список файлов",
        "какие файлы в папке",
        "какие файлы в проекте",
        "какие файлы есть",
        "перечисли файлы",
        "list files",
        "show files",
        "files in this folder",
        "files in folder",
    ];
    PHRASES.iter().any(|phrase| prompt.contains(phrase))
}

fn looks_like_folder_overview(prompt: &str) -> bool {
    const PHRASES: &[&str] = &[
        "структур",
        "обзор папк",
        "обзор проект",
        "обзор файл",
        "что в этой папке",
        "что в папке",
        "объясни папку",
        "объясни проект",
        "из чего состоит проект",
        "из чего состоит папка",
        "опиши проект",
        "опиши папку",
        "folder structure",
        "project structure",
        "overview of this folder",
        "overview of the project",
        "explain this folder",
        "explain the folder",
        "explain this project",
    ];
    PHRASES.iter().any(|phrase| prompt.contains(phrase))
}

const FILE_EXTS: &[&str] = &[
        ".rs", ".ts", ".tsx", ".js", ".jsx", ".py", ".toml", ".json", ".md", ".yaml", ".yml",
        ".html", ".css", ".sql", ".txt", ".csv", ".ini", ".cfg", ".xml", ".go", ".sh",
    ];

fn looks_like_file_explanation(prompt: &str) -> bool {
    const VERBS: &[&str] = &[
        "объясни", "прочитай", "покажи", "разбери", "опиши", "открой", "read", "explain", "show",
        "describe", "inspect",
    ];
    let mentions_file = prompt.contains("файл")
        || prompt.contains("file")
        || FILE_EXTS.iter().any(|ext| prompt.contains(ext));
    mentions_file && VERBS.iter().any(|verb| prompt.contains(verb))
}

fn looks_like_code_investigation(prompt: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "найди",
        "где ",
        "поищи",
        "проверь проект",
        "узкие места",
        "ошибк",
        "баг",
        "почему пада",
        "bug",
        "error",
        "search",
        "find where",
        "investigate",
        "debug",
        "trace",
    ];
    KEYWORDS.iter().any(|keyword| prompt.contains(keyword))
}

fn looks_like_web(prompt: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "http://",
        "https://",
        "www.",
        "ссылк",
        "сайт",
        "страниц",
        "браузер",
        "интернет",
        "веб",
        "url",
        "web",
        "найди в сети",
    ];
    if KEYWORDS.iter().any(|keyword| prompt.contains(keyword)) {
        return true;
    }
    prompt.contains("открой ") && !FILE_EXTS.iter().any(|ext| prompt.contains(ext))
}

fn looks_like_system_monitor(prompt: &str) -> bool {
    const PHRASES: &[&str] = &[
        "промонитор",
        "мониторинг пк",
        "мониторинг компа",
        "мониторинг систем",
        "на моем компе",
        "на компе",
        "мой комп",
        "на моем пк",
        "мой пк",
        "почему лагает комп",
        "почему лагает пк",
        "почему тормозит комп",
        "почему тормозит пк",
        "почему фризит комп",
        "почему фризит пк",
        "лагает комп",
        "лагает пк",
        "тормозит комп",
        "тормозит пк",
        "фризит комп",
        "фризит пк",
        "что грузит комп",
        "что грузит пк",
        "что грузит цп",
        "что грузит cpu",
        "что грузит систему",
        "нагрузка на цп",
        "нагрузка на cpu",
        "нагрузка на систему",
        "загрузка цп",
        "загрузка cpu",
        "загрузка гп",
        "загрузка gpu",
        "сколько озу занято",
        "сколько оперативки занято",
        "сколько ram занято",
        "сколько памяти занято",
        "сколько места на диске",
        "свободно на диске",
        "какие процессы",
        "список процессов",
        "диспетчер задач",
        "проверь комп",
        "проверь пк",
        "диагностика пк",
        "состояние пк",
        "состояние компа",
        "как работает дота",
        "как работает dota",
        "cpu usage",
        "ram usage",
        "memory usage",
        "disk space",
        "running processes",
        "task manager",
        "pc slow",
        "system status",
        "system snapshot",
        "system monitor",
    ];
    PHRASES.iter().any(|phrase| prompt.contains(phrase))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_modes_override_heuristics() {
        assert_eq!(
            select_profile(UserMode::Code, "привет", false, true),
            Profile::Code
        );
        assert_eq!(
            select_profile(UserMode::Eco, "исправь баг в проекте", true, false),
            Profile::Eco
        );
        assert_eq!(
            select_profile(UserMode::Web, "просто текст", false, false),
            Profile::Web
        );
    }

    #[test]
    fn coding_task_with_workspace_selects_code() {
        assert_eq!(
            select_profile(
                UserMode::Auto,
                "Исправь баг в файле src/lib.rs и добавь тест",
                true,
                false
            ),
            Profile::Code
        );
        assert_eq!(
            select_profile(
                UserMode::Auto,
                "Refactor the parser module and run cargo test",
                true,
                false
            ),
            Profile::Code
        );
    }

    #[test]
    fn short_question_without_workspace_selects_eco() {
        assert_eq!(
            select_profile(UserMode::Auto, "Сколько будет 2 + 2?", false, false),
            Profile::Eco
        );
        assert_eq!(
            select_profile(UserMode::Auto, "Переведи слово apple", true, false),
            Profile::Eco
        );
    }

    #[test]
    fn low_budget_forces_eco_even_with_workspace() {
        assert_eq!(
            select_profile(
                UserMode::Auto,
                "Исправь баг в файле src/lib.rs",
                true,
                true
            ),
            Profile::Eco
        );
    }

    #[test]
    fn coding_without_workspace_falls_back_to_eco() {
        assert_eq!(
            select_profile(UserMode::Auto, "Исправь баг в коде", false, false),
            Profile::Eco
        );
    }

    #[test]
    fn web_intent_selects_web_when_not_coding() {
        assert_eq!(
            select_profile(
                UserMode::Auto,
                "Открой https://example.com и кратко перескажи",
                false,
                false
            ),
            Profile::Web
        );
    }

    #[test]
    fn router_is_deterministic() {
        let prompt = "Исправь баг в файле main.rs";
        let first = select_profile(UserMode::Auto, prompt, true, false);
        for _ in 0..16 {
            assert_eq!(select_profile(UserMode::Auto, prompt, true, false), first);
        }
    }

    #[test]
    fn detects_system_monitor_without_workspace() {
        for q in [
            "промониторь как работает дота",
            "на моем компе промониторь",
            "почему лагает комп",
            "сколько озу занято и какие процессы",
            "check cpu usage and running processes",
        ] {
            assert_eq!(
                detect_route(UserMode::Auto, q, false),
                TaskRoute::SystemMonitor,
                "failed for: {q}"
            );
            assert_eq!(select_profile(UserMode::Auto, q, false, false), Profile::Eco);
        }
        assert_eq!(
            detect_route(UserMode::Auto, "подбери монитор 27 дюймов", false),
            TaskRoute::Chat
        );
        assert_eq!(
            detect_route(UserMode::Auto, "сколько памяти нужно алгоритму", false),
            TaskRoute::Chat
        );
        assert_eq!(
            detect_route(UserMode::Auto, "почему тормозит SQL", false),
            TaskRoute::Chat
        );
        assert_eq!(
            detect_route(
                UserMode::Auto,
                "Выполни весь план аккуратно шаг за шагом, проверяя результат.",
                true
            ),
            TaskRoute::CodeEdit
        );
        assert_eq!(
            detect_route(UserMode::Eco, "на моем компе промониторь", false),
            TaskRoute::SystemMonitor
        );
    }

    #[test]
    fn detects_folder_overview_and_file_list_without_code_edit() {
        assert_eq!(
            detect_route(
                UserMode::Auto,
                "Кратко объясни структуру файлов в этой папке.",
                true
            ),
            TaskRoute::FolderOverview
        );
        assert_eq!(
            select_profile(
                UserMode::Auto,
                "Кратко объясни структуру файлов в этой папке.",
                true,
                false
            ),
            Profile::Eco
        );
        assert_eq!(
            detect_route(UserMode::Auto, "Покажи список файлов", true),
            TaskRoute::FileList
        );
        assert_eq!(
            detect_route(UserMode::Auto, "Объясни структуру и покажи список файлов", true),
            TaskRoute::FolderOverview
        );
        assert_eq!(
            detect_route(UserMode::Auto, "Объясни файл src/main.rs", true),
            TaskRoute::FileExplanation
        );
        assert_eq!(
            detect_route(
                UserMode::Auto,
                "Проверь проект и найди ошибки или узкие места.",
                true
            ),
            TaskRoute::CodeInvestigation
        );
        assert_eq!(
            detect_route(UserMode::Auto, "Помоги написать понятный и живой русский текст.", true),
            TaskRoute::Chat
        );
        assert_eq!(
            detect_route(
                UserMode::Auto,
                "Кратко объясни структуру файлов в этой папке.",
                false
            ),
            TaskRoute::Chat
        );
        assert_eq!(
            detect_route(UserMode::Auto, "Исправь баг в файле src/lib.rs", true),
            TaskRoute::CodeEdit
        );
    }

    #[test]
    fn user_mode_parses_aliases() {
        assert_eq!("auto".parse::<UserMode>().unwrap(), UserMode::Auto);
        assert_eq!("CODE".parse::<UserMode>().unwrap(), UserMode::Code);
        assert_eq!("эконом".parse::<UserMode>().unwrap(), UserMode::Eco);
        assert_eq!("web".parse::<UserMode>().unwrap(), UserMode::Web);
        assert!("bogus".parse::<UserMode>().is_err());
    }
}
