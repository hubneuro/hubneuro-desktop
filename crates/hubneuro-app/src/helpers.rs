//! Pure formatting, label, error, and config helpers for `hubneuro-app`.

use std::time::Instant;

use hubneuro_core::diagnostics::KeyringOutcome;
use hubneuro_core::gateway::service_code_from_gateway_error;
use hubneuro_core::protocol::ServiceCode;
use hubneuro_core::{
    AppConfig, DEFAULT_API_BASE_URL, GatewayError, KeyringWithFallback, RateLimitKind,
    TokenBudget, ToolKind, TurnStopReason, UndoReport, UserMode, get_api_key_for_endpoint,
};

pub const SESSION_TITLE_CHARS: usize = 40;
pub const MIN_WINDOW_WIDTH: f32 = 860.0;
pub const MIN_WINDOW_HEIGHT: f32 = 560.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppShortcut {
    StopGeneration,
    NewChat,
    ToggleSidebar,
    OpenFolder,
}

/// Strict Escape key layering: modal first, approval second, active turn third.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscapeAction {
    CloseModal,
    DenyApproval,
    StopGeneration,
    None,
}

pub fn resolve_escape_action(
    has_modal: bool,
    has_approval: bool,
    streaming: bool,
) -> EscapeAction {
    if has_modal {
        EscapeAction::CloseModal
    } else if has_approval {
        EscapeAction::DenyApproval
    } else if streaming {
        EscapeAction::StopGeneration
    } else {
        EscapeAction::None
    }
}

/// Maps keyboard events to beginner-friendly global shortcuts.
///
/// Supports both Latin and Russian layouts when `Ctrl`/`Cmd` is held so
/// shortcuts keep working without switching keyboard language.
pub fn match_app_shortcut(
    key: &str,
    control: bool,
    platform: bool,
    shift: bool,
    alt: bool,
) -> Option<AppShortcut> {
    if alt {
        return None;
    }
    let lowered = key.to_lowercase();
    if lowered == "escape" && !control && !platform && !shift {
        return Some(AppShortcut::StopGeneration);
    }
    if !(control || platform) || shift {
        return None;
    }
    match lowered.as_str() {
        "n" | "т" => Some(AppShortcut::NewChat),
        "b" | "и" => Some(AppShortcut::ToggleSidebar),
        "o" | "щ" => Some(AppShortcut::OpenFolder),
        _ => None,
    }
}

pub fn ease_out(t: f32) -> f32 {
    let inv = 1.0 - t.clamp(0.0, 1.0);
    1.0 - inv * inv * inv
}

pub fn format_compact_tokens(tokens: u32) -> String {
    if tokens >= 10_000 {
        format!("{}k", tokens / 1_000)
    } else if tokens >= 1_000 {
        let tenths = (tokens % 1_000) / 100;
        if tenths == 0 {
            format!("{}k", tokens / 1_000)
        } else {
            format!("{}.{}k", tokens / 1_000, tenths)
        }
    } else {
        tokens.to_string()
    }
}

pub fn budget_chip_label(budget: TokenBudget) -> &'static str {
    match budget {
        TokenBudget::Auto => "Авто · токены",
        TokenBudget::Economy => "Эконом · 8k",
        TokenBudget::Balanced => "Обычный · 20k",
        TokenBudget::Deep => "Макс · 60k",
    }
}

pub fn mode_chip_label(mode: UserMode) -> &'static str {
    match mode {
        UserMode::Auto => "Авто · с защитой",
        UserMode::Code => "Код · с защитой",
        UserMode::Eco => "Эконом",
        UserMode::Web => "Веб",
    }
}

pub fn mode_subtitle_ru(mode: UserMode) -> &'static str {
    match mode {
        UserMode::Auto => "Сам подберёт подходящий режим",
        UserMode::Code => "Правки файлов по шагам с подтверждением",
        UserMode::Eco => "Короткие ответы и минимум токенов",
        UserMode::Web => "Загрузка веб-страниц и разбор ссылок",
    }
}

pub fn ru_plural(
    count: usize,
    one: &'static str,
    few: &'static str,
    many: &'static str,
) -> &'static str {
    let mod100 = count % 100;
    if (11..=14).contains(&mod100) {
        return many;
    }
    match count % 10 {
        1 => one,
        2..=4 => few,
        _ => many,
    }
}

pub fn is_default_endpoint(endpoint: &str) -> bool {
    let trimmed = endpoint.trim().trim_end_matches('/');
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case(DEFAULT_API_BASE_URL)
}

/// Picks the active model for an endpoint without hardcoding `"deepseek"` on custom servers.
pub fn select_default_model_for_endpoint(
    current_model: &str,
    models: &[String],
    is_default_hubneuro: bool,
) -> String {
    let current = current_model.trim();
    let non_empty_models: Vec<&str> = models
        .iter()
        .map(|m| m.trim())
        .filter(|m| !m.is_empty())
        .collect();
    if !current.is_empty() && non_empty_models.contains(&current) {
        return current.to_owned();
    }
    if is_default_hubneuro
        && let Some(ds) = non_empty_models.iter().copied().find(|m| *m == "deepseek")
    {
        return ds.to_owned();
    }
    if let Some(first) = non_empty_models.first() {
        return (*first).to_owned();
    }
    if is_default_hubneuro {
        "deepseek".to_owned()
    } else {
        current.to_owned()
    }
}

pub fn session_title(prompt: &str) -> String {
    let single_line = prompt.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = single_line.chars();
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

pub fn tool_action_label(tool_name: &str, kind: ToolKind) -> &'static str {
    match tool_name {
        "write_file" => "Запись файла",
        "apply_patch" => "Правка файла",
        "run_command" => "Команда",
        "read_file" => "Чтение файла",
        "analyze_csv" => "Анализ таблицы",
        "list_dir" => "Список файлов",
        "project_map" => "Обзор структуры",
        "system_snapshot" => "Проверка состояния ПК",
        "web_fetch" => "Загрузка веб-страницы",
        "glob" | "search_text" => "Поиск",
        _ => match kind {
            ToolKind::Write => "Изменение файла",
            ToolKind::Delete => "Удаление файла",
            ToolKind::Shell => "Команда",
            ToolKind::Read => "Чтение файла",
            ToolKind::Search => "Поиск",
        },
    }
}

pub fn human_checkpoint_summary(summary: &str) -> String {
    let trimmed = summary.trim();
    if let Some(rest) = trimmed.strip_prefix("write_file: ") {
        return format!("Запись файла: {rest}");
    }
    if let Some(rest) = trimmed.strip_prefix("apply_patch: ") {
        return format!("Правка файла: {rest}");
    }
    trimmed.to_owned()
}

pub fn format_undo_status(report: &UndoReport) -> String {
    if report.already_undone {
        return "Этот шаг уже откатан ранее.".to_owned();
    }
    let mut parts = Vec::new();
    if !report.restored.is_empty() {
        parts.push(format!(
            "Восстановлены файлы: {}.",
            report.restored.join(", ")
        ));
    }
    if !report.deleted.is_empty() {
        parts.push(format!(
            "Удалены созданные файлы: {}.",
            report.deleted.join(", ")
        ));
    }
    if parts.is_empty() {
        "Правки шага откатаны. Изменений на диске не потребовалось.".to_owned()
    } else {
        format!("Правки шага откатаны. {}", parts.join(" "))
    }
}

pub fn format_stop_reason_notice(stop_reason: &TurnStopReason) -> Option<&'static str> {
    match stop_reason {
        TurnStopReason::LoopDetected => {
            Some("Остановился: одно и то же действие дважды завершилось ошибкой.")
        }
        TurnStopReason::MaxSteps => {
            Some("Достигнут лимит шагов для этой задачи.")
        }
        _ => None,
    }
}

pub fn remaining_secs(until: Instant, now: Instant) -> u64 {
    let remaining = until.saturating_duration_since(now);
    let seconds = remaining.as_secs();
    if remaining.subsec_nanos() > 0 {
        seconds.saturating_add(1)
    } else {
        seconds
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorBannerTone {
    Danger,
    Warning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorBannerAction {
    UpdateKey,
    SwitchToDeepSeek,
    SwitchToEco,
    RetryLast,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayErrorBanner {
    pub tone: ErrorBannerTone,
    pub title: &'static str,
    pub body: String,
    pub primary_label: Option<&'static str>,
    pub primary_action: Option<ErrorBannerAction>,
    pub link_label: Option<&'static str>,
    pub link_url: Option<String>,
    pub is_rate_limit: bool,
}

/// Builds a beginner-friendly actionable banner for gateway failures.
///
/// External URLs are taken strictly from app config (`bot_url` / `site_url`) so
/// UI code never hardcodes provider domains or handles.
pub fn build_gateway_error_banner(
    err: &GatewayError,
    bot_url: Option<&str>,
    site_url: Option<&str>,
) -> GatewayErrorBanner {
    let clean_bot = bot_url.map(str::trim).filter(|u| !u.is_empty());
    let clean_site = site_url
        .map(|u| u.trim().trim_end_matches('/'))
        .filter(|u| !u.is_empty());

    match service_code_from_gateway_error(err) {
        ServiceCode::HtmlInsteadOfApi => {
            return GatewayErrorBanner {
                tone: ErrorBannerTone::Danger,
                title: "Вместо API получена веб-страница",
                body: "Вместо ответа API сервер вернул веб-страницу. Проверьте адрес шлюза или прокси и попробуйте позже."
                    .to_owned(),
                primary_label: None,
                primary_action: None,
                link_label: None,
                link_url: None,
                is_rate_limit: false,
            };
        }
        ServiceCode::QueueFull => {
            let wait = match err {
                GatewayError::RateLimited {
                    retry_after_secs: Some(secs),
                    ..
                } => format!(" Повторите через {secs} с."),
                _ => String::new(),
            };
            return GatewayErrorBanner {
                tone: ErrorBannerTone::Warning,
                title: "Очередь шлюза заполнена",
                body: format!(
                    "Сервер временно перегружен и не принял запрос. Подождите немного и попробуйте снова.{wait}"
                ),
                primary_label: None,
                primary_action: None,
                link_label: None,
                link_url: None,
                is_rate_limit: true,
            };
        }
        ServiceCode::Paused => {
            return GatewayErrorBanner {
                tone: ErrorBannerTone::Warning,
                title: "Сервис на паузе",
                body: "Шлюз временно приостановлен. Повторите попытку позже — менять ключ не нужно."
                    .to_owned(),
                primary_label: None,
                primary_action: None,
                link_label: None,
                link_url: None,
                is_rate_limit: false,
            };
        }
        ServiceCode::ClientNotAllowed => {
            return GatewayErrorBanner {
                tone: ErrorBannerTone::Danger,
                title: "Клиент не разрешён",
                body: "Шлюз отклонил эту версию или тип клиента. Обновите приложение — это не ошибка ключа."
                    .to_owned(),
                primary_label: None,
                primary_action: None,
                link_label: None,
                link_url: None,
                is_rate_limit: false,
            };
        }
        ServiceCode::InvalidPrompt => {
            return GatewayErrorBanner {
                tone: ErrorBannerTone::Warning,
                title: "Некорректный запрос",
                body: "Сервер не смог обработать текст запроса. Проверьте вложения или сократите сообщение."
                    .to_owned(),
                primary_label: None,
                primary_action: None,
                link_label: None,
                link_url: None,
                is_rate_limit: false,
            };
        }
        ServiceCode::ContextTooLong => {
            return GatewayErrorBanner {
                tone: ErrorBannerTone::Warning,
                title: "Слишком большой контекст",
                body: "Запрос вместе с историей и файлами превышает лимит модели. Начните новый чат или отключите лишние источники."
                    .to_owned(),
                primary_label: None,
                primary_action: None,
                link_label: None,
                link_url: None,
                is_rate_limit: false,
            };
        }
        ServiceCode::Other => {}
    }

    match err {
        GatewayError::Unauthorized => {
            let body = if clean_bot.is_some() {
                "Текущий ключ не подошёл или был отозван. Обновите его в Настройках или получите новый у бота."
                    .to_owned()
            } else {
                "Текущий API-ключ не подошёл или не указан. Проверьте его в Настройках для выбранного сервера."
                    .to_owned()
            };
            GatewayErrorBanner {
                tone: ErrorBannerTone::Danger,
                title: "Ключ не подошёл (401)",
                body,
                primary_label: Some("Обновить ключ"),
                primary_action: Some(ErrorBannerAction::UpdateKey),
                link_label: clean_bot.map(|_| "Получить ключ у бота"),
                link_url: clean_bot.map(str::to_owned),
                is_rate_limit: false,
            }
        }
        GatewayError::PaymentRequired(message) => {
            let detail = message.trim();
            let detail_line = if detail.is_empty() {
                String::new()
            } else {
                format!(" ({detail})")
            };
            GatewayErrorBanner {
                tone: ErrorBannerTone::Warning,
                title: "Требуется оплата (402)",
                body: format!(
                    "Выбранный сервер отклонил запрос из-за баланса или тарифа{detail_line}. Проверьте счёт у провайдера или переключитесь на другой сервер."
                ),
                primary_label: None,
                primary_action: None,
                link_label: None,
                link_url: None,
                is_rate_limit: false,
            }
        }
        GatewayError::Forbidden { code, message, .. } => {
            let detail = message.trim();
            let detail_line = if detail.is_empty() {
                String::new()
            } else {
                format!(" ({detail})")
            };
            match code.as_deref() {
                Some("owner_blocked") => GatewayErrorBanner {
                    tone: ErrorBannerTone::Danger,
                    title: "Доступ заблокирован (403)",
                    body: format!(
                        "Аккаунт заблокирован на шлюзе{detail_line}. Смена модели не поможет — обратитесь в поддержку."
                    ),
                    primary_label: None,
                    primary_action: None,
                    link_label: clean_bot.map(|_| "Написать в бот"),
                    link_url: clean_bot.map(str::to_owned),
                    is_rate_limit: false,
                },
                Some("model_not_allowed") => GatewayErrorBanner {
                    tone: ErrorBannerTone::Warning,
                    title: "Модель недоступна ключу (403)",
                    body: format!(
                        "Этот ключ ограничен списком разрешённых моделей{detail_line}. Выберите другую модель из списка."
                    ),
                    primary_label: None,
                    primary_action: None,
                    link_label: None,
                    link_url: None,
                    is_rate_limit: false,
                },
                _ => GatewayErrorBanner {
                    tone: ErrorBannerTone::Danger,
                    title: "Доступ запрещён (403)",
                    body: format!(
                        "Сервер отклонил запрос{detail_line}. Проверьте права ключа в Настройках."
                    ),
                    primary_label: Some("Обновить ключ"),
                    primary_action: Some(ErrorBannerAction::UpdateKey),
                    link_label: None,
                    link_url: None,
                    is_rate_limit: false,
                },
            }
        }
        GatewayError::TierRequired(message) => {
            let detail = message.trim();
            let detail_line = if detail.is_empty() {
                String::new()
            } else {
                format!(" ({detail})")
            };
            GatewayErrorBanner {
                tone: ErrorBannerTone::Warning,
                title: "Нужен уровень выше (403)",
                body: format!(
                    "Эта модель закрыта для текущего уровня ключа{detail_line}. \
                     Выберите доступную модель из списка (список уровней — на сайте шлюза)."
                ),
                primary_label: Some("Выбрать доступную модель"),
                primary_action: Some(ErrorBannerAction::SwitchToDeepSeek),
                link_label: clean_site.map(|_| "Как открыть выше"),
                link_url: clean_site.map(|u| format!("{u}/#tiers")),
                is_rate_limit: false,
            }
        }
        GatewayError::MultiIp { .. } => GatewayErrorBanner {
            tone: ErrorBannerTone::Danger,
            title: "Доступ ограничен",
            body: "Доступ ограничен из-за подключений с разных адресов. Проверьте, где используется ключ."
                .to_owned(),
            primary_label: None,
            primary_action: None,
            link_label: None,
            link_url: None,
            is_rate_limit: false,
        },
        GatewayError::ConnectionReset => GatewayErrorBanner {
            tone: ErrorBannerTone::Danger,
            title: "Соединение прервано",
            body: "Соединение прервано. Ответ или списание не подтверждены.".to_owned(),
            primary_label: Some("Повторить"),
            primary_action: Some(ErrorBannerAction::RetryLast),
            link_label: None,
            link_url: None,
            is_rate_limit: false,
        },
        GatewayError::Preflight(err) => GatewayErrorBanner {
            tone: ErrorBannerTone::Warning,
            title: "Запрос не отправлен",
            body: err.user_message_ru(),
            primary_label: None,
            primary_action: None,
            link_label: None,
            link_url: None,
            is_rate_limit: false,
        },
        GatewayError::RateLimited {
            retry_after_secs,
            code,
            ..
        } => {
            let kind = RateLimitKind::from_error_code(code.as_deref());
            let (title, lead, allow_eco) = match kind {
                RateLimitKind::Rpm => (
                    "Слишком частые запросы (429)",
                    "Сработал минутный лимит запросов.",
                    false,
                ),
                RateLimitKind::FiveHourBudget => (
                    "5-часовой лимит исчерпан (429)",
                    "Можно дождаться сброса окна или использовать локальный список файлов.",
                    false,
                ),
                RateLimitKind::WeeklyBudget => (
                    "Недельный лимит исчерпан (429)",
                    "Он обновится в понедельник (00:00 UTC); локальный список файлов работает.",
                    false,
                ),
                RateLimitKind::GlobalDaily => (
                    "Дневной лимит шлюза (429)",
                    "Общий дневной лимит бесплатного шлюза временно исчерпан.",
                    false,
                ),
                RateLimitKind::DailyKey => (
                    "Дневной лимит ключа (429)",
                    "Дневной лимит для этого ключа исчерпан.",
                    false,
                ),
                RateLimitKind::UpstreamTemporary => (
                    "Модель перегружена (429)",
                    "Это не ваш лимит — временная нагрузка на стороне модели.",
                    true,
                ),
                RateLimitKind::Unknown => (
                    "Лимит запросов исчерпан (429)",
                    "Подождите немного и попробуйте снова.",
                    false,
                ),
            };
            let wait = retry_after_secs
                .map(|secs| format!(" Повторите через {secs} с."))
                .unwrap_or_default();
            GatewayErrorBanner {
                tone: ErrorBannerTone::Warning,
                title,
                body: format!("{lead}{wait}"),
                primary_label: allow_eco.then_some("Переключиться в Эконом"),
                primary_action: allow_eco.then_some(ErrorBannerAction::SwitchToEco),
                link_label: None,
                link_url: None,
                is_rate_limit: true,
            }
        }
        GatewayError::Upstream(404, message) => GatewayErrorBanner {
            tone: ErrorBannerTone::Warning,
            title: "Модель не найдена (404)",
            body: format!(
                "Список доступных моделей мог измениться ({message}). Мы обновили список — выберите модель и повторите."
            ),
            primary_label: Some("Выбрать доступную модель"),
            primary_action: Some(ErrorBannerAction::SwitchToDeepSeek),
            link_label: None,
            link_url: None,
            is_rate_limit: false,
        },
        GatewayError::Upstream(503, message) => GatewayErrorBanner {
            tone: ErrorBannerTone::Warning,
            title: "Сервис временно недоступен (503)",
            body: format!(
                "Модель или шлюз временно не принимают запросы ({message}). Подождите немного или выберите другую модель."
            ),
            primary_label: Some("Выбрать доступную модель"),
            primary_action: Some(ErrorBannerAction::SwitchToDeepSeek),
            link_label: None,
            link_url: None,
            is_rate_limit: false,
        },
        GatewayError::Upstream(504, message) => GatewayErrorBanner {
            tone: ErrorBannerTone::Warning,
            title: "Модель не успела ответить (504)",
            body: format!(
                "Время ожидания ответа на стороне сервера истекло ({message}). Повторите запрос или сократите задачу."
            ),
            primary_label: Some("Повторить"),
            primary_action: Some(ErrorBannerAction::RetryLast),
            link_label: None,
            link_url: None,
            is_rate_limit: false,
        },
        other @ GatewayError::Network(_) => GatewayErrorBanner {
            tone: ErrorBannerTone::Danger,
            title: "Не удалось выполнить запрос",
            body: format_gateway_error(other, clean_bot),
            primary_label: Some("Повторить"),
            primary_action: Some(ErrorBannerAction::RetryLast),
            link_label: None,
            link_url: None,
            is_rate_limit: false,
        },
        other => GatewayErrorBanner {
            tone: ErrorBannerTone::Danger,
            title: "Не удалось выполнить запрос",
            body: format_gateway_error(other, clean_bot),
            primary_label: None,
            primary_action: None,
            link_label: None,
            link_url: None,
            is_rate_limit: false,
        },
    }
}

pub fn format_gateway_error(err: &GatewayError, bot_url: Option<&str>) -> String {
    match service_code_from_gateway_error(err) {
        ServiceCode::HtmlInsteadOfApi => {
            return "Вместо API получена веб-страница. Проверьте адрес шлюза или прокси и попробуйте позже."
                .to_owned();
        }
        ServiceCode::QueueFull => {
            let wait = match err {
                GatewayError::RateLimited {
                    retry_after_secs: Some(secs),
                    ..
                } => format!(" Повторите через {secs} с."),
                _ => String::new(),
            };
            return format!(
                "Очередь шлюза заполнена. Сервер временно перегружен и не принял запрос.{wait}"
            );
        }
        ServiceCode::Paused => {
            return "Сервис на паузе. Повторите попытку позже — менять ключ не нужно.".to_owned();
        }
        ServiceCode::ClientNotAllowed => {
            return "Клиент не разрешён. Обновите приложение — это не ошибка ключа.".to_owned();
        }
        ServiceCode::InvalidPrompt => {
            return "Некорректный запрос: сервер не смог обработать текст или вложения.".to_owned();
        }
        ServiceCode::ContextTooLong => {
            return "Слишком большой контекст: начните новый чат или отключите лишние источники."
                .to_owned();
        }
        ServiceCode::Other => {}
    }
    match err {
        GatewayError::Unauthorized => match bot_url {
            Some(url) => format!(
                "Ключ не подошёл или был отозван. Проверьте hub_sk_… или получите новый у бота: {url}"
            ),
            None => "Ключ не подошёл или не указан. Проверьте API-ключ для выбранного сервера."
                .to_owned(),
        },
        GatewayError::PaymentRequired(message) => {
            format!("Требуется оплата или пополнение баланса на сервере (402): {message}")
        }
        GatewayError::Forbidden { code, message, .. } => match code.as_deref() {
            Some("owner_blocked") => format!("Аккаунт заблокирован на шлюзе (403): {message}"),
            Some("model_not_allowed") => {
                format!("Этому ключу не разрешена выбранная модель (403): {message}")
            }
            _ => format!("Доступ запрещён (403): {message}"),
        },
        GatewayError::TierRequired(message) => {
            format!("Для этого ключа модель или режим недоступны: {message}")
        }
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
            ..
        } => {
            let kind = RateLimitKind::from_error_code(code.as_deref());
            let wait = retry_after_secs
                .map(|secs| format!(" Повторите через {secs} с."))
                .unwrap_or_else(|| " Подождите немного и повторите.".to_owned());
            match kind {
                RateLimitKind::Rpm => {
                    format!("Слишком частые запросы за минуту.{wait}")
                }
                RateLimitKind::FiveHourBudget => {
                    format!("5-часовой лимит исчерпан. Дождитесь сброса окна или используйте локальный список файлов.{wait}")
                }
                RateLimitKind::WeeklyBudget => {
                    format!("Недельный лимит исчерпан. Он обновится в понедельник (00:00 UTC); локальный список файлов продолжает работать.{wait}")
                }
                RateLimitKind::GlobalDaily => {
                    format!("Общий дневной лимит бесплатного шлюза временно исчерпан.{wait}")
                }
                RateLimitKind::DailyKey => {
                    format!("Дневной лимит для этого ключа исчерпан.{wait}")
                }
                RateLimitKind::UpstreamTemporary => {
                    format!("Модель временно перегружена. Это не ваш лимит — попробуйте чуть позже.{wait}")
                }
                RateLimitKind::Unknown => format!("Лимит запросов исчерпан.{wait}"),
            }
        }
        GatewayError::Upstream(404, message) => {
            format!("Модель не найдена (404) — возможно, список моделей обновился: {message}")
        }
        GatewayError::Upstream(503, message) => {
            format!("Сервис или модель временно недоступны (503). Повторите позже: {message}")
        }
        GatewayError::Upstream(504, message) => {
            format!("Модель не успела ответить вовремя (504). Повторите запрос: {message}")
        }
        GatewayError::Upstream(code, message) => {
            format!("Ошибка сервиса ({code}): {message}")
        }
        GatewayError::Network(message) => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("unrecognized_stream_format")
                || lower.contains("stream ended unexpectedly")
            {
                "Сервер оборвал ответ или прислал пустой/неожиданный формат. Нажмите «Повторить»."
                    .to_owned()
            } else if lower.contains("dns") || lower.contains("resolve") || lower.contains("lookup") {
                "Нет связи с сервером: не удалось найти адрес. Проверьте интернет или VPN."
                    .to_owned()
            } else if lower.contains("timeout") || lower.contains("timed out") || lower.contains("время") {
                "Сервер не ответил вовремя. Проверьте интернет или повторите через минуту."
                    .to_owned()
            } else {
                format!("Нет связи с сервером. Проверьте интернет или VPN. ({message})")
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct KeyringLookupResult {
    pub secret: Option<hubneuro_core::SecretString>,
    pub outcome: KeyringOutcome,
    pub elapsed_ms: u64,
    pub worker_busy: bool,
}

impl KeyringLookupResult {
    pub fn status_message_ru(&self) -> Option<&'static str> {
        match self.outcome {
            KeyringOutcome::Timeout | KeyringOutcome::Busy => {
                Some("Системное хранилище временно недоступно. Ключ можно ввести вручную.")
            }
            _ => None,
        }
    }
}

pub fn load_initial_config_with_diag() -> (AppConfig, KeyringLookupResult) {
    let mut config = AppConfig::load().unwrap_or_else(|_| AppConfig::default());
    let endpoint = config.api_base_url.clone();
    let result = lookup_keyring_with_timeout(&endpoint, std::time::Duration::from_millis(1500));
    if let Some(secret) = result.secret.clone() {
        config.api_key = secret;
    }
    (config, result)
}

#[allow(dead_code)]
pub fn load_initial_config() -> AppConfig {
    load_initial_config_with_diag().0
}

pub fn lookup_keyring_with_timeout(
    endpoint: &str,
    timeout: std::time::Duration,
) -> KeyringLookupResult {
    use std::sync::atomic::{AtomicBool, Ordering};

    static IN_FLIGHT: AtomicBool = AtomicBool::new(false);
    struct InFlightGuard(&'static AtomicBool);
    impl Drop for InFlightGuard {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    let started = Instant::now();
    let finish = |secret: Option<hubneuro_core::SecretString>,
                  outcome: KeyringOutcome,
                  worker_busy: bool| {
        KeyringLookupResult {
            secret,
            outcome,
            elapsed_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
            worker_busy,
        }
    };

    if IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return finish(None, KeyringOutcome::Busy, true);
    }
    let endpoint = endpoint.to_owned();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let spawned = std::thread::Builder::new()
        .name("hubneuro-keyring-init".to_owned())
        .spawn(move || {
            let _guard = InFlightGuard(&IN_FLIGHT);
            let result = KeyringWithFallback::default_store().map(|store| {
                get_api_key_for_endpoint(&store, &endpoint)
            });
            let _ = tx.send(result);
        });
    if spawned.is_err() {
        IN_FLIGHT.store(false, Ordering::Release);
        return finish(None, KeyringOutcome::SpawnFailed, false);
    }
    match rx.recv_timeout(timeout) {
        Ok(Some(Ok(Some(secret)))) if !secret.is_empty() => {
            finish(Some(secret), KeyringOutcome::Ok, false)
        }
        Ok(Some(Ok(_))) | Ok(None) => finish(None, KeyringOutcome::Empty, false),
        Ok(Some(Err(_))) => finish(None, KeyringOutcome::Error, false),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            finish(None, KeyringOutcome::Timeout, true)
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            finish(None, KeyringOutcome::WorkerExited, false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_tokens_and_russian_plurals() {
        assert_eq!(format_compact_tokens(0), "0");
        assert_eq!(format_compact_tokens(850), "850");
        assert_eq!(format_compact_tokens(1_200), "1.2k");
        assert_eq!(format_compact_tokens(20_000), "20k");
        assert_eq!(ru_plural(1, "чат", "чата", "чатов"), "чат");
        assert_eq!(ru_plural(3, "чат", "чата", "чатов"), "чата");
        assert_eq!(ru_plural(5, "чат", "чата", "чатов"), "чатов");
        assert_eq!(ru_plural(12, "чат", "чата", "чатов"), "чатов");
    }

    #[test]
    fn gateway_network_errors_are_beginner_friendly() {
        let dns = format_gateway_error(
            &GatewayError::Network("failed to lookup address".to_owned()),
            None,
        );
        assert!(dns.contains("VPN"));
        let timeout = format_gateway_error(
            &GatewayError::Network("request timed out".to_owned()),
            None,
        );
        assert!(timeout.contains("вовремя"));
    }

    #[test]
    fn rate_limit_messages_distinguish_windows_and_temporary_limits() {
        let make = |code: &str, secs: Option<u64>| {
            format_gateway_error(
                &GatewayError::RateLimited {
                    retry_after_secs: secs,
                    code: Some(code.to_owned()),
                    message: String::new(),
                    quota_headers: None,
                },
                None,
            )
        };
        assert!(make("rpm", Some(15)).contains("15 с"));
        assert!(make("five_hour_budget", None).contains("5-часовой"));
        assert!(make("weekly_budget", None).contains("Недельный"));
        assert!(make("global_daily_tokens", None).contains("Общий дневной"));
        assert!(make("daily_requests", None).contains("Дневной лимит для этого ключа"));
        assert!(make("upstream_rate_limited", Some(5)).contains("не ваш лимит"));
    }

    #[test]
    fn maps_web_fetch_tool_label_ru() {
        assert_eq!(
            tool_action_label("web_fetch", ToolKind::Read),
            "Загрузка веб-страницы"
        );
    }

    #[test]
    fn error_banners_cover_401_403_and_429_actions() {
        let bot = Some("https://t.me/example_bot");
        let site = Some("https://example.invalid/");

        let b401 = build_gateway_error_banner(&GatewayError::Unauthorized, bot, site);
        assert_eq!(b401.tone, ErrorBannerTone::Danger);
        assert_eq!(b401.primary_action, Some(ErrorBannerAction::UpdateKey));
        assert_eq!(b401.link_url.as_deref(), bot);
        assert!(b401.title.contains("401"));

        let b401_custom = build_gateway_error_banner(&GatewayError::Unauthorized, None, None);
        assert_eq!(b401_custom.primary_action, Some(ErrorBannerAction::UpdateKey));
        assert_eq!(b401_custom.link_url, None);

        let b402 = build_gateway_error_banner(
            &GatewayError::PaymentRequired("insufficient_quota".to_owned()),
            bot,
            site,
        );
        assert!(b402.title.contains("402"));
        assert_eq!(b402.primary_action, None);

        let b_blocked = build_gateway_error_banner(
            &GatewayError::Forbidden {
                code: Some("owner_blocked".to_owned()),
                message: "blocked".to_owned(),
                quota_headers: None,
            },
            bot,
            site,
        );
        assert_eq!(b_blocked.tone, ErrorBannerTone::Danger);
        assert_eq!(b_blocked.primary_action, None);
        assert!(b_blocked.body.contains("заблокирован"));

        let b_not_allowed = build_gateway_error_banner(
            &GatewayError::Forbidden {
                code: Some("model_not_allowed".to_owned()),
                message: "restricted".to_owned(),
                quota_headers: None,
            },
            bot,
            site,
        );
        assert_eq!(b_not_allowed.primary_action, None);
        assert!(b_not_allowed.title.contains("недоступна ключу"));

        let b403 = build_gateway_error_banner(
            &GatewayError::TierRequired("requires level 2".to_owned()),
            bot,
            site,
        );
        assert_eq!(b403.tone, ErrorBannerTone::Warning);
        assert_eq!(b403.primary_action, Some(ErrorBannerAction::SwitchToDeepSeek));
        assert!(!b403.body.contains("GLM 5.3"));
        assert_eq!(b403.link_url.as_deref(), Some("https://example.invalid/#tiers"));

        let b429 = build_gateway_error_banner(
            &GatewayError::RateLimited {
                retry_after_secs: Some(30),
                code: Some("five_hour_budget".to_owned()),
                message: "limit".to_owned(),
                quota_headers: None,
            },
            bot,
            site,
        );
        assert!(b429.is_rate_limit);
        assert_eq!(b429.primary_action, None);
        assert!(b429.title.contains("5-часовой"));
        assert!(b429.body.contains("30 с"));

        let b429_up = build_gateway_error_banner(
            &GatewayError::RateLimited {
                retry_after_secs: Some(5),
                code: Some("upstream_rate_limited".to_owned()),
                message: "busy".to_owned(),
                quota_headers: None,
            },
            bot,
            site,
        );
        assert_eq!(b429_up.primary_action, Some(ErrorBannerAction::SwitchToEco));

        let b404 = build_gateway_error_banner(
            &GatewayError::Upstream(404, "model_not_found".to_owned()),
            bot,
            site,
        );
        assert!(b404.title.contains("404"));
        let b503 = build_gateway_error_banner(
            &GatewayError::Upstream(503, "down".to_owned()),
            bot,
            site,
        );
        assert!(b503.title.contains("503"));
        let b504 = build_gateway_error_banner(
            &GatewayError::Upstream(504, "timeout".to_owned()),
            bot,
            site,
        );
        assert!(b504.title.contains("504"));

        let b_net = build_gateway_error_banner(
            &GatewayError::Network("request timed out".to_owned()),
            bot,
            site,
        );
        assert!(!b_net.is_rate_limit);
        assert_eq!(b_net.primary_action, Some(ErrorBannerAction::RetryLast));
        assert!(b_net.body.contains("вовремя"));

        let b_stream = build_gateway_error_banner(
            &GatewayError::Network(
                "stream ended unexpectedly: unrecognized_stream_format".to_owned(),
            ),
            bot,
            site,
        );
        assert!(b_stream.body.contains("оборвал ответ"));
        assert!(!b_stream.body.contains("VPN"));
        assert_eq!(b_stream.primary_action, Some(ErrorBannerAction::RetryLast));
    }

    #[test]
    fn service_code_banners_are_distinct_and_do_not_blame_key_for_client_block() {
        let html_err = GatewayError::Upstream(200, "html_instead_of_api".to_owned());
        assert_eq!(
            build_gateway_error_banner(&html_err, None, None).title,
            "Вместо API получена веб-страница"
        );
        let queue_err = GatewayError::RateLimited {
            retry_after_secs: Some(12),
            code: Some("gateway_queue_full".to_owned()),
            message: "gateway_queue_full".to_owned(),
            quota_headers: None,
        };
        let queue_banner = build_gateway_error_banner(&queue_err, None, None);
        assert_eq!(queue_banner.title, "Очередь шлюза заполнена");
        assert!(queue_banner.body.contains("12 с."));

        let paused_err = GatewayError::Forbidden {
            code: Some("service_paused".to_owned()),
            message: "service_paused".to_owned(),
            quota_headers: None,
        };
        assert_eq!(
            build_gateway_error_banner(&paused_err, None, None).title,
            "Сервис на паузе"
        );

        let client_err = GatewayError::Forbidden {
            code: Some("client_not_allowed".to_owned()),
            message: "client_not_allowed".to_owned(),
            quota_headers: None,
        };
        let client_banner = build_gateway_error_banner(&client_err, None, None);
        assert_eq!(client_banner.title, "Клиент не разрешён");
        assert!(!client_banner.body.contains("неверный ключ"));
        assert!(client_banner.body.contains("не ошибка ключа"));

        let prompt_err = GatewayError::Upstream(400, "invalid_prompt".to_owned());
        assert_eq!(
            build_gateway_error_banner(&prompt_err, None, None).title,
            "Некорректный запрос"
        );

        let ctx_err = GatewayError::Upstream(400, "context_length_exceeded".to_owned());
        assert_eq!(
            build_gateway_error_banner(&ctx_err, None, None).title,
            "Слишком большой контекст"
        );
    }

    #[test]
    fn keyboard_shortcuts_and_min_window_ergonomics() {
        assert_eq!(
            match_app_shortcut("escape", false, false, false, false),
            Some(AppShortcut::StopGeneration)
        );
        assert_eq!(
            match_app_shortcut("n", true, false, false, false),
            Some(AppShortcut::NewChat)
        );
        assert_eq!(
            match_app_shortcut("N", false, true, false, false),
            Some(AppShortcut::NewChat)
        );
        assert_eq!(
            match_app_shortcut("т", true, false, false, false),
            Some(AppShortcut::NewChat)
        );
        assert_eq!(
            match_app_shortcut("b", true, false, false, false),
            Some(AppShortcut::ToggleSidebar)
        );
        assert_eq!(
            match_app_shortcut("и", false, true, false, false),
            Some(AppShortcut::ToggleSidebar)
        );
        assert_eq!(
            match_app_shortcut("o", true, false, false, false),
            Some(AppShortcut::OpenFolder)
        );
        assert_eq!(
            match_app_shortcut("щ", true, false, false, false),
            Some(AppShortcut::OpenFolder)
        );

        // Plain typing and conflicting Shift/Alt combos must not trigger shortcuts.
        assert_eq!(match_app_shortcut("n", false, false, false, false), None);
        assert_eq!(match_app_shortcut("т", false, false, false, false), None);
        assert_eq!(match_app_shortcut("n", true, false, true, false), None);
        assert_eq!(match_app_shortcut("o", true, false, false, true), None);
        assert_eq!(match_app_shortcut("escape", true, false, false, false), None);

        const {
            assert!(MIN_WINDOW_WIDTH >= 800.0 && MIN_WINDOW_WIDTH <= 1024.0);
            assert!(MIN_WINDOW_HEIGHT >= 520.0 && MIN_WINDOW_HEIGHT <= 720.0);
        }
    }

    #[test]
    fn selects_default_model_per_endpoint() {
        let custom_models = vec!["gpt-4o-mini".to_owned(), "claude-sonnet".to_owned()];
        let hub_models = vec!["glm".to_owned(), "deepseek".to_owned()];

        assert_eq!(
            select_default_model_for_endpoint("deepseek", &custom_models, false),
            "gpt-4o-mini"
        );
        assert_eq!(
            select_default_model_for_endpoint("claude-sonnet", &custom_models, false),
            "claude-sonnet"
        );
        assert_eq!(
            select_default_model_for_endpoint("", &hub_models, true),
            "deepseek"
        );
        assert_eq!(
            select_default_model_for_endpoint("glm", &hub_models, true),
            "glm"
        );
        assert_eq!(select_default_model_for_endpoint("", &[], true), "deepseek");
        assert_eq!(select_default_model_for_endpoint("", &[], false), "");
        assert_eq!(
            select_default_model_for_endpoint("local-qwen", &[], false),
            "local-qwen"
        );
    }

    #[test]
    fn escape_layering_closes_modal_then_denies_approval_then_stops_turn() {
        assert_eq!(resolve_escape_action(true, true, true), EscapeAction::CloseModal);
        assert_eq!(resolve_escape_action(true, false, false), EscapeAction::CloseModal);
        assert_eq!(resolve_escape_action(false, true, true), EscapeAction::DenyApproval);
        assert_eq!(resolve_escape_action(false, false, true), EscapeAction::StopGeneration);
        assert_eq!(resolve_escape_action(false, false, false), EscapeAction::None);
    }
}
