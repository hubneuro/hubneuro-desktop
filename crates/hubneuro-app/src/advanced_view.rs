//! Pure helpers and dark GPUI renderer for the «Расширенные» (P2) panel.

use std::path::PathBuf;
use std::rc::Rc;

use gpui::{
    InteractiveElement, IntoElement, ParentElement, SharedString, StatefulInteractiveElement,
    Styled, div, prelude::*, px,
};
use gpui_component::{
    Disableable as _, Icon, StyledExt as _, button::Button, button::ButtonVariants as _, h_flex,
    input::Input, input::InputState, v_flex,
};
use gpui_kit_assets::IconName;
use hubneuro_core::{
    CheckStatus, ConsentStatus, ContextInventorySummary, DoctorReport, ExternalCapabilities,
    GatewayMode, MANIFEST_SCHEMA_VERSION, MediaEndpointProfile, MediaKind, ProfileMode,
    RuntimeManifest, RuntimeProtocol, SetupPlan, is_valid_runtime_id, validate_media_profile_url,
};

use crate::memory_view::{UiAction, UiValueAction};
use crate::theme;

/// Sub-tabs inside the P2 «Расширенные» screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AdvancedTab {
    #[default]
    Runtimes,
    Diagnostics,
    MediaByok,
}

impl AdvancedTab {
    pub const ALL: [Self; 3] = [Self::Runtimes, Self::Diagnostics, Self::MediaByok];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Runtimes => "runtimes",
            Self::Diagnostics => "diagnostics",
            Self::MediaByok => "media-byok",
        }
    }

    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Runtimes => "Движки",
            Self::Diagnostics => "Диагностика",
            Self::MediaByok => "Медиа-серверы (BYOK)",
        }
    }

    pub const fn icon(self) -> IconName {
        match self {
            Self::Runtimes => IconName::Cpu,
            Self::Diagnostics => IconName::Activity,
            Self::MediaByok => IconName::Image,
        }
    }
}

/// Ordered protocol options shown in the external runtime registration form.
pub const RUNTIME_PROTOCOLS: [RuntimeProtocol; 3] = [
    RuntimeProtocol::AcpStdio,
    RuntimeProtocol::JsonRpcStdio,
    RuntimeProtocol::NdjsonOneShot,
];

/// Ordered profile isolation modes shown in the registration form.
pub const PROFILE_MODES: [ProfileMode; 2] = [ProfileMode::Isolated, ProfileMode::SystemOptIn];

/// Ordered proxy modes shown in the registration form.
pub const GATEWAY_MODES: [GatewayMode; 2] = [GatewayMode::LocalProxy, GatewayMode::Disabled];

/// Supported BYOK media modalities.
pub const BYOK_MODALITIES: [MediaKind; 3] =
    [MediaKind::Image, MediaKind::Speech, MediaKind::Video];

/// Loaded external runtime manifest paired with its latest consent verification state.
#[derive(Debug, Clone)]
pub struct AdvancedRuntimeItem {
    pub path: PathBuf,
    pub manifest: Option<RuntimeManifest>,
    pub load_error: Option<String>,
    pub consent_status: Option<ConsentStatus>,
    pub consent_error: Option<String>,
    pub exe_sha256: Option<String>,
    pub manifest_sha256: Option<String>,
}

/// UI state for the P2 «Расширенные» panel.
#[derive(Debug, Clone, Default)]
pub struct AdvancedState {
    pub tab: AdvancedTab,
    pub runtimes_dir: Option<PathBuf>,
    pub runtimes: Vec<AdvancedRuntimeItem>,
    pub active_runtime_id: Option<String>,
    pub active_runtime_name: Option<String>,
    pub consent_pending_id: Option<String>,
    pub consent_ack: bool,
    pub form_protocol: RuntimeProtocol,
    pub form_profile: ProfileMode,
    pub form_gateway: GatewayMode,
    pub doctor_report: Option<DoctorReport>,
    pub doctor_running: bool,
    pub probe_target_origin: Option<String>,
    pub probe_target_url: Option<String>,
    pub network_probe_running: bool,
    pub network_probe_checks: Vec<hubneuro_core::DoctorCheck>,
    pub setup_plan_preview: Option<SetupPlan>,
    pub setup_plan_busy: bool,
    pub media_profiles: Vec<MediaEndpointProfile>,
    pub media_profiles_path: Option<PathBuf>,
    pub byok_modalities: Vec<MediaKind>,
    pub context_summary: Option<ContextInventorySummary>,
    pub status: Option<(String, bool)>,
}

impl AdvancedState {
    pub fn new() -> Self {
        Self {
            byok_modalities: vec![MediaKind::Image],
            ..Self::default()
        }
    }

    /// Resets any active external runtime selection and pending consent barrier.
    pub fn reset_to_native(&mut self) {
        self.active_runtime_id = None;
        self.active_runtime_name = None;
        self.consent_pending_id = None;
        self.consent_ack = false;
    }

    /// Toggles a BYOK modality while keeping the selection order deterministic.
    pub fn toggle_modality(&mut self, kind: MediaKind) {
        if let Some(pos) = self.byok_modalities.iter().position(|item| *item == kind) {
            self.byok_modalities.remove(pos);
        } else {
            self.byok_modalities.push(kind);
        }
    }
}

/// Returns `true` only when the P2 «Расширенные» entry may appear in the sidebar.
pub const fn should_show_advanced_nav(advanced_mode: bool) -> bool {
    advanced_mode
}

/// Returns the non-dismissible warning text shown when an external runtime is active.
pub fn external_session_banner(active_runtime_name: Option<&str>) -> Option<String> {
    let trimmed = active_runtime_name?.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(format!(
        "Внешний движок ({trimmed}) · Защита HubNeuro ограничена"
    ))
}

/// Returns `(badge_label, detail_text)` in Russian for a runtime consent status.
pub fn format_consent_status_ru(status: &ConsentStatus) -> (&'static str, String) {
    match status {
        ConsentStatus::Valid { exe_sha256, .. } => (
            "Согласие активно",
            format!("SHA-256: {}", short_sha256(exe_sha256)),
        ),
        ConsentStatus::Missing { exe_sha256, .. } => (
            "Нужно согласие",
            format!("SHA-256: {}", short_sha256(exe_sha256)),
        ),
        ConsentStatus::ExecutableChanged { exe_sha256, .. } => (
            "Файл изменился",
            format!(
                "Новый SHA-256: {} — требуется повторное согласие",
                short_sha256(exe_sha256)
            ),
        ),
        ConsentStatus::ManifestChanged {
            manifest_sha256, ..
        } => (
            "Манифест изменился",
            format!(
                "Новый хэш манифеста: {} — требуется повторное согласие",
                short_sha256(manifest_sha256)
            ),
        ),
    }
}

/// Returns the clean protocol-oriented Russian label for an external runtime protocol.
pub const fn format_protocol_ru(protocol: RuntimeProtocol) -> &'static str {
    match protocol {
        RuntimeProtocol::AcpStdio => "Внешний движок (ACP stdio)",
        RuntimeProtocol::JsonRpcStdio => "Внешний движок (JSON-RPC stdio)",
        RuntimeProtocol::NdjsonOneShot => "Внешний движок (NDJSON one-shot)",
    }
}

/// Short chip label used inside the protocol selector.
pub const fn format_protocol_short_ru(protocol: RuntimeProtocol) -> &'static str {
    match protocol {
        RuntimeProtocol::AcpStdio => "ACP stdio",
        RuntimeProtocol::JsonRpcStdio => "JSON-RPC stdio",
        RuntimeProtocol::NdjsonOneShot => "NDJSON one-shot",
    }
}

/// Short Russian label for a runtime isolation profile.
pub const fn format_profile_ru(profile: ProfileMode) -> &'static str {
    match profile {
        ProfileMode::Isolated => "Изолированный",
        ProfileMode::SystemOptIn => "Системный",
    }
}

/// Short Russian label for local proxy usage.
pub const fn format_gateway_ru(gateway: GatewayMode) -> &'static str {
    match gateway {
        GatewayMode::LocalProxy => "Локальный прокси",
        GatewayMode::Disabled => "Без прокси",
    }
}

/// Extracts strictly `scheme://host[:port]` without path, query, fragment,
/// or embedded credentials for safe UI display before a network probe.
pub fn display_probe_origin(base_url: &str) -> Option<String> {
    let trimmed = base_url.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let (v6, tail) = after_open.split_once(']')?;
        if !tail.is_empty() && !tail.starts_with(':') {
            return None;
        }
        format!("[{v6}]")
    } else {
        authority.split(':').next()?.to_owned()
    };
    let host_lower = host.to_ascii_lowercase();
    let is_loopback = matches!(host_lower.as_str(), "localhost" | "127.0.0.1" | "[::1]");
    if scheme_lower != "https" && !(scheme_lower == "http" && is_loopback) {
        return None;
    }
    Some(format!("{scheme_lower}://{authority}"))
}

/// Clear Russian next-step guidance for diagnostic codes (`Phase 13E`).
pub fn doctor_next_step_hint_ru(code: &str) -> Option<&'static str> {
    match code {
        "acl_unavailable" => Some(
            "Автоматическая проверка прав папки недоступна в безопасном режиме. При ошибке записи проверьте права вручную или выберите другую папку.",
        ),
        "html_instead_of_json" => Some(
            "Вместо API вернулась веб-страница (часто прокси, авторизация в Wi-Fi или неверный адрес). Проверьте адрес шлюза, VPN и настройки прокси.",
        ),
        "tls_untrusted" => Some(
            "Сертификат сервера не прошёл проверку. Проверьте дату/время системы, корпоративный прокси или корневые сертификаты.",
        ),
        "proxy_auth_required" => Some(
            "Прокси требует авторизацию (HTTP 407). Проверьте системные настройки прокси или отключите его для адреса шлюза.",
        ),
        "api_reachable_auth_required" => Some(
            "Шлюз доступен и отвечает на запросы, но требуется рабочий API-ключ. Проверьте ключ в Настройках.",
        ),
        "invalid_json" => Some(
            "Сервер ответил некорректным JSON. Убедитесь, что указан OpenAI-совместимый адрес шлюза без лишнего префикса или страницы входа.",
        ),
        _ => None,
    }
}

/// Russian badge label for a `DoctorCheck` status.
pub const fn format_check_status_ru(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Pass => "OK",
        CheckStatus::Warn => "Внимание",
        CheckStatus::Fail => "Ошибка",
        CheckStatus::Skipped => "Пропущено",
    }
}

/// Returns a short lowercase prefix of a SHA-256 hex digest.
pub fn short_sha256(digest: &str) -> &str {
    let end = digest.len().min(12);
    digest.get(..end).unwrap_or(digest)
}

/// Splits CLI arguments preserving single/double quoted segments without
/// treating backslashes as escapes (so Windows paths stay intact).
pub fn parse_runtime_args(raw: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;

    for ch in raw.chars() {
        match quote {
            Some(active) if ch == active => {
                quote = None;
            }
            Some(_) => {
                current.push(ch);
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch.is_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            None => {
                current.push(ch);
                in_token = true;
            }
        }
    }

    if quote.is_some() {
        return Err("В аргументах осталась незакрытая кавычка.".to_owned());
    }
    if in_token {
        args.push(current);
    }
    Ok(args)
}

/// Validates external runtime form inputs and builds a strict `RuntimeManifest`.
pub fn validate_manifest_form(
    id: &str,
    display_name: &str,
    executable: &str,
    args_raw: &str,
    protocol: RuntimeProtocol,
    profile: ProfileMode,
    gateway: GatewayMode,
) -> Result<RuntimeManifest, String> {
    let clean_id = id.trim();
    if !is_valid_runtime_id(clean_id) {
        return Err("ID должен содержать только a-z, 0-9, _ или - (от 1 до 64 символов).".to_owned());
    }
    let clean_name = display_name.trim();
    if clean_name.is_empty() {
        return Err("Укажите название внешнего движка.".to_owned());
    }
    let clean_exe = executable.trim();
    if clean_exe.is_empty() {
        return Err("Укажите абсолютный путь к исполняемому файлу.".to_owned());
    }
    let exe_path = PathBuf::from(clean_exe);
    if !exe_path.is_absolute() {
        return Err("Путь к исполняемому файлу должен быть абсолютным.".to_owned());
    }
    let args = parse_runtime_args(args_raw)?;

    let manifest = RuntimeManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        id: clean_id.to_owned(),
        display_name: clean_name.to_owned(),
        executable: exe_path,
        args,
        protocol,
        profile,
        capabilities: ExternalCapabilities::default(),
        gateway,
    };
    manifest
        .validate_manifest(None)
        .map_err(|err| err.user_message_ru())?;
    Ok(manifest)
}

/// Validates BYOK media profile form inputs.
///
/// Enforces a strict HTTPS origin via `validate_media_profile_url` and checks
/// that all required fields are non-empty. Returns
/// `(clean_id, clean_display_name, canonical_origin, clean_model)`.
pub fn validate_byok_profile_form(
    id: &str,
    display_name: &str,
    base_url: &str,
    model: &str,
    api_key: &str,
) -> Result<(String, String, String, String), String> {
    let clean_id = id.trim();
    if !is_valid_runtime_id(clean_id) {
        return Err("ID профиля должен содержать только a-z, 0-9, _ или - (1..64).".to_owned());
    }
    let clean_name = display_name.trim();
    if clean_name.is_empty() || clean_name.chars().count() > 128 {
        return Err("Укажите название медиа-сервера (от 1 до 128 символов).".to_owned());
    }
    let (_parsed, origin) =
        validate_media_profile_url(base_url, false).map_err(|err| err.user_message_ru())?;
    let clean_model = model.trim();
    if clean_model.is_empty() || clean_model.chars().count() > 128 {
        return Err("Укажите модель для медиа-сервера (от 1 до 128 символов).".to_owned());
    }
    if api_key.trim().is_empty() {
        return Err("Укажите API-ключ для медиа-сервера.".to_owned());
    }
    Ok((
        clean_id.to_owned(),
        clean_name.to_owned(),
        origin,
        clean_model.to_owned(),
    ))
}

/// Input entities borrowed from `HubNeuroApp` to render the P2 panel forms.
pub struct AdvancedInputs<'a> {
    pub rt_id: &'a gpui::Entity<InputState>,
    pub rt_name: &'a gpui::Entity<InputState>,
    pub rt_exe: &'a gpui::Entity<InputState>,
    pub rt_args: &'a gpui::Entity<InputState>,
    pub byok_id: &'a gpui::Entity<InputState>,
    pub byok_name: &'a gpui::Entity<InputState>,
    pub byok_url: &'a gpui::Entity<InputState>,
    pub byok_model: &'a gpui::Entity<InputState>,
    pub byok_key: &'a gpui::Entity<InputState>,
}

/// Callbacks wired from `HubNeuroApp` into `render_advanced_view`.
pub struct AdvancedCallbacks {
    pub on_reopen_sidebar: UiAction,
    pub on_select_tab: UiValueAction<AdvancedTab>,
    pub on_select_builtin: UiAction,
    pub on_request_connect: UiValueAction<String>,
    pub on_toggle_consent_ack: UiAction,
    pub on_confirm_connect: UiValueAction<String>,
    pub on_cancel_consent: UiAction,
    pub on_revoke_consent: UiValueAction<String>,
    pub on_refresh_runtimes: UiAction,
    pub on_select_protocol: UiValueAction<RuntimeProtocol>,
    pub on_select_profile: UiValueAction<ProfileMode>,
    pub on_select_gateway: UiValueAction<GatewayMode>,
    pub on_save_manifest: UiAction,
    pub on_run_doctor: UiAction,
    pub on_probe_network: UiValueAction<String>,
    pub on_cancel_network_probe: UiAction,
    pub on_copy_doctor_json: UiAction,
    pub on_apply_setup_plan: UiAction,
    pub on_toggle_modality: UiValueAction<MediaKind>,
    pub on_save_byok: UiAction,
    pub on_delete_byok: UiValueAction<String>,
}

/// Renders the persistent, non-dismissible warning bar shown inside the chat
/// header whenever an external runtime is active.
pub fn render_external_session_banner(
    active_runtime_name: Option<&str>,
    on_switch_builtin: UiAction,
) -> Option<gpui::AnyElement> {
    let text = external_session_banner(active_runtime_name)?;
    Some(
        h_flex()
            .id("external-runtime-warning-banner")
            .w_full()
            .flex_none()
            .flex_wrap()
            .px(px(18.))
            .py(px(8.))
            .bg(theme::warning_soft())
            .border_b_1()
            .border_color(theme::warning())
            .items_center()
            .justify_between()
            .gap(px(10.))
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        Icon::new(IconName::CircleAlert)
                            .size(px(14.))
                            .text_color(theme::warning()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .font_semibold()
                            .text_color(theme::text_primary())
                            .child(SharedString::from(text)),
                    ),
            )
            .child(
                Button::new("external-banner-switch-native")
                    .outline()
                    .label("На встроенный")
                    .on_click(move |_, window, cx| on_switch_builtin(window, cx)),
            )
            .into_any_element(),
    )
}

/// Renders the full dark GPUI «Расширенные» (P2) panel.
pub fn render_advanced_view(
    sidebar_open: bool,
    state: &AdvancedState,
    inputs: AdvancedInputs<'_>,
    cb: AdvancedCallbacks,
) -> gpui::AnyElement {
    let AdvancedCallbacks {
        on_reopen_sidebar,
        on_select_tab,
        on_select_builtin,
        on_request_connect,
        on_toggle_consent_ack,
        on_confirm_connect,
        on_cancel_consent,
        on_revoke_consent,
        on_refresh_runtimes,
        on_select_protocol,
        on_select_profile,
        on_select_gateway,
        on_save_manifest,
        on_run_doctor,
        on_probe_network,
        on_cancel_network_probe,
        on_copy_doctor_json,
        on_apply_setup_plan,
        on_toggle_modality,
        on_save_byok,
        on_delete_byok,
    } = cb;
    let on_select_tab = Rc::new(on_select_tab);

    let header = h_flex()
        .w_full()
        .items_start()
        .justify_between()
        .gap(px(16.))
        .child(
            h_flex()
                .flex_1()
                .min_w_0()
                .items_start()
                .gap(px(10.))
                .when(!sidebar_open, |this| {
                    this.child(
                        div()
                            .id("advanced-reopen-sidebar")
                            .w(px(28.))
                            .h(px(28.))
                            .mt(px(2.))
                            .rounded(px(6.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .hover(|s| s.bg(theme::bg_hover()))
                            .on_click(move |_, window, cx| on_reopen_sidebar(window, cx))
                            .child(
                                Icon::new(IconName::PanelLeft)
                                    .size(px(15.))
                                    .text_color(theme::text_muted()),
                            ),
                    )
                })
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(4.))
                        .child(
                            h_flex()
                                .flex_wrap()
                                .items_center()
                                .gap(px(10.))
                                .child(
                                    div()
                                        .text_2xl()
                                        .font_semibold()
                                        .text_color(theme::text_primary())
                                        .child("Расширенные"),
                                )
                                .child(adv_badge(
                                    "Режим для опытных",
                                    theme::accent_soft(),
                                    theme::accent(),
                                    theme::accent_border(),
                                )),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(theme::text_muted())
                                .child("Внешние движки с явным согласием, диагностика окружения и собственные HTTPS медиа-серверы."),
                        ),
                ),
        );

    let mut tabs_bar = h_flex().w_full().flex_wrap().items_center().gap(px(8.));
    for tab in AdvancedTab::ALL {
        let active = state.tab == tab;
        let on_tab = Rc::clone(&on_select_tab);
        tabs_bar = tabs_bar.child(
            h_flex()
                .id(SharedString::from(format!("advanced-tab-{}", tab.id())))
                .px(px(12.))
                .py(px(7.))
                .rounded(px(9.))
                .items_center()
                .gap(px(7.))
                .cursor_pointer()
                .border_1()
                .when(active, |s| {
                    s.bg(theme::accent_soft())
                        .border_color(theme::accent_border())
                })
                .when(!active, |s| {
                    s.bg(theme::bg_surface())
                        .border_color(theme::border_subtle())
                        .hover(|h| h.bg(theme::bg_hover()))
                })
                .on_click(move |_, window, cx| on_tab(tab, window, cx))
                .child(Icon::new(tab.icon()).size(px(14.)).text_color(if active {
                    theme::accent()
                } else {
                    theme::text_muted()
                }))
                .child(
                    div()
                        .text_xs()
                        .font_semibold()
                        .text_color(if active {
                            theme::text_primary()
                        } else {
                            theme::text_muted()
                        })
                        .child(tab.label_ru()),
                ),
        );
    }

    let mut content = v_flex()
        .w_full()
        .max_w(px(940.))
        .gap(px(16.))
        .child(header)
        .child(tabs_bar);

    if let Some((message, is_error)) = state.status.as_ref() {
        content = content.child(
            div()
                .w_full()
                .px(px(12.))
                .py(px(9.))
                .rounded(px(10.))
                .bg(if *is_error {
                    theme::danger_soft()
                } else {
                    theme::bg_elevated()
                })
                .border_1()
                .border_color(if *is_error {
                    theme::danger()
                } else {
                    theme::border_subtle()
                })
                .text_xs()
                .text_color(if *is_error {
                    theme::danger()
                } else {
                    theme::text_primary()
                })
                .child(SharedString::from(message.clone())),
        );
    }

    let tab_body = match state.tab {
        AdvancedTab::Runtimes => render_runtimes_tab(
            state,
            inputs,
            RuntimesTabCallbacks {
                on_select_builtin,
                on_request_connect,
                on_toggle_consent_ack,
                on_confirm_connect,
                on_cancel_consent,
                on_revoke_consent,
                on_refresh_runtimes,
                on_select_protocol,
                on_select_profile,
                on_select_gateway,
                on_save_manifest,
            },
        ),
        AdvancedTab::Diagnostics => render_diagnostics_tab(
            state,
            DiagnosticsTabCallbacks {
                on_select_builtin,
                on_run_doctor,
                on_probe_network,
                on_cancel_network_probe,
                on_copy_doctor_json,
                on_apply_setup_plan,
            },
        ),
        AdvancedTab::MediaByok => render_media_byok_tab(
            state,
            inputs,
            MediaByokTabCallbacks {
                on_toggle_modality,
                on_save_byok,
                on_delete_byok,
            },
        ),
    };

    content = content.child(tab_body);

    div()
        .id("advanced-scroll")
        .flex_1()
        .w_full()
        .h_full()
        .min_w_0()
        .overflow_y_scroll()
        .bg(theme::bg_canvas())
        .p(px(28.))
        .child(content)
        .into_any_element()
}

struct RuntimesTabCallbacks {
    on_select_builtin: UiAction,
    on_request_connect: UiValueAction<String>,
    on_toggle_consent_ack: UiAction,
    on_confirm_connect: UiValueAction<String>,
    on_cancel_consent: UiAction,
    on_revoke_consent: UiValueAction<String>,
    on_refresh_runtimes: UiAction,
    on_select_protocol: UiValueAction<RuntimeProtocol>,
    on_select_profile: UiValueAction<ProfileMode>,
    on_select_gateway: UiValueAction<GatewayMode>,
    on_save_manifest: UiAction,
}

struct DiagnosticsTabCallbacks {
    on_select_builtin: UiAction,
    on_run_doctor: UiAction,
    on_probe_network: UiValueAction<String>,
    on_cancel_network_probe: UiAction,
    on_copy_doctor_json: UiAction,
    on_apply_setup_plan: UiAction,
}

struct MediaByokTabCallbacks {
    on_toggle_modality: UiValueAction<MediaKind>,
    on_save_byok: UiAction,
    on_delete_byok: UiValueAction<String>,
}

fn render_runtimes_tab(
    state: &AdvancedState,
    inputs: AdvancedInputs<'_>,
    cb: RuntimesTabCallbacks,
) -> gpui::AnyElement {
    let on_select_builtin = Rc::new(cb.on_select_builtin);
    let on_request_connect = Rc::new(cb.on_request_connect);
    let on_toggle_consent_ack = cb.on_toggle_consent_ack;
    let on_confirm_connect = cb.on_confirm_connect;
    let on_cancel_consent = cb.on_cancel_consent;
    let on_revoke_consent = Rc::new(cb.on_revoke_consent);
    let on_refresh = cb.on_refresh_runtimes;
    let on_select_protocol = Rc::new(cb.on_select_protocol);
    let on_select_profile = Rc::new(cb.on_select_profile);
    let on_select_gateway = Rc::new(cb.on_select_gateway);
    let on_save_manifest = cb.on_save_manifest;

    let builtin_active = state.active_runtime_id.is_none();
    let mut section = v_flex().w_full().gap(px(14.));

    // Built-in runtime card (recommended default).
    let select_builtin_cb = Rc::clone(&on_select_builtin);
    section = section.child(
        v_flex()
            .w_full()
            .p(px(16.))
            .gap(px(10.))
            .rounded(px(14.))
            .bg(theme::bg_surface())
            .border_1()
            .border_color(if builtin_active {
                theme::success()
            } else {
                theme::border_subtle()
            })
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(10.))
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(10.))
                            .child(
                                div()
                                    .w(px(34.))
                                    .h(px(34.))
                                    .rounded(px(9.))
                                    .bg(theme::success_soft())
                                    .border_1()
                                    .border_color(theme::success())
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(
                                        Icon::new(IconName::Shield)
                                            .size(px(17.))
                                            .text_color(theme::success()),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .gap(px(2.))
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_semibold()
                                            .text_color(theme::text_primary())
                                            .child("Встроенный движок (рекомендуется)"),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme::text_muted())
                                            .child("Работает внутри рабочей папки, поддерживает полный откат шагов и контроль лимитов."),
                                    ),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(8.))
                            .child(adv_badge(
                                "Полная защита HubNeuro",
                                theme::success_soft(),
                                theme::success(),
                                theme::success(),
                            ))
                            .child(
                                Button::new("adv-select-builtin")
                                    .outline()
                                    .label("Выбрать встроенный")
                                    .disabled(builtin_active)
                                    .on_click(move |_, window, cx| {
                                        select_builtin_cb(window, cx);
                                    }),
                            ),
                    ),
            ),
    );

    // Mandatory UX consent barrier when selecting/re-consenting an external runtime.
    if let Some(pending_id) = state.consent_pending_id.as_deref()
        && let Some(item) = state
            .runtimes
            .iter()
            .find(|r| r.manifest.as_ref().is_some_and(|m| m.id == pending_id))
        && let Some(manifest) = item.manifest.as_ref()
    {
        let exe_hash = item
            .exe_sha256
            .as_deref()
            .unwrap_or("не удалось вычислить SHA-256");
        let manifest_hash = item
            .manifest_sha256
            .as_deref()
            .map(short_sha256)
            .unwrap_or("—");
        let change_note = match item.consent_status.as_ref() {
            Some(ConsentStatus::ExecutableChanged { .. }) => {
                Some("Внимание: исполняемый файл изменился с прошлого подтверждения.")
            }
            Some(ConsentStatus::ManifestChanged { .. }) => {
                Some("Внимание: параметры манифеста изменились с прошлого подтверждения.")
            }
            _ => None,
        };
        let can_confirm = state.consent_ack && item.exe_sha256.is_some();
        let confirm_id = manifest.id.clone();

        section = section.child(
            v_flex()
                .id("adv-consent-barrier")
                .w_full()
                .p(px(18.))
                .gap(px(12.))
                .rounded(px(14.))
                .bg(theme::warning_soft())
                .border_1()
                .border_color(theme::warning())
                .child(
                    h_flex()
                        .items_center()
                        .gap(px(9.))
                        .child(
                            Icon::new(IconName::CircleAlert)
                                .size(px(18.))
                                .text_color(theme::warning()),
                        )
                        .child(
                            div()
                                .text_sm()
                                .font_semibold()
                                .text_color(theme::text_primary())
                                .child("Подтверждение подключения внешнего движка"),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_primary())
                        .child(SharedString::from(format!(
                            "Вы подключаете внешнюю программу «{}» ({}). HubNeuro не сможет гарантировать ограничение рабочей папкой, полный откат и точный контроль расходов.",
                            manifest.display_name, manifest.id
                        ))),
                )
                .when_some(change_note, |col, note| {
                    col.child(
                        div()
                            .px(px(10.))
                            .py(px(7.))
                            .rounded(px(8.))
                            .bg(theme::danger_soft())
                            .border_1()
                            .border_color(theme::danger())
                            .text_xs()
                            .font_medium()
                            .text_color(theme::danger())
                            .child(note),
                    )
                })
                .child(
                    v_flex()
                        .w_full()
                        .p(px(10.))
                        .gap(px(4.))
                        .rounded(px(8.))
                        .bg(theme::bg_code())
                        .border_1()
                        .border_color(theme::border_subtle())
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_muted())
                                .child(SharedString::from(format!(
                                    "Файл: {}",
                                    manifest.executable.display()
                                ))),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_primary())
                                .child(SharedString::from(format!("SHA-256: {exe_hash}"))),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_dim())
                                .child(SharedString::from(format!(
                                    "Хэш манифеста: {manifest_hash} · {} · {}",
                                    format_protocol_ru(manifest.protocol),
                                    format_profile_ru(manifest.profile)
                                ))),
                        ),
                )
                .child(
                    h_flex()
                        .id("adv-consent-checkbox")
                        .items_center()
                        .gap(px(9.))
                        .cursor_pointer()
                        .on_click(move |_, window, cx| on_toggle_consent_ack(window, cx))
                        .child(
                            div()
                                .w(px(18.))
                                .h(px(18.))
                                .rounded(px(5.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .border_1()
                                .when(state.consent_ack, |s| {
                                    s.bg(theme::accent()).border_color(theme::accent())
                                })
                                .when(!state.consent_ack, |s| {
                                    s.bg(theme::bg_surface()).border_color(theme::border_strong())
                                })
                                .when(state.consent_ack, |s| {
                                    s.child(
                                        Icon::new(IconName::Check)
                                            .size(px(12.))
                                            .text_color(theme::accent_text()),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .text_xs()
                                .font_medium()
                                .text_color(theme::text_primary())
                                .child("Я понимаю ограничения внешнего движка"),
                        ),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(10.))
                        .child(
                            Button::new("adv-consent-stay-builtin")
                                .outline()
                                .label("Остаться на встроенном")
                                .on_click(move |_, window, cx| on_cancel_consent(window, cx)),
                        )
                        .child(
                            Button::new("adv-consent-confirm")
                                .primary()
                                .label("Подключить")
                                .disabled(!can_confirm)
                                .on_click(move |_, window, cx| {
                                    on_confirm_connect(confirm_id.clone(), window, cx);
                                }),
                        ),
                ),
        );
    }

    // Registered manifests header.
    let dir_label = state
        .runtimes_dir
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "каталог недоступен".to_owned());
    section = section.child(
        h_flex()
            .w_full()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .child(
                v_flex()
                    .gap(px(2.))
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(theme::text_primary())
                            .child("Зарегистрированные внешние движки"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_dim())
                            .child(SharedString::from(dir_label)),
                    ),
            )
            .child(
                Button::new("adv-refresh-runtimes")
                    .outline()
                    .icon(IconName::RefreshCw)
                    .label("Обновить список")
                    .on_click(move |_, window, cx| on_refresh(window, cx)),
            ),
    );

    if state.runtimes.is_empty() {
        section = section.child(
            v_flex()
                .w_full()
                .p(px(18.))
                .gap(px(6.))
                .rounded(px(12.))
                .bg(theme::bg_surface())
                .border_1()
                .border_color(theme::border_subtle())
                .child(
                    div()
                        .text_sm()
                        .font_medium()
                        .text_color(theme::text_primary())
                        .child("Внешние движки пока не добавлены"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_muted())
                        .child("Заполните форму ниже, чтобы добавить манифест через безопасный план настройки."),
                ),
        );
    } else {
        for item in &state.runtimes {
            let Some(manifest) = item.manifest.as_ref() else {
                let file_name = item
                    .path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("manifest.json");
                let err_msg = item
                    .load_error
                    .as_deref()
                    .unwrap_or("Не удалось прочитать манифест.");
                section = section.child(
                    v_flex()
                        .w_full()
                        .p(px(14.))
                        .gap(px(6.))
                        .rounded(px(12.))
                        .bg(theme::danger_soft())
                        .border_1()
                        .border_color(theme::danger())
                        .child(
                            div()
                                .text_xs()
                                .font_semibold()
                                .text_color(theme::danger())
                                .child(SharedString::from(format!("Ошибка манифеста: {file_name}"))),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme::text_primary())
                                .child(SharedString::from(err_msg.to_owned())),
                        ),
                );
                continue;
            };

            let is_active = state.active_runtime_id.as_deref() == Some(manifest.id.as_str());
            let (consent_label, consent_detail, c_bg, c_fg, c_border, has_stored_consent) =
                match item.consent_status.as_ref() {
                    Some(status) => {
                        let (label, detail) = format_consent_status_ru(status);
                        let (bg, fg, border, stored) = match status {
                            ConsentStatus::Valid { .. } => (
                                theme::success_soft(),
                                theme::success(),
                                theme::success(),
                                true,
                            ),
                            ConsentStatus::Missing { .. } => (
                                theme::warning_soft(),
                                theme::warning(),
                                theme::warning(),
                                false,
                            ),
                            ConsentStatus::ExecutableChanged { .. }
                            | ConsentStatus::ManifestChanged { .. } => (
                                theme::danger_soft(),
                                theme::danger(),
                                theme::danger(),
                                true,
                            ),
                        };
                        (label, detail, bg, fg, border, stored)
                    }
                    None => (
                        "Не проверено",
                        item.consent_error
                            .clone()
                            .unwrap_or_else(|| "Файл не проверен".to_owned()),
                        theme::bg_elevated(),
                        theme::text_muted(),
                        theme::border_subtle(),
                        false,
                    ),
                };

            let connect_id = manifest.id.clone();
            let revoke_id = manifest.id.clone();
            let connect_cb = Rc::clone(&on_request_connect);
            let revoke_cb = Rc::clone(&on_revoke_consent);
            let builtin_cb = Rc::clone(&on_select_builtin);

            let args_text = if manifest.args.is_empty() {
                "без аргументов".to_owned()
            } else {
                manifest.args.join(" ")
            };

            section = section.child(
                v_flex()
                    .w_full()
                    .p(px(14.))
                    .gap(px(10.))
                    .rounded(px(12.))
                    .bg(theme::bg_surface())
                    .border_1()
                    .border_color(if is_active {
                        theme::warning()
                    } else {
                        theme::border_subtle()
                    })
                    .child(
                        h_flex()
                            .w_full()
                            .flex_wrap()
                            .items_start()
                            .justify_between()
                            .gap(px(10.))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap(px(4.))
                                    .child(
                                        h_flex()
                                            .flex_wrap()
                                            .items_center()
                                            .gap(px(8.))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_semibold()
                                                    .text_color(theme::text_primary())
                                                    .child(SharedString::from(
                                                        manifest.display_name.clone(),
                                                    )),
                                            )
                                            .child(adv_badge(
                                                manifest.id.clone(),
                                                theme::bg_elevated(),
                                                theme::text_muted(),
                                                theme::border_subtle(),
                                            ))
                                            .when(is_active, |row| {
                                                row.child(adv_badge(
                                                    "Активен",
                                                    theme::warning_soft(),
                                                    theme::warning(),
                                                    theme::warning(),
                                                ))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .text_xs()
                                            .text_color(theme::text_dim())
                                            .child(SharedString::from(format!(
                                                "{} ({args_text})",
                                                manifest.executable.display()
                                            ))),
                                    ),
                            )
                            .child(
                                h_flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.))
                                    .when(is_active, |row| {
                                        row.child(
                                            Button::new(SharedString::from(format!(
                                                "adv-rt-native-{}",
                                                manifest.id
                                            )))
                                            .outline()
                                            .label("Остаться на встроенном")
                                            .on_click(move |_, window, cx| {
                                                builtin_cb(window, cx);
                                            }),
                                        )
                                    })
                                    .when(!is_active, |row| {
                                        row.child(
                                            Button::new(SharedString::from(format!(
                                                "adv-rt-connect-{}",
                                                manifest.id
                                            )))
                                            .primary()
                                            .label("Подключить")
                                            .on_click(move |_, window, cx| {
                                                connect_cb(connect_id.clone(), window, cx);
                                            }),
                                        )
                                    })
                                    .when(has_stored_consent, |row| {
                                        row.child(
                                            Button::new(SharedString::from(format!(
                                                "adv-rt-revoke-{}",
                                                manifest.id
                                            )))
                                            .outline()
                                            .label("Отозвать согласие")
                                            .on_click(move |_, window, cx| {
                                                revoke_cb(revoke_id.clone(), window, cx);
                                            }),
                                        )
                                    }),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(6.))
                            .child(adv_badge(
                                format_protocol_ru(manifest.protocol),
                                theme::bg_elevated(),
                                theme::text_primary(),
                                theme::border_subtle(),
                            ))
                            .child(adv_badge(
                                format_profile_ru(manifest.profile),
                                theme::bg_elevated(),
                                theme::text_muted(),
                                theme::border_subtle(),
                            ))
                            .child(adv_badge(
                                format_gateway_ru(manifest.gateway),
                                theme::bg_elevated(),
                                theme::text_muted(),
                                theme::border_subtle(),
                            ))
                            .child(adv_badge(consent_label, c_bg, c_fg, c_border)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child(SharedString::from(consent_detail)),
                    ),
            );
        }
    }

    // Add external runtime form.
    let mut proto_chips = h_flex().flex_wrap().items_center().gap(px(6.));
    for proto in RUNTIME_PROTOCOLS {
        let active = state.form_protocol == proto;
        let cb_p = Rc::clone(&on_select_protocol);
        proto_chips = proto_chips.child(selector_chip(
            format!("adv-proto-{}", proto.as_str()),
            format_protocol_short_ru(proto),
            active,
            move |window, cx| cb_p(proto, window, cx),
        ));
    }

    let mut profile_chips = h_flex().flex_wrap().items_center().gap(px(6.));
    for mode in PROFILE_MODES {
        let active = state.form_profile == mode;
        let cb_m = Rc::clone(&on_select_profile);
        profile_chips = profile_chips.child(selector_chip(
            format!("adv-profile-{}", mode.as_str()),
            format_profile_ru(mode),
            active,
            move |window, cx| cb_m(mode, window, cx),
        ));
    }

    let mut gateway_chips = h_flex().flex_wrap().items_center().gap(px(6.));
    for gw in GATEWAY_MODES {
        let active = state.form_gateway == gw;
        let cb_g = Rc::clone(&on_select_gateway);
        gateway_chips = gateway_chips.child(selector_chip(
            format!("adv-gw-{}", gw.as_str()),
            format_gateway_ru(gw),
            active,
            move |window, cx| cb_g(gw, window, cx),
        ));
    }

    let add_form = v_flex()
        .w_full()
        .p(px(16.))
        .gap(px(10.))
        .rounded(px(14.))
        .bg(theme::bg_surface())
        .border_1()
        .border_color(theme::border_subtle())
        .child(
            div()
                .text_sm()
                .font_semibold()
                .text_color(theme::text_primary())
                .child("Добавить внешний движок"),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme::text_muted())
                .child("Сохранение выполняется через безопасный план: резервная копия настроек и запись манифеста без запуска файла."),
        )
        .child(form_field("ID (a-z, 0-9, _, -)", inputs.rt_id))
        .child(form_field("Название", inputs.rt_name))
        .child(form_field("Абсолютный путь к файлу", inputs.rt_exe))
        .child(form_field("Аргументы", inputs.rt_args))
        .child(chip_group("Протокол", proto_chips))
        .child(chip_group("Профиль", profile_chips))
        .child(chip_group("Прокси", gateway_chips))
        .child(
            h_flex().w_full().justify_end().child(
                Button::new("adv-save-manifest-btn")
                    .primary()
                    .icon(IconName::Plus)
                    .label("Сохранить движок")
                    .disabled(state.setup_plan_busy)
                    .on_click(move |_, window, cx| on_save_manifest(window, cx)),
            ),
        );

    section.child(add_form).into_any_element()
}

fn render_diagnostics_tab(state: &AdvancedState, cb: DiagnosticsTabCallbacks) -> gpui::AnyElement {
    let on_run_doctor = cb.on_run_doctor;
    let on_probe_network = cb.on_probe_network;
    let on_cancel_network_probe = cb.on_cancel_network_probe;
    let on_copy_json = cb.on_copy_doctor_json;
    let on_apply_plan = cb.on_apply_setup_plan;
    let on_switch_native = cb.on_select_builtin;
    let shown_origin = state.probe_target_origin.clone();
    let probe_ready = !state.network_probe_running
        && shown_origin.is_some()
        && state.probe_target_url.is_some();

    let mut section = v_flex().w_full().gap(px(14.));

    let toolbar = h_flex()
        .w_full()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap(px(10.))
        .child(
            h_flex()
                .flex_wrap()
                .items_center()
                .gap(px(8.))
                .child(
                    Button::new("adv-run-doctor-btn")
                        .primary()
                        .icon(IconName::RefreshCw)
                        .label(if state.doctor_running {
                            "Проверка…"
                        } else {
                            "Запустить диагностику"
                        })
                        .disabled(state.doctor_running)
                        .on_click(move |_, window, cx| on_run_doctor(window, cx)),
                )
                .child(
                    Button::new("adv-probe-network-btn")
                        .outline()
                        .icon(IconName::Globe)
                        .label(if state.network_probe_running {
                            "Проверяю сеть…"
                        } else {
                            "Проверить соединение"
                        })
                        .disabled(!probe_ready)
                        .on_click({
                            let shown_origin = shown_origin.clone();
                            move |_, window, cx| {
                                if let Some(origin) = shown_origin.clone() {
                                    on_probe_network(origin, window, cx);
                                }
                            }
                        }),
                )
                .when(state.network_probe_running, |row| {
                    row.child(
                        Button::new("adv-cancel-network-probe-btn")
                            .outline()
                            .label("Отменить")
                            .on_click(move |_, window, cx| on_cancel_network_probe(window, cx)),
                    )
                })
                .child(
                    Button::new("adv-copy-doctor-json-btn")
                        .outline()
                        .icon(IconName::Copy)
                        .label("Копировать JSON")
                        .disabled(state.doctor_report.is_none())
                        .on_click(move |_, window, cx| on_copy_json(window, cx)),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme::text_dim())
                .child(match state.probe_target_origin.as_deref() {
                    Some(origin) => SharedString::from(format!(
                        "Цель (только по клику, без ключа): {origin}"
                    )),
                    None => SharedString::from("Непроверенные внешние файлы никогда не запускаются."),
                }),
        );

    section = section.child(toolbar);

    if !state.network_probe_checks.is_empty() {
        let mut probe_col = v_flex().w_full().gap(px(8.));
        probe_col = probe_col.child(
            div()
                .text_xs()
                .font_semibold()
                .text_color(theme::text_primary())
                .child("Проверка соединения (GET /models, без ключа и POST)"),
        );
        for check in &state.network_probe_checks {
            let (bg, fg, border) = match check.status {
                CheckStatus::Pass => (theme::success_soft(), theme::success(), theme::success()),
                CheckStatus::Warn => (theme::warning_soft(), theme::warning(), theme::warning()),
                CheckStatus::Fail => (theme::danger_soft(), theme::danger(), theme::danger()),
                CheckStatus::Skipped => (
                    theme::bg_elevated(),
                    theme::text_muted(),
                    theme::border_subtle(),
                ),
            };
            probe_col = probe_col.child(
                v_flex()
                    .w_full()
                    .p(px(12.))
                    .gap(px(5.))
                    .rounded(px(10.))
                    .bg(theme::bg_surface())
                    .border_1()
                    .border_color(theme::border_subtle())
                    .child(
                        h_flex()
                            .w_full()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(8.))
                            .child(
                                h_flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(adv_badge(
                                        format_check_status_ru(check.status),
                                        bg,
                                        fg,
                                        border,
                                    ))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_semibold()
                                            .text_color(theme::text_primary())
                                            .child(SharedString::from(check.id.clone())),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_dim())
                                    .child(SharedString::from(check.code.clone())),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child(SharedString::from(check.message_ru.clone())),
                    )
                    .when_some(doctor_next_step_hint_ru(&check.code), |col, hint| {
                        col.child(
                            div()
                                .text_xs()
                                .text_color(theme::warning())
                                .child(SharedString::from(format!("Что сделать: {hint}"))),
                        )
                    }),
            );
        }
        section = section.child(probe_col);
    }

    if let Some(summary) = state.context_summary.as_ref() {
        let (p_bg, p_fg, p_border) = match summary.pressure {
            hubneuro_core::Pressure::Normal => (
                theme::success_soft(),
                theme::success(),
                theme::success(),
            ),
            hubneuro_core::Pressure::Conserve => (
                theme::warning_soft(),
                theme::warning(),
                theme::warning(),
            ),
            hubneuro_core::Pressure::Seal => (
                theme::danger_soft(),
                theme::danger(),
                theme::danger(),
            ),
        };
        section = section.child(
            v_flex()
                .w_full()
                .p(px(14.))
                .gap(px(8.))
                .rounded(px(12.))
                .bg(theme::bg_surface())
                .border_1()
                .border_color(theme::border_subtle())
                .child(
                    h_flex()
                        .w_full()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .text_sm()
                                .font_semibold()
                                .text_color(theme::text_primary())
                                .child("Инвентарь контекста (сегмент)"),
                        )
                        .child(adv_badge(
                            summary.pressure.label_ru().to_owned(),
                            p_bg,
                            p_fg,
                            p_border,
                        )),
                )
                .child(
                    h_flex()
                        .w_full()
                        .flex_wrap()
                        .gap(px(14.))
                        .text_xs()
                        .text_color(theme::text_muted())
                        .child(SharedString::from(format!("Сегмент: #{}", summary.segment)))
                        .child(SharedString::from(format!("Одобрено: {}", summary.approved_count)))
                        .child(SharedString::from(format!("Карантин: {}", summary.quarantined_count)))
                        .child(SharedString::from(format!("Отклонено: {}", summary.rejected_count)))
                        .child(SharedString::from(format!(
                            "Внешний объём: {} Б",
                            summary.total_external_bytes
                        )))
                        .child(SharedString::from(format!(
                            "Префикс: {}",
                            summary.prefix_short_hex
                        ))),
                ),
        );
    }

    if let Some(report) = state.doctor_report.as_ref() {
        let mut checks_col = v_flex().w_full().gap(px(8.));
        for check in &report.checks {
            let (bg, fg, border) = match check.status {
                CheckStatus::Pass => (theme::success_soft(), theme::success(), theme::success()),
                CheckStatus::Warn => (theme::warning_soft(), theme::warning(), theme::warning()),
                CheckStatus::Fail => (theme::danger_soft(), theme::danger(), theme::danger()),
                CheckStatus::Skipped => (
                    theme::bg_elevated(),
                    theme::text_muted(),
                    theme::border_subtle(),
                ),
            };
            checks_col = checks_col.child(
                v_flex()
                    .w_full()
                    .p(px(12.))
                    .gap(px(5.))
                    .rounded(px(10.))
                    .bg(theme::bg_surface())
                    .border_1()
                    .border_color(theme::border_subtle())
                    .child(
                        h_flex()
                            .w_full()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(8.))
                            .child(
                                h_flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(adv_badge(
                                        format_check_status_ru(check.status),
                                        bg,
                                        fg,
                                        border,
                                    ))
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_semibold()
                                            .text_color(theme::text_primary())
                                            .child(SharedString::from(check.id.clone())),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme::text_dim())
                                    .child(SharedString::from(check.code.clone())),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_muted())
                            .child(SharedString::from(check.message_ru.clone())),
                    )
                    .when_some(doctor_next_step_hint_ru(&check.code), |col, hint| {
                        col.child(
                            div()
                                .text_xs()
                                .text_color(theme::warning())
                                .child(SharedString::from(format!("Что сделать: {hint}"))),
                        )
                    })
                    .when_some(check.remediation.as_ref(), |col, action| {
                        col.child(
                            div()
                                .text_xs()
                                .text_color(theme::warning())
                                .child(SharedString::from(format!(
                                    "Рекомендация: {}",
                                    action.label_ru()
                                ))),
                        )
                    }),
            );
        }
        section = section.child(checks_col);
    } else {
        section = section.child(
            v_flex()
                .w_full()
                .p(px(18.))
                .gap(px(6.))
                .rounded(px(12.))
                .bg(theme::bg_surface())
                .border_1()
                .border_color(theme::border_subtle())
                .child(
                    div()
                        .text_sm()
                        .font_medium()
                        .text_color(theme::text_primary())
                        .child("Диагностика ещё не запускалась"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_muted())
                        .child("Нажмите «Запустить диагностику», чтобы проверить конфигурацию, хранилище ключей, SQLite, FFmpeg и манифесты без секретов."),
                ),
        );
    }

    // SetupPlan preview card.
    let mut plan_steps = v_flex().w_full().gap(px(6.));
    if let Some(plan) = state.setup_plan_preview.as_ref() {
        for (idx, step) in plan.steps.iter().enumerate() {
            plan_steps = plan_steps.child(
                h_flex()
                    .w_full()
                    .px(px(10.))
                    .py(px(7.))
                    .rounded(px(8.))
                    .bg(theme::bg_elevated())
                    .border_1()
                    .border_color(theme::border_subtle())
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_xs()
                            .font_semibold()
                            .text_color(theme::accent())
                            .child(SharedString::from(format!("{}.", idx + 1))),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme::text_primary())
                            .child(SharedString::from(step.label_ru())),
                    ),
            );
        }
    } else {
        plan_steps = plan_steps.child(
            div()
                .text_xs()
                .text_color(theme::text_muted())
                .child("Будет применён безопасный план: резервная копия настроек и переход на встроенный движок."),
        );
    }

    section = section.child(
        v_flex()
            .w_full()
            .p(px(16.))
            .gap(px(10.))
            .rounded(px(14.))
            .bg(theme::bg_surface())
            .border_1()
            .border_color(theme::border_subtle())
            .child(
                h_flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        Icon::new(IconName::Layers)
                            .size(px(15.))
                            .text_color(theme::accent()),
                    )
                    .child(
                        div()
                            .text_sm()
                            .font_semibold()
                            .text_color(theme::text_primary())
                            .child("Безопасная настройка"),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(theme::text_muted())
                    .child("Детерминированный план с резервной копией и автоматическим откатом на встроенный движок при любой ошибке."),
            )
            .child(plan_steps)
            .child(
                h_flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        Button::new("adv-apply-setup-plan-btn")
                            .primary()
                            .label(if state.setup_plan_busy {
                                "Выполняется…"
                            } else {
                                "Проверить и применить"
                            })
                            .disabled(state.setup_plan_busy)
                            .on_click(move |_, window, cx| on_apply_plan(window, cx)),
                    )
                    .child(
                        Button::new("adv-setup-switch-native-btn")
                            .outline()
                            .icon(IconName::RotateCcw)
                            .label("Вернуться на встроенный движок")
                            .on_click(move |_, window, cx| on_switch_native(window, cx)),
                    ),
            ),
    );

    section.into_any_element()
}

fn render_media_byok_tab(
    state: &AdvancedState,
    inputs: AdvancedInputs<'_>,
    cb: MediaByokTabCallbacks,
) -> gpui::AnyElement {
    let on_toggle_modality = Rc::new(cb.on_toggle_modality);
    let on_save_byok = cb.on_save_byok;
    let on_delete_byok = Rc::new(cb.on_delete_byok);

    let mut section = v_flex().w_full().gap(px(14.));

    // Honest privacy & billing notice.
    section = section.child(
        h_flex()
            .w_full()
            .p(px(14.))
            .rounded(px(12.))
            .bg(theme::warning_soft())
            .border_1()
            .border_color(theme::warning())
            .items_start()
            .gap(px(10.))
            .child(
                Icon::new(IconName::CircleAlert)
                    .size(px(16.))
                    .text_color(theme::warning()),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_xs()
                    .text_color(theme::text_primary())
                    .child("Профиль сохранён. Выберите его как получателя в разделах «Фото» и «Озвучка» Студии. Внешние медиа-серверы принимают запросы напрямую и тарифицируются по вашему ключу. Ключ хранится в защищённом хранилище ОС и привязан к адресу сервера."),
            ),
    );

    // Saved profiles list.
    if state.media_profiles.is_empty() {
        section = section.child(
            v_flex()
                .w_full()
                .p(px(18.))
                .gap(px(6.))
                .rounded(px(12.))
                .bg(theme::bg_surface())
                .border_1()
                .border_color(theme::border_subtle())
                .child(
                    div()
                        .text_sm()
                        .font_medium()
                        .text_color(theme::text_primary())
                        .child("Собственные медиа-серверы не добавлены"),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme::text_muted())
                        .child("Добавьте HTTPS-профиль ниже. Ключ не записывается в JSON-файл."),
                ),
        );
    } else {
        let mut list = v_flex().w_full().gap(px(8.));
        for profile in &state.media_profiles {
            let del_id = profile.id.clone();
            let del_cb = Rc::clone(&on_delete_byok);
            let mut mods_row = h_flex().flex_wrap().items_center().gap(px(6.));
            for kind in &profile.modalities {
                mods_row = mods_row.child(adv_badge(
                    byok_modality_label_ru(*kind),
                    theme::accent_soft(),
                    theme::accent(),
                    theme::accent_border(),
                ));
            }
            list = list.child(
                v_flex()
                    .w_full()
                    .p(px(14.))
                    .gap(px(8.))
                    .rounded(px(12.))
                    .bg(theme::bg_surface())
                    .border_1()
                    .border_color(theme::border_subtle())
                    .child(
                        h_flex()
                            .w_full()
                            .flex_wrap()
                            .items_start()
                            .justify_between()
                            .gap(px(10.))
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap(px(3.))
                                    .child(
                                        h_flex()
                                            .flex_wrap()
                                            .items_center()
                                            .gap(px(8.))
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_semibold()
                                                    .text_color(theme::text_primary())
                                                    .child(SharedString::from(
                                                        profile.display_name.clone(),
                                                    )),
                                            )
                                            .child(adv_badge(
                                                profile.id.clone(),
                                                theme::bg_elevated(),
                                                theme::text_muted(),
                                                theme::border_subtle(),
                                            )),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .text_xs()
                                            .text_color(theme::text_muted())
                                            .child(SharedString::from(format!(
                                                "{} · модель: {}",
                                                profile.origin, profile.model
                                            ))),
                                    ),
                            )
                            .child(
                                Button::new(SharedString::from(format!(
                                    "adv-byok-del-{}",
                                    profile.id
                                )))
                                .outline()
                                .icon(IconName::Trash)
                                .label("Удалить")
                                .on_click(move |_, window, cx| {
                                    del_cb(del_id.clone(), window, cx);
                                }),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(6.))
                            .child(mods_row)
                            .child(adv_badge(
                                "Ключ в хранилище ОС",
                                theme::success_soft(),
                                theme::success(),
                                theme::success(),
                            )),
                    ),
            );
        }
        section = section.child(list);
    }

    // Add BYOK media profile form.
    let mut modality_chips = h_flex().flex_wrap().items_center().gap(px(6.));
    for kind in BYOK_MODALITIES {
        let active = state.byok_modalities.contains(&kind);
        let cb_k = Rc::clone(&on_toggle_modality);
        modality_chips = modality_chips.child(selector_chip(
            format!("adv-byok-mod-{}", kind.as_str()),
            byok_modality_label_ru(kind),
            active,
            move |window, cx| cb_k(kind, window, cx),
        ));
    }

    let form = v_flex()
        .w_full()
        .p(px(16.))
        .gap(px(10.))
        .rounded(px(14.))
        .bg(theme::bg_surface())
        .border_1()
        .border_color(theme::border_subtle())
        .child(
            div()
                .text_sm()
                .font_semibold()
                .text_color(theme::text_primary())
                .child("Добавить медиа-сервер"),
        )
        .child(form_field("ID (a-z, 0-9, _, -)", inputs.byok_id))
        .child(form_field("Название", inputs.byok_name))
        .child(form_field("HTTPS URL сервера", inputs.byok_url))
        .child(form_field("Модель", inputs.byok_model))
        .child(
            v_flex()
                .w_full()
                .gap(px(5.))
                .child(
                    div()
                        .text_xs()
                        .font_medium()
                        .text_color(theme::text_primary())
                        .child("API-ключ"),
                )
                .child(Input::new(inputs.byok_key).mask_toggle().w_full()),
        )
        .child(chip_group("Поддерживаемые форматы", modality_chips))
        .child(
            h_flex().w_full().justify_end().child(
                Button::new("adv-save-byok-btn")
                    .primary()
                    .icon(IconName::Plus)
                    .label("Сохранить профиль")
                    .on_click(move |_, window, cx| on_save_byok(window, cx)),
            ),
        );

    section.child(form).into_any_element()
}

fn byok_modality_label_ru(kind: MediaKind) -> &'static str {
    match kind {
        MediaKind::Image => "Фото",
        MediaKind::Speech => "Озвучка",
        MediaKind::Video => "Видео",
        MediaKind::Subtitle => "Субтитры",
    }
}

fn form_field(label: &'static str, input: &gpui::Entity<InputState>) -> impl IntoElement {
    v_flex()
        .w_full()
        .gap(px(5.))
        .child(
            div()
                .text_xs()
                .font_medium()
                .text_color(theme::text_primary())
                .child(label),
        )
        .child(Input::new(input).w_full())
}

fn chip_group(label: &'static str, chips: impl IntoElement) -> impl IntoElement {
    v_flex()
        .w_full()
        .gap(px(5.))
        .child(
            div()
                .text_xs()
                .font_medium()
                .text_color(theme::text_primary())
                .child(label),
        )
        .child(chips)
}

fn selector_chip(
    id: impl Into<SharedString>,
    label: &'static str,
    active: bool,
    on_click: impl Fn(&mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id.into())
        .px(px(10.))
        .py(px(5.))
        .rounded(px(8.))
        .cursor_pointer()
        .border_1()
        .when(active, |s| {
            s.bg(theme::accent_soft())
                .border_color(theme::accent_border())
                .text_color(theme::text_primary())
        })
        .when(!active, |s| {
            s.bg(theme::bg_elevated())
                .border_color(theme::border_subtle())
                .text_color(theme::text_muted())
                .hover(|h| h.bg(theme::bg_hover()))
        })
        .text_xs()
        .font_medium()
        .on_click(move |_, window, cx| on_click(window, cx))
        .child(label)
}

fn adv_badge(
    label: impl Into<SharedString>,
    bg: gpui::Hsla,
    fg: gpui::Hsla,
    border: gpui::Hsla,
) -> impl IntoElement {
    div()
        .px(px(7.))
        .py(px(2.))
        .rounded(px(5.))
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_xs()
        .font_medium()
        .text_color(fg)
        .child(label.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hubneuro_core::RuntimeConsent;

    #[test]
    fn advanced_nav_is_hidden_when_advanced_mode_is_off() {
        assert!(!should_show_advanced_nav(false));
        assert!(should_show_advanced_nav(true));
    }

    #[test]
    fn external_session_banner_formats_only_for_external_runtime() {
        assert_eq!(external_session_banner(None), None);
        assert_eq!(external_session_banner(Some("   ")), None);
        assert_eq!(
            external_session_banner(Some("Мой ACP")),
            Some("Внешний движок (Мой ACP) · Защита HubNeuro ограничена".to_owned())
        );
    }

    #[test]
    fn formats_consent_protocol_and_doctor_statuses_ru() {
        let exe = "a1b2c3d4e5f60000".repeat(4);
        let man = "f0e1d2c3b4a59999".repeat(4);
        let consent = RuntimeConsent {
            runtime_id: "demo".to_owned(),
            executable_sha256: exe.clone(),
            manifest_sha256: man.clone(),
            granted_at: 1_700_000_000,
        };

        let (lbl, detail) = format_consent_status_ru(&ConsentStatus::Valid {
            consent: consent.clone(),
            exe_sha256: exe.clone(),
            manifest_sha256: man.clone(),
        });
        assert_eq!(lbl, "Согласие активно");
        assert!(detail.contains("a1b2c3d4e5f6"));

        let (lbl, _) = format_consent_status_ru(&ConsentStatus::Missing {
            exe_sha256: exe.clone(),
            manifest_sha256: man.clone(),
        });
        assert_eq!(lbl, "Нужно согласие");

        let (lbl, detail) = format_consent_status_ru(&ConsentStatus::ExecutableChanged {
            consent: consent.clone(),
            exe_sha256: exe.clone(),
            manifest_sha256: man.clone(),
        });
        assert_eq!(lbl, "Файл изменился");
        assert!(detail.contains("повторное согласие"));

        let (lbl, _) = format_consent_status_ru(&ConsentStatus::ManifestChanged {
            consent,
            exe_sha256: exe,
            manifest_sha256: man,
        });
        assert_eq!(lbl, "Манифест изменился");

        assert_eq!(
            format_protocol_ru(RuntimeProtocol::AcpStdio),
            "Внешний движок (ACP stdio)"
        );
        assert_eq!(
            format_protocol_ru(RuntimeProtocol::JsonRpcStdio),
            "Внешний движок (JSON-RPC stdio)"
        );
        assert_eq!(
            format_protocol_ru(RuntimeProtocol::NdjsonOneShot),
            "Внешний движок (NDJSON one-shot)"
        );
        assert_eq!(format_check_status_ru(CheckStatus::Pass), "OK");
        assert_eq!(format_check_status_ru(CheckStatus::Warn), "Внимание");
        assert_eq!(format_check_status_ru(CheckStatus::Fail), "Ошибка");
        assert_eq!(format_check_status_ru(CheckStatus::Skipped), "Пропущено");
    }

    #[test]
    fn validate_manifest_form_accepts_valid_and_rejects_bad_inputs() {
        let exe = if cfg!(windows) {
            r"C:\Tools\my-engine.exe"
        } else {
            "/usr/bin/env"
        };
        let manifest = validate_manifest_form(
            "demo_acp-1",
            "Демо движок",
            exe,
            "--stdio \"--flag two\"",
            RuntimeProtocol::AcpStdio,
            ProfileMode::Isolated,
            GatewayMode::LocalProxy,
        )
        .expect("valid manifest form");
        assert_eq!(manifest.id, "demo_acp-1");
        assert_eq!(manifest.args, vec!["--stdio", "--flag two"]);
        assert_eq!(manifest.schema_version, MANIFEST_SCHEMA_VERSION);

        assert!(
            validate_manifest_form(
                "BAD ID",
                "Demo",
                exe,
                "",
                RuntimeProtocol::AcpStdio,
                ProfileMode::Isolated,
                GatewayMode::LocalProxy,
            )
            .is_err()
        );
        assert!(
            validate_manifest_form(
                "demo",
                "   ",
                exe,
                "",
                RuntimeProtocol::AcpStdio,
                ProfileMode::Isolated,
                GatewayMode::LocalProxy,
            )
            .is_err()
        );
        assert!(
            validate_manifest_form(
                "demo",
                "Demo",
                "relative/bin",
                "",
                RuntimeProtocol::AcpStdio,
                ProfileMode::Isolated,
                GatewayMode::LocalProxy,
            )
            .is_err()
        );
        assert!(
            validate_manifest_form(
                "demo",
                "Demo",
                exe,
                "--unclosed \"arg",
                RuntimeProtocol::AcpStdio,
                ProfileMode::Isolated,
                GatewayMode::LocalProxy,
            )
            .is_err()
        );
    }

    #[test]
    fn validate_byok_profile_form_enforces_https_and_required_fields() {
        let (id, name, origin, model) = validate_byok_profile_form(
            "custom-media",
            "Мой сервер",
            "https://Media.Example.COM/v1/images",
            "image-v1",
            "secret-token-value",
        )
        .expect("valid byok profile");
        assert_eq!(id, "custom-media");
        assert_eq!(name, "Мой сервер");
        assert_eq!(origin, "https://media.example.com:443");
        assert_eq!(model, "image-v1");

        // HTTP must be rejected.
        assert!(
            validate_byok_profile_form(
                "custom-media",
                "Мой сервер",
                "http://media.example.com/v1",
                "image-v1",
                "secret-token-value",
            )
            .is_err()
        );
        // Embedded credentials must be rejected.
        assert!(
            validate_byok_profile_form(
                "custom-media",
                "Мой сервер",
                "https://user:pass@media.example.com/v1",
                "image-v1",
                "secret-token-value",
            )
            .is_err()
        );
        // Empty API key must be rejected.
        assert!(
            validate_byok_profile_form(
                "custom-media",
                "Мой сервер",
                "https://media.example.com/v1",
                "image-v1",
                "   ",
            )
            .is_err()
        );
        // Empty model must be rejected.
        assert!(
            validate_byok_profile_form(
                "custom-media",
                "Мой сервер",
                "https://media.example.com/v1",
                "",
                "secret-token-value",
            )
            .is_err()
        );
    }

    #[test]
    fn display_probe_origin_strips_path_query_and_rejects_creds_or_remote_http() {
        assert_eq!(
            display_probe_origin("https://api.example.com/v1?x=1#frag").as_deref(),
            Some("https://api.example.com")
        );
        assert_eq!(
            display_probe_origin("http://127.0.0.1:8080/v1").as_deref(),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(
            display_probe_origin("http://[::1]:8080/v1").as_deref(),
            Some("http://[::1]:8080")
        );
        assert_eq!(display_probe_origin("https://u:p@api.example.com/v1"), None);
        assert_eq!(display_probe_origin("http://api.example.com/v1"), None);

        for code in [
            "acl_unavailable",
            "html_instead_of_json",
            "tls_untrusted",
            "proxy_auth_required",
            "api_reachable_auth_required",
            "invalid_json",
        ] {
            assert!(
                doctor_next_step_hint_ru(code).is_some(),
                "missing Russian hint for {code}"
            );
        }
    }
}
