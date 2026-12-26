//! Dark theme tokens and `gpui-component` palette setup for HubNeuro Desktop.

use gpui::{App, Hsla, px, rgb, rgba};
use gpui_component::theme::{Theme, ThemeMode};

pub const BG_CANVAS: u32 = 0x0d0f13;
pub const BG_SIDEBAR: u32 = 0x11141a;
pub const BG_SURFACE: u32 = 0x161a22;
pub const BG_POPOVER: u32 = 0x181d27;
pub const BG_ELEVATED: u32 = 0x1d232e;
pub const BG_HOVER: u32 = 0x222936;
pub const BG_CODE: u32 = 0x0a0c10;

pub const BORDER_SUBTLE: u32 = 0x232934;
pub const BORDER_STRONG: u32 = 0x313a49;

pub const TEXT_PRIMARY: u32 = 0xedf1f7;
pub const TEXT_MUTED: u32 = 0x9099aa;
pub const TEXT_DIM: u32 = 0x616b7d;

pub const ACCENT: u32 = 0x38bdf8;
pub const ACCENT_HOVER: u32 = 0x5ccbfc;
pub const ACCENT_TEXT: u32 = 0x061621;
pub const ACCENT_SOFT: u32 = 0x38bdf822;
pub const ACCENT_BORDER: u32 = 0x38bdf855;

pub const SUCCESS: u32 = 0x34d399;
pub const SUCCESS_SOFT: u32 = 0x34d39922;
pub const WARNING: u32 = 0xfbbf24;
pub const WARNING_SOFT: u32 = 0xfbbf2422;
pub const DANGER: u32 = 0xf87171;
pub const DANGER_SOFT: u32 = 0xf8717120;
pub const DIFF_ADD_BG: u32 = 0x34d3991f;
pub const DIFF_REMOVE_BG: u32 = 0xf871711f;
pub const DIFF_ADD_SOFT: u32 = 0x34d39926;
pub const DIFF_REMOVE_SOFT: u32 = 0xf8717126;

pub fn bg_canvas() -> Hsla {
    rgb(BG_CANVAS).into()
}

pub fn bg_sidebar() -> Hsla {
    rgb(BG_SIDEBAR).into()
}

pub fn bg_surface() -> Hsla {
    rgb(BG_SURFACE).into()
}

pub fn bg_popover() -> Hsla {
    rgb(BG_POPOVER).into()
}

pub fn bg_elevated() -> Hsla {
    rgb(BG_ELEVATED).into()
}

pub fn bg_hover() -> Hsla {
    rgb(BG_HOVER).into()
}

pub fn bg_code() -> Hsla {
    rgb(BG_CODE).into()
}

pub fn border_subtle() -> Hsla {
    rgb(BORDER_SUBTLE).into()
}

pub fn border_strong() -> Hsla {
    rgb(BORDER_STRONG).into()
}

pub fn text_primary() -> Hsla {
    rgb(TEXT_PRIMARY).into()
}

pub fn text_muted() -> Hsla {
    rgb(TEXT_MUTED).into()
}

pub fn text_dim() -> Hsla {
    rgb(TEXT_DIM).into()
}

pub fn accent() -> Hsla {
    rgb(ACCENT).into()
}

pub fn accent_hover() -> Hsla {
    rgb(ACCENT_HOVER).into()
}

pub fn accent_text() -> Hsla {
    rgb(ACCENT_TEXT).into()
}

pub fn accent_soft() -> Hsla {
    rgba(ACCENT_SOFT).into()
}

pub fn accent_border() -> Hsla {
    rgba(ACCENT_BORDER).into()
}

pub fn success() -> Hsla {
    rgb(SUCCESS).into()
}

pub fn success_soft() -> Hsla {
    rgba(SUCCESS_SOFT).into()
}

pub fn warning() -> Hsla {
    rgb(WARNING).into()
}

pub fn warning_soft() -> Hsla {
    rgba(WARNING_SOFT).into()
}

pub fn danger() -> Hsla {
    rgb(DANGER).into()
}

pub fn danger_soft() -> Hsla {
    rgba(DANGER_SOFT).into()
}

pub fn diff_add_bg() -> Hsla {
    rgba(DIFF_ADD_BG).into()
}

pub fn diff_remove_bg() -> Hsla {
    rgba(DIFF_REMOVE_BG).into()
}

pub fn diff_add_soft() -> Hsla {
    rgba(DIFF_ADD_SOFT).into()
}

pub fn diff_remove_soft() -> Hsla {
    rgba(DIFF_REMOVE_SOFT).into()
}

/// Color bucket for the daily activity heatmap (0 = inactive .. 4 = busiest).
pub fn heatmap_cell(level: u8) -> Hsla {
    match level {
        0 => rgb(0x222936).into(),
        1 => rgb(0x16394e).into(),
        2 => rgb(0x1b5c7d).into(),
        3 => rgb(0x258bb8).into(),
        _ => rgb(ACCENT).into(),
    }
}

fn pick_installed_font(cx: &App, candidates: &[&'static str]) -> Option<&'static str> {
    let available = cx.text_system().all_font_names();
    candidates
        .iter()
        .copied()
        .find(|name| available.iter().any(|installed| installed == name))
}

/// Switches `gpui-component` to dark mode and aligns semantic colors and fonts with our tokens.
pub fn apply_dark_theme(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);
    #[cfg(target_os = "linux")]
    let ui_font = pick_installed_font(cx, &["Adwaita Sans", "Open Sans", "Noto Sans"]);
    #[cfg(target_os = "windows")]
    let ui_font = pick_installed_font(cx, &["Segoe UI Variable Text", "Segoe UI"]);
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let ui_font: Option<&'static str> = None;

    #[cfg(target_os = "linux")]
    let mono_font = pick_installed_font(cx, &["Adwaita Mono", "Noto Sans Mono", "Liberation Mono"]);
    #[cfg(target_os = "windows")]
    let mono_font = pick_installed_font(cx, &["Cascadia Mono", "Consolas"]);
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let mono_font: Option<&'static str> = None;

    let theme = Theme::global_mut(cx);
    theme.font_size = px(16.);
    if let Some(font) = ui_font {
        theme.font_family = font.into();
    }
    if let Some(font) = mono_font {
        theme.mono_font_family = font.into();
    }
    theme.background = bg_canvas();
    theme.foreground = text_primary();
    theme.popover = bg_popover();
    theme.popover_foreground = text_primary();
    theme.progress_bar = accent();
    theme.muted = bg_elevated();
    theme.muted_foreground = text_muted();
    theme.border = border_subtle();
    theme.input = border_subtle();
    theme.secondary = bg_elevated();
    theme.secondary_foreground = text_primary();
    theme.secondary_hover = bg_hover();
    theme.primary = accent();
    theme.primary_hover = accent_hover();
    theme.primary_foreground = accent_text();
    theme.accent = bg_hover();
    theme.accent_foreground = text_primary();
    theme.sidebar = bg_sidebar();
    theme.sidebar_foreground = text_primary();
    theme.sidebar_border = border_subtle();
    theme.sidebar_accent = bg_elevated();
    theme.sidebar_accent_foreground = text_primary();
    theme.sidebar_primary = accent();
    theme.sidebar_primary_foreground = accent_text();
    theme.danger = danger();
    theme.success = success();
    theme.warning = warning();
    theme.caret = accent();
    theme.ring = accent_border();
    theme.scrollbar = bg_sidebar();
    theme.scrollbar_thumb = border_strong();
    theme.scrollbar_thumb_hover = text_dim();
    cx.refresh_windows();
}
