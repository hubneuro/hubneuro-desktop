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
#[allow(dead_code)]
pub const CONTROL_BORDER: u32 = 0x738299;

pub const TEXT_PRIMARY: u32 = 0xedf1f7;
pub const TEXT_MUTED: u32 = 0xa0aabc;
#[allow(dead_code)]
pub const TEXT_SECONDARY: u32 = TEXT_MUTED;
pub const TEXT_DIM: u32 = 0x8996ac;

pub const ACCENT: u32 = 0x38bdf8;
pub const ACCENT_HOVER: u32 = 0x5ccbfc;
pub const ACCENT_TEXT: u32 = 0x0b1018;
#[allow(dead_code)]
pub const FOCUS_RING: u32 = ACCENT;
#[allow(dead_code)]
pub const FOCUS_RING_WIDTH_PX: f32 = 2.0;
#[allow(dead_code)]
pub const FOCUS_RING_OFFSET_PX: f32 = 2.0;
pub const ACCENT_SOFT: u32 = 0x38bdf822;
pub const ACCENT_BORDER: u32 = 0x38bdf855;

pub const SUCCESS: u32 = 0x34d399;
pub const SUCCESS_SOFT: u32 = 0x34d39922;
pub const WARNING: u32 = 0xfbbf24;
pub const WARNING_SOFT: u32 = 0xfbbf2422;
pub const DANGER: u32 = 0xfc8080;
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

#[cfg(test)]
mod contrast_tests {
    use super::*;

    const BASE_BACKGROUNDS: [(&str, u32); 7] = [
        ("BG_CANVAS", BG_CANVAS),
        ("BG_SIDEBAR", BG_SIDEBAR),
        ("BG_SURFACE", BG_SURFACE),
        ("BG_POPOVER", BG_POPOVER),
        ("BG_ELEVATED", BG_ELEVATED),
        ("BG_HOVER", BG_HOVER),
        ("BG_CODE", BG_CODE),
    ];

    fn linear_channel(channel: u8) -> f64 {
        let c = f64::from(channel) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }

    fn luminance(color: u32) -> f64 {
        let r = linear_channel(((color >> 16) & 0xff) as u8);
        let g = linear_channel(((color >> 8) & 0xff) as u8);
        let b = linear_channel((color & 0xff) as u8);
        0.2126 * r + 0.7152 * g + 0.0722 * b
    }

    fn contrast(fg: u32, bg: u32) -> f64 {
        let a = luminance(fg);
        let b = luminance(bg);
        let (lighter, darker) = if a >= b { (a, b) } else { (b, a) };
        (lighter + 0.05) / (darker + 0.05)
    }

    fn composite(overlay: u32, under: u32) -> u32 {
        let alpha = f64::from(overlay & 0xff) / 255.0;
        let mix = |fg: u32, bg: u32| -> u32 {
            (f64::from(fg) * alpha + f64::from(bg) * (1.0 - alpha)).round() as u32
        };
        let r = mix((overlay >> 24) & 0xff, (under >> 16) & 0xff);
        let g = mix((overlay >> 16) & 0xff, (under >> 8) & 0xff);
        let b = mix((overlay >> 8) & 0xff, under & 0xff);
        (r << 16) | (g << 8) | b
    }

    fn assert_text(name: &str, fg: u32, bg: u32) {
        let ratio = contrast(fg, bg);
        assert!(ratio >= 4.5, "{name}: {ratio:.2} < 4.5");
    }

    fn assert_text_soft(name: &str, fg: u32, soft: u32, base: u32) {
        let effective = composite(soft, base);
        let ratio = contrast(fg, effective);
        assert!(
            ratio >= 4.5,
            "{name} on soft over {base:06x}: {ratio:.2} < 4.5"
        );
    }

    fn assert_indicator(name: &str, fg: u32, bg: u32) {
        let ratio = contrast(fg, bg);
        assert!(ratio >= 3.0, "{name}: {ratio:.2} < 3.0");
    }

    #[test]
    fn base_text_tokens_meet_wcag_aa() {
        let tokens = [
            ("TEXT_PRIMARY", TEXT_PRIMARY),
            ("TEXT_MUTED", TEXT_MUTED),
            ("TEXT_SECONDARY", TEXT_SECONDARY),
            ("TEXT_DIM", TEXT_DIM),
            ("ACCENT", ACCENT),
        ];
        for (token_name, token) in tokens {
            for (bg_name, bg) in BASE_BACKGROUNDS {
                assert_text(&format!("{token_name} on {bg_name}"), token, bg);
            }
        }
    }

    #[test]
    fn accent_text_on_accent_meets_seven_to_one() {
        for (bg_name, bg) in [("ACCENT", ACCENT), ("ACCENT_HOVER", ACCENT_HOVER)] {
            let ratio = contrast(ACCENT_TEXT, bg);
            assert!(ratio >= 7.0, "ACCENT_TEXT on {bg_name}: {ratio:.2} < 7.0");
        }
    }

    #[test]
    fn semantic_text_on_base_backgrounds_meets_wcag_aa() {
        let semantics = [("SUCCESS", SUCCESS), ("WARNING", WARNING), ("DANGER", DANGER)];
        for (fg_name, fg) in semantics {
            for (bg_name, bg) in BASE_BACKGROUNDS {
                assert_text(&format!("{fg_name} on {bg_name}"), fg, bg);
            }
        }
    }

    #[test]
    fn semantic_text_on_soft_backgrounds_meets_wcag_aa() {
        let pairs = [
            ("SUCCESS", SUCCESS, "SUCCESS_SOFT", SUCCESS_SOFT),
            ("SUCCESS", SUCCESS, "DIFF_ADD_BG", DIFF_ADD_BG),
            ("SUCCESS", SUCCESS, "DIFF_ADD_SOFT", DIFF_ADD_SOFT),
            ("WARNING", WARNING, "WARNING_SOFT", WARNING_SOFT),
            ("DANGER", DANGER, "DANGER_SOFT", DANGER_SOFT),
            ("DANGER", DANGER, "DIFF_REMOVE_BG", DIFF_REMOVE_BG),
            ("DANGER", DANGER, "DIFF_REMOVE_SOFT", DIFF_REMOVE_SOFT),
            ("ACCENT", ACCENT, "ACCENT_SOFT", ACCENT_SOFT),
        ];
        for (fg_name, fg, soft_name, soft) in pairs {
            for (bg_name, bg) in BASE_BACKGROUNDS {
                let effective = composite(soft, bg);
                let ratio = contrast(fg, effective);
                assert!(
                    ratio >= 4.5,
                    "{fg_name} on {soft_name}/{bg_name}: {ratio:.2} < 4.5"
                );
            }
        }
    }

    #[test]
    fn neutral_text_on_soft_layers_meets_wcag_aa() {
        let softs = [
            ("ACCENT_SOFT", ACCENT_SOFT),
            ("SUCCESS_SOFT", SUCCESS_SOFT),
            ("WARNING_SOFT", WARNING_SOFT),
            ("DANGER_SOFT", DANGER_SOFT),
            ("DIFF_ADD_BG", DIFF_ADD_BG),
            ("DIFF_REMOVE_BG", DIFF_REMOVE_BG),
            ("DIFF_ADD_SOFT", DIFF_ADD_SOFT),
            ("DIFF_REMOVE_SOFT", DIFF_REMOVE_SOFT),
        ];
        let tokens = [
            ("TEXT_PRIMARY", TEXT_PRIMARY),
            ("TEXT_MUTED", TEXT_MUTED),
            ("TEXT_SECONDARY", TEXT_SECONDARY),
        ];
        for (fg_name, fg) in tokens {
            for (soft_name, soft) in softs {
                for (bg_name, bg) in [
                    ("BG_SURFACE", BG_SURFACE),
                    ("BG_POPOVER", BG_POPOVER),
                    ("BG_HOVER", BG_HOVER),
                ] {
                    assert_text_soft(
                        &format!("{fg_name} on {soft_name}/{bg_name}"),
                        fg,
                        soft,
                        bg,
                    );
                }
            }
        }
    }

    #[test]
    fn diff_rows_and_badges_meet_wcag_aa() {
        for (_bg_name, bg) in [
            ("BG_SURFACE", BG_SURFACE),
            ("BG_POPOVER", BG_POPOVER),
            ("BG_HOVER", BG_HOVER),
        ] {
            assert_text_soft("TEXT_PRIMARY on DIFF_ADD_BG", TEXT_PRIMARY, DIFF_ADD_BG, bg);
            assert_text_soft(
                "TEXT_PRIMARY on DIFF_REMOVE_BG",
                TEXT_PRIMARY,
                DIFF_REMOVE_BG,
                bg,
            );
            assert_text_soft("SUCCESS on DIFF_ADD_BG", SUCCESS, DIFF_ADD_BG, bg);
            assert_text_soft("DANGER on DIFF_REMOVE_BG", DANGER, DIFF_REMOVE_BG, bg);
        }
        assert_text(
            "TEXT_DIM on DIFF_ADD_BG/BG_SURFACE",
            TEXT_DIM,
            composite(DIFF_ADD_BG, BG_SURFACE),
        );
        assert_text(
            "TEXT_DIM on DIFF_REMOVE_BG/BG_SURFACE",
            TEXT_DIM,
            composite(DIFF_REMOVE_BG, BG_SURFACE),
        );
        assert_text(
            "TEXT_DIM on ACCENT_SOFT/BG_SURFACE",
            TEXT_DIM,
            composite(ACCENT_SOFT, BG_SURFACE),
        );
    }

    #[test]
    fn control_borders_and_focus_ring_meet_non_text_contrast() {
        for (bg_name, bg) in [
            ("BG_SURFACE", BG_SURFACE),
            ("BG_POPOVER", BG_POPOVER),
            ("BG_HOVER", BG_HOVER),
        ] {
            assert_indicator(&format!("CONTROL_BORDER on {bg_name}"), CONTROL_BORDER, bg);
            assert_indicator(&format!("FOCUS_RING on {bg_name}"), FOCUS_RING, bg);
        }
    }
}
