//! Startup diagnostics and safe file logging.
//!
//! Writes a compact, secret-redacted startup record and attaches a file-backed
//! `tracing` subscriber. Any filesystem failure degrades to "no log file" and
//! never prevents the window from opening.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use hubneuro_core::{DoctorReport, redact_secrets};

pub const DIAGNOSTICS_LOG_TAIL_LINES: usize = 20;
const DIAGNOSTICS_LOG_MAX_READ_BYTES: u64 = 64 * 1024;

#[cfg(any(target_os = "windows", target_os = "macos"))]
const LOG_DIR_WINDOWS: &str = "HubNeuro";
#[cfg(all(unix, not(target_os = "macos")))]
const LOG_DIR_UNIX: &str = "hubneuro";
const LOG_FILE_NAME: &str = "app.log";

/// Resolves the platform-specific path of the application log file.
///
/// - Windows: `%LOCALAPPDATA%\HubNeuro\logs\app.log`
/// - macOS: `~/Library/Logs/HubNeuro/app.log`
/// - Linux/Unix: `$XDG_STATE_HOME/hubneuro/logs/app.log`, otherwise
///   `$HOME/.local/state/hubneuro/logs/app.log`
pub fn log_file_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        env_dir("LOCALAPPDATA").map(|base| {
            base.join(LOG_DIR_WINDOWS)
                .join("logs")
                .join(LOG_FILE_NAME)
        })
    }

    #[cfg(target_os = "macos")]
    {
        env_dir("HOME").map(|home| {
            home.join("Library")
                .join("Logs")
                .join(LOG_DIR_WINDOWS)
                .join(LOG_FILE_NAME)
        })
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(state) = env_dir("XDG_STATE_HOME") {
            return Some(
                state
                    .join(LOG_DIR_UNIX)
                    .join("logs")
                    .join(LOG_FILE_NAME),
            );
        }
        env_dir("HOME").map(|home| {
            home.join(".local")
                .join("state")
                .join(LOG_DIR_UNIX)
                .join("logs")
                .join(LOG_FILE_NAME)
        })
    }

    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Formats a compact single-line startup record without secrets or request data.
///
/// The line always passes through `redact_secrets`, so an accidentally embedded
/// `hub_sk_...` key or `Bearer <token>` never reaches the log.
pub fn format_startup_line(version: &str, os: &str, arch: &str, backend: &str) -> String {
    let line = format!(
        "startup version={version} os={os} arch={arch} backend={backend}"
    );
    redact_secrets(&line)
}

/// Detects the graphics backend the window will be rendered on.
pub fn detect_graphics_backend() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "dx11"
    }

    #[cfg(target_os = "macos")]
    {
        "metal"
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if env_present("WAYLAND_DISPLAY") {
            "wayland"
        } else if env_present("DISPLAY") {
            "x11"
        } else {
            "headless"
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        "unknown"
    }
}

/// Initializes startup diagnostics: creates the log file, writes the startup
/// line and installs a non-ANSI file-backed `tracing` subscriber.
///
/// Returns the log path, or `None` when the filesystem is unavailable. Repeated
/// calls never panic; `tracing`'s `try_init` silently keeps the first subscriber.
pub fn init_diagnostics(version: &str) -> Option<PathBuf> {
    let path = log_file_path()?;
    let parent = path.parent()?;
    std::fs::create_dir_all(parent).ok()?;

    let existed = path.exists();
    let mut file = open_log_file(&path).ok()?;
    if !existed {
        restrict_log_permissions(&path);
    }

    let startup = format_startup_line(
        version,
        std::env::consts::OS,
        std::env::consts::ARCH,
        detect_graphics_backend(),
    );
    if writeln!(file, "{startup}").is_err() {
        return None;
    }

    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(Mutex::new(file))
        .try_init();

    Some(path)
}

/// Presence-only snapshot of proxy environment variables (values are never stored).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyEnvFlags {
    pub http_proxy: bool,
    pub https_proxy: bool,
    pub all_proxy: bool,
    pub no_proxy: bool,
}

impl ProxyEnvFlags {
    pub fn from_env() -> Self {
        Self {
            http_proxy: env_present("HTTP_PROXY") || env_present("http_proxy"),
            https_proxy: env_present("HTTPS_PROXY") || env_present("https_proxy"),
            all_proxy: env_present("ALL_PROXY") || env_present("all_proxy"),
            no_proxy: env_present("NO_PROXY") || env_present("no_proxy"),
        }
    }

    pub fn format_ru(self) -> String {
        let flag = |set: bool| if set { "задан" } else { "нет" };
        format!(
            "HTTP_PROXY={}, HTTPS_PROXY={}, ALL_PROXY={}, NO_PROXY={}",
            flag(self.http_proxy),
            flag(self.https_proxy),
            flag(self.all_proxy),
            flag(self.no_proxy),
        )
    }
}

/// Inputs for building a shareable, secret-free support diagnostics report.
pub struct SupportDiagnosticsInput<'a> {
    pub version: &'a str,
    pub os: &'a str,
    pub arch: &'a str,
    pub backend: &'a str,
    pub api_base_url: &'a str,
    pub has_api_key: bool,
    pub exact_api_key: Option<&'a str>,
    pub gateway_status: Option<&'a str>,
    pub last_model: Option<&'a str>,
    pub last_model_status: Option<&'a str>,
    pub ffmpeg_summary: &'a str,
    pub proxy: ProxyEnvFlags,
    pub doctor_report: Option<&'a DoctorReport>,
    pub log_tail: &'a str,
}

/// Masks API keys, Bearer tokens, URL userinfo credentials (`scheme://user:pass@host`),
/// inline password/key assignments, and `Proxy-Authorization` values.
pub fn redact_support_text(text: &str, exact_api_key: Option<&str>) -> String {
    let mut out = redact_secrets(text);
    if let Some(key) = exact_api_key.map(str::trim).filter(|k| k.len() >= 8)
        && out.contains(key)
    {
        out = out.replace(key, "[REDACTED]");
    }
    out = redact_url_credentials(&out);
    out = redact_key_value_secrets(&out);
    out
}

fn redact_url_credentials(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("://") {
        let after_scheme = pos + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let authority_end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | ']'))
            .unwrap_or(tail.len());
        let authority = &tail[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &tail[authority_end..];
    }
    out.push_str(rest);
    out
}

fn redact_key_value_secrets(text: &str) -> String {
    const KEYS: &[&str] = &[
        "proxy-authorization:",
        "authorization:",
        "proxy_password=",
        "password=",
        "api_key=",
        "apikey=",
        "token=",
    ];
    let mut out_lines = Vec::new();
    for line in text.lines() {
        let mut current = line.to_owned();
        for key in KEYS {
            let lower = current.to_ascii_lowercase();
            if let Some(pos) = lower.find(key) {
                let value_start = pos + key.len();
                let tail = &current[value_start..];
                let ws_len = tail
                    .bytes()
                    .take_while(|b| *b == b' ' || *b == b'\t')
                    .count();
                let after_ws = &tail[ws_len..];
                let end_len = if key.ends_with(':') {
                    after_ws.len()
                } else {
                    after_ws
                        .find(|c: char| {
                            c.is_whitespace() || matches!(c, ',' | ';' | '&' | '"' | '\'' | ')' | ']')
                        })
                        .unwrap_or(after_ws.len())
                };
                if end_len > 0 {
                    let mut replaced = String::with_capacity(current.len());
                    replaced.push_str(&current[..value_start + ws_len]);
                    replaced.push_str("[REDACTED]");
                    replaced.push_str(&after_ws[end_len..]);
                    current = replaced;
                }
            }
        }
        out_lines.push(current);
    }
    if text.ends_with('\n') {
        let mut joined = out_lines.join("\n");
        joined.push('\n');
        joined
    } else {
        out_lines.join("\n")
    }
}

/// Reads up to the last `max_lines` lines from `path` (bounded to the trailing 64 KiB)
/// and masks any secrets or proxy credentials.
pub fn read_log_tail_redacted(
    path: &Path,
    max_lines: usize,
    exact_api_key: Option<&str>,
) -> String {
    if max_lines == 0 {
        return String::new();
    }
    let Ok(mut file) = File::open(path) else {
        return "Лог app.log пока не создан или недоступен.".to_owned();
    };
    let Ok(meta) = file.metadata() else {
        return "Не удалось прочитать метаданные app.log.".to_owned();
    };
    let file_len = meta.len();
    let start = file_len.saturating_sub(DIAGNOSTICS_LOG_MAX_READ_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return "Не удалось перейти к хвосту app.log.".to_owned();
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return "Не удалось прочитать хвост app.log.".to_owned();
    }
    let lossy = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = lossy.lines().collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    let tail_start = lines.len().saturating_sub(max_lines);
    let selected = &lines[tail_start..];
    if selected.is_empty() {
        return "Лог app.log пуст.".to_owned();
    }
    selected
        .iter()
        .map(|line| redact_support_text(line, exact_api_key))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Formats a compact secret-free diagnostics report safe to paste into support chat.
pub fn build_support_diagnostics_report(input: &SupportDiagnosticsInput<'_>) -> String {
    let mut lines = Vec::new();
    lines.push("Диагностика HubNeuro Desktop (без ключей и паролей)".to_owned());
    lines.push(format!("Версия: {}", input.version));
    lines.push(format!(
        "ОС: {} ({}), графика: {}",
        input.os, input.arch, input.backend
    ));
    lines.push(format!(
        "Шлюз: {} | ключ: {} | статус: {}",
        input.api_base_url.trim(),
        if input.has_api_key {
            "задан"
        } else {
            "отсутствует"
        },
        input.gateway_status.unwrap_or("неизвестен"),
    ));
    let model = input.last_model.unwrap_or("не выбрана");
    let model_status = input.last_model_status.unwrap_or("нет данных");
    lines.push(format!("Модель: {model} ({model_status})"));
    lines.push(format!("FFmpeg: {}", input.ffmpeg_summary));
    lines.push(format!("Прокси (только наличие): {}", input.proxy.format_ru()));

    if let Some(report) = input.doctor_report {
        lines.push("Проверки ядра (паритет с hub doctor --json):".to_owned());
        for check in &report.checks {
            lines.push(format!(
                "- [{}] {}: {}",
                check.status.label_ru(),
                check.id,
                check.message_ru
            ));
        }
    }

    lines.push(format!(
        "Последние {} строк app.log:",
        DIAGNOSTICS_LOG_TAIL_LINES
    ));
    let tail = input.log_tail.trim();
    if tail.is_empty() {
        lines.push("(пусто)".to_owned());
    } else {
        lines.push(tail.to_owned());
    }

    redact_support_text(&lines.join("\n"), input.exact_api_key)
}

fn env_dir(key: &str) -> Option<PathBuf> {
    let value = std::env::var_os(key)?;
    if value.is_empty() {
        return None;
    }
    let path = PathBuf::from(value);
    // XDG relative paths are invalid and must be ignored; absolute prefs only.
    if path.is_absolute() {
        Some(path)
    } else {
        None
    }
}

fn env_present(key: &str) -> bool {
    std::env::var_os(key).is_some_and(|value| !value.is_empty())
}

fn open_log_file(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut options = OpenOptions::new();
        options.create(true).append(true).mode(0o600);
        options.open(path)
    }

    #[cfg(not(unix))]
    {
        OpenOptions::new().create(true).append(true).open(path)
    }
}

fn restrict_log_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }

    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_file_path_matches_current_os_layout() {
        let path = log_file_path().expect("test environment must expose a home or state directory");
        let rendered = path.to_string_lossy();
        assert!(path.is_absolute(), "log path must be absolute: {rendered}");

        #[cfg(target_os = "windows")]
        assert!(
            rendered.ends_with(r"HubNeuro\logs\app.log"),
            "unexpected Windows log path: {rendered}"
        );

        #[cfg(target_os = "macos")]
        assert!(
            rendered.ends_with("Library/Logs/HubNeuro/app.log"),
            "unexpected macOS log path: {rendered}"
        );

        #[cfg(all(unix, not(target_os = "macos")))]
        assert!(
            rendered.ends_with("hubneuro/logs/app.log"),
            "unexpected Unix log path: {rendered}"
        );
    }

    #[test]
    fn format_startup_line_keeps_metadata_and_masks_keys() {
        let plain = format_startup_line("0.1.0", "linux", "x86_64", "wayland");
        assert!(plain.contains("version=0.1.0"), "missing version: {plain}");
        assert!(plain.contains("os=linux"), "missing os: {plain}");
        assert!(plain.contains("arch=x86_64"), "missing arch: {plain}");
        assert!(plain.contains("backend=wayland"), "missing backend: {plain}");
        assert_eq!(plain.lines().count(), 1, "startup line must be single-line");

        let leaked = format!("hub_sk_{}{}", "0123456789abcdef", "fedcba9876543210");
        let line = format_startup_line(&format!("0.1.0-{leaked}"), "linux", "x86_64", "x11");
        assert!(!line.contains(&leaked), "raw key leaked: {line}");
        assert!(line.contains("hub_sk_[REDACTED]"), "key not masked: {line}");
        assert!(line.contains("version=0.1.0-"), "version prefix lost: {line}");
    }

    #[test]
    fn detect_graphics_backend_returns_non_empty_label() {
        let backend = detect_graphics_backend();
        assert!(!backend.trim().is_empty());
        #[cfg(target_os = "windows")]
        assert_eq!(backend, "dx11");
        #[cfg(target_os = "macos")]
        assert_eq!(backend, "metal");
        #[cfg(all(unix, not(target_os = "macos")))]
        assert!(matches!(backend, "wayland" | "x11" | "headless"));
    }

    #[test]
    fn support_diagnostics_redacts_keys_proxy_creds_and_caps_log_tail() {
        let key = format!("hub_sk_{}", "0123456789abcdef".repeat(2));
        let custom_key = "custom-secret-token-xyz-987654";
        let log_path = std::env::temp_dir().join(format!(
            "hubneuro-diag-tail-{}.log",
            std::process::id()
        ));
        let mut raw_lines = Vec::new();
        for idx in 1..=25 {
            raw_lines.push(format!("line {idx}"));
        }
        raw_lines.push(format!("leaked key={key}"));
        raw_lines.push(format!("custom {custom_key}"));
        raw_lines.push("proxy http://alice:s3cr3t@proxy.example:8080 failed".to_owned());
        raw_lines.push("socks5://bob:pw99@127.0.0.1:1080 timeout".to_owned());
        raw_lines.push("Proxy-Authorization: Basic dXNlcjpwYXNz".to_owned());
        raw_lines.push("connect password=hunter2 refused".to_owned());
        std::fs::write(&log_path, raw_lines.join("\n")).expect("write temp log");

        let tail = read_log_tail_redacted(&log_path, DIAGNOSTICS_LOG_TAIL_LINES, Some(custom_key));
        let _ = std::fs::remove_file(&log_path);

        assert_eq!(tail.lines().count(), DIAGNOSTICS_LOG_TAIL_LINES);
        assert!(!tail.contains("line 1\n"));
        assert!(!tail.contains(&key));
        assert!(!tail.contains(custom_key));
        assert!(!tail.contains("alice:s3cr3t"));
        assert!(!tail.contains("s3cr3t"));
        assert!(!tail.contains("bob:pw99"));
        assert!(!tail.contains("dXNlcjpwYXNz"));
        assert!(!tail.contains("hunter2"));
        assert!(tail.contains("[REDACTED]"));

        let report = build_support_diagnostics_report(&SupportDiagnosticsInput {
            version: "0.1.0",
            os: "windows",
            arch: "x86_64",
            backend: "dx11",
            api_base_url: "https://api.example.invalid/v1",
            has_api_key: true,
            exact_api_key: Some(custom_key),
            gateway_status: Some("Работает"),
            last_model: Some("deepseek"),
            last_model_status: Some("Работает · 0.8с"),
            ffmpeg_summary: "не найден (экспорт комплекта работает без FFmpeg)",
            proxy: ProxyEnvFlags {
                http_proxy: false,
                https_proxy: true,
                all_proxy: false,
                no_proxy: true,
            },
            doctor_report: None,
            log_tail: &tail,
        });

        assert!(report.contains("Версия: 0.1.0"));
        assert!(report.contains("ОС: windows (x86_64), графика: dx11"));
        assert!(report.contains("deepseek (Работает · 0.8с)"));
        assert!(report.contains("FFmpeg: не найден"));
        assert!(report.contains("HTTPS_PROXY=задан"));
        assert!(report.contains("NO_PROXY=задан"));
        assert!(report.contains("HTTP_PROXY=нет"));
        assert!(!report.contains(&key));
        assert!(!report.contains(custom_key));
        assert!(!report.contains("s3cr3t"));
        assert!(!report.contains("pw99"));
        assert!(!report.contains("hunter2"));
    }
}
