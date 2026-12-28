use std::collections::HashSet;

/// Local tool categories covered by the approval policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolKind {
    Read,
    Search,
    Write,
    Delete,
    Shell,
}

/// Result of the policy gate for a proposed tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    Allow,
    Ask,
    Deny(String),
}

/// Per-session approvals granted by the user ("Для этой сессии").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionGrants {
    allowed: HashSet<(ToolKind, String)>,
    allow_system_snapshot: bool,
}

impl SessionGrants {
    pub fn new() -> Self {
        Self::default()
    }

    /// Grants session-scoped access to the read-only PC snapshot, isolated from
    /// file-read grants and `(ToolKind::Read, "*")` wildcards.
    pub fn grant_system_snapshot(&mut self) {
        self.allow_system_snapshot = true;
    }

    /// Returns true only when the user explicitly approved `system_snapshot`
    /// for this session (never satisfied by `(ToolKind::Read, "*")`).
    pub fn allow_system_snapshot(&self) -> bool {
        self.allow_system_snapshot
    }

    /// Records a session grant for an exact target. `"*"` grants every target
    /// for that tool kind (still subject to the hard denylist).
    pub fn set(&mut self, tool: ToolKind, target: impl AsRef<str>) {
        self.allowed
            .insert((tool, normalize_grant_target(tool, target.as_ref())));
    }

    /// Returns true when the exact tool/target pair (or a wildcard for the
    /// tool) was approved for this session.
    pub fn allow_for_session(&self, tool: ToolKind, target: &str) -> bool {
        self.allowed
            .contains(&(tool, "*".to_owned()))
            || self
                .allowed
                .contains(&(tool, normalize_grant_target(tool, target)))
    }

    pub fn clear(&mut self) {
        self.allowed.clear();
        self.allow_system_snapshot = false;
    }

    pub fn is_empty(&self) -> bool {
        self.allowed.is_empty() && !self.allow_system_snapshot
    }
}

/// Evaluates the approval matrix for a tool call.
///
/// Reads and searches inside the workspace are allowed automatically. Writes,
/// deletes, and shell commands require approval unless covered by a matching
/// session grant. Sensitive paths and destructive shell commands are denied
/// unconditionally, even when a session grant exists.
pub fn evaluate_tool_policy(
    tool: ToolKind,
    target: &str,
    grants: &SessionGrants,
) -> ApprovalDecision {
    if matches!(tool, ToolKind::Shell) {
        if is_destructive_command(target) {
            return ApprovalDecision::Deny("destructive shell command is blocked".to_owned());
        }
        if command_references_sensitive_path(target) {
            return ApprovalDecision::Deny(
                "shell command references a sensitive path".to_owned(),
            );
        }
        if is_pure_read_or_list_command(target) {
            return ApprovalDecision::Deny(
                "pure file listing/reading shell command is blocked; use built-in tools (list_dir, project_map, read_file) instead".to_owned(),
            );
        }
    } else if is_sensitive_path(target) {
        return ApprovalDecision::Deny(format!(
            "access to sensitive path is blocked: {}",
            target.trim()
        ));
    }

    match tool {
        ToolKind::Read | ToolKind::Search => ApprovalDecision::Allow,
        ToolKind::Write | ToolKind::Delete | ToolKind::Shell => {
            if grants.allow_for_session(tool, target) {
                ApprovalDecision::Allow
            } else {
                ApprovalDecision::Ask
            }
        }
    }
}

fn normalize_grant_target(tool: ToolKind, target: &str) -> String {
    let trimmed = target.trim();
    if trimmed == "*" {
        return "*".to_owned();
    }
    match tool {
        ToolKind::Shell => normalize_shell_grant_target(trimmed),
        _ => normalize_path(trimmed),
    }
}

fn parse_shell_grant_words(command: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut saw_token = false;
    for ch in command.chars() {
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                saw_token = true;
            }
            c if c.is_whitespace() => {
                if saw_token {
                    tokens.push(std::mem::take(&mut current));
                    saw_token = false;
                }
            }
            other => {
                current.push(other);
                saw_token = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if saw_token {
        tokens.push(current);
    }
    Some(tokens)
}

fn normalize_shell_grant_target(target: &str) -> String {
    let Some(tokens) = parse_shell_grant_words(target) else {
        return format!("invalid:{}", target.trim());
    };
    let Some((exe, args)) = tokens.split_first() else {
        return String::new();
    };
    let mut canonical = format!("exe:{}", normalize_path(exe));
    for arg in args {
        canonical.push('\u{1f}');
        canonical.push_str(arg);
    }
    canonical
}

/// Lexically normalizes a path for policy checks: lowercase, forward slashes,
/// collapsed `.`/`..` segments, and an optional Windows drive prefix.
fn normalize_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let lower = replaced.to_ascii_lowercase();

    let mut prefix = String::new();
    let mut rest = lower.as_str();
    let bytes = rest.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        prefix.push_str(&rest[..2]);
        rest = &rest[2..];
    }

    let absolute = rest.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => match parts.last() {
                Some(last) if *last != ".." => {
                    parts.pop();
                }
                _ => parts.push(".."),
            },
            other => parts.push(other),
        }
    }

    let mut normalized = prefix;
    if absolute {
        normalized.push('/');
    }
    normalized.push_str(&parts.join("/"));
    normalized
}

fn is_sensitive_path(target: &str) -> bool {
    let normalized = normalize_path(target);
    if normalized.is_empty() {
        return false;
    }
    let components: Vec<&str> = normalized
        .split('/')
        .filter(|component| !component.is_empty())
        .collect();

    if components.iter().any(|component| is_sensitive_filename(component)) {
        return true;
    }

    if components.iter().any(|component| {
        matches!(
            *component,
            ".ssh"
                | ".aws"
                | ".gnupg"
                | ".mozilla"
                | "google-chrome"
                | "chromium"
                | "microsoft-edge"
                | "firefox"
        ) || component.ends_with(".kdbx")
    }) {
        return true;
    }

    if components.windows(2).any(|pair| {
        matches!(
            (pair[0], pair[1]),
            ("google", "chrome")
                | ("microsoft", "edge")
                | ("mozilla", "firefox")
                | ("windows", "system32")
                | ("windows", "syswow64")
        )
    }) {
        return true;
    }

    if matches!(
        normalized.as_str(),
        "/etc/shadow" | "/etc/gshadow" | "/etc/sudoers" | "/etc/ssh"
    ) || normalized.starts_with("/etc/ssh/")
    {
        return true;
    }

    if normalized.starts_with('/')
        && matches!(components.first().copied(), Some("proc" | "sys" | "dev"))
    {
        return true;
    }

    false
}

fn command_references_sensitive_path(command: &str) -> bool {
    let normalized = command.to_ascii_lowercase().replace('\\', "/");
    const NEEDLES: &[&str] = &[
        ".ssh",
        ".aws",
        ".gnupg",
        ".kdbx",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        "secrets.json",
        "credentials.json",
        ".mozilla",
        "google-chrome",
        "chromium",
        "microsoft-edge",
        "mozilla/firefox",
        "google/chrome",
        "microsoft/edge",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/ssh",
        "windows/system32",
        "windows/syswow64",
    ];
    if NEEDLES.iter().any(|needle| normalized.contains(*needle)) {
        return true;
    }
    tokenize_command(command).iter().any(|token| {
        let base = token
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or(token)
            .to_owned();
        is_sensitive_filename(&base)
    })
}

fn is_sensitive_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == ".env" {
        return true;
    }
    if lower.starts_with(".env.") {
        return !matches!(
            lower.as_str(),
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
        );
    }
    if matches!(
        lower.as_str(),
        "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "credentials.json"
            | "secrets.json"
            | ".netrc"
            | ".npmrc"
            | ".pypirc"
            | ".git-credentials"
    ) {
        return true;
    }
    lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".pfx")
        || lower.ends_with(".p12")
}

fn is_destructive_command(command: &str) -> bool {
    let tokens = tokenize_command(command);
    if tokens.is_empty() {
        return false;
    }

    let has_command = |names: &[&str]| {
        tokens.iter().any(|token| {
            let base = token.rsplit('/').next().unwrap_or(token);
            names.contains(&base)
        })
    };

    if has_command(&["rm"]) {
        let recursive = tokens.iter().any(|token| {
            matches!(
                token.as_str(),
                "-r" | "-rf" | "-fr" | "--recursive" | "-recurse"
            )
        });
        if recursive && tokens.iter().any(|token| is_root_or_home_target(token)) {
            return true;
        }
    }

    if has_command(&["del", "erase", "rd", "rmdir"]) {
        let recursive = tokens.iter().any(|token| token == "/s");
        if recursive && tokens.iter().any(|token| is_drive_root(token)) {
            return true;
        }
    }

    if has_command(&["format"]) {
        let has_drive = tokens.iter().any(|token| is_drive_spec(token));
        if has_drive || tokens.len() == 1 {
            return true;
        }
    }

    if tokens
        .iter()
        .any(|token| token.starts_with("mkfs") || token == "mkfs")
    {
        return true;
    }

    if has_command(&["dd"]) && tokens.iter().any(|token| token.starts_with("if=")) {
        return true;
    }

    if tokens.iter().any(|token| {
        matches!(
            token.rsplit('/').next().unwrap_or(token),
            "shutdown" | "shutdown.exe" | "reboot" | "reboot.exe"
        )
    }) {
        return true;
    }

    if has_command(&["remove-item"]) {
        let recursive = tokens
            .iter()
            .any(|token| matches!(token.as_str(), "-recurse" | "-r"));
        let force = tokens
            .iter()
            .any(|token| matches!(token.as_str(), "-force" | "-fo"));
        if recursive && force && tokens.iter().any(|token| is_drive_root(token)) {
            return true;
        }
    }

    false
}

fn is_pure_read_or_list_command(command: &str) -> bool {
    const READ_LIST_CMDS: &[&str] = &[
        "ls",
        "dir",
        "tree",
        "cat",
        "head",
        "tail",
        "type",
        "get-childitem",
        "get-content",
        "gci",
        "gc",
    ];
    let mut saw_read_list = false;
    for raw_segment in command.split([';', '|', '&']) {
        let seg = raw_segment.trim();
        if seg.is_empty() {
            continue;
        }
        let Some(first) = seg.split_whitespace().next() else {
            continue;
        };
        let lowered = first
            .trim_matches(|c| c == '"' || c == '\'')
            .to_ascii_lowercase()
            .replace('\\', "/");
        let base = lowered.rsplit('/').next().unwrap_or(&lowered);
        if READ_LIST_CMDS.contains(&base) {
            saw_read_list = true;
        } else if matches!(base, "cd" | "pwd" | "pushd" | "set-location" | "sl") {
            continue;
        } else {
            return false;
        }
    }
    saw_read_list
}

fn tokenize_command(command: &str) -> Vec<String> {
    let lowered = command.to_ascii_lowercase().replace('\\', "/");
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in lowered.chars() {
        if ch.is_whitespace()
            || matches!(ch, ';' | '|' | '&' | '(' | ')' | '`' | '"' | '\'')
        {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn is_root_or_home_target(token: &str) -> bool {
    matches!(
        token,
        "/" | "/*"
            | "~"
            | "~/"
            | "~/*"
            | "$home"
            | "${home}"
            | "$home/"
            | "${home}/"
            | "/home"
            | "/home/"
            | "/users"
            | "/users/"
    ) || is_drive_root(token)
}

fn is_drive_spec(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_drive_root(token: &str) -> bool {
    if !is_drive_spec(token) {
        return false;
    }
    matches!(&token[2..], "" | "/" | "/*")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_searches_are_allowed_without_grants() {
        let grants = SessionGrants::new();
        assert_eq!(
            evaluate_tool_policy(ToolKind::Read, "src/main.rs", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Search, "notes.txt", &grants),
            ApprovalDecision::Allow
        );
    }

    #[test]
    fn writes_deletes_and_shell_require_approval_without_grants() {
        let grants = SessionGrants::new();
        assert_eq!(
            evaluate_tool_policy(ToolKind::Write, "notes.txt", &grants),
            ApprovalDecision::Ask
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Delete, "old.txt", &grants),
            ApprovalDecision::Ask
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "cargo test", &grants),
            ApprovalDecision::Ask
        );
    }

    #[test]
    fn shell_grant_quotes_and_executable_paths_do_not_collide() {
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Shell, "tool \"a b\"");
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "tool \"a b\"", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "tool a b", &grants),
            ApprovalDecision::Ask
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "other \"a b\"", &grants),
            ApprovalDecision::Ask
        );

        let mut exe_grants = SessionGrants::new();
        exe_grants.set(ToolKind::Shell, "\"/opt/tools/run\" --safe");
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "/opt/tools/run --safe", &exe_grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "run --safe", &exe_grants),
            ApprovalDecision::Ask
        );
    }

    #[test]
    fn session_grants_allow_matching_write_delete_and_shell() {
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Write, "notes.txt");
        grants.set(ToolKind::Delete, "old.txt");
        grants.set(ToolKind::Shell, "cargo test --workspace");

        assert_eq!(
            evaluate_tool_policy(ToolKind::Write, "notes.txt", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Delete, "old.txt", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "cargo test  --workspace", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Write, "other.txt", &grants),
            ApprovalDecision::Ask
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "cargo build", &grants),
            ApprovalDecision::Ask
        );
    }

    #[test]
    fn wildcard_grant_applies_to_tool_but_not_denylist() {
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Write, "*");
        assert_eq!(
            evaluate_tool_policy(ToolKind::Write, "anything.txt", &grants),
            ApprovalDecision::Allow
        );
        assert!(matches!(
            evaluate_tool_policy(ToolKind::Write, ".ssh/config", &grants),
            ApprovalDecision::Deny(_)
        ));
    }

    #[test]
    fn sensitive_paths_are_denied_even_with_session_grants() {
        let sensitive = [
            ".ssh/id_rsa",
            "C:\\Users\\user\\.aws\\credentials",
            ".gnupg/private-keys-v1.d/key",
            "secrets/vault.kdbx",
            "/home/user/.config/google-chrome/Default/Login Data",
            "C:\\Users\\user\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Login Data",
            "/home/user/.mozilla/firefox/abc.default/prefs.js",
            "/etc/shadow",
            "C:\\Windows\\System32\\drivers\\etc\\hosts",
        ];

        for path in sensitive {
            let mut grants = SessionGrants::new();
            grants.set(ToolKind::Write, path);
            grants.set(ToolKind::Delete, path);
            grants.set(ToolKind::Read, path);

            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Read, path, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "read must deny sensitive path {path}"
            );
            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Search, path, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "search must deny sensitive path {path}"
            );
            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Write, path, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "write must deny sensitive path {path}"
            );
            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Delete, path, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "delete must deny sensitive path {path}"
            );
        }
    }

    #[test]
    fn destructive_commands_are_denied_even_with_session_grants() {
        let commands = [
            "rm -rf /",
            "rm -rf ~",
            "rm -fr /*",
            "sudo rm -rf /",
            "del /s /q C:\\",
            "del /s /q c:\\*",
            "format C:",
            "mkfs.ext4 /dev/sda1",
            "dd if=/dev/zero of=/dev/sda",
            "shutdown -h now",
            "reboot",
            "Remove-Item -Recurse -Force C:\\",
        ];

        for command in commands {
            let mut grants = SessionGrants::new();
            grants.set(ToolKind::Shell, command);
            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Shell, command, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "shell must deny destructive command `{command}`"
            );
        }
    }

    #[test]
    fn shell_commands_touching_sensitive_paths_are_denied_with_grants() {
        let commands = [
            "cat ~/.ssh/id_rsa",
            "cat /home/user/.aws/credentials",
            "type C:\\Users\\user\\.aws\\credentials",
            "echo secret > vault.kdbx",
            "cat /etc/shadow",
            "dir C:\\Windows\\System32",
        ];
        for command in commands {
            let mut grants = SessionGrants::new();
            grants.set(ToolKind::Shell, command);
            assert!(
                matches!(
                    evaluate_tool_policy(ToolKind::Shell, command, &grants),
                    ApprovalDecision::Deny(_)
                ),
                "shell must deny sensitive path access in `{command}`"
            );
        }
    }

    #[test]
    fn benign_shell_commands_respect_grants() {
        let mut grants = SessionGrants::new();
        grants.set(ToolKind::Shell, "cargo test --workspace");
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "cargo test --workspace", &grants),
            ApprovalDecision::Allow
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "echo hello", &grants),
            ApprovalDecision::Ask
        );
        assert_eq!(
            evaluate_tool_policy(ToolKind::Shell, "cargo test 2>&1 | tail -n 20", &grants),
            ApprovalDecision::Ask
        );
    }

    #[test]
    fn pure_listing_and_reading_shell_commands_are_denied() {
        let commands = [
            "ls",
            "ls -la",
            "dir /s",
            "tree -L 2",
            "cat Cargo.toml",
            "head -n 20 src/lib.rs",
            "tail -n 20 src/lib.rs",
            "type README.md",
            "Get-ChildItem -Recurse",
            "Get-Content Cargo.toml",
            "gci",
            "gc README.md",
            "cd src && ls -la",
        ];
        for command in commands {
            let mut grants = SessionGrants::new();
            grants.set(ToolKind::Shell, command);
            match evaluate_tool_policy(ToolKind::Shell, command, &grants) {
                ApprovalDecision::Deny(msg) => {
                    assert!(
                        msg.contains("list_dir") || msg.contains("read_file"),
                        "unexpected deny message for `{command}`: {msg}"
                    );
                }
                other => panic!("expected Deny for `{command}`, got {other:?}"),
            }
        }
    }

    #[test]
    fn path_and_command_normalization_edge_cases() {
        assert!(is_destructive_command("rm -rf ~/"));
        assert!(is_destructive_command("rm -rf $HOME"));
        assert!(is_destructive_command("rm -rf C:\\"));
        assert!(!is_destructive_command("rm -rf ./build"));
        assert!(!is_destructive_command("rm notes.txt"));
        assert!(is_destructive_command("format"));
        assert!(!is_destructive_command("echo format documentation"));
        assert!(!is_destructive_command("cargo build"));
        assert!(!is_sensitive_path("src/main.rs"));
        assert!(!is_sensitive_path("docs/.ssh-guide.md"));
    }
}
