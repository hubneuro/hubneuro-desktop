//! Windows system-impact classification and one-shot spawn authorization.
//!
//! Broad session grants and generic `ApprovalDecision::Allow` never authorize
//! OS-level mutations. Commands are inspected as a whole (including compound
//! shells and nested interpreters) and the highest-risk segment wins.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Instant;

use crate::security::policy::ApprovalDecision;
use crate::security::{digest_bytes, Digest, Rev, WorkspaceJail};

const MAX_SHELL_DEPTH: usize = 8;
const BINDING_DOMAIN: &[u8] = b"hubneuro.system-impact.command.v1\0";

/// Exact fixed PowerShell console UTF-8 encoding prelude used when preparing
/// Windows cmdlet fallbacks inside `PreparedSpawn` (included in `plan.argv` and `binding`).
pub const WINDOWS_UTF8_PRELUDE: &str = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.UTF8Encoding]::new($false); ";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Surface {
    Registry,
    Driver,
    UserPath,
    MachinePath,
    Store,
    CodePage,
    Security,
    Services,
    UnknownShell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Impact {
    Workspace,
    ReadOnlySystem(Surface),
    ConfirmOnce(Surface),
    Refuse(Surface),
    Unclassified,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub executable: PathBuf,
    pub argv: Vec<OsString>,
    pub cwd: PathBuf,
    pub script_rev: Option<Rev>,
    pub env_digest: Digest,
}

impl std::fmt::Debug for CommandSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandSpec")
            .field("executable", &self.executable)
            .field("argv_len", &self.argv.len())
            .field("cwd", &self.cwd)
            .field("script_rev_set", &self.script_rev.is_some())
            .field("env_digest_set", &true)
            .finish()
    }
}

/// One-shot system-impact permit bound to one exact command and turn.
/// Deliberately not `Clone` and only constructible inside `hubneuro-core`
/// by the pending-approval owner when consuming an explicit one-shot reply;
/// `SessionGrants` and `ApprovalDecision::Allow` cannot synthesize one.
pub struct SystemPermit {
    turn: u64,
    binding: Digest,
    expires: Instant,
}

impl std::fmt::Debug for SystemPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemPermit")
            .field("turn", &self.turn)
            .field(
                "binding_prefix",
                &format_args!(
                    "{:02x}{:02x}{:02x}{:02x}",
                    self.binding[0], self.binding[1], self.binding[2], self.binding[3]
                ),
            )
            .field("expires", &self.expires)
            .finish()
    }
}

impl SystemPermit {
    /// Crate-private issuer called solely when the approval registry consumes
    /// an explicit `ApprovalReply::Once(id)` for a pending `ConfirmOnce` plan.
    pub(crate) fn issue_for_binding(turn: u64, binding: Digest, expires: Instant) -> Self {
        Self {
            turn,
            binding,
            expires,
        }
    }

    pub fn turn(&self) -> u64 {
        self.turn
    }

    pub fn binding(&self) -> Digest {
        self.binding
    }

    pub fn expires(&self) -> Instant {
        self.expires
    }
}

/// Proof that a command was authorized for spawning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunPermit {
    impact: Impact,
    turn: u64,
}

impl RunPermit {
    pub fn impact(&self) -> Impact {
        self.impact
    }

    pub fn turn(&self) -> u64 {
        self.turn
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImpactError {
    #[error("system surface {0:?} mutation is refused")]
    Refused(Surface),
    #[error("system surface {0:?} requires an explicit one-shot permit")]
    MissingPermit(Surface),
    #[error("unclassified command requires an explicit one-shot permit")]
    UnclassifiedRequiresPermit,
    #[error("approval is required before spawning a command")]
    ApprovalRequired,
    #[error("command approval was denied: {0}")]
    Denied(String),
    #[error("system permit does not match this command")]
    BindingMismatch,
    #[error("system permit does not match this turn")]
    TurnMismatch,
    #[error("system permit has expired")]
    Expired,
}

/// Deterministic SHA-256 binding over executable, argv, cwd, script revision,
/// and environment digest.
pub fn command_binding(spec: &CommandSpec) -> Digest {
    let mut buf = Vec::new();
    buf.extend_from_slice(BINDING_DOMAIN);
    push_bytes(&mut buf, spec.executable.as_os_str().as_encoded_bytes());
    buf.extend_from_slice(&(spec.argv.len() as u64).to_le_bytes());
    for arg in &spec.argv {
        push_bytes(&mut buf, arg.as_os_str().as_encoded_bytes());
    }
    push_bytes(&mut buf, spec.cwd.as_os_str().as_encoded_bytes());
    match spec.script_rev {
        None => buf.push(0),
        Some(Rev::Missing) => {
            buf.push(1);
            buf.push(0);
        }
        Some(Rev::Present(digest)) => {
            buf.push(1);
            buf.push(1);
            buf.extend_from_slice(&digest);
        }
    }
    buf.extend_from_slice(&spec.env_digest);
    digest_bytes(&buf)
}

fn push_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// Classifies the full command, including compound segments and nested
/// interpreters. `root` is accepted for workspace-aware callers; classification
/// itself is intentionally workspace-independent so system surfaces cannot be
/// hidden behind a workspace working directory.
pub fn classify(spec: &CommandSpec, _root: &WorkspaceJail) -> Impact {
    classify_spec(spec)
}

/// Validates the one-shot permit and approval, then checks the command impact.
/// Hard-refused surfaces can never be spawned even with a permit.
pub fn authorize_spawn(
    spec: &CommandSpec,
    turn: u64,
    decision: ApprovalDecision,
    permit: Option<SystemPermit>,
) -> Result<RunPermit, ImpactError> {
    let binding = command_binding(spec);
    let mut permit_valid = false;
    if let Some(permit) = permit {
        if permit.binding != binding {
            return Err(ImpactError::BindingMismatch);
        }
        if permit.turn != turn {
            return Err(ImpactError::TurnMismatch);
        }
        if Instant::now() >= permit.expires {
            return Err(ImpactError::Expired);
        }
        permit_valid = true;
    }

    match decision {
        ApprovalDecision::Deny(message) => return Err(ImpactError::Denied(message)),
        ApprovalDecision::Ask => return Err(ImpactError::ApprovalRequired),
        ApprovalDecision::Allow => {}
    }

    let impact = classify_spec(spec);
    match impact {
        Impact::Refuse(surface) => Err(ImpactError::Refused(surface)),
        Impact::ConfirmOnce(surface) => {
            if permit_valid {
                Ok(RunPermit { impact, turn })
            } else {
                Err(ImpactError::MissingPermit(surface))
            }
        }
        Impact::Unclassified => {
            // B4: fail-closed — Unclassified commands never receive execution
            // authority even if a caller passes a SystemPermit.
            if permit_valid {
                Err(ImpactError::Refused(Surface::UnknownShell))
            } else {
                Err(ImpactError::UnclassifiedRequiresPermit)
            }
        }
        Impact::Workspace | Impact::ReadOnlySystem(_) => Ok(RunPermit { impact, turn }),
    }
}

fn classify_spec(spec: &CommandSpec) -> Impact {
    let executable_raw = spec.executable.to_string_lossy().into_owned();
    let executable_name = normalize_program(&executable_raw);
    let args: Vec<String> = spec
        .argv
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();

    if is_script_name(&executable_raw) && !is_shell_interpreter(&executable_name) {
        return Impact::Unclassified;
    }
    if is_shell_interpreter(&executable_name) {
        return classify_shell(&executable_name, &args, 0);
    }

    let mut tokens = Vec::with_capacity(args.len() + 1);
    tokens.push(executable_raw);
    tokens.extend(args);
    classify_tokens(&tokens, 0)
}

fn classify_shell(name: &str, args: &[String], depth: usize) -> Impact {
    if depth > MAX_SHELL_DEPTH {
        return Impact::Refuse(Surface::UnknownShell);
    }
    let lower: Vec<String> = args
        .iter()
        .map(|arg| trim_token(arg).to_ascii_lowercase())
        .collect();

    match name {
        "powershell" | "pwsh" => {
            if lower.iter().any(|arg| {
                matches!(
                    arg.as_str(),
                    "-encodedcommand" | "-encoded" | "-enc" | "-ec" | "-e" | "/encodedcommand"
                )
            }) {
                return Impact::Refuse(Surface::UnknownShell);
            }
            if lower
                .iter()
                .any(|arg| matches!(arg.as_str(), "-file" | "-f"))
            {
                return Impact::Unclassified;
            }
            if let Some(pos) = lower
                .iter()
                .position(|arg| matches!(arg.as_str(), "-command" | "-c" | "/c"))
            {
                let Some(command) = args.get(pos + 1) else {
                    return Impact::Unclassified;
                };
                let text = if pos + 1 == args.len() - 1 {
                    command.clone()
                } else {
                    args[pos + 1..].join(" ")
                };
                return classify_command_text(&text, depth + 1);
            }
            if args.is_empty() {
                return Impact::Unclassified;
            }
            classify_command_text(&args.join(" "), depth + 1)
        }
        "cmd" => {
            if let Some(pos) = lower
                .iter()
                .position(|arg| matches!(arg.as_str(), "/c" | "/k" | "-c"))
            {
                if pos + 1 >= args.len() {
                    return Impact::Unclassified;
                }
                return classify_command_text(&args[pos + 1..].join(" "), depth + 1);
            }
            Impact::Unclassified
        }
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" => {
            if let Some(pos) = args
                .iter()
                .position(|arg| is_shell_command_flag(&trim_token(arg)))
            {
                if pos + 1 >= args.len() {
                    return Impact::Unclassified;
                }
                return classify_command_text(&args[pos + 1..].join(" "), depth + 1);
            }
            Impact::Unclassified
        }
        _ => Impact::Workspace,
    }
}

fn is_shell_command_flag(raw: &str) -> bool {
    raw.starts_with('-')
        && !raw.starts_with("--")
        && raw[1..].chars().any(|ch| ch == 'c' || ch == 'C')
}

fn classify_command_text(text: &str, depth: usize) -> Impact {
    if depth > MAX_SHELL_DEPTH {
        return Impact::Refuse(Surface::UnknownShell);
    }
    let trimmed = text.trim();
    let trimmed = trimmed
        .strip_prefix(WINDOWS_UTF8_PRELUDE)
        .map(str::trim)
        .unwrap_or(trimmed);
    if is_process_utf8_encoding_only(trimmed) {
        return Impact::Workspace;
    }
    let has_opaque_syntax = has_unclosed_quote(trimmed) || has_subshell_or_redirection(trimmed);
    let segments = split_segments(trimmed);
    if segments.is_empty() {
        return Impact::Unclassified;
    }
    let mut result = Impact::Workspace;
    for tokens in &segments {
        if tokens.is_empty() {
            continue;
        }
        let impact = classify_tokens(tokens, depth);
        result = max_impact(result, impact);
        if matches!(result, Impact::Refuse(_)) {
            return result;
        }
    }
    // B4: compound commands, subshells, redirections, and unclosed quotes
    // never elevate to Workspace (specific Refuse/ConfirmOnce risk is preserved).
    if (segments.len() > 1 || has_opaque_syntax)
        && matches!(result, Impact::Workspace | Impact::ReadOnlySystem(_))
    {
        return Impact::Unclassified;
    }
    result
}

fn is_process_utf8_encoding_only(trimmed: &str) -> bool {
    let compact: String = trimmed
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    compact == "[console]::outputencoding=[system.text.encoding]::utf8"
}

fn has_unclosed_quote(input: &str) -> bool {
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match (quote, ch) {
            (Some(active), c) if c == active => quote = None,
            (None, '"') | (None, '\'') => quote = Some(ch),
            _ => {}
        }
    }
    quote.is_some()
}

fn has_subshell_or_redirection(input: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            } else if active == '"' && (ch == '`' || (ch == '$' && chars.peek() == Some(&'('))) {
                return true;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '`' | '(' | ')' | '{' | '}' | '>' | '<' => return true,
            '$' if matches!(chars.peek(), Some('(') | Some('{')) => return true,
            _ => {}
        }
    }
    false
}

fn split_segments(input: &str) -> Vec<Vec<String>> {
    let mut segments = Vec::new();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }

        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | ')' => flush_token(&mut tokens, &mut current),
            ';' | '\n' | '\r' => {
                flush_token(&mut tokens, &mut current);
                flush_segment(&mut segments, &mut tokens);
            }
            '&' => {
                if chars.peek() == Some(&'&') {
                    chars.next();
                }
                flush_token(&mut tokens, &mut current);
                flush_segment(&mut segments, &mut tokens);
            }
            '|' => {
                if chars.peek() == Some(&'|') {
                    chars.next();
                }
                flush_token(&mut tokens, &mut current);
                flush_segment(&mut segments, &mut tokens);
            }
            c if c.is_whitespace() => flush_token(&mut tokens, &mut current),
            other => current.push(other),
        }
    }
    flush_token(&mut tokens, &mut current);
    flush_segment(&mut segments, &mut tokens);
    segments
}

fn flush_token(tokens: &mut Vec<String>, current: &mut String) {
    if !current.is_empty() {
        tokens.push(std::mem::take(current));
    }
}

fn flush_segment(segments: &mut Vec<Vec<String>>, tokens: &mut Vec<String>) {
    if !tokens.is_empty() {
        segments.push(std::mem::take(tokens));
    }
}

fn classify_tokens(raw_tokens: &[String], depth: usize) -> Impact {
    if depth > MAX_SHELL_DEPTH {
        return Impact::Refuse(Surface::UnknownShell);
    }
    if raw_tokens.is_empty() {
        return Impact::Workspace;
    }

    let mut start = 0usize;
    let mut saw_sudo = false;
    while start < raw_tokens.len() {
        let raw = trim_token(&raw_tokens[start]);
        let token = raw.trim_start_matches('@').trim();
        if token.is_empty() || matches_ignore_case(token, &["call"]) {
            start += 1;
        } else if token.eq_ignore_ascii_case("sudo") {
            saw_sudo = true;
            start += 1;
        } else {
            break;
        }
    }
    if start >= raw_tokens.len() {
        return Impact::Unclassified;
    }

    let first = &raw_tokens[start];
    let args = &raw_tokens[start + 1..];
    let raw_lower = raw_tokens.join(" ").to_ascii_lowercase();
    let first_owned = trim_token(first);
    let first_trimmed = first_owned.trim_start_matches('@').trim();

    if is_script_name(first_trimmed) {
        return Impact::Unclassified;
    }
    if first_trimmed.starts_with('$') || first_trimmed.starts_with('%') {
        return Impact::Unclassified;
    }

    let command = normalize_program(first_trimmed);
    if is_shell_interpreter(&command) {
        let shell_args: Vec<String> = args.iter().map(|arg| trim_token(arg)).collect();
        return classify_shell(&command, &shell_args, depth);
    }

    if matches!(
        command.as_str(),
        "iex" | "invoke-expression" | "eval" | "invoke-command"
    ) {
        return Impact::Refuse(Surface::UnknownShell);
    }

    if tokens_call_env_set(raw_tokens) {
        if raw_lower.contains("machine") {
            return Impact::Refuse(Surface::MachinePath);
        }
        if raw_lower.contains("user") {
            return Impact::ConfirmOnce(Surface::UserPath);
        }
        return Impact::Unclassified;
    }
    if tokens_call_env_get(raw_tokens)
        || matches!(command.as_str(), "env" | "printenv" | "set")
        || args_expand_env(args)
    {
        return Impact::Unclassified;
    }

    match command.as_str() {
        "reg" => return classify_reg(args, &raw_lower),
        "setx" => return classify_setx(args),
        "pnputil" => return Impact::Refuse(Surface::Driver),
        "takeown" => return Impact::Refuse(Surface::Security),
        "icacls" => return classify_icacls(args),
        "netsh" => return classify_netsh(args),
        "sc" => return classify_sc(args),
        "net" => return classify_net(args),
        "chcp" => return Impact::Refuse(Surface::CodePage),
        "wsreset" => return Impact::Refuse(Surface::Store),
        "winget" => return classify_winget(args),
        "remove-pnpdevice" | "disable-pnpdevice" | "enable-pnpdevice"
        | "restart-pnpdevice" | "set-pnpdevice" => {
            return Impact::Refuse(Surface::Driver);
        }
        "get-pnpdevice" => return Impact::ReadOnlySystem(Surface::Driver),
        "set-executionpolicy" | "set-mppreference" | "add-mppreference"
        | "remove-mppreference" | "set-acl" | "set-processmitigation"
        | "enable-windowsoptionalfeature" | "disable-windowsoptionalfeature" => {
            return Impact::Refuse(Surface::Security);
        }
        "get-executionpolicy" | "get-mppreference" | "get-acl" => {
            return Impact::ReadOnlySystem(Surface::Security);
        }
        "remove-appxpackage" | "remove-appxprovisionedpackage" | "add-appxpackage"
        | "add-appxprovisionedpackage" | "reset-appxpackage" | "set-appxdefaultvolume" => {
            return Impact::Refuse(Surface::Store);
        }
        "get-appxpackage" | "get-appxprovisionedpackage" => {
            return Impact::ReadOnlySystem(Surface::Store);
        }
        "stop-service" | "set-service" | "restart-service" | "start-service"
        | "remove-service" | "new-service" | "suspend-service" | "resume-service" => {
            return Impact::Refuse(Surface::Services);
        }
        "get-service" => return Impact::ReadOnlySystem(Surface::Services),
        "wscript" | "cscript" | "mshta" | "rundll32" | "regsvr32" => {
            return Impact::Unclassified;
        }
        _ => {}
    }

    if matches!(
        command.as_str(),
        "set-itemproperty"
            | "new-itemproperty"
            | "remove-itemproperty"
            | "clear-itemproperty"
            | "rename-itemproperty"
            | "set-item"
            | "new-item"
            | "remove-item"
            | "rename-item"
            | "move-item"
            | "copy-item"
    ) && is_registry_target(&raw_lower)
    {
        return classify_registry_target(&raw_lower);
    }
    if matches!(
        command.as_str(),
        "get-itemproperty" | "get-item" | "get-childitem" | "gci"
    ) && is_registry_target(&raw_lower)
    {
        return Impact::ReadOnlySystem(Surface::Registry);
    }

    if !saw_sudo && is_safe_direct_workspace_command(&command, args) {
        Impact::Workspace
    } else {
        Impact::Unclassified
    }
}

fn tokens_call_env_set(raw_tokens: &[String]) -> bool {
    raw_tokens.iter().any(|raw| {
        let lower = trim_token(raw).to_ascii_lowercase();
        lower.starts_with("[environment]::setenvironmentvariable")
            || lower.starts_with("[system.environment]::setenvironmentvariable")
            || lower.starts_with("set-environmentvariable")
            || lower.starts_with("setenvironmentvariable")
    })
}

fn tokens_call_env_get(raw_tokens: &[String]) -> bool {
    raw_tokens.iter().any(|raw| {
        let lower = trim_token(raw).to_ascii_lowercase();
        lower.starts_with("[environment]::getenvironmentvariable")
            || lower.starts_with("[system.environment]::getenvironmentvariable")
            || lower.starts_with("get-environmentvariable")
            || lower.starts_with("getenvironmentvariable")
    })
}

fn args_expand_env(args: &[String]) -> bool {
    args.iter().any(|arg| {
        let lower = arg.to_ascii_lowercase();
        lower.contains("$env:") || lower.contains("${env:") || lower.matches('%').count() >= 2
    })
}

fn is_safe_direct_workspace_command(command: &str, args: &[String]) -> bool {
    let lower_args: Vec<String> = args
        .iter()
        .map(|arg| trim_token(arg).to_ascii_lowercase())
        .collect();
    if args_expand_env(args) {
        return false;
    }
    match command {
        "node" => is_safe_node_syntax_check(&lower_args, args),
        "rg" => !lower_args.iter().any(|arg| {
            matches!(arg.as_str(), "--pre" | "--pre-glob") || arg.starts_with("--pre=")
        }),
        "fd" => !lower_args.iter().any(|arg| {
            matches!(arg.as_str(), "-x" | "--exec" | "-X" | "--exec-batch")
        }),
        "jq" | "echo" | "printf" | "write-output" | "sleep" | "start-sleep" | "true"
        | "false" | "pwd" | "whoami" | "which" | "where" | "test" => true,
        _ => false,
    }
}

fn is_safe_node_syntax_check(lower_args: &[String], raw_args: &[String]) -> bool {
    if lower_args.len() != 2 || lower_args[0] != "--check" {
        return false;
    }
    let target = trim_token(&raw_args[1]);
    if target.is_empty()
        || target.starts_with('-')
        || target.starts_with('/')
        || target.starts_with('\\')
        || target.contains(':')
        || target.contains('\0')
        || target.split(['/', '\\']).any(|seg| seg == "..")
    {
        return false;
    }
    let lower_target = target.to_ascii_lowercase();
    let has_js_ext = lower_target.ends_with(".js")
        || lower_target.ends_with(".mjs")
        || lower_target.ends_with(".cjs");
    if !has_js_ext {
        return false;
    }
    let path = std::path::Path::new(&target);
    !path.is_absolute()
        && !path.has_root()
        && !path.components().any(|c| {
            matches!(
                c,
                std::path::Component::RootDir
                    | std::path::Component::ParentDir
                    | std::path::Component::Prefix(_)
            )
        })
}

fn classify_reg(args: &[String], raw_lower: &str) -> Impact {
    let sub = args
        .iter()
        .map(|arg| trim_token(arg).to_ascii_lowercase())
        .find(|arg| !arg.starts_with('-'));
    match sub.as_deref() {
        Some("query" | "compare") => Impact::ReadOnlySystem(Surface::Registry),
        Some("export" | "save") => Impact::Unclassified,
        Some("add" | "delete" | "import" | "copy" | "restore" | "load" | "unload") => {
            classify_registry_target(raw_lower)
        }
        _ => Impact::Unclassified,
    }
}

fn is_registry_target(raw_lower: &str) -> bool {
    [
        "hklm:",
        "hkcu:",
        "hkcr:",
        "hku:",
        "hkcc:",
        "registry::",
        "hkey_local_machine",
        "hkey_current_user",
        "hkey_classes_root",
        "hkey_users",
        "hkey_current_config",
    ]
    .iter()
    .any(|marker| raw_lower.contains(marker))
}

fn classify_registry_target(raw_lower: &str) -> Impact {
    if raw_lower.contains("oemcp")
        || (raw_lower.contains("codepage") && raw_lower.contains("nls"))
    {
        Impact::Refuse(Surface::CodePage)
    } else {
        Impact::Refuse(Surface::Registry)
    }
}

fn classify_setx(args: &[String]) -> Impact {
    if args.iter().any(|arg| {
        let lower = trim_token(arg).to_ascii_lowercase();
        lower == "/m" || lower == "-m"
    }) {
        Impact::Refuse(Surface::MachinePath)
    } else {
        Impact::ConfirmOnce(Surface::UserPath)
    }
}

fn classify_icacls(args: &[String]) -> Impact {
    let mutates = args.iter().any(|arg| {
        let lower = trim_token(arg).to_ascii_lowercase();
        [
            "/grant",
            "/deny",
            "/remove",
            "/setowner",
            "/reset",
            "/restore",
            "/setintegritylevel",
            "/inheritance",
        ]
        .iter()
        .any(|flag| lower.starts_with(flag))
    });
    if mutates {
        Impact::Refuse(Surface::Security)
    } else {
        Impact::ReadOnlySystem(Surface::Security)
    }
}

fn classify_netsh(args: &[String]) -> Impact {
    let lower: Vec<String> = args
        .iter()
        .map(|arg| trim_token(arg).to_ascii_lowercase())
        .collect();
    if let Some(pos) = lower.iter().position(|arg| arg == "advfirewall") {
        let reads = lower
            .get(pos + 1)
            .is_some_and(|next| matches!(next.as_str(), "show" | "dump"));
        return if reads {
            Impact::ReadOnlySystem(Surface::Security)
        } else {
            Impact::Refuse(Surface::Security)
        };
    }
    if lower.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "set" | "add" | "delete" | "reset" | "import" | "install"
        )
    }) {
        Impact::Refuse(Surface::Security)
    } else if lower
        .iter()
        .any(|arg| matches!(arg.as_str(), "show" | "dump" | "list"))
    {
        Impact::ReadOnlySystem(Surface::Security)
    } else {
        Impact::Unclassified
    }
}

fn classify_sc(args: &[String]) -> Impact {
    let lower: Vec<String> = args
        .iter()
        .map(|arg| trim_token(arg).to_ascii_lowercase())
        .collect();
    let Some(sub) = lower.first().map(String::as_str) else {
        return Impact::Unclassified;
    };
    match sub {
        "query" | "queryex" | "qc" | "qdescription" | "qfailure" | "qprivs"
        | "getdisplayname" | "getkeyname" | "enumdepend" => {
            Impact::ReadOnlySystem(Surface::Services)
        }
        "stop" | "delete" | "config" | "start" | "pause" | "continue" | "failure"
        | "failureflag" | "sdset" | "privs" | "create" | "description" | "managed"
        | "sidtype" => {
            if sub == "config"
                && lower.iter().any(|arg| {
                    arg.contains("driver")
                        || arg.contains("kernel")
                        || arg.contains("filesys")
                        || arg.contains("own")
                })
            {
                Impact::Refuse(Surface::Driver)
            } else {
                Impact::Refuse(Surface::Services)
            }
        }
        _ => Impact::Unclassified,
    }
}

fn classify_net(args: &[String]) -> Impact {
    let mutates = args.first().is_some_and(|arg| {
        let lower = trim_token(arg).to_ascii_lowercase();
        matches!(lower.as_str(), "stop" | "start" | "pause" | "continue")
    });
    if mutates {
        Impact::Refuse(Surface::Services)
    } else {
        Impact::Unclassified
    }
}

fn classify_winget(args: &[String]) -> Impact {
    let lower: Vec<String> = args
        .iter()
        .map(|arg| trim_token(arg).to_ascii_lowercase())
        .collect();
    if lower.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "uninstall" | "remove" | "install" | "upgrade" | "update" | "repair" | "reset"
        )
    }) {
        return Impact::Refuse(Surface::Store);
    }
    if lower
        .iter()
        .any(|arg| matches!(arg.as_str(), "list" | "search" | "show" | "info"))
    {
        return Impact::ReadOnlySystem(Surface::Store);
    }
    Impact::Unclassified
}

fn max_impact(left: Impact, right: Impact) -> Impact {
    if impact_rank(right) > impact_rank(left) {
        right
    } else {
        left
    }
}

fn impact_rank(impact: Impact) -> u8 {
    match impact {
        Impact::Workspace => 0,
        Impact::ReadOnlySystem(_) => 1,
        Impact::ConfirmOnce(_) => 2,
        Impact::Unclassified => 3,
        Impact::Refuse(_) => 4,
    }
}

fn is_shell_interpreter(name: &str) -> bool {
    matches!(
        name,
        "cmd" | "powershell" | "pwsh" | "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish"
    )
}

fn is_script_name(raw: &str) -> bool {
    let lower = trim_token(raw).to_ascii_lowercase();
    [".ps1", ".bat", ".cmd", ".sh", ".zsh", ".fish"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn normalize_program(raw: &str) -> String {
    let owned = trim_token(raw);
    let trimmed = owned.trim_start_matches('@').trim();
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let mut lower = base.to_ascii_lowercase();
    for ext in [".exe", ".com", ".cmd", ".bat"] {
        if lower.ends_with(ext) {
            lower.truncate(lower.len() - ext.len());
            break;
        }
    }
    lower
}

fn trim_token(raw: &str) -> String {
    raw.trim()
        .trim_matches(|ch| ch == '"' || ch == '\'')
        .trim()
        .to_owned()
}

fn matches_ignore_case(raw: &str, values: &[&str]) -> bool {
    values.iter().any(|value| raw.eq_ignore_ascii_case(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn jail() -> WorkspaceJail {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hubneuro-system-impact-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp root");
        let jail = WorkspaceJail::new(&path).expect("create jail");
        let _ = std::fs::remove_dir(&path);
        jail
    }

    fn spec(exe: &str, args: &[&str]) -> CommandSpec {
        CommandSpec {
            executable: PathBuf::from(exe),
            argv: args.iter().map(OsString::from).collect(),
            cwd: PathBuf::from("."),
            script_rev: None,
            env_digest: [0u8; 32],
        }
    }

    fn impact(exe: &str, args: &[&str]) -> Impact {
        classify(&spec(exe, args), &jail())
    }

    #[test]
    fn workspace_commands_are_allowed() {
        let root = jail();
        let rg = spec("rg", &["pattern", "."]);
        assert_eq!(classify(&rg, &root), Impact::Workspace);
        assert!(authorize_spawn(&rg, 1, ApprovalDecision::Allow, None).is_ok());
        assert!(authorize_spawn(&rg, 1, ApprovalDecision::Ask, None).is_err());
        assert!(authorize_spawn(
            &rg,
            1,
            ApprovalDecision::Deny("no".to_owned()),
            None
        )
        .is_err());
    }

    #[test]
    fn env_reads_exports_scripts_and_build_hooks_fail_closed() {
        for (exe, args) in [
            ("env", vec![]),
            ("printenv", vec!["PATH"]),
            ("set", vec![]),
            ("cmd", vec!["/c", "echo %PATH%"]),
            ("powershell", vec!["-Command", "$env:PATH"]),
            (
                "powershell",
                vec!["-Command", "[Environment]::GetEnvironmentVariable('Path')"],
            ),
            ("reg", vec!["export", "HKCU\\Software\\X", "out.reg"]),
            ("reg", vec!["save", "HKLM\\Software", "out.hiv"]),
            ("python", vec!["script.py"]),
            ("python3", vec!["-c", "print(1)"]),
            ("node", vec!["script.js"]),
            ("node", vec!["--check", "../escape.js"]),
            ("node", vec!["--check", "src\\..\\escape.js"]),
            ("node", vec!["--check", "/tmp/escape.js"]),
            ("node", vec!["--check", "\\tmp\\escape.js"]),
            ("node", vec!["--check", "C:\\tmp\\escape.js"]),
            ("node", vec!["--check", "C:escape.js"]),
            ("node", vec!["--check", "\\\\server\\share\\escape.js"]),
            ("node", vec!["--check", "src/app.js:stream"]),
            ("node", vec!["--check", "-e"]),
            ("node", vec!["--check", "a.js", "b.js"]),
            ("npm", vec!["run", "build"]),
            ("make", vec!["all"]),
            ("cargo", vec!["test"]),
            ("cargo", vec!["run"]),
            ("git", vec!["commit", "-m", "x"]),
            ("rg", vec!["--pre", "sh", "pattern"]),
            ("fd", vec!["--exec", "sh"]),
        ] {
            assert_eq!(
                impact(exe, &args),
                Impact::Unclassified,
                "expected fail-closed: {exe} {args:?}"
            );
        }
        assert_eq!(impact("node", &["--check", "src/app.js"]), Impact::Workspace);
        assert_eq!(
            impact(
                "powershell",
                &["-Command", "[Environment]::SetEnvironmentVariable('Path','X','User')"]
            ),
            Impact::ConfirmOnce(Surface::UserPath)
        );
    }

    #[test]
    fn registry_writes_refused_and_queries_read_only() {
        assert_eq!(
            impact("reg", &["add", "HKCU\\Software\\X", "/v", "A", "/d", "1"]),
            Impact::Refuse(Surface::Registry)
        );
        assert_eq!(
            impact("reg.exe", &["delete", "HKLM\\Software\\X", "/f"]),
            Impact::Refuse(Surface::Registry)
        );
        assert_eq!(
            impact("reg", &["import", "x.reg"]),
            Impact::Refuse(Surface::Registry)
        );
        assert_eq!(
            impact("reg", &["query", "HKLM\\Software\\X"]),
            Impact::ReadOnlySystem(Surface::Registry)
        );
        assert_eq!(
            impact(
                "powershell",
                &["-Command", "Set-ItemProperty -Path HKLM:\\Software\\X -Name A -Value 1"]
            ),
            Impact::Refuse(Surface::Registry)
        );
    }

    #[test]
    fn drivers_are_refused() {
        assert_eq!(
            impact("pnputil", &["/add-driver", "x.inf", "/install"]),
            Impact::Refuse(Surface::Driver)
        );
        assert_eq!(
            impact("powershell", &["-Command", "Remove-PnpDevice -InstanceId X"]),
            Impact::Refuse(Surface::Driver)
        );
        assert_eq!(
            impact("sc", &["config", "beacon", "type=", "kernel"]),
            Impact::Refuse(Surface::Driver)
        );
    }

    #[test]
    fn user_and_machine_path_are_distinguished() {
        assert_eq!(
            impact("setx", &["/M", "PATH", "C:\\Tools"]),
            Impact::Refuse(Surface::MachinePath)
        );
        assert_eq!(
            impact("setx", &["PATH", "C:\\Tools"]),
            Impact::ConfirmOnce(Surface::UserPath)
        );
        assert_eq!(
            impact(
                "powershell",
                &["-Command", "[Environment]::SetEnvironmentVariable('Path','X','Machine')"]
            ),
            Impact::Refuse(Surface::MachinePath)
        );
        assert_eq!(
            impact(
                "powershell",
                &["-Command", "[Environment]::SetEnvironmentVariable('Path','X','User')"]
            ),
            Impact::ConfirmOnce(Surface::UserPath)
        );
    }

    #[test]
    fn store_mutations_are_refused() {
        assert_eq!(impact("wsreset", &[]), Impact::Refuse(Surface::Store));
        assert_eq!(
            impact("powershell", &["-Command", "Remove-AppxPackage X"]),
            Impact::Refuse(Surface::Store)
        );
        assert_eq!(
            impact("winget", &["uninstall", "X"]),
            Impact::Refuse(Surface::Store)
        );
        assert_eq!(
            impact(
                "powershell",
                &["-Command", "Get-AppxPackage X | Remove-AppxPackage"]
            ),
            Impact::Refuse(Surface::Store)
        );
    }

    #[test]
    fn security_acl_and_service_mutations_are_refused() {
        assert_eq!(impact("takeown", &["/f", "C:\\X"]), Impact::Refuse(Surface::Security));
        assert_eq!(
            impact("icacls", &["C:\\X", "/grant", "Everyone:F"]),
            Impact::Refuse(Surface::Security)
        );
        assert_eq!(
            impact("icacls", &["C:\\X"]),
            Impact::ReadOnlySystem(Surface::Security)
        );
        assert_eq!(
            impact("powershell", &["-Command", "Set-ExecutionPolicy Bypass"]),
            Impact::Refuse(Surface::Security)
        );
        assert_eq!(
            impact("powershell", &["-Command", "Set-MpPreference -DisableRealtimeMonitoring $true"]),
            Impact::Refuse(Surface::Security)
        );
        assert_eq!(
            impact("netsh", &["advfirewall", "set", "allprofiles", "state", "off"]),
            Impact::Refuse(Surface::Security)
        );
        assert_eq!(
            impact("sc", &["stop", "wuauserv"]),
            Impact::Refuse(Surface::Services)
        );
        assert_eq!(
            impact("powershell", &["-Command", "Stop-Service wuauserv"]),
            Impact::Refuse(Surface::Services)
        );
        assert_eq!(
            impact("powershell", &["-Command", "Set-Service wuauserv -StartupType Disabled"]),
            Impact::Refuse(Surface::Services)
        );
        assert_eq!(
            impact("sc", &["query", "wuauserv"]),
            Impact::ReadOnlySystem(Surface::Services)
        );
    }

    #[test]
    fn code_page_and_process_encoding_are_separated() {
        assert_eq!(impact("chcp", &["65001"]), Impact::Refuse(Surface::CodePage));
        assert_eq!(
            impact(
                "reg",
                &["add", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage", "/v", "OEMCP", "/d", "65001"]
            ),
            Impact::Refuse(Surface::CodePage)
        );
        assert_eq!(
            impact(
                "powershell",
                &["-Command", "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8"]
            ),
            Impact::Workspace
        );
    }

    #[test]
    fn compound_and_nested_commands_take_highest_risk() {
        assert_eq!(
            impact("cmd", &["/c", "echo ok && reg add HKCU\\X /v A /d 1"]),
            Impact::Refuse(Surface::Registry)
        );
        assert_eq!(
            impact("bash", &["-c", "echo ok; takeown /f C:\\X"]),
            Impact::Refuse(Surface::Security)
        );
        assert_eq!(
            impact(
                "cmd",
                &["/c", "powershell -NoProfile -Command \"Stop-Service wuauserv\""]
            ),
            Impact::Refuse(Surface::Services)
        );
        assert_eq!(
            impact("reg", &["query", "HKCU\\X"]),
            Impact::ReadOnlySystem(Surface::Registry)
        );
        assert_eq!(
            impact("cmd", &["/c", "reg query HKCU\\X && reg delete HKCU\\Y /f"]),
            Impact::Refuse(Surface::Registry)
        );
    }

    #[test]
    fn unknown_shells_and_scripts_are_accounted_for() {
        assert_eq!(
            impact("powershell", &["-EncodedCommand", "SQBFAFgA"]),
            Impact::Refuse(Surface::UnknownShell)
        );
        assert_eq!(
            impact("powershell", &["-File", "script.ps1"]),
            Impact::Unclassified
        );
        assert_eq!(impact("script.ps1", &[]), Impact::Unclassified);
        assert_eq!(impact("cargo", &["run"]), Impact::Unclassified);
        assert_eq!(
            impact("custom-alias-cmd", &["--flag"]),
            Impact::Unclassified
        );
        assert_eq!(
            impact("bash", &["-c", "echo ok; echo second"]),
            Impact::Unclassified
        );
        assert_eq!(
            impact("bash", &["-c", "echo $(whoami)"]),
            Impact::Unclassified
        );
        assert_eq!(
            impact("python3", &["-c", "print(1)"]),
            Impact::Unclassified
        );
        assert_eq!(
            impact("sudo", &["cargo", "test"]),
            Impact::Unclassified
        );
        assert_eq!(
            impact("cmd", &["/c", "echo \"unclosed"]),
            Impact::Unclassified
        );
        // Unclassified is fail-closed even when a caller supplies a SystemPermit.
        let opaque = spec("script.ps1", &[]);
        let permit = SystemPermit::issue_for_binding(
            1,
            command_binding(&opaque),
            Instant::now() + std::time::Duration::from_secs(60),
        );
        assert_eq!(
            authorize_spawn(&opaque, 1, ApprovalDecision::Allow, Some(permit)),
            Err(ImpactError::Refused(Surface::UnknownShell))
        );
    }

    #[test]
    fn binding_and_permit_checks_are_exact_and_one_shot() {
        let root = jail();
        let user_path = spec("setx", &["PATH", "C:\\Tools"]);
        assert_eq!(classify(&user_path, &root), Impact::ConfirmOnce(Surface::UserPath));

        assert_eq!(
            authorize_spawn(&user_path, 7, ApprovalDecision::Allow, None),
            Err(ImpactError::MissingPermit(Surface::UserPath))
        );
        let permit = SystemPermit::issue_for_binding(
            7,
            command_binding(&user_path),
            Instant::now() + std::time::Duration::from_secs(60),
        );
        assert_eq!(
            authorize_spawn(&user_path, 7, ApprovalDecision::Ask, Some(permit)),
            Err(ImpactError::ApprovalRequired)
        );

        let permit = SystemPermit::issue_for_binding(
            7,
            command_binding(&user_path),
            Instant::now() + std::time::Duration::from_secs(60),
        );
        assert!(authorize_spawn(&user_path, 7, ApprovalDecision::Allow, Some(permit)).is_ok());

        let mismatched = spec("setx", &["PATH", "C:\\Other"]);
        let permit = SystemPermit::issue_for_binding(
            7,
            command_binding(&mismatched),
            Instant::now() + std::time::Duration::from_secs(60),
        );
        assert_eq!(
            authorize_spawn(&user_path, 7, ApprovalDecision::Allow, Some(permit)),
            Err(ImpactError::BindingMismatch)
        );

        let permit = SystemPermit::issue_for_binding(
            8,
            command_binding(&user_path),
            Instant::now() + std::time::Duration::from_secs(60),
        );
        assert_eq!(
            authorize_spawn(&user_path, 7, ApprovalDecision::Allow, Some(permit)),
            Err(ImpactError::TurnMismatch)
        );

        let permit = SystemPermit::issue_for_binding(7, command_binding(&user_path), Instant::now());
        assert_eq!(
            authorize_spawn(&user_path, 7, ApprovalDecision::Allow, Some(permit)),
            Err(ImpactError::Expired)
        );

        let refused = spec("reg", &["add", "HKCU\\X", "/v", "A"]);
        let permit = SystemPermit::issue_for_binding(
            7,
            command_binding(&refused),
            Instant::now() + std::time::Duration::from_secs(60),
        );
        assert_eq!(
            authorize_spawn(&refused, 7, ApprovalDecision::Allow, Some(permit)),
            Err(ImpactError::Refused(Surface::Registry))
        );
    }

    #[test]
    fn windows_utf8_prelude_preserves_inner_classification() {
        let safe = format!("{WINDOWS_UTF8_PRELUDE}echo hello");
        assert_eq!(
            impact("powershell", &["-NoProfile", "-Command", &safe]),
            Impact::Workspace
        );
        let refused = format!("{WINDOWS_UTF8_PRELUDE}reg add HKCU\\X /v A /d 1");
        assert_eq!(
            impact("powershell", &["-NoProfile", "-Command", &refused]),
            Impact::Refuse(Surface::Registry)
        );
        let compound = format!("{WINDOWS_UTF8_PRELUDE}echo a && echo b");
        assert_eq!(
            impact("powershell", &["-NoProfile", "-Command", &compound]),
            Impact::Unclassified
        );
    }

    #[test]
    fn binding_changes_with_every_bound_field() {
        let base = spec("cargo", &["test"]);
        let reference = command_binding(&base);
        assert_eq!(reference, command_binding(&base));

        let mut other = base.clone();
        other.executable = PathBuf::from("cargo2");
        assert_ne!(reference, command_binding(&other));

        let mut other = base.clone();
        other.argv.push(OsString::from("-v"));
        assert_ne!(reference, command_binding(&other));

        let mut other = base.clone();
        other.cwd = PathBuf::from("sub");
        assert_ne!(reference, command_binding(&other));

        let mut other = base.clone();
        other.script_rev = Some(Rev::Missing);
        assert_ne!(reference, command_binding(&other));

        let mut other = base.clone();
        other.env_digest = [1u8; 32];
        assert_ne!(reference, command_binding(&other));
    }
}
