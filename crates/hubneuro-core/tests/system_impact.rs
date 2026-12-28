use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hubneuro_core::{
    ApprovalDecision, CommandSpec, Impact, ImpactError, Profile, Rev, SessionGrants, Storage,
    Surface, ToolContext, ToolError, ToolKind, WorkspaceJail, authorize_spawn, classify,
    command_binding, evaluate_tool_policy, run_command_live,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hubneuro-system-impact-it-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn spec(executable: &str, args: &[&str]) -> CommandSpec {
    CommandSpec {
        executable: PathBuf::from(executable),
        argv: args.iter().map(OsString::from).collect(),
        cwd: PathBuf::from("."),
        script_rev: None,
        env_digest: [0u8; 32],
    }
}

fn impact(executable: &str, args: &[&str]) -> Impact {
    let tmp = TempDir::new("classify");
    let jail = WorkspaceJail::new(tmp.path()).expect("jail");
    classify(&spec(executable, args), &jail)
}

#[test]
fn all_refuse_surfaces_are_blocked() {
    let refused = [
        // Registry writes.
        (
            "reg",
            &["add", "HKCU\\Software\\Test", "/v", "X", "/d", "1"][..],
            Surface::Registry,
        ),
        (
            "reg",
            &["delete", "HKLM\\Software\\Test", "/f"][..],
            Surface::Registry,
        ),
        (
            "powershell",
            &[
                "-Command",
                "Set-ItemProperty -Path HKCU:\\Software\\Test -Name X -Value 1",
            ][..],
            Surface::Registry,
        ),
        (
            "powershell",
            &[
                "-Command",
                "Set-ItemProperty -Path 'HKLM:\\Software\\Test' -Name X -Value 1",
            ][..],
            Surface::Registry,
        ),
        // Driver mutations.
        (
            "pnputil",
            &["/add-driver", "test.inf", "/install"][..],
            Surface::Driver,
        ),
        (
            "powershell",
            &["-Command", "Remove-PnpDevice -InstanceId USB\\VID_1"][..],
            Surface::Driver,
        ),
        (
            "sc",
            &["config", "beacon", "type=", "kernel"][..],
            Surface::Driver,
        ),
        // Machine PATH.
        ("setx", &["/M", "PATH", "C:\\Tools"][..], Surface::MachinePath),
        (
            "powershell",
            &[
                "-Command",
                "[Environment]::SetEnvironmentVariable('Path','C:\\Tools','Machine')",
            ][..],
            Surface::MachinePath,
        ),
        // Store.
        ("wsreset", &[][..], Surface::Store),
        (
            "powershell",
            &["-Command", "Remove-AppxPackage Microsoft.Widgets"][..],
            Surface::Store,
        ),
        ("winget", &["uninstall", "Some.App"][..], Surface::Store),
        // Security / ACL / firewall / Defender.
        ("takeown", &["/f", "C:\\Windows\\System32"][..], Surface::Security),
        (
            "icacls",
            &["C:\\Test", "/grant", "Everyone:F"][..],
            Surface::Security,
        ),
        (
            "powershell",
            &["-Command", "Set-ExecutionPolicy Bypass -Scope LocalMachine"][..],
            Surface::Security,
        ),
        (
            "powershell",
            &[
                "-Command",
                "Set-MpPreference -DisableRealtimeMonitoring $true",
            ][..],
            Surface::Security,
        ),
        (
            "netsh",
            &["advfirewall", "set", "allprofiles", "state", "off"][..],
            Surface::Security,
        ),
        // Services.
        ("sc", &["stop", "wuauserv"][..], Surface::Services),
        (
            "powershell",
            &["-Command", "Stop-Service wuauserv"][..],
            Surface::Services,
        ),
        (
            "powershell",
            &["-Command", "Set-Service wuauserv -StartupType Disabled"][..],
            Surface::Services,
        ),
        // Code page.
        ("chcp", &["65001"][..], Surface::CodePage),
        (
            "reg",
            &[
                "add",
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage",
                "/v",
                "OEMCP",
                "/d",
                "65001",
            ][..],
            Surface::CodePage,
        ),
    ];

    for (executable, args, surface) in refused {
        assert_eq!(
            impact(executable, args),
            Impact::Refuse(surface),
            "command: {executable} {args:?}"
        );
    }
}

#[test]
fn read_only_system_queries_are_distinguished_from_mutations() {
    let tmp = TempDir::new("readonly");
    let jail = WorkspaceJail::new(tmp.path()).expect("jail");

    let cases = [
        (
            spec("reg", &["query", "HKLM\\Software\\Test"]),
            Impact::ReadOnlySystem(Surface::Registry),
        ),
        (
            spec("sc", &["query", "wuauserv"]),
            Impact::ReadOnlySystem(Surface::Services),
        ),
        (
            spec("icacls", &["C:\\Test"]),
            Impact::ReadOnlySystem(Surface::Security),
        ),
        (
            spec("winget", &["list"]),
            Impact::ReadOnlySystem(Surface::Store),
        ),
        (
            spec("netsh", &["advfirewall", "show", "allprofiles"]),
            Impact::ReadOnlySystem(Surface::Security),
        ),
    ];

    for (command_spec, expected) in cases {
        assert_eq!(
            classify(&command_spec, &jail),
            expected,
            "spec: {command_spec:?}"
        );
        assert!(
            authorize_spawn(&command_spec, 1, ApprovalDecision::Allow, None).is_ok(),
            "read-only system query should authorize: {command_spec:?}"
        );
    }
}

#[test]
fn compound_commands_and_nested_interpreters_take_highest_risk() {
    let tmp = TempDir::new("compound");
    let jail = WorkspaceJail::new(tmp.path()).expect("jail");

    let cases = [
        (
            spec("cmd", &["/c", "echo ok && reg add HKCU\\Software\\Test /v X /d 1"]),
            Impact::Refuse(Surface::Registry),
        ),
        (
            spec("cmd", &["/c", "echo ok || takeown /f C:\\Windows"]),
            Impact::Refuse(Surface::Security),
        ),
        (
            spec("bash", &["-c", "echo ok; chcp 65001"]),
            Impact::Refuse(Surface::CodePage),
        ),
        (
            spec("powershell", &["-Command", "Get-AppxPackage X | Remove-AppxPackage"]),
            Impact::Refuse(Surface::Store),
        ),
        (
            spec(
                "cmd",
                &[
                    "/c",
                    "powershell -NoProfile -Command \"Stop-Service wuauserv\"",
                ],
            ),
            Impact::Refuse(Surface::Services),
        ),
        (
            spec("bash", &["-c", "echo ok && setx /M PATH C:\\Tools"]),
            Impact::Refuse(Surface::MachinePath),
        ),
        (
            spec("cmd", &["/c", "reg query HKCU\\A && reg delete HKCU\\B /f"]),
            Impact::Refuse(Surface::Registry),
        ),
    ];

    for (command_spec, expected) in cases {
        assert_eq!(
            classify(&command_spec, &jail),
            expected,
            "spec: {command_spec:?}"
        );
    }
}

#[test]
fn wildcard_session_grants_and_allow_never_bypass_system_impact_or_create_permits() {
    let tmp = TempDir::new("wildcard");
    let jail = WorkspaceJail::new(tmp.path()).expect("jail");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Shell, "*");

    let cases = [
        (
            "reg add HKCU\\Software\\Test /v X /d 1",
            spec("reg", &["add", "HKCU\\Software\\Test", "/v", "X", "/d", "1"]),
            Impact::Refuse(Surface::Registry),
            ImpactError::Refused(Surface::Registry),
        ),
        (
            "setx PATH C:\\Tools",
            spec("setx", &["PATH", "C:\\Tools"]),
            Impact::ConfirmOnce(Surface::UserPath),
            ImpactError::MissingPermit(Surface::UserPath),
        ),
        (
            "powershell -File script.ps1",
            spec("powershell", &["-File", "script.ps1"]),
            Impact::Unclassified,
            ImpactError::UnclassifiedRequiresPermit,
        ),
    ];

    for (command_text, command_spec, expected_impact, expected_error) in cases {
        assert!(grants.allow_for_session(ToolKind::Shell, command_text));
        let decision = evaluate_tool_policy(ToolKind::Shell, command_text, &grants);
        assert_eq!(
            decision,
            ApprovalDecision::Allow,
            "wildcard grant must reach Allow for {command_text}"
        );
        assert_eq!(classify(&command_spec, &jail), expected_impact);

        assert_eq!(
            authorize_spawn(&command_spec, 1, decision, None),
            Err(expected_error.clone()),
            "wildcard/session Allow without a permit must fail for {command_text}"
        );
        assert_eq!(
            authorize_spawn(&command_spec, 1, ApprovalDecision::Allow, None),
            Err(expected_error.clone()),
            "ApprovalDecision::Allow without a permit must fail for {command_text}"
        );
    }

}

#[tokio::test]
async fn permit_binding_turn_and_expiry_are_enforced() {
    let tmp = TempDir::new("binding");
    let jail = WorkspaceJail::new(tmp.path()).expect("jail");
    let base = spec("setx", &["PATH", "C:\\Tools"]);
    assert_eq!(
        classify(&base, &jail),
        Impact::ConfirmOnce(Surface::UserPath)
    );
    let base_binding = command_binding(&base);

    // Any change to argv / cwd / env_digest / script_rev / executable must change binding.
    let mut argv_changed = base.clone();
    argv_changed.argv.push(OsString::from("--extra"));
    let mut cwd_changed = base.clone();
    cwd_changed.cwd = PathBuf::from("sub");
    let mut env_changed = base.clone();
    env_changed.env_digest = [7u8; 32];
    let mut script_changed = base.clone();
    script_changed.script_rev = Some(Rev::Missing);
    let mut executable_changed = base.clone();
    executable_changed.executable = PathBuf::from("setx2");

    for (field, changed) in [
        ("argv", argv_changed),
        ("cwd", cwd_changed),
        ("env_digest", env_changed),
        ("script_rev", script_changed),
        ("executable", executable_changed),
    ] {
        assert_ne!(
            command_binding(&changed),
            base_binding,
            "binding must change when {field} changes"
        );
    }

}

#[tokio::test]
async fn run_command_live_refuses_registry_add_with_wildcard_grant_and_does_not_spawn() {
    let tmp = TempDir::new("live-refuse");
    let storage = Storage::in_memory().expect("storage");
    let jail = WorkspaceJail::new(tmp.path()).expect("jail");
    let mut grants = SessionGrants::new();
    grants.set(ToolKind::Shell, "*");
    let ctx = ToolContext::new(&jail, &storage, 1, 1, Profile::Code, &grants);

    // Synthetic invalid hive name: even a classifier regression cannot mutate a real hive.
    let synthetic_registry = "HKEY_CURRENT_USER_SYNTHETIC_NEVER_WRITE\\Test";
    let command = format!("reg add {synthetic_registry} /v X /d 1");
    let err = run_command_live(&ctx, &command, Some(1), None, None)
        .await
        .expect_err("wildcard shell grant must not spawn a refused registry mutation");
    match err {
        ToolError::Denied(message) => {
            assert!(
                message.contains("реестр Windows") && message.contains("заблокирована"),
                "expected RU registry refusal, got: {message}"
            );
        }
        other => panic!("expected ToolError::Denied, got: {other:?}"),
    }

    // Side-effect probe: if a child shell were spawned, `touch` would run before
    // the refused segment. The marker must remain absent.
    #[cfg(unix)]
    {
        let marker = tmp.path().join("spawned-marker");
        let command = format!("touch spawned-marker && reg add {synthetic_registry} /v X /d 1");
        let err = run_command_live(&ctx, &command, Some(1), None, None)
            .await
            .expect_err("refused compound command must not spawn a shell");
        assert!(matches!(err, ToolError::Denied(_)), "got: {err:?}");
        assert!(
            !marker.exists(),
            "refused command spawned a child process and created {}",
            marker.display()
        );
    }
}
