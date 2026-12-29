# Code Signing Policy (Current Status: Unsigned Beta)

> **Status:** Current public beta releases are **unsigned** and published with `SHA256SUMS.txt` and a SmartScreen verification guide. The initial SignPath Foundation application was **declined due to repository age and visibility** (not code quality). The sections below document the target signing policy that remains ready for a future re-application once the repository builds organic release history, external contributors, and visibility.

## Free Code Signing Program (Target Policy for Future Re-Application)

If re-applied and approved in the future, free code signing would be provided by [SignPath.io](https://about.signpath.io/), with a certificate issued by [SignPath Foundation](https://signpath.org/).

## Project Eligibility and Licensing

- HubNeuro Desktop is distributed under the OSI-approved [MIT License](LICENSE) with no commercial dual-licensing.
- Signed Windows executables are first-party binaries (`HubNeuro.exe`, `hub.exe`, and the per-user Inno Setup installer `HubNeuro-Desktop-<version>-setup-x64.exe`) compiled from this public repository's source code. They statically link OSI-approved permissive open-source Rust crates (documented in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) and `sbom-cyclonedx.json`) and rely on standard Windows system libraries supplied by the operating system.
- For dual-licensed `OR` dependencies (such as `r-efi` and `self_cell`), HubNeuro Desktop elects the permissive `MIT` / `Apache-2.0` branch.
- No proprietary publisher-owned components, malware, spyware, or unwanted bundled software are included.

## Team Roles and Multi-Factor Authentication

All team members with repository write, review, or signing privileges are required to have **multi-factor authentication (MFA)** enabled on both GitHub and SignPath.

| Role | Responsibility | Assigned Members |
| --- | --- | --- |
| **Authors** | Authorized to push branches and submit pull requests to this repository | Public `hubneuro` maintainers (assigned before final submission) |
| **Reviewers** | Review pull requests and CI checks before merging into `main` | Public `hubneuro` maintainers (assigned before final submission) |
| **Approvers** | Manually inspect release commits and approve each SignPath signing request | Designated SignPath Approver(s) (assigned before final submission; distinct from automated submitter token) |

Every `release-signing` request requires **manual approval** in SignPath by a designated Approver after checking the tagged commit, CI provenance, privacy scan, release manifest, and CycloneDX SBOM. Both the portable binary signing request and the installer signing request require explicit approval.

## Build Provenance and Pipeline Separation

- Signed Windows binaries are built **exclusively** on clean, ephemeral **GitHub-hosted `windows-latest` runners** from protected numeric release tags (`refs/tags/v<major>.<minor>.<patch>`) matching `workspace.package.version` in `Cargo.toml` on the public repository `https://github.com/hubneuro/hubneuro-desktop`.
- Local developer builds and manual `workflow_dispatch` runs are **never** submitted to the `release-signing` policy (`workflow_dispatch` is restricted to `test-signing` without release credentials).
- Third-party GitHub Actions used in release workflows are pinned to full 40-character commit SHAs with `persist-credentials: false` and `permissions: contents: read` by default.
- Build jobs never receive `SIGNPATH_API_TOKEN`. Signing jobs run in a separate protected GitHub `release` environment restricted to verified tags, do not execute project build scripts, and pass artifacts to SignPath via `github-artifact-id` (`signpath/github-action-submit-signing-request`) so SignPath verifies artifact provenance directly against GitHub's servers.
- Release signing requires prior passing jobs on the exact same commit SHA for Privacy Scan + `gitleaks`, Linux tests + Clippy + full-graph CycloneDX SBOM, and Windows tests + build.

## Scope of Signed Artifacts

### Signed (First-Party Executables)
- `HubNeuro.exe` — graphical desktop application (packaged alone with notices in `hubneuro-desktop-windows-x64.zip`);
- `hub.exe` — companion command-line interface (packaged separately with notices in `hubneuro-cli-windows-x64.zip`, optional in installer);
- `HubNeuro-Desktop-<version>-setup-x64.exe` — per-user Inno Setup installer (`PrivilegesRequired=lowest`, no UAC override) packaging `HubNeuro.exe`, optional `hub.exe` (`installcli` task), `LICENSE`, and `THIRD_PARTY_NOTICES`.

### Explicitly Not Signed / Clarifications
- Third-party DLLs or runtimes not built from this repository;
- Optional external tools such as `ffmpeg.exe` (never bundled or signed by this project);
- External user-configured runtime binaries or plugins;
- Source archives, manifests, checksums, and documentation files;
- **Uninstaller note:** Inno Setup generates `unins000.exe` at install time from the signed installer payload; verifying `HubNeuro-Desktop-<version>-setup-x64.exe` does not independently prove a separate Authenticode signature on the generated uninstaller unless explicitly enabled via Inno Setup signed-uninstaller support in a future release.

## Post-Signing Verification and Checksums

After SignPath returns the signed artifacts:
1. Each signed PE (`HubNeuro.exe`, `hub.exe`, and `HubNeuro-Desktop-<version>-setup-x64.exe`) is verified with both `Get-AuthenticodeSignature` (checking `Status == Valid`, expected certificate subject/issuer with rotation plan, and RFC 3161 timestamp) and `signtool verify /pa /all /v` (exit code `0`).
2. The Inno Setup installer is compiled in a separate job from the already-verified signed executables (`HubNeuro.exe`, `hub.exe`) plus `LICENSE` and `THIRD_PARTY_NOTICES`, submitted via its dedicated installer artifact configuration, and verified the same way.
3. Clean-profile verification installs the signed Setup into an isolated directory (with optional CLI task) and confirms the SHA-256 hashes of installed `HubNeuro.exe` and `hub.exe` match the signed portable ZIPs byte-for-byte.
4. `release-manifest.json` and `SHA256SUMS.txt` are computed **after** all signing completes (signing modifies PE bytes) and cover the final GUI portable ZIP, CLI portable ZIP, signed Setup, `sbom-cyclonedx.json`, and `release-manifest.json` (without self-reference).

## Privacy and Network Disclosure

- HubNeuro Desktop contains **no hidden telemetry, advertising SDKs, or background analytics tracking**.
- Network requests occur only for documented application features:
  1. **Configured AI API endpoint** (default `https://api.aillmsystems.com/v1`, fully editable/replaceable in Settings or CLI): `/v1/models`, `/v1/chat/completions`, and optional `/v1/usage` (Bearer auth) when refreshing quota status.
  2. **HubNeuro gateway status metadata** (when using the default HubNeuro endpoint): unauthenticated `GET /site/config` and `GET /api/status` to display current gateway status, limits, and model metadata.
  3. **Media endpoints** (only when the user invokes Studio image/speech generation or configures a custom HTTPS BYOK media profile): `/v1/images/generations` and `/v1/audio/speech` on the selected endpoint.
  4. **Explicit `web_fetch` calls** (only when requested in a task): HTTPS fetches with SSRF/loopback/LAN blocking.
  5. **User-approved external runtimes or shell commands** (opt-in only, disabled by default): when the user explicitly approves a local command or external CLI/ACP runtime, network access of that child process is governed by the host OS rather than HubNeuro Desktop.
- API keys are stored in the OS credential store (Windows Credential Manager on Windows); plaintext file fallback is blocked unless the user explicitly gives consent.
- Chat history, checkpoints, usage counters, project memory, and diagnostic logs are stored locally on the user's machine.
- Service privacy details: <https://aillmsystems.com/privacy>.
- Vulnerability reporting: see [SECURITY.md](SECURITY.md).
