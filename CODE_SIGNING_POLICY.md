# Code Signing Policy

## Free Code Signing Program

Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

## Project Eligibility and Licensing

- HubNeuro Desktop is distributed under the OSI-approved [MIT License](LICENSE) with no commercial dual-licensing.
- Signed artifacts contain only first-party binaries built from this public repository's source code (plus standard Windows system libraries supplied by the operating system).
- No proprietary publisher-owned components, malware, spyware, or unwanted bundled software are included.

## Team Roles and Multi-Factor Authentication

All team members with repository write, review, or signing privileges are required to have **multi-factor authentication (MFA)** enabled on both GitHub and SignPath.

| Role | Responsibility | Assigned Members |
| --- | --- | --- |
| **Authors** | Authorized to push branches and submit pull requests to this repository | `hubneuro` maintainers (`@rumordektest2-blip`) |
| **Reviewers** | Review pull requests and CI checks before merging into `main` | `hubneuro` maintainers (`@rumordektest2-blip`) |
| **Approvers** | Manually inspect release commits and approve each SignPath signing request | `@rumordektest2-blip` *(additional approvers may be added via PR)* |

> **Note:** MFA is enforced for all organization members and SignPath signing approvers.

Every `release-signing` request requires **manual approval** in SignPath by a designated Approver after checking the tagged commit, CI provenance, privacy scan, and SBOM.

## Build Provenance

- Signed Windows binaries are built **exclusively** on clean, ephemeral **GitHub-hosted `windows-latest` runners** from tagged commits (`refs/tags/v*`) in the public repository `https://github.com/hubneuro/hubneuro-desktop`.
- Local developer builds are **never** submitted for release signing.
- Third-party GitHub Actions used in the release workflow are pinned to full 40-character commit SHAs.
- Unsigned build artifacts are transferred directly from GitHub Actions to SignPath via `github-artifact-id` (`signpath/github-action-submit-signing-request`) so SignPath verifies artifact provenance directly against GitHub's servers.
- Branch protection on `main` requires pull requests, review, and passing CI (`Privacy Scan`, `Linux (x86_64)`, `Windows (MSVC x64)`), with `permissions: contents: read` by default.

## Scope of Signed Artifacts

### Signed
Only first-party HubNeuro Desktop Windows x64 executables built from this repository:
- `hubneuro-app.exe` — graphical desktop application;
- `hub.exe` — companion command-line interface;
- `HubNeuro-Desktop-<version>-setup-x64.exe` — per-user Inno Setup installer packaging only `hubneuro-app.exe`, `hub.exe`, and `LICENSE`.

### Explicitly Not Signed
- Third-party DLLs or runtimes not built from this repository;
- Optional external tools such as `ffmpeg.exe` (never bundled or signed by this project);
- External user-configured runtime binaries or plugins;
- Source archives and documentation files.

## Post-Signing Verification and Checksums

After SignPath returns the signed executables:
1. Both `hubneuro-app.exe` and `hub.exe` are verified with `Get-AuthenticodeSignature` and `signtool verify /pa`.
2. The Inno Setup installer is compiled from the already-signed executables and submitted to SignPath for installer signing (when enabled), then verified the same way.
3. Portable ZIP packaging (`hubneuro-desktop-windows-x64.zip`) uses the signed executables.
4. `SHA256SUMS.txt` is **computed after signing** (signing modifies PE bytes) and published alongside `sbom-cyclonedx.json` (CycloneDX SBOM generated from `Cargo.lock`).

## Privacy and Network Disclosure

- HubNeuro Desktop contains **no hidden telemetry, advertising SDKs, or background tracking**.
- Network requests go only to the OpenAI-compatible API endpoint configured by the user (defaulting to `https://api.aillmsystems.com/v1`, fully editable or replaceable in Settings/CLI), plus explicit user-initiated `web_fetch` calls with SSRF protection.
- API keys are stored in the OS credential store (Windows Credential Manager on Windows); plaintext file fallback is blocked without explicit user consent.
- Chat history, checkpoints, usage counters, and logs are stored locally on the user's machine.
- Service privacy details: <https://aillmsystems.com/privacy>.
- Vulnerability reporting: see [SECURITY.md](SECURITY.md).
