# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (latest release) | Yes |
| Older snapshots | No |

Security fixes are shipped in the latest `0.1.x` release only.

## Reporting a Vulnerability

Please **do not** open a public issue or post exploit details, API keys, logs, or personal data in public Telegram chats.

1. **Preferred channel (once the public GitHub repository is live):** use **GitHub Security Advisories** (`Security` tab → `Report a vulnerability`) on `https://github.com/hubneuro/hubneuro-desktop`.
2. **Direct security contact:** `whiteneofetch@gmail.com`
3. **General product channels (non-sensitive inquiries only):**
   - Bot: `@hubneuroai_bot`
   - Community chat: `@hubneuroai_chat`
   - Privacy policy: <https://aillmsystems.com/privacy>

When reporting an issue, please include:
- affected component (`hubneuro-app`, `hub` CLI, `hubneuro-core`, `hubneuro-skills`, or Windows installer);
- application version and OS (Windows / Linux / macOS);
- minimal reproduction steps (using dummy data and synthetic keys only);
- expected vs. actual behavior and impact.

## Response Targets

- Initial acknowledgment: within **72 hours** (best effort by maintainers).
- Triage and severity assessment: within **7 days**.
- Coordinated disclosure: we aim to publish a fix and advisory before public details are released, targeting a window of up to **90 days** for non-critical issues and faster turnaround for actively exploited bugs.

## Scope

In scope for this repository:
- path confinement, symlink handling, and file-policy checks (`WorkspaceJail`, sensitive-file denylist);
- secret storage and redaction (`KeyringStore`, explicit fallback consent, diagnostics/log redaction);
- SSRF, redirect, and proxy isolation (`web_fetch`, `MediaEndpointProfile`, local `GatewayProxy`);
- command execution, undo/checkpoint integrity, and SQLite migrations;
- skill loading and SHA-256 consent checks;
- Windows packaging, installer integrity, and Authenticode code signing pipeline.

Out of scope:
- vulnerabilities in third-party external APIs configured by the user (BYOK endpoints);
- issues requiring a compromised host OS account or malicious external binaries explicitly approved by the user;
- public denial-of-service against the hosted gateway (see the provider's terms and privacy policy at <https://aillmsystems.com/privacy>).

## Handling Keys and Logs

Never attach raw `hub_sk_...` tokens, `.env` files, `secrets.json`, or unredacted `state.db` files to bug reports. Use **Copy diagnostics (without key)** in Settings or `hub doctor --json`, and verify the output before sharing.
