# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (latest release and active `0.1.x` prereleases) | Yes (best-effort fixes in the next `0.1.x` tag) |
| Older snapshots / archived tags | No |

Security fixes are shipped in the latest `0.1.x` release line only; earlier prereleases are not backported.

## Reporting a Vulnerability

Please **do not** open a public issue or post exploit details, API keys, logs, or personal data in public Telegram chats.

1. **Preferred channel:** use **GitHub Private Vulnerability Reporting / Security Advisories** (`Security` tab → `Report a vulnerability`) on `https://github.com/hubneuro/hubneuro-desktop` (if the form is unavailable in your region or account, use the direct email below).
2. **Direct backup security contact:** `whiteneofetch@gmail.com` (include `[SECURITY]` in the subject line; do not send real API keys or private databases).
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
- SSRF, redirect, header/response parsing, and proxy isolation (`web_fetch`, `MediaEndpointProfile`, local `GatewayProxy`, and HubNeuro Desktop's own handling of responses from external APIs);
- command execution, undo/checkpoint integrity, and SQLite migrations;
- skill loading, untrusted project rules, and SHA-256 consent checks;
- Windows packaging, installer integrity, and Authenticode code signing pipeline.

Out of scope:
- server-side vulnerabilities inside third-party external APIs configured by the user (BYOK providers themselves);
- issues requiring a compromised host OS account or malicious external binaries explicitly approved by the user;
- public denial-of-service against the hosted gateway (see the provider's terms and privacy policy at <https://aillmsystems.com/privacy>).

## Handling Keys and Logs

Never attach raw `hub_sk_...` tokens, `.env` files, `secrets.json`, or unredacted `state.db` files to bug reports. Use **Copy diagnostics (without key)** in Settings or `hub doctor --json`, and verify the output before sharing.
