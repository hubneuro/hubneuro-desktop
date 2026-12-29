# HubNeuro Desktop

Native cross-platform AI desktop app (Rust + GPUI) and companion CLI (`hub`) that brings open-source AI workflows together in one beginner-friendly app — no terminal setup, Node.js, Python, or manual config files required.

Ships with the HubNeuro gateway preset (`https://api.aillmsystems.com/v1`) by default; both the API base URL and API key are freely configurable in Settings or via CLI flags.

## Built for Beginners, Extensible for Power Users

Many powerful open-source AI tools live across separate CLIs, configs, and scripts. HubNeuro Desktop unifies everyday open-source AI workflows — chat, safe folder edits with unified-diff previews, Git-free undo checkpoints, reusable `SKILL.md` skills, local CSV analysis, and media creation — inside a single lightweight native window with safe defaults. Power users can also opt into Expert Mode for CLI automation (`hub`), custom OpenAI-compatible/BYOK endpoints, environment diagnostics (`doctor`), and opt-in external CLI/ACP runtimes.

## API Compatibility & Boundaries

| Capability | Requirements & Actual Scope |
| --- | --- |
| Chat & tool calling | `POST /v1/chat/completions` (`stream: true`, OpenAI `tools`/`tool_calls`) and `GET /v1/models`. Remote endpoints require HTTPS; plain `http://` is permitted only for loopback (`127.0.0.1`, `localhost`, `::1`). |
| Gateway status & quotas | When using the default HubNeuro endpoint, reads `/site/config`, `/api/status`, optional `/v1/usage` (Bearer), and `x-hubneuro-*` / `x-ratelimit-*` headers. For third-party endpoints, displays only actually returned data and local counters. |
| Media Studio | `/v1/images/generations` and `/v1/audio/speech` (availability depends on the configured endpoint). Local MP4 assembly uses an optional user-installed system `ffmpeg` (never bundled); asset bundle export works without FFmpeg. |
| Credential storage | OS credential store (`Windows Credential Manager`, `macOS Keychain`, `Linux Secret Service`). Plaintext file fallback is blocked without explicit user consent (`0600` permissions apply on Unix; Windows file access depends on profile ACLs). |

## Key Features

- **Native GPUI Window (`hubneuro-app`, `gpui 0.3.0` + `gpui-component 1.1.0`):**
  - Collapsible **Projects → Chats** sidebar with native folder picker and tabs for **New Chat**, **Studio**, **Memory**, **Skills**, **Usage**, **Settings**, and (opt-in Expert Mode) **Advanced**.
  - **No-folder chat** for everyday questions plus **workspace-confined coding** with local directory mapping (`list_dir`/`project_map`), unified-diff previews (`+N / -M`), per-message **What Changed** receipts, and Git-free undo checkpoints with SHA-256 manual-edit conflict detection.
  - Model selector, task token budgets (**Auto / Eco 8k / Standard 20k / Max 60k**), mode selector (**Auto / Code / Eco / Web**), `Esc` cancellation, and keyboard shortcuts (`Ctrl/Cmd+N`, `Ctrl/Cmd+B`, `Ctrl/Cmd+O`).
  - **What's Next** action chips under the latest reply (local actions such as undo run locally; follow-up prompts send a new model request within the active budget).
  - **Expert Mode (opt-in):** environment diagnostics (`doctor`), BYOK media profiles, and opt-in external runtime adapters (disabled by default, gated by explicit SHA-256 consent).
- **Companion CLI (`hub`):** `check`, `doctor [--json]`, `chat`, `history`, `undo`, `receipts`, `runtime list|check|revoke`, `media check|image|speech|export`, `memory list|add|pin|delete|clear|scan`, `skills`, `skill-audit`, `skill-revoke`, and `eval <skills-v1|harness-v1> --offline --format json`.
- **Core (`hubneuro-core`):** `#![forbid(unsafe_code)]`, `WorkspaceJail`, sensitive-path and destructive-command denylist, local SQLite `v9` (WAL), `CheckpointManager` (CRLF/LF preservation + SHA-256), native `analyze_csv`, SSRF-protected `web_fetch`, local folder memory, 10 local tools, live `command_stream` + bounded `process_tree`, typed `UsageLedger`, per-modality BYOK media endpoint routing (`Recipient::{AppDefault, Saved}` via OS credential store), and deterministic secret redaction in logs and diagnostics.
- **Skills (`hubneuro-skills`):** 15 compact bundled Russian skills with zero personal data, plus a quarantined external `SKILL.md` importer (`<= 32 KiB`, static audit, validated single-component ASCII ID, secret-redacted diff, and SHA-256 consent scoped to folder/policy revision). External skills are injected strictly as untrusted `user` `context_data` (never `system`) and never execute scripts automatically.

## Documentation & Policies

- Architecture and implementation boundaries: [ARCHITECTURE.md](ARCHITECTURE.md)
- Windows 11 tester guide (Russian): [docs/WIN11_TESTER_GUIDE.md](docs/WIN11_TESTER_GUIDE.md)
- Security policy & vulnerability reporting: [SECURITY.md](SECURITY.md)
- Code signing status (unsigned beta with `SHA256SUMS.txt` and SmartScreen guide; SignPath Foundation declined due to repository age/visibility): [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)
- Contributing guidelines: [CONTRIBUTING.md](CONTRIBUTING.md)
- Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Third-party software notices: [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)

## Build & Verification

Prerequisites: stable Rust (edition 2024), `python3 >= 3.11`, and (on Linux) GPUI GUI development headers listed in [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
./scripts/check-skills-privacy.sh
SOURCE_DATE_EPOCH=0 ./scripts/generate-sbom.sh --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Before public release packaging, also run `./scripts/check-skills-privacy.sh --public` and `gitleaks`, and generate the deterministic full-graph CycloneDX 1.5 SBOM from `Cargo.lock`:

```bash
cargo fetch --locked
SOURCE_DATE_EPOCH=0 ./scripts/generate-sbom.sh --check --out sbom-cyclonedx.json
```

## License

Distributed under the [MIT License](LICENSE). See [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) for bundled Rust crate attributions.
