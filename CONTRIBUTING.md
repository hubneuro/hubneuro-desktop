# Contributing to HubNeuro Desktop

Thank you for helping improve HubNeuro Desktop.

## Development Prerequisites

- **Rust toolchain:** stable Rust supporting edition 2024 (`Cargo.lock` committed; always build and test with `--locked`).
- **Python:** `python3 >= 3.11` (used by `scripts/generate-sbom.sh` for stdlib `tomllib` and CycloneDX validation).
- **Linux GUI build headers** (when building `hubneuro-app` on Linux): `pkg-config`, `build-essential`, `libdbus-1-dev`, `libxcb*-dev`, `libxkbcommon*-dev`, `libwayland-dev`, `libfontconfig1-dev`, `libfreetype-dev`, `libvulkan-dev`, `libegl1-mesa-dev`.
- **Optional:** `gitleaks` (installed locally for pre-PR secret scanning; CI runs pinned `gitleaks v8.30.1` automatically).

## How Changes Are Accepted

1. Fork the repository and create a topic branch from `main`.
2. Keep pull requests focused on one clear change (avoid unrelated refactors or formatting churn).
3. Add targeted unit or integration tests for bug fixes and new behavior.
4. Ensure every required local check passes before opening a PR.
5. Changes to `main` are intended to land via Pull Request with maintainer review and green required CI checks (`Privacy Scan`, `Linux (x86_64)`, `Windows (MSVC x64)`). Server-side branch protection rules are configured in the public repository settings.

## Required Local Checks

Run these commands from the repository root before submitting a PR:

```bash
./scripts/check-skills-privacy.sh --public
SOURCE_DATE_EPOCH=0 ./scripts/generate-sbom.sh --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Note on privacy profiles:
- `./scripts/check-skills-privacy.sh` scans bundled `skills/`, `crates/`, and `packaging/`.
- `./scripts/check-skills-privacy.sh --public` scans all tracked and untracked non-ignored files, verifies that local-only agent files (`AGENTS.md`) are not tracked, and runs `gitleaks` if present in `PATH`.

If `gitleaks` is installed locally, also scan the working tree (and full git history when checking a release branch):

```bash
gitleaks detect --no-git --source . --redact
gitleaks detect --source . --redact
```

## Privacy, Security, and Licensing Rules

- **Never commit** API keys, tokens, `.env` files, database dumps, personal paths, private IP addresses, or internal infrastructure details.
- Bundled skills (`skills/**`) must stay generic, privacy-clean, and self-contained.
- `crates/hubneuro-core` enforces `#![forbid(unsafe_code)]`; avoid panicking calls (`unwrap`, `expect`, `todo!`, `panic!`) in production paths outside `#[cfg(test)]`.
- Do not bundle third-party binaries (such as `ffmpeg.exe`) or proprietary DLLs in this repository.
- Dependency licenses are screened against an SPDX allowlist by `./scripts/generate-sbom.sh --check` (technical screening only, not formal legal advice). Update [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) whenever `Cargo.lock` dependencies change.

## Cross-Platform Expectations

- **Windows (x64)** is the primary user platform: handle CRLF/LF preservation, UTF-8 console output, spaces and Unicode characters in file paths, reserved device names, and builds without a popup console window.
- **Linux (x86_64)** and **Windows (MSVC x64)** run on every PR and push to `main`.
- **macOS (arm64)** runs on release tags (`refs/tags/v*`) and manual `workflow_dispatch` runs (not on every PR).
- User-facing UI text should stay clear, honest, and accessible to beginners.

## License

By submitting a contribution, you agree that your work will be licensed under the [MIT License](LICENSE).
