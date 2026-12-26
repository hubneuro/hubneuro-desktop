# Contributing to HubNeuro Desktop

Thank you for helping improve HubNeuro Desktop.

## How Changes Are Accepted

1. Fork the repository and create a topic branch from `main`.
2. Keep pull requests focused on one clear change (avoid unrelated refactors or formatting churn).
3. Add targeted unit or integration tests for bug fixes and new behavior.
4. Ensure every required check below passes locally before opening a PR.
5. All changes to `main` go through a **Pull Request with maintainer review** and green CI. Direct pushes to `main` and force-pushes are disabled.

## Required Checks

Run these commands from the repository root before submitting a PR:

```bash
./scripts/check-skills-privacy.sh --public
./scripts/generate-sbom.sh --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

If `gitleaks` is installed locally, also scan the working tree and history:

```bash
gitleaks detect --no-git --source . --redact
gitleaks detect --source . --redact
```

## Privacy and Security Rules

- **Never commit** API keys, tokens, `.env` files, database dumps, personal paths, private IP addresses, or internal infrastructure details.
- Bundled skills (`skills/**`) must stay generic, privacy-clean, and self-contained.
- `crates/hubneuro-core` enforces `#![forbid(unsafe_code)]`; avoid panicking calls (`unwrap`, `expect`, `todo!`, `panic!`) in production paths outside `#[cfg(test)]`.
- Do not bundle third-party binaries (such as `ffmpeg.exe`) or proprietary DLLs in this repository.
- Respect licensing: all dependencies must remain compatible with the project's [MIT license](LICENSE) (verified by `./scripts/generate-sbom.sh --check`).

## Cross-Platform Expectations

- **Windows (x64)** is the primary user platform: handle CRLF/LF preservation, UTF-8 console output, spaces and Unicode characters in file paths, reserved device names, and builds without a popup console window.
- **Linux (x86_64)** and **macOS (arm64)** are supported and checked via CI.
- User-facing UI text should stay clear, honest, and accessible to beginners.

## License

By submitting a contribution, you agree that your work will be licensed under the [MIT License](LICENSE).
