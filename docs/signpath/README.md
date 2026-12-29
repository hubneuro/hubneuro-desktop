# SignPath Foundation Integration Templates

These templates are staged in `docs/signpath/` and are **not active** in `.github/workflows/` until SignPath Foundation approves the project and onboarding checks pass.

## Contents

- `artifact-configuration-portable.xml` — SignPath artifact configuration signing strictly `HubNeuro.exe` at the root of the unsigned GUI archive.
- `artifact-configuration-cli.xml` — SignPath artifact configuration signing strictly `hub.exe` at the root of the unsigned CLI archive.
- `artifact-configuration-installer.xml` — SignPath artifact configuration signing `HubNeuro-Desktop-${version}-setup-x64.exe` (matching `VersionInfoProductName=HubNeuro Desktop` and `VersionInfoProductVersion={#AppVersion}` in `packaging/windows/hubneuro-desktop.iss`).
- `release-signpath.yml.template` — separated multi-job signing pipeline (`validate-ref` → `privacy` + `linux-verify-sbom` + `windows-build` → `sign-bin` → `verify-bin` → `build-installer` → `sign-installer` → `verify-and-package`).

## Security & Provenance Design

1. **Strict ref validation before secrets:** `validate-ref` parses `workspace.package.version` from `Cargo.toml` with Python `tomllib` (no regex-to-shell interpolation) and enforces that `release-signing` runs **only** for protected numeric tags `refs/tags/v<major>.<minor>.<patch>` matching `Cargo.toml` on the canonical repository (`hubneuro/hubneuro-desktop`) whose commit belongs to `main`.
2. **Manual runs never touch release credentials:** `workflow_dispatch` is routed exclusively to `test-signing` in a separate `test-signing` GitHub Environment without access to release signing credentials.
3. **Separated build and signing jobs:** no job holding `SIGNPATH_API_TOKEN` executes Cargo builds, restores caches, or runs project build scripts. Artifacts move across jobs by explicit `github-artifact-id`.
4. **Explicit configuration/policy binding:** portable binaries and the Inno Setup installer use distinct SignPath signing policy slugs (`release-signing-portable` / `release-signing-installer`, or `test-signing-portable` / `test-signing-installer` for test runs) so the two XML configurations can never be crossed.
5. **Post-signing verification & manifest:** every signed PE is verified with `Get-AuthenticodeSignature` (status `Valid`, expected subject/issuer, RFC 3161 timestamp) and `signtool verify /pa /all /v`. The signed Setup is additionally installed into an isolated temp directory and its extracted `HubNeuro.exe` and optional `hub.exe` SHA-256 hashes are compared byte-for-byte with the signed portable ZIPs.
6. **Final bundle:** `release-manifest.json` and post-signing `SHA256SUMS.txt` (covering GUI portable ZIP, CLI portable ZIP, Setup, `sbom-cyclonedx.json`, and `release-manifest.json`, without self-reference) are uploaded as an Actions artifact. Automatic GitHub Release publishing is intentionally omitted until explicitly approved in a separate downstream job.

## Onboarding Checklist Before Activating in `.github/workflows/`

1. **Re-verify all pinned 40-character commit SHAs** (`actions/checkout`, `actions/upload-artifact`, `actions/download-artifact`, `dtolnay/rust-toolchain`, `Swatinem/rust-cache`, `signpath/github-action-submit-signing-request`) via `git ls-remote`.
2. **Configure SignPath policies and artifact configurations** in the SignPath console:
   - Bind `artifact-configuration-portable.xml` to `test-signing-portable` and `release-signing-portable`.
   - Bind `artifact-configuration-cli.xml` to `test-signing-cli` and `release-signing-cli`.
   - Bind `artifact-configuration-installer.xml` to `test-signing-installer` and `release-signing-installer`.
   - Verify whether Windows PE `ProductVersion` requires exact `X.Y.Z` or `X.Y.Z.0` during `test-signing` and confirm the exact `parameters` syntax accepted by `signpath/github-action-submit-signing-request@v3`.
3. **Configure GitHub Environments** on `https://github.com/hubneuro/hubneuro-desktop`:
   - `test-signing`: allows manual testing with SignPath test certificate only.
   - `release`: deployment branch/tag rule restricted to protected `v*.*.*` tags only, required reviewer approval, secret `SIGNPATH_API_TOKEN` (Submitter role distinct from Approver), variables `SIGNPATH_ORGANIZATION_ID` and `SIGNPATH_EXPECTED_SUBJECT` / `SIGNPATH_EXPECTED_ISSUER`.
4. **Run `test-signing` first** for both portable ZIP and Setup installer before enabling `release-signing`.
5. **Confirm uninstaller status:** `signtool verify` on Setup verifies the installer wrapper and installed `HubNeuro.exe` / optional `hub.exe`; document Inno Setup generated `unins000.exe` handling separately before claiming signed uninstaller support.
