# SignPath Foundation Integration Templates

These templates are staged in `docs/signpath/` so the active `.github/workflows/build.yml` stays untouched until the Windows 11 laboratory verification closes and the public GitHub repository is created.

## Contents

- `artifact-configuration-portable.xml` — SignPath artifact configuration signing strictly `hubneuro-app.exe` and `hub.exe` inside a ZIP archive.
- `artifact-configuration-installer.xml` — SignPath artifact configuration signing `HubNeuro-Desktop-${version}-setup-x64.exe` compiled from the already-signed binaries.
- `release-signpath.yml.template` — ready-to-activate GitHub Actions workflow (`permissions: contents: read`, two-stage signing, Authenticode verification, and `SHA256SUMS.txt` computed **after** signing).

## Checklist Before Activating in `.github/workflows/`

1. **Verify pinned 40-character commit SHAs** (already populated in `release-signpath.yml.template` from live `git ls-remote` on `2026-12-26`; re-verify before activating in `.github/workflows/`):
   ```bash
   # actions/checkout@v4                               -> 11d5960a326750d5838078e36cf38b85af677262
   # actions/upload-artifact@v4                        -> ea165f8d65b6e75b540449e92b4886f43607fa02
   # dtolnay/rust-toolchain@stable                     -> e3de266d830a87de7ef0d2a8fd0427848d6e58f1
   # Swatinem/rust-cache@v2 (peeled v2^{} commit)      -> d1527c8f67ef9af357290475d4af4b0fab8f12e0
   # signpath/github-action-submit-signing-request@v3  -> f6fab66967157cd0cb21458b70a4dcf0d0c273eb
   git ls-remote https://github.com/actions/checkout.git refs/tags/v4^{} refs/tags/v4
   git ls-remote https://github.com/actions/upload-artifact.git refs/tags/v4^{} refs/tags/v4
   git ls-remote https://github.com/dtolnay/rust-toolchain.git refs/heads/stable
   git ls-remote https://github.com/Swatinem/rust-cache.git refs/tags/v2^{} refs/tags/v2
   git ls-remote https://github.com/signpath/github-action-submit-signing-request.git refs/tags/v3^{} refs/tags/v3
   ```
   Consider pinning the matching `actions/*` references in `.github/workflows/build.yml` at the same time when publishing the clean public repository.
2. **Verify `artifact-configuration` XML** in the SignPath web console (use `test-signing` first, then `release-signing` with manual approval).
   - Ensure the Inno Setup installer carries matching `VersionInfoProductName` / `VersionInfoVersion` metadata (add `VersionInfoProductName=HubNeuro Desktop` and `VersionInfoVersion={#AppVersion}` in `packaging/windows/hubneuro-desktop.iss` if SignPath enforces `product-name` / `product-version` attributes strictly).
3. **Configure GitHub Environment `release`** in the public repository:
   - Required reviewer approval on the `release` environment (optional extra gate in addition to SignPath manual approval).
   - Secret: `SIGNPATH_API_TOKEN` (from a SignPath user with the Submitter role).
   - Variable: `SIGNPATH_ORGANIZATION_ID` (UUID from SignPath dashboard).
   - Enforce MFA on GitHub and SignPath for all Authors, Reviewers, and Approvers.
4. **Add SBOM attachment** (copy `sbom-cyclonedx.json` from the Linux CI job or run `./scripts/generate-sbom.sh` during release publication) and compute `SHA256SUMS.txt` only **after** signing completes.
5. **Confirm `build.yml` permissions:** `.github/workflows/build.yml` already declares `permissions: contents: read` at the workflow level.
6. **Optional GitHub Releases publish job:** if publishing assets automatically to GitHub Releases, put that in a separate downstream job with minimal `permissions: contents: write` that only downloads the verified `hubneuro-desktop-windows-signed-release` artifact.
