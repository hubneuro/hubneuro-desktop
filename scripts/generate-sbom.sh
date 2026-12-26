#!/usr/bin/env bash
set -euo pipefail

CALLER_PWD="$PWD"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SELF_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"

OUT_PATH=""
DO_CHECK=0

usage() {
  cat <<'EOF'
usage: scripts/generate-sbom.sh [--check] [--out <PATH>]

Options:
  --check       Audit third-party crate licenses, ensure no tracked binaries
                exist in git, and verify byte-for-byte deterministic output
                with SOURCE_DATE_EPOCH=0.
  --out <PATH>  Write CycloneDX 1.5 JSON SBOM to PATH.
  -h, --help    Show this help message.

Environment:
  SOURCE_DATE_EPOCH  Unix timestamp (seconds, non-negative integer) used for
                     metadata.timestamp. Defaults to 0 for reproducibility.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check)
      DO_CHECK=1
      shift
      ;;
    --out)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "error: --out requires a file path" >&2
        exit 2
      fi
      OUT_PATH="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$DO_CHECK" -eq 0 && -z "$OUT_PATH" ]]; then
  usage >&2
  exit 2
fi

if [[ -n "$OUT_PATH" && "$OUT_PATH" != /* ]]; then
  OUT_PATH="$CALLER_PWD/$OUT_PATH"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required" >&2
  exit 2
fi
if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo is required" >&2
  exit 2
fi
if ! command -v rustc >/dev/null 2>&1; then
  echo "error: rustc is required" >&2
  exit 2
fi

cd "$ROOT"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

run_cargo_metadata() {
  local meta_out="$1"
  local meta_err="$TMP_DIR/cargo-metadata.err"
  local host_triple=""
  host_triple="$(rustc -vV | sed -n 's/^host: //p')"

  if cargo metadata --format-version 1 --locked --offline >"$meta_out" 2>"$meta_err"; then
    printf 'all\n'
    return 0
  fi

  if [[ -n "$host_triple" ]] && grep -qE '(--offline|failed to download)' "$meta_err"; then
    if cargo metadata --format-version 1 --locked --offline --filter-platform "$host_triple" >"$meta_out" 2>"$meta_err"; then
      printf '%s\n' "$host_triple"
      return 0
    fi
  fi

  cat "$meta_err" >&2
  return 1
}

if [[ "$DO_CHECK" -eq 1 || -n "$OUT_PATH" ]]; then
  META_JSON="$TMP_DIR/metadata.json"
  PLATFORM_SCOPE="$(run_cargo_metadata "$META_JSON")"

  python3 - "$ROOT" "$META_JSON" "$PLATFORM_SCOPE" "$DO_CHECK" "$OUT_PATH" <<'PYEOF'
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib

root, meta_path, platform_scope, do_check_s, out_path = sys.argv[1:6]
do_check = do_check_s == "1"

ALLOWED_LICENSES = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "MPL-2.0",
    "CC0-1.0",
    "Unlicense",
    "BSL-1.0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "0BSD",
    "CDLA-Permissive-2.0",
    "NCSA",
    "OpenSSL",
    "bzip2-1.0.6",
}
ALLOWED_EXCEPTIONS = {"LLVM-exception"}

# Crates without an SPDX `license` field that carry only `license_file` must be
# manually audited and listed here as (name, version) -> (spdx_or_name, note).
AUDITED_LICENSE_FILES: dict[tuple[str, str], tuple[str, str]] = {}

BINARY_EXTENSIONS = (
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".msi",
    ".dmg",
    ".pkg",
    ".appimage",
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
TOKEN_RE = re.compile(r"\s*(\(|\)|/|[^\s()/]+)")


def parse_source_date_epoch() -> int:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "0").strip()
    if raw == "":
        return 0
    if not raw.isdigit():
        raise ValueError(f"SOURCE_DATE_EPOCH must be a non-negative integer, got: {raw!r}")
    return int(raw)


def normalize_spdx(expr: str) -> str:
    # Legacy Cargo crates separate dual-licenses with "/" (treated as OR).
    parts = re.split(r"\s*/\s*", expr.strip())
    return " OR ".join(part for part in parts if part)


def tokenize_spdx(expr: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    while pos < len(expr):
        match = TOKEN_RE.match(expr, pos)
        if not match:
            if expr[pos:].strip() == "":
                break
            raise ValueError(f"invalid SPDX token near {expr[pos:]!r}")
        tok = match.group(1)
        if tok == "/":
            tokens.append("OR")
        else:
            tokens.append(tok)
        pos = match.end()
    return tokens


def evaluate_spdx(expr: str) -> tuple[bool, list[str]]:
    tokens = tokenize_spdx(expr)
    if not tokens:
        raise ValueError("empty SPDX expression")
    idx = 0
    rejected: list[str] = []

    def peek() -> str | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> str:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def parse_or() -> tuple[bool, list[str]]:
        left_ok, left_rej = parse_and()
        results = [(left_ok, left_rej)]
        while peek() == "OR":
            consume()
            results.append(parse_and())
        if any(ok for ok, _ in results):
            return True, []
        combined: list[str] = []
        for _, rej in results:
            combined.extend(rej)
        return False, combined

    def parse_and() -> tuple[bool, list[str]]:
        left_ok, left_rej = parse_atom()
        all_ok = left_ok
        combined = list(left_rej)
        while peek() == "AND":
            consume()
            right_ok, right_rej = parse_atom()
            if not right_ok:
                all_ok = False
                combined.extend(right_rej)
        return (True, []) if all_ok else (False, combined)

    def parse_atom() -> tuple[bool, list[str]]:
        tok = peek()
        if tok is None:
            raise ValueError(f"unexpected end of SPDX expression: {expr!r}")
        if tok == "(":
            consume()
            ok, rej = parse_or()
            if peek() != ")":
                raise ValueError(f"unclosed '(' in SPDX expression: {expr!r}")
            consume()
            return ok, rej
        if tok in (")", "AND", "OR", "WITH"):
            raise ValueError(f"unexpected operator {tok!r} in SPDX expression: {expr!r}")
        lic = consume()
        if peek() == "WITH":
            consume()
            exc = peek()
            if exc is None or exc in ("(", ")", "AND", "OR", "WITH"):
                raise ValueError(f"missing exception after WITH in SPDX expression: {expr!r}")
            consume()
            ok = lic in ALLOWED_LICENSES and exc in ALLOWED_EXCEPTIONS
            return (True, []) if ok else (False, [f"{lic} WITH {exc}"])
        if lic in ALLOWED_LICENSES:
            return True, []
        return False, [lic]

    ok, rej = parse_or()
    if idx != len(tokens):
        raise ValueError(f"unexpected trailing token {tokens[idx]!r} in SPDX expression: {expr!r}")
    if not ok:
        rejected.extend(rej)
    return ok, sorted(set(rejected))


epoch = parse_source_date_epoch()
timestamp = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime(
    "%Y-%m-%dT%H:%M:%SZ"
)

with open(os.path.join(root, "Cargo.toml"), "rb") as f:
    workspace_toml = tomllib.load(f)
ws_pkg = workspace_toml.get("workspace", {}).get("package", {})
app_version = str(ws_pkg.get("version", "0.0.0"))
app_license = str(ws_pkg.get("license", "")).strip()

with open(os.path.join(root, "Cargo.lock"), "rb") as f:
    lock_data = tomllib.load(f)
lock_packages = lock_data.get("package", [])
lock_by_key: dict[tuple[str, str, str | None], dict] = {}
for pkg in lock_packages:
    key = (pkg["name"], pkg["version"], pkg.get("source"))
    lock_by_key[key] = pkg

with open(meta_path, "r", encoding="utf-8") as f:
    meta = json.load(f)

ws_ids = set(meta.get("workspace_members", []))
packages = meta.get("packages", [])

if platform_scope != "all":
    missing_count = max(0, len(lock_packages) - len(packages))
    print(
        f"NOTE: offline cache lacks non-host crates; audited platform graph "
        f"'{platform_scope}' ({len(packages)}/{len(lock_packages)} Cargo.lock packages, "
        f"{missing_count} non-host/unused lock entries not cached offline).",
        file=sys.stderr,
    )

errors: list[str] = []
components: list[dict] = []
unique_licenses: set[str] = set()
license_file_notes: list[str] = []
third_party_count = 0
workspace_count = 0

seen_bom_refs: set[str] = set()

for pkg in packages:
    name = pkg["name"]
    version = pkg["version"]
    source = pkg.get("source")
    is_workspace = pkg["id"] in ws_ids
    if is_workspace:
        workspace_count += 1
    else:
        third_party_count += 1

    raw_license = (pkg.get("license") or "").strip()
    license_file = pkg.get("license_file")
    licenses_field: list[dict] = []

    if raw_license:
        normalized = normalize_spdx(raw_license)
        unique_licenses.add(normalized)
        licenses_field.append({"expression": normalized})
        if do_check:
            try:
                ok, bad_ids = evaluate_spdx(raw_license)
            except ValueError as exc:
                errors.append(f"{name} {version}: invalid license expression {raw_license!r} ({exc})")
            else:
                if not ok:
                    errors.append(
                        f"{name} {version}: disallowed license {raw_license!r} "
                        f"(non-allowlisted: {', '.join(bad_ids)})"
                    )
    elif license_file:
        audited = AUDITED_LICENSE_FILES.get((name, version))
        if audited is not None:
            lic_name, note = audited
            unique_licenses.add(lic_name)
            licenses_field.append({"license": {"name": lic_name}})
            license_file_notes.append(f"{name} {version}: license_file={license_file} ({note})")
        else:
            errors.append(
                f"{name} {version}: missing SPDX license field (has license_file={license_file!r}); "
                "audit manually before allowlisting"
            )
    else:
        errors.append(f"{name} {version}: missing both license and license_file fields")

    lock_entry = lock_by_key.get((name, version, source))
    checksum = lock_entry.get("checksum") if lock_entry else None
    hashes_field: list[dict] = []
    if checksum is not None:
        if not HEX64_RE.match(checksum):
            errors.append(f"{name} {version}: invalid SHA-256 checksum in Cargo.lock: {checksum!r}")
        else:
            hashes_field.append({"alg": "SHA-256", "content": checksum})
    elif not is_workspace and source and source.startswith("registry+"):
        errors.append(f"{name} {version}: registry crate missing SHA-256 checksum in Cargo.lock")

    targets = pkg.get("targets", [])
    has_bin = any("bin" in t.get("kind", []) for t in targets)
    has_lib = any(
        kind in ("lib", "rlib", "proc-macro")
        for t in targets
        for kind in t.get("kind", [])
    )
    comp_type = "application" if (is_workspace and has_bin and not has_lib) else "library"

    purl = f"pkg:cargo/{name}@{version}"
    bom_ref = purl
    if bom_ref in seen_bom_refs:
        idx = 2
        while f"{purl}?dup={idx}" in seen_bom_refs:
            idx += 1
        bom_ref = f"{purl}?dup={idx}"
    seen_bom_refs.add(bom_ref)

    component: dict = {
        "type": comp_type,
        "bom-ref": bom_ref,
        "name": name,
        "version": version,
        "purl": purl,
    }
    if licenses_field:
        component["licenses"] = licenses_field
    if hashes_field:
        component["hashes"] = hashes_field
    if is_workspace:
        component["properties"] = [{"name": "hubneuro:origin", "value": "workspace"}]

    components.append(component)

components.sort(key=lambda c: (c["name"], c["version"], c["bom-ref"]))

if do_check:
    tracked_raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
    tracked_files = [
        item.decode("utf-8", "surrogateescape")
        for item in tracked_raw.split(b"\0")
        if item
    ]
    bad_binaries = sorted(
        path for path in tracked_files if path.lower().endswith(BINARY_EXTENSIONS)
    )
    if bad_binaries:
        errors.append(
            "tracked binary files are forbidden in FOSS repository: " + ", ".join(bad_binaries)
        )

if errors:
    for err in errors:
        print(f"FAIL: {err}", file=sys.stderr)
    sys.exit(1)

meta_component: dict = {
    "type": "application",
    "bom-ref": f"hubneuro-desktop@{app_version}",
    "name": "hubneuro-desktop",
    "version": app_version,
}
if app_license:
    meta_component["licenses"] = [{"expression": normalize_spdx(app_license)}]

bom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": timestamp,
        "component": meta_component,
        "properties": [{"name": "hubneuro:platform", "value": platform_scope}],
    },
    "components": components,
}

rendered = json.dumps(bom, indent=2, ensure_ascii=False) + "\n"

if out_path:
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd, tmp_file = tempfile.mkstemp(prefix=".sbom-", suffix=".tmp", dir=parent or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out_f:
            out_f.write(rendered)
        os.replace(tmp_file, out_path)
    except Exception:
        if os.path.exists(tmp_file):
            os.unlink(tmp_file)
        raise

if do_check:
    print(
        f"SBOM_LICENSE_CHECK_OK (components={len(components)}, "
        f"workspace={workspace_count}, third_party={third_party_count}, "
        f"unique_licenses={len(unique_licenses)}, platform={platform_scope})"
    )
    for note in license_file_notes:
        print(f"LICENSE_FILE_AUDITED: {note}")
    print("UNIQUE_LICENSES: " + ", ".join(sorted(unique_licenses)))
    print("NO_TRACKED_BINARIES_OK")
PYEOF
fi

if [[ "$DO_CHECK" -eq 1 ]]; then
  DET1="$TMP_DIR/sbom-run1.json"
  DET2="$TMP_DIR/sbom-run2.json"
  SOURCE_DATE_EPOCH=0 "$SELF_PATH" --out "$DET1"
  SOURCE_DATE_EPOCH=0 "$SELF_PATH" --out "$DET2"
  if ! cmp -s "$DET1" "$DET2"; then
    echo "FAIL: SBOM generation is not byte-for-byte deterministic with SOURCE_DATE_EPOCH=0" >&2
    diff -u "$DET1" "$DET2" | head -n 40 >&2 || true
    exit 1
  fi
  echo "SBOM_DETERMINISM_OK ($(sha256sum "$DET1" | awk '{print $1}'))"
fi
