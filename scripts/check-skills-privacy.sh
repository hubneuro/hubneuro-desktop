#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="default"
EXPORT_DIR=""

case "${1:-}" in
  "") ;;
  --public) MODE="public" ;;
  --exported)
    [[ $# -ge 2 && -n "$2" ]] || { echo "FAIL: --exported requires a directory path" >&2; exit 2; }
    MODE="exported"
    EXPORT_DIR="$2"
    ;;
  -h|--help)
    echo "usage: $0 [--public | --exported DIR]"
    exit 0
    ;;
  *)
    echo "FAIL: unknown argument: $1" >&2
    exit 2
    ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
  echo "FAIL: python3 is required for privacy scanning" >&2
  exit 2
fi

python3 - "$ROOT" "$MODE" "$EXPORT_DIR" <<'PYSCAN'
import os
import re
import subprocess
import sys

root, mode, export_dir = sys.argv[1:4]
or_tok = "sk" + "-or-v1-"
self_rel = "scripts/check-skills-privacy.sh"

RULES = [
    ("private_ipv4_rfc1918_192", re.compile(r"192\.168\.[0-9]+\.[0-9]+")),
    ("home_path_unix", re.compile(r"/home/[a-zA-Z0-9_-]+/")),
    ("home_path_macos", re.compile(r"/Users/[a-zA-Z0-9._-]+/")),
    ("home_path_windows", re.compile(r"C:\\Users\\[A-Za-z0-9._ -]+\\", re.I)),
    ("hub_api_key", re.compile(r"hub_sk_[0-9a-f]{16,}", re.I)),
    ("openrouter_key", re.compile(re.escape(or_tok))),
    ("github_pat", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("google_api_key", re.compile(r"AIza[A-Za-z0-9_-]{20,}")),
    ("telegram_bot_token", re.compile(r"[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}")),
]

EXACT_FIXTURES = {
    "crates/hubneuro-core/src/security/policy.rs": [
        "/home/user/.config/google-chrome/Default/Login Data",
        "/home/user/.mozilla/firefox/abc.default/prefs.js",
        "/home/user/.aws/credentials",
        "C:\\\\Users\\\\user\\\\.aws\\\\credentials",
        "C:\\\\Users\\\\user\\\\AppData\\\\Local\\\\Microsoft\\\\Edge\\\\User Data\\\\Default\\\\Login Data",
    ],
}

def collect_files() -> tuple[str, list[str]]:
    if mode == "exported":
        base = os.path.realpath(export_dir)
        if not os.path.isdir(base):
            print(f"FAIL: export dir does not exist: {export_dir}", file=sys.stderr)
            sys.exit(2)
        items: list[str] = []
        for cur, dirs, files in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d not in (".git", "target"))
            for fn in sorted(files):
                full = os.path.join(cur, fn)
                if os.path.islink(full):
                    print("FAIL: symlink encountered during exported privacy scan", file=sys.stderr)
                    sys.exit(2)
                rel = os.path.relpath(full, base).replace(os.sep, "/")
                items.append(rel)
        return base, items
    if mode == "public":
        raw = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=root,
        )
        items = []
        for chunk in raw.split(b"\0"):
            if not chunk:
                continue
            rel = chunk.decode("utf-8", "strict")
            full = os.path.join(root, rel)
            if os.path.isfile(full) and not os.path.islink(full):
                items.append(rel)
        return root, sorted(items)
    items = []
    for sub in ("skills", "crates", "packaging"):
        sub_dir = os.path.join(root, sub)
        if not os.path.isdir(sub_dir):
            continue
        for cur, dirs, files in os.walk(sub_dir):
            dirs[:] = sorted(d for d in dirs if d != "target")
            for fn in sorted(files):
                full = os.path.join(cur, fn)
                if os.path.islink(full):
                    continue
                items.append(os.path.relpath(full, root).replace(os.sep, "/"))
    return root, sorted(items)

base_dir, files = collect_files()
if not files:
    print("FAIL: privacy scan enumerated zero files", file=sys.stderr)
    sys.exit(2)

findings = 0
scanned = 0
for idx, rel in enumerate(files, 1):
    if rel == self_rel:
        continue
    full = os.path.join(base_dir, rel)
    try:
        raw = open(full, "rb").read()
    except OSError as exc:
        print(f"FAIL: unreadable file #{idx} ({rel}): {exc}", file=sys.stderr)
        sys.exit(2)
    scanned += 1
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        continue
    fixtures = EXACT_FIXTURES.get(rel, ())
    for line_no, line in enumerate(text.splitlines(), 1):
        masked = line
        for lit in fixtures:
            if lit in masked:
                masked = masked.replace(lit, "<SYNTHETIC_FIXTURE>")
        for rule_id, rx in RULES:
            if rx.search(masked):
                print(f"PRIVACY_FINDING rule={rule_id} file_index={idx} path={rel} line={line_no}", file=sys.stderr)
                findings += 1

if findings > 0:
    print(f"FAIL: {findings} privacy finding(s) detected", file=sys.stderr)
    sys.exit(1)

if mode == "public":
    if subprocess.call(["sh", "-c", "command -v gitleaks >/dev/null 2>&1"]) == 0:
        rc = subprocess.call(["gitleaks", "detect", "--no-git", "--source", root, "--redact"])
        if rc != 0:
            print("FAIL: gitleaks reported secrets", file=sys.stderr)
            sys.exit(1)
        print("GITLEAKS_OK")
    else:
        print("WARN: gitleaks not found in PATH; skipping secret scan.")

print(f"PUBLIC_PRIVACY_SCAN_OK ({scanned} files)")
PYSCAN
