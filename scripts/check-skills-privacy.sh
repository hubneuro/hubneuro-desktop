#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MODE="default"
case "${1:-}" in
  "") ;;
  --public) MODE="public" ;;
  -h|--help)
    echo "usage: $0 [--public]"
    echo "  (default)  scan skills/, crates/, and packaging/"
    echo "  --public   scan all tracked and untracked non-ignored files, check AGENTS.md is not tracked, run gitleaks if installed"
    exit 0
    ;;
  *)
    echo "unknown argument: $1" >&2
    exit 2
    ;;
esac

# Forbidden personal/internal patterns that must NEVER enter the public tree:
# personal paths, internal projects and servers, private IPs, pane/tab IDs,
# internal harness/provider names, and key/token formats.
FORBIDDEN_GLOBAL='(192\.168\.[0-9]+\.[0-9]+|10\.[0-9]+\.[0-9]+\.[0-9]+|/home/[a-z0-9_-]+/|hub_sk_[0-9a-f]{16,}|sk-or-v1-|[0-9]{8,10}:AA[A-Za-z0-9_-]{30,})'

# Ensure internal gateway/bot domains stay isolated to config.rs in code/skills.
FORBIDDEN_CODE='aillmsystems|hubneuroai_bot'
CODE_ALLOWED="crates/hubneuro-core/src/config.rs"

scan_pattern() {
  local pattern="$1"
  shift
  if [[ $# -eq 0 ]]; then
    return 0
  fi
  if grep -rnEi --exclude-dir=target --exclude-dir=.git -- "$pattern" "$@" | grep -v '/home/user/' ; then
    return 1
  fi
  return 0
}

if [[ "$MODE" == "public" ]]; then
  SELF_REL="scripts/check-skills-privacy.sh"

  if git ls-files --error-unmatch -- AGENTS.md >/dev/null 2>&1; then
    echo "FAIL: AGENTS.md is tracked by git; remove it from the public index before push!" >&2
    exit 1
  fi

  FILES=()
  while IFS= read -r -d '' file; do
    [[ "$file" == "$SELF_REL" ]] && continue
    [[ "$file" == "AGENTS.md" ]] && continue
    [[ -f "$file" ]] || continue
    FILES+=("$file")
  done < <(git ls-files -z --cached --others --exclude-standard)

  # Public scan covers every tracked and untracked non-ignored file. Make sure
  # core docs and OpenSpec are actually present instead of silently skipped.
  for required in README.md ARCHITECTURE.md openspec/config.yaml; do
    [[ -e "$required" ]] || continue
    covered=0
    for file in "${FILES[@]}"; do
      if [[ "$file" == "$required" ]]; then
        covered=1
        break
      fi
    done
    if [[ $covered -eq 0 ]]; then
      echo "FAIL: public scan did not include required file $required" >&2
      exit 1
    fi
  done

  if ! scan_pattern "$FORBIDDEN_GLOBAL" "${FILES[@]}"; then
    echo "FAIL: forbidden personal/internal pattern found in the public tree!" >&2
    exit 1
  fi

  CODE_FILES=()
  for file in "${FILES[@]}"; do
    case "$file" in
      skills/*|packaging/*) CODE_FILES+=("$file") ;;
      crates/*)
        [[ "$file" == "$CODE_ALLOWED" ]] || CODE_FILES+=("$file")
        ;;
    esac
  done

  if ! scan_pattern "$FORBIDDEN_CODE" "${CODE_FILES[@]}"; then
    echo "FAIL: forbidden internal harness/provider name found in skills, crates, or packaging!" >&2
    exit 1
  fi

  if command -v gitleaks >/dev/null 2>&1; then
    if ! gitleaks detect --no-git --source "$ROOT" --redact; then
      echo "FAIL: gitleaks found secrets in the public tree!" >&2
      exit 1
    fi
    echo "GITLEAKS_OK"
  else
    echo "gitleaks not found in PATH; skipping secret scan."
  fi

  echo "PUBLIC_PRIVACY_SCAN_OK (${#FILES[@]} files)"
  exit 0
fi

TARGETS=()
[[ -d skills ]] && TARGETS+=(skills)
[[ -d crates ]] && TARGETS+=(crates)
[[ -d packaging ]] && TARGETS+=(packaging)

if [[ ${#TARGETS[@]} -eq 0 ]]; then
  echo "PRIVACY_SCAN_OK (no skills/crates/packaging yet)"
  exit 0
fi

if ! scan_pattern "$FORBIDDEN_GLOBAL" "${TARGETS[@]}"; then
  echo "FAIL: forbidden personal/internal pattern found in public desktop tree!" >&2
  exit 1
fi

CODE_FILES=()
if [[ -d skills ]]; then
  while IFS= read -r -d '' file; do
    CODE_FILES+=("$file")
  done < <(find skills -type f -print0)
fi
if [[ -d packaging ]]; then
  while IFS= read -r -d '' file; do
    CODE_FILES+=("$file")
  done < <(find packaging -type f -print0)
fi
if [[ -d crates ]]; then
  while IFS= read -r -d '' file; do
    [[ "$file" == "$CODE_ALLOWED" ]] && continue
    CODE_FILES+=("$file")
  done < <(find crates -path '*/target' -prune -o -type f -print0)
fi

if ! scan_pattern "$FORBIDDEN_CODE" "${CODE_FILES[@]}"; then
  echo "FAIL: forbidden internal harness/provider name found in skills or crates!" >&2
  exit 1
fi

echo "PRIVACY_SCAN_OK"
