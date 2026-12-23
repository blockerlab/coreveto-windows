#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Running CoreGuard for Windows source & architecture audit..."

fail=0
GREP_SRC=(grep -rnI --exclude-dir=bin --exclude-dir=obj)

# 1. License hygiene: prevent accidental GPLv3 code copy into Apache 2.0 src/ and legacy/src/
if "${GREP_SRC[@]}" -E "GNU General Public License|GPLv3|AGPL" src/ legacy/src/ >/dev/null 2>&1; then
  echo "ERROR: Found GPL/AGPL license notice inside src/ or legacy/src/ (repository is Apache 2.0)." >&2
  "${GREP_SRC[@]}" -E "GNU General Public License|GPLv3|AGPL" src/ legacy/src/ >&2 || true
  fail=1
fi

# 2. Session 0 isolation: CoreGuard.Service must never reference UI Automation
if "${GREP_SRC[@]}" -E "System\.Windows\.Automation|UIAutomationClient|IUIAutomation|Windows\.Win32\.UI\.Accessibility" src/CoreGuard.Service/ >/dev/null 2>&1; then
  echo "ERROR: Session 0 violation — UI Automation referenced in src/CoreGuard.Service/." >&2
  "${GREP_SRC[@]}" -E "System\.Windows\.Automation|UIAutomationClient|IUIAutomation|Windows\.Win32\.UI\.Accessibility" src/CoreGuard.Service/ >&2 || true
  fail=1
fi

# 3. Clock-tamper hygiene: do not use QueryUnbiasedInterruptTime (pauses during sleep)
if "${GREP_SRC[@]}" "QueryUnbiasedInterruptTime" src/ >/dev/null 2>&1; then
  # Allow only inside explanatory XML doc comments
  if "${GREP_SRC[@]}" "QueryUnbiasedInterruptTime" src/ | grep -vE '^\S+:\s*///' >/dev/null 2>&1; then
    echo "ERROR: QueryUnbiasedInterruptTime pauses during sleep; use GetTickCount64() instead." >&2
    "${GREP_SRC[@]}" "QueryUnbiasedInterruptTime" src/ | grep -vE '^\S+:\s*///' >&2 || true
    fail=1
  fi
fi

# 4. Localization safety: do not hardcode English "Administrators" in NetLocalGroup calls
if "${GREP_SRC[@]}" -E 'NetLocalGroup(Add|Del)Members.*"Administrators"' src/ >/dev/null 2>&1; then
  echo "ERROR: Hardcoded English \"Administrators\" in NetLocalGroup call; resolve SID S-1-5-32-544." >&2
  fail=1
fi

# 5. Cross-platform Core purity: CoreGuard.Core must not reference Windows-only namespaces
if "${GREP_SRC[@]}" -E "using (Microsoft\.Win32|System\.Windows|Windows\.Win32)" src/CoreGuard.Core/ >/dev/null 2>&1; then
  echo "ERROR: Windows-specific namespace imported in cross-platform CoreGuard.Core." >&2
  "${GREP_SRC[@]}" -E "using (Microsoft\.Win32|System\.Windows|Windows\.Win32)" src/CoreGuard.Core/ >&2 || true
  fail=1
fi

# 6. Check for accidental private keys anywhere in repository tree (excluding git/build outputs)
if find . \( -name "*.pfx" -o -name "*.key" -o -name "*.snk" -o -name "*.pem" -o -name "*.p12" -o -name "*.jks" \) -not -path "./.git/*" -not -path "*/bin/*" -not -path "*/obj/*" | grep -q .; then
  echo "ERROR: Private key / signing material found in repository tree." >&2
  fail=1
fi

if [[ "$fail" -ne 0 ]]; then
  echo "Audit FAILED." >&2
  exit 1
fi

echo "Audit PASSED."
