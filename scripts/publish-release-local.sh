#!/usr/bin/env bash
set -euo pipefail

# Publish pre-built local dist/ artifacts (Win 10/11 + CoreVeto Classic) to GitLab Releases with zero CI compute.
# Usage:
#   bash ./scripts/publish-release-local.sh [vX.Y.Z] [--reset-token]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

KEYCHAIN_SERVICE="com.blockerlab.coreveto.gitlab-release-token"
TOKEN_FILE="${HOME}/.config/coreguard-release/gitlab-token"
API="https://gitlab.com/api/v4/projects/blockerlab%2Fcoreguard-windows"
PAT_CREATE_URL="https://gitlab.com/-/user_settings/personal_access_tokens?name=coreveto-local-release&scopes=api"

RESET_TOKEN=0
RAW_TAG=""
for arg in "$@"; do
  case "$arg" in
    --reset-token)
      RESET_TOKEN=1
      ;;
    -h|--help)
      echo "Usage: bash ./scripts/publish-release-local.sh [vX.Y.Z] [--reset-token]"
      exit 0
      ;;
    -*)
      echo "ERROR: Unknown option: $arg" >&2
      exit 1
      ;;
    *)
      if [[ -n "$RAW_TAG" ]]; then
        echo "ERROR: Unexpected extra argument: $arg" >&2
        exit 1
      fi
      RAW_TAG="$arg"
      ;;
  esac
done

if [[ -z "$RAW_TAG" ]]; then
  VERSION="$(sed -n 's/.*<Version>\([^<]*\)<\/Version>.*/\1/p' Directory.Build.props | head -n 1 | tr -d '[:space:]')"
  TAG="v${VERSION}"
else
  VERSION="${RAW_TAG#v}"
  TAG="v${VERSION}"
fi

if [[ -z "$VERSION" ]]; then
  echo "ERROR: Could not determine release version." >&2
  exit 1
fi

PYTHON_BIN="/Library/Developer/CommandLineTools/usr/bin/python3"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="python3"
fi

# 1. Pre-flight checks (all 11 files matching origin/main .gitlab-ci.yml)
FILES=(
  "CoreGuard-Windows-win-x64-Setup-${VERSION}.exe"
  "CoreGuard-Windows-win-arm64-Setup-${VERSION}.exe"
  "CoreGuard-Windows-win-x64-${VERSION}.zip"
  "CoreGuard-Windows-win-arm64-${VERSION}.zip"
  "CoreVeto-Classic-win-x86-Setup-${VERSION}.exe"
  "CoreVeto-Classic-win-x64-Setup-${VERSION}.exe"
  "CoreVeto-Classic-win-x86-${VERSION}.zip"
  "CoreVeto-Classic-win-x64-${VERSION}.zip"
  "ReleaseManifest.json"
  "SHA256SUMS.txt"
  "ReleaseSignature.json"
)

for f in "${FILES[@]}"; do
  if [[ ! -f "dist/${f}" ]]; then
    echo "ERROR: Missing required release artifact: dist/${f}" >&2
    exit 1
  fi
done

MANIFEST_VERSION="$("$PYTHON_BIN" -c 'import json; print(json.load(open("dist/ReleaseManifest.json", encoding="utf-8")).get("version", ""))')"
if [[ "$MANIFEST_VERSION" != "$VERSION" ]]; then
  echo "ERROR: dist/ReleaseManifest.json version (${MANIFEST_VERSION}) does not match target version (${VERSION})." >&2
  exit 1
fi

if ! git rev-parse --verify "refs/tags/${TAG}" >/dev/null 2>&1; then
  echo "ERROR: Local git tag ${TAG} does not exist. Create and push it first (git push origin main && git push origin ${TAG})." >&2
  exit 1
fi

# 2. Zero-prompt macOS Keychain token management (shared with CoreVeto macOS/Android)
if [[ "$RESET_TOKEN" -eq 1 ]]; then
  security delete-generic-password -a "$USER" -s "$KEYCHAIN_SERVICE" >/dev/null 2>&1 || true
  echo "Cleared saved GitLab token from macOS Keychain."
fi

TOKEN="${GITLAB_TOKEN:-}"
if [[ -z "$TOKEN" && "$RESET_TOKEN" -eq 0 ]]; then
  TOKEN="$(security find-generic-password -a "$USER" -s "$KEYCHAIN_SERVICE" -w 2>/dev/null || true)"
fi
if [[ -z "$TOKEN" && "$RESET_TOKEN" -eq 0 && -f "$TOKEN_FILE" ]]; then
  TOKEN="$(tr -d '[:space:]' < "$TOKEN_FILE")"
fi

if [[ -z "$TOKEN" ]]; then
  echo "No GitLab release token found."
  echo "Create a Personal Access Token (scope: api) at:"
  echo "  ${PAT_CREATE_URL}"
  read -r -s -p "Paste GitLab Personal Access Token (saved to macOS Keychain): " TOKEN
  echo ""
  TOKEN="$(printf '%s' "$TOKEN" | tr -d '[:space:]')"
  if [[ -z "$TOKEN" ]]; then
    echo "ERROR: Token cannot be empty." >&2
    exit 1
  fi
  security add-generic-password -a "$USER" -s "$KEYCHAIN_SERVICE" -w "$TOKEN" -U >/dev/null
  echo "Saved token to macOS Keychain (${KEYCHAIN_SERVICE})."
fi

# 3. Upload all 11 release artifacts to GitLab Generic Package Registry (3-way parallel)
PKG_BASE="${API}/packages/generic/coreguard-windows/${VERSION}"
TOTAL="${#FILES[@]}"
MAX_PARALLEL=3
UPLOAD_LOG_DIR="$(mktemp -d)"
UPLOAD_FAILED=0

wait_upload_batch() {
  local i
  for i in "${!BATCH_PIDS[@]}"; do
    if wait "${BATCH_PIDS[$i]}"; then
      echo "  [OK] Uploaded dist/${BATCH_NAMES[$i]}"
    else
      echo "  [FAIL] Upload failed for dist/${BATCH_NAMES[$i]}:" >&2
      cat "${BATCH_LOGS[$i]}" >&2 || true
      UPLOAD_FAILED=1
    fi
  done
  BATCH_PIDS=()
  BATCH_NAMES=()
  BATCH_LOGS=()
}

BATCH_PIDS=()
BATCH_NAMES=()
BATCH_LOGS=()
INDEX=0
for f in "${FILES[@]}"; do
  INDEX=$((INDEX + 1))
  echo "[${INDEX}/${TOTAL}] Uploading dist/${f}..."
  LOG_FILE="${UPLOAD_LOG_DIR}/${INDEX}.log"
  curl --fail-with-body --retry 3 --retry-delay 2 -sS \
    --header "PRIVATE-TOKEN: ${TOKEN}" \
    --upload-file "dist/${f}" \
    "${PKG_BASE}/${f}" >/dev/null 2>"$LOG_FILE" &
  BATCH_PIDS+=("$!")
  BATCH_NAMES+=("$f")
  BATCH_LOGS+=("$LOG_FILE")
  if [[ "${#BATCH_PIDS[@]}" -ge "$MAX_PARALLEL" ]]; then
    wait_upload_batch
  fi
done
if [[ "${#BATCH_PIDS[@]}" -gt 0 ]]; then
  wait_upload_batch
fi
rm -rf "$UPLOAD_LOG_DIR"
if [[ "$UPLOAD_FAILED" -ne 0 ]]; then
  echo "ERROR: One or more GitLab package uploads failed." >&2
  exit 1
fi

# 4. Create (or update) GitLab Release with direct asset download links
PAYLOAD_JSON="$(mktemp)"
RESPONSE_BODY="$(mktemp)"
trap 'rm -f "$PAYLOAD_JSON" "$RESPONSE_BODY"' EXIT

"$PYTHON_BIN" - "$TAG" "$VERSION" "$PKG_BASE" > "$PAYLOAD_JSON" << 'PYEOF'
import json, sys

tag, version, base = sys.argv[1], sys.argv[2], sys.argv[3]
with open("dist/SHA256SUMS.txt", "r", encoding="utf-8") as fh:
    sums = fh.read().strip()

desc = (
    f"CoreVeto for Windows {tag} (formerly CoreGuard for Windows)\n\n"
    "### Windows 10 & 11: GUI Installer (.exe)\n"
    f"1. Download `CoreGuard-Windows-win-x64-Setup-{version}.exe` (standard 64-bit PCs) or `win-arm64` (Snapdragon/ARM64 PCs).\n"
    "2. Run the setup `.exe` as Administrator to install `CoreGuardService`, the watchdog task, and Start Menu shortcuts.\n\n"
    "### Older Windows (XP SP3 – 8.1) & 32-bit Windows 10: CoreVeto Classic\n"
    f"1. Download `CoreVeto-Classic-win-x86-Setup-{version}.exe` (32-bit) or `CoreVeto-Classic-win-x64-Setup-{version}.exe` (64-bit).\n"
    "2. Zero external prerequisites required — bundles mbedTLS 3.6 (TLS 1.2/1.3) and 149 Mozilla Root CAs offline, plus enables Win 7/8 TLS 1.2 registry keys.\n\n"
    "### Alternative: Portable ZIP Archives\n"
    "Extract the ZIP for your architecture and run **`Install-CoreGuard.cmd`** (Win 10/11) or **`Install-CoreVeto-Classic.cmd`** (XP–8.1) as Administrator.\n\n"
    f"### SHA-256 Checksums\n```text\n{sums}\n```"
)

links = [
    {"name": f"CoreGuard-Windows-win-x64-Setup-{version}.exe", "url": f"{base}/CoreGuard-Windows-win-x64-Setup-{version}.exe", "direct_asset_path": f"/CoreGuard-Windows-win-x64-Setup-{version}.exe", "link_type": "package"},
    {"name": f"CoreGuard-Windows-win-arm64-Setup-{version}.exe", "url": f"{base}/CoreGuard-Windows-win-arm64-Setup-{version}.exe", "direct_asset_path": f"/CoreGuard-Windows-win-arm64-Setup-{version}.exe", "link_type": "package"},
    {"name": f"CoreGuard-Windows-win-x64-{version}.zip", "url": f"{base}/CoreGuard-Windows-win-x64-{version}.zip", "direct_asset_path": f"/CoreGuard-Windows-win-x64-{version}.zip", "link_type": "package"},
    {"name": f"CoreGuard-Windows-win-arm64-{version}.zip", "url": f"{base}/CoreGuard-Windows-win-arm64-{version}.zip", "direct_asset_path": f"/CoreGuard-Windows-win-arm64-{version}.zip", "link_type": "package"},
    {"name": f"CoreVeto-Classic-win-x86-Setup-{version}.exe", "url": f"{base}/CoreVeto-Classic-win-x86-Setup-{version}.exe", "direct_asset_path": f"/CoreVeto-Classic-win-x86-Setup-{version}.exe", "link_type": "package"},
    {"name": f"CoreVeto-Classic-win-x64-Setup-{version}.exe", "url": f"{base}/CoreVeto-Classic-win-x64-Setup-{version}.exe", "direct_asset_path": f"/CoreVeto-Classic-win-x64-Setup-{version}.exe", "link_type": "package"},
    {"name": f"CoreVeto-Classic-win-x86-{version}.zip", "url": f"{base}/CoreVeto-Classic-win-x86-{version}.zip", "direct_asset_path": f"/CoreVeto-Classic-win-x86-{version}.zip", "link_type": "package"},
    {"name": f"CoreVeto-Classic-win-x64-{version}.zip", "url": f"{base}/CoreVeto-Classic-win-x64-{version}.zip", "direct_asset_path": f"/CoreVeto-Classic-win-x64-{version}.zip", "link_type": "package"},
    {"name": "ReleaseManifest.json", "url": f"{base}/ReleaseManifest.json", "direct_asset_path": "/ReleaseManifest.json", "link_type": "other"},
    {"name": "SHA256SUMS.txt", "url": f"{base}/SHA256SUMS.txt", "direct_asset_path": "/SHA256SUMS.txt", "link_type": "other"},
    {"name": "ReleaseSignature.json", "url": f"{base}/ReleaseSignature.json", "direct_asset_path": "/ReleaseSignature.json", "link_type": "other"},
]

print(json.dumps({
    "name": f"CoreVeto for Windows {tag}",
    "tag_name": tag,
    "description": desc,
    "assets": {"links": links},
}))
PYEOF

HTTP_STATUS="$(curl -sS -o "$RESPONSE_BODY" -w "%{http_code}" \
  --request POST "${API}/releases" \
  --header "PRIVATE-TOKEN: ${TOKEN}" \
  --header "Content-Type: application/json" \
  --data-binary "@${PAYLOAD_JSON}")"

if [[ "$HTTP_STATUS" == "200" || "$HTTP_STATUS" == "201" ]]; then
  echo "Published GitLab Release ${TAG}."
elif [[ "$HTTP_STATUS" == "409" ]]; then
  echo "Release ${TAG} already exists; updating release notes and package files..."
  UPDATE_PAYLOAD="$(mktemp)"
  trap 'rm -f "$PAYLOAD_JSON" "$RESPONSE_BODY" "$UPDATE_PAYLOAD"' EXIT
  "$PYTHON_BIN" - "$PAYLOAD_JSON" > "$UPDATE_PAYLOAD" << 'PYEOF'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
print(json.dumps({"name": data["name"], "description": data["description"]}))
PYEOF
  UPDATE_STATUS="$(curl -sS -o "$RESPONSE_BODY" -w "%{http_code}" \
    --request PUT "${API}/releases/${TAG}" \
    --header "PRIVATE-TOKEN: ${TOKEN}" \
    --header "Content-Type: application/json" \
    --data-binary "@${UPDATE_PAYLOAD}")"
  if [[ "$UPDATE_STATUS" != "200" ]]; then
    echo "ERROR: Failed to update release ${TAG} (HTTP ${UPDATE_STATUS}):" >&2
    cat "$RESPONSE_BODY" >&2
    echo "" >&2
    exit 1
  fi
  echo "Updated existing GitLab Release ${TAG} (package files overwritten in place)."
else
  echo "ERROR: Failed to create release ${TAG} (HTTP ${HTTP_STATUS}):" >&2
  cat "$RESPONSE_BODY" >&2
  echo "" >&2
  if [[ "$HTTP_STATUS" == "401" || "$HTTP_STATUS" == "403" ]]; then
    echo "Tip: re-run with --reset-token to replace the saved GitLab token in macOS Keychain." >&2
  fi
  exit 1
fi

echo "Live URL: https://gitlab.com/blockerlab/coreguard-windows/-/releases/${TAG}"

if [[ "${COREGUARD_SKIP_GITHUB_MIRROR:-0}" != "1" && -f "${REPO_ROOT}/scripts/mirror-github-local.sh" ]]; then
  if [[ -n "${GITHUB_TOKEN:-}" ]] || security find-generic-password -a "$USER" -s "com.blockerlab.coreveto.github-mirror-token" >/dev/null 2>&1; then
    echo ""
    echo "Mirroring release ${TAG} to GitHub..."
    bash "${REPO_ROOT}/scripts/mirror-github-local.sh" "${TAG}"
  fi
fi
