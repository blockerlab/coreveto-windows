#!/usr/bin/env bash
set -euo pipefail

# Build, package, checksum, and Ed25519-sign CoreVeto for Windows + CoreVeto Classic locally (zero GitLab CI compute).
# Usage:
#   bash ./scripts/build-release-local.sh [X.Y.Z] [--build-number N] [--skip-tests] [--skip-installers] [--skip-classic] [--rebuild-image]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export PATH="$HOME/.dotnet:$PATH"
if ! command -v dotnet >/dev/null 2>&1; then
  echo "ERROR: .NET 10 SDK (dotnet) is not found in PATH or \$HOME/.dotnet." >&2
  exit 1
fi

RAW_VERSION=""
BUILD_NUM=""
SKIP_TESTS=0
SKIP_INSTALLERS=0
SKIP_CLASSIC=0
REBUILD_IMAGE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build-number)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "ERROR: --build-number requires a positive integer." >&2
        exit 1
      fi
      BUILD_NUM="$2"
      shift
      ;;
    --build-number=*)
      BUILD_NUM="${1#--build-number=}"
      ;;
    --skip-tests)
      SKIP_TESTS=1
      ;;
    --skip-installers)
      SKIP_INSTALLERS=1
      ;;
    --skip-classic)
      SKIP_CLASSIC=1
      ;;
    --rebuild-image)
      REBUILD_IMAGE=1
      ;;
    -h|--help)
      echo "Usage: bash ./scripts/build-release-local.sh [X.Y.Z] [--build-number N] [--skip-tests] [--skip-installers] [--skip-classic] [--rebuild-image]"
      exit 0
      ;;
    -*)
      echo "ERROR: Unknown option: $1" >&2
      exit 1
      ;;
    *)
      if [[ -n "$RAW_VERSION" ]]; then
        echo "ERROR: Unexpected extra argument: $1" >&2
        exit 1
      fi
      RAW_VERSION="$1"
      ;;
  esac
  shift
done

if [[ -z "$RAW_VERSION" ]]; then
  VERSION="$(sed -n 's/.*<Version>\([^<]*\)<\/Version>.*/\1/p' Directory.Build.props | head -n 1 | tr -d '[:space:]')"
else
  VERSION="${RAW_VERSION#v}"
fi

if [[ -z "$VERSION" ]]; then
  echo "ERROR: Could not determine release version from Directory.Build.props." >&2
  exit 1
fi

if [[ -z "$BUILD_NUM" ]]; then
  BUILD_NUM="$(git rev-list --count HEAD)"
fi

KEY_FILE="${COREGUARD_RELEASE_KEY_FILE:-$HOME/.config/coreguard-release/ed25519-release-signing.key}"
if [[ ! -f "$KEY_FILE" ]]; then
  echo "ERROR: Ed25519 signing key not found at ${KEY_FILE}." >&2
  exit 1
fi

PYTHON_BIN="/Library/Developer/CommandLineTools/usr/bin/python3"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="python3"
fi

if [[ "$SKIP_INSTALLERS" -eq 0 || "$SKIP_CLASSIC" -eq 0 ]]; then
  if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "ERROR: Docker / OrbStack is not running. Start OrbStack or Docker Desktop to build Inno Setup / Classic installers (or pass --skip-installers --skip-classic)." >&2
    exit 1
  fi
fi

RIDS=("win-x64" "win-arm64")

echo "1. Running source transparency & architecture audit..."
bash ./scripts/audit-source.sh

if [[ "$SKIP_TESTS" -eq 0 ]]; then
  echo "2. Running local .NET build & unit tests..."
  bash ./scripts/test.sh
else
  echo "2. Skipping unit tests (--skip-tests)."
fi

mkdir -p dist installer/Output
for RID in "${RIDS[@]}"; do
  OUT_DIR="dist/publish/${RID}"
  ZIP_PATH="dist/CoreGuard-Windows-${RID}-${VERSION}.zip"
  echo "3. Publishing ${RID} (v${VERSION})..."
  rm -rf "$OUT_DIR" "$ZIP_PATH"
  mkdir -p "${OUT_DIR}/Service" "${OUT_DIR}/Agent" "${OUT_DIR}/App"

  dotnet publish src/CoreGuard.Service/CoreGuard.Service.csproj -c Release -r "${RID}" --self-contained true -p:EnableWindowsTargeting=true -p:Version="${VERSION}" -p:DebugType=none -p:DebugSymbols=false -o "${OUT_DIR}/Service"
  dotnet publish src/CoreGuard.Agent/CoreGuard.Agent.csproj -c Release -r "${RID}" --self-contained true -p:EnableWindowsTargeting=true -p:Version="${VERSION}" -p:DebugType=none -p:DebugSymbols=false -o "${OUT_DIR}/Agent"
  dotnet publish src/CoreGuard.App/CoreGuard.App.csproj -c Release -r "${RID}" --self-contained true -p:EnableWindowsTargeting=true -p:Version="${VERSION}" -p:DebugType=none -p:DebugSymbols=false -o "${OUT_DIR}/App"

  cp scripts/install-local-vm.ps1 "${OUT_DIR}/install-local-vm.ps1"
  cp scripts/Install-CoreGuard.cmd "${OUT_DIR}/Install-CoreGuard.cmd"
  cp LICENSE "${OUT_DIR}/LICENSE"
  (cd "$OUT_DIR" && zip -qr "../../CoreGuard-Windows-${RID}-${VERSION}.zip" .)
done

BUILD_LOG_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_LOG_DIR"' EXIT

if [[ "$SKIP_CLASSIC" -eq 0 ]]; then
  CLASSIC_BUILDER_IMAGE="coreveto-classic-builder:bookworm-arm64-v1"
  if [[ "$REBUILD_IMAGE" -eq 1 ]] || ! docker image inspect "$CLASSIC_BUILDER_IMAGE" >/dev/null 2>&1; then
    echo "5a. Building cached local ARM64 Docker builder image (${CLASSIC_BUILDER_IMAGE})..."
    docker build --platform linux/arm64 -t "$CLASSIC_BUILDER_IMAGE" - <<'DOCKERFILE'
FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=5 -o Acquire::http::Timeout=30 update \
 && apt-get -o Acquire::ForceIPv4=true -o Acquire::Retries=5 -o Acquire::http::Timeout=30 install -y --no-install-recommends \
      build-essential cmake gcc-mingw-w64-i686-win32 gcc-mingw-w64-x86-64-win32 \
      nsis python3 ca-certificates curl bzip2 zip \
 && rm -rf /var/lib/apt/lists/*
DOCKERFILE
  fi
fi

PARALLEL_PIDS=()
PARALLEL_LABELS=()
PARALLEL_LOGS=()

if [[ "$SKIP_INSTALLERS" -eq 0 ]]; then
  for RID in "${RIDS[@]}"; do
    echo "4. Starting Inno Setup 6 installer for ${RID} (v${VERSION})..."
    rm -f "installer/Output/CoreGuard-Windows-${RID}-Setup-${VERSION}.exe" "dist/CoreGuard-Windows-${RID}-Setup-${VERSION}.exe"
    LOG_FILE="${BUILD_LOG_DIR}/iscc-${RID}.log"
    docker run --rm --platform linux/amd64 \
      -v "$REPO_ROOT:/work" -w /work \
      --entrypoint "" \
      amake/innosetup:innosetup6-bookworm \
      iscc "/DMyAppVersion=${VERSION}" "/DMyAppRid=${RID}" installer/CoreGuard.iss \
      >"$LOG_FILE" 2>&1 &
    PARALLEL_PIDS+=("$!")
    PARALLEL_LABELS+=("Inno Setup ${RID}")
    PARALLEL_LOGS+=("$LOG_FILE")
  done
else
  echo "4. Skipping Inno Setup installers (--skip-installers)."
fi

if [[ "$SKIP_CLASSIC" -eq 0 ]]; then
  echo "5. Starting CoreVeto Classic (XP SP3 – 8.1) build for v${VERSION} via cached ${CLASSIC_BUILDER_IMAGE}..."
  CLASSIC_LOG="${BUILD_LOG_DIR}/classic.log"
  docker run --rm --platform linux/arm64 \
    -v "$REPO_ROOT:/work" -w /work \
    "$CLASSIC_BUILDER_IMAGE" \
    bash -lc 'set -euo pipefail; bash ./legacy/scripts/build-classic.sh "'"${VERSION}"'"' \
    >"$CLASSIC_LOG" 2>&1 &
  PARALLEL_PIDS+=("$!")
  PARALLEL_LABELS+=("CoreVeto Classic")
  PARALLEL_LOGS+=("$CLASSIC_LOG")
else
  echo "5. Skipping CoreVeto Classic build (--skip-classic)."
fi

BUILD_FAILED=0
for i in "${!PARALLEL_PIDS[@]}"; do
  PID="${PARALLEL_PIDS[$i]}"
  LABEL="${PARALLEL_LABELS[$i]}"
  LOG_FILE="${PARALLEL_LOGS[$i]}"
  if wait "$PID"; then
    echo "  [OK] ${LABEL} finished."
  else
    echo "  [FAIL] ${LABEL} failed — log output:" >&2
    cat "$LOG_FILE" >&2 || true
    BUILD_FAILED=1
  fi
done
if [[ "$BUILD_FAILED" -ne 0 ]]; then
  exit 1
fi

if [[ "$SKIP_INSTALLERS" -eq 0 ]]; then
  for RID in "${RIDS[@]}"; do
    mv "installer/Output/CoreGuard-Windows-${RID}-Setup-${VERSION}.exe" "dist/CoreGuard-Windows-${RID}-Setup-${VERSION}.exe"
  done
fi

echo "6. Generating dist/ReleaseManifest.json..."
"$PYTHON_BIN" - "$VERSION" "$BUILD_NUM" "$SKIP_INSTALLERS" "$SKIP_CLASSIC" << 'PYEOF'
import datetime, hashlib, json, os, sys

version, build_num = sys.argv[1], int(sys.argv[2])
skip_installers = int(sys.argv[3]) == 1
skip_classic = int(sys.argv[4]) == 1

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()

rids = ["win-x64", "win-arm64"]
zip_hashes = {rid: sha256_file(f"dist/CoreGuard-Windows-{rid}-{version}.zip") for rid in rids}
installer_hashes = {}
for rid in rids:
    inst_path = f"dist/CoreGuard-Windows-{rid}-Setup-{version}.exe"
    if os.path.isfile(inst_path):
        installer_hashes[rid] = sha256_file(inst_path)
    elif not skip_installers:
        raise SystemExit(f"ERROR: Missing installer {inst_path}")

binaries_by_runtime = {
    rid: {
        "appBinarySha256": sha256_file(f"dist/publish/{rid}/App/CoreGuard.App.exe"),
        "serviceBinarySha256": sha256_file(f"dist/publish/{rid}/Service/CoreGuard.Service.exe"),
        "agentBinarySha256": sha256_file(f"dist/publish/{rid}/Agent/CoreGuard.Agent.exe"),
    }
    for rid in rids
}

classic_artifacts = []
if not skip_classic:
    for name in (
        f"CoreVeto-Classic-win-x86-Setup-{version}.exe",
        f"CoreVeto-Classic-win-x64-Setup-{version}.exe",
        f"CoreVeto-Classic-win-x86-{version}.zip",
        f"CoreVeto-Classic-win-x64-{version}.zip",
    ):
        path = f"dist/{name}"
        if not os.path.isfile(path):
            raise SystemExit(f"ERROR: Missing Classic artifact {path}")
        classic_artifacts.append({"name": name, "sha256": sha256_file(path)})

manifest = {
    "version": version,
    "buildNumber": build_num,
    "appBinarySha256": binaries_by_runtime["win-x64"]["appBinarySha256"],
    "serviceBinarySha256": binaries_by_runtime["win-x64"]["serviceBinarySha256"],
    "agentBinarySha256": binaries_by_runtime["win-x64"]["agentBinarySha256"],
    "publishedAtIso8601": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "gitlabProject": "blockerlab/coreguard-windows",
    "installerSha256": installer_hashes.get("win-x64", ""),
    "installerSha256ByRuntime": installer_hashes,
    "zipSha256ByRuntime": zip_hashes,
    "binariesByRuntime": binaries_by_runtime,
    "classicArtifacts": classic_artifacts,
    "keyId": "blockerguy-release-2026-v1",
}
with open("dist/ReleaseManifest.json", "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2)
PYEOF

echo "7. Signing dist/ReleaseManifest.json -> dist/ReleaseSignature.json..."
dotnet run --project tools/CoreGuard.ReleaseSigner/CoreGuard.ReleaseSigner.csproj -c Release -- \
  --sign-manifest dist/ReleaseManifest.json --key-file "$KEY_FILE" --out dist/ReleaseSignature.json

echo "8. Writing dist/SHA256SUMS.txt..."
SUM_FILES=()
if [[ "$SKIP_INSTALLERS" -eq 0 ]]; then
  for RID in "${RIDS[@]}"; do
    SUM_FILES+=("CoreGuard-Windows-${RID}-Setup-${VERSION}.exe")
  done
fi
for RID in "${RIDS[@]}"; do
  SUM_FILES+=("CoreGuard-Windows-${RID}-${VERSION}.zip")
done
if [[ "$SKIP_CLASSIC" -eq 0 ]]; then
  SUM_FILES+=(
    "CoreVeto-Classic-win-x86-Setup-${VERSION}.exe"
    "CoreVeto-Classic-win-x64-Setup-${VERSION}.exe"
    "CoreVeto-Classic-win-x86-${VERSION}.zip"
    "CoreVeto-Classic-win-x64-${VERSION}.zip"
  )
fi
SUM_FILES+=("ReleaseManifest.json" "ReleaseSignature.json")

if command -v sha256sum >/dev/null 2>&1; then
  (cd dist && sha256sum "${SUM_FILES[@]}" > SHA256SUMS.txt)
else
  (cd dist && shasum -a 256 "${SUM_FILES[@]}" > SHA256SUMS.txt)
fi

echo ""
echo "Release artifacts ready in dist/ (v${VERSION}, build ${BUILD_NUM}):"
cat dist/SHA256SUMS.txt
