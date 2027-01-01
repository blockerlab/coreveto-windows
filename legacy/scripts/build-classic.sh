#!/usr/bin/env bash
# Deterministic build & verification for CoreVeto Classic (Windows XP SP3, Vista, 7, 8, 8.1).
# Runs cleanly inside debian:bookworm-slim with mingw-w64 (-win32), cmake, nsis, python3, ca-certificates.
set -euo pipefail

VERSION="${1:-1.10.0}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LEGACY_DIR="${ROOT_DIR}/legacy"
BUILD_DIR="${LEGACY_DIR}/build"
DIST_DIR="${ROOT_DIR}/dist"
GEN_DIR="${BUILD_DIR}/generated"

MBEDTLS_VER="3.6.8"
MBEDTLS_URL="https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VER}/mbedtls-${MBEDTLS_VER}.tar.bz2"
MBEDTLS_SHA256="bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b"
MBEDTLS_TAR="${MBEDTLS_CACHE_TAR:-${BUILD_DIR}/mbedtls-${MBEDTLS_VER}.tar.bz2}"
MBEDTLS_SRC="${BUILD_DIR}/mbedtls-${MBEDTLS_VER}"

mkdir -p "${BUILD_DIR}" "${GEN_DIR}" "${DIST_DIR}"

if [[ ! -f "${MBEDTLS_TAR}" ]]; then
  echo "==> Downloading mbedTLS ${MBEDTLS_VER}..."
  curl -fsSL -o "${MBEDTLS_TAR}" "${MBEDTLS_URL}"
fi
echo "==> Verifying mbedTLS ${MBEDTLS_VER} SHA-256..."
echo "${MBEDTLS_SHA256}  ${MBEDTLS_TAR}" | sha256sum -c -

if [[ ! -d "${MBEDTLS_SRC}" ]]; then
  echo "==> Extracting mbedTLS ${MBEDTLS_VER}..."
  tar -xjf "${MBEDTLS_TAR}" -C "${BUILD_DIR}"
fi

echo "==> Generating ca_bundle.h from /etc/ssl/certs/ca-certificates.crt..."
python3 "${LEGACY_DIR}/scripts/generate-ca-bundle.py" /etc/ssl/certs/ca-certificates.crt "${GEN_DIR}/ca_bundle.h"

echo "==> Building & running native Linux host unit tests..."
cmake -S "${LEGACY_DIR}" -B "${BUILD_DIR}/host" \
  -DCMAKE_BUILD_TYPE=Release \
  -DMBEDTLS_SRC_DIR="${MBEDTLS_SRC}" \
  -DGENERATED_DIR="${GEN_DIR}"
cmake --build "${BUILD_DIR}/host" --target test_classic -j"$(nproc)"
ctest --test-dir "${BUILD_DIR}/host" --output-on-failure

for RID in win-x86 win-x64; do
  if [[ "${RID}" == "win-x86" ]]; then
    OBJDUMP="i686-w64-mingw32-objdump"
    SUBSYS="5.1"
  else
    OBJDUMP="x86_64-w64-mingw32-objdump"
    SUBSYS="5.2"
  fi
  echo "==> Cross-compiling CoreVetoClassic.exe for ${RID}..."
  cmake -S "${LEGACY_DIR}" -B "${BUILD_DIR}/${RID}" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TOOLCHAIN_FILE="${LEGACY_DIR}/cmake/toolchain-${RID}.cmake" \
    -DMBEDTLS_SRC_DIR="${MBEDTLS_SRC}" \
    -DGENERATED_DIR="${GEN_DIR}"
  cmake --build "${BUILD_DIR}/${RID}" --target CoreVetoClassic -j"$(nproc)"

  EXE="${BUILD_DIR}/${RID}/CoreVetoClassic.exe"
  echo "==> Verifying XP SP3+ PE imports for ${RID}..."
  python3 "${LEGACY_DIR}/scripts/check-xp-imports.py" "${OBJDUMP}" "${EXE}" "${SUBSYS}"

  echo "==> Building NSIS installer for ${RID}..."
  makensis "-DVERSION=${VERSION}" "-DRID=${RID}" "-DEXEDIR=${BUILD_DIR}/${RID}" "${LEGACY_DIR}/installer/CoreVetoClassic.nsi"

  echo "==> Packaging portable ZIP for ${RID}..."
  PKG_DIR="${BUILD_DIR}/pkg-${RID}"
  rm -rf "${PKG_DIR}"
  mkdir -p "${PKG_DIR}"
  cp "${EXE}" "${PKG_DIR}/CoreVetoClassic.exe"
  cp "${LEGACY_DIR}/installer/Install-CoreVeto-Classic.cmd" "${PKG_DIR}/Install-CoreVeto-Classic.cmd"
  cp "${ROOT_DIR}/LICENSE" "${PKG_DIR}/LICENSE"
  rm -f "${DIST_DIR}/CoreVeto-Classic-${RID}-${VERSION}.zip"
  (cd "${PKG_DIR}" && zip -qr "${DIST_DIR}/CoreVeto-Classic-${RID}-${VERSION}.zip" .)
done

ls -lh "${DIST_DIR}/CoreVeto-Classic-"*
echo "==> CoreVeto Classic build & XP import verification COMPLETE."
