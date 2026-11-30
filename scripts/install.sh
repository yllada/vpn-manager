#!/usr/bin/env bash
# VPN Manager one-liner installer (curl | bash).
#
#   curl -fsSL https://raw.githubusercontent.com/yllada/vpn-manager/main/scripts/install.sh | bash
#
# Downloads the latest Linux x86_64 release tarball (Arch-native when
# available), verifies its sha256 checksum, extracts it, and runs the
# installer from inside it (root is handled by sudo).
#
# The installer upgrades in place when a previous version is running:
#   VPN_MANAGER_SOCKET_PATH=/run/vpn-manager/vpn-managerd.sock
#   sudo ./install.sh

set -euo pipefail

REPO="${VPN_MANAGER_REPO:-yllada/vpn-manager}"
VERSION="${VPN_MANAGER_VERSION:-latest}"
APP="vpn-manager"
RELEASES_API="https://api.github.com/repos/${REPO}/releases"

if [[ "${VERSION}" == "latest" ]]; then
  # Resolve the latest release tag (vX.Y.Z), skipping prereleases.
  VERSION=$(curl -fsSL "${RELEASES_API}/latest" | sed -n 's/.*"tag_name": *"v\([0-9.]*\)".*/\1/p' | head -1)
  if [[ -z "${VERSION}" ]]; then
    echo "ERROR: could not determine the latest release version." >&2
    exit 1
  fi
fi
ARCH_TARNAME="${APP}-${VERSION}-linux-amd64-arch.tar.gz"
GENERIC_TARNAME="${APP}-${VERSION}-linux-amd64.tar.gz"

WORKDIR=$(mktemp -d)
trap 'rm -rf "${WORKDIR}"' EXIT

echo "VPN Manager installer (${REPO})"
echo

# Prefer the Arch-native tarball; fall back to the generic one.
for NAME in "${ARCH_TARNAME}" "${GENERIC_TARNAME}"; do
  echo "==> Fetching ${NAME}"
  if curl -fsSL "https://github.com/${REPO}/releases/download/v${VERSION}/${NAME}" \
      -o "${WORKDIR}/${NAME}"; then
    break
  fi
  rm -f "${WORKDIR}/${NAME}"
  if [[ "${NAME}" == "${ARCH_TARNAME}" ]]; then
    echo "    (Arch tarball not found, trying the generic Linux tarball)"
  else
    echo "ERROR: could not download ${GENERIC_TARNAME}." >&2
    exit 1
  fi
done
TARFILE="${WORKDIR}/${NAME}"

# Verify checksum when the release ships one (arch tarball has its own file).
CHECKSUM_FILE=""
if [[ "${NAME}" == "${ARCH_TARNAME}" ]]; then
  curl -fsSL "https://github.com/${REPO}/releases/download/v${VERSION}/checksums-arch-sha256.txt" \
    -o "${WORKDIR}/checksums-arch.txt" 2>/dev/null && CHECKSUM_FILE="${WORKDIR}/checksums-arch.txt"
else
  curl -fsSL "https://github.com/${REPO}/releases/download/v${VERSION}/checksums-sha256.txt" \
    -o "${WORKDIR}/checksums.txt" 2>/dev/null && CHECKSUM_FILE="${WORKDIR}/checksums.txt"
fi
if [[ -n "${CHECKSUM_FILE}" ]]; then
  ( cd "${WORKDIR}" && sha256sum -c --ignore-missing "$(basename "${CHECKSUM_FILE}")" >/dev/null ) \
    && echo "==> Checksum OK" \
    || { echo "ERROR: checksum verification failed." >&2; exit 1; }
else
  echo "==> No checksum available; skipping verification"
fi

echo "==> Extracting"
tar -xzf "${TARFILE}" -C "${WORKDIR}"
EXTRACTED="${WORKDIR}/${APP}-${VERSION}"
if [[ ! -d "${EXTRACTED}" ]]; then
  # Generic tarball layout: vpn-manager-VERSION/
  EXTRACTED=$(find "${WORKDIR}" -maxdepth 1 -type d -name "${APP}-${VERSION}" | head -1)
fi
if [[ -z "${EXTRACTED}" || ! -f "${EXTRACTED}/install.sh" ]]; then
  echo "ERROR: installer script not found inside the tarball." >&2
  exit 1
fi

# Seam: stop before running the installer (testable without touching /usr).
if [[ "${VPN_MANAGER_INSTALL_DRYRUN:-0}" == "1" ]]; then
  echo "DRYRUN: would exec ${EXTRACTED}/install.sh"
  echo "DRYRUN: tarball=${NAME} version=${VERSION}"
  exit 0
fi

echo "==> Running installer"
exec "${EXTRACTED}/install.sh"
