#!/usr/bin/env bash
# Build the release artifact: a deterministic tarball of the runtime files.
# Usage: scripts/build-artifact.sh <version> [out-dir]   -> dist/agent-messaging-<version>.tar.gz
set -euo pipefail
VERSION="${1:?usage: build-artifact.sh <version> [out-dir]}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${2:-${ROOT}/dist}"
OUT="${OUT_DIR}/agent-messaging-${VERSION}.tar.gz"
mkdir -p "${OUT_DIR}"
cd "${ROOT}"
tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' \
  -cf - lib/*.py requirements.txt install.sh uninstall.sh healthcheck.sh README.md LICENSE | gzip -n -9 > "${OUT}"
printf '%s  %s\n' "$(sha256sum "${OUT}" | cut -d" " -f1)" "${OUT}"
