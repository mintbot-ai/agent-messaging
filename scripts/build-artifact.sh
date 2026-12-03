#!/usr/bin/env bash
# Build the release artifact: a DETERMINISTIC tarball of the runtime files.
#
# Deterministic (sorted entries, fixed mtime/owner, gzip without timestamp)
# so the sha256 that `axp release` writes into the manifest matches the asset
# uploaded to GitHub byte for byte, and a rebuild from the same tree yields
# the same digest. The manifest itself is NOT inside the artifact: its
# digest is part of the signed manifest, which would be circular.
#
# Usage: scripts/build-artifact.sh <version> [out-dir]   -> dist/agent-messaging-<version>.tar.gz
set -euo pipefail

VERSION="${1:?usage: build-artifact.sh <version> [out-dir]}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${2:-${ROOT}/dist}"
OUT="${OUT_DIR}/agent-messaging-${VERSION}.tar.gz"

RUNTIME_FILES=(
  lib/agent_messaging.py lib/agent_messaging_outbox.py lib/agent_messaging_peers.py
  lib/agent_messaging_store.py lib/host_api.py lib/identity.py lib/mintbot_ssrf.py
  lib/panel.py lib/runtime_layout.py lib/service.py lib/trusted.py lib/version.py
  panel/index.html panel/app.js skills/agent-messaging/SKILL.md requirements.txt
  install.sh uninstall.sh healthcheck.sh
  README.md LICENSE CHANGELOG.md
)

for f in "${RUNTIME_FILES[@]}"; do
  [ -f "${ROOT}/${f}" ] || { echo "build-artifact: missing ${f}" >&2; exit 1; }
done

mkdir -p "${OUT_DIR}"
tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' \
  -C "${ROOT}" -cf - "${RUNTIME_FILES[@]}" | gzip -n -9 > "${OUT}"
printf '%s  %s\n' "$(sha256sum "${OUT}" | cut -d" " -f1)" "${OUT}"
