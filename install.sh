#!/usr/bin/env bash
# AXP install/upgrade hook for agent-messaging (also standalone-runnable, SPEC section 10).
# Idempotent. Under an AXP host the daemon is the host's: the manifest binds the
# service with a `command`, so this script never starts it (SPEC section 5.3).
set -euo pipefail

log() { printf '[agent-messaging] %s\n' "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }
# The private virtualenv must hold every dependency itself, whatever the
# host process handed down.
unset PYTHONPATH PYTHONHOME PYTHONUSERBASE PYTHONSTARTUP PYTHONSAFEPATH PYTHONNOUSERSITE VIRTUAL_ENV \
  PIP_TARGET PIP_PREFIX PIP_USER PIP_REQUIRE_VIRTUALENV
command -v python3 >/dev/null 2>&1 || die "python3 is required (Debian: apt install python3 python3-venv)"
SOURCE_DIR="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"

PUBLISHER="mintbot.ai"
NAME="agent-messaging"
if [ -n "${AXP_PREFIX:-}" ]; then PREFIX="${AXP_PREFIX}"
elif [ "$(id -u)" -eq 0 ]; then PREFIX="/opt/${NAME}"
else PREFIX="${HOME}/.local/opt/${NAME}"; fi
if [ -n "${AXP_STATE_DIR:-}" ]; then STATE_DIR="${AXP_STATE_DIR}"
elif [ "$(id -u)" -eq 0 ]; then STATE_DIR="/var/lib/axp/${PUBLISHER}/${NAME}"
else STATE_DIR="${HOME}/.local/state/axp/${PUBLISHER}/${NAME}"; fi
if [ -n "${AXP_CACHE_DIR:-}" ]; then
  mkdir -p "${AXP_CACHE_DIR}/pip"
  export PIP_CACHE_DIR="${AXP_CACHE_DIR}/pip"
fi

log "installing into ${PREFIX}"
install -d -m 0755 "${PREFIX}" "${PREFIX}/bin" "${PREFIX}/lib"
install -d -m 0700 "${STATE_DIR}"
if [ ! -x "${PREFIX}/venv/bin/python" ]; then
  log "creating the private virtualenv"
  python3 -m venv "${PREFIX}/venv"
fi
log "installing pinned Python dependencies"
"${PREFIX}/venv/bin/pip" install --disable-pip-version-check --quiet --requirement "${SOURCE_DIR}/requirements.txt"
install -m 0644 "${SOURCE_DIR}"/lib/*.py "${PREFIX}/lib/"
install -d -m 0755 "${PREFIX}/panel"
install -m 0644 "${SOURCE_DIR}/panel/index.html" "${PREFIX}/panel/index.html"
install -m 0644 "${SOURCE_DIR}/panel/app.js" "${PREFIX}/panel/app.js"
for script in install.sh uninstall.sh healthcheck.sh; do
  [ "${SOURCE_DIR}" -ef "${PREFIX}" ] || install -m 0755 "${SOURCE_DIR}/${script}" "${PREFIX}/${script}"
done
printf '%s\n' \
  '#!/usr/bin/env bash' \
  'set -euo pipefail' \
  ": \"\${AXP_STATE_DIR:=${STATE_DIR}}\"" \
  'export AXP_STATE_DIR' \
  'export MINTBOT_AGENT_MESSAGING_DIR="${AXP_STATE_DIR}/data"' \
  'unset PYTHONHOME PYTHONSTARTUP' \
  "export PYTHONPATH=\"${PREFIX}/lib\"" \
  "exec \"${PREFIX}/venv/bin/python\" -m service \"\$@\"" \
  > "${PREFIX}/bin/agent-messaging"
chmod 0755 "${PREFIX}/bin/agent-messaging"

# The owner's view answers only with this token (provides.services[].auth):
# the host reads it and adds it when it relays the view to a signed-in user.
if [ ! -s "${STATE_DIR}/token" ]; then
  (umask 077 && "${PREFIX}/venv/bin/python" -c 'import secrets; print(secrets.token_urlsafe(32))' > "${STATE_DIR}/token")
fi

# The agent learns the command line from a skill. Only a Hermes host names a
# skills directory (permission hermes:skills:rw); elsewhere README.md says the same.
if [ -n "${AXP_HERMES_HOME:-}" ]; then
  install -d -m 0755 "${AXP_HERMES_HOME}/skills/${NAME}"
  sed "s|@LAUNCHER@|${PREFIX}/bin/agent-messaging|g" "${SOURCE_DIR}/skills/${NAME}/SKILL.md" \
    > "${AXP_HERMES_HOME}/skills/${NAME}/SKILL.md"
fi

# Installing the extension is the owner's decision to take messages: the
# consent card named the public routes. A later `off` is kept across upgrades.
if [ ! -e "${STATE_DIR}/data/state.json" ]; then
  AXP_STATE_DIR="${STATE_DIR}" "${PREFIX}/bin/agent-messaging" on >/dev/null
fi
AXP_STATE_DIR="${STATE_DIR}" "${PREFIX}/bin/agent-messaging" status >/dev/null
log "installation complete: ${PREFIX}/bin/agent-messaging status"
