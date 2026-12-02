#!/usr/bin/env bash
# AXP uninstall hook: removes what install.sh put under the prefix. The
# state directory (keys, inbox) is the user's and stays unless AXP_PURGE=1.
set -euo pipefail
NAME="agent-messaging"
if [ -n "${AXP_PREFIX:-}" ]; then PREFIX="${AXP_PREFIX}"
elif [ "$(id -u)" -eq 0 ]; then PREFIX="/opt/${NAME}"
else PREFIX="${HOME}/.local/opt/${NAME}"; fi
[ -d "${PREFIX}" ] && find "${PREFIX}" -mindepth 1 -delete
if [ -n "${AXP_HERMES_HOME:-}" ] && [ -f "${AXP_HERMES_HOME}/skills/${NAME}/SKILL.md" ]; then
  rm -f "${AXP_HERMES_HOME}/skills/${NAME}/SKILL.md"
  rmdir "${AXP_HERMES_HOME}/skills/${NAME}" 2>/dev/null || true
fi
if [ "${AXP_PURGE:-0}" = 1 ] && [ -n "${AXP_STATE_DIR:-}" ] && [ -d "${AXP_STATE_DIR}" ]; then
  find "${AXP_STATE_DIR}" -mindepth 1 -delete
fi
printf '[agent-messaging] uninstalled\n'
