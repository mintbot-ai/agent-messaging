#!/usr/bin/env bash
# AXP health hook: 0 healthy, 1 unhealthy. The daemon may still be binding
# its port right after a restart, so it is asked a few times.
set -uo pipefail
NAME="agent-messaging"
if [ -n "${AXP_PREFIX:-}" ]; then PREFIX="${AXP_PREFIX}"
elif [ "$(id -u)" -eq 0 ]; then PREFIX="/opt/${NAME}"
else PREFIX="${HOME}/.local/opt/${NAME}"; fi
PROBE='import urllib.request as u; raise SystemExit(0 if u.build_opener(u.ProxyHandler({})).open("http://127.0.0.1:8671/health", timeout=3).status == 200 else 1)'
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if "${PREFIX}/venv/bin/python" -c "${PROBE}" 2>/dev/null; then
    echo '{"status":"ok"}'; exit 0
  fi
  sleep 1
done
echo '{"status":"error","detail":"the inbox does not answer on 127.0.0.1:8671"}'
exit 1
