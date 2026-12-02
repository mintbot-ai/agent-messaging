"""The extension's side of the AXP host API (SPEC 6.6).

Two calls: what the host offers (where the public endpoint answers, which
delivery channels the host has) and handing over one notice. On a host
without the API -- ``AXP_HOST_API`` unset -- both say so and the extension
carries on: it has no public address and tells nobody.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

TIMEOUT_S = 40


class NoHostApi(RuntimeError):
    """This host offers no host API, or it did not answer."""


def _call(method: str, path: str, body: dict | None = None) -> dict:
    base = os.environ.get("AXP_HOST_API", "").rstrip("/")
    token_file = os.environ.get("AXP_HOST_API_TOKEN_FILE", "")
    if not base or not token_file:
        raise NoHostApi("AXP_HOST_API is not set")
    try:
        with open(token_file, encoding="utf-8") as handle:
            token = handle.read().strip()
    except OSError as exc:
        raise NoHostApi(f"no host API token: {exc}") from None
    request = urllib.request.Request(
        base + path, method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    # The host API is on loopback: never through a proxy from the environment.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=TIMEOUT_S) as response:
            return json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read() or b"{}")
        except ValueError:
            detail = {}
        raise NoHostApi(f"host API answered {exc.code}: {detail.get('error') or ''}") from None
    except (OSError, ValueError) as exc:
        raise NoHostApi(f"host API unreachable: {exc}") from None


def describe() -> dict:
    return _call("GET", "/v1/host")


def notify(notice: dict) -> dict:
    return _call("POST", "/v1/notifications", notice)
