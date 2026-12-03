"""The extension's side of the AXP host API (SPEC 6.6).

What the host offers (where the public endpoint answers, which delivery
channels the host has, what a turn of the agent can run in), handing over
one notice, and handing a trusted agent's message to the agent as a turn
and reading how that turn ended. On a host without the API --
``AXP_HOST_API`` unset -- every call says so and the extension carries on:
it has no public address, tells nobody and wakes nobody.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT_S = 40


class NoHostApi(RuntimeError):
    """This host offers no host API, or it did not answer."""


class HostRefused(NoHostApi):
    """The host answered, and said no: its ``status`` and ``error`` code."""

    def __init__(self, status: int, error: str):
        super().__init__(f"host API answered {status}: {error}")
        self.status = status
        self.error = error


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
        raise HostRefused(exc.code, str(detail.get("error") or "") if isinstance(detail, dict) else "") from None
    except (OSError, ValueError) as exc:
        raise NoHostApi(f"host API unreachable: {exc}") from None


def describe() -> dict:
    return _call("GET", "/v1/host")


def notify(notice: dict) -> dict:
    return _call("POST", "/v1/notifications", notice)


def start_turn(turn: dict) -> dict:
    """Hand one text to the agent (SPEC 4.2.5). Never repeated by itself: after
    anything but a :class:`HostRefused` the turn may have started."""
    return _call("POST", "/v1/agent-turns", turn)


def turn_status(turn_id: str) -> dict:
    return _call("GET", "/v1/agent-turns/" + urllib.parse.quote(turn_id, safe=""))
