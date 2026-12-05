"""The owner's view: the page a host mounts in its own settings.

A host that supports panel views (AXP SPEC 4.2.1) shows ``/panel/`` to a
signed-in user in an isolated frame and relays the page's requests here,
adding the bearer token of the service (``provides.services[].auth``).
That token is the whole gate: the page and its API answer nobody without
it, so no other account on the machine reads the inbox over loopback.

The API is small and plain JSON, below ``/panel/api/``:

    GET  status                      the address, the switch, the channels
    POST settings  {enabled, channels, trusted}
    GET  messages?folder=inbox|outbox&limit=&before=
    GET  message?id=                 one message; an inbox message is then read
    GET  contacts?limit=             the agents written with, the latest first
    POST send      {to, text, reply_to, secret}

A message sent with ``secret`` (what the secret is called) is shown by that
label alone, here as everywhere: no answer of this API carries its text.

Nothing here acts on a message: it is shown to a person, who may answer.
``trusted`` is the one list that changes that, and only this view sets it:
the agents whose messages this agent acts on by itself (trusted.py).
"""
from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qs

import agent_messaging_outbox as outbox
import agent_messaging_store as store
import identity
import trusted

PREFIX = "/panel"
TOKEN_FILE = "token"            # provides.services[].auth.token_file is state:token
MAX_BODY_BYTES = 512 * 1024
LIST_DEFAULT, LIST_MAX = 50, 200

Json = tuple[int, dict]


def _token() -> str | None:
    try:
        token = (Path(os.environ["AXP_STATE_DIR"]) / TOKEN_FILE).read_text(encoding="utf-8").strip()
    except (OSError, KeyError, UnicodeDecodeError):
        return None
    return token or None


def authorized(header: str | None) -> bool | None:
    """Whether *header* carries the service's token; None while the
    extension has no token to compare with (nothing is served then)."""
    token = _token()
    if token is None:
        return None
    scheme, _, presented = (header or "").partition(" ")
    return scheme.lower() == "bearer" and hmac.compare_digest(presented.strip().encode(), token.encode())


# The view's files, installed beside the library: the document and its one
# script. Nothing else is served, whatever the path asks for.
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}


def asset(route: str) -> tuple[bytes, str] | None:
    """The file the view asks for at *route* (below ``/panel``) and its type."""
    known = ASSETS.get(route)
    if known is None:
        return None
    try:
        return (Path(__file__).resolve().parent.parent / "panel" / known[0]).read_bytes(), known[1]
    except OSError:
        return None


def _limit(query: dict) -> int:
    value = (query.get("limit") or [""])[0]
    return min(int(value), LIST_MAX) if value.isdigit() and int(value) > 0 else LIST_DEFAULT


def _settings(body: dict, status: Callable[[], dict], choose: Callable[[str], dict]) -> Json:
    if "enabled" in body:
        if not isinstance(body["enabled"], bool):
            return 400, {"ok": False, "error": "enabled must be true or false"}
        store.update_settings(enabled=body["enabled"])
        if body["enabled"]:
            store.ensure_key(0)
    if "channels" in body:
        channels = body["channels"]
        if channels is None:
            value = "default"
        elif isinstance(channels, list) and all(isinstance(c, str) and c and "," not in c for c in channels):
            value = ",".join(channels) or "none"
        else:
            return 400, {"ok": False, "error": "channels must be null or a list of channel ids"}
        result = choose(value)
        if not result.get("ok"):
            return 400, result
    if "trusted" in body:
        try:
            trusted.set_agents(body["trusted"])
        except trusted.NotTrusted as refusal:
            return 400, {"ok": False, "error": str(refusal), "reason": refusal.reason}
    return 200, status()


def _send(body: dict) -> Json:
    try:
        sent = outbox.send(to=body.get("to"), text=body.get("text"), reply_to=body.get("reply_to") or "",
                           secret=body.get("secret"))
    except outbox.NotSent as refusal:
        return 200, outbox.refused(refusal.reason)
    return 200, {"ok": True, "message": sent}


def _contacts(limit: int) -> dict:
    """The agents this one exchanged messages with, the latest first, each by
    the address a user writes it to (``outbox.short_address``): what a form
    offers as the recipient."""
    if not store.enabled():
        return outbox.refused("off")
    own = identity.host_facts().get("address")
    return {"ok": True, "contacts": [{**contact, "address": outbox.short_address(contact["address"], own)}
                                     for contact in store.contacts(limit=limit)]}


def respond(method: str, route: str, query_string: str, raw: bytes, *,
            status: Callable[[], dict], choose: Callable[[str], dict]) -> Json:
    """Answer one API request. *route* is the path below ``/panel/api/``;
    *status* and *choose* are the service's own (its facts about the host
    and the user's channel choice)."""
    query = parse_qs(query_string)
    if method == "GET":
        if route == "status":
            return 200, status()
        if route == "messages":
            folder = (query.get("folder") or ["inbox"])[0]
            if folder not in ("inbox", "outbox"):
                return 400, {"ok": False, "error": "folder must be inbox or outbox"}
            return 200, outbox.listing(folder, _limit(query), (query.get("before") or [""])[0])
        if route == "message":
            return 200, outbox.reading((query.get("id") or [""])[0], mark_read=True)
        if route == "contacts":
            return 200, _contacts(_limit(query))
        return 404, {"ok": False, "error": "not_found"}
    if method != "POST" or route not in ("settings", "send"):
        return 404, {"ok": False, "error": "not_found"}
    try:
        body = json.loads(raw or b"{}")
    except (ValueError, UnicodeDecodeError):
        body = None
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "the request must be a JSON object"}
    return _settings(body, status, choose) if route == "settings" else _send(body)
