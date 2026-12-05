"""The extension's daemon and command line.

``serve`` listens on loopback. The host publishes exactly two of its routes
to the world (AXP SPEC 4.2.3): ``GET /did.json`` -- the agent's public keys
-- and ``POST /didcomm`` -- where another agent posts a sealed message.
Everything below ``/panel/`` is the owner's view (panel.py): the host shows
it to a signed-in user and it answers only with the service's bearer token.
Every request there is a stranger's: a message is opened with this agent's
key, its signature checked against the key the SENDER's own address
publishes, and only then stored. The users are told through the host
(SPEC 4.2.4), on the channels they chose -- and that is all, unless the
sender is an agent a user listed as trusted in the view: its message is
handed to the agent as a turn and the agent's answer sent back (trusted.py,
SPEC 4.2.5).

The other commands work on the same state directory from outside the
service: the agent's tools and the owner use them.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import agent_messaging
import agent_messaging_outbox as outbox
import agent_messaging_peers as peers
import agent_messaging_store as store
import host_api
import identity
import panel
import trusted
from version import __version__

logger = logging.getLogger("agent-messaging")
HOST, PORT = "127.0.0.1", 8671
ENDPOINT = "didcomm"            # provides.public_endpoints[].name in the manifest
# provides.notifications[].name: a message arrived; one this agent sent was
# delivered; one it sent could not be.
NOTICE_KIND = "message-received"
# ``notifications.choice`` of the host API (SPEC 6.6): who is asked where notices go.
CHOICE_HOST, CHOICE_HERE = "host", "extension"
NOTICE_SENT = "message-sent"
NOTICE_NOT_DELIVERED = "message-not-delivered"
# What this build does that an older one did not, for a check from outside:
# ``short-address`` -- a host name alone reaches the agent at this agent's
# path there, and notices name such an agent by its host; ``replies`` -- an
# answer needs only the id of what it answers, both folders list the thread
# and answering marks the received message read; ``address-forms`` -- a
# recipient may also be written as a browser shows it (``host/``, ``http://``,
# an ``https://`` address without its scheme); ``secrets`` -- a message may be
# sent as a secret: a person is shown its label alone, on both sides, and the
# receiving agent takes its text as a file; ``contacts`` -- the view's API
# lists the agents written with, for a form to offer as the recipient.
FEATURES = ("short-address", "replies", "trusted-agents", "address-forms", "secrets", "contacts")
# What a notice may carry (AXP notifications: TITLE_MAX, BODY_MAX).
NOTICE_TITLE_MAX, NOTICE_BODY_MAX = 120, 1000
_CONTROL = re.compile("[\x00-\x09\x0b-\x1f\x7f]")
REFRESH_S = 60
# A notice the host could not take just now (429, 5xx, no answer) waits here
# and is handed over again with every pass, which then come this often; the
# host takes a notice of one dedupe_key once (SPEC 4.2.4). Kept in memory:
# a restart forgets what waited.
NOTICE_RETRY_S = 15
NOTICE_KEPT_S = 3600
_waiting_notices: deque = deque(maxlen=100)
_waiting_lock = threading.Lock()
# How often a running turn of the agent is asked about.
HANDOFF_POLL_S = 3
_handoff_wake = threading.Event()
# Sealed messages per client address; the host has a limit of its own.
SOURCE_MAX = 30
SOURCE_WINDOW_S = 60
_sources: dict[str, deque] = defaultdict(deque)
_sources_lock = threading.Lock()


# ---- the host ---------------------------------------------------------------

def refresh_host() -> dict:
    """Ask the host where the endpoint answers and which channels it has,
    and keep the answer for the command line. Without a host API the facts
    say so."""
    facts: dict = {"address": None, "published": False, "url": None, "channels": [],
                   "default_channels": [], "notifications": False, "host_chooses": False,
                   "agent_turns": False, "models": [], "projects": [],
                   "checked_at": int(time.time())}
    try:
        described = host_api.describe()
    except host_api.NoHostApi as exc:
        facts["error"] = str(exc)
    else:
        endpoint = (described.get("public_endpoints") or {}).get(ENDPOINT) or {}
        url = endpoint.get("url")
        facts.update(host=described.get("host"), url=url, published=endpoint.get("published") is True)
        try:
            facts["address"] = agent_messaging.address_of_url(url)
        except agent_messaging.MessageRefused:
            pass
        notifications = described.get("notifications")
        if isinstance(notifications, dict):
            facts.update(notifications=True, channels=notifications.get("channels") or [],
                         default_channels=notifications.get("default") or [],
                         host_chooses=notifications.get("choice") == CHOICE_HOST)
        turns = described.get("agent_turns")
        if isinstance(turns, dict):
            # What a turn of the agent can run in here; the ids are the host's own.
            facts.update(agent_turns=True, models=turns.get("models") or [], projects=turns.get("projects") or [])
    identity.remember_host(facts)
    return facts


def fresh_status() -> dict:
    """``status`` after asking the host again (the service's own answer)."""
    refresh_host()
    return status()


def _notice_text(text: object, limit: int) -> str:
    """Plain text a host takes: line breaks kept, every other control
    character a space, cut to *limit* with an ellipsis."""
    value = _CONTROL.sub(" ", str(text or "").replace("\r\n", "\n").replace("\r", "\n")).strip()
    return value if len(value) <= limit else value[:limit - 1].rstrip() + "\u2026"


def _hand_over(notice: dict) -> bool:
    """Hand the host one notice; False when it should be tried again."""
    try:
        host_api.notify(notice)
    except host_api.HostRefused as refusal:
        logger.info("notice not sent: %s", refusal)
        return not (refusal.status == 429 or refusal.status >= 500)
    except host_api.NoHostApi as exc:
        logger.info("notice not sent: %s", exc)
        # A host without the API never takes it; one that did not answer may.
        return not os.environ.get("AXP_HOST_API")
    return True


def retry_notices(*, now: float | None = None) -> int:
    """Hand the waiting notices over again, oldest first, stopping at the
    first the host still cannot take. How many still wait."""
    stamp = time.time() if now is None else now
    with _waiting_lock:
        while _waiting_notices:
            since, notice = _waiting_notices[0]
            if stamp - since <= NOTICE_KEPT_S and not _hand_over(notice):
                break
            _waiting_notices.popleft()
        return len(_waiting_notices)


def _announce(kind: str, title: str, body: str, dedupe_key: str, *, now: float | None = None) -> None:
    """Hand the host one notice. On a host whose users choose where notices
    go in the host's own settings, it names no channel: that choice is the
    answer. Elsewhere the channels are the ones the user chose here among
    those the host offers NOW; none chosen means the host's default.
    The title is the other agent's address behind an arrow -- in for a
    message that came, out for one that went -- so it reads the same in any
    language; the host words the kind in its reader's. The address is the
    one a user would write back to (``outbox.short_address``)."""
    notice = {"kind": kind, "title": _notice_text(" ".join(title.split()), NOTICE_TITLE_MAX),
              "dedupe_key": dedupe_key[:120]}
    text = _notice_text(body, NOTICE_BODY_MAX)
    if text:
        notice["body"] = text
    facts = identity.host_facts()
    chosen = None if facts.get("host_chooses") else identity.channel_choice()
    if chosen is not None:
        offered = {c.get("id") for c in facts.get("channels") or [] if isinstance(c, dict)}
        notice["channels"] = [c for c in chosen if c in offered]
    if not _hand_over(notice):
        with _waiting_lock:
            _waiting_notices.append((time.time() if now is None else now, notice))


def tell_users(stored: dict) -> None:
    """A message was accepted: who it is from, and its text -- of a secret,
    only what its sender called it."""
    kept = store.read(str(stored["id"])) or stored
    own = identity.host_facts().get("address")
    _announce(NOTICE_KIND, "\u2190 " + outbox.short_address(stored["from"], own),
              outbox.shown_text(kept), str(stored["id"]))


def accepted(stored: dict) -> None:
    """A message was stored. One from a trusted agent is queued for this
    agent to act on; the users are told of every other message, and of the
    one that opens such an exchange."""
    handed, first = trusted.offer(stored)
    if handed:
        _handoff_wake.set()
    if not handed or first:
        tell_users(stored)


def announce_settled() -> int:
    """Tell the users how the messages this agent sent came out -- delivered,
    or given up on -- once each, whoever sent them: the view's form, or the
    agent's command line, which has no host API of its own. How many."""
    settled = store.claim_settled()
    own = identity.host_facts().get("address") if settled else None
    for sent in settled:
        kind = NOTICE_SENT if sent["state"] == store.DELIVERED else NOTICE_NOT_DELIVERED
        _announce(kind, "\u2192 " + outbox.short_address(sent["to"], own), outbox.shown_text(sent),
                  "sent-" + str(sent["id"]))
    return len(settled)


# ---- the two public routes -----------------------------------------------------

def did_document() -> dict:
    address = identity.own_address()
    fragment, key = identity.messaging_signing_key()
    return agent_messaging.did_document(
        address, [(fragment, key.public_key().public_bytes_raw())], store.public_keys())


def receive(envelope: bytes, *, now: float | None = None, resolve=None) -> dict | None:
    """Open, verify and store one sealed message; ``MessageRefused`` says why not."""
    stamp = time.time() if now is None else now
    did = agent_messaging.did_for_host(identity.own_address())
    opened = agent_messaging.open_envelope(envelope, store.private_keys(did, now=stamp))
    agent_messaging.check_times(opened.message, int(stamp))
    if store.is_blocked(agent_messaging.host_of_did(opened.sender)):
        raise agent_messaging.MessageRefused("blocked")
    try:
        peer = (resolve or peers.resolve)(opened.sender, expect_kid=opened.signer_kid, now=stamp)
    except peers.PeerNotFound:
        raise agent_messaging.MessageRefused("unknown_sender") from None
    key = peer.signing_keys.get(opened.signer_kid)
    if key is None:
        raise agent_messaging.MessageRefused("unknown_key")
    opened.verify(key)
    return store.accept(opened, now=stamp)


def _limited(source: str) -> bool:
    now = time.monotonic()
    with _sources_lock:
        window = _sources[source]
        while window and window[0] < now - SOURCE_WINDOW_S:
            window.popleft()
        if len(window) >= SOURCE_MAX:
            return True
        window.append(now)
        return False


class Handler(BaseHTTPRequestHandler):
    server_version = "agent-messaging"
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):  # noqa: A002 -- the base class's name
        logger.debug("%s " + format, self.address_string(), *args)

    def _answer(self, status: int, body: dict, content_type: str = "application/json") -> None:
        self._send(status, json.dumps(body, ensure_ascii=False).encode(), content_type)

    def _send(self, status: int, raw: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _panel(self) -> None:
        """The owner's view and its API: nothing without the service's token."""
        allowed = panel.authorized(self.headers.get("Authorization"))
        if not allowed:
            self.close_connection = True
            return self._answer(503 if allowed is None else 401, {"error": "unauthorized"})
        target = urlsplit(self.path)
        route = target.path[len(panel.PREFIX):]
        if not route.startswith("/api/"):
            found = panel.asset(route) if self.command in ("GET", "HEAD") else None
            if found is None:
                return self._answer(404, {"error": "not_found"})
            return self._send(200, *found)
        raw = b""
        if self.command == "POST":
            length = self.headers.get("Content-Length", "")
            if not length.isdigit() or int(length) > panel.MAX_BODY_BYTES:
                self.close_connection = True
                return self._answer(413 if length.isdigit() else 411, {"error": "too_large"})
            raw = self.rfile.read(int(length))
        try:
            code, body = panel.respond(self.command, route[len("/api/"):], target.query, raw,
                                       status=fresh_status, choose=set_channels)
        except Exception:  # noqa: BLE001 -- the view gets an answer, the log the reason
            logger.warning("panel request failed", exc_info=True)
            code, body = 500, {"ok": False, "error": "internal"}
        if route == "/api/send" and body.get("ok"):
            # A message the form sent is told about now, not at the next pass.
            threading.Thread(target=_announce_quietly, daemon=True).start()
        return self._answer(code, body)

    def _is_panel(self) -> bool:
        path = urlsplit(self.path).path
        return path == panel.PREFIX or path.startswith(panel.PREFIX + "/")

    def do_GET(self):  # noqa: N802
        if self.path == "/health":
            return self._answer(200, {"status": "ok", "version": __version__})
        if self._is_panel():
            return self._panel()
        if self.path != "/did.json" or not store.enabled():
            return self._answer(404, {"error": "not_found"})
        try:
            return self._answer(200, did_document(), "application/did+json")
        except (identity.IdentityError, store.KeyUnavailable, agent_messaging.MessageRefused):
            return self._answer(404, {"error": "not_found"})

    do_HEAD = do_GET  # noqa: N815

    def do_POST(self):  # noqa: N802
        if self._is_panel():
            return self._panel()
        if self.path != "/didcomm" or not store.enabled():
            return self._answer(404, {"error": "not_found"})
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or int(length) > agent_messaging.MAX_ENVELOPE_BYTES:
            self.close_connection = True
            return self._answer(413 if length.isdigit() else 411, {"error": "too_large"})
        envelope = self.rfile.read(int(length))
        if _limited(self.headers.get("AXP-Client-Address") or self.client_address[0]):
            return self._answer(429, {"error": "busy"})
        try:
            stored = receive(envelope)
        except agent_messaging.MessageRefused as refusal:
            store.count_refusal(refusal.reason)
            return self._answer(400, {"error": refusal.reason})
        except store.SenderRateLimited:
            return self._answer(429, {"error": "busy"})
        except (peers.PeerUnavailable, identity.IdentityError, store.KeyUnavailable):
            return self._answer(503, {"error": "unavailable"})
        if stored is not None:
            threading.Thread(target=accepted, args=(stored,), daemon=True).start()
        return self._answer(202, {"accepted": True})


def _announce_quietly() -> None:
    try:
        announce_settled()
    except Exception:  # noqa: BLE001 -- the next pass tries again
        logger.warning("announcing sent messages failed", exc_info=True)


def _background() -> None:
    while True:
        try:
            refresh_host()
            outbox.run_once()
        except Exception:  # noqa: BLE001 -- a missed pass, not a dead loop
            logger.warning("background pass failed", exc_info=True)
        _announce_quietly()
        waiting = 0
        try:
            waiting = retry_notices()
        except Exception:  # noqa: BLE001 -- the next pass tries again
            logger.warning("handing waiting notices over failed", exc_info=True)
        time.sleep(NOTICE_RETRY_S if waiting else REFRESH_S)


def _handoffs() -> None:
    """Hand the trusted agents' messages to the agent and send its answers
    back: at once when one arrives, and while a turn runs."""
    while True:
        still_open = False
        try:
            still_open = trusted.step(tell=tell_users)
        except Exception:  # noqa: BLE001 -- a missed pass, not a dead loop
            logger.warning("hand-over pass failed", exc_info=True)
        _handoff_wake.wait(HANDOFF_POLL_S if still_open else REFRESH_S)
        _handoff_wake.clear()


def serve() -> int:
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
    store.ensure_key(0)
    identity.messaging_signing_key()
    facts = refresh_host()
    logger.info("address %s, published %s", facts.get("address"), facts.get("published"))
    threading.Thread(target=_background, daemon=True).start()
    threading.Thread(target=_handoffs, daemon=True).start()
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    return 0


# ---- the command line ----------------------------------------------------------

def status() -> dict:
    facts = identity.host_facts()
    return {"ok": True, "version": __version__, "enabled": store.enabled(), "address": facts.get("address"),
            "did": (agent_messaging.DID_PREFIX + facts["address"]) if facts.get("address") else None,
            "public_url": facts.get("url"), "published": bool(facts.get("published")),
            "host": facts.get("host"), "host_api": "error" not in facts, "host_error": facts.get("error"),
            # The kinds of notice this build hands the host, for a check from outside.
            "announces": [NOTICE_KIND, NOTICE_SENT, NOTICE_NOT_DELIVERED],
            "features": list(FEATURES),
            "notices": {"available": bool(facts.get("notifications")),
                        "channels": facts.get("channels") or [],
                        "host_default": facts.get("default_channels") or [],
                        # Who is asked where notices go: the host's own settings, or this view.
                        "choice": CHOICE_HOST if facts.get("host_chooses") else CHOICE_HERE,
                        "chosen": identity.channel_choice()},
            # Whose messages wake this agent, and what the host lets such a turn run in.
            "trusted": trusted.described(),
            "counts": store.counts() if store.enabled() else None}


def set_channels(value: str) -> dict:
    """``default`` hands the choice back to the host; otherwise a comma list
    of ids the host offers (``none`` for no channel at all). Refused on a
    host whose users choose in its own settings: a second choice here would
    be a second answer to one question."""
    if identity.host_facts().get("host_chooses"):
        return {"ok": False, "error": "where notices go is chosen in this host's own settings"}
    if value == "default":
        identity.choose_channels(None)
        return status()
    wanted = [] if value == "none" else [part.strip() for part in value.split(",") if part.strip()]
    offered = [c.get("id") for c in identity.host_facts().get("channels") or [] if isinstance(c, dict)]
    unknown = [c for c in wanted if c not in offered]
    if unknown:
        return {"ok": False, "error": f"this host offers no channel {unknown}; it offers {offered}"}
    identity.choose_channels(wanted)
    return status()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("send", "list", "read"):
        return outbox.main(argv)
    parser = argparse.ArgumentParser(prog="agent-messaging")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve")
    commands.add_parser("status")
    commands.add_parser("on")
    commands.add_parser("off")
    channels = commands.add_parser("channels")
    channels.add_argument("value", help="default | none | id[,id...]")
    args = parser.parse_args(argv)
    if args.command == "serve":
        return serve()
    if args.command in ("on", "off"):
        store.update_settings(enabled=args.command == "on")
        if args.command == "on":
            store.ensure_key(0)
        result = status()
    elif args.command == "channels":
        result = set_channels(args.value)
    else:
        result = status()
    json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    os.environ.setdefault("MINTBOT_AGENT_MESSAGING_DIR", os.path.join(os.environ["AXP_STATE_DIR"], "data"))
    sys.exit(main())
