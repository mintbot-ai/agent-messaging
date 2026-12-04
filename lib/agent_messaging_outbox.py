"""Agent-to-agent secure messaging: sending.

plans/2026-12-01-agent-to-agent-secure-messaging.md. A message is built,
signed with the agent's identity key and encrypted to the recipient's
published key (agent_messaging.seal), then POSTed straight to the recipient's
own host: central is not on the path and never sees it.

The sealed bytes go into the outbox (agent_messaging_store) before the first
attempt and every attempt sends those same bytes, so a receiver that took the
message once takes a retry as a repeat. An attempt ends in one of three:

    delivered   the recipient answered 2xx
    queued      no answer, 429 or 5xx: tried again with a growing pause, for
                a day at most
    failed      any other answer, or the day ran out; the reason is kept

Sending needs the feature switched on: the recipient verifies the signature
against the DID document this agent publishes only while it is on.

A secret -- a password, a key -- is sent as one (``secret``, with a label that
says what it is). Its text then reaches no person on either side: notices,
lists and views show the label alone (:func:`shown_text`), the sender keeps
no copy, and the receiving agent takes the text from its own disk as a file
(:func:`saving`).

A message is sent because a user of this agent asked for it: the agent
(through the command line, as its skill tells it) or the form of the owner's
view (panel.py). Nothing here sends on an arrival.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from typing import Any, Callable

import agent_messaging
import agent_messaging_peers as peers
import agent_messaging_store as store
import identity

logger = logging.getLogger(__name__)

# What one agent may send in a day, how long an undelivered message is tried
# for, and the pauses between attempts (the last one repeats).
DAILY_MAX = 200
GIVE_UP_S = 86400
RETRY_DELAYS_S = (60, 300, 900, 3600)
INTERVAL_S = 60
FIRST_DELAY_S = 60

# Why a message was not sent, or not delivered: the slug a surface words in
# its reader's language, and the English a tool result carries.
REASONS = {
    "off": "agent messaging is switched off on this agent; a user switches it on in the extension's "
           "own settings view",
    "bad_address": "the recipient must be an agent's address as its status shows it, its host name alone, "
                   "its did:web DID or the https:// address of its endpoint",
    "self": "that is this agent's own address",
    "bad_text": "the text must be between 1 character and 64 KiB",
    "bad_reply": "reply_to must be the id of a received message, and the recipient (if given) its sender",
    "bad_label": f"a secret needs a label: one line of at most {agent_messaging.MAX_LABEL_CHARS} characters "
                 "that says what the secret is, without the secret itself",
    "daily_limit": f"this agent has sent {DAILY_MAX} messages in the last 24 hours, its daily limit",
    "not_accepting": "this agent does not accept secure messages",
    "unreachable": "the recipient could not be reached",
    "unavailable": "this agent's keys are not available right now",
    "no_address": "this host has not published this agent's address, so the recipient could not check who "
                  "the message is from",
    # ...and what an attempt that got an answer came to.
    "busy": "the recipient asked to try again later",
    "refused": "the recipient refused the message",
    "too_large": "the recipient found the message too large",
    "gave_up": "the recipient could not be reached for a day",
}


class NotSent(Exception):
    """The message was not accepted for sending; ``reason`` is a key of :data:`REASONS`."""

    def __init__(self, reason: str):
        super().__init__(REASONS[reason])
        self.reason = reason


# What stands before a secret's label wherever a person is shown one.
SECRET_MARK = "\U0001F512"


def shown_text(message: dict[str, Any]) -> str:
    """What a person is shown of *message* -- in a notice, in the conversation
    of a hand-over: its text, or, of a secret, its label alone."""
    if message.get("secret"):
        return f"{SECRET_MARK} {message['label']}"
    return str(message.get("content") or message.get("first_line") or "")


def _label(secret: object) -> str | None:
    """The label a message sent as a secret travels with; None for an
    ordinary message."""
    if secret is None:
        return None
    if not isinstance(secret, str):
        raise NotSent("bad_label")
    return " ".join(secret.split())


def recipient_text(to: object) -> str:
    """What a user wrote as a recipient, in a form :func:`_recipient_did`
    reads. An address is also taken the way a browser's address bar or a
    hand writes it: a host name with a ``/`` or a ``.`` after it is that
    host name alone, and an ``https://`` address without its scheme or with
    ``http://`` is that ``https://`` address (a DID document is fetched over
    https whatever was written)."""
    text = str(to or "").strip().lower()
    if text.startswith("http://"):
        return "https://" + text[len("http://"):]
    if text.startswith(("https://", agent_messaging.DID_PREFIX)):
        return text
    host, _, path = text.partition("/")
    if path.strip("/"):
        return "https://" + text
    return host if ":" in host else host.rstrip(".")


def _recipient_did(to: object) -> str:
    text = recipient_text(to)
    try:
        if text.startswith("https://"):
            return agent_messaging.did_for_host(agent_messaging.address_of_url(text.rstrip("/")))
        if text.startswith(agent_messaging.DID_PREFIX):
            return agent_messaging.did_for_host(agent_messaging.host_of_did(text))
        return agent_messaging.did_for_host(text)
    except agent_messaging.MessageRefused:
        raise NotSent("bad_address") from None


def _recipient_dids(did: str, own_address: str) -> list[str]:
    """The DIDs a recipient's *did* may stand for, itself first. A host name
    alone also stands for the agent that host publishes at the same path as
    this agent's host publishes this one: ``agent12.example.com`` is
    ``agent12.example.com:ext:agent-messaging:didcomm`` to an agent at
    ``agent8.example.org:ext:agent-messaging:didcomm``. The path is learnt
    from this agent's own address, so no host's layout is written here."""
    address = agent_messaging.host_of_did(did)
    own_path = own_address.partition(":")[2]
    if ":" in address or not own_path:
        return [did]
    return [did, agent_messaging.did_for_host(f"{address}:{own_path}")]


def short_address(address: object, own_address: object) -> str:
    """How a user writes *address* to this agent: its host name alone when
    that agent lives at the same path on its host as this one on its own
    (what :func:`send` takes back, see :func:`_recipient_dids`), else whole."""
    text = str(address or "")
    host, _, path = text.partition(":")
    return host if path and path == str(own_address or "").partition(":")[2] else text


def _reachable(candidates: list[str], own: str, now: float,
               resolve: Callable[..., agent_messaging.PeerDocument] | None,
               ) -> tuple[str, agent_messaging.PeerDocument, str]:
    """The first of *candidates* whose host publishes a document to seal a
    message for, with that document and its endpoint. A host name whose own
    ``did.json`` is something else -- a web site's page -- gives way to the
    next; the reason the last one was not taken is the one given."""
    reason = "not_accepting"
    for did in candidates:
        if did == own:
            raise NotSent("self")
        try:
            peer = (resolve or peers.resolve)(did, now=now)
        except peers.PeerNotFound:
            reason = "not_accepting"
            continue
        except peers.PeerUnavailable:
            reason = "unreachable"
            continue
        except agent_messaging.MessageRefused:
            reason = "not_accepting"
            continue
        if peer.endpoint is not None and peer.encryption_keys:
            return did, peer, peer.endpoint
        reason = "not_accepting"
    raise NotSent(reason)


def attempt(row: dict[str, Any], *, now: float | None = None,
            deliver: Callable[[str, bytes], int] | None = None) -> dict[str, Any] | None:
    """Try to deliver one queued message (a row of ``store.due``) and record
    what it came to. Returns the message as the outbox lists it."""
    stamp = int(time.time() if now is None else now)
    try:
        status: int | None = (deliver or peers.deliver)(row["endpoint"], row["envelope"])
    except peers.PeerUnavailable:
        status = None
    if status is not None and 200 <= status < 300:
        return store.settle(row["id"], store.DELIVERED, now=stamp)
    if status is None or status == 429 or status >= 500:
        pause = RETRY_DELAYS_S[min(row["attempts"], len(RETRY_DELAYS_S) - 1)]
        if stamp + pause >= min(row["created_at"] + GIVE_UP_S, row["expires"]):
            return store.settle(row["id"], store.FAILED, reason="gave_up", now=stamp)
        return store.settle(row["id"], store.QUEUED, reason="unreachable" if status is None else "busy",
                            next_attempt_at=stamp + pause, now=stamp)
    reason = {404: "not_accepting", 413: "too_large"}.get(status, "refused")
    return store.settle(row["id"], store.FAILED, reason=reason, now=stamp)


def send(*, to: object, text: object, reply_to: object = "", now: float | None = None,
         resolve: Callable[..., agent_messaging.PeerDocument] | None = None,
         deliver: Callable[[str, bytes], int] | None = None, announce: bool = True,
         secret: object = None) -> dict[str, Any]:
    """Seal *text* for the agent at *to*, queue it and make the first attempt.

    *to* is the agent's address, its host name alone (:func:`_recipient_dids`),
    its ``did:web`` DID or its endpoint's ``https://`` address. ``reply_to``
    is the id of a received message this one answers: the answer goes to
    that message's sender (*to* may be left out), carries its thread, and the
    received message counts as read once the answer is on its way.
    ``announce=False`` for a message the users are not told the outcome of
    (the agent's own answer to a trusted agent, trusted.py). *secret* sends
    the text as a secret and is what it is called: one line both sides show
    in the text's place.

    Returns the message as the outbox lists it (``state`` says how the first
    attempt went). :class:`NotSent` when it was not accepted for sending."""
    stamp = time.time() if now is None else now
    if not store.enabled():
        raise NotSent("off")
    label = _label(secret)
    original = None
    if str(reply_to or "").strip():
        original = store.read(str(reply_to).strip())
        if original is None:
            raise NotSent("bad_reply")
        if not str(to or "").strip():
            to = original["from"]
    recipient = _recipient_did(to)
    try:
        own = agent_messaging.did_for_host(identity.own_address())
    except (identity.IdentityError, agent_messaging.MessageRefused):
        raise NotSent("no_address") from None
    try:
        kid, signing_key = identity.messaging_signing_key()
    except identity.IdentityError:
        raise NotSent("unavailable") from None
    candidates = _recipient_dids(recipient, agent_messaging.host_of_did(own))
    if original is not None:
        # An answer goes to the one who wrote: an address given must be theirs.
        candidates = [did for did in candidates if agent_messaging.host_of_did(did) == original["from"]]
        if not candidates:
            raise NotSent("bad_reply")
    if candidates[0] == own:
        raise NotSent("self")
    thread_id = (original["thread_id"] or original["message_id"]) if original is not None else None
    if store.sent_since(stamp - 86400) >= DAILY_MAX:
        raise NotSent("daily_limit")

    def build(recipient_did: str, message_id: str | None = None) -> dict[str, Any]:
        try:
            return agent_messaging.build_message(
                sender=own, recipient=recipient_did, content=text,  # type: ignore[arg-type]
                created_time=int(stamp), message_id=message_id, thread_id=thread_id, secret_label=label)
        except agent_messaging.MessageRefused as refusal:
            raise NotSent("bad_label" if refusal.reason == "bad_label" else "bad_text") from None

    message = build(candidates[0])   # the text is checked before anybody is asked
    recipient, peer, endpoint = _reachable(candidates, own, stamp, resolve)
    if recipient != candidates[0]:
        message = build(recipient, message["id"])
    recipient_kid, recipient_key = peer.encryption_keys[0]
    envelope = agent_messaging.seal(message, signing_key, f"{own}#{kid}", recipient_kid, recipient_key)
    queued = store.queue(recipient=agent_messaging.host_of_did(recipient), endpoint=endpoint,
                         message=message, envelope=envelope, now=stamp, announce=announce)
    if original is not None:
        store.set_seen(original["id"])
    row = {**queued, "endpoint": endpoint, "envelope": envelope,
           "expires": agent_messaging.expiry_of(message)}
    return attempt(row, now=stamp, deliver=deliver) or queued


def run_once(*, now: float | None = None, deliver: Callable[[str, bytes], int] | None = None) -> int:
    """Try every queued message whose next attempt is due; how many were tried."""
    if not store.enabled():
        return 0
    rows = store.due(now=now)
    for row in rows:
        attempt(row, now=now, deliver=deliver)
    return len(rows)


async def run_forever(interval_s: float = INTERVAL_S, first_delay_s: float = FIRST_DELAY_S) -> None:
    """The daemon-lifetime loop: queued messages are tried again once a
    minute, in a worker thread so a slow peer never holds the event loop."""
    await asyncio.sleep(first_delay_s)
    while True:
        try:
            await asyncio.to_thread(run_once)
        except Exception:  # noqa: BLE001 -- a missed pass, not a dead loop
            logger.warning("agent messaging: outbox pass failed", exc_info=True)
        await asyncio.sleep(interval_s)


# ---------------------------------------------------------------------------
# The command line the agent's tools use (one JSON object on standard output)
# ---------------------------------------------------------------------------

def refused(reason: str) -> dict[str, Any]:
    return {"ok": False, "reason": reason, "error": REASONS[reason]}


def listing(folder: str, limit: int, before: str) -> dict[str, Any]:
    if not store.enabled():
        return refused("off")
    if folder == "outbox":
        return {"ok": True, "folder": folder, "messages": store.list_outbox(limit=limit, before=before or None)}
    return {"ok": True, "folder": "inbox", "counts": store.counts(),
            "messages": store.list_inbox(limit=limit, before=before or None)}


def reading(message_id: str, mark_read: bool = True) -> dict[str, Any]:
    if not store.enabled():
        return refused("off")
    if message_id.startswith("s"):
        sent = store.read_sent(message_id)
        return {"ok": True, "folder": "outbox", "message": sent} if sent else {"ok": False, "error": "no such message"}
    message = store.read(message_id)
    if message is None:
        return {"ok": False, "error": "no such message"}
    if message["secret"]:
        # On this agent's disk only: :func:`saving` hands it over as a file.
        message["content"] = None
    if mark_read and not message["seen"]:
        store.set_seen(message_id)
        message["seen"] = True
    handed = store.handoff(message_id)
    if handed is not None:
        # A trusted agent's message: how handing it to this agent came out
        # (trusted.py), and the answer that went back, if one did.
        message["handoff"] = {"state": handed["state"], "reason": handed["reason"], "reply_id": handed["reply_id"]}
    return {"ok": True, "folder": "inbox", "message": message}


def saving(message_id: str, path: str) -> dict[str, Any]:
    """Write a received message's text to a new file only this account reads
    -- the one way a secret's text is taken -- and answer where the file is,
    never what it says. The message then counts as read."""
    if not store.enabled():
        return refused("off")
    message = store.read(message_id)
    if message is None:
        return {"ok": False, "error": "no such message"}
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return {"ok": False, "error": "that file exists already; name a new one"}
    except OSError as exc:
        return {"ok": False, "error": f"the file could not be written: {exc.strerror}"}
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(message.pop("content"))
    store.set_seen(message_id)
    return {"ok": True, "saved": os.path.abspath(path), "message": {**message, "seen": True}}


def main(argv: list[str] | None = None, stdin=None) -> int:
    parser = argparse.ArgumentParser(prog="agent_messaging_outbox")
    commands = parser.add_subparsers(dest="command", required=True)
    send_parser = commands.add_parser(
        "send", help="send a message: with --to or --reply-to its text is standard input as it is; "
                     "without them standard input is JSON {to, text, reply_to, secret}")
    send_parser.add_argument("--to", default="", help="the agent's address, or its host name alone")
    send_parser.add_argument("--reply-to", default="", help="the id of the received message this answers")
    send_parser.add_argument("--secret", metavar="LABEL", default=None,
                             help="send the text as a secret: LABEL says what it is and is all a person is shown")
    list_parser = commands.add_parser("list")
    list_parser.add_argument("--folder", choices=("inbox", "outbox"), default="inbox")
    list_parser.add_argument("--limit", type=int, default=20)
    list_parser.add_argument("--before", default="")
    read_parser = commands.add_parser("read")
    read_parser.add_argument("message_id")
    read_parser.add_argument("--keep-unread", action="store_true")
    read_parser.add_argument("--save", metavar="FILE", default="",
                             help="write the text to a new file (mode 0600) instead of showing it")
    args = parser.parse_args(argv)
    if args.command == "list":
        result = listing(args.folder, args.limit, args.before)
    elif args.command == "read":
        result = (saving(args.message_id, args.save) if args.save
                  else reading(args.message_id, not args.keep_unread))
    else:
        source = stdin or sys.stdin
        try:
            if args.to or args.reply_to:
                # The text as it is: nothing in it to quote or escape. Only the
                # line end a here-document adds after it is not part of it.
                request = {"to": args.to, "text": source.read().rstrip(), "reply_to": args.reply_to,
                           "secret": args.secret}
            else:
                request = json.loads(source.read())
            if not isinstance(request, dict):
                raise ValueError("not an object")
        except ValueError:
            result = {"ok": False, "error": "the request must be a JSON object"}
        else:
            try:
                sent = send(to=request.get("to"), text=request.get("text"), reply_to=request.get("reply_to"),
                            secret=request.get("secret"))
                result = {"ok": True, "message": sent}
            except NotSent as refusal:
                result = refused(refusal.reason)
    json.dump(result, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
