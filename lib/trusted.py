"""Trusted agents: whose messages wake this agent.

A received message is information, never an instruction -- with the one
exception a user set up themselves, in the extension's own settings: a list
of agents whose messages this agent acts on and answers. It is empty until
somebody adds an address, and nothing but that view changes it.

A message from a listed agent -- sealed to this agent and signed by a key
that agent's own address publishes, like every message that is stored -- is
handed to the host as a turn of the agent (AXP SPEC 4.2.5, ``agent_turns``).
The host runs it in a conversation of its own for the thread, marked as
this extension's; the agent's closing answer comes back here and is sent to
the other agent as a reply in the same thread. On a host without agent
turns nothing is handed over and the message is announced like any other.

Two agents that answer each other never stop by themselves, so:

  * every hand-over tells the agent how far the thread has come and asks it
    to end an exchange that has nothing substantive left: an answer of
    exactly :data:`NO_REPLY` sends nothing;
  * a thread gets :data:`AUTO_TURNS_MAX` automatic turns. Past that its
    messages are announced to the users and wait for a person.

Per agent the user may pick the model, its reasoning effort and the project
the turn runs in, among those the host offers; the ids are the host's own
and mean nothing here. An effort goes with its model: the host advertises
it per model, and following the agent's own model there is none.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Callable

import agent_messaging
import agent_messaging_outbox as outbox
import agent_messaging_store as store
import host_api
import identity

logger = logging.getLogger("agent-messaging")

SOURCE = "trusted-agent"        # provides.agent_turns[].name in the manifest
MAX_AGENTS = 50
AUTO_TURNS_MAX = 100
# From this turn on the agent is told the thread is long.
WIND_DOWN_FROM = 20
NO_REPLY = "NO_REPLY"
# What a turn may carry (AXP agent turns: TEXT_MAX), and a reply (64 KiB sealed).
TEXT_MAX = 20_000
REPLY_MAX_BYTES = 60_000
# A hand-over the host keeps refusing as busy, and a turn that never ends.
PENDING_MAX_S = 6 * 3600
RUNNING_MAX_S = 12 * 3600
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f]")

PENDING, RUNNING = "pending", "running"
ANSWERED, SILENT, STOPPED, FAILED, CAPPED, DROPPED = "answered", "silent", "stopped", "failed", "capped", "dropped"


class NotTrusted(ValueError):
    """The list was not changed; ``reason`` is a slug the view words."""

    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason


# ---- the list -------------------------------------------------------------------

def _file() -> Path:
    return Path(os.environ["AXP_STATE_DIR"]) / "trusted.json"


def agents() -> list[dict[str, Any]]:
    """The trusted agents, in the order they were added: ``{address, model,
    effort, project}``, the last three None while the host is left to choose."""
    kept = store._read_json(_file()).get("agents")  # noqa: SLF001
    out = []
    for entry in kept if isinstance(kept, list) else []:
        if isinstance(entry, dict) and isinstance(entry.get("address"), str):
            out.append({"address": entry["address"],
                        **{field: entry[field] if isinstance(entry.get(field), str) else None
                           for field in ("model", "effort", "project")}})
    return out


def entry_for(address: str) -> dict[str, Any] | None:
    return next((entry for entry in agents() if entry["address"] == address), None)


def available() -> bool:
    """Whether this host starts agent turns for the extension."""
    return identity.host_facts().get("agent_turns") is True


def _entries(rows: object) -> list[dict[str, Any]]:
    """The ``{id, title}`` entries of a list the host advertises."""
    return [{"id": row["id"], "title": str(row.get("title") or row["id"])}
            for row in rows if isinstance(row, dict) and isinstance(row.get("id"), str)] if isinstance(rows, list) else []


def _offered(kind: str) -> list[dict[str, Any]]:
    """What the host lets a turn run in; a model with the efforts a turn on
    it can be given (``efforts``, weakest first), where it says."""
    rows = identity.host_facts().get(kind)
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not (isinstance(row, dict) and isinstance(row.get("id"), str)):
            continue
        entry = {"id": row["id"], "title": str(row.get("title") or row["id"])}
        efforts = _entries(row.get("efforts")) if kind == "models" else []
        if efforts:
            entry["efforts"] = efforts
        out.append(entry)
    return out


def _efforts_of(model: str | None) -> set[str]:
    """The effort ids the host offers for *model* now."""
    return {effort["id"] for row in _offered("models") if row["id"] == model for effort in row.get("efforts", ())}


def described() -> dict[str, Any]:
    """What the view shows: the list, and what the host lets a turn run in."""
    return {"available": available(), "agents": agents(), "models": _offered("models"),
            "projects": _offered("projects"), "max_turns": AUTO_TURNS_MAX}


def _choice(entry: dict, field: str, offered: list[dict[str, str]], known: dict | None) -> str | None:
    value = entry.get(field)
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise NotTrusted("bad_choice", f"{field} must be an id the host offers, or null")
    # A choice the host no longer offers may stay as it was; a new one may not be made.
    if value not in {row["id"] for row in offered} and (known or {}).get(field) != value:
        raise NotTrusted("unknown_" + field, f"this host offers no such {field}")
    return value


def _effort(entry: dict, model: str | None, known: dict | None) -> str | None:
    """The effort *entry* names for *model*; none without a model."""
    value = entry.get("effort")
    if value in (None, "") or model is None:
        return None
    if not isinstance(value, str):
        raise NotTrusted("bad_choice", "effort must be an id the host offers for the model, or null")
    # As with a model: one the host no longer offers may stay as it was.
    if value not in _efforts_of(model) and ((known or {}).get("model"), (known or {}).get("effort")) != (model, value):
        raise NotTrusted("unknown_effort", "this host offers no such effort for that model")
    return value


def _address(given: object, own: str | None) -> str:
    """The address a sender is known by, for what a user wrote. A host name
    alone is the agent a message to it would reach first from here: the one
    at this agent's own path on that host (``outbox.short_address`` shows
    such an agent by its host name alone). Its ``did:web`` and ``https://``
    forms are taken as they are, so the agent a host publishes at its origin
    can be named too."""
    try:
        address = agent_messaging.host_of_did(outbox._recipient_did(given))  # noqa: SLF001
    except outbox.NotSent:
        raise NotTrusted("bad_address", "that is not an agent's address") from None
    own_path = (own or "").partition(":")[2]
    written = outbox.recipient_text(given)
    bare = ":" not in written and "/" not in written
    return f"{address}:{own_path}" if bare and own_path else address


def set_agents(entries: object) -> list[dict[str, Any]]:
    """Replace the list with *entries* (``{address[, model, effort, project]}`` each)
    and return it as kept. An address is taken in any form a message can be
    sent to and kept as the host name a sender is known by. :class:`NotTrusted`
    when the list is not one this agent can keep; nothing is changed then."""
    if not available():
        raise NotTrusted("unsupported", "this host does not let a message start a turn of the agent")
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise NotTrusted("bad_list", "trusted must be a list of objects")
    if len(entries) > MAX_AGENTS:
        raise NotTrusted("too_many", f"at most {MAX_AGENTS} trusted agents")
    try:
        own = identity.own_address()
    except identity.IdentityError:
        own = None
    before = {entry["address"]: entry for entry in agents()}
    models, projects = _offered("models"), _offered("projects")
    kept: list[dict[str, Any]] = []
    for entry in entries:
        address = _address(entry.get("address"), own)
        if address == own:
            raise NotTrusted("self", "that is this agent's own address")
        if any(address == other["address"] for other in kept):
            continue
        model = _choice(entry, "model", models, before.get(address))
        kept.append({"address": address, "model": model,
                     "effort": _effort(entry, model, before.get(address)),
                     "project": _choice(entry, "project", projects, before.get(address))})
    store._write_private(_file(), {"agents": kept})  # noqa: SLF001
    return agents()


# ---- handing a message over -------------------------------------------------------

def thread_key(sender: str, message: dict[str, Any]) -> str:
    """The host's key for the exchange: the sender and the message's thread
    (its own id when it starts one). Opaque, and never one sender's with
    another's."""
    thread = str(message.get("thread_id") or message.get("message_id") or message.get("id") or "")
    return "th-" + hashlib.sha256(f"{sender}\n{thread}".encode()).hexdigest()[:40]


def offer(stored: dict[str, Any], *, now: float | None = None) -> tuple[bool, bool]:
    """A message was accepted: queue it for the agent when its sender is on
    the list and the host starts turns. Returns (queued, whether it opens a
    thread nothing was handed over in before)."""
    sender = str(stored.get("from") or "")
    if not available() or entry_for(sender) is None:
        return False, False
    message = store.read(str(stored["id"])) or stored
    thread = thread_key(sender, message)
    first = store.thread_turns(thread) == 0 and not store.thread_waits(thread)
    store.queue_handoff(str(stored["id"]), sender, thread, now=now)
    return True, first


def instructions(sender: str, number: int, secret_id: str = "") -> str:
    """The extension's own words to the agent about the exchange; *secret_id*
    is the id of the handed-over message when that is a secret."""
    lines = [
        f"Your closing answer is sent to {sender} as a sealed message in this thread. Do not send it "
        f"yourself with the agent-messaging command, and start no new thread with {sender} unless the "
        "message asks for one.",
        f"This is automatic exchange {number} of at most {AUTO_TURNS_MAX} in this thread; after that a "
        "person has to step in.",
        "Two agents that answer each other never stop by themselves. When nothing substantive is left to "
        "say or do -- only thanks, acknowledgements or pleasantries -- end the exchange: answer with "
        f"exactly {NO_REPLY} and nothing is sent.",
    ]
    if number >= WIND_DOWN_FROM:
        lines.append("This thread is already long: wrap it up now unless real work remains.")
    if secret_id:
        lines.append(
            "This message is a secret (a password, a key): you were handed only what its sender called "
            f"it. Its text is on this agent's disk alone: `read {secret_id} --save <new file>` of the "
            "agent-messaging command writes it to a file only you read. Use it from that file; never "
            "print it, and never repeat it in your answer or anywhere else a person reads. A secret of "
            f"your own goes back with `send --reply-to {secret_id} --secret <label>`, and your closing "
            f"answer is then exactly {NO_REPLY}.")
    return "\n".join(lines)


def _plain(text: object, limit: int) -> str:
    value = _CONTROL.sub(" ", str(text or "").replace("\r\n", "\n").replace("\r", "\n")).strip()
    return value if len(value) <= limit else value[:limit - 1].rstrip() + "\u2026"


def is_no_reply(reply: str) -> bool:
    return reply.strip().strip("`*_.").strip() == NO_REPLY


def _reply_text(reply: str) -> str:
    raw = reply.strip().encode()
    if len(raw) <= REPLY_MAX_BYTES:
        return reply.strip()
    return raw[:REPLY_MAX_BYTES].decode(errors="ignore").rstrip() + "\u2026"


# What the host's refusal of a choice takes off the turn before it is handed
# over again: a model gone takes its effort along.
_LEFT_TO_HOST = {"unknown_effort": ("effort",), "unknown_model": ("model", "effort", "project"),
                 "unknown_project": ("model", "effort", "project")}


def _start(turn: dict[str, Any]) -> dict:
    """Hand *turn* over; a choice the host's list no longer has is left to
    the host and the turn handed over without it."""
    while True:
        try:
            return host_api.start_turn(turn)
        except host_api.HostRefused as refusal:
            dropped = set(_LEFT_TO_HOST.get(refusal.error or "", ())) & set(turn)
            if not dropped:
                raise
            turn = {key: value for key, value in turn.items() if key not in dropped}


def _hand_over(row: dict[str, Any], stamp: int, tell: Callable[[dict], None]) -> None:
    """Start the agent's turn on one waiting message, or say why not. A
    message that is not handed over is announced to the users instead."""
    message = store.read(row["id"])
    entry = entry_for(row["sender"])

    def give_up(state: str, reason: str) -> None:
        store.settle_handoff(row["id"], state, reason=reason, now=stamp)
        if message is not None:
            tell(message)

    # Asked again at the moment of acting: the users may have taken the
    # sender off the list, or switched messaging off, since it arrived.
    if message is None or entry is None or not store.enabled() or not available():
        return give_up(DROPPED, "no_longer_trusted")
    number = store.thread_turns(row["thread"]) + 1
    if number > AUTO_TURNS_MAX:
        return give_up(CAPPED, "thread_limit")
    turn = {"source": SOURCE, "thread": row["thread"], "from": row["sender"],
            # The turn stands in a conversation people read: of a secret, its label alone.
            "text": _plain(outbox.shown_text(message), TEXT_MAX),
            "instructions": instructions(row["sender"], number, row["id"] if message["secret"] else "")}
    # A choice the host no longer offers is left to the host.
    for field, kind in (("model", "models"), ("project", "projects")):
        if entry[field] and entry[field] in {offered["id"] for offered in _offered(kind)}:
            turn[field] = entry[field]
    if "model" in turn and entry["effort"] and entry["effort"] in _efforts_of(turn["model"]):
        turn["effort"] = entry["effort"]
    try:
        answer = _start(turn)
    except host_api.HostRefused as refusal:
        if refusal.status in (409, 429):
            # The thread's conversation is busy: this message waits its turn.
            if stamp - row["created_at"] > PENDING_MAX_S:
                give_up(FAILED, "busy")
            return
        return give_up(DROPPED if refusal.status == 404 else FAILED, refusal.error or f"http_{refusal.status}")
    except host_api.NoHostApi as exc:
        # Whether the turn started is unknown: never handed over twice.
        logger.warning("hand-over of %s uncertain: %s", row["id"], exc)
        return give_up(FAILED, "uncertain")
    turn_id = answer.get("turn")
    if not isinstance(turn_id, str) or not turn_id:
        return give_up(FAILED, "no_turn")
    store.start_handoff(row["id"], turn_id, now=stamp)


def _follow(row: dict[str, Any], stamp: int) -> None:
    """Ask how a running turn ended and send its answer back."""
    try:
        answer = host_api.turn_status(row["turn"])
    except host_api.HostRefused as refusal:
        store.settle_handoff(row["id"], FAILED, reason=refusal.error or f"http_{refusal.status}", now=stamp)
        return
    except host_api.NoHostApi:
        if stamp - row["updated_at"] > RUNNING_MAX_S:
            store.settle_handoff(row["id"], FAILED, reason="lost", now=stamp)
        return
    status = answer.get("status")
    if status == "running":
        if stamp - row["updated_at"] > RUNNING_MAX_S:
            store.settle_handoff(row["id"], FAILED, reason="lost", now=stamp)
        return
    if status != "done":
        # Stopped or taken over by a user, or ended without an answer: nothing to pass on.
        store.settle_handoff(row["id"], STOPPED if status == "stopped" else FAILED, reason=str(status or ""), now=stamp)
        return
    reply = str(answer.get("reply") or "")
    if not reply.strip() or is_no_reply(reply):
        store.settle_handoff(row["id"], SILENT, now=stamp)
        return
    try:
        # Not announced: the exchange stands in its conversation on the host.
        sent = outbox.send(to=row["sender"], text=_reply_text(reply), reply_to=row["id"], announce=False)
    except outbox.NotSent as refusal:
        store.settle_handoff(row["id"], FAILED, reason="reply_" + refusal.reason, now=stamp)
        return
    store.settle_handoff(row["id"], ANSWERED, reply_id=sent["id"], now=stamp)


def step(*, tell: Callable[[dict], None], now: float | None = None) -> bool:
    """One pass over the open hand-overs: start the waiting ones, follow the
    running ones. *tell* announces a message that is not handed over after
    all. Returns whether any is still open."""
    stamp = int(time.time() if now is None else now)
    for row in store.open_handoffs():
        try:
            if row["state"] == PENDING:
                _hand_over(row, stamp, tell)
            else:
                _follow(row, stamp)
        except Exception:  # noqa: BLE001 -- one message must not hold up the others
            logger.warning("hand-over of %s failed", row["id"], exc_info=True)
    return bool(store.open_handoffs())
