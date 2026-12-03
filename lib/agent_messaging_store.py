"""What this agent keeps for agent-to-agent secure messaging.

plans/2026-12-01-agent-to-agent-secure-messaging.md. Three things:

* the users' choices (``state.json``): whether the feature is on -- it is
  **off** until a user switches it on -- and where an arrival is announced;
* the encryption key (root-only, beside the identity key): an X25519 pair of
  its own, minted the first time the feature is switched on, never the
  identity key converted. ``previous`` still opens messages for
  :data:`KEY_GRACE_S` after a rotation;
* the index (``index.sqlite``): the inbox, the ids already accepted (so a
  repeated message is one message), the senders the users blocked and a
  count of refusals by reason.

Like the mailbox, all of it is the agent's: every user of the agent sees the
same messages and what one of them chooses holds for all.
"""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import agent_messaging
import runtime_layout

# Where an arrival is announced: the panel's Notifications, Telegram, or both.
NOTIFY_BOTH, NOTIFY_PANEL, NOTIFY_TELEGRAM = "both", "panel", "telegram"
NOTIFY_MODES = (NOTIFY_BOTH, NOTIFY_PANEL, NOTIFY_TELEGRAM)

# How long a replaced encryption key still opens messages (the profile's floor).
KEY_GRACE_S = 7 * 86400
# What one verified sender may deliver in an hour, and how much the inbox and
# the block list hold. Past the inbox's size the oldest read messages go.
SENDER_HOURLY_MAX = 60
INBOX_MAX = 5000
BLOCKED_MAX = 500
LIST_MAX = 200

_SCHEMA = """
CREATE TABLE IF NOT EXISTS inbox (
    id           TEXT PRIMARY KEY,
    sender       TEXT NOT NULL,
    signer_kid   TEXT NOT NULL,
    message_id   TEXT NOT NULL,
    thread_id    TEXT NOT NULL DEFAULT '',
    lang         TEXT NOT NULL DEFAULT '',
    content      TEXT NOT NULL,
    created_time INTEGER NOT NULL,
    received_at  INTEGER NOT NULL,
    seen         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS inbox_received ON inbox (received_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS inbox_sender ON inbox (sender, received_at);
CREATE TABLE IF NOT EXISTS accepted (
    sender     TEXT NOT NULL,
    message_id TEXT NOT NULL,
    expires    INTEGER NOT NULL,
    PRIMARY KEY (sender, message_id)
);
CREATE TABLE IF NOT EXISTS blocked (
    host     TEXT PRIMARY KEY,
    added_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
    id              TEXT PRIMARY KEY,
    recipient       TEXT NOT NULL,
    endpoint        TEXT NOT NULL,
    message_id      TEXT NOT NULL,
    thread_id       TEXT NOT NULL DEFAULT '',
    content         TEXT NOT NULL,
    envelope        BLOB,
    state           TEXT NOT NULL,
    reason          TEXT NOT NULL DEFAULT '',
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    created_at      INTEGER NOT NULL,
    expires         INTEGER NOT NULL,
    delivered_at    INTEGER,
    announced       INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS outbox_created ON outbox (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS outbox_due ON outbox (state, next_attempt_at);
CREATE TABLE IF NOT EXISTS refused (
    reason  TEXT PRIMARY KEY,
    count   INTEGER NOT NULL,
    last_at INTEGER NOT NULL
);
"""

_lock = threading.Lock()


class SenderRateLimited(Exception):
    """A verified sender delivered :data:`SENDER_HOURLY_MAX` messages within the hour."""


class KeyUnavailable(RuntimeError):
    """The encryption key is missing or its file is not what this module writes."""


def _root() -> Path:
    """Resolved at call time, so the test suite's redirect holds after import."""
    override = os.environ.get("MINTBOT_AGENT_MESSAGING_DIR")
    return Path(override) if override else runtime_layout.state_dir() / "agent-messaging"


def _key_path() -> Path:
    override = os.environ.get("MINTBOT_MESSAGING_KEY_FILE")
    return Path(override) if override else runtime_layout.path(
        "/var/lib/mintbot-agent/security/messaging.json")


def _write_private(path: Path, value: dict[str, Any]) -> None:
    """Atomic and 0600 in a 0700 directory: a crash mid-write leaves the old file."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


# ---------------------------------------------------------------------------
# What the users chose
# ---------------------------------------------------------------------------

def settings() -> dict[str, Any]:
    """The feature is off until a user switched it on; an arrival is announced
    in the panel and on Telegram until somebody chose one of them."""
    kept = _read_json(_root() / "state.json")
    notify = kept.get("notify")
    return {"enabled": kept.get("enabled") is True,
            "notify": notify if notify in NOTIFY_MODES else NOTIFY_BOTH}


def enabled() -> bool:
    return settings()["enabled"]


def update_settings(*, enabled: bool | None = None, notify: str | None = None) -> dict[str, Any]:
    """Change what is given and return the settings as they now are;
    ``ValueError`` for a value that is no choice at all."""
    if enabled is not None and not isinstance(enabled, bool):
        raise ValueError("enabled must be true or false")
    if notify is not None and notify not in NOTIFY_MODES:
        raise ValueError("notify must be one of " + ", ".join(NOTIFY_MODES))
    with _lock:
        kept = settings()
        if enabled is not None:
            kept["enabled"] = enabled
        if notify is not None:
            kept["notify"] = notify
        _write_private(_root() / "state.json", kept)
    return settings()


# ---------------------------------------------------------------------------
# The encryption key
# ---------------------------------------------------------------------------

def _key_state() -> dict[str, Any] | None:
    path = _key_path()
    if not path.exists():
        return None
    state = _read_json(path)
    current = state.get("current")
    if not isinstance(current, dict) or not all(
            isinstance(current.get(name), str) for name in ("fragment", "private_key", "public_key")):
        raise KeyUnavailable(f"{path} does not hold a messaging key")
    return state


def _mint(agent_id: int, serial: int, now: float) -> dict[str, Any]:
    key = X25519PrivateKey.generate()
    return {"fragment": f"a{int(agent_id)}-e{int(serial)}",
            "private_key": agent_messaging.b64u(key.private_bytes_raw()),
            "public_key": agent_messaging.b64u(key.public_key().public_bytes_raw()),
            "created_at": int(now)}


def ensure_key(agent_id: int, *, now: float | None = None) -> None:
    """Mint the encryption key unless the agent has one. Switching the feature
    off and on again keeps the key: senders hold it in their caches."""
    with _lock:
        if _key_state() is None:
            stamp = time.time() if now is None else now
            _write_private(_key_path(), {"agent_id": int(agent_id), "serial": 1,
                                         "current": _mint(agent_id, 1, stamp), "previous": None})


def rotate_key(*, now: float | None = None) -> None:
    """Replace the encryption key; the replaced one opens messages for
    :data:`KEY_GRACE_S` more."""
    stamp = time.time() if now is None else now
    with _lock:
        state = _key_state()
        if state is None:
            raise KeyUnavailable("no messaging key to rotate")
        serial = int(state.get("serial") or 1) + 1
        state["previous"] = {**state["current"], "replaced_at": int(stamp)}
        state["current"] = _mint(int(state["agent_id"]), serial, stamp)
        state["serial"] = serial
        _write_private(_key_path(), state)


def _live_keys(now: float | None) -> list[dict[str, Any]]:
    state = _key_state()
    if state is None:
        return []
    stamp = time.time() if now is None else now
    keys = [state["current"]]
    previous = state.get("previous")
    if isinstance(previous, dict) and stamp < int(previous.get("replaced_at") or 0) + KEY_GRACE_S:
        keys.append(previous)
    return keys


def public_keys(*, now: float | None = None) -> list[tuple[str, bytes]]:
    """``(fragment, raw public key)`` of every key that opens a message now,
    the current one first: what the DID document publishes."""
    return [(key["fragment"], agent_messaging.b64u_decode(key["public_key"])) for key in _live_keys(now)]


def private_keys(did: str, *, now: float | None = None) -> dict[str, X25519PrivateKey]:
    """The keys an envelope may be opened with, by full key id."""
    return {f"{did}#{key['fragment']}": X25519PrivateKey.from_private_bytes(
                agent_messaging.b64u_decode(key["private_key"]))
            for key in _live_keys(now)}


# ---------------------------------------------------------------------------
# The index
# ---------------------------------------------------------------------------

@contextmanager
def _db() -> Iterator[sqlite3.Connection]:
    root = _root()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    conn = sqlite3.connect(root / "index.sqlite", timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(_SCHEMA)
        _migrate(conn)
        yield conn
    finally:
        conn.close()


def _migrate(conn: sqlite3.Connection) -> None:
    """An index from v0.1.0 has no ``outbox.announced``: what it sent then
    counts as told, so an update announces nothing old."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(outbox)")}
    if "announced" not in columns:
        try:
            conn.execute("ALTER TABLE outbox ADD COLUMN announced INTEGER NOT NULL DEFAULT 1")
        except sqlite3.OperationalError:
            pass  # another connection added it first


# A message that names no thread starts one: its own id is the thread's
# (DIDComm: ``thid`` defaults to ``id``). Both folders list it so, and an
# answer and what it answers share one ``thread_id`` on either side.

def _summary(row: sqlite3.Row) -> dict[str, Any]:
    first_line = next((line.strip() for line in row["content"].splitlines() if line.strip()), "")
    return {"id": row["id"], "from": row["sender"], "first_line": first_line[:200],
            "thread_id": row["thread_id"] or row["message_id"], "created_time": row["created_time"],
            "received_at": row["received_at"], "seen": bool(row["seen"])}


def accept(opened: agent_messaging.OpenedMessage, *, now: float | None = None) -> dict[str, Any] | None:
    """Put a verified message in the inbox and remember its id. ``None`` for
    an id already accepted from this sender (a retry: one message, stored
    once). :class:`SenderRateLimited` when the sender is over its hour's
    share; the id is then not remembered, so a later retry gets through."""
    stamp = int(time.time() if now is None else now)
    sender = agent_messaging.host_of_did(opened.sender)
    message = opened.message
    with _db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM accepted WHERE expires <= ?", (stamp,))
            try:
                conn.execute("INSERT INTO accepted (sender, message_id, expires) VALUES (?, ?, ?)",
                             (sender, message["id"], agent_messaging.expiry_of(message)))
            except sqlite3.IntegrityError:
                conn.execute("ROLLBACK")
                return None
            recent = conn.execute("SELECT COUNT(*) FROM inbox WHERE sender = ? AND received_at > ?",
                                  (sender, stamp - 3600)).fetchone()[0]
            if recent >= SENDER_HOURLY_MAX:
                raise SenderRateLimited(sender)
            row_id = "a" + secrets.token_hex(8)
            conn.execute(
                "INSERT INTO inbox (id, sender, signer_kid, message_id, thread_id, lang, content, "
                "created_time, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (row_id, sender, opened.signer_kid, message["id"], message.get("thid") or "",
                 message.get("lang") or "", message["body"]["content"], message["created_time"], stamp))
            conn.execute(
                "DELETE FROM inbox WHERE id IN (SELECT id FROM inbox ORDER BY seen DESC, received_at ASC, "
                "id ASC LIMIT MAX(0, (SELECT COUNT(*) FROM inbox) - ?))", (INBOX_MAX,))
            row = conn.execute("SELECT * FROM inbox WHERE id = ?", (row_id,)).fetchone()
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    return _summary(row)


def list_inbox(*, limit: int = 50, before: str | None = None) -> list[dict[str, Any]]:
    """Newest first; ``before`` is the id of the last message of the previous page."""
    limit = max(1, min(int(limit), LIST_MAX))
    with _db() as conn:
        if before:
            anchor = conn.execute("SELECT received_at, id FROM inbox WHERE id = ?", (before,)).fetchone()
            if anchor is None:
                return []
            rows = conn.execute(
                "SELECT * FROM inbox WHERE (received_at, id) < (?, ?) ORDER BY received_at DESC, id DESC LIMIT ?",
                (anchor["received_at"], anchor["id"], limit)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM inbox ORDER BY received_at DESC, id DESC LIMIT ?",
                                (limit,)).fetchall()
    return [_summary(row) for row in rows]


def read(message_id: str) -> dict[str, Any] | None:
    with _db() as conn:
        row = conn.execute("SELECT * FROM inbox WHERE id = ?", (message_id,)).fetchone()
    if row is None:
        return None
    return {**_summary(row), "content": row["content"], "lang": row["lang"],
            "signer_kid": row["signer_kid"], "message_id": row["message_id"]}


def set_seen(message_id: str, seen: bool = True) -> bool:
    with _db() as conn:
        return bool(conn.execute("UPDATE inbox SET seen = ? WHERE id = ?",
                                 (1 if seen else 0, message_id)).rowcount)


def delete(message_id: str) -> bool:
    """Remove a message from the inbox. Its id stays remembered until it
    expires, so the sender cannot deliver it again."""
    with _db() as conn:
        return bool(conn.execute("DELETE FROM inbox WHERE id = ?", (message_id,)).rowcount)


def counts() -> dict[str, int]:
    with _db() as conn:
        total, unread = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(seen = 0), 0) FROM inbox").fetchone()
    return {"inbox": int(total), "unread": int(unread)}


# ---- senders the users blocked ----

def blocked() -> list[str]:
    with _db() as conn:
        return [row[0] for row in conn.execute("SELECT host FROM blocked ORDER BY host")]


def is_blocked(host: str) -> bool:
    with _db() as conn:
        return conn.execute("SELECT 1 FROM blocked WHERE host = ?", (host,)).fetchone() is not None


def block(host: str, *, now: float | None = None) -> None:
    """``ValueError`` for anything but a bare host name, or a full list."""
    try:
        agent_messaging.did_for_host(host)
    except agent_messaging.MessageRefused:
        raise ValueError("a sender is blocked by its host name") from None
    with _db() as conn:
        if not is_blocked(host) and len(blocked()) >= BLOCKED_MAX:
            raise ValueError(f"at most {BLOCKED_MAX} blocked senders")
        conn.execute("INSERT OR IGNORE INTO blocked (host, added_at) VALUES (?, ?)",
                     (host, int(time.time() if now is None else now)))


def unblock(host: str) -> bool:
    with _db() as conn:
        return bool(conn.execute("DELETE FROM blocked WHERE host = ?", (host,)).rowcount)


# ---- what this agent sent ----

QUEUED, DELIVERED, FAILED = "queued", "delivered", "failed"


def _sent(row: sqlite3.Row) -> dict[str, Any]:
    first_line = next((line.strip() for line in row["content"].splitlines() if line.strip()), "")
    return {"id": row["id"], "to": row["recipient"], "first_line": first_line[:200],
            "thread_id": row["thread_id"] or row["message_id"], "created_at": row["created_at"],
            "state": row["state"],
            "reason": row["reason"], "attempts": row["attempts"], "delivered_at": row["delivered_at"]}


def queue(*, recipient: str, endpoint: str, message: dict[str, Any], envelope: bytes,
          now: float | None = None) -> dict[str, Any]:
    """Keep a sealed message until it is delivered or given up on. The sealed
    bytes are kept, so every attempt sends the same message: a receiver that
    took it once takes a retry as a repeat."""
    stamp = int(time.time() if now is None else now)
    row_id = "s" + secrets.token_hex(8)
    with _db() as conn:
        conn.execute(
            "INSERT INTO outbox (id, recipient, endpoint, message_id, thread_id, content, envelope, state, "
            "next_attempt_at, created_at, expires, announced) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
            (row_id, recipient, endpoint, message["id"], message.get("thid") or "", message["body"]["content"],
             envelope, QUEUED, stamp, stamp, agent_messaging.expiry_of(message)))
        conn.execute(
            "DELETE FROM outbox WHERE id IN (SELECT id FROM outbox WHERE state != ? ORDER BY created_at ASC, "
            "id ASC LIMIT MAX(0, (SELECT COUNT(*) FROM outbox) - ?))", (QUEUED, INBOX_MAX))
        return _sent(conn.execute("SELECT * FROM outbox WHERE id = ?", (row_id,)).fetchone())


def due(*, now: float | None = None, limit: int = 20) -> list[dict[str, Any]]:
    """Queued messages whose next attempt is due, oldest first, each with its
    sealed bytes and the address they go to."""
    stamp = int(time.time() if now is None else now)
    with _db() as conn:
        rows = conn.execute(
            "SELECT * FROM outbox WHERE state = ? AND next_attempt_at <= ? ORDER BY next_attempt_at, id LIMIT ?",
            (QUEUED, stamp, limit)).fetchall()
    return [{**_sent(row), "endpoint": row["endpoint"], "envelope": bytes(row["envelope"]),
             "expires": row["expires"]} for row in rows]


def settle(row_id: str, state: str, *, reason: str = "", next_attempt_at: int | None = None,
           now: float | None = None) -> dict[str, Any] | None:
    """Record what an attempt came to: delivered, failed for good, or still
    queued with the time of the next attempt. A message that left the queue
    gives up its sealed bytes."""
    stamp = int(time.time() if now is None else now)
    with _db() as conn:
        if state == QUEUED:
            conn.execute("UPDATE outbox SET attempts = attempts + 1, reason = ?, next_attempt_at = ? "
                         "WHERE id = ? AND state = ?", (reason[:80], int(next_attempt_at or stamp), row_id, QUEUED))
        else:
            conn.execute("UPDATE outbox SET attempts = attempts + 1, state = ?, reason = ?, envelope = NULL, "
                         "delivered_at = ? WHERE id = ? AND state = ?",
                         (state, reason[:80], stamp if state == DELIVERED else None, row_id, QUEUED))
        row = conn.execute("SELECT * FROM outbox WHERE id = ?", (row_id,)).fetchone()
    return _sent(row) if row is not None else None


def claim_settled(*, limit: int = 20) -> list[dict[str, Any]]:
    """Sent messages that came to an end -- delivered, or failed for good --
    and whose users were not told yet, oldest first, each with its text.
    Claimed in one transaction: whoever takes a message here is the one who
    announces it, so the service's pass and the view's send never both do."""
    with _db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            rows = conn.execute("SELECT * FROM outbox WHERE announced = 0 AND state != ? ORDER BY created_at, id LIMIT ?",
                                (QUEUED, max(1, int(limit)))).fetchall()
            conn.executemany("UPDATE outbox SET announced = 1 WHERE id = ?", [(row["id"],) for row in rows])
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    return [{**_sent(row), "content": row["content"]} for row in rows]


def list_outbox(*, limit: int = 50, before: str | None = None) -> list[dict[str, Any]]:
    """Newest first; ``before`` is the id of the last message of the previous page."""
    limit = max(1, min(int(limit), LIST_MAX))
    with _db() as conn:
        if before:
            anchor = conn.execute("SELECT created_at, id FROM outbox WHERE id = ?", (before,)).fetchone()
            if anchor is None:
                return []
            rows = conn.execute(
                "SELECT * FROM outbox WHERE (created_at, id) < (?, ?) ORDER BY created_at DESC, id DESC LIMIT ?",
                (anchor["created_at"], anchor["id"], limit)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM outbox ORDER BY created_at DESC, id DESC LIMIT ?",
                                (limit,)).fetchall()
    return [_sent(row) for row in rows]


def read_sent(row_id: str) -> dict[str, Any] | None:
    with _db() as conn:
        row = conn.execute("SELECT * FROM outbox WHERE id = ?", (row_id,)).fetchone()
    return {**_sent(row), "content": row["content"], "message_id": row["message_id"]} if row is not None else None


def delete_sent(row_id: str) -> bool:
    """Remove a sent message from the list; one still queued is thereby given up."""
    with _db() as conn:
        return bool(conn.execute("DELETE FROM outbox WHERE id = ?", (row_id,)).rowcount)


def sent_since(since: float) -> int:
    """How many messages this agent queued since *since*: the day's count."""
    with _db() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM outbox WHERE created_at > ?", (int(since),)).fetchone()[0])


# ---- what was refused, by reason: for the technical line and nothing else ----

def count_refusal(reason: str, *, now: float | None = None) -> None:
    try:
        with _db() as conn:
            conn.execute(
                "INSERT INTO refused (reason, count, last_at) VALUES (?, 1, ?) "
                "ON CONFLICT (reason) DO UPDATE SET count = count + 1, last_at = excluded.last_at",
                (reason[:40], int(time.time() if now is None else now)))
    except (OSError, sqlite3.Error):
        pass  # a counter is never worth failing the refusal for


def refusals() -> dict[str, int]:
    with _db() as conn:
        return {row["reason"]: int(row["count"]) for row in conn.execute("SELECT reason, count FROM refused")}
