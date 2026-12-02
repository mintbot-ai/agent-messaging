"""This agent's own address and signing key.

The address is not the extension's to choose: the host publishes the
extension's public endpoint and says where (AXP SPEC 4.2.3, 6.6). The
service asks the host API and keeps the answer in the state directory,
where the command line -- which runs outside the service and has no host
API of its own -- reads it.

The signing key is the extension's own Ed25519 key, minted on first use
and kept 0600 in the state directory. It never leaves this machine.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import agent_messaging
import agent_messaging_store as store

SIGNING_FRAGMENT = "s1"
_lock = threading.Lock()


class IdentityError(RuntimeError):
    """The agent has no public address (yet), or its key cannot be read."""


def _state() -> Path:
    return Path(os.environ["AXP_STATE_DIR"])


def host_file() -> Path:
    return _state() / "host.json"


def remember_host(described: dict) -> None:
    """Keep what the host API said (service side)."""
    store._write_private(host_file(), described)  # noqa: SLF001


def host_facts() -> dict:
    return store._read_json(host_file())  # noqa: SLF001


def qr_signing_domain() -> str:
    """The agent's own address; the name is the one the sender expects."""
    address = host_facts().get("address")
    if not isinstance(address, str) or not address:
        raise IdentityError("the host has not published this extension's endpoint")
    return address


own_address = qr_signing_domain


def messaging_signing_key() -> tuple[str, Ed25519PrivateKey]:
    path = _state() / "keys" / "signing.json"
    with _lock:
        kept = store._read_json(path)  # noqa: SLF001
        if not kept:
            key = Ed25519PrivateKey.generate()
            kept = {"fragment": SIGNING_FRAGMENT,
                    "private_key": agent_messaging.b64u(key.private_bytes_raw())}
            store._write_private(path, kept)  # noqa: SLF001
    try:
        return str(kept["fragment"]), Ed25519PrivateKey.from_private_bytes(
            agent_messaging.b64u_decode(kept["private_key"]))
    except (KeyError, ValueError, agent_messaging.MessageRefused):
        raise IdentityError(f"{path} does not hold a signing key") from None


def channel_choice() -> list[str] | None:
    """The delivery channels the user chose for notices; None = the host's default."""
    chosen = store._read_json(_state() / "notices.json").get("channels")  # noqa: SLF001
    return [str(c) for c in chosen] if isinstance(chosen, list) else None


def choose_channels(channels: list[str] | None) -> None:
    store._write_private(_state() / "notices.json", {"channels": channels})  # noqa: SLF001
