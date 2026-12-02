"""Other agents' DID documents: fetched over HTTPS, kept for an hour.

The address a document is fetched for comes out of a decrypted message, so
the fetch is server-side request forgery surface (the profile's section 9):
HTTPS only, the host resolved once and pinned to a public address
(mintbot_ssrf), no redirects, five seconds, 64 KiB.
"""
from __future__ import annotations

import threading
import time
from typing import Callable

import agent_messaging

FETCH_TIMEOUT_S = 5.0
# A receiver fetches the sender's own DID document before it answers.
DELIVER_TIMEOUT_S = 30.0
CACHE_S = 3600
# A key id the cached document does not list asks for one more fetch (the peer
# may have rotated), but no more often than this per peer.
REFETCH_S = 300
CACHE_MAX = 1000


class PeerUnavailable(Exception):
    """The peer's DID document could not be fetched now; a later try may do."""


class PeerNotFound(PeerUnavailable):
    """The host answered that it has no DID document: no agent that takes
    such messages lives there, or its users have the feature switched off."""


_lock = threading.Lock()
_cache: dict[str, tuple[agent_messaging.PeerDocument, float]] = {}


def _fetch(host: str) -> bytes:
    import httpx

    import mintbot_ssrf

    url = agent_messaging.document_url(host)
    try:
        pinned, host_header, extensions = mintbot_ssrf.pin_url(url)
        headers = {"Accept": "application/did+json, application/json"}
        if host_header:
            headers["Host"] = host_header
        with httpx.Client(timeout=FETCH_TIMEOUT_S, follow_redirects=False) as client:
            with client.stream("GET", pinned, headers=headers, extensions=extensions) as response:
                if response.status_code == 404:
                    raise PeerNotFound(f"{host} publishes no DID document")
                if response.status_code != 200:
                    raise PeerUnavailable(f"{host} answered {response.status_code}")
                body = b""
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) > agent_messaging.MAX_DID_DOCUMENT_BYTES:
                        raise agent_messaging.MessageRefused("bad_did_document")
                return body
    except mintbot_ssrf.SSRFBlockedError as exc:
        raise PeerUnavailable(str(exc)) from None
    except httpx.HTTPError as exc:
        raise PeerUnavailable(f"{host}: {type(exc).__name__}") from None


def deliver(endpoint: str, envelope: bytes) -> int:
    """POST one sealed message to a peer's endpoint and return the status it
    answered with. The endpoint is on the peer's own host (the reader of its
    DID document saw to that) and is resolved and pinned like the document's
    address. :class:`PeerUnavailable` when no answer came."""
    import httpx

    import mintbot_ssrf

    try:
        pinned, host_header, extensions = mintbot_ssrf.pin_url(endpoint)
        headers = {"Content-Type": agent_messaging.ENVELOPE_MEDIA_TYPE}
        if host_header:
            headers["Host"] = host_header
        with httpx.Client(timeout=DELIVER_TIMEOUT_S, follow_redirects=False) as client:
            return client.post(pinned, content=envelope, headers=headers, extensions=extensions).status_code
    except mintbot_ssrf.SSRFBlockedError as exc:
        raise PeerUnavailable(str(exc)) from None
    except httpx.HTTPError as exc:
        raise PeerUnavailable(f"{type(exc).__name__}") from None


def resolve(did: str, *, expect_kid: str | None = None, now: float | None = None,
            fetch: Callable[[str], bytes] | None = None) -> agent_messaging.PeerDocument:
    """The document of *did*, from the cache while it is fresh. With
    ``expect_kid``, a cached document that lacks that signing key is fetched
    again once it is older than :data:`REFETCH_S`.

    :class:`PeerUnavailable` when it cannot be fetched,
    ``agent_messaging.MessageRefused`` when what came is not a document for
    that DID."""
    stamp = time.time() if now is None else now
    host = agent_messaging.host_of_did(did)
    with _lock:
        cached = _cache.get(did)
    if cached is not None:
        document, fetched_at = cached
        age = stamp - fetched_at
        known = expect_kid is None or expect_kid in document.signing_keys
        if (known and age < CACHE_S) or (not known and age < REFETCH_S):
            return document
    document = agent_messaging.read_did_document((fetch or _fetch)(host), did)
    with _lock:
        if len(_cache) >= CACHE_MAX:
            _cache.clear()
        _cache[did] = (document, stamp)
    return document


def forget() -> None:
    """Drop every cached document (the test suite's reset)."""
    with _lock:
        _cache.clear()
