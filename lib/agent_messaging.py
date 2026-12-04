"""Codec of the agent messaging profile of DIDComm v2.1.

One envelope only: ``anoncrypt(sign(plaintext))`` -- a ``basicmessage/2.0``
message in a JWS (EdDSA, Ed25519) inside a JWE (``ECDH-ES+A256KW``, X25519).
The profile is specified in
``plans/2026-12-01-agent-to-agent-secure-messaging/protocol.md``.

Pure functions: no network, no files, no clock. The caller resolves DID
documents, keeps the replay store and decides what a refusal means. Every
refusal is a :class:`MessageRefused` carrying a short reason slug; the slug
is for counters and logs, never for the sender.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import struct
from dataclasses import dataclass
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap,
    aes_key_wrap,
)

MESSAGE_TYPE = "https://didcomm.org/basicmessage/2.0/message"
# A secret (a password, a key): the same message under a type of its own, with
# a label that says what it is. A receiver that does not know the type refuses
# the message; under the plain type it would show the text like any other.
SECRET_TYPE = "https://mintbot.ai/agent-messaging/secret/1.0/message"
MESSAGE_TYPES = (MESSAGE_TYPE, SECRET_TYPE)
PLAIN_TYP = "application/didcomm-plain+json"
SIGNED_TYP = "application/didcomm-signed+json"
ENCRYPTED_TYP = "application/didcomm-encrypted+json"
KEY_WRAP_ALG = "ECDH-ES+A256KW"
DEFAULT_ENC = "A256CBC-HS512"
# What this codec produces, and what it opens. ``XC20P`` is optional in
# DIDComm but is what existing libraries anoncrypt with by default.
SUPPORTED_ENC = ("A256CBC-HS512", "A256GCM")
ACCEPTED_ENC = SUPPORTED_ENC + ("XC20P",)

DID_DOCUMENT_PATH = "/.well-known/did.json"
ENDPOINT_PATH = "/.well-known/didcomm"
ENVELOPE_MEDIA_TYPE = ENCRYPTED_TYP

MAX_DID_DOCUMENT_BYTES = 65536
MAX_ENVELOPE_BYTES = 262144
MAX_CONTENT_BYTES = 65536
MAX_LABEL_CHARS = 120
MAX_LIFETIME_SECONDS = 604800
MAX_CLOCK_SKEW_SECONDS = 300

DID_PREFIX = "did:web:"
_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(rf"(?=.{{1,253}}\Z){_HOST_LABEL}(?:\.{_HOST_LABEL})+\Z")
_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
_FRAGMENT_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")


class MessageRefused(Exception):
    """The envelope or message fails a check of the profile."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ---- addresses ---------------------------------------------------------------

# An address is what follows ``did:web:``: a host name, optionally followed
# by path segments joined with ``:`` (the did:web method's own form). A host
# that publishes this extension under a path of its origin -- an AXP host
# does, SPEC 4.2.3 -- gives the agent such an address.
_SEGMENT = r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?"
_PATH_RE = re.compile(rf"(?:{_SEGMENT})(?::{_SEGMENT}){{0,7}}\Z")


def _is_address(address: Any) -> bool:
    if not isinstance(address, str) or len(address) > 400:
        return False
    host, _, path = address.partition(":")
    return bool(_HOST_RE.match(host)) and (not path or bool(_PATH_RE.match(path))) \
        and not address.endswith(":")


def did_for_host(host: str) -> str:
    """``did:web`` DID of an address; refuses anything else."""
    if not _is_address(host):
        raise MessageRefused("bad_address")
    return DID_PREFIX + host


def host_of_did(did: Any) -> str:
    """The address of a profile DID (no port)."""
    if not isinstance(did, str) or not did.startswith(DID_PREFIX):
        raise MessageRefused("bad_did")
    host = did[len(DID_PREFIX):]
    if not _is_address(host):
        raise MessageRefused("bad_did")
    return host


def hostname_of(address: str) -> str:
    """The host name an address lives on."""
    return address.partition(":")[0]


def _base_url(address: str) -> tuple[str, bool]:
    host, *segments = address.split(":")
    return f"https://{host}" + "".join("/" + segment for segment in segments), bool(segments)


def document_url(address: str) -> str:
    """Where the DID document of *address* is fetched (the did:web rule)."""
    base, nested = _base_url(address)
    return base + ("/did.json" if nested else DID_DOCUMENT_PATH)


def endpoint_url(address: str) -> str:
    """Where an agent at *address* takes sealed messages."""
    base, nested = _base_url(address)
    return base + ("/didcomm" if nested else ENDPOINT_PATH)


def address_of_url(url: Any) -> str:
    """The address of a public base URL (``https://host/a/b`` -> ``host:a:b``)."""
    try:
        parts = urlsplit(url if isinstance(url, str) else "")
    except ValueError:
        raise MessageRefused("bad_address") from None
    if parts.scheme != "https" or parts.port or parts.username or parts.query or parts.fragment:
        raise MessageRefused("bad_address")
    address = ":".join([parts.hostname or "", *[s for s in parts.path.split("/") if s]])
    if not _is_address(address):
        raise MessageRefused("bad_address")
    return address


def did_of_kid(kid: Any) -> str:
    """The DID a key id (``<did>#<fragment>``) belongs to."""
    if not isinstance(kid, str) or kid.count("#") != 1:
        raise MessageRefused("bad_kid")
    did, fragment = kid.split("#")
    if not _FRAGMENT_RE.match(fragment):
        raise MessageRefused("bad_kid")
    host_of_did(did)
    return did


# ---- encoding ----------------------------------------------------------------

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: Any, reason: str = "bad_base64") -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise MessageRefused(reason)
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise MessageRefused(reason) from None


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate member")
        result[key] = value
    return result


def _load_object(data: bytes | str, reason: str) -> dict[str, Any]:
    try:
        value = json.loads(data, object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError):
        raise MessageRefused(reason) from None
    if not isinstance(value, dict):
        raise MessageRefused(reason)
    return value


def _dump(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def key_fingerprint(raw_public_key: bytes) -> str:
    """What two people read to each other to compare a key."""
    return hashlib.sha256(raw_public_key).hexdigest()


# ---- the message ---------------------------------------------------------------

def build_message(*, sender: str, recipient: str, content: str, created_time: int,
                  message_id: str | None = None, lifetime: int = MAX_LIFETIME_SECONDS,
                  thread_id: str | None = None, lang: str | None = None,
                  secret_label: str | None = None) -> dict[str, Any]:
    """A ``basicmessage/2.0`` message between two profile DIDs; with
    *secret_label*, a secret that label says what is."""
    message: dict[str, Any] = {
        "id": message_id or b64u(os.urandom(16)),
        "typ": PLAIN_TYP,
        "type": MESSAGE_TYPE if secret_label is None else SECRET_TYPE,
        "from": sender,
        "to": [recipient],
        "created_time": created_time,
        "expires_time": created_time + lifetime,
        "body": {"content": content},
    }
    if secret_label is not None:
        message["body"]["label"] = secret_label
    if thread_id is not None:
        message["thid"] = thread_id
    if lang is not None:
        message["lang"] = lang
    validate_message(message)
    return message


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_label(label: Any) -> bool:
    """One line that says what a secret is: people are shown it in the secret's place."""
    return (isinstance(label, str) and 1 <= len(label) <= MAX_LABEL_CHARS
            and label == label.strip() and label.isprintable())


def secret_label(message: Mapping[str, Any]) -> str | None:
    """What its sender called the secret a valid *message* carries; None for
    an ordinary message."""
    return message["body"]["label"] if message.get("type") == SECRET_TYPE else None


def validate_message(message: Mapping[str, Any]) -> None:
    """Section 4 of the profile; unknown members are ignored, as DIDComm asks."""
    if not isinstance(message.get("id"), str) or not _ID_RE.match(message["id"]):
        raise MessageRefused("bad_id")
    if message.get("typ", PLAIN_TYP) not in (PLAIN_TYP, PLAIN_TYP.split("/", 1)[1]):
        raise MessageRefused("bad_typ")
    if message.get("type") not in MESSAGE_TYPES:
        raise MessageRefused("bad_type")
    host_of_did(message.get("from"))
    recipients = message.get("to")
    if (not isinstance(recipients, list) or not 1 <= len(recipients) <= 16
            or not all(isinstance(item, str) for item in recipients)):
        raise MessageRefused("bad_to")
    created = message.get("created_time")
    if not _is_int(created) or created < 0:
        raise MessageRefused("bad_time")
    expires = message.get("expires_time")
    if expires is not None and (not _is_int(expires) or expires <= created
                                or expires > created + MAX_LIFETIME_SECONDS):
        raise MessageRefused("bad_time")
    body = message.get("body")
    content = body.get("content") if isinstance(body, dict) else None
    if not isinstance(content, str) or not content:
        raise MessageRefused("bad_body")
    if len(content.encode("utf-8", "surrogatepass")) > MAX_CONTENT_BYTES:
        raise MessageRefused("bad_body")
    if message["type"] == SECRET_TYPE and not _is_label(body.get("label")):
        raise MessageRefused("bad_label")
    for optional in ("thid", "lang"):
        value = message.get(optional)
        if value is not None and (not isinstance(value, str) or not 1 <= len(value) <= 128):
            raise MessageRefused("bad_" + optional)


def expiry_of(message: Mapping[str, Any]) -> int:
    """When the message stops being acceptable (and its id may be forgotten)."""
    expires = message.get("expires_time")
    return expires if expires is not None else message["created_time"] + MAX_LIFETIME_SECONDS


def check_times(message: Mapping[str, Any], now: int) -> None:
    if message["created_time"] > now + MAX_CLOCK_SKEW_SECONDS:
        raise MessageRefused("from_the_future")
    if now >= expiry_of(message):
        raise MessageRefused("expired")


# ---- signing -------------------------------------------------------------------

def sign(message: Mapping[str, Any], signing_key: Ed25519PrivateKey, kid: str) -> dict[str, Any]:
    """JWS over the message, in the shape of DIDComm's own test vectors: the
    general JSON serialization with the key id in the unprotected header.
    Existing DIDComm libraries read the signer from exactly that place."""
    protected = b64u(_dump({"typ": SIGNED_TYP, "alg": "EdDSA"}))
    payload = b64u(_dump(message))
    signature = signing_key.sign(f"{protected}.{payload}".encode("ascii"))
    return {"payload": payload,
            "signatures": [{"protected": protected, "signature": b64u(signature),
                            "header": {"kid": kid}}]}


@dataclass(frozen=True)
class OpenedMessage:
    """A decrypted, well-formed message whose signature is not yet verified."""

    message: dict[str, Any]
    sender: str          # the DID in ``from``
    signer_kid: str      # the key the JWS names; a key of ``sender``
    recipient_kid: str   # the receiver's own key the JWE was opened with
    enc: str
    _signing_input: bytes
    _signature: bytes

    def verify(self, raw_public_key: bytes) -> None:
        """Check the signature with the sender's published Ed25519 key."""
        try:
            Ed25519PublicKey.from_public_bytes(raw_public_key).verify(
                self._signature, self._signing_input)
        except (InvalidSignature, ValueError):
            raise MessageRefused("bad_signature") from None


def _parse_signed(plaintext: bytes) -> tuple[dict[str, Any], str, bytes, bytes]:
    jws = _load_object(plaintext, "not_signed")
    if "signatures" in jws:
        entries = jws["signatures"]
        if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
            raise MessageRefused("not_signed")
        entry = entries[0]
    else:
        entry = jws
    if not isinstance(jws.get("payload"), str) or not isinstance(entry.get("protected"), str):
        raise MessageRefused("not_signed")
    header = _load_object(b64u_decode(entry["protected"]), "bad_jws_header")
    if header.get("alg") != "EdDSA" or "crit" in header:
        raise MessageRefused("bad_jws_header")
    if header.get("typ", SIGNED_TYP) not in (SIGNED_TYP, SIGNED_TYP.split("/", 1)[1], "JWM"):
        raise MessageRefused("bad_jws_header")
    # DIDComm's own vectors carry the kid in the unprotected header.
    unprotected = entry.get("header") if isinstance(entry.get("header"), dict) else {}
    kid = header.get("kid", unprotected.get("kid"))
    did_of_kid(kid)
    signature = b64u_decode(entry.get("signature"), "bad_signature")
    if len(signature) != 64:
        raise MessageRefused("bad_signature")
    message = _load_object(b64u_decode(jws["payload"]), "bad_message")
    signing_input = f"{entry['protected']}.{jws['payload']}".encode("ascii")
    return message, kid, signing_input, signature


# ---- encryption ----------------------------------------------------------------

def _length_prefixed(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _key_encryption_key(shared_secret: bytes, apv: bytes) -> bytes:
    """Concat KDF of RFC 7518 section 4.6, one SHA-256 round, 256 bits."""
    if not any(shared_secret):
        raise MessageRefused("weak_key_agreement")
    other_info = (_length_prefixed(KEY_WRAP_ALG.encode("ascii")) + _length_prefixed(b"")
                  + _length_prefixed(apv) + struct.pack(">I", 256))
    return hashlib.sha256(b"\x00\x00\x00\x01" + shared_secret + other_info).digest()


def _apv(recipient_kids: list[str]) -> bytes:
    return hashlib.sha256(".".join(sorted(recipient_kids)).encode("utf-8")).digest()


def _cbc_hmac_tag(mac_key: bytes, aad: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    data = aad + iv + ciphertext + struct.pack(">Q", len(aad) * 8)
    return hmac.new(mac_key, data, hashlib.sha512).digest()[:32]


def _encrypt_content(enc: str, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Returns (content key, iv, ciphertext, tag)."""
    if enc == "A256GCM":
        cek, iv = os.urandom(32), os.urandom(12)
        sealed = AESGCM(cek).encrypt(iv, plaintext, aad)
        return cek, iv, sealed[:-16], sealed[-16:]
    if enc == "A256CBC-HS512":
        cek, iv = os.urandom(64), os.urandom(16)
        padder = padding.PKCS7(128).padder()
        encryptor = Cipher(algorithms.AES(cek[32:]), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(padder.update(plaintext) + padder.finalize()) + encryptor.finalize()
        return cek, iv, ciphertext, _cbc_hmac_tag(cek[:32], aad, iv, ciphertext)
    raise ValueError(f"unsupported enc {enc!r}")


def _rotl32(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def _hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """The subkey step of XChaCha20 (draft-irtf-cfrg-xchacha, section 2.2).

    `cryptography` offers ChaCha20-Poly1305 but not the extended-nonce
    variant DIDComm names ``XC20P``; this one block turns the first into the
    second. It runs once per received message."""
    state = list(struct.unpack("<16I", b"expand 32-byte k" + key + nonce16))

    def quarter(a: int, b: int, c: int, d: int) -> None:
        state[a] = (state[a] + state[b]) & 0xFFFFFFFF
        state[d] = _rotl32(state[d] ^ state[a], 16)
        state[c] = (state[c] + state[d]) & 0xFFFFFFFF
        state[b] = _rotl32(state[b] ^ state[c], 12)
        state[a] = (state[a] + state[b]) & 0xFFFFFFFF
        state[d] = _rotl32(state[d] ^ state[a], 8)
        state[c] = (state[c] + state[d]) & 0xFFFFFFFF
        state[b] = _rotl32(state[b] ^ state[c], 7)

    for _ in range(10):
        quarter(0, 4, 8, 12)
        quarter(1, 5, 9, 13)
        quarter(2, 6, 10, 14)
        quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15)
        quarter(1, 6, 11, 12)
        quarter(2, 7, 8, 13)
        quarter(3, 4, 9, 14)
    return struct.pack("<8I", *state[0:4], *state[12:16])


def _decrypt_content(enc: str, cek: bytes, iv: bytes, ciphertext: bytes, tag: bytes,
                     aad: bytes) -> bytes:
    try:
        if enc == "A256GCM":
            if len(cek) != 32 or len(iv) != 12 or len(tag) != 16:
                raise MessageRefused("bad_ciphertext")
            return AESGCM(cek).decrypt(iv, ciphertext + tag, aad)
        if enc == "XC20P":
            if len(cek) != 32 or len(iv) != 24 or len(tag) != 16:
                raise MessageRefused("bad_ciphertext")
            subkey = _hchacha20(cek, iv[:16])
            return ChaCha20Poly1305(subkey).decrypt(b"\x00" * 4 + iv[16:], ciphertext + tag, aad)
        if len(cek) != 64 or len(iv) != 16 or not ciphertext or len(ciphertext) % 16:
            raise MessageRefused("bad_ciphertext")
        if not hmac.compare_digest(_cbc_hmac_tag(cek[:32], aad, iv, ciphertext), tag):
            raise MessageRefused("bad_ciphertext")
        decryptor = Cipher(algorithms.AES(cek[32:]), modes.CBC(iv)).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(decryptor.update(ciphertext) + decryptor.finalize()) + unpadder.finalize()
    except (InvalidTag, ValueError):
        raise MessageRefused("bad_ciphertext") from None


def encrypt(plaintext: bytes, recipient_kid: str, recipient_public_key: bytes,
            enc: str = DEFAULT_ENC) -> dict[str, Any]:
    """JWE in the general JSON serialization, to one X25519 recipient key."""
    ephemeral = X25519PrivateKey.generate()
    apv = _apv([recipient_kid])
    protected = b64u(_dump({
        "typ": ENCRYPTED_TYP,
        "alg": KEY_WRAP_ALG,
        "enc": enc,
        "apv": b64u(apv),
        "epk": {"kty": "OKP", "crv": "X25519",
                "x": b64u(ephemeral.public_key().public_bytes_raw())},
    }))
    aad = protected.encode("ascii")
    cek, iv, ciphertext, tag = _encrypt_content(enc, plaintext, aad)
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient_public_key))
    wrapped = aes_key_wrap(_key_encryption_key(shared, apv), cek)
    return {
        "protected": protected,
        "recipients": [{"header": {"kid": recipient_kid}, "encrypted_key": b64u(wrapped)}],
        "iv": b64u(iv),
        "ciphertext": b64u(ciphertext),
        "tag": b64u(tag),
    }


def _decrypt(envelope: bytes, own_keys: Mapping[str, X25519PrivateKey]) -> tuple[bytes, str, str]:
    if len(envelope) > MAX_ENVELOPE_BYTES:
        raise MessageRefused("too_large")
    jwe = _load_object(envelope, "not_an_envelope")
    for member in ("protected", "iv", "ciphertext", "tag"):
        if not isinstance(jwe.get(member), str):
            raise MessageRefused("not_an_envelope")
    recipients = jwe.get("recipients")
    if not isinstance(recipients, list) or not 1 <= len(recipients) <= 16 or "aad" in jwe:
        raise MessageRefused("not_an_envelope")

    header = _load_object(b64u_decode(jwe["protected"]), "bad_jwe_header")
    if (header.get("alg") != KEY_WRAP_ALG or header.get("enc") not in ACCEPTED_ENC
            or "crit" in header or "zip" in header):
        raise MessageRefused("bad_jwe_header")
    if header.get("typ", ENCRYPTED_TYP) not in (ENCRYPTED_TYP, ENCRYPTED_TYP.split("/", 1)[1]):
        raise MessageRefused("bad_jwe_header")

    entries: dict[str, dict[str, Any]] = {}
    for entry in recipients:
        unprotected = entry.get("header") if isinstance(entry, dict) else None
        kid = unprotected.get("kid") if isinstance(unprotected, dict) else None
        if not isinstance(kid, str) or kid in entries:
            raise MessageRefused("not_an_envelope")
        entries[kid] = entry
    own_kid = next((kid for kid in entries if kid in own_keys), None)
    if own_kid is None:
        raise MessageRefused("not_for_us")
    apv = b64u_decode(header.get("apv"), "bad_jwe_header")
    if not hmac.compare_digest(apv, _apv(list(entries))):
        raise MessageRefused("bad_jwe_header")

    # DIDComm asks for the ephemeral key in the protected header; one
    # widespread library puts it beside each recipient's kid instead. Either
    # place is safe: a changed key only makes the unwrap below fail.
    epk = header.get("epk", entries[own_kid]["header"].get("epk"))
    if not isinstance(epk, dict) or epk.get("kty") != "OKP" or epk.get("crv") != "X25519":
        raise MessageRefused("bad_jwe_header")
    ephemeral = b64u_decode(epk.get("x"), "bad_jwe_header")
    if len(ephemeral) != 32:
        raise MessageRefused("bad_jwe_header")

    shared = own_keys[own_kid].exchange(X25519PublicKey.from_public_bytes(ephemeral))
    try:
        cek = aes_key_unwrap(_key_encryption_key(shared, apv),
                             b64u_decode(entries[own_kid].get("encrypted_key"), "bad_key"))
    except (InvalidUnwrap, ValueError):
        raise MessageRefused("bad_key") from None
    plaintext = _decrypt_content(
        header["enc"], cek, b64u_decode(jwe["iv"]), b64u_decode(jwe["ciphertext"]),
        b64u_decode(jwe["tag"]), jwe["protected"].encode("ascii"))
    return plaintext, own_kid, header["enc"]


# ---- DID documents -------------------------------------------------------------

_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_MULTICODEC = {"Ed25519": b"\xed\x01", "X25519": b"\xec\x01"}


def did_document(host: str, signing_keys: Sequence[tuple[str, bytes]],
                 encryption_keys: Sequence[tuple[str, bytes]]) -> dict[str, Any]:
    """The document an agent publishes at ``/.well-known/did.json``.

    Keys are ``(fragment, raw public key)`` pairs, the one in use first."""
    did = did_for_host(host)

    def method(fragment: str, curve: str, raw: bytes) -> dict[str, Any]:
        return {"id": f"{did}#{fragment}", "type": "JsonWebKey2020", "controller": did,
                "publicKeyJwk": {"kty": "OKP", "crv": curve, "x": b64u(raw)}}

    signing = [method(fragment, "Ed25519", raw) for fragment, raw in signing_keys]
    encryption = [method(fragment, "X25519", raw) for fragment, raw in encryption_keys]
    return {
        "@context": ["https://www.w3.org/ns/did/v1",
                     "https://w3id.org/security/suites/jws-2020/v1"],
        "id": did,
        "verificationMethod": signing + encryption,
        "authentication": [entry["id"] for entry in signing],
        "assertionMethod": [entry["id"] for entry in signing],
        "keyAgreement": [entry["id"] for entry in encryption],
        "service": [{
            "id": f"{did}#didcomm",
            "type": "DIDCommMessaging",
            "serviceEndpoint": {"uri": endpoint_url(host), "accept": ["didcomm/v2"]},
        }],
    }


@dataclass(frozen=True)
class PeerDocument:
    """What a peer's DID document says, reduced to what the profile uses."""

    did: str
    signing_keys: dict[str, bytes]                    # kid -> raw Ed25519 key
    encryption_keys: tuple[tuple[str, bytes], ...]    # (kid, raw X25519 key), in order
    endpoint: str | None                              # where its messages are POSTed


def _base58_decode(text: str) -> bytes:
    number = 0
    for char in text:
        number = number * 58 + _BASE58.index(char)
    body = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(text) - len(text.lstrip("1"))) + body


def _raw_key(method: Mapping[str, Any], curve: str) -> bytes | None:
    """The 32 raw bytes of a verification method's *curve* key, or ``None``
    for a method of another type, key type or curve (which a reader ignores)."""
    jwk = method.get("publicKeyJwk")
    multibase = method.get("publicKeyMultibase")
    try:
        if isinstance(jwk, dict):
            if jwk.get("kty") != "OKP" or jwk.get("crv") != curve:
                return None
            raw = b64u_decode(jwk.get("x"))
        elif isinstance(multibase, str) and multibase.startswith("z") and len(multibase) <= 64:
            decoded = _base58_decode(multibase[1:])
            if decoded[:2] != _MULTICODEC[curve]:
                return None
            raw = decoded[2:]
        else:
            return None
    except (MessageRefused, ValueError):
        return None
    return raw if len(raw) == 32 else None


def _endpoint_of(document: Mapping[str, Any], host: str) -> str | None:
    services = document.get("service")
    for service in services if isinstance(services, list) else []:
        if not isinstance(service, dict) or service.get("type") != "DIDCommMessaging":
            continue
        # DIDComm v2.1 nests the address ({"uri": ...}, or a list of those);
        # documents written for v2.0 give it as a bare string.
        endpoint = service.get("serviceEndpoint")
        if isinstance(endpoint, list):
            endpoint = endpoint[0] if endpoint else None
        routing = endpoint.get("routingKeys") if isinstance(endpoint, dict) else service.get("routingKeys")
        uri = endpoint.get("uri") if isinstance(endpoint, dict) else endpoint
        if routing or not isinstance(uri, str) or len(uri) > 512:
            continue
        try:
            parts = urlsplit(uri)
        except ValueError:
            continue
        if (parts.scheme == "https" and parts.netloc == host and parts.path.startswith("/")
                and not parts.query and not parts.fragment):
            return uri
    return None


def read_did_document(data: bytes, did: str) -> PeerDocument:
    """Parse the document fetched for *did* (section 3 of the profile)."""
    host = host_of_did(did)
    if len(data) > MAX_DID_DOCUMENT_BYTES:
        raise MessageRefused("bad_did_document")
    document = _load_object(data, "bad_did_document")
    if document.get("id") != did:
        raise MessageRefused("bad_did_document")

    methods: dict[str, Mapping[str, Any]] = {}

    def remember(method: Any) -> str | None:
        if not isinstance(method, dict) or not isinstance(method.get("id"), str):
            return None
        kid = method["id"] if not method["id"].startswith("#") else did + method["id"]
        try:
            if did_of_kid(kid) != did:
                return None
        except MessageRefused:
            return None
        methods.setdefault(kid, method)
        return kid

    listed = document.get("verificationMethod")
    for method in listed if isinstance(listed, list) else []:
        remember(method)

    def relationship(name: str, curve: str) -> list[tuple[str, bytes]]:
        keys: list[tuple[str, bytes]] = []
        entries = document.get(name)
        for entry in entries if isinstance(entries, list) else []:
            if isinstance(entry, str):
                kid = entry if not entry.startswith("#") else did + entry
            else:
                kid = remember(entry)   # a method embedded in the relationship
            if kid is None or kid not in methods:
                continue
            raw = _raw_key(methods[kid], curve)
            if raw is not None and kid not in dict(keys):
                keys.append((kid, raw))
        return keys[:8]

    return PeerDocument(
        did=did,
        signing_keys=dict(relationship("authentication", "Ed25519")),
        encryption_keys=tuple(relationship("keyAgreement", "X25519")),
        endpoint=_endpoint_of(document, hostname_of(host)),
    )


# ---- the two operations --------------------------------------------------------

def seal(message: Mapping[str, Any], signing_key: Ed25519PrivateKey, signer_kid: str,
         recipient_kid: str, recipient_public_key: bytes, enc: str = DEFAULT_ENC) -> bytes:
    """``anoncrypt(sign(message))``: the bytes that are POSTed."""
    validate_message(message)
    if did_of_kid(signer_kid) != message["from"] or did_of_kid(recipient_kid) not in message["to"]:
        raise MessageRefused("kid_mismatch")
    signed = _dump(sign(message, signing_key, signer_kid))
    return _dump(encrypt(signed, recipient_kid, recipient_public_key, enc))


def open_envelope(envelope: bytes, own_keys: Mapping[str, X25519PrivateKey]) -> OpenedMessage:
    """Checks 1 to 7 of the profile. Times, the block list, the sender's DID
    document, the signature (:meth:`OpenedMessage.verify`) and replay are the
    caller's, in that order."""
    plaintext, recipient_kid, enc = _decrypt(envelope, own_keys)
    message, signer_kid, signing_input, signature = _parse_signed(plaintext)
    validate_message(message)
    if did_of_kid(signer_kid) != message["from"]:
        raise MessageRefused("kid_mismatch")
    if did_of_kid(recipient_kid) not in message["to"]:
        raise MessageRefused("not_for_us")
    return OpenedMessage(message=message, sender=message["from"], signer_kid=signer_kid,
                         recipient_kid=recipient_kid, enc=enc,
                         _signing_input=signing_input, _signature=signature)
