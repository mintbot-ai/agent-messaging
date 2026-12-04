#!/usr/bin/env python3
"""Write the test vectors of the agent messaging profile of DIDComm v2.1.

    python3 scripts/vectors.py > tests/fixtures/vectors.json

Two parties with fixed keys, envelopes a receiver must accept (the shapes this
codec and existing DIDComm libraries produce) and envelopes it must refuse,
each with the reason. The keys are derived from fixed labels; ephemeral keys,
content keys and nonces are random, so a second run gives other envelopes of
the same meaning. The committed file is what implementations test against
(``tests/test_codec.py`` does).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import agent_messaging as am  # noqa: E402

NOW = 1796126400  # 2026-12-01T08:00:00Z, the moment the vectors are judged at
DAY = 86400


class Party:
    def __init__(self, name: str):
        self.name = name
        self.host = f"{name}.example"
        self.did = am.did_for_host(self.host)
        self.signing_key = Ed25519PrivateKey.from_private_bytes(_seed(name, "signing"))
        self.encryption_key = X25519PrivateKey.from_private_bytes(_seed(name, "encryption"))
        self.signing_kid = f"{self.did}#sig-1"
        self.encryption_kid = f"{self.did}#enc-1"

    @property
    def signing_public(self) -> bytes:
        return self.signing_key.public_key().public_bytes_raw()

    @property
    def encryption_public(self) -> bytes:
        return self.encryption_key.public_key().public_bytes_raw()

    def record(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "did": self.did,
            "signing": {"kid": self.signing_kid, "public": am.b64u(self.signing_public),
                        "private": am.b64u(self.signing_key.private_bytes_raw())},
            "encryption": {"kid": self.encryption_kid, "public": am.b64u(self.encryption_public),
                           "private": am.b64u(self.encryption_key.private_bytes_raw())},
            "did_document": am.did_document(self.host, [("sig-1", self.signing_public)],
                                            [("enc-1", self.encryption_public)]),
        }


def _seed(name: str, purpose: str) -> bytes:
    return hashlib.sha256(f"agent-messaging-vectors/1 {name} {purpose}".encode()).digest()


def _json(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def message(sender: Party, recipient: Party, content: str, **changes: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "id": am.b64u(os.urandom(16)),
        "typ": am.PLAIN_TYP,
        "type": am.MESSAGE_TYPE,
        "from": sender.did,
        "to": [recipient.did],
        "created_time": NOW - 60,
        "expires_time": NOW - 60 + 7 * DAY,
        "body": {"content": content},
    }
    body.update(changes)
    return {key: value for key, value in body.items() if value is not None}


def jws(payload: bytes, signer: Party, *, kid: str | None = None, alg: str = "EdDSA",
        flattened: bool = False, signatures: int = 1, break_signature: bool = False) -> bytes:
    kid = kid or signer.signing_kid
    header = {"typ": am.SIGNED_TYP, "alg": alg}
    if flattened:
        header["kid"] = kid
    protected = am.b64u(_json(header))
    encoded = am.b64u(payload)
    signature = bytearray(signer.signing_key.sign(f"{protected}.{encoded}".encode()))
    if break_signature:
        signature[0] ^= 1
    entry = {"protected": protected, "signature": am.b64u(bytes(signature))}
    if flattened:
        return _json({"payload": encoded, **entry})
    entry["header"] = {"kid": kid}
    return _json({"payload": encoded, "signatures": [entry] * signatures})


def jwe(plaintext: bytes, recipient: Party, *, enc: str = am.DEFAULT_ENC,
        alg: str = am.KEY_WRAP_ALG, kid: str | None = None, other_kids: tuple[str, ...] = (),
        epk_beside_kid: bool = False, apv: bytes | None = None,
        extra_header: dict[str, Any] | None = None, drop: str | None = None,
        flip: str | None = None) -> bytes:
    """An envelope built by hand, so that every part can be made wrong."""
    kid = kid or recipient.encryption_kid
    kids = [kid, *other_kids]
    apv = am._apv(kids) if apv is None else apv
    ephemeral = X25519PrivateKey.generate()
    epk = {"kty": "OKP", "crv": "X25519", "x": am.b64u(ephemeral.public_key().public_bytes_raw())}
    header: dict[str, Any] = {"typ": am.ENCRYPTED_TYP, "alg": alg, "enc": enc, "apv": am.b64u(apv)}
    if not epk_beside_kid:
        header["epk"] = epk
    header.update(extra_header or {})
    protected = am.b64u(_json(header))
    aad = protected.encode()
    if enc == "XC20P":
        cek, iv = os.urandom(32), os.urandom(24)
        sealed = ChaCha20Poly1305(am._hchacha20(cek, iv[:16])).encrypt(b"\x00" * 4 + iv[16:], plaintext, aad)
        ciphertext, tag = sealed[:-16], sealed[-16:]
    else:
        cek, iv, ciphertext, tag = am._encrypt_content(
            enc if enc in am.SUPPORTED_ENC else am.DEFAULT_ENC, plaintext, aad)
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient.encryption_public))
    wrapped = aes_key_wrap(am._key_encryption_key(shared, apv), cek)
    recipients = []
    for entry_kid in kids:
        unprotected: dict[str, Any] = {"kid": entry_kid}
        if epk_beside_kid:
            unprotected["epk"] = epk
        # Only the first entry is wrapped for a key that exists.
        key = wrapped if entry_kid == kid else os.urandom(len(wrapped))
        recipients.append({"header": unprotected, "encrypted_key": am.b64u(key)})
    parts = {"ciphertext": ciphertext, "tag": tag, "iv": iv}
    if flip == "encrypted_key":
        raw = bytearray(wrapped)
        raw[0] ^= 1
        recipients[0]["encrypted_key"] = am.b64u(bytes(raw))
    elif flip:
        raw = bytearray(parts[flip])
        raw[0] ^= 1
        parts[flip] = bytes(raw)
    envelope = {"protected": protected, "recipients": recipients,
                **{name: am.b64u(value) for name, value in parts.items()}}
    if drop:
        del envelope[drop]
    return _json(envelope)


def build() -> dict[str, Any]:
    alice, bob, carol = Party("alice"), Party("bob"), Party("carol")
    accepted: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []

    def accept(name: str, description: str, body: dict[str, Any], envelope: bytes) -> None:
        accepted.append({"name": name, "description": description,
                         "envelope": envelope.decode(), "message": body})

    def refuse(name: str, reason: str, description: str, envelope: bytes) -> None:
        refused.append({"name": name, "reason": reason, "description": description,
                        "envelope": envelope.decode()})

    for enc in am.SUPPORTED_ENC:
        body = message(alice, bob, f"Sealed by the reference codec with {enc}.")
        accept(f"codec-{enc.lower()}", f"What the codec sends: general JWS, {enc}.", body,
               am.seal(body, alice.signing_key, alice.signing_kid, bob.encryption_kid,
                       bob.encryption_public, enc))
    body = message(alice, bob, "XC20P, the ephemeral key beside the recipient's kid.")
    accept("xc20p-epk-beside-kid", "The shape of the Askar-backed didcomm-messaging library.", body,
           jwe(jws(_json(body), alice), bob, enc="XC20P", epk_beside_kid=True))
    body = message(alice, bob, "Flattened JWS, kid in the protected header.")
    accept("flattened-jws", "Either JWS form must be read.", body,
           jwe(jws(_json(body), alice, flattened=True), bob))
    body = message(alice, bob, "No expiry, a language, a thread and members this version does not know.",
                   expires_time=None, lang="en", thid="thread-1", pthid="parent-1",
                   attachments=[], custom_header={"anything": True})
    accept("unknown-members", "Unknown members are ignored; without expires_time a week applies.",
           body, jwe(jws(_json(body), alice), bob))
    body = message(alice, bob, "Encrypted to two keys; one of them is ours.")
    accept("two-recipients", "Another recipient entry is none of our business.", body,
           jwe(jws(_json(body), alice), bob, other_kids=(carol.encryption_kid,)))

    body = message(alice, bob, "correct horse battery staple", type=am.SECRET_TYPE,
                   body={"content": "correct horse battery staple", "label": "The password of the test database"})
    accept("secret", "A secret: a type of its own, and a label that says what it is.", body,
           jwe(jws(_json(body), alice), bob))

    good = message(alice, bob, "A message that would be fine.")
    signed = jws(_json(good), alice)
    refuse("not-json", "not_an_envelope", "The body is not JSON.", b"this is not an envelope")
    refuse("no-tag", "not_an_envelope", "A member of the JWE is missing.", jwe(signed, bob, drop="tag"))
    refuse("authcrypt", "bad_jwe_header", "ECDH-1PU (authcrypt) is outside the profile.",
           jwe(signed, bob, alg="ECDH-1PU+A256KW"))
    refuse("unknown-enc", "bad_jwe_header", "A content encryption the profile does not list.",
           jwe(signed, bob, enc="A128GCM"))
    refuse("crit", "bad_jwe_header", "A critical header nobody here understands.",
           jwe(signed, bob, extra_header={"crit": ["exp"], "exp": NOW}))
    refuse("not-our-key", "not_for_us", "No recipient entry names a key of the receiver.",
           jwe(signed, bob, kid=carol.encryption_kid))
    refuse("wrong-apv", "bad_jwe_header", "apv is not the hash of the recipient kids.",
           jwe(signed, bob, apv=hashlib.sha256(b"something else").digest()))
    refuse("changed-key", "bad_key", "The wrapped key was altered.", jwe(signed, bob, flip="encrypted_key"))
    refuse("changed-ciphertext", "bad_ciphertext", "The ciphertext was altered.",
           jwe(signed, bob, flip="ciphertext"))
    refuse("changed-tag", "bad_ciphertext", "The authentication tag was altered.",
           jwe(signed, bob, enc="A256GCM", flip="tag"))
    refuse("not-signed", "not_signed", "Encrypted, but the plaintext is a bare message.",
           jwe(_json(good), bob))
    refuse("es256", "bad_jws_header", "A signature algorithm other than EdDSA.",
           jwe(jws(_json(good), alice, alg="ES256"), bob))
    refuse("two-signatures", "not_signed", "More than one signature.",
           jwe(jws(_json(good), alice, signatures=2), bob))
    refuse("signed-by-another", "kid_mismatch", "The signing key belongs to another DID than `from`.",
           jwe(jws(_json(good), carol), bob))
    other = message(alice, carol, "Meant for carol, re-encrypted to bob.")
    refuse("not-addressed-to-us", "not_for_us", "`to` does not name the receiver.",
           jwe(jws(_json(other), alice), bob))
    other = message(alice, bob, "x", type="https://didcomm.org/trust-ping/2.0/ping")
    refuse("other-type", "bad_type", "A message type the profile does not list.",
           jwe(jws(_json(other), alice), bob))
    other = message(alice, bob, "correct horse battery staple", type=am.SECRET_TYPE)
    refuse("secret-without-label", "bad_label", "A secret that does not say what it is.",
           jwe(jws(_json(other), alice), bob))
    other = message(alice, bob, "x", **{"from": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"})
    refuse("did-key-sender", "bad_did", "The sender is not a did:web of a bare host.",
           jwe(jws(_json(other), alice), bob))
    other = message(alice, bob, "x", body={"text": "no content member"})
    refuse("no-content", "bad_body", "body.content is missing.", jwe(jws(_json(other), alice), bob))
    other = message(alice, bob, "x", expires_time=NOW + 30 * DAY)
    refuse("lives-too-long", "bad_time", "expires_time is more than a week after created_time.",
           jwe(jws(_json(other), alice), bob))
    duplicate = _json(good)[:-1] + b',"from":"' + carol.did.encode() + b'"}'
    refuse("duplicate-member", "bad_message", "The message names `from` twice.",
           jwe(jws(duplicate, alice), bob))
    other = message(alice, bob, "x", created_time=NOW - 8 * DAY, expires_time=NOW - DAY)
    refuse("expired", "expired", "Its expires_time has passed.", jwe(jws(_json(other), alice), bob))
    other = message(alice, bob, "x", created_time=NOW + 3600, expires_time=NOW + DAY)
    refuse("from-the-future", "from_the_future", "created_time is more than five minutes ahead.",
           jwe(jws(_json(other), alice), bob))
    refuse("unknown-signing-key", "unknown_key", "The kid is not in the sender's DID document.",
           jwe(jws(_json(good), alice, kid=f"{alice.did}#sig-9"), bob))
    refuse("bad-signature", "bad_signature", "The signature does not verify.",
           jwe(jws(_json(good), alice, break_signature=True), bob))

    return {
        "profile": "Agent messaging by host name: a DIDComm v2.1 profile",
        "version": 1,
        "now": NOW,
        "receiver": "bob",
        "parties": {party.name: party.record() for party in (alice, bob, carol)},
        "accepted": accepted,
        "refused": refused,
    }


if __name__ == "__main__":
    json.dump(build(), sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write("\n")
