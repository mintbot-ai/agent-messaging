"""The codec of the agent messaging profile of DIDComm v2.1 (agent_messaging.py).

Three sources of truth: DIDComm's own test vector (the key agreement and key
wrap are the standard's, not ours), the profile's published vectors (what a
receiver accepts and what it refuses, each with its reason), and round trips.
"""
import json
import re
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lib"))

import agent_messaging as am  # noqa: E402

VECTORS = json.loads(
    (HERE / "fixtures/vectors.json").read_text(encoding="utf-8"))
DIDCOMM = json.loads(
    (HERE / "fixtures/didcomm_v2_1_x25519_anoncrypt.json").read_text(encoding="utf-8"))
NOW = VECTORS["now"]


def _x25519(encoded):
    return X25519PrivateKey.from_private_bytes(am.b64u_decode(encoded))


def _receive(envelope: bytes, now: int = NOW):
    """The receiver of the vectors: the codec's checks, then the caller's, in
    the order the profile gives them."""
    receiver = VECTORS["parties"][VECTORS["receiver"]]
    own_keys = {receiver["encryption"]["kid"]: _x25519(receiver["encryption"]["private"])}
    opened = am.open_envelope(envelope, own_keys)
    am.check_times(opened.message, now)
    documents = {party["did"]: json.dumps(party["did_document"]).encode()
                 for party in VECTORS["parties"].values()}
    peer = am.read_did_document(documents[opened.sender], opened.sender)
    if opened.signer_kid not in peer.signing_keys:
        raise am.MessageRefused("unknown_key")
    opened.verify(peer.signing_keys[opened.signer_kid])
    return opened


# ---- DIDComm's own vector --------------------------------------------------------

@pytest.mark.parametrize("kid", sorted(DIDCOMM["recipient_secrets"]))
def test_didcomm_appendix_c_envelope_opens_with_each_recipient_key(kid):
    """ECDH-ES+A256KW over X25519 with XC20P content encryption, three
    recipients: the key derivation, the key wrap and XChaCha20 are the
    standard's, bit for bit."""
    own_keys = {kid: _x25519(DIDCOMM["recipient_secrets"][kid])}
    plaintext, opened_with, enc = am._decrypt(json.dumps(DIDCOMM["envelope"]).encode(), own_keys)
    assert (opened_with, enc) == (kid, "XC20P")
    message = json.loads(plaintext)
    # The specification prints the plaintext's `type` with https and encrypted
    # it with http; every other member is the same.
    expected = {name: value for name, value in DIDCOMM["plaintext"].items() if name != "type"}
    assert {name: message[name] for name in expected} == expected
    assert message["type"].endswith("://example.com/protocols/lets_do_lunch/1.0/proposal")


def test_hchacha20_matches_the_xchacha_draft_vector():
    # draft-irtf-cfrg-xchacha-03, section 2.2.1
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a0000000031415927")
    assert am._hchacha20(key, nonce).hex() == (
        "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")


# ---- the profile's vectors -------------------------------------------------------

@pytest.mark.parametrize("vector", VECTORS["accepted"], ids=lambda v: v["name"])
def test_accepted_vector_opens_and_verifies(vector):
    opened = _receive(vector["envelope"].encode())
    assert opened.message == vector["message"]
    assert opened.sender == VECTORS["parties"]["alice"]["did"]


@pytest.mark.parametrize("vector", VECTORS["refused"], ids=lambda v: v["name"])
def test_refused_vector_is_refused_for_its_reason(vector):
    with pytest.raises(am.MessageRefused) as refusal:
        _receive(vector["envelope"].encode())
    assert refusal.value.reason == vector["reason"]


def test_the_vectors_cover_every_reason_the_codec_gives():
    """A reason slug added to the codec needs a vector an implementer can run."""
    source = (HERE.parent / "lib/agent_messaging.py").read_text(encoding="utf-8")
    given = set(re.findall(r'MessageRefused\("([a-z_]+)"\)', source))
    covered = {vector["reason"] for vector in VECTORS["refused"]}
    # Reasons the vectors leave to the unit tests here: the sender's own
    # input, a peer's DID document, a size limit, a degenerate key agreement
    # and malformed members of an otherwise sound message.
    left_to_unit_tests = {"bad_address", "bad_did_document", "too_large", "weak_key_agreement",
                          "bad_base64", "bad_kid", "bad_id", "bad_typ", "bad_to"}
    assert given - covered - left_to_unit_tests == set()


@pytest.mark.parametrize("change, reason", [
    ({"id": "has space"}, "bad_id"),
    ({"id": 7}, "bad_id"),
    ({"typ": "application/json"}, "bad_typ"),
    ({"to": "did:web:bob.example"}, "bad_to"),
    ({"to": []}, "bad_to"),
    ({"created_time": "1796126400"}, "bad_time"),
    ({"created_time": True}, "bad_time"),
    ({"body": "text"}, "bad_body"),
    ({"thid": ""}, "bad_thid"),
    ({"lang": 5}, "bad_lang"),
    ({"type": am.SECRET_TYPE}, "bad_label"),
])
def test_a_malformed_member_makes_the_message_invalid(change, reason):
    message = dict(VECTORS["accepted"][0]["message"], **change)
    with pytest.raises(am.MessageRefused) as refusal:
        am.validate_message(message)
    assert refusal.value.reason == reason


# ---- round trips -----------------------------------------------------------------

@pytest.fixture
def pair():
    class Side:
        def __init__(self, host):
            self.host, self.did = host, am.did_for_host(host)
            self.signing_key = Ed25519PrivateKey.generate()
            self.encryption_key = X25519PrivateKey.generate()
            self.signing_kid, self.encryption_kid = self.did + "#a1-2", self.did + "#a1-e1"
            self.signing_public = self.signing_key.public_key().public_bytes_raw()
            self.encryption_public = self.encryption_key.public_key().public_bytes_raw()
    return Side("agent1091.mintbot.test"), Side("agent1118.mintbot.test")


@pytest.mark.parametrize("enc", am.SUPPORTED_ENC)
def test_seal_then_open(pair, enc):
    alice, bob = pair
    message = am.build_message(sender=alice.did, recipient=bob.did, content="tere, ülejäänud 🌿",
                               created_time=NOW, thread_id="abc")
    sealed = am.seal(message, alice.signing_key, alice.signing_kid, bob.encryption_kid,
                     bob.encryption_public, enc)
    assert alice.did.encode() not in sealed, "the envelope must not name the sender"
    opened = am.open_envelope(sealed, {bob.encryption_kid: bob.encryption_key})
    opened.verify(alice.signing_public)
    assert opened.message == message and opened.enc == enc
    assert (opened.sender, opened.signer_kid, opened.recipient_kid) == (
        alice.did, alice.signing_kid, bob.encryption_kid)
    assert am.expiry_of(opened.message) == NOW + am.MAX_LIFETIME_SECONDS


def test_a_replaced_encryption_key_still_opens(pair):
    alice, bob = pair
    message = am.build_message(sender=alice.did, recipient=bob.did, content="x", created_time=NOW)
    sealed = am.seal(message, alice.signing_key, alice.signing_kid, bob.encryption_kid,
                     bob.encryption_public)
    keys = {bob.did + "#a1-e2": X25519PrivateKey.generate(), bob.encryption_kid: bob.encryption_key}
    assert am.open_envelope(sealed, keys).recipient_kid == bob.encryption_kid


def test_verification_with_another_key_is_refused(pair):
    alice, bob = pair
    message = am.build_message(sender=alice.did, recipient=bob.did, content="x", created_time=NOW)
    sealed = am.seal(message, alice.signing_key, alice.signing_kid, bob.encryption_kid,
                     bob.encryption_public)
    opened = am.open_envelope(sealed, {bob.encryption_kid: bob.encryption_key})
    with pytest.raises(am.MessageRefused, match="bad_signature"):
        opened.verify(bob.signing_public)


def test_seal_refuses_keys_that_do_not_belong_to_the_message(pair):
    alice, bob = pair
    message = am.build_message(sender=alice.did, recipient=bob.did, content="x", created_time=NOW)
    with pytest.raises(am.MessageRefused, match="kid_mismatch"):
        am.seal(message, alice.signing_key, bob.signing_kid, bob.encryption_kid, bob.encryption_public)
    with pytest.raises(am.MessageRefused, match="kid_mismatch"):
        am.seal(message, alice.signing_key, alice.signing_kid, alice.encryption_kid, bob.encryption_public)


def test_an_oversized_envelope_is_refused_before_it_is_parsed(pair):
    _, bob = pair
    with pytest.raises(am.MessageRefused, match="too_large"):
        am.open_envelope(b"{" + b" " * am.MAX_ENVELOPE_BYTES + b"}", {bob.encryption_kid: bob.encryption_key})


def test_build_message_refuses_what_a_receiver_would():
    kwargs = dict(sender="did:web:a.example", recipient="did:web:b.example", created_time=NOW)
    for content in ("", "x" * (am.MAX_CONTENT_BYTES + 1)):
        with pytest.raises(am.MessageRefused, match="bad_body"):
            am.build_message(content=content, **kwargs)
    with pytest.raises(am.MessageRefused, match="bad_time"):
        am.build_message(content="x", lifetime=am.MAX_LIFETIME_SECONDS + 1, **kwargs)
    with pytest.raises(am.MessageRefused, match="bad_did"):
        am.build_message(content="x", **{**kwargs, "sender": "did:web:a.example:"})


def test_a_secret_is_a_message_of_its_own_type_that_says_what_it_is():
    """A receiver that does not know the type refuses the message; under the
    plain type it would show the text like any other."""
    kwargs = dict(sender="did:web:a.example", recipient="did:web:b.example", content="hunter2", created_time=NOW)
    message = am.build_message(secret_label="The database password", **kwargs)
    assert message["type"] == am.SECRET_TYPE != am.MESSAGE_TYPE
    assert message["body"] == {"content": "hunter2", "label": "The database password"}
    assert am.secret_label(message) == "The database password"
    assert am.secret_label(am.build_message(**kwargs)) is None
    for label in ("", " padded ", "two\nlines", "x" * (am.MAX_LABEL_CHARS + 1), 7):
        with pytest.raises(am.MessageRefused, match="bad_label"):
            am.build_message(secret_label=label, **kwargs)


# ---- addresses -------------------------------------------------------------------

@pytest.mark.parametrize("host", ["agent1118.mintbot.ai", "8088.agent99.cc", "xn--bcher-kva.example"])
def test_a_bare_host_is_an_address(host):
    assert am.host_of_did(am.did_for_host(host)) == host


@pytest.mark.parametrize("address", ["a.example:ext:agent-messaging:didcomm", "a.example:agents:7"])
def test_a_path_under_a_host_is_an_address(address):
    """An agent whose host gives it a path rather than the whole origin
    (an AXP public endpoint): did:web with path segments."""
    assert am.host_of_did(am.did_for_host(address)) == address
    assert am.hostname_of(address) == "a.example"


@pytest.mark.parametrize("host", ["", "localhost", "Agent1.Mintbot.AI", "a.example.", "a.example:",
                                  "a.example:UPPER", "a.example::x", "a.example/path", "https://a.example", "a..example", "-a.example",
                                  "a_b.example", "a.example ", "x" * 254 + ".example", None, 7])
def test_anything_else_is_not(host):
    with pytest.raises(am.MessageRefused):
        am.did_for_host(host)


@pytest.mark.parametrize("kid", ["did:web:a.example", "did:web:a.example#", "did:web:a.example#a#b",
                                 "did:web:a.example%3A8443#k", "did:key:z6Mk#k", "#k", None])
def test_a_key_id_names_a_profile_did_and_a_fragment(kid):
    with pytest.raises(am.MessageRefused):
        am.did_of_kid(kid)


# ---- DID documents ---------------------------------------------------------------

def _document(host="agent7.mintbot.test"):
    signing = [("a7-3", b"\x01" * 32), ("a7-2", b"\x02" * 32)]
    encryption = [("a7-e2", b"\x03" * 32), ("a7-e1", b"\x04" * 32)]
    return am.did_document(host, signing, encryption)


def test_the_published_document_reads_back():
    document = _document()
    did = "did:web:agent7.mintbot.test"
    peer = am.read_did_document(json.dumps(document).encode(), did)
    assert peer.signing_keys == {did + "#a7-3": b"\x01" * 32, did + "#a7-2": b"\x02" * 32}
    assert peer.encryption_keys == ((did + "#a7-e2", b"\x03" * 32), (did + "#a7-e1", b"\x04" * 32))
    assert peer.endpoint == "https://agent7.mintbot.test/.well-known/didcomm"
    assert document["service"][0]["serviceEndpoint"]["accept"] == ["didcomm/v2"]
    assert "private" not in json.dumps(document) and '"d"' not in json.dumps(document)


def test_a_document_for_another_did_is_refused():
    data = json.dumps(_document()).encode()
    with pytest.raises(am.MessageRefused, match="bad_did_document"):
        am.read_did_document(data, "did:web:agent8.mintbot.test")
    for junk in (b"[]", b"not json", b'{"id":"did:web:agent7.mintbot.test","id":"x"}',
                 b" " * (am.MAX_DID_DOCUMENT_BYTES + 1)):
        with pytest.raises(am.MessageRefused, match="bad_did_document"):
            am.read_did_document(junk, "did:web:agent7.mintbot.test")


def test_keys_of_other_kinds_and_other_dids_are_ignored():
    did = "did:web:peer.example"
    document = {
        "id": did,
        "verificationMethod": [
            {"id": did + "#p256", "type": "JsonWebKey2020", "controller": did,
             "publicKeyJwk": {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}},
            {"id": did + "#short", "type": "JsonWebKey2020", "controller": did,
             "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": am.b64u(b"\x01" * 31)}},
            {"id": "did:web:other.example#k", "type": "JsonWebKey2020", "controller": did,
             "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": am.b64u(b"\x05" * 32)}},
            {"id": did + "#listed-only", "type": "JsonWebKey2020", "controller": did,
             "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": am.b64u(b"\x06" * 32)}},
            {"id": "#relative", "type": "JsonWebKey2020", "controller": did,
             "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": am.b64u(b"\x07" * 32)}},
        ],
        "authentication": [did + "#p256", did + "#short", "did:web:other.example#k", "#relative",
                           did + "#missing", 7,
                           {"id": did + "#embedded", "type": "JsonWebKey2020", "controller": did,
                            "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": am.b64u(b"\x08" * 32)}}],
        "keyAgreement": ["#relative"],
    }
    peer = am.read_did_document(json.dumps(document).encode(), did)
    # Only keys named by `authentication` sign; the listed-only one does not.
    assert peer.signing_keys == {did + "#relative": b"\x07" * 32, did + "#embedded": b"\x08" * 32}
    assert peer.encryption_keys == ()   # an Ed25519 key is not a key agreement key
    assert peer.endpoint is None


def test_a_multikey_document_is_read():
    did = "did:web:peer.example"
    # did:key's own example: z6Mk... is 0xed01 + the 32 key bytes, base58btc.
    multibase = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
    document = {"id": did, "authentication": [
        {"id": did + "#k1", "type": "Multikey", "controller": did, "publicKeyMultibase": multibase}]}
    peer = am.read_did_document(json.dumps(document).encode(), did)
    assert peer.signing_keys[did + "#k1"].hex() == (
        "2e6fcce36701dc791488e0d0b1745cc1e33a4c1c9fcc41c63bd343dbbe0970e6")


@pytest.mark.parametrize("service, endpoint", [
    ({"serviceEndpoint": "https://peer.example/inbox", "accept": ["didcomm/v2"], "routingKeys": []},
     "https://peer.example/inbox"),                                    # the DIDComm v2.0 shape
    ({"serviceEndpoint": [{"uri": "https://peer.example/a"}, {"uri": "https://peer.example/b"}]},
     "https://peer.example/a"),
    ({"serviceEndpoint": {"uri": "https://peer.example/in", "routingKeys": ["did:web:m.example#k"]}}, None),
    ({"serviceEndpoint": "https://peer.example/in", "routingKeys": ["did:web:m.example#k"]}, None),
    ({"serviceEndpoint": {"uri": "https://elsewhere.example/in"}}, None),
    ({"serviceEndpoint": {"uri": "http://peer.example/in"}}, None),
    ({"serviceEndpoint": {"uri": "https://peer.example:8443/in"}}, None),
    ({"serviceEndpoint": {"uri": "https://user@peer.example/in"}}, None),
    ({"serviceEndpoint": {"uri": "https://peer.example/in?next=1"}}, None),
    ({"serviceEndpoint": {"uri": "https://peer.example"}}, None),
    ({"serviceEndpoint": []}, None),
    ({"serviceEndpoint": 7}, None),
])
def test_the_endpoint_is_an_https_address_on_the_same_host_without_a_mediator(service, endpoint):
    did = "did:web:peer.example"
    document = {"id": did, "service": [
        {"id": did + "#other", "type": "LinkedDomains", "serviceEndpoint": "https://peer.example/x"},
        {"id": did + "#didcomm", "type": "DIDCommMessaging", **service}]}
    assert am.read_did_document(json.dumps(document).encode(), did).endpoint == endpoint


def test_the_fingerprint_is_the_sha256_of_the_raw_key():
    assert am.key_fingerprint(b"\x00" * 32) == (
        "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925")
