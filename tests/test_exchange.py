"""Two agents exchange a sealed message; the receiver's users are told."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import agent_messaging  # noqa: E402
import agent_messaging_outbox as outbox  # noqa: E402
import agent_messaging_peers as peers  # noqa: E402
import agent_messaging_store as store  # noqa: E402
import host_api  # noqa: E402
import identity  # noqa: E402
import service  # noqa: E402

ALICE = "alice.example:ext:agent-messaging:didcomm"
BOB = "bob.example"   # an agent whose host gives it the whole origin


@pytest.fixture
def agents(tmp_path, monkeypatch):
    documents = {}

    def become(address):
        home = tmp_path / address.replace(":", "_")
        monkeypatch.setenv("AXP_STATE_DIR", str(home))
        monkeypatch.setenv("MINTBOT_AGENT_MESSAGING_DIR", str(home / "data"))
        monkeypatch.delenv("MINTBOT_MESSAGING_KEY_FILE", raising=False)
        if not identity.host_facts():
            identity.remember_host({"address": address, "published": True,
                                    "channels": [{"id": "signal", "title": "Signal"},
                                                 {"id": "whatsapp", "title": "WhatsApp"}],
                                    "default_channels": ["signal", "whatsapp"], "notifications": True})
            store.update_settings(enabled=True)
            store.ensure_key(0)
        documents[agent_messaging.DID_PREFIX + address] = json.dumps(service.did_document()).encode()

    def resolve(did, **_):
        return agent_messaging.read_did_document(documents[did], did)

    peers.forget()
    for address in (ALICE, BOB):
        become(address)
    return become, resolve


def test_addresses_map_to_the_did_web_urls():
    assert agent_messaging.document_url(BOB) == "https://bob.example/.well-known/did.json"
    assert agent_messaging.document_url(ALICE) == "https://alice.example/ext/agent-messaging/didcomm/did.json"
    assert agent_messaging.endpoint_url(ALICE) == "https://alice.example/ext/agent-messaging/didcomm/didcomm"
    assert agent_messaging.address_of_url("https://alice.example/ext/agent-messaging/didcomm") == ALICE
    for bad in ("alice.example:", "alice.example:..", "alice.example:a/b", "localhost:x", "a.example:" + "x:" * 9 + "y"):
        with pytest.raises(agent_messaging.MessageRefused):
            agent_messaging.did_for_host(bad)


@pytest.mark.parametrize("sender, recipient", [(ALICE, BOB), (BOB, ALICE)])
def test_a_message_is_sealed_delivered_verified_and_announced(agents, monkeypatch, sender, recipient):
    become, resolve = agents
    posted = []
    become(sender)
    sent = outbox.send(to=recipient, text="Thursday at ten?\nBring the keys.", resolve=resolve,
                       deliver=lambda endpoint, envelope: posted.append((endpoint, envelope)) or 202)
    assert sent["state"] == store.DELIVERED
    (endpoint, envelope), = posted
    assert endpoint == agent_messaging.endpoint_url(recipient)
    assert b"Thursday" not in envelope

    become(recipient)
    stored = service.receive(envelope, resolve=resolve)
    assert stored["from"] == sender and stored["first_line"] == "Thursday at ten?"
    assert service.receive(envelope, resolve=resolve) is None   # a retry is stored once

    notices = []
    monkeypatch.setattr(host_api, "notify", lambda notice: notices.append(notice) or {})
    service.tell_users(stored)
    assert notices == [{"kind": "message-received", "title": "A message from " + sender,
                        "body": "Thursday at ten?", "dedupe_key": stored["id"]}]


def test_notices_go_to_the_channels_the_user_chose_among_the_hosts_own(agents, monkeypatch):
    become, _ = agents
    become(BOB)
    assert service.set_channels("telegram")["ok"] is False        # this host has no such channel
    assert service.set_channels("whatsapp")["notices"]["chosen"] == ["whatsapp"]
    notices = []
    monkeypatch.setattr(host_api, "notify", lambda notice: notices.append(notice) or {})
    service.tell_users({"id": "m1", "from": ALICE, "first_line": ""})
    assert notices[0]["channels"] == ["whatsapp"] and "body" not in notices[0]
    assert service.set_channels("default")["notices"]["chosen"] is None


def test_a_forged_sender_is_refused(agents):
    become, resolve = agents
    become(ALICE)
    posted = []
    outbox.send(to=BOB, text="hello", resolve=resolve,
                deliver=lambda endpoint, envelope: posted.append(envelope) or 202)
    become(BOB)
    other = json.dumps(service.did_document()).encode()   # Bob's keys under Alice's name

    def lying(did, **_):
        document = other.replace(("did:web:" + BOB).encode(), did.encode())
        return agent_messaging.read_did_document(document, did)

    with pytest.raises(agent_messaging.MessageRefused):
        service.receive(posted[0], resolve=lying)


def test_without_a_host_api_the_extension_says_so(tmp_path, monkeypatch):
    monkeypatch.setenv("AXP_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("MINTBOT_AGENT_MESSAGING_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("AXP_HOST_API", raising=False)
    facts = service.refresh_host()
    assert facts["address"] is None and "AXP_HOST_API" in facts["error"]
    assert service.status()["host_api"] is False
    with pytest.raises(identity.IdentityError):
        identity.own_address()
