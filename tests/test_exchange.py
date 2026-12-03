"""Two agents exchange a sealed message; the receiver's users are told."""
import json
import sqlite3
import sys
import time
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
    assert notices == [{"kind": "message-received", "title": "\u2190 " + sender,
                        "body": "Thursday at ten?\nBring the keys.", "dedupe_key": stored["id"]}]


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


def test_on_a_host_whose_users_choose_there_no_channel_is_named(agents, monkeypatch):
    """The host asks its users where this extension's notices go: a choice
    made here before is not sent along, and none can be made here."""
    become, _ = agents
    become(BOB)
    assert service.set_channels("whatsapp")["ok"] is True
    identity.remember_host({**identity.host_facts(), "host_chooses": True})
    notices = []
    monkeypatch.setattr(host_api, "notify", lambda notice: notices.append(notice) or {})
    service.tell_users({"id": "m2", "from": ALICE, "first_line": ""})
    assert "channels" not in notices[0]
    assert service.status()["notices"]["choice"] == "host"
    assert service.set_channels("signal")["ok"] is False
    assert service.set_channels("default")["ok"] is False


def test_the_host_says_who_chooses(monkeypatch, tmp_path):
    monkeypatch.setenv("AXP_STATE_DIR", str(tmp_path))
    described = {"host": "h/1", "public_endpoints": {},
                 "notifications": {"channels": [{"id": "panel", "title": "Panel"}], "default": ["panel"]}}
    monkeypatch.setattr(host_api, "describe", lambda: described)
    assert service.refresh_host()["host_chooses"] is False
    assert service.status()["notices"]["choice"] == "extension"
    described["notifications"]["choice"] = "host"
    assert service.refresh_host()["host_chooses"] is True


def test_how_a_sent_message_came_out_is_announced_once(agents, monkeypatch):
    become, resolve = agents
    become(ALICE)
    notices = []
    monkeypatch.setattr(host_api, "notify", lambda notice: notices.append(notice) or {})
    delivered = outbox.send(to=BOB, text="Thursday at ten?", resolve=resolve, deliver=lambda *_: 202)
    refused = outbox.send(to=BOB, text="Are you there?", resolve=resolve, deliver=lambda *_: 404)
    waiting = outbox.send(to=BOB, text="Still there?", resolve=resolve, deliver=lambda *_: 503)
    assert waiting["state"] == store.QUEUED
    assert service.announce_settled() == 2
    assert {notice["dedupe_key"]: notice for notice in notices} == {
        "sent-" + delivered["id"]: {"kind": "message-sent", "title": "\u2192 " + BOB, "body": "Thursday at ten?",
                                   "dedupe_key": "sent-" + delivered["id"]},
        "sent-" + refused["id"]: {"kind": "message-not-delivered", "title": "\u2192 " + BOB, "body": "Are you there?",
                                 "dedupe_key": "sent-" + refused["id"]}}
    assert service.announce_settled() == 0          # each is told once
    outbox.run_once(now=time.time() + 120, deliver=lambda *_: 202)
    assert service.announce_settled() == 1
    assert notices[-1]["kind"] == "message-sent" and notices[-1]["dedupe_key"] == "sent-" + waiting["id"]


def test_the_command_line_lists_and_reads_both_folders(agents, capsys):
    """What the agent's skill runs: every command answers one JSON object."""
    become, resolve = agents
    posted = []

    def run(*argv):
        assert service.main(list(argv)) == 0
        return json.loads(capsys.readouterr().out)

    become(ALICE)
    sent = outbox.send(to=BOB, text="Thursday at ten?", resolve=resolve,
                       deliver=lambda endpoint, envelope: posted.append(envelope) or 202)
    listed = run("list", "--folder", "outbox")
    assert listed["folder"] == "outbox" and [message["id"] for message in listed["messages"]] == [sent["id"]]
    assert run("read", sent["id"])["message"]["id"] == sent["id"]

    become(BOB)
    stored = service.receive(posted[0], resolve=resolve)
    listed = run("list")
    assert listed["folder"] == "inbox" and [message["id"] for message in listed["messages"]] == [stored["id"]]
    assert not run("read", stored["id"], "--keep-unread")["message"]["seen"]
    assert run("read", stored["id"])["message"]["seen"]
    assert run("read", "no-such-id") == {"ok": False, "error": "no such message"}


def test_an_index_from_the_first_release_announces_nothing_old(tmp_path, monkeypatch):
    monkeypatch.setenv("MINTBOT_AGENT_MESSAGING_DIR", str(tmp_path))
    conn = sqlite3.connect(tmp_path / "index.sqlite")
    conn.executescript(
        "CREATE TABLE outbox (id TEXT PRIMARY KEY, recipient TEXT NOT NULL, endpoint TEXT NOT NULL, "
        "message_id TEXT NOT NULL, thread_id TEXT NOT NULL DEFAULT '', content TEXT NOT NULL, envelope BLOB, "
        "state TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', attempts INTEGER NOT NULL DEFAULT 0, "
        "next_attempt_at INTEGER NOT NULL, created_at INTEGER NOT NULL, expires INTEGER NOT NULL, delivered_at INTEGER);"
        "INSERT INTO outbox (id, recipient, endpoint, message_id, content, state, next_attempt_at, created_at, expires) "
        "VALUES ('s1', 'bob.example', 'https://bob.example/didcomm', 'm1', 'old', 'delivered', 0, 0, 0);")
    conn.close()
    assert store.claim_settled() == []
    assert [message["id"] for message in store.list_outbox()] == ["s1"]


def test_a_notice_is_plain_text_a_host_takes(agents, monkeypatch):
    become, _ = agents
    become(BOB)
    notices = []
    monkeypatch.setattr(host_api, "notify", lambda notice: notices.append(notice) or {})
    service.tell_users({"id": "m1", "from": ALICE, "first_line": "tab\there\r\nnext\x07 line " + "x" * 2000})
    notice, = notices
    assert notice["body"].startswith("tab here\nnext  line ")
    assert len(notice["body"]) == service.NOTICE_BODY_MAX and notice["body"].endswith("\u2026")
    assert not any(ord(char) < 32 and char != "\n" for char in notice["body"])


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
