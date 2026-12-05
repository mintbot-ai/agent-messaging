"""Two agents exchange a sealed message; the receiver's users are told."""
import io
import json
import os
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


def test_a_notice_the_host_could_not_take_just_now_is_handed_over_again(agents, monkeypatch):
    """A host that answers 429 or 5xx, or does not answer, has not refused the
    notice: it waits and goes again, once (Beaver run #3781: one 429 lost the
    notice of a sent message for good)."""
    become, resolve = agents
    become(ALICE)
    monkeypatch.setenv("AXP_HOST_API", "http://127.0.0.1:1/axp-host/agent-messaging")
    answers = [host_api.HostRefused(429, "rate_limited"), host_api.HostRefused(503, "unavailable"),
               host_api.NoHostApi("host API unreachable: timed out")]
    notices = []

    def notify(notice):
        if answers:
            raise answers.pop(0)
        notices.append(notice)
        return {}

    monkeypatch.setattr(host_api, "notify", notify)
    service._waiting_notices.clear()
    sent = outbox.send(to=BOB, text="Thursday at ten?", resolve=resolve, deliver=lambda *_: 202)
    assert service.announce_settled() == 1 and notices == []
    assert service.retry_notices() == 1 and service.retry_notices() == 1 and notices == []
    assert service.retry_notices() == 0
    assert [notice["dedupe_key"] for notice in notices] == ["sent-" + sent["id"]]
    assert service.retry_notices() == 0 and len(notices) == 1


def test_a_notice_the_host_refused_or_has_no_api_for_does_not_wait(agents, monkeypatch):
    become, _ = agents
    become(ALICE)
    service._waiting_notices.clear()
    monkeypatch.setenv("AXP_HOST_API", "http://127.0.0.1:1/axp-host/agent-messaging")
    monkeypatch.setattr(host_api, "notify", lambda notice: (_ for _ in ()).throw(host_api.HostRefused(400, "invalid")))
    service._announce(service.NOTICE_KIND, "a", "b", "k-1")
    monkeypatch.delenv("AXP_HOST_API")
    monkeypatch.setattr(host_api, "notify", lambda notice: (_ for _ in ()).throw(host_api.NoHostApi("AXP_HOST_API is not set")))
    service._announce(service.NOTICE_KIND, "a", "b", "k-2")
    assert service.retry_notices() == 0
    # A notice that waited an hour is given up on.
    monkeypatch.setenv("AXP_HOST_API", "http://127.0.0.1:1/axp-host/agent-messaging")
    monkeypatch.setattr(host_api, "notify", lambda notice: (_ for _ in ()).throw(host_api.HostRefused(429, "rate_limited")))
    service._announce(service.NOTICE_KIND, "a", "b", "k-3", now=1000.0)
    assert service.retry_notices(now=1000.0 + 60) == 1
    assert service.retry_notices(now=1000.0 + service.NOTICE_KEPT_S + 1) == 0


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


def test_a_message_longer_than_its_notice_is_read_whole_in_the_view(agents, monkeypatch):
    """A notice carries at most 1000 characters of a message; the view's
    window lists it and reads the whole text back, on both sides."""
    become, resolve = agents
    text = "Please apply this patch:\n" + "x" * 3000 + "\nEND"
    become(ALICE)
    posted = []
    sent = outbox.send(to=BOB, text=text, resolve=resolve,
                       deliver=lambda endpoint, envelope: posted.append(envelope) or 202)
    assert outbox.reading(sent["id"])["message"]["content"] == text

    become(BOB)
    stored = service.receive(posted[0], resolve=resolve)
    notices = []
    monkeypatch.setattr(host_api, "notify", lambda notice: notices.append(notice) or {})
    service.tell_users(stored)
    assert len(notices[0]["body"]) == service.NOTICE_BODY_MAX and notices[0]["body"].endswith("\u2026")
    listed = outbox.listing("inbox", 50, "")["messages"]
    assert [message["id"] for message in listed] == [stored["id"]] and listed[0]["seen"] is False
    read = outbox.reading(stored["id"])
    assert read["message"]["content"] == text and read["message"]["seen"] is True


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


CAROL = "carol.example:ext:agent-messaging:didcomm"   # an agent on a host like Alice's


def _web_sites_at_bare_hosts(resolve):
    """A host whose own ``/.well-known/did.json`` is a page of its web site
    (an agent's host may well be one): no document there."""
    def resolving(did, **kwargs):
        try:
            return resolve(did, **kwargs)
        except KeyError:
            raise agent_messaging.MessageRefused("bad_did_document") from None
    return resolving


def test_a_host_name_alone_reaches_the_agent_at_this_agents_path(agents, monkeypatch):
    become, resolve = agents
    resolving = _web_sites_at_bare_hosts(resolve)
    become(CAROL)
    become(ALICE)
    posted = []
    sent = outbox.send(to="Carol.example", text="Thursday at ten?", resolve=resolving,
                       deliver=lambda endpoint, envelope: posted.append((endpoint, envelope)) or 202)
    assert sent["to"] == CAROL and sent["state"] == store.DELIVERED
    assert posted[0][0] == agent_messaging.endpoint_url(CAROL)
    # The host name of an agent its host gives the whole origin names that agent.
    assert outbox.send(to="bob.example", text="Hi", resolve=resolving, deliver=lambda *_: 202)["to"] == BOB
    with pytest.raises(outbox.NotSent) as refusal:
        outbox.send(to="alice.example", text="Hi", resolve=resolving, deliver=lambda *_: 202)
    assert refusal.value.reason == "self"

    def dave_down(did, **kwargs):
        if did == agent_messaging.DID_PREFIX + "dave.example:ext:agent-messaging:didcomm":
            raise peers.PeerUnavailable("dave.example: ConnectError")
        return resolving(did, **kwargs)

    with pytest.raises(outbox.NotSent) as refusal:
        outbox.send(to="dave.example", text="Hi", resolve=dave_down, deliver=lambda *_: 202)
    assert refusal.value.reason == "unreachable", "the reason is that of the agent the host name stood for"

    notices = []
    monkeypatch.setattr(host_api, "notify", lambda notice: notices.append(notice) or {})
    assert service.announce_settled() == 2
    assert sorted(notice["title"] for notice in notices) == ["\u2192 bob.example", "\u2192 carol.example"]

    become(CAROL)
    service.tell_users(service.receive(posted[0][1], resolve=resolving))
    assert notices[-1]["title"] == "\u2190 alice.example", "named as Carol would write back"
    become(BOB)   # its host gives it the whole origin: there is no path to share
    with pytest.raises(outbox.NotSent) as refusal:
        outbox.send(to="carol.example", text="Hi", resolve=resolving, deliver=lambda *_: 202)
    assert refusal.value.reason == "not_accepting"


@pytest.mark.parametrize("written", [
    "carol.example/", " Carol.example. ", "http://carol.example", "carol.example/ext/agent-messaging/didcomm",
    "http://carol.example/ext/agent-messaging/didcomm/", "carol.example:ext:agent-messaging:didcomm/"])
def test_an_address_is_taken_as_a_browser_shows_it(agents, written):
    become, resolve = agents
    resolving = _web_sites_at_bare_hosts(resolve)
    become(CAROL)
    become(ALICE)
    sent = outbox.send(to=written, text="Hi", resolve=resolving, deliver=lambda *_: 202)
    assert sent["to"] == CAROL and sent["state"] == store.DELIVERED


def test_a_written_address_keeps_its_form_where_it_has_one():
    assert outbox.recipient_text("agent12.example.com/") == "agent12.example.com"
    assert outbox.recipient_text("HTTP://Agent12.example.com/") == "https://agent12.example.com/"
    assert outbox.recipient_text("a.example/x/y") == "https://a.example/x/y"
    assert outbox.recipient_text("did:web:a.example") == "did:web:a.example"
    for bad in ("agent12", "ftp://a.example", "a.example/a b", "a.example?x=1", "//a.example", ""):
        with pytest.raises(outbox.NotSent) as refusal:
            outbox._recipient_did(bad)  # noqa: SLF001
        assert refusal.value.reason == "bad_address", bad


def test_an_answer_needs_only_the_id_of_what_it_answers(agents):
    """It goes to the one who wrote, in the same thread on both sides, and
    what it answers counts as read."""
    become, resolve = agents
    become(CAROL)
    become(ALICE)
    posted = []

    def deliver(endpoint, envelope):
        posted.append(envelope)
        return 202

    first = outbox.send(to=CAROL, text="Thursday at ten?", resolve=resolve, deliver=deliver)
    assert first["thread_id"] == store.read_sent(first["id"])["message_id"], "a first message starts a thread"

    become(CAROL)
    received = service.receive(posted[-1], resolve=resolve)
    assert received["thread_id"] == first["thread_id"] and received["seen"] is False
    with pytest.raises(outbox.NotSent) as refusal:
        outbox.send(to=BOB, text="Yes.", reply_to=received["id"], resolve=resolve, deliver=deliver)
    assert refusal.value.reason == "bad_reply", "an answer goes to the one who wrote"
    assert store.read(received["id"])["seen"] is False
    answer = outbox.send(to="", text="Yes.", reply_to=received["id"], resolve=resolve, deliver=deliver)
    assert answer["to"] == ALICE and answer["thread_id"] == first["thread_id"]
    assert store.read(received["id"])["seen"] is True
    again = outbox.send(to="alice.example", text="See you.", reply_to=received["id"], resolve=resolve,
                        deliver=deliver)
    assert again["to"] == ALICE and again["thread_id"] == first["thread_id"]

    become(ALICE)
    replied = service.receive(posted[-2], resolve=resolve)
    assert replied["thread_id"] == first["thread_id"]


def test_the_command_line_sends_the_text_as_it_is(agents, monkeypatch, capsys):
    """Nothing to quote or escape: the text is standard input, word for word."""
    become, resolve = agents
    posted = []
    monkeypatch.setattr(peers, "resolve", resolve)
    monkeypatch.setattr(peers, "deliver", lambda endpoint, envelope: posted.append(envelope) or 202)
    become(ALICE)
    text = 'He said "hi" -- $HOME & 100%\n\n  an indented line'
    assert outbox.main(["send", "--to", BOB], stdin=io.StringIO(text + "\n")) == 0
    sent = json.loads(capsys.readouterr().out)
    assert sent["ok"] is True and sent["message"]["state"] == "delivered"

    become(BOB)
    stored = service.receive(posted[0], resolve=resolve)
    assert store.read(stored["id"])["content"] == text
    assert outbox.main(["send", "--reply-to", stored["id"]], stdin=io.StringIO("Got it.\n")) == 0
    answer = json.loads(capsys.readouterr().out)["message"]
    assert answer["to"] == ALICE and answer["thread_id"] == stored["thread_id"]
    assert outbox.main(["send"], stdin=io.StringIO("not json")) == 0
    assert json.loads(capsys.readouterr().out) == {"ok": False, "error": "the request must be a JSON object"}


def test_a_secret_is_shown_to_nobody_and_taken_as_a_file(agents, monkeypatch, tmp_path, capsys):
    """Its label is all a notice, a list or a reading carries, on both sides;
    the sender keeps no copy, and the receiving agent takes the text as a
    file only it reads."""
    become, resolve = agents
    secret, label = "correct horse battery staple", "The password of the test database"
    notices, posted = [], []
    monkeypatch.setattr(host_api, "notify", lambda notice: notices.append(notice) or {})
    monkeypatch.setattr(peers, "resolve", resolve)
    monkeypatch.setattr(peers, "deliver", lambda endpoint, envelope: posted.append(envelope) or 202)

    def nowhere_but_the_text_itself():
        shown = [outbox.listing(folder, 50, "") for folder in ("inbox", "outbox")]
        shown += [outbox.reading(message["id"], mark_read=False) for folder in shown for message in folder["messages"]]
        assert secret not in json.dumps(shown + notices)

    become(ALICE)
    assert outbox.main(["send", "--to", BOB, "--secret", " The password of\tthe test database "],
                       stdin=io.StringIO(secret + "\n")) == 0
    sent = json.loads(capsys.readouterr().out)["message"]
    assert (sent["state"], sent["secret"], sent["label"], sent["first_line"]) == ("delivered", True, label, label)
    assert outbox.reading(sent["id"])["message"]["content"] is None
    assert service.announce_settled() == 1
    nowhere_but_the_text_itself()
    index = Path(os.environ["MINTBOT_AGENT_MESSAGING_DIR"]) / "index.sqlite"
    assert secret.encode() not in index.read_bytes(), "the sender keeps what it was called, not the text"

    become(BOB)
    stored = service.receive(posted[0], resolve=resolve)
    assert (stored["secret"], stored["label"], stored["first_line"]) == (True, label, label)
    service.tell_users(stored)
    assert [notice["body"] for notice in notices] == ["\U0001F512 " + label] * 2
    nowhere_but_the_text_itself()
    assert store.read(stored["id"])["seen"] is False

    target = tmp_path / "database-password"
    assert outbox.main(["read", stored["id"], "--save", str(target)]) == 0
    saved = json.loads(capsys.readouterr().out)
    assert saved["ok"] is True and saved["saved"] == str(target) and saved["message"]["label"] == label
    assert secret not in json.dumps(saved)
    assert target.read_text(encoding="utf-8") == secret and target.stat().st_mode & 0o777 == 0o600
    assert store.read(stored["id"])["seen"] is True
    assert outbox.saving(stored["id"], str(target))["ok"] is False, "a file that is there is never written over"
    assert outbox.saving("a-missing", str(tmp_path / "other")) == {"ok": False, "error": "no such message"}


@pytest.mark.parametrize("label", ["", "   ", "x" * 121, 7, True])
def test_a_secret_needs_a_label_that_says_what_it_is(agents, label):
    become, resolve = agents
    become(ALICE)
    with pytest.raises(outbox.NotSent) as refusal:
        outbox.send(to=BOB, text="hunter2", secret=label, resolve=resolve, deliver=lambda *_: 202)
    assert refusal.value.reason == "bad_label"
    assert store.list_outbox() == []


def test_an_index_from_before_secrets_holds_none(tmp_path, monkeypatch):
    monkeypatch.setenv("MINTBOT_AGENT_MESSAGING_DIR", str(tmp_path))
    conn = sqlite3.connect(tmp_path / "index.sqlite")
    conn.executescript(
        "CREATE TABLE inbox (id TEXT PRIMARY KEY, sender TEXT NOT NULL, signer_kid TEXT NOT NULL, "
        "message_id TEXT NOT NULL, thread_id TEXT NOT NULL DEFAULT '', lang TEXT NOT NULL DEFAULT '', "
        "content TEXT NOT NULL, created_time INTEGER NOT NULL, received_at INTEGER NOT NULL, "
        "seen INTEGER NOT NULL DEFAULT 0);"
        "INSERT INTO inbox (id, sender, signer_kid, message_id, content, created_time, received_at) "
        "VALUES ('a1', 'bob.example', 'k', 'm1', 'old', 0, 0);")
    conn.close()
    kept = store.read("a1")
    assert kept["secret"] is False and kept["content"] == "old" and kept["first_line"] == "old"


def test_the_contacts_are_the_agents_written_with_the_latest_first(agents):
    """Whoever wrote here and whoever a message was delivered to, each once:
    not an agent no message reached, nor a sender the users blocked."""
    become, resolve = agents
    carol, dave = "carol.example:ext:agent-messaging:didcomm", "dave.example"
    posted = []

    def deliver(endpoint, envelope):
        posted.append(envelope)
        return 202

    become(dave)
    become(carol)
    outbox.send(to=ALICE, text="Hello from Carol", resolve=resolve, deliver=deliver)
    become(ALICE)
    start = int(time.time())
    service.receive(posted[0], resolve=resolve, now=start)
    outbox.send(to=BOB, text="Thursday at ten?", resolve=resolve, deliver=deliver, now=start + 10)
    outbox.send(to=BOB, text="Bring the keys.", resolve=resolve, deliver=deliver, now=start + 20)
    lost = outbox.send(to=dave, text="Are you there?", resolve=resolve, deliver=lambda *_: 404, now=start + 30)
    assert lost["state"] == store.FAILED
    assert store.contacts() == [{"address": BOB, "last_at": start + 20}, {"address": carol, "last_at": start}]
    assert store.contacts(limit=1) == [{"address": BOB, "last_at": start + 20}]
    store.block(carol)
    assert [contact["address"] for contact in store.contacts()] == [BOB]
