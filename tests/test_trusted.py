"""Trusted agents: a listed agent's message wakes this agent, and its answer
goes back; everyone else's is only announced."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import agent_messaging_outbox as outbox  # noqa: E402
import agent_messaging_store as store  # noqa: E402
import host_api  # noqa: E402
import identity  # noqa: E402
import service  # noqa: E402
import trusted  # noqa: E402

from test_exchange import ALICE, BOB, agents  # noqa: E402,F401 -- fixture

# The host advertises efforts for a model a turn can be given one on.
EFFORTS = [{"id": "low", "title": "Low"}, {"id": "high", "title": "High"}]
MODELS = [{"id": "proxy:large", "title": "Large"}, {"id": "local:small", "title": "Small", "efforts": EFFORTS}]
PROJECTS = [{"id": "main", "title": "General"}, {"id": "7f3a", "title": "Shop"}]


class Host:
    """A host that starts agent turns: what it was handed, and how each ended."""

    def __init__(self):
        self.turns, self.notices, self.status, self.refuse = [], [], {}, []

    def start_turn(self, turn):
        if self.refuse:
            raise self.refuse.pop(0)
        self.turns.append(turn)
        return {"accepted": True, "turn": f"t-{len(self.turns)}"}

    def turn_status(self, turn_id):
        return {"turn": turn_id, **self.status.get(turn_id, {"status": "running"})}


@pytest.fixture
def bob(agents, monkeypatch):  # noqa: F811
    """Bob's agent on a host that starts turns, Alice's agent writing to it."""
    become, resolve = agents
    host = Host()
    monkeypatch.setattr(host_api, "start_turn", host.start_turn)
    monkeypatch.setattr(host_api, "turn_status", host.turn_status)
    monkeypatch.setattr(host_api, "notify", lambda notice: host.notices.append(notice) or {})
    sent = []
    real_send = outbox.send
    monkeypatch.setattr(outbox, "send", lambda **kw: sent.append(kw) or real_send(
        resolve=resolve, deliver=lambda *_: 202, **kw))
    become(BOB)
    identity.remember_host({**identity.host_facts(), "agent_turns": True, "models": MODELS, "projects": PROJECTS})

    def write(text, reply_to="", secret=None):
        """Alice's agent writes to Bob's; returns the message as Bob stored it."""
        become(ALICE)
        posted = []
        real_send(to=BOB, text=text, reply_to=reply_to, secret=secret, resolve=resolve,
                  deliver=lambda endpoint, envelope: posted.append(envelope) or 202)
        become(BOB)
        stored = service.receive(posted[0], resolve=resolve)
        service.accepted(stored)
        return stored

    host.write, host.sent, host.become = write, sent, become
    return host


def _step():
    return trusted.step(tell=service.tell_users)


def test_nobody_is_trusted_until_a_user_says_so(bob):
    assert trusted.agents() == [] and service.status()["trusted"] == {
        "available": True, "agents": [], "models": MODELS, "projects": PROJECTS, "max_turns": 100}
    stored = bob.write("Run the nightly build.")
    assert not _step() and bob.turns == []
    assert [notice["dedupe_key"] for notice in bob.notices] == [stored["id"]]
    assert store.handoff(stored["id"]) is None
    assert "handoff" not in outbox.reading(stored["id"])["message"]


def test_the_list_keeps_an_address_as_senders_are_known_and_the_hosts_own_choices(bob):
    kept = trusted.set_agents([
        {"address": "did:web:" + ALICE.upper(), "model": "local:small", "project": "7f3a"},
        {"address": "https://carol.example/ext/agent-messaging/didcomm"},
        {"address": ALICE}])
    assert kept == [{"address": ALICE, "model": "local:small", "effort": None, "project": "7f3a"},
                    {"address": "carol.example:ext:agent-messaging:didcomm", "model": None, "effort": None,
                     "project": None}]
    for entries, reason in [
        ([{"address": "not an address"}], "bad_address"),
        ([{"address": BOB}], "self"),
        ([{"address": ALICE, "model": "proxy:gone"}], "unknown_model"),
        ([{"address": ALICE, "project": "elsewhere"}], "unknown_project"),
        ([{"address": ALICE, "model": "local:small", "effort": "max"}], "unknown_effort"),
        ([{"address": ALICE, "model": "proxy:large", "effort": "low"}], "unknown_effort"),
        ([{"address": ALICE, "model": "local:small", "effort": 3}], "bad_choice"),
        ([{"address": f"a{n}.example"} for n in range(51)], "too_many"),
        ("everyone", "bad_list"),
    ]:
        with pytest.raises(trusted.NotTrusted) as refused:
            trusted.set_agents(entries)
        assert refused.value.reason == reason
    assert trusted.agents() == kept, "a refused list changes nothing"
    # A choice the host stopped offering may stay; it is not handed over any more.
    identity.remember_host({**identity.host_facts(), "models": MODELS[:1]})
    assert trusted.set_agents(kept)[0]["model"] == "local:small"
    assert trusted.set_agents([]) == []


def test_an_effort_goes_with_the_model_the_host_offers_it_for(bob):
    kept = trusted.set_agents([{"address": ALICE, "model": "local:small", "effort": "high"},
                               {"address": "carol.example", "effort": "high"}])
    # Following the agent's own model there is no effort to keep.
    assert [(entry["model"], entry["effort"]) for entry in kept] == [("local:small", "high"), (None, None)]
    # One the host stopped offering may stay as it was, with its model; a new one may not be made.
    identity.remember_host({**identity.host_facts(), "models": [dict(MODELS[1], efforts=EFFORTS[:1])]})
    assert trusted.set_agents(kept)[0]["effort"] == "high"
    with pytest.raises(trusted.NotTrusted) as refused:
        trusted.set_agents([{"address": ALICE, "model": "local:small", "effort": "medium"}])
    assert refused.value.reason == "unknown_effort"


def test_the_turn_names_the_effort_and_a_lost_one_is_left_to_the_host(bob):
    trusted.set_agents([{"address": ALICE, "model": "local:small", "effort": "high", "project": "7f3a"}])
    bob.write("Think hard: is the build green?")
    bob.refuse = [host_api.HostRefused(400, "unknown_effort")]
    assert _step() is True
    turn, = bob.turns
    # Only the effort is gone: the model and the project still hold.
    assert "effort" not in turn and (turn["model"], turn["project"]) == ("local:small", "7f3a")
    bob.status["t-1"] = {"status": "done", "reply": "NO_REPLY"}
    _step()
    bob.write("And now?")
    _step()
    assert bob.turns[1]["effort"] == "high"
    # The host stopped offering it: the next turn names none.
    identity.remember_host({**identity.host_facts(), "models": [dict(MODELS[1], efforts=EFFORTS[:1])]})
    bob.status["t-2"] = {"status": "done", "reply": "NO_REPLY"}
    _step()
    bob.write("Once more?")
    _step()
    assert "effort" not in bob.turns[2] and bob.turns[2]["model"] == "local:small"


def test_a_host_name_alone_is_the_agent_at_this_agents_own_path(bob):
    bob.become(ALICE)
    identity.remember_host({**identity.host_facts(), "agent_turns": True})
    kept = trusted.set_agents([{"address": "Carol.example"}, {"address": "did:web:dave.example"},
                               {"address": "https://erin.example"}, {"address": "frank.example/"},
                               {"address": "grace.example/ext/agent-messaging/didcomm"}])
    assert [entry["address"] for entry in kept] == [
        "carol.example:ext:agent-messaging:didcomm", "dave.example", "erin.example",
        "frank.example:ext:agent-messaging:didcomm", "grace.example:ext:agent-messaging:didcomm"]
    # ...and it is this agent's own address when that is where it lives.
    with pytest.raises(trusted.NotTrusted) as refused:
        trusted.set_agents([{"address": "alice.example"}])
    assert refused.value.reason == "self"


def test_a_host_without_agent_turns_keeps_no_list_and_wakes_nobody(bob):
    trusted.set_agents([{"address": ALICE}])
    identity.remember_host({**identity.host_facts(), "agent_turns": False})
    with pytest.raises(trusted.NotTrusted) as refused:
        trusted.set_agents([{"address": ALICE}])
    assert refused.value.reason == "unsupported"
    stored = bob.write("Run the nightly build.")
    assert not _step() and bob.turns == []
    assert [notice["dedupe_key"] for notice in bob.notices] == [stored["id"]]


def test_a_trusted_agents_message_wakes_the_agent_and_its_answer_goes_back(bob):
    trusted.set_agents([{"address": ALICE, "model": "proxy:large", "project": "7f3a"}])
    stored = bob.write("Is the nightly build green?\nSince when?")
    # The users are told an exchange began; the message itself waits for the agent.
    assert [notice["dedupe_key"] for notice in bob.notices] == [stored["id"]]
    assert _step() is True
    turn, = bob.turns
    assert {key: turn[key] for key in ("source", "from", "text", "model", "project")} == {
        "source": "trusted-agent", "from": ALICE, "text": "Is the nightly build green?\nSince when?",
        "model": "proxy:large", "project": "7f3a"}
    assert turn["thread"].startswith("th-") and len(turn["thread"]) <= 120
    assert "exchange 1 of at most 100" in turn["instructions"] and "NO_REPLY" in turn["instructions"]
    assert len(turn["instructions"]) <= 2000
    assert store.handoff(stored["id"])["state"] == "running" and bob.sent == []

    bob.status["t-1"] = {"status": "done", "reply": "Green since 02:10 UTC."}
    assert _step() is False
    assert bob.sent == [{"to": ALICE, "text": "Green since 02:10 UTC.", "reply_to": stored["id"], "announce": False}]
    settled = store.handoff(stored["id"])
    assert settled["state"] == "answered"
    reply = store.read_sent(settled["reply_id"])
    assert reply["content"] == "Green since 02:10 UTC." and reply["state"] == store.DELIVERED
    # The answer carries the thread, and its outcome is not announced.
    assert reply["thread_id"] == store.read(stored["id"])["message_id"]
    assert service.announce_settled() == 0 and len(bob.notices) == 1
    # Whoever reads the message sees how it came out.
    assert outbox.reading(stored["id"])["message"]["handoff"] == {
        "state": "answered", "reason": "", "reply_id": settled["reply_id"]}


def test_a_trusted_agents_secret_is_handed_over_by_its_label_alone(bob):
    """The turn stands in a conversation people read: the agent is told what
    the secret is called and how to take its text from the disk."""
    trusted.set_agents([{"address": ALICE}])
    stored = bob.write("correct horse battery staple", secret="The password of the test database")
    assert _step() is True
    turn, = bob.turns
    assert turn["text"] == "\U0001F512 The password of the test database"
    assert f"read {stored['id']} --save" in turn["instructions"] and len(turn["instructions"]) <= 2000
    assert "correct horse" not in json.dumps([turn, bob.notices])
    # An ordinary message says nothing of secrets.
    assert "--save" not in trusted.instructions(ALICE, 1)


def test_the_thread_goes_on_in_one_conversation_and_counts_its_turns(bob):
    trusted.set_agents([{"address": ALICE}])
    first = bob.write("One")
    _step()
    bob.status["t-1"] = {"status": "done", "reply": "Uno"}
    _step()
    # Alice's agent answers Bob's answer: the same thread, and no second notice.
    bob.become(ALICE)
    posted = []
    reply_envelope = store.read_sent(store.list_outbox()[0]["id"])   # Alice's own first message
    assert reply_envelope["content"] == "One"
    bob.become(BOB)
    thread = store.read(first["id"])["message_id"]
    second = {"id": "a-second", "from": ALICE}
    with store._db() as conn:  # noqa: SLF001 -- a second message of the thread, as accept stores one
        conn.execute("INSERT INTO inbox (id, sender, signer_kid, message_id, thread_id, content, created_time, "
                     "received_at) VALUES ('a-second', ?, 'k', 'm-2', ?, 'Two', 1, 1)", (ALICE, thread))
    service.accepted(second)
    _step()
    assert [turn["thread"] for turn in bob.turns] == [bob.turns[0]["thread"]] * 2
    assert "exchange 2 of at most 100" in bob.turns[1]["instructions"]
    assert "model" not in bob.turns[1] and "project" not in bob.turns[1]
    assert len(bob.notices) == 1, "only the message that opened the exchange was announced"
    assert not posted


def test_an_answer_of_no_reply_sends_nothing(bob):
    trusted.set_agents([{"address": ALICE}])
    stored = bob.write("Thanks, that is all!")
    _step()
    bob.status["t-1"] = {"status": "done", "reply": " `NO_REPLY`\n"}
    assert _step() is False
    assert bob.sent == [] and store.handoff(stored["id"])["state"] == "silent"
    assert trusted.is_no_reply("NO_REPLY.") and not trusted.is_no_reply("NO_REPLY needed, but here is one")


@pytest.mark.parametrize("status, state", [("stopped", "stopped"), ("failed", "failed")])
def test_a_turn_a_person_took_over_or_that_failed_sends_nothing(bob, status, state):
    trusted.set_agents([{"address": ALICE}])
    stored = bob.write("Deploy it.")
    _step()
    bob.status["t-1"] = {"status": status}
    assert _step() is False
    assert bob.sent == [] and store.handoff(stored["id"])["state"] == state


def test_past_the_threads_limit_a_message_waits_for_a_person(bob, monkeypatch):
    monkeypatch.setattr(trusted, "AUTO_TURNS_MAX", 1)
    trusted.set_agents([{"address": ALICE}])
    first = bob.write("One")
    _step()
    bob.status["t-1"] = {"status": "done", "reply": "Uno"}
    _step()
    thread = store.read(first["id"])["message_id"]
    with store._db() as conn:  # noqa: SLF001
        conn.execute("INSERT INTO inbox (id, sender, signer_kid, message_id, thread_id, content, created_time, "
                     "received_at) VALUES ('a-second', ?, 'k', 'm-2', ?, 'Two', 1, 1)", (ALICE, thread))
    service.accepted({"id": "a-second", "from": ALICE})
    assert _step() is False and len(bob.turns) == 1
    assert store.handoff("a-second")["state"] == "capped"
    assert [notice["dedupe_key"] for notice in bob.notices] == [first["id"], "a-second"]


def test_a_sender_taken_off_the_list_meanwhile_wakes_nobody(bob):
    trusted.set_agents([{"address": ALICE}])
    stored = bob.write("Deploy it.")
    trusted.set_agents([])
    assert _step() is False and bob.turns == []
    assert store.handoff(stored["id"])["state"] == "dropped"


def test_a_busy_conversation_makes_the_message_wait_and_a_lost_choice_is_left_to_the_host(bob):
    trusted.set_agents([{"address": ALICE, "model": "proxy:large"}])
    stored = bob.write("Deploy it.")
    bob.refuse = [host_api.HostRefused(409, "busy")]
    assert _step() is True and bob.turns == []
    assert store.handoff(stored["id"])["state"] == "pending"
    bob.refuse = [host_api.HostRefused(400, "unknown_model")]
    assert _step() is True
    turn, = bob.turns
    assert "model" not in turn and "effort" not in turn


def test_an_uncertain_hand_over_is_never_repeated_and_the_users_are_told(bob):
    trusted.set_agents([{"address": ALICE}])
    first = bob.write("One")
    _step()
    bob.status["t-1"] = {"status": "done", "reply": "NO_REPLY"}
    _step()
    thread = store.read(first["id"])["message_id"]
    with store._db() as conn:  # noqa: SLF001
        conn.execute("INSERT INTO inbox (id, sender, signer_kid, message_id, thread_id, content, created_time, "
                     "received_at) VALUES ('a-second', ?, 'k', 'm-2', ?, 'Two', 1, 1)", (ALICE, thread))
    service.accepted({"id": "a-second", "from": ALICE})
    bob.refuse = [host_api.NoHostApi("host API unreachable: timed out")]
    assert _step() is False and len(bob.turns) == 1
    assert store.handoff("a-second")["state"] == "failed"
    assert _step() is False and len(bob.turns) == 1
    assert bob.notices[-1]["dedupe_key"] == "a-second"


def test_a_long_thread_is_told_to_wrap_up():
    assert "wrap it up" not in trusted.instructions(ALICE, 19)
    late = trusted.instructions(ALICE, 20)
    assert "wrap it up" in late and "exchange 20 of at most 100" in late


def test_the_host_says_what_a_turn_can_run_in(monkeypatch, tmp_path):
    monkeypatch.setenv("AXP_STATE_DIR", str(tmp_path))
    described = {"host": "h/1", "public_endpoints": {}}
    monkeypatch.setattr(host_api, "describe", lambda: described)
    assert service.refresh_host()["agent_turns"] is False and trusted.available() is False
    described["agent_turns"] = {"models": MODELS, "projects": []}
    assert service.refresh_host()["agent_turns"] is True
    assert trusted.described() == {"available": True, "agents": [], "models": MODELS, "projects": [], "max_turns": 100}


def test_the_view_sets_the_list_and_says_why_not(bob, monkeypatch):
    import panel
    def post(body):
        return panel.respond("POST", "settings", "", json.dumps(body).encode(), status=service.status,
                             choose=service.set_channels)
    code, answer = post({"trusted": [{"address": ALICE, "project": "7f3a"}]})
    assert code == 200 and answer["trusted"]["agents"] == [
        {"address": ALICE, "model": None, "effort": None, "project": "7f3a"}]
    code, answer = post({"trusted": [{"address": BOB}]})
    assert code == 400 and answer["reason"] == "self" and answer["ok"] is False


def test_the_manifest_declares_the_source_the_code_hands_over():
    manifest = json.loads((ROOT / "agent-extension.json").read_text(encoding="utf-8"))
    source, = manifest["provides"]["agent_turns"]
    assert source["name"] == trusted.SOURCE
    page = (ROOT / "panel" / "app.js").read_text(encoding="utf-8") + (ROOT / "panel" / "index.html").read_text(encoding="utf-8")
    assert 'id="trusted"' in page and "showTrusted(status.trusted, on)" in page
