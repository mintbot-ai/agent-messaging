"""The owner's view: nothing without the service's token, and the same
messages the command line shows."""
import json
import re
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import agent_messaging_outbox as outbox  # noqa: E402
import agent_messaging_store as store  # noqa: E402
import identity  # noqa: E402
import service  # noqa: E402
from version import __version__  # noqa: E402

TOKEN = "t" * 40
CHANNELS = [{"id": "signal", "title": "Signal"}, {"id": "whatsapp", "title": "WhatsApp"}]


@pytest.fixture
def view(tmp_path, monkeypatch):
    monkeypatch.setenv("AXP_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("MINTBOT_AGENT_MESSAGING_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("AXP_HOST_API", raising=False)
    (tmp_path / "token").write_text(TOKEN + "\n")
    facts = {"address": "alice.example:ext:agent-messaging:didcomm", "published": True, "channels": CHANNELS,
             "default_channels": ["signal", "whatsapp"], "notifications": True}
    # The service asks its host before it answers the view; this host says the same each time.
    monkeypatch.setattr(service, "refresh_host", lambda: identity.remember_host(facts) or facts)
    identity.remember_host(facts)
    store.update_settings(enabled=True)
    store.ensure_key(0)
    server = ThreadingHTTPServer(("127.0.0.1", 0), service.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def call(path, body=None, token=TOKEN, raw=False):
        headers = {"Authorization": "Bearer " + token} if token else {}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        request = urllib.request.Request(base + path, data=data, headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=10) as response:
                payload = response.read()
                return response.status, payload if raw else json.loads(payload)
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read() or b"{}")

    yield call
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("path", ["/panel/", "/panel/api/status", "/panel/api/messages", "/panel/api/contacts"])
@pytest.mark.parametrize("token", [None, "wrong"])
def test_the_view_answers_nobody_without_the_token(view, path, token):
    assert view(path, token=token)[0] == 401


def test_without_a_token_file_nothing_is_served(view, tmp_path):
    (tmp_path / "token").unlink()
    assert view("/panel/api/status")[0] == 503


def test_the_public_routes_need_no_token(view):
    status, document = view("/did.json", token=None)
    assert status == 200 and document["id"].startswith("did:web:alice.example")


def test_the_page_is_served_and_names_no_host(view):
    status, page = view("/panel/", raw=True)
    assert status == 200 and b"<!doctype html>" in page
    for word in (b"mintbot", b"Telegram", b"telegram"):
        assert word not in page, "the view offers the host's own channels, by the titles the host gives"


def test_the_page_runs_no_script_of_its_own_and_its_script_is_served(view):
    """A host shows the view under a content policy that runs only scripts
    fetched from the view's own address: a script written into the document,
    or a handler in an attribute, is dropped there and the page stays an
    empty shell (it did, on mintbot, until this was a file)."""
    page = view("/panel/", raw=True)[1].decode()
    scripts = re.findall(r"<script\b([^>]*)>(.*?)</script>", page, re.S)
    assert scripts == [(' src="app.js"', "")]
    assert not re.search(r"\son[a-z]+\s*=", page), "no handler attributes either"
    assert "javascript:" not in page
    status, script = view("/panel/app.js", raw=True)
    assert status == 200 and b'fetch("api/" + path' in script
    assert view("/panel/app.js", token=None)[0] == 401
    for word in (b"mintbot", b"Telegram", b"telegram"):
        assert word not in script


def test_the_view_takes_the_hosts_language_and_colour_scheme_from_its_address():
    script = (ROOT / "panel" / "app.js").read_text(encoding="utf-8")
    assert 'HINTS.get("axp_lang")' in script and 'HINTS.get("axp_theme")' in script


def test_the_view_can_stand_in_place_within_the_hosts_page():
    """The manifest offers it, the page then keeps no surface or margin of its
    own, and it tells the host its height; in a window of its own it paints
    its surface itself, whatever the host's frame stands on."""
    manifest = json.loads((ROOT / "agent-extension.json").read_text(encoding="utf-8"))
    assert "inline" in manifest["provides"]["panel_views"][0]["capabilities"]
    script = (ROOT / "panel" / "app.js").read_text(encoding="utf-8")
    assert 'HINTS.get("axp_embed") === "inline"' in script
    assert 'parent.postMessage({axp: "view-height"' in script
    page = (ROOT / "panel" / "index.html").read_text(encoding="utf-8")
    assert "html { background: Canvas; color: CanvasText; }" in page
    assert "html.inline { background: transparent; }" in page


def test_in_a_window_of_its_own_the_view_lists_the_messages_whole():
    """A notice carries at most 1000 characters of a message: in a window of
    its own the view lists the messages, received and sent, and an opened one
    shows its whole text. In place within the host's page it stays the switch
    and the settings, and asks for no message."""
    page = (ROOT / "panel" / "index.html").read_text(encoding="utf-8")
    script = (ROOT / "panel" / "app.js").read_text(encoding="utf-8")
    assert '<section id="messages" hidden>' in page and 'id="message-list"' in page
    assert "if (INLINE || !(facts && facts.enabled))" in script
    assert 'api("messages?folder=inbox&limit="' in script and 'api("messages?folder=outbox&limit="' in script
    assert 'api("message?id=" + encodeURIComponent(message.id))' in script
    assert "full.textContent = texts.get(message.id)" in script
    assert "T.secretHidden" in script, "a secret shows what it is called, never its text"


def test_status_carries_the_version_address_and_the_hosts_channels(view):
    status, facts = view("/panel/api/status")
    assert status == 200 and facts["version"] == __version__ and facts["enabled"] is True
    assert facts["address"] == "alice.example:ext:agent-messaging:didcomm"
    assert facts["notices"]["channels"] == CHANNELS and facts["notices"]["chosen"] is None
    assert facts["announces"] == ["message-received", "message-sent", "message-not-delivered"]
    assert facts["features"] == ["short-address", "replies", "trusted-agents", "address-forms", "secrets",
                                 "contacts"]


def test_the_user_picks_among_the_hosts_channels(view):
    assert view("/panel/api/settings", {"channels": ["signal"]})[1]["notices"]["chosen"] == ["signal"]
    status, refusal = view("/panel/api/settings", {"channels": ["telegram"]})
    assert status == 400 and refusal["ok"] is False, "a channel this host does not offer"
    assert view("/panel/api/settings", {"channels": []})[1]["notices"]["chosen"] == []
    assert view("/panel/api/settings", {"channels": None})[1]["notices"]["chosen"] is None


def test_the_view_offers_no_choice_where_the_host_asks_its_users():
    script = (ROOT / "panel" / "app.js").read_text(encoding="utf-8")
    assert 'notices.choice !== "host"' in script


def test_the_switch(view):
    assert view("/panel/api/settings", {"enabled": False})[1]["enabled"] is False
    assert view("/did.json", token=None)[0] == 404, "switched off, the address answers nobody"
    assert view("/panel/api/send", {"to": "bob.example", "text": "hello"})[1]["reason"] == "off"
    assert view("/panel/api/settings", {"enabled": True})[1]["enabled"] is True
    assert view("/panel/api/settings", {"enabled": "yes"})[0] == 400


def test_sending_lists_the_message_and_reads_it_back(view, monkeypatch):
    sent = {"id": "s1", "to": "bob.example", "state": "delivered"}
    seen = {}
    monkeypatch.setattr(outbox, "send", lambda **kw: seen.update(kw) or sent)
    status, answer = view("/panel/api/send", {"to": "bob.example", "text": "Thursday at ten?"})
    assert status == 200 and answer == {"ok": True, "message": sent}
    assert seen == {"to": "bob.example", "text": "Thursday at ten?", "reply_to": "", "secret": None}
    assert view("/panel/api/messages?folder=inbox")[1]["messages"] == []
    assert view("/panel/api/messages?folder=outbox")[1]["messages"] == []
    assert view("/panel/api/messages?folder=elsewhere")[0] == 400
    assert view("/panel/api/message?id=a-missing")[1]["ok"] is False


def test_the_form_sends_a_secret_with_what_it_is_called(view, monkeypatch):
    seen = {}
    monkeypatch.setattr(outbox, "send", lambda **kw: seen.update(kw) or {"id": "s1"})
    assert view("/panel/api/send", {"to": "bob.example", "text": "hunter2", "secret": "The database password"})[0] == 200
    assert seen["secret"] == "The database password"
    page = (ROOT / "panel" / "index.html").read_text(encoding="utf-8")
    script = (ROOT / "panel" / "app.js").read_text(encoding="utf-8")
    assert 'id="secret"' in page and 'id="secret-label"' in page
    assert 'secret: $("secret").checked ? $("secret-label").value : null' in script


def test_the_form_is_offered_the_agents_written_with(view, monkeypatch):
    """Each by the address a user writes it to: the host name alone for an
    agent at this agent's own path on its host. The view offers them under
    the recipient's field as soon as it takes the keyboard."""
    asked = []
    known = [{"address": "bob.example:ext:agent-messaging:didcomm", "last_at": 20},
             {"address": "carol.example", "last_at": 10}]
    monkeypatch.setattr(store, "contacts", lambda limit: asked.append(limit) or known)
    status, answer = view("/panel/api/contacts?limit=5")
    assert status == 200 and asked == [5]
    assert answer == {"ok": True, "contacts": [{"address": "bob.example", "last_at": 20},
                                               {"address": "carol.example", "last_at": 10}]}
    assert view("/panel/api/settings", {"enabled": False})[1]["enabled"] is False
    assert view("/panel/api/contacts")[1]["reason"] == "off"
    page = (ROOT / "panel" / "index.html").read_text(encoding="utf-8")
    script = (ROOT / "panel" / "app.js").read_text(encoding="utf-8")
    assert 'id="contacts" class="options" role="listbox" hidden' in page
    assert 'api("contacts")' in script and '$("to").addEventListener("focus", offerContacts)' in script


def test_unknown_routes_and_bad_bodies(view):
    assert view("/panel/api/nothing")[0] == 404
    assert view("/panel/other.html")[0] == 404
    assert view("/panel/api/send", ["not", "an", "object"])[0] == 400


def test_without_an_address_nothing_is_sent_and_the_reason_says_so(view, monkeypatch):
    identity.remember_host({"address": None, "published": False})
    monkeypatch.setattr(service, "refresh_host", lambda: {})
    assert view("/panel/api/send", {"to": "bob.example", "text": "hello"})[1]["reason"] == "no_address"
