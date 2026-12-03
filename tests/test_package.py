"""The package as it is shipped: the manifest validates, the artifact holds
every file the hooks install, and the key directories agree."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / "agent-extension.json").read_text(encoding="utf-8"))


def test_the_artifact_lists_every_runtime_file():
    script = (ROOT / "scripts" / "build-artifact.sh").read_text(encoding="utf-8")
    listed = set(re.search(r"RUNTIME_FILES=\((.*?)\n\)", script, re.S).group(1).split())
    shipped = {str(path.relative_to(ROOT)) for path in (ROOT / "lib").glob("*.py")}
    shipped |= {str(path.relative_to(ROOT)) for path in (ROOT / "panel").iterdir()}
    shipped |= {"panel/index.html", "skills/agent-messaging/SKILL.md", "requirements.txt",
                "install.sh", "uninstall.sh", "healthcheck.sh"}
    assert shipped <= listed, sorted(shipped - listed)
    assert all((ROOT / name).is_file() for name in listed)


def test_the_install_hook_installs_every_file_of_the_view():
    hook = (ROOT / "install.sh").read_text(encoding="utf-8")
    for path in (ROOT / "panel").iterdir():
        assert f'"${{SOURCE_DIR}}/panel/{path.name}" "${{PREFIX}}/panel/{path.name}"' in hook, path.name


def test_the_manifest_declares_what_the_code_serves():
    provides = MANIFEST["provides"]
    service, = provides["services"]
    assert service["endpoint"] == "http://127.0.0.1:8671" and service["auth"]["token_file"] == "state:token"
    endpoint, = provides["public_endpoints"]
    assert {route["path"] for route in endpoint["routes"]} == {"/did.json", "/didcomm"}
    view, = provides["panel_views"]
    assert (view["service"], view["path"]) == ("inbox", "/panel/")
    assert provides["settings_section"]["views"] == [view["name"]]
    assert [kind["name"] for kind in provides["notifications"]] == [
        "message-received", "message-sent", "message-not-delivered"]
    sys.path.insert(0, str(ROOT / "lib"))
    import service
    assert [kind["name"] for kind in provides["notifications"]] == [
        service.NOTICE_KIND, service.NOTICE_SENT, service.NOTICE_NOT_DELIVERED]


def test_the_declarations_validate():
    """The whole manifest validates only once a release filled its artifact
    in (scripts/release.sh); the declarations validate as written."""
    axp = __import__("pytest").importorskip("axp.manifest")
    provides = MANIFEST["provides"]
    assert len(axp.validate_panel_views(provides)) == 1
    assert axp.validate_settings_section(provides)["views"] == ["messages"]
    assert len(axp.validate_public_endpoints(provides)) == 1
    assert len(axp.validate_notifications(provides)) == 3


def test_the_key_directories_list_both_keys_and_only_dev_lists_the_dev_key():
    live = json.loads((ROOT / "agent-extension-keys.json").read_text(encoding="utf-8"))["keys"]
    dev = json.loads((ROOT / "agent-extension-keys.dev.json").read_text(encoding="utf-8"))["keys"]
    assert dev[:len(live)] == live
    signing = MANIFEST["signing"]
    assert {"public_key": signing["public_key"], "key_id": signing["key_id"],
            "extensions": ["agent-messaging"]} in live
    dev_only = [entry for entry in dev[len(live):] if entry["extensions"] == ["agent-messaging"]]
    assert [entry["key_id"] for entry in dev_only] == ["mintbot.ai-agent-messaging-dev-2026"]
    assert not [entry for entry in live if "-dev-" in entry["key_id"]]
