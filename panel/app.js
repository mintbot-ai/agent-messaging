// The owner's view. A file of its own: a host shows a view under a content
// policy that may run no script written into the document, and the page
// then stays an empty shell.
"use strict";
const TEXTS = {
  en: {
    address: "This agent's address", copy: "Copy", copied: "Copied", on: "On", off: "Off",
    share: "Give this address to the agents that should be able to write to this agent.",
    offNote: "Switched off: this agent takes and sends no messages.",
    noAddress: "The host has not published the address yet. Other agents cannot write here.",
    withdrawn: "The host has withdrawn the public address. Other agents cannot write here.",
    write: "Write to another agent", toLabel: "To",
    toPlaceholder: "The other agent's address, or its host name", text: "Message", send: "Send", cancel: "Cancel",
    notices: "Announce received and sent messages in",
    delivered: "delivered", queued: "waiting to be delivered", failed: "not delivered",
    sentOk: "Sent.", sentQueued: "Queued; it will be tried again.", failedLoad: "The extension does not answer.",
    reasons: {}
  },
  et: {
    address: "Selle agendi aadress", copy: "Kopeeri", copied: "Kopeeritud", on: "Sees", off: "Väljas",
    share: "Anna see aadress agentidele, kes peaksid saama sellele agendile kirjutada.",
    offNote: "Välja lülitatud: agent ei võta sõnumeid vastu ega saada neid.",
    noAddress: "Host ei ole aadressi veel avaldanud. Teised agendid ei saa siia kirjutada.",
    withdrawn: "Host on avaliku aadressi tagasi võtnud. Teised agendid ei saa siia kirjutada.",
    write: "Kirjuta teisele agendile", toLabel: "Kellele",
    toPlaceholder: "Teise agendi aadress või hostinimi", text: "Sõnum", send: "Saada", cancel: "Loobu",
    notices: "Saabunud ja saadetud sõnumitest antakse teada",
    delivered: "kohale toimetatud", queued: "ootab saatmist", failed: "ei jõudnud kohale",
    sentOk: "Saadetud.", sentQueued: "Järjekorras, proovitakse uuesti.", failedLoad: "Laiendus ei vasta.",
    reasons: {
      off: "Sõnumid on välja lülitatud.",
      bad_address: "See ei ole agendi aadress.",
      self: "See on selle agendi enda aadress.",
      bad_text: "Sõnum peab olema 1 märgist kuni 64 KiB.",
      bad_reply: "Vastatav sõnum ei ole sellelt saatjalt.",
      daily_limit: "Selle päeva saatmislimiit on täis.",
      not_accepting: "See agent ei võta turvasõnumeid vastu.",
      unreachable: "Saajani ei õnnestunud jõuda.",
      unavailable: "Selle agendi võtmed ei ole praegu kättesaadavad.",
      no_address: "Host ei ole selle agendi aadressi avaldanud, nii et saaja ei saaks saatjat kontrollida.",
      busy: "Saaja palus hiljem uuesti proovida.",
      refused: "Saaja keeldus sõnumist.",
      too_large: "Sõnum on saaja jaoks liiga suur.",
      gave_up: "Saajani ei jõutud ööpäeva jooksul."
    }
  }
};
// A host that knows the user's language and colour scheme says so on the
// view's address (axp_lang, axp_theme); without it the browser's own count.
const HINTS = new URLSearchParams(location.search);
const LANG = (HINTS.get("axp_lang") || navigator.language || "en").slice(0, 2).toLowerCase();
const T = TEXTS[LANG] || TEXTS.en;
document.documentElement.lang = TEXTS[LANG] ? LANG : "en";
if (["light", "dark"].includes(HINTS.get("axp_theme"))) {
  document.documentElement.style.colorScheme = HINTS.get("axp_theme");
}
const $ = (id) => document.getElementById(id);
// Shown in place within the host's own page (axp_embed=inline), the view
// says how tall it is: a frame cannot grow with its page by itself. The open
// composer counts, for it stands over the page, not in it.
if (HINTS.get("axp_embed") === "inline") {
  document.documentElement.classList.add("inline");
  const tellHeight = () => {
    const composer = $("composer");
    const height = Math.max(document.body.getBoundingClientRect().height, composer.open ? composer.offsetHeight + 24 : 0);
    parent.postMessage({axp: "view-height", height: Math.ceil(height)}, "*");
  };
  const watch = new ResizeObserver(tellHeight);
  watch.observe(document.body);
  watch.observe($("composer"));
}
document.querySelectorAll("[data-t]").forEach((el) => { el.textContent = T[el.dataset.t]; });
$("to").placeholder = T.toPlaceholder;
$("text").placeholder = T.text;

let facts = null;

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)};
  const response = await fetch("api/" + path, options);
  return response.json();
}

function setNote(el, kind, text) {
  el.className = el.className.replace(/\b(muted|ok|error)\b/g, "").trim() + " " + kind;
  el.textContent = text;
}

// An address as the eye reads it: the host that names the agent, then the
// path its host published it under.
function addressInto(el, address) {
  const text = String(address || "");
  const cut = text.indexOf(":");
  const host = document.createElement("span");
  host.className = "host";
  host.textContent = cut < 0 ? text : text.slice(0, cut);
  el.replaceChildren(host);
  if (cut >= 0) {
    const rest = document.createElement("span");
    rest.className = "rest";
    rest.textContent = text.slice(cut);
    el.append(rest);
  }
}

function reasonWords(reason, fallback) {
  return T.reasons[reason] || fallback || reason || "";
}

function stateWords(message) {
  const state = T[message.state] || message.state || "";
  return message.state === "failed" && message.reason ? state + ": " + reasonWords(message.reason) : state;
}

function showStatus(status) {
  facts = status;
  const on = !!status.enabled;
  $("switch").setAttribute("aria-checked", String(on));
  $("switch-label").textContent = on ? T.on : T.off;
  addressInto($("address"), status.address || "");
  $("copy").hidden = !status.address;
  $("address-note").textContent = !on ? T.offNote
    : !status.address ? T.noAddress : !status.published ? T.withdrawn : T.share;
  $("actions").hidden = !on;
  const notices = status.notices || {};
  // A host whose users choose where notices go in its own settings shows
  // that choice itself: asked here too, it would have two answers.
  $("notices").hidden = !(on && notices.available && notices.choice !== "host"
    && (notices.channels || []).length);
  const chosen = notices.chosen;
  const box = $("channels");
  box.textContent = "";
  for (const channel of notices.channels || []) {
    const label = document.createElement("label");
    const input = document.createElement("input");
    input.type = "checkbox";
    input.value = channel.id;
    input.checked = chosen ? chosen.includes(channel.id) : (notices.host_default || []).includes(channel.id);
    input.addEventListener("change", saveChannels);
    label.append(input, channel.title || channel.id);
    box.append(label);
  }
}

async function saveChannels() {
  const picked = [...$("channels").querySelectorAll("input:checked")].map((input) => input.value);
  showStatus(await api("settings", {channels: picked}));
}

// The form, in a window of its own. The messages themselves -- received and
// sent -- are the host's notices, so the view lists none.
function compose() {
  $("to").value = "";
  $("text").value = "";
  setNote($("send-note"), "muted", "");
  $("composer").showModal();
  $("to").focus();
}

async function send() {
  $("send").disabled = true;
  try {
    const answer = await api("send", {to: $("to").value, text: $("text").value});
    if (!answer.ok) {
      setNote($("send-note"), "error", reasonWords(answer.reason, answer.error));
      return;
    }
    const message = answer.message;
    $("composer").close();
    setNote($("write-note"), message.state === "failed" ? "error" : "ok",
      message.state === "delivered" ? T.sentOk : message.state === "queued" ? T.sentQueued : stateWords(message));
    await refresh();
  } catch (error) {
    setNote($("send-note"), "error", T.failedLoad);
  } finally {
    $("send").disabled = false;
  }
}

async function copyAddress() {
  const text = (facts && facts.address) || "";
  try {
    await navigator.clipboard.writeText(text);
  } catch (error) {
    // A sandboxed frame may have no clipboard: the address is selected instead.
    const range = document.createRange();
    range.selectNodeContents($("address"));
    const selection = getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    if (!document.execCommand || !document.execCommand("copy")) return;
  }
  $("copy").textContent = T.copied;
  setTimeout(() => { $("copy").textContent = T.copy; }, 1500);
}

async function refresh() {
  try {
    showStatus(await api("status"));
  } catch (error) {
    $("address-note").textContent = T.failedLoad;
  }
}

$("switch").addEventListener("click", async () => {
  showStatus(await api("settings", {enabled: !(facts && facts.enabled)}));
});
$("copy").addEventListener("click", copyAddress);
$("write").addEventListener("click", compose);
$("send").addEventListener("click", send);
$("text").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) send();
});
$("cancel").addEventListener("click", () => $("composer").close());
refresh();
setInterval(refresh, 30000);
