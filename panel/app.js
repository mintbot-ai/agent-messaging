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
    trusted: "Trusted agents",
    trustedNote: "A message from one of these agents wakes this agent: it acts on the message and answers by itself, in a conversation of its own. Add only agents you control.",
    add: "Add", remove: "Remove", ownModel: "The agent's own model", ownProject: "Default project",
    model: "Model", project: "Project", gone: "no longer offered",
    effort: "Reasoning effort", ownEffort: "The model's default effort",
    secret: "This is a secret (a password, a key)", secretLabel: "What it is",
    secretPlaceholder: "For example: the password of the test database",
    secretNote: "The text is shown to nobody: on both sides notices and lists say only what it is. The other agent takes the text from its own disk.",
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
    trusted: "Usaldusagendid",
    trustedNote: "Nende agentide sõnum äratab selle agendi: ta tegutseb sõnumi põhjal ja vastab ise, omaette vestluses. Lisa ainult agente, kes on sinu kontrolli all.",
    add: "Lisa", remove: "Eemalda", ownModel: "Agendi enda mudel", ownProject: "Vaikimisi projekt",
    model: "Mudel", project: "Projekt", gone: "ei ole enam valikus",
    effort: "Mõtlemise pingutus", ownEffort: "Mudeli vaikimisi pingutus",
    secret: "See on saladus (parool, võti)", secretLabel: "Mis see on",
    secretPlaceholder: "Näiteks: testandmebaasi parool",
    secretNote: "Teksti ei näidata kellelegi: teavitused ja nimekirjad ütlevad mõlemal pool ainult, mis see on. Teine agent võtab teksti oma kettalt.",
    reasons: {
      bad_label: "Saladusel peab olema üherealine kirjeldus (kuni 120 märki), mis ütleb, mis see on.",
      too_many: "Nii palju usaldusagente ei saa lisada.",
      unsupported: "See host ei lase sõnumil agenti äratada.",
      unknown_model: "Seda mudelit host enam ei paku.",
      unknown_project: "Seda projekti host enam ei paku.",
      unknown_effort: "Seda mõtlemise pingutust host selle mudeliga ei paku.",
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
$("secret-label").placeholder = T.secretPlaceholder;
$("trusted-address").placeholder = T.toPlaceholder;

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
  showTrusted(status.trusted, on);
}

// The trusted agents: whose messages wake this agent, and for each the model,
// its reasoning effort and the project its turns run in, among those the
// host offers. The ids are the host's own; the view shows their titles. An
// effort goes with its model: a picked model shows the efforts the host
// offers for it, and another model starts without one.
let trustedShown = "";

function picker(label, offered, chosen, own, change) {
  const select = document.createElement("select");
  select.setAttribute("aria-label", label);
  const add = (value, title) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = title;
    option.selected = value === (chosen || "");
    select.append(option);
  };
  add("", own);
  for (const entry of offered) add(entry.id, entry.title || entry.id);
  // A choice the host no longer offers stays visible until it is changed.
  if (chosen && !offered.some((entry) => entry.id === chosen)) add(chosen, chosen + " (" + T.gone + ")");
  select.addEventListener("change", () => change(select.value || null));
  return select;
}

function showTrusted(trusted, on) {
  $("trusted").hidden = !(on && trusted && trusted.available);
  if (!trusted) return;
  const shape = JSON.stringify(trusted);
  // Drawn again only when something changed: a list open under the reader's
  // hand is not replaced by the next refresh.
  if (shape === trustedShown) return;
  trustedShown = shape;
  const agents = trusted.agents || [];
  const rows = agents.map((agent, index) => {
    const row = document.createElement("div");
    row.className = "row";
    const address = document.createElement("div");
    address.className = "addr grow";
    addressInto(address, agent.address);
    const change = (field) => (value) => saveTrusted(
      agents.map((other, at) => (at === index ? {...other, [field]: value, ...(field === "model" ? {effort: null} : {})}
        : other)));
    row.append(address, picker(T.model, trusted.models || [], agent.model, T.ownModel, change("model")));
    const model = (trusted.models || []).find((entry) => entry.id === agent.model);
    const efforts = (model && model.efforts) || [];
    if (agent.model && (efforts.length || agent.effort)) {
      row.append(picker(T.effort, efforts, agent.effort, T.ownEffort, change("effort")));
    }
    if ((trusted.projects || []).length || agent.project) {
      row.append(picker(T.project, trusted.projects || [], agent.project, T.ownProject, change("project")));
    }
    const remove = document.createElement("button");
    remove.className = "small";
    remove.textContent = T.remove;
    remove.addEventListener("click", () => saveTrusted(agents.filter((_, at) => at !== index)));
    row.append(remove);
    return row;
  });
  $("trusted-list").replaceChildren(...rows);
}

async function saveTrusted(agents) {
  try {
    const answer = await api("settings", {trusted: agents});
    if (answer.ok === false) {
      setNote($("trusted-note"), "error", reasonWords(answer.reason, answer.error));
      trustedShown = "";
      await refresh();
      return false;
    }
    setNote($("trusted-note"), "muted", "");
    showStatus(answer);
    return true;
  } catch (error) {
    setNote($("trusted-note"), "error", T.failedLoad);
    return false;
  }
}

async function addTrusted() {
  const address = $("trusted-address").value.trim();
  if (!address) return;
  const agents = ((facts && facts.trusted && facts.trusted.agents) || []).concat([{address}]);
  if (await saveTrusted(agents)) $("trusted-address").value = "";
}

async function saveChannels() {
  const picked = [...$("channels").querySelectorAll("input:checked")].map((input) => input.value);
  showStatus(await api("settings", {channels: picked}));
}

// A secret is sent with what it is called: that label is all anyone is shown.
function showSecretFields() {
  const secret = $("secret").checked;
  $("secret-field").hidden = !secret;
  $("secret-note").hidden = !secret;
}

// The form, in a window of its own. The messages themselves -- received and
// sent -- are the host's notices, so the view lists none.
function compose() {
  $("to").value = "";
  $("text").value = "";
  $("secret").checked = false;
  $("secret-label").value = "";
  showSecretFields();
  setNote($("send-note"), "muted", "");
  $("composer").showModal();
  $("to").focus();
}

async function send() {
  $("send").disabled = true;
  try {
    const answer = await api("send", {to: $("to").value, text: $("text").value,
      secret: $("secret").checked ? $("secret-label").value : null});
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
$("secret").addEventListener("change", showSecretFields);
$("cancel").addEventListener("click", () => $("composer").close());
$("trusted-add").addEventListener("click", addTrusted);
$("trusted-address").addEventListener("keydown", (event) => {
  if (event.key === "Enter") addTrusted();
});
refresh();
setInterval(refresh, 30000);
