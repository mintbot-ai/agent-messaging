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
    messages: "Messages", noMessages: "No messages yet.", copyText: "Copy text",
    secretHidden: "A secret: its text is shown to nobody, only what it is.",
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
    messages: "Sõnumid", noMessages: "Sõnumeid veel ei ole.", copyText: "Kopeeri tekst",
    secretHidden: "Saladus: selle teksti ei näidata kellelegi, ainult mis see on.",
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
const INLINE = HINTS.get("axp_embed") === "inline";
if (INLINE) {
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
$("contacts").setAttribute("aria-label", T.toLabel);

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

// The messages, received and sent, newest first -- in a window of the view's
// own only: in place within the host's page the view stays the switch and
// the settings. A notice carries at most 1000 characters of a message; here
// an opened message shows its whole text. A secret shows what it is called.
const LIST_LIMIT = 50;
let messagesShown = "";
let firstList = true;
const openIds = new Set();
const texts = new Map();

// How a user writes *address* to this agent: the host name alone where that
// agent lives at the same path on its host as this one (the notices' form).
function shortAddress(address, own) {
  const text = String(address || "");
  const cut = text.indexOf(":");
  const path = cut < 0 ? "" : text.slice(cut + 1);
  const ownCut = String(own || "").indexOf(":");
  return path && ownCut >= 0 && path === String(own).slice(ownCut + 1) ? text.slice(0, cut) : text;
}

function when(seconds) {
  try {
    return new Intl.DateTimeFormat(document.documentElement.lang, {dateStyle: "medium", timeStyle: "short"})
      .format(new Date(seconds * 1000));
  } catch (error) {
    return "";
  }
}

async function refreshMessages() {
  if (INLINE || !(facts && facts.enabled)) {
    $("messages").hidden = true;
    return;
  }
  let inbox, sent;
  try {
    [inbox, sent] = await Promise.all([api("messages?folder=inbox&limit=" + LIST_LIMIT),
      api("messages?folder=outbox&limit=" + LIST_LIMIT)]);
  } catch (error) {
    $("messages").hidden = false;
    setNote($("messages-note"), "error", T.failedLoad);
    return;
  }
  if (!inbox.ok || !sent.ok) {
    $("messages").hidden = true;
    return;
  }
  const rows = inbox.messages.map((message) => ({...message, folder: "inbox", at: message.received_at}))
    .concat(sent.messages.map((message) => ({...message, folder: "outbox", at: message.created_at})))
    .sort((a, b) => b.at - a.at).slice(0, LIST_LIMIT);
  $("messages").hidden = false;
  showMessages(rows);
}

function showMessages(rows) {
  // Drawn again only when something changed, so an open message and a
  // selection in it stay put across the refreshes.
  const shape = JSON.stringify(rows.map((message) => [message.id, message.seen, message.state]));
  if (shape === messagesShown) return;
  messagesShown = shape;
  setNote($("messages-note"), "muted", rows.length ? "" : T.noMessages);
  const own = (facts && facts.address) || "";
  const items = rows.map((message) => messageItem(message, own));
  $("message-list").replaceChildren(...items);
  // The window is mostly opened from the notice of the message that just
  // came or went: the newest one opens by itself, the first time.
  if (firstList && rows.length) openIds.add(rows[0].id);
  firstList = false;
  items.forEach((item, at) => {
    if (openIds.has(rows[at].id)) openMessage(item, rows[at]);
  });
}

function messageItem(message, own) {
  const item = document.createElement("div");
  item.className = "msg" + (message.folder === "inbox" && !message.seen ? " unread" : "");
  const head = document.createElement("button");
  head.type = "button";
  head.className = "head";
  head.setAttribute("aria-expanded", "false");
  const top = document.createElement("span");
  top.className = "top";
  const who = document.createElement("span");
  who.className = "addr";
  addressInto(who, shortAddress(message.folder === "inbox" ? message.from : message.to, own));
  // In for a message that came, out for one that went: as the notices say it.
  who.prepend(message.folder === "inbox" ? "\u2190 " : "\u2192 ");
  const stamp = document.createElement("span");
  stamp.className = "when";
  stamp.textContent = when(message.at) + (message.folder === "outbox" ? " \u00b7 " + stateWords(message) : "");
  top.append(who, stamp);
  const line = document.createElement("span");
  line.className = "line";
  line.textContent = message.secret ? "\u{1F512} " + (message.label || message.first_line) : message.first_line;
  head.append(top, line);
  const body = document.createElement("div");
  body.hidden = true;
  head.addEventListener("click", () => (body.hidden ? openMessage(item, message) : closeMessage(item, message)));
  item.append(head, body);
  return item;
}

function closeMessage(item, message) {
  openIds.delete(message.id);
  item.firstChild.setAttribute("aria-expanded", "false");
  item.lastChild.hidden = true;
}

async function openMessage(item, message) {
  const [head, body] = item.children;
  openIds.add(message.id);
  head.setAttribute("aria-expanded", "true");
  body.hidden = false;
  if (message.secret) {
    const note = document.createElement("p");
    note.className = "muted tools";
    note.textContent = T.secretHidden;
    body.replaceChildren(note);
    return;
  }
  if (!texts.has(message.id)) {
    // Reading a received message counts it as read.
    let answer = null;
    try {
      answer = await api("message?id=" + encodeURIComponent(message.id));
    } catch (error) {
      answer = null;
    }
    if (!answer || !answer.ok) {
      const note = document.createElement("p");
      note.className = "error tools";
      note.textContent = T.failedLoad;
      body.replaceChildren(note);
      return;
    }
    texts.set(message.id, String(answer.message.content || ""));
    item.classList.remove("unread");
  }
  const full = document.createElement("div");
  full.className = "full";
  full.textContent = texts.get(message.id);
  const copy = document.createElement("button");
  copy.className = "small";
  copy.textContent = T.copyText;
  copy.addEventListener("click", () => copyFrom(full, copy, T.copyText));
  const tools = document.createElement("div");
  tools.className = "row tools";
  tools.append(copy);
  body.replaceChildren(full, tools);
}

// A secret is sent with what it is called: that label is all anyone is shown.
function showSecretFields() {
  const secret = $("secret").checked;
  $("secret-field").hidden = !secret;
  $("secret-note").hidden = !secret;
}

// The agents this one has written with, offered under the recipient's field:
// all of them when the field takes the keyboard, then those the typed text is
// found in. A press or Enter writes one into the field.
let contacts = [];
let marked = -1;

function markContact(index) {
  const rows = [...$("contacts").children];
  marked = index;
  rows.forEach((row, at) => row.classList.toggle("marked", at === index));
  if (index < 0) {
    $("to").removeAttribute("aria-activedescendant");
    return;
  }
  $("to").setAttribute("aria-activedescendant", rows[index].id);
  rows[index].scrollIntoView({block: "nearest"});
}

function closeContacts() {
  $("contacts").hidden = true;
  $("to").setAttribute("aria-expanded", "false");
  markContact(-1);
}

function pickContact(address) {
  $("to").value = address;
  closeContacts();
}

function offerContacts() {
  const typed = $("to").value.trim().toLowerCase();
  // An address that is written out already needs no offer.
  const offered = contacts.filter((address) => address.includes(typed) && address !== typed);
  const rows = offered.map((address, at) => {
    const row = document.createElement("div");
    row.className = "addr option";
    row.id = "contact-" + at;
    row.setAttribute("role", "option");
    addressInto(row, address);
    // The field keeps the keyboard: a press picks without a blur.
    row.addEventListener("mousedown", (event) => {
      event.preventDefault();
      pickContact(address);
    });
    return row;
  });
  $("contacts").replaceChildren(...rows);
  $("contacts").hidden = !rows.length;
  $("to").setAttribute("aria-expanded", String(rows.length > 0));
  markContact(-1);
}

// Asked anew each time the form opens; until the answer comes, and when none
// does, the ones known from before are offered.
async function loadContacts() {
  try {
    const answer = await api("contacts");
    if (!answer.ok) return;
    contacts = answer.contacts.map((contact) => contact.address);
  } catch (error) {
    return;
  }
  if (document.activeElement === $("to")) offerContacts();
}

function walkContacts(event) {
  const count = $("contacts").hidden ? 0 : $("contacts").children.length;
  if (!count) return;
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    event.preventDefault();
    const next = event.key === "ArrowDown" ? marked + 1 : (marked < 0 ? count : marked) - 1;
    markContact((next + count) % count);
  } else if (event.key === "Enter" && marked >= 0) {
    event.preventDefault();
    pickContact($("contacts").children[marked].textContent);
  }
}

// The form, in a window of its own.
function compose() {
  $("to").value = "";
  $("text").value = "";
  $("secret").checked = false;
  $("secret-label").value = "";
  showSecretFields();
  setNote($("send-note"), "muted", "");
  $("composer").showModal();
  $("to").focus();
  loadContacts();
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

// The text of *el* to the clipboard, *button* saying so for a moment.
async function copyFrom(el, button, label) {
  try {
    await navigator.clipboard.writeText(el.textContent);
  } catch (error) {
    // A sandboxed frame may have no clipboard: the text is selected instead.
    const range = document.createRange();
    range.selectNodeContents(el);
    const selection = getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    if (!document.execCommand || !document.execCommand("copy")) return;
  }
  button.textContent = T.copied;
  setTimeout(() => { button.textContent = label; }, 1500);
}

function copyAddress() {
  return copyFrom($("address"), $("copy"), T.copy);
}

async function refresh() {
  try {
    showStatus(await api("status"));
  } catch (error) {
    $("address-note").textContent = T.failedLoad;
    return;
  }
  await refreshMessages();
}

$("switch").addEventListener("click", async () => {
  showStatus(await api("settings", {enabled: !(facts && facts.enabled)}));
  await refreshMessages();
});
$("copy").addEventListener("click", copyAddress);
$("write").addEventListener("click", compose);
$("send").addEventListener("click", send);
$("text").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) send();
});
$("secret").addEventListener("change", showSecretFields);
$("to").addEventListener("focus", offerContacts);
$("to").addEventListener("input", offerContacts);
$("to").addEventListener("blur", closeContacts);
$("to").addEventListener("keydown", walkContacts);
// Escape closes the open list first, the window only after it.
$("composer").addEventListener("cancel", (event) => {
  if ($("contacts").hidden) return;
  event.preventDefault();
  closeContacts();
});
$("cancel").addEventListener("click", () => $("composer").close());
$("trusted-add").addEventListener("click", addTrusted);
$("trusted-address").addEventListener("keydown", (event) => {
  if (event.key === "Enter") addTrusted();
});
refresh();
setInterval(refresh, 30000);
