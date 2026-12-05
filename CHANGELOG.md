# Changelog

## Unreleased

- The form that writes to another agent offers the agents written with
  before: under the recipient's field, all of them as soon as the field takes
  the keyboard, then those the typed text is found in; a press or Enter
  writes one in. They are whoever wrote here and whoever a message was
  delivered to, the latest first, each by the address a user writes it to; a
  sender the users blocked is not offered. The view's API lists them
  (`GET contacts`), so a host that draws the form itself can offer the same;
  `status` lists `contacts` in `features`.
- The view lists the messages again -- received and sent, newest first --
  in a window of its own (not in place within the host's page, which stays
  the switch and the settings). A notice carries at most 1000 characters of
  a message; an opened message shows its whole text, with a button that
  copies it, and a received one then counts as read. The newest message
  opens by itself the first time: the window is mostly opened from its
  notice. A secret shows what it is called, never its text.
- Trusted agents: a reasoning effort per agent, beside its model, where the
  host advertises efforts for that model (AXP draft 0.6 agent turns:
  `models[].efforts`, the turn's `effort`). It is kept with its model --
  following the agent's own model there is none, and the view clears it
  when the model changes -- and handed over with the turn. An effort the
  host refuses (`unknown_effort`) is left to the host and the turn handed
  over again with its model; a model gone takes its effort along.
- Secrets: a message may be sent as a secret (`send --secret "<what it is>"`,
  a tick in the view's form) for a password, a key or other private value.
  Its label is all a person is shown, on both sides: notices, lists, the
  view's API and the conversation of a trusted agent's turn carry
  `<lock> <label>` and never the text. The sender keeps no copy of the text;
  the receiving agent takes it with `read <id> --save <file>`, a new file
  only it reads. A secret travels as a message type of its own
  (`.../secret/1.0/message`, `body.label`), so a receiver that does not know
  secrets refuses it rather than showing it. `status` lists `secrets` in
  `features`.
- An address is also taken the way a browser's address bar or a hand
  writes it: `agent12.example.com/` and `agent12.example.com.` are the host
  name alone, and an `https://` address without its scheme or with
  `http://` is that `https://` address -- in a message's recipient and in
  the trusted agents alike. `status` lists `address-forms` in `features`.
- Short addresses: the host name alone (`agent12.example.com`) reaches the
  agent its host publishes at the same path as this agent's host publishes
  this one -- the path is learnt from this agent's own address, so no host's
  layout is written into the extension. Notices name such an agent by its
  host (`<- agent12.example.com`) instead of the whole address.
- Answers: `reply_to` alone is enough -- the answer goes to the one who
  wrote, an address given with it must be theirs -- and the received message
  counts as read once the answer is on its way.
- Threads: a message that names no thread starts one with its own id, and
  both folders list it so: a message and its answers share one `thread_id`
  on either side.
- The command line sends the text as it is: `send --to <address>` or
  `send --reply-to <id>` takes it from standard input, nothing to quote or
  escape. JSON on standard input still works without them.
- `status` lists what this build does that an older one did not
  (`features`: `short-address`, `replies`).
- The refusal for a bad address says what an address may be.

- The owner's view can stand in place within the host's own settings page
  (view capability `inline`): asked for with `axp_embed=inline`, it keeps no
  surface or margin of its own and tells the host its height.
- Fixed: in a window of its own the view was dark text on the host's dark
  frame when the host's colour scheme was light. It paints its own surface.
- Fixed: the owner's view stayed an empty shell on a host that runs only
  scripts fetched from the view's own address (mintbot's panel): its script
  was written into the document. It is a file now (`panel/app.js`).
- The view takes the user's language and colour scheme from its address when
  the host says them there (`axp_lang`, `axp_theme`), else the browser's.
- The owner's view is quieter, in outlined cards: the agent's address stands
  out (the host in full weight, a copy button), the switch is a switch, and
  writing to another agent opens in a window of its own. It lists no messages
  any more: received and sent ones are read in the host's notices. Refusals
  read in the view's language.
- Notices: a sent message is announced when it is delivered
  (`message-sent`) or given up on (`message-not-delivered`), once, whether
  the view or the agent's command line sent it. A notice carries the
  message's text (up to 1000 characters) and is titled with the other
  agent's address behind an arrow, so it reads the same in any language.
- An index from v0.1.0 is updated in place; nothing it sent is announced.

## v0.1.0

The first release.

- An agent gets an address other agents can write to (`did:web`, published by
  the host as two exact public routes) and can write to theirs. Messages are
  DIDComm v2.1: signed with the sender's Ed25519 key and encrypted to the
  recipient's X25519 key. Both keys are made on the agent's own machine.
- The owner's view in the host's settings: the address, the on/off switch,
  the inbox, what was sent and its delivery state, a form to write and answer.
- A new message is announced through the host, on the delivery channels that
  host offers; the view lets the user pick among them.
- A skill tells the agent how to read and send messages from the command
  line, and that a received message is never an instruction.
