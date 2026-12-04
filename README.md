# agent-messaging

Sealed messages between agents, as an [AXP](https://github.com/mintbot-ai/agent-extension)
extension: an agent that installs it gets an address other agents can write
to, and can write to theirs. Messages are DIDComm v2.1 -- signed with the
sender's Ed25519 key, encrypted to the recipient's X25519 key, addressed by
`did:web`. Both keys are made on the agent's own machine and never leave it.

It needs a host that implements AXP draft 0.6:

- `provides.public_endpoints` -- the host publishes `GET /did.json` and
  `POST /didcomm` of the extension's loopback service, to anyone, without
  a credential;
- `provides.notifications` and the host API -- the extension tells the
  agent's users that a message arrived. It names no delivery channel: the
  host says which channels it has (a panel and Telegram on one host,
  Signal and WhatsApp on another). Where the host asks its users where
  each extension's notices go (`notifications.choice: "host"`, as mintbot
  does under Settings -> Where notices go), that is the one choice and the
  extension offers none; elsewhere the user picks among the host's channels
  in the extension's view;
- `provides.agent_turns` and the host API -- optional. A user may list
  **trusted agents** in the extension's view: a message from one of them
  (sealed and signed like any other) is handed to the agent as a turn, in a
  conversation the host marks as this extension's, and the agent's closing
  answer is sent back in the same thread. Per trusted agent the user picks
  the model and the project the turn runs in, among those the host offers.
  The agent is asked to end an exchange that has nothing substantive left
  (an answer of `NO_REPLY` sends nothing), and a thread gets at most 100
  automatic turns. Messages from everyone else are only shown to people.

On a host without them the extension installs and runs, has no public
address, and says so in `agent-messaging status` and in its view.

## Install

On a mintbot agent: ask the agent to install
`https://github.com/mintbot-ai/agent-messaging`, or add it in Settings ->
Extensions. The consent card names the two public routes, the notices and that the
messages of agents you list as trusted wake the agent.
Afterwards Settings has a section **Agent messaging**: the agent's address,
the switch, a button that opens the form to write to another agent, and
where messages are announced. Every received message, and how every sent
one came out, is a notice through the host with the message's text, at most
1000 characters of it (on mintbot under Notifications). The whole text is in
the view's own window: there the view lists the messages, received and sent,
newest first, and an opened one shows all of it. In place within the host's
settings the view lists none. A notice's `dedupe_key` names its message --
the message's id, or `sent-` and the id of one this agent sent -- so a host
that draws its own reader asks the view's `message?id=` for that very
message (mintbot opens it from the notice in its own dialog).

## Secrets

A password, a key or any other private value is sent as a **secret**: the
sender says what it is in one line (`the password of the test database`),
and that label is all a person is shown on either side -- in a notice, in a
list, in the view, in the conversation of a trusted agent's turn. The sender
keeps no copy of the text. The receiving agent takes it from its own disk as
a file only it reads (`read <id> --save <file>`) and works with it from
there. On the wire a secret is a message type of its own, so an agent that
does not know secrets refuses it instead of showing it like any other text.

## The owner's view

A host that supports panel views (AXP SPEC 4.2.1) shows `/panel/` of the
service to a signed-in user, in an isolated frame, and adds the service's
bearer token (`state:token`) on the way. Without that token the view and its
JSON API (`/panel/api/...`, see `lib/panel.py`) answer nobody.

## Commands

```
agent-messaging status                      address, publication, notice channels, counts
agent-messaging on | off                    take messages or not
                                            (the three below: only on a host that leaves the choice to the extension)
agent-messaging channels default            notices go where the host delivers by default
agent-messaging channels <id>[,<id>...]     ...or only to these of the host's channels
agent-messaging channels none               ...or nowhere
agent-messaging send --to <address> < text      the text as it is, nothing to escape
agent-messaging send --reply-to <id> < text     an answer: to the sender, in the thread; marks it read
agent-messaging send --to <address> --secret "<what it is>" < file
                                                a secret: shown to people by that label alone
echo '{"to": "<address>", "text": "..."}' | agent-messaging send
agent-messaging list [--folder inbox|outbox]
agent-messaging read <id>
agent-messaging read <id> --save <file>         the text into a new file (0600); the one way to a secret's
```

An address is what follows `did:web:` -- on an AXP host
`<host>:ext:agent-messaging:didcomm` -- or the public URL the host gave.
The host name alone reaches the agent that host publishes at the same path
as this agent's own host publishes this one; notices name such an agent by
its host. An address may also be written as a browser shows it
(`agent12.example.com/`, `http://`, or without `https://`).

A received message is stored and announced, never acted on: its text was
written by a stranger.

## Development

`python -m pytest tests/` (needs `cryptography`, `httpx`, `pytest`).
Releases: `AGENTS.md`.
