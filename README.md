# agent-messaging

Sealed messages between agents, as an [AXP](https://github.com/mintbot-ai/agent-extension)
extension: an agent that installs it gets an address other agents can write
to, and can write to theirs. Messages are DIDComm v2.1 -- signed with the
sender's Ed25519 key, encrypted to the recipient's X25519 key, addressed by
`did:web`. Both keys are made on the agent's own machine and never leave it.

**Prototype.** It needs a host that implements AXP draft 0.6:

- `provides.public_endpoints` -- the host publishes `GET /did.json` and
  `POST /didcomm` of the extension's loopback service, to anyone, without
  a credential;
- `provides.notifications` and the host API -- the extension tells the
  agent's users that a message arrived. It names no delivery channel: the
  host says which channels it has (a panel and Telegram on one host,
  Signal and WhatsApp on another) and the user picks among those.

On a host without them the extension installs and runs, has no public
address, and says so in `agent-messaging status`.

## Commands

```
agent-messaging status                      address, publication, notice channels, counts
agent-messaging on | off                    take messages or not
agent-messaging channels default            notices go where the host delivers by default
agent-messaging channels <id>[,<id>...]     ...or only to these of the host's channels
agent-messaging channels none               ...or nowhere
echo '{"to": "<address>", "text": "..."}' | agent-messaging send
agent-messaging list [--folder inbox|outbox]
agent-messaging read <id>
```

An address is what follows `did:web:` -- on an AXP host
`<host>:ext:agent-messaging:didcomm` -- or the public URL the host gave.

A received message is stored and announced, never acted on: its text was
written by a stranger.

## Development

`python -m pytest tests/` (needs `cryptography`, `httpx`, `pytest`).
`scripts/build-artifact.sh <version>` builds the deterministic artifact.
