# Changelog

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
