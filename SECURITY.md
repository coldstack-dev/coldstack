# Security

## Reporting

Report vulnerabilities privately through GitHub's **Report a vulnerability** button on this repository's Security tab. Don't open a public issue. We aim to reply within 7 days.

## What we treat as a vulnerability

- `cold-verify` accepting a cartridge with a changed byte, an untrusted key or the wrong base model.
- ColdMemory returning text from a scope the server wasn't started with, or from a deleted, revoked or superseded note.
- A secret left in output after ColdMemory redaction or connector scrubbing, in a way the docs don't already list.
- Any network access, subprocess or code execution from a connector.

## Known limits

- ColdMemory scopes are enforced inside one server process. Other programs running as the same OS user can read the store. Use separate OS accounts for a real boundary. See [memory/THREAT_MODEL.md](memory/THREAT_MODEL.md).
- Redaction uses patterns. It can miss secrets written as ordinary words.
- If your agent runs in the cloud, its provider receives the brief ColdMemory returns.
- Deleting a note removes it from live answers. It doesn't remove it from weights already trained on it.
