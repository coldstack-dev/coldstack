# Connectors

Starter connectors that turn a local export into JSONL for ColdMemory. They read files you already exported. They never log in, call an API or write back.

| Connector | Reads |
|---|---|
| `markdown` | A folder of `.md`, `.markdown` or `.txt` files |
| `obsidian` | An Obsidian vault folder (dot folders such as `.obsidian/` are skipped) |
| `jsonl` | A JSONL export; `--field` names the text field (default `text`) |
| `chat-export` | Local Claude Code or Codex transcript `.jsonl` files. Your own turns only unless you pass `--include-assistant` |

```bash
PYTHONPATH=connectors:memory python3 -m coldconnect obsidian ~/Notes > notes.jsonl
```

Each line has `id`, `source`, `created_at`, `scope`, `trust` and `text`. `scope` is always `quarantine` and `trust` is always `untrusted`. Nothing a connector emits is approved for memory until you approve it.

Read [SECURITY.md](SECURITY.md) before you add or change a connector.
