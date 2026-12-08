# ColdMemory - Automated Installation Guide (`llms-install.md`)

Use these exact steps when setting up ColdMemory as a local MCP server from an AI coding agent such as Cline. ColdMemory runs locally on CPU using only the Python 3.11+ standard library (`dependencies = []`, zero API keys).

## Step 1: Install `coldmemory` from PyPI

With `uv`:

```bash
uv tool install coldmemory
```

Fallback if `uv` is not installed (use a dedicated virtual environment on PEP 668 Linux systems, then either invoke `~/.local/share/coldmemory-venv/bin/coldmemory` directly or add `~/.local/share/coldmemory-venv/bin` to `PATH`):

```bash
python3 -m venv ~/.local/share/coldmemory-venv
~/.local/share/coldmemory-venv/bin/pip install coldmemory
export PATH="$HOME/.local/share/coldmemory-venv/bin:$PATH"
```

## Step 2: Initialize a local `0700` store over the user's Markdown notes or repo

Ask the user for the path to their Markdown notes or documentation folder (example: `~/notes`), then run:

```bash
STORE="${XDG_DATA_HOME:-$HOME/.local/share}/coldmemory"
coldmemory init /path/to/notes --store "$STORE" --clients none
```

This creates a private `0700` store at `"$STORE"`, builds the local SQLite + `mmap` index, and verifies one live `file:line` citation from disk.

## Step 3: Add ColdMemory to Cline's MCP settings (`cline_mcp_settings.json`)

Print the exact JSON block for Cline (single-tool `--tools memory_ask` mode keeps the schema at 234 `o200k_base` tokens):

```bash
coldmemory snippet cline --store "$STORE" --local-unsigned --tools memory_ask
```

Or add the `uvx` entry directly under `mcpServers` in `cline_mcp_settings.json` (replacing `/path/to/coldmemory-store` with `"$STORE"`):

```json
{
  "mcpServers": {
    "coldmemory": {
      "command": "uvx",
      "args": [
        "coldmemory",
        "mcp",
        "--local-unsigned",
        "--tools",
        "memory_ask",
        "--store",
        "/path/to/coldmemory-store"
      ]
    }
  }
}
```

## Step 4: Verify health and live recall

```bash
coldmemory doctor --store "$STORE"
```

Expected output: `[OK]` for `python`, `git`, `store`, `bundles`, and `live_query` (exit code `0`).
