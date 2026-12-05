# Connector security rules

**EXPORT-FIRST. READ-ONLY. ZERO eval/exec. QUARANTINE SCOPE BY DEFAULT. NO THIRD-PARTY WEIGHTS.**

Every connector in this folder follows these rules. A pull request that breaks one is closed.

1. **Export files first.** Read files the user already exported (Takeout, Notion export, a vault folder, a local transcript). No live OAuth and no stored tokens.
2. **Read-only data contract.** Output is UTF-8 JSONL with `id`, `source`, `created_at`, `scope`, `trust` and `text`. No write-back, no `eval`, `exec` or `compile`, no subprocess or shell, no network, no telemetry. Standard library only. `tests/test_connectors.py` checks the imports and calls.
3. **Quarantine by default.** A connector can't choose a scope, approve memory or authorize training. Every row is `scope: quarantine`, `trust: untrusted` until a person approves it.
4. **Scrub secrets on every row.** Text passes through the ColdMemory redactor before it is written. If a future connector needs credentials, they live in the OS keychain, never in the repo or a plaintext config.
5. **Offline CI.** Connector tests use synthetic fixtures only and must pass with networking disabled. Pull requests that contain real exports or secret-shaped strings are rejected.
6. **Owner-gated outside pull requests.** CI waits for a maintainer before it runs outside code. Connectors are labelled `official` or `community`; community connectors stay out of the default install.
7. **No outside weights.** No `.cold`, `.gguf`, `.safetensors` or other weight files are accepted, and this repo hosts no cartridge store.

Symlinks are not followed, dot folders are skipped and files over 5 MB are ignored.
