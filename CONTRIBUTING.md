# Contributing

Pull requests are welcome for:

- **`loader/`**: verification, serving and platform fixes.
- **`memory/`**: search quality, scope and deletion guarantees, MCP clients.
- **`connectors/`**: new read-only export connectors. Read [connectors/SECURITY.md](connectors/SECURITY.md) first; a connector that breaks a rule there is closed.

Out of scope, and closed without review:

- The cartridge compiler, training code and private weights. They stay closed.
- Weight files of any kind (`.cold`, `.gguf`, `.safetensors`). There is no community cartridge store.
- Fixtures made from real exports or personal data. Use synthetic data.

## How

1. Open an issue first for anything bigger than a small fix. Use the Connector Request, Bug Report or Feature Vote template.
2. Sign off every commit (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org/).
3. Run the tests for what you changed:

   ```bash
   pip install ./loader pytest ruff==0.17.6
   ruff check .
   python -m pytest -q loader/tests
   (cd memory && python -m pytest -q tests)
   python -m pytest -q connectors/tests
   ```

4. CI for outside pull requests waits until a maintainer approves the run. Connectors from outside contributors are labelled `community` and stay out of the default install.

## Voting

Add a 👍 reaction to a Feature Vote or Connector Request issue to vote for it. Please don't comment "+1".
