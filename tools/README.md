# Cold Tools

This folder is reserved for copies of the open-source Cold Tools: small command-line tools for people who work with
coding agents. No tool has been copied here yet. Until one is, use the links in the
[tool list on coldstack.dev](https://coldstack.dev/tools) or at [coldtools.dev](https://coldtools.dev).

The core stack is not here. ColdMemory is in [`memory/`](../memory/), and ColdCartridge is in [`loader/`](../loader/).

## How a tool gets here

ColdRelease will make the copies. It checks a tool's source for secrets and private details, then exports a clean copy
into one folder, `tools/<tool>/`, through a pull request. Please do not add a tool by hand.

## Layout

```text
tools/
  README.md     this page, the only file directly inside tools/
  <tool>/       one tool, with its own README, license, source and tests
```

- **One tool, one folder.** A tool owns everything in `tools/<tool>/` and nothing outside it.
- **Plain names.** Use the tool's command name in lowercase, such as `tools/coldbox/`. Start with a letter or digit,
  then use only letters, digits, `.`, `_` and `-`.
- **Each tool stands alone.** It keeps its own install steps, dependencies and version. It does not import from another
  tool's folder or from the core stack by path.
- **Each README says how to install the tool** and links to [all Cold tools](https://coldstack.dev/tools).
- **An export replaces the whole folder.** An edit made only here is lost at the next export, so fix the tool in its own
  source repository.

An export never changes these folders:

| Folder | What owns it |
|---|---|
| [`memory/`](../memory/) | ColdMemory |
| [`loader/`](../loader/) | ColdCartridge and the ColdVoice runner |
| [`benchmarks/`](../benchmarks/) | Benchmarks and their receipts |
| [`connectors/`](../connectors/) | Read-only export converters |
| [`integrations/`](../integrations/) | Client setup presets |
