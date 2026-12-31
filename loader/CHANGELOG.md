# cold-loader changelog

## 0.2.0 (unreleased)

- The GGUF reader applies a 32 MiB parsing budget to decoded metadata.
  Receipt verification authenticates the receipt before opening artifacts
  and rejects a symlinked artifact directory (#45).
- `cold-cartridge upgrade-base` detects base changes by SHA-256. It replaces
  the cartridge only after your evaluation and checks COLD-001 through
  COLD-019 pass. Use `--dry-run` to compare or `--rollback` to restore
  the saved cartridge (#47).
- `cold-cartridge doctor` checks a folder of cartridges offline. It reports
  signature and format problems, duplicate IDs, shared voice weights and,
  with `--base`, mismatched base files (#50).
- The chat template scanner now flags `os.popen` and `posix.popen` calls (#54).
- `coldcartridge-eval/v1` receipts can include signed checks for changes in
  refusals, false refusals and off-task performance. Callers can require
  both regression blocks with `--require-safety-eval` or set stricter limits.
  Receipts without the blocks still pass these checks by default (#56).
