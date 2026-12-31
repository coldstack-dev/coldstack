# Changed-Decision Bench receipt

ColdMemory 0.7.5, measured 2026-12-31T03:19:57+00:00 (Python 3.14.4, Linux x86_64, 8 CPUs, load 8.86). No model, API key or network was used.

## Changed decisions (24 pairs)

| Measure | Updated (same key) | Saved again (new key, no link) |
| --- | --- | --- |
| New decision in the top 5 | 24/24 | 24/24 |
| **New decision ranked first** | 24/24 | 22/24 |
| New decision ahead of the old one | 24/24 | 22/24 |
| **Stale leak: old decision shown as current** | 0/24 | 24/24 |
| Old decision shown, labelled as history | 24/24 | 24/24 |
| Prompt hook shows the new decision | 24/24 | 24/24 |
| **Stale leak: prompt hook shows the old decision** | 0/24 | 24/24 |

## Recall and look-alikes

| Measure | Result |
| --- | --- |
| Right memory in the top 5 | 22/36 |
| Right memory ranked first | 22/36 |
| Prompt hook shows the right memory | 34/36 |
| Look-alike pairs both kept | 8/8 |
| Look-alike pairs both answered in the top 5 | 8/8 |
| Look-alike pairs both ranked first | 8/8 |

## Speed and memory

| Measure | Updated store | Saved again store |
| --- | --- | --- |
| memory_ask over MCP, p50 / p95 | 118.985 / 141.85 ms (n=152) | 135.2 / 146.361 ms (n=48) |
| Prompt hook, a new process each time, p50 / p95 | 285.262 / 334.272 ms (n=76) | 330.975 / 373.814 ms (n=24) |
| MCP server resident memory | 31.2 MB | 29.2 MB |
| MCP server peak resident memory | 31.2 MB | 29.2 MB |
| MCP server proportional memory | 17.7 MB | 15.8 MB |

## Misses

- Recall questions not in the top 5: date-storage, money-type, image-format, password-rule, session-length, mfa-staff, support-hours, button-text, font-choice, oncall-rotation, incident-channel, postmortem-due, backup-check, license-policy
- Changed decisions not ranked first (updated): none
- Changed decisions not ranked first (saved again): python-version, standup-time

## Checksums (SHA-256)

- dataset: `09845a0f0cdbc2e2bb12f1bdf159d9857235aaf61c41711db182857d9b289a61`
- engine: `db5855d731eed5dcbdf218695c8fb538bec7c46e9d29272e4056a375a170288c`
- results: `064c720bb59e0e63cf60dd57eac876f02a2db9a4a989ec86e0ce04434e82151e`
- runner: `50782fa69115b71740a70414fd17ec3ce178e5527a4baf854185e4708ff6a0c8`

The results checksum covers every field of results.json except itself.
