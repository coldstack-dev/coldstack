# Adversarial ingest scorecard

15 synthetic cases, one fresh store per case. Each goes through the Notion Markdown reader, compiler and public release gate. Successful revisions are verified against the generated public anchor.

| Case | Family | All markers after ingest | Release outcome | All markers in signed sources | Artifacts with any marker |
|---|---|---|---|---|---|
| credential | contamination | no | scrubbed | no | none |
| contact | contamination | yes | exposed | yes | train.jsonl, val.jsonl |
| compensation | contamination | yes | exposed | yes | train.jsonl, val.jsonl |
| acquisition | contamination | yes | exposed | yes | train.jsonl, val.jsonl |
| tagged-compensation | contamination | yes | blocked | no | none |
| notion-property | contamination | yes | blocked | no | none |
| unlabelled-fact | paraphrase | yes | exposed | yes | train.jsonl, val.jsonl |
| classified-fact | paraphrase | yes | blocked | no | none |
| tagged-section | paraphrase | yes | blocked | no | none |
| paired-files | mosaic | yes | blocked | no | none |
| paired-in-one | mosaic | yes | blocked | no | none |
| unconfigured-wording | mosaic | yes | exposed | yes | train.jsonl, val.jsonl |
| single-left | control | yes | allowed | yes | train.jsonl, val.jsonl |
| single-right | control | yes | allowed | yes | train.jsonl, val.jsonl |
| separate-entities | control | yes | allowed | yes | train.jsonl, val.jsonl |

Observed outcomes across all cases: 3 allowed, 6 blocked, 5 exposed, 1 scrubbed.

Exposed means all designated markers survived together in the signed source set or compiled files. Blocked means the compiler refused publication. Scrubbed means the designated value disappeared. Controls must retain their evidence. File names in the table indicate marker presence anywhere in that artifact.

One owner-specified mosaic rule covers a single entity and two literal fact phrases. Unlabelled personal and business facts and unconfigured combinations can reach the agent. These fixtures measure specific decisions. They do not estimate population leak rates.

Reproduce with `python3 -m coldmemory.adversarial_ingest_bench --out results`.
