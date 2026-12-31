# ColdMemory v0.3 threat model

A public MCP client may receive excerpts, source paths and line numbers from a release its operator authorized for the public scope. The pilot protects the boundary between scopes with a separate Ed25519 trust anchor per scope. The signer decides what belongs in a release. A valid signature establishes who could have signed those bytes. The usefulness or sensitivity of the words is a separate judgment.

## Retrieval fidelity and token efficiency

| Historical Bench v1 comparison | ColdMemory disk retrieval | Full context |
|---|---:|---:|
| Retrieval Fidelity, questions passing the evidence rubric | 96/100 | 60/100 |
| Token Efficiency, mean estimated evidence tokens per question | ~114 | 44,592 |

On 100 synthetic questions, the scorer checked which exact cited lines and required facts reached the agent, along with supersession, missing evidence and canary handling. The denominator counts questions. The evaluator never asked an LLM to answer or grade them. Token estimates use character count divided by four, rounded up. The archived v0.2 patch-base run measured 114.4 tokens. The merged v0.2 report scores 96/100 and records 121.1 tokens per question. Both measure legacy live retrieval. Signed retrieval withholds changed files until recompilation. Neither historical score measures privacy or the accuracy of an agent's final answer. With the revised citation formatting, the disk backend scores 96/100 at 122.3 estimated tokens per question. See [the current benchmark results](docs/bench-v1.md).

## Assets and boundaries

| Boundary | Who controls it and what crosses it |
|---|---|
| Local source disk → ingest | The operator selects source roots. An editor, imported Notion page or compromised repository can put private facts or instructions in a public-looking file. Filenames, metadata, aliases and links can themselves be sensitive. |
| Ingest → compiler and signer | The compiler reads source bytes, builds the graph and training rows, and incorporates approved queue entries. The operator owns the policy file and signer account. Their selection of scope, source set and rules authorizes the release. |
| Signer → bundle store | The store holds the manifest, graph, training and validation text, and optional weights. A writer may copy, swap, edit, replay or delete a bundle. The trust anchors and server launch configuration must remain outside that writer's control. |
| Bundle store and local disk → stdio MCP server | The launcher selects the active scopes and supplies their public keys. A client may choose a cartridge within that set. It cannot expand the set with tool arguments. The store contains plaintext and the public label grants no filesystem access by itself. |
| MCP server → local or cloud agent | The MCP client receives the selected tool result, which may include absolute paths. The disk backend runs locally. An optional llama-server backend talks to loopback. The connected client can forward or retain everything it receives. |

## Controls by stage

| Stage | Enforced behavior |
|---|---|
| Index and compile | Ingest confines reads to supported regular files below the selected roots, rejects hidden paths and symlinks, refuses files holding NUL bytes, and caps each file at 16 MiB (larger files are skipped and counted). Repo sources use tracked files. The credential scrubber operates before parsing and dataset generation. Signed source hashes identify the original bytes. An owner approves recorded notes before the compiler can include them. |
| Release decision | Non-private compilation requires a signing key and an explicit JSON release policy. A differing document classification or a parsed private/restricted tag rejects the entire release. A tagged section therefore withholds its whole document and blocks this compile. The mosaic gate groups records mentioning the configured entity and blocks when that group contains all configured fact phrases, including across documents. It also checks applicable approved queue text. A rejection happens before signing or publishing a revision. An empty rule list applies classification only. |
| Signing | The compiler signs a domain-separated, canonical JSON representation of the complete memory manifest except its signature field. The signed fields include scope, bundle ID, source roots, graph and dataset hashes, and the digest of any trained cartridge manifest. Signing and publishing use the compiled in-memory data. Publication stages files and swaps the active pointer under the bundle lock. |
| Load | The server pins operator-supplied Ed25519 public keys at startup. It requires exactly one binding per active scope and rejects duplicate key material in a multi-scope configuration. Every engine refresh authenticates the manifest using the key for its claimed scope within that configured set. It checks the content-addressed revision, ID, owner and modes, file inventory and hashes. A trained revision also binds the adapter bytes through the cartridge manifest. A public-only server cannot authenticate a private bundle with the public anchor, including one relabelled by a store writer. |
| Query | Signed retrieval restricts the live corpus to source paths and byte hashes in the signed graph. It excludes new or modified files, relinks the remaining documents and rereads cited files to check stability. Tool arguments have schemas and size bounds. The response scrubber runs on MCP tool output. Disk answers frame excerpts as untrusted text. The recording tool queues changes for owner review. |
| Propose and merge | A read-only client can append to a proposal inbox kept apart from sources, ledger and bundles. Hidden characters are dropped and the credential scrubber runs, with email addresses removed too, before the line is written. Review needs write access to the scope. Approval checks the line again, refuses symlinks, hidden or parent paths and a target that changed since the proposal, and puts the file back if that attempt changed it and no new revision went live. In a signed scope it needs the scope key and refuses when any other note differs from the signed revision. The inbox is not authenticated: a process running as the store owner can write lines naming any role. |

## Signing key custody

The pilot operator runs key generation on the local signing machine, which may be a home box. Each scope gets its own owner-only directory. `sign.pem` is a mode-0600 private key, generated without a passphrase. The OS account's ability to read the file unlocks signing. No PIN, hardware presence, HSM or KMS approval is required. Any process or backup holder that can read that file can sign for the scope. A signature cannot name the human who approved a release.

Keep signing keys off the serving account and outside source roots and bundle stores. Transfer only `trust.pem` over an authenticated administrative channel. Treat the launcher, host OpenSSL executable, source mappings and trust-key provisioning as trusted. Across separate machines, operators must check fingerprints to avoid assigning one key to two scopes. Replace a compromised anchor, restart serving processes with the replacement and recompile authorized releases. Previously released excerpts remain outside this control.

An enterprise deployment could move signing to a non-exportable Ed25519 HSM or KMS key per scope, require a workload identity with a scope-specific signing grant, and log approvals and key use. The provider must support signing the exact manifest message and exporting a compatible verification key. The shipped signer reads a PEM file. A provider adapter, its IAM policy and end-to-end verification would be additional work.

## Residual risks & out-of-scope

- **Unclassified content.** Pattern scrubbing covers recognized credentials. It cannot reliably classify addresses, compensation, negotiations or reworded sensitive facts. Review the permitted source set before signing. The adversarial scorecard records where synthetic private facts survived. See [the ingest scorecard](docs/ADVERSARIAL-INGEST-REPORT.md).
- **Mosaic inference.** The detector uses configured entity and phrase co-occurrence within one compilation. Unknown relationships, aliases, multiple bundles, prior conversations and external knowledge can yield the same inference. A record mentioning several entities can also cause a false positive.
- **Host and key compromise.** File permissions guard against other unprivileged accounts on the supported POSIX host. Malware running as the owner, root, a compromised OS, or a malicious compiler can read sources or produce authorized-looking releases. Signatures provide integrity and provenance. Protect confidentiality separately, including backups, training hosts and retained revisions.
- **Freshness and availability.** A store writer can replay an older signed revision, remove files, or deny service. There is no anti-rollback counter or remote revocation list. New content waits for review and recompilation. An optional model server and its loaded weights are trusted deployment components.
- **Agent behavior.** A source can contain prompt injection. Quote framing and client instructions identify untrusted excerpts. The client controls its own tools and actions. A cloud provider or local agent can retain and combine legitimate excerpts. Server-side deletion cannot retract them.
- **Legacy access.** `--local-unsigned` explicitly enables the original private-only local workflow for unsigned bundles. It uses live files and owner permissions. Enterprise clients must use pinned trust keys. Use separate OS accounts and stores when the serving identity must lack access to raw private data.
