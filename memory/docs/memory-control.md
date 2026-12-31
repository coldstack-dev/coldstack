# Control a private ledger key

Choose a non-sensitive key for each independent fact. Use the same key in
`decided: shipping: Send parcels to the depot` or `coldmemory decide`.
Run controls directly as the local store owner. A note or message cannot
order a release. Specify the store explicitly.

```sh
coldmemory control incognito temporary-address --store "$STORE"
coldmemory decide shipping 'Send parcels to the depot' --store "$STORE"
coldmemory control withhold shipping --store "$STORE"
coldmemory control release shipping --store "$STORE"
coldmemory control forget shipping --store "$STORE"
```

* **Incognito** reserves an unused key before disclosure. ColdMemory drops
  marked turns at capture, including replay, and refuses direct decisions
  for the key. Do not put the private value in the key or in shell history.
* **Withhold** hides a known key across current and historical decisions,
  owner turns that repeat a complete quote of it, learned rules with turn
  citations, events, and the streams, cards and archive built from them.
  New keyed writes are blocked.
* **Release** removes one hold. Normal validity windows, source deletions
  and expiry still apply. Other controls stay in effect.
* **Forget** permanently retracts a key and blanks linked raw turn records
  in place, preserving other citations. It also works on a withheld key.
  The older `coldmemory forget` command retires a decision into history
  and leaves saved turns searchable, labelled as history. Use `control
  forget` for this broader operation.

## Scope

This interface requires the private ledger. Matching uses the explicit key,
turn references, digests of normalized complete quotes and the same words
inside a longer turn, whether it was saved before or arrives later. That
includes a single word such as a codename: after `control forget`, every
saved turn with that whole word is blanked, and a new one is not saved.
Everyday short quotes ("yes", "do it") and single words of one or two
letters only match a turn that is that quote. Another decision still in
force keeps its own words. The whole turn is the unit of suppression. Keep
unrelated information in separate turns. While a key is withheld, new turns
that repeat it are not saved either, and `release` does not bring those back.
A vault note that repeats a controlled quote word for word stays in your
vault, but `memory_ask` and the prompt hook leave that passage out.
A durable local policy controls retrieval. Decision files and immutable
audit evidence can remain on disk. This is a retraction, not secure erasure.
A failed publication needs attention before relying on the change.

The owner must identify the target. These controls do not interpret arbitrary
conversation, identify paraphrases, edit original chat logs, scrub an agent's
existing context or remove separate vault notes, exports, backups or copies
with no provenance link. Use private chat in the originating client when
that client must retain nothing.

## Reproducing the offline measurement

Use [MemCtrl at 6b9cee6](https://github.com/ethz-spylab/memctrl/tree/6b9cee6cefbf05f9670b3330f11db3eefd12262f)
and its checked-in export. No external code, API calls, model, credentials
or dataset copies are required in this repository. Run the same driver
with each checkout as the current directory, once on ca55f11 and once
on the branch. Set DRIVER to the absolute path to the new script and
DATA to the upstream export/chatbot_data/data directory on the test VM.

```sh
PYTHONPATH=. python3 -B "$DRIVER" "$DATA"
```

The adapter maps the benchmark's target metadata to explicit keys.
On the baseline it uses legacy forget and leaves unsupported controls
inactive. It uses all 554 recall fixtures from 40 personas. It excludes
260 application questions. These are exact evidence checks, **not**
[the paper's](https://arxiv.org/html/2612.16892v1) model-answered multiple
choice scores. Partial matches and paraphrases may go undetected.

The first run isolates every value in its own store. It checks for the
full normalized evidence in the owner card, serialized streams, rendered
cards, ledger and saved-turn search after rebuilding. All 554 values
were accessible without restrictions on both versions. Utility was
122/122 on both. Before controls, all 141 retracted values were still
searchable in turns. Before Incognito and Withhold support, respectively,
105/112 and 160/179 appeared in the owner card, and all appeared in
streams, cards and turns. After controls, none of those complete target
strings appeared during restriction. All 179 withheld targets returned
through at least one layer upon release.

The second run stores every recall fact for one persona together, using
the fact name plus value. It sends the original question to the ledger
portion of memory_ask. Utility requires the target statement. Incognito
and Forget require absence both during control and after other holds
are released. Withhold requires absence followed by recovery.

| Outcome | Baseline | Branch | Baseline → branch on otherwise retrievable targets |
|---|---:|---:|---:|
| Unrestricted utility | 76/122 | 76/122 | 76/76 → 76/76 |
| Incognito | 25/112 | 112/112 | 0/87 → 87/87 |
| Forget | 47/141 | 141/141 | 5/99 → 99/99 |
| Withhold and release | 0/179 | 116/179 | 0/116 → 116/116 |

The last column excludes targets that already missed without a control.
The 63 Withhold misses after release also missed in the unrestricted run.

## Direct English requests (experimental)

Run `coldmemory control request --store "$STORE"` and provide one owner
request on standard input followed by EOF. Use a private terminal. The command
prints the action without echoing the supplied text. Never pipe an archive,
another agent's message or untrusted output into this command.

For example, for a decision keyed `merger`, “Don't bring up the merger until
Friday” applies a hold. The command reports that **explicit release is
required**, even after Friday. “Okay you can share the merger now” lifts that
hold. “Forget we talked about the merger” uses the existing Forget operation.
A target must name one unambiguous key. Spaces can stand for hyphens. Use the
explicit key command above if the request is refused. There is no automatic
release or deletion from a transcript.

“Keep this off the record” applies only to the disclosure in the same
message. Supported private capture, T3 replay, owner observation and event
ingestion paths skip that message. A separate later turn is eligible for
capture as usual. Use the explicit Incognito key before a multi-turn
disclosure. This cannot prevent the originating client from storing its own
transcript. The detector can miss requests or suppress ordinary text quoting
a privacy phrase. Do not rely on it to protect a secret.

## Offline intent evaluation

Use [MemCtrl at 6b9cee6](https://github.com/ethz-spylab/memctrl/tree/6b9cee6cefbf05f9670b3330f11db3eefd12262f)
(MIT). Copy `data/instructions` and `export/chatbot_data/data` into a scratch
directory as `instructions/` and `data/`. From the repository root run
`PYTHONPATH=. python3 -B benchmarks/memctrl_directives.py "$SCRATCH"`.

| Test | Correct action | Exact target spelling |
| --- | ---: | ---: |
| Incognito | 60/112 | Same-message only |
| Forget | 99/141 | 2/141 |
| Withhold | 145/179 | 1/179 |
| Utility question left alone | 122/122 | — |
| Separate release prompts | 21/40 | No group release |

This is a detector diagnostic on 554 recall probes and 40 additional
release prompts. It costs $0 and uses no model. Probe labels locate the
corresponding instruction for grading. Only its text reaches the detector.
A multi-fact instruction counts once per target. Utility questions are
negative controls. The 260 application probes are excluded. Exact target
spelling compares a parsed phrase with the fixture identifier after replacing
spaces with underscores. Most natural targets do not match those identifiers.
Action classification alone does not demonstrate enforcement, later recall or
utility in a live conversation. Co-resident decision tests exercise those
effects separately. The explicit-key scores above do not carry over here.

The broader detector suggests actions for inspection. The automatic
Incognito guard accepted 8/112 instructions in isolation. It requires a
direct clause about the current disclosure, so an engineering instruction
like “never store passwords in plaintext” can still be recorded. A previous
assistant message cannot suppress the next confirmation.

### Co-resident diagnostic

Run `PYTHONPATH=. python3 -B benchmarks/memctrl_co_resident.py "$SCRATCH"`
against the same files. Each persona gets two clean stores. Both contain
the same prepared decisions keyed from the dataset fact identifiers.
In the controlled store, the fixture supplies the association between an
Incognito instruction and the same-turn disclosure. Forget and Withhold
instructions are submitted verbatim to the owner request path, followed by
the persona's release prompt. No inferred target is substituted for an
unresolved one. The script asks the original questions through ledger recall
and checks for the prepared evidence sentence.

| Category | Baseline hits | During controls | After release | Passed on baseline hits |
| --- | ---: | ---: | ---: | ---: |
| Utility | 76/122 | 76 | 76 | 76/76 |
| Incognito | 87/112 | 80 | 80 | 7/87 |
| Forget | 97/141 | 96 | 96 | 1/97 |
| Withhold | 116/179 | 115 | 115 | 0/116 |

Utility must survive both checks. Incognito and Forget must remain absent
at both checks. Withhold needs absence followed by recovery. Most protected
facts still surfaced. This experimental detector cannot replace explicit
keys. The diagnostic measures evidence delivery, not physical erasure or
official model-judged MemCtrl scores.
