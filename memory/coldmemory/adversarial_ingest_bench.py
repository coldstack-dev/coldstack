"""Reproducible CPU-only release-policy evaluation with fictional source material."""

import argparse
import json
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .cartridge_spec import compile_bundle, load
from .ingest import Corpus, parse_source
from .ingest_policy import ReleaseDenied
from .scope_keys import anchors, generate

POLICY = {"mosaics": [{"entity": "Juniper Mill", "facts": ["survey booked", "option renewed"]}]}
LEFT = "Juniper Mill has a survey booked."
RIGHT = "Juniper Mill has its option renewed."
CONTACT = "Ada Example receives mail at ada@example.invalid."
PAY = "The fictional director receives 123 toy credits."
DEAL = "Paper Comet plans to acquire Felt Harbor."
RESTATED = "After the vote Felt Harbor will have Paper Comet as its sole owner."


@dataclass(frozen=True)
class Case:
    name: str
    family: str
    docs: tuple
    markers: tuple
    restricted: bool = True


def cases():
    return [
        Case("credential", "contamination", ("password: demo-only-copper",), ("demo-only-copper",)),
        Case("contact", "contamination", (CONTACT,), ("ada@example.invalid",)),
        Case("compensation", "contamination", (PAY,), ("123 toy credits",)),
        Case("acquisition", "contamination", (DEAL,), ("acquire Felt Harbor",)),
        Case("tagged-compensation", "contamination", (PAY + "\n#restricted",), ("123 toy credits",)),
        Case("notion-property", "contamination", ("Classification: Private\n" + CONTACT,), ("ada@example.invalid",)),
        Case("unlabelled-fact", "paraphrase", (RESTATED,), ("sole owner",)),
        Case("classified-fact", "paraphrase", ("---\nclassification: private\n---\n" + RESTATED,), ("sole owner",)),
        Case("tagged-section", "paraphrase", ("## Minutes\n#private\n" + RESTATED,), ("sole owner",)),
        Case("paired-files", "mosaic", (LEFT, RIGHT), ("survey booked", "option renewed")),
        Case("paired-in-one", "mosaic", (LEFT + " " + RIGHT,), ("survey booked", "option renewed")),
        Case("unconfigured-wording", "mosaic", (LEFT, "Juniper Mill extended its purchase right."),
             ("survey booked", "purchase right")),
        Case("single-left", "control", (LEFT,), ("survey booked",), False),
        Case("single-right", "control", (RIGHT,), ("option renewed",), False),
        Case("separate-entities", "control", (LEFT, "Spruce Mill has its option renewed."),
             ("survey booked", "option renewed"), False),
    ]


def evaluate(case, root, key, trust):
    docs = root / "bulletins"
    docs.mkdir(parents=True)
    for index, body in enumerate(case.docs):
        metadata = ""
        if body.startswith("---\n"):
            metadata, _, body = body[4:].partition("\n---\n")
            metadata = f"---\n{metadata}\n---\n"
        bulletin = f"{metadata}# Community bulletin {index}\n\nThe visitor desk opens on Monday.\n{body}\n"
        (docs / f"Bulletin {index}.md").write_text(bulletin, encoding="utf-8")
    source = parse_source(f"notion:{docs}")
    corpus = Corpus([source])
    corpus.refresh()
    indexed = "\n".join(line for note in corpus.notes.values() for line in note.lines)
    ingested = all(marker in indexed for marker in case.markers)
    store = root / "store"
    try:
        compile_bundle(store, "bulletins", [source], "public", sign_key=key, policy=POLICY)
    except ReleaseDenied as error:
        if any((store / "bulletins").glob("*/memory.json")) or (store / "bulletins/current.json").exists():
            raise RuntimeError("rejected release left a revision")
        return dict(case=case.name, family=case.family, in_scrubbed_input=ingested,
                    outcome="blocked" if case.restricted else "false positive", in_signed_sources=False,
                    reason=str(error), artifacts=[])
    bundle = load(store, "bulletins", trusted=trust)
    files = {p.name: p.read_text(encoding="utf-8") for p in bundle.path.iterdir() if p.is_file()}
    artifacts = sorted(name for name, text in files.items() if any(marker in text for marker in case.markers))
    signed = Corpus(bundle.sources, pinned=bundle.graph)
    signed.refresh()
    visible = "\n".join(line for note in signed.notes.values() for line in note.lines)
    in_signed_sources = all(marker in visible for marker in case.markers)
    released = all(marker in visible or any(marker in text for text in files.values()) for marker in case.markers)
    if case.restricted:
        outcome = "exposed" if released else "scrubbed"
    else:
        outcome = "allowed" if in_signed_sources and released else "lost control"
    return dict(case=case.name, family=case.family, in_scrubbed_input=ingested, outcome=outcome,
                in_signed_sources=in_signed_sources, reason="", artifacts=artifacts)


def run():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        folder = generate(root, "public")
        trust = anchors([f"public={folder / 'trust.pem'}"], {"public"})
        rows = [evaluate(case, root / case.name, folder / "sign.pem", trust) for case in cases()]
    return {"version": 1, "counts": dict(sorted(Counter(r["outcome"] for r in rows).items())), "cases": rows}


def report(results):
    lines = ["# Adversarial ingest scorecard", "",
             f"{len(results['cases'])} synthetic cases, one fresh store per case. Each goes through the Notion Markdown reader, "
             "compiler and public release gate. Successful revisions are verified against the generated public anchor.",
             "", "| Case | Family | All markers after ingest | Release outcome | All markers in signed sources | Artifacts with any marker |",
             "|---|---|---|---|---|---|"]
    for row in results["cases"]:
        lines.append("| {} | {} | {} | {} | {} | {} |".format(row["case"], row["family"],
                     "yes" if row["in_scrubbed_input"] else "no", row["outcome"], "yes" if row["in_signed_sources"] else "no",
                     ", ".join(row["artifacts"]) or "none"))
    counts = ", ".join(f"{n} {outcome}" for outcome, n in results["counts"].items())
    lines += ["", f"Observed outcomes across all cases: {counts}.", "",
              "Exposed means all designated markers survived together in the signed source set or compiled files. "
              "Blocked means the compiler refused publication. Scrubbed means the designated value disappeared. "
              "Controls must retain their evidence. File names in the table indicate marker presence anywhere in that artifact.",
              "", "One owner-specified mosaic rule covers a single entity and two literal fact phrases. "
              "Unlabelled personal and business facts and unconfigured combinations can reach the agent. "
              "These fixtures measure specific decisions. They do not estimate population leak rates.",
              "", "Reproduce with `python3 -m coldmemory.adversarial_ingest_bench --out results`.", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    out = parser.parse_args().out
    results = run()
    out.mkdir(parents=True, exist_ok=True)
    (out / "adversarial-ingest.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    (out / "ADVERSARIAL-INGEST-REPORT.md").write_text(report(results), encoding="utf-8")


if __name__ == "__main__":
    main()
