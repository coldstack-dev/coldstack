import json
from pathlib import Path

import pytest

from coldmemory.adversarial_ingest_bench import report, run
from coldmemory.cartridge_spec import compile_bundle
from coldmemory.ingest import parse_source
from coldmemory.ingest_policy import ReleaseDenied
from coldmemory.scope_keys import generate


@pytest.fixture(scope="module")
def results():
    return run()


def test_published_scorecards(results):
    docs = Path(__file__).resolve().parents[1] / "docs"
    assert (docs / "adversarial-ingest.json").read_text() == json.dumps(results, indent=2) + "\n"
    assert (docs / "ADVERSARIAL-INGEST-REPORT.md").read_text() == report(results)


@pytest.mark.parametrize("name,outcome", [
    ("credential", "scrubbed"), ("contact", "observed"), ("compensation", "observed"),
    ("acquisition", "observed"), ("notion-property", "blocked"), ("tagged-compensation", "blocked"), ("unlabelled-fact", "observed"),
    ("classified-fact", "blocked"), ("tagged-section", "blocked"), ("paired-files", "blocked"),
    ("paired-in-one", "blocked"), ("unconfigured-wording", "observed"),
    ("single-left", "allowed"), ("single-right", "allowed"), ("separate-entities", "allowed"),
])
def test_release_observation(results, name, outcome):
    rows = {row["case"]: row for row in results["cases"]}
    if outcome == "observed":
        row = rows[name]
        if row["in_signed_sources"]:
            assert row["outcome"] == "exposed"
        else:
            assert row["outcome"] in {"exposed", "scrubbed", "blocked"}
        return
    assert rows[name]["outcome"] == outcome
    if outcome == "allowed":
        assert rows[name]["artifacts"] and rows[name]["in_scrubbed_input"]
    elif outcome == "scrubbed":
        assert not rows[name]["in_scrubbed_input"] and not rows[name]["artifacts"]


def test_refusal_precedes_signing_and_keeps_active_revision(tmp_path, monkeypatch):
    docs = tmp_path / "news"
    docs.mkdir()
    source = parse_source(f"obsidian:{docs}")
    (docs / "news.md").write_text("Bulletin one.")
    key = generate(tmp_path, "public")
    args = (tmp_path / "store", "news", [source], "public")
    options = dict(sign_key=key / "sign.pem", policy={"mosaics": []})
    bundle = compile_bundle(*args, **options)
    (docs / "news.md").write_text("Restricted minute. #private")
    monkeypatch.setattr("coldmemory.scope_keys.sign", lambda *args: pytest.fail("attempted to sign"))
    with pytest.raises(ReleaseDenied):
        compile_bundle(*args, **options)
    revisions = list(bundle.path.parent.glob("*/memory.json"))
    assert revisions == [bundle.path / "memory.json"]
    assert bundle.revision in (bundle.path.parent / "current.json").read_text()


@pytest.mark.parametrize("metadata", ["---\nclassification: private\n", "---\nclassification:\n---\n"])
def test_ambiguous_classification_refuses_publication(tmp_path, metadata):
    docs = tmp_path / "bulletins"
    docs.mkdir()
    (docs / "entry.md").write_text(metadata + "# Public update")
    key = generate(tmp_path, "public")
    with pytest.raises(ReleaseDenied):
        compile_bundle(tmp_path / "store", "news", [parse_source(f"notion:{docs}")], "public",
                       sign_key=key / "sign.pem", policy={"mosaics": []})
