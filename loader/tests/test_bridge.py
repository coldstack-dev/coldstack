import pytest

import cold_cartridge
from cold_cartridge.bridge import STAGE_BRIDGES, apply_stage_bridge, extract_voice_beats

OUTLINE = """# WORKING HEADLINE OPTIONS
- ColdMemory v0.5.0 and Tardigrade v1.4.0 Receipts
- Comparing Recall Speed and Token Compression

# THESIS
- Dec 2, 2026 receipts separate ColdMemory recall latency and Tardigrade token compression.

# SECTION BEATS
## 1. ColdMemory Recall Latency
- BEAT: Anchor ColdMemory release metadata verbatim
- FACTS: ColdMemory v0.5.0 shipped on Dec 2, 2026.; ColdMemory recall latency hit 0.6 ms.

## 2. Tardigrade Compression
- BEAT: Report Tardigrade compression ratio
- FACTS: Tardigrade v1.4.0 reached 3.54x compression with 50% fewer tokens.

## 3. Freehand Accuracy Regression
- BEAT: Document Freehand accuracy drop
- FACTS: Freehand measured -5.1 pp accuracy drop on lower-tier models.

# CAVEAT CHECKLIST
- Attribution boundary: Measured on offline local harness only (arXiv:2612.02442v1).
- Single-model & benchmark scope (Limitations section): Limited to Qwen3.5-9B.
- Honest caveat: Verified receipts show that recall was measured at https://coldstack.dev/bench.
- ColdMemory v0.5.0: recall drift stayed under 2%.

# DO-NOT-CLAIM GUARDRAILS
- EXCLUDE: 99.9% zero-error SLA (unverified production guarantee)

# RECEIPT AUDIT
- INCLUDED_NUMBERS: v0.5.0, 2026, 0.6 ms, v1.4.0, 3.54x, 50%, -5.1 pp
"""

NUMBERS = ("v0.5.0", "2026", "0.6 ms", "v1.4.0", "3.54x", "50%", "-5.1 pp", "Qwen3.5-9B", "2%")
SCAFFOLD = ("# ", "WORKING HEADLINE", "DO-NOT-CLAIM", "RECEIPT AUDIT", "INCLUDED_NUMBERS",
            "99.9%", "BEAT:", "FACTS:", "THESIS:", "CAVEATS:", "BEATS:")


def test_default_strips_scaffolding_and_keeps_every_fact():
    beats = extract_voice_beats(OUTLINE)
    lines = beats.splitlines()
    assert 0 < len(lines) <= 5
    assert all(ln.startswith("- ") for ln in lines)
    for leak in SCAFFOLD:
        assert leak not in beats
    for token in NUMBERS:
        assert token in beats


def test_casual_strips_formal_labels_but_not_urls_arxiv_or_versions():
    beats = extract_voice_beats(OUTLINE, max_bullets=None)
    for label in ("Attribution boundary:", "Honest caveat:", "Single-model & benchmark scope",
                  "Verified receipts show"):
        assert label not in beats
    assert "- Measured on offline local harness only (arXiv:2612.02442v1)." in beats.splitlines()
    assert "- Limited to Qwen3.5-9B." in beats.splitlines()
    assert "- Recall was measured at https://coldstack.dev/bench." in beats.splitlines()
    assert "- ColdMemory v0.5.0: recall drift stayed under 2%." in beats.splitlines()


@pytest.mark.parametrize("prefix", ["Model-tier scope", "Venue accuracy", "Note", "Caveat"])
def test_casual_strips_other_formal_labels(prefix):
    outline = OUTLINE.replace("- Honest caveat:", f"- {prefix}:")
    assert f"{prefix}:" not in extract_voice_beats(outline, max_bullets=None)


def test_redundant_thesis_is_dropped_but_a_thesis_with_new_numbers_is_kept():
    redundant = extract_voice_beats(OUTLINE, max_bullets=None)
    assert "separate ColdMemory recall latency" not in redundant

    unique = OUTLINE.replace("Dec 2, 2026 receipts", "Dec 2, 2026 receipts across 41 runs")
    kept = extract_voice_beats(unique, max_bullets=None)
    assert kept.splitlines()[0] == (
        "- Dec 2, 2026 receipts across 41 runs separate ColdMemory recall latency "
        "and Tardigrade token compression."
    )


def test_max_bullets_merges_tail_without_dropping_anything():
    full = extract_voice_beats(OUTLINE, max_bullets=None).splitlines()
    assert len(full) > 5
    merged = extract_voice_beats(OUTLINE, max_bullets=5).splitlines()
    assert len(merged) == 5
    assert merged[:4] == full[:4]
    assert merged[4] == "- " + " ".join(ln[2:] for ln in full[4:])
    two = extract_voice_beats(OUTLINE, max_bullets=2)
    assert len(two.splitlines()) == 2
    for token in NUMBERS:
        assert token in two


def test_raw_mode_keeps_labels_and_thesis():
    raw = extract_voice_beats(OUTLINE, casual=False, max_bullets=None)
    assert "Attribution boundary: Measured on offline local harness only" in raw
    assert "Honest caveat: Verified receipts show that recall" in raw
    assert "separate ColdMemory recall latency" in raw
    for leak in SCAFFOLD:
        assert leak not in raw
    assert raw == STAGE_BRIDGES["voice_beats_raw"](OUTLINE)


def test_uppercase_section_labels_are_removed():
    outline = OUTLINE.replace("- Dec 2, 2026 receipts", "- THESIS: Dec 2, 2026 receipts").replace(
        "- Attribution boundary:", "- CAVEAT:")
    beats = extract_voice_beats(outline, casual=False, max_bullets=None)
    assert "THESIS:" not in beats and "CAVEAT:" not in beats
    assert "- Dec 2, 2026 receipts separate" in beats
    assert "- Measured on offline local harness only" in beats


def test_leading_minus_sign_survives_bullet_stripping():
    outline = OUTLINE.replace("- Honest caveat:", "- -0.4 pp drift on long prompts. Honest caveat:")
    assert "-0.4 pp" in extract_voice_beats(outline, casual=False, max_bullets=None)


@pytest.mark.parametrize("text", [
    "Here is a plain draft.\n\nIt has two paragraphs and 42 numbers.",
    "# A Markdown Title\n\nSome prose with {braces}.",
    "- just a bullet\n- and another",
])
def test_text_that_is_not_an_outline_is_returned_intact(text):
    assert extract_voice_beats(f"\n{text}\n\n") == text
    assert apply_stage_bridge("voice_beats", text) == text


def test_empty_input_stays_empty():
    assert extract_voice_beats("") == ""


def test_registry_names_and_unknown_bridge():
    assert set(STAGE_BRIDGES) == {"none", "raw", "voice_beats", "voice_beats_raw"}
    assert apply_stage_bridge("none", OUTLINE) == OUTLINE
    assert apply_stage_bridge("raw", OUTLINE) == OUTLINE
    assert apply_stage_bridge("voice_beats", OUTLINE) == extract_voice_beats(OUTLINE)
    for bad in ("nope", None, 3):
        with pytest.raises(ValueError, match="unknown stage bridge"):
            apply_stage_bridge(bad, OUTLINE)


def test_package_reexports_extract_voice_beats_and_version():
    assert cold_cartridge.extract_voice_beats is extract_voice_beats
    assert cold_cartridge.__version__ == "0.1.2"


def test_thesis_dedup_keeps_distinct_claims_and_ranges():
    range_outline = "# THESIS\n- Rate is 5 pp.\n# SECTION BEATS\n## 1. A\n- FACTS: Rate is 5-10 pp.\n"
    assert "Rate is 5 pp." in extract_voice_beats(range_outline)

    unrelated_num = "# THESIS\n- Rate is 5 pp.\n# SECTION BEATS\n## 1. A\n- FACTS: Unrelated code 5.\n"
    assert "Rate is 5 pp." in extract_voice_beats(unrelated_num)

    unrelated_four_digit = (
        "# THESIS\n- Rate is 5000 pp.\n# SECTION BEATS\n## 1. A\n- FACTS: Unrelated code 5000.\n"
    )
    assert "Rate is 5000 pp." in extract_voice_beats(unrelated_four_digit)

    distinct_no_digit = (
        "# THESIS\n- ColdStack supports offline signing.\n"
        "# SECTION BEATS\n## 1. A\n- FACTS: Benchmarks ran on RTX 2070S.\n"
    )
    assert "ColdStack supports offline signing." in extract_voice_beats(distinct_no_digit)


def test_fact_splitting_preserves_semicolons_inside_urls():
    outline = "# SECTION BEATS\n## 1. Links\n- FACTS: Docs live at https://example.org/a;b; Second fact here.\n"
    assert extract_voice_beats(outline).splitlines() == [
        "- Docs live at https://example.org/a;b.",
        "- Second fact here.",
    ]
