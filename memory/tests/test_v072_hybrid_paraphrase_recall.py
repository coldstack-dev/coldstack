"""v0.7.2: a question that shares no word with its answer still reaches the brief, quoted from the exact live line."""

import json
import math
import re

import pytest

from coldmemory import cartridge_spec as spec
from coldmemory import rbac, recall_cmd, scope_keys
from coldmemory import verifier
from coldmemory.ingest import Source, parse_source
from coldmemory.multihop_retriever import DiskEngine
from coldmemory.verifier import NO_MATCH, terms


class ConceptEncoder:
    """Words with the same meaning share a direction; every other word points somewhere of its own."""

    model_id = "concept-v1"
    dim = 64
    MEANINGS = {
        "baking": "bake", "flour": "bake", "keep": "store", "stored": "store", "lives": "store", "shelf": "store",
        "settle": "money", "paid": "money", "nigerian": "nigeria", "lagos": "nigeria", "abuja": "nigeria",
        "suppliers": "vendor", "vendors": "vendor",
    }

    def _vec(self, text):
        vec = [0.0] * self.dim
        for word in re.findall(r"[a-z]+", text.lower()):
            meaning = self.MEANINGS.get(word)
            slot = sum((meaning or "x" + word).encode()) % (self.dim - 1) + 1 if meaning or len(word) > 3 else 0
            if slot:
                vec[slot] += 1.0 if meaning else 0.15
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    def encode_query(self, query):
        return self._vec(query)

    def encode_passages(self, texts):
        return [self._vec(text) for text in texts]


FILLER = [f"Routine item {n}: the weekly checklist was reviewed and signed." for n in range(30)]
QUESTION = "Where do we keep baking supplies?"
ANSWER = "The spare flour lives on the top shelf."


def _notes():
    pantry = ["# Pantry"] + FILLER[:18] + [ANSWER] + FILLER[18:24]
    return {
        "Pantry.md": "\n".join(pantry) + "\n",
        "Garage.md": "# Garage\n\nWinter tires are stacked by the door.\n",
        "Travel.md": "# Travel\n\nPassports sit in the blue folder.\n",
        "Vendors.md": "# Vendors\n\nLagos and Abuja vendors are paid by wire on Fridays.\n",
    }


def _engine(tmp_path, files=None, name="vault", encoder=None):
    root = tmp_path / name
    for rel, text in (files or _notes()).items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    source = Source("obsidian", name, str(root))
    eng = DiskEngine(spec.compile_bundle(tmp_path / f"{name}-store", name, [source]), encoder=encoder or ConceptEncoder())
    eng.refresh()
    return eng, root


def _fresh(eng):
    eng.memo = None
    eng.dense.clear_memo()


def test_question_and_answer_share_no_word():
    assert not set(terms(QUESTION)) & set(terms(ANSWER))
    assert ANSWER == _notes()["Pantry.md"].splitlines()[19]


def test_paraphrase_reaches_the_brief_quoting_the_answer_on_line_20(tmp_path):
    eng, _ = _engine(tmp_path)
    ans = eng.ask(QUESTION)
    assert NO_MATCH not in ans
    assert f'vault/Pantry.md:20 [current]\n  "{ANSWER}"' in ans
    assert "Routine item" not in ans


def test_paraphrase_brief_stays_small(tmp_path):
    eng, _ = _engine(tmp_path)
    assert len(eng.ask(QUESTION).split()) < 120


def test_real_world_name_counts_when_the_answer_line_carries_its_meaning(tmp_path):
    eng, _ = _engine(tmp_path)
    ans = eng.ask("How do we settle Nigerian suppliers?")
    assert 'vault/Vendors.md:3 [current]\n  "Lagos and Abuja vendors are paid by wire on Fridays."' in ans


@pytest.mark.parametrize("question", [
    "How do we settle Kenyan suppliers?",
    "Where does Zephyr keep baking supplies?",
    "When does the swimming pool open for members?",
    "What is the refund window for annual memberships?",
])
def test_made_up_topics_stay_quiet(tmp_path, question):
    eng, _ = _engine(tmp_path)
    assert eng.ask(question).startswith(NO_MATCH)


def test_deleted_note_is_never_served_through_meaning(tmp_path):
    eng, root = _engine(tmp_path)
    assert ANSWER in eng.ask(QUESTION)
    (root / "Pantry.md").unlink()
    _fresh(eng)
    gone = eng.ask(QUESTION)
    assert "spare flour" not in gone and "Pantry.md" not in gone


def test_edited_line_is_never_quoted_after_the_edit(tmp_path):
    eng, root = _engine(tmp_path)
    assert ANSWER in eng.ask(QUESTION)
    (root / "Pantry.md").write_text("# Pantry\n\nThe spare flour was used up.\n", encoding="utf-8")
    _fresh(eng)
    ans = eng.ask(QUESTION)
    assert ANSWER not in ans and "top shelf" not in ans


def test_superseded_note_is_never_served_through_meaning(tmp_path):
    files = _notes()
    files["Pantry.md"] = "---\nsuperseded_by: '[[Larder]]'\n---\n" + files["Pantry.md"]
    files["Larder.md"] = "# Larder\n\nEverything moved to the basement racks.\n"
    eng, _ = _engine(tmp_path, files)
    assert "top shelf" not in eng.ask(QUESTION)


def test_two_note_vault_with_opposite_meanings_stays_quiet(tmp_path):
    files = {"A.md": "# Alpha\n\nquartz lamp glows.\n", "B.md": "# Beta\n\nvelvet drum hums.\n"}
    eng, _ = _engine(tmp_path, files, "pair")
    assert eng.ask(QUESTION).startswith(NO_MATCH)


CLIENTS = {
    "shared": {"Lobby.md": "# Lobby\n\nThe lobby opens at eight.\n"},
    "client-a": {"Pantry.md": "# Pantry\n\nThe spare flour lives on the top shelf, code aurora7q.\n",
                 "Desk.md": "# Desk\n\nInvoices go out on the first Monday.\n",
                 "Fleet.md": "# Fleet\n\nThe van is serviced every spring.\n"},
    "client-b": {"Garage.md": "# Garage\n\nWinter tires are stacked by the door, code borealis7q.\n",
                 "Phones.md": "# Phones\n\nThe front desk line forwards after six.\n",
                 "Badges.md": "# Badges\n\nVisitor badges are printed at reception.\n"},
}
POLICY = {
    "version": 1,
    "scopes": list(CLIENTS),
    "roles": {
        "agency-client-a": {"read": ["shared", "client-a"], "write": ["client-a"]},
        "agency-client-b": {"read": ["shared", "client-b"], "write": ["client-b"]},
    },
}


def test_meaning_matches_never_cross_clients(tmp_path, monkeypatch):
    monkeypatch.setattr(verifier, "maybe_load_encoder", lambda *a, **k: ConceptEncoder())
    (tmp_path / "keys").mkdir()
    store, trust = tmp_path / "store", []
    for scope, files in CLIENTS.items():
        keys = scope_keys.generate(tmp_path / "keys", scope)
        root = tmp_path / f"{scope}-vault"
        for rel, text in files.items():
            root.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        spec.compile_bundle(store, f"{scope}-notes", [parse_source(f"obsidian:{root}")], scope,
                            sign_key=keys / "sign.pem", policy={"mosaics": []})
        trust.append(f"{scope}={keys / 'trust.pem'}")
    rbac.save_policy(store / rbac.POLICY, POLICY)
    own = json.dumps(recall_cmd.recall(QUESTION, store=store, trust_key=trust, role="agency-client-a"))
    assert "aurora7q" in own
    other = json.dumps(recall_cmd.recall(QUESTION, store=store, trust_key=trust, role="agency-client-b"))
    assert "aurora7q" not in other and "spare flour" not in other


def test_superseded_line_never_blocks_a_current_note(tmp_path):
    files = _notes()
    files["Pantry.md"] = "---\nsuperseded_by: '[[Larder]]'\n---\n" + files["Pantry.md"]
    files["Larder.md"] = "# Larder\n\nThe spare flour sits up high.\nIt lives on the top shelf.\n"
    eng, _ = _engine(tmp_path, files)
    ans = eng.ask(QUESTION)
    assert "vault/Larder.md:" in ans
    assert "Pantry.md:20 [current]" not in ans


class NameBlindEncoder:
    """The word Zephyr alone means nothing, yet dropping it from a question moves the question away from flour."""

    model_id = "nameblind-v1"
    dim = 8

    def encode_query(self, query):
        if query.strip() == "Zephyr":
            return [0.0] * self.dim
        return [1.0] + [0.0] * 7 if "Zephyr" in query else [0.3] + [0.0] * 6 + [0.954]

    def encode_passages(self, texts):
        return [[w, math.sqrt(1 - w * w)] + [0.0] * 6 for w in (0.9 if "flour" in t else 0.05 for t in texts)]


def test_unknown_name_that_points_nowhere_stays_quiet(tmp_path):
    eng, _ = _engine(tmp_path, encoder=NameBlindEncoder())
    assert eng.ask("Where does Zephyr keep baking supplies?").startswith(NO_MATCH)


class FailOnceEncoder(ConceptEncoder):
    fail = False

    def encode_passages(self, texts):
        if self.fail:
            self.fail = False
            raise RuntimeError("encoder hiccup")
        return super().encode_passages(texts)


def test_line_index_recovers_after_a_failed_build(tmp_path):
    encoder = FailOnceEncoder()
    eng, _ = _engine(tmp_path, encoder=encoder)
    encoder.fail = True
    with pytest.raises(RuntimeError):
        eng.ask(QUESTION)
    _fresh(eng)
    assert f'vault/Pantry.md:20 [current]\n  "{ANSWER}"' in eng.ask(QUESTION)


def test_query_vector_memo_stays_bounded(tmp_path):
    eng, _ = _engine(tmp_path)
    for n in range(300):
        eng.dense.line_scores(f"question number {n}", eng.corpus)
        eng.dense.search(f"other question {n}", eng.corpus, 3)
    assert len(eng.dense._query_memo) <= 128


def test_strong_meaning_hit_quotes_the_matched_line(tmp_path):
    files = _notes()
    files["Pantry.md"] = f"# Pantry\n\nRoutine shelf checks happen weekly.\n{ANSWER}\n"
    eng, _ = _engine(tmp_path, files)
    hits, _ = eng.search(QUESTION, verifier.BRIEF_NOTES)
    assert hits[0].meaning_only and hits[0].coverage >= verifier.MIN_COVERAGE
    ans = eng.ask(QUESTION)
    assert f'vault/Pantry.md:4 [current]\n  "{ANSWER}"' in ans
    assert "Routine shelf checks" not in ans


SUPERSEDED_PANTRY = "---\nsuperseded_by: '[[Pantry]]'\n---\n# Old Pantry\n\nBaking flour baking flour.\nKeep it stored.\n"


def test_superseded_lines_leave_the_lead_and_spread_alone(tmp_path):
    eng, _ = _engine(tmp_path / "a")
    before = eng.dense.line_lead(QUESTION, eng.corpus)
    eng2, _ = _engine(tmp_path / "b", _notes() | {"Old Pantry.md": SUPERSEDED_PANTRY})
    after = eng2.dense.line_lead(QUESTION, eng2.corpus)
    assert after[1:3] == before[1:3]
    assert after[3:] == pytest.approx(before[3:])


def test_superseded_line_never_vetoes_a_grounded_name(tmp_path):
    files = _notes() | {"Old Vendors.md": "---\nsuperseded_by: '[[Vendors]]'\n---\n# Old Vendors\n\nLagos.\n"}
    eng, _ = _engine(tmp_path, files)
    ans = eng.ask("How do we settle Nigerian suppliers?")
    assert 'vault/Vendors.md:3 [current]\n  "Lagos and Abuja vendors are paid by wire on Fridays."' in ans
