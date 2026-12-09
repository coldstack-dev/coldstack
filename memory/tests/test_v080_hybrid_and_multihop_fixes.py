"""v0.8.0 arena fixes: a meaning-only match reaches the brief, 3-clue chains keep every clue, role rules never leak."""

import itertools
import json
import math
from pathlib import Path

import pytest

from coldmemory import cartridge_spec as spec
from coldmemory import rbac, recall_cmd, scope_keys
from coldmemory.ingest import Source, parse_source
from coldmemory.multihop_retriever import DiskEngine
from coldmemory.verifier import NO_MATCH, Engine


def _vault(tmp_path, files, name="vault"):
    root = tmp_path / name
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return Source("obsidian", name, str(root))


class FaintEncoder:
    """Every query points one way. A passage's similarity to it is the weight of the first phrase it contains,
    and the rest of the passage points somewhere of its own, like a small real model with low raw scores."""

    model_id = "faint-v1"
    dim = 16

    def __init__(self, weights):
        self.weights = weights

    def encode_query(self, query):
        return [1.0] + [0.0] * (self.dim - 1)

    def encode_passages(self, texts):
        out = []
        for text in texts:
            weight = next((w for phrase, w in self.weights.items() if phrase in text), 0.0)
            vec = [0.0] * self.dim
            vec[0] = weight
            vec[1 + sum(text.encode()) % (self.dim - 1)] = math.sqrt(1 - weight * weight)
            out.append(vec)
        return out


HOUSE = {
    "Pantry.md": "# Pantry\n\nThe spare flour lives on the top shelf.\n",
    "Garage.md": "# Garage\n\nWinter tires are stacked by the door.\n",
    "Garden.md": "# Garden\n\nTomatoes went in along the south fence.\n",
    "Office.md": "# Office\n\nThe printer toner is ordered every March.\n",
    "Budget.md": "# Budget\n\nElectric bills run higher in August.\n",
    "Travel.md": "# Travel\n\nPassports sit in the blue folder.\n",
}
QUESTION = "Where do we keep baking supplies?"


def _house(tmp_path, weights):
    source = _vault(tmp_path, HOUSE)
    eng = DiskEngine(spec.compile_bundle(tmp_path / "store", "house", [source]), encoder=FaintEncoder(weights))
    eng.refresh()
    return eng, Path(source.root)


FAINT = {"spare flour": 0.52, "Winter tires": 0.08, "printer toner": 0.04}


def test_meaning_only_match_reaches_the_brief_with_a_live_quote(tmp_path):
    eng, root = _house(tmp_path, FAINT)
    ans = eng.ask(QUESTION)
    assert NO_MATCH not in ans
    assert 'vault/Pantry.md:3 [current]\n  "The spare flour lives on the top shelf."' in ans
    assert "Winter tires" not in ans
    (root / "Pantry.md").unlink()
    eng.memo = None
    eng.dense.clear_memo()
    gone = eng.ask(QUESTION)
    assert "spare flour" not in gone and "Pantry.md" not in gone


def test_meaning_only_match_abstains_without_a_clear_lead(tmp_path):
    eng, _ = _house(tmp_path, {"spare flour": 0.52, "Winter tires": 0.515, "printer toner": 0.51})
    assert eng.ask(QUESTION).startswith(NO_MATCH)


def test_meaning_only_results_need_a_clear_lead_even_above_weak_coverage(tmp_path):
    eng, _ = _house(tmp_path, {"spare flour": 0.56, "Winter tires": 0.56})
    assert eng.ask(QUESTION).startswith(NO_MATCH)


def test_meaning_only_match_abstains_below_the_meaning_floor(tmp_path):
    eng, _ = _house(tmp_path, {"spare flour": 0.30, "Winter tires": 0.08, "printer toner": 0.04})
    assert eng.ask(QUESTION).startswith(NO_MATCH)
    files = {"A.md": "# Alpha\n\nquartz lamp glows.\n", "B.md": "# Beta\n\nvelvet drum hums.\n"}
    eng = DiskEngine(spec.compile_bundle(tmp_path / "pair-store", "pair", [_vault(tmp_path, files, "pair")]),
                     encoder=FaintEncoder({"quartz": -0.80, "velvet": -0.81}))
    eng.refresh()
    assert eng.ask(QUESTION).startswith(NO_MATCH)


def test_meaning_only_match_abstains_when_the_question_names_something_unknown(tmp_path):
    eng, _ = _house(tmp_path, FAINT)
    assert eng.ask("Where does Zephyr keep baking supplies?").startswith(NO_MATCH)
    assert eng.ask("Zephyr stores baking supplies where?").startswith(NO_MATCH)
    assert NO_MATCH not in eng.ask(QUESTION)


def test_meaning_only_match_does_not_count_names_from_deleted_notes(tmp_path):
    source = _vault(tmp_path, {**HOUSE, "Pets.md": "# Pets\n\nZephyr is the neighbor's cat.\n"})
    eng = DiskEngine(spec.compile_bundle(tmp_path / "store", "pets", [source]), encoder=FaintEncoder(FAINT))
    eng.refresh()
    question = "Where does Zephyr keep baking supplies?"
    assert NO_MATCH not in eng.ask(question)
    (Path(source.root) / "Pets.md").unlink()
    eng.memo = None
    eng.dense.clear_memo()
    assert eng.ask(question).startswith(NO_MATCH)


@pytest.mark.parametrize("change", ["delete", "edit"])
def test_names_from_notes_changed_since_the_last_scan_do_not_count(tmp_path, monkeypatch, change):
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "3600")
    source = _vault(tmp_path, {**HOUSE, "Pets.md": "# Pets\n\nZephyr is the neighbor's cat.\n"})
    eng = DiskEngine(spec.compile_bundle(tmp_path / "store", "pets", [source]), encoder=FaintEncoder(FAINT))
    eng.refresh()
    question = "Where does Zephyr keep baking supplies?"
    assert NO_MATCH not in eng.ask(question)
    pets = Path(source.root) / "Pets.md"
    pets.unlink() if change == "delete" else pets.write_text("# Pets\n\nThe cat moved away.\n", encoding="utf-8")
    eng.memo = None
    eng.dense.clear_memo()
    assert eng.ask(question).startswith(NO_MATCH)


def test_meaning_only_match_never_serves_a_superseded_note(tmp_path):
    files = dict(HOUSE)
    files["Pantry.md"] = "---\nsuperseded_by: '[[Larder]]'\n---\n# Pantry\n\nThe spare flour lives on the top shelf.\n"
    files["Larder.md"] = "# Larder\n\nEverything moved to the basement racks.\n"
    source = _vault(tmp_path, files)
    eng = DiskEngine(spec.compile_bundle(tmp_path / "store", "moved", [source]),
                     encoder=FaintEncoder({"spare flour": 0.52, "Winter tires": 0.05}))
    eng.refresh()
    assert "spare flour" not in eng.ask(QUESTION)


TEAMS = {
    "Maya.md": "# Maya Okafor\n\nMaya Okafor works on the Atlas team.\nShe joined in spring.\n",
    "Atlas.md": "# Atlas team\n\nThe Atlas team sits in the Orion building.\n",
    "Orion.md": "# Orion building\n\nThe Orion building is in Lisbon.\n",
    "Liam.md": "# Liam Chen\n\nLiam Chen works on the Borealis team.\n",
    "Borealis.md": "# Borealis team\n\nThe Borealis team sits in the Vega building.\n",
    "Vega.md": "# Vega building\n\nThe Vega building is in Oslo.\n",
}


CHAIN_QUESTION = "Which city is Maya Okafor's office building in?"


def _teams(tmp_path, files=TEAMS, engine=DiskEngine):
    eng = engine(spec.compile_bundle(tmp_path / "store", "teams", [_vault(tmp_path, files)]))
    eng.refresh()
    return eng


def _quote_after(ans, name):
    lines = ans.split("\n")
    return next((quote for title, quote in itertools.pairwise(lines) if title.startswith("- ") and name in title), "")


def test_three_clue_chain_keeps_every_clue_with_live_quotes(tmp_path):
    ans = _teams(tmp_path).ask(CHAIN_QUESTION)
    clues = ['vault/Maya.md:3 [current]\n  "Maya Okafor works on the Atlas team."',
             'vault/Atlas.md:3 [current]\n  "The Atlas team sits in the Orion building."',
             'vault/Orion.md:3 [current]\n  "The Orion building is in Lisbon."']
    for clue in clues:
        assert clue in ans
    assert [ans.index(c) for c in clues] == sorted(ans.index(c) for c in clues)
    assert "Oslo" not in ans and "Borealis" not in ans
    assert len(ans.split()) <= 180


def test_chain_never_starts_from_a_note_about_a_different_named_thing(tmp_path):
    files = {"Zephyr Cache runbook.md": "# Zephyr Cache runbook\n\nZephyr Cache handles session data.\n\n## Settings\n\n"
                                        "Logs for Zephyr Cache go to the bucket qf-logs-zephyr-cache-39.\n",
             "Team Curlew.md": "# Team Curlew\n\nPrimary on-call for Team Curlew is [[Maya Okafor]].\n"
                               "Team Curlew owns [[Cinder Broker]], [[Zephyr Indexer]].\n",
             "Cinder Broker.md": "# Cinder Broker\n\nCinder Broker handles queue retries. Owner: [[Team Curlew]].\n",
             "Zephyr Indexer.md": "# Zephyr Indexer\n\nZephyr Indexer handles search updates. Owner: [[Team Curlew]].\n"}
    ans = _teams(tmp_path, files).ask("Which bucket holds the logs for Cinder Cache?")
    assert "qf-logs-zephyr-cache-39" in ans
    assert "Curlew" not in ans


def test_chain_drops_hops_that_never_answer_the_question(tmp_path):
    ans = _teams(tmp_path).ask("When did Maya Okafor join?")
    assert "She joined in spring." in ans
    assert "Orion" not in ans and "Lisbon" not in ans


def test_chain_never_lands_on_an_out_of_date_note(tmp_path):
    files = {**TEAMS, "Orion.md": "---\nstatus: obsolete\n---\n# Orion building\n\nThe Orion building is in Lisbon.\n"}
    ans = _teams(tmp_path, files).ask(CHAIN_QUESTION)
    assert "Lisbon" not in ans and "STALE" not in ans


def test_chain_never_lands_on_a_note_a_newer_one_contradicts(tmp_path):
    files = {**TEAMS,
             "Orion 2024.md": "---\ndate: 2024-01-01\n---\n# Orion building\n\nThe Orion building is in Lisbon.\n",
             "Orion 2025.md": "---\ndate: 2025-03-01\n---\n# Orion building\n\nThe Orion building is in Porto.\n"}
    del files["Orion.md"]
    ans = _teams(tmp_path, files).ask(CHAIN_QUESTION)
    assert "Maya Okafor works on the Atlas team." in ans
    assert "Lisbon" not in ans


def test_chain_checks_hop_conflicts_like_the_main_brief(tmp_path):
    files = {**TEAMS,
             "Orion Building Address.md": "---\ndate: 2024-01-01\n---\n# Orion Building Address\n\n"
                                          "The Orion building is in Lisbon.\n",
             "Orion Building Location.md": "---\ndate: 2025-03-01\n---\n# Orion Building Location\n\n"
                                           "The Orion building is in Porto.\n"}
    del files["Orion.md"]
    ans = _teams(tmp_path, files).ask(CHAIN_QUESTION)
    assert "Maya Okafor works on the Atlas team." in ans
    assert "Lisbon" not in ans


def test_chain_is_not_disputed_by_its_own_earlier_clue(tmp_path):
    files = {**TEAMS,
             "Maya.md": "# Session notes, day 300\n\nDay 300: Maya Okafor works on the Atlas team.\n",
             "Atlas.md": "# Session notes, day 303\n\nDay 303: The Atlas team sits in the Orion building.\n"}
    ans = _teams(tmp_path, files).ask(CHAIN_QUESTION)
    assert "The Orion building is in Lisbon." in ans
    assert "Possible conflict" not in ans


def test_chain_respects_top_k_without_searching_for_hops(tmp_path):
    eng = _teams(tmp_path)
    asked, search = [], eng.search
    eng.search = lambda query, *args, **kwargs: asked.append(query) or search(query, *args, **kwargs)
    ans = eng.ask(CHAIN_QUESTION, top_k=1)
    assert ans.count("\n- ") == 1
    assert set(asked) == {CHAIN_QUESTION}


def test_chain_keeps_every_warning_the_plain_brief_shows(tmp_path):
    files = {**TEAMS,
             "Maya.md": "---\ndate: 2025-01-01\n---\n# Maya Okafor\n\nMaya Okafor works on the Atlas team.\n",
             "Maya Okafor 2023.md": "---\ndate: 2023-01-01\n---\n# Maya Okafor\n\n"
                                    "Maya Okafor works on the Borealis team.\n",
             "Orion.md": "---\nsuperseded_by: '[[Orion2]]'\n---\n# Orion building\n\nThe Orion building is in Lisbon.\n",
             "Orion2.md": "# Orion building\n\nThe Orion building is in Porto.\n"}
    eng = _teams(tmp_path, files, Engine)
    question = "Which building is Maya Okafor in?"
    assert "Orion2.md" in eng.ask(question)
    assert "Maya Okafor 2023.md may be out of date" in eng.ask(question, max_words=53)


def test_chain_is_dropped_when_a_quote_would_cut_the_link(tmp_path):
    files = {**TEAMS, "Atlas.md": "# Atlas team\n\nThe Atlas team " + "moved desks again and again over many long years " * 6
             + "and now sits in Orion.\n"}
    ans = _teams(tmp_path, files).ask(CHAIN_QUESTION)
    assert "Maya Okafor works on the Atlas team." in ans
    assert "Orion.md" not in ans and "Lisbon" not in ans


def test_chain_is_dropped_when_the_delivered_brief_would_cut_a_link(tmp_path):
    files = {**TEAMS, "Atlas.md": "# Atlas team\n\nThe Atlas team sits, after extraordinarily complicated "
                                  "reorganizations throughout numerous departments, comfortably inside the Orion building.\n"}
    eng = _teams(tmp_path, files)
    assert "Lisbon" in eng.ask(CHAIN_QUESTION)
    for max_words in range(60, 181, 10):
        ans = eng.ask(CHAIN_QUESTION, max_words=max_words)
        assert "Lisbon" not in ans or "Orion" in _quote_after(ans, "Atlas.md"), max_words


CLIENTS = {
    "shared": {"Lobby.md": "# Lobby\n\nThe lobby opens at eight.\n"},
    "client-a": {"Aurora.md": "# Aurora Foods\n\nAurora Foods ships through Harbor Logistics, code aurora7q.\n"},
    "client-b": {"Harbor.md": "# Harbor Logistics\n\nHarbor Logistics runs its depot in Tacoma, code borealis7q.\n"},
}
POLICY = {
    "version": 1,
    "scopes": list(CLIENTS),
    "roles": {
        "agency-client-a": {"read": ["shared", "client-a"], "write": ["client-a"]},
        "agency-client-b": {"read": ["shared", "client-b"], "write": ["client-b"]},
        "agency-owner": {"read": list(CLIENTS), "write": []},
    },
}


@pytest.fixture
def agency(tmp_path):
    (tmp_path / "keys").mkdir()
    store = tmp_path / "store"
    trust = []
    for scope, files in CLIENTS.items():
        keys = scope_keys.generate(tmp_path / "keys", scope)
        vault = _vault(tmp_path, files, f"{scope}-vault")
        spec.compile_bundle(store, f"{scope}-notes", [parse_source(f"obsidian:{vault.root}")], scope,
                            sign_key=keys / "sign.pem", policy={"mosaics": []})
        trust.append(f"{scope}={keys / 'trust.pem'}")
    rbac.save_policy(store / rbac.POLICY, POLICY)
    return store, trust


CLIENT_QUESTION = "Which city is the Aurora Foods logistics depot in?"


def test_client_chain_follows_the_hop_when_both_notes_share_a_cartridge(tmp_path):
    ans = _teams(tmp_path, {**CLIENTS["client-a"], **CLIENTS["client-b"]}).ask(CLIENT_QUESTION)
    assert "aurora7q" in ans and "Tacoma" in ans and "borealis7q" in ans


def test_chains_and_role_rules_never_cross_clients(agency):
    store, trust = agency
    question = CLIENT_QUESTION
    both = json.dumps(recall_cmd.recall(question, store=store, trust_key=trust, role="agency-owner"))
    assert "aurora7q" in both
    own = json.dumps(recall_cmd.recall(question, store=store, trust_key=trust, role="agency-client-a"))
    assert "aurora7q" in own
    assert "borealis7q" not in own and "Tacoma" not in own
    other = json.dumps(recall_cmd.recall("Where is the Harbor Logistics depot?", store=store, trust_key=trust,
                                         role="agency-client-b"))
    assert "borealis7q" in other and "aurora7q" not in other
