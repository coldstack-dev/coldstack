import itertools
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from coldmemory import disk_index, hooks_snippet, ingest, scope_keys, verifier
from coldmemory.cartridge_spec import compile_bundle
from coldmemory.ingest import parse_source
from coldmemory.mcp_server import (ASK_DESCRIPTION, BRIEF_HEADER, BRIEF_TOKENS, TOOLS, Server, _rule_lines,
                                   _rule_section, _RULE_NOTE, tokens)
from coldmemory.multihop_retriever import DiskEngine

ROOT = Path(__file__).resolve().parent.parent
FREEZE = ("# Release Freeze Rule\n\nOwner: Platform team\n\n"
          "The Harbor release freeze window starts on Thursday at 16:00 UTC.\n"
          "No production deploys are allowed during the freeze window unless the on-call lead approves.\n")
ITEM = re.compile(r'^- (?P<key>[^:\n]+\.md):(?P<line>\d+) "(?P<text>.+)"$')


@pytest.fixture
def world(tmp_path):
    vault = tmp_path / "engineering-vault"
    shutil.copytree(ROOT / "tests/fixtures/synthetic_company/engineering-vault", vault)
    base_ns = 1_700_000_000_000_000_000
    for idx, note_path in enumerate(sorted(p for p in vault.rglob("*") if p.is_file())):
        ts = base_ns + idx * 1_000_000
        os.utime(note_path, ns=(ts, ts))
    freeze_path = vault / "Runbooks/Release Freeze Rule.md"
    freeze_path.write_text(FREEZE)
    freeze_ts = base_ns + 100_000_000_000
    os.utime(freeze_path, ns=(freeze_ts, freeze_ts))
    private = tmp_path / "private-vault"
    private.mkdir()
    canary = f"COLDCANARY-{secrets.token_hex(16)}"
    (private / "Ops Rule.md").write_text(f"# Ops Rule\n\nThe ops drill marker reads {canary} for the ops team.\n")
    (tmp_path / "keys").mkdir()
    keys = {s: scope_keys.generate(tmp_path / "keys", s) for s in ("public", "private")}
    store = tmp_path / "memory"
    world = type("World", (), dict(tmp=tmp_path, vault=vault, canary=canary, keys=keys, store=store))

    def compile_(scope="public"):
        source = vault if scope == "public" else private
        compile_bundle(store / scope, "notes", [parse_source(f"obsidian:{source}")], scope,
                       sign_key=keys[scope] / "sign.pem", policy={"mosaics": []})

    world.compile = staticmethod(compile_)
    compile_("public")
    compile_("private")
    return world


def brief(world, scope="public", allowed="public", store=None):
    env = {k: v for k, v in os.environ.items() if k != "COLD_ALLOWED_SCOPES"} | {
        "COLD_ALLOWED_SCOPES": allowed, "PYTHONPATH": str(ROOT)}
    trust = world.keys[scope] / "trust.pem"
    return subprocess.run([sys.executable, "-B", "-m", "coldmemory", "brief", "--store", str(store or world.store / scope),
                           "--scope", scope, "--trust-key", f"{scope}={trust}"],
                          capture_output=True, text=True, env=env, timeout=60)


def items(text):
    return [ITEM.match(line) for line in text.splitlines()[1:]]


def test_brief_fits_the_token_budget_and_every_item_cites_a_real_line(world):
    done = brief(world)
    assert done.returncode == 0, done.stderr
    assert tokens(done.stdout.strip()) <= BRIEF_TOKENS
    found = items(done.stdout)
    assert found and all(found)
    for match in found:
        line = (world.tmp / match["key"]).read_text().splitlines()[int(match["line"]) - 1]
        assert match["text"] in " ".join(line.split())
    assert found[0]["key"] == "engineering-vault/Runbooks/Release Freeze Rule.md"
    assert "Thursday at 16:00 UTC" in done.stdout


def test_link_only_lines_are_not_quoted(world):
    (world.vault / "Decisions/Linked.md").write_text(
        "# Linked\n\n## Decision\n\nRelated: [[Atlas]], [[Cache Outage in March]], [[Harbor]].\n"
        "Keep the linked cache warm for ten whole minutes.\n")
    world.compile("public")
    text = brief(world).stdout
    assert "Decisions/Linked.md:6" in text and "Decisions/Linked.md:5" not in text


def test_short_rules_are_kept_and_fenced_examples_are_not(world):
    (world.vault / "Decisions/Deploy Days.md").write_text(
        "# Deploy Days\n\n## Decision\n\nNever deploy on Fridays.\n\n~~~\nExample only: deploy every Friday at noon.\n~~~\n")
    world.compile("public")
    text = brief(world).stdout
    assert 'Decisions/Deploy Days.md:5 "Never deploy on Fridays."' in text and "Example only" not in text


def test_a_fence_closes_only_on_its_own_marker(world):
    (world.vault / "Decisions/Deploy Days.md").write_text(
        "# Deploy Days\n\n## Decision\n\n~~~\nExample only: deploy every Friday at noon.\n```\n"
        "Still an example: skip the tests on Friday.\n~~~\nNever deploy on Fridays.\n")
    world.compile("public")
    text = brief(world).stdout
    assert 'Decisions/Deploy Days.md:10 "Never deploy on Fridays."' in text and "example" not in text.lower()


def test_rules_heading_in_an_ordinary_note_is_briefed(world):
    (world.vault / "Engineering Handbook.md").write_text(
        "# Engineering Handbook\n\nWelcome to the team.\n\n## Rules\n\nDeploy only after tests pass.\n")
    world.compile("public")
    assert 'Engineering Handbook.md:7 "Deploy only after tests pass."' in brief(world).stdout


def test_newest_rules_win_across_bundles(world):
    other = world.tmp / "zz-vault"
    other.mkdir()
    (other / "Late Rule.md").write_text("# Late Rule\n\nNew hires must pair on their first deploy.\n")
    compile_bundle(world.store / "public", "zz-new", [parse_source(f"obsidian:{other}")], "public",
                   sign_key=world.keys["public"] / "sign.pem", policy={"mosaics": []})
    text = brief(world).stdout
    assert 'Late Rule.md:3 "New hires must pair on their first deploy."' in text
    assert tokens(text.strip()) <= BRIEF_TOKENS


def test_brief_does_not_build_the_search_index(world):
    server = Server(world.store / "public", ["public"], trust_keys=[f"public={world.keys['public'] / 'trust.pem'}"])
    assert "Release Freeze Rule.md:5" in server.memory_brief()
    assert all(engine.postings is None for engine in server.engines.values())


def test_brief_is_deterministic(world):
    assert brief(world).stdout == brief(world).stdout


def test_token_estimate_is_never_below_words_or_a_third_of_the_characters():
    assert tokens("a" * 30) == 10
    assert tokens("one, two; three") == 5


def test_a_smaller_budget_is_kept(world):
    server = Server(world.store / "public", ["public"], trust_keys=[f"public={world.keys['public'] / 'trust.pem'}"])
    for limit in (60, 100, 250):
        assert tokens(server.memory_brief(limit)) <= limit


@pytest.mark.parametrize("scope,allowed", [("private", "public"), ("private", ""), ("Public", "public,Public"),
                                           ("../private", "public,../private"), ("public", "private")])
def test_scope_outside_the_allowlist_is_denied_before_any_store_is_read(world, scope, allowed):
    missing = world.tmp / "no-such-store"
    done = subprocess.run([sys.executable, "-B", "-m", "coldmemory", "brief", "--store", str(missing), "--scope", scope,
                           "--trust-key", f"{scope}=/nonexistent.pem"], capture_output=True, text=True, timeout=60,
                          env={**os.environ, "COLD_ALLOWED_SCOPES": allowed, "PYTHONPATH": str(ROOT)})
    assert done.returncode != 0 and done.stdout == "" and "scope denied" in done.stderr
    assert f"COLD_ALLOWED_SCOPES={allowed!r}" in done.stderr


def test_private_canary_never_enters_the_public_brief(world):
    shutil.copytree(world.store / "private" / "notes", world.store / "public" / "private-notes")
    public = brief(world)
    assert public.returncode == 0
    assert world.canary not in public.stdout + public.stderr
    assert "COLDCANARY" not in public.stdout + public.stderr
    assert world.canary not in brief(world, "private", "public").stdout
    assert world.canary in brief(world, "private", "private").stdout


def test_deleting_a_note_drops_its_line_at_the_next_run(world):
    assert "Release Freeze Rule.md" in brief(world).stdout
    (world.vault / "Runbooks/Release Freeze Rule.md").unlink()
    done = brief(world)
    assert done.returncode == 0 and "Release Freeze Rule.md:" not in done.stdout
    assert "Thursday at 16:00" not in done.stdout and "Harbor release freeze" not in done.stdout
    assert all(items(done.stdout))


def test_same_size_edit_that_keeps_mtime_is_not_served_stale(world):
    path = world.vault / "Runbooks/Release Freeze Rule.md"
    before = path.stat()
    path.write_text(FREEZE.replace("Thursday", "Saturday"))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert (path.stat().st_size, path.stat().st_mtime_ns) == (before.st_size, before.st_mtime_ns)
    text = brief(world).stdout
    assert "Release Freeze Rule.md:" not in text
    assert "Thursday at 16:00" not in text and "Harbor release freeze" not in text
    world.compile("public")
    assert 'Release Freeze Rule.md:5 "The Harbor release freeze window starts on Saturday' in brief(world).stdout


def test_edit_is_served_with_its_new_line_after_recompile(world):
    path = world.vault / "Runbooks/Release Freeze Rule.md"
    path.write_text(FREEZE.replace("Owner: Platform team\n\n", "Owner: Platform team\n\nUpdated after review.\n\n")
                    .replace("Thursday at 16:00", "Wednesday at 12:00"))
    world.compile("public")
    text = brief(world).stdout
    assert 'Release Freeze Rule.md:7 "The Harbor release freeze window starts on Wednesday at 12:00 UTC."' in text
    assert "Thursday at 16:00" not in text


def test_superseded_note_leaves_the_brief(world):
    path = world.vault / "Runbooks/Release Freeze Rule.md"
    (world.vault / "Runbooks/Release Freeze Rule 2026.md").write_text(
        FREEZE.replace("# Release Freeze Rule", "# Release Freeze Rule 2026").replace("Thursday", "Monday"))
    path.write_text(FREEZE.replace("# Release", "---\nsuperseded_by: '[[Release Freeze Rule 2026]]'\n---\n# Release"))
    world.compile("public")
    text = brief(world).stdout
    assert "Monday at 16:00" in text and "Thursday at 16:00" not in text and "Release Freeze Rule.md:" not in text


def test_signed_supersession_holds_when_the_successor_is_deleted(world):
    successor = world.vault / "Runbooks/Release Freeze Rule 2026.md"
    successor.write_text("---\nsupersedes: '[[Release Freeze Rule]]'\n---\n"
                         + FREEZE.replace("# Release Freeze Rule", "# Release Freeze Rule 2026").replace("Thursday", "Monday"))
    world.compile("public")
    assert "Release Freeze Rule.md:" not in brief(world).stdout
    successor.unlink()
    text = brief(world).stdout
    assert "Release Freeze Rule.md:" not in text and "Harbor release freeze" not in text
    assert "Thursday at 16:00" not in text and "Monday at 16:00" not in text


def test_revoked_key_fails_closed_at_once(world):
    assert brief(world).returncode == 0
    trust = world.keys["public"] / "trust.pem"
    trust.rename(trust.with_suffix(".revoked"))
    done = brief(world)
    assert done.returncode != 0 and done.stdout == ""
    trust.with_suffix(".revoked").rename(trust)
    (world.tmp / "other").mkdir()
    scope_keys.generate(world.tmp / "other", "public")
    shutil.copy(world.tmp / "other/public/trust.pem", trust)
    done = brief(world)
    assert done.returncode != 0 and done.stdout == ""


def test_claude_hooks_run_the_brief_at_start_after_compaction_and_for_the_user(world):
    trust = world.keys["public"] / "trust.pem"
    config = json.loads(hooks_snippet.claude_hooks(world.store / "public", scope="public", trust_key=trust))
    start, = config["hooks"]["SessionStart"]
    assert set(start["matcher"].split("|")) == {"startup", "resume", "clear", "compact"}
    post, = config["hooks"]["PostCompact"]
    assert post["hooks"] == start["hooks"]
    words = shlex.split(start["hooks"][0]["command"])
    assert not any("COLD_ALLOWED_SCOPES" in w for w in words) and words[words.index("--scope") + 1] == "public"
    done = subprocess.run(words, capture_output=True, text=True, timeout=60, cwd="/",
                          env={**os.environ, "COLD_ALLOWED_SCOPES": "public"})
    assert done.returncode == 0 and "Release Freeze Rule.md:5" in done.stdout
    with pytest.raises(ValueError):
        hooks_snippet.claude_hooks(world.store / "public", scope="public")


def test_private_hook_obeys_the_launcher_allowlist(world):
    private = json.loads(hooks_snippet.claude_hooks(world.store / "private", scope="private",
                                                    trust_key=world.keys["private"] / "trust.pem"))
    words = shlex.split(private["hooks"]["SessionStart"][0]["hooks"][0]["command"])
    run = lambda allowed: subprocess.run(words, capture_output=True, text=True, timeout=60, cwd="/",
                                         env={**os.environ, "COLD_ALLOWED_SCOPES": allowed})
    denied = run("public")
    assert denied.returncode != 0 and denied.stdout == "" and world.canary not in denied.stderr
    assert world.canary in run("private").stdout


def test_single_user_hook_needs_no_scope_allowlist(world):
    store = world.tmp / "own-store"
    subprocess.run([sys.executable, "-B", "-m", "coldmemory", "compile", "--store", str(store), "--id", "notes",
                    "--source", f"obsidian:{world.tmp / 'private-vault'}"], check=True, capture_output=True,
                   timeout=120, env={**os.environ, "PYTHONPATH": str(ROOT)})
    hook = json.loads(hooks_snippet.claude_hooks(store, local_unsigned=True))
    words = shlex.split(hook["hooks"]["SessionStart"][0]["hooks"][0]["command"])
    env = {k: v for k, v in os.environ.items() if k != "COLD_ALLOWED_SCOPES"}
    done = subprocess.run(words, capture_output=True, text=True, timeout=60, cwd="/", env=env)
    assert done.returncode == 0 and world.canary in done.stdout, done.stderr

def test_hooks_flag_prints_valid_settings_json(world):
    trust = world.keys["public"] / "trust.pem"
    done = subprocess.run([sys.executable, "-B", "-m", "coldmemory.hooks_snippet", "claude-code", "--hooks", "--store",
                           str(world.store / "public"), "--scope", "public", "--trust-key", str(trust)],
                          capture_output=True, text=True, timeout=60, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert done.returncode == 0 and set(json.loads(done.stdout)["hooks"]) == {"SessionStart", "PostCompact"}


def test_query_tool_tells_the_agent_to_check_again_after_compaction(world):
    ask, = (t for t in TOOLS if t["name"] == "memory_ask")
    assert ask["description"] == ASK_DESCRIPTION
    for phrase in ("compacted", "stale", "call this tool again", "rules", "schedules", "decisions", "file:line"):
        assert phrase in ASK_DESCRIPTION
    server = Server(world.store / "public", ["public"], trust_keys=[f"public={world.keys['public'] / 'trust.pem'}"])
    assert "even after compaction" in server.dispatch("initialize", {})["instructions"]


def reference_brief(server, max_tokens=BRIEF_TOKENS):
    """The brief exactly as 493cf23 built it: read every active rule note, sort by live mtime, then pack."""
    def changed(note):
        try:
            return os.lstat(note.path).st_mtime_ns
        except OSError:
            return 0

    def items(engine):
        notes = [n for n in engine.corpus.notes.values()
                 if not n.stale and not engine.bundle.graph.get(n.key, {}).get("superseded_by")
                 and (_rule_section(n) or _RULE_NOTE.search(" ".join([n.rel, n.title, *n.tags])))]
        return [((-changed(note), note.key, number), f'- {note.key}:{number + 1} "{text}"', note.key)
                for note in notes for number, text in itertools.islice(_rule_lines(note), 3)]

    found = []
    for _, engine in sorted(server._engines().items()):
        built = []

        def build(engine=engine, built=built):
            built[:] = items(engine)
            return "\n".join(line for _, line, _ in built), [key for _, _, key in built]
        engine._stable(build, index=False)
        found += built
    lines = [BRIEF_HEADER.format(scope=",".join(sorted(server.scopes)))]
    budget = max_tokens - tokens(lines[0])
    for _, line, _ in sorted(found):
        if tokens(line) + 1 <= budget:
            budget -= tokens(line) + 1
            lines.append(line)
    while lines and tokens("\n".join(lines)) > max_tokens:
        lines.pop()
    return "\n".join(lines)


def open_server(world, mode):
    server = Server(world.store / "public", ["public"], backend="mock" if mode == "engine" else "disk",
                    trust_keys=[f"public={world.keys['public'] / 'trust.pem'}"])
    for engine in server.engines.values():
        assert isinstance(engine, DiskEngine) == (mode != "engine")
        if mode == "disk-index":
            engine.refresh()
            assert engine.corpus._disk_index is not None
    return server


def touch(path, ns):
    os.utime(path, ns=(ns, ns))


def add_rule_notes(world):
    (world.vault / "Notes").mkdir(exist_ok=True)
    (world.vault / "Notes/Unicode Heading.md").write_text(
        "# Unicode Heading\n\n## Decıſion\n\nShip the unicode heading change on every release train.\n")
    (world.vault / "Notes/Dotted.md").write_text("# Dotted\n\n## Polİcy\n\nKeep the dotted heading change on every train.\n")
    (world.vault / "Policies Folder").mkdir()
    (world.vault / "Policies Folder/Plain.md").write_text("# Plain\n\nPlain path rule keeps the archive tidy.\n")
    (world.vault / "Tagged.md").write_text("---\ntags: [constraints]\n---\n# Tagged\n\nTagged notes count as rules too.\n")
    (world.vault / "Chatter.md").write_text("# Chatter\n\nWe talked about a decision and the rules over lunch.\n")
    for idx, name in enumerate(("Notes/Unicode Heading.md", "Notes/Dotted.md", "Policies Folder/Plain.md", "Tagged.md",
                                "Chatter.md")):
        touch(world.vault / name, 1_700_000_050_000_000_000 + idx)


@pytest.mark.parametrize("mode", ["engine", "disk-walk", "disk-index"])
def test_brief_matches_the_reference_for_every_change(world, mode, monkeypatch):
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(world.tmp / "index"))
    add_rule_notes(world)
    other = world.tmp / "zz-vault"
    other.mkdir()
    (other / "Late Rule.md").write_text("# Late Rule\n\nNew hires must pair on their first deploy.\n")
    compile_bundle(world.store / "public", "zz-new", [parse_source(f"obsidian:{other}")], "public",
                   sign_key=world.keys["public"] / "sign.pem", policy={"mosaics": []})
    world.compile("public")
    server = open_server(world, mode)
    budgets = (60, 100, 150, BRIEF_TOKENS, 400, 2000)

    def same():
        for limit in budgets:
            assert server.memory_brief(limit) == reference_brief(server, limit)
        return server.memory_brief()

    same()
    full = server.memory_brief(2000)
    assert all(f"{name} \"" in full for name in ("Unicode Heading.md:5", "Dotted.md:5", "Plain.md:3", "Tagged.md:6", "Late Rule.md:3"))
    assert "Chatter.md" not in full

    freeze = world.vault / "Runbooks/Release Freeze Rule.md"
    before = freeze.stat()
    freeze.write_text(FREEZE.replace("Thursday", "Saturday"))
    touch(freeze, before.st_mtime_ns)
    same()
    assert "Release Freeze Rule.md:" not in server.memory_brief(2000)

    freeze.write_text(FREEZE.replace("Thursday", "Tuesday") + "Deploys need two approvals during the freeze.\n")
    touch(freeze, 1_700_000_200_000_000_000)
    (world.vault / "Decisions/Brand New.md").write_text("# Brand New\n\n## Decision\n\nBrand new notes join the brief.\n")
    touch(world.vault / "Decisions/Brand New.md", 1_700_000_300_000_000_000)
    (world.vault / "Tagged.md").unlink()
    same()
    assert "Tagged.md" not in server.memory_brief(2000)

    (world.vault / "Runbooks/Release Freeze Rule 2026.md").write_text(
        FREEZE.replace("# Release Freeze Rule", "# Release Freeze Rule 2026").replace("Thursday", "Monday"))
    freeze.write_text(FREEZE.replace("# Release", "---\nsuperseded_by: '[[Release Freeze Rule 2026]]'\n---\n# Release"))
    world.compile("public")
    server = open_server(world, mode)
    same()
    full = server.memory_brief(2000)
    assert "Monday at 16:00" in full and "Release Freeze Rule.md:" not in full and "Brand New.md:5" in full


def test_a_large_disk_vault_brief_reads_few_notes_and_stays_fast(tmp_path, monkeypatch):
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "index"))
    vault = tmp_path / "big-vault"
    for idx in range(2400):
        path = vault / f"Log {idx // 100:02d}" / f"Entry {idx:04d}.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"# Entry {idx}\n\nWe met about decision {idx} and the rules of the road.\n"
                        f"Nothing here is a rule, only a long chat about the week {idx}.\n")
        touch(path, 1_700_000_000_000_000_000 + idx * 1_000_000)
    for idx in range(200):
        path = vault / "Decisions" / f"D{idx:03d}.md"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"# D{idx}\n\n## Decision\n\nKeep rule {idx} in force now.\nRule {idx} has a second line.\n")
        touch(path, 1_700_000_000_000_000_000 + idx * 7_000_000)
    compile_bundle(tmp_path / "store", "notes", [parse_source(f"obsidian:{vault}")])
    server = Server(tmp_path / "store", local_unsigned=True)
    engine = server.engines["notes"]
    engine.refresh()
    index = engine.corpus._disk_index
    assert index is not None and index.n_notes == 2600

    counts = {"get_note": 0, "read_bytes": 0}

    def counted(name, original):
        def wrapper(*args, **kwargs):
            counts[name] += 1
            return original(*args, **kwargs)
        return wrapper

    monkeypatch.setattr(index, "get_note", counted("get_note", index.get_note))
    monkeypatch.setattr(disk_index, "read_bytes", counted("read_bytes", disk_index.read_bytes))
    monkeypatch.setattr(ingest, "read_bytes", counted("read_bytes", ingest.read_bytes))
    monkeypatch.setattr(verifier, "read_bytes", counted("read_bytes", verifier.read_bytes))
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "3600")
    text = server.memory_brief()
    assert counts["get_note"] <= 30 and counts["read_bytes"] <= 30, counts
    assert text.splitlines()[1].startswith("- big-vault/Decisions/D199.md:5")
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        assert server.memory_brief() == text
        timings.append(time.perf_counter() - started)
    assert min(timings) < 0.1, timings
    monkeypatch.delenv("COLDMEMORY_WALK_SECONDS")
    assert reference_brief(server) == text == server.memory_brief()


@pytest.mark.parametrize("mode", ["engine", "disk-index"])
def test_a_cited_file_deleted_while_the_brief_rereads_it_leaves_the_brief(world, mode, monkeypatch):
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(world.tmp / "index"))
    server = open_server(world, mode)
    assert "Release Freeze Rule.md:5" in server.memory_brief()
    engine, = server.engines.values()
    reread = engine._reread

    def delete_then_reread(keys):
        monkeypatch.setattr(engine, "_reread", reread)
        (world.vault / "Runbooks/Release Freeze Rule.md").unlink()
        return reread(keys)
    monkeypatch.setattr(engine, "_reread", delete_then_reread)
    text = server.memory_brief()
    assert "Release Freeze Rule.md:" not in text and text == reference_brief(server)


def test_a_brief_line_with_the_shortest_key_fits_its_exact_budget(tmp_path):
    vault = tmp_path / " "
    vault.mkdir()
    (vault / "x.md").write_text("# x\n\n## Rules\n\na b c d\n")
    compile_bundle(tmp_path / "store", "short", [parse_source(f"obsidian:{vault}")])
    server = Server(tmp_path / "store", local_unsigned=True)
    header = tokens(BRIEF_HEADER.format(scope=",".join(sorted(server.scopes))))
    briefs = [server.memory_brief(limit) for limit in range(header, header + 30)]
    assert briefs == [reference_brief(server, limit) for limit in range(header, header + 30)]
    assert any('x.md:5 "a b c d"' in text for text in briefs)


def test_an_edit_inside_the_walk_window_reaches_the_brief(tmp_path, monkeypatch):
    monkeypatch.setenv("COLDMEMORY_INDEX_CACHE", str(tmp_path / "index"))
    vault = tmp_path / "vault"
    vault.mkdir()
    for idx in range(30):
        (vault / f"Filler {idx}.md").write_text(f"# Filler {idx}\n\nNothing to see in note {idx} today.\n")
    note = vault / "Short.md"
    note.write_text("# Short\n\n## Rules\n\n" + " ".join(["word"] * 39) + " end.\n")
    compile_bundle(tmp_path / "store", "notes", [parse_source(f"obsidian:{vault}")])
    server = Server(tmp_path / "store", local_unsigned=True, backend="disk")
    server.engines["notes"].refresh()
    assert server.engines["notes"].corpus._disk_index is not None
    monkeypatch.setenv("COLDMEMORY_WALK_SECONDS", "3600")
    limit = tokens(BRIEF_HEADER.format(scope=",".join(sorted(server.scopes)))) + 30
    assert "Short.md" not in server.memory_brief(limit)
    before = note.stat()
    note.write_text("# Short\n\n## Rules\n\nKeep this one short.\n")
    touch(note, before.st_mtime_ns)
    text = server.memory_brief(limit)
    assert 'Short.md:5 "Keep this one short."' in text and text == reference_brief(server, limit)
