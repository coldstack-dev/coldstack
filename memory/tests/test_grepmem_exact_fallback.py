"""GrepMem exact literal and bounded regex search (`coldmemory grep`) and the exact-symbol fallback in recall."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import coldmemory
from coldmemory import cartridge_spec as spec
from coldmemory import grep_cmd, ingest
from coldmemory.grep_cmd import exact_literals
from coldmemory.mcp_server import Server

ROOT = Path(__file__).resolve().parents[1]
FILLER = " ".join(f"word{n}" for n in range(220))


def _vault(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    notes = {
        "socket.md": "# Retry policy\n\nThe client raises ERR_SOCKET_TIMEOUT when the upstream stalls for 30s.\n",
        "dirfd.md": f"# Storage internals\n\n{FILLER}\n\nWrites go through _open_parent_dirfd so a swapped folder "
                    "cannot redirect them.\n",
        "decoy.md": "# Open parent dirfd\n\nOpen the parent dirfd before the parent dirfd child; open parent dirfd.\n",
        "ci.md": "# CI gates\n\nThe release job runs adversarial ingest with --fail-on-poison set.\n",
        "hamlet.md": "# Hamlet\n\nThe play opens on the castle walls with guards and a ghost.\n\n"
                     "He asked: is it what it was.\n",
        "old.md": "---\nstatus: superseded\n---\n# Old retry\n\nLegacy code raised ERR_OLD_ONLY_CODE here.\n\nThey said: it was what it was.\n",
        "hexid.md": "# Build ids\n\nThe pinned build is deadbeef12 on all hosts, long words here and more words.\n",
        "queue.md": "# Message Queue\n\n## Decision\n\nProduction queue runs on NATS JetStream with 3 replicas.\n",
    }
    for name, text in notes.items():
        (vault / name).write_text(text, encoding="utf-8")
    return vault


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.delenv("COLD_ALLOWED_SCOPES", raising=False)
    path = tmp_path / "store"
    spec.compile_bundle(path, "notes", [ingest.Source("obsidian", "vault", str(_vault(tmp_path)))], "private")
    return path


def _engine(store):
    return next(iter(Server(str(store), ["private"], local_unsigned=True).engines.values()))


def test_exact_literals_find_code_tokens_and_ignore_plain_language():
    query = ('why does ERR_SOCKET_TIMEOUT fire in coldmemory/push.py, see _open_parent_dirfd, --fail-on-poison, '
             'std::vector, deadbeef12, 123e4567-e89b-12d3-a456-426614174000, ECONNREFUSED, SIGALRM, src/Makefile '
             'and "is it what it was"?')
    assert exact_literals(query) == [
        "is it what it was", "ERR_SOCKET_TIMEOUT", "coldmemory/push.py", "_open_parent_dirfd", "--fail-on-poison",
        "std::vector", "deadbeef12", "123e4567-e89b-12d3-a456-426614174000", "ECONNREFUSED", "SIGALRM",
        "src/Makefile"]
    for plain in ("Why did we build persistent Principals?", "How many replicas does the production queue run?",
                  "and/or the e.g. case", "What happened in 2024 at 10:30?", "decade facade", "-- dash",
                  "Is NATS on TCP/IP 24/7 for client/server I/O?"):
        assert exact_literals(plain) == []


def test_fallback_puts_the_exact_symbol_first_only_when_bm25_misses_it(store):
    engine = _engine(store)
    engine.refresh()
    hits, _ = engine.search("_open_parent_dirfd", 1)
    assert [h.key for h in hits] == ["vault/dirfd.md"] and hits[0].coverage == 1.0
    plain, _ = engine.search("open parent dirfd", 1)
    assert [h.key for h in plain] == ["vault/decoy.md"]
    nothing, _ = engine.search('"is it what it was"', 3)
    assert [h.key for h in nothing] == ["vault/hamlet.md"]
    assert engine.search('"it was what it was"', 3)[0] == []
    assert [h.key for h in engine.search("deadbeef12", 3)[0]] == ["vault/hexid.md"]
    assert engine.search("queue deadbeef12", 1)[0][0].key == "vault/queue.md"
    assert engine.search('queue "deadbeef12"', 1)[0][0].key == "vault/hexid.md"
    hamlet = engine.search('"is it what it was"', 1)[0][0]
    assert engine.corpus.notes[hamlet.key].lines[hamlet.section[0]] == "He asked: is it what it was."


def test_fallback_has_parity_on_the_in_memory_engine(store):
    from coldmemory.verifier import Engine

    bundle = _engine(store).bundle
    engine = Engine(bundle)
    engine.refresh()
    assert [h.key for h in engine.search("_open_parent_dirfd", 1)[0]] == ["vault/dirfd.md"]
    assert [h.key for h in engine.search('"is it what it was"', 3)[0]] == ["vault/hamlet.md"]


def test_recall_benefits_and_never_resurrects_a_removed_or_superseded_note(store, tmp_path):
    hamlet = coldmemory.recall('"is it what it was"', store=store)
    assert hamlet["matched"] and any("hamlet.md" in q["ref"] and "is it what it was" in q["quote"]
                                     for q in hamlet["quotes"])
    socket = coldmemory.recall("ERR_SOCKET_TIMEOUT", store=store)
    assert any("socket.md" in q["ref"] for q in socket["quotes"])
    assert not coldmemory.recall("ERR_OLD_ONLY_CODE", store=store)["quotes"]
    (tmp_path / "vault" / "hamlet.md").unlink()
    gone = coldmemory.recall('"is it what it was"', store=store)
    assert not any("hamlet.md" in q["ref"] for q in gone["quotes"])


def test_grep_store_reads_live_disk_and_skips_superseded(store, tmp_path):
    found = coldmemory.grep("ERR_SOCKET_TIMEOUT", store=store)
    assert found["matched"] and found["count"] == 1 and found["regex"] is False
    match = found["matches"][0]
    assert match["file"].endswith("vault/socket.md") and match["line"] == 3 and match["ref"].endswith(":3")
    assert match["is_current"] and match["state"] == "current" and "ERR_SOCKET_TIMEOUT" in match["text"]
    assert coldmemory.grep("ERR_OLD_ONLY_CODE", store=store)["count"] == 0
    old = coldmemory.grep("ERR_OLD_ONLY_CODE", store=store, include_superseded=True)
    assert old["count"] == 1 and old["matches"][0]["is_current"] is False
    assert coldmemory.grep("err_socket_timeout", store=store)["count"] == 0
    assert coldmemory.grep("err_socket_timeout", store=store, ignore_case=True)["count"] == 1
    ctx = coldmemory.grep("--fail-on-poison", store=store, context_lines=2)["matches"][0]
    assert ctx["context_before"] == ["# CI gates", ""] and ctx["context_after"] == []
    counted = coldmemory.grep(r"ERR_[A-Z_]+", store=store, regex=True, count_only=True)
    assert counted["count"] == 1 and counted["matches"] == []
    assert coldmemory.grep("dirfd", store=store, max_matches=1)["count"] > 1
    (tmp_path / "vault" / "socket.md").unlink()
    assert coldmemory.grep("ERR_SOCKET_TIMEOUT", store=store)["count"] == 0


def test_grep_scrubs_secrets_and_refuses_pathological_regex(store, tmp_path):
    token = "ghp_" + "aB01" * 9
    (tmp_path / "vault" / "creds.md").write_text(f"# Creds\n\nDeploy token GREPKEY {token}\n", encoding="utf-8")
    hit = coldmemory.grep("GREPKEY", store=store)
    assert hit["count"] == 1 and token not in json.dumps(hit)
    for bad in ("(a+)+", "(.*)*", "(x|y+){2,}", "a" * 257):
        with pytest.raises(ValueError):
            coldmemory.grep(bad, store=store, regex=True)
    for bad in ("(a|a)+", r"(a)\1", "(?=x)y", "(?<!x)y", "(?P<n>a)(?P=n)"):
        with pytest.raises(ValueError):
            coldmemory.grep(bad, store=store, regex=True)
    with pytest.raises(ValueError):
        coldmemory.grep("[unclosed", store=store, regex=True)
    with pytest.raises(ValueError):
        coldmemory.grep("x", store=store, max_matches=-1)


def test_grep_respects_the_signed_scope_wall(store):
    with pytest.raises(ValueError):
        coldmemory.grep("ERR_SOCKET_TIMEOUT", store=store, require_signed=True)
    with pytest.raises(ValueError):
        coldmemory.grep("ERR_SOCKET_TIMEOUT", store=store, scope="public", local_unsigned=True)


def test_grep_never_follows_a_symlinked_note(store, tmp_path):
    outside = tmp_path / "outside.md"
    outside.write_text("# Outside\n\nSYMLINK_ONLY_SECRET_MARK\n", encoding="utf-8")
    os.symlink(outside, tmp_path / "vault" / "link.md")
    assert coldmemory.grep("SYMLINK_ONLY_SECRET_MARK", store=store)["count"] == 0


def test_grep_scan_budget_marks_partial_results(store, monkeypatch):
    monkeypatch.setattr(grep_cmd, "SCAN_SECONDS", -1.0)
    assert coldmemory.grep("ERR_SOCKET_TIMEOUT", store=store)["truncated"] is True


def test_grep_cli_json_text_and_exit_codes(store):
    env = {k: v for k, v in os.environ.items() if k != "COLD_ALLOWED_SCOPES"}
    env |= {"PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}

    def cli(*args):
        return subprocess.run([sys.executable, "-B", "-m", "coldmemory", "grep", "--store", str(store), *args],
                              capture_output=True, text=True, env=env, timeout=60)

    as_json = cli("--json", "-E", "ERR_SOCKET_[A-Z]+")
    assert as_json.returncode == 0 and json.loads(as_json.stdout)["matches"][0]["line"] == 3
    text = cli("-C", "1", "--", "--fail-on-poison")
    assert text.returncode == 0 and "ci.md:3 [current]" in text.stdout and "ci.md-2- " in text.stdout
    assert cli("-c", "-i", "err_socket_timeout").stdout.strip() == "1"
    missing = cli("NOTHING_MATCHES_THIS")
    assert missing.returncode == 1 and missing.stdout.strip() == "no match"
    assert cli("-E", "(a+)+").returncode != 0


def test_grep_redacts_a_multiline_private_key_block_whole(store, tmp_path):
    rows = [f"keymaterial row {n}" for n in range(3)]
    block = "\n".join(["-----BEGIN " + "PRIVATE " + "KEY-----", *rows, "-----END " + "PRIVATE " + "KEY-----"])
    (tmp_path / "vault" / "keys.md").write_text(f"# Keys\n\nPEMMARK_LINE below\n{block}\nafter the block\n",
                                                encoding="utf-8")
    assert coldmemory.grep("keymaterial", store=store)["count"] == 0
    near = coldmemory.grep("PEMMARK_LINE", store=store, context_lines=6)["matches"][0]
    assert not any("keymaterial" in row for row in near["context_after"])
    assert coldmemory.grep("after the block", store=store)["matches"][0]["line"] == 9


def test_regex_skips_an_overlong_line_and_still_searches_later_notes(store, tmp_path):
    (tmp_path / "vault" / "aaa-long.md").write_text("# Long\n\n" + "a" * 4093 + "end" + " tail" * 20 + "\n",
                                                    encoding="utf-8")
    (tmp_path / "vault" / "zzz-after.md").write_text("# After\n\nThis line has the end\n", encoding="utf-8")
    found = coldmemory.grep("end$", store=store, regex=True)
    assert [m["file"].rsplit("/", 1)[-1] for m in found["matches"]] == ["zzz-after.md"]
    assert found["skipped_long_lines"] == 1 and found["truncated"] is True and found["timed_out"] is False
    assert coldmemory.grep("aend tail", store=store)["count"] == 1


def test_one_slow_regex_match_is_stopped_at_the_budget(store, tmp_path, monkeypatch):
    import signal
    import time

    (tmp_path / "vault" / "slow.md").write_text("# Slow\n\n" + "a" * 3000 + "\n", encoding="utf-8")
    monkeypatch.setattr(grep_cmd, "SCAN_SECONDS", 0.5)
    outer = signal.signal(signal.SIGALRM, lambda *_: None)
    signal.setitimer(signal.ITIMER_REAL, 60)
    try:
        started = time.monotonic()
        found = coldmemory.grep("a*a*a*a*b", store=store, regex=True)
        assert time.monotonic() - started < 5 and found["timed_out"] is True and found["truncated"] is True
        assert signal.getsignal(signal.SIGALRM) is not grep_cmd._out_of_time
        assert 50 < signal.getitimer(signal.ITIMER_REAL)[0] <= 60
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, outer)


def test_grep_keeps_line_numbers_after_a_multiline_netrc_password(store, tmp_path):
    quote = '"'
    text = ("# Netrc\n\nmachine example.invalid login me password " + quote + "first\nsecond" + quote
            + "\nNETRC_AFTER\n")
    (tmp_path / "vault" / "netrc.md").write_text(text, encoding="utf-8")
    assert coldmemory.grep("NETRC_AFTER", store=store)["matches"][0]["line"] == 5
    assert coldmemory.grep("second", store=store)["count"] == 0


def test_fallback_promotes_a_constant_and_matches_whole_identifiers(store, tmp_path):
    vault = tmp_path / "vault"
    (vault / "alarm.md").write_text("# Hook timer\n\nThe hook raises SIGALRM when it runs late.\n", encoding="utf-8")
    (vault / "backup.md").write_text("# Backup helpers\n\nopen parent dirfd backup: _open_parent_dirfd_backup copies "
                                     "the parent dirfd.\n", encoding="utf-8")
    engine = _engine(store)
    engine.refresh()
    hits, _ = engine.search("production queue replicas SIGALRM", 1)
    assert [h.key for h in hits] == ["vault/alarm.md"]
    hits, _ = engine.search("_open_parent_dirfd", 2)
    assert hits[0].key == "vault/dirfd.md"


def test_grep_budget_is_enforced_inside_a_note(store, tmp_path, monkeypatch):
    import time
    import types

    (tmp_path / "vault" / "budget.md").write_text("# Budget\n\n" + "BUDGETLINE\n" * 500, encoding="utf-8")
    ticks = iter(range(10**6))
    clock = types.SimpleNamespace(monotonic=lambda: next(ticks) * 0.01, perf_counter=time.perf_counter)
    monkeypatch.setattr(grep_cmd, "time", clock)
    found = coldmemory.grep("BUDGETLINE", store=store, count_only=True)
    assert found["truncated"] is True and 0 < found["count"] < 500


def test_grep_follows_the_scope_tiers_like_recall(tmp_path, monkeypatch):
    from coldmemory import scope_keys

    monkeypatch.delenv("COLD_ALLOWED_SCOPES", raising=False)
    store, notes = tmp_path / "tiers", {
        "alpha": "# Alpha\n\nSHARED_TIER_MARK lives in alpha.\n",
        "beta": "# Beta\n\nSHARED_TIER_MARK lives in beta.\n\nBETA_ONLY_MARK too.\n",
        "gamma": "# Gamma\n\nGAMMA_ONLY_MARK is explicit.\n",
    }
    (tmp_path / "keys").mkdir()
    trust = []
    for scope, text in notes.items():
        vault = tmp_path / f"{scope}-vault"
        vault.mkdir()
        (vault / f"{scope}.md").write_text(text, encoding="utf-8")
        keys = scope_keys.generate(tmp_path / "keys", scope)
        spec.compile_bundle(store, f"{scope}-notes", [ingest.Source("obsidian", vault.name, str(vault))], scope,
                            sign_key=keys / "sign.pem", policy={"mosaics": []})
        trust.append(f"{scope}={keys / 'trust.pem'}")
    stack = "alpha:rw,auto,beta:ro,fallback,gamma:ro,explicit"

    def files(pattern):
        return [m["file"].rsplit("/", 1)[-1] for m in coldmemory.grep(pattern, store=store, scope=stack,
                                                                      trust_key=trust)["matches"]]

    assert files("SHARED_TIER_MARK") == ["alpha.md"]
    assert files("BETA_ONLY_MARK") == ["beta.md"]
    assert files("GAMMA_ONLY_MARK") == []
