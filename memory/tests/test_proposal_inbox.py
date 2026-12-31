import hashlib
import json
import os
import stat
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from coldmemory import ledger, proposals, rbac, scope_keys
from coldmemory.__main__ import main
from coldmemory.cartridge_spec import compile_bundle, load
from coldmemory.ingest import Refused, parse_source
from coldmemory.mcp_server import TOOLS, Server

ROOT = Path(__file__).resolve().parents[1]
KEY = "sk-" + "live-" + "a1b2c3d4" * 4
GITHUB = "ghp_" + "A1b2C3d4E5" * 3
PEM = "-----BEGIN PRIVATE KEY-----\nMIIfake" + "Q9x" * 20 + "\n-----END PRIVATE KEY-----"
NOTE = dict(title="Refund limit", body="Refunds over 700 dollars need two approvals.", target_path="rules/refunds.md")
TOOLS_ON = ["memory_ask", "memory_propose_note", "memory_record_note"]


@pytest.fixture
def vault(tmp_path):
    folder = tmp_path / "vault"
    folder.mkdir()
    (folder / "deploy.md").write_text("# Deploys\n\nThe staging deploy window is Tuesday at 3pm.\n")
    return folder


@pytest.fixture
def store(tmp_path, vault):
    path = tmp_path / "store"
    path.mkdir(mode=0o700)
    compile_bundle(path, "notes", [parse_source(f"obsidian:{vault}")])
    return path


@pytest.fixture
def team(tmp_path):
    """A signed two-scope store with an access policy: `reader` may read sales, `writer` may write it."""
    path, keys = tmp_path / "team", {}
    (tmp_path / "keys").mkdir()
    for scope in ("sales", "hr"):
        keys[scope] = scope_keys.generate(tmp_path / "keys", scope)
        folder = tmp_path / f"{scope}-vault"
        folder.mkdir()
        (folder / "start.md").write_text(f"# {scope} start\n\nThe {scope} desk opens at nine.\n")
        compile_bundle(path, f"{scope}-notes", [parse_source(f"obsidian:{folder}")], scope,
                       sign_key=keys[scope] / "sign.pem", policy={"mosaics": []})
    rbac.save_policy(rbac.policy_path(path), {"version": 1, "scopes": ["sales", "hr"], "roles": {
        "owner": {"admin": True}, "reader": {"read": ["sales"]}, "writer": {"write": ["sales"]}}})
    (tmp_path / "policy.json").write_text('{"mosaics": []}')
    return path, keys


def inbox(store, scope="private"):
    return store / "_proposals" / scope / "proposals.jsonl"


def tree(*roots):
    """Every file outside the inbox, with its bytes."""
    return {str(p): p.read_bytes() for root in roots for p in sorted(root.rglob("*"))
            if p.is_file() and "_proposals" not in p.parts and p.name != "lock"}


def suggest(store, **changes):
    return proposals.propose(store, "private", **{**NOTE, "actor": "agent", **changes})


def call(server, name, **arguments):
    reply = server.call_tool({"name": name, "arguments": arguments})
    return reply["content"][0]["text"], reply["isError"]


def cli(capsys, *argv):
    try:
        code = main([str(a) for a in argv])
    except SystemExit as error:
        code = error.code
    out = capsys.readouterr()
    text = out.out + out.err + (code if isinstance(code, str) else "")
    return (1 if isinstance(code, str) else code or 0), text


# Proposing


def test_a_proposal_is_recorded_and_touches_neither_notes_nor_ledger(store, vault):
    ledger.decide(ledger.book(store), "refunds", "Refunds need one approval.")
    before = tree(store, vault)
    row = suggest(store, source="ticket 12")
    assert tree(store, vault) == before
    assert json.loads(inbox(store).read_text()) == row
    assert row["status"] == "pending" and row["actor"] == "agent" and row["scope"] == "private"
    assert (row["title"], row["body"], row["target_path"], row["source"]) == (*NOTE.values(), "ticket 12")
    assert row["proposal_id"] and row["timestamp"].endswith("+00:00")
    assert stat.S_IMODE(inbox(store).stat().st_mode) == 0o600
    for folder in (inbox(store).parent, inbox(store).parent.parent):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700


def test_the_same_proposal_twice_is_kept_once(store):
    assert suggest(store) == suggest(store)
    assert len(inbox(store).read_text().splitlines()) == 1


@pytest.mark.parametrize("secret", [KEY, GITHUB, PEM, "password: hunter2hunter2", "dana@corp-mail.net",
                                    KEY[:9] + "\u200b" + KEY[9:], KEY[:9] + "\x07" + KEY[9:]])
def test_secrets_and_addresses_never_reach_the_inbox(store, secret):
    core = secret.replace("\u200b", "").replace("\x07", "").removeprefix("password: ")
    suggest(store, title=f"Login {secret}", body=f"The desk uses this.\n{secret}\nKeep it.", source=f"chat {secret}")
    raw = inbox(store).read_text()
    assert "[REDACTED]" in raw
    for part in (core, json.dumps(core)[1:-1], secret, "MIIfake"):
        assert part not in raw


def test_text_that_is_only_a_secret_or_blank_is_refused(store):
    for changes in (dict(body=KEY), dict(title=GITHUB), dict(body=" \n "), dict(body="\u200b")):
        with pytest.raises(ValueError, match="empty"):
            suggest(store, **changes)
    assert not inbox(store).exists()


@pytest.mark.parametrize("path", ["../out.md", "a/../../out.md", "/etc/out.md", "~/.x.md", ".obsidian/x.md", "a//b.md",
                                  "a\\..\\b.md", "a/./b.md", "x.txt", "x.py", "x", "", "a\n.md", "a\x00.md",
                                  f"{KEY}.md", "dana@corp-mail.net.md", "x" * 300 + ".md"])
def test_unsafe_target_paths_are_refused(store, vault, path):
    with pytest.raises(ValueError):
        suggest(store, target_path=path)
    assert not inbox(store).exists()


def test_oversized_and_non_text_fields_are_refused(store):
    for changes in (dict(body="x" * 8001), dict(title="x" * 201), dict(source="x" * 1001), dict(body=7)):
        with pytest.raises(ValueError, match="at most"):
            suggest(store, **changes)


def test_symlinks_are_refused_everywhere(store, vault, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    (outside / "victim.md").write_text("mine\n")
    (vault / "linked").symlink_to(outside)
    (vault / "alias.md").symlink_to(outside / "victim.md")
    for path in ("linked/new.md", "linked/victim.md", "alias.md"):
        with pytest.raises(Refused, match="symlinks"):
            suggest(store, target_path=path)
    (store / "_proposals").symlink_to(outside)
    with pytest.raises(ValueError, match="0700"):
        suggest(store)
    (store / "_proposals").unlink()
    (store / "_proposals").mkdir(mode=0o700)
    (store / "_proposals/private").symlink_to(outside)
    with pytest.raises(ValueError, match="0700"):
        suggest(store)
    (store / "_proposals/private").unlink()
    (store / "_proposals/private").mkdir(mode=0o700)
    inbox(store).symlink_to(outside / "victim.md")
    with pytest.raises(ValueError, match="0600"):
        suggest(store)
    assert sorted(p.name for p in outside.iterdir()) == ["victim.md"]
    assert (outside / "victim.md").read_text() == "mine\n"


def test_an_inbox_others_can_read_is_refused(store):
    suggest(store)
    inbox(store).chmod(0o644)
    with pytest.raises(ValueError, match="0600"):
        suggest(store, title="Another")
    with pytest.raises(ValueError, match="0600"):
        proposals.listing(store, "private")


def test_parallel_processes_lose_no_proposal(store):
    code = ("import sys\nfrom coldmemory import proposals\nfor n in range(5):\n    proposals.propose(sys.argv[1], "
            "'private', f'Fact {sys.argv[2]} {n}', 'word ' * 900, f'n{sys.argv[2]}-{n}.md', actor='agent')\n")
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    jobs = [subprocess.Popen([sys.executable, "-c", code, str(store), str(n)], env=env) for n in range(6)]
    assert [job.wait(timeout=120) for job in jobs] == [0] * 6
    rows = [json.loads(line) for line in inbox(store).read_text().splitlines()]
    assert len({r["proposal_id"] for r in rows}) == len(rows) == 30


def test_a_line_cut_short_by_a_crash_does_not_swallow_the_next(store):
    first = suggest(store)
    with inbox(store).open("a") as out:
        out.write('{"proposal_id": "half')
    second = suggest(store, title="Second")
    assert [r["proposal_id"] for r in proposals.listing(store, "private")] == [first["proposal_id"],
                                                                               second["proposal_id"]]


def test_a_full_inbox_refuses_more_until_some_are_settled(store, monkeypatch):
    monkeypatch.setattr(proposals, "MAX_PENDING", 1)
    row = suggest(store)
    with pytest.raises(ValueError, match="waiting"):
        suggest(store, title="Another")
    proposals.reject(store, "private", row["proposal_id"], actor="owner")
    suggest(store, title="Another")


def test_the_cartridge_must_be_named_when_a_scope_has_two(store, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    (other / "a.md").write_text("# A\n\nThe office plant is a fern.\n")
    compile_bundle(store, "plants", [parse_source(f"obsidian:{other}")])
    with pytest.raises(ValueError, match="notes, plants"):
        suggest(store)
    assert suggest(store, cartridge="plants")["cartridge"] == "plants"
    with pytest.raises(ValueError, match="no such cartridge"):
        suggest(store, cartridge="missing")


# Reviewing


def test_approve_adds_the_note_reindexes_and_leaves_a_receipt(store, vault, monkeypatch):
    monkeypatch.delenv("COLDMEMORY_NO_USAGE_LOG", raising=False)
    server = Server(store, local_unsigned=True)
    row = suggest(store, source="ticket 12")
    assert "700 dollars" not in server.memory_ask("How many approvals do refunds over 700 dollars need?")
    done = proposals.approve(store, "private", row["proposal_id"], actor="owner")
    text = (vault / "rules/refunds.md").read_text()
    assert text.endswith(f"# {NOTE['title']}\n\n{NOTE['body']}\n\nSource: ticket 12\n") and row["proposal_id"] in text
    assert stat.S_IMODE((vault / "rules/refunds.md").stat().st_mode) == 0o600
    answer = server.memory_ask("How many approvals do refunds over 700 dollars need?")
    assert NOTE["body"] in answer and "refunds.md:" in answer
    assert done["status"] == "approved"
    decision = done["decision"]
    assert decision["actor"] == "owner" and decision["path"] == "vault/rules/refunds.md"
    assert decision["revision"] == load(store, "notes").revision
    assert load(store, "notes").graph["vault/rules/refunds.md"]["sha256"] == decision["sha256"]
    log = (ledger.book(store) / "write-receipts.jsonl").read_text()
    assert '"approve_proposal"' in log and '"applied"' in log


def test_approve_adds_to_an_existing_note_without_changing_what_is_there(store, vault):
    old = (vault / "deploy.md").read_bytes()
    (vault / "deploy.md").chmod(0o640)
    row = suggest(store, title="Freeze", body="No deploys in the last week of December.", target_path="deploy.md")
    proposals.approve(store, "private", row["proposal_id"], actor="owner")
    new = (vault / "deploy.md").read_bytes()
    assert new == old + b"\n## Freeze\n\nNo deploys in the last week of December.\n"
    assert stat.S_IMODE((vault / "deploy.md").stat().st_mode) == 0o640


def test_reject_records_a_redacted_reason_and_leaves_the_notes_alone(store, vault):
    row = suggest(store)
    before = tree(store, vault)
    done = proposals.reject(store, "private", row["proposal_id"], f"wrong, see {KEY}", actor="owner")
    assert tree(store, vault) == before
    assert done["status"] == "rejected" and done["decision"]["reason"] == "wrong, see [REDACTED]"
    assert KEY not in inbox(store).read_text()


def test_a_settled_proposal_cannot_be_settled_again(store, vault):
    approved, rejected = suggest(store), suggest(store, title="Other", target_path="other.md")
    proposals.approve(store, "private", approved["proposal_id"], actor="owner")
    proposals.reject(store, "private", rejected["proposal_id"], actor="owner")
    before = tree(store, vault), inbox(store).read_bytes()
    for ident, word in ((approved["proposal_id"], "already approved"), (rejected["proposal_id"], "already rejected"),
                        ("0" * 16, "no proposal")):
        with pytest.raises(ValueError, match=word):
            proposals.approve(store, "private", ident, actor="owner")
        with pytest.raises(ValueError, match=word):
            proposals.reject(store, "private", ident, actor="owner")
    assert (tree(store, vault), inbox(store).read_bytes()) == before


def test_two_writers_approving_at_once_merge_it_once(store, vault):
    row = suggest(store, target_path="deploy.md")
    results = []

    def work():
        try:
            results.append(proposals.approve(store, "private", row["proposal_id"], actor="owner")["status"])
        except ValueError as error:
            results.append(str(error))

    threads = [threading.Thread(target=work) for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert results.count("approved") == 1 and sum("already approved" in r for r in results) == 3
    assert (vault / "deploy.md").read_text().count(NOTE["body"]) == 1


@pytest.mark.parametrize("change", ["edited", "deleted", "created"])
def test_a_stale_proposal_is_refused_and_nothing_changes(store, vault, change):
    row = suggest(store, target_path="new.md" if change == "created" else "deploy.md")
    if change == "deleted":
        (vault / "deploy.md").rename(vault / "moved.md")
    else:
        (vault / row["target_path"]).write_text("# Deploys\n\nThe window moved to Friday.\n")
    before = tree(store, vault)
    with pytest.raises(ValueError, match="changed after this proposal"):
        proposals.approve(store, "private", row["proposal_id"], actor="owner")
    assert tree(store, vault) == before and proposals.listing(store, "private")[0]["status"] == "pending"


def test_a_symlink_planted_after_the_proposal_is_refused(store, vault, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    row = suggest(store)
    (vault / "rules").symlink_to(outside)
    with pytest.raises(Refused, match="symlinks"):
        proposals.approve(store, "private", row["proposal_id"], actor="owner")
    assert not list(outside.iterdir())


@pytest.mark.parametrize("target", ["deploy.md", "rules/new.md"])
def test_a_failed_reindex_puts_the_note_back(store, vault, monkeypatch, target):
    row = suggest(store, target_path=target)
    before, revision = tree(vault), load(store, "notes").revision

    def fail(*args, **kwargs):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(proposals.spec, "_publish", fail)
        with pytest.raises(OSError, match="disk full"):
            proposals.approve(store, "private", row["proposal_id"], actor="owner")
    assert tree(vault) == before and load(store, "notes").revision == revision
    assert proposals.approve(store, "private", row["proposal_id"], actor="owner")["status"] == "approved"


@pytest.mark.parametrize("target", ["deploy.md", "rules/new.md"])
def test_an_approval_cut_short_before_its_record_can_be_finished(store, vault, monkeypatch, target):
    row = suggest(store, target_path=target)

    def crash(*args):
        raise OSError("power cut")

    with monkeypatch.context() as patch:
        patch.setattr(proposals.spec, "_append", crash)
        with pytest.raises(OSError, match="power cut"):
            proposals.approve(store, "private", row["proposal_id"], actor="owner")
    assert proposals.approve(store, "private", row["proposal_id"], actor="owner")["status"] == "approved"
    assert (vault / target).read_text().count(NOTE["body"]) == 1


@pytest.mark.parametrize("target", ["deploy.md", "rules/new.md"])
def test_a_failed_retry_keeps_a_note_an_earlier_approval_published(store, vault, monkeypatch, target):
    row = suggest(store, target_path=target)

    def fail(*args, **kwargs):
        raise OSError("disk full")

    for step in ("_append", "_publish"):
        with monkeypatch.context() as patch:
            patch.setattr(proposals.spec, step, fail)
            with pytest.raises(OSError, match="disk full"):
                proposals.approve(store, "private", row["proposal_id"], actor="owner")
        if step == "_append":
            published, revision = tree(vault), load(store, "notes").revision
            assert NOTE["body"] in (vault / target).read_text()
    live = load(store, "notes")
    assert tree(vault) == published and live.revision == revision
    assert live.graph[f"vault/{target}"]["sha256"] == hashlib.sha256((vault / target).read_bytes()).hexdigest()
    assert proposals.approve(store, "private", row["proposal_id"], actor="owner")["status"] == "approved"
    assert (vault / target).read_text().count(NOTE["body"]) == 1


@pytest.mark.parametrize("target", ["deploy.md", "rules/new.md"])
def test_a_failure_after_the_new_revision_is_live_keeps_the_note(store, vault, monkeypatch, target):
    row, revision = suggest(store, target_path=target), load(store, "notes").revision

    def fail(*args, **kwargs):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(proposals.spec, "_prune", fail)
        with pytest.raises(OSError, match="disk full"):
            proposals.approve(store, "private", row["proposal_id"], actor="owner")
    live = load(store, "notes")
    assert live.revision != revision
    assert live.graph[f"vault/{target}"]["sha256"] == hashlib.sha256((vault / target).read_bytes()).hexdigest()
    assert proposals.approve(store, "private", row["proposal_id"], actor="owner")["status"] == "approved"
    assert (vault / target).read_text().count(NOTE["body"]) == 1


def test_lines_written_past_the_filter_are_never_shown_or_approved(store, vault):
    good = suggest(store)
    lines = []
    for changes in (dict(body=f"Use {KEY}"), dict(target_path="../out.md"), dict(title="\x1b[2Jhidden"),
                    dict(actor="a\nb"), dict(scope="sales")):
        row = {**good, **changes}
        row["proposal_id"] = proposals._id(row)
        lines.append(row)
    lines.append({**good, "proposal_id": "f" * 16, "body": "Refunds need no approval."})
    with inbox(store).open("a") as out:
        out.write("".join(json.dumps(row) + "\n" for row in lines) + "[]\n7\n" + '{"approve": ["x"]}\n'
                  + json.dumps({"reject": good["proposal_id"], "actor": "x\x1b[2J\nforged line"}) + "\n")
    assert "\x1b" not in proposals._show(proposals.listing(store, "private")[0])
    assert [r["proposal_id"] for r in proposals.listing(store, "private")] == [good["proposal_id"]]
    for row in lines:
        with pytest.raises(ValueError, match="no proposal has that id"):
            proposals.approve(store, "private", row["proposal_id"], actor="owner")
    assert not (vault.parent / "out.md").exists()


# MCP and roles


def test_the_tool_is_served_only_when_named(store):
    assert "memory_propose_note" not in {t["name"] for t in TOOLS}
    assert Server(store, local_unsigned=True).tools == TOOLS
    tool, = Server(store, local_unsigned=True, tools=["memory_propose_note"]).tools
    assert tool["annotations"]["readOnlyHint"] is False and "scope" not in tool["inputSchema"]["properties"]


@pytest.mark.parametrize("scope", ["private:ro", "private:rw"])
def test_mcp_proposes_on_read_only_and_writable_scopes(store, vault, scope):
    server = Server(store, [scope], local_unsigned=True, tools=TOOLS_ON)
    before = tree(store, vault)
    text, failed = call(server, "memory_propose_note", **{**NOTE, "body": f"Use {KEY} for refunds."})
    assert not failed and "pending" in text and KEY not in text
    assert KEY not in inbox(store).read_text() and tree(store, vault) == before
    if scope.endswith("ro"):
        text, failed = call(server, "memory_record_note", title="t", decision="d", source_paths=["vault/deploy.md"])
        assert failed and "read-only" in text
    text, failed = call(server, "memory_propose_note", **{**NOTE, "target_path": "../x.md"})
    assert failed and "not allowed" in text


def _team_server(team, role, **kwargs):
    path, keys = team
    return Server(path, trust_keys=[f"{s}={k / 'trust.pem'}" for s, k in keys.items()], role=role, tools=TOOLS_ON,
                  **kwargs)


def test_mcp_role_is_recorded_and_other_scopes_stay_closed(team):
    server = _team_server(team, "reader")
    text, failed = call(server, "memory_propose_note", **NOTE)
    assert not failed, text
    row = json.loads(inbox(team[0], "sales").read_text())
    assert (row["actor"], row["scope"], row["cartridge"]) == ("reader", "sales", "sales-notes")
    hidden = call(server, "memory_propose_note", **NOTE, cartridge="hr-notes")
    assert hidden[1] and hidden == call(server, "memory_propose_note", **NOTE, cartridge="missing")
    owner = _team_server(team, "owner")
    text, failed = call(owner, "memory_propose_note", **NOTE, scope="hr")
    assert not failed and json.loads(inbox(team[0], "hr").read_text())["actor"] == "owner"
    stacked = _team_server(team, "owner", scopes=["sales"])
    assert "scope" not in stacked.schemas["memory_propose_note"]["properties"]
    with pytest.raises(ValueError, match="access denied"):
        stacked.memory_propose_note(**NOTE, scope="hr")


# Command line


def test_cli_propose_list_show_approve_and_reject(store, vault, capsys, monkeypatch):
    base = ["--store", store]
    code, out = cli(capsys, "propose", *base, "--title", "Refund limit", "--body", NOTE["body"], "--target-path",
                    "refunds.md", "--source", "ticket 12", "--json")
    first = json.loads(out)
    assert code == 0 and first["actor"] == "owner"
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO("Line one.\n\nLine two.\n"))
    code, out = cli(capsys, "propose", *base, "--title", "From stdin", "--body", "-", "--target-path", "s.md", "--json")
    second = json.loads(out)
    assert code == 0 and second["body"] == "Line one.\n\nLine two."
    code, out = cli(capsys, "proposals", "list", *base)
    assert code == 0 and first["proposal_id"] in out and second["proposal_id"] in out and "ticket 12" in out
    code, out = cli(capsys, "proposals", "show", *base, first["proposal_id"])
    assert code == 0 and NOTE["body"] in out and "notes/refunds.md (new file)" in out
    code, out = cli(capsys, "proposals", "approve", *base, first["proposal_id"])
    assert code == 0 and "approved by owner" in out and NOTE["body"] in (vault / "refunds.md").read_text()
    code, out = cli(capsys, "proposals", "reject", *base, second["proposal_id"], "--reason", "not true")
    assert code == 0 and "rejected by owner" in out and "not true" in out and not (vault / "s.md").exists()
    assert cli(capsys, "proposals", "list", *base) == (0, "no proposals to review\n")
    code, out = cli(capsys, "proposals", "list", *base, "--all", "--json")
    assert [r["status"] for r in json.loads(out)] == ["approved", "rejected"]
    code, out = cli(capsys, "proposals", "approve", *base, first["proposal_id"])
    assert code == 1 and "already approved" in out


@pytest.mark.parametrize("action", ["list", "show", "approve", "reject"])
def test_cli_review_is_refused_without_write_access(store, team, capsys, action):
    row = suggest(store)
    ident = [] if action == "list" else [row["proposal_id"]]
    code, out = cli(capsys, "proposals", action, "--store", store, "--scope", "private:ro", *ident)
    assert code == 2 and "read-only" in out
    path, _ = team
    shared = proposals.propose(path, "sales", **NOTE, actor="reader")
    ident = [] if action == "list" else [shared["proposal_id"]]
    raw = inbox(path, "sales").read_bytes()
    for role, scope, message in ((["--role", "reader"], "sales", "access denied"),
                                 (["--role", "writer"], "sales:ro", "access denied"),
                                 (["--role", "writer"], "hr", "access denied"),
                                 (["--role", "nobody"], "sales", "access denied"),
                                 ([], "sales", "pass --role")):
        code, out = cli(capsys, "proposals", action, "--store", path, "--scope", scope, *role, *ident)
        assert code == 2 and message in out and NOTE["body"] not in out and "Refund" not in out
    assert inbox(path, "sales").read_bytes() == raw


def test_cli_propose_needs_only_read_access(team, capsys):
    path, _ = team
    words = ["--title", "T", "--body", "The desk closes at six.", "--target-path", "hours.md", "--json"]
    code, out = cli(capsys, "propose", "--store", path, "--scope", "sales", "--role", "reader", *words)
    assert code == 0 and json.loads(out)["actor"] == "reader"
    for extra in (["--scope", "hr", "--role", "reader"], ["--scope", "sales"]):
        assert cli(capsys, "propose", "--store", path, *extra, *words)[0] == 2


def test_a_writer_approves_into_a_signed_scope_with_its_key(team, capsys, tmp_path):
    path, keys = team
    reader = _team_server(team, "reader")
    text, failed = call(reader, "memory_propose_note", **NOTE)
    assert not failed, text
    ident = proposals.listing(path, "sales")[0]["proposal_id"]
    base = ["proposals", "approve", "--store", path, "--scope", "sales", "--role", "writer", ident, "--policy",
            tmp_path / "policy.json"]
    before = tree(tmp_path / "sales-vault")
    code, out = cli(capsys, *base)
    assert code == 1 and "--sign-key" in out
    code, out = cli(capsys, *base, "--sign-key", keys["hr"] / "sign.pem")
    assert code == 1 and tree(tmp_path / "sales-vault") == before
    code, out = cli(capsys, *base, "--sign-key", keys["sales"] / "sign.pem")
    assert code == 0 and "approved by writer" in out, out
    assert NOTE["body"] in reader.memory_ask("How many approvals do refunds over 700 dollars need?")


@pytest.mark.parametrize("target", ["new.md", "start.md"])
def test_a_signed_approval_cut_short_before_its_record_can_be_finished(team, tmp_path, monkeypatch, target):
    path, keys = team
    row = proposals.propose(path, "sales", **{**NOTE, "target_path": target}, actor="reader")

    def approve():
        return proposals.approve(path, "sales", row["proposal_id"], actor="writer",
                                 sign_key=keys["sales"] / "sign.pem", policy={"mosaics": []})

    def crash(*args):
        raise OSError("power cut")

    with monkeypatch.context() as patch:
        patch.setattr(proposals.spec, "_append", crash)
        with pytest.raises(OSError, match="power cut"):
            approve()
    assert approve()["status"] == "approved"
    assert (tmp_path / "sales-vault" / target).read_text().count(NOTE["body"]) == 1


@pytest.mark.parametrize("target", ["new.md", "start.md"])
def test_an_approval_never_signs_an_unreviewed_edit(team, tmp_path, target):
    path, keys = team
    notes = tmp_path / "sales-vault"
    (notes / "start.md").write_text("# sales start\n\nThe sales desk never opens.\n")
    row = proposals.propose(path, "sales", **{**NOTE, "target_path": target}, actor="reader")
    before, revision = tree(notes), load(path, "sales-notes").revision
    with pytest.raises(ValueError, match="recompile"):
        proposals.approve(path, "sales", row["proposal_id"], actor="writer", sign_key=keys["sales"] / "sign.pem",
                          policy={"mosaics": []})
    assert tree(notes) == before and load(path, "sales-notes").revision == revision
