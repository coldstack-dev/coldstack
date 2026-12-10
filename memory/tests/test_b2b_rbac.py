import json
import os
import shutil
import sqlite3
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from coldmemory import card_router, cold_archive, grep_cmd, ledger, live_cards, rbac, recall_cmd, scope_keys
from coldmemory.cartridge_spec import compile_bundle
from coldmemory.event_log import EventStore, scan_reality_paths
from coldmemory.hub_server import HubServer, parse_events
from coldmemory.ingest import parse_source
from coldmemory.mcp_server import Server
from coldmemory.rbac import AccessDeniedError, PolicyError

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)
SCOPES = ["shared", "pricing", "sales", "scheduling", "hr", "payroll", "client-a", "client-b"]
TOPIC = {"shared": "lobby", "pricing": "discount", "sales": "pipeline", "scheduling": "calendar",
         "hr": "onboarding", "payroll": "paycheck", "client-a": "aurora", "client-b": "borealis"}
POLICY = {
    "version": 1,
    "scopes": SCOPES,
    "roles": {
        "owner": {"admin": True},
        "admin": {"admin": True},
        "sales": {"read": ["shared", "pricing", "sales"], "write": ["sales"], "deny": []},
        "front-desk": {"read": ["shared", "scheduling"], "write": ["scheduling"], "deny": ["payroll", "hr"]},
        "agency-client-a": {"read": ["shared", "client-a"], "write": ["client-a"]},
        "agency-client-b": {"read": ["shared", "client-b"], "write": ["client-b"]},
    },
}
READS = {"owner": set(SCOPES), "admin": set(SCOPES), "sales": {"shared", "pricing", "sales"},
         "front-desk": {"shared", "scheduling"}, "agency-client-a": {"shared", "client-a"},
         "agency-client-b": {"shared", "client-b"}}
WRITES = {"owner": set(SCOPES), "admin": set(SCOPES), "sales": {"sales"}, "front-desk": {"scheduling"},
          "agency-client-a": {"client-a"}, "agency-client-b": {"client-b"}}
TOKENS = {role: f"{role}-token-" + "x" * 24 for role in READS}


def canary(kind, scope):
    return f"{kind}{scope.replace('-', '').upper()}7Q"


@pytest.fixture(scope="module")
def company(tmp_path_factory):
    root = tmp_path_factory.mktemp("company")
    (root / "keys").mkdir()
    store = root / "store"
    keys = {}
    for scope in SCOPES:
        keys[scope] = scope_keys.generate(root / "keys", scope)
        vault = root / f"{scope}-vault"
        vault.mkdir()
        topic = TOPIC[scope]
        (vault / f"{topic.title()} Rules.md").write_text(
            f"# {topic.title()} Rules\n\nThe {topic} rule keeps {canary('NOTE', scope)} for the team.\n")
        compile_bundle(store, f"{scope}-notes", [parse_source(f"obsidian:{vault}")], scope,
                       sign_key=keys[scope] / "sign.pem", policy={"mosaics": []})
        ledger.decide(ledger.book(store, scope), f"{topic}-policy",
                      f"The {topic} policy is {canary('LEDGER', scope)} for now.")
    rbac.save_policy(store / rbac.POLICY, POLICY)
    trust = [f"{scope}={keys[scope] / 'trust.pem'}" for scope in SCOPES]
    return type("Company", (), dict(root=root, store=store, keys=keys, trust=trust))


def leaked(text, kinds=("NOTE", "LEDGER")):
    return {scope for scope in SCOPES for kind in kinds if canary(kind, scope) in text}


def run_cli(*args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["PYTHONPATH"] = str(ROOT)
    return subprocess.run([sys.executable, "-m", "coldmemory", *args], capture_output=True, text=True, env=env,
                          timeout=120)


# Policy engine


def test_policy_evaluation_matches_the_documented_formula():
    policy = rbac.validate(POLICY)
    for role in READS:
        read, write = rbac.allowed(policy, role)
        assert read == READS[role] and write == WRITES[role]
        for scope in SCOPES:
            assert rbac.can_access(policy, role, scope, "read") is (scope in READS[role])
            assert rbac.can_access(policy, role, scope, "write") is (scope in WRITES[role])
    specs = rbac.resolve_role_scopes(policy, "sales")
    assert [(s.name, s.writable) for s in specs] == [("shared", False), ("pricing", False), ("sales", True)]
    assert [s.name for s in rbac.resolve_role_scopes(policy, "sales", access="write")] == ["sales"]
    assert [s.name for s in rbac.resolve_role_scopes(policy, "sales", ["pricing"])] == ["pricing"]


def test_deny_overrides_read_write_and_admin():
    policy = rbac.validate({"version": 1, "scopes": ["shared", "payroll"], "roles": {
        "boss": {"admin": True, "deny": ["payroll"]},
        "clerk": {"read": ["shared", "payroll"], "write": ["payroll"], "deny": ["payroll"]}}})
    for role in ("boss", "clerk"):
        for access in ("read", "write"):
            assert not rbac.can_access(policy, role, "payroll", access)
        with pytest.raises(AccessDeniedError):
            rbac.resolve_role_scopes(policy, role, ["payroll"])
    assert rbac.can_access(policy, "boss", "shared", "write")
    assert not rbac.can_access(policy, "clerk", "shared", "write")


@pytest.mark.parametrize("requested", [["hr"], ["shared", "hr"], ["../payroll"], ["PAYROLL"], ["payroll/"],
                                       ["sales:rw"], ["nope"], [""], []])
def test_any_unauthorized_requested_scope_denies_the_whole_request(requested):
    policy = rbac.validate(POLICY)
    with pytest.raises(AccessDeniedError) as error:
        rbac.resolve_role_scopes(policy, "sales", requested)
    assert str(error.value) == "access denied"
    with pytest.raises(AccessDeniedError):
        rbac.resolve_role_scopes(policy, "sales", ["shared", "pricing"], access="write")


def test_unknown_role_and_case_spoofing_fail_closed():
    policy = rbac.validate(POLICY)
    for role in ("intern", "SALES", "Sales", "../sales", "", None):
        with pytest.raises(AccessDeniedError):
            rbac.resolve_role_scopes(policy, role)
        assert not rbac.can_access(policy, role, "shared")
    assert not rbac.can_access(policy, "owner", "PAYROLL")


@pytest.mark.parametrize("bad", [
    {"version": 2, "scopes": ["a"], "roles": {"r": {"read": ["a"]}}},
    {"version": 1, "scopes": ["a"], "roles": {"r": {"read": ["a"]}}, "extra": 1},
    {"version": 1, "scopes": ["a", "a"], "roles": {"r": {"read": ["a"]}}},
    {"version": 1, "scopes": ["A"], "roles": {"r": {"read": ["A"]}}},
    {"version": 1, "scopes": ["../a"], "roles": {"r": {"read": ["../a"]}}},
    {"version": 1, "scopes": ["a/b"], "roles": {"r": {}}},
    {"version": 1, "scopes": ["a:b"], "roles": {"r": {}}},
    {"version": 1, "scopes": ["a"], "roles": {"r": {"read": ["b"]}}},
    {"version": 1, "scopes": ["a"], "roles": {"r": {"read": ["a"], "grant": ["a"]}}},
    {"version": 1, "scopes": ["a"], "roles": {"r": {"admin": False}}},
    {"version": 1, "scopes": ["a"], "roles": {"r": {"admin": True, "read": ["a"]}}},
    {"version": 1, "scopes": ["a"], "roles": {"r": {"read": "a"}}},
    {"version": 1, "scopes": ["a"], "roles": {"r": {"read": ["a", "a"]}}},
    {"version": 1, "scopes": ["a"], "roles": {"R": {"read": ["a"]}}},
    {"version": 1, "scopes": ["a"], "roles": {"r": {}}},
    {"version": 1, "scopes": [], "roles": {"r": {"read": []}}},
    [],
])
def test_malformed_or_ambiguous_policies_are_rejected(bad):
    with pytest.raises(PolicyError):
        rbac.validate(bad)


def test_policy_file_loading_fails_closed(tmp_path):
    good = tmp_path / "good.json"
    rbac.save_policy(good, POLICY)
    assert good.stat().st_mode & 0o777 == 0o600
    assert rbac.load_policy(good)["scopes"] == SCOPES
    with pytest.raises(AccessDeniedError):
        rbac.load_policy(tmp_path / "missing.json")
    link = tmp_path / "link.json"
    link.symlink_to(good)
    with pytest.raises(PolicyError):
        rbac.load_policy(link)
    with pytest.raises(PolicyError):
        rbac.load_policy(tmp_path / "sub" / ".." / "good.json")
    with pytest.raises(PolicyError):
        rbac.load_policy(tmp_path)
    for text in ("{not json", '{"version": 1, "version": 1, "scopes": ["a"], "roles": {"r": {"read": ["a"]}}}'):
        broken = tmp_path / "broken.json"
        broken.write_text(text)
        with pytest.raises(PolicyError):
            rbac.load_policy(broken)
    with pytest.raises(PolicyError):
        rbac.save_policy(link, POLICY)
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "linked").symlink_to(real)
    with pytest.raises(PolicyError):
        rbac.save_policy(tmp_path / "linked" / "rbac.json", POLICY)
    assert not (real / "rbac.json").exists()


def test_policy_files_behind_a_symlinked_folder_are_refused(tmp_path):
    real = tmp_path / "real"
    (real / "deep").mkdir(parents=True)
    rbac.save_policy(real / "rbac.json", POLICY)
    rbac.save_policy(real / "deep" / "rbac.json", POLICY)
    (tmp_path / "linked").symlink_to(real)
    for path in (tmp_path / "linked" / "rbac.json", tmp_path / "linked" / "deep" / "rbac.json"):
        with pytest.raises(PolicyError):
            rbac.load_policy(path)
        before = (real / path.relative_to(tmp_path / "linked")).read_bytes()
        with pytest.raises(PolicyError):
            rbac.save_policy(path, dict(POLICY, scopes=SCOPES + ["evil"]))
        assert (real / path.relative_to(tmp_path / "linked")).read_bytes() == before
    with pytest.raises(PolicyError):
        rbac.save_policy(tmp_path / "linked" / "new" / "rbac.json", POLICY)
    assert not (real / "new").exists()
    assert sorted(p.name for p in real.iterdir()) == ["deep", "rbac.json"]
    nested = tmp_path / "fresh" / "a" / "rbac.json"
    rbac.save_policy(nested, POLICY)
    assert rbac.load_policy(nested)["scopes"] == SCOPES and nested.parent.stat().st_mode & 0o777 == 0o700


def test_role_facing_errors_all_say_exactly_access_denied(company, tmp_path):
    missing = tmp_path / "missing.json"
    cases = [dict(role="intern"), dict(role="sales", rbac_policy=missing), dict(role="sales", scopes=["payroll"])]
    for kwargs in cases:
        scopes = kwargs.pop("scopes", None)
        with pytest.raises(AccessDeniedError) as error:
            Server(company.store, scopes, trust_keys=company.trust, **kwargs)
        assert str(error.value) == "access denied"
        with pytest.raises(AccessDeniedError) as error:
            recall_cmd.recall("lobby rule", store=company.store, trust_key=company.trust, scope=scopes and scopes[0],
                              **kwargs)
        assert str(error.value) == "access denied"
        with pytest.raises(AccessDeniedError) as error:
            recall_cmd.decide("k", "nope", store=company.store, scope=(scopes or ["sales"])[0], **kwargs)
        assert str(error.value) == "access denied"
    for kwargs in (dict(role="intern"), dict(role="sales", rbac_policy=missing)):
        with pytest.raises(AccessDeniedError) as error:
            grep_cmd.grep_store("NOTE", store=company.store, trust_key=company.trust, **kwargs)
        assert str(error.value) == "access denied"
    with pytest.raises(PolicyError) as error:
        rbac.load_policy(missing)
    assert str(missing) in str(error.value)


def test_deeply_nested_policy_json_fails_closed(company, tmp_path):
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 200000 + "]" * 200000)
    with pytest.raises(PolicyError):
        rbac.load_policy(deep)
    with pytest.raises(AccessDeniedError) as error:
        recall_cmd.recall("lobby rule", store=company.store, trust_key=company.trust, role="sales", rbac_policy=deep)
    assert str(error.value) == "access denied"
    reply = run_cli("rbac", "check", "--store", str(company.store), "--rbac", str(deep), "--role", "sales",
                    "--scope", "sales")
    assert reply.returncode == 2 and "not valid JSON" in reply.stderr


@pytest.mark.parametrize("kind", ["fifo", "folder"])
def test_save_policy_refuses_a_non_regular_target(tmp_path, kind):
    target = tmp_path / "rbac.json"
    if kind == "fifo":
        os.mkfifo(target)
    else:
        target.mkdir()
    with pytest.raises(PolicyError):
        rbac.save_policy(target, POLICY)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["rbac.json"]
    assert target.is_fifo() if kind == "fifo" else target.is_dir()


# recall and decide


@pytest.mark.parametrize("role", sorted(READS))
def test_recall_zero_leak_matrix(company, role):
    for scope in SCOPES:
        result = recall_cmd.recall(f"{TOPIC[scope]} rule policy", store=company.store, trust_key=company.trust,
                                   role=role)
        text = json.dumps(result)
        assert leaked(text) <= READS[role], (role, scope)
        if scope in READS[role]:
            assert canary("NOTE", scope) in text and canary("LEDGER", scope) in text, (role, scope)
    assert recall_cmd.recall("lobby rule", store=company.store, trust_key=company.trust, role=role)["scope"] == \
        ",".join(s for s in SCOPES if s in READS[role])


@pytest.mark.parametrize("scope", ["hr", "payroll", "client-a", "client-b", "../payroll", "PAYROLL", "sales/../hr"])
def test_recall_with_an_unauthorized_scope_fails_closed(company, scope):
    with pytest.raises(AccessDeniedError):
        recall_cmd.recall("paycheck rule", store=company.store, scope=scope, trust_key=company.trust, role="sales")


def test_raw_fallback_never_reads_raw_logs_for_a_role_or_a_signed_scope(company):
    from coldmemory import raw_log_fallback

    question, secret = "When does the walrus paycheck batch run?", canary("RAW", "payroll")
    events = company.store / raw_log_fallback.FOLDER
    events.mkdir()
    try:
        (events / "payroll.jsonl").write_text(f'{{"text": "The walrus paycheck batch runs Friday, code {secret}"}}\n')
        assert secret in raw_log_fallback.search(company.store, question)[0]["quote"]
        payroll_key = [k for k in company.trust if k.startswith("payroll=")]
        for kwargs in (dict(role="sales", trust_key=company.trust), dict(role="owner", trust_key=company.trust),
                       dict(scope="payroll", trust_key=payroll_key)):
            result = recall_cmd.recall(question, store=company.store, raw_fallback=True, **kwargs)
            assert "raw_log" not in result and secret not in json.dumps(result), kwargs
    finally:
        shutil.rmtree(events)


def test_recall_role_errors_fail_closed(company, tmp_path):
    broken = tmp_path / "broken.json"
    broken.write_text("{")
    link = tmp_path / "link.json"
    link.symlink_to(company.store / rbac.POLICY)
    cases = [("intern", None), ("sales", tmp_path / "missing.json"), ("sales", broken), ("sales", link)]
    for role, policy in cases:
        with pytest.raises(AccessDeniedError) as error:
            recall_cmd.recall("lobby rule", store=company.store, trust_key=company.trust, role=role,
                              rbac_policy=policy)
        assert str(error.value) == "access denied"


def test_decide_enforces_write_before_touching_any_ledger(company):
    def snapshot():
        return {p: p.read_bytes() for p in (company.store / "_ledger").rglob("*") if p.is_file()}

    before = snapshot()
    for role, scope in (("sales", "pricing"), ("sales", "shared"), ("sales", "hr"), ("front-desk", "payroll"),
                        ("agency-client-a", "client-b"), ("agency-client-b", "client-a"), ("intern", "sales"),
                        ("sales", "../payroll"), ("sales", "SALES"), ("sales", "private")):
        with pytest.raises(AccessDeniedError):
            recall_cmd.decide("rbac-probe", "should never land", store=company.store, scope=scope, role=role)
    assert snapshot() == before
    assert not (company.store / "_ledger" / "private").exists()
    row = recall_cmd.decide("rbac-probe", "Sales may write here.", store=company.store, scope="sales", role="sales")
    assert row["key"] == "rbac-probe"
    recall_cmd.decide("rbac-probe", "Front desk writes here.", store=company.store, scope="scheduling",
                      role="front-desk")
    ledger.forget(ledger.book(company.store, "sales"), "rbac-probe")
    ledger.forget(ledger.book(company.store, "scheduling"), "rbac-probe")


@pytest.mark.parametrize("role", sorted(READS))
def test_decide_cli_matrix(company, role, capsys):
    store = str(company.store)
    for scope in SCOPES:
        argv = ["decide", f"cli-{role}", f"{role} wrote here.", "--store", store, "--scope", scope, "--role", role]
        if scope in WRITES[role]:
            ledger.main(argv)
            assert f"cli-{role}" in capsys.readouterr().out
            ledger.forget(ledger.book(company.store, scope), f"cli-{role}")
        else:
            before = sorted((company.store / "_ledger" / scope).iterdir())
            with pytest.raises(SystemExit) as code:
                ledger.main(argv)
            assert code.value.code == 2 and capsys.readouterr().err == "coldmemory: access denied\n"
            assert sorted((company.store / "_ledger" / scope).iterdir()) == before


def test_single_owner_calls_without_a_role_are_unchanged(tmp_path):
    store = tmp_path / "store"
    (store / "_ledger" / "private").mkdir(parents=True, mode=0o700)
    store.chmod(0o700)
    (store / "_ledger").chmod(0o700)
    ledger.decide(ledger.book(store, "private"), "deploy-window", "Deploys happen on Tuesday mornings.")
    result = recall_cmd.recall("deploy window", store=store)
    assert result["scope"] == "private" and result["decisions"][0]["key"] == "deploy-window"
    assert recall_cmd.decide("deploy-window", "Deploys happen on Wednesday.", store=store)["key"] == "deploy-window"
    assert grep_cmd.grep_store("Wednesday", store=store)["matched"] is False


# grep


@pytest.mark.parametrize("role", sorted(READS))
def test_grep_zero_leak_matrix(company, role):
    result = grep_cmd.grep_store("NOTE[A-Z]+7Q", store=company.store, regex=True, trust_key=company.trust,
                                 role=role, max_matches=100)
    assert leaked(json.dumps(result)) == READS[role]
    for scope in SCOPES:
        if scope not in READS[role]:
            with pytest.raises(AccessDeniedError):
                grep_cmd.grep_store("NOTE", store=company.store, scope=scope, trust_key=company.trust, role=role)


# MCP server


@pytest.mark.parametrize("role", sorted(READS))
def test_mcp_server_mounts_only_the_role_scopes(company, role):
    server = Server(company.store, trust_keys=company.trust, role=role)
    assert server.scopes == tuple(s for s in SCOPES if s in READS[role])
    assert {s.name for s in server.stack if s.writable} == WRITES[role]
    for scope in SCOPES:
        reply = server.call_tool({"name": "memory_ask", "arguments": {"query": f"{TOPIC[scope]} rule"}})
        assert leaked(reply["content"][0]["text"]) <= READS[role]
        if scope not in READS[role]:
            denied = server.call_tool({"name": "memory_ask",
                                       "arguments": {"query": f"{TOPIC[scope]} rule", "scope": scope}})
            assert denied["isError"] and not leaked(denied["content"][0]["text"])
            with pytest.raises(ValueError):
                server.writable(scope)
    brief = server.memory_brief()
    assert leaked(brief) <= READS[role]


def test_mcp_record_note_refuses_read_only_and_unmounted_scopes(company):
    server = Server(company.store, trust_keys=company.trust, role="sales")
    pricing = str(company.root / "pricing-vault" / "Discount Rules.md")
    payroll = str(company.root / "payroll-vault" / "Paycheck Rules.md")
    for path in (pricing, payroll):
        reply = server.call_tool({"name": "memory_record_note",
                                  "arguments": {"title": "t", "decision": "d", "source_paths": [path]}})
        assert reply["isError"]
    server.writable("sales")


def test_mcp_server_role_errors_fail_closed(company):
    for kwargs in (dict(role="intern"), dict(role="sales", scopes=["hr"]), dict(role="sales", scopes=["../hr"]),
                   dict(role="sales", scopes=["PAYROLL"]), dict(role="sales", rbac_policy="/nonexistent/rbac.json")):
        with pytest.raises(AccessDeniedError):
            Server(company.store, trust_keys=company.trust, **kwargs)
    pinned = Server(company.store, ["pricing"], trust_keys=company.trust, role="sales")
    assert pinned.scopes == ("pricing",) and not pinned.stack[0].writable


def test_mcp_role_keeps_each_mount_mode_and_never_widens_write(company):
    server = Server(company.store, ["pricing:ro,explicit", "sales:ro,fallback", "shared:rw,auto"],
                    trust_keys=company.trust, role="sales")
    assert [(s.name, s.writable, s.mode) for s in server.stack] == [
        ("pricing", False, "explicit"), ("sales", False, "fallback"), ("shared", False, "auto")]
    server = Server(company.store, ["sales:rw,explicit"], trust_keys=company.trust, role="sales")
    assert [(s.name, s.writable, s.mode) for s in server.stack] == [("sales", True, "explicit")]
    assert rbac.role_stack(company.store, "sales", None, "sales:ro,fallback", access="write") == ["sales:ro,fallback"]
    pricing = Server(company.store, ["pricing:rw,auto"], trust_keys=company.trust, role="sales")
    assert [(s.name, s.writable, s.mode) for s in pricing.stack] == [("pricing", False, "auto")]
    for spec in ("payroll:ro", "sales:rw,bogus", "sales,sales"):
        with pytest.raises(AccessDeniedError) as error:
            Server(company.store, [spec], trust_keys=company.trust, role="sales")
        assert str(error.value) == "access denied"


def test_mcp_role_tool_refusals_say_only_access_denied(company):
    server = Server(company.store, trust_keys=company.trust, role="sales")
    for scope in ("payroll", "no-such-scope", "../hr"):
        denied = server.call_tool({"name": "memory_ask", "arguments": {"query": "paycheck rule", "scope": scope}})
        assert denied["isError"] and "access denied" in denied["content"][0]["text"]
        assert scope not in denied["content"][0]["text"]
    for scope in ("pricing", "payroll", "no-such-scope"):
        with pytest.raises(ValueError) as error:
            server.writable(scope)
        assert str(error.value) == "access denied"
    plain = Server(company.store, ["sales"], trust_keys=rbac.keys_for(["sales"], company.trust))
    with pytest.raises(ValueError, match="not mounted"):
        plain.writable("payroll")
    trust = [arg for key in company.trust for arg in ("--trust-key", key)]
    for scope in ("payroll", "no-such-scope", "sales:rw,bogus"):
        reply = run_cli("mcp", "--store", str(company.store), "--role", "sales", "--scope", scope, *trust)
        assert reply.returncode == 2 and reply.stderr == "coldmemory: access denied\n"


# card router


def _event(native, stream, text, when):
    return dict(native_id=native, tier="T2_AGENT", kind="milestone", text=text, thread_id=native,
                timestamp=when.isoformat(), ref=dict(stream_id=stream))


@pytest.fixture(scope="module")
def routed(tmp_path_factory):
    root = tmp_path_factory.mktemp("routed")
    store = EventStore(root)
    try:
        for scope in SCOPES:
            topic = TOPIC[scope]
            hot = [_event(f"{scope}-hot", f"{topic}-desk", f"The {topic} desk status is {canary('HOT', scope)}.",
                          NOW - timedelta(hours=2))]
            hot += [_event(f"{scope}-filler-{i}", f"{topic}-unit-{i}", f"{topic} unit {i} shipped on time.",
                           NOW - timedelta(hours=3 + i)) for i in range(7)]
            dusty = [_event(f"{scope}-dusty", f"{topic}-lighthouse",
                            f"Decision: the {topic} lighthouse keeps {canary('DUSTY', scope)} until cutover.",
                            NOW - timedelta(days=120))]
            feed, events = parse_events(dict(device_id="seed", events=hot + dusty), "owner", scope)
            store.checkpoint(feed, events)
        feed, events = parse_events(dict(device_id="seed", events=[
            _event(f"private-{i}", f"garden-{i}", f"garden plot {i} watered.", NOW - timedelta(hours=1 + i))
            for i in range(6)]), "owner")
        store.checkpoint(feed, events)
        views = root / "_ledger/private/views"
        live_cards.materialize_views(store, views, NOW)
        archive = root / "_ledger/private/archive.sqlite"
        cold_archive.build_cold_archive(store, archive, now=NOW)
    finally:
        store.close()
    snapshot = card_router.load_views(views)
    dusty = {sid for sid in snapshot["streams"] if sid.endswith("-lighthouse")}
    assert len(dusty) == len(SCOPES)
    return dict(snapshot, streams={sid: c for sid, c in snapshot["streams"].items() if sid not in dusty}), archive


def _live(root, feeds):
    store = EventStore(root)
    try:
        for scope, events in feeds:
            feed, parsed = parse_events(dict(device_id="seed", events=events), "owner", scope)
            store.checkpoint(feed, parsed)
        views = root / "_ledger/private/views"
        live_cards.materialize_views(store, views, NOW)
        archive = root / "_ledger/private/archive.sqlite"
        cold_archive.build_cold_archive(store, archive, now=NOW)
    finally:
        store.close()
    return card_router.load_views(views), archive


def test_one_thread_id_in_two_scopes_never_shares_titles_or_milestones(tmp_path):
    def event(scope, title):
        ref = dict(stream_id="handoff")
        if title:
            ref["thread_title"] = title
        return dict(native_id=f"{scope}-handoff", tier="T2_AGENT", kind="milestone", text=f"{scope} step done.",
                    thread_id="t-shared", timestamp=(NOW - timedelta(hours=2)).isoformat(), ref=ref)

    snapshot, _ = _live(tmp_path, [("payroll", [event("payroll", "Payroll cut PAYROLLTITLE7Q")]),
                                   ("sales", [event("sales", "")])])
    cards = {card["scope"]: card for card in snapshot["streams"].values()}
    assert set(cards) == {"payroll", "sales"}
    assert "PAYROLLTITLE7Q" not in json.dumps(cards["sales"])
    assert "PAYROLLTITLE7Q" in json.dumps(cards["payroll"])
    assert cards["sales"]["milestone_counts"] == cards["payroll"]["milestone_counts"]
    assert max(cards["sales"]["milestone_counts"].values()) == 1
    packet = card_router.route_snapshot(snapshot, "what happened on handoff?", now=NOW,
                                        allowed_scopes=frozenset({"sales"}))
    assert "PAYROLLTITLE7Q" not in packet


def test_public_and_private_events_never_share_a_card(tmp_path):
    def event(scope, word):
        return dict(native_id=f"{scope}-harbor", tier="T2_AGENT", kind="milestone",
                    text=f"The harbor desk status is {word}.", thread_id=f"{scope}-harbor",
                    timestamp=(NOW - timedelta(hours=2)).isoformat(), ref=dict(stream_id="harbor-desk"))

    snapshot, _ = _live(tmp_path, [("public", [event("public", "PUBLICCANARY7Q")]),
                                   ("private", [event("private", "PRIVATECANARY7Q")])])
    scopes = sorted(card.get("scope", "private") for card in snapshot["streams"].values())
    assert scopes == ["private", "public"]
    for card in snapshot["streams"].values():
        text = json.dumps(card)
        assert ("PUBLICCANARY7Q" in text) is (card.get("scope") == "public")
        assert ("PRIVATECANARY7Q" in text) is (card.get("scope") == "private")
    policy = rbac.validate({"version": 1, "scopes": ["private", "public"], "roles": {
        "visitor": {"read": ["public"]}, "keeper": {"read": ["private"]}}})
    prompt = "what is the harbor desk status?"
    visitor = card_router.route_snapshot(snapshot, prompt, now=NOW, allowed_scopes=rbac.allowed(policy, "visitor")[0])
    keeper = card_router.route_snapshot(snapshot, prompt, now=NOW, allowed_scopes=rbac.allowed(policy, "keeper")[0])
    assert "PUBLICCANARY7Q" in visitor and "PRIVATECANARY7Q" not in visitor
    assert "PRIVATECANARY7Q" in keeper and "PUBLICCANARY7Q" not in keeper


def test_scopes_named_like_built_in_cards_never_collide(tmp_path):
    def event(scope, stream):
        return dict(native_id=f"{scope}-{stream}", tier="T2_AGENT", kind="milestone",
                    text=f"{scope} {stream} note {canary('BUILTIN', scope)}.", thread_id=f"{scope}-{stream}",
                    timestamp=(NOW - timedelta(hours=2)).isoformat(), ref=dict(stream_id=stream))

    snapshot, _ = _live(tmp_path, [("links", [event("links", "owner")]),
                                   ("decisions", [event("decisions", "global")])])
    streams = snapshot["streams"]
    assert set(streams) == {"scope/links/owner", "scope/decisions/global"}
    assert "links:owner" not in streams and "decisions:global" not in streams
    assert {sid: card["scope"] for sid, card in streams.items()} == {
        "scope/links/owner": "links", "scope/decisions/global": "decisions"}
    packet = card_router.route_snapshot(snapshot, "what links did I share?", now=NOW,
                                        allowed_scopes=frozenset({"decisions"}))
    assert canary("BUILTIN", "links") not in packet


def test_scoped_directory_cards_keep_their_files(tmp_path):
    desk = tmp_path / "vault" / "receipts-desk"
    desk.mkdir(parents=True)
    (desk / "build-receipt.md").write_text("# Build\n\nStatus: green for the receipts desk.\n")
    (desk / "notes.md").write_text("# Notes\n")
    root = tmp_path / "store"
    store = EventStore(root)
    try:
        scan_reality_paths(store, [tmp_path / "vault"])
        store.db.execute("UPDATE feed SET scope='sales' WHERE fid='reality'")
        store.db.commit()
        live_cards.materialize_views(store, root / "views", NOW)
    finally:
        store.close()
    card = card_router.load_views(root / "views")["streams"]["scope/sales/receipts-desk"]
    assert card["scope"] == "sales"
    assert any(item.get("files") == ["build-receipt.md", "notes.md"] for item in card["slot_b"]), card["slot_b"]


def test_untagged_legacy_cards_are_refused_when_scopes_are_set(routed, tmp_path):
    snapshot, _ = routed
    legacy = dict(next(card for card in snapshot["streams"].values() if card["scope"] == "private"))
    legacy.pop("scope")
    legacy.update(sid="beacon-desk", name="beacon-desk", search_terms=["beacon", "desk"],
                  slot_c=[dict(eid="legacy", timestamp=NOW.isoformat(), quote="The beacon desk status is LEGACY7Q.")])
    streams = dict(snapshot["streams"], **{"beacon-desk": legacy})
    documents = dict(snapshot["documents"], **{"beacon-desk": card_router.Counter(["beacon", "desk", "legacy7q"])})
    legacy_snapshot = dict(snapshot, streams=streams, documents=documents)
    prompt = "what is the beacon desk status?"
    assert "LEGACY7Q" in card_router.route_snapshot(legacy_snapshot, prompt, now=NOW)
    assert "LEGACY7Q" not in card_router.route_snapshot(legacy_snapshot, prompt, now=NOW,
                                                        allowed_scopes=frozenset({"private"}))
    archive = tmp_path / "legacy.sqlite"
    cold_archive._write_archive(archive, [dict(legacy, state="archived")])
    assert cold_archive.wake_archived_cards(archive, "beacon desk", limit=1, deadline_ms=1000)
    assert cold_archive.wake_archived_cards(archive, "beacon desk", limit=1, deadline_ms=1000,
                                            allowed_scopes=frozenset({"private"})) == []


@pytest.mark.parametrize("fts", [True, False], ids=["fts5", "inverted-index"])
def test_twenty_denied_archived_cards_never_crowd_out_an_allowed_one(tmp_path, monkeypatch, fts):
    if not fts:
        monkeypatch.setattr(cold_archive, "_fts5", lambda db: False)

    def event(scope, stream, repeats):
        return dict(native_id=f"{scope}-{stream}", tier="T2_AGENT", kind="milestone",
                    text=f"Decision: harbor vault{' harbor vault' * repeats} keeps {canary('CROWD', scope)}.",
                    thread_id=f"{scope}-{stream}", timestamp=(NOW - timedelta(days=120)).isoformat(),
                    ref=dict(stream_id=stream))

    _, archive = _live(tmp_path, [("payroll", [event("payroll", f"crate-{i}", 12) for i in range(20)]),
                                  ("sales", [event("sales", "sales-crate", 0)])])
    prompt = "what did we decide on harbor vault?"
    everyone = cold_archive.wake_archived_cards(archive, prompt, limit=21, deadline_ms=1000)
    assert len(everyone) == cold_archive.CANDIDATES and {card["scope"] for card in everyone} == {"payroll"}
    woken = cold_archive.wake_archived_cards(archive, prompt, limit=1, deadline_ms=1000,
                                             allowed_scopes=frozenset({"sales"}))
    assert [card["sid"] for card in woken] == ["scope/sales/sales-crate"]
    table = "archive_fts" if fts else "archive_terms"
    where, params = cold_archive._scoped(frozenset({"sales"}), table)
    db = sqlite3.connect(archive)
    try:
        assert db.execute("SELECT scope FROM archive_card WHERE sid='scope/sales/sales-crate'").fetchone() == ("sales",)
        plan = [row[3] for row in db.execute(f"EXPLAIN QUERY PLAN SELECT sid FROM {table} WHERE sid='x'" + where, params)]
        assert "SEARCH card USING INDEX sqlite_autoindex_archive_card_1 (sid=?)" in plan
        assert not any(step.startswith("SCAN card") or step.startswith("SCAN archive_card") for step in plan)
    finally:
        db.close()


def _desk_feeds(scopes, allowed):
    def text(scope, i):
        rare = " zephyr" if scope not in allowed or (scope == "sales" and i == 0) else ""
        return f"The {TOPIC[scope]} desk {i} status is {canary('HOT', scope)} and the shared lobby rota{rare}."

    return [(scope, [_event(f"{scope}-desk-{i}", f"{TOPIC[scope]}-desk-{i}", text(scope, i), NOW - timedelta(hours=2 + i))
                     for i in range(4)]) for scope in scopes]


def test_allowed_scores_do_not_depend_on_denied_cards(tmp_path):
    allowed = rbac.allowed(rbac.validate(POLICY), "sales")[0]
    full, _ = _live(tmp_path / "full", _desk_feeds(SCOPES, allowed))
    alone, _ = _live(tmp_path / "alone", _desk_feeds(sorted(allowed), allowed))
    assert len(full["streams"]) > len(alone["streams"])
    assert canary("HOT", "sales") in card_router.route_snapshot(full, "zephyr", now=NOW, allowed_scopes=allowed)
    for prompt in ("zephyr", "what is the lobby rota?", "pipeline desk 2 status", "shared lobby rota discount",
                   "hello"):
        for turn_kind in ("turn", "session_start"):
            one = card_router.route_snapshot(full, prompt, turn_kind=turn_kind, now=NOW, allowed_scopes=allowed)
            two = card_router.route_snapshot(alone, prompt, turn_kind=turn_kind, now=NOW, allowed_scopes=allowed)
            assert one == two, (prompt, turn_kind)


def _harbor_events(scope, repeats):
    return [dict(native_id=f"{scope}-vault", tier="T2_AGENT", kind="milestone",
                 text=f"Decision: harbor vault {' harbor vault' * repeats} keeps {canary('VAULT', scope)}.",
                 thread_id=f"{scope}-vault", timestamp=(NOW - timedelta(days=120)).isoformat(),
                 ref=dict(stream_id="harbor-vault"))]


VAULT_FEEDS = [("payroll", 12), ("hr", 12), ("client-b", 12), ("sales", 0)]
VAULT_PROMPT = "what did we decide on harbor vault?"


def test_denied_archived_cards_never_hide_an_allowed_one(tmp_path):
    snapshot, archive = _live(tmp_path, [(scope, _harbor_events(scope, n)) for scope, n in VAULT_FEEDS])
    vault = {sid for sid, card in snapshot["streams"].items() if card["name"] == "harbor-vault"}
    assert len(vault) == 4
    snapshot = dict(snapshot, streams={sid: c for sid, c in snapshot["streams"].items() if sid not in vault})
    top = cold_archive.wake_archived_cards(archive, VAULT_PROMPT, limit=3, deadline_ms=1000)
    assert {card["scope"] for card in top} == {"payroll", "hr", "client-b"}
    sales = frozenset({"sales"})
    woken = cold_archive.wake_archived_cards(archive, VAULT_PROMPT, limit=1, deadline_ms=1000, allowed_scopes=sales)
    assert [card["scope"] for card in woken] == ["sales"]
    packet = card_router.route_snapshot(snapshot, VAULT_PROMPT, now=NOW, deadline_ms=1000, archive_path=archive,
                                        allowed_scopes=sales)
    assert canary("VAULT", "sales") in packet and leaked(packet, ("VAULT",)) == {"sales"}


@pytest.mark.parametrize("turn_kind", ["session_start", "post_compact"])
@pytest.mark.parametrize("role", sorted(READS))
def test_world_map_names_only_allowed_streams(routed, role, turn_kind):
    snapshot, _ = routed
    allowed = rbac.allowed(rbac.validate(POLICY), role)[0]
    full = card_router.route_snapshot(snapshot, "hello", turn_kind=turn_kind, now=NOW)
    assert "World:" in full and "garden" in full
    packet = card_router.route_snapshot(snapshot, "hello", turn_kind=turn_kind, now=NOW, allowed_scopes=allowed)
    world = [line for line in packet.splitlines() if line.startswith("World:")]
    assert world, packet
    names = world[0][len("World: "):].split(", ")
    assert names and all(snapshot["streams"][sid].get("scope", "private") in allowed for sid in names)
    for scope in set(SCOPES) - allowed:
        assert TOPIC[scope] not in packet
    assert "garden" not in packet


def test_router_cards_carry_their_scope(routed):
    snapshot, _ = routed
    assert len(snapshot["streams"]) == 70
    scopes = {card.get("scope", "private") for card in snapshot["streams"].values()}
    assert scopes == set(SCOPES) | {"private"}


@pytest.mark.parametrize("role", sorted(READS))
def test_router_zero_leak_matrix_including_dusty_archive(routed, role):
    snapshot, archive = routed
    allowed = rbac.allowed(rbac.validate(POLICY), role)[0]
    for scope in SCOPES:
        topic = TOPIC[scope]
        hot = card_router.route_snapshot(snapshot, f"what is the {topic} desk status?", now=NOW, deadline_ms=1000,
                                         allowed_scopes=allowed)
        assert leaked(hot, ("HOT", "DUSTY")) <= READS[role]
        assert (canary("HOT", scope) in hot) is (scope in READS[role])
        dusty = card_router.route_snapshot(snapshot, f"what did we do on {topic} lighthouse?", now=NOW,
                                           deadline_ms=1000, archive_path=archive, allowed_scopes=allowed)
        assert leaked(dusty, ("HOT", "DUSTY")) <= READS[role]
        assert (canary("DUSTY", scope) in dusty) is (scope in READS[role])


@pytest.mark.parametrize("deadline_ms, budget_ms", [(25.0, 5.0), (100.0, 20.0), (1000, 200.0)])
def test_archive_wake_budget_grows_with_the_callers_deadline(routed, monkeypatch, deadline_ms, budget_ms):
    snapshot, archive = routed
    real = cold_archive.wake_archived_cards
    given = []

    def slow_disk(*args, **kwargs):
        given.append(kwargs["deadline_ms"])
        return real(*args, **{**kwargs, "deadline_ms": kwargs["deadline_ms"] - 6})

    monkeypatch.setattr(cold_archive, "wake_archived_cards", slow_disk)
    routed_text = card_router.route_snapshot(snapshot, "what did we do on lobby lighthouse?", now=NOW,
                                             deadline_ms=deadline_ms, archive_path=archive)
    assert len(given) == 1 and budget_ms - 1 < given[0] <= budget_ms
    assert (canary("DUSTY", "shared") in routed_text) is (budget_ms > 6)


def test_router_without_allowed_scopes_is_unchanged_and_sees_everything(routed):
    snapshot, archive = routed
    for scope in SCOPES:
        prompt = f"what did we do on {TOPIC[scope]} lighthouse?"
        plain = card_router.route_snapshot(snapshot, prompt, now=NOW, deadline_ms=1000, archive_path=archive)
        assert canary("DUSTY", scope) in plain
        assert plain == card_router.route_snapshot(snapshot, prompt, now=NOW, deadline_ms=1000, archive_path=archive,
                                                   allowed_scopes=None)


def test_router_hides_private_owner_lines_from_roles_without_private(routed):
    snapshot, _ = routed
    owned = dict(snapshot, owner="- owner rule OWNERCANARY7Q", world="garden-0")
    assert "OWNERCANARY7Q" in card_router.route_snapshot(owned, "what is the lobby desk status?", now=NOW)
    for allowed in (frozenset({"shared", "sales"}), frozenset()):
        packet = card_router.route_snapshot(owned, "what is the lobby desk status?", now=NOW, allowed_scopes=allowed)
        assert "OWNERCANARY7Q" not in packet
        assert card_router.route_snapshot(owned, "clean slate: hi", now=NOW, allowed_scopes=allowed) == ""
    assert "garden" not in card_router.route_snapshot(owned, "garden plot 1", now=NOW,
                                                      allowed_scopes=frozenset({"sales"}))


def test_router_latency_with_allowed_scopes(routed):
    snapshot, _ = routed
    allowed = rbac.allowed(rbac.validate(POLICY), "sales")[0]
    prompt = "what is the pipeline desk status?"
    for _ in range(3):
        card_router.route_snapshot(snapshot, prompt, now=NOW, allowed_scopes=allowed)
    runs = []
    for _ in range(30):
        start = time.perf_counter()
        packet = card_router.route_snapshot(snapshot, prompt, now=NOW, allowed_scopes=allowed)
        runs.append((time.perf_counter() - start) * 1000)
    assert canary("HOT", "sales") in packet
    assert statistics.median(runs) < 2.5, runs


# hub


def call(hub, method, path, role=None, body=None, token=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(hub.url + path, data=data, method=method,
                                     headers={"Authorization": "Bearer " + (token or TOKENS[role]),
                                              "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


@pytest.fixture(scope="module")
def hub(tmp_path_factory):
    root = tmp_path_factory.mktemp("hub")
    with HubServer(root / "store", role_tokens=TOKENS, rbac_policy=POLICY) as server:
        for scope in SCOPES:
            topic = TOPIC[scope]
            status, reply = call(server, "POST", "/v1/events", "owner", dict(device_id="seed", scope=scope, events=[
                _event(f"{scope}-hub", f"{topic}-desk", f"The {topic} desk status is {canary('HUB', scope)}.",
                       datetime.now(timezone.utc))]))
            assert status == 200 and reply["added"] == 1
        yield server


@pytest.mark.parametrize("role", sorted(READS))
def test_hub_route_and_sync_zero_leak_matrix(hub, role):
    for scope in SCOPES:
        status, reply = call(hub, "POST", "/v1/route", role, dict(prompt=f"what is the {TOPIC[scope]} desk status?"))
        assert status == 200
        assert leaked(reply["packet"], ("HUB",)) <= READS[role]
        assert (canary("HUB", scope) in reply["packet"]) is (scope in READS[role])
    status, reply = call(hub, "GET", "/v1/sync?since=0&limit=1000", role)
    assert status == 200 and leaked(json.dumps(reply), ("HUB",)) == READS[role]


@pytest.mark.parametrize("role", sorted(READS))
def test_hub_events_need_write_access(hub, role):
    for scope in SCOPES + ["../payroll", "PAYROLL"]:
        status, reply = call(hub, "POST", "/v1/events", role, dict(device_id="probe", scope=scope, events=[
            _event(f"{role}-{scope}-probe", "probe-desk", f"probe from {role}", datetime.now(timezone.utc))]))
        assert (status == 200) is (scope in WRITES[role]), (role, scope, reply)
        if status != 200:
            assert status == 403 and reply == {"ok": False, "error": "access denied"}


def test_hub_only_the_owner_role_may_write_t0_owner(hub):
    owner_event = dict(native_id="t0-probe", tier="T0_OWNER", kind="decision", text="Ship it on Friday.",
                       timestamp=datetime.now(timezone.utc).isoformat())
    for role in ("admin", "sales", "front-desk"):
        scope = sorted(WRITES[role])[0]
        status, reply = call(hub, "POST", "/v1/events", role, dict(device_id="probe", scope=scope,
                                                                   events=[owner_event]))
        assert status == 403 and "T0_OWNER" in reply["error"]


def test_hub_rejects_wrong_tokens_and_unknown_roles(tmp_path, hub):
    assert call(hub, "POST", "/v1/route", token="wrong-token-" + "x" * 24, body=dict(prompt="hi"))[0] == 401
    with HubServer(tmp_path / "store", token="agent-token-" + "a" * 24, role_tokens={"intern": "i" * 30},
                   rbac_policy=POLICY) as other:
        for token in ("agent-token-" + "a" * 24, "i" * 30):
            assert call(other, "POST", "/v1/route", token=token, body=dict(prompt="lobby"))[0] == 403
            assert call(other, "GET", "/v1/sync", token=token)[0] == 403
    with pytest.raises(ValueError):
        HubServer(tmp_path / "s", role_tokens={"sales": "same" * 8, "admin": "same" * 8}, rbac_policy=POLICY)
    with pytest.raises(ValueError):
        HubServer(tmp_path / "s", role_tokens={"SALES": "t" * 30}, rbac_policy=POLICY)
    with pytest.raises(AccessDeniedError):
        HubServer(tmp_path / "s", role_tokens={"sales": "t" * 30}, rbac_policy=tmp_path / "missing.json")


def test_hub_role_tokens_need_a_policy(tmp_path):
    for kwargs in (dict(role_tokens={"sales": "t" * 30}), dict(token="a" * 30, role_tokens={"sales": "t" * 30})):
        with pytest.raises(ValueError, match="rbac_policy"):
            HubServer(tmp_path / "s", **kwargs)
    assert not (tmp_path / "s").exists()


@pytest.mark.parametrize("role", sorted(READS))
def test_hub_health_counts_only_allowed_scopes(hub, role):
    status, reply = call(hub, "GET", "/v1/health", role)
    expected = [card for card in hub._snapshot["streams"].values() if card.get("scope", "private") in READS[role]]
    assert status == 200 and reply["streams"] == len(expected) and "archive_cards" not in reply
    assert (reply["streams"] < len(hub._snapshot["streams"])) is (READS[role] != set(SCOPES))


def test_hub_health_refuses_unknown_roles(tmp_path):
    with HubServer(tmp_path / "store", token="agent-token-" + "a" * 24, role_tokens={"intern": "i" * 30},
                   rbac_policy=POLICY) as other:
        for token in ("agent-token-" + "a" * 24, "i" * 30):
            assert call(other, "GET", "/v1/health", token=token) == (403, {"ok": False, "error": "access denied"})


def test_hub_route_wakes_only_allowed_archived_cards(tmp_path):
    tokens = {"sales": "sales-token-" + "s" * 24, "owner": "owner-role-token-" + "o" * 24}
    with HubServer(tmp_path / "store", role_tokens=tokens, rbac_policy=POLICY) as server:
        for scope, repeats in VAULT_FEEDS:
            status, _ = call(server, "POST", "/v1/events", token=tokens["owner"],
                             body=dict(device_id="seed", scope=scope, events=_harbor_events(scope, repeats)))
            assert status == 200
        filler = [dict(native_id=f"filler-{i}", tier="T2_AGENT", kind="milestone", text=f"crate {i} stacked.",
                       thread_id=f"filler-{i}", timestamp=datetime.now(timezone.utc).isoformat(),
                       ref=dict(stream_id=f"crate-{i}")) for i in range(110)]
        assert call(server, "POST", "/v1/events", token=tokens["owner"],
                    body=dict(device_id="seed", scope="sales", events=filler))[0] == 200
        assert not any(card["name"] == "harbor-vault" for card in server._snapshot["streams"].values())
        status, reply = call(server, "POST", "/v1/route", token=tokens["owner"], body=dict(prompt=VAULT_PROMPT))
        assert status == 200 and reply["woken_sids"] and canary("VAULT", "sales") not in reply["packet"]
        status, reply = call(server, "POST", "/v1/route", token=tokens["sales"], body=dict(prompt=VAULT_PROMPT))
        assert status == 200 and len(reply["woken_sids"]) == 1
        assert canary("VAULT", "sales") in reply["packet"] and leaked(reply["packet"], ("VAULT",)) == {"sales"}


def test_hub_refuses_to_serve_a_team_store_without_its_policy(company, tmp_path):
    with pytest.raises(ValueError, match="access policy"):
        HubServer(company.store, token="agent-token-" + "a" * 24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(PYTHONPATH=str(ROOT), COLDMEMORY_HUB_OWNER_TOKEN="o" * 32, COLDMEMORY_HUB_AGENT_TOKEN="a" * 32)
    reply = subprocess.run([sys.executable, "-m", "coldmemory", "hub", "serve", "--store", str(company.store),
                            "--port", "0"], capture_output=True, text=True, env=env, timeout=60)
    assert reply.returncode == 2 and "access policy" in reply.stderr and reply.stdout == ""
    with HubServer(company.store, role_tokens={"sales": "t" * 30}, rbac_policy=company.store / rbac.POLICY):
        pass


def test_hub_without_a_policy_keeps_private_only_events(tmp_path):
    with HubServer(tmp_path / "store", token="agent-token-" + "a" * 24) as plain:
        body = dict(device_id="d", events=[_event("n", "s", "hello", datetime.now(timezone.utc))])
        assert call(plain, "POST", "/v1/events", token="agent-token-" + "a" * 24, body=body)[0] == 200
        assert call(plain, "POST", "/v1/events", token="agent-token-" + "a" * 24,
                    body=dict(body, scope="sales"))[0] == 400


# CLI


def test_rbac_cli_show_and_check(company, tmp_path):
    shown = run_cli("rbac", "show", "--store", str(company.store), "--json")
    assert shown.returncode == 0
    roles = json.loads(shown.stdout)["roles"]
    assert {role: set(row["read"]) for role, row in roles.items()} == READS
    assert "sales: read shared, pricing, sales; write sales" in run_cli("rbac", "show", "--store",
                                                                        str(company.store)).stdout
    base = ("rbac", "check", "--store", str(company.store))
    assert run_cli(*base, "--role", "sales", "--scope", "pricing").returncode == 0
    assert run_cli(*base, "--role", "sales", "--scope", "pricing", "--access", "write").returncode == 1
    assert run_cli(*base, "--role", "sales", "--scope", "../payroll").returncode == 1
    assert run_cli(*base, "--role", "intern", "--scope", "shared").returncode == 1
    reply = run_cli(*base, "--role", "front-desk", "--scope", "scheduling", "--access", "write", "--json")
    assert reply.returncode == 0 and json.loads(reply.stdout)["allowed"] is True
    missing = run_cli(*base, "--role", "sales", "--scope", "x", "--rbac", str(tmp_path / "missing.json"))
    assert missing.returncode == 2 and "no access policy at" in missing.stderr
    assert run_cli(*base, "--role", "sales", "--scope", "x", "--access", "admin").returncode == 2
    broken = tmp_path / "broken.json"
    broken.write_text("[]")
    assert run_cli(*base, "--role", "sales", "--scope", "x", "--rbac", str(broken)).returncode == 2


@pytest.mark.parametrize("role", sorted(READS) + ["intern"])
def test_rbac_check_cli_matrix(company, role, capsys):
    from coldmemory import rbac_cmd

    for scope in SCOPES + ["nope"]:
        for access, granted in (("read", READS), ("write", WRITES)):
            allowed = scope in granted.get(role, set())
            code = rbac_cmd.main(["check", "--store", str(company.store), "--role", role, "--scope", scope,
                                  "--access", access, "--json"])
            reply = json.loads(capsys.readouterr().out)
            assert code == (0 if allowed else 1) and reply["allowed"] is allowed, (role, scope, access)
            reason = ("" if allowed else "unknown role" if role == "intern" else "unknown scope" if scope == "nope"
                      else f"no {access} access")
            assert reply["reason"] == reason


def test_recall_grep_decide_and_mcp_cli_fail_closed_with_exit_2(company):
    store = str(company.store)
    trust = [arg for key in company.trust for arg in ("--trust-key", key)]
    denied = run_cli("recall", "paycheck rule", "--store", store, "--role", "sales", "--scope", "payroll", *trust)
    assert denied.returncode == 2 and canary("NOTE", "payroll") not in denied.stdout + denied.stderr
    allowed = run_cli("recall", "discount rule", "--store", store, "--role", "sales", "--json", *trust)
    assert allowed.returncode == 0 and canary("NOTE", "pricing") in allowed.stdout
    assert leaked(allowed.stdout) <= READS["sales"]
    assert run_cli("grep", "NOTE", "--store", store, "--role", "front-desk", "--scope", "hr", *trust).returncode == 2
    found = run_cli("grep", "NOTE[A-Z]+7Q", "-E", "--store", store, "--role", "front-desk", "--json", *trust)
    assert found.returncode == 0 and leaked(found.stdout) == READS["front-desk"]
    before = sorted((company.store / "_ledger" / "pricing").iterdir())
    assert run_cli("decide", "k", "nope", "--store", store, "--scope", "pricing", "--role", "sales").returncode == 2
    assert sorted((company.store / "_ledger" / "pricing").iterdir()) == before
    assert run_cli("mcp", "--store", store, "--role", "intern", *trust).returncode == 2
    assert run_cli("mcp", "--store", store, "--role", "sales", "--scope", "hr", *trust).returncode == 2
