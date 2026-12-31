import json
import os
import shlex
import shutil
import socket
from types import SimpleNamespace

import pytest

from cold_cartridge import bundle, cli, conformance, doctor
from conftest import TARGET, _string, lora, write_gguf

OTHER = "blk.0.attn_k.weight"
SHAPES = [(TARGET, (5, 7)), (OTHER, (5, 3))]
posix = pytest.mark.skipif(os.name == "nt", reason="POSIX links and modes")


@pytest.fixture
def fleet(env, monkeypatch, capsys):
    """Two clients: acme has a voice and a skill cartridge, globex has a voice with its own weights."""
    root = env.tmp / "clients"
    other_voice = write_gguf(env.tmp / "voice2.gguf", lora(OTHER, (5, 2), (2, 3)), adapter=True)

    def make(client, cid, kind, **options):
        (root / client).mkdir(parents=True, exist_ok=True)
        return env.make(cid, out=root / client / f"{cid}.cold", card=env.card(cid, kind=kind), **options)

    acme = make("acme", "acme-voice", "voice")
    skill = make("acme", "review-skill", "expert")
    globex = make("globex", "globex-voice", "voice", adapter_path=other_voice)
    monkeypatch.chdir(env.tmp)

    def run(*args, paths=("clients",), base="base.gguf", trust=("creator.pub",)):
        argv = ["doctor", *map(str, paths), *(["--base", str(base)] if base else []),
                *(["--trust", *map(str, trust)] if trust else []), *map(str, args)]
        code = cli.main(argv)
        return SimpleNamespace(code=code, **dict(zip(("out", "err"), capsys.readouterr())))

    def report(*args, **options):
        result = run("--format", "json", *args, **options)
        return result.code, json.loads(result.out)

    return SimpleNamespace(env=env, root=root, make=make, acme=acme, skill=skill, globex=globex, run=run,
                           report=report)


def by_path(report):
    return {c["path"]: c for c in report["cartridges"]}


def codes(entry):
    return [f["code"] for f in entry["failures"]]


def drifted_base(fleet, shapes=SHAPES):
    folder = fleet.env.tmp / "new"
    folder.mkdir()
    write_gguf(folder / "base.gguf", shapes, fields=[("tokenizer.chat_template", 8, _string("v3.5"))])
    return "new/base.gguf"


def test_healthy_fleet_passes(fleet):
    code, report = fleet.report()
    assert code == 0 and report["status"] == "PASS"
    assert report["base_sha256"] == bundle.sha256_file(fleet.env.base)
    assert [(c["path"], c["kind"], c["status"], c["signature"], c["failures"]) for c in report["cartridges"]] == [
        ("clients/acme/acme-voice.cold", "voice", "healthy", "trusted", []),
        ("clients/acme/review-skill.cold", "expert", "healthy", "trusted", []),
        ("clients/globex/globex-voice.cold", "voice", "healthy", "trusted", []),
    ]
    text = fleet.run()
    assert text.code == 0
    assert "Fleet check: PASS - 3 cartridges: 3 healthy, 0 base_drift, 0 untrusted, 0 invalid; 0 collisions" in text.out


def test_json_schema_and_order_are_stable(fleet):
    first = fleet.run("--format", "json")
    again = fleet.run("--format", "json", paths=("clients/globex", "clients/acme", "clients/acme/acme-voice.cold"))
    report = json.loads(first.out)
    assert first.out == again.out == fleet.run("--format", "json").out
    assert list(report) == ["schema_version", "status", "base_sha256", "summary", "cartridges", "collisions", "skipped",
                            "empty_folders"]
    assert report["schema_version"] == "coldcartridge-doctor/v1"
    assert report["summary"] == {"total": 3, "healthy": 3, "base_drift": 0, "untrusted": 0, "invalid": 0,
                                 "collisions": 0}
    assert {tuple(c) for c in report["cartridges"]} == {
        ("path", "id", "creator", "release", "kind", "status", "signature", "base_sha256", "failures",
         "recommendation")}


def test_doctor_changes_nothing_and_opens_no_socket(fleet, monkeypatch):
    def snapshot():
        return {p: (p.stat().st_mtime_ns, p.is_file() and p.read_bytes()) for p in fleet.env.tmp.rglob("*")}

    def refuse(*_, **__):
        raise AssertionError("network call")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    before = snapshot()
    assert fleet.run().code == 0
    assert snapshot() == before


def test_base_is_hashed_once(fleet, monkeypatch):
    calls = []
    real = doctor.scan.sha256_stream
    monkeypatch.setattr(doctor.scan, "sha256_stream", lambda f: calls.append(f.name) or real(f))
    assert fleet.run().code == 0
    assert calls.count(calls[0]) == len(calls) == 1


def test_without_base_the_report_says_it_was_not_checked(fleet):
    assert fleet.report(base=None)[1]["base_sha256"] is None
    assert "not checked (pass --base)" in fleet.run(base=None).out


def test_changed_base_with_the_same_name_is_drift(fleet):
    new = drifted_base(fleet)
    code, report = fleet.report(base=new)
    assert code == 1 and report["summary"]["base_drift"] == 3
    entry = by_path(report)["clients/acme/acme-voice.cold"]
    assert entry["status"] == "base_drift" and codes(entry) == ["base_drift"]
    assert entry["base_sha256"] == bundle.sha256_file(fleet.env.base) != report["base_sha256"]
    assert entry["recommendation"].startswith(
        "Run: cold-cartridge upgrade-base clients/acme/acme-voice.cold --base new/base.gguf --trust creator.pub")
    assert entry["recommendation"] in fleet.run(base=new).out


def test_the_recommended_command_runs(fleet, capsys):
    entry = fleet.report(base=drifted_base(fleet))[1]["cartridges"][0]
    command = shlex.split(entry["recommendation"].removeprefix("Run: ").split(" (then")[0])
    assert cli.main(command[1:]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "DRY_RUN"


def test_only_the_drifted_cartridge_is_flagged(fleet):
    fleet.env.resign(fleet.skill, lambda m: m["base"].update(sha256="ab" * 32))
    code, report = fleet.report()
    assert code == 1
    assert {p: c["status"] for p, c in by_path(report).items() if c["status"] != "healthy"} == {
        "clients/acme/review-skill.cold": "base_drift"}


def test_drift_to_a_base_the_adapter_does_not_fit_is_not_told_to_upgrade(fleet):
    code, report = fleet.report(base=drifted_base(fleet, [(OTHER, (5, 3))]))
    entries = by_path(report)
    misfit, fits = entries["clients/acme/acme-voice.cold"], entries["clients/globex/globex-voice.cold"]
    assert code == 1 and misfit["status"] == fits["status"] == "base_drift"
    assert codes(misfit) == ["base_drift", "base_incompatible"]
    assert "upgrade-base" not in misfit["recommendation"] and "upgrade-base" in fits["recommendation"]


def test_adapter_that_does_not_fit_its_own_pinned_base_is_invalid(fleet):
    base = write_gguf(fleet.env.tmp / "small.gguf", [(OTHER, (5, 3))])
    fleet.env.resign(fleet.acme, lambda m: m["base"].update(sha256=bundle.sha256_file(base)))
    entry = by_path(fleet.report(base="small.gguf")[1])["clients/acme/acme-voice.cold"]
    assert (entry["status"], codes(entry)) == ("invalid", ["base_incompatible"])


def flip(path, offset=-1):
    data = bytearray(path.read_bytes())
    data[offset] ^= 1
    path.write_bytes(data)


@pytest.mark.parametrize("damage, signature, expected", [
    (lambda p: flip(p / "adapter.gguf", -32), "trusted", ["COLD-009"]),
    (lambda p: flip(p / "adapter.gguf"), "trusted", ["COLD-009", "COLD-013"]),
    (lambda p: flip(p / bundle.SIGNATURE), "bad", ["bad_signature", "COLD-010", "COLD-011"]),
    (lambda p: (p / bundle.SIGNATURE).unlink(), "unsigned", ["unsigned", "COLD-002", "COLD-010", "COLD-011"]),
    (lambda p: (p / "run.sh").write_text("echo"), "trusted", ["COLD-002"]),
])
def test_tampered_bundle_is_invalid(fleet, damage, signature, expected):
    damage(fleet.acme)
    code, report = fleet.report()
    entry = by_path(report)["clients/acme/acme-voice.cold"]
    assert code == 1 and report["summary"]["invalid"] == 1 and report["summary"]["healthy"] == 2
    assert (entry["status"], entry["signature"], codes(entry)) == ("invalid", signature, expected)
    assert "Do not load it" in entry["recommendation"]


def test_manifest_edited_after_signing_is_invalid(fleet):
    path = fleet.acme / bundle.MANIFEST
    path.write_bytes(path.read_bytes().replace(b"0.1.0", b"0.2.0"))
    entry = by_path(fleet.report()[1])["clients/acme/acme-voice.cold"]
    assert (entry["status"], codes(entry)[0]) == ("invalid", "bad_signature")


def test_trojan_chat_template_is_invalid(fleet):
    evil = write_gguf(fleet.env.tmp / "evil.gguf", lora(), adapter=True, strings=[
        ("tokenizer.chat_template", "{{ ''.__class__.__mro__[1].__subclasses__() }}")])
    fleet.make("globex", "evil", "expert", adapter_path=evil)
    entry = by_path(fleet.report()[1])["clients/globex/evil.cold"]
    assert entry["status"] == "invalid" and "COLD-013" in codes(entry)


def test_unknown_creator_is_untrusted_and_a_second_trust_file_fixes_it(fleet):
    bundle.generate_key("partner", fleet.env.tmp / "partner.key", fleet.env.tmp / "partner.pub")
    raw = json.loads((fleet.globex / bundle.MANIFEST).read_bytes())
    raw = bundle.encode(dict(raw, creator="partner"))
    (fleet.globex / bundle.MANIFEST).write_bytes(raw)
    (fleet.globex / bundle.SIGNATURE).write_bytes(bundle.load_private_key(fleet.env.tmp / "partner.key").sign(raw))
    code, report = fleet.report()
    entry = by_path(report)["clients/globex/globex-voice.cold"]
    assert code == 1 and (entry["status"], entry["signature"]) == ("untrusted", "untrusted")
    assert codes(entry) == ["untrusted", "COLD-010", "COLD-011"] and "--trust" in entry["recommendation"]
    assert fleet.report(trust=("creator.pub", "partner.pub"))[0] == 0
    assert fleet.report("--trust", "partner.pub")[0] == 0


def test_untrusted_and_damaged_is_invalid(fleet):
    flip(fleet.acme / "adapter.gguf")
    report = fleet.report(trust=())[1]
    assert report["summary"] == {"total": 3, "healthy": 0, "base_drift": 0, "untrusted": 2, "invalid": 1,
                                 "collisions": 0}


def test_duplicate_id_across_clients_is_a_collision(fleet):
    fleet.make("globex", "review-skill", "expert", notice="Another client's data.\n")
    code, report = fleet.report()
    assert code == 1 and report["status"] == "FAIL" and report["summary"]["healthy"] == 4
    collision, = report["collisions"]
    assert (collision["code"], collision["value"]) == ("duplicate_id", "review-skill")
    assert collision["paths"] == ["clients/acme/review-skill.cold", "clients/globex/review-skill.cold"]
    text = fleet.run().out
    assert "duplicate_id review-skill: clients/acme/review-skill.cold, clients/globex/review-skill.cold" in text


def test_one_clients_voice_under_another_id_is_a_collision(fleet):
    fleet.make("globex", "globex-copy", "voice")
    code, report = fleet.report()
    collision, = report["collisions"]
    assert code == 1 and collision["code"] == "shared_voice_adapter"
    assert collision["value"] == bundle.sha256_file(fleet.env.adapter)
    assert collision["paths"] == ["clients/acme/acme-voice.cold", "clients/globex/globex-copy.cold"]


def test_naming_a_cartridge_twice_is_not_a_collision(fleet):
    code, report = fleet.report(paths=("clients", "clients/acme", fleet.acme))
    assert code == 0 and report["summary"]["total"] == 3


def test_rollback_snapshots_and_archives_are_listed_not_checked(fleet):
    snapshot = fleet.root / "acme" / "acme-voice.rollback-0123456789ab"
    shutil.copytree(fleet.acme, snapshot / fleet.acme.name)
    (snapshot / "rollback.json").write_text("{}")
    (fleet.root / "acme" / "acme-voice.cold.tar.gz").write_bytes(b"")
    (fleet.root / ".git" / "copy.cold").mkdir(parents=True)
    code, report = fleet.report()
    assert code == 0 and report["summary"]["total"] == 3
    assert [s["path"] for s in report["skipped"]] == [
        "clients/acme/acme-voice.cold.tar.gz", "clients/acme/acme-voice.rollback-0123456789ab"]
    assert "Not checked:" in fleet.run().out


def test_a_stray_rollback_record_does_not_hide_cartridges(fleet):
    (fleet.root / "acme" / "rollback.json").write_text("{}")
    code, report = fleet.report()
    assert code == 0 and report["summary"]["total"] == 3 and report["skipped"] == []


def link(path, target):
    path.symlink_to(target, target_is_directory=target.is_dir())
    return path


@posix
@pytest.mark.parametrize("probe", ["base", "base parent", "trust", "bundle", "bundle in folder", "subfolder",
                                   "target", "dangling bundle"])
def test_links_are_refused(fleet, probe):
    tmp = fleet.env.tmp
    options = {
        "base": lambda: dict(base=link(tmp / "l.gguf", fleet.env.base)),
        "base parent": lambda: dict(base=link(tmp / "l", tmp) / "base.gguf"),
        "trust": lambda: dict(trust=[link(tmp / "l.pub", fleet.env.trust_file)]),
        "bundle": lambda: dict(paths=[link(tmp / "l.cold", fleet.acme)]),
        "bundle in folder": lambda: link(fleet.root / "l.cold", fleet.acme) and {},
        "subfolder": lambda: link(fleet.root / "l", tmp) and {},
        "target": lambda: dict(paths=[link(tmp / "l", fleet.root)]),
        "dangling bundle": lambda: link(fleet.root / "l.cold", tmp / "gone") and {},
    }[probe]()
    result = fleet.run(**options)
    assert result.code == 2 and result.out == ""
    assert "FAIL:" in result.err and "not a link" in result.err


@posix
def test_linked_member_is_invalid(fleet):
    (fleet.acme / "NOTICE.txt").unlink()
    (fleet.acme / "NOTICE.txt").symlink_to(fleet.env.notice)
    entry = by_path(fleet.report()[1])["clients/acme/acme-voice.cold"]
    assert entry["status"] == "invalid" and "COLD-003" in codes(entry)


@pytest.mark.parametrize("options", [
    dict(paths=["clients/../clients"]), dict(base="clients/../base.gguf"), dict(trust=["clients/../creator.pub"]),
])
def test_parent_traversal_is_refused(fleet, options):
    result = fleet.run(**options)
    assert result.code == 2 and "must not contain '..'" in result.err


@pytest.mark.parametrize("options, message", [
    (dict(paths=["missing"]), "does not exist"),
    (dict(paths=["missing.cold"]), "does not exist"),
    (dict(paths=["base.gguf"]), "not a folder or a .cold cartridge"),
    (dict(base="missing.gguf"), "does not exist"),
    (dict(base="clients"), "regular file"),
    (dict(base="creator.pub"), "GGUF"),
    (dict(trust=["missing.pub"]), "does not exist"),
    (dict(trust=["creator.key"]), "expected '<creator>"),
])
def test_bad_input_exits_2(fleet, options, message):
    result = fleet.run(**options)
    assert result.code == 2 and message in result.err and result.out == ""


@pytest.mark.parametrize("argv", [[], ["clients", "--format", "yaml"], ["clients", "--nope"]])
def test_bad_usage_exits_2(fleet, argv, capsys):
    assert cli.main(["doctor", *argv]) == 2


@pytest.mark.parametrize("corrupt", [
    lambda p: (p / bundle.MANIFEST).write_bytes(b"\xff{"),
    lambda p: (p / bundle.MANIFEST).write_text('{"id": ["x"], "creator": ["x"], "files": 3, "base": []}'),
    lambda p: (p / "adapter.gguf").write_bytes(b"GGUF"),
    lambda p: [f.unlink() for f in p.iterdir()],
    lambda p: (shutil.rmtree(p), p.write_bytes(b"not a folder")),
])
def test_corrupt_cartridge_is_invalid_and_the_rest_are_still_checked(fleet, corrupt):
    corrupt(fleet.acme)
    code, report = fleet.report()
    assert code == 1 and report["summary"]["invalid"] == 1 and report["summary"]["healthy"] == 2
    assert by_path(report)["clients/acme/acme-voice.cold"]["status"] == "invalid"
    assert fleet.run().code == 1


@posix
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads everything")
@pytest.mark.parametrize("member", [bundle.MANIFEST, bundle.SIGNATURE, "adapter.gguf"])
def test_unreadable_member_is_invalid_without_leaking_the_host_path(fleet, member):
    os.chmod(fleet.acme / member, 0)
    result = fleet.run("--format", "json", paths=(fleet.root,), base=fleet.env.base, trust=(fleet.env.trust_file,))
    entry = by_path(json.loads(result.out))["acme/acme-voice.cold"]
    assert result.code == 1 and entry["status"] == "invalid"
    assert str(fleet.env.tmp) not in result.out


def test_absolute_inputs_leave_no_host_path_in_reports(fleet):
    options = dict(paths=(fleet.root, fleet.acme), trust=(fleet.env.trust_file,))
    flip(fleet.globex / "adapter.gguf")
    base = fleet.env.tmp / drifted_base(fleet)
    for fmt in ("json", "text"):
        result = fleet.run("--format", fmt, base=base, **options)
        assert result.code == 1 and "acme/acme-voice.cold" in result.out
        assert str(fleet.env.tmp) not in result.out and str(fleet.env.tmp.parent) not in result.out


def test_private_strings_inside_a_cartridge_are_not_repeated(fleet):
    adapter = write_gguf(fleet.env.tmp / "leaky.gguf", lora(), adapter=True, strings=[
        ("general.source", "/home/someone/data"), ("/home/someone/key", "x"), ("general.author", "someone@example.com")])
    source = fleet.skill / "adapter.gguf"
    source.write_bytes(adapter.read_bytes())
    entry = {"bytes": source.stat().st_size, "sha256": bundle.sha256_file(source)}
    fleet.env.resign(fleet.skill, lambda m: m["files"].update({"adapter.gguf": entry}))
    code, report = fleet.report()
    assert code == 1
    assert {"COLD-015", "COLD-016"} <= set(codes(by_path(report)["clients/acme/review-skill.cold"]))
    for out in (json.dumps(report), fleet.run().out):
        assert "/home/" not in out and "someone" not in out


def test_two_absolute_bundles_with_one_name_stay_apart(fleet):
    copy = fleet.env.tmp / "elsewhere" / fleet.acme.name
    shutil.copytree(fleet.acme, copy)
    code, report = fleet.report(paths=(fleet.acme, copy))
    assert code == 1 and list(by_path(report)) == ["acme-voice.cold", "acme-voice.cold#2"]
    assert [c["code"] for c in report["collisions"]] == ["duplicate_id"]


def test_empty_folder_passes_unless_strict(fleet):
    (fleet.env.tmp / "empty").mkdir()
    code, report = fleet.report(paths=("empty",))
    assert code == 0 and report["summary"]["total"] == 0 and report["empty_folders"] == ["empty"]
    assert "No .cold cartridges in empty" in fleet.run(paths=("empty",)).out
    assert fleet.run("--strict", paths=("empty",)).code == 1
    assert fleet.run("--strict", paths=("clients", "empty")).code == 1
    assert fleet.run("--strict").code == 0


@posix
def test_control_characters_in_names_are_escaped(fleet):
    (fleet.root / "bad\x1b[2Jname.cold").mkdir()
    result = fleet.run()
    assert result.code == 1 and "\x1b" not in result.out and "bad\\x1b[2Jname.cold" in result.out


def test_healthy_agrees_with_verify_and_certify(fleet):
    for path in (fleet.acme, fleet.skill, fleet.globex):
        assert bundle.verify(path, fleet.env.trust, fleet.env.base).base_checked
        assert conformance.certify(path, trust=fleet.env.trust)["status"] == "CONFORMANT"


def test_base_drift_advice_uses_actual_signing_trust_file_after_key_rotation(fleet, capsys):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    rotated = Ed25519PrivateKey.generate()
    creator = json.loads((fleet.acme / bundle.MANIFEST).read_text(encoding="utf-8"))["creator"]
    rotated_pub = fleet.env.tmp / "rotated.pub"
    rotated_pub.write_text(f"{creator} {rotated.public_key().public_bytes_raw().hex()}\n", encoding="utf-8")
    (fleet.acme / bundle.SIGNATURE).write_bytes(rotated.sign((fleet.acme / bundle.MANIFEST).read_bytes()))
    new_base = drifted_base(fleet)
    code, report = fleet.report(base=new_base, trust=("creator.pub", "rotated.pub"))
    assert code == 1
    entry = by_path(report)["clients/acme/acme-voice.cold"]
    assert entry["status"] == "base_drift"
    cmd = entry["recommendation"].removeprefix("Run: ").split(" (then repeat")[0]
    assert "--trust rotated.pub" in cmd
    assert cli.main(shlex.split(cmd)[1:]) == 0
