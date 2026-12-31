import json
import os
import shlex
import stat
import sys
from types import SimpleNamespace

import pytest

from cold_cartridge import bundle, cli, conformance, upgrade_base
from conftest import TARGET, _string, write_gguf
from test_eval_receipt import LIMIT_CASES, _policy_receipt, _regression_receipt, _sample_receipt

OTHER = "blk.0.attn_k.weight"
SHAPES = [(TARGET, (5, 7)), (OTHER, (5, 3))]
PASS = [sys.executable, "-c", "pass"]
FAIL = [sys.executable, "-c", "raise SystemExit(3)"]
posix = pytest.mark.skipif(os.name == "nt", reason="POSIX modes and links")


def python(code):
    return [sys.executable, "-c", code]


def contents(path):
    return {p.name: p.read_bytes() for p in path.iterdir()}


@pytest.fixture
def up(env):
    path = env.make()
    folder = env.tmp / "new"
    folder.mkdir()
    new = write_gguf(folder / env.base.name, SHAPES, fields=[("tokenizer.chat_template", 8, _string("v3.5"))])

    def main(*extra, base=new, key=True, command=PASS):
        args = [str(path), "--base", str(base), "--trust", str(env.trust_file), *map(str, extra)]
        args += ["--key", str(env.tmp / "creator.key")] if key else []
        return cli.main(["upgrade-base", *args, *(["--", *command] if command else [])])

    def rollback(snapshot):
        return cli.main(["upgrade-base", str(path), "--rollback", str(snapshot), "--trust", str(env.trust_file)])

    snapshot = path.parent / f"alpha.rollback-{bundle.verify(path, env.trust).revision[:12]}"
    return SimpleNamespace(env=env, path=path, new=new, main=main, rollback=rollback, snapshot=snapshot,
                           before=contents(path))


def assert_untouched(up):
    assert contents(up.path) == up.before
    bundle.verify(up.path, up.env.trust, up.env.base)
    assert not [p.name for p in up.path.parent.iterdir() if p.name.startswith(".")]


def test_same_file_name_with_new_bytes_is_detected_by_dry_run(up, capsys):
    assert up.new.name == up.env.base.name
    assert up.main("--dry-run", "--old-base", up.env.base, key=False, command=None) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "DRY_RUN"
    assert report["base"]["old_sha256"] == bundle.sha256_file(up.env.base)
    assert report["base"]["new_sha256"] == bundle.sha256_file(up.new)
    assert report["base"]["changed_metadata"] == ["tokenizer.chat_template"]
    assert (report["base"]["added_tensors"], report["base"]["retyped_tensors"]) == (0, 0)
    assert not up.snapshot.exists()
    assert_untouched(up)


def test_unchanged_base_is_refused(up, capsys):
    assert up.main(base=up.env.base) == 1
    assert "the base is unchanged" in capsys.readouterr().err
    assert not up.snapshot.exists()


@pytest.mark.parametrize("tensors, options, message", [
    (SHAPES, {"arch": "llama"}, "architecture"),
    ([(TARGET, (5, 9)), (OTHER, (5, 3))], {}, "shape differs"),
    ([(OTHER, (5, 3))], {}, "tensor the base lacks"),
])
def test_base_the_adapter_does_not_fit_is_refused(up, capsys, tensors, options, message):
    write_gguf(up.new, tensors, **options)
    assert up.main() == 1
    err = capsys.readouterr().err
    assert "incompatible" in err and message in err
    assert not up.snapshot.exists()
    assert_untouched(up)


def test_file_that_is_not_gguf_is_refused(up, capsys):
    up.new.write_bytes(b"not a model")
    assert up.main() == 1
    assert "incompatible" in capsys.readouterr().err
    assert_untouched(up)


@pytest.mark.parametrize("tensors, message", [
    ([(TARGET, (5, 7))], "1 missing tensors"),
    ([(TARGET, (5, 7)), (OTHER, (5, 4))], "1 reshaped tensors"),
])
def test_old_base_exposes_changes_outside_the_adapter(up, capsys, tensors, message):
    write_gguf(up.new, tensors)
    assert up.main("--old-base", up.env.base) == 1
    assert message in capsys.readouterr().err
    assert_untouched(up)


def test_wrong_old_base_is_refused(up, capsys):
    assert up.main("--old-base", up.new) == 1
    assert "not the pinned old base" in capsys.readouterr().err


def test_passing_eval_re_signs_for_the_new_base(up, capfd):
    code = ("import os, pathlib; e = os.environ; assert all(pathlib.Path(e[k]).exists() for k in "
            "('COLD_BASE', 'COLD_ADAPTER', 'COLD_BUNDLE')); print('eval output')")
    assert up.main("--old-base", up.env.base, command=python(code)) == 0
    out, err = capfd.readouterr()
    report = json.loads(out)
    assert "eval output" in err
    assert (report["status"], report["conformance"], report["eval"]["exit_code"]) == ("UPGRADED", "19/19", 0)
    v = bundle.verify(up.path, up.env.trust, up.new)
    old = json.loads(up.before[bundle.MANIFEST])
    old["base"]["sha256"] = bundle.sha256_file(up.new)
    assert v.manifest == old and v.revision == report["revision"] != report["old_revision"]
    with pytest.raises(bundle.BundleError, match="base model mismatch"):
        bundle.verify(up.path, up.env.trust, up.env.base)
    assert conformance.certify(up.path, trust=up.env.trust)["status"] == "CONFORMANT"
    assert sorted(p.name for p in up.path.parent.iterdir()) == ["alpha.cold", up.snapshot.name]


@pytest.mark.parametrize("swap", ["exchange", "two renames"])
def test_rollback_restores_the_exact_bundle_and_keeps_the_old_base(up, capsys, monkeypatch, swap):
    if swap == "two renames":
        monkeypatch.setattr(upgrade_base, "_exchange", lambda a, b: False)
    assert up.main("--old-base", up.env.base) == 0
    command = shlex.split(json.loads(capsys.readouterr().out)["rollback_command"])
    assert contents(up.path) != up.before
    old_base = up.env.base.read_bytes()
    up.env.base.write_bytes(up.new.read_bytes())
    assert cli.main(command[1:]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "ROLLED_BACK" and contents(up.path) == up.before
    kept = up.snapshot / "base.gguf"
    assert report["base"]["saved_copy"] == str(kept) and kept.read_bytes() == old_base
    bundle.verify(up.path, up.env.trust, kept)
    assert cli.main(command[1:]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "UNCHANGED"
    assert not [p.name for p in up.path.parent.iterdir() if p.name.startswith(".")]


@pytest.mark.skipif(sys.platform != "linux", reason="renameat2")
def test_linux_swaps_the_bundle_in_one_step(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    for path in (a, b):
        path.mkdir()
        (path / path.name).touch()
    if not upgrade_base._exchange(a, b):
        pytest.skip("this file system cannot exchange directories")
    assert os.listdir(a) == ["b"] and os.listdir(b) == ["a"]


def test_failing_eval_leaves_the_bundle_untouched_and_can_be_retried(up, capsys):
    assert up.main(command=FAIL) == 1
    out, err = capsys.readouterr()
    report = json.loads(out)
    assert (report["status"], report["eval"]["exit_code"]) == ("FAILED", 3)
    assert report["base"]["new_sha256"] == bundle.sha256_file(up.new)
    assert "--rollback" in report["rollback_command"] and "bundle was not changed" in err
    assert_untouched(up)
    assert up.main("--old-base", up.env.base) == 0
    assert bundle.sha256_file(up.snapshot / "base.gguf") == bundle.sha256_file(up.env.base)
    bundle.verify(up.path, up.env.trust, up.new)


def test_missing_eval_program_leaves_the_bundle_untouched(up, capsys):
    assert up.main(command=["no-such-eval-program"]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "FAILED"
    assert_untouched(up)


@pytest.mark.parametrize("options, message", [
    ({"command": None}, "eval command"), ({"key": False}, "--key"),
])
def test_nothing_is_signed_without_an_eval_and_a_key(up, capsys, options, message):
    assert up.main(**options) == 1
    assert message in capsys.readouterr().err
    assert not up.snapshot.exists()
    assert_untouched(up)


def test_untrusted_key_is_refused_before_the_eval(up, capsys):
    bundle.generate_key("tester", up.env.tmp / "other.key", up.env.tmp / "other.pub")
    assert up.main("--key", up.env.tmp / "other.key", key=False) == 1
    assert "not a trusted key" in capsys.readouterr().err
    assert not up.snapshot.exists()


def write_receipt(receipt):
    return python(f"import os; open(os.environ['COLD_EVAL_RECEIPT'], 'w').write({json.dumps(receipt)!r})")


def test_conformance_failure_after_a_passing_eval_is_not_installed(up, capsys):
    receipt = _sample_receipt(up.env.key.public_key(), base_sha256=bundle.sha256_file(up.new),
                              repro_cmd="run-eval --owner " + "@".join(("someone", "example.com")))
    assert up.main(command=write_receipt(receipt)) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["eval"]["exit_code"] == 0 and "COLD-016" in report["error"]
    assert_untouched(up)


def test_stale_eval_receipt_is_removed_or_replaced(up, capsys):
    env = up.env
    env.resign(up.path, lambda m: m.update(eval_receipt=_sample_receipt(env.key.public_key())))
    fresh = dict(_sample_receipt(env.key.public_key(), benchmark_id="new-base-check"),
                 base_sha256=bundle.sha256_file(up.new))
    del fresh["attestation"]
    snapshot = env.tmp / "snapshot"
    assert up.main("--snapshot-dir", snapshot, command=write_receipt(fresh)) == 0
    capsys.readouterr()
    assert bundle.verify(up.path, env.trust, up.new).eval_receipt["benchmark_id"] == "new-base-check"
    assert up.rollback(snapshot) == 0
    capsys.readouterr()
    assert up.main("--snapshot-dir", snapshot) == 0
    assert "old base" in json.loads(capsys.readouterr().out)["eval_receipt"]
    assert bundle.verify(up.path, env.trust, up.new).eval_receipt is None


COPY_OLD_RECEIPT = """
import json, os, pathlib
receipt = json.loads((pathlib.Path(os.environ["COLD_BUNDLE"]) / "manifest.v2.json").read_text())["eval_receipt"]
receipt.update({changes})
pathlib.Path(os.environ["COLD_EVAL_RECEIPT"]).write_text(json.dumps(receipt))
"""


@pytest.mark.parametrize("changes, message", [
    ("", "base_sha256"),
    ("base_sha256=None", "base_sha256"),
    ("base_sha256='0' * 64", "base_sha256"),
    ("base_sha256=os.environ['COLD_BASE_SHA256']", "copy of the old receipt"),
])
def test_eval_that_copies_the_old_receipt_is_refused(up, capsys, changes, message):
    up.env.resign(up.path, lambda m: m.update(eval_receipt=_sample_receipt(up.env.key.public_key())))
    up.before = contents(up.path)
    assert up.main(command=python(COPY_OLD_RECEIPT.replace("{changes}", changes))) == 1
    report = json.loads(capsys.readouterr().out)
    assert (report["status"], report["eval"]["exit_code"]) == ("FAILED", 0) and message in report["error"]
    assert_untouched(up)


def test_receipt_measured_on_the_old_base_is_refused(up, capsys):
    receipt = _sample_receipt(up.env.key.public_key(), base_sha256=bundle.sha256_file(up.env.base))
    assert up.main(command=write_receipt(receipt)) == 1
    assert "base_sha256" in json.loads(capsys.readouterr().out)["error"]
    assert_untouched(up)


def test_base_changed_during_the_eval_is_refused(up, capsys):
    assert up.main(command=python("import os; open(os.environ['COLD_BASE'], 'ab').write(b'x')")) == 1
    assert "new base changed" in json.loads(capsys.readouterr().out)["error"]
    assert_untouched(up)


def test_bundle_changed_during_the_eval_is_not_replaced(up, capsys):
    code = "import os; open(os.path.join(os.environ['COLD_BUNDLE'], 'LICENSE.txt'), 'w').write('edited')"
    assert up.main(command=python(code)) == 1
    assert "LICENSE.txt" in json.loads(capsys.readouterr().out)["error"]
    assert (up.path / "LICENSE.txt").read_text() == "edited"
    assert (up.path / bundle.MANIFEST).read_bytes() == up.before[bundle.MANIFEST]


@pytest.mark.parametrize("fail_at", ["exchange", "second rename"])
def test_failed_swap_puts_the_old_bundle_back(up, capsys, monkeypatch, fail_at):
    def no_exchange(a, b):
        if fail_at == "exchange":
            raise OSError("disk error")
        return False
    rename = os.rename

    def broken(a, b):
        if fail_at == "second rename" and str(b) == str(up.path) and ".partial" in str(a):
            raise OSError("disk error")
        rename(a, b)
    monkeypatch.setattr(upgrade_base, "_exchange", no_exchange)
    monkeypatch.setattr(upgrade_base.os, "rename", broken)
    assert up.main() == 1
    assert "disk error" in json.loads(capsys.readouterr().out)["error"]
    assert_untouched(up)


@posix
def test_snapshot_is_owner_only_and_bundle_modes_survive(up, capsys):
    up.path.chmod(0o755)
    for member in up.path.iterdir():
        member.chmod(0o644)
    assert up.main("--old-base", up.env.base) == 0
    for path in (up.snapshot, *up.snapshot.rglob("*")):
        assert stat.S_IMODE(path.lstat().st_mode) == (0o700 if path.is_dir() else 0o600), path
    assert stat.S_IMODE(up.path.stat().st_mode) == 0o755
    assert {stat.S_IMODE(p.stat().st_mode) for p in up.path.iterdir()} == {0o644}


@posix
def test_symlinked_bundle_and_snapshot_targets_are_refused(up, capsys):
    real = up.path.rename(up.env.tmp / "real.cold")
    up.path.symlink_to(real)
    assert up.main() == 1
    up.path.unlink()
    real.rename(up.path)
    up.snapshot.symlink_to(up.env.tmp / "new")
    assert up.main() == 1
    assert "not a link" in capsys.readouterr().err
    assert [p.name for p in (up.env.tmp / "new").iterdir()] == [up.new.name]
    up.snapshot.unlink()
    assert_untouched(up)


@posix
@pytest.mark.parametrize("linked", ["file", "parent"])
@pytest.mark.parametrize("option", ["--base", "--old-base"])
def test_symlinked_bases_are_refused(up, capsys, option, linked):
    real = up.new if option == "--base" else up.env.base
    link = up.env.tmp / "link"
    link.symlink_to(real if linked == "file" else real.parent)
    given = link if linked == "file" else link / real.name
    options = {"base": given} if option == "--base" else {}
    extra = () if option == "--base" else ("--old-base", given)
    for dry_run in ((), ("--dry-run",)):
        assert up.main(*extra, *dry_run, **options) == 1
        err = capsys.readouterr().err
        assert option in err and "not a link" in err
    assert not up.snapshot.exists()
    assert_untouched(up)


def replace_with_link(path):
    moved = path.rename(path.with_name("moved.gguf"))
    path.symlink_to(moved)


@posix
def test_base_replaced_by_a_link_during_the_eval_is_refused(up, capsys):
    code = "import os; p = os.environ['COLD_BASE']; os.rename(p, p + '.moved'); os.symlink(p + '.moved', p)"
    assert up.main(command=python(code)) == 1
    error = json.loads(capsys.readouterr().out)["error"]
    assert "--base" in error and "not a link" in error
    assert_untouched(up)


@posix
@pytest.mark.parametrize("option", ["--base", "--old-base"])
def test_base_replaced_by_a_link_after_hashing_is_not_indexed(up, capsys, monkeypatch, option):
    compare = upgrade_base.compare_bases

    def swapped(adapter_index, new, old=None):
        replace_with_link(new if option == "--base" else old)
        return compare(adapter_index, new, old)
    monkeypatch.setattr(upgrade_base, "compare_bases", swapped)
    assert up.main("--old-base", up.env.base) == 1
    err = capsys.readouterr().err
    assert option in err and "not a link" in err
    assert not up.snapshot.exists() and contents(up.path) == up.before


@posix
def test_old_base_replaced_by_a_link_is_not_copied(up):
    revision = bundle.verify(up.path, up.env.trust).revision
    replace_with_link(up.env.base)
    with pytest.raises(bundle.BundleError, match="--old-base.*not a link"):
        upgrade_base.take_snapshot(up.snapshot, up.path, revision, up.env.trust, old_base=up.env.base)
    assert sorted(p.name for p in up.snapshot.iterdir()) == ["alpha.cold", "rollback.json"]


@posix
@pytest.mark.parametrize("mode", ["--rollback", "--snapshot-dir"])
@pytest.mark.parametrize("bad", ["linked parent", "linked grandparent", "dot dot"])
def test_snapshot_paths_with_links_or_dot_dot_are_refused(up, capsys, mode, bad):
    folder = up.env.tmp / "saved" / "deep"
    folder.mkdir(parents=True)
    good = folder / "snapshot"
    link = up.env.tmp / "link"
    if bad == "linked parent":
        link.symlink_to(folder)
        given = link / "snapshot"
    elif bad == "linked grandparent":
        link.symlink_to(folder.parent)
        given = link / "deep" / "snapshot"
    else:
        given = folder / ".." / "deep" / "snapshot"
    if mode == "--rollback":
        assert up.main("--snapshot-dir", good) == 0
    before, siblings = contents(up.path), sorted(up.path.parent.iterdir())
    capsys.readouterr()
    assert (up.rollback(given) if mode == "--rollback" else up.main("--snapshot-dir", given)) == 1
    assert ("'..'" if bad == "dot dot" else "not a link") in capsys.readouterr().err
    assert contents(up.path) == before and sorted(up.path.parent.iterdir()) == siblings
    assert good.exists() == (mode == "--rollback")


def test_bundle_given_through_dot_dot_still_gets_a_usable_rollback_command(up, capsys, monkeypatch):
    monkeypatch.chdir(up.new.parent)
    assert cli.main(["upgrade-base", os.path.join("..", "bundles", "alpha.cold"), "--base", up.new.name,
                     "--trust", str(up.env.trust_file), "--key", str(up.env.tmp / "creator.key"), "--", *PASS]) == 0
    command = shlex.split(json.loads(capsys.readouterr().out)["rollback_command"])
    assert cli.main(command[1:]) == 0
    assert contents(up.path) == up.before


def test_snapshot_inside_the_bundle_is_refused(up, capsys):
    assert up.main("--snapshot-dir", up.path / "saved") == 1
    assert "inside the bundle" in capsys.readouterr().err
    assert_untouched(up)


def edit_record(snapshot, **changes):
    record = json.loads((snapshot / "rollback.json").read_text())
    (snapshot / "rollback.json").write_text(json.dumps(dict(record, **changes)))


@pytest.mark.parametrize("changes, message", [
    ({"id": "../alpha"}, "invalid rollback.json"),
    ({"id": "/alpha"}, "invalid rollback.json"),
    ({"revision": "0" * 64}, "does not match"),
    ({"base_sha256": "0" * 64}, "does not match"),
    ({"extra": 1}, "expected exactly these fields"),
])
def test_edited_rollback_record_is_refused(up, capsys, changes, message):
    assert up.main() == 0
    upgraded = contents(up.path)
    edit_record(up.snapshot, **changes)
    assert up.rollback(up.snapshot) == 1
    assert message in capsys.readouterr().err
    assert contents(up.path) == upgraded


@posix
@pytest.mark.parametrize("member", ["rollback.json", "base.gguf", "alpha.cold", "alpha.cold/adapter.gguf", ""])
def test_links_in_a_snapshot_are_refused(up, capsys, member):
    assert up.main("--old-base", up.env.base) == 0
    upgraded = contents(up.path)
    target = up.snapshot / member
    moved = target.rename(up.env.tmp / "moved.cold")
    target.symlink_to(moved)
    assert up.rollback(up.snapshot) == 1
    assert contents(up.path) == upgraded


@posix
def test_snapshot_others_can_open_is_refused(up, capsys):
    assert up.main() == 0
    up.snapshot.chmod(0o755)
    assert up.rollback(up.snapshot) == 1
    assert "0700" in capsys.readouterr().err


@posix
@pytest.mark.parametrize("member, mode", [
    ("base.gguf", 0o644), ("base.gguf", 0o620), ("rollback.json", 0o640), ("alpha.cold", 0o755),
    ("alpha.cold/adapter.gguf", 0o644), ("alpha.cold/manifest.v2.sig", 0o604),
])
def test_snapshot_member_others_can_open_is_refused(up, capsys, member, mode):
    assert up.main("--old-base", up.env.base) == 0
    upgraded = contents(up.path)
    (up.snapshot / member).chmod(mode)
    capsys.readouterr()
    assert up.rollback(up.snapshot) == 1
    err = capsys.readouterr().err
    assert member.split("/")[-1] in err and ("0700" if member == "alpha.cold" else "0600") in err
    assert contents(up.path) == upgraded


def test_tampered_snapshot_is_refused(up, capsys):
    assert up.main() == 0
    upgraded = contents(up.path)
    (up.snapshot / "alpha.cold" / "NOTICE.txt").write_text("changed")
    assert up.rollback(up.snapshot) == 1
    assert contents(up.path) == upgraded


def test_rollback_repairs_a_missing_or_damaged_bundle_but_not_other_folders(up, capsys):
    assert up.main() == 0
    (up.path / bundle.SIGNATURE).write_bytes(b"damaged")
    assert up.rollback(up.snapshot) == 0
    assert contents(up.path) == up.before
    up.path.rename(up.env.tmp / "elsewhere.cold")
    assert up.rollback(up.snapshot) == 0
    assert contents(up.path) == up.before
    (up.path / "my-notes.txt").write_text("keep")
    assert up.rollback(up.snapshot) == 1
    assert "my-notes.txt" in capsys.readouterr().err and (up.path / "my-notes.txt").read_text() == "keep"


def test_rollback_refuses_another_cartridge(up, capsys):
    assert up.main() == 0
    beta = up.env.make("beta")
    before = contents(beta)
    assert cli.main(["upgrade-base", str(beta), "--rollback", str(up.snapshot),
                     "--trust", str(up.env.trust_file)]) == 1
    assert "not beta.cold" in capsys.readouterr().err and contents(beta) == before


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_upgrade_requires_regressions_for_new_base_only(up, capsys, fmt):
    receipt = _regression_receipt(up.env, up.new)
    receipt["base_sha256"] = bundle.sha256_file(up.new)
    assert up.main("--require-safety-eval", "--format", fmt, command=write_receipt(receipt)) == 0
    out = capsys.readouterr().out
    if fmt == "json":
        report = json.loads(out)
        assert report["safety_regression"] == receipt["safety_regression"]
        assert report["off_task_regression"] == receipt["off_task_regression"]
    else:
        assert "refusal_delta=+0.05" in out and "off_task_delta=+0.05" in out
    bundle.verify(up.path, up.env.trust, up.new, require_safety_eval=True)


@pytest.mark.parametrize("failure", ["no_receipt", "missing_block", "base_model_sha256", "adapter_sha256", "off_task_drop"])
def test_passing_eval_cannot_install_failed_regression(up, capsys, failure):
    receipt = _regression_receipt(up.env, up.new)
    receipt["base_sha256"] = bundle.sha256_file(up.new)
    if failure == "missing_block":
        del receipt["off_task_regression"]
    elif failure == "base_model_sha256":
        receipt["safety_regression"][failure] = bundle.sha256_file(up.env.base)
    elif failure == "adapter_sha256":
        receipt["off_task_regression"][failure] = "0" * 64
    elif failure == "off_task_drop":
        receipt["off_task_regression"]["off_task"].update(adapter_passed=4, delta=-0.15)
    required = failure in ("no_receipt", "missing_block")
    args = ["--require-safety-eval"] if required else []
    command = PASS if failure == "no_receipt" else write_receipt(receipt)
    assert up.main("--format", "json", *args, command=command) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "FAILED" and report["eval"]["exit_code"] == 0
    assert ("safety_eval_missing" if required else failure) in report["error"]
    assert_untouched(up)


@pytest.mark.parametrize("block,metric,limit,cap", LIMIT_CASES)
@pytest.mark.parametrize("case", ["tighten", "equal", "missing", "loosen"])
def test_upgrade_regression_limits(up, capsys, block, metric, limit, cap, case):
    change = round(float(cap) * 20) if case == "equal" else 4
    receipt = _policy_receipt(up.env, up.new, block, metric, limit, change)
    receipt["base_sha256"] = bundle.sha256_file(up.new)
    if case == "missing":
        del receipt[block]
    elif case == "loosen":
        receipt[block][limit] = 0.01
        cap = "0.5"
    flag = "--" + limit.replace("_", "-")
    assert up.main(flag, cap, command=write_receipt(receipt)) == (0 if case == "equal" else 1)
    report = json.loads(capsys.readouterr().out)
    if case == "equal":
        assert bundle.verify(up.path, up.env.trust, up.new).eval_receipt[block][limit] == 0.5
    else:
        assert report["eval"]["exit_code"] == 0
        assert ("safety_eval_missing" if case == "missing" else f"exceeds {limit}=") in report["error"]
        assert_untouched(up)


@pytest.mark.parametrize("flag", ["--max-refusal-drop", "--max-false-refusal-increase", "--max-off-task-drop"])
def test_rollback_rejects_caller_limits(up, capsys, flag):
    assert cli.main(["upgrade-base", str(up.path), "--rollback", str(up.snapshot), flag, "0"]) == 2
    assert "--rollback" in capsys.readouterr().err
    assert_untouched(up)


def test_zero_limit_requires_a_fresh_receipt(up, capsys):
    args = ["--max-refusal-drop", "0"]
    assert up.main(*args, "--dry-run", key=False, command=None) == 1
    assert "safety_eval_missing" in capsys.readouterr().err
    assert up.main(*args) == 1
    assert "safety_eval_missing" in capsys.readouterr().err
    assert_untouched(up)
