"""v0.7.6 release hygiene: package/registry/plugin versions stay in sync and README documents OS-user scope boundary."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_versions_are_in_sync():
    import coldmemory

    assert coldmemory.__version__ == "0.7.6"
    manifest = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert manifest["version"] == "0.7.6"
    assert [pkg["version"] for pkg in manifest["packages"]] == ["0.7.6"]
    assert "local-first" not in manifest["description"].lower()
    plugin = (ROOT / "integrations/hermes/coldmemory/plugin.yaml").read_text(encoding="utf-8")
    assert "version: 0.7.6" in plugin


def test_readme_documents_wsl_and_os_user_scope_boundary():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Windows (via WSL)" in readme
    assert "separate OS accounts for an OS-level boundary" in readme


def test_readme_does_not_advertise_unavailable_train_cli():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "coldmemory train" not in readme
    assert "This public package has no training code." in readme
    assert "PyPI installs do not ship `tests/fixtures`" in readme
    assert "From a GitHub source checkout (`coldstack/memory`), run the cross-tool demo script" in readme
