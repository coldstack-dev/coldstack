import importlib.metadata
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

import coldmemory

ROOT = Path(__file__).resolve().parent.parent
GROUP = "hermes_agent.memory_providers"
TARGET = "coldmemory.hermes_provider:register"
STUB_AGENT = """
import sys, types
base = types.ModuleType("agent.memory_provider")
base.MemoryProvider = type("MemoryProvider", (), {})
sys.modules["agent"] = types.ModuleType("agent")
sys.modules["agent.memory_provider"] = base
"""


def _run(code, path, cwd=None, **extra):
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(map(str, path)), "PYTHONDONTWRITEBYTECODE": "1", **extra}
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, env=env, cwd=cwd)


@pytest.fixture(scope="module")
def wheel_dir(tmp_path_factory):
    try:
        version = importlib.metadata.version("setuptools")
    except importlib.metadata.PackageNotFoundError:
        version = "0"
    if tuple(int(part) for part in version.split(".")[:2] if part.isdigit()) < (70, 1):
        pytest.skip(f"setuptools>=70.1 is required to build a wheel offline (found {version})")
    tmp = tmp_path_factory.mktemp("wheel")
    src = tmp / "src"
    for rel in ("pyproject.toml", "README.md", "LICENSE", "skills/coldmemory/SKILL.md",
                "integrations/hermes/coldmemory/__init__.py", "integrations/hermes/coldmemory/plugin.yaml"):
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, src / rel)
    shutil.copytree(ROOT / "coldmemory", src / "coldmemory", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    built = subprocess.run([sys.executable, "-c", "import sys, setuptools.build_meta as b; b.build_wheel(sys.argv[1])",
                            str(tmp / "dist")], cwd=src, capture_output=True, text=True, timeout=180)
    assert built.returncode == 0, built.stderr
    wheel, = (tmp / "dist").glob("coldmemory-*.whl")
    unpacked = tmp / "site"
    zipfile.ZipFile(wheel).extractall(unpacked)
    return unpacked


def test_pyproject_declares_the_hermes_entry_point():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert meta["project"]["entry-points"] == {GROUP: {"coldmemory": TARGET}}


def test_provider_module_imports_without_hermes():
    result = _run("import sys, coldmemory.hermes_provider; assert 'agent' not in sys.modules; print('ok')", [ROOT])
    assert result.returncode == 0 and result.stdout.strip() == "ok", result.stderr


def test_installed_wheel_entry_point_registers_the_provider(wheel_dir):
    dist, = importlib.metadata.distributions(path=[str(wheel_dir)])
    eps = [ep for ep in dist.entry_points if ep.group == GROUP]
    assert [(ep.name, ep.value) for ep in eps] == [("coldmemory", TARGET)]
    result = _run(STUB_AGENT + f"""
import importlib.metadata, types
ep, = importlib.metadata.entry_points(group={GROUP!r}, name="coldmemory")
got = []
ep.load()(types.SimpleNamespace(register_memory_provider=got.append))
provider, = got
assert ep.name == "coldmemory" and provider.name == "coldmemory"
assert isinstance(provider, sys.modules["agent.memory_provider"].MemoryProvider)
print(provider.__class__.__module__)
""", [wheel_dir], cwd=wheel_dir)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "coldmemory.hermes_provider"


def test_real_hermes_discovers_and_loads_coldmemory(wheel_dir, tmp_path):
    hermes = os.environ.get("COLDMEMORY_HERMES_SRC")
    if not hermes:
        pytest.skip("set COLDMEMORY_HERMES_SRC to a Hermes checkout to run the live discovery check")
    probe = _run("import plugins.memory, agent.memory_provider", [hermes])
    assert probe.returncode == 0, probe.stderr
    store = tmp_path / "store"
    store.mkdir()
    result = _run("""
from plugins.memory import discover_memory_providers, find_provider_entry_point, load_memory_provider
from agent.memory_provider import MemoryProvider
found = {name: available for name, _, available in discover_memory_providers()}
assert found.get("coldmemory") is True, found
assert find_provider_entry_point("coldmemory").value == "coldmemory.hermes_provider:register"
provider = load_memory_provider("coldmemory")
assert isinstance(provider, MemoryProvider) and provider.name == "coldmemory"
assert [field["env_var"] for field in provider.get_config_schema()] == ["COLDMEMORY_STORE", "COLDMEMORY_SCOPE"]
print("ok")
""", [wheel_dir, hermes], cwd=hermes, HERMES_HOME=str(tmp_path / "hermes-home"), COLDMEMORY_STORE=str(store),
                  COLDMEMORY_SCOPE="private")
    assert result.returncode == 0 and result.stdout.strip().endswith("ok"), result.stderr


def test_provider_is_unavailable_for_a_scope_the_ledger_rejects(tmp_path):
    check = STUB_AGENT + "from coldmemory.hermes_provider import provider; print(provider().is_available())"
    for scope, available in (("private", "True"), ("Personal Notes", "False"), ("public", "False")):
        result = _run(check, [ROOT], COLDMEMORY_STORE=str(tmp_path), COLDMEMORY_SCOPE=scope)
        assert result.stdout.strip() == available, (scope, result.stderr)


def test_setup_offers_the_store_coldmemory_init_creates(tmp_path):
    check = STUB_AGENT + "from coldmemory.hermes_provider import provider; print(provider().get_config_schema()[0]['default'])"
    env = {key: value for key, value in os.environ.items() if key != "COLDMEMORY_STORE"}
    result = subprocess.run([sys.executable, "-c", check], capture_output=True, text=True, timeout=60,
                            env={**env, "PYTHONPATH": str(ROOT), "XDG_DATA_HOME": str(tmp_path)})
    assert result.stdout.strip() == str(tmp_path / "coldmemory"), result.stderr


def test_server_json_is_registry_ready():
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert server["$schema"] == "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
    assert server["name"] == "io.github.coldstack-dev/coldmemory"
    assert re.fullmatch(r"[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+", server["name"])
    assert 0 < len(server["description"]) <= 100 and len(server["title"]) <= 100
    assert server["version"] == coldmemory.__version__
    plugin_yaml = (ROOT / "integrations" / "hermes" / "coldmemory" / "plugin.yaml").read_text(encoding="utf-8")
    assert f"\nversion: {coldmemory.__version__}\n" in f"\n{plugin_yaml}\n"
    assert server["repository"] == {"url": "https://github.com/coldstack-dev/coldstack", "source": "github",
                                    "subfolder": "memory"}
    package, = server["packages"]
    assert package["registryType"] == "pypi" and package["identifier"] == "coldmemory"
    assert package["version"] == coldmemory.__version__ and package["transport"] == {"type": "stdio"}
    args = package["packageArguments"]
    assert [arg.get("value") for arg in args if arg["type"] == "positional"] == ["mcp", "--local-unsigned"]
    assert {arg["name"]: arg.get("value") for arg in args if arg["type"] == "named"} == {"--tools": "memory_ask",
                                                                                         "--store": None}
    assert "environmentVariables" not in package
    text = json.dumps(server).lower()
    assert re.findall(r"/home/[^/]+", text) == ["/home/you"] and "-private" not in text and "/tmp" not in text
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"<!-- mcp-name: {server['name']} -->\n" in readme


def test_server_json_arguments_start_the_mcp_server(tmp_path):
    package, = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))["packages"]
    argv = []
    for arg in package["packageArguments"]:
        argv += [arg["value"]] if arg["type"] == "positional" else [arg["name"], arg.get("value") or str(tmp_path)]
    request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    vault = ROOT / "tests/fixtures/synthetic_company/engineering-vault"
    subprocess.run([sys.executable, "-m", "coldmemory", "compile", "--store", str(tmp_path), "--id", "demo",
                    "--source", f"obsidian:{vault}"], check=True, capture_output=True, timeout=120, env=env)
    result = subprocess.run([sys.executable, "-m", "coldmemory", *argv], input=request, capture_output=True,
                            text=True, timeout=60, env=env)
    assert result.returncode == 0, result.stderr
    tools = json.loads(result.stdout.splitlines()[0])["result"]["tools"]
    assert [tool["name"] for tool in tools] == ["memory_ask"]


def test_readme_links_resolve_on_pypi():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    targets = re.findall(r"\]\(([^)\s]+)\)", readme) + re.findall(r"(?:src|href)=\"([^\"]+)\"", readme)
    assert targets
    relative = [target for target in targets if not re.match(r"(https?://|mailto:|#)", target)]
    assert relative == []
    base = "https://github.com/coldstack-dev/coldstack/blob/main/memory/"
    for target in targets:
        if target.startswith(base):
            assert (ROOT / target[len(base):].split("#")[0]).is_file(), target
