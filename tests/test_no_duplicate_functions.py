import ast
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = (ROOT / "loader" / "src" / "cold_cartridge", ROOT / "memory" / "coldmemory")
MIN_LINES = 5


def duplicate_functions(package):
    seen = defaultdict(list)
    for path in sorted(package.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno - node.lineno + 1 >= MIN_LINES:
                shape = ast.dump(ast.FunctionDef(name="_", args=node.args, body=node.body, decorator_list=[]))
                seen[shape].append(f"{path.relative_to(ROOT)}:{node.lineno} {node.name}")
    return [places for places in seen.values() if len(places) > 1]


def test_no_function_is_defined_twice_with_the_same_body():
    found = [places for package in PACKAGES for places in duplicate_functions(package)]
    assert not found, (
        "Same function body defined more than once. Move one copy to a module-level helper and call it from both:\n"
        + "\n".join("  " + ", ".join(places) for places in found)
    )
