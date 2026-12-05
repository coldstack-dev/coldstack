import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
USES = re.compile(r"""^\s*(?:-\s*)?uses:\s*['"]?([^'"\s#]+)""")
SHA = re.compile(r"^[0-9a-f]{40}$")


def test_github_actions_are_pinned_to_a_commit_sha():
    unpinned = []
    for path in sorted((*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml"))):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            match = USES.search(line.split("#", 1)[0])
            if not match:
                continue
            uses = match.group(1)
            if uses.startswith("./") or uses.startswith("docker://"):
                continue
            _, at, ref = uses.rpartition("@")
            if not at or not SHA.fullmatch(ref):
                unpinned.append(f"{path.relative_to(ROOT)}:{lineno}: {uses}")
    assert not unpinned, (
        "Pin every GitHub Action to a 40-character commit SHA, with the tag in a trailing comment "
        "(for example uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0):\n"
        + "\n".join(f"  {item}" for item in unpinned)
    )
