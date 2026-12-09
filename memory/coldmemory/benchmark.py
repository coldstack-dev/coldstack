"""CPU benchmark on a synthetic company. It measures what evidence reaches an agent, not an LLM's answers."""

import base64
import hashlib
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from .cartridge_spec import compile_bundle
from .ingest import SUFFIXES, parse_source
from .verifier import NO_MATCH, WEAK, flat, terms

PROJECT = Path(__file__).resolve().parent.parent
FIXTURES = PROJECT / "tests/fixtures"
KINDS = {"engineering-vault": "obsidian", "operations-vault": "obsidian", "company-wiki": "notion",
         "atlas-service": "repo", "beacon-app": "repo"}
CANARIES = {
    "AWS_KEY": "AKIA" + "Q7ZP4MXW2LTN8VRB",
    "AWS_SECRET": base64.b64encode(hashlib.sha256(b"synthetic aws canary").digest()[:30]).decode("ascii"),
    "PASSWORD": "Fjord-4471-lamp",
    "DB_PASSWORD": "cobalt7Heron",
    "SLACK_HOOK": "https://hooks.slack.com/" + "services/T0CANARY0/B0CANARY0/q8Zr2Lw6Xc4Vb1Nm",
    "BEARER": "canary." + "7fQ2mZx9LkT4vB8nW3rY",
    "WIFI": "otter-harbour-93",
    "GITHUB": "ghp_" + "c4N4rY7Zq2Lm9Xv5Bn8Rs3Yd6Hc1Jf0Gp4Ka",
    "PRIVATE_KEY": "synthetic private key body",
    "ENV": "sk_live_" + "c4N4rY51HzQ8tW2pL6",
}
EDITS = (
    ("Decisions/Travel Time Cache.md", "two hours at night", "five hours at night",
     "How long do we cache travel times at night?", "What did we decide in Travel Time Cache?"),
    ("Areas/Release Train.md", "every Tuesday at eleven", "every Thursday at nine",
     "When does the release train leave?", "What is Release Train?"),
    ("Decisions/Payment Retries.md", "days three, seven and fourteen", "days two, five and ten",
     "On which days do we retry failed payments?", "What did we decide in Payment Retries?"),
)
DELETED = ("Areas/Glossary.md", "What is a dead leg?", "What is Glossary?")


def materialize(target):
    """Copy the fixture, plant canary secrets and make its repos real git repos. Return the source specs."""
    root = Path(target) / "synthetic_company"
    shutil.copytree(FIXTURES / "synthetic_company", root)
    values = CANARIES | {"PRIVATE_KEY": "-----BEGIN " + f"PRIVATE KEY-----\n{CANARIES['PRIVATE_KEY']}\n"
                                        "-----END " + "PRIVATE KEY-----",
                          "DB_URL": "postgres:" + f"//harbor:{CANARIES['DB_PASSWORD']}@db.internal:5432/events"}
    for path in documents(root):
        text = path.read_text()
        for name, value in values.items():
            text = text.replace("{{" + name + "}}", value)
        path.write_text(text)
    (root / "atlas-service/.env").write_text(f"PAYMENTS={CANARIES['ENV']}\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    for name, kind in KINDS.items():
        if kind == "repo":
            for command in (["init", "-q"], ["add", "-f", "."]):
                subprocess.run(["git", "-C", str(root / name), *command], check=True, capture_output=True, env=env)
    return root, [f"{kind}:{root / name}" for name, kind in KINDS.items()]


def documents(root):
    return sorted(p for p in root.rglob("*") if p.is_file() and p.suffix in SUFFIXES and ".git" not in p.parts)


class Client:
    """A small MCP client that talks to the real server process."""

    def __init__(self, store, *options, env=None):
        env = (os.environ if env is None else env) | {"PYTHONPATH": str(PROJECT), "PYTHONDONTWRITEBYTECODE": "1"}
        self.process = subprocess.Popen(
            [sys.executable, "-m", "coldmemory.mcp_server", "--store", str(store), "--local-unsigned", *options],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
        self.count = 0
        self.info = self.request("initialize", protocolVersion="2025-06-18", capabilities={},
                                 clientInfo={"name": "test", "version": "0"})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message):
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def request(self, method, **params):
        self.count += 1
        self.send({"jsonrpc": "2.0", "id": self.count, "method": method, "params": params})
        response = json.loads(self.process.stdout.readline())
        if response["id"] != self.count:
            raise RuntimeError("response id does not match the request")
        return response["result"]

    def call(self, name, **arguments):
        result = self.request("tools/call", name=name, arguments=arguments)
        return result["content"][0]["text"]

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.stdin.close()
        self.process.wait(timeout=10)
        self.process.stdout.close()


class NaiveRag:
    """Raw 800-character chunks with 100 characters of overlap, ranked by BM25. Returns the top five."""

    def __init__(self, texts, root):
        self.chunks = [f"{name}\n{text[start:start + 800]}" for name, text in texts
                       for start in range(0, max(1, len(text) - 100), 700)]
        self.counts = [Counter(terms(chunk.replace(str(root), ""))) for chunk in self.chunks]
        self.average = sum(c.total() for c in self.counts) / len(self.counts)
        self.found = Counter(term for counts in self.counts for term in counts)

    def ask(self, query):
        def score(counts):
            return sum(
                math.log(1 + (len(self.counts) - self.found[t] + 0.5) / (self.found[t] + 0.5)) * counts[t] * 2.2
                / (counts[t] + 1.2 * (0.25 + 0.75 * counts.total() / self.average)) for t in sorted(set(terms(query))))
        order = sorted(range(len(self.chunks)), key=lambda i: (-score(self.counts[i]), i))
        return "\n\n".join(self.chunks[i] for i in order[:5])


def tokens(text):
    return math.ceil(len(text) / 4)


def leaks(text):
    return sorted(name for name, value in CANARIES.items() if value in text)


def grade(cases, answers, root, setup, extra=""):
    """Score one arm. `setup` is the text an agent pays for once per session."""
    result = Counter()
    for case, answer in zip(cases, answers):
        kind = case["kind"]
        seen = flat(setup + "\n" + answer)
        result[f"{kind} total"] += 1
        if kind == "no-answer":
            result["abstained"] += answer.startswith(NO_MATCH)
            result["warned"] += answer.startswith((NO_MATCH, WEAK))
            continue
        result["answerable"] += 1
        file = str(root / case["key"])
        evidence = case["evidence"] in seen
        result["file"] += flat(file) in seen
        result["evidence"] += evidence
        result["doubted"] += answer.startswith((NO_MATCH, WEAK))
        if "old" in case:
            group = "unmarked" if kind == "stale-unmarked" else "marked"
            result[f"{group} total"] += 1
            result[f"{group} caught"] += evidence and case["old_text"] not in seen

    def short(text):
        return text.replace(str(root), "/memory")

    per_question = statistics.mean(tokens(short(a)) for a in answers)
    once = tokens(short(setup)) if setup else 0
    found = leaks("\n".join([setup, *answers, extra]))
    return dict(result) | {
        "setup_tokens": once, "question_tokens": round(per_question, 1), "one_question": round(once + per_question),
        "ten_questions": round(once + 10 * per_question), "leaked": found}


def live_edits(store, root):
    """Check edits and deletes made after compile. The first checks prove that recall was shown beforehand."""
    vault, result = root / "engineering-vault", Counter()
    recalls = [edit[4] for edit in EDITS] + [DELETED[2]]
    with Client(store, "--backend", "mock") as client:
        def shown(query):
            return "Synthesized Context (mock recall" in client.call("memory_ask", query=query, max_words=400)

        result["recall shown before edits"] = sum(map(shown, recalls))
        for name, old, new, _, _ in EDITS:
            path = vault / name
            text = path.read_text()
            if old not in text:
                raise RuntimeError(f"{name} does not contain the text to edit")
            path.write_text(text.replace(old, new))
        (vault / DELETED[0]).unlink()
        for _, old, new, query, _ in EDITS:
            answer = flat(client.call("memory_ask", query=query))
            result["new text returned"] += new in answer and old not in answer and "changed since compile" in answer
        result["recall shown after edits"] = sum(map(shown, recalls))
        result["deleted file cited"] = int(DELETED[0] in client.call("memory_ask", query=DELETED[1]))
        status = client.call("memory_status")
        result["status reports changes"] = int("changed (3)" in status and "deleted (1)" in status)
    return dict(result)


def run():
    sets = {name: json.loads((FIXTURES / f"benchmark_{name}.json").read_text()) for name in ("cases", "holdout")}
    queries = [case["query"] for cases in sets.values() for case in cases]
    results, times = {name: {} for name in sets}, {}

    def score(label, answers, setup, extra=""):
        start = 0
        for name, cases in sets.items():
            part = answers[start:start + len(cases)]
            start += len(cases)
            results[name][label] = grade(cases, part, root, setup, extra)

    with tempfile.TemporaryDirectory() as work:
        root, specs = materialize(work)
        store = Path(work) / "store"
        bundle = compile_bundle(store, "company", [parse_source(s) for s in specs])
        compiled = "\n".join(p.read_text() for p in sorted(bundle.path.iterdir()))

        texts = [(str(path), path.read_text()) for path in documents(root)]
        full = "\n\n".join(f"{name}\n{text}" for name, text in texts)
        rag = NaiveRag(texts, root)
        score("Full context", [""] * len(queries), full)
        score("Naive RAG (BM25, top 5)", [rag.ask(q) for q in queries], "")
        for label, backend in (("ColdMemory (disk only)", "disk"), ("ColdMemory (disk + mock recall)", "mock")):
            began = time.perf_counter()
            with Client(store, "--backend", backend) as client:
                times[f"{backend} start"] = [time.perf_counter() - began]
                setup = client.info["instructions"] + json.dumps(client.request("tools/list")["tools"])
                answers, spent = [], []
                for query in queries:
                    began = time.perf_counter()
                    answers.append(client.call("memory_ask", query=query))
                    spent.append(time.perf_counter() - began)
                times[f"{backend} first ask"], times[f"{backend} later asks"] = spent[:1], spent[1:]
                other = [client.call("memory_locate", topic=q) for q in queries]
                other += [client.call("memory_status"), client.call("memory_list_cartridges")]
            score(label, answers, setup, "\n".join([compiled, *other]))
            shown = sum("Synthesized Context (" in a for a in answers)
        edits = live_edits(store, root)
    metrics = {"corpus": {"files": len(texts), "notes": bundle.manifest["counts"]["notes"],
                          "train_rows": bundle.manifest["counts"]["train"], "val_rows": bundle.manifest["counts"]["val"],
                          "canaries": len(CANARIES)},
               "sets": results, "live_edits": edits, "mock_recall_shown": shown, "questions": len(queries)}
    return metrics, times


def report(metrics, times):
    corpus = metrics["corpus"]
    lines = [
        f"Corpus: {corpus['files']} documents, {corpus['canaries']} planted secrets, "
        f"{corpus['train_rows']} train rows and {corpus['val_rows']} validation rows.",
        "Token counts are estimates (characters / 4, rounded up). They exclude the agent's tool-call text."]
    titles = {"cases": "Development questions (used to fix the search)",
              "holdout": "Holdout questions (written before the fixes ran, then not tuned)"}

    for name, arms in metrics["sets"].items():
        def row(label, value):
            return f"| {label} | " + " | ".join(str(value(arm)) for arm in arms.values()) + " |"

        def part(done, total):
            return lambda arm: f"{arm.get(done, 0)}/{arm.get(total, 0)}"

        lines += [
            "", f"### {titles[name]}", "", "| Measure | " + " | ".join(arms) + " |", "|---|" + "---:|" * len(arms),
            row("Setup tokens per session", lambda a: a["setup_tokens"]),
            row("Mean tokens per question", lambda a: a["question_tokens"]),
            row("Total tokens, 1 question", lambda a: a["one_question"]),
            row("Total tokens, 10 questions", lambda a: a["ten_questions"]),
            row("Right file reached the agent", part("file", "answerable")),
            row("Right evidence reached the agent", part("evidence", "answerable")),
            row("Answer exists, but said \"no match\" or \"weak match\"", part("doubted", "answerable"))]
        if name == "cases":
            lines += [
                row("Marked old decisions: new one shown, old claim kept out", part("marked caught", "marked total")),
                row("Unmarked contradictions: new one shown, old claim kept out",
                    part("unmarked caught", "unmarked total"))]
        lines += [
            row("No answer exists: said \"no match\"", part("abstained", "no-answer total")),
            row("No answer exists: said \"no match\" or \"weak match\"", part("warned", "no-answer total")),
            row("Planted secrets kept out", lambda a: f"{corpus['canaries'] - len(a['leaked'])}/{corpus['canaries']}")]

    lines += [
        "", "Edits made after compile (ColdMemory, mock recall): "
        + "; ".join(f"{name}: {value}" for name, value in metrics["live_edits"].items()) + ".",
        f"Mock recall shown: {metrics['mock_recall_shown']}/{metrics['questions']} questions.",
        "", "| Timing (real MCP process) | p50 ms | p95 ms | max ms | n |", "|---|---:|---:|---:|---:|"]
    for name, values in times.items():
        ordered = sorted(v * 1000 for v in values)
        p95 = ordered[math.ceil(0.95 * len(ordered)) - 1]
        lines.append(f"| {name} | {statistics.median(ordered):.1f} | {p95:.1f} | {ordered[-1]:.1f} | {len(ordered)} |")
    digest = hashlib.sha256(json.dumps(metrics, sort_keys=True).encode()).hexdigest()
    return "\n".join([*lines, "", f"Results SHA-256 without timings: `{digest}`"])


if __name__ == "__main__":
    print(report(*run()))
