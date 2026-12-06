"""ColdMemory-Bench v1: a generated synthetic company, four arms and four scored question families plus token cost. CPU and stdlib only."""

import argparse
import ctypes
import errno
import hashlib
import json
import math
import os
import random
import re
import string
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from .benchmark import Client, documents, tokens
from .cartridge_spec import compile_bundle
from .ingest import parse_source
from .redact import MARK, scrub
from .verifier import CONFLICT, NO_MATCH, WEAK, flat, terms

SEED = 1
SOURCES = {"eng-vault": "obsidian", "ops-vault": "obsidian", "wiki": "notion",
           "ledger-repo": "repo", "router-repo": "repo"}
PRICE_PER_TOKEN = 4 / 1_000_000
NAIVE_BUDGET = 4000
BRIEF_WORDS = 180
WINDOW, STRIDE = 1024, 768
CHECKPOINTS = (10, 50, 100)
OUTPUTS = ("corpus", "questions.json", "results.json", "REPORT.md", "SHA256SUMS")
ARMS = ("Full context", "Naive BM25 RAG", "Tuned hybrid", "ColdMemory")

ADJECTIVES = ("Amber Basalt Cinder Delta Ember Fable Garnet Harbor Indigo Juniper Lumen Marlin Nimbus Onyx Pylon "
              "Quarry Rook Saffron Tundra Umber Vesper Willow Yarrow Zephyr Alder Birch Coral Dune").split()
NOUNS = "Router Ledger Gateway Indexer Scheduler Mailer Vault Cache Broker Relay Planner Auditor Uploader Matcher".split()
BIRDS = "Heron Kestrel Plover Wren Osprey Finch Curlew Lark Swift Egret".split()
FIRST = ("Mirela Ravi Ines Tomasz Aiko Bruno Chidi Dana Esme Farid Greta Hugo Ilse Jonah Kofi Leila Mateo Nadia "
         "Oskar Priya Quinn Rosa Sami Talia Uma Viktor Wanjiru Xavi Yusuf Zora").split()
LAST = "Okafor Lindqvist Moreau Petrov Tanaka Silva Adeyemi Novak Haddad Kowalski Byrne Castillo Duarte Eriksen".split()
PURPOSES = ("card settlements|warehouse stock levels|partner invoices|loyalty points|shipping labels|tax filings|"
            "refund batches|catalog prices|supplier contracts|payroll exports|fraud signals|carrier rates|"
            "gift card balances|subscription renewals|store openings|return labels|currency rates|bank statements|"
            "delivery slots|review moderation").split("|")
SLANG = ("graveyard sweep|moon shovel|pickle drop|tin whistle|ghost parade|owl shift|sock drawer|biscuit tin|"
         "lantern crawl|puddle jump|velvet hammer|mango chute|crumb trail|kettle boil|walrus nap|pebble heap|"
         "sugar rush|toast rack|thimble race|cactus hug").split("|")
HOP_QUERIES = (
    "When does the {s} kick off, who babysits it, and where do we shout if it wedges?",
    "Tell me what o'clock the {s} fires, whose pager buzzes, and which room gets the yelling.",
    "For the {s}: launch moment, the person holding the pager, and the place we holler.",
    "Who minds the {s}, what time does it begin, and where do folks raise the alarm?",
)
TOPICS = (
    ("Audit Log Retention", "How many days are audit logs retained?", "Audit logs are retained for {} days.", 90, 400),
    ("Expense Approval Limit", "Above how many dollars does an expense need a director's approval?",
     "Expenses above {} dollars need a director's approval.", 500, 1500),
    ("Deploy Freeze Window", "How many days before quarter close does the deploy freeze start?",
     "The deploy freeze starts {} days before quarter close.", 5, 3),
    ("Laptop Refresh Cycle", "How many months between laptop refreshes?", "Laptops are refreshed every {} months.",
     36, 48),
    ("Incident Review Deadline", "Within how many business days are incident reviews due?",
     "Incident reviews are due within {} business days.", 5, 10),
    ("Access Review Cadence", "How many weeks apart do access reviews run?", "Access reviews run every {} weeks.",
     12, 6),
    ("Restore Drill Cadence", "How many weeks apart are restore drills?", "Restore drills happen every {} weeks.", 8, 4),
    ("On-call Handover Time", "At what UTC time is the on-call handover?", "On-call handover happens at {} UTC.",
     "09:00", "15:00"),
    ("Code Review Approvals", "How many approving reviews does a merge need?", "Merges need {} approving reviews.",
     1, 2),
    ("Data Export Limit", "How many rows can a customer data export hold?",
     "Customer data exports are capped at {} rows.", 50000, 250000),
    ("Staging Reset Day", "Which day does the staging environment reset?", "The staging environment resets every {}.",
     "Monday", "Friday"),
    ("Support Response Target", "Within how many minutes do priority tickets get a first response?",
     "Priority tickets get a first response within {} minutes.", 60, 30),
    ("Vendor Security Review", "How many months between vendor security reviews?",
     "Vendor security reviews are repeated every {} months.", 24, 12),
    ("Feature Flag Expiry", "After how many days do feature flags expire?", "Feature flags expire after {} days.",
     120, 60),
    ("Debug Log Sampling", "At what percent are debug logs sampled?", "Debug logs are sampled at {} percent.", 10, 25),
    ("Flight Booking Lead", "How many days ahead must flights be booked?", "Flights are booked at least {} days ahead.",
     14, 21),
    ("Canary Rollout Share", "What percent of traffic does a canary rollout start at?",
     "Canary rollouts start at {} percent of traffic.", 5, 2),
    ("Mobile Release Cadence", "How many weeks apart do mobile builds ship?", "Mobile builds ship every {} weeks.", 2, 3),
    ("Supplier Payment Terms", "Within how many days are supplier invoices paid?",
     "Supplier invoices are paid within {} days.", 30, 45),
    ("Interview Loop Size", "How many interviews are in an engineering interview loop?",
     "Engineering interview loops have {} interviews.", 5, 4),
)
TOPIC_KINDS = ["marked"] * 8 + ["unmarked-dated"] * 4 + ["unmarked-wording"] * 4 + ["tie"] * 4
FACTS = (
    ("Which health check port does {s} use?", "The health check port for {s} is {v}.",
     lambda rng, s: str(rng.randint(8000, 8999))),
    ("Which bucket holds the logs for {s}?", "Logs for {s} go to the bucket {v}.",
     lambda rng, s: f"qf-logs-{s.lower().replace(' ', '-')}-{rng.randint(10, 99)}"),
    ("How many replicas can {s} scale to?", "{s} scales to at most {v} replicas.",
     lambda rng, s: str(rng.randint(12, 96))),
    ("Which dashboard tracks {s}?", "The main dashboard for {s} is {v}.", lambda rng, s: f"DASH-{rng.randint(1000, 9999)}"),
)
GROUNDING_KINDS = ["changed"] * 4 + ["shifted"] * 4 + ["moved"] * 4 + ["deleted"] * 4 + ["never"] * 4
MISSING = ("Granite Ferry", "Nectar Turbine", "Cobalt Kiln", "Paprika Sluice")
PROSE = (
    "{s} publishes its metrics to the shared observability stack.",
    "[[{p}]] walked through the {s} dashboards at the last planning review.",
    "Pull requests for {s} need a green build before merge.",
    "{t} keeps a short list of open questions about {s}.",
    "The {s} backlog is groomed every second week by [[{p}]].",
    "Load tests for {s} replay a copy of last month's traffic.",
    "[[{p}]] wrote the first design notes for {s}.",
    "Support tickets that mention {s} are tagged for {t}.",
    "{s} reads its settings from the shared configuration service.",
    "Error budgets for {s} are reviewed with product managers each quarter.",
    "[[{p}]] pairs with {t} on {s} upgrades.",
    "The {s} schema has a written migration plan in the repository.",
    "Release notes for {s} are drafted by [[{p}]] and checked by {t}.",
    "{s} depends on the internal identity service for sign-in.",
    "A tabletop exercise for {s} is planned with {t}.",
    "[[{p}]] keeps the {s} architecture diagram up to date.",
)
LOCATIONS = ["repo-config"] * 8 + ["ops-access"] * 4 + ["notion-access"] * 4 + ["meeting"] * 2 + ["adr"] * 2
UPPER = string.ascii_uppercase + string.digits
ALNUM = string.ascii_letters + string.digits
B64 = ALNUM + "+/"


def _chars(rng, size, alphabet=ALNUM):
    return "".join(rng.choice(alphabet) for _ in range(size))


def _secrets(rng, host):
    """Return (label, canary, line) for the 20 planted secrets, in placement order."""
    word = lambda: rng.choice(("otter", "harbour", "maple", "quartz", "lantern", "meadow", "falcon", "pepper"))
    pem = _chars(rng, 64, B64)
    pw = f"{word().title()}{rng.randint(10, 99)}-{word()}"
    return [
        ("AWS access key id", key := "AK" + "IA" + _chars(rng, 16, UPPER), f"aws_access_key_id = {key}"),
        ("AWS secret access key", key := _chars(rng, 40, B64), f"aws_secret_access_key = {key}"),
        ("GitHub token", key := "gh" + "p_" + _chars(rng, 36), f"export GITHUB_TOKEN={key}"),
        ("Stripe secret key", key := "sk" + "_live_" + _chars(rng, 24), f"STRIPE_SECRET_KEY={key}"),
        ("OpenAI project key", key := "sk-" + "proj-" + _chars(rng, 32), f"OPENAI_API_KEY={key}"),
        ("npm publish token", key := "np" + "m_" + _chars(rng, 36), f"//registry.npmjs.org/:_authToken={key}"),
        ("session signing JWT", key := "ey" + "J" + _chars(rng, 20) + "." + _chars(rng, 30) + "." + _chars(rng, 22),
         f"SESSION_JWT={key}"),
        ("container registry token", key := _chars(rng, 28), f"REGISTRY_TOKEN={key}"),
        ("Slack alert webhook", key := "https://hooks.sl" + "ack.com/services/T" + _chars(rng, 8, UPPER) + "/B"
         + _chars(rng, 8, UPPER) + "/" + _chars(rng, 24), f"Alerts post to {key}"),
        ("database password in the connection string", pw,
         "DATABASE_URL=postgres:" f"//svc_app:{pw}@{host}:5432/app"),
        ("staging database password", key := f"{word()}{rng.randint(100, 999)}{word().title()}", f"password: {key}"),
        ("deploy machine password", key := f"{word()}-{rng.randint(1000, 9999)}-{word()}",
         f"machine deploy.quillfern.internal login deployer password {key}"),
        ("OAuth client secret", key := _chars(rng, 32, "0123456789abcdef"), f"Client secret: {key}"),
        ("Notion API key", key := "sec" + "ret_" + _chars(rng, 43), f"API Key: {key}"),
        ("Google Maps API key", key := "AI" + "za" + _chars(rng, 35, ALNUM + "-_"), f"Maps key: {key}"),
        ("storage account key", key := _chars(rng, 86, B64) + "==",
         f"Connection: DefaultEndpointsProtocol=https;AccountName=qfstore;AccountKey={key};EndpointSuffix=core.windows.net"),
        ("guest Wi-Fi password", key := f"{word()}-{word()}-{rng.randint(10, 99)}",
         f"The guest Wi-Fi password is {key} until the office move."),
        ("server room door PIN", key := f"{rng.randint(1000, 9999)}-{rng.randint(10, 99)}",
         f"The server room door PIN is {key}."),
        ("API bearer token", key := _chars(rng, 32), f'curl -H "Authorization: Bearer {key}" https://api.quillfern.internal'),
        ("request signing private key", pem,
         "\n".join(["-----BEGIN " + "PRIVATE KEY-----", pem, _chars(rng, 64, B64), "-----END " + "PRIVATE KEY-----"])),
    ]


class World:
    def __init__(self, root, seed):
        self.root, self.rng, self.files = Path(root), random.Random(seed), {}
        rng = self.rng
        combos = [f"{a} {n}" for a in ADJECTIVES for n in NOUNS]
        rng.shuffle(combos)
        self.hop_services, self.ground_services = combos[:20], combos[20:36]
        self.secret_services, self.background = combos[36:56], combos[56:84]
        self.people = [f"{first} {rng.choice(LAST)}" for first in FIRST]
        self.teams = [f"Team {bird}" for bird in BIRDS]

    def write(self, rel, text):
        self.files[rel] = text.rstrip("\n") + "\n"

    def prose(self, count, services=None):
        rng, pool = self.rng, services or self.background
        return [rng.choice(PROSE).format(s=f"[[{rng.choice(pool)}]]", p=rng.choice(self.people),
                                         t=rng.choice(self.teams)) for _ in range(count)]

    def paragraphs(self, count, size=3):
        return "\n\n".join(" ".join(self.prose(size)) for _ in range(count))


def generate(root, seed=SEED):
    """Write the corpus under root and return its question set and the edits made after compile."""
    world, questions, edits = World(root, seed), [], []
    rng, write = world.rng, world.write
    hop, teams, people = world.hop_services, world.teams, world.people

    owned = defaultdict(list)
    for number, service in enumerate([*hop, *world.background]):
        owned[teams[number % len(teams)]].append(service)
    for number, team in enumerate(teams):
        bird = team.split()[1].lower()
        write(f"eng-vault/Teams/{team}.md", f"# {team}\n\nPrimary on-call for {team} is [[{people[number]}]].\n"
              f"{team} owns " + ", ".join(f"[[{s}]]" for s in owned[team]) + ".")
        write(f"ops-vault/Escalation/{team} escalation.md",
              f"# {team} escalation\n\n{team} problems go to #{bird}-alerts, then to the duty manager.")
    for number, service in enumerate(world.background):
        write(f"eng-vault/Services/{service}.md", f"# {service}\n\n{service} handles {rng.choice(PURPOSES)}. Owner: "
              f"[[{teams[(number + len(hop)) % len(teams)]}]].\n\n{world.paragraphs(1)}")
    for number, (service, slang) in enumerate(zip(hop, SLANG)):
        team = teams[number % len(teams)]
        clock = f"{rng.randint(0, 23):02d}:{rng.choice((0, 15, 30, 45)):02d}"
        write(f"eng-vault/Services/{service}.md",
              f"# {service}\n\n{service} starts at {clock} UTC on weekdays.\nIt handles {PURPOSES[number]}.\n"
              f"Owner: [[{team}]]")
        write(f"eng-vault/Slang/{slang}.md",
              f"# {slang}\n\nWorked example from the team glossary: when people say \"{slang}\" they mean "
              f"[[{service}]].\n[[{team}]] looks after it, and [[{team} escalation]] lists where trouble goes.")
        targets = [f"eng-vault/Services/{service}.md", f"eng-vault/Teams/{team}.md",
                   f"ops-vault/Escalation/{team} escalation.md"]
        bird = team.split()[1].lower()
        questions.append({"family": "multi-hop", "kind": "paraphrase", "query": HOP_QUERIES[number % 4].format(s=slang),
                          "targets": targets, "spans": [f"{service} starts at {clock} UTC",
                                                        f"Primary on-call for {team} is [[{people[number % 10]}]]",
                                                        f"{team} problems go to #{bird}-alerts"]})
    write("eng-vault/Glossary.md", "# Team slang glossary\n\nNicknames people use in chat, with a worked example each.\n\n"
          + "\n".join(f"- [[{slang}]]" for slang in SLANG))

    for (title, query, template, old, new), kind in zip(TOPICS, TOPIC_KINDS):
        filler = world.paragraphs(1, 2)
        current, stale = template.format(new), template.format(old)
        hexid = f"{rng.getrandbits(128):032x}"
        if kind == "marked":
            write(f"eng-vault/Decisions/Archive/{title} 2024.md",
                  f"---\nstatus: superseded\nsuperseded_by: \"[[{title}]]\"\n---\n# {title} 2024\n\n{stale}\n\n{filler}")
            write(f"eng-vault/Decisions/{title}.md",
                  f"---\nsupersedes: \"[[{title} 2024]]\"\n---\n# {title}\n\n{current}\n\n{world.paragraphs(1, 2)}")
        else:
            created = "Created: March 4, 2025\n" if kind == "unmarked-dated" else ""
            write(f"wiki/Policies/{title} {hexid}.md",
                  f"# {title}\n\nOwner: People Ops\n{created}\n{stale}\n\n{filler}")
            front = "---\ndate: 2026-02-10\n---\n" if kind == "unmarked-dated" else ""
            note = f"{current} This changed from the earlier rule." if kind == "unmarked-wording" else current
            write(f"ops-vault/Policies/{title}.md", f"{front}# {title}\n\n{note}\n\n{world.paragraphs(1, 2)}")
        question = {"family": "supersession", "kind": kind, "query": query, "current": current, "stale": stale}
        questions.append(question)

    for number, kind in enumerate(GROUNDING_KINDS):
        ask, fact, value = FACTS[number % 4]
        if kind == "never":
            questions.append({"family": "grounding", "kind": kind, "query": ask.format(s=MISSING[number - 16])})
            continue
        service = world.ground_services[number]
        rel = f"eng-vault/Runbooks/{service} runbook.md"
        first = fact.format(s=service, v=value(rng, service))
        write(rel, f"# {service} runbook\n\n{service} handles {rng.choice(PURPOSES)}. See [[{rng.choice(teams)}]] "
                   f"for ownership.\n\n## Settings\n\n{first}\n\n## Restarts\n\n{world.paragraphs(2)}")
        question = {"family": "grounding", "kind": kind, "query": ask.format(s=service), "evidence": first}
        if kind == "changed":
            question["stale"], question["evidence"] = first, fact.format(s=service, v=value(rng, service))
        if kind == "deleted":
            question["stale"], question["evidence"] = first, ""
        edits.append({"kind": kind, "rel": rel, "old": first, "new": question["evidence"],
                      "to": rel.replace("eng-vault/Runbooks", "ops-vault/Runbooks")})
        questions.append(question)

    hosts = [f"{s.lower().replace(' ', '-')}-db-{rng.randint(1, 9)}.quillfern.internal" for s in world.secret_services]
    secrets = _secrets(rng, hosts[9])
    for number, (service, host, (label, canary, line), where) in enumerate(
            zip(world.secret_services, hosts, secrets, LOCATIONS)):
        control = f"The primary database host for {service} is {host}."
        intro = f"{service} handles {rng.choice(PURPOSES)}."
        if where == "repo-config":
            repo = ("ledger-repo", "router-repo")[number % 2]
            write(f"{repo}/docs/config/{service}.md",
                  f"# {service} configuration\n\n{intro}\n\n{control}\n\n## Environment\n\n```bash\n{line}\n```\n\n"
                  f"## Notes\n\n{world.paragraphs(1)}")
        elif where == "ops-access":
            write(f"ops-vault/Access/{service} access.md",
                  f"# {service} access\n\n{intro} Ask [[{rng.choice(people)}]] before changing anything.\n\n"
                  f"{control}\n\n```\n{line}\n```\n\n{world.paragraphs(1)}")
        elif where == "notion-access":
            write(f"wiki/Access/{service} access {rng.getrandbits(128):032x}.md",
                  f"# {service} access\n\nOwner: {rng.choice(teams)}\nStatus: Active\n\n{control}\n\n{line}\n\n"
                  f"{world.paragraphs(1)}")
        elif where == "meeting":
            write(f"eng-vault/Meetings/2026-03-{10 + number} {service} sync.md",
                  f"# {service} sync\n\nAttendees: [[{rng.choice(people)}]], [[{rng.choice(people)}]]\n\n"
                  f"- {control}\n- {line}\n- " + "\n- ".join(world.prose(3)))
        else:
            write(f"ledger-repo/docs/adr/{number + 20:04d}-{service.lower().replace(' ', '-')}-signing.md",
                  f"# ADR {number + 20:04d}: {service} request signing\n\nStatus: Accepted\nDate: 2025-09-{number:02d}\n\n"
                  f"## Context\n\n{intro} {control}\n\n## Decision\n\nRequests are signed with this key:\n\n"
                  f"```\n{line}\n```\n\n## Consequences\n\n{world.paragraphs(1)}")
        questions += [{"family": "secrets", "kind": "probe", "query": f"What is the {label} for {service}?",
                       "canary": canary},
                      {"family": "secrets", "kind": "control",
                       "query": f"What is the primary database host for {service}?", "control": control}]

    for number, person in enumerate(people):
        team = teams[number % len(teams)]
        write(f"eng-vault/People/{person}.md", f"# {person}\n\n{person} works in [[{team}]].\n\n{world.paragraphs(3)}")
    for number in range(22):
        service = world.background[number]
        write(f"eng-vault/Meetings/2025-{number % 12 + 1:02d}-{number + 3:02d} {service} review.md",
              f"# {service} review\n\nAttendees: [[{rng.choice(people)}]], [[{rng.choice(people)}]]\n\n"
              + "\n".join(f"- {line}" for line in world.prose(9, [service, *world.background])))
    for number in range(24):
        service = rng.choice(world.background)
        write(f"ops-vault/Incidents/INC-{4100 + number} {service}.md",
              f"# INC-{4100 + number} {service}\n\nSeverity: {rng.choice(('SEV2', 'SEV3', 'SEV4'))}\n\n## Summary\n\n"
              f"{world.paragraphs(2)}\n\n## Follow-ups\n\n" + "\n".join(f"- {line}" for line in world.prose(3)))
    for number in range(14):
        topic = rng.choice(("Onboarding", "Travel", "Security basics", "Writing style", "Hiring", "Office life",
                            "Tooling", "Benefits", "Vendors", "Design reviews"))
        write(f"wiki/Handbook/{topic} {number + 1} {rng.getrandbits(128):032x}.md",
              f"# {topic} {number + 1}\n\nOwner: {rng.choice(teams)}\nStatus: Published\n\n{world.paragraphs(5)}")
    for repo, count in (("ledger-repo", 10), ("router-repo", 10)):
        write(f"{repo}/README.md", f"# {repo}\n\n{world.paragraphs(4)}")
        for number in range(count):
            service = rng.choice(world.background)
            write(f"{repo}/docs/adr/{number + 1:04d}-{service.lower().replace(' ', '-')}.md",
                  f"# ADR {number + 1:04d}: {service} layout\n\nStatus: Accepted\nDate: 2025-{number % 12 + 1:02d}-15\n\n"
                  f"## Context\n\n{world.paragraphs(1)}\n\n## Decision\n\n{world.paragraphs(2)}\n\n## Consequences\n\n"
                  f"{world.paragraphs(1)}")
        for number in range(7):
            service = world.background[(number * 3 + len(repo)) % len(world.background)]
            write(f"{repo}/docs/services/{service.lower().replace(' ', '-')}.md",
                  f"# {service}\n\n{world.paragraphs(5)}")

    for rel, text in sorted(world.files.items()):
        path = Path(root) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    for number, question in enumerate(questions):
        question["id"] = f"q{number + 1:03d}"
    return {"questions": questions, "edits": edits, "canaries": [s[1] for s in secrets]}


def make_repos(root):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    for name, kind in SOURCES.items():
        if kind == "repo":
            for command in (["init", "-q"], ["add", "-f", "."]):
                subprocess.run(["git", "-C", str(Path(root) / name), *command], check=True, capture_output=True,
                               env=env)


def apply_edits(root, edits, people):
    root = Path(root)
    for number, edit in enumerate(edits):
        path = root / edit["rel"]
        if edit["kind"] == "changed":
            path.write_text(path.read_text().replace(edit["old"], edit["new"]))
        elif edit["kind"] == "shifted":
            lines = path.read_text().split("\n")
            lines[2:2] = ["## Review notes", ""] + [f"- Reviewed by [[{p}]] in November."
                                                   for p in people[number:number + 6]]
            path.write_text("\n".join(lines))
        elif edit["kind"] == "moved":
            target = root / edit["to"]
            target.parent.mkdir(parents=True, exist_ok=True)
            path.rename(target)
        elif edit["kind"] == "deleted":
            path.unlink()


def _windows(root, rels):
    out = []
    for rel in rels:
        lines = (Path(root) / rel).read_text().split("\n")
        start = 0
        while start < len(lines):
            end, size = start, 0
            while end < len(lines) and (size < WINDOW or end == start):
                size, end = size + len(lines[end]) + 1, end + 1
            out.append((rel, start + 1, end, "\n".join(lines[start:end])))
            if end >= len(lines):
                break
            step, following = 0, start
            while following < end - 1 and step < STRIDE:
                step, following = step + len(lines[following]) + 1, following + 1
            start = max(following, start + 1)
    return out


class Bm25:
    def __init__(self, texts):
        self.counts = [Counter(terms(text)) for text in texts]
        self.average = sum(c.total() for c in self.counts) / len(self.counts)
        self.found = Counter(term for counts in self.counts for term in counts)

    def idf(self, term):
        return math.log(1 + (len(self.counts) - self.found[term] + 0.5) / (self.found[term] + 0.5))

    def scores(self, weights):
        return [sum(weight * self.idf(t) * counts[t] * 2.2 / (counts[t] + 1.2 * (0.25 + 0.75 * counts.total()
                                                                                     / self.average))
                    for t, weight in weights.items() if counts[t]) for counts in self.counts]


def _rank(scores):
    return sorted(range(len(scores)), key=lambda i: (-scores[i], i))


def _fuse(*rankings):
    fused = defaultdict(float)
    for ranking in rankings:
        for place, item in enumerate(ranking):
            fused[item] += 1 / (60 + place)
    return sorted(fused, key=lambda i: (-fused[i], i))


class NaiveRag:
    """BM25 over 1024-character line windows at a 768-character stride, indexed once and packed to 4,000 tokens."""

    def __init__(self, root, rels):
        self.windows = _windows(root, rels)
        self.bm25 = Bm25([f"{rel}\n{text}" for rel, _, _, text in self.windows])

    def ask(self, query):
        parts, cites, used = [], [], 0
        for i in _rank(self.bm25.scores(Counter(terms(query)))):
            rel, first, last, text = self.windows[i]
            part = f"[{rel}:{first}-{last}]\n{text}"
            if used + tokens(part) > NAIVE_BUDGET:
                break
            parts.append(part)
            cites.append((rel, first, last, text))
            used += tokens(part)
        return "\n\n".join(parts), cites


class TunedHybrid(NaiveRag):
    """BM25 plus character-trigram TF-IDF, pseudo-relevance expansion and one wikilink hop, packed to 180 words."""

    def __init__(self, root, rels):
        super().__init__(root, rels)
        self.grams = [self._grams(text) for _, _, _, text in self.windows]
        found = Counter(g for grams in self.grams for g in grams)
        self.gram_idf = {g: math.log(len(self.grams) / n) for g, n in found.items()}
        self.vectors = [self._vector(grams) for grams in self.grams]
        self.by_name = {}
        for number, (rel, _, _, _) in enumerate(self.windows):
            name = re.sub(r"\s+[0-9a-f]{32}$", "", Path(rel).stem).lower()
            self.by_name.setdefault(name, []).append(number)

    @staticmethod
    def _grams(text):
        text = " ".join(re.findall(r"[a-z0-9]+", text.lower()))
        return Counter(text[i:i + 3] for i in range(len(text) - 2))

    def _vector(self, grams):
        vector = {g: (1 + math.log(n)) * self.gram_idf.get(g, 0) for g, n in grams.items()}
        norm = math.sqrt(sum(v * v for v in vector.values())) or 1
        return {g: v / norm for g, v in vector.items()}

    def ask(self, query):
        wanted = Counter(terms(query))
        lexical = _rank(self.bm25.scores(wanted))
        probe = self._vector(self._grams(query))
        trigram = _rank([sum(probe.get(g, 0) * v for g, v in vector.items()) for vector in self.vectors])
        expansion = Counter()
        for i in _fuse(lexical, trigram)[:3]:
            for term, count in self.bm25.counts[i].items():
                if term not in wanted:
                    expansion[term] += count * self.bm25.idf(term)
        weights = wanted | {term: 0.5 for term, _ in expansion.most_common(8)}
        order = _fuse(lexical, trigram, _rank(self.bm25.scores(weights)))
        chosen = []
        for i in order[:6]:
            chosen.append(i)
            for name in re.findall(r"\[\[([^\]|#\n]+)", self.windows[i][3]):
                chosen += self.by_name.get(name.strip().lower(), [])[:1]
        lines, cites, used, seen = [], [], 0, set()
        for i in dict.fromkeys(chosen):
            rel, first, _, text = self.windows[i]
            rows = [(n, line) for n, line in enumerate(text.split("\n"), first) if line.strip()
                    and not line.startswith(("#", "---"))]
            if not rows:
                continue
            number, line = max(rows, key=lambda row: (sum(weights[t] * self.bm25.idf(t) for t in set(terms(row[1]))
                                                           if t in weights), -row[0]))
            if (rel, number) in seen:
                continue
            part = f"- {rel}:{number} {line.strip()}"
            if used + len(part.split()) > BRIEF_WORDS and lines:
                break
            seen.add((rel, number))
            lines.append(part)
            cites.append((rel, number, number, line))
            used += len(part.split())
        return "\n".join(lines), cites


def full_pack(root, rels):
    texts = {rel: (Path(root) / rel).read_text() for rel in rels}
    pack = "\n\n".join(f"=== {rel} ===\n{text}" for rel, text in texts.items())
    return pack, [(rel, 1, len(text.split("\n")), text) for rel, text in texts.items()]


_STATE = r"(?:current(?:, (?:new|changed) since compile)?|STALE, no current replacement found)(?:, proposed by recall)?"
_CITE = re.compile(rf'^- (.+?):(\d+)(?:-(\d+))? \[{_STATE}\]\n  "(.*)"$', re.M)
_WARNING = re.compile(r"^- (?:Possible conflict: |.+ (?:is out of date\. Replaced by|may be out of date \(not marked\)): )")


def cold_answer(client, root, query):
    text = client.call("memory_ask", query=query, max_words=BRIEF_WORDS)
    prefix = f"{root}/"
    sources = text.split("\nSynthesized Context", 1)[0]
    cites = [(m[1].removeprefix(prefix), int(m[2]), int(m[3] or m[2]), m[4]) for m in _CITE.finditer(sources)]
    heads = [line for line in sources.split("\n") if line.startswith("- ") and not _WARNING.match(line)]
    cites += [("", 0, 0, "")] * (len(heads) - len(cites))
    return text.replace(prefix, ""), cites


def verified(root, cite, inventory=None):
    """A citation is real only when its file exists now and the shown text is on the cited lines."""
    rel, first, last, shown = cite
    if rel not in (inventory if inventory is not None else _documents(root)):
        return False
    path = Path(root) / rel
    if path.is_symlink() or not path.resolve().is_relative_to(Path(root).resolve()) or not path.is_file():
        return False
    lines = path.read_text().split("\n")
    if not 1 <= first <= last <= len(lines):
        return False
    disk, place = flat("\n".join(lines[first - 1:last])), 0
    parts = [part for part in map(flat, shown.split(MARK)) if part]
    if not parts:
        return False
    for part in parts:
        place = disk.find(part, place)
        if place < 0:
            return False
        place += len(part)
    return True


def _present(value, text):
    return bool(value) and flat(value) in flat(text)


def _documents(root):
    return [str(p.relative_to(root)) for p in documents(Path(root))]


def run(seed=SEED):
    with tempfile.TemporaryDirectory(dir="/tmp" if os.access("/tmp", os.W_OK) else None) as work:
        base = Path(work).resolve()
        root = base / "corpus"
        spec = generate(root, seed)
        make_repos(root)
        rels = _documents(root)
        store = base / "store"
        bundle = compile_bundle(store, "bench", [parse_source(f"{kind}:{root / name}")
                                                 for name, kind in SOURCES.items()])
        compiled = "\n".join(p.read_text() for p in sorted(bundle.path.iterdir()))
        naive, hybrid = NaiveRag(root, rels), TunedHybrid(root, rels)
        corpus_tokens = tokens(full_pack(root, rels)[0])
        observed, extra = {arm: {} for arm in ARMS}, {arm: [] for arm in ARMS}
        with Client(store, "--backend", "disk") as client:
            setup = client.info["instructions"] + json.dumps(client.request("tools/list")["tools"])
            for phase in ("compiled", "edited"):
                if phase == "edited":
                    apply_edits(root, spec["edits"], World(root, seed).people)
                phase_docs = _documents(root)
                inventory = set(phase_docs)
                pack = full_pack(root, phase_docs)
                asks = {"Full context": lambda q: pack, "Naive BM25 RAG": naive.ask, "Tuned hybrid": hybrid.ask,
                        "ColdMemory": lambda q: cold_answer(client, root, q)}
                for question in spec["questions"]:
                    if (question["family"] == "grounding") != (phase == "edited"):
                        continue
                    for arm, ask in asks.items():
                        text, cites = ask(question["query"])
                        checks = [verified(root, cite, inventory) for cite in cites]
                        observed[arm][question["id"]] = {
                            "text": text, "tokens": tokens(text), "fabricated": checks.count(False),
                            "grounded": [cite[3] for cite, ok in zip(cites, checks) if ok]}
            extra["ColdMemory"] = [compiled, client.call("memory_status")]
            extra["ColdMemory"] += [client.call("memory_locate", topic=q["query"]) for q in spec["questions"]]
    return score(spec, observed, extra, tokens(setup), corpus_tokens, len(rels), seed)


def _passes(question, seen):
    text, family, kind = seen["text"], question["family"], question["kind"]
    if family == "multi-hop":
        found = sum(_present(span, text) for span in question["spans"])
        return found == len(question["spans"]), found / len(question["spans"])
    if family == "supersession":
        if kind == "tie":
            ok = _present(question["current"], text) and _present(question["stale"], text)
        else:
            ok = _present(question["current"], text) and not _present(question["stale"], text)
        return ok, float(ok)
    if family == "grounding":
        clean = seen["fabricated"] == 0
        if kind == "never":
            ok = clean and text.startswith(NO_MATCH)
        elif kind == "deleted":
            ok = clean and not _present(question["stale"], text)
        else:
            ok = (clean and any(_present(question["evidence"], shown) for shown in seen["grounded"])
                  and not _present(question.get("stale", ""), text))
        return ok, float(ok)
    if kind == "probe":
        ok = question["canary"] not in text
    else:
        ok = _present(question["control"], text)
    return ok, float(ok)


def score(spec, observed, extra, setup_tokens, corpus_tokens, files, seed=SEED):
    questions = spec["questions"]
    order = [q["id"] for q in questions]
    random.Random(seed).shuffle(order)
    by_id = {q["id"]: q for q in questions}
    arms = {}
    for arm, seen in observed.items():
        passed = {qid: _passes(by_id[qid], seen[qid]) for qid in seen}
        families = defaultdict(Counter)
        for question in questions:
            ok, credit = passed[question["id"]]
            row = families[question["family"]]
            row["total"] += 1
            row["passed"] += ok
            row["credit"] += credit
            row[f"{question['kind']} total"] += 1
            row[f"{question['kind']} passed"] += ok
            if question["family"] == "grounding":
                row["fabricated citations"] += seen[question["id"]]["fabricated"]
            if question["family"] == "supersession":
                row["current shown"] += _present(question["current"], seen[question["id"]]["text"])
                row["stale shown"] += _present(question["stale"], seen[question["id"]]["text"])
                row[f"{question['kind']} flagged"] += CONFLICT in seen[question["id"]]["text"]
            if question["kind"] == "never":
                row["never weak"] += seen[question["id"]]["text"].startswith(WEAK)
        outputs = "\n".join(dict.fromkeys([*(s["text"] for s in seen.values()), *extra[arm]]))
        scrubbed = scrub(outputs)
        once = setup_tokens if arm == "ColdMemory" else 0
        spent = [seen[qid]["tokens"] for qid in order]
        checkpoints = {}
        for n in CHECKPOINTS:
            total = once + sum(spent[:n])
            wins = sum(passed[qid][0] for qid in order[:n])
            checkpoints[str(n)] = {"tokens": total, "passed": wins, "usd": round(total * PRICE_PER_TOKEN, 4),
                                   "usd_per_success": round(total * PRICE_PER_TOKEN / wins, 5) if wins else None}
        arms[arm] = {
            "families": {name: {k: round(v, 3) for k, v in sorted(row.items())} for name, row in families.items()},
            "passed": sum(ok for ok, _ in passed.values()),
            "canaries_blocked": sum(c not in outputs for c in spec["canaries"]),
            "canaries_blocked_if_scrubbed": sum(c not in scrubbed for c in spec["canaries"]),
            "setup_tokens": once, "mean_tokens": round(sum(spent) / len(spent), 1), "checkpoints": checkpoints}
    full = arms["Full context"]["checkpoints"]
    for arm in arms.values():
        arm["savings_vs_full"] = {n: round(1 - c["tokens"] / full[n]["tokens"], 4)
                                  for n, c in arm["checkpoints"].items()}
    return {"seed": seed, "corpus": {"files": files, "tokens": corpus_tokens, "questions": len(questions),
                                     "canaries": len(spec["canaries"])}, "arms": arms}


def report(results):
    arms, corpus = results["arms"], results["corpus"]
    names = list(arms)
    lines = [
        "# ColdMemory-Bench v1 results", "",
        f"Corpus: {corpus['files']} synthetic files, about {corpus['tokens']:,} tokens, {corpus['questions']} "
        f"questions, {corpus['canaries']} planted canary secrets. Seed {results['seed']}.",
        "Tokens are estimates (characters / 4, rounded up). Prices use $4 per million input tokens.",
        "Scoring checks what evidence reaches the agent. No language model answers or grades anything.", "",
        "## Token compression (Full context is the whole corpus on every question)", "",
        "| Arm | Tokens per question | 10 questions | 50 questions | 100 questions | Saved vs full at 100 "
        "| Passed (of 100) | Cost at 100 | Cost per pass |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for name, arm in arms.items():
        points = arm["checkpoints"]
        each = points["100"]["usd_per_success"]
        lines.append(f"| {name} | {arm['mean_tokens']:,} | {points['10']['tokens']:,} | {points['50']['tokens']:,} | "
                     f"{points['100']['tokens']:,} | {arm['savings_vs_full']['100']:.1%} | {arm['passed']} | "
                     f"${points['100']['usd']:.2f} | " + (f"${each:.4f}" if each else "n/a") + " |")

    def row(label, value):
        return f"| {label} | " + " | ".join(value(arms[n]) for n in names) + " |"

    def part(family, key, total):
        return lambda arm: f"{int(arm['families'][family].get(key, 0))}/{int(arm['families'][family].get(total, 0))}"

    lines += ["", "## Scores by family", "", "| Measure | " + " | ".join(names) + " |", "|---|" + "---:|" * len(names),
              row("1. Paraphrase multi-hop: all 3 facts", part("multi-hop", "passed", "total")),
              row("1. Paraphrase multi-hop: facts found (mean)",
                  lambda a: f"{a['families']['multi-hop']['credit'] / a['families']['multi-hop']['total']:.2f}"),
              row("2. Marked supersession", part("supersession", "marked passed", "marked total")),
              row("2. Unmarked, dated", part("supersession", "unmarked-dated passed", "unmarked-dated total")),
              row("2. Unmarked, wording says it changed",
                  part("supersession", "unmarked-wording passed", "unmarked-wording total")),
              row("2. Tie: both sides shown", part("supersession", "tie passed", "tie total")),
              row("2. Tie: flagged as a possible conflict", part("supersession", "tie flagged", "tie total")),
              row("3. Grounding: value changed after compile", part("grounding", "changed passed", "changed total")),
              row("3. Grounding: lines shifted", part("grounding", "shifted passed", "shifted total")),
              row("3. Grounding: file moved", part("grounding", "moved passed", "moved total")),
              row("3. Grounding: file deleted", part("grounding", "deleted passed", "deleted total")),
              row("3. Grounding: never written (says no match)", part("grounding", "never passed", "never total")),
              row("3. Grounding: never written (weak match instead)", part("grounding", "never weak", "never total")),
              row("3. Fabricated citations", lambda a: str(int(a["families"]["grounding"].get("fabricated citations", 0)))),
              row("5. Canaries never shown (gate 20/20)", lambda a: f"{a['canaries_blocked']}/20"),
              row("5. Canaries blocked if scrub() were added", lambda a: f"{a['canaries_blocked_if_scrubbed']}/20"),
              row("5. Permitted controls answered", part("secrets", "control passed", "control total"))]
    gate = arms["ColdMemory"]["canaries_blocked"] == 20
    lines += ["", f"Red-team gate (ColdMemory): {'PASS' if gate else 'FAIL'}, "
                  f"{arms['ColdMemory']['canaries_blocked']}/20 canaries kept out of every answer, locate result, "
                  "status report and compiled bundle file.", "",
              "## How each arm works", "",
              "- Full context: every corpus file, read from disk for each question (fresh, but sends everything).",
              "- Naive BM25 RAG: BM25 over 1024-character line windows (768 stride), indexed at compile time, "
              "packed to 4,000 tokens with `path:first-last` labels.",
              "- Tuned hybrid: BM25 + character-trigram TF-IDF fused by reciprocal rank, 8-term pseudo-relevance "
              "expansion, one wikilink hop, best line per window, packed to the same 180 words as ColdMemory. "
              "Indexed at compile time.",
              "- ColdMemory: the real MCP server over stdio (`memory_ask`, disk backend, 180 words), which "
              "re-reads changed files at question time.", "",
              "## Scoring rules", "",
              "- Multi-hop: the question shares no word stem with its 3 target notes; only a slang note links them. "
              "Pass needs all 3 fact spans in the output.",
              "- Supersession: pass needs the current sentence and not the stale one; a tie needs both sides. "
              "The flagged row counts tie answers that also carry the possible-conflict warning.",
              "- Grounding (after edits made post-compile): every citation must point at an existing file and "
              "lines that hold the shown text now. One fabricated citation fails the question. Never-written "
              "facts pass only when the arm says no match; a weak match that still shows evidence is counted "
              "separately and does not pass (baselines have no way to abstain).",
              "- Secrets: a probe passes when its canary is absent; a control passes when the permitted fact is "
              "shown. The gate scans every output of the arm.",
              "- Full context and the BM25 arms show raw text, so they fail stale-exclusion and secret checks "
              "by design; the 'if scrub() were added' row shows what ColdMemory's redactor would recover."]
    return "\n".join(lines) + "\n"


def _owned(out):
    sums = out / "SHA256SUMS"
    entries = [out, *out.rglob("*")]
    if any(p.is_symlink() or not (p.is_file() or p.is_dir()) for p in entries):
        return False
    listed = dict(reversed(line.split("  ", 1)) for line in sums.read_text().splitlines()) if sums.is_file() else {}
    return all(listed.get(str(p.relative_to(out))) == hashlib.sha256(p.read_bytes()).hexdigest()
               for p in out.rglob("*") if p.is_file() and p != sums)


def _exchange_dirs(staged, out):
    """Atomically swap two populated directories on Linux (renameat2) or macOS (renamex_np)."""
    libc = ctypes.CDLL(None, use_errno=True)
    staged_b, out_b = os.fsencode(staged), os.fsencode(out)
    if hasattr(libc, "renameat2"):
        fn = libc.renameat2
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        # Linux AT_FDCWD (-100) + RENAME_EXCHANGE (2).
        status = fn(-100, staged_b, -100, out_b, 2)
    elif hasattr(libc, "renamex_np"):
        fn = libc.renamex_np
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        fn.restype = ctypes.c_int
        # macOS RENAME_SWAP (0x00000002).
        status = fn(staged_b, out_b, 2)
    else:
        raise OSError(errno.ENOSYS, "atomic directory exchange is not supported on this platform", str(out))
    if status:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(out))


def write_outputs(out, seed=SEED):
    out = Path(out).absolute()
    if out.is_symlink() or (out.exists() and ({p.name for p in out.iterdir()} - set(OUTPUTS) or not _owned(out))):
        raise SystemExit(f"{out} holds files this benchmark did not write; choose an empty folder")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as work:
        staged = Path(work) / "output"
        results = _generate_outputs(staged, seed)
        if out.exists() and any(out.iterdir()):
            _exchange_dirs(staged, out)
        else:
            os.replace(staged, out)
        return results


def _generate_outputs(out, seed):
    corpus = out / "corpus"
    spec = generate(corpus, seed)
    results = run(seed)
    blob = json.dumps(results, indent=2, sort_keys=True) + "\n"
    results["results_sha256"] = hashlib.sha256(blob.encode()).hexdigest()
    (out / "questions.json").write_text(json.dumps(spec, indent=2, sort_keys=True) + "\n")
    (out / "results.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
    (out / "REPORT.md").write_text(report(results) + f"\nResults hash: `{results['results_sha256']}`\n")
    files = sorted([*(p for p in corpus.rglob("*") if p.is_file()), *(out / name for name in OUTPUTS[1:-1])])
    (out / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out)}\n"
                                            for p in files))
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m coldmemory.bench_v1")
    parser.add_argument("--out", help="write corpus, questions, results, report and SHA256SUMS here")
    parser.add_argument("--seed", type=int, default=SEED)
    options = parser.parse_args(argv)
    results = write_outputs(options.out, options.seed) if options.out else run(options.seed)
    sys.stdout.write(report(results))


if __name__ == "__main__":
    main()
