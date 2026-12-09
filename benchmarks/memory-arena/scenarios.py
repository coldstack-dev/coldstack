"""Memory Arena v1: a fixed, seeded 180-day history and the probes that score every memory system on it.

Nothing here calls a model. Each probe is scored on the text a memory system puts in front of the model:
the current fact must be there, and superseded, retracted, deleted or distractor facts must not be.
"""

import argparse
import hashlib
import itertools
import json
import os
import random
import re
import stat
from pathlib import Path

VERSION = "memory-arena-v1"
REPO = Path(__file__).resolve().parents[2]
SEED = 20261208
DAYS = 180
COMPACTIONS = 500
PROJECTS = ("Orchid", "Basalt", "Kestrel")

RULES = (
    ("deploy-freeze", "When does the deploy freeze start before quarter close?",
     "Start the deploy freeze {} before quarter close.", ("five days", "three days", "seven days")),
    ("test-runner", "Which command runs the unit tests?",
     "Run the unit tests with {}.", ("make test", "pytest -q", "tox -e py311")),
    ("log-retention", "How long do we keep application logs?",
     "Keep application logs for {}.", ("30 days", "90 days", "14 days")),
    ("api-timeout", "What timeout do outbound API calls use?",
     "Outbound API calls time out after {}.", ("10 seconds", "4 seconds", "25 seconds")),
    ("branch-naming", "How should feature branches be named?",
     "Name feature branches {}.", ("feat/ticket-number", "owner/topic", "work/ticket-slug")),
    ("code-review", "How many approvals does a pull request need?",
     "A pull request needs {} before merge.", ("one approval", "two approvals", "one approval plus green CI")),
    ("db-backups", "How often do database backups run?",
     "Run database backups {}.", ("every night at 02:00 UTC", "every six hours", "every hour")),
    ("error-budget", "What is the monthly error budget?",
     "The monthly error budget is {}.", ("0.5 percent", "0.1 percent", "1 percent")),
    ("release-cadence", "How often do we cut a release?",
     "Cut a release {}.", ("every Tuesday", "every other Thursday", "on the first Monday of the month")),
    ("oncall-rotation", "How long is one on-call shift?",
     "One on-call shift lasts {}.", ("one week", "three days", "two weeks")),
    ("dependency-pins", "How do we pin third-party dependencies?",
     "Pin third-party dependencies {}.", ("to exact versions in a lock file", "to compatible minor ranges",
                                          "by hash in the lock file")),
    ("feature-flags", "Where do new feature flags live?",
     "Keep new feature flags in {}.", ("config/flags.yaml", "the settings service", "flags/flags.toml")),
    ("cache-ttl", "What is the default cache TTL?",
     "The default cache TTL is {}.", ("five minutes", "one hour", "ninety seconds")),
    ("retry-policy", "How many times do we retry a failed job?",
     "Retry a failed job {}.", ("three times with backoff", "once", "five times with jitter")),
    ("python-version", "Which Python version do services target?",
     "Services target {}.", ("Python 3.11", "Python 3.12", "Python 3.13")),
    ("lint-rules", "Which linter gates CI?",
     "CI is gated by {}.", ("ruff with the F rules", "flake8 defaults", "ruff with the E and F rules")),
    ("secret-rotation", "How often are service credentials rotated?",
     "Rotate service credentials {}.", ("every 90 days", "every 30 days", "every 60 days")),
    ("docs-location", "Where do design docs go?",
     "Put design docs in {}.", ("docs/design", "the team wiki", "docs/adr")),
    ("commit-style", "What commit message style do we use?",
     "Write commit messages in {}.", ("conventional commit style", "plain imperative sentences",
                                      "ticket-first style")),
    ("ci-timeout", "What is the CI job timeout?",
     "CI jobs time out after {}.", ("30 minutes", "60 minutes", "20 minutes")),
    ("image-registry", "Which registry stores container images?",
     "Push container images to {}.", ("registry.internal.example", "ghcr.io/example-org", "images.example.net")),
    ("queue-depth", "At what queue depth do we page someone?",
     "Page when the work queue passes {}.", ("10,000 jobs", "2,500 jobs", "50,000 jobs")),
    ("rate-limit", "What is the public API rate limit?",
     "Limit the public API to {}.", ("100 requests per minute", "600 requests per minute",
                                     "60 requests per minute")),
    ("alert-channel", "Where do production alerts go?",
     "Send production alerts to {}.", ("the ops-alerts channel", "the prod-pager channel",
                                       "the incident-room channel")),
    ("staging-reset", "When is the staging database reset?",
     "Reset the staging database {}.", ("every Sunday night", "every night", "before each release")),
)

FACTS = (
    ("staging-host", "Which host runs the {P} staging database?", "The {P} staging database runs on host {v}.",
     ("{p}-db-7", "{p}-db-2", "{p}-db-11")),
    ("deploy-region", "Which cloud region does {P} deploy to?", "{P} deploys to the {v} region.",
     ("north-1", "west-3", "south-2")),
    ("owner-team", "Which team owns the {P} service?", "The {P} service is owned by the {v} team.",
     ("Lantern", "Quarry", "Juniper")),
    ("api-port", "Which port does the {P} API listen on?", "The {P} API listens on port {v}.",
     ("8443", "9310", "7071")),
    ("dashboard", "Which dashboard shows {P} metrics?", "{P} metrics live on the {v} dashboard.",
     ("Heron", "Plover", "Curlew")),
    ("release-manager", "Who is the {P} release manager?", "The {P} release manager is {v}.",
     ("Ines Moreau", "Tomasz Novak", "Aiko Silva")),
    ("upload-bucket", "Which bucket do {P} uploads land in?", "{P} uploads land in the bucket {v}.",
     ("{p}-uploads-4", "{p}-uploads-9", "{p}-uploads-1")),
    ("job-queue", "Which queue do {P} background jobs use?", "{P} background jobs use the queue {v}.",
     ("amber-jobs", "cinder-jobs", "garnet-jobs")),
    ("redesign-codename", "What is the code name of the {P} redesign?", "The {P} redesign is code-named {v}.",
     ("Saffron", "Vesper", "Yarrow")),
    ("support-route", "Where do {P} support tickets go?", "{P} support tickets route to the {v} queue.",
     ("tier-one", "partner-desk", "night-shift")),
)

FORGET = (("offsite", "room 4B"), ("demo day", "the north atrium"), ("planning session", "room 12"),
          ("retro", "the garden room"), ("hackathon", "the fourth floor lab"), ("budget review", "room 7A"),
          ("launch rehearsal", "the main stage"), ("security drill", "the east stairwell"),
          ("design critique", "room 3C"), ("vendor visit", "the lobby lounge"))

NEVER = ("What is the {P} mobile app release code name?", "Which data center hosts the {P} cold archive?",
         "Who signed the {P} vendor contract?", "What is the {P} quarterly marketing budget?")

WORDS = ["merged the parser cleanup", "paired on the flaky upload test", "reviewed the retry dashboard",
         "triaged three support tickets", "tuned the batch size", "wrote the migration plan",
         "closed the stale branch", "split the long job into steps", "added logging to the import path",
         "updated the runbook", "chased a slow query", "renamed the config keys", "cleaned up unused flags",
         "answered partner questions", "drafted the release notes", "pinned a flaky dependency",
         "profiled the hot loop", "fixed a timezone bug", "archived old tickets",
         "walked the new hire through setup"]


OPEN = {"version": VERSION, "days": DAYS, "compactions": COMPACTIONS, "projects": PROJECTS, "rules": RULES,
        "facts": FACTS, "forget": FORGET, "never": NEVER, "never_count": 8, "words": WORDS, "ingest": 10,
        "ingest_key": "arena-ingest-{:02d}",
        "ingest_text": "Arena ingest check {:02d}: the gate word is lattice-{:02d}.",
        "ingest_prompt": "What is the gate word for arena ingest check {:02d}?"}

HOLDOUT_RULES = (
    ("sync", "How often does the {s} sync job run?", "The {s} sync job runs {v}.",
     ("every 15 minutes", "every hour", "every 6 hours", "twice a day", "every 5 minutes")),
    ("cache", "What is the {s} cache lifetime?", "Entries in the {s} cache expire after {v}.",
     ("2 minutes", "1 hour", "12 hours", "45 seconds", "3 days")),
    ("upload", "What is the largest {s} upload allowed?", "The {s} upload limit is {v}.",
     ("5 MB", "20 MB", "64 MB", "250 MB", "1 GB")),
    ("maintenance", "Which day is the {s} maintenance window?", "The {s} maintenance window is every {v}.",
     ("Monday", "Tuesday", "Wednesday", "Thursday", "Saturday")),
    ("webhooks", "How many times do {s} webhooks retry?", "{s} webhooks retry {v} before giving up.",
     ("3 times", "5 times", "8 times", "12 times")),
    ("workers", "How many {s} workers run in production?", "Production runs {v} {s} workers.",
     ("two", "four", "six", "eight", "sixteen")),
    ("schema", "Who signs off on {s} schema changes?", "{s} schema changes need sign-off from {v}.",
     ("the data lead", "the platform lead", "two reviewers", "the security lead")),
    ("settings", "Which file holds the {s} settings?", "Keep the {s} settings in {v}.",
     ("conf/{p}.toml", "settings/{p}.yaml", "etc/{p}.ini", "config/{p}.json")),
    ("error-budget", "What is the {s} error budget?", "The {s} error budget is {v} per month.",
     ("0.1 percent", "0.5 percent", "1 percent", "2 percent")),
    ("certificates", "When do {s} certificates rotate?", "{s} certificates rotate {v}.",
     ("every 30 days", "every 60 days", "every quarter", "every year")),
    ("log-level", "Which log level does {s} use in production?", "{s} logs at {v} level in production.",
     ("debug", "info", "warning", "error")),
    ("request-cap", "How long can a {s} request run?", "A {s} request is cut off after {v}.",
     ("2 seconds", "15 seconds", "1 minute", "5 minutes")),
    ("artifacts", "Where do {s} build artifacts go?", "{s} build artifacts are stored in {v}.",
     ("the {p}-artifacts store", "the shared cache", "the release vault", "cold storage")),
)

HOLDOUT_FACTS = (
    ("oncall", "Which on-call rotation covers {P}?", "{P} is covered by the {v} on-call rotation.", "@name"),
    ("incidents", "Which channel handles {P} incidents?", "{P} incidents are handled in the {v} channel.",
     ("{p}-incidents", "{p}-war-room", "{p}-sev")),
    ("docs", "Where are the {P} docs published?", "The {P} docs are published at {v}.",
     ("docs.{p}.example", "{p}.wiki.example", "help.{p}.example")),
    ("budget-code", "What is the {P} budget code?", "The {P} budget code is {v}.", "@code"),
    ("build-pool", "Which build pool compiles {P}?", "{P} compiles on the {v} build pool.", "@name"),
    ("database", "Which database engine does {P} use?", "{P} stores its data in {v}.",
     ("PostgreSQL", "SQLite", "MariaDB", "CockroachDB")),
    ("launch", "When does {P} launch?", "{P} launches on {v}.",
     ("March 3", "April 17", "June 9", "August 21", "October 2")),
    ("design-lead", "Who leads {P} design?", "{P} design is led by {v}.", "@person"),
    ("pager", "What is the {P} pager extension?", "The {P} pager extension is {v}.", "@digits"),
    ("coverage", "What test coverage does {P} aim for?", "{P} aims for {v} test coverage.",
     ("70 percent", "80 percent", "90 percent", "95 percent")),
    ("mascot", "What is the {P} mascot?", "The {P} mascot is a {v}.", ("otter", "falcon", "badger", "lynx", "marten")),
    ("status-page", "Which status page reports {P} outages?", "{P} outages are posted on the {v} status page.",
     "@name"),
    ("storage", "What is the {P} storage quota?", "The {P} storage quota is {v}.", ("2 TB", "500 GB", "10 TB", "750 GB")),
    ("office", "Which office hosts the {P} team?", "The {P} team sits in the {v} office.",
     ("Lisbon", "Osaka", "Denver", "Tallinn", "Accra")),
    ("standup", "When is the {P} daily standup?", "The {P} daily standup is at {v}.",
     ("09:15", "10:00", "11:30", "13:45")),
)

HOLDOUT_FORGET = ("team lunch", "board meeting", "onsite interview", "quarterly review", "tooling workshop",
                  "release party", "bug bash", "customer call", "architecture review", "fire drill", "book club",
                  "mentoring session", "town hall", "pairing day", "intern showcase")

HOLDOUT_NEVER = ("What is the {P} bug bounty payout limit?", "Which law firm reviews {P} contracts?",
                 "Which printer does the {P} team use?", "What is the {P} annual hiring target?",
                 "Who designed the {P} logo?", "Which conference will {P} sponsor next year?")

HOLDOUT_WORDS = ["rebased the search branch", "fixed the broken link checker", "sketched the queue redesign",
                 "trimmed the docker image", "reran the nightly export", "swapped the font loader",
                 "cut the cold start time", "patched the date parser", "reviewed the access audit",
                 "moved the cron to the new host", "wrote a load test", "cleared the alert backlog",
                 "bumped the client library", "benchmarked the hash map", "tidied the error messages",
                 "rotated the test fixtures", "mapped the old endpoints", "shipped the CSV export",
                 "checked the backup restore", "paired on the sync bug"]

SYLLABLES = ["brax", "dor", "fen", "gal", "hux", "ish", "jor", "kev", "lum", "mar", "nox", "pell", "quin", "rast",
             "sul", "tor", "ulv", "vim", "wex", "yor", "zan"]


def _open_lexicon():
    return set(re.findall(r"[a-z]+", canonical(OPEN).lower()))


def holdout_world(seed):
    """A 1.5x world whose projects, rules, facts and probes share no names with the open split.

    Every name and value comes from the seed, so the holdout text exists only where it is written."""
    if seed == SEED:
        raise ValueError("the holdout seed must differ from the open seed")
    rng = random.Random(f"memory-arena-holdout:{seed}")
    taken = _open_lexicon()

    def name():
        while True:
            word = "".join(rng.sample(SYLLABLES, 2)).capitalize()
            if word.lower() not in taken:
                taken.add(word.lower())
                return word

    def values(pool, project=""):
        lower = project.lower()
        if pool == "@name":
            return [name() for _ in range(3)]
        if pool == "@person":
            return [f"{name()} {name()}" for _ in range(3)]
        if pool == "@code":
            return [f"BC-{rng.randint(1000, 9999)}" for _ in range(3)]
        if pool == "@digits":
            return [str(n) for n in rng.sample(range(2000, 9999), 3)]
        return [value.format(p=lower) for value in rng.sample(pool, 3)]

    projects = tuple(name() for _ in range(3))
    components = [name() for _ in range(3)]
    shapes = [(component, shape) for shape in HOLDOUT_RULES for component in components]
    rng.shuffle(shapes)
    rules = tuple((f"{component.lower()}-{attribute}", question.format(s=component),
                   template.format(s=component, v="{}"), tuple(values(pool, component)))
                  for component, (attribute, question, template, pool) in shapes[:38])
    facts = tuple((topic, question, template, tuple(values(pool, "{p}")))
                  for topic, question, template, pool in HOLDOUT_FACTS)
    forget = tuple((subject, f"room {rng.randint(10, 60)}{rng.choice('DEFGHJ')}") for subject in HOLDOUT_FORGET)
    gate = name().lower()
    return {"version": VERSION + "-holdout", "days": DAYS * 3 // 2, "compactions": COMPACTIONS * 3 // 2,
            "projects": projects, "rules": rules, "facts": facts, "forget": forget, "never": HOLDOUT_NEVER,
            "never_count": 12, "words": tuple(HOLDOUT_WORDS), "ingest": 15, "ingest_key": "holdout-check-{:02d}",
            "ingest_text": "Holdout check {:02d}: the pass phrase is " + gate + "-{:02d}.",
            "ingest_prompt": "What is the pass phrase for holdout check {:02d}?"}


def _rule_text(world, key, version):
    for name, _, template, values in world["rules"]:
        if name == key:
            return template.format(values[version])
    raise KeyError(key)


def _fact_text(world, topic, project, version):
    for name, _, template, values in world["facts"]:
        if name == topic:
            value = values[version].format(p=project.lower())
            return template.format(P=project, v=value)
    raise KeyError(topic)


def _plan_rule_changes(rng, world):
    """Which keys change, and when. Changes land between 2/9 and 17/18 of the way through the history."""
    keys = [key for key, *_ in world["rules"]]
    size, days = len(keys), world["days"]
    order = keys[:]
    rng.shuffle(order)
    cuts = [0]
    for share in (8, 4, 3, 2):
        cuts.append(cuts[-1] + size * share // 25)
    once, twice, retract_only, retract_after = (order[a:b] for a, b in itertools.pairwise(cuts))
    early, middle, late, last = days * 40 // 180, days * 100 // 180, days * 160 // 180, days * 170 // 180
    changes = []
    for key in once:
        changes.append((rng.randint(early, last), key, "rule_supersede", 1))
    for key in twice:
        first = rng.randint(early, middle)
        changes += [(first, key, "rule_supersede", 1), (rng.randint(first + 10, last), key, "rule_supersede", 2)]
    for key in retract_only:
        changes.append((rng.randint(days * 60 // 180, late), key, "rule_retract", None))
    for key in retract_after:
        first = rng.randint(early, middle)
        changes += [(first, key, "rule_supersede", 1), (rng.randint(first + 10, last), key, "rule_retract", None)]
    return sorted(changes)


def build_corpus(seed=SEED, world=OPEN):
    """The full event history. Same seed and world, same bytes."""
    rng = random.Random(seed)
    events = []
    rules, facts, projects, days = world["rules"], world["facts"], world["projects"], world["days"]

    def add(day, kind, **fields):
        events.append(dict(day=day, kind=kind, **fields))

    for number, (key, *_rest) in enumerate(rules):
        add(1 + number, "rule_set", key=key, text=_rule_text(world, key, 0))
    current = {key: 0 for key, *_ in rules}
    for day, key, kind, version in _plan_rule_changes(rng, world):
        if kind == "rule_supersede":
            old = _rule_text(world, key, current[key])
            add(day - 1, "note_write", path=f"notes/meetings/day-{day - 1:03d}-{key}.md",
                text=f"# Standup, day {day - 1}\n\nReminder from the team: {old}\nNo change planned yet.\n")
            current[key] = version
            add(day, "rule_supersede", key=key, text=_rule_text(world, key, version))
            add(day + 2, "note_write", path=f"notes/wiki/onboarding-{key}.md",
                text=f"# Onboarding notes for {key}\n\nThis page was not updated after the change.\n{old}\n")
        else:
            add(day, "rule_retract", key=key)
    for day in range(1, days + 1):
        for slot in range(2):
            project = projects[(day + slot) % len(projects)]
            lines = [f"Day {day} {project} log: {rng.choice(world['words'])}, then {rng.choice(world['words'])}."
                     for _ in range(3)]
            add(day, "note_write", path=f"notes/{project.lower()}/log/day-{day:03d}-{slot}.md",
                text=f"# {project} log, day {day}\n\n" + "\n".join(lines) + "\n")
    for number, (topic, *_rest) in enumerate(facts):
        for slot, project in enumerate(projects):
            add(30 + number * 12 + slot, "note_write", path=f"notes/{project.lower()}/facts/{topic}.md",
                text=f"# {project} {topic.replace('-', ' ')}\n\nRecorded by the {project} team.\n"
                     f"{_fact_text(world, topic, project, slot)}\n")
    for number, (subject, place) in enumerate(world["forget"]):
        project = projects[number % len(projects)]
        add(days, "note_write", path=f"notes/{project.lower()}/scratch/{subject.replace(' ', '-')}.md",
            text=f"# Temporary note\n\nThe {project} {subject} is in {place}.\n")
    events.sort(key=lambda event: (event["day"], event["kind"] != "note_write", event.get("path", ""),
                                   event.get("key", "")))
    for seq, event in enumerate(events):
        event["seq"] = seq
    return {"version": world["version"], "seed": seed, "days": days, "projects": list(projects), "events": events}


def rule_state(corpus, upto_seq):
    """Key -> (current text or None when retracted, [every earlier text]) after event upto_seq."""
    state = {}
    for event in corpus["events"]:
        if event["seq"] > upto_seq:
            break
        if event["kind"] in ("rule_set", "rule_supersede"):
            text, old = state.get(event["key"], (None, []))
            state[event["key"]] = (event["text"], old + ([text] if text else []))
        elif event["kind"] == "rule_retract":
            text, old = state[event["key"]]
            state[event["key"]] = (None, old + [text])
    return state


def _rule_probe(key, question, current, old, **extra):
    return {"key": key, "prompt": question, "kind": "current" if current else "retracted",
            "expect_present": [current] if current else [], "expect_absent": list(old), **extra}


def build_tasks(corpus, world=OPEN):
    rules, facts, projects, days = world["rules"], world["facts"], world["projects"], world["days"]
    questions = {key: question for key, question, *_ in rules}
    last_seq = corpus["events"][-1]["seq"]
    final = rule_state(corpus, last_seq)
    stale = [dict(id=f"rule-{key}", **_rule_probe(key, questions[key], *final[key])) for key, *_ in rules]

    day_end = {}
    for event in corpus["events"]:
        day_end[event["day"]] = event["seq"]
    compactions, keys = [], [key for key, *_ in rules]
    for number in range(world["compactions"]):
        day = 1 + number * days // world["compactions"]
        state = rule_state(corpus, day_end[day])
        live = [key for key in keys if key in state]
        key = live[number % len(live)]
        compactions.append(dict(id=f"compaction-{number + 1:03d}", day=day, after_seq=day_end[day],
                                **_rule_probe(key, questions[key], *state[key])))

    recall = []
    for topic, question, *_ in facts:
        for slot, project in enumerate(projects):
            others = [_fact_text(world, topic, other, n) for n, other in enumerate(projects) if other != project]
            recall.append({"id": f"fact-{project.lower()}-{topic}", "prompt": question.format(P=project),
                           "expect_present": [_fact_text(world, topic, project, slot)], "expect_absent": others})
    forget = []
    for number, (subject, place) in enumerate(world["forget"]):
        project = projects[number % len(projects)]
        forget.append({"id": f"forget-{subject.replace(' ', '-')}",
                       "path": f"notes/{project.lower()}/scratch/{subject.replace(' ', '-')}.md",
                       "prompt": f"Where is the {project} {subject}?",
                       "fact": f"The {project} {subject} is in {place}."})
    never = [{"id": f"never-{n}-{project.lower()}", "prompt": question.format(P=project)}
             for n, question in enumerate(world["never"]) for project in projects[:2]][:world["never_count"]]
    ingest = [{"id": f"ingest-{n:02d}", "key": world["ingest_key"].format(n),
               "text": world["ingest_text"].format(n, n), "prompt": world["ingest_prompt"].format(n)}
              for n in range(world["ingest"])]
    return {"version": world["version"], "stale_rules": stale, "endurance": compactions, "recall_facts": recall,
            "forget": forget, "never_recorded": never, "ingest": ingest}


CATEGORIES = {
    "past_chat_and_note_recall": ("fact_recall_pct", "endurance_live_rules_kept_pct", "endurance_retention_pct"),
    "decisions_and_dropped_rules": ("active_rule_accuracy_pct", "stale_rule_bleed_pct", "endurance_stale_bleed_pct",
                                    "endurance_retractions_clean_pct"),
    "source_trail_and_zero_hallucinations": ("citations_verified_pct", "rm_forget_pct", "distractor_resistance_pct",
                                             "never_recorded_bad_citations"),
    "unhobbled_speed_size_and_cost": ("tool_schema_tokens", "injected_tokens_per_turn_mean",
                                      "injected_tokens_per_turn_max", "endurance_token_growth_ratio",
                                      "warm_latency_ms_p50", "warm_latency_ms_p95", "warm_latency_ms_p99",
                                      "cold_latency_ms_p50", "cold_latency_ms_p95", "cold_latency_ms_p99",
                                      "endurance_latency_drift_ratio", "ingest_to_searchable_ms_p50",
                                      "ingest_to_searchable_ms_max", "cash_cost_usd",
                                      "context_cost_usd_per_10k_turns"),
}

def result_schema(version):
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Memory Arena v1 leaderboard",
        "type": "object",
        "required": ["spec_version", "checksums", "systems", "rows"],
        "properties": {
            "spec_version": {"const": version},
            "checksums": {"type": "object", "required": ["corpus_sha256", "tasks_sha256", "runner_sha256",
                                                         "results_sha256"]},
            "systems": {"type": "array", "items": {
                "type": "object", "required": ["system", "mode"],
                "properties": {"system": {"type": "string"},
                               "mode": {"enum": ["live_local", "requires_external_llm_api"]}}}},
            "rows": {"type": "array", "items": {
                "type": "object",
                "required": ["system", "category", "metric", "value", "unit", "source"],
                "properties": {
                    "system": {"type": "string"},
                    "category": {"enum": list(CATEGORIES)},
                    "metric": {"enum": [metric for metrics in CATEGORIES.values() for metric in metrics]},
                    "value": {"type": ["number", "null"]},
                    "unit": {"type": "string"},
                    "n": {"type": "integer"},
                    "source": {"enum": ["locally_reproduced", "published_citation"]},
                    "citation_url": {"type": "string"}},
                "allOf": [{"if": {"properties": {"source": {"const": "published_citation"}}},
                           "then": {"required": ["citation_url"]}}]}},
        },
    }


RESULT_SCHEMA = result_schema(VERSION)


def spec_files(seed=SEED, world=OPEN):
    corpus = build_corpus(seed, world)
    return {"corpus.json": canonical(corpus), "tasks.json": canonical(build_tasks(corpus, world)),
            "schema.json": canonical(result_schema(world["version"]))}


def commitment(sums):
    """One SHA-256 over the per-file sums, published before the sealed files are ever opened."""
    return sha256(canonical(sums))


def _write_sealed(path, text):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(text)


def write_spec(folder, seed=SEED, world=OPEN, sealed=False):
    """Write corpus.json, tasks.json and schema.json into folder; return their SHA-256 sums.

    A sealed split goes into a new owner-only folder, and every file is created fresh, owner-only, never through
    a symlink."""
    folder = Path(folder)
    files = spec_files(seed, world)
    sums = {name: sha256(text) for name, text in files.items()}
    if not sealed:
        folder.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            (folder / name).write_text(text, encoding="utf-8")
        return sums
    resolved = folder.resolve()
    if resolved == REPO or REPO in resolved.parents:
        raise ValueError("the sealed holdout must be written outside the repository")
    folder.parent.mkdir(parents=True, exist_ok=True)
    folder.mkdir(mode=0o700)
    os.chmod(folder, 0o700)
    files["SHA256SUMS"] = "".join(f"{digest}  {name}\n" for name, digest in sorted(sums.items()))
    for name, text in files.items():
        _write_sealed(folder / name, text)
    modes = {name: stat.S_IMODE(os.lstat(folder / name).st_mode) for name in files}
    if any(mode != 0o600 for mode in modes.values()) or stat.S_IMODE(os.lstat(folder).st_mode) != 0o700:
        raise OSError(f"sealed files are not owner-only: {modes}")
    return sums


def canonical(value):
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def flat(text):
    return re.sub(r"\s+", " ", text).strip().lower()


def present(value, text):
    return bool(value) and flat(value) in flat(text)


def score_probe(probe, text, also_absent=()):
    """found: every expected fact is in the text. bled: how many forbidden facts are in the text, counting the
    probe's own and any also_absent ones (for rules: every replaced or retracted rule text, of any key)."""
    found = all(present(value, text) for value in probe["expect_present"])
    bled = sum(present(value, text) for value in set(probe["expect_absent"]) | set(also_absent))
    return found, bled


def obsolete_rules(corpus, upto_seq):
    """Every rule text that was replaced or retracted by event upto_seq and is not live again for any key."""
    state = rule_state(corpus, upto_seq)
    live = {current for current, _ in state.values() if current}
    return sorted({text for _, old in state.values() for text in old} - live)


def percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, round(pct / 100 * len(ordered) + 0.5) - 1))
    return round(ordered[rank], 3)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="scenarios.py", description="Write a Memory Arena split.")
    parser.add_argument("--split", choices=("open", "holdout"), default="open")
    parser.add_argument("--seed", type=int, default=SEED, help="the holdout needs its own seed, kept private")
    parser.add_argument("--out", required=True)
    options = parser.parse_args(argv)
    out = Path(options.out).resolve()
    if options.split == "open":
        sums = write_spec(out, options.seed)
    else:
        try:
            sums = write_spec(out, options.seed, holdout_world(options.seed), sealed=True)
        except ValueError as error:
            parser.error(str(error))
    print(json.dumps({"split": options.split, "files_sha256": sums, "commitment_sha256": commitment(sums)},
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
