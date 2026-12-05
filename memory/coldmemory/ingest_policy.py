"""Owner-defined release gates for a non-private corpus."""

import re

from .ingest import frontmatter


class ReleaseDenied(ValueError):
    pass


def check_release(corpus, approved, scope, policy):
    if not isinstance(policy, dict) or policy.keys() != {"mosaics"} or not isinstance(policy["mosaics"], list):
        raise ValueError("release policy must contain a mosaics array")
    records = []
    for note in corpus.notes.values():
        meta, start = frontmatter(note.lines)
        if note.lines[0].strip() == "---" and start == 0:
            raise ReleaseDenied("unterminated document frontmatter")
        labels = meta.get("classification", [scope]).copy()
        if not labels:
            raise ReleaseDenied("missing document classification value")
        for line in note.lines[start:]:
            match = re.fullmatch(r"\s*\*{0,2}classification\*{0,2}:\*{0,2}\s*(.*?)\s*", line, re.I)
            if match:
                labels.append(match[1].strip("\"'"))
        if (any(label.casefold() != scope for label in labels)
                or {"private", "restricted"}.intersection(note.tags)):
            raise ReleaseDenied("document classification prevents release")
        records.append("\n".join([note.key, *note.lines]).casefold())
    for entry in approved:
        text = entry["title"] + "\n" + entry["decision"]
        if re.search(r"(?<!\w)#(?:private|restricted)\b", text, re.I):
            raise ReleaseDenied("document classification prevents release")
        records.append(text.casefold())
    for rule in policy["mosaics"]:
        if not isinstance(rule, dict) or rule.keys() != {"entity", "facts"}:
            raise ValueError("invalid mosaic rule")
        entity, facts = rule["entity"], rule["facts"]
        if (not isinstance(entity, str) or not entity.strip() or not isinstance(facts, list)
                or any(not isinstance(f, str) or not f.strip() for f in facts)
                or len({f.strip().casefold() for f in facts}) < 2):
            raise ValueError("a mosaic rule needs an entity and two distinct facts")
        linked = [record for record in records if entity.strip().casefold() in record]
        if all(any(fact.strip().casefold() in record for record in linked) for fact in facts):
            raise ReleaseDenied("entity and restricted combination of facts occur in this release")
