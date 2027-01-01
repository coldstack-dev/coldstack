"""Tap on the shoulder: name a saved note when the prompt or the recent talk strongly matches one of its sections,
and quote what the owner said about that topic before."""

import re
import time

from . import ledger, push, verifier
from .redact import scrub

HEADER = 'Related prior notes (ColdMemory):'
SAID = 'You said before (turns.jsonl):'
MAX_TOKENS = 230
NOTE_TOKENS = 100
MAX_SAID = 2
SAID_CHARS = 240
EXCERPT_CHARS = 140
TURNS_BYTES = 262144
PROMPT_RARE = 2
MAX_NOTES = 2
CONTEXT_CHARS = 1500
PROMPT_CHARS = 500
QUERY_TERMS = 48
MIN_RARE = 3
RARE_IDF = 1.5
ROUTINE = re.compile(r'\b(?:git|pytest|tests?|lint|ruff|prs?|merge|push|commit|diff|version|bump|rename|ci|rebase|'
                     r'branch|deploy|install|build)\b', re.I)
ACK = re.compile(r'^\W*(?:(?:ok(?:ay)?|yes|yep|yeah|sure|no|nope)\b\W*)?(?:thanks?|thank you|ty|lgtm|looks good|'
                 r'sounds good|great|nice|cool|perfect|go ahead|do it|ship it|continue|keep going|go)?\W*$', re.I)


def recent(event, state):
    """The last two owner prompts this session, any context the client sent, and the last assistant reply, scrubbed
    and cut to the last CONTEXT_CHARS characters."""
    parts = [text for text in state.get('recent', []) if isinstance(text, str)][-2:] if isinstance(state.get('recent'), list) else []
    given = event.get('context')
    given = [given] if isinstance(given, str) else given if isinstance(given, list) else []
    parts += [text[-CONTEXT_CHARS:] for text in given[-2:] if isinstance(text, str)]
    parts.append(push._previous_assistant(event.get('transcript_path'))[-CONTEXT_CHARS:])
    return scrub(' '.join(part for part in parts if part))[-CONTEXT_CHARS:]


def remember(state, prompt):
    if isinstance(prompt, str) and prompt.strip():
        kept = state.get('recent') if isinstance(state.get('recent'), list) else []
        state['recent'] = [*kept[-1:], scrub(prompt.strip())[:PROMPT_CHARS]]


def engines(server):
    """The notes engines of a hook's archive server (one scope, its own trust rules), or none."""
    if server is None:
        return []
    try:
        return list(server._engines().values())
    except (OSError, ValueError):
        return []


def _words(prompt, context):
    from .card_router import _STOP
    found = [word for word in re.findall(r'[a-z0-9]+', prompt[:PROMPT_CHARS].lower()) if len(word) > 1]
    found += [word for word in re.findall(r'[a-z0-9]+', context[-CONTEXT_CHARS:].lower()) if len(word) > 2]
    return list(dict.fromkeys(word for word in found if word not in _STOP))[:QUERY_TERMS]


def _cut(text, size):
    text = ' '.join(ledger._visible(text).split())
    return text if len(text) <= size else text[:size - 3].rsplit(' ', 1)[0] + '...'


def _matches(engine, query, wanted, asked=frozenset(), outdated=lambda text: False):
    """(rare terms shared, score, line, excerpt) for each searched section sharing MIN_RARE uncommon terms with
    the query, or PROMPT_RARE with the prompt itself. The excerpt is the section line sharing the most terms; a
    section whose best line, headings, title or path is outdated is left out. The engine reads every cited file again,
    so an edited or deleted note never shows."""
    def build():
        hits, _ = engine.search(query, 4, per_note=1)
        rows, keys = [], []
        for hit in hits:
            note = engine.corpus.notes[hit.key]
            begin, _, end = hit.section
            text = ' '.join([note.title or '', note.rel, *note.lines[begin:end]])
            rare = [term for term in sorted(wanted & set(verifier.terms(text))) if engine._idf(term) >= RARE_IDF]
            if len(rare) < MIN_RARE and len(asked.intersection(rare)) < PROMPT_RARE or note.stale:
                continue
            title = ' '.join((note.title or note.rel.rpartition('/')[2]).split())
            title = title if len(title) <= 70 else title[:67] + '...'
            path = note.path if len(note.path) <= 120 else note.rel
            body = [(len(wanted.intersection(verifier.terms(line))), -number, line)
                    for number, line in enumerate(note.lines[begin:end], begin + 1)
                    if line.strip() and not line.lstrip().startswith('#')]
            shared, number, line = max(body, default=(0, 0, ''))
            headings = [text for text in note.lines[begin:end] if text.lstrip().startswith('#')]
            filename = note.rel.rpartition('/')[2]
            stem = filename.rpartition('.')[0] or filename
            if any(map(outdated, (note.title or '', path, stem, *headings, line))):
                continue
            excerpt = f'  line {-number}: "{_cut(line.lstrip("-*> "), EXCERPT_CHARS)}"' if shared else ''
            rows.append(f'{len(rare)}\t{hit.score}\t- {title} [{path}:{begin + 1}]\t{excerpt}')
            keys.append(hit.key)
        return '\n'.join(rows), keys
    rows = []
    for row in engine._stable(build).splitlines():
        count, score, line, excerpt = row.split('\t', 3)
        rows.append((int(count), float(score), line, excerpt))
    return rows


def said(folder, prompt, context=''):
    """Up to MAX_SAID earlier owner turns from the private turns.jsonl tail that share at least two topic words with
    the prompt, newest first, as '- [YYYY-MM-DD HH:MM] "quote"' lines. The prompt itself, the recent talk and turns
    repeating a rule no longer in force are skipped."""
    if folder is None:
        return []
    from .live_cards import _ALIAS_STOP
    asked = ledger.words(prompt) - _ALIAS_STOP - {'let', 's'}
    if len(asked) < 2:
        return []
    recent = ' '.join(scrub(f'{prompt} {context}').lower().split())
    outdated = ledger.out_of_force(folder)
    rows = []
    for row in ledger._turns(folder, last=TURNS_BYTES)[::-1]:
        quote, when = row.get('quote'), row.get('when')
        if not isinstance(quote, str) or not isinstance(when, str) or len(when) < 16:
            continue
        flat = ' '.join(quote.lower().split())
        if flat in recent or ROUTINE.search(quote) and len(quote) < 60 or len(asked & ledger.words(quote)) < 2 \
                or outdated(quote):
            continue
        rows.append((quote, f'- [{when[:16].replace("T", " ")}] "{_cut(scrub(quote), SAID_CHARS)}"'))
    lines = []
    for (_, line), kept in zip(rows, verifier.keep_named(prompt, [quote for quote, _ in rows])):
        if kept and line not in lines:
            lines.append(line)
    return lines[:MAX_SAID]


def quiet(prompt):
    return not isinstance(prompt, str) or ROUTINE.search(prompt) or ACK.match(prompt) or push.is_trivial_prompt(prompt)


def milestone(cards, prompt, deadline):
    """A short attributed event when the prompt names several topic words from an active stream milestone."""
    if quiet(prompt):
        return ''
    asked = set(verifier.terms(' '.join(_words(prompt, ''))))
    best, reminder = 0, ''
    for card in cards:
        if card.get('state') != 'active' or card.get('scope') != 'private':
            continue
        for item in reversed(card.get('slot_c', ())):
            if time.monotonic() >= deadline:
                return reminder
            if item.get('maintenance') or item.get('spans') or not item.get('eid'):
                continue
            if not asked.intersection(verifier.terms(item['quote'][:EXCERPT_CHARS])):
                continue
            quote = _cut(scrub(item['quote']), EXCERPT_CHARS)
            overlap = len(asked.intersection(verifier.terms(quote)))
            if overlap >= MIN_RARE and overlap > best:
                best = overlap
                reminder = f'- Prior agent milestone: "{quote}" [eid:{item["eid"][:12]}]'
    return reminder


def whisper(found_engines, prompt, context='', folder=None):
    """Up to MAX_NOTES lines naming saved notes the prompt and recent talk point at, each with its best line when
    room allows, then up to MAX_SAID earlier owner turns on the prompt's topic; '' on routine turns and weak
    matches."""
    if quiet(prompt):
        return ''
    context = context if isinstance(context, str) else ''
    query = ' '.join(_words(prompt, context))
    wanted = set(verifier.terms(query))
    asked = wanted.intersection(verifier.terms(' '.join(_words(prompt, ''))))
    outdated = ledger.out_of_force(folder) if folder is not None else lambda text: False
    found = []
    for engine in found_engines if len(wanted) >= MIN_RARE or len(asked) >= PROMPT_RARE else ():
        try:
            found += _matches(engine, query, wanted, asked, outdated)
        except (OSError, ValueError, RuntimeError, LookupError):
            continue
    keep = verifier.keep_named(prompt, [f'{row[2]}\n{row[3]}' for row in found])
    found = [row for row, kept in zip(found, keep) if kept]
    lines, names = [HEADER], 0
    for _, _, line, excerpt in sorted(found, key=lambda row: (-row[0], -row[1], row[2])):
        named = [kept for kept in lines if not kept.startswith('  ')]
        if names < MAX_NOTES and line not in lines and push.tokens('\n'.join([*named, line])) <= NOTE_TOKENS:
            lines.append(line)
            names += 1
            if excerpt and push.tokens('\n'.join([*lines, excerpt])) <= MAX_TOKENS - 60:
                lines.append(excerpt)
    return said_block(folder, prompt, context, lines if names else [])


def said_block(folder, prompt, context='', lines=()):
    """The given whisper lines followed by the earlier owner turns on the prompt's topic that fit MAX_TOKENS."""
    lines = list(lines)
    try:
        quotes = said(folder, prompt, context)
    except (OSError, ValueError):
        quotes = []
    if quotes and push.tokens('\n'.join([*lines, SAID, quotes[0]])) <= MAX_TOKENS:
        lines.append(SAID)
        for quote in quotes:
            if push.tokens('\n'.join([*lines, quote])) <= MAX_TOKENS:
                lines.append(quote)
    return scrub('\n'.join(lines))
