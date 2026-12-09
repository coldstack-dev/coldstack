"""Bounded deterministic packets from materialized live views."""

import json
import math
import os
import re
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from . import claim_admission, cold_archive, live_cards, seen_links
from .hook_cmd import CLEAN_SLATE_PREFIX
from .push import TOKEN_PATTERN, tokens

_STOP = set('''a an the my i me you your we our is are was were do did does what which where when how any have has had to of for in on with and or about please tell show give sent gave last night overnight today yesterday this week create make build write draft suggest invent brainstorm ideas new help could would should can want need done finish finished status lol okay yeah hey still actually really
just like right now thing things going also already even all that there here them they their been being into from some
more very much many back then well good way time look looked know see saw doing using use at it its so if go no yes not
but too why who'''.split())


def parse_time_window(prompt, now=None, tz_name=None):
    text = prompt.casefold()
    if not re.search(r'\b(last night|overnight|today|yesterday|this week)\b', text):
        return None
    clock = now or datetime.now(timezone.utc)
    zone = tz_name or os.environ.get('COLDMEMORY_TZ') or os.environ.get('TZ')
    try:
        clock = clock.astimezone(ZoneInfo(zone)) if zone else clock.astimezone()
    except (KeyError, ValueError):
        clock = clock.astimezone()
    day = clock.replace(hour=0, minute=0, second=0, microsecond=0)
    text = prompt.casefold()
    if re.search(r'\b(?:last night|overnight)\b', text):
        return day - timedelta(hours=6), day + timedelta(hours=8)
    if re.search(r'\byesterday\b', text):
        return day - timedelta(days=1), day
    if re.search(r'\btoday\b', text):
        return day, day + timedelta(days=1)
    if re.search(r'\bthis week\b', text):
        start = day - timedelta(days=day.weekday())
        return start, start + timedelta(days=7)
    return None


def _terms(text):
    return list(dict.fromkeys(w for w in live_cards._words(text) if w not in _STOP and len(w) > 1))


def _compounds(prompt, snapshot):
    words = [word if len(word) > 1 else '' for word in re.findall(r'[^\W_]+', prompt.casefold())]
    known = (snapshot['streams'], snapshot['alias'], snapshot['frequencies'])
    found = set()
    for w1, w2 in zip(words, words[1:]):
        if not (w1 and w2) or (w1 in _STOP and w2 in _STOP):
            continue
        joined = w1 + w2
        options = [joined, f'{w1}-{w2}'] + ([joined[:-1]] if joined.endswith('s') and not joined.endswith('ss') else [])
        found.update(term for term in options if term not in _STOP and any(term in keys for keys in known))
    return found


def _in_window(card, window, slots):
    key = live_cards._stamp(window[0]) + '/' + live_cards._stamp(window[1])
    return (any(window[0] <= live_cards._date(item['timestamp']) < window[1] for slot in slots for item in card[slot])
            or card.get('milestone_counts', {}).get(key, 0) > 0)


def _size(*lines):
    return (sum(len(TOKEN_PATTERN.findall(line)) for line in lines), sum(map(len, lines)), len(lines))


def _add(*sizes):
    return tuple(map(sum, zip(*sizes)))


def _joined_tokens(*sizes):
    words, chars, count = _add(*sizes)
    return max(words, -(-(chars + max(0, count - 1)) // 3))


def _rule_count(lines):
    index = live_cards.OWNER_INDEX
    return sum(len([item for item in line[len(index):].split(', ') if not re.fullmatch(r'\+\d+ more', item)])
               if line.startswith(index) else 1 for line in lines)


def _drop_owner_line(lines):
    """Shrink the owner card by one step without losing a rule silently: the last full line folds into the index line
    as name:line, and when only the index is left its last name becomes part of "+N more"."""
    index = live_cards.OWNER_INDEX
    if not lines[-1].startswith(index):
        lines.append(index)
    items = [item for item in lines[-1][len(index):].split(', ') if item]
    more = items and re.fullmatch(r'\+(\d+) more', items[-1])
    named, extra = (items[:-1], int(more[1])) if more else (items, 0)
    if len(lines) > 1:
        cited = re.search(r'\(_ledger/private/(rules/)?([^()]+?)\.md:(\d+)\)$', lines.pop(-2))
        if cited:
            named.insert(0, ('' if cited[1] else '../') + cited[2] + ('' if cited[3] == '7' else ':' + cited[3]))
        else:
            extra += 1
    elif len(named) > 1:
        named, extra = named[:-1], extra + 1
    else:
        lines.pop()
        return
    lines[-1] = index + ', '.join(named + ([f'+{extra} more'] if extra else []))


def _clean_slate(owner, limit):
    lines = owner.splitlines()
    while lines:
        body = '\n'.join(lines)
        rules = _rule_count(line for line in lines if line.startswith(('- ', live_cards.OWNER_INDEX)))
        receipt = f'[ColdMemory: 0 tok | L0:{rules} rules | L1:0 streams | L2:0 cards | clean-slate]'
        for _ in range(3):
            receipt = re.sub(r': \d+ tok', f': {tokens(body + chr(10) + receipt)} tok', receipt, count=1)
        if tokens(body + '\n' + receipt) <= limit:
            return body + '\n' + receipt
        _drop_owner_line(lines)
    return ''


def _cover_query(items, query):
    remaining = [(item, set(_terms(item['quote'] + ' ' + item.get('rule_key', '')))) for item in items]
    uncovered, ordered = set(query), []
    while remaining:
        best = max(remaining, key=lambda pair: (len(uncovered & pair[1]), len(query & pair[1]),
                                                pair[0].get('rule_key', '').startswith('owner-memory:'),
                                                pair[0].get('timestamp', ''), pair[0].get('rule_key', '')))
        remaining.remove(best)
        uncovered -= best[1]
        ordered.append(best[0])
    return ordered


def empty_snapshot():
    return dict(streams={}, alias={}, owner='', world='', documents={}, frequencies=Counter(), average=1, seen_links={},
                owner_entries=[])


def load_owner(views_dir):
    """(owner card text, [{text, valid_from, valid_until}] per card entry). The text is rebuilt from the entries, so
    it always matches their windows. Views written before the entries file existed have no entries; an unreadable
    one gives no lines."""
    root = Path(views_dir)
    try:
        held = json.loads((root / live_cards.OWNER_CARD).read_text(encoding='utf-8'))
    except FileNotFoundError:
        return (root / 'owner-card-global.txt').read_text(encoding='utf-8'), []
    except (OSError, ValueError):
        return '', []
    entries = held.get('entries') if isinstance(held, dict) else None
    if not (isinstance(entries, list) and all(isinstance(e, dict) and isinstance(e.get('text', e.get('item')), str)
                                              for e in entries)):
        return '', []
    return live_cards.owner_card_text(entries), entries


def owner_in_force(owner, entries, clock):
    """The owner card rebuilt from the entries whose valid_from/valid_until window holds at clock. An entry that
    spans several lines stays or goes whole."""
    if not entries:
        return owner
    return live_cards.owner_card_text([e for e in entries if claim_admission.in_window(e.get('valid_from'),
                                                                                       e.get('valid_until'), clock)])


def load_views(views_dir, with_seen_links=True):
    root = Path(views_dir)
    owner, owner_entries = load_owner(root)
    snapshot = dict(streams=json.loads((root / 'streams.json').read_text(encoding='utf-8')), owner=owner,
                owner_entries=owner_entries,
                alias=json.loads((root / 'alias.json').read_text(encoding='utf-8')),
                world=(root / 'world-map.txt').read_text(encoding='utf-8'),
                seen_links=(seen_links.load_index(root) or {}) if with_seen_links else {})

    documents = {sid: Counter(_terms(' '.join([card['name'], sid, ' '.join(card.get('search_terms', []))] +
                  [item['quote'] for slot in ('slot_a', 'slot_b', 'slot_c') for item in card[slot]])))
                 for sid, card in snapshot['streams'].items()}
    frequencies = Counter(term for doc in documents.values() for term in doc)
    snapshot.update(documents=documents, frequencies=frequencies,
                    average=sum(sum(doc.values()) for doc in documents.values()) / max(1, len(documents)) or 1)
    return snapshot


def _restricted(snapshot, allowed_scopes):
    streams = {sid: card for sid, card in snapshot['streams'].items() if card.get('scope') in allowed_scopes}
    active = sorted((card for card in streams.values() if card.get('state') == 'active'),
                    key=lambda card: (card.get('source_max_ts', 0), card['sid']), reverse=True)
    alias = {}
    for term, pairs in snapshot['alias'].items():
        kept = [pair for pair in pairs if pair[0] in streams]
        if kept:
            alias[term] = kept
    documents = {sid: snapshot['documents'][sid] for sid in streams}
    return dict(snapshot, owner=snapshot['owner'] if 'private' in allowed_scopes else '', streams=streams, alias=alias,
                world=''.join(card['sid'] + '\n' for card in active), documents=documents,
                frequencies=Counter(term for doc in documents.values() for term in doc),
                average=sum(sum(doc.values()) for doc in documents.values()) / max(1, len(documents)) or 1)


def route_prompt(views_dir, prompt, cwd=None, turn_kind='turn', max_tokens=480,
                 deadline_ms=25.0, now=None, tz_name=None, clean_slate=False, archive_path=None,
                 missed_hunt_path=None, open_tasks=None, allowed_scopes=None, verify_cap_ms=10.0):
    views = Path(views_dir)
    spare = archive_path or missed_hunt_path or open_tasks
    snapshot = (empty_snapshot() if spare and not (views / 'streams.json').is_file()
                else load_views(views, with_seen_links='://' in prompt))
    return route_snapshot(snapshot, prompt, cwd, turn_kind, max_tokens, deadline_ms, now, tz_name, clean_slate,
                          archive_path, missed_hunt_path, open_tasks=open_tasks, allowed_scopes=allowed_scopes,
                          verify_cap_ms=verify_cap_ms)


def _named(name, sid, prompt):
    words = cold_archive._tokens(prompt)
    if cold_archive._name_hit(name, words) or cold_archive._name_hit(sid, words):
        return True
    name_words = set(cold_archive._tokens(name)) or set(cold_archive._tokens(sid))
    return len(set(words) & name_words) >= min(2, len(name_words)) > 0 and bool(set(_terms(prompt)) & name_words)


def _name_overlap(name, sid, prompt):
    return len(set(_terms(prompt)) & set(_terms(name + ' ' + sid)))


def _wake_dusty(archive_path, prompt, streams, end, stat_cache, deadline_ms, allowed_scopes=None):
    remaining = (end - time.monotonic()) * 1000
    if remaining <= 0 or not cold_archive.warm_reader(archive_path, timeout_ms=remaining):
        return []
    budget = min(max(5.0, deadline_ms * 0.2), (end - time.monotonic()) * 1000)
    if budget <= 0:
        return []
    cards = cold_archive.wake_archived_cards(archive_path, prompt, exclude_sids=set(streams), limit=3,
                                             deadline_ms=budget, stat_cache=stat_cache, allowed_scopes=allowed_scopes)
    return [card for card in cards
            if (card['spans'] or card['slot_a'] or card['slot_c']) and _named(card['name'], card['sid'], prompt)]


def route_snapshot(snapshot, prompt, cwd=None, turn_kind='turn', max_tokens=480,
                   deadline_ms=25.0, now=None, tz_name=None, clean_slate=False, archive_path=None,
                   missed_hunt_path=None, open_tasks=None, allowed_scopes=None, verify_cap_ms=10.0):
    """With allowed_scopes set, cards, dusty archive cards, learned hints and the owner's private lines outside
    those scopes are dropped before scoring, and scores use only the allowed cards. A card with no scope is dropped."""
    limit = max(0, min(int(max_tokens), 150 if turn_kind == 'post_compact' else 495))
    clock = live_cards._date(now or datetime.now(timezone.utc))
    if snapshot.get('owner_entries'):
        snapshot = dict(snapshot, owner=owner_in_force(snapshot['owner'], snapshot['owner_entries'], clock))
    hot_sids = snapshot['streams']
    if allowed_scopes is not None:
        private = 'private' in allowed_scopes
        snapshot = _restricted(snapshot, allowed_scopes)
        if not private:
            missed_hunt_path = None
    if clean_slate or CLEAN_SLATE_PREFIX.match(prompt):
        return _clean_slate(snapshot['owner'].strip(), limit)
    seen = [seen_links.header(url, entry) for url, entry in
            seen_links.lookup(snapshot.get('seen_links'), prompt, allowed_scopes=allowed_scopes)]
    end = time.monotonic() + max(0, deadline_ms) / 1000
    query = set(_terms(prompt)) | _compounds(prompt, snapshot)
    if re.search(r'\b(?:links?|articles?|papers?|sources?|references?)\b', prompt, re.I) and re.search(r'\b(?:share|shared|send|sent|give|gave|quote|cite|my)\b', prompt, re.I):
        query.add('links')
    window = parse_time_window(prompt, now, tz_name)
    personal = bool(re.search(r"\b(my|mine|I sent|I gave you|I shared)\b", prompt, re.I))
    streams = snapshot['streams']
    documents = snapshot['documents']
    average = snapshot['average']
    ranked = []
    for sid, card in streams.items():
        if time.monotonic() >= end:
            break
        doc = documents[sid]
        overlap = query & doc.keys()
        opaque = bool(live_cards.UUID_LIKE.fullmatch(sid.rpartition('/')[2].removeprefix('dataset:')))
        alias = 0 if opaque else sum(1 for term in query if any(pair[0] == sid for pair in snapshot['alias'].get(term, [])))
        if not overlap and not alias and not (window and not query and card['slot_c']):
            continue
        name_hit = sid in query or bool(query.intersection(_terms(card['name'] + ' ' + sid)))
        score = 6.0 * name_hit + 2.0 * alias
        for term in sorted(overlap):
            df = snapshot['frequencies'][term]
            idf = math.log(1 + (len(documents) - df + .5) / (df + .5))
            count = doc[term]
            score += idf * count * 2.2 / (count + 1.2 * (.25 + .75 * sum(doc.values()) / average))
        roots = {term[:-1] if term[:-1] in overlap else term for term in overlap}
        floor = .5 if len(roots) > 1 or any(snapshot['frequencies'][term] == 1 for term in overlap) else 1.2
        if window and overlap and floor > .5 and _in_window(card, window, ('slot_b', 'slot_c')):
            floor = .5
        if score < floor and not (window and not query) and not name_hit and not alias:
            continue
        if opaque:
            score *= .1
        if cwd and Path(cwd).name.casefold() in (sid.casefold(), card['name'].casefold()):
            score += 2
        age = max(0, (clock - live_cards._date(card['source_max_ts'])).total_seconds() / 86400)
        score += math.exp(-age / 3)
        if personal and card.get('corpus') == 'owner':
            score += 10
        ranked.append((score, sid))
    verified_cache = {}
    stat_cache = {}
    verify_end = None

    def verify_left():
        nonlocal verify_end
        if verify_end is None:
            verify_end = min(end, time.monotonic() + verify_cap_ms / 1000)
        return max(0, (verify_end - time.monotonic()) * 1000)
    ordered = sorted(ranked, key=lambda pair: (personal and streams[pair[1]].get('corpus') == 'third_party', -pair[0], pair[1]))
    selected = ordered[:3]
    if 'links' in query:
        def index_like(sid):
            return bool(re.search(r'index|reading|papers', streams[sid]['name'] + ' ' + sid, re.I))
        owner_links = 'links:owner' if any(streams.get('links:owner', {}).get(slot) for slot in ('slot_a', 'slot_b', 'slot_c', 'links')) else None
        def verified_index(sid):
            verified_cache[sid] = live_cards.verify_card_spans(streams[sid], deadline_ms=verify_left(), now=clock, stat_cache=stat_cache)
            return any(item.get('spans') for item in verified_cache[sid]['slot_b'])
        curated = next((sid for _, sid in ordered if index_like(sid) and any(item.get('spans') for item in streams[sid]['slot_b'])
                        and verified_index(sid)), None)
        sources = [sid for sid in (curated, owner_links) if sid]
        if sources:
            target = next((sid for _, sid in ordered if sid not in sources and not index_like(sid) and sid != 'links:owner'), None)
            primary = [curated, target, owner_links] if curated else [owner_links, target]
            selected = [(0, sid) for sid in primary if sid]
    if archive_path and set(_terms(prompt)) and not any(_named(streams[sid]['name'], sid, prompt) for _, sid in selected):
        woken = _wake_dusty(archive_path, prompt, hot_sids, end, stat_cache, deadline_ms, allowed_scopes)
        dusty = max(woken, key=lambda card: _name_overlap(card['name'], card['sid'], prompt), default=None)
        hot_best = max((_name_overlap(streams[sid]['name'], sid, prompt) for _, sid in selected), default=-1)
        if dusty and _name_overlap(dusty['name'], dusty['sid'], prompt) > hot_best:
            streams = {**streams, dusty['sid']: dict(dusty, spans=dusty['spans'] + dusty['invalid_spans'])}
            verified_cache[dusty['sid']] = dusty
            selected = [(0, dusty['sid'])] + selected[:2]
    hints = []
    if missed_hunt_path and time.monotonic() < end and Path(missed_hunt_path).is_file():
        from . import missed_hunt
        hints = missed_hunt.verified_hints(missed_hunt_path, prompt, deadline=end)
    active_tasks = list(open_tasks) if (turn_kind == 'post_compact' and open_tasks) else []
    if not selected and not hints and not active_tasks and not seen and not snapshot['owner'].strip() and not any(card['state'] == 'active' for card in streams.values()):
        return ''
    if window and len(selected) > 1 and 'links' not in query:
        if any(_in_window(streams[sid], window, ('slot_c',)) for _, sid in selected):
            selected = [pair for pair in selected if _in_window(streams[pair[1]], window, ('slot_b', 'slot_c'))]
    owner = snapshot['owner'].strip()
    receipt_room = tokens('[ColdMemory: 495 tok | L0:8 rules | L1:99 streams | L2:3 cards | verified 99/99]') + 1
    task_lines = []
    owner_lines = owner.splitlines() if owner else []
    if active_tasks:
        from . import wip_state
        if owner_lines and (limit - tokens(owner) - receipt_room - 1) < 60:
            max_task_room = max(0, limit - receipt_room)
            top_only = wip_state.render_compact_tasks(active_tasks[:1], max_task_room)
            min_task_room = tokens(top_only) + 1 if top_only else 0
            while owner_lines and (limit - tokens('\n'.join(owner_lines)) - receipt_room - 1) < min_task_room:
                _drop_owner_line(owner_lines)
            owner = '\n'.join(owner_lines)
        avail_for_tasks = limit - (tokens(owner) + 1 if owner else 0) - receipt_room
        task_budget = min(140, max(0, avail_for_tasks))
        task_block = wip_state.render_compact_tasks(active_tasks, task_budget)
        if task_block:
            task_lines = task_block.splitlines()
    elif owner_lines and tokens(owner) + receipt_room > limit:
        while owner_lines and tokens('\n'.join(owner_lines)) + receipt_room > limit:
            _drop_owner_line(owner_lines)
        owner = '\n'.join(owner_lines)
    lines = [owner] if owner else []
    if task_lines:
        lines.extend(task_lines)
    lines.extend(seen)
    rules = _rule_count(owner.splitlines()) if owner else 0
    world_count = 0
    world_text = None
    if turn_kind in ('session_start', 'post_compact', 'first_turn'):
        world = []
        for name in snapshot['world'].splitlines():
            if tokens('World: ' + ', '.join(world + [name])) <= 100:
                world.append(name)
        if world:
            world_text = 'World: ' + ', '.join(world)
            lines.append(world_text)
            world_count = len(world)
    used, valid, total = 0, 0, 0
    l2 = []
    l2_size = _size()
    room = limit - tokens('\n'.join(lines)) - receipt_room
    withheld = bool(world_text and selected and (room < 80 or room - 1 < 280))
    if world_text and (withheld or room < 0):
        lines.remove(world_text)
    card_budget = min(400, max(0, limit - tokens('\n'.join(lines)) - receipt_room - 1))
    any_evidence = False
    for card_index, (_, sid) in enumerate(selected):
        card = verified_cache.get(sid) or live_cards.verify_card_spans(streams[sid], deadline_ms=verify_left(), now=clock,
                                                                       stat_cache=stat_cache)
        total += len(streams[sid].get('spans', []))
        valid += len(card['spans'])
        candidates = []
        summaries = set()
        for slot, label in (('slot_a', 'T0_OWNER'), ('slot_b', 'reality'), ('slot_c', 'agent says')):
            items = card[slot]
            if slot == 'slot_a':
                items = [item for item in items if claim_admission.in_window(item.get('valid_from'), item.get('valid_until'), clock)]
            if window and slot != 'slot_a':
                items = [item for item in items if window[0] <= live_cards._date(item['timestamp']) < window[1]]
            if window and slot in ('slot_b', 'slot_c'):
                noun = 'milestones' if slot == 'slot_c' else 'outcomes'
                count = len(items)
                if slot == 'slot_c':
                    key = live_cards._stamp(window[0]) + '/' + live_cards._stamp(window[1])
                    count = card.get('milestone_counts', {}).get(key, count)
                summaries.add(f'{count} {noun} in window')
                candidates.append(f'{count} {noun} in window')
            ordered = list(reversed(items))
            if slot == 'slot_a':
                ordered = _cover_query(ordered, query)
            if slot == 'slot_b':
                ordered = sorted(items, key=lambda i: (not bool(re.match(r'^\s*(?:\*\*)?(?:Verdict|Status)(?:\*\*)?\s*:', i['quote'], re.I)), -len(query.intersection(_terms(i['quote']))), i.get('spans', [{}])[0].get('line_lo', 0) if i.get('spans') else 0))[:3]
            if slot == 'slot_c':
                ordered = sorted(live_cards.dedupe_milestones(items), key=lambda i: i['timestamp'], reverse=True)
                ordered.sort(key=lambda i: live_cards.milestone_rank(i['quote']))
            files_rendered = False
            for item in ordered:
                if item.get('spans'):
                    evidence = live_cards.render_evidence(item, stat_cache=stat_cache)
                    if evidence:
                        candidates.append(evidence)
                    if item.get('files') and not files_rendered:
                        candidates.append('files: ' + ', '.join(item['files']))
                        files_rendered = True
                else:
                    tid = item.get('thread_id') or ''
                    cite = ('t3:' + tid) if (tid and len(tid) <= 48) else ('eid:' + item['eid'][:12])
                    attribution = ' '.join(str(item.get(key, '')) for key in ('provider', 'actor')).strip() if slot == 'slot_c' else ''
                    candidates.append(f"{label} {attribution + ' ' if attribution else ''}{item['quote']} [{cite}]")
        candidates += [f"{link['url']} [eid:{link['eid'][:12]}]" for link in card.get('links', [])]
        header = f"{sid} ({card.get('corpus', 'owner')}, {card['freshness']})"
        chunk = [header]
        if window:
            label = re.search(r'last night|overnight|yesterday|today|this week', prompt, re.I)[0].lower()
            chunk.append(f'{label} (overnight)' if label in ('last night', 'overnight') else label)
        chunk_size = _size(*chunk)
        has_evidence = False
        for candidate in candidates:
            candidate_size = _size(candidate)
            share = card_budget // min(2, len(selected)) if 'links' in query and len(selected) > 1 and card_index < 2 else card_budget
            cap = share
            if not has_evidence and card_index == 0 and len(selected) > 1:
                cap = max(share, card_budget - min(80, card_budget // 3)) if card_budget >= 200 else share
            elif not has_evidence:
                cap = card_budget
            if (_joined_tokens(l2_size, chunk_size, candidate_size) <= card_budget
                    and _joined_tokens(chunk_size, candidate_size) <= cap):
                chunk.append(candidate)
                chunk_size = _add(chunk_size, candidate_size)
                has_evidence = has_evidence or candidate not in summaries
        any_evidence = any_evidence or has_evidence
        if len(chunk) > 1:
            l2 += chunk
            l2_size = _add(l2_size, chunk_size)
            used += 1
    for hint in hints:
        if (tokens('\n'.join(l2 + [hint])) <= card_budget
                and tokens('\n'.join(lines + l2 + [hint])) + receipt_room <= limit):
            l2.append(hint)
    if withheld and not any_evidence and tokens('\n'.join(lines + [world_text] + l2)) + receipt_room <= limit:
        lines.append(world_text)
    lines += l2
    if not lines:
        return ''
    while True:
        if not lines:
            return ''
        used = sum(any(line.startswith(sid + ' (') for line in lines) for _, sid in selected)
        world_count = world_count if world_text in lines else 0
        rules = rules if owner in lines else 0
        body = '\n'.join(lines)
        receipt = f'[ColdMemory: 0 tok | L0:{rules} rules | L1:{world_count} streams | L2:{used} cards | verified {valid}/{total}]'
        for _ in range(3):
            count = tokens(body + '\n' + receipt)
            receipt = re.sub(r': \d+ tok', f': {count} tok', receipt, count=1)
        text = (body + '\n' + receipt).lstrip()
        if tokens(text) <= limit:
            return text
        if world_text in lines:
            lines.remove(world_text)
            world_count = 0
        elif lines:
            lines.pop()
            if lines and (any(lines[-1].startswith(sid + ' (') for _, sid in selected)
                          or (task_lines and lines[-1] == task_lines[0])):
                lines.pop()
            if not lines:
                rules = used = world_count = 0
        else:
            return ''
