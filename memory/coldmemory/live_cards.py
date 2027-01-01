"""Deterministic, provenance-separated views over the event log.

Rule APIs require an existing verified owner event as the authorization witness.
Views never probe a network. Pinned overflow points to the complete JSON view.
Token ceilings use the existing push token accounting convention.
Complete card metadata and evidence live in streams.json.
"""

import fnmatch
import hashlib
import json
import os
import re
import sqlite3
import stat
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from collections import OrderedDict
from functools import lru_cache

from . import claim_admission, ledger, owner_memory
from .owner_memory import OWNER_INDEX, OWNER_MORE as OWNER_MORE, owner_card_text as owner_card_text
from .event_log import ProvenanceTier, verify_t0_claim
from .limits import SAFETY_MS
LATE = 'verification deadline'
RULE_KINDS = {'rule', 'standing_rule', 'decision'}
OWNER_CARD = 'owner-card-global.json'
OWNER_ALL = 'owner-rules-all.json'
OWNER_TOKENS = 280
OWNER_FULL_RULES = 12
OWNER_INLINE_CHARS = 120
OWNER_DECISION_LINES = 5
_SHOUTED = re.compile(r"\b(?:NEVER|ALWAYS|MUST|BAN|BANNED|FORBIDDEN|DO NOT|DON['\u2019]T|ONLY)\b")
_RULE_LABEL = re.compile(r'^(?:[-*]\s+)?(?:(?:\*\*|__)?(?:rule|standard)\s*(?:\*\*|__)?\s*:\s*(?:\*\*|__)?\s*)?', re.I)
UUID_LIKE = re.compile(r'^(?:(?:mcp|thread|project|run)[-_:])?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$', re.I)
_GENERIC_TITLES = {'untitled', 'new thread', 'new chat'}
PRODUCT_THREADS = 3
_HOLDERS = {'', '/', 'projects', 'repos', 'code', 'src', 'workspace', 'workspaces', 'scratch', 'tmp'}
_MODELS = 'opus|sonnet|haiku|fable|claude|gpt|astra|sol|terra|luna|codex|neon|gemini|grok'
_TITLE_TAG = re.compile(rf'^\s*(?:\[\s*(?:{_MODELS})\b[^\]]*\]|(?:(?:{_MODELS})-)?w\d+-t\d+\b|[a-z]{{1,5}}-\d+(?=:))[\s:]*', re.I)
_CHORE = re.compile(r'(?:confirm|(?:re-?)?review|(?:re-?)?check|independent review(?: of)?)\s+(?:pr|pull request)\b', re.I)
_TASK_WORDS = frozenset('''add audit brutal build check clean confirm create deep finish final fix full harvest implement
independent live make master merge move new pr prep profile refresh release remove repo review rewrite run security ship
study sync test ui unify update upgrade verify visual wave write'''.split())
_ALIAS_STOP = set('''the and for that this with are was were did does have has had not but you your all can just like
what when where why how from into about right now still using use look need want know going thing things actually
really okay lol yeah also already there here some more even only very much many back then them they their been being
would could should will make made get got let see saw tell told said say ask asked doing done well good way time out
off over under again too its our who which than any both each few most other such same own because before after
during without through while once always never every maybe pretty kind sort something anything nothing everything
theyre dont cant wont isnt arent didnt doesnt havent hasnt youre weve thats whats whos'''.split())


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'))


@lru_cache(maxsize=8192)
def _date(value):
    if isinstance(value, datetime):
        return value.replace(tzinfo=value.tzinfo or timezone.utc).astimezone(timezone.utc)
    return _date(datetime.fromisoformat(value.replace('Z', '+00:00'))) if value else datetime(1970, 1, 1, tzinfo=timezone.utc)


@lru_cache(maxsize=8192)
def _stamp(value):
    return _date(value).isoformat()


@lru_cache(maxsize=4096)
def _slug(value):
    name = str(value).casefold()
    slug = re.sub(r'[^a-z0-9]+', '-', name).strip('-')
    if len(slug) > 48 or not slug and name.strip():
        suffix = hashlib.sha256(name.encode('utf-8')).hexdigest()[:8]
        return (slug[:39].rstrip('-') or 'general') + '-' + suffix
    return slug or 'general'


def _words(value):
    words = re.findall(r'[^\W_]+', value.casefold())
    return list(dict.fromkeys(words + [word[:-1] for word in words if word.endswith('s') and not word.endswith('ss')]))


def _audit_schema(store):
    store.db.executescript('''
    CREATE TABLE IF NOT EXISTS rule_audit(
      sequence INTEGER PRIMARY KEY, rule_key TEXT NOT NULL, action TEXT NOT NULL,
      witness_eid TEXT NOT NULL REFERENCES event(eid), rule_json TEXT NOT NULL);
    CREATE TRIGGER IF NOT EXISTS rule_audit_no_update BEFORE UPDATE ON rule_audit
      BEGIN SELECT RAISE(ABORT, 'immutable rule history'); END;
    CREATE TRIGGER IF NOT EXISTS rule_audit_no_delete BEFORE DELETE ON rule_audit
      BEGIN SELECT RAISE(ABORT, 'immutable rule history'); END;
    ''')


def rule_history(store, rule_key=None):
    exists = store.db.execute("SELECT 1 FROM sqlite_master WHERE name='rule_audit'").fetchone()
    if not exists:
        return []
    query = ('SELECT * FROM rule_audit WHERE NOT EXISTS '
             '(SELECT 1 FROM event WHERE eid=rule_audit.witness_eid AND deleted=2)')
    rows = store.db.execute(query + (' AND rule_key=?' if rule_key is not None else '') + ' ORDER BY sequence',
                            (rule_key,) if rule_key is not None else ())
    return [dict(row, rule=json.loads(row['rule_json'])) for row in rows]


def _authorize(store, eid, tier, quote=None):
    if tier != ProvenanceTier.T0_OWNER:
        raise ValueError('only T0_OWNER may change rules')
    row = store.db.execute('SELECT * FROM event WHERE eid=?', (eid,)).fetchone()
    text = quote if quote is not None else (row['text'] if row else '')
    valid, reason = verify_t0_claim(store, eid, text)
    if not valid:
        raise ValueError(reason)
    admitted, reason = claim_admission.admit(text, source_text=row['text'])
    if not admitted:
        raise ValueError('claim rejected: ' + reason)
    return text


def _append_rule(store, key, action, eid, rule):
    _audit_schema(store)
    with store.db:
        store.db.execute('BEGIN IMMEDIATE')
        previous = _rule_revisions(store, _events(store, rule_key=key), key)
        if previous and previous[-1]['rule']['eid'] != eid:
            old = previous[-1]['rule']
            relation = 'retracts' if action == 'retire' else 'supersedes'
            store.db.execute('INSERT OR IGNORE INTO edge VALUES (?,?,?,?)', (eid, relation, 'rule:' + key + ':' + old['eid'], eid))
        store.db.execute('INSERT INTO rule_audit(rule_key,action,witness_eid,rule_json) VALUES (?,?,?,?)',
                         (key, action, eid, _json(rule)))
    return rule


def record_rule(store, rule_key, eid, quote=None, *, scope='topic', stream='general',
                tool_pattern='*', target_pattern='*', tier=ProvenanceTier.T0_OWNER, valid_from=None, valid_until=None):
    text = _authorize(store, eid, tier, quote)
    if scope not in ('global', 'topic', 'action') or not rule_key:
        raise ValueError('rule requires a key and global, topic or action scope')
    event = store.db.execute('SELECT event_time,observed_time,ref_json,text FROM event WHERE eid=?', (eid,)).fetchone()
    reason = claim_admission.window_reason(valid_from, valid_until)
    rule = dict(rule_key=rule_key, eid=eid, quote=text, timestamp=_stamp(event[0] or event[1]),
                scope=scope, stream=_slug(stream), tool_pattern=tool_pattern, target_pattern=target_pattern)
    rule.update({name: claim_admission.utc(value).isoformat() for name, value in
                 (('valid_from', valid_from), ('valid_until', valid_until)) if value and not reason})
    spans = [dict(row) for row in store.db.execute('SELECT * FROM span WHERE eid=?', (eid,))]
    local = json.loads(event['ref_json'] or '{}').get('local_owner_file')
    if local:
        rule['spans'] = spans
    files = [span for span in spans if local or _names_file(span['source_path'])]
    for span in files if not reason else ():
        reason = claim_admission.admit(event['text'], path=span['source_path'], byte_lo=span['byte_lo'],
                                       byte_hi=span['byte_hi'], line_lo=span['line_lo'], line_hi=span['line_hi'])[1]
        if reason:
            break
    if reason:
        raise ValueError('claim rejected: ' + reason)
    return _append_rule(store, rule_key, 'record', eid, rule)


def _names_file(locator):
    return bool(locator) and '#' not in locator and Path(locator).is_absolute()


def retire_rule(store, rule_key, eid, *, tier=ProvenanceTier.T0_OWNER):
    _authorize(store, eid, tier)
    history = _rule_revisions(store, rule_key=rule_key)
    if not history or history[-1]['action'] == 'retire':
        raise ValueError('no active rule')
    return _append_rule(store, rule_key, 'retire', eid, history[-1]['rule'])


def restore_rule(store, rule_key, eid, *, tier=ProvenanceTier.T0_OWNER):
    _authorize(store, eid, tier)
    history = _rule_revisions(store, rule_key=rule_key)
    if not history:
        raise ValueError('no rule history')
    candidates = [row for row in history if row['action'] != 'retire']
    if history[-1]['action'] != 'retire':
        candidates = candidates[:-1]
    if not candidates:
        raise ValueError('no earlier rule to restore')
    return _append_rule(store, rule_key, 'restore', eid, candidates[-1]['rule'])


def match_action_guardrails(rules, tool_name, target):
    """Return every matching guardrail; unrelated turns need no rule injection."""
    return [rule for rule in rules if rule.get('scope') == 'action'
            and fnmatch.fnmatchcase(tool_name, rule['tool_pattern'])
            and fnmatch.fnmatchcase(str(target), rule['target_pattern'])]


def milestone_rank(quote):
    return (bool(re.match(r'\s*persistent owner of\b', quote, re.I)),
            bool(re.search(r'\b(?:audit|rebase|fix all|round [12]|law-2|secret-scan)\b', quote, re.I)))


def dedupe_milestones(items):
    newest = {}
    for item in items:
        key = (item.get('title', ''), item['quote'].strip().casefold())
        if key not in newest or item['timestamp'] >= newest[key]['timestamp']:
            newest[key] = item
    kept = {id(item) for item in newest.values()}
    return [item for item in items if id(item) in kept]


def project_name(path):
    """The project a workspace folder belongs to: its repo folder, also for a worktree of it, without a -private or
    -public ending. '' for a folder that only holds projects or scratch work."""
    parts = Path(str(path)).parts
    if '.worktrees' in parts:
        parts = parts[:parts.index('.worktrees')]
    elif 'worktrees' in parts[:-1]:
        parts = parts[:parts.index('worktrees') + 2]
    name = re.sub(r'(?:\.git|-private|-public)$', '', parts[-1]) if parts else ''
    return '' if name.casefold() in _HOLDERS or parts[-2:-1] in (('home',), ('Users',)) else name


def _project_key(name):
    return re.sub(r'[^a-z0-9]', '', project_name(name).casefold()).removesuffix('s')


def _clean_title(title):
    """A thread title without the model tag, wave number or ticket number that T3 workers put in front."""
    while (cleaned := _TITLE_TAG.sub('', title, count=1)) != title:
        title = cleaned
    return title.strip()


def _title_project(title, projects, own):
    """The project a cleaned title names: a known one, the thread's own when the name is short for it, or a product
    name in mixed capitals that starts the title. '' when it names none."""
    words = re.findall(r'[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*', title)
    for index, word in enumerate(words):
        key = _project_key(word)
        if key in projects and (index == 0 or re.search(r'[a-z][A-Z]|[-\d]', word)):
            return own if own and _project_key(own).startswith(key) else projects[key]
    return words[0] if words and re.match(r'[A-Z][a-z]+[A-Z]', words[0]) else ''


def _title_head(title):
    """The two capitalized words that start a cleaned title, when they can name a product rather than a task."""
    words = title.split()[:2]
    if len(words) < 2 or not (re.fullmatch(r'[A-Z][a-z]+', words[0]) and re.fullmatch(r'[A-Z][a-z]+:?', words[1])):
        return ''
    head = ' '.join(words).rstrip(':')
    return '' if _TASK_WORDS.intersection(head.casefold().split()) else head


def _name_projects(events, project_roots):
    """Set each T3 event's project from its thread title and its workspace folder. Two title words that start at least
    PRODUCT_THREADS threads of one project name a product of their own."""
    owns = {pid: project_name(root) for pid, root in (project_roots or {}).items() if root}
    projects = {_project_key(name): name for name in owns.values() if name}
    parsed, threads = {}, {}
    for event in events:
        if event['ref'].get('source') != 't3':
            continue
        title, own = event['ref'].get('thread_title', ''), owns.get(event['project_id'], '')
        if (title, own) not in parsed:
            cleaned = _clean_title(title)
            parsed[title, own] = _title_project(cleaned, projects, own), _title_head(cleaned)
        named, head = parsed[title, own]
        if head and not named and event['thread_id']:
            threads.setdefault((own, head), set()).add(event['thread_id'])
    for event in events:
        if event['ref'].get('source') == 't3':
            own = owns.get(event['project_id'], '')
            named, head = parsed[event['ref'].get('thread_title', ''), own]
            event['project_name'] = named or (head if len(threads.get((own, head), ())) >= PRODUCT_THREADS else own)


def _principal_name(raw):
    return re.split(r'\s*(?:->|\u2014|--|\s+-\s+|:)\s*', raw, maxsplit=1)[0].strip()


def _stream(event):
    ref = event['ref']
    name = ref.get('stream_id') or ref.get('topic') or ref.get('directory_stream')
    title = ref.get('thread_title', '')
    parent = ref.get('parent_thread_title') or ''
    owner = re.search(r'\[PRINCIPAL:\s*([^\]]+)\]', parent) or re.search(r'Persistent Owner of\s+([A-Za-z0-9_-]+)', parent)
    if not name and ref.get('delegated_milestone') and owner:
        name = _principal_name(owner[1])
    principal = re.search(r'\[PRINCIPAL:\s*([^\]]+)\]', title + '\n' + event['text'])
    if not name and principal:
        name = _principal_name(principal[1])
    root = ref.get('project_root') or ref.get('root') or ref.get('repo')
    if not name and root:
        name = project_name(root)
    name = name or event.get('project_name')
    generic = title.strip().casefold() in _GENERIC_TITLES or bool(UUID_LIKE.fullmatch(title.strip()))
    project = event.get('project_id')
    if project and UUID_LIKE.match(str(project)) and ((title and not generic) or event.get('actor_id') or event['native_locator']):
        project = None
    name = name or project
    tagged, title = title, _clean_title(title)
    if not name and tagged and not generic and (not title or _CHORE.match(title)):
        name = 'general'
    if not name and title and not generic:
        name = _title_project(title, {}, '') or re.split(r'\s*[:|/]\s*|\s+-\s+', title, maxsplit=1)[0]
        name = re.sub(r'\b(?:[0-9a-f]{40}|\d+)\b', '', ' '.join(name.split()[:3]), flags=re.I).strip()
    name = name or event.get('actor_id')
    if not name and event['native_locator'] and ref.get('source') != 't3':
        path = Path(event['native_locator'])
        root = Path(ref.get('source_root', path.parent))
        cohesive = bool(ref.get('files')) and len(ref['files']) <= 8 and any('receipt' in name.lower() for name in ref['files'])
        standalone = not cohesive and (root == path or (path.parent == root and not re.fullmatch(r'(?:index|receipt|manifest|draft)(?:[-_]\d+)?', path.stem, re.I)))
        folder = next((part for part in reversed(path.parent.parts) if not re.fullmatch(r'[\d-]+', part)), path.parent.name)
        name = path.stem if path.suffix and standalone else (folder if path.suffix else path.name)
        if path.suffix and standalone:
            name = re.sub(r'(?:[-_]?\d+|[-_]?[0-9a-f]{40})$', '', name, flags=re.I) or path.parent.name
    name = name or event.get('project_id') or 'general'
    corpus = ref.get('corpus', 'owner')
    third_party = ref.get('third_party') or corpus in ('public', 'dataset', 'third_party') or event.get('feed_scope') == 'public'
    sid = _slug(name)
    if third_party:
        sid = 'dataset:' + sid
    return sid, str(name), 'third_party' if third_party else 'owner'


def _events(store, windows=None, rule_key=None):
    """Every live event, oldest first; with rule_key, only those that can be a revision of that rule."""
    events = []
    current = ("NOT (event.native_id LIKE 'thread-milestone:%' AND event.rowid < (SELECT max(newer.rowid) FROM event AS newer "
               "WHERE newer.fid=event.fid AND newer.native_id=event.native_id AND newer.deleted=0))")
    query = 'SELECT event.rowid AS log_sequence,event.*,feed.scope AS feed_scope FROM event LEFT JOIN feed USING(fid) WHERE deleted=0 AND ' + current
    if windows:
        bounds = [store.db.execute('SELECT julianday(?), julianday(?)', window).fetchone() for window in windows]
        aggregates = ','.join(f'sum(stamp >= {start!r} AND stamp < {end!r}) AS window_{i}' for i, (start, end) in enumerate(bounds))
        maintenance = "text LIKE '%audit%' OR text LIKE '%rebase%' OR text LIKE '%fix all%' OR text LIKE '%round 1%' OR text LIKE '%round 2%'"
        columns = ','.join('event.' + row[1] for row in store.db.execute('PRAGMA table_info(event)'))
        materialized = 'MATERIALIZED' if sqlite3.sqlite_version_info >= (3, 35) else ''
        scoped = store.db.execute("SELECT 1 FROM feed WHERE coalesce(scope,'private')!='private' LIMIT 1").fetchone()
        group = ("coalesce((SELECT scope FROM feed WHERE feed.fid=event.fid),'private') || char(31) || thread_id"
                 if scoped else 'thread_id')
        choice = "printf('%d:%020.9f:%020d',prio,stamp,sequence)"
        query = f"""WITH grouped AS {materialized} (SELECT group_id,{aggregates},
                max({choice}) AS chosen,
                max(CASE WHEN stamp >= {bounds[0][0]!r} AND stamp < {bounds[0][1]!r} THEN {choice} END) AS overnight
                FROM (SELECT rowid AS sequence, {group} AS group_id,
                    julianday(coalesce(event_time,observed_time)) AS stamp,
                    CASE WHEN {maintenance} THEN 0 ELSE 1 END AS prio
                    FROM event WHERE deleted=0 AND tier=2 AND kind='milestone' AND coalesce(thread_id,'')!='' AND {current}
                    LIMIT -1)
                GROUP BY group_id),
            leads AS (SELECT group_id,window_0,window_1,window_2,window_3,chosen FROM grouped
                UNION SELECT group_id,window_0,window_1,window_2,window_3,overnight FROM grouped WHERE overnight IS NOT NULL)
            SELECT event.rowid AS log_sequence,event.*,feed.scope AS feed_scope,
                NULL AS window_0,NULL AS window_1,NULL AS window_2,NULL AS window_3
            FROM event LEFT JOIN feed USING(fid) WHERE deleted=0
                AND NOT (tier=2 AND kind='milestone' AND coalesce(thread_id,'')!='')
            UNION ALL SELECT event.rowid,{columns},feed.scope,
                window_0,window_1,window_2,window_3 FROM leads
                JOIN event ON event.rowid=cast(substr(chosen,-20) AS INTEGER)
                LEFT JOIN feed USING(fid)"""
    if rule_key is not None:
        kinds = ','.join(f"'{kind}'" for kind in sorted(RULE_KINDS))
        query += (f" AND (event.eid IN (SELECT witness_eid FROM rule_audit WHERE rule_key=?) OR event.tier=0 AND "
                  f"event.kind IN ({kinds}) AND instr(event.ref_json, '\"rule_key\"'))")
    for row in store.db.execute(query, () if rule_key is None else (rule_key,)):
        event = dict(row)
        event['ref'] = json.loads(event['ref_json'] or '{}')
        event['ts'] = _stamp(event['event_time'] or event['observed_time'])
        event['scope'] = event['feed_scope'] or 'private'
        if (event['tier'] == 2 and event['kind'] == 'agent_turn' and event['ref'].get('source') == 't3'
                and event['ref'].get('thread_title') and not event['ref'].get('provenance', {}).get('delegated')
                and not re.match(r'^\s*(?:checking|waiting|standing by|working|running tests)\b', event['text'], re.I)):
            event['kind'] = 'milestone'
        events.append(event)
    events.sort(key=lambda event: (event['ts'], event['log_sequence']))
    titles = {(event['scope'], event['thread_id']): event['ref']['thread_title'] for event in events
              if event['thread_id'] and event['ref'].get('thread_title')}
    reality_refs = {(event['scope'], event['native_locator']): event['ref'] for event in events
                    if event['tier'] == 1 and event['ref'].get('source_root')}
    for event in events:
        if event['tier'] == 1 and (event['scope'], event['native_locator']) in reality_refs:
            latest = reality_refs[(event['scope'], event['native_locator'])]
            event['ref'].update({key: latest[key] for key in ('source_root', 'directory_stream', 'files') if key in latest})
        if (event['scope'], event['thread_id']) in titles:
            event['ref']['thread_title'] = titles[(event['scope'], event['thread_id'])]
    return events


def _rule_revisions(store, events=None, rule_key=None):
    events = _events(store) if events is None else events
    by_eid = {event['eid']: event for event in events}
    history = rule_history(store, rule_key)
    recorded = {(row['rule_key'], row['rule']['eid']) for row in history if row['action'] == 'record'}
    revisions = []
    for event in events:
        ref = event['ref']
        key = ref.get('rule_key')
        if (event['tier'] != 0 or event['kind'] not in RULE_KINDS or not key
                or rule_key is not None and key != rule_key or (key, event['eid']) in recorded):
            continue
        scope = ref.get('scope', 'topic')
        rule = dict(rule_key=key, eid=event['eid'], quote=event['text'], timestamp=event['ts'],
                    stream=_stream(event)[0], scope=scope if scope in ('global', 'topic', 'action') else 'topic',
                    tool_pattern=ref.get('tool_pattern', '*'), target_pattern=ref.get('target_pattern', '*'))
        revisions.append(dict(rule_key=key, action='record', witness_eid=event['eid'], rule=rule,
                              order=(event['ts'], event['log_sequence'], 0)))
    for row in history:
        witness = by_eid.get(row['witness_eid'])
        if witness:
            revisions.append(dict(row, order=(witness['ts'], witness['log_sequence'], row['sequence'])))
    return sorted(revisions, key=lambda row: row['order'])


def _hidden_rules(store, events):
    """{hidden id: [(order, witness eid)]} from owner supersedes and retracts edges."""
    by_eid = {event['eid']: event for event in events}
    hidden = {}
    for row in store.db.execute("SELECT * FROM edge WHERE relation IN ('supersedes','retracts')"):
        witness = by_eid.get(row['witness_eid'])
        if witness and witness['tier'] == 0:
            hidden.setdefault(row['right_id'], []).append(((witness['ts'], witness['log_sequence'], 0), row['witness_eid']))
    return hidden


def _live_rule(store, revision, hidden, clock=None, waiting=()):
    rule = revision['rule']
    if revision['action'] == 'retire':
        return False
    if clock is not None and not claim_admission.in_window(rule.get('valid_from'), rule.get('valid_until'), clock):
        return False
    if any(order >= revision['order'] and witness not in waiting
           for eid in (rule['eid'], revision['witness_eid'], 'rule:' + rule['rule_key'] + ':' + rule['eid'])
           for order, witness in hidden.get(eid, ())):
        return False
    return verify_t0_claim(store, rule['eid'], rule['quote'])[0]


def _scheduled(rule, clock):
    start = rule.get('valid_from')
    return bool(start) and not claim_admission.window_reason(start) and not claim_admission.in_window(start, None, clock)


def _rule_in_force(store, chain, hidden, clock):
    """The newest revision of one rule that has started by clock, when it is live. A revision scheduled to start
    later neither shows yet nor hides the one before it; a retire ends the rule."""
    waiting = set()
    for revision in reversed(chain):
        if revision['action'] != 'retire' and _scheduled(revision['rule'], clock):
            waiting |= {revision['rule']['eid'], revision['witness_eid']}
            continue
        return revision if _live_rule(store, revision, hidden, clock, waiting) else None
    return None


def window_edges_passed(store, clock):
    """How many valid_from/valid_until edges of recorded rules clock has reached; it changes when one starts or ends."""
    return sum(1 for row in rule_history(store) for name in ('valid_from', 'valid_until')
               if row['rule'].get(name) and not claim_admission.in_window(None, row['rule'][name], clock))


def resolve_streams(store, now=None, archive_after_days=21, project_roots=None):
    """Reduce the log without mutation or clock dependence unless now is supplied; rule windows always use now,
    the wall clock when it is not supplied. project_roots maps T3 project ids to workspace folders, so threads group
    under their project."""
    clock = _date(now) if now is not None else _date(store.db.execute('SELECT max(coalesce(event_time,observed_time)) FROM event WHERE deleted=0').fetchone()[0])
    rule_clock = clock if now is not None else datetime.now(timezone.utc)
    from .card_router import parse_time_window
    windows = [parse_time_window(label, clock) for label in ('last night', 'today', 'yesterday', 'this week')]
    events = _events(store, [(_stamp(start), _stamp(end)) for start, end in windows])
    _name_projects(events, project_roots)
    by_eid = {event['eid']: event for event in events}
    counted = set()
    window_keys = [(_stamp(start), _stamp(end), _stamp(start) + '/' + _stamp(end)) for start, end in windows]
    streams, alias = {}, {}
    spans = {}
    for row in store.db.execute('SELECT * FROM span ORDER BY sid'):
        spans.setdefault(row['eid'], []).append(dict(row))
    history = rule_history(store)
    audited = {row['rule']['eid'] for row in history} | {row['witness_eid'] for row in history}
    hidden = _hidden_rules(store, events)

    def ensure(sid, name=None, corpus='owner', scope='private'):
        return streams.setdefault(sid, dict(sid=sid, name=name or sid, corpus=corpus, scope=scope, source_max_ts=_stamp(None),
                                           slot_a=[], slot_b=[], slot_c=[], spans=[], links=[], milestone_counts={}))

    for event in events:
        if event['tier'] == 3:
            continue
        if event['tier'] == 1 and event['ref'].get('source_root'):
            locator = Path(event['native_locator'])
            root = Path(event['ref']['source_root'])
            if locator.is_relative_to(root) and any(part == 'work' or part.startswith('work-') for part in locator.relative_to(root).parts[:-1]):
                continue
        bare, name, corpus = _stream(event)
        scope = event.get('scope') or 'private'
        sid = bare if scope == 'private' else 'scope/' + scope + '/' + bare
        card = ensure(sid, name, corpus, scope)
        card['source_max_ts'] = max(card['source_max_ts'], event['ts'])
        item = dict(eid=event['eid'], timestamp=event['ts'], quote=event['text'], spans=spans.get(event['eid'], []) if event['tier'] == 1 or event['ref'].get('local_owner_file') else [])
        if event['ref'].get('files') and bare == _slug(Path(event['native_locator']).parent.name):
            item['files'] = event['ref']['files']
        if event['tier'] == 1:
            item.update(kind=event['kind'], path=event['native_locator'])
            if event['ref'].get('source') == 'obsidian':
                item['authorship'] = event['ref'].get('authorship') or 'unknown'
        owner_verified = event['tier'] == 0 and verify_t0_claim(store, event['eid'], event['text'])[0]
        if event['tier'] == 0:
            if owner_verified:
                if (event['kind'] in RULE_KINDS and not event['ref'].get('rule_key')
                        and event['eid'] not in set(hidden) | audited):
                    card['slot_a'].append(item)
                if corpus == 'owner':
                    for term in _words(event['text']):
                        if term in _ALIAS_STOP:
                            continue
                        alias.setdefault(term, {}).setdefault(sid, 0)
                        alias[term][sid] += 1
        elif event['tier'] == 1:
            item['spans'] = spans.get(event['eid'], [])
            candidates = card['slot_b'] + [item]
            cited = {}
            for candidate in candidates:
                if candidate.get('spans'):
                    span = candidate['spans'][0]
                    cited[(span['source_path'], span['line_lo'])] = candidate
            git_probes = [candidate for candidate in candidates if not candidate.get('spans') and (candidate.get('kind') == 'github_status' or re.match(r'^[0-9a-f]{40} ', candidate['quote']))][-2:]
            card['slot_b'] = sorted(cited.values(), key=lambda i: (not bool(re.match(r'^\s*(?:\*\*)?(?:Verdict|Status)(?:\*\*)?\s*:', i['quote'], re.I)), i['spans'][0]['line_lo'], i['spans'][0]['source_path']))[:8] + git_probes if cited else candidates[-2:]
        elif event['tier'] == 2 and event['kind'] == 'milestone':
            item['title'] = _clean_title(re.sub(r'\[PRINCIPAL:\s*[^\]]+\]\s*', '', event['ref'].get('thread_title', ''), flags=re.I))
            item['quote'] = (item['quote'] or item['title'])[:480]
            group = event['thread_id'] and (event.get('scope') or 'private', event['thread_id'])
            if not group or event.get('window_0') is None:
                for start, end, key in window_keys:
                    if start <= event['ts'] < end:
                        card['milestone_counts'][key] = card['milestone_counts'].get(key, 0) + 1
            elif group not in counted:
                for i, (start, end, key) in enumerate(window_keys):
                    card['milestone_counts'][key] = card['milestone_counts'].get(key, 0) + event['window_' + str(i)]
                counted.add(group)
            item.update(provider=event.get('provider', ''), actor=event.get('actor_id', ''), thread_id=event.get('thread_id', ''))
            item['maintenance'] = any(milestone_rank(item['title'] + ' ' + item['quote']))
            milestones = card['slot_c'] + [item]
            night_start, night_end, _ = window_keys[0]
            overnight = dedupe_milestones([m for m in milestones if night_start <= m['timestamp'] < night_end])
            overnight = sorted(reversed(overnight), key=lambda m: (not m['maintenance'], m['timestamp']), reverse=True)[:12]
            latest = sorted(reversed(dedupe_milestones(milestones)), key=lambda m: (not m['maintenance'], m['timestamp']), reverse=True)[:24]
            keep = {m['eid'] for m in latest + overnight}
            card['slot_c'] = [m for m in milestones if m['eid'] in keep]
        reality_verified = (event['tier'] == 1 and event['ref'].get('probe')
                            and hashlib.sha256(event['text'].encode('utf-8')).hexdigest() == event['span_sha256'])
        if (owner_verified or reality_verified) and corpus == 'owner':
            for term in set(_words(name)) - _ALIAS_STOP:
                alias.setdefault(term, {}).setdefault(sid, 0)
                alias[term][sid] = max(0.25, alias[term][sid])
    global_rules, action_rules = [], []
    chains = {}
    for revision in _rule_revisions(store, events):
        chains.setdefault(revision['rule_key'], []).append(revision)
    for chain in chains.values():
        revision = _rule_in_force(store, chain, hidden, rule_clock)
        if revision is None:
            continue
        rule = dict(revision['rule'])
        if by_eid[rule['eid']]['ref'].get('local_owner_file'):
            rule['quote'] = ledger._visible(rule['quote'])
            rule.setdefault('spans', spans.get(rule['eid'], []))
        if rule['scope'] == 'global':
            global_rules.append(rule)
            if rule['rule_key'].startswith(('owner-ledger:', 'owner-memory:')):
                card = ensure('decisions:global', 'Standing decisions')
                for term in set(_words(' '.join((rule['quote'], rule['rule_key'], rule['stream'])))) - _ALIAS_STOP:
                    alias.setdefault(term, {})['decisions:global'] = 1
                card['slot_a'].append(rule)
                card['source_max_ts'] = max(card['source_max_ts'], revision['order'][0])
        elif rule['scope'] == 'action':
            action_rules.append(rule)
        else:
            card = ensure(rule['stream'])
            card['slot_a'].append(rule)
            card['source_max_ts'] = max(card['source_max_ts'], revision['order'][0])
    for edge in store.db.execute("SELECT edge.*,event.tier,event.deleted FROM edge JOIN event ON witness_eid=eid ORDER BY CASE relation WHEN 'shared' THEN 0 ELSE 1 END,left_id,right_id,witness_eid"):
        if edge['tier'] != 0 or edge['deleted']:
            continue
        if edge['relation'] == 'shared':
            witness = by_eid.get(edge['witness_eid'])
            if witness and verify_t0_claim(store, witness['eid'], edge['right_id'])[0]:
                card = ensure('links:owner')
                card['links'].append(dict(url=edge['right_id'], eid=witness['eid']))
                card['source_max_ts'] = max(card['source_max_ts'], witness['ts'])
        elif edge['relation'] == 'selected_for':
            if any(link['url'] == edge['left_id'] for link in streams.get('links:owner', {}).get('links', [])):
                card = ensure(_slug(edge['right_id']))
                card['links'].append(dict(url=edge['left_id'], eid=edge['witness_eid']))
                card['source_max_ts'] = max(card['source_max_ts'], by_eid[edge['witness_eid']]['ts'])
    for card in streams.values():
        card['links'].sort(key=lambda link: (by_eid[link['eid']]['ts'], link['eid']), reverse=True)
        card['search_terms'] = sorted(set(_words(card['name']) + [word for item in card['slot_b'] if item.get('spans') for word in _words(item['quote'])]))[:96]
        card['updated_at'] = card['source_max_ts']
        card['state'] = 'archived' if (clock - _date(card['source_max_ts'])).total_seconds() >= archive_after_days * 86400 else 'active'
        card['spans'] = [span for item in card['slot_a'] + card['slot_b'] for span in item.get('spans', [])]
    return dict(streams=dict(sorted(streams.items())), alias={term: sorted(weights.items(), key=lambda pair: (-pair[1], pair[0]))
                for term, weights in sorted(alias.items())}, global_rules=global_rules, action_rules=action_rules)


def _most(count, fits):
    low, high = 0, count
    while low < high:
        middle = (low + high + 1) // 2
        low, high = (middle, high) if fits(middle) else (low, middle - 1)
    return low


def _fits(text, tokens):
    return max(len(re.findall(r'\w+|[^\w\s]', text)), (len(text) + 2) // 3) <= tokens


_SPAN_CACHE = OrderedDict()
_SPAN_CACHE_MAX = 2048
_SPAN_CACHE_LOCK = threading.Lock()


def _stat(source_path, key, stat_cache):
    if stat_cache is None:
        return os.stat(source_path)
    if key not in stat_cache:
        try:
            stat_cache[key] = os.stat(source_path)
        except OSError as error:
            stat_cache[key] = error
    if isinstance(stat_cache[key], OSError):
        raise stat_cache[key]
    return stat_cache[key]


def _exists(path, key, stat_cache):
    try:
        _stat(path, key, stat_cache)
        return True
    except OSError:
        return False


def _span_bytes(source_path, span, deadline=None, stat_cache=None):
    st = _stat(source_path, str(span['source_path']), stat_cache)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError('missing regular file')
    key = (str(source_path), span['byte_lo'], span['byte_hi'], span['sha256'])
    identity = (st.st_dev, st.st_ino, st.st_ctime_ns, st.st_mtime_ns, st.st_size)
    with _SPAN_CACHE_LOCK:
        cached = _SPAN_CACHE.get(key)
        if cached is not None and cached[0] == identity:
            _SPAN_CACHE.move_to_end(key)
            return cached[1]
        _SPAN_CACHE.pop(key, None)
    remaining = span['byte_hi'] - span['byte_lo']
    chunks = []
    with open(source_path, 'rb') as source:
        source.seek(span['byte_lo'])
        while remaining > 0:
            if deadline is not None and time.monotonic() >= deadline:
                raise ValueError(LATE)
            chunk = source.read(min(65536, remaining))
            if not chunk:
                raise ValueError('short span')
            chunks.append(chunk)
            remaining -= len(chunk)
    raw = b''.join(chunks)
    if hashlib.sha256(raw).hexdigest() != span['sha256']:
        return None
    with _SPAN_CACHE_LOCK:
        _SPAN_CACHE[key] = (identity, raw)
        while len(_SPAN_CACHE) > _SPAN_CACHE_MAX:
            _SPAN_CACHE.popitem(last=False)
    return raw


def _live_quote(item, stat_cache=None):
    """The text of the item's first span while it still matches the file on disk, else None."""
    span = item['spans'][0]
    try:
        raw = _span_bytes(span['source_path'], span, stat_cache=stat_cache)
        if raw is None:
            return None
        text = raw.decode('utf-8')
        return ledger._visible(text) if item.get('rule_key', '').startswith(('owner-ledger:', 'owner-memory:')) else text
    except (OSError, UnicodeError, ValueError):
        return None


def render_evidence(item, compact=False, stat_cache=None):
    spans = item.get('spans', [])
    if spans:
        span = spans[0]
        quote = _live_quote(item, stat_cache)
        if quote is None:
            return ''
        citation = span['source_path']
        if compact and '/_ledger/private/' in citation:
            citation = '_ledger/private/' + citation.split('/_ledger/private/', 1)[1]
        if compact:
            quote = re.split(r'(?<=[.!?])\s+', quote, maxsplit=1)[0]
            if len(quote) > 80:
                quote = quote[:80].rsplit(' ', 1)[0] or quote[:80]
        author = f" [author: {item['authorship']}]" if item.get('authorship') else ''
        return '- "' + quote + '" (' + citation + ':' + str(span['line_lo']) + ')' + author
    return item['quote'] + ' [eid:' + item['eid'] + ']'


def _render(card):
    pinned = [card['sid'] + ' updated_at=' + card['updated_at'], 'A:']
    rules = card['slot_a']
    for index, rule in enumerate(rules):
        line = render_evidence(rule) if rule.get('spans') else f"{rule['eid'][:12]} {rule['timestamp']} {rule['quote']}"
        remaining = len(rules) - index - 1
        pointer = f"+{remaining} more pinned -> streams.json#{card['sid']}" if remaining else ''
        if not _fits('\n'.join(pinned + [line, pointer, 'B:', 'C:']) + '\n', 120):
            pinned.append(f"+{len(rules)-index} more pinned -> streams.json#{card['sid']}")
            break
        pinned.append(line)
    reality = card['slot_b'][:3]
    milestones = list(reversed(card['slot_c'][-3:]))
    while True:
        best = None
        low, high = 0, 160
        while low <= high:
            limit = (low + high) // 2
            lines = list(pinned)
            for label, items in (('B:', reality), ('C:', milestones)):
                lines.append(label)
                for item in items:
                    prefix = 'agent says ' if label == 'C:' else ''
                    quote = render_evidence(item) if item.get('spans') else item['quote'].replace('\n', ' ')[:limit]
                    lines.append(quote if item.get('spans') else f"{prefix}{item['timestamp']} {item['eid'][:12]} {quote}")
            text = '\n'.join(lines).rstrip() + '\n'
            if _fits(text, 160):
                best = text
                low = limit + 1
            else:
                high = limit - 1
        if best is not None:
            return best
        if len(reality) > 1:
            reality.pop()
        elif len(milestones) > 1:
            milestones.pop()
        elif reality:
            reality.pop()
        else:
            milestones.pop()


def _atomic(path, content, *, durable=False):
    import tempfile
    fd, name = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as output:
            output.write(content)
            output.flush()
            if durable:
                os.fsync(output.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _index_item(rule):
    span = rule['spans'][0]
    path = span['source_path']
    if '/_ledger/private/rules/' in path:
        path = path.split('/_ledger/private/rules/', 1)[1].removesuffix('.md')
    else:
        path = '../' + path.split('/_ledger/private/', 1)[1].removesuffix('.md')
    return path if span['line_lo'] == 7 else f"{path}:{span['line_lo']}"


def _rule_text(quote):
    return _RULE_LABEL.sub('', ' '.join(quote.split()), count=1)


def _inline(quote):
    """One owner rule as a single short line: no bullet or Rule: label, cut at a word near OWNER_INLINE_CHARS."""
    text = _rule_text(quote)
    if len(text) <= OWNER_INLINE_CHARS:
        return text
    return (text[:OWNER_INLINE_CHARS].rsplit(' ', 1)[0] or text[:OWNER_INLINE_CHARS]) + '...'


def shouted(line):
    """True when a rule line carries a hard directive in capitals (NEVER, ALWAYS, MUST, DO NOT, ONLY)."""
    return bool(_SHOUTED.search(line))


def _directive_rank(candidate):
    """Sort key: explicit rules with a shouted directive, then the other standing rules, then learned style, then
    decisions kept outside rules/; inside each group lines with a directive in any case come first. The sort is
    stable, so newest first holds after that."""
    rule, text = candidate[1], _inline(candidate[2])
    standing = '/_ledger/private/rules/' in rule['spans'][0]['source_path']
    style = rule['rule_key'].startswith('owner-memory:style-')
    return (2 if style else 0 if shouted(text) else 1 if standing else 3, not shouted(text.upper()))


def _owner_entries(candidates, full, *, all_lines=False):
    """One card entry per rule: its full quoted line, or its name with a short inline text. Only the first
    OWNER_DECISION_LINES decisions kept outside rules/ get inline text, so a long decision log cannot fill the card.
    A rule kept outside the ledger has no name, so it always keeps its full line."""
    entries, spare = [], OWNER_DECISION_LINES
    for line, rule, quote in candidates:
        path = rule['spans'][0]['source_path']
        entry = dict(text=line) if full or '/_ledger/private/' not in path else dict(item=_index_item(rule))
        standing = '/_ledger/private/rules/' in path
        if 'item' in entry and (standing or all_lines or spare > 0):
            entry['line'] = _rule_text(quote) if standing else _inline(quote)
            spare -= not standing
        entries.append(dict(entry, valid_from=rule.get('valid_from'), valid_until=rule.get('valid_until')))
    return entries


def materialize_views(store, views_dir, now=None, views=None, project_roots=None):
    views = views or resolve_streams(store, now, project_roots=project_roots)
    global_rules = sorted(reversed(views['global_rules']), key=lambda r: r['timestamp'], reverse=True)
    standing = sorted((rule for rule in global_rules if rule['rule_key'].startswith('owner-memory:')),
                      key=lambda rule: rule['rule_key'].startswith('owner-memory:style-'))
    decisions = [rule for rule in global_rules if not rule['rule_key'].startswith('owner-memory:')]
    global_rules = [group[i] for i in range(max(len(standing), len(decisions))) for group in (standing, decisions) if i < len(group)]
    global_card = views['streams'].get('decisions:global')
    if global_card:
        rules = sorted(global_card['slot_a'], key=lambda rule: rule['timestamp'], reverse=True)
        kept, byte_count = [], 0
        for rule in rules:
            cost = len(_json(rule).encode()) + sum(len(_json(span).encode()) for span in rule.get('spans', []))
            if byte_count + cost <= 40000:
                kept.append(rule)
                byte_count += cost
            if len(kept) == 20:
                break
        global_card['slot_a'] = kept
        global_card['overflow_count'] = len(rules) - len(kept)
        global_card['spans'] = list({(span['source_path'], span['byte_lo'], span['byte_hi'], span['sha256']): span for rule in kept for span in rule.get('spans', [])}.values())
    candidates, seen = [], set()
    for rule in global_rules:
        quote = _live_quote(rule) if rule.get('spans') else None
        if quote is None:
            continue
        span = rule['spans'][0]
        path = span['source_path']
        source = (path, span['byte_lo'], span['byte_hi'], rule.get('valid_from'), rule.get('valid_until'))
        if source in seen:
            continue
        seen.add(source)
        if '/_ledger/private/rules/' in path:
            citation = '_ledger/private/rules/' + path.split('/_ledger/private/rules/', 1)[1]
            line = owner_memory.owner_entry(quote, f"{citation}:{span['line_lo']}")['text']
        else:
            line = render_evidence(rule, compact=True)
        candidates.append((line, rule, quote))
    entries = _owner_entries(candidates, True)
    if len(candidates) > OWNER_FULL_RULES or not _fits(owner_memory.owner_card_text(entries), OWNER_TOKENS):
        newest = sorted(candidates, key=lambda candidate: candidate[1]['timestamp'], reverse=True)
        entries = _owner_entries(sorted(newest, key=_directive_rank), False)
    owner = owner_memory.owner_card_text(entries)
    consolidated = {rule['stream'] for rule in global_rules if rule['rule_key'].startswith(('owner-ledger:', 'owner-memory:'))}
    populated = [card for card in views['streams'].values() if card['sid'] not in consolidated or any(card[slot] for slot in ('slot_a', 'slot_b', 'slot_c', 'links'))]
    ordered = sorted(populated, key=lambda c: (bool(c['slot_a']), c['source_max_ts'], c['sid']), reverse=True)
    views['streams'] = {c['sid']: c for c in ordered[:100]}
    bounded = {}
    alias_bytes = 2
    for term in sorted(views['alias'], key=lambda t: (-sum(w for sid, w in views['alias'][t]), t)):
        pairs = [pair for pair in views['alias'][term] if pair[0] in views['streams']][:8]
        if pairs and len(term) <= 48:
            size = len(_json(term)) + len(_json(pairs)) + 2
            if len(bounded) >= 2000 or alias_bytes + size > 90000:
                break
            bounded[term] = pairs
            alias_bytes += size
    views['alias'] = bounded
    sizes = {sid: len(_json({sid: card}).encode()) - 1 for sid, card in views['streams'].items()}
    if sum(sizes.values()) + 1 >= 195000:
        from .card_router import parse_time_window
        for card in views['streams'].values():
            night_start, night_end = parse_time_window('last night', _date(now or card['updated_at']))
            overnight = sorted((i for i in card['slot_c'] if night_start <= _date(i['timestamp']) < night_end), key=lambda i: (not i.get('maintenance'), i['timestamp']), reverse=True)
            latest = sorted(card['slot_c'], key=lambda i: (not i.get('maintenance'), i['timestamp']), reverse=True)[:6]
            card['slot_c'] = sorted({i['eid']: i for i in latest + overnight[:12]}.values(), key=lambda i: i['timestamp'])
        sizes = {sid: len(_json({sid: card}).encode()) - 1 for sid, card in views['streams'].items()}
    total_bytes = sum(sizes.values()) + 1
    for sid in reversed(list(views['streams'])):
        if total_bytes < 195000:
            break
        total_bytes -= sizes[sid]
        del views['streams'][sid]
    views['alias'] = {term: [(sid, weight) for sid, weight in pairs if sid in views['streams']] for term, pairs in views['alias'].items()}
    rendered = {sid: _render(card) for sid, card in views['streams'].items()}
    world = ''
    active = sorted((c for c in views['streams'].values() if c['state'] == 'active'),
                    key=lambda c: (c['source_max_ts'], c['sid']), reverse=True)
    for card in active:
        line = card['sid'] + '\n'
        if _fits(world + line, 240):
            world += line
    root = Path(views_dir)
    for directory in (root, root / 'cards'):
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(directory, 0o700)
    from . import session_brief
    briefs = session_brief.build_briefs(store.db, now=_date(now) if now is not None else None)
    briefs['roots'] = {path: project for project, path in (project_roots or {}).items() if path and project in briefs['projects']}
    outputs = {'streams.json': _json(views['streams']) + '\n', 'alias.json': _json(views['alias']) + '\n',
               'world-map.txt': world, 'owner-card-global.txt': owner}
    if briefs['all']:
        outputs[session_brief.BRIEF_FILE] = _json(briefs) + '\n'
    else:
        (root / session_brief.BRIEF_FILE).unlink(missing_ok=True)
    outputs.update({'cards/' + sid.replace(':', '_').replace('/', '_') + '.txt': text for sid, text in rendered.items()})
    if any(e['valid_from'] or e['valid_until'] for e in entries) or (root / OWNER_CARD).exists():
        _atomic(root / OWNER_CARD, _json(dict(entries=entries)) + '\n')
    if OWNER_INDEX in owner:
        all_entries = _owner_entries(candidates, False, all_lines=True)
        _atomic(root / OWNER_ALL, _json([e for e in all_entries if 'item' in e]) + '\n')
    else:
        (root / OWNER_ALL).unlink(missing_ok=True)
    for name, content in outputs.items():
        if name != 'streams.json':
            _atomic(root / name, content)
    from . import seen_links
    seen_links.write_index(root, seen_links.build_index(store.db))
    _atomic(root / 'streams.json', outputs['streams.json'], durable=True)
    current = {Path(name).name for name in outputs if name.startswith('cards/')}
    for obsolete in (root / 'cards').glob('*.txt'):
        if obsolete.name not in current:
            obsolete.unlink(missing_ok=True)
    return views


def _checked_path(source_path, roots):
    if roots is None:
        return os.path.abspath(source_path)
    path = Path(source_path).resolve()
    return path if any(path.is_relative_to(root) for root in roots) else None


def _when(item):
    """The item's time for choosing what to check first; a missing or unreadable one counts as the oldest."""
    try:
        return _date(item.get('timestamp'))
    except (ValueError, TypeError, AttributeError, OverflowError):
        return _date(None)


def verify_card_spans(card, allowed_roots=None, deadline_ms=SAFETY_MS, now=None, stat_cache=None):
    """Fail closed on missing, changed, outside-root or unverified spans. The newest are checked first, so running out
    of time costs the oldest; the returned spans keep the card's order. Running out of time also sets 'late'."""
    result = dict(card)
    deadline = time.monotonic() + deadline_ms / 1000
    roots = [Path(root).resolve() for root in allowed_roots] if allowed_roots is not None else None
    spans = card.get('spans', [])
    stamps = {item['eid']: _when(item) for slot in ('slot_a', 'slot_b') for item in card.get(slot, [])}
    reasons = {}
    for index in sorted(range(len(spans)), key=lambda i: stamps.get(spans[i]['eid'], _date(None)), reverse=True):
        span = spans[index]
        try:
            path = _checked_path(span['source_path'], roots)
            if path is None:
                raise ValueError('outside allowed roots')
            if time.monotonic() >= deadline:
                raise ValueError(LATE)
            if span['byte_hi'] < span['byte_lo']:
                raise ValueError('invalid span range')
            if _span_bytes(path, span, deadline, stat_cache) is None:
                raise ValueError('changed span')
        except (OSError, ValueError) as error:
            reasons[index] = str(error)
    verified = [span for index, span in enumerate(spans) if index not in reasons]
    invalid = [dict(span, reason=reasons[index]) for index, span in enumerate(spans) if index in reasons]
    result.update(spans=verified, invalid_spans=invalid)
    result.pop('late', None)
    if LATE in reasons.values():
        result['late'] = True
    invalid_eids = {span['eid'] for span in invalid}
    result['slot_a'] = [item for item in card.get('slot_a', []) if item['eid'] not in invalid_eids]
    result['slot_b'] = []
    for item in card.get('slot_b', []):
        if item['eid'] in invalid_eids:
            continue
        if item.get('kind') == 'probe' and item.get('path'):
            path = _checked_path(item['path'], roots)
            if time.monotonic() >= deadline:
                result['late'] = True
                continue
            if path is None or not _exists(path, str(item['path']), stat_cache):
                continue
        result['slot_b'].append(item)
    age = int((_date(now or datetime.now(timezone.utc)) - _date(card['updated_at'])).total_seconds() // 60)
    result['freshness'] = f'stale by {age} min' if age > 5 else 'fresh'
    return result


def _normalized_status(value):
    if isinstance(value, list):
        return sorted((_normalized_status(item) for item in value), key=_json)
    if isinstance(value, dict):
        return {key: _normalized_status(item) for key, item in value.items()}
    return value


def poll_github_repo_status(store, repos=(), *, runner=None, timeout=3.0, now=None):
    """Background-only optional gh probe. No credentials or network are required."""
    import subprocess
    run = runner or subprocess.run
    timestamp = _stamp(now or datetime.now(timezone.utc))
    added = 0
    if not repos:
        repos = [json.loads(row[0] or '{}').get('repo', '')
                 for row in store.db.execute('SELECT ref_json FROM event WHERE tier IN (0,1) AND deleted=0')]
    for repo in sorted(set(repos)):
        if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo):
            continue
        try:
            rows = []
            for state in ('open', 'merged'):
                command = ['gh', 'pr', 'list', '--repo', repo, '--state', state,
                           '--json', 'number,title,mergedAt,reviews,comments,statusCheckRollup']
                cutoff = _date(timestamp) - timedelta(days=7)
                if state == 'merged':
                    command += ['--search', 'merged:>=' + cutoff.date().isoformat()]
                command += ['--limit', '1000000']
                response = run(command,
                               capture_output=True, text=True, timeout=timeout, check=True)
                payload = json.loads(response.stdout)
                if not isinstance(payload, list):
                    raise ValueError('expected PR list')
                if state == 'merged':
                    payload = [pr for pr in payload if pr.get('mergedAt')
                               and cutoff <= _date(pr['mergedAt']) <= _date(timestamp)]
                rows.append(_normalized_status(payload))
            failed = sum(1 for pr in rows[0] for check in pr.get('statusCheckRollup', [])
                         if check.get('conclusion') in ('FAILURE', 'TIMED_OUT', 'CANCELLED', 'ACTION_REQUIRED', 'STARTUP_FAILURE')
                         or check.get('state') in ('FAILURE', 'ERROR'))
            reviews = sum(len(pr.get('reviews', [])) for group in rows for pr in group)
            comments = sum(len(pr.get('comments', [])) for group in rows for pr in group)
            text = f'GitHub {repo}: open PRs {len(rows[0])}, recent merges {len(rows[1])}, reviews {reviews}, comments {comments}, failing checks {failed}'
            digest = hashlib.sha256((repo + _json(rows)).encode()).hexdigest()
            previous = store.db.execute(
                "SELECT revision FROM event WHERE fid='github' AND native_id=? AND kind='github_status' ORDER BY rowid DESC LIMIT 1",
                (repo,)).fetchone()
            if previous and previous[0].rsplit(':', 1)[-1] == digest:
                continue
            sequence = int(previous[0].split(':', 1)[0]) if previous and ':' in previous[0] else 0
            revision = f'{sequence + 1}:{digest}'
            event = dict(eid='github:' + revision, fid='github', native_id=repo,
                         revision=revision, tier=1, event_time=timestamp, actor_kind='github',
                         kind='github_status', text=text, ref=dict(repo=repo, status=rows, probe=True))
            added += store.checkpoint(dict(fid='github', adapter='gh', scope='private'), [event])
        except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError):
            continue
    return added
