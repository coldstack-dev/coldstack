"""Rebuildable provenance events. Adapters read sources; checkpoints commit with evidence."""

import contextlib
import fcntl
import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from enum import IntEnum
from pathlib import Path

from .redact import scrub
from .ledger import RELAYED, _locked, _write
from .sessions import INJECTED_TAGS


class ProvenanceTier(IntEnum):
    T0_OWNER = 0
    T1_REALITY = 1
    T2_AGENT = 2
    T3_NOISE = 3


RELATIONS = ('shared', 'selected_for', 'produced', 'covers', 'supersedes', 'retracts')
MACHINE_MARKERS = (
    '<task-notification>', '<t3_code_instructions>', '[T3 Code:', 'Delegated task ',
    'Update on pull request #', 'Pull request #', '[ORCHESTRATOR', '[PRINCIPAL:',
    '<command-message>', '<system-reminder>', '[ColdMemory:',
)
TAIL_SQL = ('SELECT sequence, event_type, actor_kind, stream_id, occurred_at, payload_json '
            'FROM orchestration_events WHERE sequence > ? ORDER BY sequence LIMIT ?')
SCHEMA = """
CREATE TABLE IF NOT EXISTS feed(fid TEXT PRIMARY KEY, scope TEXT, adapter TEXT,
 source_identity TEXT, incarnation TEXT, cursor TEXT, verified_through TEXT, coverage_state TEXT);
CREATE TABLE IF NOT EXISTS event(eid TEXT PRIMARY KEY, fid TEXT REFERENCES feed(fid), native_id TEXT,
 revision TEXT, event_time TEXT, observed_time TEXT, tier INTEGER CHECK(tier BETWEEN 0 AND 2),
 actor_kind TEXT, actor_id TEXT, provider TEXT, project_id TEXT, thread_id TEXT, kind TEXT,
 native_locator TEXT, label TEXT, text TEXT, span_sha256 TEXT, ref_json TEXT,
 deleted INTEGER DEFAULT 0, UNIQUE(fid, native_id, revision));
CREATE TABLE IF NOT EXISTS span(sid TEXT PRIMARY KEY, eid TEXT REFERENCES event(eid), source_path TEXT,
 byte_lo INTEGER, byte_hi INTEGER, line_lo INTEGER, line_hi INTEGER, sha256 TEXT);
CREATE TABLE IF NOT EXISTS edge(left_id TEXT, relation TEXT CHECK(relation IN
 ('shared','selected_for','produced','covers','supersedes','retracts')), right_id TEXT,
 witness_eid TEXT REFERENCES event(eid), PRIMARY KEY(left_id,relation,right_id,witness_eid));
"""


def _str(value):
    return value.encode('utf-8', 'replace').decode('utf-8') if isinstance(value, str) else ''


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'))


def _hash(value):
    return hashlib.sha256(value if isinstance(value, bytes) else value.encode('utf-8')).hexdigest()


def _scrub_ref(value):
    if isinstance(value, str):
        return scrub(_str(value))
    if isinstance(value, dict):
        return {k: _scrub_ref(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_ref(v) for v in value]
    return value


def _now():
    return datetime.now(timezone.utc).isoformat()


def _timestamp(value):
    try:
        datetime.fromisoformat(value)
        return _str(value)
    except (ValueError, TypeError):
        return ''


def _object(value):
    try:
        obj = json.loads(value)
        return obj if isinstance(obj, dict) else {}
    except (ValueError, TypeError):
        return {}


def owner_spans(text):
    """Return contiguous original character ranges, excluding pastes, quotes, echoes and text a renderer hides:
    HTML comments, markdown comment lines and a leading YAML frontmatter block."""
    excluded = []
    for pattern in (r'(?ms)^\s*(`{3,}|~{3,})[^\n]*\n.*?(?:^\s*\1[^\n]*(?:\n|$)|\Z)',
                    r'(?m)^\s*>[^\n]*(?:\n|$)',
                    r'(?is)<pasted_content\b[^>]*>.*?(?:</pasted_content>|\Z)',
                    r'(?s)<!--.*?(?:-->|\Z)',
                    r'(?m)^[ \t]*\[[^\]\n]*\]:[ \t]*(?:#|<>)[^\n]*(?:\n|$)',
                    r'(?ms)\A\s*---[ \t]*\n.*?^---[ \t]*$',
                    r'(?is)<!--\s*coldmemory\b.*?(?:<!--\s*/coldmemory\s*-->|\Z)',
                    r'(?is)<coldmemory\b[^>]*>.*?(?:</coldmemory>|\Z)'):
        excluded.extend((m.start(), m.end()) for m in re.finditer(pattern, text))
    cursor = 0
    spans = []
    for lo, hi in sorted(excluded) + [(len(text), len(text))]:
        if lo > cursor and text[cursor:lo].strip():
            spans.append((cursor, lo))
        cursor = max(cursor, hi)
    return spans


def _machine_turn(text):
    return (RELAYED in text or any(line.lstrip().startswith(MACHINE_MARKERS) for line in text.splitlines())
            or re.search(r'(?m)^\s*<(?:' + '|'.join(INJECTED_TAGS) + r')\b', text) is not None)


def _managed_jsonl(row, text):
    env = row.get('env')
    return (bool(row.get('isSidechain') or row.get('isCompactSummary') or row.get('agentId')
                 or row.get('parentSessionId') or ('entrypoint' in row and row['entrypoint'] != 'cli')) or '<t3_code_instructions>' in text
            or '[T3 Code:' in text or '.t3/' in _str(row.get('cwd')).replace('\\', '/')
            or any(str(k).startswith('T3_') for k in (env if isinstance(env, dict) else {})))


def classify_turn(text='', *, source='', metadata=None):
    """Fail closed on channel identity. Content filters can only reduce authority."""
    m = metadata or {}
    role = m.get('role')
    if m.get('streaming') or m.get('isMeta') or m.get('isCompactSummary') or role in ('tool', 'system', 'reasoning') or m.get('channel') in ('analysis', 'reasoning', 'commentary'):
        return ProvenanceTier.T3_NOISE
    if _machine_turn(text) or text.startswith('# AGENTS.md instructions'):
        return ProvenanceTier.T3_NOISE
    if role == 'assistant' and m.get('finalized') is True:
        return ProvenanceTier.T2_AGENT
    if source == 'reality' and m.get('probe') is True:
        return ProvenanceTier.T1_REALITY
    delegated = (m.get('isSidechain') or m.get('delegated') or m.get('parentThreadId')
                 or 'delegated-task' in _str(m.get('threadId')))
    human = (source == 't3' and m.get('createdBy') == 'user'
             and m.get('creationSource') in ('web', 'mobile'))
    direct = (source in ('claude', 'codex') and m.get('direct_client') is True
              and m.get('createdBy', 'user') == 'user')
    if role == 'user' and (human or direct) and not delegated and owner_spans(text):
        return ProvenanceTier.T0_OWNER
    return ProvenanceTier.T3_NOISE


class EventStore:
    def __init__(self, store):
        self.path = Path(store) / '_ledger' / 'private' / 'events.sqlite'
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.path.parent, 0o700)
        # Closing any descriptor of the database file drops SQLite's locks on it for this whole process, so the file
        # is only opened here to create it, and openers queue on the folder instead.
        with contextlib.suppress(FileExistsError):
            os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
        os.chmod(self.path, 0o600)
        queue = os.open(self.path.parent, os.O_RDONLY)
        try:
            # Two openers switching a new file to WAL at once fail with "database is locked"; open one at a time.
            fcntl.flock(queue, fcntl.LOCK_EX)
            self.db = sqlite3.connect(self.path)
            self.db.row_factory = sqlite3.Row
            self.db.execute('PRAGMA foreign_keys=ON')
            self.db.execute('PRAGMA journal_mode=WAL')
            self.db.executescript(SCHEMA)
        except sqlite3.DatabaseError as error:
            error.args = (f'{self.path}: {error}',)
            raise
        finally:
            os.close(queue)

    def close(self):
        self.db.close()

    def checkpoint(self, feed, events=(), spans=(), edges=(), before_commit=None, *, owner_witness=None):
        """Insert immutable revisions and move the cursor under the same write lock."""
        count = 0
        spans = list(spans)
        witnesses = {span['eid']: span for span in spans}
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            previous = self.db.execute('SELECT cursor FROM feed WHERE fid=?', (feed['fid'],)).fetchone()
            if 'expected_cursor' in feed and (previous['cursor'] if previous else None) != feed['expected_cursor']:
                raise ValueError('feed checkpoint changed; retry')
            self.db.execute('INSERT OR IGNORE INTO feed(fid) VALUES (?)', (feed['fid'],))
            from .memory_control import blocker, policy, hidden_event
            from .directives import incognito
            controls, blocks = policy(self.path.parent), blocker(self.path.parent)
            skipped = set()
            for item in events:
                event = dict(item)
                # A stored decision can quote a privacy instruction without issuing one.
                kind = event.get('kind')
                normative = kind in ('standing_rule', 'rule', 'decision', 'retraction', 'owner_gave')
                conversational = not normative and kind not in ('probe', 'github_status') and feed.get('adapter') != 'ledger'
                if hidden_event(controls, event, blocks) or (conversational and incognito(event.get('text'))):
                    skipped.add(event["eid"])
                    continue
                tier = ProvenanceTier(event['tier'])
                if tier == ProvenanceTier.T3_NOISE:
                    continue
                if normative and tier != ProvenanceTier.T0_OWNER:
                    raise ValueError('normative event requires owner provenance')
                if tier == ProvenanceTier.T0_OWNER and owner_witness is not None:
                    # Hub witnesses persist raw text, so create them only after the privacy gate.
                    span = owner_witness(event)
                    spans.append(span)
                    witnesses[span['eid']] = span
                ref = event.get('ref', {})
                text = _str(event.get('text'))
                label = _str(event.get('label'))
                if tier == ProvenanceTier.T0_OWNER:
                    witness = witnesses.get(event['eid'])
                    if (not text or not witness or witness['sha256'] != _hash(text)
                            or witness['byte_hi'] - witness['byte_lo'] != len(text.encode('utf-8'))):
                        raise ValueError('unwitnessed owner event')
                clean = scrub(text)
                clean_label = clean[:len(label)] if label and text.startswith(label) else scrub(label)
                ref = dict(ref, scrubbed=ref.get('scrubbed', False) or clean != text or clean_label != label)
                event.update(text=clean, label=clean_label, ref_json=_json(_scrub_ref(ref)),
                             span_sha256='' if ref['scrubbed'] else event.get('span_sha256', _hash(text)))
                event.pop('ref', None)
                event.setdefault('observed_time', _now())
                keys = list(event)
                result = self.db.execute('INSERT OR IGNORE INTO event(' + ','.join(keys) + ') VALUES ('
                                         + ','.join('?' for _ in keys) + ')', [event[k] for k in keys])
                count += result.rowcount
            for span in spans:
                row = self.db.execute('SELECT ref_json FROM event WHERE eid=?', (span['eid'],)).fetchone()
                if row and not _object(row[0]).get('scrubbed'):
                    self.db.execute('INSERT OR IGNORE INTO span VALUES (?,?,?,?,?,?,?,?)',
                                    tuple(span[k] for k in ('sid','eid','source_path','byte_lo','byte_hi',
                                                           'line_lo','line_hi','sha256')))
            for left, relation, right, witness in edges:
                if witness in skipped or left in skipped or right in skipped:
                    continue
                if relation not in RELATIONS:
                    raise ValueError('invalid edge relation')
                row = self.db.execute('SELECT tier FROM event WHERE eid=?', (witness,)).fetchone()
                if relation in ('shared', 'selected_for', 'retracts') and (not row or row[0] != 0):
                    raise ValueError('owner witness required')
                self.db.execute('INSERT OR IGNORE INTO edge VALUES (?,?,?,?)', (left, relation, right, witness))
            for key in ('scope','adapter','source_identity','incarnation','cursor','verified_through','coverage_state'):
                if key in feed:
                    self.db.execute('UPDATE feed SET ' + key + '=? WHERE fid=?', (feed[key], feed['fid']))
            if before_commit:
                before_commit()
        return count


def _store(value):
    return value if isinstance(value, EventStore) else EventStore(value)


def _records(fid, native, revision, text, source, meta, locator, timestamp='', provider='', extra=None):
    tier = classify_turn(text, source=source, metadata=meta)
    if tier == ProvenanceTier.T3_NOISE:
        return [], [], [], tier
    ranges = owner_spans(text) if tier == ProvenanceTier.T0_OWNER else [(0, len(text))]
    events, spans, edges = [], [], []
    for lo, hi in ranges:
        part = text[lo:hi]
        clean_part = scrub(part)
        eid = _hash(_json([fid, native, revision, lo, hi]))
        identity = {k: meta[k] for k in ('role', 'createdBy', 'creationSource', 'isSidechain',
                    'isMeta', 'isCompactSummary', 'delegated', 'parentThreadId', 'threadId', 'direct_client', 'finalized', 'streaming') if k in meta}
        ref = dict(extra or {}, source=source, provenance=identity, char_lo=lo, char_hi=hi, scrubbed=clean_part != part)
        if tier == ProvenanceTier.T2_AGENT:
            ref.update({k: meta.get(k, []) for k in ('files_touched', 'commits', 'artifacts')})
            ref.update(ts=_timestamp(timestamp), provider=provider, actor=meta.get('actor', 'agent'),
                       thread_id=meta.get('threadId', ''), thread_title=meta.get('thread_title', ''))
            part = clean_part[:200].encode('utf-8')[:250].decode('utf-8', 'ignore')
        events.append(dict(eid=eid, fid=fid, native_id=str(native) + ':' + str(lo), revision=str(revision),
                           event_time=_timestamp(timestamp), tier=int(tier), actor_kind='owner' if tier == 0 else 'agent',
                           actor_id=_str(meta.get('actor')), provider=provider,
                           project_id=_str(meta.get('projectId')), thread_id=_str(meta.get('threadId')),
                           kind='message' if tier == 0 else ('milestone' if any(meta.get(k) for k in
                               ('artifacts', 'files_touched', 'commits', 'merged_prs', 'releases', 'completed_run', 'principal_completion')) or (source == 't3' and not meta.get('delegated') and not re.match(r'^\s*(?:checking|waiting|standing by|working|running tests)\b', clean_part, re.I) and bool(_str(meta.get('thread_title')).strip()) and not re.fullmatch(r'(?:untitled|new thread|new chat)', _str(meta.get('thread_title')).strip(), re.I)) else 'agent_turn'), native_locator=locator,
                           label=clean_part[:200].encode('utf-8')[:250].decode('utf-8', 'ignore'), text=part, ref=ref))
        if tier == 0:
            spans.append(dict(sid=eid, eid=eid, source_path=locator,
                              byte_lo=len(text[:lo].encode('utf-8')), byte_hi=len(text[:hi].encode('utf-8')),
                              line_lo=text[:lo].count('\n') + 1, line_hi=text[:hi].count('\n') + 1,
                              sha256=_hash(part)))
            for url in re.findall(r'https?://[^\s<>"`]+', part):
                edges.append((eid, 'shared', scrub(url), eid))
    return events, spans, edges, tier


def _delegated_thread(info):
    lineage = info.get('lineage')
    return bool(info.get('parentThreadId') or info.get('delegatedTaskId') or
                isinstance(lineage, dict) and lineage.get('relationshipToParent') == 'subagent')


def _thread_columns(db):
    created = any(row[1] == 'created_at' for row in db.execute('PRAGMA table_info(orchestration_v2_projection_threads)'))
    return ('created_at' if created else 'NULL') + ',updated_at'


def _parent_title(db, parent_id, titles):
    if parent_id and parent_id not in titles:
        row = db.execute('SELECT title FROM orchestration_v2_projection_threads WHERE thread_id=?', (parent_id,)).fetchone()
        titles[parent_id] = _str(row[0]) if row else ''
    return titles.get(parent_id, '')


def _delegated_milestone(db, store, fid, path, tid, title, project, provider, info, timestamp, titles):
    title = _str(title).strip()
    if not _delegated_thread(info) or not title or re.fullmatch(r'(?:untitled|new thread|new chat)', title, re.I):
        return []
    lineage = info.get('lineage') if isinstance(info.get('lineage'), dict) else {}
    parent_id = _str(info.get('parentThreadId') or lineage.get('parentThreadId') or lineage.get('rootThreadId'))
    parent_title = _parent_title(db, parent_id, titles)
    native = f'thread-milestone:{tid}'
    ref = dict(source='t3', thread_title=title, parent_thread_id=parent_id, parent_thread_title=parent_title,
               delegated=True, delegated_milestone=True, ts=_timestamp(timestamp), provider=_str(provider),
               provenance={'delegated': True, 'parentThreadId': parent_id})
    identity = _hash(_json(['delegated-milestone-v1', title, parent_id, parent_title]))
    latest = store.db.execute('SELECT revision FROM event WHERE fid=? AND native_id=? AND deleted=0 ORDER BY rowid DESC LIMIT 1',
                              (fid, native)).fetchone()
    if latest and latest[0].split(':')[0] == identity:
        return []
    count = store.db.execute('SELECT count(*) FROM event WHERE fid=? AND native_id=?', (fid, native)).fetchone()[0]
    revision = f'{identity}:{count}'
    clean = scrub(title)[:200]
    return [dict(eid=_hash(_json([fid, native, revision])), fid=fid, native_id=native, revision=revision,
                 event_time=_timestamp(timestamp), tier=int(ProvenanceTier.T2_AGENT), actor_kind='agent',
                 actor_id='', provider=_str(provider), project_id=_str(project), thread_id=tid, kind='milestone',
                 native_locator=f'{path}#{tid}', label=clean, text=title, ref=ref)]


def _reconcile_milestones(db, store, fid, path, agent_days):
    since = (datetime.now(timezone.utc) - timedelta(days=agent_days)).isoformat().replace('+00:00', 'Z')
    threads = db.execute('SELECT thread_id,title,project_id,default_provider,payload_json,' + _thread_columns(db) + ' FROM '
                         'orchestration_v2_projection_threads WHERE updated_at >= ? ORDER BY updated_at', (since,)).fetchall()
    titles = {row[0]: _str(row[1]) for row in threads}
    events = []
    for tid, title, project, provider, payload, created, updated in threads:
        if _str(created) >= since or _str(updated) >= since:
            events += _delegated_milestone(db, store, fid, path, tid, title, project, provider, _object(payload),
                                           created or updated, titles)
    return events


def _t3_backfill(db, fid, path, owner_days, agent_days):
    now = datetime.now(timezone.utc)
    owner_since = (now - timedelta(days=owner_days)).isoformat().replace('+00:00', 'Z')
    agent_since = (now - timedelta(days=agent_days)).isoformat().replace('+00:00', 'Z')
    threads = db.execute('SELECT thread_id,title,project_id,default_provider,payload_json FROM '
                         'orchestration_v2_projection_threads WHERE updated_at >= ? ORDER BY updated_at',
                         (min(owner_since, agent_since),)).fetchall()
    for tid, title, project, provider, thread_payload in threads:
        info = _object(thread_payload)
        queries = [(
            "SELECT message_id,payload_json FROM orchestration_v2_projection_messages INDEXED BY "
            "orchestration_v2_projection_messages_latest_user_idx WHERE thread_id=? AND role='user' "
            "AND updated_at >= ? ORDER BY updated_at DESC,message_id DESC", owner_since)]
        if agent_days:
            queries.append((
                "SELECT message_id,payload_json FROM orchestration_v2_projection_messages INDEXED BY "
                "orchestration_v2_projection_messages_thread_created_idx WHERE thread_id=? AND created_at >= ? "
                "AND role='assistant' ORDER BY created_at,message_id", agent_since))
        for query, since in queries:
            for native, payload in db.execute(query, (tid, since)):
                p = _object(payload)
                p.update(threadId=tid, thread_title=title, projectId=project, provider=provider,
                         delegated=_delegated_thread(info),
                         finalized=p.get('streaming') is False)
                yield _records(fid, native, _hash(_json(p)), _str(p.get('text')), 't3', p,
                               str(path) + '#' + native, p.get('createdAt'), provider)


def ingest_t3_events(store, path=None, *, limit=1024, initial_cursor=None, backfill_days=30, agent_days=7, before_commit=None):
    """Attach at the head with indexed recent history. Explicit cursor permits bounded replay."""
    store = _store(store)
    path = Path(path or Path.home() / '.t3' / 'userdata' / 'statev2.sqlite').resolve()
    result = dict(added=0, T0=0, T2=0, T3=0, processed=0)
    if not path.is_file():
        return dict(result, coverage_state='missing')
    stat = path.stat()
    incarnation = f'{stat.st_dev}:{stat.st_ino}'
    fid = 't3:' + _hash(str(path) + incarnation)
    prior = store.db.execute('SELECT cursor,coverage_state FROM feed WHERE fid=?', (fid,)).fetchone()
    with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as db:
        db.execute('BEGIN')
        try:
            head = db.execute('SELECT max(sequence) FROM orchestration_events').fetchone()[0] or 0
        except sqlite3.OperationalError:
            return dict(result, coverage_state='missing_table')
        cursor = int(prior[0]) if prior else (head if initial_cursor is None else initial_cursor)
        rows = db.execute(TAIL_SQL, (cursor, limit)).fetchall()
        threads = {}
        events, spans, edges = [], [], []
        coverage = 'tailing' if prior else 'attached'
        if backfill_days and ((prior is None and initial_cursor is None)
                              or (prior and prior['coverage_state'] == 'backfill_incomplete')):
            try:
                for e, s, g, tier in _t3_backfill(db, fid, path, backfill_days, agent_days):
                    events.extend(e); spans.extend(s); edges.extend(g)
                    result['T' + str(int(tier))] += 1
            except sqlite3.OperationalError as error:
                coverage = 'backfill_incomplete'
                result['backfill_error'] = str(error)
        for seq, typ, actor, stream, occurred, payload in rows:
            cursor = seq
            result['processed'] += 1
            p = _object(payload)
            if typ not in ('message.updated', 'run.updated'):
                result['T3'] += 1
                continue
            native = _str(p.get('id'))
            table, column = ('orchestration_v2_projection_messages', 'message_id') if typ == 'message.updated' else (
                'orchestration_v2_projection_runs', 'run_id')
            if native:
                try:
                    row = db.execute('SELECT payload_json FROM ' + table + ' WHERE ' + column + '=?', (native,)).fetchone()
                    if row:
                        p = _object(row[0])
                except sqlite3.OperationalError:
                    pass
            if typ == 'run.updated':
                if p.get('status') != 'completed':
                    result['T3'] += 1
                    continue
                p = dict(p, role='assistant', finalized=True, completed_run=True, text=_str(p.get('summary')))
            else:
                p['finalized'] = p.get('streaming') is False
            thread_id = _str(p.get('threadId'))
            if thread_id and thread_id not in threads:
                try:
                    row = db.execute('SELECT title,project_id,default_provider,payload_json FROM '
                                     'orchestration_v2_projection_threads WHERE thread_id=?', (thread_id,)).fetchone()
                    threads[thread_id] = row
                except sqlite3.OperationalError:
                    threads[thread_id] = None
            thread = threads.get(thread_id)
            p = dict(p, delegated=True)
            if thread:
                info = _object(thread[3])
                p = dict(p, thread_title=thread[0], projectId=thread[1], provider=thread[2],
                         delegated=_delegated_thread(info))
            text = _str(p.get('text'))
            revision = _hash(_json(p))
            e, s, g, tier = _records(fid, native or str(seq), revision, text, 't3', p,
                                     str(path) + '#' + (native or str(seq)), occurred,
                                     _str(p.get('provider') or p.get('providerInstanceId')))
            events.extend(e); spans.extend(s); edges.extend(g)
            result['T' + str(int(tier))] += 1
        if agent_days:
            try:
                milestones = _reconcile_milestones(db, store, fid, path, agent_days)
            except sqlite3.OperationalError:
                milestones = []
            events.extend(milestones)
            result['T2'] += len(milestones)
        feed = dict(fid=fid, scope='private', adapter='t3', source_identity=str(path), incarnation=incarnation,
                    cursor=str(cursor), verified_through='' if coverage == 'backfill_incomplete' else str(cursor), coverage_state=coverage,
                    expected_cursor=prior[0] if prior else None)
        result['added'] = store.checkpoint(feed, events, spans, edges, before_commit)
        result['coverage_state'] = coverage
    return result


def ingest_jsonl_transcript(store, path, provider, *, ledger_folder=None):
    """Tail standalone logs, delivering pending owner turns before checkpointing when a ledger is supplied."""
    from . import ledger
    from .sessions import _lines, _text, message
    store = _store(store)
    path = Path(path).resolve()
    if provider not in ('claude', 'codex'):
        raise ValueError('provider must be claude or codex')
    if not path.is_file():
        return dict(added=0, processed=0)
    with path.open('rb') as stream:
        stat = os.fstat(stream.fileno())
        incarnation = f'{stat.st_dev}:{stat.st_ino}'
        fid = provider + ':' + _hash(str(path) + incarnation)
        prior = store.db.execute('SELECT cursor FROM feed WHERE fid=?', (fid,)).fetchone()
        saved = _object(prior[0]) if prior else {}
        offset = saved.get('offset', 0)
        reset = stat.st_size < offset
        generation = saved.get('generation', 0) + int(reset)
        incarnation += ':' + str(generation)
        if reset:
            saved, offset = {}, 0
        managed = saved.get('managed', False)
        direct = saved.get('direct', False)
        stream.seek(offset)
        for raw, _ in _lines(stream):
            row = _object(raw) if raw else {}
            if _managed_jsonl(row, _json(row)):
                managed = True
        resume, told = offset, saved.get('turns', 0)
        previous = saved.get('previous', '')
        if ledger_folder is not None:
            offset = min(offset, told)
        stream.seek(offset)
        events, spans, edges = [], [], []
        processed = 0
        for raw, size in _lines(stream):
            start = offset
            offset += size
            processed += start >= resume
            if raw is None:
                continue
            row = _object(raw)
            if row.get('type') == 'session_meta':
                info = row.get('payload', {})
                direct = info.get('source') in ('cli', 'vscode')
                managed = managed or bool(info.get('parent_thread_id')) or not direct
            if ledger_folder is not None and start >= told:
                found = message(row)
                if found and found[0] == 'assistant':
                    previous = scrub(found[2])[-400:]
            p = row.get('message') if isinstance(row.get('message'), dict) else row.get('payload', {})
            if not isinstance(p, dict):
                continue
            role = row.get('type') if row.get('type') in ('user', 'assistant') else p.get('role')
            if (row.get('type') not in ('user', 'assistant', 'response_item')
                    or (row.get('type') == 'response_item' and p.get('type') != 'message')):
                continue
            content = p.get('content')
            if isinstance(content, list) and any(x.get('type') in ('tool_result', 'tool_use') for x in content if isinstance(x, dict)):
                continue
            text = _str(_text(content))
            meta = dict(row, role=role, direct_client=not managed and (direct if provider == 'codex' else
                        row.get('userType') == 'external' and row.get('isSidechain') is False), finalized=(
                role == 'assistant' and (p.get('stop_reason') in ('end_turn', 'stop') or p.get('phase') == 'final_answer')))
            native = row.get('uuid') or p.get('id') or str(start)
            e, s, g, tier = _records(fid, native, _hash(incarnation + _hash(raw)), text, provider, meta, str(path) + '#' + str(start),
                                     row.get('timestamp'), provider, {'jsonl_byte_lo': start, 'jsonl_byte_hi': offset, 'incarnation': incarnation})
            if start >= resume:
                events.extend(e); spans.extend(s); edges.extend(g)
            if ledger_folder is not None and tier == ProvenanceTier.T0_OWNER and e and start >= told:
                ledger.remember_turn(ledger_folder, text.strip(), source=path.stem, previous=previous,
                                     when=_str(row.get('timestamp')) or None)
        feed = dict(fid=fid, scope='private', adapter=provider, source_identity=str(path), incarnation=incarnation,
                    cursor=_json(dict(offset=offset, managed=managed, direct=direct, generation=generation,
                                      turns=offset if ledger_folder is not None else told, previous=previous)),
                    verified_through=str(offset), coverage_state='truncated_reset' if reset else 'tailing',
                    expected_cursor=prior[0] if prior else None)
        return dict(added=store.checkpoint(feed, events, spans, edges), processed=processed,
                    coverage_state=feed['coverage_state'])


def scan_reality_paths(store, paths, *, recursive=True):
    store = _store(store)
    events, spans = [], []
    fid = 'reality'
    for path in map(Path, paths):
        path = path.resolve()
        if not path.exists():
            continue
        files = [path] if path.is_file() else []
        if path.is_dir() and recursive:
            for directory, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs if d not in ('.git', '.worktrees', 'work') and not d.startswith('work-') and not (Path(directory) / d).is_symlink())
                files.extend(Path(directory) / name for name in sorted(names) if (Path(directory) / name).is_file())
        probes = [(str(path), _json(dict(file_count=len(files), mtime_ns=path.stat().st_mtime_ns)), None, 0, 0, '')] if recursive else []
        for file in files:
            if file.suffix.lower() not in ('.md', '.json', '.txt'):
                continue
            with file.open('rb') as stream:
                raw = stream.read()
            at = 0
            summaries = 0
            lead_captured = False
            fence = ''
            frontmatter = False
            curated = bool(re.search(r'index|inventory|tracker|corpora|manifest|papers|essays|receipt', file.stem, re.I))
            for number, line in enumerate(raw.splitlines(keepends=True), 1):
                span_raw = line.rstrip(b'\r\n')
                value = span_raw.decode('utf-8', 'replace')
                if file.suffix.lower() == '.md' and number == 1 and value.strip() == '---':
                    frontmatter = True
                    at += len(line)
                    continue
                if frontmatter:
                    if value.strip() in ('---', '...'):
                        frontmatter = False
                    at += len(line)
                    continue
                stripped = value.strip()
                marker = re.match(r'(`{3,}|~{3,})', stripped)
                if marker and not fence:
                    fence = marker[1]
                elif fence and stripped.startswith(fence) and not stripped.strip(fence[0]):
                    fence = ''
                if fence or marker:
                    at += len(line)
                    continue
                listed = bool(re.match(r'^(?:[-*] |\||\d+\.\s+)', value)) and bool(value.strip(' |:-'))
                lead = (not lead_captured and 40 <= len(stripped) <= 600 and not stripped.startswith('#')
                        and not re.fullmatch(r'(?:[-*_]\s*){3,}', stripped))
                summary = curated and summaries < 12 and len(value) <= 600 and (listed or lead)
                if summary:
                    summaries += 1
                    lead_captured = lead_captured or not listed
                if summary or re.match(r'^\s*(?:\*\*)?(?:Verdict|Status|Result|Decision)(?:\*\*)?\s*:', value, re.I):
                    probes.append((str(file), value, number, at, at + len(span_raw), _hash(span_raw)))
                at += len(line)
            if file.suffix == '.json':
                obj = _object(raw)
                summary = {k: obj[k] for k in ('status', 'verdict', 'result', 'count', 'total') if k in obj}
                if summary:
                    probes.append((str(file), _json(summary), None, 0, 0, ''))
        import subprocess
        try:
            git = subprocess.run(['git', '-C', str(path if path.is_dir() else path.parent), 'log', '-5', '--format=%H %s'],
                                 capture_output=True, text=True, timeout=5, check=True)
            probes.append((str(path), git.stdout.rstrip(), None, 0, 0, ''))
        except (OSError, subprocess.SubprocessError):
            pass
        for locator, text, line, lo, hi, digest in probes:
            native = locator + ':' + str(line)
            siblings = sorted(p.name for p in Path(locator).parent.glob('*.md')) if line else []
            ref = dict(probe=True, source_root=str(path), files=siblings[:8],
                       directory_stream=Path(locator).parent.name if siblings and len(siblings) <= 8 and any('receipt' in name.lower() for name in siblings) else '')
            revision = _hash(_json(['reality-v2', digest or text, ref]))
            eid = _hash(native + revision)
            events.append(dict(eid=eid, fid=fid, native_id=native, revision=revision, event_time=_now(),
                               tier=1, actor_kind='filesystem', provider='os', kind='probe', native_locator=locator,
                               label=scrub(text)[:200], text=text, span_sha256=digest or _hash(text), ref=ref))
            if line:
                spans.append(dict(sid=eid, eid=eid, source_path=locator, byte_lo=lo, byte_hi=hi,
                                  line_lo=line, line_hi=line, sha256=digest))
    return store.checkpoint(dict(fid=fid, adapter='reality', scope='private', cursor=_now()), events, spans)


def verify_t0_claim(store, eid, quoted_text):
    store = _store(store)
    row = store.db.execute('SELECT tier,text,span_sha256,deleted,ref_json FROM event WHERE eid=?', (eid,)).fetchone()
    if not row or row['tier'] != 0 or row['deleted']:
        return False, 'no live owner witness'
    if _object(row['ref_json']).get('scrubbed') or _hash(row['text']) != row['span_sha256']:
        return False, 'span is redacted or hash mismatch'
    if not isinstance(quoted_text, str) or not quoted_text or quoted_text not in row['text']:
        return False, 'claim is not verbatim'
    return True, 'verbatim owner span'


def purge_machine_turns(turns_jsonl_path, backup=True):
    path = Path(turns_jsonl_path)
    with _locked(path.parent):
        return _purge_machine_turns(path, backup)


def _purge_machine_turns(path, backup):
    original = path.read_bytes()
    kept = []
    total = 0
    for line in original.splitlines(keepends=True):
        total += 1
        row = _object(line)
        text = _str(row.get('text') or row.get('quote') or row.get('message'))
        if not _machine_turn(text):
            kept.append(line)
    backup_path = None
    if backup:
        backup_path = str(path) + '.' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '.bak'
        fd = os.open(backup_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as out:
            out.write(original); out.flush(); os.fsync(out.fileno())
    import tempfile
    fd, temporary = tempfile.mkstemp(prefix=path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.writelines(kept); out.flush(); os.fsync(out.fileno())
        if path.read_bytes() != original:
            raise ValueError('turns changed during purge; retry with writer stopped')
        os.replace(temporary, path)
        for name in ('watch-observed.json', '.turns-lines.json'):
            cache = path.parent / name
            if cache.exists():
                state = _object(cache.read_bytes())
                state.update(size=sum(map(len, kept)), lines=len(kept))
                if name == 'watch-observed.json':
                    state['queue'] = []
                    state.pop('queued', None)
                _write(cache, _json(state))
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return dict(total=total, kept=len(kept), purged=total-len(kept), backup_path=backup_path)
