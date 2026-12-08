"""Read an Obsidian vault or any Markdown notes folder into the event log as T1 reality spans."""

import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from .event_log import EventStore, ProvenanceTier
from .ingest import SKIP_DIRS

FENCE = re.compile(r'\s*(`{3,}|~{3,})')
WIKILINK = re.compile(r'!?\[\[([^\[\]\n]+?)\]\]')
INLINE_TAG = re.compile(r'(?<![\w/#&])#([^\W\d][\w/-]*|\d+[^\W\d][\w/-]*)')
KEY_LINE = re.compile(r'^\s*(?:[-*]\s+)?(?:\*\*)?(?:status|decision|verdict|result|next|owner|goal)(?:\*\*)?\s*:', re.I)
LISTED = re.compile(r'^\s*(?:[-*+]\s+|\d+[.)]\s+)\S')
INLINE_CODE = re.compile(r'(`+)(?!`)(?:(?!\1)(?!\n[ \t]*\n)[\s\S])*?\1(?!`)')
MOC_NAME = re.compile(r'\b(?:moc|index|map of contents?)\b', re.I)
SUMMARY_LIMIT = 12


def _hash(value):
    return hashlib.sha256(value).hexdigest()


def _walk(root):
    files, skipped, links = [], [], []
    for directory, dirs, names in os.walk(root):
        here = Path(directory)
        kept = []
        for name in sorted(dirs):
            if name in SKIP_DIRS or name.startswith('.') or (here / name).is_symlink():
                skipped.append(str((here / name).relative_to(root)))
            else:
                kept.append(name)
        dirs[:] = kept
        for name in sorted(names):
            path = here / name
            if path.is_symlink():
                links.append(str(path.relative_to(root)))
            elif path.suffix.lower() == '.md' and path.is_file():
                files.append(path)
    return files, skipped, links


def _root(path):
    if Path(path).is_symlink():
        raise ValueError('vault path must not be a symlink')
    return Path(path).resolve()


def detect_obsidian_vault(path):
    root = _root(path)
    config = root / '.obsidian'
    if not root.is_dir():
        return dict(is_obsidian=False, root=str(root), markdown_files=0, config_dir=None, skipped_dirs=[],
                    skipped_symlinks=[])
    files, skipped, links = _walk(root)
    is_obsidian = config.is_dir() and not config.is_symlink()
    return dict(is_obsidian=is_obsidian, root=str(root), markdown_files=len(files),
                config_dir=str(config) if is_obsidian else None, skipped_dirs=skipped, skipped_symlinks=links)


def _scalar(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
        return value[1:-1]
    return value


def _frontmatter(lines):
    if not lines or lines[0].strip() != '---':
        return {}, 0
    data, key = {}, None
    for number, line in enumerate(lines[1:], 2):
        if line.strip() in ('---', '...'):
            return data, number
        item = re.match(r'^\s*-\s+(.*)$', line)
        pair = re.match(r'^([A-Za-z0-9_][\w -]*?)\s*:\s*(.*)$', line)
        if item and key is not None:
            data[key] = (data[key] if isinstance(data[key], list) else []) + [_scalar(item[1])]
        elif pair:
            key, value = pair[1].strip(), pair[2].strip()
            if value.startswith('[') and value.endswith(']'):
                data[key] = [_scalar(part) for part in value[1:-1].split(',') if part.strip()]
            else:
                data[key] = _scalar(value) if value else []
    return {}, 0


def _as_list(value):
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    return [part for part in re.split(r'[,\s]+', str(value)) if part]


def parse_obsidian_note(text):
    lines = [line.rstrip('\r') for line in text.split('\n')]
    frontmatter, body_start = _frontmatter(lines)
    title = frontmatter.get('title') if isinstance(frontmatter.get('title'), str) else ''
    tags = [tag.lstrip('#') for tag in _as_list(frontmatter.get('tags', frontmatter.get('tag', [])))]
    body = lines[body_start:]
    fenced, fence = [], ''
    for line in body:
        stripped = line.strip()
        marker = FENCE.match(line)
        if fence and stripped.startswith(fence) and not stripped.strip(fence[0]):
            fence = ''
            fenced.append(True)
        elif fence or marker:
            fence = fence or marker[1]
            fenced.append(True)
        else:
            fenced.append(False)
    masked = '\n'.join('' if hidden else line for line, hidden in zip(body, fenced))
    prose_lines = INLINE_CODE.sub(lambda m: ' ' + '\n' * m[0].count('\n'), masked).split('\n')
    wikilinks, summary, lead = [], [], False
    for number, line, hidden, prose in zip(range(body_start + 1, len(lines) + 1), body, fenced, prose_lines):
        if hidden:
            continue
        stripped = line.strip()
        links = []
        for match in WIKILINK.finditer(prose):
            target, _, alias = match[1].partition('|')
            target = target.split('#', 1)[0].split('^', 1)[0].strip()
            if target:
                links.append((target, alias.strip() or None))
        wikilinks += links
        tags += INLINE_TAG.findall(WIKILINK.sub('', prose))
        heading = re.match(r'^#\s+(.+)$', stripped)
        if heading and not title:
            title = heading[1].strip()
        is_lead = not lead and not stripped.startswith('#') and len(stripped) >= 20 and not LISTED.match(line)
        if stripped and (heading or is_lead or KEY_LINE.match(line) or LISTED.match(line) or links):
            lead = lead or is_lead
            summary.append(dict(line=number, text=line, wikilinks=links))
    keyed = [item for item in summary if item['wikilinks'] or KEY_LINE.match(item['text'])]
    rest = [item for item in summary if not (item['wikilinks'] or KEY_LINE.match(item['text']))]
    rest = rest[:max(0, SUMMARY_LIMIT - len(keyed))]
    return dict(title=title, frontmatter=frontmatter,
                aliases=_as_list(frontmatter.get('aliases', frontmatter.get('alias', []))),
                wikilinks=list(dict.fromkeys(wikilinks)), tags=list(dict.fromkeys(tags)),
                summary_lines=sorted(keyed + rest, key=lambda item: item['line']))


def _note_events(fid, root, path, raw):
    text = raw.decode('utf-8', 'replace')
    note = parse_obsidian_note(text)
    relative = path.relative_to(root).as_posix()
    project = note['frontmatter'].get('project')
    stream = project if isinstance(project, str) and project else (note['title'] or path.stem)
    moc = (any(tag.casefold() == 'moc' for tag in note['tags']) or bool(MOC_NAME.search(path.stem))
           or len(note['wikilinks']) >= 10)
    when = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()
    raw_lines = raw.split(b'\n')
    offsets = [0]
    for line in raw_lines:
        offsets.append(offsets[-1] + len(line) + 1)
    events, spans, edges = [], [], []
    for item in note['summary_lines']:
        line_raw = raw_lines[item['line'] - 1].rstrip(b'\r')
        try:
            value = line_raw.decode('utf-8')
        except UnicodeDecodeError:
            continue
        digest = _hash(line_raw)
        native = relative + ':' + str(item['line'])
        ref = dict(probe=True, source='obsidian', stream_id=stream, source_root=str(root), note=relative,
                   title=note['title'], tags=note['tags'], aliases=note['aliases'], moc=moc)
        lo = offsets[item['line'] - 1]
        revision = _hash(json.dumps(['obsidian-v1', digest, lo, lo + len(line_raw), item['line'], ref],
                                    sort_keys=True).encode())
        eid = _hash((fid + native + revision).encode())
        events.append(dict(eid=eid, fid=fid, native_id=native, revision=revision, event_time=when,
                           tier=int(ProvenanceTier.T1_REALITY), actor_kind='filesystem', provider='os',
                           kind='probe', native_locator=str(path), label=value[:200], text=value,
                           span_sha256=digest, ref=ref))
        spans.append(dict(sid=eid, eid=eid, source_path=str(path), byte_lo=lo, byte_hi=lo + len(line_raw),
                          line_lo=item['line'], line_hi=item['line'], sha256=digest))
        edges += [('obsidian:' + relative, 'covers', 'wikilink:' + target, eid) for target, _ in item['wikilinks']]
    return events, spans, edges


def _retire(store, fid, scanned, present, current, retired):
    def run():
        for eid, native in store.db.execute('SELECT eid, native_id FROM event WHERE fid=? AND deleted=0', (fid,)).fetchall():
            note = native.rsplit(':', 1)[0]
            if eid not in current and (note in scanned or note not in present):
                retired.append(eid)
        store.db.executemany('UPDATE event SET deleted=1 WHERE eid=?', ((eid,) for eid in retired))
        store.db.executemany('DELETE FROM edge WHERE witness_eid=?', ((eid,) for eid in retired))
        store.db.executemany('UPDATE event SET deleted=0 WHERE eid=? AND deleted=1', ((eid,) for eid in current))
    return run


def scan_obsidian_vault(store, vault_path, *, max_files=10000):
    """Ingest note spans and wikilink edges as T1 reality.

    Unchanged notes add nothing on a re-scan. Events and edges from changed or deleted notes are retired.
    """
    start = time.perf_counter()
    store = store if isinstance(store, EventStore) else EventStore(store)
    root = _root(vault_path)
    fid = 'obsidian:' + _hash(str(root).encode())[:16]
    present = _walk(root)[0] if root.is_dir() else []
    files = present[:max_files]
    events, spans, edges = [], [], []
    for path in files:
        e, s, g = _note_events(fid, root, path, path.read_bytes())
        events += e
        spans += s
        edges += g
    scanned = {path.relative_to(root).as_posix() for path in files}
    retired = []
    added = store.checkpoint(dict(fid=fid, adapter='obsidian', scope='private', source_identity=str(root)),
                             events, spans, edges,
                             before_commit=_retire(store, fid, scanned, {p.relative_to(root).as_posix() for p in present},
                                                   {e['eid'] for e in events}, retired))
    return dict(files_scanned=len(files), events_added=added, events_retired=len(retired), wikilinks=len(edges),
                elapsed_ms=round((time.perf_counter() - start) * 1000, 3))
