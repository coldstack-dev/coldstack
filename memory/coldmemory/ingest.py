"""Read Obsidian vaults, Notion Markdown exports and git repo docs into one scrubbed, linked corpus."""

import errno
import hashlib
import json
import os
import posixpath
import re
import stat
import time
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

from . import redact
from .redact import scrub

KINDS = ("obsidian", "notion", "repo")
SUFFIXES = (".md", ".markdown", ".mdx", ".rst", ".txt")
SKIP_DIRS = {"node_modules", "vendor", "dist", "build", "__pycache__"}
MAX_BYTES = 1 << 20
PARALLEL_READS = 512
PARSER = hashlib.sha256(Path(__file__).read_bytes() + Path(redact.__file__).read_bytes()).hexdigest()
STALE = {"superseded", "deprecated", "obsolete", "archived", "rejected", "replaced", "reversed"}

_FENCE = re.compile(r"^([`~]{3,}).*?^\1[^\n]*$|`[^`\n]+`", re.S | re.M)
_WIKI = re.compile(r"!?\[\[([^\]|#\n]*)(?:#[^\]|\n]*)?(?:\|[^\]\n]*)?\]\]")
_MDLINK = re.compile(r"\[[^\]\n]*\]\(<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\)")
_TAG = re.compile(r"(?<![\w/#&])#([A-Za-z][\w/-]*)")
_HEADING = re.compile(r"^#{1,6}\s+(.+?)\s*#*$")
_PROPERTY = re.compile(r"^[-*]?\s*\*{0,2}([A-Z][\w ]{0,30}?)\*{0,2}:\*{0,2}\s+(.+)$")
_REPLACES = re.compile(
    r"^(?:[^\S\n]|[>*_#-])*+(?:\[![\w-]+\][+-]?)?(?:[^\S\n]|[>*_-])*+(?:status(?:[^\S\n]|\*)*+:(?:[^\S\n]|\*)*+)?"
    r"(superseded by|replaced by|supersedes|replaces)\b(.*)$", re.I | re.M)
_NOTION_ID = re.compile(r"\s+[0-9a-f]{32}$")
_DECISION = re.compile(r"^(?:\d+[.)]\s*)?(?:decision|outcome|resolution)\b", re.I)
_MONTHS = ("january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
           "november", "december")
_ISO_DATE = re.compile(r"(?<!\d)(19[89]\d|20[0-3]\d)(?:-(0[1-9]|1[0-2])(?:-(0[1-9]|[12]\d|3[01]))?)?(?!\d)")
_NAMED_DATE = re.compile(rf"\b({'|'.join(_MONTHS)})\s+(\d{{1,2}}),?\s+(19[89]\d|20[0-3]\d)\b", re.I)
DATE_KEYS = ("effective", "decided", "date", "created", "created_time", "created time", "updated", "modified",
             "last_edited", "last_edited_time", "last edited time")


class Refused(ValueError):
    """The path is outside what ColdMemory is allowed to read."""


class StaleNoteRead(RuntimeError):
    """A lazily-loaded note disappeared or shrank on disk before verification finished."""

    def __init__(self, key):
        super().__init__(key)
        self.key = key


class Source:
    __slots__ = ("kind", "label", "root")

    def __init__(self, kind, label, root):
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "label", label)
        object.__setattr__(self, "root", root)

    def __setattr__(self, name, value):
        raise AttributeError(f"cannot assign to field {name!r}")

    def __delattr__(self, name):
        raise AttributeError(f"cannot delete field {name!r}")

    def __eq__(self, other):
        if type(self) is not type(other):
            return NotImplemented
        return (self.kind, self.label, self.root) == (other.kind, other.label, other.root)

    def __hash__(self):
        return hash((self.kind, self.label, self.root))

    def __repr__(self):
        return f"Source(kind={self.kind!r}, label={self.label!r}, root={self.root!r})"

    def __copy__(self):
        return Source(self.kind, self.label, self.root)

    def __reduce__(self):
        return (Source, (self.kind, self.label, self.root))


class Note:
    def __init__(
        self,
        key,
        source,
        rel,
        sha256,
        signature,
        lines,
        title,
        body_start,
        sections,
        tags,
        aliases,
        status,
        raw_links,
        raw_newer,
        raw_older,
        links=None,
        backlinks=None,
        superseded_by=None,
        dangling=0,
        date="",
    ):
        self.key = key
        self.source = source
        self.rel = rel
        self.sha256 = sha256
        self.signature = signature
        self.lines = lines
        self.title = title
        self.body_start = body_start
        self.sections = sections
        self.tags = tags
        self.aliases = aliases
        self.status = status
        self.raw_links = raw_links
        self.raw_newer = raw_newer
        self.raw_older = raw_older
        self.links = [] if links is None else links
        self.backlinks = [] if backlinks is None else backlinks
        self.superseded_by = [] if superseded_by is None else superseded_by
        self.dangling = dangling
        self.date = date

    def __eq__(self, other):
        if type(self) is not type(other):
            return NotImplemented
        return self.__dict__ == other.__dict__

    def __repr__(self):
        return f"Note(key={self.key!r}, title={self.title!r}, sha256={self.sha256[:12]!r})"

    @property
    def path(self):
        return f"{self.source.root}/{self.rel}"

    @property
    def stale(self):
        return bool(self.superseded_by or self.raw_newer) or self.status in STALE

    @property
    def line_count(self):
        return len(self.lines)


def parse_source(spec):
    kind, _, path = spec.partition(":")
    if kind not in KINDS or not path:
        raise ValueError(f"source must look like kind:/path, where kind is one of {', '.join(KINDS)}")
    root = Path(path).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("source is not a directory")
    return Source(kind, root.name, str(root))


@lru_cache(maxsize=65536)
def _check_rel_tuple(rel):
    parts = rel.split("/")
    if any(not p or p.startswith(".") or "\\" in p or not p.isprintable() for p in parts):
        raise Refused("hidden, absolute or parent paths are not allowed")
    if set(parts[:-1]) & SKIP_DIRS or not rel.lower().endswith(SUFFIXES):
        raise Refused("not a supported document")
    if scrub(rel) != rel:
        raise Refused("the file name looks like a secret")
    return tuple(parts)


def check_rel(rel):
    return list(_check_rel_tuple(rel))


def read_bytes(root, rel):
    """Open each path component without following symlinks, so a swapped directory cannot redirect the read."""
    parts = check_rel(rel)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        parent = os.open(root, flags)
        try:
            for part in parts[:-1]:
                child = os.open(part, flags, dir_fd=parent)
                os.close(parent)
                parent = child
            handle = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        finally:
            os.close(parent)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise Refused("symlinks are not followed") from None
        raise
    with os.fdopen(handle, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise Refused("not a regular file")
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise Refused("file is larger than 1 MiB")
    return data, _signature(info)


def _signature(info):
    return info.st_mtime_ns, info.st_ctime_ns, info.st_size, info.st_ino


def _state(path):
    try:
        return _signature(os.lstat(path))
    except FileNotFoundError:
        return None


def _git_files(source, *options):
    import subprocess

    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    done = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", source.root, "ls-files", "-z", *options],
                          capture_output=True, env=env)
    if done.returncode:
        raise ValueError(f"git could not list the files of repo source {source.label}")
    return set(done.stdout.decode("utf-8", "surrogateescape").split("\0")) - {""}


_UNTRACKED_MD_SUFFIXES = (".md", ".markdown", ".mdx")


def _untracked(source):
    """A repo source's untracked, not ignored Markdown documents outside hidden and skipped folders."""
    return {rel for rel in _git_files(source, "--others", "--exclude-standard")
            if rel.lower().endswith(_UNTRACKED_MD_SUFFIXES)
            and not any(part.startswith(".") or part in SKIP_DIRS for part in rel.split("/")[:-1])}


def _listed(source, compiled=None):
    """A source's candidate files. With the compiled note keys, a repo source adds its untracked documents that the
    archive never compiled: a new note is found before `git add`, a note dropped with `git rm --cached` stays out."""
    if compiled is None or source.kind != "repo":
        return _candidates(source)
    return sorted({*_candidates(source),
                   *(rel for rel in _untracked(source) if f"{source.label}/{rel}" not in compiled)})


def _candidates(source):
    if source.kind == "repo":
        yield from sorted(_git_files(source))
        return
    for folder, names, files in os.walk(source.root, onerror=_raise):
        names[:] = sorted(n for n in names if not n.startswith(".") and n not in SKIP_DIRS)
        base = os.path.relpath(folder, source.root).replace(os.sep, "/")
        prefix = "" if base == "." else f"{base}/"
        for name in sorted(files):
            yield prefix + name


def _candidates_with_entry(source, compiled=None):
    """Yield (rel, DirEntry_or_none) in sorted order, using single-pass os.scandir for directory sources.

    Rechecks non-root queued directories with os.path.islink() before descending (matching os.walk),
    and defers stat() so callers apply pinned and check_rel filters before reading file metadata.
    """
    if source.kind == "repo":
        for rel in _listed(source, compiled):
            if not rel.lower().endswith(SUFFIXES):
                continue
            yield rel, None
        return

    stack = [(source.root, "")]
    while stack:
        folder, prefix = stack.pop()
        if prefix and os.path.islink(folder):
            continue
        dirs = []
        files = []
        with os.scandir(folder) as it:
            for entry in it:
                name = entry.name
                try:
                    is_dir = entry.is_dir(follow_symlinks=True)
                except OSError:
                    is_dir = False
                if is_dir:
                    if not entry.is_symlink() and not name.startswith(".") and name not in SKIP_DIRS:
                        dirs.append((name, entry.path))
                elif name.lower().endswith(SUFFIXES):
                    files.append((prefix + name, entry))
        files.sort(key=lambda item: item[0])
        yield from files
        dirs.sort(key=lambda item: item[0], reverse=True)
        for name, path in dirs:
            stack.append((path, f"{prefix}{name}/"))


def _raise(error):
    raise error


def _scalar(value):
    return value.strip().strip("\"'")


def _items(value):
    return [_scalar(v) for v in value.strip().strip("[]").split(",") if _scalar(v)]


def frontmatter(lines):
    """Parse `key: value`, `[a, b]` and `- item` lists. Anything more complex is ignored."""
    if not lines or lines[0].strip() != "---":
        return {}, 0
    meta, key = {}, None
    for number, line in enumerate(lines[1:], 1):
        if line.strip() in ("---", "..."):
            return meta, number + 1
        item = re.match(r"^\s*-\s+(.+)$", line)
        pair = re.match(r"^([\w -]+):\s*(.*)$", line)
        if item and key:
            meta[key] = [*meta[key], _scalar(item[1])]
        elif pair:
            key, value = pair[1].strip().lower().replace("-", "_").replace(" ", "_"), pair[2].strip()
            if value.startswith("[["):
                meta[key] = [value]
            else:
                meta[key] = _items(value) if value.startswith("[") else [_scalar(value)] if value else []
    return {}, 0


def note_date(text):
    """Return the first date in text as YYYY, YYYY-MM or YYYY-MM-DD, or ""."""
    named = _NAMED_DATE.search(text)
    if named:
        return f"{named[3]}-{_MONTHS.index(named[1].lower()) + 1:02d}-{int(named[2]):02d}"
    found = _ISO_DATE.search(text)
    return "-".join(part for part in found.groups() if part) if found else ""


def _targets(text):
    wiki = [("wiki", t.strip()) for t in _WIKI.findall(text) if t.strip()]
    md = [t for t in _MDLINK.findall(text) if "://" not in t and not t.startswith(("#", "mailto:", "/"))]
    if not md:
        return wiki
    if any("%" in t for t in md):
        from urllib.parse import unquote

        return wiki + [("path", unquote(t)) for t in md]
    return wiki + [("path", t) for t in md]


def _named(values):
    return [target for value in values for target in (_targets(value) or [("wiki", value)])]


def _mask(match):
    code = match.group()
    return "\n" * code.count("\n") if "\n" in code else " " * len(code)


def parse_note(source, rel, data, signature):
    text = scrub(data.decode("utf-8-sig", "replace").replace("\r\n", "\n"))
    lines = text.split("\n")
    meta, start = frontmatter(lines)
    masked = _FENCE.sub(_mask, "\n".join(lines[start:]))
    visible = [""] * start + masked.split("\n")

    headings = [(n, m[1]) for n, line in enumerate(visible) if (m := _HEADING.match(line))]
    stem = _NOTION_ID.sub("", posixpath.splitext(posixpath.basename(rel))[0])
    title = (meta.get("title") or [headings[0][1] if headings else stem])[0]

    body_start = headings[0][0] + 1 if headings else start
    properties = {}
    for number in range(body_start, len(lines)):
        pair = _PROPERTY.match(visible[number])
        if pair:
            properties[pair[1].lower()] = pair[2]
        elif visible[number].strip():
            break
        elif properties:
            break
    if properties:
        body_start = number

    bounds = [(start, title)] + [h for h in headings if h[0] > start]
    sections = [(begin, heading, end) for (begin, heading), end
                in zip(bounds, [b[0] for b in bounds[1:]] + [len(lines)])
                if any(line.strip() for line in lines[begin:end])]

    status = " ".join(meta.get("status", [])) or properties.get("status", "")
    if not status:
        for begin, heading, end in sections:
            if heading.lower() == "status":
                status = next((line for line in visible[begin + 1:end] if line.strip()), "")
    status = (re.findall(r"[a-z]+", status.lower()) or [""])[0]

    newer, older = _named(meta.get("superseded_by", [])), _named(meta.get("supersedes", []))
    for relation, rest in _REPLACES.findall(masked):
        (newer if relation.lower().endswith("by") else older).extend(_targets(rest))
    dated = [value for key in DATE_KEYS for value in [*meta.get(key, []), properties.get(key, "")]]
    date = next(filter(None, map(note_date, [*dated, title, stem])), "")
    tags = [t.lstrip("#") for t in meta.get("tags", [])] + _items(properties.get("tags", "")) + _TAG.findall(masked)

    return Note(
        key=f"{source.label}/{rel}", source=source, rel=rel, sha256=hashlib.sha256(data).hexdigest(),
        signature=signature, lines=lines, title=title, body_start=body_start, sections=sections,
        tags=sorted({t.lower() for t in tags}), aliases=meta.get("aliases", []), status=status,
        raw_links=_targets(masked), raw_newer=newer, raw_older=older, date=date)


def _read_or_refusal(item):
    try:
        return Corpus.read(*item)
    except (Refused, FileNotFoundError) as error:
        return error


def _cache_file(sources):
    folder = os.environ.get("COLDMEMORY_NOTE_CACHE")
    if not folder:
        return None
    named = json.dumps([PARSER, sorted((s.kind, s.label, s.root) for s in sources)]).encode()
    return Path(folder) / f"notes-{hashlib.sha256(named).hexdigest()[:32]}.pickle"


def _load_cache(path):
    """Parsed notes from an earlier run. Only an owner-only regular file is trusted, checked on the opened file."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    except OSError as error:
        raise Refused("the note cache must be an owner-only regular file") from error
    with open(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Refused("the note cache must be an owner-only regular file")
        import pickle

        return pickle.load(stream)


def _save_cache(path, notes):
    import pickle

    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{os.getpid()}")
    with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "wb") as stream:
        pickle.dump(notes, stream, protocol=pickle.HIGHEST_PROTOCOL)
    os.replace(temp, path)


class Corpus:
    """The live notes of one bundle. refresh() re-reads only files whose stat changed, then relinks.

    With COLDMEMORY_NOTE_CACHE set, parsed notes persist there between processes, keyed by path and stat, in a file
    named for the sources and the parser code. A walk that reads PARALLEL_READS files or more rewrites it.
    With COLDMEMORY_WALK_SECONDS set, refresh() walks the sources at most that often; forget() forces the next walk,
    and so does a query that reaches a removed note whose file is back. Given the compiled note keys as untracked,
    an unpinned corpus also reads the untracked documents of repo sources that were never compiled (see _listed)."""

    def __init__(self, sources, pinned=None, *, load_cache=True, untracked=None):
        if not sources:
            raise ValueError("at least one source is required")
        if len({s.label for s in sources}) != len(sources):
            raise ValueError("two sources have the same folder name")
        self.pinned = pinned
        self.untracked = untracked if pinned is None else None
        self.sources = sources
        self.notes = {}
        self.skipped = Counter()
        self.cache = _cache_file(sources) if load_cache else None
        self._cache_loaded = load_cache != "lazy"
        self.parsed = _load_cache(self.cache) if (self.cache and self._cache_loaded) else {}
        self.walked = None
        self.walked_wall = None
        self.allowed = set()
        self.gone, self.reached = {}, set()
        self._disk_index = None
        self._removed = set()
        self._overrides = {}
        self._forgotten = set()
        self._resolved_edges = None
        self._verified_sigs = {}
        self._generation = 0

    def attach_disk_index(self, disk_index, *, walked=None, walked_wall=None, skipped=None):
        """Back this Corpus with a verified DiskIndex instead of holding all Note objects in RAM."""
        from .disk_index import DiskNotesView

        self._disk_index = disk_index
        self._removed = set()
        self._overrides = {}
        self._forgotten = set()
        self._resolved_edges = None
        self._verified_sigs = {}
        self.parsed = {}
        self.allowed = set()
        self.notes = DiskNotesView(disk_index, self._removed, self._overrides)
        self.gone = disk_index.load_gone()
        self.reached &= self.gone.keys()
        if walked is not None:
            self.walked = walked
        if walked_wall is not None:
            self.walked_wall = walked_wall
        elif walked is not None:
            self.walked_wall = disk_index.walked_at
        if skipped is not None:
            self.skipped = Counter(skipped)
        self._generation += 1

    def has_unindexed_changes(self):
        """True when live notes include additions or edits not yet present in the attached DiskIndex."""
        return self._disk_index is None or bool(self._overrides)

    def forget(self, key):
        if self._disk_index is not None:
            self._forgotten.add(key)
            self._verified_sigs.pop(key, None)
            if key in self._overrides:
                self._overrides[key].signature = None
            self._disk_index.invalidate_lines(key)
        else:
            self.notes[key].signature = None
        self.walked = None

    def has(self, key):
        """True for a live note. A removed note's key is remembered so returned() can look for its file."""
        if key in self.notes:
            return True
        if key in self.gone:
            self.reached.add(key)
        return False

    def returned(self):
        """True when the file of a removed note a query reached changed since the last walk; the next refresh then walks.
        A note dropped from a repo index while its file stays is seen at the next timed walk."""
        if any(_state(path) != state for path, state in map(self.gone.get, self.reached)):
            self.walked = None
            return True
        return False

    def refresh(self):
        within = float(os.environ.get("COLDMEMORY_WALK_SECONDS") or 0)
        started = time.monotonic()
        started_wall = time.time()
        if self.walked is not None and started - self.walked < within:
            return False
        if self._disk_index is not None:
            return self._refresh_disk(started, started_wall)
        if self.cache and not self._cache_loaded:
            self.parsed = _load_cache(self.cache)
            self._cache_loaded = True
        order, parsed, todo, skipped, seen = [], {}, [], Counter(), set()
        for source in self.sources:
            for rel in _listed(source, self.untracked):
                key = f"{source.label}/{rel}"
                if self.pinned is not None and key not in self.pinned:
                    continue
                if not rel.lower().endswith(SUFFIXES):
                    continue
                seen.add(key)
                try:
                    if rel not in self.allowed:
                        check_rel(rel)
                        self.allowed.add(rel)
                    info = os.lstat(os.path.join(source.root, rel))
                except Refused as reason:
                    skipped[str(reason)] += 1
                    continue
                except FileNotFoundError:
                    seen.discard(key)
                    continue
                order.append(key)
                old = self.notes.get(key) or self.parsed.get(key)
                if old and old.signature == _signature(info) and stat.S_ISREG(info.st_mode):
                    parsed[key] = old
                else:
                    todo.append((source, rel))
        for (source, rel), note in zip(todo, self._read_all(todo)):
            if isinstance(note, Refused):
                skipped[str(note)] += 1
            elif isinstance(note, Note):
                parsed[f"{source.label}/{rel}"] = note
        fresh = {k: parsed[k] for k in order if k in parsed
                 and (self.pinned is None or parsed[k].sha256 == self.pinned[k]["sha256"])}
        changed = fresh.keys() != self.notes.keys() or any(fresh[k] is not self.notes[k] for k in fresh)
        if self.cache and len(todo) >= PARALLEL_READS:
            _save_cache(self.cache, parsed)
        gone = {**{k: path for k, (path, _) in self.gone.items()},
                **{k: os.path.join(n.source.root, n.rel) for k, n in self.notes.items()}}
        self.gone = {k: (path, _state(path)) for k, path in gone.items() if k not in seen}
        self.reached &= self.gone.keys()
        self.notes, self.skipped, self.parsed, self.walked, self.walked_wall = fresh, skipped, parsed, started, started_wall
        if changed:
            self._link()
            self._generation += 1
        return changed

    def _refresh_disk(self, started, started_wall):
        """Low-memory refresh against an attached DiskIndex: reads only changed/new/forgotten files."""
        from .disk_index import DiskNotesView

        skipped, seen = Counter(), set()
        allowed = self.allowed
        if len(allowed) > 25_000:
            allowed.clear()
        pinned = self.pinned
        cached_sigs = self._disk_index.cached_signatures()
        live_from_disk = set()
        new_overrides = {}
        todo = []
        forgotten = self._forgotten
        overrides = self._overrides
        verified_sigs = self._verified_sigs
        is_reg_fn = stat.S_ISREG

        def _classify(key, source, rel, info, sigs):
            cur_sig = (info.st_mtime_ns, info.st_ctime_ns, info.st_size, info.st_ino)
            is_reg = is_reg_fn(info.st_mode)
            if is_reg and info.st_size <= MAX_BYTES and len(allowed) < 25_000:
                allowed.add(rel)
            if key in forgotten:
                todo.append((source, rel))
            elif key in overrides:
                old = overrides[key]
                if old.signature == cur_sig and is_reg:
                    if pinned is None or old.sha256 == pinned[key]["sha256"]:
                        new_overrides[key] = old
                else:
                    todo.append((source, rel))
            else:
                disk_entry = sigs.get(key)
                if disk_entry is not None:
                    disk_sig, disk_sha = disk_entry
                    if is_reg and (
                        disk_sig == cur_sig
                        or verified_sigs.get(key) == (cur_sig, disk_sha)
                    ):
                        if pinned is None or disk_sha == pinned[key]["sha256"]:
                            live_from_disk.add(key)
                    else:
                        todo.append((source, rel))
                else:
                    todo.append((source, rel))

        candidates = None if cached_sigs is not None else []
        for source in self.sources:
            label_prefix = f"{source.label}/"
            root = source.root
            for rel, entry in _candidates_with_entry(source, self.untracked):
                key = label_prefix + rel
                if pinned is not None and key not in pinned:
                    continue
                seen.add(key)
                if rel not in allowed:
                    try:
                        check_rel(rel)
                    except Refused as reason:
                        skipped[str(reason)] += 1
                        continue
                try:
                    info = entry.stat(follow_symlinks=False) if entry is not None else os.lstat(os.path.join(root, rel))
                except FileNotFoundError:
                    seen.discard(key)
                    continue
                if cached_sigs is not None:
                    _classify(key, source, rel, info, cached_sigs)
                else:
                    candidates.append((key, source, rel, info))

        if cached_sigs is not None:
            disk_sigs = cached_sigs
        else:
            disk_sigs = self._disk_index.batch_signatures([c[0] for c in candidates])
            for key, source, rel, info in candidates:
                _classify(key, source, rel, info, disk_sigs)

        for (source, rel), note in zip(todo, self._read_all(todo)):
            if isinstance(note, Refused):
                skipped[str(note)] += 1
            elif isinstance(note, Note):
                key = f"{source.label}/{rel}"
                if self.pinned is not None and note.sha256 != self.pinned[key]["sha256"]:
                    continue
                if key in disk_sigs and disk_sigs[key][1] == note.sha256:
                    self._verified_sigs[key] = (note.signature, note.sha256)
                    live_from_disk.add(key)
                else:
                    self._verified_sigs.pop(key, None)
                    new_overrides[key] = note
        if self._verified_sigs:
            self._verified_sigs = {k: v for k, v in self._verified_sigs.items() if k in live_from_disk}

        live_all = live_from_disk | new_overrides.keys()
        missing_disk = self._disk_index.missing_keys(live_all)
        new_removed = set(missing_disk.keys())
        changed = (
            new_removed != self._removed
            or new_overrides.keys() != self._overrides.keys()
            or any(new_overrides[k] is not self._overrides[k] for k in new_overrides)
        )
        gone_paths = {k: path for k, (path, _) in self.gone.items() if k not in seen}
        for k, path in missing_disk.items():
            if k not in self._removed and k not in seen:
                gone_paths[k] = path
        for k, n in self._overrides.items():
            if k not in seen:
                gone_paths[k] = os.path.join(n.source.root, n.rel)
        self.gone = {k: (path, _state(path)) for k, path in gone_paths.items()}
        self.reached &= self.gone.keys()
        self._removed = new_removed
        self._overrides = new_overrides
        self._forgotten.clear()
        self.skipped = skipped
        self.walked = started
        self.walked_wall = started_wall
        if changed or self._resolved_edges is None:
            self._resolved_edges = self._disk_index.resolve_live_edges(
                live_all, self._overrides, self._removed
            )
            self.notes = DiskNotesView(
                self._disk_index, self._removed, self._overrides, *self._resolved_edges
            )
        if changed:
            self._generation += 1
        return changed

    @staticmethod
    def _read_all(todo):
        if len(todo) < PARALLEL_READS:
            return [_read_or_refusal(item) for item in todo]
        from concurrent.futures import ProcessPoolExecutor
        import multiprocessing

        workers = min(os.cpu_count() or 1, 32)
        with ProcessPoolExecutor(workers, mp_context=multiprocessing.get_context("forkserver")) as pool:
            return list(pool.map(_read_or_refusal, todo, chunksize=max(1, len(todo) // (workers * 8))))

    @staticmethod
    def read(source, rel):
        return parse_note(source, rel, *read_bytes(source.root, rel))

    def _link(self):
        local, everywhere = defaultdict(set), defaultdict(set)
        for note in self.notes.values():
            path = posixpath.splitext(note.rel)[0]
            names = {path, posixpath.basename(path), _NOTION_ID.sub("", posixpath.basename(path)),
                     note.title, *note.aliases}
            for name in names:
                local[note.source.label, name.lower()].add(note.key)
                everywhere[name.lower()].add(note.key)
            note.links, note.backlinks, note.superseded_by, note.dangling = [], [], [], 0

        def resolve(note, target):
            kind, value = target
            if kind == "path":
                value = posixpath.normpath(posixpath.join(posixpath.dirname(note.rel), value.partition("#")[0]))
                key = f"{note.source.label}/{value}"
                return key if key in self.notes else None
            name = value.lower().removesuffix(".md")
            found = local[note.source.label, name]
            if not found and len(everywhere[name]) == 1:
                found = everywhere[name]
            here = posixpath.dirname(note.key)
            return min(found, key=lambda k: (posixpath.dirname(k) != here, k.count("/"), k), default=None)

        for note in self.notes.values():
            found = [resolve(note, t) for t in note.raw_links]
            note.links = sorted({k for k in found if k and k != note.key})
            note.dangling = found.count(None)
        for note in self.notes.values():
            for key in note.links:
                self.notes[key].backlinks.append(note.key)
            for key in filter(None, (resolve(note, t) for t in note.raw_newer)):
                if key != note.key:
                    note.superseded_by.append(key)
            for key in filter(None, (resolve(note, t) for t in note.raw_older)):
                if key != note.key:
                    self.notes[key].superseded_by.append(note.key)
        for note in self.notes.values():
            note.superseded_by = sorted(set(note.superseded_by))

    def current(self, key, checked=None, *, limit=None):
        """Follow replacements to the newest notes. A cycle has no newest note, so it returns nothing."""
        found, seen, queue = [], {key}, list(self.notes[key].superseded_by)
        while queue:
            if limit is not None and len(seen) >= limit:
                break
            item = queue.pop(0)
            if item in seen:
                continue
            seen.add(item)
            note = self.notes[item]
            if note.superseded_by:
                queue.extend(note.superseded_by)
            elif not note.stale:
                found.append(item)
        if checked is not None:
            checked.update(seen)
        return found

    def graph(self):
        return {key: {"sha256": n.sha256, "mtime_ns": n.signature[0], "title": n.title, "tags": n.tags,
                      "status": n.status, "links": n.links, "backlinks": n.backlinks,
                      "superseded_by": n.superseded_by, "dangling": n.dangling}
                for key, n in sorted(self.notes.items())}


def render_prompt(question):
    """Training and serving must build the prompt the same way, so both call this."""
    return f"### Memory question\n{question.strip()}\n\n### Memory answer\n"


def render_answer(text, keys):
    return f"{text.strip()}\nSources: {'; '.join(keys)}"


def parse_answer(text):
    body, _, tail = text.partition("\nSources:")
    keys = [k.strip() for k in tail.strip().split("\n")[0].split(";") if k.strip()]
    return " ".join(body.split()), list(dict.fromkeys(keys))


def sentences(text):
    return [s for s in re.split(r"(?<=[.!?])\s+", text.strip()) if s]


def _paragraph(note, start, end):
    block = []
    for line in note.lines[start:end]:
        if line.strip() and not _HEADING.match(line):
            block.append(line.strip())
        elif block:
            break
    chosen, words = [], 0
    for sentence in sentences(" ".join(block)):
        words += len(sentence.split())
        if chosen and words > 120:
            break
        chosen.append(sentence)
    return " ".join(chosen)


def decision_section(note):
    return next((s for s in note.sections if _DECISION.match(s[1])), None)


def compile_dataset(corpus, approved=()):
    """Return (train, val) rows. Each fact is trained on two wordings and checked on a third."""
    notes = corpus.notes
    repeats = Counter(n.title for n in notes.values())

    def name(note):
        return note.title if repeats[note.title] == 1 else f"{note.title} ({note.key})"

    facts, tagged = [], defaultdict(list)
    for key, note in sorted(notes.items()):
        title = name(note)
        if note.stale:
            newer = corpus.current(key)
            answer = f"No. {title} is out of date."
            if newer:
                answer += f" Use {'; '.join(name(notes[k]) for k in newer)}."
            facts.append((f"stale:{key}", answer, [*newer, key],
                          [f"Is {title} still current?", f"Can I rely on {title}?", f"Is {title} out of date?"]))
            continue
        for tag in note.tags:
            tagged[tag].append(key)
        lead = _paragraph(note, note.body_start, len(note.lines))
        if lead:
            facts.append((f"about:{key}", lead, [key],
                          [f"What is {title}?", f"Summarize {title}.", f"Tell me about {title}."]))
        section = decision_section(note)
        decision = _paragraph(note, section[0] + 1, section[2]) if section else ""
        if decision:
            facts.append((f"decision:{key}", decision, [key],
                          [f"What did we decide in {title}?", f"What is the current decision in {title}?",
                           f"What was the outcome of {title}?"]))
        related = [name(notes[k]) for k in sorted({*note.links, *note.backlinks}) if not notes[k].stale][:8]
        facts.append((f"where:{key}", f"{title}." + (f" Related: {'; '.join(related)}." if related else ""), [key],
                      [f"Where is {title} documented?", f"Which file covers {title}?",
                       f"Where should I look for {title}?"]))
    for tag, keys in sorted(tagged.items()):
        facts.append((f"tag:{tag}", "; ".join(name(notes[k]) for k in keys[:10]) + ".", keys[:10],
                      [f"Which notes are tagged {tag}?", f"List the {tag} notes.", f"What notes cover {tag}?"]))
    for entry in approved:
        facts.append((f"approved:{entry['id']}", entry["decision"], [s["key"] for s in entry["sources"]],
                      [f"What did we decide about {entry['title']}?", f"What is our decision on {entry['title']}?",
                       f"What was agreed about {entry['title']}?"]))

    train, val = [], []
    for fact, answer, keys, questions in facts:
        group = hashlib.sha256(fact.encode()).hexdigest()[:16]
        text = scrub(render_answer(answer, keys))
        for number, question in enumerate(questions):
            row = {"id": f"{group}-{number}", "group": group, "prompt": scrub(render_prompt(question)), "text": text}
            (val if number == len(questions) - 1 else train).append(row)
    return train, val
