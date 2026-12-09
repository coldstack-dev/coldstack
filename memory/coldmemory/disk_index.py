"""Disk-backed SQLite + mmap index for ColdMemory.

Pure Python stdlib only. Moves postings, note postings, impact-ordered ceilings,
section metadata/norms, char-trigram OOV lookup, note metadata, bundle graph, and
LinkGraph tables out of Python RAM into an owner-only (0o600) SQLite + mmap pair.
"""

from collections import Counter, OrderedDict, defaultdict
from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from array import array
from bisect import bisect_left
from pathlib import Path
from types import MappingProxyType
import copy
import datetime
import errno
import fcntl
import hashlib
import heapq
import json
import math
import mmap
import os
import posixpath
import re
import sqlite3
import stat
import struct
import threading
import time
import zlib

from .ingest import (
    PARSER,
    STALE,
    Note,
    Refused,
    Source,
    StaleNoteRead,
    _NOTION_ID,
    _listed,
    check_rel,
    frontmatter,
    parse_note,
    read_bytes,
)
from .redact import MARK, scrub

SCHEMA_VERSION = 1
BIN_MAGIC = b"CMIDX001"
BIN_HEADER_FMT = "<8s16sQQQQQQQQQQQQ"
BIN_HEADER_SIZE = struct.calcsize(BIN_HEADER_FMT)
DOC_META_STRIDE = 6  # (note_id, begin, end, size, heading_off, heading_len) as uint32
NOTE_LRU_SIZE = 32
LINES_LRU_SIZE = 64
LINES_LRU_MAX_BYTES = 4 * 1024 * 1024
STREAM_THRESHOLD = 2000
RUN_FLUSH_NOTES = 8192
_REQUIRED_TABLES = (
    "meta",
    "terms",
    "trigrams",
    "notes",
    "lg_names",
    "lg_members",
    "lg_labels",
    "bundle_graph",
    "gone",
)
_REQUIRED_TABLE_PROBES = (
    "SELECT k, v FROM meta LIMIT 1",
    "SELECT term, df, sec_off, note_df, note_off, ceil_cnt, ceil_off, ceil_max FROM terms LIMIT 1",
    "SELECT first_char, term_len, trigram, terms_blob FROM trigrams LIMIT 1",
    "SELECT note_id, key, source_idx, rel, sha256, mtime_ns, ctime_ns, size, ino, title, body_start, line_count, status, date, dangling, meta_blob FROM notes LIMIT 1",
    "SELECT phrase, note_ids FROM lg_names LIMIT 1",
    "SELECT phrase, note_ids FROM lg_members LIMIT 1",
    "SELECT note_id, phrases_blob FROM lg_labels LIMIT 1",
    "SELECT key, entry_blob FROM bundle_graph LIMIT 1",
    "SELECT key, path, mtime_ns, ctime_ns, size, ino FROM gone LIMIT 1",
)
_REQUIRED_META_KEYS = (
    "schema_version",
    "pair_id",
    "parser_hash",
    "bundle_id",
    "bundle_revision",
    "bundle_version",
    "sources_json",
    "n_notes",
    "n_docs",
    "n_terms",
    "n_note_terms",
    "average",
    "avg_note",
    "lg_max_name",
    "walked_at",
    "has_bundle_graph",
    "n_bundle_graph",
)
_CODE_DIR = Path(__file__).parent
INDEX_CODE_HASH = hashlib.sha256(
    b"".join(
        (_CODE_DIR / name).read_bytes()
        for name in ("disk_index.py", "verifier.py", "multihop_retriever.py")
    )
    + PARSER.encode()
).hexdigest()[:32]
_CODE_TAG = INDEX_CODE_HASH[:8]

_WORDS = re.compile(r"\w+")
CURATED_PATHS = ("owner-shared-links.md", "owner-episodes.md", "reading-room/", "index-papers", "owner/", "curated/")
NOISE_PATHS = ("receipts/", "digest-", ".system_generated/", "raw-logs/")
CURATED_BOOST = 1.45
NOISE_WEIGHT = 0.55


def path_tier(rel):
    """Score multiplier for a note path: curated owner and reading-room notes up, machine receipts and digests down."""
    path = "/" + str(rel).replace("\\", "/").lower()
    if any(path.endswith("/" + part) if part.endswith(".md") else "/" + part in path for part in CURATED_PATHS):
        return CURATED_BOOST
    if any("/" + part in path for part in NOISE_PATHS):
        return NOISE_WEIGHT
    return 1.0


_URI_SAFE = frozenset((*range(0x30, 0x3A), *range(0x41, 0x5B), *range(0x61, 0x7B), *b"_.-~/"))


def _uri_quote(text, safe="/"):
    """RFC 3986 percent-encoder for SQLite file: URIs without importing urllib.parse/ipaddress."""
    allowed = _URI_SAFE if safe == "/" else (_URI_SAFE - {ord("/")}) | frozenset(safe.encode("ascii"))
    raw = text.encode("utf-8")
    if all(b in allowed for b in raw):
        return text
    return "".join(chr(b) if b in allowed else f"%{b:02X}" for b in raw)


class IndexInvalid(ValueError):
    """Raised when an on-disk index is missing, corrupt, incompatible, or tampered."""


def _words(text):
    return _WORDS.findall(text.casefold())


def _align8(value):
    return (value + 7) & ~7


def _compress_blob(raw):
    if len(raw) >= 96:
        comp = zlib.compress(raw, level=1)
        if len(comp) + 1 < len(raw):
            return b"\x01" + comp
    return b"\x00" + raw


def _pad8(bf):
    rem = (-bf.tell()) & 7
    if rem:
        bf.write(b"\x00" * rem)
    return bf.tell()


def _flush_trigrams(con, tri_buckets):
    if not tri_buckets:
        return
    con.executemany(
        "INSERT INTO trigrams VALUES (?,?,?,?)",
        (
            (fc, tl, tri, _compress_blob("\n".join(words_list).encode("utf-8")))
            for (fc, tl, tri), words_list in tri_buckets.items()
        ),
    )
    tri_buckets.clear()


def _decompress_blob(blob):
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise IndexInvalid("corrupt blob storage type in SQLite index")
    if not blob:
        return b""
    tag = blob[0]
    if tag == 0:
        return blob[1:]
    if tag == 1:
        try:
            return zlib.decompress(blob[1:])
        except zlib.error as exc:
            raise IndexInvalid(f"corrupt compressed blob: {exc}") from exc
    raise IndexInvalid("corrupt compressed blob")


def _decode_utf8(raw):
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise IndexInvalid("corrupt UTF-8 blob storage type")
    try:
        return bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IndexInvalid(f"corrupt UTF-8 blob: {exc}") from exc


def _decode_json_blob(blob, *, compressed=True):
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise IndexInvalid("corrupt JSON blob storage type in SQLite index")
    raw = _decompress_blob(blob) if compressed else blob
    try:
        return json.loads(_decode_utf8(raw))
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise IndexInvalid(f"corrupt JSON metadata blob: {exc}") from exc


def _canonical_rel_key(source_kind, rel):
    """Match pre-PR ingest._candidates(source) ordering exactly for tie-breaking parity."""
    if source_kind == "repo":
        return (rel,)
    parts = rel.split("/")
    return tuple((1, p) for p in parts[:-1]) + ((0, parts[-1]),)


def _verify_owner_dir(path):
    """Verify path is an existing owner-only (0700) real directory without following symlinks."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as error:
        raise Refused("index directory must be an owner-only directory") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or (info.st_mode & 0o077):
            raise Refused("index directory must be an owner-only directory")
    finally:
        os.close(fd)


def _open_owner_file(path):
    """Open an existing regular file without following symlinks and verify uid and exact 0600 mode."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise
    except OSError as error:
        raise Refused("disk index must be an owner-only regular file") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise Refused("disk index must be an owner-only 0600 regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd, info


@contextmanager
def _publish_lock(folder, *, shared=False):
    """Coordinate pair publication (LOCK_EX) and opening (LOCK_SH) so readers never see a mixed pair."""
    lock_path = Path(folder) / ".publish.lock"
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        if shared and exc.errno in (errno.EROFS, errno.EACCES):
            try:
                fd = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW)
            except FileNotFoundError:
                yield
                return
        else:
            raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise Refused("index publish lock must be an owner-only 0600 regular file")
        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _ensure_owner_dir(path):
    """Create or verify an owner-only (0700) directory without traversing symlinks for its leaf."""
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    _verify_owner_dir(path)
    return path


def _fsync_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def resolve_index_dir(bundle):
    """Resolve the cache directory for a bundle's disk index. Returns (Path, is_temp)."""
    env_dir = os.environ.get("COLDMEMORY_INDEX_CACHE", "").strip()
    if env_dir:
        candidate = Path(env_dir).expanduser()
    else:
        note_cache = os.environ.get("COLDMEMORY_NOTE_CACHE", "").strip()
        if note_cache:
            candidate = Path(note_cache).expanduser().parent / "index"
        else:
            candidate = bundle.path.parent.parent / ".coldmemory-index"
    try:
        if len(str(candidate)) > 400:
            raise OSError(errno.ENAMETOOLONG, "index path exceeds SQLite limit")
        return _ensure_owner_dir(candidate), False
    except (OSError, Refused):
        import tempfile

        return Path(tempfile.mkdtemp(prefix="coldmemory-idx-")), True


def _bundle_home_tag(bundle_home):
    return hashlib.sha256(str(Path(bundle_home).resolve()).encode("utf-8")).hexdigest()[:12]


def _rev_tag(revision):
    return re.sub(r"[^A-Za-z0-9]", "", str(revision))[:12] or "0"


def index_fingerprint(bundle):
    """Stable identifier for one bundle revision, source list, and parser/index code."""
    payload = json.dumps(
        [
            SCHEMA_VERSION,
            INDEX_CODE_HASH,
            bundle.id,
            bundle.revision,
            bundle.manifest["version"],
            sorted((s.kind, s.label, s.root) for s in bundle.sources),
        ],
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(payload).hexdigest()[:20]


def index_paths(folder, bundle):
    tag = _bundle_home_tag(bundle.path.parent)
    rev = _rev_tag(bundle.revision)
    fp = index_fingerprint(bundle)
    return (
        folder / f"idx-{tag}-{rev}-{_CODE_TAG}-{fp}.sqlite",
        folder / f"idx-{tag}-{rev}-{_CODE_TAG}-{fp}.bin",
    )


def _live_revisions_for_bundle(bundle_path):
    """Return set of active/previous revision tags from bundle current.json if readable."""
    try:
        home = Path(bundle_path).parent
        state = json.loads((home / "current.json").read_bytes())
        if not isinstance(state, dict):
            return None
        return {_rev_tag(r) for r in state.values() if r}
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def _prune_stale_indexes(folder, bundle_home, *, keep_names=(), keep_rev_tags=None, current_rev_tag=None):
    """Remove obsolete index pairs for `bundle_home` in `folder` without touching other stores.

    Prunes:
    - Any pair whose revision is no longer in `keep_rev_tags` (when `keep_rev_tags` is available).
    - Any pair for `bundle_home` built with a stale code fingerprint (`code_tag != _CODE_TAG` or legacy format),
      since upgraded code refuses to open it anyway, preventing multi-GB cache accumulation across upgrades.
    - Any older pair for `current_rev_tag` not in `keep_names`.
    """
    prefix = f"idx-{_bundle_home_tag(bundle_home)}-"
    keep = set(keep_names)
    try:
        entries = list(Path(folder).iterdir())
    except OSError:
        return
    for p in entries:
        name = p.name
        if name in keep or not name.startswith(prefix):
            continue
        if name.endswith(".sqlite"):
            stem = name[: -len(".sqlite")]
        elif name.endswith(".bin"):
            stem = name[: -len(".bin")]
        else:
            continue
        rest = stem[len(prefix) :]
        parts = rest.split("-")
        rev_part = parts[0]
        code_part = parts[1] if len(parts) >= 3 else None
        stale_code = code_part != _CODE_TAG
        stale_current = current_rev_tag is not None and rev_part == current_rev_tag
        stale_rev = keep_rev_tags is not None and rev_part not in keep_rev_tags
        if not (stale_code or stale_current or stale_rev):
            continue
        try:
            p.unlink()
        except OSError:
            pass


def prune_bundle_indexes(home, pruned_revisions):
    """Remove cached disk-index pairs belonging to pruned bundle revisions of `home`."""
    if not pruned_revisions:
        return
    home = Path(home)
    prefix = f"idx-{_bundle_home_tag(home)}-"
    pruned_tags = {_rev_tag(r) for r in pruned_revisions}
    dirs = []
    env_dir = os.environ.get("COLDMEMORY_INDEX_CACHE", "").strip()
    if env_dir:
        dirs.append(Path(env_dir).expanduser())
    note_cache = os.environ.get("COLDMEMORY_NOTE_CACHE", "").strip()
    if note_cache:
        dirs.append(Path(note_cache).expanduser().parent / "index")
    dirs.append(home.parent / ".coldmemory-index")
    seen_dirs = set()
    for folder in dirs:
        try:
            key = str(folder)
            if key in seen_dirs or not folder.is_dir():
                continue
            seen_dirs.add(key)
            _verify_owner_dir(folder)
            with _publish_lock(folder):
                for p in folder.iterdir():
                    name = p.name
                    if not name.startswith(prefix) or not (name.endswith(".sqlite") or name.endswith(".bin")):
                        continue
                    rev_part = name[len(prefix) :].split("-", 1)[0]
                    if rev_part in pruned_tags:
                        try:
                            p.unlink()
                        except OSError:
                            pass
        except (OSError, Refused):
            continue


class LazyNote(Note):
    """Note metadata backed by DiskIndex; loads lines lazily through a bounded LRU cache."""

    def __init__(self, *args, line_count=0, line_loader=None, **kwargs):
        self._cached_lines = None
        self._line_loader = line_loader
        self._line_count = line_count
        super().__init__(*args, **kwargs)

    @property
    def lines(self):
        if self._cached_lines is not None:
            return self._cached_lines
        if self._line_loader is not None:
            return self._line_loader(self)
        return []

    @lines.setter
    def lines(self, value):
        self._cached_lines = value

    @property
    def line_count(self):
        return self._line_count


class NoteLinesCache:
    """Bounded LRU cache (item count + byte budget) for lazily reading scrubbed note lines.

    Verifies file SHA-256 on every disk read (cache miss); Engine._reread() independently
    re-verifies live disk bytes for every cited note before returning a response.
    """

    def __init__(self, maxsize=LINES_LRU_SIZE, max_bytes=LINES_LRU_MAX_BYTES):
        self.maxsize = max(1, int(maxsize))
        self.max_bytes = max(1024, int(max_bytes))
        self._lock = threading.RLock()
        self._cache = OrderedDict()  # (root, rel, sha256) -> (note_key, lines, est_bytes)
        self._key_map = {}  # note.key -> cache_key
        self._total_bytes = 0

    def get(self, note):
        cache_key = (note.source.root, note.rel, note.sha256)
        with self._lock:
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._cache.move_to_end(cache_key)
                return cached[1]
        try:
            data, _ = read_bytes(note.source.root, note.rel)
        except (OSError, Refused):
            raise StaleNoteRead(note.key) from None
        if hashlib.sha256(data).hexdigest() != note.sha256:
            raise StaleNoteRead(note.key)
        lines = scrub(data.decode("utf-8-sig", "replace").replace("\r\n", "\n")).split("\n")
        est_bytes = len(data) + len(lines) * 64 + 256
        if est_bytes > self.max_bytes:
            return lines
        with self._lock:
            old = self._cache.pop(cache_key, None)
            if old is not None:
                self._total_bytes -= old[2]
            prev_ck = self._key_map.get(note.key)
            if prev_ck is not None and prev_ck != cache_key:
                prev_old = self._cache.pop(prev_ck, None)
                if prev_old is not None:
                    self._total_bytes -= prev_old[2]
            self._cache[cache_key] = (note.key, lines, est_bytes)
            self._total_bytes += est_bytes
            self._key_map[note.key] = cache_key
            while self._cache and (len(self._cache) > self.maxsize or self._total_bytes > self.max_bytes):
                ev_ck, (ev_key, _, ev_bytes) = self._cache.popitem(last=False)
                self._total_bytes -= ev_bytes
                if self._key_map.get(ev_key) == ev_ck:
                    self._key_map.pop(ev_key, None)
        return lines

    def invalidate(self, key):
        with self._lock:
            ck = self._key_map.pop(key, None)
            if ck is not None:
                old = self._cache.pop(ck, None)
                if old is not None:
                    self._total_bytes -= old[2]

    def clear(self):
        with self._lock:
            self._cache.clear()
            self._key_map.clear()
            self._total_bytes = 0

    def __len__(self):
        with self._lock:
            return len(self._cache)



class _PostingsView(Mapping):
    def __init__(self, index):
        self._index = index

    def __contains__(self, term):
        row = self._index.term_row(term)
        return row is not None and row[0] > 0

    def __getitem__(self, term):
        row = self._index.term_row(term)
        if row is None or row[0] == 0:
            raise KeyError(term)
        df, sec_off = row[0], row[1]
        return self._index._uint32_pair(sec_off, df)

    def __len__(self):
        return self._index.n_terms

    def __iter__(self):
        return self._index.iter_terms()


class _NotePostingsView(Mapping):
    def __init__(self, index):
        self._index = index

    def __contains__(self, term):
        row = self._index.term_row(term)
        return row is not None and row[2] > 0

    def __getitem__(self, term):
        row = self._index.term_row(term)
        if row is None or row[2] == 0:
            raise KeyError(term)
        note_df, note_off = row[2], row[3]
        return self._index._uint32_pair(note_off, note_df)

    def __len__(self):
        return self._index.n_note_terms

    def __iter__(self):
        return self._index.iter_note_terms()


class _CeilingsView(Mapping):
    def __init__(self, index):
        self._index = index

    def __contains__(self, term):
        row = self._index.term_row(term)
        return row is not None and row[4] > 0

    def __getitem__(self, term):
        row = self._index.term_row(term)
        if row is None or row[4] == 0:
            raise KeyError(term)
        ceil_cnt, ceil_off = row[4], row[5]
        return self._index._uint32_float64_pair(ceil_off, ceil_cnt)

    def __len__(self):
        return self._index.n_terms

    def __iter__(self):
        return self._index.iter_terms()


class _DocsView(Sequence):
    def __init__(self, index):
        self._index = index

    def __len__(self):
        return self._index.n_docs

    def __getitem__(self, idx):
        if isinstance(idx, slice):
            return [self[i] for i in range(*idx.indices(self._index.n_docs))]
        if idx < 0:
            idx += self._index.n_docs
        if idx < 0 or idx >= self._index.n_docs:
            raise IndexError(idx)
        return self._index.get_doc(idx)


class _KeysView(Sequence):
    def __init__(self, index):
        self._index = index

    def __len__(self):
        return self._index.n_notes

    def __getitem__(self, idx):
        if isinstance(idx, slice):
            return [self[i] for i in range(*idx.indices(self._index.n_notes))]
        if idx < 0:
            idx += self._index.n_notes
        if idx < 0 or idx >= self._index.n_notes:
            raise IndexError(idx)
        return self._index.get_key(idx)

    def __iter__(self):
        return self._index.iter_keys()


class _KeyIndexView(Mapping):
    def __init__(self, index):
        self._index = index

    def __contains__(self, key):
        return self._index.get_note_id(key) is not None

    def __getitem__(self, key):
        nid = self._index.get_note_id(key)
        if nid is None:
            raise KeyError(key)
        return nid

    def get(self, key, default=None):
        nid = self._index.get_note_id(key)
        return default if nid is None else nid

    def __len__(self):
        return self._index.n_notes

    def __iter__(self):
        return self._index.iter_keys()


class _SpansView(Mapping):
    def __init__(self, index):
        self._index = index

    def __contains__(self, key):
        return self._index.get_note_id(key) is not None

    def __getitem__(self, key):
        nid = self._index.get_note_id(key)
        if nid is None:
            raise KeyError(key)
        return self._index.get_span_by_id(nid)

    def __len__(self):
        return self._index.n_notes

    def __iter__(self):
        return self._index.iter_keys()


class _IndexedView(Mapping):
    def __init__(self, index):
        self._index = index

    def __contains__(self, key):
        return self._index.get_sha256(key) is not None

    def __getitem__(self, key):
        sha = self._index.get_sha256(key)
        if sha is None:
            raise KeyError(key)
        return sha

    def get(self, key, default=None):
        sha = self._index.get_sha256(key)
        return default if sha is None else sha

    def __len__(self):
        return self._index.n_notes

    def __iter__(self):
        return self._index.iter_keys()


class _BundleGraphView(Mapping):
    def __init__(self, index):
        self._index = index

    def __contains__(self, key):
        return self._index.has_bundle_graph_key(key)

    def __getitem__(self, key):
        entry = self._index.get_bundle_graph_entry(key)
        if entry is None:
            raise KeyError(key)
        return entry

    def get(self, key, default=None):
        entry = self._index.get_bundle_graph_entry(key)
        return default if entry is None else entry

    def __len__(self):
        return self._index.n_bundle_graph

    def __iter__(self):
        return self._index.iter_bundle_graph_keys()


class DiskNotesView(Mapping):
    """Mapping view over live notes: DiskIndex base minus _removed plus _overrides."""

    def __init__(
        self,
        index,
        removed,
        overrides,
        extra_superseded=None,
        drop_superseded=None,
        links_overrides=None,
        extra_backlinks=None,
        drop_backlinks=None,
    ):
        self._index = index
        self._removed = removed
        self._overrides = overrides
        self._extra_superseded = extra_superseded or {}
        self._drop_superseded = drop_superseded or {}
        self._links_overrides = links_overrides or {}
        self._extra_backlinks = extra_backlinks or {}
        self._drop_backlinks = drop_backlinks or {}

    def __contains__(self, key):
        if key in self._overrides:
            return True
        if key in self._removed:
            return False
        return self._index.has_note(key)

    def _override_note(self, key):
        note = self._overrides[key]
        extra = self._extra_superseded.get(key)
        links_ov = self._links_overrides.get(key)
        extra_bl = self._extra_backlinks.get(key)
        drop_bl = self._drop_backlinks.get(key)
        has_removed = bool(self._removed) and (
            any(k in self._removed for k in note.superseded_by)
            or any(k in self._removed for k in note.links)
            or any(k in self._removed for k in note.backlinks)
        )
        if not extra and links_ov is None and not extra_bl and not drop_bl and not has_removed:
            return note
        sup = [k for k in note.superseded_by if k not in self._removed]
        if extra:
            sup = sorted(set(sup) | set(extra))
        links = list(links_ov) if links_ov is not None else [k for k in note.links if k not in self._removed]
        bl = [k for k in note.backlinks if k not in self._removed and (not drop_bl or k not in drop_bl)]
        if extra_bl:
            bl = sorted(set(bl) | set(extra_bl))
        if sup == note.superseded_by and links == note.links and bl == note.backlinks:
            return note
        cloned = copy.copy(note)
        cloned.superseded_by = sup
        cloned.links = links
        cloned.backlinks = bl
        return cloned

    def __getitem__(self, key):
        if key in self._overrides:
            return self._override_note(key)
        if key in self._removed:
            raise KeyError(key)
        return self._index.get_note(
            key,
            removed=self._removed,
            extra_superseded=self._extra_superseded.get(key),
            drop_superseded=self._drop_superseded.get(key),
            links_override=self._links_overrides.get(key),
            extra_backlinks=self._extra_backlinks.get(key),
            drop_backlinks=self._drop_backlinks.get(key),
        )

    def get(self, key, default=None):
        if key in self._overrides:
            return self._override_note(key)
        if key in self._removed:
            return default
        if not self._index.has_note(key):
            return default
        return self._index.get_note(
            key,
            removed=self._removed,
            extra_superseded=self._extra_superseded.get(key),
            drop_superseded=self._drop_superseded.get(key),
            links_override=self._links_overrides.get(key),
            extra_backlinks=self._extra_backlinks.get(key),
            drop_backlinks=self._drop_backlinks.get(key),
        )

    def __len__(self):
        extra = sum(1 for k in self._overrides if not self._index.has_note(k) or k in self._removed)
        removed_in_idx = sum(1 for k in self._removed if k not in self._overrides and self._index.has_note(k))
        return self._index.n_notes - removed_in_idx + extra

    def __iter__(self):
        for key in self._index.iter_keys():
            if key in self._overrides:
                yield key
            elif key not in self._removed:
                yield key
        for key in self._overrides:
            if not self._index.has_note(key):
                yield key


class DiskIndex:
    """Read-only handle to a verified (sqlite, bin) on-disk index pair."""

    def __init__(
        self,
        sqlite_path,
        bin_path,
        con,
        mm,
        header,
        meta,
        sources,
        *,
        temp_dir=None,
        sql_id=None,
        bin_id=None,
    ):
        self.sqlite_path = Path(sqlite_path)
        self.bin_path = Path(bin_path)
        self._sql_id = sql_id
        self._bin_id = bin_id
        self._con = con
        self._mm = mm
        self._mv = memoryview(mm)
        self._lock = threading.RLock()
        self._closed = False
        self._temp_dir = Path(temp_dir) if temp_dir else None
        self._sig_cache = None
        self._key_paths_cache = None
        self._path_tiers = None

        (
            _magic,
            self.pair_id,
            self.n_notes,
            self.n_docs,
            norm_off,
            note_norm_off,
            spans_off,
            doc_meta_off,
            headings_off,
            headings_len,
            postings_off,
            postings_len,
            _total_bytes,
            date_ord_off,
        ) = header

        self.meta = meta
        self.sources = list(sources)
        self.average = float(meta["average"])
        self.avg_note = float(meta["avg_note"])
        self.min_date_ord = int(meta["min_date_ord"]) if meta.get("min_date_ord") else None
        self.max_date_ord = int(meta["max_date_ord"]) if meta.get("max_date_ord") else None
        self.max_date_str = meta.get("max_date_str") or None
        self.lg_max_name = int(meta.get("lg_max_name", "0"))
        self.walked_at = float(meta.get("walked_at", "0"))
        self.n_terms = int(meta.get("n_terms", "0"))
        self.n_note_terms = int(meta.get("n_note_terms", "0"))
        self.has_bundle_graph = meta.get("has_bundle_graph") == "1"
        self.n_bundle_graph = int(meta.get("n_bundle_graph", "0"))
        self.bundle_version = int(meta["bundle_version"])
        self._initial_gone = None

        self.norm = self._mv[norm_off : norm_off + 8 * self.n_docs].cast("d") if self.n_docs else memoryview(array("d"))
        self.note_norm = (
            self._mv[note_norm_off : note_norm_off + 8 * self.n_notes].cast("d")
            if self.n_notes
            else memoryview(array("d"))
        )
        self._spans = self._mv[spans_off : spans_off + 4 * (self.n_notes + 1)].cast("I")
        self.date_ords = (
            self._mv[date_ord_off : date_ord_off + 4 * self.n_notes].cast("I")
            if self.n_notes
            else memoryview(array("I"))
        )
        self._doc_meta = (
            self._mv[doc_meta_off : doc_meta_off + 24 * self.n_docs].cast("I")
            if self.n_docs
            else memoryview(array("I"))
        )
        self._postings_off = postings_off
        self._postings_len = postings_len
        self._total_bytes = _total_bytes
        self._headings = self._mv[headings_off : headings_off + headings_len]
        self._postings = self._mv[postings_off : postings_off + postings_len]

        self.lines_cache = NoteLinesCache(LINES_LRU_SIZE)
        self._note_lru = OrderedDict()  # key -> LazyNote (unfiltered base)
        self._term_lru = OrderedDict()  # term -> row tuple or None
        self._key_id_lru = OrderedDict()  # key -> (note_id, sha256)
        self._id_key_lru = OrderedDict()  # note_id -> key

        self.postings = _PostingsView(self)
        self.note_postings = _NotePostingsView(self)
        self.ceilings = _CeilingsView(self)
        self.docs = _DocsView(self)
        self.keys = _KeysView(self)
        self.key_index = _KeyIndexView(self)
        self.spans = _SpansView(self)
        self.indexed = _IndexedView(self)
        self.bundle_graph = _BundleGraphView(self)

    @classmethod
    def open(cls, sqlite_path, bin_path, bundle, *, temp_dir=None):
        """Open and rigorously validate an existing (sqlite, bin) index pair."""
        sqlite_path, bin_path = Path(sqlite_path), Path(bin_path)
        sql_fd = -1
        bin_fd = -1
        mm = None
        con = None
        try:
            with _publish_lock(sqlite_path.parent, shared=True):
                sql_fd, sql_info = _open_owner_file(sqlite_path)
                bin_fd, bin_info = _open_owner_file(bin_path)
                if bin_info.st_size < BIN_HEADER_SIZE:
                    raise IndexInvalid("binary index is truncated")
                mm = mmap.mmap(bin_fd, 0, access=mmap.ACCESS_READ)
                if hasattr(mm, "madvise") and hasattr(mmap, "MADV_RANDOM"):
                    try:
                        mm.madvise(mmap.MADV_RANDOM)
                    except OSError:
                        pass
                os.close(bin_fd)
                bin_fd = -1

                header = struct.unpack(BIN_HEADER_FMT, mm[:BIN_HEADER_SIZE])
                (
                    magic,
                    pair_id,
                    n_notes,
                    n_docs,
                    norm_off,
                    note_norm_off,
                    spans_off,
                    doc_meta_off,
                    headings_off,
                    headings_len,
                    postings_off,
                    postings_len,
                    total_bytes,
                    date_ord_off,
                ) = header
                if magic != BIN_MAGIC:
                    raise IndexInvalid("binary index magic mismatch")
                if total_bytes != bin_info.st_size:
                    raise IndexInvalid("binary index size mismatch")
                for off, size in (
                    (norm_off, 8 * n_docs),
                    (note_norm_off, 8 * n_notes),
                    (spans_off, 4 * (n_notes + 1)),
                    (date_ord_off, 4 * n_notes),
                    (doc_meta_off, 24 * n_docs),
                    (headings_off, headings_len),
                    (postings_off, postings_len),
                ):
                    if off < BIN_HEADER_SIZE or off + size > total_bytes or (off & 7) != 0:
                        raise IndexInvalid("binary index section bounds invalid")

                con = sqlite3.connect(
                    f"file:{_uri_quote(str(sqlite_path), safe='/')}?mode=ro&immutable=1",
                    uri=True,
                    check_same_thread=False,
                )
                # Force SQLite to open the underlying file descriptor while holding the shared lock
                con.execute("SELECT name FROM sqlite_master WHERE type = 'table' LIMIT 1").fetchone()
                after_sql = os.lstat(sqlite_path)
                after_bin = os.lstat(bin_path)
                os.close(sql_fd)
                sql_fd = -1
                if (after_sql.st_dev, after_sql.st_ino) != (sql_info.st_dev, sql_info.st_ino) or (
                    after_bin.st_dev,
                    after_bin.st_ino,
                ) != (bin_info.st_dev, bin_info.st_ino):
                    raise Refused("disk index file changed during open")

            con.execute("PRAGMA cache_size = -1500")
            con.execute("PRAGMA temp_store = MEMORY")
            existing_tables = {
                row[0]
                for row in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
            }
            missing_tables = [t for t in _REQUIRED_TABLES if t not in existing_tables]
            if missing_tables:
                raise IndexInvalid(f"disk index missing required tables: {', '.join(missing_tables)}")
            for probe in _REQUIRED_TABLE_PROBES:
                con.execute(probe).fetchone()
            meta = dict(con.execute("SELECT k, v FROM meta").fetchall())
            if any(k not in meta for k in _REQUIRED_META_KEYS):
                raise IndexInvalid("disk index missing required metadata")
            if meta["schema_version"] != str(SCHEMA_VERSION):
                raise IndexInvalid("index schema version mismatch")
            if meta["pair_id"] != pair_id.hex():
                raise IndexInvalid("sqlite/bin pair_id mismatch")
            if meta["parser_hash"] != INDEX_CODE_HASH:
                raise IndexInvalid("parser/index code hash mismatch")
            if meta["bundle_id"] != bundle.id or meta["bundle_revision"] != bundle.revision:
                raise IndexInvalid("bundle revision mismatch")
            if meta["bundle_version"] != str(bundle.manifest["version"]):
                raise IndexInvalid("bundle version mismatch")
            expected_sources = json.dumps(
                [(s.kind, s.label, s.root) for s in bundle.sources], separators=(",", ":")
            )
            if meta["sources_json"] != expected_sources:
                raise IndexInvalid("bundle sources mismatch")
            if int(meta["n_notes"]) != n_notes or int(meta["n_docs"]) != n_docs:
                raise IndexInvalid("note/doc count mismatch")
            actual_notes_count = con.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
            if actual_notes_count != n_notes:
                raise IndexInvalid("notes table row count mismatch")
            if int(meta.get("n_terms", "0")) <= 50_000:
                bad_term = con.execute(
                    "SELECT 1 FROM terms WHERE "
                    "typeof(df) != 'integer' OR typeof(sec_off) != 'integer' "
                    "OR typeof(note_df) != 'integer' OR typeof(note_off) != 'integer' "
                    "OR typeof(ceil_cnt) != 'integer' OR typeof(ceil_off) != 'integer' "
                    "OR typeof(ceil_max) NOT IN ('integer', 'real') OR abs(ceil_max) > 1e300 "
                    "OR df < 0 OR sec_off < 0 OR sec_off + 8 * df > ? "
                    "OR note_df < 0 OR note_off < 0 OR (note_df > 0 AND note_off + 8 * note_df > ?) "
                    "OR ceil_cnt < 0 OR ceil_off < 0 OR (ceil_cnt > 0 AND ((ceil_off & 7) != 0 OR ceil_off + 12 * ceil_cnt > ?)) "
                    "LIMIT 1",
                    (postings_len, postings_len, postings_len),
                ).fetchone()
                if bad_term is not None:
                    raise IndexInvalid("corrupt posting offset or count in terms table")

            # Cryptographically authenticate cached bundle_graph (and v2 signed notes) against manifest["files"]["graph.json"]
            expected_graph_sha = bundle.manifest.get("files", {}).get("graph.json")
            is_signed_v2 = bundle.manifest["version"] == 2
            if is_signed_v2 and not expected_graph_sha:
                raise IndexInvalid("signed bundle missing graph.json digest")
            if expected_graph_sha is not None and (is_signed_v2 or meta.get("has_bundle_graph") == "1"):
                if meta.get("has_bundle_graph") != "1":
                    raise IndexInvalid("disk index missing authenticated bundle_graph")
                h = hashlib.sha256()
                h.update(b"{")
                first = True
                bg_count = 0
                matched_notes = 0
                encode_str = json.encoder.encode_basestring
                encode_fallback = json.JSONEncoder(ensure_ascii=False, allow_nan=False).encode
                cur = con.execute(
                    "SELECT g.key, g.entry_blob, n.sha256 "
                    "FROM bundle_graph g LEFT JOIN notes n ON n.key = g.key "
                    "ORDER BY g.key"
                )
                while True:
                    batch = cur.fetchmany(4096)
                    if not batch:
                        break
                    chunks = []
                    append = chunks.append
                    for k, blob, n_sha in batch:
                        if not isinstance(blob, bytes):
                            raise IndexInvalid("corrupt bundle_graph blob storage type")
                        if first:
                            first = False
                        else:
                            append(b",")
                        enc_k = encode_str(k) if type(k) is str else encode_fallback(k)
                        append(enc_k.encode("utf-8"))
                        append(b":")
                        append(blob)
                        bg_count += 1
                        if is_signed_v2 and n_sha is not None:
                            matched_notes += 1
                            needle = b'"sha256":"' + n_sha.encode("utf-8") + b'"'
                            if blob.count(b'"sha256":') == 1:
                                if needle not in blob:
                                    raise IndexInvalid("cached note sha256 disagrees with signed graph")
                            else:
                                entry_obj = _decode_json_blob(blob, compressed=False)
                                if not isinstance(entry_obj, dict) or entry_obj.get("sha256") != n_sha:
                                    raise IndexInvalid("cached note sha256 disagrees with signed graph")
                    h.update(b"".join(chunks))
                h.update(b"}")
                if h.hexdigest() != expected_graph_sha:
                    raise IndexInvalid("cached bundle_graph digest does not match manifest graph.json")
                if bg_count != int(meta["n_bundle_graph"]):
                    raise IndexInvalid("bundle_graph count mismatch")
                if is_signed_v2 and matched_notes != n_notes:
                    raise IndexInvalid("cached notes table contains unsigned entries")

            # Read full `gone` table inside DiskIndex.open() so any damaged page converts to IndexInvalid
            gone_rows = con.execute("SELECT key, path, mtime_ns, ctime_ns, size, ino FROM gone").fetchall()
            initial_gone = {
                k: (path, None if mt is None else (mt, ct, sz, ino))
                for k, path, mt, ct, sz, ino in gone_rows
            }

            obj = cls(
                sqlite_path,
                bin_path,
                con,
                mm,
                header,
                meta,
                bundle.sources,
                temp_dir=temp_dir,
                sql_id=(sql_info.st_dev, sql_info.st_ino),
                bin_id=(bin_info.st_dev, bin_info.st_ino),
            )
            obj._initial_gone = initial_gone
            return obj
        except (sqlite3.Error, struct.error, ValueError, KeyError, OSError) as error:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
            if mm is not None:
                try:
                    mm.close()
                except Exception:
                    pass
            if sql_fd >= 0:
                os.close(sql_fd)
            if bin_fd >= 0:
                os.close(bin_fd)
            if isinstance(error, (Refused, IndexInvalid)):
                raise
            raise IndexInvalid(f"corrupt disk index: {error}") from error

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self.lines_cache.clear()
            self._note_lru.clear()
            self._term_lru.clear()
            self._key_id_lru.clear()
            self._id_key_lru.clear()
            self._sig_cache = None
            self._key_paths_cache = None
            for mv in (
                self.norm,
                self.note_norm,
                self._spans,
                self.date_ords,
                self._doc_meta,
                self._headings,
                self._postings,
                self._mv,
            ):
                try:
                    mv.release()
                except Exception:
                    pass
            try:
                self._mm.close()
            except Exception:
                pass
            try:
                self._con.close()
            except Exception:
                pass
            if self._temp_dir is not None:
                import shutil

                shutil.rmtree(self._temp_dir, ignore_errors=True)
                self._temp_dir = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def invalidate_lines(self, key):
        self.lines_cache.invalidate(key)

    def trim_mmap(self):
        """Release mmapped index PTEs from process VmRSS while keeping hot pages in the OS page cache."""
        if self._closed or self._total_bytes < 16 * 1024 * 1024:
            return
        if not (hasattr(self._mm, "madvise") and hasattr(mmap, "MADV_DONTNEED")):
            return
        try:
            self._mm.madvise(mmap.MADV_DONTNEED, 0, self._total_bytes)
        except OSError:
            pass

    @staticmethod
    def _validate_term_row(row):
        if row is None:
            return None
        df, sec_off, note_df, note_off, ceil_cnt, ceil_off, ceil_max = row
        if (
            type(df) is not int
            or type(sec_off) is not int
            or type(note_df) is not int
            or type(note_off) is not int
            or type(ceil_cnt) is not int
            or type(ceil_off) is not int
            or isinstance(ceil_max, bool)
            or not isinstance(ceil_max, (int, float))
            or not math.isfinite(ceil_max)
        ):
            raise IndexInvalid("corrupt term row field types in terms table")
        return row

    def _uint32_pair(self, off, count):
        if type(off) is not int or type(count) is not int:
            raise IndexInvalid("non-integer posting offset or count")
        if count < 0 or off < 0:
            raise IndexInvalid("negative posting offset or count")
        if count == 0:
            empty = memoryview(array("I"))
            return empty, empty
        nbytes = 4 * count
        if off + 2 * nbytes > self._postings_len:
            raise IndexInvalid("posting slice out of bounds")
        a = self._postings[off : off + nbytes].cast("I")
        b = self._postings[off + nbytes : off + 2 * nbytes].cast("I")
        return a, b

    def _uint32_float64_pair(self, off, count):
        """Return (note_ids: memoryview['I'], shares: memoryview['d']) stored as [float64[count], uint32[count]]."""
        if type(off) is not int or type(count) is not int:
            raise IndexInvalid("non-integer ceiling offset or count")
        if count < 0 or off < 0:
            raise IndexInvalid("negative ceiling offset or count")
        if count == 0:
            return memoryview(array("I")), memoryview(array("d"))
        dbytes = 8 * count
        if (off & 7) != 0 or off + dbytes + 4 * count > self._postings_len:
            raise IndexInvalid("ceiling slice out of bounds")
        shares = self._postings[off : off + dbytes].cast("d")
        ids = self._postings[off + dbytes : off + dbytes + 4 * count].cast("I")
        return ids, shares

    def term_row(self, term):
        with self._lock:
            if term in self._term_lru:
                val = self._term_lru[term]
                self._term_lru.move_to_end(term)
                return val
            row = self._validate_term_row(
                self._con.execute(
                    "SELECT df, sec_off, note_df, note_off, ceil_cnt, ceil_off, ceil_max "
                    "FROM terms WHERE term = ?",
                    (term,),
                ).fetchone()
            )
            self._term_lru[term] = row
            if len(self._term_lru) > 512:
                self._term_lru.popitem(last=False)
            return row

    def batch_term_rows(self, term_list):
        if not term_list:
            return {}
        out = {}
        missing = []
        with self._lock:
            for t in term_list:
                if t in self._term_lru:
                    val = self._term_lru[t]
                    self._term_lru.move_to_end(t)
                    if val is not None:
                        out[t] = val
                else:
                    missing.append(t)
            found = {}
            for start in range(0, len(missing), 900):
                chunk = missing[start : start + 900]
                placeholders = ",".join("?" * len(chunk))
                rows = self._con.execute(
                    f"SELECT term, df, sec_off, note_df, note_off, ceil_cnt, ceil_off, ceil_max "
                    f"FROM terms WHERE term IN ({placeholders})",
                    chunk,
                ).fetchall()
                found.update((r[0], self._validate_term_row(r[1:])) for r in rows)
            for t in missing:
                val = found.get(t)
                self._term_lru[t] = val
                if val is not None:
                    out[t] = val
            while len(self._term_lru) > 512:
                self._term_lru.popitem(last=False)
        return out

    def ceiling_blocks(self, term):
        row = self.term_row(term)
        if row is None or row[4] == 0:
            return None
        ceil_cnt, ceil_off, ceil_max = row[4], row[5], row[6]
        n_ids, shares = self._uint32_float64_pair(ceil_off, ceil_cnt)
        return n_ids, shares, ceil_max

    def term_df(self, term):
        row = self.term_row(term)
        return row[0] if row is not None else 0

    def term_note_df(self, term):
        row = self.term_row(term)
        return row[2] if row is not None else 0

    def note_keys(self, term):
        """Yield the keys of the indexed notes that hold `term`, which may include notes since removed from disk."""
        row = self.term_row(term)
        numbers = [int(n) for n in self._uint32_pair(row[3], row[2])[0]] if row is not None and row[2] else []
        for at in range(0, len(numbers), 500):
            part = numbers[at:at + 500]
            with self._lock:
                rows = self._con.execute(
                    f"SELECT key FROM notes WHERE note_id IN ({','.join('?' * len(part))})", part).fetchall()
            yield from (key for (key,) in rows)

    def iter_terms(self):
        with self._lock:
            rows = self._con.execute("SELECT term FROM terms WHERE df > 0").fetchall()
        for (t,) in rows:
            yield t

    def iter_note_terms(self):
        with self._lock:
            rows = self._con.execute("SELECT term FROM terms WHERE note_df > 0").fetchall()
        for (t,) in rows:
            yield t

    def fuzzy_candidates(self, oov_term):
        """Return Counter({vocab_term: shared_trigram_count}) matching first_char & len within 1."""
        length = len(oov_term)
        if length < 6 or not oov_term.isalpha():
            return Counter()
        first_char = oov_term[0]
        q_trigrams = [oov_term[i : i + 3] for i in range(length - 2)]
        uniq = list(dict.fromkeys(q_trigrams))
        tri_mult = Counter(q_trigrams)
        placeholders = ",".join("?" * len(uniq))
        with self._lock:
            rows = self._con.execute(
                f"SELECT trigram, terms_blob FROM trigrams "
                f"WHERE first_char = ? AND term_len BETWEEN ? AND ? AND trigram IN ({placeholders})",
                (first_char, length - 1, length + 1, *uniq),
            ).fetchall()
        cand_hits = Counter()
        for tri, blob in rows:
            mult = tri_mult[tri]
            raw = _decode_utf8(_decompress_blob(blob))
            if not raw:
                continue
            for vocab in raw.split("\n"):
                cand_hits[vocab] += mult
        return cand_hits

    def _decode_heading(self, h_off, h_len):
        if not h_len:
            return ""
        if h_off + h_len > len(self._headings):
            raise IndexInvalid("heading slice out of bounds")
        return _decode_utf8(bytes(self._headings[h_off : h_off + h_len]))

    def get_doc(self, doc_idx):
        if not (0 <= doc_idx < self.n_docs):
            raise IndexInvalid(f"corrupt doc_idx: {doc_idx}")
        base = doc_idx * DOC_META_STRIDE
        note_id = self._doc_meta[base]
        begin = self._doc_meta[base + 1]
        end = self._doc_meta[base + 2]
        size = self._doc_meta[base + 3]
        h_off = self._doc_meta[base + 4]
        h_len = self._doc_meta[base + 5]
        key, line_count = self._note_key_and_lines(note_id)
        if begin >= end or end > line_count:
            raise IndexInvalid(f"corrupt section bounds for doc_idx {doc_idx}")
        heading = self._decode_heading(h_off, h_len)
        return key, (begin, heading, end), size

    def get_doc_section(self, doc_idx):
        if not (0 <= doc_idx < self.n_docs):
            raise IndexInvalid(f"corrupt doc_idx: {doc_idx}")
        base = doc_idx * DOC_META_STRIDE
        note_id = self._doc_meta[base]
        begin = self._doc_meta[base + 1]
        end = self._doc_meta[base + 2]
        h_off = self._doc_meta[base + 4]
        h_len = self._doc_meta[base + 5]
        _, line_count = self._note_key_and_lines(note_id)
        if begin >= end or end > line_count:
            raise IndexInvalid(f"corrupt section metadata for doc_idx {doc_idx}")
        heading = self._decode_heading(h_off, h_len)
        return (begin, heading, end)

    def get_span_by_id(self, note_id):
        if not (0 <= note_id < self.n_notes):
            raise IndexInvalid(f"corrupt note_id: {note_id}")
        start = self._spans[note_id]
        stop = self._spans[note_id + 1]
        if start > stop or stop > self.n_docs:
            raise IndexInvalid(f"corrupt span bounds for note_id {note_id}")
        return range(start, stop)

    def _sections_for_note_id(self, note_id, line_count=None):
        if not (0 <= note_id < self.n_notes):
            raise IndexInvalid(f"corrupt note_id: {note_id}")
        start = self._spans[note_id]
        stop = self._spans[note_id + 1]
        if start > stop or stop > self.n_docs:
            raise IndexInvalid(f"corrupt span bounds for note_id {note_id}")
        out = []
        for doc_idx in range(start, stop):
            base = doc_idx * DOC_META_STRIDE
            begin = self._doc_meta[base + 1]
            end = self._doc_meta[base + 2]
            if begin >= end or (line_count is not None and end > line_count):
                raise IndexInvalid(f"corrupt section line bounds for doc_idx {doc_idx}")
            h_off = self._doc_meta[base + 4]
            h_len = self._doc_meta[base + 5]
            heading = self._decode_heading(h_off, h_len)
            out.append((begin, heading, end))
        return out

    def _note_key_and_lines(self, note_id):
        if not (0 <= note_id < self.n_notes):
            raise IndexInvalid(f"corrupt note_id: {note_id}")
        with self._lock:
            pair = self._id_key_lru.get(note_id)
            if pair is not None:
                self._id_key_lru.move_to_end(note_id)
                return pair
            row = self._con.execute(
                "SELECT key, line_count FROM notes WHERE note_id = ?", (note_id,)
            ).fetchone()
            if row is None:
                raise IndexInvalid(f"missing note_id in notes table: {note_id}")
            k, lc = row
            if not isinstance(k, str) or type(lc) is not int or lc < 0:
                raise IndexInvalid(f"corrupt key or line_count for note_id: {note_id}")
            pair = (k, lc)
            self._id_key_lru[note_id] = pair
            if len(self._id_key_lru) > 1024:
                self._id_key_lru.popitem(last=False)
            return pair

    def get_key(self, note_id):
        return self._note_key_and_lines(note_id)[0]

    def path_tiers(self):
        """{note_id: path_tier(rel)} for each note whose path is not neutral; read once per index."""
        if self._path_tiers is None:
            markers = (*CURATED_PATHS, *NOISE_PATHS)
            with self._lock:
                rows = self._con.execute("SELECT note_id, rel FROM notes WHERE "
                                         + " OR ".join(["rel LIKE ?"] * len(markers)),
                                         [f"%{marker}%" for marker in markers]).fetchall()
            self._path_tiers = {nid: tier for nid, rel in rows if (tier := path_tier(rel)) != 1.0}
        return self._path_tiers

    def prioritize_keys(self, keys, query_terms, overrides=None, *, max_lookup=256, check_two_hop=False):
        """Order `keys` so notes matching `query_terms` in mmap note_postings (or in `overrides`) come first.

        When `check_two_hop=True` and `len(keys) > 24` (hub root with many intermediary links), also boosts
        intermediaries whose outgoing links match `query_terms` so a 2-hop answer is never starved by the
        first-hop visit budget. Uses only SQLite/mmap (zero disk reads, zero corpus.has() calls).
        """
        if not keys or not query_terms:
            return keys
        term_list = [t for t in query_terms if t]
        if not term_list:
            return keys
        t_rows = self.batch_term_rows(term_list)
        posting_views = []
        for t in term_list:
            row = t_rows.get(t)
            if row is not None and row[2] > 0:
                nids, _ = self._uint32_pair(row[3], row[2])
                posting_views.append(nids)
        if not posting_views and not overrides:
            return keys

        def _nid_hits(nid):
            hits = 0
            for nids in posting_views:
                idx = bisect_left(nids, nid)
                if idx < len(nids) and nids[idx] == nid:
                    hits += 1
            return hits

        ov = overrides or ()
        scores = {}
        if len(keys) <= max_lookup:
            key_to_id = {}
            intermediary_links = {}
            want_two_hop = check_two_hop and len(keys) > 24 and len(keys) <= 256 and bool(posting_views)
            with self._lock:
                for start in range(0, len(keys), 900):
                    chunk = keys[start : start + 900]
                    ph = ",".join("?" * len(chunk))
                    if want_two_hop:
                        for k, nid, mblob in self._con.execute(
                            f"SELECT key, note_id, meta_blob FROM notes WHERE key IN ({ph})", chunk
                        ).fetchall():
                            key_to_id[k] = nid
                            meta = _decode_json_blob(mblob, compressed=True)
                            if isinstance(meta, list) and len(meta) == 8 and meta[2]:
                                intermediary_links[k] = meta[2]
                    else:
                        for k, nid in self._con.execute(
                            f"SELECT key, note_id FROM notes WHERE key IN ({ph})", chunk
                        ).fetchall():
                            key_to_id[k] = nid
            for k in keys:
                if k in ov:
                    scores[k] = (len(posting_views) + 1) * 100
                    continue
                nid = key_to_id.get(k)
                if nid is None:
                    continue
                hits = _nid_hits(nid)
                if hits:
                    scores[k] = hits * 100
            if want_two_hop and intermediary_links:
                # Resolve 2nd-hop targets (capped at 1024 unique keys) and boost intermediaries linking to matches
                hop2_keys = []
                seen_h2 = set()
                for dsts in intermediary_links.values():
                    for dst in dsts:
                        if dst not in seen_h2:
                            seen_h2.add(dst)
                            hop2_keys.append(dst)
                            if len(hop2_keys) >= 1024:
                                break
                    if len(hop2_keys) >= 1024:
                        break
                hop2_ids = {}
                with self._lock:
                    for start in range(0, len(hop2_keys), 900):
                        chunk = hop2_keys[start : start + 900]
                        ph = ",".join("?" * len(chunk))
                        for dk, dnid in self._con.execute(
                            f"SELECT key, note_id FROM notes WHERE key IN ({ph})", chunk
                        ).fetchall():
                            hop2_ids[dk] = dnid
                hop2_match = {dk for dk, dnid in hop2_ids.items() if _nid_hits(dnid) > 0} | (
                    set(ov) & seen_h2
                )
                if hop2_match:
                    for k, dsts in intermediary_links.items():
                        if k not in scores and any(dst in hop2_match for dst in dsts):
                            scores[k] = 10
        else:
            # Huge hub stream (e.g. thousands of backlinks): intersect from small posting lists + overrides
            key_set = set(keys)
            for k in ov:
                if k in key_set:
                    scores[k] = (len(posting_views) + 1) * 100
            nid_hits = Counter()
            budget = 4096
            for nids in sorted(posting_views, key=len):
                if len(nids) > budget:
                    continue
                budget -= len(nids)
                for nid in nids:
                    nid_hits[nid] += 1
            if nid_hits:
                with self._lock:
                    id_to_key = self._batch_keys_locked(list(nid_hits.keys()))
                for nid, cnt in nid_hits.items():
                    k = id_to_key[nid]
                    if k in key_set and k not in scores:
                        scores[k] = cnt * 100

        if not scores:
            return keys
        return [
            k
            for _, _, k in sorted(
                ((scores.get(k, 0), -idx, k) for idx, k in enumerate(keys)),
                reverse=True,
            )
        ]

    def _key_meta(self, key):
        with self._lock:
            if key in self._key_id_lru:
                val = self._key_id_lru[key]
                self._key_id_lru.move_to_end(key)
                return val
            row = self._con.execute("SELECT note_id, sha256 FROM notes WHERE key = ?", (key,)).fetchone()
            self._key_id_lru[key] = row
            if len(self._key_id_lru) > 1024:
                self._key_id_lru.popitem(last=False)
            return row

    def get_note_id(self, key):
        row = self._key_meta(key)
        return row[0] if row is not None else None

    def get_sha256(self, key):
        row = self._key_meta(key)
        return row[1] if row is not None else None

    def has_note(self, key):
        return self._key_meta(key) is not None

    def get_note_date(self, note_id):
        with self._lock:
            row = self._con.execute("SELECT date FROM notes WHERE note_id = ?", (note_id,)).fetchone()
        return row[0] if row else ""

    def _resolve_target_exact(self, src_label, src_rel, src_key, target, *, removed=frozenset()):
        """Mirror Corpus._link() resolution over live SQLite notes to validate a supersession edge."""
        kind, value = target
        if kind == "path":
            norm = posixpath.normpath(posixpath.join(posixpath.dirname(src_rel), value.partition("#")[0]))
            cand = f"{src_label}/{norm}"
            return cand if cand not in removed and self.has_note(cand) else None
        name = value.lower().removesuffix(".md")
        local, everywhere = set(), set()
        with self._lock:
            rows = self._con.execute("SELECT key, source_idx, rel, title, meta_blob FROM notes").fetchall()
        for k, s_idx, r, title, mblob in rows:
            if k in removed:
                continue
            if type(s_idx) is not int or not (0 <= s_idx < len(self.sources)):
                raise IndexInvalid(f"corrupt source_idx in notes table: {s_idx!r}")
            label = self.sources[s_idx].label
            path = posixpath.splitext(r)[0]
            base = posixpath.basename(path)
            names = {path.lower(), base.lower(), _NOTION_ID.sub("", base).lower(), (title or "").lower()}
            m = _decode_json_blob(mblob, compressed=True)
            if not isinstance(m, list) or len(m) != 8 or not isinstance(m[1], list) or not all(isinstance(a, str) for a in m[1]):
                raise IndexInvalid("corrupt note metadata tuple")
            names.update(a.lower() for a in m[1])
            if name in names:
                everywhere.add(k)
                if label == src_label:
                    local.add(k)
        found = local if local else (everywhere if len(everywhere) == 1 else set())
        here = posixpath.dirname(src_key)
        return min(found, key=lambda k: (posixpath.dirname(k) != here, k.count("/"), k), default=None)

    @staticmethod
    def _validate_meta_tuple(parsed_meta):
        if not isinstance(parsed_meta, list) or len(parsed_meta) != 8:
            raise IndexInvalid("corrupt note metadata tuple")
        for idx in range(5):
            field = parsed_meta[idx]
            if not isinstance(field, list) or not all(isinstance(item, str) for item in field):
                raise IndexInvalid(f"corrupt note metadata list field {idx}")
        for idx in range(5, 8):
            field = parsed_meta[idx]
            if not isinstance(field, list) or not all(
                isinstance(pair, (list, tuple)) and len(pair) == 2
                and isinstance(pair[0], str) and isinstance(pair[1], str)
                for pair in field
            ):
                raise IndexInvalid(f"corrupt note metadata rel field {idx}")
        return parsed_meta

    def _verify_signed_raw_rels(self, source, rel, expected_sha, *, expected_raw_newer=None, expected_raw_older=None):
        """Verify cached raw_newer/raw_older declarations using the real note parser (frontmatter + body)."""
        try:
            data, sig = read_bytes(source.root, rel)
        except (OSError, Refused):
            raise StaleNoteRead(f"{source.label}/{rel}") from None
        if hashlib.sha256(data).hexdigest() != expected_sha:
            raise StaleNoteRead(f"{source.label}/{rel}")
        parsed = parse_note(source, rel, data, sig)
        if expected_raw_newer is not None:
            if [tuple(t) for t in expected_raw_newer] != parsed.raw_newer:
                raise IndexInvalid(f"cached raw_newer disagrees with signed file for {source.label}/{rel}")
        if expected_raw_older is not None:
            if [tuple(t) for t in expected_raw_older] != parsed.raw_older:
                raise IndexInvalid(f"cached raw_older disagrees with signed file for {source.label}/{rel}")
        return parsed

    def _signed_note_loc(self, key):
        """Return (source, rel, sha256, raw_newer, raw_older) for a note in the SQLite table."""
        with self._lock:
            row = self._con.execute(
                "SELECT source_idx, rel, sha256, meta_blob FROM notes WHERE key = ?",
                (key,),
            ).fetchone()
        if row is None:
            raise IndexInvalid(f"missing note referenced by supersession edge: {key}")
        s_idx, rel, sha, mblob = row
        if type(s_idx) is not int or not (0 <= s_idx < len(self.sources)):
            raise IndexInvalid(f"corrupt source_idx in notes table: {s_idx}")
        meta = self._validate_meta_tuple(_decode_json_blob(mblob, compressed=True))
        return self.sources[s_idx], rel, sha, meta[6], meta[7]

    def get_note(
        self,
        key,
        *,
        removed=frozenset(),
        extra_superseded=None,
        drop_superseded=None,
        links_override=None,
        extra_backlinks=None,
        drop_backlinks=None,
    ):
        with self._lock:
            base = self._note_lru.get(key)
            if base is not None:
                self._note_lru.move_to_end(key)
            else:
                row = self._con.execute(
                    "SELECT note_id, source_idx, rel, sha256, mtime_ns, ctime_ns, size, ino, "
                    "title, body_start, line_count, status, date, dangling, meta_blob "
                    "FROM notes WHERE key = ?",
                    (key,),
                ).fetchone()
                if row is None:
                    raise KeyError(key)
                (
                    note_id,
                    source_idx,
                    rel,
                    sha256,
                    mtime_ns,
                    ctime_ns,
                    size,
                    ino,
                    title,
                    body_start,
                    line_count,
                    status,
                    date,
                    dangling,
                    meta_blob,
                ) = row
                if type(source_idx) is not int or not (0 <= source_idx < len(self.sources)):
                    raise IndexInvalid(f"corrupt source_idx in notes table: {source_idx}")
                if type(note_id) is not int or not (0 <= note_id < self.n_notes):
                    raise IndexInvalid(f"corrupt note_id in notes table: {note_id}")
                if type(line_count) is not int or line_count < 0:
                    raise IndexInvalid(f"corrupt line_count in notes table: {line_count}")
                if type(body_start) is not int or body_start < 0 or type(dangling) is not int or dangling < 0:
                    raise IndexInvalid(f"corrupt note integer field for {key}")
                parsed_meta = self._validate_meta_tuple(_decode_json_blob(meta_blob, compressed=True))
                tags, aliases, links, backlinks, superseded_by, raw_links, raw_newer, raw_older = parsed_meta
                skip_lru_cache = False
                if self.bundle_version == 2:
                    pinned = self.get_bundle_graph_entry(key)
                    if not isinstance(pinned, dict):
                        raise IndexInvalid(f"missing signed bundle_graph entry for {key}")
                    if pinned.get("sha256") != sha256:
                        raise IndexInvalid(f"cached note sha256 disagrees with signed graph for {key}")
                    if pinned.get("status", "") != status:
                        raise IndexInvalid(f"cached note status disagrees with signed graph for {key}")
                    expected_sup = sorted(k for k in pinned.get("superseded_by", ()) if self.has_note(k))
                    if any(k not in superseded_by for k in expected_sup):
                        raise IndexInvalid(f"cached note missing signed superseded_by edge for {key}")
                    live_removed = set(removed)
                    if drop_superseded:
                        live_removed.update(drop_superseded)
                    extra_sup_edges = [k for k in superseded_by if k not in expected_sup]
                    live_extra_sup = [k for k in extra_sup_edges if k not in live_removed]
                    if len(live_extra_sup) != len(extra_sup_edges):
                        skip_lru_cache = True
                    if live_extra_sup:
                        if self.n_notes == self.n_bundle_graph:
                            raise IndexInvalid(f"cached note has extra superseded_by edge not in signed graph for {key}")
                        # Partial vault at build time: parse both signed endpoints and prove the exact resolver target
                        key_parsed = self._verify_signed_raw_rels(
                            self.sources[source_idx], rel, sha256, expected_raw_newer=raw_newer
                        )
                        for sup_k in live_extra_sup:
                            sup_pinned = self.get_bundle_graph_entry(sup_k)
                            if not isinstance(sup_pinned, dict):
                                raise IndexInvalid(f"unsigned superseded_by target {sup_k} for {key}")
                            s_src, s_rel, s_sha, _, s_raw_older = self._signed_note_loc(sup_k)
                            if s_sha != sup_pinned.get("sha256"):
                                raise IndexInvalid(f"cached sha256 mismatch for superseding note {sup_k}")
                            sup_parsed = self._verify_signed_raw_rels(
                                s_src, s_rel, s_sha, expected_raw_older=s_raw_older
                            )
                            fwd_match = any(
                                self._resolve_target_exact(
                                    self.sources[source_idx].label, rel, key, t, removed=live_removed
                                ) == sup_k
                                for t in key_parsed.raw_newer
                            )
                            rev_match = any(
                                self._resolve_target_exact(
                                    s_src.label, s_rel, sup_k, t, removed=live_removed
                                ) == key
                                for t in sup_parsed.raw_older
                            )
                            if not (fwd_match or rev_match):
                                raise IndexInvalid(
                                    f"cached extra superseded_by edge {key} -> {sup_k} not declared in signed files"
                                )
                    if self.n_notes == self.n_bundle_graph:
                        if sorted(links) != sorted(pinned.get("links", ())):
                            raise IndexInvalid(f"cached note links disagree with signed graph for {key}")
                        if sorted(backlinks) != sorted(pinned.get("backlinks", ())):
                            raise IndexInvalid(f"cached note backlinks disagree with signed graph for {key}")
                    if not expected_sup and status not in STALE and raw_newer:
                        # Prevent fake raw_newer injection in SQLite from suppressing a current signed note
                        self._verify_signed_raw_rels(
                            self.sources[source_idx], rel, sha256, expected_raw_newer=raw_newer
                        )
                sections = self._sections_for_note_id(note_id, line_count=line_count)
                base = LazyNote(
                    key=key,
                    source=self.sources[source_idx],
                    rel=rel,
                    sha256=sha256,
                    signature=(mtime_ns, ctime_ns, size, ino),
                    lines=None,
                    title=title,
                    body_start=body_start,
                    sections=sections,
                    tags=tags,
                    aliases=aliases,
                    status=status,
                    raw_links=[tuple(t) for t in raw_links],
                    raw_newer=[tuple(t) for t in raw_newer],
                    raw_older=[tuple(t) for t in raw_older],
                    links=links,
                    backlinks=backlinks,
                    superseded_by=superseded_by,
                    dangling=dangling,
                    date=date,
                    line_count=line_count,
                    line_loader=self.lines_cache.get,
                )
                if not skip_lru_cache:
                    self._note_lru[key] = base
                    if len(self._note_lru) > NOTE_LRU_SIZE:
                        self._note_lru.popitem(last=False)
        has_removed = bool(removed) and (
            any(k in removed for k in base.links)
            or any(k in removed for k in base.backlinks)
            or any(k in removed for k in base.superseded_by)
        )
        has_delta = (
            bool(extra_superseded)
            or bool(drop_superseded)
            or links_override is not None
            or bool(extra_backlinks)
            or bool(drop_backlinks)
        )
        if not has_removed and not has_delta:
            return base
        sup = [
            k
            for k in base.superseded_by
            if k not in removed and (not drop_superseded or k not in drop_superseded)
        ]
        if extra_superseded:
            sup = sorted(set(sup) | set(extra_superseded))
        links = (
            list(links_override)
            if links_override is not None
            else [k for k in base.links if k not in removed]
        )
        backlinks = [
            k
            for k in base.backlinks
            if k not in removed and (not drop_backlinks or k not in drop_backlinks)
        ]
        if extra_backlinks:
            backlinks = sorted(set(backlinks) | set(extra_backlinks))
        return LazyNote(
            key=base.key,
            source=base.source,
            rel=base.rel,
            sha256=base.sha256,
            signature=base.signature,
            lines=None,
            title=base.title,
            body_start=base.body_start,
            sections=base.sections,
            tags=base.tags,
            aliases=base.aliases,
            status=base.status,
            raw_links=base.raw_links,
            raw_newer=base.raw_newer,
            raw_older=base.raw_older,
            links=links,
            backlinks=backlinks,
            superseded_by=sup,
            dangling=base.dangling,
            date=base.date,
            line_count=base.line_count,
            line_loader=self.lines_cache.get,
        )

    def resolve_live_edges(self, live_keys, overrides, removed):
        """Resolve live supersession and wikilink edges after edits, additions, or deletions before rebuild.

        Matches Corpus._link() resolution over the live note set so deletions, renames, and
        new notes update both supersession targets and ordinary wikilinks/backlinks immediately.
        Returns (extra_superseded, drop_superseded, links_overrides, extra_backlinks, drop_backlinks).
        """
        if not overrides and not removed:
            return {}, {}, {}, {}, {}
        prev_disk = {}
        for k in overrides:
            if self.has_note(k):
                prev_disk[k] = self.get_note(k)
        name_changed = any(
            k not in prev_disk
            or overrides[k].title != prev_disk[k].title
            or overrides[k].aliases != prev_disk[k].aliases
            for k in overrides
        )
        need_resolve = (
            bool(removed)
            or name_changed
            or any(n.raw_links or n.raw_older or n.raw_newer for n in overrides.values())
            or any(d.raw_links or d.raw_older or d.raw_newer for d in prev_disk.values())
        )
        extra_superseded = defaultdict(set)
        drop_superseded = defaultdict(set)
        links_overrides = {}
        extra_backlinks = defaultdict(set)
        drop_backlinks = defaultdict(set)
        if not need_resolve:
            for k, old in prev_disk.items():
                for sup in old.superseded_by:
                    if sup in live_keys and sup not in overrides:
                        extra_superseded[k].add(sup)
                for bl in old.backlinks:
                    if bl in live_keys and bl not in overrides:
                        extra_backlinks[k].add(bl)
            return dict(extra_superseded), {}, {}, dict(extra_backlinks), {}

        local = defaultdict(set)
        everywhere = defaultdict(set)
        for k, note in overrides.items():
            path = posixpath.splitext(note.rel)[0]
            names = {path, posixpath.basename(path), _NOTION_ID.sub("", posixpath.basename(path)), note.title, *note.aliases}
            for name in names:
                low = name.lower()
                local[(note.source.label, low)].add(k)
                everywhere[low].add(k)
        disk_rels = []
        disk_base_sup = {}
        disk_link_candidates = []
        signed_pinned_sup = {}
        signed_meta_by_key = {}
        with self._lock:
            if self.bundle_version == 2:
                cur = self._con.execute(
                    "SELECT n.key, n.source_idx, n.rel, n.sha256, n.title, n.dangling, n.meta_blob, g.entry_blob "
                    "FROM notes n LEFT JOIN bundle_graph g ON g.key = n.key"
                )
            else:
                cur = self._con.execute(
                    "SELECT key, source_idx, rel, sha256, title, dangling, meta_blob, NULL FROM notes"
                )
            while True:
                batch = cur.fetchmany(2048)
                if not batch:
                    break
                for k, s_idx, rel, sha, title, dangling, meta_blob, g_blob in batch:
                    if k in removed or k in overrides:
                        continue
                    if type(s_idx) is not int or not (0 <= s_idx < len(self.sources)):
                        raise IndexInvalid(f"corrupt source_idx in notes table: {s_idx}")
                    parsed_meta = self._validate_meta_tuple(_decode_json_blob(meta_blob, compressed=True))
                    aliases = parsed_meta[1]
                    base_links = parsed_meta[2]
                    base_sup = parsed_meta[4]
                    d_raw_links = parsed_meta[5]
                    d_raw_newer = parsed_meta[6]
                    d_raw_older = parsed_meta[7]
                    src_label = self.sources[s_idx].label
                    path = posixpath.splitext(rel)[0]
                    names = {path, posixpath.basename(path), _NOTION_ID.sub("", posixpath.basename(path)), title, *aliases}
                    for name in names:
                        low = name.lower()
                        local[(src_label, low)].add(k)
                        everywhere[low].add(k)
                    if self.bundle_version == 2:
                        if g_blob is None:
                            raise IndexInvalid(f"missing signed bundle_graph entry for {k}")
                        pinned_obj = _decode_json_blob(g_blob, compressed=False)
                        if not isinstance(pinned_obj, dict) or pinned_obj.get("sha256") != sha:
                            raise IndexInvalid(f"signed bundle_graph mismatch for {k}")
                        p_sup = set(pinned_obj.get("superseded_by", ()))
                        signed_pinned_sup[k] = p_sup
                        signed_meta_by_key[k] = (self.sources[s_idx], rel, sha, d_raw_newer, d_raw_older)
                        if self.n_notes == self.n_bundle_graph:
                            if any(s not in p_sup for s in base_sup):
                                raise IndexInvalid(f"cached base superseded_by has extra edge for {k}")
                        for s in p_sup:
                            if s in live_keys and s not in base_sup:
                                extra_superseded[k].add(s)
                    if base_sup:
                        disk_base_sup[k] = base_sup
                    if d_raw_older or d_raw_newer:
                        disk_rels.append((k, src_label, rel, d_raw_older, d_raw_newer))
                    if d_raw_links and (name_changed or dangling > 0 or any(t in removed for t in base_links)):
                        disk_link_candidates.append((k, src_label, rel, base_links, d_raw_links))

        def resolve(src_label, rel, key, target):
            kind, value = target
            if kind == "path":
                value = posixpath.normpath(posixpath.join(posixpath.dirname(rel), value.partition("#")[0]))
                dst = f"{src_label}/{value}"
                return dst if dst in live_keys else None
            name = value.lower().removesuffix(".md")
            found = local[(src_label, name)]
            if not found and len(everywhere[name]) == 1:
                found = everywhere[name]
            here = posixpath.dirname(key)
            return min(found, key=lambda cand: (posixpath.dirname(cand) != here, cand.count("/"), cand), default=None)

        live_older = {}
        live_newer = {}
        verified_signed_keys = set()
        for dk, d_src, d_rel, d_raw_older, d_raw_newer in disk_rels:
            older_set = {dst for dst in (resolve(d_src, d_rel, dk, t) for t in d_raw_older) if dst and dst != dk}
            newer_set = {dst for dst in (resolve(d_src, d_rel, dk, t) for t in d_raw_newer) if dst and dst != dk}
            if self.bundle_version == 2:
                # Never trust unauthenticated SQLite raw_older/raw_newer to inject edges absent from signed graph
                extra_older = [dst for dst in older_set if dk not in signed_pinned_sup.get(dst, ())]
                extra_newer = [dst for dst in newer_set if dst not in signed_pinned_sup.get(dk, ())]
                if (extra_older or extra_newer) and dk not in verified_signed_keys:
                    s_src, s_rel, s_sha, s_rn, s_ro = signed_meta_by_key[dk]
                    self._verify_signed_raw_rels(
                        s_src, s_rel, s_sha, expected_raw_newer=s_rn, expected_raw_older=s_ro
                    )
                    verified_signed_keys.add(dk)
            if older_set:
                live_older[dk] = older_set
            if newer_set:
                live_newer[dk] = newer_set
            for dst in older_set:
                extra_superseded[dst].add(dk)
            for dst in newer_set:
                extra_superseded[dk].add(dst)

        for dk, d_src, d_rel, base_links, d_raw_links in disk_link_candidates:
            new_links = sorted({dst for dst in (resolve(d_src, d_rel, dk, t) for t in d_raw_links) if dst and dst != dk})
            old_live_links = sorted(k for k in base_links if k not in removed)
            if new_links != old_live_links:
                links_overrides[dk] = new_links
                old_set = set(old_live_links)
                new_set = set(new_links)
                for dst in new_set - old_set:
                    extra_backlinks[dst].add(dk)
                for dst in old_set - new_set:
                    drop_backlinks[dst].add(dk)

        ov_older = {}
        for k, note in overrides.items():
            new_older = {dst for dst in (resolve(note.source.label, note.rel, k, t) for t in note.raw_older) if dst and dst != k}
            new_newer = {dst for dst in (resolve(note.source.label, note.rel, k, t) for t in note.raw_newer) if dst and dst != k}
            ov_older[k] = new_older
            for dst in new_older:
                extra_superseded[dst].add(k)
            for dst in new_newer:
                extra_superseded[k].add(dst)
            if self.bundle_version == 2:
                ov_pinned = self.get_bundle_graph_entry(k)
                if isinstance(ov_pinned, dict):
                    for s in ov_pinned.get("superseded_by", ()):
                        if s in live_keys:
                            extra_superseded[k].add(s)
            new_links = sorted({dst for dst in (resolve(note.source.label, note.rel, k, t) for t in note.raw_links) if dst and dst != k})
            links_overrides[k] = new_links
            old = prev_disk.get(k)
            old_links = set(old.links) if old is not None else set()
            new_set = set(new_links)
            for dst in new_set:
                if dst in overrides or dst not in old_links:
                    extra_backlinks[dst].add(k)
            for dst in old_links - new_set:
                if dst not in removed:
                    drop_backlinks[dst].add(k)
            if old is not None:
                for bl in old.backlinks:
                    if bl in live_keys and bl not in overrides and bl not in drop_backlinks.get(k, ()):
                        extra_backlinks[k].add(bl)

        # Drop any base superseded_by edge on unchanged disk notes that is no longer backed by live declarations.
        # For signed v2 bundles, authenticated bundle_graph edges between two live notes are immutable and
        # must NEVER be discarded due to unauthenticated SQLite declarations.
        for k, base_sup in disk_base_sup.items():
            k_newer = live_newer.get(k, ())
            k_pinned_sup = signed_pinned_sup.get(k, ()) if self.bundle_version == 2 else ()
            for sup in base_sup:
                if sup in removed:
                    continue
                if self.bundle_version == 2 and sup in k_pinned_sup:
                    continue
                if sup in overrides:
                    if k not in ov_older.get(sup, ()) and sup not in k_newer:
                        drop_superseded[k].add(sup)
                else:
                    if k not in live_older.get(sup, ()) and sup not in k_newer:
                        drop_superseded[k].add(sup)

        return (
            dict(extra_superseded),
            dict(drop_superseded),
            links_overrides,
            dict(extra_backlinks),
            dict(drop_backlinks),
        )

    def iter_keys(self):
        with self._lock:
            cur = self._con.execute("SELECT key FROM notes ORDER BY note_id")
            while True:
                batch = cur.fetchmany(2048)
                if not batch:
                    break
                for (k,) in batch:
                    yield k

    _CACHE_NOTE_LIMIT = 25_000

    def _ensure_note_caches(self):
        if self._sig_cache is not None and self._key_paths_cache is not None:
            return True
        if self.n_notes > self._CACHE_NOTE_LIMIT:
            return False
        sigs = {}
        paths = {}
        with self._lock:
            if self._sig_cache is not None and self._key_paths_cache is not None:
                return True
            roots = [s.root for s in self.sources]
            n_sources = len(roots)
            cur = self._con.execute("SELECT key, source_idx, rel, mtime_ns, ctime_ns, size, ino, sha256 FROM notes")
            while True:
                batch = cur.fetchmany(2048)
                if not batch:
                    break
                for key, s_idx, rel, mt, ct, sz, ino, sha in batch:
                    if type(s_idx) is not int or not (0 <= s_idx < n_sources):
                        raise IndexInvalid(f"corrupt source_idx in notes table: {s_idx!r}")
                    sigs[key] = ((mt, ct, sz, ino), sha)
                    paths[key] = os.path.join(roots[s_idx], rel)
            self._sig_cache = MappingProxyType(sigs)
            self._key_paths_cache = paths
        return True

    def cached_signatures(self):
        """Return the full read-only {key: (signature_tuple, sha256)} cache when small enough, else None."""
        return self._sig_cache if self._ensure_note_caches() else None

    def batch_signatures(self, keys):
        """Return {key: (signature_tuple, sha256)} for a batch of keys."""
        if not keys:
            return {}
        if self._ensure_note_caches():
            cache = self._sig_cache
            return {k: cache[k] for k in keys if k in cache}
        out = {}
        with self._lock:
            for start in range(0, len(keys), 900):
                chunk = keys[start : start + 900]
                placeholders = ",".join("?" * len(chunk))
                rows = self._con.execute(
                    f"SELECT key, mtime_ns, ctime_ns, size, ino, sha256 FROM notes WHERE key IN ({placeholders})",
                    chunk,
                ).fetchall()
                for key, mt, ct, sz, ino, sha in rows:
                    out[key] = ((mt, ct, sz, ino), sha)
        return out

    def missing_keys(self, seen_keys):
        """Return {key: full_path} for notes in DiskIndex absent from seen_keys."""
        if self._ensure_note_caches():
            paths = self._key_paths_cache
            if len(seen_keys) >= len(paths) and paths.keys() <= seen_keys:
                return {}
            return {k: p for k, p in paths.items() if k not in seen_keys}
        missing = {}
        with self._lock:
            cur = self._con.execute("SELECT key, source_idx, rel FROM notes")
            while True:
                batch = cur.fetchmany(2048)
                if not batch:
                    break
                for key, s_idx, rel in batch:
                    if type(s_idx) is not int or not (0 <= s_idx < len(self.sources)):
                        raise IndexInvalid(f"corrupt source_idx in notes table: {s_idx!r}")
                    if key not in seen_keys:
                        missing[key] = os.path.join(self.sources[s_idx].root, rel)
        return missing

    def load_gone(self):
        if self._initial_gone is not None:
            return dict(self._initial_gone)
        with self._lock:
            rows = self._con.execute("SELECT key, path, mtime_ns, ctime_ns, size, ino FROM gone").fetchall()
        out = {}
        for key, path, mt, ct, sz, ino in rows:
            sig = None if mt is None else (mt, ct, sz, ino)
            out[key] = (path, sig)
        return out

    def has_bundle_graph_key(self, key):
        with self._lock:
            return self._con.execute("SELECT 1 FROM bundle_graph WHERE key = ?", (key,)).fetchone() is not None

    def get_bundle_graph_entry(self, key):
        with self._lock:
            row = self._con.execute("SELECT entry_blob FROM bundle_graph WHERE key = ?", (key,)).fetchone()
        if row is None:
            return None
        return _decode_json_blob(row[0], compressed=False)

    def iter_bundle_graph_keys(self):
        with self._lock:
            cur = self._con.execute("SELECT key FROM bundle_graph")
            while True:
                batch = cur.fetchmany(2048)
                if not batch:
                    break
                for (k,) in batch:
                    yield k

    @staticmethod
    def _unpack_uint32_blob(blob, max_bytes=None):
        if not isinstance(blob, (bytes, bytearray, memoryview)) or len(blob) % 4 != 0:
            raise IndexInvalid("corrupt LinkGraph uint32 blob length")
        data = blob[:max_bytes] if max_bytes is not None else blob
        arr = array("I")
        arr.frombytes(data)
        return arr

    def lg_lookup_phrases(self, phrases, *, max_per_phrase=None):
        """Return ({phrase: list[key]}, {phrase: list[key]}) for (names, members).

        When `max_per_phrase` is set (e.g. `len(removed) + 2` for unique-anchor resolution),
        at most `max_per_phrase` note IDs are unpacked and looked up per phrase, avoiding
        O(N) key fetches on vault-wide tags."""
        if not phrases:
            return {}, {}
        uniq = list(dict.fromkeys(phrases))
        names_raw, members_raw = {}, {}
        all_ids = set()
        max_bytes = 4 * max_per_phrase if max_per_phrase is not None else None
        with self._lock:
            for start in range(0, len(uniq), 900):
                chunk = uniq[start : start + 900]
                ph = ",".join("?" * len(chunk))
                for phrase, blob in self._con.execute(
                    f"SELECT phrase, note_ids FROM lg_names WHERE phrase IN ({ph})", chunk
                ).fetchall():
                    arr = self._unpack_uint32_blob(blob, max_bytes)
                    names_raw[phrase] = arr
                    all_ids.update(arr)
                for phrase, blob in self._con.execute(
                    f"SELECT phrase, note_ids FROM lg_members WHERE phrase IN ({ph})", chunk
                ).fetchall():
                    arr = self._unpack_uint32_blob(blob, max_bytes)
                    members_raw[phrase] = arr
                    all_ids.update(arr)
            id_to_key = self._batch_keys_locked(all_ids)
        names = {p: [id_to_key[nid] for nid in arr] for p, arr in names_raw.items()}
        members = {p: [id_to_key[nid] for nid in arr] for p, arr in members_raw.items()}
        return names, members

    def lg_shared_neighbors(self, key, *, max_group=64, live_count=None):
        """Return set of note keys sharing a specific LinkGraph label with `key`.

        Skips vault-wide broadcast labels shared by more than `max_group` notes on large corpora."""
        nid = self.get_note_id(key)
        if nid is None:
            return set()
        note_count = self.n_notes if live_count is None else live_count
        cap_bytes = 4 * max_group if note_count > 128 and max_group is not None else None
        with self._lock:
            row = self._con.execute("SELECT phrases_blob FROM lg_labels WHERE note_id = ?", (nid,)).fetchone()
            if row is None or not row[0]:
                return set()
            phrases = _decode_utf8(_decompress_blob(row[0])).split("\n")
            phrases = [p for p in phrases if p]
            if not phrases:
                return set()
            neighbor_ids = set()
            for start in range(0, len(phrases), 900):
                chunk = phrases[start : start + 900]
                ph = ",".join("?" * len(chunk))
                if cap_bytes is not None:
                    rows = self._con.execute(
                        f"SELECT note_ids FROM lg_members WHERE phrase IN ({ph}) AND length(note_ids) <= ?",
                        (*chunk, cap_bytes),
                    ).fetchall()
                else:
                    rows = self._con.execute(
                        f"SELECT note_ids FROM lg_members WHERE phrase IN ({ph})", chunk
                    ).fetchall()
                for (blob,) in rows:
                    arr = self._unpack_uint32_blob(blob)
                    neighbor_ids.update(arr)
            neighbor_ids.discard(nid)
            id_to_key = self._batch_keys_locked(neighbor_ids)
        return set(id_to_key.values())

    def _batch_keys_locked(self, note_ids):
        if not note_ids:
            return {}
        out = {}
        missing = []
        for nid in note_ids:
            pair = self._id_key_lru.get(nid)
            if pair is not None:
                out[nid] = pair[0]
            else:
                missing.append(nid)
        for start in range(0, len(missing), 900):
            chunk = missing[start : start + 900]
            ph = ",".join("?" * len(chunk))
            for nid, k, lc in self._con.execute(
                f"SELECT note_id, key, line_count FROM notes WHERE note_id IN ({ph})", chunk
            ).fetchall():
                if not isinstance(k, str) or type(lc) is not int or lc < 0:
                    raise IndexInvalid(f"corrupt key or line_count for note_id: {nid}")
                out[nid] = k
                self._id_key_lru[nid] = (k, lc)
        if len(out) != len(note_ids):
            raise IndexInvalid("missing note_id referenced by LinkGraph")
        while len(self._id_key_lru) > 1024:
            self._id_key_lru.popitem(last=False)
        return out



def _create_schema(con):
    con.executescript(
        """
        PRAGMA journal_mode = OFF;
        PRAGMA synchronous = OFF;
        PRAGMA temp_store = MEMORY;
        PRAGMA cache_size = -16000;
        CREATE TABLE meta (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        ) WITHOUT ROWID;
        CREATE TABLE terms (
            term TEXT PRIMARY KEY,
            df INTEGER NOT NULL,
            sec_off INTEGER NOT NULL,
            note_df INTEGER NOT NULL,
            note_off INTEGER NOT NULL,
            ceil_cnt INTEGER NOT NULL,
            ceil_off INTEGER NOT NULL,
            ceil_max REAL NOT NULL
        ) WITHOUT ROWID;
        CREATE TABLE trigrams (
            first_char TEXT NOT NULL,
            term_len INTEGER NOT NULL,
            trigram TEXT NOT NULL,
            terms_blob BLOB NOT NULL,
            PRIMARY KEY (first_char, term_len, trigram)
        ) WITHOUT ROWID;
        CREATE TABLE notes (
            note_id INTEGER PRIMARY KEY,
            key TEXT UNIQUE NOT NULL,
            source_idx INTEGER NOT NULL,
            rel TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            mtime_ns INTEGER NOT NULL,
            ctime_ns INTEGER NOT NULL,
            size INTEGER NOT NULL,
            ino INTEGER NOT NULL,
            title TEXT NOT NULL,
            body_start INTEGER NOT NULL,
            line_count INTEGER NOT NULL,
            status TEXT NOT NULL,
            date TEXT NOT NULL,
            dangling INTEGER NOT NULL,
            meta_blob BLOB NOT NULL
        );
        CREATE TABLE lg_names (
            phrase TEXT PRIMARY KEY,
            note_ids BLOB NOT NULL
        ) WITHOUT ROWID;
        CREATE TABLE lg_members (
            phrase TEXT PRIMARY KEY,
            note_ids BLOB NOT NULL
        ) WITHOUT ROWID;
        CREATE TABLE lg_labels (
            note_id INTEGER PRIMARY KEY,
            phrases_blob BLOB NOT NULL
        );
        CREATE TABLE bundle_graph (
            key TEXT PRIMARY KEY,
            entry_blob BLOB NOT NULL
        ) WITHOUT ROWID;
        CREATE TABLE gone (
            key TEXT PRIMARY KEY,
            path TEXT NOT NULL,
            mtime_ns INTEGER,
            ctime_ns INTEGER,
            size INTEGER,
            ino INTEGER
        ) WITHOUT ROWID;
        """
    )


def _compute_ceiling_arrays(docs, counts, owners, norm, n_nums, n_counts, note_norm, idf_val, note_idf_val, note_blend):
    """Compute impact-ordered ceilings (sorted by share desc, note_id asc) for exact Threshold Algorithm early stop.

    Returns (ceil_note_ids: array('I'), ceil_shares: array('d'), max_share)."""
    numbers = []
    shares_d = []
    for doc, count in zip(docs, counts):
        share = count * 2.2 / (count + norm[doc])
        owner = owners[doc]
        if numbers and numbers[-1] == owner:
            if share > shares_d[-1]:
                shares_d[-1] = share
        else:
            numbers.append(owner)
            shares_d.append(share)
    if note_blend > 0 and n_nums:
        ratio = note_idf_val / (idf_val or 1.0)
        note_bonus = {n: note_blend * ratio * (c * 2.2 / (c + note_norm[n])) for n, c in zip(n_nums, n_counts)}
        for idx, num in enumerate(numbers):
            b = note_bonus.get(num)
            if b:
                shares_d[idx] += b
    # Sort descending by share, ties broken by note_id ascending for exact Threshold Algorithm tie-pruning
    if len(numbers) > 1:
        order = sorted(range(len(numbers)), key=lambda i: (-shares_d[i], numbers[i]))
        sorted_nums = array("I", (numbers[i] for i in order))
        sorted_shares = array("d", (shares_d[i] for i in order))
    else:
        sorted_nums = array("I", numbers)
        sorted_shares = array("d", shares_d)
    ceil_max = float(sorted_shares[0]) if sorted_shares else 0.0
    return sorted_nums, sorted_shares, ceil_max


def _read_verified_graph(graph_path, expected_sha256, *, required=False):
    """Read graph.json and verify its SHA-256 digest before parsing."""
    if graph_path is None or not Path(graph_path).is_file():
        if required or expected_sha256 is not None:
            raise FileNotFoundError(f"missing verified graph.json: {graph_path}")
        return None
    raw_bytes = Path(graph_path).read_bytes()
    if expected_sha256 is not None and hashlib.sha256(raw_bytes).hexdigest() != expected_sha256:
        raise ValueError("graph.json digest mismatch during index build")
    return json.loads(raw_bytes)


def _populate_bundle_graph(con, graph_path, expected_sha256=None, *, parsed_graph=None):
    raw = (
        parsed_graph
        if parsed_graph is not None
        else _read_verified_graph(graph_path, expected_sha256, required=(expected_sha256 is not None))
    )
    if raw is None:
        return False, 0
    rows = []
    count = 0
    for key, entry in raw.items():
        rows.append(
            (
                key,
                json.dumps(
                    entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
                ).encode("utf-8"),
            )
        )
        count += 1
        if len(rows) >= 4096:
            con.executemany("INSERT INTO bundle_graph (key, entry_blob) VALUES (?, ?)", rows)
            rows.clear()
    if rows:
        con.executemany("INSERT INTO bundle_graph (key, entry_blob) VALUES (?, ?)", rows)
    return True, count


def _create_private_temp(folder, prefix):
    import tempfile

    fd, name = tempfile.mkstemp(prefix=prefix, dir=folder)
    os.fchmod(fd, 0o600)
    return fd, Path(name)


def build_disk_index_in_memory(
    sqlite_path,
    bin_path,
    bundle,
    corpus,
    terms_fn,
    parse_iso_date_fn,
    note_blend,
    *,
    walked_at=None,
):
    """Build (sqlite_path, bin_path) atomically from an in-memory Corpus (fast path for < STREAM_THRESHOLD notes)."""
    sqlite_path, bin_path = Path(sqlite_path), Path(bin_path)
    folder = sqlite_path.parent
    _ensure_owner_dir(folder)

    pair_id = os.urandom(16)
    source_idx_map = {(s.kind, s.label, s.root): idx for idx, s in enumerate(bundle.sources)}

    keys = sorted(
        corpus.notes.keys(),
        key=lambda k: (
            source_idx_map[(corpus.notes[k].source.kind, corpus.notes[k].source.label, corpus.notes[k].source.root)],
            _canonical_rel_key(corpus.notes[k].source.kind, corpus.notes[k].rel),
        ),
    )
    n_notes = len(keys)
    spans = array("I")
    doc_meta = array("I")
    doc_sizes = array("I")
    owners = array("I")
    headings_buf = bytearray()
    note_sizes = array("I")

    sec_postings = defaultdict(lambda: (array("I"), array("I")))
    note_postings = defaultdict(lambda: (array("I"), array("I")))
    dated_ords = []
    note_date_ords = array("I")

    lg_names = defaultdict(list)
    lg_members = defaultdict(list)
    lg_labels_rows = []
    lg_max_name = 0

    note_rows = []

    for number, key in enumerate(keys):
        note = corpus.notes[key]
        spans.append(len(doc_sizes))
        lines = note.lines
        line_count = len(lines)

        # LinkGraph metadata (exact parity with multihop_retriever.LinkGraph)
        fm, _ = frontmatter(lines)
        raw_labels = [note.title, *note.aliases, *note.tags, *fm.get("entities", []), *fm.get("entity", [])]
        note_phrases = sorted(
            {
                " ".join(w)
                for label in raw_labels
                if MARK not in label and (w := _words(label))
            }
        )
        for p in note_phrases:
            lg_members[p].append(number)
            wc = p.count(" ") + 1
            if wc > lg_max_name:
                lg_max_name = wc
        name_phrases = {
            " ".join(w)
            for label in (note.title, *note.aliases)
            if MARK not in label and (w := _words(label))
        }
        for p in name_phrases:
            lg_names[p].append(number)
        if note_phrases:
            lg_labels_rows.append((number, _compress_blob("\n".join(note_phrases).encode("utf-8"))))

        # Indexing postings (exact parity with verifier.Engine._index)
        shared = terms_fn(f"{note.title} " * 2 + " ".join([*note.aliases, *note.tags]))
        note_counts = Counter(shared)
        for begin, heading, end in note.sections:
            doc_id = len(doc_sizes)
            body_terms = terms_fn(f"{heading} " * 2) + terms_fn("\n".join(lines[begin:end]))
            counts = Counter(shared + body_terms)
            note_counts.update(body_terms)
            for term, count in counts.items():
                d_arr, c_arr = sec_postings[term]
                d_arr.append(doc_id)
                c_arr.append(count)
            h_bytes = heading.encode("utf-8")
            h_off = len(headings_buf)
            headings_buf.extend(h_bytes)
            doc_meta.extend((number, begin, end, counts.total(), h_off, len(h_bytes)))
            doc_sizes.append(counts.total())
            owners.append(number)
        for term, count in note_counts.items():
            n_arr, nc_arr = note_postings[term]
            n_arr.append(number)
            nc_arr.append(count)
        note_sizes.append(note_counts.total())

        d_ord = 0
        if note.date:
            parsed_d = parse_iso_date_fn(note.date)
            if parsed_d is not None:
                d_ord = parsed_d.toordinal()
                dated_ords.append(d_ord)
        note_date_ords.append(d_ord)

        s_idx = source_idx_map[(note.source.kind, note.source.label, note.source.root)]
        meta_blob = _compress_blob(
            json.dumps(
                [
                    note.tags,
                    note.aliases,
                    note.links,
                    note.backlinks,
                    note.superseded_by,
                    note.raw_links,
                    note.raw_newer,
                    note.raw_older,
                ],
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        )
        sig = note.signature or (0, 0, 0, 0)
        note_rows.append(
            (
                number,
                key,
                s_idx,
                note.rel,
                note.sha256,
                sig[0],
                sig[1],
                sig[2],
                sig[3],
                note.title,
                note.body_start,
                line_count,
                note.status,
                note.date,
                note.dangling,
                meta_blob,
            )
        )

    spans.append(len(doc_sizes))
    n_docs = len(doc_sizes)
    average = sum(doc_sizes) / (n_docs or 1) or 1.0
    norm = array("d", (1.2 * (0.25 + 0.75 * (sz / average)) for sz in doc_sizes))
    avg_note = sum(note_sizes) / (n_notes or 1) or 1.0
    note_norm = array("d", (1.2 * (0.25 + 0.75 * (sz / avg_note)) for sz in note_sizes))
    min_date_ord = min(dated_ords) if dated_ords else None
    max_date_ord = max(dated_ords) if dated_ords else None
    max_date_str = datetime.date.fromordinal(max_date_ord).isoformat() if max_date_ord else ""

    bin_fd = -1
    tmp_bin = tmp_sql = None

    try:
        bin_fd, tmp_bin = _create_private_temp(folder, f".{bin_path.name}.")
        sql_fd, tmp_sql = _create_private_temp(folder, f".{sqlite_path.name}.")
        os.close(sql_fd)
        con = sqlite3.connect(str(tmp_sql))
        try:
            _create_schema(con)
            con.executemany(
                "INSERT INTO notes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                note_rows,
            )
            con.executemany(
                "INSERT INTO lg_names VALUES (?,?)",
                ((p, array("I", ids).tobytes()) for p, ids in lg_names.items()),
            )
            con.executemany(
                "INSERT INTO lg_members VALUES (?,?)",
                ((p, array("I", ids).tobytes()) for p, ids in lg_members.items()),
            )
            if lg_labels_rows:
                con.executemany("INSERT INTO lg_labels VALUES (?,?)", lg_labels_rows)
            if corpus.gone:
                con.executemany(
                    "INSERT INTO gone VALUES (?,?,?,?,?,?)",
                    (
                        (k, path, *(sig if sig is not None else (None, None, None, None)))
                        for k, (path, sig) in corpus.gone.items()
                    ),
                )
            expected_graph_sha = bundle.manifest.get("files", {}).get("graph.json")
            has_bg, n_bg = _populate_bundle_graph(con, bundle.path / "graph.json", expected_graph_sha)

            with os.fdopen(bin_fd, "wb") as bf:
                bin_fd = -1
                bf.write(b"\x00" * BIN_HEADER_SIZE)

                norm_off = _pad8(bf)
                bf.write(norm.tobytes())
                note_norm_off = _pad8(bf)
                bf.write(note_norm.tobytes())
                spans_off = _pad8(bf)
                bf.write(spans.tobytes())
                date_ord_off = _pad8(bf)
                bf.write(note_date_ords.tobytes())
                doc_meta_off = _pad8(bf)
                bf.write(doc_meta.tobytes())
                headings_off = _pad8(bf)
                bf.write(headings_buf)
                headings_len = len(headings_buf)
                postings_off = _pad8(bf)

                # Write terms in sorted alphabetical order so trigram buckets flush per first_char
                term_rows = []
                n_note_terms = 0
                cur_char = None
                tri_buckets = defaultdict(list)

                sorted_terms = sorted(sec_postings.keys() | note_postings.keys())
                n_sec_terms = 0
                for term in sorted_terms:
                    sp_entry = sec_postings.get(term)
                    if sp_entry is not None:
                        d_arr, c_arr = sp_entry
                        df = len(d_arr)
                        n_sec_terms += 1
                        sec_rel = bf.tell() - postings_off
                        bf.write(d_arr.tobytes())
                        bf.write(c_arr.tobytes())
                    else:
                        d_arr = c_arr = None
                        df = 0
                        sec_rel = 0

                    np_entry = note_postings.get(term)
                    if np_entry is not None:
                        n_arr, nc_arr = np_entry
                        note_df = len(n_arr)
                        n_note_terms += 1
                        note_rel = bf.tell() - postings_off
                        bf.write(n_arr.tobytes())
                        bf.write(nc_arr.tobytes())
                    else:
                        n_arr, nc_arr = None, None
                        note_df = 0
                        note_rel = 0

                    if df > 0:
                        idf_val = math.log(1 + (n_docs - df + 0.5) / (df + 0.5))
                        note_idf_val = math.log(1 + (n_notes - note_df + 0.5) / (note_df + 0.5))
                        c_nums, c_shares, ceil_max = _compute_ceiling_arrays(
                            d_arr, c_arr, owners, norm, n_arr, nc_arr, note_norm, idf_val, note_idf_val, note_blend
                        )
                        ceil_cnt = len(c_nums)
                        ceil_rel = _pad8(bf) - postings_off
                        bf.write(c_shares.tobytes())
                        bf.write(c_nums.tobytes())
                    else:
                        ceil_cnt = 0
                        ceil_rel = 0
                        ceil_max = 0.0

                    term_rows.append(
                        (term, df, sec_rel, note_df, note_rel, ceil_cnt, ceil_rel, ceil_max)
                    )
                    if len(term_rows) >= 10000:
                        con.executemany("INSERT INTO terms VALUES (?,?,?,?,?,?,?,?)", term_rows)
                        term_rows.clear()

                    if df > 0 and len(term) >= 5 and term.isalpha():
                        fc = term[0]
                        if cur_char is not None and fc != cur_char:
                            _flush_trigrams(con, tri_buckets)
                        cur_char = fc
                        tl = len(term)
                        for i in range(tl - 2):
                            tri_buckets[(fc, tl, term[i : i + 3])].append(term)

                if term_rows:
                    con.executemany("INSERT INTO terms VALUES (?,?,?,?,?,?,?,?)", term_rows)
                _flush_trigrams(con, tri_buckets)

                postings_len = bf.tell() - postings_off
                total_bytes = bf.tell()
                header_bytes = struct.pack(
                    BIN_HEADER_FMT,
                    BIN_MAGIC,
                    pair_id,
                    n_notes,
                    n_docs,
                    norm_off,
                    note_norm_off,
                    spans_off,
                    doc_meta_off,
                    headings_off,
                    headings_len,
                    postings_off,
                    postings_len,
                    total_bytes,
                    date_ord_off,
                )
                bf.seek(0)
                bf.write(header_bytes)
                bf.flush()
                os.fsync(bf.fileno())

            meta_rows = [
                ("schema_version", str(SCHEMA_VERSION)),
                ("pair_id", pair_id.hex()),
                ("parser_hash", INDEX_CODE_HASH),
                ("bundle_id", bundle.id),
                ("bundle_revision", bundle.revision),
                ("bundle_version", str(bundle.manifest["version"])),
                (
                    "sources_json",
                    json.dumps([(s.kind, s.label, s.root) for s in bundle.sources], separators=(",", ":")),
                ),
                ("n_notes", str(n_notes)),
                ("n_docs", str(n_docs)),
                ("n_terms", str(n_sec_terms)),
                ("n_note_terms", str(n_note_terms)),
                ("average", repr(average)),
                ("avg_note", repr(avg_note)),
                ("min_date_ord", "" if min_date_ord is None else str(min_date_ord)),
                ("max_date_ord", "" if max_date_ord is None else str(max_date_ord)),
                ("max_date_str", max_date_str),
                ("lg_max_name", str(lg_max_name)),
                ("walked_at", repr(time.time() if walked_at is None else walked_at)),
                ("has_bundle_graph", "1" if has_bg else "0"),
                ("n_bundle_graph", str(n_bg)),
            ]
            con.executemany("INSERT INTO meta VALUES (?,?)", meta_rows)
            con.commit()
        finally:
            con.close()

        _fsync_file(tmp_sql)
        with _publish_lock(folder):
            os.replace(tmp_bin, bin_path)
            os.replace(tmp_sql, sqlite_path)
            keep_revs = _live_revisions_for_bundle(bundle.path)
            _prune_stale_indexes(
                folder,
                bundle.path.parent,
                keep_names=(sqlite_path.name, bin_path.name),
                keep_rev_tags=keep_revs,
                current_rev_tag=_rev_tag(bundle.revision),
            )
            _fsync_dir(folder)
    except BaseException:
        if bin_fd >= 0:
            os.close(bin_fd)
        for p in (tmp_bin, tmp_sql):
            if p is not None:
                try:
                    os.unlink(p)
                except OSError:
                    pass
        raise



def _worker_parse_and_tokenize(item):
    """Run in worker process: read, parse, tokenize, extract LinkGraph labels, discard lines immediately."""
    from .ingest import Corpus
    from .verifier import terms as _terms

    source_idx, source, rel, expected_sha = item
    try:
        note = Corpus.read(source, rel)
    except (Refused, FileNotFoundError) as err:
        return ("err", source_idx, rel, str(err) if isinstance(err, Refused) else None)
    if expected_sha is not None and note.sha256 != expected_sha:
        return ("mismatch", source_idx, rel, note.key)

    lines = note.lines
    line_count = len(lines)
    fm, _ = frontmatter(lines)
    raw_labels = [note.title, *note.aliases, *note.tags, *fm.get("entities", []), *fm.get("entity", [])]
    note_phrases = sorted({" ".join(w) for label in raw_labels if MARK not in label and (w := _words(label))})
    name_phrases = sorted({" ".join(w) for label in (note.title, *note.aliases) if MARK not in label and (w := _words(label))})

    shared = _terms(f"{note.title} " * 2 + " ".join([*note.aliases, *note.tags]))
    note_counts = Counter(shared)
    sec_data = []
    for begin, heading, end in note.sections:
        body_terms = _terms(f"{heading} " * 2) + _terms("\n".join(lines[begin:end]))
        counts = Counter(shared + body_terms)
        note_counts.update(body_terms)
        sec_data.append((begin, heading, end, counts.total(), list(counts.items())))

    # Return slim tuple with ZERO note.lines!
    slim = (
        note.key,
        source_idx,
        note.rel,
        note.sha256,
        note.signature,
        note.title,
        note.body_start,
        line_count,
        note.tags,
        note.aliases,
        note.status,
        note.raw_links,
        note.raw_newer,
        note.raw_older,
        note.date,
        note_phrases,
        name_phrases,
        sec_data,
        list(note_counts.items()),
        note_counts.total(),
    )
    return ("ok", slim)


def _write_run_file(path, sec_postings, note_postings):
    """Write a sorted run file: repeated (term_utf8, sec_docs, sec_counts, note_ids, note_counts).

    Includes terms present only in note_postings (e.g. whitespace-only notes with filename/title terms)
    so their note-level document frequency merges identically to the in-memory builder.
    """
    with open(path, "wb") as f:
        for term in sorted(sec_postings.keys() | note_postings.keys()):
            tb = term.encode("utf-8")
            sp_entry = sec_postings.get(term)
            if sp_entry is not None:
                sd, sc = sp_entry
                df = len(sd)
            else:
                sd = sc = None
                df = 0
            np_entry = note_postings.get(term)
            if np_entry is not None:
                nd, nc = np_entry
                ndf = len(nd)
            else:
                nd = nc = None
                ndf = 0
            f.write(struct.pack("<III", len(tb), df, ndf))
            f.write(tb)
            if df:
                f.write(sd.tobytes())
                f.write(sc.tobytes())
            if ndf:
                f.write(nd.tobytes())
                f.write(nc.tobytes())


def _iter_run_file(path):
    """Stream (term, df, sd_bytes, sc_bytes, ndf, nd_bytes, nc_bytes) from a sorted run file."""
    with open(path, "rb") as f:
        hdr_read = f.read
        while True:
            hdr = hdr_read(12)
            if not hdr:
                break
            tlen, df, ndf = struct.unpack("<III", hdr)
            term = hdr_read(tlen).decode("utf-8")
            sd = hdr_read(4 * df) if df else b""
            sc = hdr_read(4 * df) if df else b""
            nd = hdr_read(4 * ndf) if ndf else b""
            nc = hdr_read(4 * ndf) if ndf else b""
            yield term, df, sd, sc, ndf, nd, nc


def _link_slim_notes(slim_meta):
    """Resolve wikilinks/path links/supersessions over slim note metadata (exact parity with Corpus._link)."""
    local = defaultdict(set)
    everywhere = defaultdict(set)
    by_key = {}
    for entry in slim_meta:
        key, source_label, rel, title, aliases = entry["key"], entry["source_label"], entry["rel"], entry["title"], entry["aliases"]
        by_key[key] = entry
        path = posixpath.splitext(rel)[0]
        names = {path, posixpath.basename(path), _NOTION_ID.sub("", posixpath.basename(path)), title, *aliases}
        for name in names:
            low = name.lower()
            local[(source_label, low)].add(key)
            everywhere[low].add(key)
        entry["links"] = []
        entry["backlinks"] = []
        entry["superseded_by"] = []
        entry["dangling"] = 0

    def resolve(entry, target):
        kind, value = target
        if kind == "path":
            value = posixpath.normpath(posixpath.join(posixpath.dirname(entry["rel"]), value.partition("#")[0]))
            key = f"{entry['source_label']}/{value}"
            return key if key in by_key else None
        name = value.lower().removesuffix(".md")
        found = local[(entry["source_label"], name)]
        if not found and len(everywhere[name]) == 1:
            found = everywhere[name]
        here = posixpath.dirname(entry["key"])
        return min(found, key=lambda k: (posixpath.dirname(k) != here, k.count("/"), k), default=None)

    for entry in slim_meta:
        found = [resolve(entry, t) for t in entry["raw_links"]]
        entry["links"] = sorted({k for k in found if k and k != entry["key"]})
        entry["dangling"] = found.count(None)
    for entry in slim_meta:
        key = entry["key"]
        for dst in entry["links"]:
            by_key[dst]["backlinks"].append(key)
        for dst in filter(None, (resolve(entry, t) for t in entry["raw_newer"])):
            if dst != key:
                entry["superseded_by"].append(dst)
        for dst in filter(None, (resolve(entry, t) for t in entry["raw_older"])):
            if dst != key:
                by_key[dst]["superseded_by"].append(key)
    for entry in slim_meta:
        entry["superseded_by"] = sorted(set(entry["superseded_by"]))


def _streaming_build_worker(args):
    """Execute full streaming external-merge index build in a dedicated child process."""
    from .ingest import SUFFIXES
    from .verifier import NOTE_BLEND, _parse_iso_date

    (
        sqlite_path,
        bin_path,
        bundle_id,
        bundle_rev,
        bundle_ver,
        sources_tuples,
        graph_path_str,
        expected_graph_sha,
        pinned_mode,
        run_flush_notes,
        gone_items,
    ) = args
    sqlite_path, bin_path = Path(sqlite_path), Path(bin_path)
    folder = sqlite_path.parent
    _ensure_owner_dir(folder)
    sources = [Source(*st) for st in sources_tuples]
    graph_path = Path(graph_path_str) if graph_path_str else None

    # Verify graph.json bytes against manifest digest before using for signed pinning (fail-closed)
    pinned_shas = None
    if pinned_mode:
        if graph_path is None or expected_graph_sha is None:
            raise ValueError("signed streaming build requires verified graph.json digest")
        raw_g = _read_verified_graph(graph_path, expected_graph_sha, required=True)
        pinned_shas = {k: v["sha256"] for k, v in raw_g.items()}
        del raw_g
    compiled = None
    if not pinned_mode and graph_path is not None and expected_graph_sha is not None:
        compiled = set(_read_verified_graph(graph_path, expected_graph_sha, required=True))

    walked_at = time.time()
    todo = []
    skipped = Counter()
    for s_idx, source in enumerate(sources):
        for rel in _listed(source, compiled):
            key = f"{source.label}/{rel}"
            if pinned_shas is not None and key not in pinned_shas:
                continue
            if not rel.lower().endswith(SUFFIXES):
                continue
            try:
                check_rel(rel)
                os.lstat(os.path.join(source.root, rel))
            except Refused as reason:
                skipped[str(reason)] += 1
                continue
            except FileNotFoundError:
                continue
            todo.append((s_idx, source, rel, pinned_shas[key] if pinned_shas is not None else None))
    todo.sort(key=lambda item: (item[0], _canonical_rel_key(item[1].kind, item[2])))

    pair_id = os.urandom(16)
    import shutil
    import tempfile

    run_dir = Path(tempfile.mkdtemp(prefix=".runs-", dir=folder))
    os.chmod(run_dir, 0o700)
    bin_fd = -1
    tmp_bin = tmp_sql = None

    try:
        spans = array("I")
        doc_meta = array("I")
        doc_sizes = array("I")
        owners = array("I")
        note_sizes = array("I")
        headings_path = run_dir / "headings.raw"
        headings_len = 0

        slim_meta = []
        lg_names = defaultdict(list)
        lg_members = defaultdict(list)
        lg_labels_rows = []
        lg_max_name = 0
        dated_ords = []
        note_date_ords = array("I")

        sec_buf = defaultdict(lambda: (array("I"), array("I")))
        note_buf = defaultdict(lambda: (array("I"), array("I")))
        run_paths = []
        buffered_notes = 0

        def flush_run():
            nonlocal buffered_notes
            if not sec_buf and not note_buf:
                return
            rp = run_dir / f"run-{len(run_paths):04d}.bin"
            _write_run_file(rp, sec_buf, note_buf)
            run_paths.append(rp)
            sec_buf.clear()
            note_buf.clear()
            buffered_notes = 0

        workers = min(os.cpu_count() or 1, 16)
        from concurrent.futures import ProcessPoolExecutor
        import multiprocessing

        with open(headings_path, "wb") as hf:
            with ProcessPoolExecutor(workers, mp_context=multiprocessing.get_context("forkserver")) as pool:
                batch_sz = 2048
                for bstart in range(0, len(todo), batch_sz):
                    batch = todo[bstart : bstart + batch_sz]
                    chunksize = max(1, len(batch) // (workers * 4))
                    for result in pool.map(_worker_parse_and_tokenize, batch, chunksize=chunksize):
                        if result[0] != "ok":
                            if result[0] == "err" and result[3]:
                                skipped[result[3]] += 1
                            continue
                        (
                            key,
                            s_idx,
                            rel,
                            sha256,
                            sig,
                            title,
                            body_start,
                            line_count,
                            tags,
                            aliases,
                            status,
                            raw_links,
                            raw_newer,
                            raw_older,
                            date_str,
                            note_phrases,
                            name_phrases,
                            sec_data,
                            note_items,
                            note_total,
                        ) = result[1]
                        note_id = len(slim_meta)
                        spans.append(len(doc_sizes))

                        for p in note_phrases:
                            lg_members[p].append(note_id)
                            wc = p.count(" ") + 1
                            if wc > lg_max_name:
                                lg_max_name = wc
                        for p in name_phrases:
                            lg_names[p].append(note_id)
                        if note_phrases:
                            lg_labels_rows.append((note_id, _compress_blob("\n".join(note_phrases).encode("utf-8"))))

                        for begin, heading, end, sec_total, sec_items in sec_data:
                            doc_id = len(doc_sizes)
                            for term, count in sec_items:
                                d_arr, c_arr = sec_buf[term]
                                d_arr.append(doc_id)
                                c_arr.append(count)
                            hb = heading.encode("utf-8")
                            h_off = headings_len
                            hf.write(hb)
                            headings_len += len(hb)
                            doc_meta.extend((note_id, begin, end, sec_total, h_off, len(hb)))
                            doc_sizes.append(sec_total)
                            owners.append(note_id)

                        for term, count in note_items:
                            n_arr, nc_arr = note_buf[term]
                            n_arr.append(note_id)
                            nc_arr.append(count)
                        note_sizes.append(note_total)

                        d_ord = 0
                        if date_str:
                            pd = _parse_iso_date(date_str)
                            if pd is not None:
                                d_ord = pd.toordinal()
                                dated_ords.append(d_ord)
                        note_date_ords.append(d_ord)

                        slim_meta.append(
                            {
                                "note_id": note_id,
                                "key": key,
                                "source_idx": s_idx,
                                "source_label": sources[s_idx].label,
                                "rel": rel,
                                "sha256": sha256,
                                "sig": sig,
                                "title": title,
                                "body_start": body_start,
                                "line_count": line_count,
                                "tags": tags,
                                "aliases": aliases,
                                "status": status,
                                "raw_links": raw_links,
                                "raw_newer": raw_newer,
                                "raw_older": raw_older,
                                "date": date_str,
                            }
                        )
                        buffered_notes += 1
                        if buffered_notes >= run_flush_notes:
                            flush_run()
        flush_run()
        del todo

        _link_slim_notes(slim_meta)

        spans.append(len(doc_sizes))
        n_notes = len(slim_meta)
        n_docs = len(doc_sizes)
        average = sum(doc_sizes) / (n_docs or 1) or 1.0
        norm = array("d", (1.2 * (0.25 + 0.75 * (sz / average)) for sz in doc_sizes))
        avg_note = sum(note_sizes) / (n_notes or 1) or 1.0
        note_norm = array("d", (1.2 * (0.25 + 0.75 * (sz / avg_note)) for sz in note_sizes))
        min_date_ord = min(dated_ords) if dated_ords else None
        max_date_ord = max(dated_ords) if dated_ords else None
        max_date_str = datetime.date.fromordinal(max_date_ord).isoformat() if max_date_ord else ""
        del doc_sizes, note_sizes, dated_ords

        bin_fd, tmp_bin = _create_private_temp(folder, f".{bin_path.name}.")
        sql_fd, tmp_sql = _create_private_temp(folder, f".{sqlite_path.name}.")
        os.close(sql_fd)

        con = sqlite3.connect(str(tmp_sql))
        try:
            _create_schema(con)

            note_rows = []
            for e in slim_meta:
                sig = e["sig"] or (0, 0, 0, 0)
                meta_blob = _compress_blob(
                    json.dumps(
                        [
                            e["tags"],
                            e["aliases"],
                            e["links"],
                            e["backlinks"],
                            e["superseded_by"],
                            e["raw_links"],
                            e["raw_newer"],
                            e["raw_older"],
                        ],
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode("utf-8")
                )
                note_rows.append(
                    (
                        e["note_id"],
                        e["key"],
                        e["source_idx"],
                        e["rel"],
                        e["sha256"],
                        sig[0],
                        sig[1],
                        sig[2],
                        sig[3],
                        e["title"],
                        e["body_start"],
                        e["line_count"],
                        e["status"],
                        e["date"],
                        e["dangling"],
                        meta_blob,
                    )
                )
                if len(note_rows) >= 4096:
                    con.executemany("INSERT INTO notes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", note_rows)
                    note_rows.clear()
            if note_rows:
                con.executemany("INSERT INTO notes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", note_rows)
                note_rows.clear()
            del slim_meta

            con.executemany(
                "INSERT INTO lg_names VALUES (?,?)",
                ((p, array("I", ids).tobytes()) for p, ids in lg_names.items()),
            )
            lg_names.clear()
            con.executemany(
                "INSERT INTO lg_members VALUES (?,?)",
                ((p, array("I", ids).tobytes()) for p, ids in lg_members.items()),
            )
            lg_members.clear()
            if lg_labels_rows:
                con.executemany("INSERT INTO lg_labels VALUES (?,?)", lg_labels_rows)
                lg_labels_rows.clear()

            if gone_items:
                live_keys = set(k for (k,) in con.execute("SELECT key FROM notes").fetchall())
                gone_rows = []
                for k, path, sig in gone_items:
                    if k not in live_keys:
                        gone_rows.append((k, path, *(sig if sig is not None else (None, None, None, None))))
                if gone_rows:
                    con.executemany("INSERT INTO gone VALUES (?,?,?,?,?,?)", gone_rows)

            has_bg, n_bg = _populate_bundle_graph(con, graph_path, expected_graph_sha)

            with os.fdopen(bin_fd, "wb") as bf:
                bin_fd = -1
                bf.write(b"\x00" * BIN_HEADER_SIZE)

                norm_off = _pad8(bf)
                bf.write(norm.tobytes())
                note_norm_off = _pad8(bf)
                bf.write(note_norm.tobytes())
                spans_off = _pad8(bf)
                bf.write(spans.tobytes())
                del spans
                date_ord_off = _pad8(bf)
                bf.write(note_date_ords.tobytes())
                del note_date_ords
                doc_meta_off = _pad8(bf)
                bf.write(doc_meta.tobytes())
                del doc_meta
                headings_off = _pad8(bf)
                with open(headings_path, "rb") as hf:
                    shutil.copyfileobj(hf, bf, 1 << 20)
                postings_off = _pad8(bf)

                iters = [_iter_run_file(rp) for rp in run_paths]
                heap = []
                for r_idx, it in enumerate(iters):
                    first = next(it, None)
                    if first is not None:
                        heapq.heappush(heap, (first[0], r_idx, first))

                term_rows = []
                n_terms = 0
                n_note_terms = 0
                cur_char = None
                tri_buckets = defaultdict(list)

                while heap:
                    term = heap[0][0]
                    sd_parts = []
                    sc_parts = []
                    nd_parts = []
                    nc_parts = []
                    df = 0
                    ndf = 0
                    while heap and heap[0][0] == term:
                        _, r_idx, (_, r_df, sd_b, sc_b, r_ndf, nd_b, nc_b) = heapq.heappop(heap)
                        if r_df:
                            sd_parts.append(sd_b)
                            sc_parts.append(sc_b)
                            df += r_df
                        if r_ndf:
                            nd_parts.append(nd_b)
                            nc_parts.append(nc_b)
                            ndf += r_ndf
                        nxt = next(iters[r_idx], None)
                        if nxt is not None:
                            heapq.heappush(heap, (nxt[0], r_idx, nxt))

                    if df == 0 and ndf == 0:
                        continue

                    if df:
                        sd_all = b"".join(sd_parts) if len(sd_parts) > 1 else sd_parts[0]
                        sc_all = b"".join(sc_parts) if len(sc_parts) > 1 else sc_parts[0]
                        sec_rel = bf.tell() - postings_off
                        bf.write(sd_all)
                        bf.write(sc_all)
                    else:
                        sd_all = sc_all = b""
                        sec_rel = 0

                    if ndf:
                        nd_all = b"".join(nd_parts) if len(nd_parts) > 1 else nd_parts[0]
                        nc_all = b"".join(nc_parts) if len(nc_parts) > 1 else nc_parts[0]
                        note_rel = bf.tell() - postings_off
                        bf.write(nd_all)
                        bf.write(nc_all)
                        n_note_terms += 1
                        n_arr = array("I")
                        n_arr.frombytes(nd_all)
                        nc_arr = array("I")
                        nc_arr.frombytes(nc_all)
                    else:
                        note_rel = 0
                        n_arr = nc_arr = None

                    if df:
                        d_arr = array("I")
                        d_arr.frombytes(sd_all)
                        c_arr = array("I")
                        c_arr.frombytes(sc_all)
                        idf_val = math.log(1 + (n_docs - df + 0.5) / (df + 0.5))
                        note_idf_val = math.log(1 + (n_notes - ndf + 0.5) / (ndf + 0.5))
                        c_nums, c_shares, ceil_max = _compute_ceiling_arrays(
                            d_arr, c_arr, owners, norm, n_arr, nc_arr, note_norm, idf_val, note_idf_val, NOTE_BLEND
                        )
                        ceil_cnt = len(c_nums)
                        ceil_rel = _pad8(bf) - postings_off
                        bf.write(c_shares.tobytes())
                        bf.write(c_nums.tobytes())
                        n_terms += 1
                    else:
                        ceil_cnt = 0
                        ceil_rel = 0
                        ceil_max = 0.0

                    term_rows.append(
                        (term, df, sec_rel, ndf, note_rel, ceil_cnt, ceil_rel, ceil_max)
                    )
                    if len(term_rows) >= 10000:
                        con.executemany("INSERT INTO terms VALUES (?,?,?,?,?,?,?,?)", term_rows)
                        term_rows.clear()

                    if df and len(term) >= 5 and term.isalpha():
                        fc = term[0]
                        if cur_char is not None and fc != cur_char:
                            _flush_trigrams(con, tri_buckets)
                        cur_char = fc
                        tl = len(term)
                        for i in range(tl - 2):
                            tri_buckets[(fc, tl, term[i : i + 3])].append(term)

                if term_rows:
                    con.executemany("INSERT INTO terms VALUES (?,?,?,?,?,?,?,?)", term_rows)
                _flush_trigrams(con, tri_buckets)

                postings_len = bf.tell() - postings_off
                total_bytes = bf.tell()
                header_bytes = struct.pack(
                    BIN_HEADER_FMT,
                    BIN_MAGIC,
                    pair_id,
                    n_notes,
                    n_docs,
                    norm_off,
                    note_norm_off,
                    spans_off,
                    doc_meta_off,
                    headings_off,
                    headings_len,
                    postings_off,
                    postings_len,
                    total_bytes,
                    date_ord_off,
                )
                bf.seek(0)
                bf.write(header_bytes)
                bf.flush()
                os.fsync(bf.fileno())

            meta_rows = [
                ("schema_version", str(SCHEMA_VERSION)),
                ("pair_id", pair_id.hex()),
                ("parser_hash", INDEX_CODE_HASH),
                ("bundle_id", bundle_id),
                ("bundle_revision", bundle_rev),
                ("bundle_version", str(bundle_ver)),
                ("sources_json", json.dumps(list(sources_tuples), separators=(",", ":"))),
                ("n_notes", str(n_notes)),
                ("n_docs", str(n_docs)),
                ("n_terms", str(n_terms)),
                ("n_note_terms", str(n_note_terms)),
                ("average", repr(average)),
                ("avg_note", repr(avg_note)),
                ("min_date_ord", "" if min_date_ord is None else str(min_date_ord)),
                ("max_date_ord", "" if max_date_ord is None else str(max_date_ord)),
                ("max_date_str", max_date_str),
                ("lg_max_name", str(lg_max_name)),
                ("walked_at", repr(walked_at)),
                ("has_bundle_graph", "1" if has_bg else "0"),
                ("n_bundle_graph", str(n_bg)),
            ]
            con.executemany("INSERT INTO meta VALUES (?,?)", meta_rows)
            con.commit()
        finally:
            con.close()

        _fsync_file(tmp_sql)
        with _publish_lock(folder):
            os.replace(tmp_bin, bin_path)
            os.replace(tmp_sql, sqlite_path)
            keep_revs = _live_revisions_for_bundle(graph_path.parent) if graph_path is not None else None
            if graph_path is not None:
                _prune_stale_indexes(
                    folder,
                    graph_path.parent.parent,
                    keep_names=(sqlite_path.name, bin_path.name),
                    keep_rev_tags=keep_revs,
                    current_rev_tag=_rev_tag(bundle_rev),
                )
            _fsync_dir(folder)
        return dict(skipped)
    except BaseException:
        if bin_fd >= 0:
            os.close(bin_fd)
        for p in (tmp_bin, tmp_sql):
            if p is not None:
                try:
                    os.unlink(p)
                except OSError:
                    pass
        raise
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)


def _streaming_process_entry(args, conn):
    try:
        res = _streaming_build_worker(args)
        conn.send(("ok", res))
    except BaseException as exc:
        kind = "other"
        if isinstance(exc, sqlite3.Error):
            kind = "sqlite"
        elif isinstance(exc, Refused):
            kind = "refused"
        elif isinstance(exc, OSError) and not isinstance(exc, FileNotFoundError):
            kind = "os"
        conn.send(("err", (kind, type(exc).__name__, getattr(exc, "errno", None), str(exc))))
    finally:
        conn.close()


def build_disk_index_streaming(sqlite_path, bin_path, bundle, *, run_flush_notes=RUN_FLUSH_NOTES, gone=None):
    """Build (sqlite_path, bin_path) in an isolated non-daemon child process so the parent daemon keeps zero build RSS."""
    import multiprocessing

    gone_items = [(k, path, sig) for k, (path, sig) in (gone or {}).items()]
    args = (
        str(sqlite_path),
        str(bin_path),
        bundle.id,
        bundle.revision,
        bundle.manifest["version"],
        [(s.kind, s.label, s.root) for s in bundle.sources],
        str(bundle.path / "graph.json"),
        bundle.manifest.get("files", {}).get("graph.json"),
        bundle.manifest["version"] == 2,
        int(run_flush_notes),
        gone_items,
    )
    ctx = multiprocessing.get_context("forkserver")
    parent_conn, child_conn = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_streaming_process_entry, args=(args, child_conn), daemon=False)
    proc.start()
    child_conn.close()
    try:
        status, payload = parent_conn.recv()
    except EOFError:
        proc.join()
        raise RuntimeError(f"disk index builder exited unexpectedly (code {proc.exitcode})") from None
    finally:
        parent_conn.close()
        proc.join()
    if status != "ok":
        kind, cls_name, err_no, msg = payload
        if kind == "sqlite":
            raise sqlite3.OperationalError(f"{cls_name}: {msg}")
        if kind == "refused":
            raise Refused(msg)
        if kind == "os":
            raise OSError(err_no, msg)
        raise RuntimeError(f"disk index build failed: {cls_name}: {msg}")
    return payload
