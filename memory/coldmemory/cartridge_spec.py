"""Private, versioned memory bundles. Trained weights sit in a strict signed v2 `.cold` folder.

    <store>/<id>/current.json              which revision is live
    <store>/<id>/queue.jsonl               notes agents recorded and the owner's approvals
    <store>/_ledger/<scope>/note-<id>.md   an approved note, served at once (rejecting it removes it)
    <store>/<id>/<revision>/memory.json    base pin, source hashes, scope, build time
    <store>/<id>/<revision>/graph.json     file hashes, links and replacements at compile time
    <store>/<id>/<revision>/{train,val}.jsonl
    <store>/<id>/<revision>/SHA256SUMS
    <store>/<id>/<revision>/<id>.cold/     present only after weights are attached
"""

import fcntl
import hashlib
import json
import os
import re
import stat
import time
from collections.abc import Mapping
from contextlib import contextmanager
from pathlib import Path

from .ingest import Corpus, Source, compile_dataset
from .redact import scrub
from . import scope_keys
from .ingest_policy import check_release

BASE = {"model": "Qwen/Qwen3.5-9B", "revision": "c202236235762e1c871ad0ccb60c8ee5ba337b9a"}
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
HEX = re.compile(r"[0-9a-f]{64}")
PAYLOAD = ("adapter.gguf", "LICENSE.txt", "NOTICE.txt")
COLD = {"manifest.v2.json", "manifest.v2.sig", *PAYLOAD}
FILES = {"memory.json", "graph.json", "train.jsonl", "val.jsonl"}
PRIVATE = "private-local"
OPEN_LICENSES = ("Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause")
PRIVATE_NOTICE = (
    "Private memory cartridge (license: private-local). It may contain facts from its owner's notes.\n"
    "Use it only on the owner's machines. Do not share, publish or sell it.\n")


_LAZY_GRAPH_BYTES = 256 * 1024


class LazyGraph(Mapping):
    """On-demand view over a verified graph.json; delegates to DiskIndex.bundle_graph when attached."""

    def __init__(self, path, expected_sha256):
        self._path = Path(path)
        self._sha256 = expected_sha256
        self._disk_index = None
        self._data = None

    def attach_disk_index(self, disk_index):
        if disk_index is not None and disk_index.has_bundle_graph and not getattr(disk_index, "_closed", False):
            self._disk_index = disk_index
            self._data = None

    def detach_disk_index(self, disk_index):
        if self._disk_index is disk_index:
            self._disk_index = None

    def _backing(self):
        idx = self._disk_index
        if idx is not None and idx.has_bundle_graph and not getattr(idx, "_closed", False):
            return idx.bundle_graph
        if self._data is None:
            raw = self._path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != self._sha256:
                raise ValueError("graph.json changed during load")
            self._data = json.loads(raw)
        return self._data

    def __contains__(self, key):
        return key in self._backing()

    def __getitem__(self, key):
        return self._backing()[key]

    def get(self, key, default=None):
        return self._backing().get(key, default)

    def __len__(self):
        return len(self._backing())

    def __iter__(self):
        return iter(self._backing())


class Bundle:
    __slots__ = ("id", "revision", "path", "manifest", "graph")

    def __init__(self, id, revision, path, manifest, graph):
        object.__setattr__(self, "id", id)
        object.__setattr__(self, "revision", revision)
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "manifest", manifest)
        object.__setattr__(self, "graph", graph)

    def __setattr__(self, name, value):
        raise AttributeError(f"cannot assign to field {name!r}")

    def __delattr__(self, name):
        raise AttributeError(f"cannot delete field {name!r}")

    def __eq__(self, other):
        if type(self) is not type(other):
            return NotImplemented
        return (self.id, self.revision, self.path, self.manifest, self.graph) == (
            other.id, other.revision, other.path, other.manifest, other.graph
        )

    def __repr__(self):
        return (f"Bundle(id={self.id!r}, revision={self.revision!r}, path={self.path!r}, "
                f"manifest={self.manifest!r}, graph={self.graph!r})")

    def __copy__(self):
        return Bundle(self.id, self.revision, self.path, self.manifest, self.graph)

    def __reduce__(self):
        return (Bundle, (self.id, self.revision, self.path, self.manifest, self.graph))

    @property
    def sources(self):
        return [Source(s["kind"], s["label"], s["root"]) for s in self.manifest["sources"]]

    @property
    def trained(self):
        return self.manifest["cartridge"] is not None


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def sha256_file(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def slug(value):
    if not isinstance(value, str) or not SLUG.fullmatch(value):
        raise ValueError("names use lowercase letters, digits and hyphens, up to 64 characters")
    return value


def _hex(value):
    if not isinstance(value, str) or not HEX.fullmatch(value):
        raise ValueError("expected a SHA-256 value")
    return value


def _write(path, data):
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


class NotPrivate(ValueError):
    """A store file or folder that is not the owner's own and private: a permissions problem, not damage."""


def _check_private(path, directory=False):
    info = os.lstat(path)
    kind, mode = (stat.S_ISDIR, 0o700) if directory else (stat.S_ISREG, 0o600)
    if not kind(info.st_mode) or stat.S_IMODE(info.st_mode) != mode or info.st_uid != os.getuid():
        raise NotPrivate(f"{Path(path).name} must be your own {'0700 folder' if directory else '0600 file'}")
    return info


def store_problem(path, error):
    """The fix for a store folder that failed _check_private: a file in the way needs another path, not chmod."""
    import shlex

    if os.path.lexists(path) and not os.path.isdir(path):
        return f"{path} is a file, not a folder; pass a folder with --store"
    return (f"{path}: {error} (run: chmod 700 {shlex.quote(str(path))}; for a store copied from elsewhere, fix every "
            f"file at once with: chmod -R u=rwX,go= {shlex.quote(str(path))})")


def trouble(store):
    """Why the store's bundles cannot be served, in plain words with the command that fixes it, or None when every
    live and previous revision loads (or there is no store). Slow: for messages after something failed."""
    import shlex

    root = Path(store).expanduser().absolute()
    if not os.path.isdir(root):
        return None
    try:
        _check_private(root, directory=True)
        for home in sorted(root.iterdir()):
            if not SLUG.fullmatch(home.name) or not os.path.lexists(home / "current.json"):
                continue
            try:
                for revision in dict.fromkeys(r for r in _pointer(home).values() if r):
                    load(root, home.name, revision)
            except (NotPrivate, PermissionError):
                raise
            except (OSError, ValueError, KeyError, TypeError) as error:
                detail = str(error) if type(error) is ValueError else "a file in it cannot be read"
                return (f"the memory bundle '{home.name}' in {root} is damaged ({detail}). Rebuild it from your "
                        f"notes: coldmemory init /path/to/notes --id {home.name} --force")
    except (NotPrivate, PermissionError) as error:
        reason = str(error) if isinstance(error, NotPrivate) else f"{Path(error.filename or root).name} cannot be read"
        return (f"{root} is not private to you ({reason}), so ColdMemory will not read it. Fix every file at once "
                f"with: chmod -R u=rwX,go= {shlex.quote(str(root))}")
    return None


def _home(store, ident, create=False):
    home = Path(store).expanduser().absolute() / slug(ident)
    if create:
        home.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        home.mkdir(mode=0o700, exist_ok=True)
    _check_private(home.parent, directory=True)
    _check_private(home, directory=True)
    return home


@contextmanager
def _locked(home):
    with open(os.open(home / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _pointer(home):
    try:
        _check_private(home / "current.json")
        state = json.loads((home / "current.json").read_bytes())
    except FileNotFoundError:
        return {"active": None, "previous": None}
    if not isinstance(state, dict) or state.keys() != {"active", "previous"}:
        raise ValueError("invalid revision pointer")
    for revision in state.values():
        if revision is not None:
            _hex(revision)
    return state


def _swap(home, active, previous):
    pending = home / ".current.new"
    pending.unlink(missing_ok=True)
    try:
        _write(pending, encode({"active": active, "previous": previous}))
        os.replace(pending, home / "current.json")
    except BaseException:
        pending.unlink(missing_ok=True)
        raise
    _sync(home)


def _sync(folder):
    handle = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def check(path, weights=True):
    """Check exact members, private modes and SHA256SUMS. Skip the large adapter when weights is False."""
    _check_private(path, directory=True)
    expected = set(FILES)
    colds = [p for p in path.iterdir() if p.suffix == ".cold"]
    for cold in colds:
        _check_private(cold, directory=True)
        expected |= {f"{cold.name}/{name}" for name in COLD}
    found = {str(p.relative_to(path)) for p in path.rglob("*") if p.is_symlink() or not p.is_dir()}
    _check_private(path / "SHA256SUMS")
    rows = (line.split("  ", 1) for line in (path / "SHA256SUMS").read_text().splitlines())
    sums = {name: digest for digest, name in rows}
    if len(colds) > 1 or found != expected | {"SHA256SUMS"} or sums.keys() != expected:
        raise ValueError("the bundle has missing or unexpected files")
    for name in found:
        _check_private(path / name)
    for name, digest in sums.items():
        if (weights or not name.endswith("/adapter.gguf")) and sha256_file(path / name) != digest:
            raise ValueError(f"{name} does not match SHA256SUMS")
    return sums


def load(store, ident, revision=None, weights=False, *, trusted=None, scopes=None):
    home = _home(store, ident)
    revision = _hex(revision or _pointer(home)["active"])
    path = home / revision
    if scopes is None:
        sums = check(path, weights)
    else:
        _check_private(path, directory=True)
        _check_private(path / "memory.json")
    raw = (path / "memory.json").read_bytes()
    manifest = json.loads(raw)
    if not isinstance(manifest, dict):
        raise ValueError("invalid memory manifest")
    if scopes is not None and manifest["scope"] not in scopes:
        return None
    if trusted is not None:
        scope_keys.verify(manifest, trusted)
    if hashlib.sha256(raw).hexdigest() != revision or manifest["id"] != ident:
        raise ValueError("the bundle does not match its revision name")
    if manifest["type"] != "coldmemory" or manifest["version"] not in (1, 2):
        raise ValueError("unsupported bundle version")
    if set(manifest["files"]) != FILES - {"memory.json"}:
        raise ValueError("unexpected manifest files")
    if trusted is not None and manifest["version"] != 2:
        raise ValueError("unsupported signed bundle version")
    if scopes is not None:
        sums = check(path, weights)
    if manifest["cartridge"]:
        cold = path / f"{ident}.cold"
        cartridge = (cold / "manifest.v2.json").read_bytes()
        if hashlib.sha256(cartridge).hexdigest() != manifest["cartridge"]:
            raise ValueError("the weights do not belong to this revision")
        if trusted is not None:
            payload = json.loads(cartridge)["files"]
            if set(payload) != set(PAYLOAD) or any(
                    sha256_file(cold / name) != payload[name]["sha256"] for name in PAYLOAD):
                raise ValueError("signed cartridge payload mismatch")
    graph_path = path / "graph.json"
    if any(sums[name] != manifest["files"][name] for name in ("graph.json", "train.jsonl", "val.jsonl")):
        raise ValueError("the data does not belong to this revision")
    if graph_path.stat().st_size <= _LAZY_GRAPH_BYTES:
        raw_graph = graph_path.read_bytes()
        if hashlib.sha256(raw_graph).hexdigest() != manifest["files"]["graph.json"]:
            raise ValueError("the data does not belong to this revision")
        graph = json.loads(raw_graph)
    else:
        graph = LazyGraph(graph_path, manifest["files"]["graph.json"])
    return Bundle(ident, revision, path, manifest, graph)


def _stamp(home):
    """Stat of the bundle folder, its pointer, and the live revision with every file in it.
    Any write or chmod changes ctime, even one that keeps mtime."""
    revision = home / _hex(_pointer(home)["active"])
    stamp = []
    for path in [home, home / "current.json", revision, *sorted(revision.rglob("*"))]:
        info = os.lstat(path)
        stamp.append((str(path), info.st_mode, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
    return stamp


def local_default(store, names, trust_keys=(), require_signed=False, env=None):
    """True when the owner's lone private scope may run unsigned without --local-unsigned.

    Fails closed: any trust key, signed-mode request, other or extra scope, private listed in COLD_ALLOWED_SCOPES,
    unreadable/non-private store or manifest, or signed bundle anywhere in the store keeps signed mode."""
    env = os.environ if env is None else env
    if (require_signed or trust_keys or list(names) != ["private"]
            or "private" in env.get("COLD_ALLOWED_SCOPES", "").split(",")):
        return False
    try:
        root = Path(store).expanduser().absolute()
        _check_private(root, directory=True)
        for home in root.iterdir():
            if not SLUG.fullmatch(home.name) or not os.path.lexists(home / "current.json"):
                continue
            _check_private(home, directory=True)
            ptr = _pointer(home)
            revs = sorted({r for r in ptr.values() if r})
            if not revs:
                return False
            for rev in revs:
                rev_dir = home / _hex(rev)
                _check_private(rev_dir, directory=True)
                manifest_path = rev_dir / "memory.json"
                _check_private(manifest_path)
                fd = os.open(manifest_path, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    with os.fdopen(fd, "rb") as fh:
                        raw = fh.read(4 * 1024 * 1024 + 1)
                    fd = -1
                finally:
                    if fd >= 0:
                        os.close(fd)
                if len(raw) > 4 * 1024 * 1024:
                    return False
                manifest = json.loads(raw)
                if not isinstance(manifest, dict) or manifest["version"] != 1 or "scope_signature" in manifest:
                    return False
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return True


def list_bundles(store, scopes, *, trusted=None, cache=None):
    """Return the bundles these scopes may see, and how many bundles could not be read.

    With a cache dict, a bundle whose files and trust anchors are unchanged since its last full check is reused."""
    root = Path(store).expanduser().absolute()
    _check_private(root, directory=True)
    bundles, broken = [], 0
    for home in sorted(root.iterdir()):
        if not SLUG.fullmatch(home.name):
            continue
        try:
            if not os.path.lexists(home / "current.json") and home.is_dir() and not home.is_symlink():
                _check_private(home, directory=True)
                entries = list(home.iterdir())
                if entries and all(e.name in ("lock", "queue.jsonl") and not e.is_symlink() and e.is_file() for e in entries):
                    if os.path.lexists(home / "queue.jsonl"):
                        _check_private(home / "queue.jsonl")
                    continue
            stamp = (_stamp(home), trusted) if cache is not None else None
            if stamp is not None and home.name in cache and cache[home.name][0] == stamp:
                bundle = cache[home.name][1]
            else:
                bundle = load(store, home.name, trusted=trusted, scopes=scopes)
                if bundle is None:
                    continue
                if cache is not None:
                    cache[home.name] = (stamp, bundle)
            if trusted is None and bundle.manifest["version"] == 2:
                raise ValueError("signed bundle requires a trust anchor")
        except (OSError, ValueError, KeyError, TypeError):
            broken += 1
            continue
        if bundle.manifest["scope"] in scopes:
            bundles.append(bundle)
    return bundles, broken


def _publish(home, manifest, files, cold=None):
    import shutil
    import tempfile

    raw = encode(manifest)
    revision = hashlib.sha256(raw).hexdigest()
    stage = Path(tempfile.mkdtemp(prefix=".stage-", dir=home))
    try:
        for name, data in {"memory.json": raw, **files}.items():
            _write(stage / name, data)
        if cold:
            os.rename(cold, stage / cold.name)
        names = sorted(str(p.relative_to(stage)) for p in stage.rglob("*") if p.is_file())
        _write(stage / "SHA256SUMS", "".join(f"{sha256_file(stage / n)}  {n}\n" for n in names).encode())
        check(stage)
        _sync(stage)
        target = home / revision
        if not os.path.lexists(target):
            os.rename(stage, target)
            _sync(home)
        else:
            try:
                check(target)
            except (OSError, ValueError):
                doomed = Path(tempfile.mkdtemp(prefix=".replace-", dir=home))
                try:
                    os.rename(target, doomed / "old")
                    os.rename(stage, target)
                    _sync(home)
                finally:
                    shutil.rmtree(doomed, ignore_errors=True)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return revision


def source_hashes(graph, sources):
    return {s.label: hashlib.sha256("".join(
        f"{entry['sha256']}  {key}\n" for key, entry in sorted(graph.items())
        if key.startswith(s.label + "/")).encode()).hexdigest() for s in sources}


def _compile_bundle_locked(store, ident, sources, scope="private", *, sign_key=None, policy=None, allow_overwrite=True,
                           verify=None, corpus=None, training=False):
    """Build a revision while caller holds _locked(_home(store, ident, create=True)).
    train.jsonl and val.jsonl stay empty unless training is asked for."""
    home = _home(store, ident, create=True)
    if not allow_overwrite:
        existing_state = _pointer(home)
        if existing_state["active"] is not None:
            existing_live = load(store, ident, existing_state["active"])
            expected_version = 2 if sign_key is not None else 1
            if (existing_live.manifest.get("scope") != scope
                    or existing_live.manifest.get("version") != expected_version
                    or [(s.kind, s.root) for s in existing_live.sources] != [(s.kind, s.root) for s in sources]):
                raise ValueError(f"bundle ID '{ident}' already exists for different sources or signing mode")
    if corpus is None:
        corpus = Corpus(sources)
        corpus.refresh()
    if not corpus.notes:
        raise ValueError("no readable notes found")
    graph = corpus.graph()
    approved, outdated = [], 0
    for entry in _read_queue(home):
        if not entry["approved"]:
            continue
        if all(graph.get(s["key"], {}).get("sha256") == s["sha256"]
               and not corpus.notes[s["key"]].stale for s in entry["sources"]):
            approved.append(entry)
        else:
            outdated += 1
    if scope != "private" or policy is not None:
        check_release(corpus, approved, scope, policy)
    train, val = compile_dataset(corpus, approved) if training else ([], [])
    files = {"graph.json": encode(graph)}
    files |= {f"{name}.jsonl": b"".join(encode(row) + b"\n" for row in rows)
              for name, rows in (("train", train), ("val", val))}
    hashes = source_hashes(graph, sources)
    manifest = {
        "type": "coldmemory", "version": 1, "id": ident, "scope": scope, "base": BASE,
        "built_at": int(time.time()), "cartridge": None,
        "sources": [{"kind": s.kind, "label": s.label, "root": s.root, "sha256": hashes[s.label]}
                    for s in sources],
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
        "counts": {"notes": len(graph), "train": len(train), "val": len(val),
                   "approved_notes": len(approved), "outdated_approved_notes": outdated},
        "skipped": dict(corpus.skipped)}
    if sign_key is not None:
        manifest["version"] = 2
        manifest["scope_signature"] = scope_keys.sign(manifest, sign_key)
    existed_before = (home / hashlib.sha256(encode(manifest)).hexdigest()).exists()
    revision = _publish(home, manifest, files)
    candidate = load(store, ident, revision)
    try:
        state, lost = _pointer(home), False
    except NotPrivate:
        raise
    except ValueError:
        state, lost = {"active": None, "previous": None}, True
    if verify is not None:
        try:
            verify(candidate, corpus)
        except Exception:
            if not existed_before and revision not in state.values():
                import shutil

                shutil.rmtree(home / revision, ignore_errors=True)
            raise
    try:
        live = load(store, ident, state["active"]) if state["active"] else None
    except NotPrivate:
        raise
    except (FileNotFoundError, ValueError, KeyError, TypeError):
        live = None
    if state["active"] != revision and not (live and live.trained):
        readable = live or state["active"] and _built_at(home / state["active"]) is not None
        _swap(home, revision, state["active"] if readable else None)
        if not lost:
            _prune(home)
    return candidate


def compile_bundle(store, ident, sources, scope="private", *, sign_key=None, policy=None, allow_overwrite=True,
                   verify=None, training=False):
    """Build a revision. It goes live at once unless that would replace live weights with none."""
    slug(scope)
    if scope != "private" and sign_key is None:
        raise ValueError("non-private compilation requires a scope signing key")
    home = _home(store, ident, create=True)
    if any(Path(s.root) in (home, *home.parents) for s in sources):
        raise ValueError("the store must be outside every source folder")
    with _locked(home):
        return _compile_bundle_locked(store, ident, sources, scope, sign_key=sign_key, policy=policy,
                                      allow_overwrite=allow_overwrite, verify=verify, training=training)


def attach(store, ident, revision, trained, key, creator, release="1.0.0", license=PRIVATE, *, scope_key=None):
    """Sign trained weights into a new revision. Activating it is a separate step.

    The default `private-local` license marks a `memory` cartridge that must not leave the owner's machines.
    An open license name makes a shareable `expert` cartridge that today's v2 hosts accept."""
    home = _home(store, ident)
    trained = Path(trained)
    if not re.fullmatch(r"(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}", release):
        raise ValueError("release must look like 1.0.0")
    if license != PRIVATE and license not in OPEN_LICENSES:
        raise ValueError(f"license must be {PRIVATE} or one of {', '.join(OPEN_LICENSES)}")
    kind, notice = ("memory", PRIVATE_NOTICE) if license == PRIVATE else ("expert", f"Adapter license: {license}.\n")
    with _locked(home):
        source = load(store, ident, revision)
        if source.manifest["version"] == 2:
            if scope_key is None:
                raise ValueError("signed revision requires its scope signing key")
            scope_keys.verify(source.manifest, {source.manifest["scope"]: scope_keys.public_der(scope_key, private=True)})
        receipt = json.loads((trained / "receipt.json").read_bytes())
        if receipt["train_sha256"] != source.manifest["files"]["train.jsonl"]:
            raise ValueError("these weights were trained on a different revision")
        if receipt["base_model"] != source.manifest["base"]:
            raise ValueError("these weights use a different base model")
        base = receipt["base"]
        if base.keys() != {"sha256", "runtime_sha256", "architecture"}:
            raise ValueError("the receipt needs base, runtime and architecture pins")
        _hex(base["sha256"]), _hex(base["runtime_sha256"])

        import shutil
        import subprocess
        import tempfile

        stage = Path(tempfile.mkdtemp(prefix=".stage-", dir=home))
        try:
            cold = stage / f"{ident}.cold"
            cold.mkdir(mode=0o700)
            with open(trained / "adapter.gguf", "rb") as inp, \
                    open(os.open(cold / "adapter.gguf", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
                shutil.copyfileobj(inp, out, 1 << 20)
                out.flush()
                os.fsync(out.fileno())
            if sha256_file(cold / "adapter.gguf") != receipt["adapter_sha256"]:
                raise ValueError("adapter.gguf does not match its receipt")
            _write(cold / "LICENSE.txt", notice.encode())
            _write(cold / "NOTICE.txt", f"Base model: {BASE['model']} (Apache-2.0).\n{notice}".encode())
            _write(cold / "manifest.v2.json", encode({
                "type": "coldvoice-cartridge", "version": 2, "id": ident, "release": release,
                "creator": slug(creator), "kind": kind, "parent_sha256": None,
                "registers": ["memory"], "plugins": [], "base": base,
                "license": {"adapter": license, "base": "Apache-2.0", "commercial_safe": False,
                            "rights_sha256": sha256_file(cold / "NOTICE.txt")},
                "files": {name: {"bytes": (cold / name).stat().st_size, "sha256": sha256_file(cold / name)}
                          for name in PAYLOAD}}))
            signature = subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(Path(key).absolute()),
                 "-in", str(cold / "manifest.v2.json")], capture_output=True)
            if signature.returncode or len(signature.stdout) != 64:
                raise ValueError("openssl could not sign with that Ed25519 key")
            _write(cold / "manifest.v2.sig", signature.stdout)
            manifest = source.manifest | {"cartridge": sha256_file(cold / "manifest.v2.json")}
            if source.manifest["version"] == 2:
                manifest["scope_signature"] = scope_keys.sign(manifest, scope_key)
            files = {name: (source.path / name).read_bytes() for name in FILES - {"memory.json"}}
            return load(store, ident, _publish(home, manifest, files, cold), weights=True)
        finally:
            shutil.rmtree(stage, ignore_errors=True)


def activate(store, ident, revision=None):
    """Make a revision live after a full check. With no revision, go back to the previous one."""
    home = _home(store, ident)
    with _locked(home):
        state = _pointer(home)
        revision = revision or state["previous"]
        if not revision:
            raise ValueError("there is no previous revision")
        bundle = load(store, ident, revision, weights=True)
        if revision != state["active"]:
            _swap(home, revision, state["active"])
            _prune(home)
    warm_index(bundle)
    return bundle


def warm_index(bundle, corpus=None):
    """Build a live bundle's on-disk search index now, so the first hook or query after it goes live is fast.
    With `corpus`, the refreshed notes the bundle was compiled from, they are not walked and linked a second time.
    Best effort: a bundle that cannot be indexed here is indexed by its first query instead."""
    from .verifier import Engine

    try:
        engine = Engine(bundle)
        engine._hybrid = None
        try:
            if corpus is None or not engine._index_changes(corpus) or any(s.kind == "repo" for s in bundle.sources):
                engine.refresh()
        finally:
            engine.close()
    except Exception:
        pass


def _built_at(path):
    """When a revision was built, or None when its manifest is damaged or gone."""
    try:
        return json.loads((path / "memory.json").read_bytes())["built_at"]
    except (FileNotFoundError, ValueError, KeyError, TypeError):
        return None


def _prune(home):
    """Remove revisions older than the previous one, and damaged ones the pointer no longer names."""
    import shutil

    keep = {r for r in _pointer(home).values() if r}
    built = {p.name: _built_at(p) for p in home.iterdir() if HEX.fullmatch(p.name)}
    cutoff = min((built[r] for r in keep if built.get(r) is not None), default=None)
    pruned = []
    for name, when in built.items():
        if name not in keep and (when is None or cutoff is not None and when < cutoff):
            shutil.rmtree(home / name)
            pruned.append(name)
    if pruned:
        from .disk_index import prune_bundle_indexes
        prune_bundle_indexes(home, pruned)


def freshness(bundle, corpus):
    now, then = {k: n.sha256 for k, n in corpus.notes.items()}, bundle.graph
    return {"added": sorted(now.keys() - then.keys()), "deleted": sorted(then.keys() - now.keys()),
            "changed": sorted(k for k in now.keys() & then.keys() if now[k] != then[k]["sha256"])}


def _read_queue(home):
    entries = {}
    try:
        _check_private(home / "queue.jsonl")
        lines = (home / "queue.jsonl").read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if "approve" in row:
            target = entries.get(row["approve"])
            if target is not None:
                target["approved"] = True
                target["rejected"] = False
                target["status"] = "approved"
                target.pop("rejected_reason", None)
                if row.get("scope"):
                    scopes = list(target.get("_approved_scopes", ()))
                    if row["scope"] not in scopes:
                        scopes.append(str(row["scope"]))
                    target["_approved_scopes"] = scopes
        elif "reject" in row:
            target = entries.get(row["reject"])
            if target is not None:
                target["approved"] = False
                target["rejected"] = True
                target["status"] = "rejected"
                if row.get("reason"):
                    target["rejected_reason"] = str(row["reason"])
        else:
            entries[row["id"]] = row | {"approved": False, "rejected": False, "status": "waiting"}
    return list(entries.values())


def _torn(fd):
    """True when an append-only log ends in a half-written line: a crash or a full disk cut its last write."""
    size = os.fstat(fd).st_size
    return bool(size) and os.pread(fd, 1, size - 1) != b"\n"


def _append(home, row, name="queue.jsonl"):
    with open(os.open(home / name, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600), "ab") as out:
        _check_private(home / name)
        out.write((b"\n" if _torn(out.fileno()) else b"") + encode(row) + b"\n")
        out.flush()
        os.fsync(out.fileno())


def read_queue(store, ident):
    home = _home(store, ident)
    with _locked(home):
        return [_public_entry(e) for e in _read_queue(home)]


def record_note(store, ident, title, decision, sources):
    """Queue a note. It cannot reach training until the owner approves it."""
    home = _home(store, ident)
    entry = {"title": " ".join(scrub(title).split()), "decision": " ".join(scrub(decision).split()),
             "sources": sources}
    entry["id"] = hashlib.sha256(encode(entry)).hexdigest()[:16]
    with _locked(home):
        known = _read_queue(home)
        if any(e["id"] == entry["id"] for e in known):
            return entry["id"]
        if sum(not e["approved"] and not e.get("rejected") for e in known) >= 500:
            raise ValueError("500 notes are waiting for review; approve or reject some first")
        _append(home, entry | {"recorded_at": int(time.time())})
    return entry["id"]


def _promotable_scope(home):
    """Return 'private' only when the bundle is an unsigned local private bundle; None for signed/non-private bundles."""
    try:
        active = _pointer(home)["active"]
        if not active:
            return "private"
        manifest = json.loads((home / _hex(active) / "memory.json").read_bytes())
        if manifest.get("scope") != "private" or manifest.get("version") != 1 or "scope_signature" in manifest:
            return None
        return "private"
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _ledger_book(store, scope):
    """The ledger folder for `scope`; None for the public scope."""
    from . import ledger

    try:
        return ledger.book(store, scope)
    except ValueError:
        return None


def _note_key(ident, entry_id):
    return f"note-{hashlib.sha256(f'{ident}:{entry_id}'.encode()).hexdigest()[:16]}"


def _promote_one(store, ident, home, entry):
    """Put one approved note in the local unsigned private ledger; returns promoted scope or None."""
    from . import ledger

    scope = _promotable_scope(home)
    if scope is None:
        return None
    folder = _ledger_book(store, scope)
    if folder is None:
        return None
    ledger.decide(folder, _note_key(ident, entry["id"]), f"{entry['title']}: {entry['decision']}",
                  source=f"approved:{ident}:{entry['id']}")
    return scope


def _retract(store, ident, home, entry_id, scopes=()):
    from . import ledger

    key = _note_key(ident, entry_id)
    cur = _promotable_scope(home)
    targets = list(dict.fromkeys([*scopes, *([cur] if cur else [])]))
    for scope in targets:
        folder = _ledger_book(store, scope)
        if folder is not None:
            try:
                ledger.forget(folder, key)
            except FileNotFoundError:
                pass


def _public_entry(entry):
    return {k: v for k, v in entry.items() if not k.startswith("_")}


def _approve_entry_locked(store, ident, home, entry):
    was_approved = bool(entry["approved"])
    scope = _promote_one(store, ident, home, entry)
    if not was_approved or (scope and scope not in entry.get("_approved_scopes", ())):
        payload = {"approve": entry["id"]}
        if scope:
            payload["scope"] = scope
        try:
            _append(home, payload)
        except Exception:
            if scope and not was_approved:
                _retract(store, ident, home, entry["id"], (scope,))
            raise
        entry = {**entry, "approved": True, "rejected": False, "status": "approved"}
        entry.pop("rejected_reason", None)
    return _public_entry(entry)


def approve(store, ident, entry_id):
    home = _home(store, ident)
    with _locked(home):
        entry = next((e for e in _read_queue(home) if e["id"] == entry_id), None)
        if entry is None:
            raise ValueError("no recorded note has that id")
        return _approve_entry_locked(store, ident, home, entry)


def reject(store, ident, entry_id, reason=""):
    """Reject a queued note so it stays out of pending review and training while preserving audit history."""
    home = _home(store, ident)
    clean_reason = " ".join(scrub(str(reason)).split())[:240] if reason else ""
    with _locked(home):
        entry = next((e for e in _read_queue(home) if e["id"] == entry_id), None)
        if entry is None:
            raise ValueError("no recorded note has that id")
        _retract(store, ident, home, entry_id, entry.get("_approved_scopes", ()))
        if not entry["rejected"] or (clean_reason and entry.get("rejected_reason", "") != clean_reason):
            payload = {"reject": entry_id}
            if clean_reason:
                payload["reason"] = clean_reason
            _append(home, payload)
            entry = {**entry, "approved": False, "rejected": True, "status": "rejected"}
            if clean_reason:
                entry["rejected_reason"] = clean_reason
        return _public_entry(entry)


def approve_all(store, ident):
    """Approve every waiting (not yet approved or rejected) note in one cartridge queue."""
    home = _home(store, ident)
    with _locked(home):
        waiting = [e for e in _read_queue(home) if not e["approved"] and not e.get("rejected")]
        return [_approve_entry_locked(store, ident, home, entry) for entry in waiting]
