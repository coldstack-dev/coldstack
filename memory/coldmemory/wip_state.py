"""Compaction-proof local WIP state: open tasks and recorded test status in 0600 JSON files.

Stores per-project or per-session work-in-progress state inside <store>/_ledger/<scope>/wip/ using pure
Python stdlib, atomic 0600 writes, and secret scrubbing. Used by PreCompact/PostCompact hooks to preserve
unfinished tasks across context compaction within the 150-token budget, and by `coldmemory handoff` to
carry live WIP state across Claude Code, Codex, and Antigravity.
"""

import hashlib
import json
import os
import re
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path

from . import init_cmd, ledger, redact
from .cartridge_spec import _check_private

WIP_DIR = "wip"
VALID_STATUSES = ("open", "in_progress", "done")
_STATUS_MAP = {
    "open": "open",
    "todo": "open",
    "pending": "open",
    "in_progress": "in_progress",
    "in-progress": "in_progress",
    "active": "in_progress",
    "doing": "in_progress",
    "wip": "in_progress",
    "done": "done",
    "completed": "done",
    "complete": "done",
    "closed": "done",
    "cancelled": "done",
    "canceled": "done",
}
_REF_NAME_RE = re.compile(r"^proj-[0-9a-f]{24}\.json$")
_TASK_ID_RE = re.compile(r"^[Tt]?(\d+)$")
_FAILED_NODE_RE = re.compile(r"^(?:FAILED|ERROR)\s+(?!\()([^\s]+)", re.M)
_PYTEST_COUNT_RE = re.compile(r"\b(\d+)\s+(passed|failed|errors?|xfailed|xpassed|skipped)\b", re.I)
_UNITTEST_RAN_RE = re.compile(r"^Ran\s+(\d+)\s+tests?\b", re.M)
_UNITTEST_FAIL_RE = re.compile(r"^(?:FAILED|OK)\b.*$", re.M)
_UNITTEST_FAIL_HEADER_RE = re.compile(r"^(?:FAIL|ERROR):\s+([A-Za-z0-9_.\-/:]+)(?:\s+\(([^)]+)\))?", re.M)
_UNITTEST_COUNT_RE = re.compile(r"\b(failures|errors|skipped|expected failures|unexpected successes)=(\d+)\b", re.I)
_TOOL_RESULT_TASK_ID_RE = re.compile(r"(?:task\s*#?\s*|task_?id[\s:=]+)(\d+)", re.I)
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$")
_TEST_STATUS_KEYS = frozenset({"summary", "command", "passed", "failed", "expected_fail", "unexpected_fail", "updated_at"})
MAX_TEXT_CHARS = 240
MAX_TASKS_STORED = 200
MAX_EXPECTED_FAIL = 50
PRECOMPACT_BYTES = 262144
COMPACT_HEADER = "Open tasks (resume after compact):"
_STATE_CACHE = {}
_STATE_CACHE_MAX = 128


def _now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _valid_iso_ts(value, default=None):
    """Return a validated ISO-8601 timestamp string; reject and replace arbitrary or secret-bearing strings."""
    fallback = _now_iso() if default is None else default
    if not isinstance(value, str):
        return fallback
    raw = value.strip()
    if not raw or not _ISO_TS_RE.fullmatch(raw):
        return fallback
    try:
        datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return fallback
    return raw


def _clean(text, limit=MAX_TEXT_CHARS):
    if not isinstance(text, str):
        return ""
    cleaned = " ".join(redact.scrub(text).replace("\u2014", "-").split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(1, limit - 3)].rstrip() + "..."


def _norm_text(text):
    return " ".join(str(text or "").casefold().split())


def _normalize_status(value, default="open"):
    if isinstance(value, bool):
        return "done" if value else "open"
    if not isinstance(value, str):
        return default
    return _STATUS_MAP.get(value.strip().casefold(), default)


def project_root(cwd):
    """Fast pure-Python git checkout/worktree root (or realpath(cwd)) with zero subprocesses."""
    raw = os.path.realpath(os.path.expanduser(str(cwd)))
    cur = raw if os.path.isdir(raw) else os.path.dirname(raw)
    if not cur:
        return raw
    probe = cur
    while True:
        if os.path.exists(os.path.join(probe, ".git")):
            return probe
        parent = os.path.dirname(probe)
        if parent == probe:
            return cur
        probe = parent


def _key_hash(raw):
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _wip_dir(folder):
    return Path(folder) / WIP_DIR


def _proj_path(folder, cwd):
    return _wip_dir(folder) / f"proj-{_key_hash(project_root(cwd))}.json"


def _sess_path(folder, session):
    return _wip_dir(folder) / f"sess-{_key_hash(str(session))}.json"


def _empty_state(*, project_path=None, session_id=None):
    return {
        "version": 1,
        "updated_at": _now_iso(),
        "project_root": project_path,
        "session_id": session_id,
        "next_id": 1,
        "tasks": [],
        "test_status": None,
    }


def _check_wip_dir(folder):
    """True only when folder and folder/wip are private non-symlink 0700 directories."""
    folder = Path(folder)
    try:
        _check_private(folder, directory=True)
        wdir = _wip_dir(folder)
        if not wdir.exists() and not wdir.is_symlink():
            return False
        _check_private(wdir, directory=True)
    except (OSError, ValueError):
        return False
    return True


def _open_private_fd(path):
    """Open an existing 0600 regular non-symlink file with O_NOFOLLOW|O_NONBLOCK and validate via fstat(fd)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None, None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.getuid():
            os.close(fd)
            return None, None
        return fd, info
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None, None


def _read_raw(path):
    fd, _ = _open_private_fd(path)
    if fd is None:
        return None
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            data = json.loads(stream.read())
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _read_cached_entry(path):
    """TOCTOU-safe, 0600-checked, (ino, mtime_ns, size)-cached reader returning (ref_name_or_None, state_or_None)."""
    fd, info = _open_private_fd(path)
    if fd is None:
        _STATE_CACHE.pop(str(path), None)
        return None, None
    key = str(path)
    sig = (info.st_ino, info.st_mtime_ns, info.st_size)
    cached = _STATE_CACHE.get(key)
    if cached is not None and cached[0] == sig:
        try:
            os.close(fd)
        except OSError:
            pass
        return cached[1], cached[2]
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            data = json.loads(stream.read())
    except (OSError, ValueError, UnicodeDecodeError):
        return None, None
    if not isinstance(data, dict):
        return None, None
    ref = data.get("ref")
    if isinstance(ref, str) and _REF_NAME_RE.fullmatch(ref):
        result = (ref, None)
    else:
        result = (None, _normalize_state(data))
    if len(_STATE_CACHE) >= _STATE_CACHE_MAX:
        _STATE_CACHE.clear()
    _STATE_CACHE[key] = (sig, result[0], result[1])
    return result


def _write_raw(path, data):
    _check_private(path.parent.parent, directory=True)
    ledger._mkdir(path.parent)
    if path.exists() or path.is_symlink():
        _check_private(path)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
        os.replace(tmp, path)
        _STATE_CACHE.pop(str(path), None)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _valid_session(session):
    return isinstance(session, str) and bool(session.strip()) and session.strip() not in ("default", "cli")


def _resolve_write_target(folder, *, cwd=None, session=None):
    """Return (primary_path, ref_path_or_None, project_path_or_None, session_id_or_None)."""
    sess = session.strip() if _valid_session(session) else None
    if cwd is not None and str(cwd).strip():
        root = project_root(cwd)
        primary = _proj_path(folder, root)
        ref = _sess_path(folder, sess) if sess else None
        return primary, ref, root, sess
    if sess:
        return _sess_path(folder, sess), None, None, sess
    root = project_root(os.getcwd())
    return _proj_path(folder, root), None, root, None


def _absorb_standalone_session(state, ref_raw, *, default_session=None):
    """Merge a standalone session file's tasks and test_status into project state with unique IDs."""
    if not isinstance(ref_raw, dict) or ref_raw.get("ref"):
        return False
    sess_state = _normalize_state(ref_raw, session_id=default_session)
    changed = False

    used_ids = {t["id"].upper() for t in state["tasks"]}
    by_norm = {}
    for t in state["tasks"]:
        norm_k = _norm_text(t["text"])
        if norm_k not in by_norm or t.get("session_id") == default_session:
            by_norm[norm_k] = t

    for stask in sess_state["tasks"]:
        norm = _norm_text(stask["text"])
        if not norm:
            continue
        existing = by_norm.get(norm)
        if existing is not None and existing.get("session_id") in (None, stask.get("session_id"), default_session):
            if stask.get("native_id") and not existing.get("native_id"):
                existing["native_id"] = stask["native_id"]
                changed = True
            if stask["updated_at"] > existing["updated_at"]:
                existing["status"] = stask["status"]
                existing["updated_at"] = stask["updated_at"]
                changed = True
            continue
        merged_task = dict(stask)
        if merged_task["id"].upper() in used_ids:
            while f"T{state['next_id']}" in used_ids:
                state["next_id"] += 1
            merged_task["id"] = f"T{state['next_id']}"
            state["next_id"] += 1
        else:
            m = _TASK_ID_RE.match(merged_task["id"])
            if m:
                state["next_id"] = max(state["next_id"], int(m.group(1)) + 1)
        used_ids.add(merged_task["id"].upper())
        state["tasks"].append(merged_task)
        by_norm[norm] = merged_task
        changed = True

    sess_ts = sess_state.get("test_status")
    if sess_ts:
        proj_ts = state.get("test_status")
        if proj_ts is None:
            state["test_status"] = dict(sess_ts)
            changed = True
        else:
            # Always union expected_fail across both files so standalone expected failures survive newer project runs.
            sess_newer = sess_ts.get("updated_at", "") >= proj_ts.get("updated_at", "")
            base = dict(sess_ts if sess_newer else proj_ts)
            other = proj_ts if sess_newer else sess_ts
            merged_exp = list(base.get("expected_fail") or [])
            for pat in other.get("expected_fail") or ():
                if not any(_matches_expected(pat, [e]) for e in merged_exp):
                    merged_exp.append(pat)
            base["expected_fail"] = merged_exp[:MAX_EXPECTED_FAIL]
            if base["expected_fail"] and base.get("unexpected_fail"):
                base["unexpected_fail"] = [
                    u for u in base["unexpected_fail"] if not _matches_expected(u, base["expected_fail"])
                ]
            if base != proj_ts:
                state["test_status"] = base
                changed = True
    if changed:
        state["tasks"] = _trim_tasks(state["tasks"])
    return changed


def _resolve_locked_target(folder, primary, ref=None, *, fallback_standalone_ref=False):
    """Under ledger._locked, follow any valid session->project ref so mutations share one owner.

    Each individual file uses temp+os.replace; migrating a standalone session into a project file is a
    locked two-file sequence (project file written first, then session ref written; if interrupted in
    between, readers merge both files safely).
    """
    wdir = _wip_dir(folder)
    if wdir.exists() or wdir.is_symlink():
        _check_private(wdir, directory=True)
    raw = _read_raw(primary)
    if isinstance(raw, dict) and isinstance(raw.get("ref"), str) and _REF_NAME_RE.fullmatch(raw["ref"]):
        target = wdir / raw["ref"]
        return target, None, _read_raw(target), None
    standalone_ref_raw = None
    if ref is not None:
        ref_raw = _read_raw(ref)
        if isinstance(ref_raw, dict) and not ref_raw.get("ref") and (ref_raw.get("tasks") or ref_raw.get("test_status")):
            if fallback_standalone_ref and raw is None:
                return ref, None, ref_raw, None
            standalone_ref_raw = ref_raw
    return primary, ref, raw, standalone_ref_raw


def _link_session_ref(ref_path, primary_name, *, absorbed=False):
    if ref_path is None:
        return
    existing = _read_raw(ref_path)
    # Never overwrite an unabsorbed standalone session file that owns tasks or test_status.
    if not absorbed and isinstance(existing, dict) and not existing.get("ref") and (
        existing.get("tasks") or existing.get("test_status")
    ):
        return
    if isinstance(existing, dict) and existing.get("ref") == primary_name:
        return
    _write_raw(ref_path, {"version": 1, "ref": primary_name, "updated_at": _now_iso()})


def _sanitize_task(raw, fallback_id="T1"):
    if not isinstance(raw, dict):
        return None
    text = _clean(raw.get("text", ""))
    if not text:
        return None
    tid = _clean(str(raw.get("id") or fallback_id), 16) or fallback_id
    status = _normalize_status(raw.get("status", "open"))
    now = _now_iso()
    task = {
        "id": tid,
        "text": text,
        "status": status,
        "added_at": _valid_iso_ts(raw.get("added_at"), now),
        "updated_at": _valid_iso_ts(raw.get("updated_at"), now),
        "source": _clean(str(raw.get("source") or "cli"), 32) or "cli",
    }
    raw_sess = raw.get("session_id")
    if isinstance(raw_sess, str) and raw_sess.strip():
        task["session_id"] = _clean(raw_sess, 128)
    raw_native = raw.get("native_id")
    if raw_native is not None and str(raw_native).strip():
        task["native_id"] = _clean(str(raw_native), 64)
    return task


def _sanitize_test_status(raw):
    if not isinstance(raw, dict):
        return None
    filtered = {k: raw[k] for k in _TEST_STATUS_KEYS if k in raw}
    summary = _clean(filtered.get("summary", ""))
    command = _clean(filtered.get("command", ""), 160)
    expected = []
    seen = set()
    raw_expected = filtered.get("expected_fail")
    if isinstance(raw_expected, (list, tuple)):
        for item in raw_expected:
            clean = _clean(str(item), 180)
            if clean and clean not in seen:
                seen.add(clean)
                expected.append(clean)
                if len(expected) >= MAX_EXPECTED_FAIL:
                    break
    unexpected = []
    seen_u = set()
    raw_unexpected = filtered.get("unexpected_fail")
    if isinstance(raw_unexpected, (list, tuple)):
        for item in raw_unexpected:
            clean = _clean(str(item), 180)
            if clean and clean not in seen_u and clean not in seen:
                seen_u.add(clean)
                unexpected.append(clean)
                if len(unexpected) >= MAX_EXPECTED_FAIL:
                    break
    passed = filtered.get("passed")
    failed = filtered.get("failed")
    passed = int(passed) if isinstance(passed, int) and not isinstance(passed, bool) and passed >= 0 else None
    failed = int(failed) if isinstance(failed, int) and not isinstance(failed, bool) and failed >= 0 else None
    if not summary and not expected and not unexpected and passed is None and failed is None:
        return None
    return {
        "summary": summary,
        "command": command,
        "passed": passed,
        "failed": failed,
        "expected_fail": expected,
        "unexpected_fail": unexpected,
        "updated_at": _valid_iso_ts(filtered.get("updated_at")),
    }


def _normalize_state(raw, *, project_path=None, session_id=None):
    state = _empty_state(project_path=project_path, session_id=session_id)
    if not isinstance(raw, dict):
        return state
    state["updated_at"] = _valid_iso_ts(raw.get("updated_at"), state["updated_at"])
    proj_raw = raw.get("project_root") or project_path
    state["project_root"] = _clean(str(proj_raw), 400) if isinstance(proj_raw, str) and proj_raw.strip() else None
    sess_raw = raw.get("session_id") or session_id
    state["session_id"] = _clean(str(sess_raw), 128) if isinstance(sess_raw, str) and sess_raw.strip() else None
    tasks = []
    max_num = 0
    for idx, item in enumerate(raw.get("tasks") or (), 1):
        clean = _sanitize_task(item, f"T{idx}")
        if clean is None:
            continue
        m = _TASK_ID_RE.match(clean["id"])
        if m:
            max_num = max(max_num, int(m.group(1)))
        tasks.append(clean)
    next_id = raw.get("next_id")
    state["next_id"] = max(max_num + 1, int(next_id) if isinstance(next_id, int) and next_id > 0 else 1)
    state["tasks"] = tasks[-MAX_TASKS_STORED:]
    state["test_status"] = _sanitize_test_status(raw.get("test_status"))
    return state


def _trim_tasks(tasks):
    if len(tasks) <= MAX_TASKS_STORED:
        return tasks
    active = [t for t in tasks if t["status"] != "done"]
    done = [t for t in tasks if t["status"] == "done"]
    keep_done = max(0, MAX_TASKS_STORED - len(active))
    return (done[-keep_done:] if keep_done else []) + active[-MAX_TASKS_STORED:]


def _merge_states(states):
    valid = [s for s in states if s is not None]
    if not valid:
        return _empty_state()
    if len(valid) == 1:
        return valid[0]
    merged = _normalize_state(valid[0])
    for extra in valid[1:]:
        _absorb_standalone_session(merged, extra, default_session=extra.get("session_id"))
        if extra.get("updated_at", "") > merged["updated_at"]:
            merged["updated_at"] = extra["updated_at"]
        if not merged.get("project_root") and extra.get("project_root"):
            merged["project_root"] = extra["project_root"]
        if not merged.get("session_id") and extra.get("session_id"):
            merged["session_id"] = extra["session_id"]
    return merged


def _clone_state(state):
    return {
        **state,
        "tasks": [dict(t) for t in state["tasks"]],
        "test_status": (
            {
                **state["test_status"],
                "expected_fail": list(state["test_status"]["expected_fail"]),
                "unexpected_fail": list(state["test_status"]["unexpected_fail"]),
            }
            if state.get("test_status")
            else None
        ),
    }


def load_wip(folder, *, cwd=None, session=None):
    """Read merged WIP state for project/session. Fast ~0.01ms exit when no wip dir exists."""
    if not _check_wip_dir(folder):
        return _empty_state()
    wdir = _wip_dir(folder)
    paths = []
    seen = set()
    if cwd is not None and str(cwd).strip():
        p = _proj_path(folder, cwd)
        paths.append(p)
        seen.add(p)
    if _valid_session(session):
        sp = _sess_path(folder, session.strip())
        if sp not in seen:
            paths.append(sp)
            seen.add(sp)
    if not paths:
        return _empty_state()
    loaded = []
    seen_targets = set()
    for p in paths:
        ref, state = _read_cached_entry(p)
        target = p
        if ref is not None:
            target = wdir / ref
            if target in seen_targets:
                continue
            _, state = _read_cached_entry(target)
        if state is None or target in seen_targets:
            continue
        seen_targets.add(target)
        loaded.append(_clone_state(state))
    return _merge_states(loaded)


def open_tasks(folder, *, cwd=None, session=None):
    """Active unfinished tasks (in_progress first, then open)."""
    state = load_wip(folder, cwd=cwd, session=session)
    active = [t for t in state["tasks"] if t["status"] in ("open", "in_progress")]
    return sorted(active, key=lambda t: 0 if t["status"] == "in_progress" else 1)


def add_task(folder, text, *, status="open", cwd=None, session=None, source="cli"):
    """Add an open or in_progress task to the 0600 WIP state file. Returns (task, created, path)."""
    clean = _clean(text)
    if not clean:
        raise ValueError("task description cannot be empty")
    norm_status = _normalize_status(status, default="")
    if norm_status not in ("open", "in_progress"):
        raise ValueError(f"status must be 'open' or 'in_progress' (got {status!r})")
    folder = Path(folder)
    ledger._mkdir(folder)
    primary, ref, proj, sess = _resolve_write_target(folder, cwd=cwd, session=session)
    with ledger._locked(folder):
        target, link_ref, raw, standalone_ref_raw = _resolve_locked_target(folder, primary, ref)
        state = _normalize_state(raw, project_path=proj, session_id=sess)
        absorbed = _absorb_standalone_session(state, standalone_ref_raw, default_session=sess)
        norm = _norm_text(clean)
        now = _now_iso()
        for task in state["tasks"]:
            if _norm_text(task["text"]) == norm and task["status"] != "done":
                task["status"] = norm_status
                task["updated_at"] = now
                state["updated_at"] = now
                _write_raw(target, state)
                _link_session_ref(link_ref, target.name, absorbed=absorbed)
                return dict(task), False, target
        tid = f"T{state['next_id']}"
        state["next_id"] += 1
        task = {
            "id": tid,
            "text": clean,
            "status": norm_status,
            "added_at": now,
            "updated_at": now,
            "source": _clean(source, 32) or "cli",
        }
        if sess:
            task["session_id"] = sess
        state["tasks"].append(task)
        state["tasks"] = _trim_tasks(state["tasks"])
        state["updated_at"] = now
        _write_raw(target, state)
        _link_session_ref(link_ref, target.name, absorbed=absorbed)
        return dict(task), True, target


def _match_task(tasks, target, *, active_only=False):
    needle = str(target or "").strip()
    if not needle:
        return None
    m = _TASK_ID_RE.fullmatch(needle)
    norm_id = f"T{int(m.group(1))}" if m else None
    norm_text = _norm_text(needle)
    pool = [t for t in tasks if (not active_only or t["status"] != "done")]
    for task in pool:
        if norm_id and task["id"].upper() == norm_id:
            return task
    for task in pool:
        if _norm_text(task["text"]) == norm_text:
            return task
    return None


def set_task_status(folder, target, status, *, cwd=None, session=None):
    """Update a task's status (open, in_progress, done). Returns (task, path)."""
    norm_status = _normalize_status(status, default="")
    if norm_status not in VALID_STATUSES:
        raise ValueError(f"invalid status {status!r}; expected open, in_progress, or done")
    folder = Path(folder)
    ledger._mkdir(folder)
    primary, ref, proj, sess = _resolve_write_target(folder, cwd=cwd, session=session)
    with ledger._locked(folder):
        target_path, link_ref, raw, standalone_ref_raw = _resolve_locked_target(
            folder, primary, ref, fallback_standalone_ref=True
        )
        state = _normalize_state(raw, project_path=proj, session_id=sess)
        absorbed = _absorb_standalone_session(state, standalone_ref_raw, default_session=sess)
        match = _match_task(state["tasks"], target, active_only=(norm_status == "done"))
        if match is None:
            match = _match_task(state["tasks"], target, active_only=False)
        if match is None:
            raise ValueError(f"no task matching {target!r}")
        now = _now_iso()
        match["status"] = norm_status
        match["updated_at"] = now
        state["updated_at"] = now
        _write_raw(target_path, state)
        _link_session_ref(link_ref, target_path.name, absorbed=absorbed)
        return dict(match), target_path


def complete_task(folder, target, *, cwd=None, session=None):
    """Mark a task done by ID (T1 or 1) or exact text."""
    return set_task_status(folder, target, "done", cwd=cwd, session=session)


def clear_tasks(folder, *, done_only=False, cwd=None, session=None):
    """Remove done tasks (or all tasks when done_only=False). Returns count removed."""
    folder = Path(folder)
    if not _check_wip_dir(folder):
        return 0
    primary, ref, proj, sess = _resolve_write_target(folder, cwd=cwd, session=session)
    with ledger._locked(folder):
        target, link_ref, raw, standalone_ref_raw = _resolve_locked_target(
            folder, primary, ref, fallback_standalone_ref=True
        )
        if raw is None and standalone_ref_raw is None:
            return 0
        state = _normalize_state(raw, project_path=proj, session_id=sess)
        absorbed = _absorb_standalone_session(state, standalone_ref_raw, default_session=sess)
        before = len(state["tasks"])
        if done_only:
            state["tasks"] = [t for t in state["tasks"] if t["status"] != "done"]
        else:
            state["tasks"] = []
        removed = before - len(state["tasks"])
        if removed or absorbed:
            state["updated_at"] = _now_iso()
            _write_raw(target, state)
            _link_session_ref(link_ref, target.name, absorbed=absorbed)
        return removed


def _matches_expected(nodeid, expected_list):
    norm = nodeid.strip()
    for pat in expected_list:
        p = pat.strip()
        if not p:
            continue
        if (
            norm == p
            or norm.endswith("::" + p)
            or p.endswith("::" + norm)
            or norm.endswith("." + p)
            or p.endswith("." + norm)
        ):
            return True
    return False


def parse_test_log(text, *, expected_fail=()):
    """Extract compact passed/failed counts and expected vs unexpected failures from pytest/unittest output."""
    scrubbed = redact.scrub(str(text or "")).replace("\u2014", "-")
    expected_clean = []
    for item in expected_fail or ():
        c = _clean(str(item), 180)
        if c and c not in expected_clean:
            expected_clean.append(c)

    failing_nodes = []
    for m in _FAILED_NODE_RE.finditer(scrubbed):
        node = _clean(m.group(1), 180)
        if node and node not in failing_nodes:
            failing_nodes.append(node)
    for m in _UNITTEST_FAIL_HEADER_RE.finditer(scrubbed):
        method = _clean(m.group(1), 120)
        paren = _clean(m.group(2) or "", 160)
        if paren and method:
            node = paren if paren.endswith("." + method) or paren == method else f"{paren}.{method}"
        else:
            node = paren or method
        if node and node not in failing_nodes:
            failing_nodes.append(node)

    counts = {}
    for line in reversed(scrubbed.splitlines()):
        found = _PYTEST_COUNT_RE.findall(line)
        if found:
            for num, label in found:
                key = label.lower().rstrip("s")
                if key == "error":
                    key = "errors"
                counts[key] = int(num)
            break

    passed = counts.get("passed")
    failed = counts.get("failed", 0) + counts.get("errors", 0) if ("failed" in counts or "errors" in counts) else None
    if failed is None and passed is not None and not failing_nodes:
        failed = 0
    elif failed is None and failing_nodes:
        failed = len(failing_nodes)

    parts = []
    if passed is not None:
        parts.append(f"{passed} passed")
    if failed is not None and failed > 0:
        parts.append(f"{failed} failed")
    for extra in ("xfailed", "xpassed", "skipped"):
        if extra in counts:
            parts.append(f"{counts[extra]} {extra}")
    summary = ", ".join(parts)

    if not counts:
        m_ran = _UNITTEST_RAN_RE.search(scrubbed)
        m_res = _UNITTEST_FAIL_RE.search(scrubbed)
        if m_ran and m_res:
            ran_total = int(m_ran.group(1))
            res_line = m_res.group(0)
            ut_counts = {k.lower(): int(v) for k, v in _UNITTEST_COUNT_RE.findall(res_line)}
            if res_line.startswith("OK"):
                failed = 0
                skipped = ut_counts.get("skipped", 0) + ut_counts.get("expected failures", 0)
                passed = max(0, ran_total - skipped)
            else:
                failed = ut_counts.get("failures", 0) + ut_counts.get("errors", 0) + ut_counts.get("unexpected successes", 0)
                if failed == 0 and failing_nodes:
                    failed = len(failing_nodes)
                skipped = ut_counts.get("skipped", 0) + ut_counts.get("expected failures", 0)
                passed = max(0, ran_total - failed - skipped)
            summary = _clean(f"Ran {ran_total} tests: {res_line}", 160)
        elif not summary:
            non_empty = [ln.strip() for ln in scrubbed.splitlines() if ln.strip()]
            summary = _clean(non_empty[-1], 160) if non_empty else ""

    matched_expected = list(expected_clean)
    unexpected = []
    for node in failing_nodes:
        if _matches_expected(node, expected_clean):
            if not any(_matches_expected(node, [e]) for e in matched_expected):
                matched_expected.append(node)
        else:
            unexpected.append(node)

    return {
        "summary": summary,
        "passed": passed,
        "failed": failed,
        "expected_fail": matched_expected[:MAX_EXPECTED_FAIL],
        "unexpected_fail": unexpected[:MAX_EXPECTED_FAIL],
    }


def record_test_status(
    folder,
    *,
    summary=None,
    expected_fail=None,
    unexpected_fail=None,
    command=None,
    passed=None,
    failed=None,
    clear_expected_fail=False,
    replace_counts=False,
    cwd=None,
    session=None,
):
    """Persist redacted test status and expected-failing test list into the 0600 WIP state file."""
    folder = Path(folder)
    ledger._mkdir(folder)
    primary, ref, proj, sess = _resolve_write_target(folder, cwd=cwd, session=session)
    with ledger._locked(folder):
        target, link_ref, raw, standalone_ref_raw = _resolve_locked_target(folder, primary, ref)
        state = _normalize_state(raw, project_path=proj, session_id=sess)
        absorbed = _absorb_standalone_session(state, standalone_ref_raw, default_session=sess)
        prev = state.get("test_status") or {}
        now = _now_iso()

        if clear_expected_fail:
            new_expected = []
        elif expected_fail is not None:
            new_expected = list(expected_fail)
        else:
            new_expected = list(prev.get("expected_fail") or [])

        if unexpected_fail is not None:
            new_unexpected = list(unexpected_fail)
        elif replace_counts:
            new_unexpected = []
        else:
            new_unexpected = list(prev.get("unexpected_fail") or [])
        # Drop any test from unexpected_fail that is now explicitly marked expected_fail.
        if new_expected and new_unexpected:
            new_unexpected = [u for u in new_unexpected if not _matches_expected(u, new_expected)]

        new_passed = passed if (replace_counts or passed is not None) else prev.get("passed")
        new_failed = failed if (replace_counts or failed is not None) else prev.get("failed")

        merged = _sanitize_test_status({
            "summary": summary if summary is not None else prev.get("summary", ""),
            "command": command if command is not None else prev.get("command", ""),
            "passed": new_passed,
            "failed": new_failed,
            "expected_fail": new_expected,
            "unexpected_fail": new_unexpected,
            "updated_at": now,
        })
        state["test_status"] = merged
        state["updated_at"] = now
        _write_raw(target, state)
        _link_session_ref(link_ref, target.name, absorbed=absorbed)
        return merged, target


def _coerce_task_items(raw_list):
    if not isinstance(raw_list, list):
        return []
    items = []
    for entry in raw_list:
        if isinstance(entry, str):
            clean = _clean(entry)
            if clean:
                items.append({"text": clean, "status": "open"})
        elif isinstance(entry, dict):
            text = (
                entry.get("content")
                or entry.get("subject")
                or entry.get("text")
                or entry.get("title")
                or entry.get("step")
                or entry.get("task")
                or ""
            )
            clean = _clean(str(text)) if isinstance(text, str) else ""
            if not clean:
                continue
            if "status" in entry:
                status = _normalize_status(entry.get("status"))
            elif "done" in entry:
                status = _normalize_status(entry.get("done"))
            elif "completed" in entry:
                status = _normalize_status(entry.get("completed"))
            else:
                status = "open"
            items.append({"text": clean, "status": status})
    return items


def _extract_tool_result_task_id(content):
    """Extract a server-assigned task ID from a Claude TaskCreate tool_result payload."""
    if isinstance(content, dict):
        for key in ("taskId", "task_id", "id"):
            val = content.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()
        if isinstance(content.get("task"), dict):
            return _extract_tool_result_task_id(content["task"])
        return None
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict):
                found = _extract_tool_result_task_id(block.get("text") if block.get("type") == "text" else block)
                if found:
                    return found
            elif isinstance(block, str):
                found = _extract_tool_result_task_id(block)
                if found:
                    return found
        return None
    if isinstance(content, str):
        stripped = content.strip()
        if not stripped:
            return None
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                found = _extract_tool_result_task_id(parsed)
                if found:
                    return found
        m = _TOOL_RESULT_TASK_ID_RE.search(stripped)
        if m:
            return m.group(1)
        if stripped.isdigit():
            return stripped
    return None


def _extract_snapshot_list(raw_list):
    """Coerce a snapshot list; explicit empty [] clears, while nonempty all-malformed lists are ignored."""
    if not isinstance(raw_list, list):
        return [], False
    if len(raw_list) == 0:
        return [], True
    coerced = _coerce_task_items(raw_list)
    if not coerced:
        return [], False
    return coerced, True


def _apply_task_update(created_tasks, orphan_updates, tid, new_status, new_subject):
    if not tid:
        return
    if tid in created_tasks:
        if new_status is not None:
            created_tasks[tid]["status"] = _normalize_status(new_status)
        if new_subject:
            created_tasks[tid]["text"] = new_subject
        created_tasks[tid]["native_id"] = tid
        return
    # TaskCreate may have scrolled outside the transcript tail; preserve update by native_id for saved tasks.
    existing = orphan_updates.get(tid) or {"native_id": tid, "text": "", "status": None, "update_only": True}
    if new_status is not None:
        existing["status"] = _normalize_status(new_status)
    if new_subject:
        existing["text"] = new_subject
    orphan_updates[tid] = existing


def _extract_transcript_tasks(transcript_path, limit=PRECOMPACT_BYTES):
    """Read tail of a Claude Code or Codex JSONL transcript for TodoWrite, TaskCreate/Update, or update_plan."""
    if not isinstance(transcript_path, str) or not transcript_path.strip():
        return [], False
    try:
        with open(transcript_path, "rb") as stream:
            stream.seek(max(os.fstat(stream.fileno()).st_size - limit, 0))
            tail = stream.read().decode("utf-8", "ignore").splitlines()
    except (OSError, TypeError):
        return [], False

    latest_snapshot = None
    created_tasks = {}
    created_entries = []
    orphan_updates = {}
    pending_creates = {}
    pending_updates = {}
    next_auto = 1

    for raw in tail:
        if not raw.strip():
            continue
        try:
            row = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue

        # Claude Code assistant tool_use blocks and user tool_result blocks
        msg = row.get("message") if isinstance(row.get("message"), dict) else {}
        content = msg.get("content")
        if isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = block.get("type")
                if btype == "tool_use":
                    name = str(block.get("name") or "")
                    inp = block.get("input") if isinstance(block.get("input"), dict) else {}
                    if name == "TodoWrite" and isinstance(inp.get("todos"), list):
                        snap_items, snap_valid = _extract_snapshot_list(inp["todos"])
                        if snap_valid:
                            latest_snapshot = snap_items
                    elif name == "TaskCreate":
                        subj = _clean(str(inp.get("subject") or inp.get("title") or ""))
                        if subj:
                            entry = {"text": subj, "status": _normalize_status(inp.get("status", "open"))}
                            created_entries.append(entry)
                            explicit_id = inp.get("taskId") or inp.get("id")
                            call_id = block.get("id")
                            if explicit_id is not None and str(explicit_id).strip():
                                eid = str(explicit_id).strip()
                                entry["native_id"] = eid
                                created_tasks[eid] = entry
                            if isinstance(call_id, str) and call_id.strip():
                                pending_creates[call_id.strip()] = entry
                            elif explicit_id is None:
                                eid = str(next_auto)
                                entry["native_id"] = eid
                                created_tasks[eid] = entry
                                next_auto += 1
                    elif name == "TaskUpdate":
                        tid = str(inp.get("taskId") or inp.get("id") or "").strip()
                        new_status = inp.get("status") if "status" in inp else None
                        new_subj = _clean(inp["subject"]) if isinstance(inp.get("subject"), str) and _clean(inp["subject"]) else None
                        call_id = block.get("id")
                        if isinstance(call_id, str) and call_id.strip():
                            pending_updates[call_id.strip()] = (tid, new_status, new_subj)
                        else:
                            _apply_task_update(created_tasks, orphan_updates, tid, new_status, new_subj)
                elif btype == "tool_result":
                    tuid = str(block.get("tool_use_id") or "").strip()
                    if tuid and tuid in pending_creates:
                        entry = pending_creates.pop(tuid)
                        if block.get("is_error") is True:
                            created_entries = [item for item in created_entries if item is not entry]
                            for k, v in list(created_tasks.items()):
                                if v is entry:
                                    del created_tasks[k]
                            continue
                        assigned = _extract_tool_result_task_id(block.get("content"))
                        if assigned is None and row.get("toolUseResult") is not None:
                            assigned = _extract_tool_result_task_id(row.get("toolUseResult"))
                        if assigned:
                            entry["native_id"] = assigned
                            created_tasks[assigned] = entry
                    elif tuid and tuid in pending_updates:
                        spec_upd = pending_updates.pop(tuid)
                        if block.get("is_error") is not True:
                            _apply_task_update(created_tasks, orphan_updates, *spec_upd)

        # Codex response_item function_call update_plan
        payload = row.get("payload") if isinstance(row.get("payload"), dict) else None
        if payload and payload.get("type") == "function_call" and payload.get("name") == "update_plan":
            args_raw = payload.get("arguments")
            try:
                args_obj = json.loads(args_raw) if isinstance(args_raw, str) else args_raw
            except ValueError:
                args_obj = None
            if isinstance(args_obj, dict) and isinstance(args_obj.get("plan"), list):
                snap_items, snap_valid = _extract_snapshot_list(args_obj["plan"])
                if snap_valid:
                    latest_snapshot = snap_items

    if latest_snapshot is not None:
        return latest_snapshot, True
    combined = [*created_entries, *orphan_updates.values()]
    if combined:
        return combined, False
    return [], False


def extract_tasks_from_event(event):
    """Extract structured task items from PreCompact hook event JSON or its transcript tail."""
    if not isinstance(event, dict):
        return [], False
    for key in ("tasks", "todos", "open_tasks", "todo_list"):
        if isinstance(event.get(key), list):
            if key in ("todos", "todo_list"):
                return _extract_snapshot_list(event[key])
            return _coerce_task_items(event[key]), False
    wip = event.get("wip")
    if isinstance(wip, dict):
        for key in ("tasks", "todos", "open_tasks"):
            if isinstance(wip.get(key), list):
                if key == "todos":
                    return _extract_snapshot_list(wip[key])
                return _coerce_task_items(wip[key]), False
    return _extract_transcript_tasks(event.get("transcript_path"))


def _event_cwd(event):
    if not isinstance(event, dict):
        return None
    paths = event.get("workspacePaths")
    if isinstance(paths, list) and paths and isinstance(paths[0], str) and paths[0].strip():
        return paths[0]
    cwd = event.get("cwd")
    return cwd if isinstance(cwd, str) and cwd.strip() else None


def capture_precompact(folder, event, *, session=None):
    """Capture structured open tasks and optional test status from a PreCompact hook event.

    Fails safe on malformed payloads. Returns count of active open tasks persisted for this scope.
    """
    if not isinstance(event, dict):
        return 0
    cwd = _event_cwd(event)
    sess = session or event.get("session_id") or event.get("sessionId") or event.get("conversation_id")
    items, is_snapshot = extract_tasks_from_event(event)

    wip_obj = event.get("wip") if isinstance(event.get("wip"), dict) else {}
    raw_test = event.get("test_status") if event.get("test_status") is not None else wip_obj.get("test_status")
    raw_exp = event.get("expected_fail") if isinstance(event.get("expected_fail"), list) else wip_obj.get("expected_fail")

    if not items and not is_snapshot and raw_test is None and not isinstance(raw_exp, list):
        try:
            return len(open_tasks(folder, cwd=cwd, session=sess))
        except (OSError, ValueError):
            return 0

    try:
        folder = Path(folder)
        ledger._mkdir(folder)
        primary, ref, proj, clean_sess = _resolve_write_target(folder, cwd=cwd, session=sess)
        with ledger._locked(folder):
            target, link_ref, raw, standalone_ref_raw = _resolve_locked_target(folder, primary, ref)
            state = _normalize_state(raw, project_path=proj, session_id=clean_sess)
            absorbed = _absorb_standalone_session(state, standalone_ref_raw, default_session=clean_sess)
            now = _now_iso()
            # Match tasks owned by this session first (or legacy untagged tasks) by native_id or text.
            by_norm = {}
            by_native = {}
            for t in state["tasks"]:
                norm_k = _norm_text(t["text"])
                if norm_k not in by_norm or t.get("session_id") == clean_sess:
                    by_norm[norm_k] = t
                nid = t.get("native_id")
                if nid:
                    by_native[(t.get("session_id"), nid)] = t
            seen_norms = set()
            for item in items:
                nid = _clean(str(item.get("native_id") or ""), 64) if item.get("native_id") else ""
                existing = None
                if nid:
                    existing = by_native.get((clean_sess, nid)) or by_native.get((None, nid))
                norm = _norm_text(item.get("text", ""))
                if existing is None and norm:
                    cand = by_norm.get(norm)
                    if cand is not None and cand.get("session_id") in (None, clean_sess):
                        existing = cand
                if existing is not None:
                    new_text = _clean(item.get("text", ""))
                    if new_text and new_text != existing["text"]:
                        existing["text"] = new_text
                        existing["updated_at"] = now
                    new_status = item.get("status")
                    if new_status and existing["status"] != new_status:
                        existing["status"] = new_status
                        existing["updated_at"] = now
                    if nid and not existing.get("native_id"):
                        existing["native_id"] = nid
                    if clean_sess and existing.get("source") == "pre_compact" and not existing.get("session_id"):
                        existing["session_id"] = clean_sess
                    seen_norms.add(_norm_text(existing["text"]))
                    by_norm[_norm_text(existing["text"])] = existing
                    if nid:
                        by_native[(existing.get("session_id"), nid)] = existing
                elif item.get("update_only") or not norm:
                    continue
                else:
                    seen_norms.add(norm)
                    tid = f"T{state['next_id']}"
                    state["next_id"] += 1
                    task = {
                        "id": tid,
                        "text": item["text"],
                        "status": item["status"],
                        "added_at": now,
                        "updated_at": now,
                        "source": "pre_compact",
                    }
                    if clean_sess:
                        task["session_id"] = clean_sess
                    if nid:
                        task["native_id"] = nid
                    state["tasks"].append(task)
                    by_norm[norm] = task
                    if nid:
                        by_native[(clean_sess, nid)] = task
            if is_snapshot:
                # Reconcile only this session's pre_compact tasks (including explicit empty snapshots).
                for task in state["tasks"]:
                    if (
                        task.get("source") == "pre_compact"
                        and task["status"] != "done"
                        and task.get("session_id") == clean_sess
                        and _norm_text(task["text"]) not in seen_norms
                    ):
                        task["status"] = "done"
                        task["updated_at"] = now
            state["tasks"] = _trim_tasks(state["tasks"])

            if isinstance(raw_test, str) and _clean(raw_test):
                prev = state.get("test_status") or {}
                state["test_status"] = _sanitize_test_status({
                    **prev,
                    "summary": _clean(raw_test),
                    "expected_fail": raw_exp if isinstance(raw_exp, list) else prev.get("expected_fail", []),
                    "updated_at": now,
                })
            elif isinstance(raw_test, dict):
                prev = state.get("test_status") or {}
                allowed_update = {
                    k: raw_test[k]
                    for k in ("summary", "command", "passed", "failed", "expected_fail", "unexpected_fail")
                    if k in raw_test
                }
                state["test_status"] = _sanitize_test_status({
                    **prev,
                    **allowed_update,
                    "expected_fail": raw_exp if isinstance(raw_exp, list) else allowed_update.get("expected_fail", prev.get("expected_fail", [])),
                    "updated_at": now,
                })
            elif isinstance(raw_exp, list):
                prev = state.get("test_status") or {}
                state["test_status"] = _sanitize_test_status({
                    **prev,
                    "expected_fail": raw_exp,
                    "updated_at": now,
                })

            state["updated_at"] = now
            _write_raw(target, state)
            _link_session_ref(link_ref, target.name, absorbed=absorbed)
            return sum(1 for t in state["tasks"] if t["status"] in ("open", "in_progress"))
    except (OSError, ValueError):
        return 0


def render_compact_tasks(tasks, max_tokens, *, header=COMPACT_HEADER):
    """Render active unfinished tasks into a compact block strictly within max_tokens."""
    from .push import tokens

    if not tasks or max_tokens <= 0:
        return ""
    header_line = COMPACT_HEADER if header == COMPACT_HEADER else _clean(header, 80)
    if tokens(header_line) >= max_tokens:
        return ""

    lines = [header_line]
    shown = 0
    total = len(tasks)
    for idx, task in enumerate(tasks):
        marker = "[>]" if task.get("status") == "in_progress" else "[ ]"
        tid = task.get("id") or f"T{idx + 1}"
        text = _clean(task.get("text", ""), 140)
        if not text:
            continue
        prefix = f"- {marker} {tid}: "
        remaining_after = total - idx - 1
        reserve = tokens(f"- (+{remaining_after} more; coldmemory task list)") + 1 if (remaining_after > 0 and shown > 0) else 0
        candidate = prefix + text
        trial = "\n".join([*lines, candidate])
        if tokens(trial) + reserve <= max_tokens:
            lines.append(candidate)
            shown += 1
            continue
        available_for_line = max_tokens - tokens("\n".join(lines)) - 1 - reserve
        if available_for_line > tokens(prefix) + 4:
            lo, hi, best = 8, len(text) - 1, None
            while lo <= hi:
                mid = (lo + hi) // 2
                clipped = f"{prefix}{text[:mid].rstrip()} [...]"
                if tokens("\n".join([*lines, clipped])) + reserve <= max_tokens:
                    best = clipped
                    lo = mid + 1
                else:
                    hi = mid - 1
            if best is not None:
                lines.append(best)
                shown += 1
                continue
        break

    if shown == 0:
        return ""
    missing = total - shown
    if missing > 0:
        tail = f"- (+{missing} more; coldmemory task list)"
        if tokens("\n".join([*lines, tail])) <= max_tokens:
            lines.append(tail)
    return "\n".join(lines)


def _store_for(args):
    if getattr(args, "store", None):
        return Path(args.store).expanduser().absolute()
    return init_cmd.default_store()


def _task_add_cmd(args):
    folder = ledger.book(_store_for(args), args.scope)
    task, created, path = add_task(
        folder,
        " ".join(args.text),
        status=args.status,
        cwd=args.cwd,
        session=args.session,
    )
    payload = {"task": task, "created": created, "wip_path": str(path)}
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    verb = "added" if created else "updated"
    print(f"{verb} {task['id']} [{task['status']}]: {task['text']}")
    return 0


def _task_done_cmd(args):
    folder = ledger.book(_store_for(args), args.scope)
    task, path = complete_task(folder, " ".join(args.target), cwd=args.cwd, session=args.session)
    payload = {"task": task, "wip_path": str(path)}
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(f"done {task['id']}: {task['text']}")
    return 0


def _task_start_cmd(args):
    folder = ledger.book(_store_for(args), args.scope)
    task, path = set_task_status(folder, " ".join(args.target), "in_progress", cwd=args.cwd, session=args.session)
    payload = {"task": task, "wip_path": str(path)}
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(f"in_progress {task['id']}: {task['text']}")
    return 0


def _task_list_cmd(args):
    folder = ledger.book(_store_for(args), args.scope)
    effective_cwd = args.cwd if args.cwd is not None else (None if args.session else os.getcwd())
    state = load_wip(folder, cwd=effective_cwd, session=args.session)
    tasks = state["tasks"] if args.all else [t for t in state["tasks"] if t["status"] in ("open", "in_progress")]
    tasks = sorted(tasks, key=lambda t: (0 if t["status"] == "in_progress" else (1 if t["status"] == "open" else 2)))
    payload = {
        "open_count": sum(1 for t in state["tasks"] if t["status"] in ("open", "in_progress")),
        "tasks": tasks,
        "test_status": state.get("test_status"),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    if not tasks:
        print("no open tasks")
        return 0
    for task in tasks:
        marker = "[>]" if task["status"] == "in_progress" else ("[x]" if task["status"] == "done" else "[ ]")
        print(f"{marker} {task['id']}: {task['text']}")
    return 0


def _task_clear_cmd(args):
    folder = ledger.book(_store_for(args), args.scope)
    removed = clear_tasks(folder, done_only=args.done_only, cwd=args.cwd, session=args.session)
    payload = {"removed": removed, "done_only": bool(args.done_only)}
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    print(f"cleared {removed} task(s)")
    return 0


def _task_test_status_cmd(args):
    folder = ledger.book(_store_for(args), args.scope)
    parsed = {}
    if args.test_log:
        raw_log = Path(args.test_log).read_text(encoding="utf-8", errors="replace")
        parsed = parse_test_log(raw_log, expected_fail=args.expected_fail or ())
    elif args.summary is not None:
        parsed = parse_test_log(args.summary, expected_fail=args.expected_fail or ())
    summary = args.summary if args.summary is not None else parsed.get("summary")
    exp = args.expected_fail if args.expected_fail else None
    new_run = bool(args.test_log) or args.summary is not None
    unexp = parsed.get("unexpected_fail") if new_run else None
    status, path = record_test_status(
        folder,
        summary=summary,
        expected_fail=exp,
        unexpected_fail=unexp,
        command=args.command_str,
        passed=parsed.get("passed") if new_run else None,
        failed=parsed.get("failed") if new_run else None,
        clear_expected_fail=args.clear_expected_fail,
        replace_counts=new_run,
        cwd=args.cwd,
        session=args.session,
    )
    payload = {"test_status": status, "wip_path": str(path)}
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    if status is None:
        print("cleared test status")
    else:
        print(f"recorded test status: {status.get('summary') or '(no summary)'}")
        if status.get("expected_fail"):
            print("expected fail: " + ", ".join(status["expected_fail"]))
        if status.get("unexpected_fail"):
            print("unexpected fail: " + ", ".join(status["unexpected_fail"]))
    return 0


def _add_common_flags(sub):
    sub.add_argument("--store", help="store folder (default: $XDG_DATA_HOME/coldmemory or ~/.local/share/coldmemory)")
    sub.add_argument("--scope", default="private", help="non-public scope (default: private)")
    sub.add_argument("--cwd", help="project directory (default: current working directory unless --session is given)")
    sub.add_argument("--session", help="optional session ID")
    sub.add_argument("--json", action="store_true", help="emit JSON output")


def register(commands):
    parent = commands.add_parser(
        "task",
        help="compaction-proof open task and WIP test-status tracker (add/done/start/list/clear/test-status)",
    )
    sub = parent.add_subparsers(dest="task_command", required=True)

    p_add = sub.add_parser("add", help="add an open or in_progress task to local 0600 WIP state")
    p_add.add_argument("text", nargs="+", help="task description")
    p_add.add_argument("--status", choices=("open", "in_progress"), default="open", help="initial task status")
    _add_common_flags(p_add)
    p_add.set_defaults(run=_task_add_cmd)

    p_done = sub.add_parser("done", help="mark a task done by ID (T1 or 1) or exact text")
    p_done.add_argument("target", nargs="+", help="task ID (e.g. T1) or exact text")
    _add_common_flags(p_done)
    p_done.set_defaults(run=_task_done_cmd)

    p_start = sub.add_parser("start", help="mark a task in_progress so it is prioritized after compaction")
    p_start.add_argument("target", nargs="+", help="task ID (e.g. T1) or exact text")
    _add_common_flags(p_start)
    p_start.set_defaults(run=_task_start_cmd)

    p_list = sub.add_parser("list", help="list active unfinished tasks")
    p_list.add_argument("--all", action="store_true", help="include completed tasks")
    _add_common_flags(p_list)
    p_list.set_defaults(run=_task_list_cmd)

    p_clear = sub.add_parser("clear", help="clear completed or all tasks from WIP state")
    p_clear.add_argument("--done-only", action="store_true", help="remove only completed tasks")
    _add_common_flags(p_clear)
    p_clear.set_defaults(run=_task_clear_cmd)

    p_test = sub.add_parser("test-status", help="record latest test status and expected-failing tests for handoff")
    p_test.add_argument("--summary", help="short test summary (e.g. '41 passed, 1 failed')")
    p_test.add_argument("--expected-fail", action="append", default=[], metavar="TEST",
                        help="test node/name currently expected to fail (repeatable)")
    p_test.add_argument("--clear-expected-fail", action="store_true", help="clear persisted expected-fail list")
    p_test.add_argument("--test-log", help="path to pytest/unittest output file to parse automatically")
    p_test.add_argument("--command", dest="command_str", help="test command that produced this result")
    _add_common_flags(p_test)
    p_test.set_defaults(run=_task_test_status_cmd)

    return parent
