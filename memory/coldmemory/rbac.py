"""Department and role access rules for a shared ColdMemory store.

The policy lives at <store>/_ledger/rbac.json. Everything fails closed: a missing or malformed policy, an unknown
role and an unlisted scope are all denied. A role reads the scopes it may read or write and writes only the scopes
it may write; deny always wins, even over admin:

    allowed_read  = (all scopes if admin else read | write) - deny
    allowed_write = (all scopes if admin else write) - deny
"""

import json
import os
import re
import stat
import secrets
from pathlib import Path

from .mcp_server import ScopeSpec, parse_stack

POLICY = "_ledger/rbac.json"
NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
RULE_KEYS = {"admin", "read", "write", "deny"}
ACCESS = ("read", "write")
MAX_POLICY = 1 << 20


class AccessDeniedError(ValueError):
    pass


class PolicyError(AccessDeniedError):
    pass


def _name(value, what):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise PolicyError(f"invalid {what} name: {value!r}")
    return value


def validate(policy):
    """Return a normalized policy, or raise PolicyError for anything unknown, ambiguous or malformed."""
    if not isinstance(policy, dict) or set(policy) != {"version", "scopes", "roles"}:
        raise PolicyError("policy needs exactly the keys version, scopes and roles")
    if type(policy["version"]) is not int or policy["version"] != 1:
        raise PolicyError("policy version must be 1")
    scopes = policy["scopes"]
    if not isinstance(scopes, list) or not scopes:
        raise PolicyError("scopes must be a non-empty list")
    scopes = [_name(s, "scope") for s in scopes]
    if len(set(scopes)) != len(scopes):
        raise PolicyError("scopes are listed twice")
    roles = policy["roles"]
    if not isinstance(roles, dict) or not roles:
        raise PolicyError("roles must be a non-empty object")
    clean = {}
    for role, rule in roles.items():
        _name(role, "role")
        if not isinstance(rule, dict) or not rule or set(rule) - RULE_KEYS:
            raise PolicyError(f"role {role}: rules use only admin, read, write and deny")
        if "admin" in rule and rule["admin"] is not True:
            raise PolicyError(f"role {role}: admin must be true when present")
        if rule.get("admin") and ("read" in rule or "write" in rule):
            raise PolicyError(f"role {role}: admin cannot also list read or write")
        lists = {}
        for key in ("read", "write", "deny"):
            names = rule.get(key, [])
            if not isinstance(names, list):
                raise PolicyError(f"role {role}: {key} must be a list")
            for name in names:
                if _name(name, "scope") not in scopes:
                    raise PolicyError(f"role {role}: {key} names an unlisted scope")
            if len(set(names)) != len(names):
                raise PolicyError(f"role {role}: {key} lists a scope twice")
            lists[key] = list(names)
        clean[role] = {"admin": bool(rule.get("admin")), **lists}
    return {"version": 1, "scopes": scopes, "roles": clean}


def policy_path(store, path=None):
    return Path(path).expanduser() if path else Path(store).expanduser() / POLICY


def _folder(path, create=False):
    """An fd for path's parent, opened one part at a time so no symlinked folder is followed."""
    path = Path(os.path.abspath(path))
    if ".." in Path(path).parts:
        raise PolicyError("policy path must not contain '..'")
    parts = path.parts
    folder = os.open(parts[0], os.O_RDONLY | os.O_DIRECTORY)
    try:
        for name in parts[1:-1]:
            try:
                inner = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=folder)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(name, 0o700, dir_fd=folder)
                inner = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=folder)
            os.close(folder)
            folder = inner
    except FileNotFoundError:
        os.close(folder)
        raise
    except OSError:
        os.close(folder)
        raise PolicyError("policy path must not pass through a symlink") from None
    return folder, parts[-1]


def load_policy(path):
    """Read and validate a policy file. Symlinks anywhere in the path, '..' parts and non-regular files are refused."""
    if ".." in Path(path).parts:
        raise PolicyError("policy path must not contain '..'")
    try:
        folder, name = _folder(path)
    except FileNotFoundError:
        raise PolicyError(f"no access policy at {path}") from None
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0), dir_fd=folder)
    except FileNotFoundError:
        raise PolicyError(f"no access policy at {path}") from None
    except OSError:
        raise PolicyError("policy must be a regular file, not a symlink") from None
    finally:
        os.close(folder)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise PolicyError("policy must be a regular file")
    with os.fdopen(fd, "rb") as handle:
        data = handle.read(MAX_POLICY + 1)
    if len(data) > MAX_POLICY:
        raise PolicyError("policy is larger than 1 MiB")
    try:
        policy = json.loads(data, object_pairs_hook=_unique)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise PolicyError(f"policy is not valid JSON: {type(error).__name__}") from None
    return validate(policy)


def _unique(pairs):
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise PolicyError("policy repeats a key")
    return dict(pairs)


def save_policy(path, policy):
    """Validate and write the policy atomically with mode 0600. A symlink anywhere in the path, or an existing
    target that is not a regular file, is refused."""
    validate(policy)
    if ".." in Path(path).parts:
        raise PolicyError("policy path must not contain '..'")
    folder, name = _folder(path, create=True)
    temporary = f".{name}.{os.getpid()}.{secrets.token_hex(4)}"
    try:
        try:
            if not stat.S_ISREG(os.stat(name, dir_fd=folder, follow_symlinks=False).st_mode):
                raise PolicyError("policy path must be a regular file, not a symlink, folder, FIFO or socket")
        except FileNotFoundError:
            pass
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=folder)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                json.dump(policy, output, indent=2)
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, name, src_dir_fd=folder, dst_dir_fd=folder)
        finally:
            try:
                os.unlink(temporary, dir_fd=folder)
            except FileNotFoundError:
                pass
    finally:
        os.close(folder)
    return Path(path)


def resolve_policy(store, policy=None):
    """A policy dict as given (validated), or the policy file at an explicit path or in the store."""
    if isinstance(policy, dict):
        return validate(policy)
    return load_policy(policy_path(store, policy))


def allowed(policy, role):
    """(allowed_read, allowed_write) as frozensets. Unknown roles are denied."""
    if not isinstance(role, str) or not NAME.fullmatch(role) or role not in policy["roles"]:
        raise AccessDeniedError("access denied")
    rule = policy["roles"][role]
    deny = set(rule["deny"])
    everything = set(policy["scopes"])
    read = everything if rule["admin"] else set(rule["read"]) | set(rule["write"])
    write = everything if rule["admin"] else set(rule["write"])
    return frozenset(read - deny), frozenset(write - deny)


def can_access(policy, role, scope, access="read"):
    if access not in ACCESS:
        raise ValueError("access must be read or write")
    try:
        read, write = allowed(policy, role)
    except AccessDeniedError:
        return False
    return isinstance(scope, str) and scope in (read if access == "read" else write)


def resolve_role_scopes(policy, role, requested_scopes=None, access="read"):
    """The role's ScopeSpecs in policy order, or exactly the requested ones when every one is allowed.

    A single unauthorized requested scope denies the whole request, and the error never says which one."""
    if access not in ACCESS:
        raise ValueError("access must be read or write")
    read, write = allowed(policy, role)
    if requested_scopes is None:
        names = [s for s in policy["scopes"] if s in (read if access == "read" else write)]
    else:
        names = [requested_scopes] if isinstance(requested_scopes, str) else list(requested_scopes)
        if not names or not all(can_access(policy, role, name, access) for name in names):
            raise AccessDeniedError("access denied")
        names = list(dict.fromkeys(names))
    if not names:
        raise AccessDeniedError("access denied")
    return tuple(ScopeSpec(name, name in write, "auto") for name in names)


def stack_specs(specs):
    """ScopeSpecs as --scope strings for mcp_server.Server."""
    return [f"{s.name}:{'rw' if s.writable else 'ro'},{s.mode}" for s in specs]


def role_stack(store, role, rbac_policy=None, scopes=None, access="read"):
    """Resolve a role into a Server scope stack, or None when no role is given (single-owner mode).

    scopes are --scope specs such as "pricing" or "pricing:ro,explicit". Each asked mount keeps its mode and is
    writable only when it asks for rw and the role may write it. Every refusal says only "access denied";
    `coldmemory rbac show/check` gives the reason."""
    if role is None:
        return None
    try:
        policy = resolve_policy(store, rbac_policy)
        if scopes is None:
            return stack_specs(resolve_role_scopes(policy, role, None, access))
        asked = parse_stack([scopes] if isinstance(scopes, str) else list(scopes))
        granted = resolve_role_scopes(policy, role, [spec.name for spec in asked], access)
    except (AccessDeniedError, ValueError):
        raise AccessDeniedError("access denied") from None
    return stack_specs(ScopeSpec(spec.name, spec.writable and grant.writable, spec.mode)
                       for spec, grant in zip(asked, granted))


def keys_for(stack, trust_keys):
    """Only the SCOPE=PUBKEY trust keys for scopes in this stack, so one key list serves every role."""
    names = {spec.partition(":")[0] for spec in stack}
    return [key for key in trust_keys if key.partition("=")[0] in names]
