"""Find ColdCartridges installed by cold-cartridge and ask a loopback cold-serve about verified recall.

Cartridges live in ${XDG_DATA_HOME:-$HOME/.local/share}/coldstack/cartridges/<id>/<id>.cold. The only network
call is an opt-in POST to an OpenAI-compatible /v1/chat/completions on a verified loopback address."""

import errno
import ipaddress
import json
import os
import re
import socket
import stat
import time
from pathlib import Path

DEFAULT_URL = "http://127.0.0.1:8740"
LIMIT = 1 << 20
LOOPBACK = ("127.0.0.1", "localhost", "::1")
NOT_FOUND = "NOT_FOUND"
REQUIRED_MEMBERS = ("manifest.v2.json", "manifest.v2.sig", "adapter.gguf", "LICENSE.txt", "NOTICE.txt")
_SYSTEM_TOP_SYMLINKS = frozenset({"bin", "etc", "lib", "lib64", "sbin", "tmp", "var"})
SYSTEM_PROMPT = ("Answer only from the evidence. If the evidence is NOT_FOUND or does not answer the question, "
                 "reply NOT_FOUND.")
_SLUG = re.compile(r"[a-z0-9][a-z0-9._-]{0,99}")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def default_cartridge_dir(env=None):
    settings = os.environ if env is None else env
    base = settings.get("XDG_DATA_HOME") or Path(settings.get("HOME") or Path.home()) / ".local" / "share"
    return Path(base) / "coldstack" / "cartridges"


def _slug(cartridge_id):
    name = cartridge_id[len("cold/"):] if isinstance(cartridge_id, str) and cartridge_id.startswith("cold/") else cartridge_id
    if not isinstance(name, str) or not _SLUG.fullmatch(name):
        raise ValueError(f"invalid cartridge id: {cartridge_id!r} (use lowercase letters, digits, '.', '_' or '-')")
    return name


def _open_dirfd(path, *, allow_system_top=True):
    """Walk from `/` to `path` using `O_DIRECTORY | O_NOFOLLOW` dirfds (TOCTOU-safe)."""
    resolved = Path(os.path.abspath(os.path.expanduser(str(path))))
    parts = resolved.parts
    if not parts or parts[0] != "/":
        raise ValueError(f"cartridge path must be absolute: {path}")
    dir_fd = os.open("/", os.O_RDONLY | _O_DIRECTORY)
    current = Path("/")
    try:
        for depth, part in enumerate(parts[1:]):
            if part in ("", "."):
                continue
            if part == "..":
                raise ValueError(f"cartridge path must not contain '..': {path}")
            current = current / part
            flags = os.O_RDONLY | _O_DIRECTORY
            if not (allow_system_top and depth == 0 and part in _SYSTEM_TOP_SYMLINKS):
                flags |= _O_NOFOLLOW
            try:
                next_fd = os.open(part, flags, dir_fd=dir_fd)
            except FileNotFoundError:
                raise
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(
                        f"refusing {current}: expected a real folder, not a symlink or special file"
                    ) from None
                raise
            os.close(dir_fd)
            dir_fd = next_fd
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise ValueError(f"refusing {resolved}: expected a real folder, not a symlink or special file")
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def _open_child_dirfd(parent_fd, child_name, full_path, *, missing_msg):
    """Open one immediate subdirectory under `parent_fd` with `O_DIRECTORY | O_NOFOLLOW`."""
    try:
        fd = os.open(child_name, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=parent_fd)
    except FileNotFoundError:
        raise ValueError(missing_msg) from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(
                f"refusing {full_path}: expected a real folder, not a symlink or special file"
            ) from None
        raise
    if not stat.S_ISDIR(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError(f"refusing {full_path}: expected a real folder, not a symlink or special file")
    return fd


def _open_regular_at(dir_fd, filename, full_path, *, missing_msg=None):
    """Open a regular non-symlink file inside `dir_fd` non-blocking (safe against FIFOs); returns `(fd, stat)`."""
    try:
        fd = os.open(filename, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        if missing_msg is not None:
            raise ValueError(missing_msg) from None
        return None, None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENXIO):
            raise ValueError(
                f"refusing {full_path}: expected a real file, not a symlink or special file"
            ) from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing {full_path}: expected a real file, not a symlink or special file")
        return fd, st
    except BaseException:
        os.close(fd)
        raise


def _read_json_fd(fd, full_path):
    """Read and parse a bounded JSON object from an already-opened regular file descriptor."""
    try:
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(LIMIT + 1)
    finally:
        os.close(fd)
    if len(data) > LIMIT:
        raise ValueError(f"file is larger than 1 MiB: {full_path}")
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError(f"invalid JSON object: {full_path}") from None
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object: {full_path}")
    return value


def _validate_profile(profile, label="prompt_profile"):
    if not isinstance(profile, dict):
        raise ValueError(f"{label} must be a JSON object")
    if "system_prompt" in profile and not isinstance(profile["system_prompt"], str):
        raise ValueError(f"{label}: system_prompt must be a string")
    for num_key in ("temperature", "top_p"):
        if num_key in profile:
            val = profile[num_key]
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ValueError(f"{label}: {num_key} must be a number")
    if "max_tokens" in profile:
        val = profile["max_tokens"]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            raise ValueError(f"{label}: max_tokens must be a positive integer")
    if "enable_thinking" in profile and not isinstance(profile["enable_thinking"], bool):
        raise ValueError(f"{label}: enable_thinking must be true or false")
    if "stop" in profile:
        stop = profile["stop"]
        if not isinstance(stop, list) or not all(isinstance(s, str) for s in stop):
            raise ValueError(f"{label}: stop must be a list of strings")
    return profile


def resolve_cartridge(cartridge_id, *, cartridge_dir=None, env=None):
    """Metadata for one installed .cold v2 cartridge, by <id> or cold/<id>; ValueError if missing or unsafe."""
    name = _slug(cartridge_id)
    root = Path(os.path.abspath(str(Path(cartridge_dir).expanduser() if cartridge_dir else default_cartridge_dir(env))))
    folder = root / name
    cold = folder / f"{name}.cold"
    missing_root = f"cartridge {name!r} is not installed in {root}: run cold-cartridge pull {name}"
    try:
        root_fd = _open_dirfd(root)
    except FileNotFoundError:
        raise ValueError(missing_root) from None
    try:
        folder_fd = _open_child_dirfd(
            root_fd, name, folder,
            missing_msg=f"cartridge {name!r} is not installed in {root} (missing {name}): run cold-cartridge pull {name}",
        )
    finally:
        os.close(root_fd)
    try:
        cold_fd = _open_child_dirfd(
            folder_fd, f"{name}.cold", cold,
            missing_msg=(f"cartridge {name!r} is not installed in {root} (missing {name}.cold): "
                         f"run cold-cartridge pull {name}"),
        )
    finally:
        os.close(folder_fd)

    try:
        manifest = None
        adapter_bytes = 0
        for member in REQUIRED_MEMBERS:
            member_path = cold / member
            fd, st = _open_regular_at(
                cold_fd, member, member_path,
                missing_msg=(f"cartridge {name!r} is not installed in {root} (missing {member}): "
                             f"run cold-cartridge pull {name}"),
            )
            if member == "manifest.v2.json":
                manifest = _read_json_fd(fd, member_path)
            else:
                os.close(fd)
                if member == "adapter.gguf":
                    adapter_bytes = st.st_size
                    if adapter_bytes <= 0:
                        raise ValueError(f"cartridge {name!r} has an empty adapter.gguf")
                elif member == "manifest.v2.sig" and st.st_size <= 0:
                    raise ValueError(f"cartridge {name!r} has an empty manifest.v2.sig")
        if manifest.get("id") != name:
            raise ValueError(
                f"cartridge {name!r} manifest id mismatch: expected {name!r}, got {manifest.get('id')!r}"
            )
        if type(manifest.get("version")) is not int or manifest.get("version") != 2:
            raise ValueError(
                f"cartridge {name!r} manifest version must be 2, got {manifest.get('version')!r}"
            )
        profile = None
        profile_source = None
        if manifest.get("prompt_profile") is not None:
            profile = _validate_profile(manifest["prompt_profile"], "manifest.v2.json prompt_profile")
            profile_source = "manifest"
        else:
            profile_path = cold / "prompt_profile.json"
            pfd, _ = _open_regular_at(cold_fd, "prompt_profile.json", profile_path)
            if pfd is not None:
                profile = _validate_profile(_read_json_fd(pfd, profile_path), "prompt_profile.json")
                profile_source = "sidecar"
    finally:
        os.close(cold_fd)

    return {
        "id": name,
        "path": str(folder),
        "cold_dir": str(cold),
        "adapter_path": str(cold / "adapter.gguf"),
        "adapter_bytes": adapter_bytes,
        "has_signature": True,
        "prompt_profile": profile,
        "prompt_profile_source": profile_source,
        "manifest": manifest,
    }


def list_installed_cartridges(cartridge_dir=None, env=None):
    """Every valid installed .cold v2 cartridge, sorted by id; broken or unsafe entries are skipped."""
    root = Path(os.path.abspath(str(Path(cartridge_dir).expanduser() if cartridge_dir else default_cartridge_dir(env))))
    try:
        root_fd = _open_dirfd(root)
    except FileNotFoundError:
        return []
    try:
        names = sorted(os.listdir(root_fd))
    finally:
        os.close(root_fd)
    found = []
    for entry_name in names:
        if not _SLUG.fullmatch(entry_name):
            continue
        try:
            found.append(resolve_cartridge(entry_name, cartridge_dir=root))
        except (OSError, ValueError):
            continue
    return found


def _endpoint(url):
    from urllib.parse import urlsplit

    message = "cartridge URL must be http://127.0.0.1:PORT, http://localhost:PORT or http://[::1]:PORT"
    try:
        parts = urlsplit(url)
        port = parts.port or 80
    except (TypeError, ValueError, AttributeError):
        raise ValueError(message) from None
    if (parts.scheme != "http" or "@" in parts.netloc or parts.hostname not in LOOPBACK or parts.query
            or parts.fragment or parts.path.rstrip("/") not in ("", "/v1", "/v1/chat/completions")):
        raise ValueError(message)
    return parts.hostname, port


def _resolve_loopback_ips(host, port):
    """Resolve `host` and require every returned IP address to be strictly loopback (blocks /etc/hosts & DNS bypass)."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"could not resolve loopback host {host!r}: {exc}") from None
    ips = []
    seen = set()
    for info in infos:
        ip_str = info[4][0]
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            raise ValueError(f"refusing non-loopback address {ip_str!r} resolved for {host!r}") from None
        if not addr.is_loopback:
            raise ValueError(f"refusing non-loopback address {ip_str!r} resolved for {host!r}")
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    if not ips:
        raise ValueError(f"no loopback address resolved for {host!r}")
    return ips


def _build_request_body(name, prompt, evidence, profile, profile_source):
    """Build `/v1/chat/completions` payload without overriding a signed manifest prompt_profile on cold-serve."""
    user_content = (
        "Answer only from the Evidence below. If the Evidence does not answer the Question, reply NOT_FOUND.\n\n"
        f"Evidence:\n{evidence}\n\nQuestion: {prompt}"
    )
    body = {
        "model": f"cold/{name}",
        "messages": [{"role": "user", "content": user_content}],
        "stream": False,
    }
    if profile_source == "manifest":
        # Let cold-serve auto-inject the signed manifest prompt_profile without client override.
        return body
    if profile_source == "sidecar" and profile:
        if "system_prompt" in profile:
            body["messages"].insert(0, {"role": "system", "content": profile["system_prompt"]})
        else:
            body["messages"].insert(0, {"role": "system", "content": SYSTEM_PROMPT})
        body["temperature"] = float(profile.get("temperature", 0.0))
        for key in ("top_p", "max_tokens", "stop"):
            if key in profile:
                body[key] = profile[key]
        if "enable_thinking" in profile:
            body["chat_template_kwargs"] = {"enable_thinking": profile["enable_thinking"]}
        return body
    body["messages"].insert(0, {"role": "system", "content": SYSTEM_PROMPT})
    body["temperature"] = 0.0
    return body


def query_local_cartridge(cartridge_id, prompt, *, context_text="", url=DEFAULT_URL, timeout=30.0,
                          cartridge_dir=None, env=None):
    """Ask the installed cartridge, served by a loopback cold-serve, to answer prompt from context_text only."""
    import http.client

    from .redact import scrub

    started = time.perf_counter()
    host, port = _endpoint(url)
    cartridge = resolve_cartridge(cartridge_id, cartridge_dir=cartridge_dir, env=env)
    name = cartridge["id"]
    model_id = f"cold/{name}"
    host_label = "[::1]" if host == "::1" else host
    endpoint = f"http://{host_label}:{port}/v1/chat/completions"

    evidence = context_text.strip() if isinstance(context_text, str) else ""
    if not evidence:
        return {
            "cartridge": name,
            "answer": NOT_FOUND,
            "model": model_id,
            "url": endpoint,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
        }

    connect_ips = _resolve_loopback_ips(host, port)
    body = _build_request_body(name, prompt, evidence, cartridge["prompt_profile"], cartridge["prompt_profile_source"])
    payload = json.dumps(body)
    headers = {"Content-Type": "application/json", "Host": f"{host_label}:{port}"}

    response = None
    raw = b""
    last_refused = None
    for connect_ip in connect_ips:
        connection = http.client.HTTPConnection(connect_ip, port, timeout=timeout)
        try:
            connection.request("POST", "/v1/chat/completions", payload, headers)
            response = connection.getresponse()
            raw = response.read(LIMIT + 1)
            last_refused = None
            break
        except ConnectionRefusedError as exc:
            last_refused = exc
        except (OSError, http.client.HTTPException) as error:
            raise ValueError(scrub(f"local cartridge server at {endpoint} failed: {error}")) from None
        finally:
            connection.close()

    if last_refused is not None:
        raise ValueError(
            f"no local cartridge server at {endpoint}: start local server with: "
            f"cold-serve {name} --base <model.gguf>"
        ) from None
    if response is None or response.status != 200:
        status = response.status if response is not None else 0
        raise ValueError(scrub(f"local cartridge server returned HTTP {status}: {raw[:200].decode('utf-8', 'replace')}"))
    try:
        if len(raw) > LIMIT:
            raise ValueError
        data = json.loads(raw)
        answer = data["choices"][0]["message"]["content"]
        if not isinstance(answer, str):
            raise ValueError
    except (ValueError, KeyError, IndexError, TypeError):
        raise ValueError("local cartridge server returned an unexpected response") from None
    return {
        "cartridge": name,
        "answer": answer.strip(),
        "model": str(data.get("model") or model_id),
        "url": endpoint,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def run(args):
    root = Path(args.dir).expanduser() if args.dir else default_cartridge_dir()
    found = list_installed_cartridges(root)
    if args.json:
        print(json.dumps({"dir": str(root), "cartridges": found}))
        return
    if not found:
        print(f"no ColdCartridges installed in {root}\nget one with: cold-cartridge pull <id>")
        return
    for item in found:
        print(f"{item['id']}  {item['adapter_bytes'] / 1e6:.1f} MB  "
              f"{'signature file present' if item['has_signature'] else 'no signature file'}  "
              f"{'prompt profile' if item['prompt_profile'] else 'no prompt profile'}")
        print(f"  coldmemory recall \"<question>\" --cartridge {item['id']}")


def register(subparsers):
    sub = subparsers.add_parser("cartridges", help="list ColdCartridges installed in ~/.local/share/coldstack/cartridges")
    sub.add_argument("--dir", help="cartridge folder (default: ${XDG_DATA_HOME:-~/.local/share}/coldstack/cartridges)")
    sub.add_argument("--json", action="store_true", help="print one JSON object")
    sub.set_defaults(run=run)
    return sub
