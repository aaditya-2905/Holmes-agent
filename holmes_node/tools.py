"""Read-only diagnostic tools the control plane may run here (``tool.run``).

The control plane picks a tool by name and passes simple parameters; it never
sends a command line. Each tool builds a fixed argv (no shell), parameters are
validated, paths go through the local path policy, apps are looked up in this
server's own inventory, and every output is masked and capped.

Configuration can be read (read_file, find_files, service_config): files under
the allowed folders and /etc, never credentials (policy.CONFIG_DENY) or data
dumps, masked like everything else. Network checks (port_check, http_check)
connect only to this server's own addresses (localnet.py).

Inside containers (container_files, container_file), through the runtime's
archive API or the Docker gateway: a folder's names, or one file, masked, by
policy.CONTAINER_DENY. Environment variables: names only, never values.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import re
import shlex
import stat
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

from holmes_node import localnet
from holmes_node.containers import GATEWAY_SOCKETS, ApiError, ContainerApi
from holmes_node.docker_gateway import env_names
from holmes_node.models import App
from holmes_node.policy import is_config_allowed, is_config_readable, is_container_path_allowed
from holmes_node.redact import redact_config, redact_text

MAX_OUTPUT = 256 * 1024
TIMEOUT = 20
MAX_READ = 2 * 1024 * 1024  # read_file reads at most this much of a file
MAX_FOUND = 200
_PATTERN = re.compile(r"^[A-Za-z0-9*?._@+][A-Za-z0-9*?._@+-]{0,99}$")  # never an option: no leading -
_PATH_CHARS = re.compile(r"^/[A-Za-z0-9/._~%+-]{0,500}$")  # an HTTP path: no query string, no spaces
_PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_:*-]{0,100}$")
_VHOST = re.compile(r"^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$")
_UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:\\-]{0,200}\.(service|socket|timer|mount|target|path|scope|slice)$")
_DF_SKIP = ["-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay", "-x", "efivarfs"]


class ToolError(ValueError):
    """Bad parameters, or a request the local policy refuses."""


@dataclass
class ToolResult:
    command: str
    exit_code: int
    output: str

    def to_dict(self) -> Dict[str, Any]:
        return {"command": self.command, "exit_code": self.exit_code, "output": self.output}


# ----------------------------------------------------------------- params


def _int(params: Dict[str, Any], key: str, default: int, low: int, high: int) -> int:
    value = params.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ToolError(f"{key} must be a whole number from {low} to {high}")
    return value


def _bool(params: Dict[str, Any], key: str) -> bool:
    value = params.get(key, False)
    if not isinstance(value, bool):
        raise ToolError(f"{key} must be true or false")
    return value


def _choice(params: Dict[str, Any], key: str, choices: Tuple[str, ...], default: Optional[str] = None) -> Optional[str]:
    value = params.get(key, default)
    if value is not None and value not in choices:
        raise ToolError(f"{key} must be one of {', '.join(choices)}")
    return value


def _unit(params: Dict[str, Any], key: str = "unit", required: bool = True) -> Optional[str]:
    value = params.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not _UNIT.match(value):
        raise ToolError(f"{key} must be a systemd unit name such as nginx.service")
    return value


_POLICY = ("path is refused by this server's path policy: the allowed folders (/etc, /opt, /srv, /home, /var/log, "
           "/var/lib, /var/www, /usr/local, /tmp) and never credentials, keys or .env files")


def _dir(params: Dict[str, Any]) -> str:
    path = params.get("path")
    # checked as a path inside the folder too, so ~/.ssh is refused like ~/.ssh/id_rsa
    if not isinstance(path, str) or not is_config_allowed(path) or not is_config_allowed(path.rstrip("/") + "/x"):
        raise ToolError(_POLICY)
    real = os.path.realpath(path)
    if not is_config_allowed(real):
        raise ToolError(_POLICY)
    if not os.path.isdir(real):
        raise ToolError(f"{path} is not a folder")
    return real


def _no_extra(params: Dict[str, Any], allowed: Tuple[str, ...]) -> None:
    extra = sorted(set(params) - set(allowed))
    if extra:
        raise ToolError(f"unknown parameter(s): {', '.join(extra)}; this tool takes: {', '.join(allowed) or 'nothing'}")


# ---------------------------------------------------------------- running


def _env() -> Dict[str, str]:
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0",
           "HOME": os.path.expanduser("~")}
    runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    if os.path.isdir(runtime):
        env["XDG_RUNTIME_DIR"] = runtime  # lets systemctl --user / journalctl --user reach the user manager
    return env


def _cap(text: str) -> str:
    data = text.encode("utf-8", "replace")
    if len(data) > MAX_OUTPUT:
        data = data[:MAX_OUTPUT] + b"\n[... output cut at 256 KB ...]\n"
    return redact_text(data.decode("utf-8", "replace"))


def run_command(argv: List[str], timeout: int = TIMEOUT,
                summarize: Optional[Callable[[str], str]] = None) -> ToolResult:
    """Run a fixed argv. ``summarize`` sees the whole output (on success), before it is cut and masked."""
    shown = " ".join(shlex.quote(a) for a in argv)
    try:
        proc = subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=timeout, env=_env(),
        )
    except FileNotFoundError:
        return ToolResult(shown, 127, f"[{argv[0]} is not installed on this server]\n")
    except subprocess.TimeoutExpired as e:
        return ToolResult(shown, 124, _cap((e.output or b"").decode("utf-8", "replace") + f"\n[stopped after {timeout}s]\n"))
    except OSError as e:
        return ToolResult(shown, 126, f"[could not run {argv[0]}: {e}]\n")
    text = proc.stdout.decode("utf-8", "replace")
    if summarize is not None and proc.returncode == 0:
        text = summarize(text)
    return ToolResult(shown, proc.returncode, _cap(text))


# ------------------------------------------------------------------ tools


class Context:
    """What tools may ask the server for: an app from its own inventory."""

    def app(self, app_id: str) -> App:  # pragma: no cover - implemented by the session
        raise NotImplementedError

    def apps(self) -> List[App]:  # pragma: no cover - implemented by the session
        raise NotImplementedError


@dataclass
class Tool:
    name: str
    description: str
    params: Dict[str, str]
    run: Callable[[Dict[str, Any], Context], ToolResult]

    def describe(self) -> Dict[str, Any]:
        return {"name": self.name, "description": self.description, "params": self.params}


def _simple(argv: List[str]) -> Callable[[Dict[str, Any], Context], ToolResult]:
    def run(params: Dict[str, Any], ctx: Context) -> ToolResult:
        _no_extra(params, ())
        return run_command(argv)
    return run


def _processes(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("sort", "limit"))
    sort = _choice(params, "sort", ("cpu", "memory"), "cpu")
    limit = _int(params, "limit", 25, 1, 200)
    result = run_command(["ps", "-eo", "pid,ppid,user:16,pcpu,pmem,rss,etime,stat,args",
                          "--sort=" + ("-pcpu" if sort == "cpu" else "-rss"), "--cols", "400"])
    result.output = "\n".join(result.output.splitlines()[: limit + 1]) + "\n"
    return result


def _systemctl_user(params: Dict[str, Any]) -> List[str]:
    return ["systemctl", "--user"] if _bool(params, "user") else ["systemctl"]


def _service_status(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("unit", "user"))
    unit = _unit(params)
    return run_command(_systemctl_user(params) + ["status", "--no-pager", "--full", "--lines=20", "--", str(unit)])


def _failed_units(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("user",))
    return run_command(_systemctl_user(params) + ["list-units", "--failed", "--no-pager", "--plain"])


def _journal(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("unit", "user_unit", "priority", "minutes", "lines", "grep"))
    argv = ["journalctl", "--no-pager", "-q", "-o", "short-iso"]
    unit = _unit(params, "unit", required=False)
    user_unit = _unit(params, "user_unit", required=False)
    if unit and user_unit:
        raise ToolError("give unit or user_unit, not both")
    if unit:
        argv.append("--unit=" + unit)
    if user_unit:
        argv += ["--user", "--unit=" + user_unit]
    priority = _choice(params, "priority", ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"))
    if priority:
        argv.append("--priority=" + priority)
    argv += ["--since", f"-{_int(params, 'minutes', 30, 1, 10080)}min", f"--lines={_int(params, 'lines', 200, 1, 5000)}"]
    grep = params.get("grep")
    if grep is not None:
        if not isinstance(grep, str) or not 0 < len(grep) <= 200 or "\x00" in grep:
            raise ToolError("grep must be a pattern of 1 to 200 characters")
        argv.append("--grep=" + grep)
    return run_command(argv)


def _kernel(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("minutes", "lines"))
    return run_command(["journalctl", "--no-pager", "-q", "-o", "short-iso", "-k",
                        "--since", f"-{_int(params, 'minutes', 60, 1, 10080)}min",
                        f"--lines={_int(params, 'lines', 200, 1, 5000)}"])


def _list_dir(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("path",))
    return run_command(["ls", "-la", "--time-style=long-iso", "--", _dir(params)])


def _dir_sizes(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("path",))
    path = _dir(params)
    result = run_command(["du", "-xk", "--max-depth=1", "--", path], timeout=60)
    rows = []
    notes = []
    for line in result.output.splitlines():
        size, _, name = line.partition("\t")
        if size.isdigit():
            rows.append((int(size), name))
        elif line.strip():
            notes.append(line)
    rows.sort(reverse=True)
    lines = [f"{_kb(size):>10}  {name}" for size, name in rows[:50]]
    result.output = "\n".join(lines + notes[:20]) + "\n"
    return result


def _kb(kb: int) -> str:
    value = float(kb)
    for unit in ("KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{kb} KB"


def _container_socket(app: App) -> Optional[str]:
    for source in app.log_sources:
        if source.kind == "container":
            return source.ref.partition(":")[2].rpartition(":")[0]
    return None


def container_summary(data: Dict[str, Any]) -> Dict[str, Any]:
    """The useful, non-secret part of a container inspect: no environment, no labels."""
    state = data.get("State") or {}
    health = state.get("Health") or {}
    host = data.get("HostConfig") or {}
    config = data.get("Config") or {}
    net = data.get("NetworkSettings") or {}
    return {
        "name": str(data.get("Name", "")).lstrip("/"),
        "id": str(data.get("Id", ""))[:12],
        "image": config.get("Image"),
        "created": data.get("Created"),
        "command": " ".join(str(a) for a in (config.get("Entrypoint") or []) + (config.get("Cmd") or [])),
        "state": {k: state.get(k) for k in ("Status", "Running", "Restarting", "OOMKilled", "Dead",
                                            "ExitCode", "Error", "StartedAt", "FinishedAt")},
        "health": {
            "status": health.get("Status"),
            "failing_streak": health.get("FailingStreak"),
            "last_checks": [
                {"start": h.get("Start"), "exit_code": h.get("ExitCode"), "output": str(h.get("Output", ""))[:500]}
                for h in (health.get("Log") or [])[-3:]
            ],
        } if health else None,
        "restart_count": data.get("RestartCount"),
        "restart_policy": host.get("RestartPolicy"),
        "limits": {k: host.get(k) for k in ("Memory", "MemorySwap", "NanoCpus", "CpuQuota", "CpuPeriod", "PidsLimit")},
        "mounts": [{"type": m.get("Type"), "source": m.get("Source"), "destination": m.get("Destination"),
                    "rw": m.get("RW")} for m in (data.get("Mounts") or [])],
        "ports": net.get("Ports"),
        "networks": sorted((net.get("Networks") or {}).keys()),
        "working_dir": config.get("WorkingDir") or None,
        "user": config.get("User") or None,
        # names only, never values: through the gateway (EnvNames), or cut here from a socket of the agent's own
        "env_names": (env_names(config["EnvNames"]) if isinstance(config.get("EnvNames"), list)
                      else env_names(config.get("Env"))),
    }


def _container(params: Dict[str, Any], ctx: Context) -> Tuple[App, str, str]:
    """The container an app id names: (app, runtime socket, container id)."""
    app_id = params.get("app")
    if not isinstance(app_id, str):
        raise ToolError("app must be an app id from the inventory")
    app = ctx.app(app_id)
    sock = _container_socket(app)
    if app.kind != "container" or not app.container_id or not sock:
        raise ToolError(f"{app_id} is not a container this server can reach through a runtime socket")
    return app, sock, app.container_id


def _container_inspect(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("app",))
    app, sock, cid = _container(params, ctx)
    path = f"/containers/{quote(cid, safe='')}/json"
    try:
        data = ContainerApi(sock).get(path)
    except ApiError as e:
        return ToolResult(f"GET {path}", 1, f"[{e}]\n")
    return ToolResult(f"GET {path}", 0, _cap(json.dumps(container_summary(data), indent=2, default=str) + "\n"))


# ----------------------------------------------------------- configuration


def _owner(st: os.stat_result) -> str:
    try:
        user = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        user = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return f"{user}:{group}"


def _read_file(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("path", "from_line", "lines", "find"))
    path = params.get("path")
    if not isinstance(path, str) or not is_config_readable(path):
        raise ToolError(_POLICY + "; data files (.sql, .csv, .db, dumps) are not shown either")
    first, count, find = _page(params)
    real = os.path.realpath(path)
    shown = f"read {path}" + (f" (-> {real})" if real != os.path.normpath(path) else "")
    try:
        if not stat.S_ISREG(os.stat(real).st_mode):  # never open a device or a folder
            raise ToolError(f"{path} is a folder: list_dir shows what is in it" if os.path.isdir(real)
                            else f"{path} is not a regular file")
        # O_NONBLOCK: a FIFO swapped in meanwhile doesn't hang the session
        fd = os.open(real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except PermissionError:
        return ToolResult(shown, 13, f"[{path}: permission denied for the agent's user, which never runs as root. "
                                     "Make it readable by the agent's group to let the AI read it]\n")
    except FileNotFoundError:
        return ToolResult(shown, 2, f"[{path} does not exist]\n")
    except OSError as e:
        return ToolResult(shown, 1, f"[{path}: {e.strerror or e}]\n")
    st = os.fstat(fd)
    opened = _opened_path(fd)
    if not stat.S_ISREG(st.st_mode) or (opened is not None and not is_config_readable(opened)):
        os.close(fd)  # a folder on the way was swapped for a link after the check
        raise ToolError(f"{path} changed while it was opened; try again")
    with os.fdopen(fd, "rb") as f:
        data = f.read(MAX_READ + 1)
    head = (f"{real}  {st.st_size} bytes  modified {time.strftime('%Y-%m-%d %H:%M:%S %z', time.localtime(st.st_mtime))}"
            f"  {_owner(st)} {stat.filemode(st.st_mode)}")
    return ToolResult(shown, 0, _numbered(head, data, first, count, find))


def _page(params: Dict[str, Any]) -> Tuple[int, int, Optional[str]]:
    """from_line, lines and find of a file read."""
    first = _int(params, "from_line", 1, 1, 10 ** 7)
    count = _int(params, "lines", 400, 1, 2000)
    find = params.get("find")
    if find is not None and (not isinstance(find, str) or not 0 < len(find) <= 200 or "\x00" in find):
        raise ToolError("find must be text of 1 to 200 characters")
    return first, count, find


def _numbered(head: str, data: bytes, first: int, count: int, find: Optional[str]) -> str:
    """A file's text, masked as a whole, then the lines asked for with their numbers: "head", "(note)", lines."""
    if b"\x00" in data[:8192]:
        return head + "\n[binary file: not shown]\n"
    cut = len(data) > MAX_READ
    # masked as a whole first: a page or a search must not show part of a key whose BEGIN line it leaves out
    text = redact_config(data[:MAX_READ].decode("utf-8", "replace"))
    all_lines = [line.rstrip("\r") for line in text.split("\n")]  # "\n" only, so numbers match an editor's
    if all_lines and all_lines[-1] == "":
        all_lines.pop()
    numbered = list(enumerate(all_lines, 1))
    if find is not None:
        needle = find.lower()
        numbered = [(n, line) for n, line in numbered if needle in line.lower() and n >= first][:count]
        note = f"{len(numbered)} line(s) containing {find!r}" + (" (the first matches only)" if len(numbered) == count else "")
    else:
        numbered = numbered[first - 1: first - 1 + count]
        last = numbered[-1][0] if numbered else first - 1
        note = (f"lines {first}-{last} of {len(all_lines)}" if numbered else f"the file has {len(all_lines)} lines")
        if last < len(all_lines):
            note += f"; more from from_line={last + 1}"
    if cut:
        note += f"; only the first {MAX_READ // (1024 * 1024)} MB were read"
    body = "\n".join(f"{n:>6}  {line}" for n, line in numbered)
    return _cap(f"{head}\n({note})\n{body}\n")


def _opened_path(fd: int) -> Optional[str]:
    """Where an open file really is (Linux /proc), or None where that can't be told."""
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return None


def _find_files(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("path", "pattern", "depth"))
    folder = _dir(params)
    pattern = params.get("pattern")
    if not isinstance(pattern, str) or not _PATTERN.match(pattern):
        raise ToolError("pattern must be a file name pattern such as nginx.conf, *.yaml or docker-compose*")
    depth = _int(params, "depth", 4, 1, 8)
    result = run_command(["find", folder, "-xdev", "-maxdepth", str(depth), "-type", "f", "-name", pattern],
                         timeout=30)
    found = sorted(line for line in result.output.splitlines() if line.startswith("/") and is_config_allowed(line))
    unreadable = sum(1 for line in result.output.splitlines() if "Permission denied" in line)
    lines = found[:MAX_FOUND] or [f"No files named {pattern!r} in {folder} (depth {depth})."]
    if len(found) > MAX_FOUND:
        lines.append(f"[... {len(found) - MAX_FOUND} more: narrow the folder or the pattern ...]")
    if unreadable:
        lines.append(f"({unreadable} folder(s) the agent's user can't enter were skipped)")
    result.output = "\n".join(lines) + "\n"
    result.exit_code = 0 if found or result.exit_code in (0, 1) else result.exit_code
    return result


def _service_config(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("unit", "user"))
    unit = _unit(params)
    return run_command(_systemctl_user(params) + ["cat", "--no-pager", "--", str(unit)])


# ---------------------------------------------------------- inside containers

_CONTAINER_POLICY = ("refused by this server's policy: credentials, keys, .env files, /run/secrets and /proc, /sys, "
                     "/dev are never read inside a container")
_OLD_GATEWAY = ("the Docker gateway on this server is older than this agent and can't read files in containers; "
                "update both with ./fleet install (sudo on the server, once)")


def _old_gateway(error: str, feature: str) -> bool:
    """A gateway from before 0.5.0 refuses what it doesn't know with its list of what it allows."""
    said = error.split("HTTP 403", 1)[1] if "HTTP 403" in error else ""
    return "allows only reading containers" in said and feature not in said


def _container_files_of(app: App, sock: str, cid: str, path: str) -> Dict[str, Any]:
    try:
        return ContainerApi(sock).files(cid, path)
    except ApiError as e:
        text = str(e)
        if _old_gateway(text, "files?path"):
            raise ToolError(_OLD_GATEWAY) from None
        if "HTTP 404" in text:
            raise ToolError(f"{path} does not exist in {app.name}") from None
        raise ToolError(f"{path} in {app.name}: {text}") from None


def _mtime(ts: Any) -> str:
    return time.strftime("%Y-%m-%dT%H:%M", time.localtime(ts)) if isinstance(ts, (int, float)) else "-"


def _container_files(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("app", "path"))
    app, sock, cid = _container(params, ctx)
    path = params.get("path", "/")
    if not is_container_path_allowed(path, folder=True):
        raise ToolError(f"{path!r}: {_CONTAINER_POLICY}")
    shown = f"list {path} in {app.name}"
    found = _container_files_of(app, sock, cid, path)
    if found.get("kind") != "dir":
        what = f"a link to {found.get('link')}" if found.get("kind") == "link" else "a file: container_file shows it"
        return ToolResult(shown, 0, f"{path} in {app.name} is {what}\n")
    entries = found.get("entries") or []
    lines = [f"{path} in {app.name}: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}"
             + (" (the listing was cut: open a folder further down)" if found.get("cut") else ""),
             "KIND  MODE  OWNER  SIZE  MODIFIED  NAME"]
    for e in entries:
        mode = stat.filemode(e["mode"])[1:] if isinstance(e.get("mode"), int) else "-"
        size = str(e["size"]) if isinstance(e.get("size"), int) else "-"
        name = str(e.get("name", "")).replace("\n", "?")
        link = f" -> {e['link']}" if e.get("link") else ""
        lines.append(f"{e.get('kind', '?')}  {mode}  {e.get('owner') or '-'}  {size}  {_mtime(e.get('mtime'))}  {name}{link}")
    return ToolResult(shown, 0, _cap("\n".join(lines) + "\n"))


def _container_file(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("app", "path", "from_line", "lines", "find"))
    app, sock, cid = _container(params, ctx)
    path = params.get("path")
    if not is_container_path_allowed(path, content=True):
        raise ToolError(f"{path!r}: {_CONTAINER_POLICY}; data files (.sql, .csv, .db, dumps) are not shown either")
    first, count, find = _page(params)
    shown = f"read {path} in {app.name}"
    found = _container_files_of(app, sock, cid, str(path))
    kind = found.get("kind")
    if kind == "dir":
        raise ToolError(f"{path} is a folder in {app.name}: container_files lists it")
    if kind == "link":
        return ToolResult(shown, 0, f"{path} in {app.name} is a link to {found.get('link')}: read that path\n")
    if kind != "file":
        raise ToolError(f"{path} in {app.name} is not a regular file")
    size = found.get("size") or 0
    mode = stat.filemode(found["mode"])[1:] if isinstance(found.get("mode"), int) else "-"
    head = f"{path} in {app.name}  {size} bytes  modified {_mtime(found.get('mtime'))}  {found.get('owner') or '-'} {mode}"
    data = found.get("data")
    if data is None:
        return ToolResult(shown, 0, f"{head}\n[larger than {MAX_READ // (1024 * 1024)} MB: not read]\n")
    return ToolResult(shown, 0, _numbered(head, data, first, count, find))


def _docker_disk(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ())
    sockets: List[str] = []
    for app in ctx.apps():
        sock = _container_socket(app) if app.kind == "container" else None
        if sock and sock not in sockets:
            sockets.append(sock)
    for gw in GATEWAY_SOCKETS:
        if not sockets and os.path.exists(gw):
            sockets.append(gw)
    if not sockets:
        raise ToolError("no container runtime this agent can reach on this server")
    out = []
    for sock in sockets[:3]:
        try:
            out.append(disk_summary(sock, ContainerApi(sock).disk_use()))
        except ApiError as e:
            text = str(e)
            if _old_gateway(text, "/system/df"):
                text = _OLD_GATEWAY.replace("can't read files in containers", "can't read Docker's disk use")
            out.append({"socket": sock, "error": text[:500]})
    return ToolResult("GET /system/df", 0 if any("error" not in o for o in out) else 1,
                      _cap(json.dumps(out, indent=1, default=str) + "\n"))


def _size(value: Any) -> int:
    return value if isinstance(value, int) and value > 0 else 0


def disk_summary(sock: str, data: Any) -> Dict[str, Any]:
    """Docker's disk use, added up: what images, containers' own layers, volumes and build cache take, and what
    nothing uses (what docker system prune would free), with the largest of each."""
    data = data if isinstance(data, dict) else {}
    images = [i for i in data.get("Images") or [] if isinstance(i, dict)]
    containers = [c for c in data.get("Containers") or [] if isinstance(c, dict)]
    volumes = [v for v in data.get("Volumes") or [] if isinstance(v, dict)]
    cache = [b for b in data.get("BuildCache") or [] if isinstance(b, dict)]

    def vsize(v: Dict[str, Any]) -> int:
        return _size(v.get("Size") if "Size" in v else (v.get("UsageData") or {}).get("Size"))

    def vrefs(v: Dict[str, Any]) -> Any:
        return v.get("RefCount") if "RefCount" in v else (v.get("UsageData") or {}).get("RefCount")

    def tag(i: Dict[str, Any]) -> str:
        tags = [t for t in i.get("RepoTags") or [] if t and t != "<none>:<none>"]
        return tags[0] if tags else str(i.get("Id", ""))[7:19] or "?"

    unused_images = [i for i in images if not i.get("Containers")]
    return {
        "socket": sock,
        "images": {"count": len(images), "bytes": _size(data.get("LayersSize")) or sum(_size(i.get("Size")) for i in images),
                   "unused": len(unused_images), "unused_bytes": sum(_size(i.get("Size")) - _size(i.get("SharedSize"))
                                                                     for i in unused_images)},
        "largest_images": [{"name": tag(i), "bytes": _size(i.get("Size")), "containers": i.get("Containers")}
                           for i in sorted(images, key=lambda i: -_size(i.get("Size")))[:10]],
        "containers": {"count": len(containers), "bytes": sum(_size(c.get("SizeRw")) for c in containers),
                       "stopped": sum(1 for c in containers if c.get("State") not in ("running", "restarting"))},
        "largest_containers": [{"name": str((c.get("Names") or ["?"])[0]).lstrip("/"), "bytes": _size(c.get("SizeRw")),
                                "state": c.get("State")}
                               for c in sorted(containers, key=lambda c: -_size(c.get("SizeRw")))[:10]],
        "volumes": {"count": len(volumes), "bytes": sum(vsize(v) for v in volumes),
                    "unused": sum(1 for v in volumes if vrefs(v) == 0),
                    "unused_bytes": sum(vsize(v) for v in volumes if vrefs(v) == 0)},
        "largest_volumes": [{"name": str(v.get("Name", ""))[:80], "bytes": vsize(v), "containers": vrefs(v)}
                            for v in sorted(volumes, key=lambda v: -vsize(v))[:10]],
        "build_cache": {"count": len(cache), "bytes": sum(_size(b.get("Size")) for b in cache),
                        "unused_bytes": sum(_size(b.get("Size")) for b in cache if not b.get("InUse") and not b.get("Shared"))},
    }


# ------------------------------------------------------------------ network


def _target(params: Dict[str, Any]) -> Tuple[str, int]:
    if "port" not in params:
        raise ToolError("port is required: a TCP port from 1 to 65535")
    port = _int(params, "port", 0, 1, 65535)
    try:
        return localnet.local_address(params.get("address")), port
    except localnet.CheckError as e:
        raise ToolError(str(e)) from None


def _port_check(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("port", "address"))
    address, port = _target(params)
    code, text = localnet.port_check(address, port)
    return ToolResult(f"connect {address} port {port}", code, text)


def _http_check(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("port", "address", "path", "https", "vhost"))
    address, port = _target(params)
    path = params.get("path", "/")
    if not isinstance(path, str) or not _PATH_CHARS.match(path) or "/../" in path + "/":
        raise ToolError("path must be a plain URL path such as /health (no query string)")
    vhost = _vhost(params)
    https = _bool(params, "https")
    code, text = localnet.http_check(address, port, path, https, vhost)
    return ToolResult(f"GET {'https' if https else 'http'} {address} port {port} {path}", code, _cap(text))


def _vhost(params: Dict[str, Any]) -> Optional[str]:
    vhost = params.get("vhost")
    if vhost is not None and (not isinstance(vhost, str) or not _VHOST.match(vhost)):
        raise ToolError("vhost must be a host name such as shop.example.com (sent to this server only)")
    return vhost


def _cert_check(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("port", "address", "vhost"))
    address, port = _target(params)
    vhost = _vhost(params)
    code, text = localnet.cert_check(address, port, vhost.split(":")[0] if vhost else None)
    return ToolResult(f"TLS {address} port {port}", code, _cap(text))


def _timers(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("user",))
    return run_command(_systemctl_user(params) + ["list-timers", "--all", "--no-pager"])


def _package(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("name",))
    name = params.get("name")
    if not isinstance(name, str) or not _PACKAGE.match(name):
        raise ToolError("name must be a package name such as nginx or openssl* (a * matches any characters)")
    result = run_command(["dpkg-query", "-W", "-f", "${binary:Package} ${Version} ${db:Status-Abbrev}\\n", "--", name])
    if result.exit_code == 0:  # known to dpkg but not installed ("un"): not worth a line
        rows = [line for line in result.output.splitlines() if not line.rstrip().endswith((" un", " pn"))]
        result.output = "\n".join(rows) + "\n" if rows else f"No installed package matches {name!r}.\n"
    if result.exit_code == 127:  # not Debian or Ubuntu
        result = run_command(["rpm", "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\\n", name])
        if result.exit_code == 0 and not result.output.strip():
            result.output = f"No installed package matches {name!r}.\n"
    return result


def _connections(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("port",))
    if "port" not in params:
        return run_command(["ss", "-s"])
    port = _int(params, "port", 0, 1, 65535)
    # ss picks the port's connections; all of them are counted, however many (the output isn't cut first)
    return run_command(["ss", "-tan", "(", "sport", "=", f":{port}", "or", "dport", "=", f":{port}", ")"],
                       summarize=lambda text: localnet.connections_on(text, port))


_UNIT_HELP = "systemd unit name, e.g. nginx.service"
TOOLS: Dict[str, Tool] = {t.name: t for t in [
    Tool("uptime", "Uptime and load averages.", {}, _simple(["uptime"])),
    Tool("memory", "Memory and swap use in MB (free -m).", {}, _simple(["free", "-m"])),
    Tool("disk", "Space used on each filesystem (df -hT).", {}, _simple(["df", "-hT"] + _DF_SKIP)),
    Tool("disk_inodes", "Inodes used on each filesystem (df -i).", {}, _simple(["df", "-i"] + _DF_SKIP)),
    Tool("processes", "Top processes with their command lines (masked).",
         {"sort": "cpu (default) or memory", "limit": "how many, 1-200 (default 25)"}, _processes),
    Tool("ports", "Listening TCP and UDP ports, with the process where the agent's user may see it (ss -tulnp).", {},
         _simple(["ss", "-tulnp"])),
    Tool("connections", "Socket counts by state (ss -s); with port, the TCP connections to or from that port by "
         "state and by the other end.", {"port": "a TCP port (optional)"}, _connections),
    Tool("network", "Network interfaces and addresses (ip -br addr).", {}, _simple(["ip", "-br", "addr"])),
    Tool("routes", "The routing table (ip route).", {}, _simple(["ip", "route", "show"])),
    Tool("port_check", "Is a TCP port open on this server? Connects to 127.0.0.1 or one of the server's own "
         "addresses only.", {"port": "1-65535", "address": "an address of this server (default 127.0.0.1)"},
         _port_check),
    Tool("http_check", "GET one page of a web service on this server: status, timings, main headers, the start "
         "of the body (masked). Own addresses only; redirects are not followed.",
         {"port": "1-65535", "address": "an address of this server (default 127.0.0.1)",
          "path": "URL path, default / (no query string)", "https": "true for HTTPS (certificate not checked)",
          "vhost": "Host header to send, for a virtual host (default localhost)"}, _http_check),
    Tool("service_status", "systemctl status of one unit, with its last 20 log lines.",
         {"unit": _UNIT_HELP, "user": "true for a user service of the agent's user"}, _service_status),
    Tool("failed_units", "Units in the failed state.", {"user": "true for the agent user's own services"},
         _failed_units),
    Tool("journal", "Journal entries, newest last.",
         {"unit": _UNIT_HELP + " (optional)", "user_unit": "a user service of the agent's user (optional)",
          "priority": "lowest priority to show: emerg alert crit err warning notice info debug",
          "minutes": "how far back, 1-10080 (default 30)", "lines": "at most, 1-5000 (default 200)",
          "grep": "only entries matching this pattern (optional)"}, _journal),
    Tool("kernel", "Kernel messages (OOM killer, disk and network errors).",
         {"minutes": "how far back, 1-10080 (default 60)", "lines": "at most, 1-5000 (default 200)"}, _kernel),
    Tool("container_inspect", "State, health, limits, mounts, ports and environment variable names (never their "
         "values) of a container.", {"app": "the container's app id from the inventory"}, _container_inspect),
    Tool("container_files", "What is in a folder inside a container (names, sizes, times; never contents).",
         {"app": "the container's app id", "path": "a folder inside the container (default /)"}, _container_files),
    Tool("container_file", "A configuration or text file inside a container, with line numbers, secrets masked. "
         "Never credentials, keys, .env files, /run/secrets or data dumps.",
         {"app": "the container's app id", "path": "a file inside the container", "from_line": "first line (default 1)",
          "lines": "at most, 1-2000 (default 400)", "find": "only lines containing this text (optional)"},
         _container_file),
    Tool("docker_disk", "Disk used by container images, containers, volumes and build cache, and what nothing uses.",
         {}, _docker_disk),
    Tool("list_dir", "Files in a folder (names, sizes, owners, times; never contents).",
         {"path": "a folder the path policy allows"}, _list_dir),
    Tool("cert_check", "The TLS certificate a port on this server presents: names, issuer, dates, days left.",
         {"port": "1-65535", "address": "an address of this server (default 127.0.0.1)",
          "vhost": "the name to ask for (SNI), for a server with several certificates"}, _cert_check),
    Tool("timers", "systemd timers: when each last ran and runs next.",
         {"user": "true for the agent user's own timers"}, _timers),
    Tool("package", "Installed version of a package (dpkg or rpm).", {"name": "e.g. nginx or openssl*"}, _package),
    Tool("dir_sizes", "Size of each item in a folder, largest first (du).",
         {"path": "a folder the path policy allows"}, _dir_sizes),
    Tool("read_file", "A configuration or text file, with line numbers, secrets masked. Never credentials, keys, "
         ".env files or data dumps.",
         {"path": "a file under /etc or another allowed folder", "from_line": "first line (default 1)",
          "lines": "at most, 1-2000 (default 400)", "find": "only lines containing this text (optional)"},
         _read_file),
    Tool("find_files", "Files whose name matches a pattern, in a folder and below (names only).",
         {"path": "a folder the path policy allows", "pattern": "e.g. *.conf or docker-compose*",
          "depth": "how deep, 1-8 (default 4)"}, _find_files),
    Tool("service_config", "A systemd unit's files as systemd reads them, drop-ins included (systemctl cat), "
         "secrets masked.", {"unit": _UNIT_HELP, "user": "true for a user service of the agent's user"},
         _service_config),
]}


def run_tool(name: Any, params: Any, ctx: Context) -> ToolResult:
    if not isinstance(name, str) or name not in TOOLS:
        raise ToolError(f"unknown tool {name!r}; known: {', '.join(sorted(TOOLS))}")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ToolError("args must be an object")
    return TOOLS[name].run(params, ctx)
