"""Read-only diagnostic tools the control plane may run here (``tool.run``).

The control plane picks a tool by name and passes simple parameters; it never
sends a command line. Each tool builds a fixed argv (no shell), parameters are
validated, paths go through the local path policy, apps are looked up in this
server's own inventory, and every output is masked and capped.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

from holmes_node.containers import ApiError, ContainerApi
from holmes_node.models import App
from holmes_node.policy import is_path_allowed
from holmes_node.redact import redact_text

MAX_OUTPUT = 256 * 1024
TIMEOUT = 20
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


def _dir(params: Dict[str, Any]) -> str:
    path = params.get("path")
    # checked as a path inside the folder too, so ~/.ssh is refused like ~/.ssh/id_rsa
    if not isinstance(path, str) or not is_path_allowed(path) or not is_path_allowed(path.rstrip("/") + "/x"):
        raise ToolError("path is refused by this server's path policy (allowed folders only, no credential files)")
    real = os.path.realpath(path)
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


def run_command(argv: List[str], timeout: int = TIMEOUT) -> ToolResult:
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
    return ToolResult(shown, proc.returncode, _cap(proc.stdout.decode("utf-8", "replace")))


# ------------------------------------------------------------------ tools


class Context:
    """What tools may ask the server for: an app from its own inventory."""

    def app(self, app_id: str) -> App:  # pragma: no cover - implemented by the session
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
    }


def _container_inspect(params: Dict[str, Any], ctx: Context) -> ToolResult:
    _no_extra(params, ("app",))
    app_id = params.get("app")
    if not isinstance(app_id, str):
        raise ToolError("app must be an app id from the inventory")
    app = ctx.app(app_id)
    sock = _container_socket(app)
    if app.kind != "container" or not app.container_id or not sock:
        raise ToolError(f"{app_id} is not a container this server can reach through a runtime socket")
    path = f"/containers/{quote(app.container_id, safe='')}/json"
    try:
        data = ContainerApi(sock).get(path)
    except ApiError as e:
        return ToolResult(f"GET {path}", 1, f"[{e}]\n")
    return ToolResult(f"GET {path}", 0, _cap(json.dumps(container_summary(data), indent=2, default=str) + "\n"))


_UNIT_HELP = "systemd unit name, e.g. nginx.service"
TOOLS: Dict[str, Tool] = {t.name: t for t in [
    Tool("uptime", "Uptime and load averages.", {}, _simple(["uptime"])),
    Tool("memory", "Memory and swap use in MB (free -m).", {}, _simple(["free", "-m"])),
    Tool("disk", "Space used on each filesystem (df -hT).", {}, _simple(["df", "-hT"] + _DF_SKIP)),
    Tool("disk_inodes", "Inodes used on each filesystem (df -i).", {}, _simple(["df", "-i"] + _DF_SKIP)),
    Tool("processes", "Top processes with their command lines (masked).",
         {"sort": "cpu (default) or memory", "limit": "how many, 1-200 (default 25)"}, _processes),
    Tool("ports", "Listening TCP and UDP ports (ss -tuln).", {}, _simple(["ss", "-tuln"])),
    Tool("connections", "Socket counts by state (ss -s).", {}, _simple(["ss", "-s"])),
    Tool("network", "Network interfaces and addresses (ip -br addr).", {}, _simple(["ip", "-br", "addr"])),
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
    Tool("container_inspect", "State, health, limits, mounts and ports of a container (no environment).",
         {"app": "the container's app id from the inventory"}, _container_inspect),
    Tool("list_dir", "Files in a folder (names, sizes, times; never contents).",
         {"path": "a folder the path policy allows"}, _list_dir),
    Tool("dir_sizes", "Size of each item in a folder, largest first (du).",
         {"path": "a folder the path policy allows"}, _dir_sizes),
]}


def run_tool(name: Any, params: Any, ctx: Context) -> ToolResult:
    if not isinstance(name, str) or name not in TOOLS:
        raise ToolError(f"unknown tool {name!r}; known: {', '.join(sorted(TOOLS))}")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ToolError("args must be an object")
    return TOOLS[name].run(params, ctx)
