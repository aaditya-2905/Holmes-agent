"""Read-only systemd queries, done without root through ``systemctl show``."""

from __future__ import annotations

import os
import subprocess
from typing import Dict, Iterable, List, Optional

UNIT_PROPERTIES = (
    "Id",
    "Description",
    "ActiveState",
    "SubState",
    "Result",
    "NRestarts",
    "ExecMainStatus",
    "ExecMainStartTimestamp",
    "MainPID",
    "User",
    "FragmentPath",
    "DropInPaths",
    "StandardOutput",
    "StandardError",
    "LogsDirectory",
    "WorkingDirectory",
    "ControlGroup",
)

_TIMEOUT = 15
_BATCH = 100


def systemctl_env() -> Dict[str, str]:
    """A clean environment for systemctl that can still reach the agent's own user manager (--user).

    Without XDG_RUNTIME_DIR, ``systemctl --user`` fails with "Failed to connect to bus".
    """
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0"}
    runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    if os.path.isdir(runtime):
        env["XDG_RUNTIME_DIR"] = runtime
    return env


def _run(args: List[str]) -> Optional[str]:
    try:
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            timeout=_TIMEOUT,
            env=systemctl_env(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode not in (0, 1):
        return None
    return proc.stdout.decode("utf-8", "replace")


class Systemd:
    def __init__(self, systemctl: str = "systemctl") -> None:
        self.systemctl = systemctl

    def available(self) -> bool:
        return _run([self.systemctl, "--version"]) is not None

    def show(self, units: Iterable[str], user: bool = False) -> Dict[str, Dict[str, str]]:
        """Properties of each unit, keyed by unit name."""
        units = list(dict.fromkeys(units))
        result: Dict[str, Dict[str, str]] = {}
        for start in range(0, len(units), _BATCH):
            batch = units[start : start + _BATCH]
            args = [self.systemctl] + (["--user"] if user else []) + [
                "show",
                "--no-pager",
                "-p",
                ",".join(UNIT_PROPERTIES),
                "--",
            ] + batch
            out = _run(args)
            if out is None:
                continue
            for block in out.split("\n\n"):
                props: Dict[str, str] = {}
                for line in block.splitlines():
                    key, sep, value = line.partition("=")
                    if sep:
                        props[key] = value
                if props.get("Id"):
                    result[props["Id"]] = props
        return result

    def failed_units(self, user: bool = False) -> List[str]:
        args = [self.systemctl] + (["--user"] if user else []) + [
            "list-units",
            "--state=failed",
            "--type=service",
            "--no-legend",
            "--plain",
            "--no-pager",
        ]
        out = _run(args) or ""
        units = []
        for line in out.splitlines():
            parts = line.split()
            if parts and parts[0].endswith(".service"):
                units.append(parts[0])
        return units


def unit_file_outputs(props: Dict[str, str]) -> List[str]:
    """File paths from StandardOutput=/StandardError= file:, append: or truncate:.

    ``systemctl show`` reports only "file", so the unit file and its
    drop-ins are read directly; they are world-readable.
    """
    paths: List[str] = []
    files = [props.get("FragmentPath", "")] + props.get("DropInPaths", "").split()
    for path in files:
        if not path:
            continue
        try:
            with open(path, "r", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        for line in lines:
            key, sep, value = line.strip().partition("=")
            if not sep or key.strip() not in ("StandardOutput", "StandardError"):
                continue
            value = value.strip()
            for prefix in ("file:", "append:", "truncate:"):
                if value.startswith(prefix):
                    target = value[len(prefix):]
                    if target and target not in paths:
                        paths.append(target)
    return paths


def logs_directories(props: Dict[str, str], user_home: Optional[str] = None) -> List[str]:
    """Absolute paths for LogsDirectory= entries."""
    names = props.get("LogsDirectory", "").split()
    if not names:
        return []
    if user_home:
        base = os.path.join(user_home, ".local", "state", "log")
    else:
        base = "/var/log"
    return [os.path.join(base, n.split(":", 1)[0]) for n in names]
