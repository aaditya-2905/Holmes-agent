"""Restarting an app, the only thing the agent changes, and only where root allowed it.

The control plane can ask for ``action.run {"action": "restart", "app": ID}`` after an engineer
approved it. The agent restarts the app only if this server's allow file lists it:

    /etc/holmes-node/actions.json   (root-owned, not writable by anyone else)
    {"restart": {"containers": "all" | ["name", ...], "units": ["nginx.service", ...]}}

Without that file nothing can be restarted. The agent's user can't write it, and neither can the
control plane: it is written with sudo by ``./fleet install NAME LOGIN --allow-restarts ...``.
Containers are restarted through holmes-docker-gateway, which checks the same file itself; system
services with ``systemctl restart``, which polkit allows the agent's user for the listed units only
(the rule is installed with the file). One restart of an app per COOLDOWN, whatever is asked.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import stat
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Union
from urllib.parse import quote

from holmes_node.containers import ApiError, ContainerApi
from holmes_node.models import App
from holmes_node.systemd import systemctl_env

ALLOW_FILE = "/etc/holmes-node/actions.json"
STATE_FILE = "actions-state.json"
COOLDOWN = 300.0
STOP_TIMEOUT = 10        # seconds the app gets to stop before it is killed
SETTLE = 20.0            # how long to wait for it to be running again
UNIT_TIMEOUT = 75        # systemctl restart; with SETTLE it stays inside the control plane's 120 s
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,199}\.service$")
MAX_ALLOW_FILE = 64 * 1024


class ActionError(Exception):
    """Not done, and why (for the engineer)."""


@dataclass
class Allowed:
    containers: Union[str, List[str]] = field(default_factory=list)  # "all" or container names
    units: List[str] = field(default_factory=list)
    problem: Optional[str] = None

    def container(self, name: str) -> bool:
        return self.containers == "all" or name in self.containers

    def to_dict(self) -> Dict[str, Any]:
        return {"restart_containers": self.containers, "restart_units": list(self.units), "problem": self.problem,
                "file": ALLOW_FILE}


def _root_only(path: str) -> Optional[str]:
    """Why the file can't be trusted, or None: it and its folder must be root's, writable by no one else."""
    for p in (path, os.path.dirname(path)):
        st = os.stat(p)
        if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return f"{p} must belong to root and be writable only by root; ignored, so nothing can be restarted"
    return None


def load_allowed(path: str = ALLOW_FILE, require_root: bool = True) -> Allowed:
    """What may be restarted here. A missing file allows nothing; a bad one allows nothing and says why."""
    try:
        problem = _root_only(path) if require_root else None
        if problem:
            return Allowed(problem=problem)
        with open(path, "rb") as f:
            raw = f.read(MAX_ALLOW_FILE + 1)
    except FileNotFoundError:
        return Allowed()
    except OSError as e:
        return Allowed(problem=f"{path}: {e}")
    try:
        data = json.loads(raw) if len(raw) <= MAX_ALLOW_FILE else None
    except ValueError:
        data = None
    restart = data.get("restart") if isinstance(data, dict) else None
    if not isinstance(restart, dict):
        return Allowed(problem=f'{path} is not {{"restart": {{"containers": ..., "units": [...]}}}}; nothing allowed')
    containers = restart.get("containers", [])
    if containers != "all":
        containers = [c for c in containers if isinstance(c, str) and NAME.match(c)] if isinstance(containers,
                                                                                                    list) else []
    units = restart.get("units", [])
    units = [u for u in units if isinstance(u, str) and UNIT.match(u)] if isinstance(units, list) else []
    return Allowed(containers=containers, units=units)


def _container_socket(app: App) -> Optional[str]:
    for source in app.log_sources:
        if source.kind == "container":
            return source.ref.partition(":")[2].rpartition(":")[0]
    return None


def _me() -> str:
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return str(os.getuid())


def _run(argv: List[str], timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          timeout=timeout, env=systemctl_env())


class Restarter:
    def __init__(self, state_dir: str, allowed: Callable[[], Allowed] = load_allowed,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
                 systemctl: str = "systemctl") -> None:
        self.state_dir = state_dir
        self.allowed = allowed
        self.clock = clock
        self.sleep = sleep
        self.systemctl = systemctl

    # ---------------------------------------------------------- cooldown

    def _state_path(self) -> str:
        return os.path.join(self.state_dir, STATE_FILE)

    def _last(self) -> Dict[str, float]:
        try:
            with open(self._state_path()) as f:
                data = json.load(f)
            return {str(k): float(v) for k, v in data.items()} if isinstance(data, dict) else {}
        except (OSError, ValueError, TypeError):
            return {}

    def _remember(self, app_id: str, now: float) -> None:
        last = {k: v for k, v in self._last().items() if now - v < COOLDOWN}
        last[app_id] = now
        path = self._state_path()
        with open(path + ".tmp", "w") as f:
            json.dump(last, f)
        os.replace(path + ".tmp", path)

    # ----------------------------------------------------------- restart

    def check(self, app: App) -> Allowed:
        """Raise ActionError unless this app may be restarted now."""
        allowed = self.allowed()
        if allowed.problem:
            raise ActionError(allowed.problem)
        if app.kind == "container":
            if not allowed.container(app.name):
                raise ActionError(f"restarting the container {app.name} is not allowed on this server ({ALLOW_FILE}"
                                  " does not list it)")
        elif app.runtime in ("systemd", "systemd-user") and app.unit:
            if app.unit not in allowed.units:
                raise ActionError(f"restarting {app.unit} is not allowed on this server ({ALLOW_FILE} does not "
                                  "list it)")
            if app.runtime == "systemd-user" and app.owner not in (None, _me()):
                raise ActionError(f"{app.unit} is a service of the user {app.owner}: only the agent's own user "
                                  "services can be restarted")
        else:
            raise ActionError(f"{app.id} is neither a container nor a systemd service: it can't be restarted")
        last = self._last().get(app.id)
        now = self.clock()
        if last is not None and now - last < COOLDOWN:
            raise ActionError(f"{app.name} was restarted {now - last:.0f} s ago; one restart per "
                              f"{COOLDOWN / 60:.0f} min, so a fix can't turn into a restart loop")
        return allowed

    def restart(self, app: App) -> Dict[str, Any]:
        self.check(app)
        self._remember(app.id, self.clock())  # before: a restart that fails half-way still counts
        if app.kind == "container":
            state = self._restart_container(app)
        else:
            state = self._restart_unit(app)
        ok = state in ("running", "active")
        return {"action": "restart", "app": app.id, "ok": ok, "state": state,
                "detail": f"{app.name} is {state} again" if ok else f"{app.name} is {state} after the restart"}

    def _restart_container(self, app: App) -> str:
        sock = _container_socket(app)
        if not app.container_id or not sock:
            raise ActionError(f"{app.name}: no runtime socket to reach it through")
        api = ContainerApi(sock)
        cid = quote(app.container_id, safe="")
        try:
            api.post(f"/containers/{cid}/restart?t={STOP_TIMEOUT}", timeout=STOP_TIMEOUT + 30)
        except ApiError as e:
            raise ActionError(f"restarting {app.name} failed: {e}") from e
        state = "unknown"
        deadline = self.clock() + SETTLE
        while True:
            try:
                state = str((api.get(f"/containers/{cid}/json").get("State") or {}).get("Status") or "unknown")
            except ApiError:
                state = "unknown"
            if state == "running" or self.clock() >= deadline:
                return state
            self.sleep(2)

    def _restart_unit(self, app: App) -> str:
        assert app.unit is not None
        user = ["--user"] if app.runtime == "systemd-user" else []
        try:
            proc = _run([self.systemctl, *(user or ["--no-ask-password"]), "restart", app.unit],
                        timeout=UNIT_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise ActionError(f"systemctl restart {app.unit}: {e}") from e
        if proc.returncode != 0:
            out = proc.stdout.decode("utf-8", "replace").strip()[-500:]
            if "authentication" in out.lower() or "access denied" in out.lower() or "interactive" in out.lower():
                out += (" (polkit does not allow it: ./fleet install with --allow-restarts writes the rule, and "
                        "needs polkit 0.106 or later)")
            raise ActionError(f"systemctl restart {app.unit} failed: {out}")
        state = "unknown"
        deadline = self.clock() + SETTLE
        while True:
            try:
                shown = _run([self.systemctl, *user, "show", "-p", "ActiveState", "--value", app.unit], timeout=15)
                state = shown.stdout.decode().strip() or "unknown"
            except (OSError, subprocess.TimeoutExpired):
                state = "unknown"
            if state == "active" or self.clock() >= deadline:
                return state
            self.sleep(2)
