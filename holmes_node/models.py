from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class LogSource:
    """One place an app writes logs to.

    kind:
      journal    ref is a journalctl match, e.g. "_SYSTEMD_UNIT=mysql.service"
      file       ref is an absolute file path
      glob       ref is an absolute glob, re-expanded on every scan
      container  ref is "<runtime>:<socket>:<container id>" (runtime log API)
    via: how it was found (open_fd, unit_stdout, logs_directory, argv,
      conventional_dir, container_runtime, container_mount, journal, override)
    """

    kind: str
    ref: str
    via: str
    readable: bool
    note: str = ""


@dataclass
class Resources:
    memory_bytes: Optional[int] = None
    memory_limit_bytes: Optional[int] = None
    memory_peak_bytes: Optional[int] = None
    cpu_usage_usec: Optional[int] = None
    pids: Optional[int] = None
    oom_kills: Optional[int] = None
    memory_pressure_avg10: Optional[float] = None
    cpu_pressure_avg10: Optional[float] = None


@dataclass
class ProcessInfo:
    pid: int
    comm: str
    cmdline: str
    user: str


@dataclass
class App:
    """Anything that runs on the server and that someone cares about."""

    id: str
    name: str
    kind: str  # "service" | "container"
    runtime: str  # "systemd" | "systemd-user" | "docker" | "podman"
    role: str = "app"  # "app" | "system" (OS plumbing, hidden by default)
    owner: Optional[str] = None  # user the app runs as
    state: str = "unknown"  # running | exited | failed | inactive | ...
    description: str = ""
    cgroup: Optional[str] = None
    unit: Optional[str] = None
    container_id: Optional[str] = None
    image: Optional[str] = None
    restart_count: Optional[int] = None
    exit_code: Optional[int] = None
    started_at: Optional[str] = None
    resources: Resources = field(default_factory=Resources)
    processes: List[ProcessInfo] = field(default_factory=list)
    log_sources: List[LogSource] = field(default_factory=list)
    labels: Dict[str, str] = field(default_factory=dict)


@dataclass
class Capability:
    name: str
    available: bool
    detail: str = ""
    hint: str = ""


@dataclass
class Inventory:
    host: Dict[str, Any]
    capabilities: List[Capability]
    apps: List[App]
    collected_at: str
    agent_version: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
