"""Find workloads in the cgroup v2 tree and read their resource usage.

Every workload on a systemd host lives in a cgroup, whatever started it:
system services, user services, Docker and Podman containers. The cgroup
files are world-readable, so a non-root agent sees all of them.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional

from holmes_node.models import Resources

_HEX_ID = r"[0-9a-f]{64}"
_DOCKER_SCOPE = re.compile(r"^docker-(" + _HEX_ID + r")\.scope$")
_PODMAN_SCOPE = re.compile(r"^libpod-(" + _HEX_ID + r")(?:\.scope)?$")
_PODMAN_CONMON = re.compile(r"^libpod-conmon-" + _HEX_ID)
_BARE_ID = re.compile(r"^(" + _HEX_ID + r")$")
_USER_MANAGER = re.compile(r"^user@(\d+)\.service$")
_USER_SLICE = re.compile(r"^user-(\d+)\.slice$")


@dataclass
class CgroupWorkload:
    path: str  # relative to the cgroup root, starting with "/"
    kind: str  # "unit" | "container"
    runtime: str  # "systemd" | "systemd-user" | "docker" | "podman"
    name: str  # unit name or container id
    uid: Optional[int] = None  # owning user for user units and rootless containers
    container_ids: List[str] = field(default_factory=list)  # Podman inside a unit


def _unescape_unit(name: str) -> str:
    # systemd escapes "-" in instance names as \x2d in cgroup directory names
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), name)


class CgroupReader:
    def __init__(self, root: str = "/sys/fs/cgroup") -> None:
        self.root = root

    def available(self) -> bool:
        return os.path.isfile(os.path.join(self.root, "cgroup.controllers"))

    def _abs(self, rel: str) -> str:
        return os.path.join(self.root, rel.lstrip("/"))

    def workloads(self) -> List[CgroupWorkload]:
        found: List[CgroupWorkload] = []
        self._walk("/", None, found)
        return found

    def _walk(
        self, rel: str, uid: Optional[int], found: List[CgroupWorkload]
    ) -> None:
        try:
            entries = sorted(
                e.name for e in os.scandir(self._abs(rel)) if e.is_dir(follow_symlinks=False)
            )
        except OSError:
            return
        for entry in entries:
            child = rel.rstrip("/") + "/" + entry
            m = _USER_SLICE.match(entry)
            if m:
                self._walk(child, int(m.group(1)), found)
                continue
            m = _USER_MANAGER.match(entry)
            if m:
                self._walk(child, int(m.group(1)), found)
                continue
            container = self._container(entry, rel)
            if container:
                runtime, cid = container
                found.append(
                    CgroupWorkload(child, "container", runtime, cid, uid=uid)
                )
                continue  # never descend into a container (nested systemd, kind)
            if _PODMAN_CONMON.match(entry):
                continue
            if entry.endswith(".service"):
                if not self._populated(child):
                    continue
                runtime = "systemd-user" if uid is not None else "systemd"
                workload = CgroupWorkload(
                    child, "unit", runtime, _unescape_unit(entry), uid=uid
                )
                workload.container_ids = self._nested_podman(child)
                found.append(workload)
                continue
            if entry.endswith(".slice") or entry in ("docker", "libpod_parent", "machine"):
                self._walk(child, uid, found)

    def _container(self, entry: str, parent: str) -> Optional[tuple]:
        m = _DOCKER_SCOPE.match(entry)
        if m:
            return "docker", m.group(1)
        m = _PODMAN_SCOPE.match(entry)
        if m:
            return "podman", m.group(1)
        m = _BARE_ID.match(entry)
        if m:  # cgroupfs driver: /docker/<id> or /libpod_parent/<id>
            parent_name = os.path.basename(parent.rstrip("/"))
            return ("podman" if "libpod" in parent_name else "docker"), m.group(1)
        return None

    def _nested_podman(self, rel: str) -> List[str]:
        """Podman containers started by a systemd unit (quadlet, podman generate systemd)."""
        ids = []
        try:
            for e in os.scandir(self._abs(rel)):
                m = _PODMAN_SCOPE.match(e.name)
                if m:
                    ids.append(m.group(1))
                elif e.name.startswith("libpod-payload-"):
                    ids.append(e.name[len("libpod-payload-"):])
        except OSError:
            pass
        return ids

    def _populated(self, rel: str) -> bool:
        events = self._read(rel, "cgroup.events")
        if events is None:
            return True
        return "populated 1" in events

    def _read(self, rel: str, name: str) -> Optional[str]:
        try:
            with open(os.path.join(self._abs(rel), name), "r") as f:
                return f.read()
        except OSError:
            return None

    def _read_int(self, rel: str, name: str) -> Optional[int]:
        text = self._read(rel, name)
        if text is None:
            return None
        text = text.strip()
        if text == "max" or not text:
            return None
        try:
            return int(text)
        except ValueError:
            return None

    def _read_kv(self, rel: str, name: str) -> Dict[str, int]:
        text = self._read(rel, name) or ""
        out: Dict[str, int] = {}
        for line in text.splitlines():
            parts = line.split()
            if len(parts) == 2:
                try:
                    out[parts[0]] = int(parts[1])
                except ValueError:
                    pass
        return out

    def _pressure_avg10(self, rel: str, name: str) -> Optional[float]:
        text = self._read(rel, name)
        if not text:
            return None
        for line in text.splitlines():
            if line.startswith("some "):
                for part in line.split()[1:]:
                    key, _, value = part.partition("=")
                    if key == "avg10":
                        try:
                            return float(value)
                        except ValueError:
                            return None
        return None

    def resources(self, rel: str) -> Resources:
        events = self._read_kv(rel, "memory.events")
        cpu = self._read_kv(rel, "cpu.stat")
        return Resources(
            memory_bytes=self._read_int(rel, "memory.current"),
            memory_limit_bytes=self._read_int(rel, "memory.max"),
            memory_peak_bytes=self._read_int(rel, "memory.peak"),
            cpu_usage_usec=cpu.get("usage_usec"),
            pids=self._read_int(rel, "pids.current"),
            oom_kills=events.get("oom_kill"),
            memory_pressure_avg10=self._pressure_avg10(rel, "memory.pressure"),
            cpu_pressure_avg10=self._pressure_avg10(rel, "cpu.pressure"),
        )

    def pids(self, rel: str, limit: int = 64) -> List[int]:
        """PIDs in the cgroup and its descendants, at most ``limit``."""
        out: List[int] = []
        for dirpath in self._iter_dirs(rel):
            text = self._read(dirpath, "cgroup.procs") or ""
            for line in text.split():
                try:
                    out.append(int(line))
                except ValueError:
                    continue
                if len(out) >= limit:
                    return out
        return out

    def _iter_dirs(self, rel: str) -> Iterator[str]:
        yield rel
        try:
            children = sorted(
                e.name for e in os.scandir(self._abs(rel)) if e.is_dir(follow_symlinks=False)
            )
        except OSError:
            return
        for name in children:
            yield from self._iter_dirs(rel.rstrip("/") + "/" + name)
