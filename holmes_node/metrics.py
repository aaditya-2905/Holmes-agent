"""Host and per-app metric sampling from /proc and cgroup files (no root)."""

from __future__ import annotations

import os
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from holmes_node.cgroups import CgroupReader

# Local filesystems worth watching. Network filesystems are skipped because
# statvfs on a dead NFS server can hang the sampler.
LOCAL_FS = {
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs",
    "vfat", "exfat", "ntfs", "ntfs3", "bcachefs",
}


@dataclass
class DiskSample:
    mount: str
    device: str
    fstype: str
    used_pct: float
    inodes_used_pct: Optional[float]
    free_bytes: int


@dataclass
class HostSample:
    ts: float
    cpu_pct: Optional[float]
    mem_used_pct: float
    mem_available_bytes: int
    mem_total_bytes: int
    swap_used_pct: Optional[float]
    load1: float
    psi_cpu: Optional[float]
    psi_memory: Optional[float]
    psi_io: Optional[float]
    oom_kills_total: Optional[int]
    disks: List[DiskSample] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AppSample:
    ts: float
    memory_bytes: Optional[int]
    mem_limit_pct: Optional[float]
    cpu_cores: Optional[float]
    cpu_host_pct: Optional[float]
    psi_memory: Optional[float]
    oom_kills: Optional[int]

    def to_dict(self) -> dict:
        return asdict(self)

    def cpu_usage_missing(self) -> bool:
        return self.cpu_cores is None and self.oom_kills is None


def _read(path: str) -> Optional[str]:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def _psi_some_avg10(text: Optional[str]) -> Optional[float]:
    if not text:
        return None
    for line in text.splitlines():
        if line.startswith("some "):
            for part in line.split()[1:]:
                k, _, v = part.partition("=")
                if k == "avg10":
                    try:
                        return float(v)
                    except ValueError:
                        return None
    return None


class HostSampler:
    def __init__(
        self,
        proc_root: str = "/proc",
        clock: Callable[[], float] = time.time,
        statvfs: Callable[[str], os.statvfs_result] = os.statvfs,
    ) -> None:
        self.proc_root = proc_root
        self.clock = clock
        self.statvfs = statvfs
        self._prev_cpu: Optional[Tuple[int, int]] = None

    def _p(self, *parts: str) -> str:
        return os.path.join(self.proc_root, *parts)

    def _cpu_pct(self) -> Optional[float]:
        text = _read(self._p("stat")) or ""
        line = text.splitlines()[0] if text else ""
        parts = line.split()
        if not parts or parts[0] != "cpu":
            return None
        values = [int(v) for v in parts[1:9]]  # user..steal; guest is already in user
        values += [0] * (8 - len(values))
        idle = values[3] + values[4]  # idle + iowait
        total = sum(values)
        prev, self._prev_cpu = self._prev_cpu, (total, idle)
        if prev is None or total <= prev[0]:
            return None
        busy = (total - prev[0]) - (idle - prev[1])
        return round(100.0 * busy / (total - prev[0]), 1)

    def _meminfo(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for line in (_read(self._p("meminfo")) or "").splitlines():
            key, _, rest = line.partition(":")
            parts = rest.split()
            if parts:
                try:
                    out[key] = int(parts[0]) * 1024
                except ValueError:
                    pass
        return out

    def _vmstat(self, key: str) -> Optional[int]:
        for line in (_read(self._p("vmstat")) or "").splitlines():
            k, _, v = line.partition(" ")
            if k == key:
                try:
                    return int(v)
                except ValueError:
                    return None
        return None

    def disks(self) -> List[DiskSample]:
        out: List[DiskSample] = []
        seen = set()
        for line in (_read(self._p("self", "mounts")) or _read(self._p("mounts")) or "").splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            device, mount, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
            if fstype not in LOCAL_FS or device in seen:
                continue
            seen.add(device)
            try:
                st = self.statvfs(mount)
            except OSError:
                continue
            used = st.f_blocks - st.f_bfree
            denom = used + st.f_bavail
            if st.f_blocks == 0 or denom == 0:
                continue
            inodes = None
            if st.f_files:
                inodes = round(100.0 * (st.f_files - st.f_ffree) / st.f_files, 1)
            out.append(
                DiskSample(mount, device, fstype, round(100.0 * used / denom, 1), inodes, st.f_bavail * st.f_frsize)
            )
        return out

    def sample(self) -> HostSample:
        mem = self._meminfo()
        total = mem.get("MemTotal", 0)
        available = mem.get("MemAvailable", mem.get("MemFree", 0))
        swap_total = mem.get("SwapTotal", 0)
        swap_used_pct = None
        if swap_total:
            swap_used_pct = round(100.0 * (swap_total - mem.get("SwapFree", 0)) / swap_total, 1)
        load = (_read(self._p("loadavg")) or "0").split()
        return HostSample(
            ts=self.clock(),
            cpu_pct=self._cpu_pct(),
            mem_used_pct=round(100.0 * (total - available) / total, 1) if total else 0.0,
            mem_available_bytes=available,
            mem_total_bytes=total,
            swap_used_pct=swap_used_pct,
            load1=float(load[0]) if load else 0.0,
            psi_cpu=_psi_some_avg10(_read(self._p("pressure", "cpu"))),
            psi_memory=_psi_some_avg10(_read(self._p("pressure", "memory"))),
            psi_io=_psi_some_avg10(_read(self._p("pressure", "io"))),
            oom_kills_total=self._vmstat("oom_kill"),
            disks=self.disks(),
        )


class AppSampler:
    """Per-app samples from cgroup files; CPU is a rate between two samples."""

    def __init__(self, cgroups: CgroupReader, cpus: Optional[int] = None, clock: Callable[[], float] = time.time) -> None:
        self.cgroups = cgroups
        self.cpus = cpus or os.cpu_count() or 1
        self.clock = clock
        self._prev: Dict[str, Tuple[float, int]] = {}

    def sample(self, app_id: str, cgroup_path: str) -> AppSample:
        now = self.clock()
        r = self.cgroups.resources(cgroup_path)
        cores = None
        if r.cpu_usage_usec is not None:
            prev = self._prev.get(app_id)
            self._prev[app_id] = (now, r.cpu_usage_usec)
            if prev and now > prev[0] and r.cpu_usage_usec >= prev[1]:
                cores = round((r.cpu_usage_usec - prev[1]) / 1e6 / (now - prev[0]), 3)
        limit_pct = None
        if r.memory_bytes is not None and r.memory_limit_bytes:
            limit_pct = round(100.0 * r.memory_bytes / r.memory_limit_bytes, 1)
        return AppSample(
            ts=now,
            memory_bytes=r.memory_bytes,
            mem_limit_pct=limit_pct,
            cpu_cores=cores,
            cpu_host_pct=round(100.0 * cores / self.cpus, 1) if cores is not None else None,
            psi_memory=r.memory_pressure_avg10,
            oom_kills=r.oom_kills,
        )

    def forget(self, keep: set) -> None:
        for app_id in list(self._prev):
            if app_id not in keep:
                del self._prev[app_id]
