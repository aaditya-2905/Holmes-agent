"""Read-only helpers over /proc. Only world-readable files are used, except
/proc/<pid>/fd, which works for the agent's own user and is skipped otherwise."""

from __future__ import annotations

import os
import pwd
from typing import List, Optional

from holmes_node.models import ProcessInfo
from holmes_node.redact import redact_text


class ProcReader:
    def __init__(self, root: str = "/proc") -> None:
        self.root = root

    def _read(self, pid: int, name: str) -> Optional[bytes]:
        try:
            with open(os.path.join(self.root, str(pid), name), "rb") as f:
                return f.read()
        except OSError:
            return None

    def comm(self, pid: int) -> str:
        data = self._read(pid, "comm")
        return data.decode("utf-8", "replace").strip() if data else ""

    def argv(self, pid: int) -> List[str]:
        data = self._read(pid, "cmdline")
        if not data:
            return []
        return [a.decode("utf-8", "replace") for a in data.rstrip(b"\x00").split(b"\x00")]

    def uid(self, pid: int) -> Optional[int]:
        data = self._read(pid, "status")
        if not data:
            return None
        for line in data.decode("utf-8", "replace").splitlines():
            if line.startswith("Uid:"):
                parts = line.split()
                if len(parts) > 1:
                    try:
                        return int(parts[1])
                    except ValueError:
                        return None
        return None

    def process(self, pid: int, max_cmdline: int = 512) -> Optional[ProcessInfo]:
        comm = self.comm(pid)
        if not comm:
            return None
        cmdline = redact_text(" ".join(self.argv(pid)))  # -Ddb.password=..., --token ...
        if len(cmdline) > max_cmdline:
            cmdline = cmdline[:max_cmdline] + "…"
        return ProcessInfo(pid=pid, comm=comm, cmdline=cmdline, user=user_name(self.uid(pid)))

    def open_files(self, pid: int) -> Optional[List[str]]:
        """Paths of regular files the process has open, or None if not permitted."""
        fd_dir = os.path.join(self.root, str(pid), "fd")
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            return None
        paths = []
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if target.startswith("/") and not target.endswith(" (deleted)"):
                paths.append(target)
        return paths


def user_name(uid: Optional[int]) -> str:
    if uid is None:
        return ""
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)
