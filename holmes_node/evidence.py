"""Capture evidence the moment a signal fires, and again a little after.

Everything written passes through ``redact_text`` first. Each file is capped,
so a chatty app can't fill the disk.
"""

from __future__ import annotations

import glob
import json
import os
import subprocess
from collections import deque
from dataclasses import asdict
from typing import Deque, Dict, Iterable, List, Optional
from urllib.parse import quote

from holmes_node.containers import ApiError, ContainerApi
from holmes_node.logwatch import demux_docker_stream
from holmes_node.models import App
from holmes_node.policy import is_path_allowed
from holmes_node.procfs import ProcReader
from holmes_node.redact import redact_text
from holmes_node.rules import Signal

MAX_FILE_BYTES = 512 * 1024
LOG_LINES = 300
AFTER_LINES = 5000
BEFORE_MINUTES = 30


def _write(directory: str, name: str, text: str) -> None:
    data = redact_text(text)
    encoded = data.encode("utf-8", "replace")
    if len(encoded) > MAX_FILE_BYTES:
        encoded = b"[... truncated, kept the last part ...]\n" + encoded[-MAX_FILE_BYTES:]
    fd = os.open(os.path.join(directory, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(encoded)


def _tail_file(path: str, lines: int = LOG_LINES) -> str:
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 256 * 1024))
            data = f.read()
    except OSError as e:
        return f"[could not read {path}: {e}]\n"
    return "\n".join(data.decode("utf-8", "replace").splitlines()[-lines:]) + "\n"


def _journalctl(args: List[str]) -> str:
    try:
        proc = subprocess.run(
            ["journalctl", "--no-pager", "-q", "-o", "short-iso-precise"] + args,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=20,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SYSTEMD_PAGER": ""},
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"[journalctl {' '.join(args)} failed: {e}]\n"
    out = proc.stdout.decode("utf-8", "replace")
    if not out.strip():
        err = proc.stderr.decode("utf-8", "replace").strip()
        return f"[no entries for journalctl {' '.join(args)}{': ' + err if err else ''}]\n"
    return out


def top_processes(proc: ProcReader, limit: int = 20) -> str:
    rows = []
    page = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
    ticks = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    try:
        names = os.listdir(proc.root)
    except OSError as e:
        return f"[cannot list processes in {proc.root}: {e}]\n"
    for name in names:
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open(os.path.join(proc.root, name, "statm")) as f:
                rss = int(f.read().split()[1]) * page
            with open(os.path.join(proc.root, name, "stat")) as f:
                stat = f.read()
            fields = stat[stat.rindex(")") + 2 :].split()
            cpu_seconds = (int(fields[11]) + int(fields[12])) / ticks
        except (OSError, ValueError, IndexError):
            continue
        rows.append((rss, cpu_seconds, pid))
    out = []
    for title, key in (("by memory (RSS)", lambda r: r[0]), ("by total CPU time", lambda r: r[1])):
        out.append(f"# top {limit} processes {title}")
        out.append(f"{'PID':>8} {'RSS_MB':>9} {'CPU_S':>10}  USER        COMMAND")
        for rss, cpu, pid in sorted(rows, key=key, reverse=True)[:limit]:
            info = proc.process(pid, max_cmdline=200)
            if info:
                out.append(f"{pid:>8} {rss / 1048576:>9.1f} {cpu:>10.1f}  {info.user[:10]:<10}  {info.cmdline or info.comm}")
        out.append("")
    return "\n".join(out)


class EvidenceCollector:
    def __init__(self, proc: Optional[ProcReader] = None) -> None:
        self.proc = proc or ProcReader()

    def capture(
        self,
        directory: str,
        sig: Signal,
        app: Optional[App],
        host_history: Iterable[dict],
        app_history: Iterable[dict],
        phase: str = "before",
    ) -> List[str]:
        """Write the evidence files; returns their names."""
        written: List[str] = []

        def put(name: str, text: str) -> None:
            _write(directory, name, text)
            written.append(name)

        if phase == "before":
            put("signal.json", json.dumps(sig.to_dict(), indent=2, default=str))
            cutoff = sig.ts - BEFORE_MINUTES * 60
            put("host_metrics.json", json.dumps([h for h in host_history if h["ts"] >= cutoff], default=str))
            if app is not None:
                put("app.json", json.dumps(_app_dict(app), indent=2, default=str))
                put("app_metrics.json", json.dumps([a for a in app_history if a["ts"] >= cutoff], default=str))
            put("processes.txt", top_processes(self.proc))
            put("host_journal.log", _journalctl(["--since", "-15min", "-p", "warning", "-n", "500"]))
            put("kernel.log", _journalctl(["_TRANSPORT=kernel", "--since", "-30min", "-n", "300"]))
            since = None
        else:
            since = sig.ts
        if app is not None:
            for i, source in enumerate(app.log_sources[:8]):
                if not source.readable:
                    continue
                text = self._log(source.kind, source.ref, since)
                if text:
                    put(f"logs_{phase}_{i:02d}_{_safe(source.kind)}.log", f"# {source.kind} {source.ref} (via {source.via})\n{text}")
        return written

    def _log(self, kind: str, ref: str, since: Optional[float]) -> str:
        # "after" logs: everything since the trigger (the file cap still applies)
        return read_log(kind, ref, since, AFTER_LINES if since else LOG_LINES)


def read_log(kind: str, ref: str, since: Optional[float] = None, lines: int = LOG_LINES) -> str:
    """Recent lines of one discovered log source (raw; callers redact). With ``since`` (unix
    time): the lines after it, at most ``lines``; files have no timestamps, so they give the tail."""
    lines_arg = ["-n", str(lines)]
    since_arg = ["--since", f"@{int(since)}"] if since else []
    if kind == "journal":
        return _journalctl(ref.split() + since_arg + lines_arg)
    if kind in ("file", "glob"):
        paths = sorted(glob.glob(ref)) if kind == "glob" else [ref]
        paths = [p for p in paths if is_path_allowed(p)]
        paths.sort(key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0, reverse=True)
        return "".join(f"## {p}\n{_tail_file(p, lines)}" for p in paths[:3])
    if kind == "container":
        runtime, _, rest = ref.partition(":")
        sock, _, cid = rest.rpartition(":")
        query = (f"&since={int(since)}" if since else "") + f"&tail={lines}"
        try:
            raw = ContainerApi(sock).get_raw(
                f"/containers/{quote(cid, safe='')}/logs?stdout=1&stderr=1&timestamps=1{query}", MAX_FILE_BYTES * 2
            )
        except ApiError as e:
            return f"[{e}]\n"
        return "\n".join(demux_docker_stream(raw)) + "\n"
    return ""


def _safe(s: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in s)


def _app_dict(app: App) -> Dict:
    return asdict(app)


class HistoryBuffer:
    def __init__(self, seconds: int, interval: float) -> None:
        self.maxlen = max(10, int(seconds / max(interval, 1)) + 1)
        self.host: Deque[dict] = deque(maxlen=self.maxlen)
        self.apps: Dict[str, Deque[dict]] = {}

    def add_host(self, sample: dict) -> None:
        self.host.append(sample)

    def add_app(self, app_id: str, sample: dict) -> None:
        self.apps.setdefault(app_id, deque(maxlen=self.maxlen)).append(sample)

    def app(self, app_id: str) -> List[dict]:
        return list(self.apps.get(app_id, ()))

    def forget(self, keep: set) -> None:
        for app_id in [a for a in self.apps if a not in keep]:
            del self.apps[app_id]

