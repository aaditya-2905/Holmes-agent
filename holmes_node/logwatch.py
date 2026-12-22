"""Follow each app's logs and count error lines, without re-reading history.

Files are tailed by (device, inode, offset) and survive rotation. The journal
is read by cursor. Container logs are read through the runtime API since the
last timestamp seen. All three start at "now": past errors are not counted.
"""

from __future__ import annotations

import glob
import json
import logging
import os
import re
import struct
import subprocess
from calendar import timegm
from collections import deque
from datetime import datetime
from typing import Deque, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote

from holmes_node.containers import ApiError, ContainerApi
from holmes_node.models import App, LogSource
from holmes_node.policy import is_path_allowed
from holmes_node.redact import redact_text

log = logging.getLogger("holmes_node.logwatch")

ERROR_LINE = re.compile(
    r"(\b(?:ERROR|FATAL|CRITICAL|PANIC|SEVERE|EMERG|ALERT|CRIT)\b"
    r"|Traceback \(most recent call last\)"
    r"|\bpanic: |\bsegfault\b|Segmentation fault|\bOutOfMemoryError\b|\bUnhandled ?[Ee]xception\b"
    r"|\blevel=(?:error|fatal|panic|crit)\b"
    r"|\"(?:level|severity|lvl)\"\s*:\s*\"(?:error|fatal|panic|critical|crit|emerg)\""
    r"|\[(?:error|crit|alert|emerg|fatal)\]"
    r"|\"\s(?:5\d\d)\s\d+)"  # HTTP access log: "GET / HTTP/1.1" 502 123
)

MAX_READ_BYTES = 1024 * 1024
CONTAINER_TAIL_LINES = 2000  # newest lines per poll; enough to see any error burst
CONTAINER_MAX_BYTES = 8 * 1024 * 1024
MAX_LINE = 2000


def is_error_line(line: str) -> bool:
    return bool(ERROR_LINE.search(line))


class _Counter:
    def __init__(self, keep: int = 50) -> None:
        self.count = 0
        self.samples: Deque[str] = deque(maxlen=keep)

    def feed(self, line: str) -> None:
        if is_error_line(line):
            self.count += 1
            self.samples.append(redact_text(line[:MAX_LINE]))


class FileTailer:
    def __init__(self) -> None:
        self._pos: Dict[str, Tuple[int, int, int]] = {}  # path -> (dev, ino, offset)
        self._partial: Dict[str, bytes] = {}

    def _expand(self, source: LogSource) -> List[str]:
        if source.kind == "glob":
            return [p for p in sorted(glob.glob(source.ref)) if is_path_allowed(p)]
        if source.kind == "file" and is_path_allowed(source.ref):
            return [source.ref]
        return []

    def read_new(self, sources: Iterable[LogSource]) -> List[str]:
        lines: List[str] = []
        live = set()
        for source in sources:
            for path in self._expand(source):
                live.add(path)
                lines.extend(self._read_file(path))
        for path in [p for p in self._pos if p not in live]:
            self._pos.pop(path, None)
            self._partial.pop(path, None)
        return lines

    def _read_file(self, path: str) -> List[str]:
        try:
            st = os.stat(path)
        except OSError:
            return []
        prev = self._pos.get(path)
        if prev is None:
            # first sight: start at the end, don't count old errors
            self._pos[path] = (st.st_dev, st.st_ino, st.st_size)
            return []
        dev, ino, offset = prev
        if (st.st_dev, st.st_ino) != (dev, ino) or st.st_size < offset:
            offset = 0  # rotated or truncated: read the new file from the start
            self._partial.pop(path, None)
        if st.st_size == offset:
            self._pos[path] = (st.st_dev, st.st_ino, offset)
            return []
        try:
            with open(path, "rb") as f:
                f.seek(offset)
                data = f.read(MAX_READ_BYTES)
        except OSError:
            return []
        self._pos[path] = (st.st_dev, st.st_ino, offset + len(data))
        data = self._partial.pop(path, b"") + data
        chunks = data.split(b"\n")
        if chunks and chunks[-1]:
            self._partial[path] = chunks[-1][-MAX_LINE:]
        return [c.decode("utf-8", "replace") for c in chunks[:-1] if c]


class JournalReader:
    """Reads new journal entries since the last call (whatever the agent may read)."""

    def __init__(self, journalctl: str = "journalctl", max_entries: int = 5000) -> None:
        self.journalctl = journalctl
        self.max_entries = max_entries
        self.cursor: Optional[str] = None
        self.available = True

    def _run(self, args: List[str]) -> Optional[str]:
        try:
            proc = subprocess.run(
                [self.journalctl, "--no-pager", "-q", "-o", "json"] + args,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                timeout=20, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SYSTEMD_PAGER": ""},
            )
        except FileNotFoundError:
            log.warning("journalctl not found; journal-based error counting is off")
            self.available = False
            return None
        except (OSError, subprocess.TimeoutExpired) as e:
            # Often the incident itself (an I/O stall). Retry next cycle.
            log.warning("journalctl failed, retrying next cycle: %s", e)
            return None
        return proc.stdout.decode("utf-8", "replace")

    def read_new(self) -> List[Dict[str, str]]:
        if not self.available:
            return []
        if self.cursor is None:
            out = self._run(["-n", "1"])
            entries = _parse_json_lines(out or "")
            self.cursor = entries[-1].get("__CURSOR") if entries else ""
            return []
        args = ["-n", str(self.max_entries)]
        args += ["--after-cursor", self.cursor] if self.cursor else ["--since", "-1min"]
        entries = _parse_json_lines(self._run(args) or "")
        if entries and entries[-1].get("__CURSOR"):
            self.cursor = entries[-1]["__CURSOR"]
        return entries


def _parse_json_lines(text: str) -> List[Dict[str, str]]:
    out = []
    for line in text.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        msg = entry.get("MESSAGE")
        if isinstance(msg, list):  # binary messages come as byte arrays
            try:
                entry["MESSAGE"] = bytes(msg).decode("utf-8", "replace")
            except (TypeError, ValueError):
                entry["MESSAGE"] = ""
        out.append(entry)
    return out


def demux_docker_stream(data: bytes) -> List[str]:
    """Split a Docker/Podman log stream. Non-TTY streams carry 8-byte frame headers."""
    if len(data) >= 8 and data[0] in (0, 1, 2) and data[1:4] == b"\x00\x00\x00":
        out = bytearray()
        i = 0
        while i + 8 <= len(data):
            size = struct.unpack(">I", data[i + 4 : i + 8])[0]
            out += data[i + 8 : i + 8 + size]
            i += 8 + size
        data = bytes(out)
    return [line for line in data.decode("utf-8", "replace").split("\n") if line]


def parse_rfc3339(ts: str) -> Optional[float]:
    """Seconds since the epoch for Docker's RFC3339Nano timestamps (UTC)."""
    head, _, frac = ts.rstrip("Z").partition(".")
    if "+" in frac or "-" in frac:  # numeric offsets are not used by Docker/Podman logs
        frac = re.split(r"[+-]", frac, 1)[0]
    try:
        base = datetime.strptime(head, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    digits = (frac or "0")[:9]
    return timegm(base.timetuple()) + (int(digits) / (10 ** len(digits)) if digits.isdigit() else 0.0)


class ContainerLogReader:
    def __init__(self) -> None:
        self._since: Dict[str, float] = {}  # container id -> newest timestamp seen

    def read_new(self, socket: str, container_id: str, now: float) -> List[str]:
        since = self._since.get(container_id)
        if since is None:
            self._since[container_id] = now
            return []
        path = (
            f"/containers/{quote(container_id, safe='')}/logs?stdout=1&stderr=1&timestamps=1"
            f"&since={since:.6f}&tail={CONTAINER_TAIL_LINES}"
        )
        try:
            raw = ContainerApi(socket).get_raw(path, CONTAINER_MAX_BYTES)
        except ApiError as e:
            # Skip ahead, or a too-large window would fail on every later poll too.
            log.warning("container logs for %s skipped up to now: %s", container_id[:12], e)
            self._since[container_id] = now
            return []
        lines = []
        newest = since
        for line in demux_docker_stream(raw):
            ts_text, _, msg = line.partition(" ")
            ts = parse_rfc3339(ts_text)
            if ts is None or ts <= since:
                continue
            newest = max(newest, ts)
            lines.append(msg)
        self._since[container_id] = newest
        return lines

    def forget(self, keep: set) -> None:
        for cid in [c for c in self._since if c not in keep]:
            del self._since[cid]


class LogWatcher:
    """Counts error lines per app across files, journal and container logs."""

    def __init__(self, journal: Optional[JournalReader] = None) -> None:
        self.files: Dict[str, FileTailer] = {}
        self.journal = journal or JournalReader()
        self.containers = ContainerLogReader()

    def poll(self, apps: Iterable[App], now: float) -> Dict[str, _Counter]:
        apps = list(apps)
        counters: Dict[str, _Counter] = {a.id: _Counter() for a in apps}
        journal_index: Dict[Tuple[str, str], str] = {}
        for app in apps:
            tailer = self.files.setdefault(app.id, FileTailer())
            readable = [s for s in app.log_sources if s.readable and s.kind in ("file", "glob")]
            for line in tailer.read_new(readable):
                counters[app.id].feed(line)
            for s in app.log_sources:
                if s.kind == "journal":
                    for part in s.ref.split():
                        key, _, value = part.partition("=")
                        if key in ("_SYSTEMD_UNIT", "_SYSTEMD_USER_UNIT", "CONTAINER_ID_FULL"):
                            journal_index[(key, value)] = app.id
                elif s.kind == "container" and app.state == "running":
                    runtime, _, rest = s.ref.partition(":")
                    sock, _, cid = rest.rpartition(":")
                    for line in self.containers.read_new(sock, cid, now):
                        counters[app.id].feed(line)
        for entry in self.journal.read_new():
            for key in ("_SYSTEMD_UNIT", "_SYSTEMD_USER_UNIT", "CONTAINER_ID_FULL"):
                app_id = journal_index.get((key, str(entry.get(key, ""))))
                if app_id:
                    msg = str(entry.get("MESSAGE", ""))
                    priority = str(entry.get("PRIORITY", "6"))
                    if priority in ("0", "1", "2", "3") and not is_error_line(msg):
                        msg = "[priority " + priority + "] " + msg
                        counters[app_id].count += 1
                        counters[app_id].samples.append(redact_text(msg[:MAX_LINE]))
                    else:
                        counters[app_id].feed(msg)
                    break
        known = {a.id for a in apps}
        for app_id in [a for a in self.files if a not in known]:
            del self.files[app_id]
        self.containers.forget({a.container_id for a in apps if a.container_id})
        return counters
