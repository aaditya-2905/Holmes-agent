"""Local spool: signals and evidence kept until the control plane pulls them.

Layout under the state directory (mode 0700):
  signals.jsonl            one signal per line, with an increasing ``seq``
  signals.jsonl.1          the previous file after rotation
  evidence/<signal id>/    files captured for a signal

The control plane asks for ``signals since <seq>``; seq never goes back,
including across restarts and rotation. This is a buffer, so it is capped
(retention_days / retention_bytes); the control plane keeps the permanent copy.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
from typing import Any, Dict, List, Optional

from holmes_node.rules import Signal, new_signal_id

ROTATE_BYTES = 20 * 1024 * 1024


class Spool:
    def __init__(self, state_dir: str) -> None:
        self.dir = state_dir
        self.signals_path = os.path.join(state_dir, "signals.jsonl")
        self.evidence_root = os.path.join(state_dir, "evidence")
        os.makedirs(self.evidence_root, mode=0o700, exist_ok=True)
        os.chmod(state_dir, 0o700)
        self._lock = threading.Lock()
        self._seq = self._last_seq()

    def _last_seq(self) -> int:
        for path in (self.signals_path, self.signals_path + ".1"):
            last = 0
            try:
                with open(path, "rb") as f:
                    for line in f:
                        try:
                            last = max(last, int(json.loads(line).get("seq", 0)))
                        except (ValueError, TypeError):
                            continue
            except OSError:
                continue
            if last:
                return last
        return 0

    @property
    def seq(self) -> int:
        return self._seq

    def append(self, sig: Signal) -> Signal:
        with self._lock:
            if not sig.id:
                sig.id = new_signal_id(sig)
            self._seq += 1
            sig.seq = self._seq
            line = json.dumps(sig.to_dict(), separators=(",", ":"), default=str) + "\n"
            try:
                if os.path.getsize(self.signals_path) > ROTATE_BYTES:
                    os.replace(self.signals_path, self.signals_path + ".1")
            except OSError:
                pass
            fd = os.open(self.signals_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(line)
        return sig

    def since(self, seq: int, limit: int = 500) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for path in (self.signals_path + ".1", self.signals_path):
            try:
                with open(path) as f:
                    for line in f:
                        try:
                            item = json.loads(line)
                        except ValueError:
                            continue
                        if int(item.get("seq", 0)) > seq:
                            out.append(item)
            except OSError:
                continue
        out.sort(key=lambda d: d["seq"])
        return out[:limit]

    def oldest_seq(self) -> Optional[int]:
        """The first seq still kept; a reader whose cursor is older has missed some signals."""
        for path in (self.signals_path + ".1", self.signals_path):
            try:
                with open(path) as f:
                    for line in f:
                        try:
                            return int(json.loads(line)["seq"])
                        except (ValueError, KeyError, TypeError):
                            continue
            except OSError:
                continue
        return None

    def evidence_dir(self, signal_id: str, create: bool = False) -> Optional[str]:
        if not signal_id or "/" in signal_id or signal_id.startswith("."):
            return None
        path = os.path.join(self.evidence_root, signal_id)
        if create:
            os.makedirs(path, mode=0o700, exist_ok=True)
        return path if os.path.isdir(path) else None

    def prune(self, retention_days: int, retention_bytes: int, now: Optional[float] = None) -> int:
        """Delete the oldest evidence beyond the age or size cap. Returns how many were removed."""
        now = now or time.time()
        entries = []
        for name in os.listdir(self.evidence_root):
            path = os.path.join(self.evidence_root, name)
            try:
                mtime = os.path.getmtime(path)
            except OSError:
                continue
            size = 0
            for dirpath, _, files in os.walk(path):
                for f in files:
                    try:
                        size += os.path.getsize(os.path.join(dirpath, f))
                    except OSError:
                        pass
            entries.append((mtime, size, path))
        entries.sort()
        total = sum(e[1] for e in entries)
        removed = 0
        for mtime, size, path in entries:
            if now - mtime > retention_days * 86400 or total > retention_bytes:
                shutil.rmtree(path, ignore_errors=True)
                total -= size
                removed += 1
        return removed
