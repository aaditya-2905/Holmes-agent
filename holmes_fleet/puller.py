"""Pull from every server: new signals, their evidence, the inventory.

One SSH session per server per pull (every 30 s by default):
  1. hello: agent version, hostname, watcher state
  2. inventory and the agent's settings (rules, log sources), at most every 5 minutes
  3. signals since the cursor, in pages, stored with the new cursor in one transaction
  4. evidence for signals that have it, re-synced until the "after" logs are in
A failure records why (unreachable, key refused, host key changed, ...) and
since when, for the incident engine to turn into "server unreachable".
"""

from __future__ import annotations

import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from holmes_fleet import settings
from holmes_fleet.client import PROTOCOL, Connection, FleetError, RpcError, ssh_argv
from holmes_fleet.sshkeys import alias
from holmes_fleet.store import FILE_NAME, Server, Store, clean_signal

log = logging.getLogger("holmes_fleet.puller")

PULL_INTERVAL = 30.0
INVENTORY_EVERY = 300.0
PAGE = 500
MAX_PAGES = 20
# the agent adds "after" logs 120 s after a signal; keep syncing a little longer
EVIDENCE_SETTLE_SECONDS = 240.0
MAX_EVIDENCE_FILE = 4 * 1024 * 1024
MAX_EVIDENCE_PER_SIGNAL = 32 * 1024 * 1024
CHUNK = 1024 * 1024
NOT_FOUND = -32002


@dataclass
class PullResult:
    server: str
    ok: bool
    new_signals: int = 0
    evidence_files: int = 0
    error: Optional[str] = None
    error_kind: Optional[str] = None
    notes: List[str] = field(default_factory=list)


class Puller:
    def __init__(self, store: Store, connect: Optional[Callable[[Server], Connection]] = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.store = store
        self.clock = clock
        self._connect = connect or self.ssh_connection

    def connect(self, server: Server) -> Connection:
        """A session to the server's agent (what pulls use; tests pass their own)."""
        return self._connect(server)

    def ssh_connection(self, server: Server) -> Connection:
        argv = ssh_argv(server.address, self.store.key_path, self.store.known_hosts, alias(server.name))
        return Connection(argv, server.name)

    # ------------------------------------------------------------- pull

    def pull(self, name: str) -> PullResult:
        server = self.store.server(name)
        now = self.clock()
        self.store.update_server(name, last_attempt_at=now)
        result = PullResult(name, ok=False)
        try:
            with self._connect(server) as conn:
                self._hello(server, conn, result)
                server = self.store.server(name)
                if server.inventory_at is None or now - server.inventory_at >= INVENTORY_EVERY:
                    inventory = conn.call("inventory")
                    if isinstance(inventory, dict):
                        self.store.update_server(name, inventory=inventory, inventory_at=now)
                    try:
                        state = conn.call("config.get")
                    except RpcError as e:  # an agent that can't say: no editing from the UI, pulls still work
                        result.notes.append(f"settings not read: {e}")
                    else:
                        self.store.update_server(name, config=settings.clean_state(state), config_at=now)
                self._signals(server, conn, result)
                self._evidence(server, conn, result)
        except FleetError as e:
            result.error, result.error_kind = str(e), e.kind
            fields = {"last_error": str(e)[:2000], "error_kind": e.kind}
            if server.unreachable_since is None:
                fields["unreachable_since"] = now
            self.store.update_server(name, **fields)
            return result
        result.ok = True
        self.store.update_server(name, last_ok_at=self.clock(), last_error=None, error_kind=None,
                                 unreachable_since=None)
        return result

    def _hello(self, server: Server, conn: Connection, result: PullResult) -> None:
        hello = conn.call("hello")
        if not isinstance(hello, dict) or hello.get("agent") != "holmes-node":
            raise FleetError(f"{server.name}: the other end is not holmes-node", "protocol")
        if hello.get("protocol") != PROTOCOL:
            raise FleetError(f"{server.name}: the agent speaks protocol {hello.get('protocol')!r}, this control "
                             f"plane speaks {PROTOCOL}; install the same version on both", "protocol")
        watcher = hello.get("watcher") if isinstance(hello.get("watcher"), dict) else None
        last_seq = hello.get("last_seq")
        fields: Dict[str, object] = {
            "agent_version": str(hello.get("version", ""))[:32],
            "hostname": str(hello.get("hostname", ""))[:255],
            "watcher": watcher,
        }
        if (server.last_ok_at is None and server.cursor == 0 and not server.backlog_seq
                and isinstance(last_seq, int) and not isinstance(last_seq, bool) and last_seq > 0):
            # First contact: what the agent recorded before this server was added (it may have been
            # watched under another name, or before a remove and add) is history, not news.
            fields["backlog_seq"] = last_seq
            result.notes.append(f"{last_seq} signal(s) from before it was added: kept as history; "
                                "only alerts still firing open incidents")
        elif isinstance(last_seq, int) and not isinstance(last_seq, bool) and last_seq < server.cursor:
            # the agent's spool was reset (reinstalled, or its data deleted): start over from its first signal
            result.notes.append(f"agent's signal counter went back ({server.cursor} -> {last_seq}); starting over")
            fields["cursor"] = 0
            fields["backlog_seq"] = 0  # its new signals are news, not the history of its old spool
        self.store.update_server(server.name, **fields)

    def _signals(self, server: Server, conn: Connection, result: PullResult) -> None:
        cursor = server.cursor
        for _ in range(MAX_PAGES):
            page = conn.call("signals.since", {"seq": cursor, "limit": PAGE})
            if not isinstance(page, dict) or not isinstance(page.get("signals"), list):
                raise FleetError(f"{server.name}: malformed signals answer", "protocol")
            cleaned = [s for s in (clean_signal(raw) for raw in page["signals"]) if s and s["seq"] > cursor]
            dropped = len(page["signals"]) - len(cleaned)
            if dropped:
                result.notes.append(f"{dropped} malformed signal(s) ignored")
            oldest = page.get("oldest_seq")
            if page.get("missed") and isinstance(oldest, int) and oldest > cursor + 1:
                missed = oldest - cursor - 1
                result.notes.append(f"{missed} signal(s) were deleted on the server before they could be pulled")
                self.store.update_server(server.name, missed_signals=server.missed_signals + missed)
            new_cursor = max([cursor] + [s["seq"] for s in cleaned])
            raw_max = max([cursor] + [s.get("seq", 0) for s in page["signals"]
                                      if isinstance(s, dict) and isinstance(s.get("seq"), int)])
            new_cursor = max(new_cursor, raw_max)  # never re-request a malformed signal forever
            result.new_signals += self.store.add_signals(server.name, cleaned, new_cursor, self.clock())
            if not page.get("more") or new_cursor == cursor:
                return
            cursor = new_cursor

    def _evidence(self, server: Server, conn: Connection, result: PullResult) -> None:
        now = self.clock()
        for row in self.store.pending_evidence(server.name):
            directory = self.store.evidence_dir(server.name, row["id"])
            try:
                listing = conn.call("evidence.list", {"signal_id": row["id"]})
            except RpcError as e:
                if e.code == NOT_FOUND:
                    self.store.set_evidence(server.name, row["id"], "complete" if os.path.isdir(directory) else "gone")
                    continue
                raise
            files = listing.get("files") if isinstance(listing, dict) else None
            if not isinstance(files, list):
                raise FleetError(f"{server.name}: malformed evidence list", "protocol")
            os.makedirs(directory, mode=0o700, exist_ok=True)
            total = 0
            for item in files:
                if not isinstance(item, dict):
                    continue
                name, size = item.get("name"), item.get("bytes")
                if not isinstance(name, str) or not FILE_NAME.match(name) or not isinstance(size, int) or size < 0:
                    result.notes.append(f"evidence file name refused: {str(name)[:80]!r}")
                    continue
                if size > MAX_EVIDENCE_FILE or total + size > MAX_EVIDENCE_PER_SIGNAL:
                    result.notes.append(f"evidence {row['id']}/{name} skipped: too large ({size} bytes)")
                    continue
                total += size
                path = os.path.join(directory, name)
                if os.path.isfile(path) and os.path.getsize(path) == size:
                    continue
                self._download(conn, row["id"], name, path, size)
                result.evidence_files += 1
            if now - row["ts"] >= EVIDENCE_SETTLE_SECONDS:
                self.store.set_evidence(server.name, row["id"], "complete")

    @staticmethod
    def _download(conn: Connection, signal_id: str, name: str, path: str, size: int) -> None:
        parts: List[bytes] = []
        offset = 0
        got = 0
        while True:
            chunk = conn.call("evidence.get", {"signal_id": signal_id, "name": name, "offset": offset,
                                               "max_bytes": CHUNK})
            if not isinstance(chunk, dict) or not isinstance(chunk.get("data"), str):
                raise FleetError(f"malformed evidence chunk for {signal_id}/{name}", "protocol")
            data = chunk["data"].encode("utf-8")
            got += len(data)
            if got > MAX_EVIDENCE_FILE + CHUNK:
                raise FleetError(f"evidence {signal_id}/{name} is larger than announced", "protocol")
            parts.append(data)
            next_offset = chunk.get("next_offset")
            if chunk.get("eof") or not isinstance(next_offset, int) or next_offset <= offset:
                break
            offset = next_offset
        tmp = path + ".part"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(b"".join(parts))
        os.replace(tmp, path)

    # -------------------------------------------------------------- loop

    def pull_all(self, names: Optional[List[str]] = None) -> List[PullResult]:
        names = names if names is not None else [s.name for s in self.store.servers()]
        if not names:
            return []
        with ThreadPoolExecutor(max_workers=min(16, len(names))) as pool:
            return list(pool.map(self._safe_pull, names))

    def _safe_pull(self, name: str) -> PullResult:
        try:
            return self.pull(name)
        except Exception as e:  # one broken server must not stop the others
            log.exception("pull of %s failed", name)
            return PullResult(name, ok=False, error=f"{type(e).__name__}: {e}", error_kind="error")

    def run(self, stop: Optional[threading.Event] = None, interval: float = PULL_INTERVAL,
            on_cycle: Optional[Callable[[List[PullResult]], None]] = None) -> None:
        stop = stop or threading.Event()
        previous: Dict[str, bool] = {}
        while not stop.is_set():
            started = time.monotonic()
            results = self.pull_all()
            for r in results:
                if r.ok and r.new_signals:
                    log.info("%s: %d new signal(s), %d evidence file(s)", r.server, r.new_signals, r.evidence_files)
                if not r.ok and previous.get(r.server, True):
                    log.warning("%s: %s", r.server, r.error)
                if r.ok and previous.get(r.server) is False:
                    log.info("%s: reachable again", r.server)
                for note in r.notes:
                    log.warning("%s: %s", r.server, note)
                previous[r.server] = r.ok
            if on_cycle:
                on_cycle(results)
            stop.wait(max(1.0, interval - (time.monotonic() - started)))
