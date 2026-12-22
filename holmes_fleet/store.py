"""Everything the control plane keeps, in one portable folder.

    <data>/fleet.db                SQLite: servers, signals
    <data>/ssh/id_ed25519(.pub)    the control plane key
    <data>/ssh/known_hosts         pinned host keys (one alias per server)
    <data>/evidence/<server>/<signal id>/<file>

The folder is $HOLMES_FLEET_HOME or ~/.local/share/holmes-fleet. Copy it to
move the control plane. Data is kept until someone deletes it.

What servers send is not trusted: every field is checked and capped before it
is stored, so a compromised server can't break the store or fill the disk.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from holmes_fleet.client import Address

SCHEMA_VERSION = 1
NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
SIGNAL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$")
STATUSES = ("firing", "resolved", "event")
SEVERITIES = ("low", "medium", "high", "critical")
MAX_SIGNAL_JSON = 64 * 1024

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS servers (
    name TEXT PRIMARY KEY,
    user TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    host_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    added_at REAL NOT NULL,
    cursor INTEGER NOT NULL DEFAULT 0,
    last_attempt_at REAL,
    last_ok_at REAL,
    last_error TEXT,
    error_kind TEXT,
    unreachable_since REAL,
    agent_version TEXT,
    hostname TEXT,
    watcher TEXT,
    inventory TEXT,
    inventory_at REAL,
    missed_signals INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS signals (
    server TEXT NOT NULL,
    id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    ts REAL NOT NULL,
    rule TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    subject_kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    subject_name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    message TEXT NOT NULL,
    repeat_of TEXT,
    evidence TEXT NOT NULL,          -- none | pending | complete | gone
    evidence_synced_at REAL,
    data TEXT NOT NULL,
    received_at REAL NOT NULL,
    PRIMARY KEY (server, id)
);
CREATE INDEX IF NOT EXISTS signals_by_time ON signals (ts);
CREATE INDEX IF NOT EXISTS signals_by_fp ON signals (server, fingerprint, ts);
CREATE INDEX IF NOT EXISTS signals_pending ON signals (server, evidence);
"""


class StoreError(ValueError):
    pass


def default_home() -> str:
    env = os.environ.get("HOLMES_FLEET_HOME")
    if env:
        return env
    base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "holmes-fleet")


@dataclass
class Server:
    name: str
    address: Address
    host_key: str
    fingerprint: str
    added_at: float
    cursor: int = 0
    last_attempt_at: Optional[float] = None
    last_ok_at: Optional[float] = None
    last_error: Optional[str] = None
    error_kind: Optional[str] = None
    unreachable_since: Optional[float] = None
    agent_version: Optional[str] = None
    hostname: Optional[str] = None
    watcher: Optional[Dict[str, Any]] = None
    inventory: Optional[Dict[str, Any]] = None
    inventory_at: Optional[float] = None
    missed_signals: int = 0

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "Server":
        return cls(
            name=row["name"], address=Address(row["user"], row["host"], row["port"]), host_key=row["host_key"],
            fingerprint=row["fingerprint"], added_at=row["added_at"], cursor=row["cursor"],
            last_attempt_at=row["last_attempt_at"], last_ok_at=row["last_ok_at"], last_error=row["last_error"],
            error_kind=row["error_kind"], unreachable_since=row["unreachable_since"],
            agent_version=row["agent_version"], hostname=row["hostname"],
            watcher=json.loads(row["watcher"]) if row["watcher"] else None,
            inventory=json.loads(row["inventory"]) if row["inventory"] else None,
            inventory_at=row["inventory_at"], missed_signals=row["missed_signals"],
        )


def _text(value: Any, limit: int, default: str = "") -> str:
    return value[:limit] if isinstance(value, str) else default


def clean_signal(raw: Any) -> Optional[Dict[str, Any]]:
    """A signal from a server, checked field by field; None if it is unusable."""
    if not isinstance(raw, dict):
        return None
    sid, seq, ts = raw.get("id"), raw.get("seq"), raw.get("ts")
    if not isinstance(sid, str) or not SIGNAL_ID.match(sid):
        return None
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        return None
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not 0 < ts < 32503680000:
        return None
    status = raw.get("status")
    if status not in STATUSES:
        return None
    subject = raw.get("subject") if isinstance(raw.get("subject"), dict) else {}
    kind = _text(subject.get("kind"), 32, "host")
    subject_id = _text(subject.get("id"), 256, "host")
    rule = _text(raw.get("rule"), 64)
    if not rule:
        return None
    evidence = raw.get("evidence")
    repeat_of = raw.get("repeat_of")
    clean = {
        "id": sid, "seq": seq, "ts": float(ts), "rule": rule, "status": status,
        "severity": raw.get("severity") if raw.get("severity") in SEVERITIES else "medium",
        "subject_kind": kind, "subject_id": subject_id, "subject_name": _text(subject.get("name"), 256, subject_id),
        "fingerprint": f"{rule}:{kind}:{subject_id}",
        "message": _text(raw.get("message"), 2000),
        "repeat_of": repeat_of if isinstance(repeat_of, str) and SIGNAL_ID.match(repeat_of) else None,
        "evidence": "pending" if evidence == sid else "none",
    }
    extra = {k: raw.get(k) for k in ("value", "threshold", "details")}
    data = json.dumps(extra, default=str)
    if len(data) > MAX_SIGNAL_JSON:
        data = json.dumps({"value": raw.get("value"), "threshold": raw.get("threshold"),
                           "details": {"note": "details dropped: larger than 64 KB"}}, default=str)
    clean["data"] = data
    return clean


class Store:
    def __init__(self, home: Optional[str] = None) -> None:
        self.home = home or default_home()
        os.makedirs(self.home, mode=0o700, exist_ok=True)
        os.chmod(self.home, 0o700)
        for sub in ("ssh", "evidence"):
            os.makedirs(os.path.join(self.home, sub), mode=0o700, exist_ok=True)
        self.db_path = os.path.join(self.home, "fleet.db")
        new = not os.path.exists(self.db_path)
        self._db = sqlite3.connect(self.db_path, check_same_thread=False, timeout=30)
        if new:
            os.chmod(self.db_path, 0o600)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock, self._db:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(_SCHEMA)
            self._db.execute("INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))

    # ------------------------------------------------------------ paths

    @property
    def key_path(self) -> str:
        return os.path.join(self.home, "ssh", "id_ed25519")

    @property
    def known_hosts(self) -> str:
        return os.path.join(self.home, "ssh", "known_hosts")

    def evidence_dir(self, server: str, signal_id: str) -> str:
        if not NAME.match(server) or not SIGNAL_ID.match(signal_id):
            raise StoreError("bad server or signal id")
        return os.path.join(self.home, "evidence", server, signal_id)

    def close(self) -> None:
        self._db.close()

    # ---------------------------------------------------------- servers

    def add_server(self, name: str, address: Address, host_key: str, fingerprint: str) -> Server:
        if not NAME.match(name):
            raise StoreError("server names use lowercase letters, digits, '-', '_' and '.' (e.g. web-01)")
        with self._lock, self._db:
            if self._db.execute("SELECT 1 FROM servers WHERE name=?", (name,)).fetchone():
                raise StoreError(f"there is already a server named {name}")
            self._db.execute(
                "INSERT INTO servers (name, user, host, port, host_key, fingerprint, added_at) VALUES (?,?,?,?,?,?,?)",
                (name, address.user, address.host, address.port, host_key, fingerprint, time.time()),
            )
            self._write_known_hosts()
        return self.server(name)

    def set_host_key(self, name: str, host_key: str, fingerprint: str) -> None:
        with self._lock, self._db:
            self._db.execute("UPDATE servers SET host_key=?, fingerprint=? WHERE name=?", (host_key, fingerprint, name))
            self._write_known_hosts()

    def remove_server(self, name: str, delete_data: bool) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM servers WHERE name=?", (name,))
            if delete_data:
                self._db.execute("DELETE FROM signals WHERE server=?", (name,))
            self._write_known_hosts()
        if delete_data and NAME.match(name):
            shutil.rmtree(os.path.join(self.home, "evidence", name), ignore_errors=True)

    def _write_known_hosts(self) -> None:
        lines = [r["host_key"] for r in self._db.execute("SELECT host_key FROM servers ORDER BY name")]
        tmp = self.known_hosts + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("".join(line + "\n" for line in lines))
        os.replace(tmp, self.known_hosts)

    def server(self, name: str) -> Server:
        with self._lock:
            row = self._db.execute("SELECT * FROM servers WHERE name=?", (name,)).fetchone()
        if row is None:
            raise StoreError(f"no server named {name!r}; see: holmes-fleet")
        return Server.from_row(row)

    def servers(self) -> List[Server]:
        with self._lock:
            return [Server.from_row(r) for r in self._db.execute("SELECT * FROM servers ORDER BY name")]

    def update_server(self, name: str, **fields: Any) -> None:
        allowed = {"cursor", "last_attempt_at", "last_ok_at", "last_error", "error_kind", "unreachable_since",
                   "agent_version", "hostname", "watcher", "inventory", "inventory_at", "missed_signals"}
        bad = set(fields) - allowed
        if bad:
            raise StoreError(f"cannot update {sorted(bad)}")
        values = [json.dumps(v) if k in ("watcher", "inventory") and v is not None else v for k, v in fields.items()]
        with self._lock, self._db:
            self._db.execute(f"UPDATE servers SET {', '.join(k + '=?' for k in fields)} WHERE name=?",
                             values + [name])

    # ---------------------------------------------------------- signals

    def add_signals(self, server: str, signals: Iterable[Dict[str, Any]], cursor: int) -> int:
        """Store cleaned signals and move the cursor, in one transaction. Returns how many were new."""
        now = time.time()
        new = 0
        with self._lock, self._db:
            for s in signals:
                cur = self._db.execute(
                    "INSERT OR IGNORE INTO signals (server, id, seq, ts, rule, status, severity, subject_kind, "
                    "subject_id, subject_name, fingerprint, message, repeat_of, evidence, data, received_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (server, s["id"], s["seq"], s["ts"], s["rule"], s["status"], s["severity"], s["subject_kind"],
                     s["subject_id"], s["subject_name"], s["fingerprint"], s["message"], s["repeat_of"],
                     s["evidence"], s["data"], now),
                )
                new += cur.rowcount
            self._db.execute("UPDATE servers SET cursor=? WHERE name=?", (cursor, server))
        return new

    def signals(self, server: Optional[str] = None, limit: int = 50) -> List[sqlite3.Row]:
        query = "SELECT * FROM signals" + (" WHERE server=?" if server else "") + " ORDER BY ts DESC, seq DESC LIMIT ?"
        with self._lock:
            rows = self._db.execute(query, ((server,) if server else ()) + (limit,)).fetchall()
        return list(reversed(rows))

    def find_signal(self, ident: str) -> List[sqlite3.Row]:
        """By full id, or by the start of it."""
        with self._lock:
            rows = self._db.execute("SELECT * FROM signals WHERE id=?", (ident,)).fetchall()
            if not rows and len(ident) >= 4:
                rows = self._db.execute("SELECT * FROM signals WHERE id LIKE ? ESCAPE '\\' LIMIT 20",
                                        (ident.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%",)
                                        ).fetchall()
        return rows

    def open_alerts(self, server: Optional[str] = None) -> List[sqlite3.Row]:
        """Alerts still firing: the newest firing/resolved signal per (server, fingerprint) is "firing"."""
        query = (
            "SELECT s.* FROM signals s JOIN ("
            "  SELECT server, fingerprint, MAX(seq) AS seq FROM signals"
            "  WHERE status IN ('firing','resolved')" + (" AND server=?" if server else "") +
            "  GROUP BY server, fingerprint"
            ") last ON s.server=last.server AND s.seq=last.seq WHERE s.status='firing' ORDER BY s.ts"
        )
        with self._lock:
            return self._db.execute(query, (server,) if server else ()).fetchall()

    def pending_evidence(self, server: str, limit: int = 20) -> List[sqlite3.Row]:
        with self._lock:
            return self._db.execute(
                "SELECT * FROM signals WHERE server=? AND evidence='pending' ORDER BY ts LIMIT ?", (server, limit)
            ).fetchall()

    def set_evidence(self, server: str, signal_id: str, state: str) -> None:
        with self._lock, self._db:
            self._db.execute("UPDATE signals SET evidence=?, evidence_synced_at=? WHERE server=? AND id=?",
                             (state, time.time(), server, signal_id))

    def counts(self) -> Dict[str, Tuple[int, int]]:
        """Per server: (signals in the last 24 h, total)."""
        since = time.time() - 86400
        with self._lock:
            rows = self._db.execute(
                "SELECT server, SUM(ts >= ?) AS recent, COUNT(*) AS total FROM signals GROUP BY server", (since,)
            ).fetchall()
        return {r["server"]: (r["recent"] or 0, r["total"]) for r in rows}
