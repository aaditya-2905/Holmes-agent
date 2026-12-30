"""Everything the control plane keeps, in one portable folder.

    <data>/fleet.db                SQLite: servers, signals, incidents, investigations, chat, conversations,
                                   UI users, changes waiting for a server, muted alerts, fixes tried, the AI's
                                   fix plans, what the AI cost (spend)
    <data>/ssh/id_ed25519(.pub)    the control plane key
    <data>/ssh/known_hosts         pinned host keys (one alias per server)
    <data>/evidence/<server>/<signal id>/<file>

The folder is $HOLMES_FLEET_HOME or ~/.local/share/holmes-fleet. Copy it to
move the control plane. Data is kept until someone deletes it.

What servers send is not trusted: every field is checked and capped before it
is stored, so a compromised server can't break the store or fill the disk.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import sqlite3
import tarfile
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from holmes_fleet.client import Address, command_name

SCHEMA_VERSION = 10
NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
SIGNAL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$")
STATUSES = ("firing", "resolved", "event")
SEVERITIES = ("low", "medium", "high", "critical")
MAX_SIGNAL_JSON = 64 * 1024
USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}\$?$")  # also domain logins: jo@corp.example
HOST = re.compile(r"^(?:\[(?P<v6>[0-9a-fA-F:.]+)\]|(?P<host>[A-Za-z0-9][A-Za-z0-9.-]{0,252}))(?::(?P<port>\d{1,5}))?$")

# A message is about an incident or in a conversation: exactly one of the two ids is set.
_CHAT = """(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER,
    conversation_id INTEGER,
    role TEXT NOT NULL,              -- engineer | ai
    author TEXT NOT NULL,            -- the UI user, or the model
    text TEXT NOT NULL,
    ts REAL NOT NULL,
    status TEXT NOT NULL,            -- a question: waiting | answering | answered | failed; an answer: done
    progress TEXT,                   -- while answering: the last tool call
    cost REAL NOT NULL DEFAULT 0,
    tool_calls TEXT NOT NULL DEFAULT '[]',
    error TEXT
)"""
_CHAT_COLUMNS = "id, incident_id, role, author, text, ts, status, progress, cost, tool_calls, error"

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
    missed_signals INTEGER NOT NULL DEFAULT 0,
    config TEXT,                     -- the agent's config.get answer (rules, log sources), refreshed with the inventory
    config_at REAL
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
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL,            -- open | investigating | investigated | acknowledged | resolved
    opened_at REAL NOT NULL,         -- server time of the first signal
    last_signal_at REAL NOT NULL,    -- server time of the newest signal
    last_activity_at REAL NOT NULL,  -- control plane time of the newest signal (for auto-resolve)
    last_event_at REAL,              -- control plane time of the newest one-off event (OOM kill, crash)
    resolved_at REAL,
    resolved_by TEXT,                -- auto | user | noise (its alerts are muted)
    acknowledged_at REAL,
    reopen_count INTEGER NOT NULL DEFAULT 0,
    signal_count INTEGER NOT NULL DEFAULT 0,
    subjects TEXT NOT NULL,          -- JSON [[kind, id, name], ...]
    categories TEXT NOT NULL,        -- JSON [category, ...]
    firing TEXT NOT NULL,            -- JSON [fingerprint, ...] still firing
    investigation TEXT NOT NULL      -- none | wanted (automatic) | queued (asked for) | running | done | failed
);
CREATE INDEX IF NOT EXISTS incidents_by_status ON incidents (status, server);
CREATE TABLE IF NOT EXISTS incident_events (
    incident_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_events_by_incident ON incident_events (incident_id, ts);
CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    trigger TEXT NOT NULL,           -- auto | engineer
    status TEXT NOT NULL,            -- queued | running | done | failed
    requested_at REAL NOT NULL,
    started_at REAL,
    finished_at REAL,
    model TEXT,
    report TEXT,                     -- markdown
    summary TEXT,
    confidence TEXT,                 -- high | medium | low
    error TEXT,
    cost REAL NOT NULL DEFAULT 0,    -- USD, as the LLM provider prices it (0 if unknown)
    tokens INTEGER NOT NULL DEFAULT 0,
    llm_calls INTEGER NOT NULL DEFAULT 0,
    tool_calls TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS investigations_by_incident ON investigations (incident_id, id);
CREATE INDEX IF NOT EXISTS investigations_by_status ON investigations (status, requested_at);
CREATE TABLE IF NOT EXISTS chat {CHAT};
CREATE INDEX IF NOT EXISTS chat_by_incident ON chat (incident_id, id);
CREATE INDEX IF NOT EXISTS chat_by_status ON chat (status, id);
CREATE TABLE IF NOT EXISTS conversations (  -- Ask the AI about a server or an app, no incident needed
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,             -- the first question, cut short
    server TEXT,                     -- what it is about: one server, one of its apps, or (NULL) the whole fleet
    app TEXT,                        -- the app id on that server, or NULL
    app_name TEXT,
    created_by TEXT NOT NULL,
    created_at REAL NOT NULL,
    last_at REAL NOT NULL,           -- the newest message
    incident_id INTEGER              -- the incident opened from it, if any
);
CREATE INDEX IF NOT EXISTS conversations_by_time ON conversations (last_at);
CREATE TABLE IF NOT EXISTS spend (  -- what each AI run cost; kept when what it was for is deleted
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,              -- investigation, plan or chat
    cost REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS spend_by_time ON spend (ts);
CREATE TABLE IF NOT EXISTS users (
    name TEXT PRIMARY KEY,
    password TEXT NOT NULL,          -- pbkdf2_sha256$iterations$salt$hash
    created_at REAL NOT NULL,
    last_login_at REAL
);
CREATE TABLE IF NOT EXISTS changes (  -- asked for in the UI, carried out by the puller (it holds the SSH key)
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server TEXT NOT NULL,
    kind TEXT NOT NULL,              -- config (a rule or log source) | scan (read a new server's host key) | add
    payload TEXT NOT NULL,           -- JSON
    summary TEXT NOT NULL,           -- for people: "host memory: fires above 85%"
    requested_by TEXT NOT NULL,
    requested_at REAL NOT NULL,
    status TEXT NOT NULL,            -- waiting | applying | done | failed
    result TEXT,                     -- JSON
    error TEXT,
    done_at REAL
);
CREATE INDEX IF NOT EXISTS changes_by_status ON changes (status, id);
CREATE INDEX IF NOT EXISTS changes_by_server ON changes (server, id);
CREATE TABLE IF NOT EXISTS mutes (     -- "noise": these alerts are recorded but open no incident
    server TEXT NOT NULL,
    fingerprint TEXT NOT NULL,       -- rule:kind:id
    incident_id INTEGER NOT NULL,    -- the incident marked as noise; muted signals are filed with it
    created_by TEXT NOT NULL,
    created_at REAL NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    last_hit_at REAL,
    PRIMARY KEY (server, fingerprint)
);
CREATE TABLE IF NOT EXISTS fixes (    -- what was done about an incident, and whether it held (fixes.py)
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    investigation_id INTEGER,        -- the AI report whose option it was
    option TEXT,                     -- A | B (of that report), NULL: something else
    title TEXT NOT NULL,
    how TEXT NOT NULL,               -- engineer: they did it themselves; ai: the AI's steps, approved by "by"
    by TEXT NOT NULL,
    note TEXT,
    status TEXT NOT NULL,            -- watching | held | came_back | replaced
    applied_at REAL NOT NULL,
    checked_at REAL,
    detail TEXT                      -- how it went: "came back 12 min later: ..."
);
CREATE INDEX IF NOT EXISTS fixes_by_incident ON fixes (incident_id, id);
CREATE INDEX IF NOT EXISTS fixes_by_status ON fixes (status);
CREATE TABLE IF NOT EXISTS plans (    -- the AI carrying out an option of its report, once approved (plans.py)
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    investigation_id INTEGER NOT NULL,
    option TEXT NOT NULL,
    title TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    requested_at REAL NOT NULL,
    status TEXT NOT NULL,            -- queued | planning | ready | cannot | approved | applying | done | failed | cancelled
    steps TEXT NOT NULL DEFAULT '[]',  -- JSON [{kind: restart | setting, server, app | patch, summary, why, result, error}]
    explanation TEXT,                -- the AI's note: what it will do, the risk, what is left for the engineer
    progress TEXT,
    error TEXT,
    model TEXT,
    cost REAL NOT NULL DEFAULT 0,
    ready_at REAL,
    decided_by TEXT,                 -- who approved or cancelled it
    decided_at REAL,
    finished_at REAL,
    fix_id INTEGER
);
CREATE INDEX IF NOT EXISTS plans_by_incident ON plans (incident_id, id);
CREATE INDEX IF NOT EXISTS plans_by_status ON plans (status, id);
CREATE TABLE IF NOT EXISTS looks (     -- an engineer looking at a server from the UI, run by the puller (looks.py)
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server TEXT NOT NULL,
    tool TEXT NOT NULL,              -- a holmes-node tool, or logs
    args TEXT NOT NULL,              -- JSON
    requested_by TEXT NOT NULL,
    requested_at REAL NOT NULL,
    status TEXT NOT NULL,            -- waiting | running | done | failed
    result TEXT,                     -- JSON, kept 15 minutes
    error TEXT,
    done_at REAL
);
CREATE INDEX IF NOT EXISTS looks_by_status ON looks (status, id);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,          -- SHA-256 of the cookie; the cookie itself is never stored
    user TEXT NOT NULL,
    created_at REAL NOT NULL,
    seen_at REAL NOT NULL
);
""".replace("{CHAT}", _CHAT)


class StoreError(ValueError):
    pass


def parse_address(text: str) -> Address:
    """USER@HOST[:PORT]; nothing that ssh could take for an option."""
    user, at, rest = text.strip().rpartition("@")
    m = HOST.match(rest)
    if not at or not USER.match(user) or not m:
        raise StoreError(f"{text!r} is not USER@HOST or USER@HOST:PORT (e.g. holmes@10.0.0.5)")
    port = int(m.group("port") or 22)
    if not 0 < port < 65536:
        raise StoreError(f"port {port} is out of range")
    return Address(user, m.group("v6") or m.group("host"), port)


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
    config: Optional[Dict[str, Any]] = None
    config_at: Optional[float] = None
    # the agent's last signal number when the server was first pulled: what it had before it was added
    backlog_seq: int = 0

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
            config=json.loads(row["config"]) if row["config"] else None, config_at=row["config_at"],
            backlog_seq=row["backlog_seq"] or 0,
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


class _Tx:
    def __init__(self, store: "Store") -> None:
        self.store = store

    def __enter__(self) -> sqlite3.Connection:
        self.store._lock.acquire()
        self.store._db.execute("BEGIN")
        return self.store._db

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            if exc_type is None:
                self.store._db.execute("COMMIT")
            else:
                self.store._db.execute("ROLLBACK")
        finally:
            self.store._lock.release()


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
            row = self._db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
            if row is not None and int(row["value"]) < 3:  # 2 -> 3: unreachable servers aren't investigated
                self._db.execute("UPDATE incidents SET investigation='none' "
                                 "WHERE category='connectivity' AND investigation='wanted'")
            self._add_column("signals", "incident_id", "INTEGER")  # 1 -> 2; NULL = not in an incident yet
            self._add_column("investigations", "requested_by", "TEXT")  # 3 -> 4
            self._add_column("investigations", "progress", "TEXT")
            self._add_column("servers", "config", "TEXT")  # 4 -> 5
            self._add_column("servers", "config_at", "REAL")
            self._add_column("servers", "backlog_seq", "INTEGER NOT NULL DEFAULT 0")  # 5 -> 6
            self._add_column("users", "approver", "INTEGER NOT NULL DEFAULT 0")  # 7 -> 8: may approve the AI's fixes
            self._db.execute("CREATE INDEX IF NOT EXISTS signals_unplaced ON signals (incident_id)")
            self._chat_for_conversations()  # 8 -> 9
            self._db.execute("CREATE INDEX IF NOT EXISTS chat_by_conversation ON chat (conversation_id, id)")
            self._db.execute("INSERT OR REPLACE INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))

    def _chat_for_conversations(self) -> None:
        """8 -> 9: a chat message is about an incident or in a conversation, so incident_id may be NULL.

        SQLite can't drop a NOT NULL, so the table is rebuilt, ids and their sequence kept, and the costs so far are
        copied to the spend ledger. Under BEGIN IMMEDIATE:
        when the containers start together, the first one rebuilds and the others find it done.
        """
        if "conversation_id" in {r["name"] for r in self._db.execute("PRAGMA table_info(chat)")}:
            return
        if self._db.in_transaction:
            self._db.commit()
        self._db.execute("BEGIN IMMEDIATE")
        try:
            if "conversation_id" not in {r["name"] for r in self._db.execute("PRAGMA table_info(chat)")}:
                seq = self._db.execute("SELECT seq FROM sqlite_sequence WHERE name='chat'").fetchone()
                self._db.execute("DROP TABLE IF EXISTS chat_v9")
                self._db.execute("CREATE TABLE chat_v9 " + _CHAT)
                self._db.execute(f"INSERT INTO chat_v9 ({_CHAT_COLUMNS}) SELECT {_CHAT_COLUMNS} FROM chat")
                self._db.execute("DROP TABLE chat")
                self._db.execute("ALTER TABLE chat_v9 RENAME TO chat")
                self._db.execute("CREATE INDEX IF NOT EXISTS chat_by_incident ON chat (incident_id, id)")
                self._db.execute("CREATE INDEX IF NOT EXISTS chat_by_status ON chat (status, id)")
                if seq is not None:  # ids of deleted messages are not given out again
                    self._db.execute("UPDATE sqlite_sequence SET seq=MAX(seq, ?) WHERE name='chat'", (seq["seq"],))
                    self._db.execute("INSERT INTO sqlite_sequence (name, seq) SELECT 'chat', ? WHERE NOT EXISTS "
                                     "(SELECT 1 FROM sqlite_sequence WHERE name='chat')", (seq["seq"],))
                # what the AI cost so far moves to the ledger, once, so the daily budget keeps counting it
                self._db.execute("INSERT INTO spend (ts, kind, cost) SELECT COALESCE(finished_at, started_at, "
                                 "requested_at), 'investigation', cost FROM investigations WHERE cost > 0")
                self._db.execute("INSERT INTO spend (ts, kind, cost) SELECT requested_at, 'plan', cost FROM plans "
                                 "WHERE cost > 0")
                self._db.execute("INSERT INTO spend (ts, kind, cost) SELECT ts, 'chat', cost FROM chat WHERE cost > 0")
            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise

    def _add_column(self, table: str, column: str, decl: str) -> None:
        if column in {r["name"] for r in self._db.execute(f"PRAGMA table_info({table})")}:
            return
        try:
            self._db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
        except sqlite3.OperationalError as e:  # another container upgraded it at the same moment
            if "duplicate column" not in str(e):
                raise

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

    # for the incident engine: one lock, one connection
    def tx(self):
        """``with store.tx() as db:`` runs in one transaction, holding the store lock."""
        return _Tx(self)

    def query(self, sql: str, params: tuple = ()) -> List[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, params).fetchall()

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
            # a server added again later under this name starts with nothing muted and nothing pending
            self._db.execute("DELETE FROM mutes WHERE server=?", (name,))
            self._db.execute("UPDATE changes SET status='failed', error='the server was removed', done_at=? "
                             "WHERE server=? AND kind='config' AND status IN ('waiting','applying')",
                             (time.time(), name))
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
            raise StoreError(f"no server named {name!r}; see: {command_name()}")
        return Server.from_row(row)

    def servers(self) -> List[Server]:
        with self._lock:
            return [Server.from_row(r) for r in self._db.execute("SELECT * FROM servers ORDER BY name")]

    def update_server(self, name: str, **fields: Any) -> None:
        allowed = {"cursor", "last_attempt_at", "last_ok_at", "last_error", "error_kind", "unreachable_since",
                   "agent_version", "hostname", "watcher", "inventory", "inventory_at", "missed_signals",
                   "config", "config_at", "backlog_seq"}
        bad = set(fields) - allowed
        if bad:
            raise StoreError(f"cannot update {sorted(bad)}")
        values = [json.dumps(v) if k in ("watcher", "inventory", "config") and v is not None else v for k, v in fields.items()]
        with self._lock, self._db:
            self._db.execute(f"UPDATE servers SET {', '.join(k + '=?' for k in fields)} WHERE name=?",
                             values + [name])

    # ---------------------------------------------------------- signals

    def add_signals(self, server: str, signals: Iterable[Dict[str, Any]], cursor: int,
                    received_at: Optional[float] = None) -> int:
        """Store cleaned signals and move the cursor, in one transaction. Returns how many were new."""
        now = received_at or time.time()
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

    def add_local_signal(self, server: str, sig: Dict[str, Any], received_at: Optional[float] = None) -> None:
        """A signal the control plane raises itself (server unreachable). Ignored if already stored."""
        kind, subject_id, name = sig["subject"]
        with self._lock, self._db:
            self._db.execute(
                "INSERT OR IGNORE INTO signals (server, id, seq, ts, rule, status, severity, subject_kind, "
                "subject_id, subject_name, fingerprint, message, repeat_of, evidence, data, received_at) "
                "VALUES (?,?,0,?,?,?,?,?,?,?,?,?,NULL,'none','{}',?)",
                (server, sig["id"], sig["ts"], sig["rule"], sig["status"], sig["severity"], kind, subject_id, name,
                 f"{sig['rule']}:{kind}:{subject_id}", sig["message"][:2000], received_at or time.time()),
            )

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


# ------------------------------------------------------------ backup / move


def export_to(store: Store, fileobj) -> None:
    """Write the whole data folder as tar.gz to ``fileobj``. Safe while pulling: the database
    is copied with SQLite's backup API, so the copy is consistent."""
    with tempfile.TemporaryDirectory() as tmp:
        snapshot = os.path.join(tmp, "fleet.db")
        dest = sqlite3.connect(snapshot)
        with store._lock:
            store._db.backup(dest)
        dest.close()
        with tarfile.open(fileobj=fileobj, mode="w|gz") as tar:
            tar.add(snapshot, arcname="fleet.db")
            for sub in ("ssh", "evidence"):
                path = os.path.join(store.home, sub)
                if os.path.isdir(path):
                    tar.add(path, arcname=sub, filter=_no_partials)


def _no_partials(info: tarfile.TarInfo) -> Optional[tarfile.TarInfo]:
    return None if info.name.endswith((".part", ".tmp")) else info


def import_from(home: str, fileobj) -> int:
    """Restore an export into an empty data folder. Returns how many servers it holds."""
    if os.path.exists(os.path.join(home, "fleet.db")):
        existing = Store(home)
        try:
            if existing.servers():
                raise StoreError(f"{home} already has servers; restore only into an empty data folder")
        finally:
            existing.close()
    os.makedirs(home, mode=0o700, exist_ok=True)
    with tarfile.open(fileobj=fileobj, mode="r|gz") as tar:
        for member in tar:
            name = os.path.normpath(member.name)
            top = name.split(os.sep, 1)[0]
            if (name.startswith(("/", "..")) or top not in ("fleet.db", "ssh", "evidence")
                    or not (member.isfile() or member.isdir())):
                raise StoreError(f"not a holmes-fleet backup (unexpected entry {member.name!r})")
            target = os.path.join(home, name)
            if member.isdir():
                os.makedirs(target, mode=0o700, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
            source = tar.extractfile(member)
            assert source is not None
            fd = os.open(target + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(source, out)
            os.replace(target + ".tmp", target)
    for wal in ("fleet.db-wal", "fleet.db-shm"):
        try:
            os.remove(os.path.join(home, wal))
        except OSError:
            pass
    restored = Store(home)
    try:
        return len(restored.servers())
    finally:
        restored.close()


def record_spend(db: sqlite3.Connection, ts: float, kind: str, cost: float) -> None:
    """Note what an AI run cost, inside the caller's transaction. The daily budget sums this ledger."""
    if cost and cost > 0:
        db.execute("INSERT INTO spend (ts, kind, cost) VALUES (?, ?, ?)", (ts, kind, cost))
