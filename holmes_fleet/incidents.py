"""Turn signals into incidents: one problem = one incident.

Each new signal is placed, in order:
  1. "resolved" signals clear their alert in the incident where it is firing.
  2. Same server, same app/host/disk as an open incident -> that incident
     (repeats are counted, not duplicated).
  3. Same server, same kind of problem (memory, CPU, disk, crash, errors), the
     host involved on either side, within 10 minutes -> that incident
     (host memory high -> app OOM kill -> app crash = one incident).
  4. The same problem resolved in the last 24 h -> that incident is reopened.
  5. Otherwise a new incident.

An incident resolves on its own once nothing in it is firing and it has been
quiet: 10 minutes after its alerts cleared, or 60 minutes after a one-off
event (OOM kill, crash) with nothing new. A server that can't be pulled for 2
minutes becomes a "server unreachable" incident, closed when it answers again;
one that answers but whose watcher has stopped becomes a "nothing is being
watched" incident, closed when the watcher runs again. High and critical
incidents are marked for automatic investigation, except these two: the AI
could only repeat that the server can't be reached or isn't being watched.

An incident marked as noise is resolved and its alerts are muted: they are
still pulled and recorded, filed with that incident, but they open nothing and
reopen nothing until someone unmutes them.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from holmes_fleet import fixes, plans
from holmes_fleet.store import Server, Store

CORRELATION_WINDOW = 600.0
REOPEN_WINDOW = 86400.0
QUIET_AFTER_CLEAR = 600.0
QUIET_AFTER_EVENT = 3600.0
UNREACHABLE_AFTER = 120.0

ACTIVE = ("open", "investigating", "investigated", "acknowledged")
SEVERITY_ORDER = ("low", "medium", "high", "critical")
CATEGORY = {
    "host_memory": "memory", "host_memory_pressure": "memory", "host_swap": "memory",
    "app_memory_limit": "memory", "app_memory_pressure": "memory", "oom_kill": "memory",
    "host_cpu": "cpu", "app_cpu": "cpu",
    "disk_space": "disk", "disk_inodes": "disk", "host_io_pressure": "disk",
    "container_died": "crash", "app_restarted": "crash", "unit_failed": "crash", "restart_loop": "crash",
    "error_burst": "errors",
    "server_unreachable": "connectivity",
    "watcher_stopped": "monitoring",
}
# Opened by an engineer from a conversation (conversations.py): takes no alerts, resolved by people only.
MANUAL = "manual"
# Raised by the control plane itself: never investigated automatically, never noise.
CONTROL_PLANE_RULES = ("server_unreachable", "watcher_stopped")
NOT_AUTOMATIC = ("connectivity", "monitoring")
TITLES = {
    "oom_kill": "{name} ran out of memory (OOM kill)",
    "container_died": "{name} crashed",
    "unit_failed": "{name} failed",
    "app_restarted": "{name} restarted",
    "restart_loop": "{name} keeps restarting",
    "error_burst": "{name}: sudden burst of errors",
    "host_memory": "memory use is high",
    "host_cpu": "CPU use is high",
    "host_memory_pressure": "memory pressure",
    "host_io_pressure": "disk I/O pressure",
    "host_swap": "heavy swap use",
    "disk_space": "disk {name} is almost full",
    "disk_inodes": "disk {name} is out of inodes",
    "app_memory_limit": "{name} is near its memory limit",
    "app_cpu": "{name} uses a lot of CPU",
    "app_memory_pressure": "{name} is under memory pressure",
    "server_unreachable": "server can't be reached",
    "watcher_stopped": "nothing is being watched (the holmes-node watcher stopped)",
}
HOST_KINDS = ("host", "disk", "server")


def category(rule: str) -> str:
    return CATEGORY.get(rule, "other")


def title_for(server: str, rule: str, subject_name: str) -> str:
    text = TITLES.get(rule, rule.replace("_", " ") + " on {name}")
    return f"{server}: {text.format(name=subject_name)}"


def _has(subjects: List[list], subject: list) -> bool:
    """Same app/host/disk: kind and id match (names can change, ids don't)."""
    return any(s[:2] == subject[:2] for s in subjects)


def _rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 1


@dataclass
class EngineResult:
    opened: List[int] = field(default_factory=list)
    reopened: List[int] = field(default_factory=list)
    updated: List[int] = field(default_factory=list)
    resolved: List[int] = field(default_factory=list)


class IncidentEngine:
    def __init__(self, store: Store, clock: Callable[[], float] = time.time) -> None:
        self.store = store
        self.clock = clock

    # ------------------------------------------------------------ public

    def process(self) -> EngineResult:
        result = EngineResult()
        now = self.clock()
        for server in self.store.servers():
            self._reachability(server, now)
            self._watching(server, now)
        servers = {s.name: s for s in self.store.servers()}
        backlog = {name: s.backlog_seq for name, s in servers.items()}
        with self.store.tx() as db:
            rows = db.execute(
                "SELECT * FROM signals WHERE incident_id IS NULL ORDER BY server, ts, seq").fetchall()
            for sig in rows:
                if 0 < sig["seq"] <= backlog.get(sig["server"], 0) and not self._still_firing(
                        db, sig, servers.get(sig["server"])):
                    self._link(db, sig, 0)  # from before the server was added: kept, but opens nothing
                    continue
                self._place(db, sig, result)
            self._sweep(db, now, result)
        fixes.check(self.store, now, category)
        return result

    @staticmethod
    def _still_firing(db, sig, server: Optional[Server]) -> bool:
        """An alert from before the server was added that nothing since has cleared, and that the agent says is
        still firing: a problem now. (An agent restart forgets a firing alert without sending "resolved".)"""
        if sig["status"] != "firing":
            return False
        now_firing = server.watcher.get("firing") if server and isinstance(server.watcher, dict) else None
        if isinstance(now_firing, list) and sig["fingerprint"] not in now_firing:
            return False
        return db.execute("SELECT 1 FROM signals WHERE server=? AND fingerprint=? AND seq>? AND status='resolved'",
                          (sig["server"], sig["fingerprint"], sig["seq"])).fetchone() is None

    # --------------------------------------------------------- placement

    def _place(self, db, sig, result: EngineResult) -> None:
        mute = db.execute("SELECT incident_id FROM mutes WHERE server=? AND fingerprint=?",
                          (sig["server"], sig["fingerprint"])).fetchone()
        if mute is not None:  # noise: recorded with the incident that was marked, nothing opens
            if sig["status"] != "resolved":
                db.execute("UPDATE mutes SET hits=hits+1, last_hit_at=MAX(COALESCE(last_hit_at, 0), ?) "
                           "WHERE server=? AND fingerprint=?", (sig["ts"], sig["server"], sig["fingerprint"]))
            exists = db.execute("SELECT 1 FROM incidents WHERE id=?", (mute["incident_id"],)).fetchone()
            self._link(db, sig, mute["incident_id"] if exists else 0)
            return
        subject = [sig["subject_kind"], sig["subject_id"], sig["subject_name"]]
        cat = category(sig["rule"])
        # one an engineer opened by hand (conversations.py) never takes alerts: they open incidents of their own
        active = db.execute(
            f"SELECT * FROM incidents WHERE server=? AND status IN ({','.join('?' * len(ACTIVE))}) AND category != ? "
            "ORDER BY last_signal_at DESC", (sig["server"],) + ACTIVE + (MANUAL,)).fetchall()

        if sig["status"] == "resolved":
            inc = next((i for i in active if sig["fingerprint"] in json.loads(i["firing"])), None)
            if inc is None:  # cleared after the incident was closed: file it with its last incident, quietly
                inc = db.execute("SELECT i.* FROM incidents i JOIN signals s ON s.incident_id=i.id "
                                 "WHERE s.server=? AND s.fingerprint=? ORDER BY i.id DESC LIMIT 1",
                                 (sig["server"], sig["fingerprint"])).fetchone()
                self._link(db, sig, inc["id"] if inc else 0)
                return
            firing = [f for f in json.loads(inc["firing"]) if f != sig["fingerprint"]]
            db.execute("UPDATE incidents SET firing=?, signal_count=signal_count+1, last_activity_at=? WHERE id=?",
                       (json.dumps(firing), sig["received_at"], inc["id"]))
            self._event(db, inc["id"], sig["ts"], "cleared", sig["message"] or sig["rule"])
            self._link(db, sig, inc["id"])
            result.updated.append(inc["id"])
            return

        inc = next((i for i in active if _has(json.loads(i["subjects"]), subject)), None)
        if inc is None:
            for i in active:
                subjects = json.loads(i["subjects"])
                host_involved = subject[0] in HOST_KINDS or any(s[0] in HOST_KINDS for s in subjects)
                if (cat in json.loads(i["categories"]) and host_involved
                        and sig["ts"] - i["last_signal_at"] <= CORRELATION_WINDOW):
                    inc = i
                    break
        if inc is None:
            since = sig["ts"] - REOPEN_WINDOW
            for i in db.execute("SELECT * FROM incidents WHERE server=? AND status='resolved' AND last_signal_at>=? "
                                "AND resolved_by IS NOT 'noise' ORDER BY last_signal_at DESC",
                                (sig["server"], since)).fetchall():
                if _has(json.loads(i["subjects"]), subject) and cat in json.loads(i["categories"]):
                    db.execute("UPDATE incidents SET status='open', resolved_at=NULL, resolved_by=NULL, "
                               "acknowledged_at=NULL, reopen_count=reopen_count+1 WHERE id=?", (i["id"],))
                    self._event(db, i["id"], sig["ts"], "reopened", "the problem came back")
                    result.reopened.append(i["id"])
                    inc = db.execute("SELECT * FROM incidents WHERE id=?", (i["id"],)).fetchone()
                    break
        if inc is None:
            cur = db.execute(
                "INSERT INTO incidents (server, title, severity, category, status, opened_at, last_signal_at, "
                "last_activity_at, subjects, categories, firing, investigation) "
                "VALUES (?,?,?,?, 'open', ?,?,?, '[]', '[]', '[]', 'none')",
                (sig["server"], title_for(sig["server"], sig["rule"], sig["subject_name"]), sig["severity"], cat,
                 sig["ts"], sig["ts"], sig["received_at"]))
            inc = db.execute("SELECT * FROM incidents WHERE id=?", (cur.lastrowid,)).fetchone()
            self._event(db, inc["id"], sig["ts"], "opened", sig["message"] or sig["rule"])
            result.opened.append(inc["id"])
        else:
            kind = "repeat" if sig["repeat_of"] else "signal"
            self._event(db, inc["id"], sig["ts"], kind, f"{sig['rule'].replace('_', ' ')}: {sig['message']}")
            if inc["id"] not in result.opened + result.reopened:
                result.updated.append(inc["id"])
        self._join(db, inc, sig, subject, cat)

    def _join(self, db, inc, sig, subject: list, cat: str) -> None:
        subjects = json.loads(inc["subjects"])
        if not _has(subjects, subject):
            subjects.append(subject)
        categories = json.loads(inc["categories"])
        if cat not in categories:
            categories.append(cat)
        firing = json.loads(inc["firing"])
        if sig["status"] == "firing" and sig["fingerprint"] not in firing:
            firing.append(sig["fingerprint"])
        severity, title = inc["severity"], inc["title"]
        if _rank(sig["severity"]) > _rank(severity):
            if inc["signal_count"]:
                self._event(db, inc["id"], sig["ts"], "severity", f"severity raised to {sig['severity']}")
            severity = sig["severity"]
            title = title_for(sig["server"], sig["rule"], sig["subject_name"])
        investigation = inc["investigation"]
        if investigation == "none" and severity in ("high", "critical") and cat not in NOT_AUTOMATIC:
            investigation = "wanted"
        db.execute(
            "UPDATE incidents SET subjects=?, categories=?, firing=?, severity=?, title=?, investigation=?, "
            "signal_count=signal_count+1, last_signal_at=MAX(last_signal_at, ?), "
            "last_activity_at=MAX(last_activity_at, ?), last_event_at=? WHERE id=?",
            (json.dumps(subjects), json.dumps(categories), json.dumps(firing), severity, title, investigation,
             sig["ts"], sig["received_at"],
             sig["received_at"] if sig["status"] == "event" else inc["last_event_at"], inc["id"]))
        self._link(db, sig, inc["id"])

    @staticmethod
    def _link(db, sig, incident_id: int) -> None:
        db.execute("UPDATE signals SET incident_id=? WHERE server=? AND id=?", (incident_id, sig["server"], sig["id"]))

    @staticmethod
    def _event(db, incident_id: int, ts: float, kind: str, text: str) -> None:
        db.execute("INSERT INTO incident_events VALUES (?,?,?,?)", (incident_id, ts, kind, text[:2000]))

    # ------------------------------------------------------ auto-resolve

    def _sweep(self, db, now: float, result: EngineResult) -> None:
        # one opened from a conversation has nothing that fires and clears: only people resolve it
        for inc in db.execute("SELECT * FROM incidents WHERE status IN ('open','investigated','acknowledged') "
                              "AND category != ?", (MANUAL,)):
            if json.loads(inc["firing"]):
                continue
            quiet = now - inc["last_activity_at"]
            recent_event = inc["last_event_at"] is not None and now - inc["last_event_at"] < QUIET_AFTER_EVENT
            if quiet < QUIET_AFTER_CLEAR or recent_event:
                continue
            db.execute("UPDATE incidents SET status='resolved', resolved_at=?, resolved_by='auto' WHERE id=?",
                       (now, inc["id"]))
            self._event(db, inc["id"], now, "resolved", "resolved automatically: everything cleared and stayed quiet")
            result.resolved.append(inc["id"])

    # ------------------------------------------------------ reachability

    def _firing(self, server: Server, fp: str) -> bool:
        return bool(self.store.query(
            "SELECT id FROM incidents WHERE server=? AND status IN ('open','investigating','investigated',"
            "'acknowledged') AND firing LIKE ?", (server.name, f'%"{fp}"%')))

    def _reachability(self, server: Server, now: float) -> None:
        """Synthetic signals for a server that can't be pulled, and when it is back."""
        firing = self._firing(server, f"server_unreachable:server:{server.name}")
        down = server.unreachable_since is not None and now - server.unreachable_since >= UNREACHABLE_AFTER
        if down and not firing:
            severity = "critical" if server.error_kind == "host_key" else "high"
            self.store.add_local_signal(server.name, {
                "id": f"unreachable-{int(server.unreachable_since)}", "ts": server.unreachable_since,
                "rule": "server_unreachable", "status": "firing", "severity": severity,
                "subject": ("server", server.name, server.name), "message": server.last_error or "no answer"}, now)
        elif firing and server.unreachable_since is None:
            self.store.add_local_signal(server.name, {
                "id": f"reachable-{int(now)}", "ts": now, "rule": "server_unreachable", "status": "resolved",
                "severity": "high", "subject": ("server", server.name, server.name),
                "message": "the server answers again"}, now)

    def _watching(self, server: Server, now: float) -> None:
        """Synthetic signals for a server that answers but whose watcher isn't running: nothing there is
        recorded, so without this a dead watcher would look like a quiet server. Unknown while unreachable."""
        state = (server.watcher or {}).get("state")
        if server.unreachable_since is not None or not isinstance(state, str):
            return
        # its own subject: after a reboot it must not be folded into the "server unreachable" incident
        subject = ("agent", "holmes-node", "holmes-node")
        firing = self._firing(server, "watcher_stopped:agent:holmes-node")
        if state != "running" and not firing:
            last = (server.watcher or {}).get("last_check")
            since = float(last) if isinstance(last, (int, float)) and 0 < last <= now else server.added_at
            what = "has never started" if state == "never started" else "is not running"
            self.store.add_local_signal(server.name, {
                # the id is stable while it stays stopped, so resolving it by hand doesn't reopen it every pull
                "id": f"watcher-stopped-{int(since)}", "ts": min(since, now), "rule": "watcher_stopped",
                "status": "firing", "severity": "high", "subject": subject,
                "message": f"the watcher {what}, so nothing on {server.name} is recorded. As its user there: "
                           "systemctl --user status holmes-node (why: journalctl --user -u holmes-node); "
                           "or install it again"}, now)
        elif state == "running" and firing:
            self.store.add_local_signal(server.name, {
                "id": f"watcher-running-{int(now)}", "ts": now, "rule": "watcher_stopped", "status": "resolved",
                "severity": "high", "subject": subject, "message": "the watcher is running again"}, now)


# ------------------------------------------------------- operator actions


def get(store: Store, incident_id: int) -> Optional[Any]:
    rows = store.query("SELECT * FROM incidents WHERE id=?", (incident_id,))
    return rows[0] if rows else None


def listing(store: Store, include_resolved: bool = False, server: Optional[str] = None,
            limit: int = 100) -> List[Any]:
    where, params = [], []  # type: List[str], List[Any]
    if not include_resolved:
        where.append("status != 'resolved'")
    if server:
        where.append("server=?")
        params.append(server)
    sql = "SELECT * FROM incidents" + (" WHERE " + " AND ".join(where) if where else "")
    sql += " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, "
    sql += "last_signal_at DESC LIMIT ?"
    return store.query(sql, tuple(params) + (limit,))


def timeline(store: Store, incident_id: int) -> List[Any]:
    return store.query("SELECT * FROM incident_events WHERE incident_id=? ORDER BY ts, rowid", (incident_id,))


def signals_of(store: Store, incident_id: int) -> List[Any]:
    return store.query("SELECT * FROM signals WHERE incident_id=? ORDER BY ts, seq", (incident_id,))


def acknowledge(store: Store, incident_id: int, now: Optional[float] = None, by: Optional[str] = None) -> str:
    now = now or time.time()
    with store.tx() as db:
        inc = db.execute("SELECT status FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if inc is None:
            return "missing"
        if inc["status"] in ("acknowledged", "resolved"):
            return inc["status"]
        db.execute("UPDATE incidents SET status='acknowledged', acknowledged_at=? WHERE id=?", (now, incident_id))
        db.execute("INSERT INTO incident_events VALUES (?,?,?,?)", (incident_id, now, "acknowledged",
                                                                   f"acknowledged by {by or 'an engineer'}"))
    return "acknowledged"


def resolve(store: Store, incident_id: int, now: Optional[float] = None, by: Optional[str] = None) -> str:
    now = now or time.time()
    with store.tx() as db:
        inc = db.execute("SELECT status FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if inc is None:
            return "missing"
        if inc["status"] == "resolved":
            return "resolved"
        # alerts still firing would otherwise keep it from closing; if they come back it reopens
        db.execute("UPDATE incidents SET status='resolved', resolved_at=?, resolved_by='user', firing='[]' "
                   "WHERE id=?", (now, incident_id))
        db.execute("INSERT INTO incident_events VALUES (?,?,?,?)", (incident_id, now, "resolved",
                                                                   f"resolved by {by or 'an engineer'}"))
    return "resolved"


def _fingerprints(db, incident_id: int) -> List[str]:
    rows = db.execute("SELECT DISTINCT fingerprint FROM signals WHERE incident_id=? AND rule NOT IN (?, ?) "
                      "ORDER BY fingerprint", (incident_id,) + CONTROL_PLANE_RULES).fetchall()
    return [r["fingerprint"] for r in rows]


def _alert_names(fingerprints: Sequence[str]) -> str:
    names = []
    for fp in fingerprints:
        rule, kind, ident = (fp.split(":", 2) + ["", ""])[:3]
        names.append(rule.replace("_", " ") + ("" if kind in ("host", "server") else f" on {ident}"))
    return ", ".join(names)


def mark_noise(store: Store, incident_id: int, by: str, now: Optional[float] = None) -> str:
    """Resolve it and mute its alerts. Returns noise | missing | connectivity | nothing | already."""
    now = now or time.time()
    with store.tx() as db:
        inc = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if inc is None:
            return "missing"
        if inc["resolved_by"] == "noise":
            return "already"
        fingerprints = _fingerprints(db, incident_id)
        if not fingerprints:  # only "server unreachable" or "watcher stopped": never noise
            return "nothing" if inc["category"] == MANUAL else "connectivity"  # opened by hand, no alerts in it
        for fp in fingerprints:
            db.execute("INSERT OR REPLACE INTO mutes (server, fingerprint, incident_id, created_by, created_at) "
                       "VALUES (?,?,?,?,?)", (inc["server"], fp, incident_id, by, now))
        # an engineer's request that hasn't started yet is dropped: nobody needs a report on noise
        db.execute("DELETE FROM investigations WHERE incident_id=? AND status='queued'", (incident_id,))
        db.execute("UPDATE incidents SET status='resolved', resolved_at=COALESCE(resolved_at, ?), resolved_by='noise', "
                   "firing='[]', investigation=CASE WHEN investigation IN ('wanted','queued') THEN 'none' "
                   "ELSE investigation END WHERE id=?", (now, incident_id))
        db.execute("INSERT INTO incident_events VALUES (?,?,?,?)", (
            incident_id, now, "noise",
            f"marked as noise by {by}: {_alert_names(fingerprints)} no longer open incidents"))
    return "noise"


def unmute(store: Store, incident_id: int, by: str, now: Optional[float] = None) -> str:
    """Undo mark_noise: the alerts open incidents again. Returns unmuted | missing | not noise."""
    now = now or time.time()
    with store.tx() as db:
        inc = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if inc is None:
            return "missing"
        removed = db.execute("DELETE FROM mutes WHERE incident_id=?", (incident_id,)).rowcount
        if inc["resolved_by"] != "noise" and not removed:
            return "not noise"
        if inc["resolved_by"] == "noise":
            db.execute("UPDATE incidents SET resolved_by='user' WHERE id=?", (incident_id,))
        db.execute("INSERT INTO incident_events VALUES (?,?,?,?)", (
            incident_id, now, "unmuted", f"unmuted by {by}: these alerts open incidents again"))
    return "unmuted"


def unmute_one(store: Store, server: str, fingerprint: str, by: str, now: Optional[float] = None) -> bool:
    """Unmute a single alert (from the server page)."""
    now = now or time.time()
    with store.tx() as db:
        row = db.execute("SELECT incident_id FROM mutes WHERE server=? AND fingerprint=?",
                         (server, fingerprint)).fetchone()
        if row is None:
            return False
        db.execute("DELETE FROM mutes WHERE server=? AND fingerprint=?", (server, fingerprint))
        if db.execute("SELECT 1 FROM incidents WHERE id=?", (row["incident_id"],)).fetchone():
            db.execute("INSERT INTO incident_events VALUES (?,?,?,?)", (
                row["incident_id"], now, "unmuted",
                f"unmuted by {by}: {_alert_names([fingerprint])} opens incidents again"))
    return True


def mutes(store: Store, server: Optional[str] = None, incident_id: Optional[int] = None) -> List[Any]:
    where, params = [], []  # type: List[str], List[Any]
    if server:
        where.append("server=?")
        params.append(server)
    if incident_id is not None:
        where.append("incident_id=?")
        params.append(incident_id)
    return store.query("SELECT * FROM mutes" + (" WHERE " + " AND ".join(where) if where else "")
                       + " ORDER BY created_at DESC", tuple(params))


def delete(store: Store, incident_ids: Sequence[int]) -> int:
    """Delete incidents with their signals and evidence. Returns how many were deleted."""
    removed = 0
    for incident_id in incident_ids:
        with store.tx() as db:
            if db.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone() is None:
                continue
            signals = db.execute("SELECT server, id FROM signals WHERE incident_id=?", (incident_id,)).fetchall()
            db.execute("DELETE FROM signals WHERE incident_id=?", (incident_id,))
            db.execute("DELETE FROM incident_events WHERE incident_id=?", (incident_id,))
            db.execute("DELETE FROM investigations WHERE incident_id=?", (incident_id,))
            db.execute("DELETE FROM chat WHERE incident_id=?", (incident_id,))
            db.execute("UPDATE conversations SET incident_id=NULL WHERE incident_id=?", (incident_id,))
            db.execute("DELETE FROM mutes WHERE incident_id=?", (incident_id,))  # its alerts open incidents again
            fixes.delete_for(db, [incident_id])
            plans.delete_for(db, [incident_id])
            db.execute("DELETE FROM incidents WHERE id=?", (incident_id,))
        for sig in signals:
            try:
                shutil.rmtree(store.evidence_dir(sig["server"], sig["id"]), ignore_errors=True)
            except ValueError:
                pass
        removed += 1
    return removed


def evidence_files(store: Store, sig: Any) -> List[str]:
    try:
        directory = store.evidence_dir(sig["server"], sig["id"])
    except ValueError:
        return []
    if not os.path.isdir(directory):
        return []
    return [os.path.join(directory, n) for n in sorted(os.listdir(directory)) if not n.endswith(".part")]
