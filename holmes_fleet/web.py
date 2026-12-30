"""The UI: a small web server on the control plane. Standard library only.

    holmes-fleet ui [--listen 127.0.0.1:8090]

It serves the page (local-sre/fleet-ui, built) and a JSON API over the same store
the command line uses. It never connects to the servers and never sees the LLM
key: an engineer's "investigate", chat question or conversation (Ask the AI) is a
row in the store that the investigator picks up, like ``./fleet investigate N``; a rule change or a new
server is a row the puller carries out (it holds the SSH key, see changes.py).

Security:
  - listen on 127.0.0.1 only (the container publishes the port on the host's
    127.0.0.1); from another machine use an SSH tunnel;
  - every page and API call needs a login (users: ``./fleet user add NAME``);
    the session cookie is HttpOnly and SameSite=Strict, and failed logins are
    throttled per user and per address;
  - only loopback host names are answered (DNS rebinding); more with
    FLEET_UI_HOSTS=name1,name2 (e.g. behind your own HTTPS reverse proxy);
  - changes need POST with an X-Requested-With header and a matching Origin, so
    other sites can't make the browser send them (CSRF);
  - a strict Content-Security-Policy; the AI's Markdown is sanitized in the page.
"""

from __future__ import annotations

import argparse
import collections
import http.cookies
import json
import logging
import mimetypes
import os
import re
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

from holmes_fleet import __version__, changes, chat, conversations, fixes, incidents, investigations, looks, plans, users
from holmes_fleet.incidents import ACTIVE
from holmes_fleet.settings import ChangeError
from holmes_fleet.store import NAME, SIGNAL_ID, Server, Store, StoreError
from holmes_node import __version__ as AGENT_VERSION

log = logging.getLogger("holmes_fleet.web")

COOKIE = "holmes_fleet"
STATUS_FILE = "ui.json"
PULLER_STALE = 120.0
MAX_BODY = 64 * 1024
MAX_EVIDENCE = 1024 * 1024  # the newest 1 MB of a file
MAX_SAMPLES = 5000
LOOPBACK = ("localhost", "127.0.0.1", "::1")
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
SEVERITY_FIRST = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


# ------------------------------------------------------------ login guard


class LoginGuard:
    """Failed logins: at most 5 per user and 20 per address in 15 minutes."""

    WINDOW = 900.0
    PER_USER = 5
    PER_ADDRESS = 20

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self.clock = clock
        self._failures: Dict[str, Deque[float]] = collections.defaultdict(collections.deque)
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> Deque[float]:
        q = self._failures[key]
        while q and now - q[0] > self.WINDOW:
            q.popleft()
        return q

    def wait_for(self, user: str, address: str) -> int:
        """Seconds until this user may try again from this address; 0 = now."""
        now = self.clock()
        with self._lock:
            waits = []
            for key, limit in ((f"u:{user}", self.PER_USER), (f"a:{address}", self.PER_ADDRESS)):
                q = self._recent(key, now)
                if len(q) >= limit:
                    waits.append(int(q[0] + self.WINDOW - now) + 1)
            return max(waits, default=0)

    def failed(self, user: str, address: str) -> None:
        now = self.clock()
        with self._lock:
            for key in (f"u:{user}", f"a:{address}"):
                self._recent(key, now).append(now)
            if len(self._failures) > 10000:  # someone is spraying names: forget the oldest
                for key in list(self._failures)[:5000]:
                    del self._failures[key]

    def succeeded(self, user: str) -> None:
        with self._lock:
            self._failures.pop(f"u:{user}", None)


# ---------------------------------------------------------------- the API


def _loads(text: Optional[str], default: Any) -> Any:
    try:
        return json.loads(text) if text else default
    except ValueError:
        return default


def _opt_str(value: Any) -> Optional[str]:
    """A name the page sent, or None: only strings count."""
    return value[:200] if isinstance(value, str) and value.strip() else None


def _server_state(s: Server) -> str:
    if s.last_attempt_at is None:
        return "new"
    return s.error_kind or "ok"


def ai_status(store: Store, now: Optional[float] = None) -> Dict[str, Any]:
    now = now or time.time()
    status = investigations.read_status(store, now)
    count, cost = investigations.spent(store, now)
    out: Dict[str, Any] = {"investigations_24h": count, "cost_24h": round(cost, 4),
                           "setup_hint": os.environ.get("HOLMES_FLEET_AI_SETUP")
                           or "set MODEL and the provider's API key for the investigator, then restart it",
                           "start_hint": os.environ.get("HOLMES_FLEET_AI_START")
                           or "python3 -m holmes_fleet.investigator"}
    if status is None:
        out["state"] = "not_running"
    elif not status.get("configured"):
        out.update(state="not_set_up", problem=status.get("problem"), model=status.get("model") or None)
    else:
        out.update(state="ready", model=status.get("model"), busy=status.get("busy"),
                   chatting=status.get("chatting"), paused=status.get("paused"), limits=status.get("limits"))
    return out


def puller_status(store: Store, now: Optional[float] = None) -> Dict[str, Any]:
    """Whether the puller is running: it writes puller.json every round (the pid is in another container)."""
    now = now or time.time()
    try:
        with open(os.path.join(store.home, "puller.json")) as f:
            ts = float(json.load(f)["ts"])
    except (OSError, ValueError, KeyError, TypeError):
        return {"running": False, "last_round": None}
    return {"running": now - ts < PULLER_STALE, "last_round": ts}


def _summaries(store: Store, ids: List[int]) -> Dict[int, Any]:
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))
    rows = store.query(f"SELECT incident_id, summary, confidence FROM investigations WHERE id IN ("
                       f"SELECT MAX(id) FROM investigations WHERE status='done' AND incident_id IN ({marks}) "
                       f"GROUP BY incident_id)", tuple(ids))
    return {r["incident_id"]: r for r in rows}


def _messages(store: Store, ids: List[int]) -> Dict[int, str]:
    """What the server said for each incident: the message of its newest alert that fired."""
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))
    rows = store.query(f"SELECT incident_id, message FROM signals WHERE incident_id IN ({marks}) AND "
                       "status != 'resolved' ORDER BY ts, seq", tuple(ids))
    return {r["incident_id"]: r["message"] for r in rows}


def incident_json(inc: Any, summary: Optional[Any] = None, message: Optional[str] = None) -> Dict[str, Any]:
    return {
        "id": inc["id"], "title": inc["title"], "server": inc["server"], "severity": inc["severity"],
        "category": inc["category"], "categories": _loads(inc["categories"], []), "status": inc["status"],
        "investigation": inc["investigation"], "opened_at": inc["opened_at"], "last_signal_at": inc["last_signal_at"],
        "resolved_at": inc["resolved_at"], "resolved_by": inc["resolved_by"], "acknowledged_at": inc["acknowledged_at"],
        "reopen_count": inc["reopen_count"], "signal_count": inc["signal_count"],
        "subjects": [{"kind": k, "id": i, "name": n} for k, i, n in _loads(inc["subjects"], [])],
        "firing": [f.split(":", 1)[0] for f in _loads(inc["firing"], [])],
        "message": message,
        "summary": summary["summary"] if summary is not None else None,
        "confidence": summary["confidence"] if summary is not None else None,
    }


def investigation_json(inv: Any, with_report: bool = False) -> Dict[str, Any]:
    out = {k: inv[k] for k in ("id", "trigger", "status", "requested_at", "requested_by", "started_at",
                               "finished_at", "model", "summary", "confidence", "error", "cost", "tokens",
                               "llm_calls", "progress")}
    out["tool_calls"] = _loads(inv["tool_calls"], [])
    if with_report:
        out["report"] = inv["report"]
    return out


def list_incidents(store: Store, query: Dict[str, str]) -> Dict[str, Any]:
    view = query.get("view") or "open"
    if view not in ("open", "resolved", "all"):
        raise HttpError(400, "view is open, resolved or all")
    where: List[str] = []
    params: List[Any] = []
    if view == "open":
        where.append(f"status IN ({','.join('?' * len(ACTIVE))})")
        params += ACTIVE
    elif view == "resolved":
        where.append("status='resolved'")
    severities = [s for s in (query.get("severity") or "").split(",") if s]
    if severities:
        if not set(severities) <= {"low", "medium", "high", "critical"}:
            raise HttpError(400, "severity is low, medium, high or critical")
        where.append(f"severity IN ({','.join('?' * len(severities))})")
        params += severities
    if query.get("server"):
        where.append("server=?")
        params.append(query["server"])
    if query.get("app"):
        where.append("subjects LIKE ? ESCAPE '\\'")  # the id as a whole JSON string: docker:api, not docker:api2
        params.append("%" + json.dumps(query["app"]).replace("\\", "\\\\").replace("%", "\\%")
                      .replace("_", "\\_") + "%")
    text = (query.get("q") or "").strip()
    if text:
        like = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        clause = "(title LIKE ? ESCAPE '\\' OR server LIKE ? ESCAPE '\\' OR subjects LIKE ? ESCAPE '\\'"
        params += [like, like, like]
        if text.lstrip("#").isdigit():
            clause += " OR id=?"
            params.append(int(text.lstrip("#")))
        where.append(clause + ")")
    order = f"{SEVERITY_FIRST}, last_signal_at DESC" if view == "open" else "opened_at DESC"
    try:
        limit = max(1, min(int(query.get("limit") or 300), 1000))
    except ValueError:
        raise HttpError(400, "limit is a number") from None
    sql = "SELECT * FROM incidents" + (" WHERE " + " AND ".join(where) if where else "")
    rows = store.query(f"{sql} ORDER BY {order} LIMIT ?", tuple(params) + (limit,))
    ids = [r["id"] for r in rows]
    summaries, messages = _summaries(store, ids), _messages(store, ids)
    counts = store.query(f"SELECT SUM(status IN ({','.join('?' * len(ACTIVE))})) AS open, "
                         "SUM(status='resolved') AS resolved FROM incidents", ACTIVE)[0]
    return {"incidents": [incident_json(r, summaries.get(r["id"]), messages.get(r["id"])) for r in rows],
            "counts": {"open": counts["open"] or 0, "resolved": counts["resolved"] or 0},
            "limited": len(rows) == limit}


def _evidence_kind(name: str) -> str:
    if name.endswith("_metrics.json"):
        return "metrics"
    if name.endswith(".json"):
        return "json"
    if name.endswith(".log"):
        return "log"
    return "text"


def incident_detail(store: Store, incident_id: int) -> Dict[str, Any]:
    inc = incidents.get(store, incident_id)
    if inc is None:
        raise HttpError(404, f"there is no incident #{incident_id} (it may have been deleted)")
    report = investigations.latest_report(store, incident_id)
    out = incident_json(inc, report, _messages(store, [incident_id]).get(incident_id))
    out["timeline"] = [{"ts": e["ts"], "kind": e["kind"], "text": e["text"]}
                       for e in incidents.timeline(store, incident_id)]
    signals = []
    for s in incidents.signals_of(store, incident_id):
        data = _loads(s["data"], {})
        files = [{"name": os.path.basename(p), "size": os.path.getsize(p),
                  "kind": _evidence_kind(os.path.basename(p))} for p in incidents.evidence_files(store, s)]
        signals.append({"id": s["id"], "ts": s["ts"], "rule": s["rule"], "status": s["status"],
                        "severity": s["severity"], "message": s["message"], "repeat": bool(s["repeat_of"]),
                        "subject": {"kind": s["subject_kind"], "id": s["subject_id"], "name": s["subject_name"]},
                        "value": data.get("value"), "threshold": data.get("threshold"),
                        "evidence": s["evidence"], "files": files})
    out["signals"] = signals
    runs = store.query("SELECT * FROM investigations WHERE incident_id=? ORDER BY id DESC", (incident_id,))
    out["investigations"] = [investigation_json(r) for r in runs]
    out["report"] = investigation_json(report, with_report=True) if report is not None else None
    if out["report"] is not None:
        out["report"]["parts"] = investigations.split_report(report["report"] or "")
    out["fixes"] = [fixes.fix_json(f) for f in fixes.of_incident(store, incident_id)]
    out["fix_watch_seconds"] = fixes.WATCH_FOR
    out["plans"] = [plans.plan_json(p) for p in plans.of_incident(store, incident_id)]
    out["approvers"] = users.approvers(store)
    out["chat"] = [chat.message_json(m) for m in chat.conversation(store, incident_id)]
    conv = conversations.of_incident(store, incident_id)
    out["conversation"] = {"id": conv["id"], "title": conv["title"]} if conv is not None else None
    out["mutes"] = [mute_json(m) for m in incidents.mutes(store, incident_id=incident_id)]
    out["ai"] = ai_status(store)
    return out


def conversation_detail(store: Store, conversation_id: int) -> Dict[str, Any]:
    conv = conversations.get(store, conversation_id)
    if conv is None:
        raise HttpError(404, f"there is no conversation #{conversation_id} (it may have been deleted)")
    out = conversations.summary_json(conv)
    inc = incidents.get(store, conv["incident_id"]) if conv["incident_id"] is not None else None
    out["incident"] = {k: inc[k] for k in ("id", "title", "status", "severity", "investigation", "resolved_by")} \
        if inc is not None else None
    out["open_here"] = [{k: r[k] for k in ("id", "title", "status", "severity")}
                        for r in conversations.same_scope(store, conv)]
    out["messages"] = [chat.message_json(m) for m in chat.messages_of(store, conversation_id)]
    out["ai"] = ai_status(store)
    return out


def evidence(store: Store, incident_id: int, signal_id: str, name: str) -> Dict[str, Any]:
    if not SIGNAL_ID.match(signal_id):
        raise HttpError(404, "no such evidence")
    rows = store.query("SELECT * FROM signals WHERE incident_id=? AND id=?", (incident_id, signal_id))
    if not rows:
        raise HttpError(404, f"signal {signal_id} is not part of incident #{incident_id}")
    paths = {os.path.basename(p): p for p in incidents.evidence_files(store, rows[0])}
    if name not in paths:
        raise HttpError(404, f"no evidence file {name!r} for that signal")
    path = paths[name]
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        if size > MAX_EVIDENCE:
            f.seek(size - MAX_EVIDENCE)
        raw = f.read(MAX_EVIDENCE)
    text = raw.decode("utf-8", errors="replace")
    if size > MAX_EVIDENCE:
        text = text.split("\n", 1)[-1]  # start on a whole line
    kind = _evidence_kind(name)
    out: Dict[str, Any] = {"name": name, "size": size, "kind": kind, "truncated": size > MAX_EVIDENCE}
    if kind == "metrics":
        samples = _loads(text, None)
        if isinstance(samples, list):
            out["samples"] = [s for s in samples if isinstance(s, dict)][-MAX_SAMPLES:]
            out["signal_ts"] = rows[0]["ts"]
            return out
        kind = out["kind"] = "json"
    if kind == "json":
        parsed = _loads(text, None)
        if parsed is not None:
            text = json.dumps(parsed, indent=2, default=str)
    out["text"] = text
    return out


def mute_json(m: Any) -> Dict[str, Any]:
    rule, kind, ident = (m["fingerprint"].split(":", 2) + ["", ""])[:3]
    return {"fingerprint": m["fingerprint"], "rule": rule, "subject": {"kind": kind, "id": ident},
            "incident_id": m["incident_id"], "created_by": m["created_by"], "created_at": m["created_at"],
            "hits": m["hits"], "last_hit_at": m["last_hit_at"]}


def public_key(store: Store) -> Optional[str]:
    """The control plane's public key (the puller creates it), for the agent's install command."""
    try:
        with open(store.key_path + ".pub") as f:
            return f.read().strip() or None
    except OSError:
        return None


# Usage older than this (by the control plane's clock: the last good pull) is shown as out of date.
USAGE_FRESH_SECONDS = 300
# Container labels that name the project an app belongs to (Docker Compose, podman-compose).
PROJECT_LABELS = ("com.docker.compose.project", "io.podman.compose.project")
SERVICE_LABELS = ("com.docker.compose.service", "io.podman.compose.service")


def _num(value: Any) -> Optional[float]:
    """A finite number from the agent's JSON, else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or value in (
            float("inf"), float("-inf")):
        return None
    return value


def _pct(value: Any) -> Optional[float]:
    n = _num(value)
    return None if n is None else round(min(max(float(n), 0.0), 100.0), 1)


def _disk_json(d: Dict[str, Any]) -> Dict[str, Any]:
    return {"mount": str(d.get("mount") or "")[:255], "device": str(d.get("device") or "")[:255],
            "fstype": str(d.get("fstype") or "")[:32], "used_pct": _pct(d.get("used_pct")),
            "inodes_used_pct": _pct(d.get("inodes_used_pct")), "free_bytes": _num(d.get("free_bytes"))}


def _usage(s: Server, now: float, full: bool) -> Optional[Dict[str, Any]]:
    """The server's latest usage, as its watcher sent it with the last pull; None from an older agent."""
    raw = (s.watcher or {}).get("usage")
    if not isinstance(raw, dict) or not isinstance(raw.get("host"), dict):
        return None
    host = raw["host"]
    disks = sorted((_disk_json(d) for d in (raw.get("disks") or [])[:64] if isinstance(d, dict)),
                   key=lambda d: -(d["used_pct"] or 0))
    out: Dict[str, Any] = {
        "at": s.last_ok_at,
        "stale": _server_state(s) != "ok" or not s.last_ok_at or now - s.last_ok_at > USAGE_FRESH_SECONDS,
        "cpu_pct": _pct(host.get("cpu_pct")), "mem_used_pct": _pct(host.get("mem_used_pct")),
        "mem_total_bytes": _num(host.get("mem_total_bytes")),
        "mem_available_bytes": _num(host.get("mem_available_bytes")),
        "swap_used_pct": _pct(host.get("swap_used_pct")), "load1": _num(host.get("load1")),
        "disk": disks[0] if disks else None,
    }
    if full:
        trend = raw.get("trend") if isinstance(raw.get("trend"), dict) else {}
        out.update({
            "psi_cpu": _pct(host.get("psi_cpu")), "psi_memory": _pct(host.get("psi_memory")),
            "psi_io": _pct(host.get("psi_io")), "disks": disks,
            "trend": {"step": _num(trend.get("step")) or 60,
                      **{k: [_pct(v) for v in (trend.get(k) or [])[:240]] if isinstance(trend.get(k), list) else []
                         for k in ("cpu_pct", "mem_used_pct")}},
        })
    return out


def _label(labels: Dict[str, Any], keys: Tuple[str, ...]) -> Optional[str]:
    for key in keys:
        if isinstance(labels.get(key), str) and labels[key]:
            return labels[key][:128]
    return None


def _app_json(a: Dict[str, Any], open_by_app: Dict[str, int], live: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    res = a.get("resources") if isinstance(a.get("resources"), dict) else {}
    sources = [s for s in a.get("log_sources") or [] if isinstance(s, dict)]
    labels = a.get("labels") if isinstance(a.get("labels"), dict) else {}
    live = live if isinstance(live, dict) else {}
    memory = _num(live.get("memory_bytes"))
    return {
        "id": a.get("id"), "name": a.get("name"), "kind": a.get("kind"), "runtime": a.get("runtime"),
        "role": a.get("role"), "state": a.get("state"), "owner": a.get("owner"), "image": a.get("image"),
        "unit": a.get("unit"), "restart_count": a.get("restart_count"), "exit_code": a.get("exit_code"),
        "started_at": a.get("started_at"), "description": a.get("description"),
        "project": _label(labels, PROJECT_LABELS), "service": _label(labels, SERVICE_LABELS),
        "cpu_pct": _pct(live.get("cpu_pct")), "mem_limit_pct": _pct(live.get("mem_limit_pct")),
        "memory_bytes": memory if memory is not None else res.get("memory_bytes"),
        "memory_limit_bytes": res.get("memory_limit_bytes"),
        "oom_kills": res.get("oom_kills"), "pids": res.get("pids"),
        "log_sources": [{k: s.get(k) for k in ("kind", "ref", "via", "readable", "note")} for s in sources],
        "open_incidents": open_by_app.get(str(a.get("id")), 0),
        "ignored": bool(a.get("ignored")),
    }


def _server_json(s: Server, open_incidents: int, now: Optional[float] = None, full: bool = False) -> Dict[str, Any]:
    now = time.time() if now is None else now
    inv = s.inventory or {}
    host = inv.get("host") if isinstance(inv.get("host"), dict) else {}
    uptime = _num(host.get("uptime_seconds"))
    apps = [a for a in inv.get("apps", []) if isinstance(a, dict)]
    caps = [c for c in inv.get("capabilities", []) if isinstance(c, dict)]
    return {
        "name": s.name, "address": str(s.address), "state": _server_state(s), "error": s.last_error,
        "since": s.unreachable_since or (s.last_attempt_at if s.error_kind else None),
        "last_ok_at": s.last_ok_at, "last_attempt_at": s.last_attempt_at, "added_at": s.added_at,
        "agent_version": s.agent_version, "hostname": s.hostname or host.get("hostname"),
        "os": host.get("os"), "kernel": host.get("kernel"), "cpus": host.get("cpus"),
        "memory_bytes": host.get("memory_bytes"), "arch": host.get("arch"),
        "booted_at": (s.inventory_at - uptime) if uptime is not None and s.inventory_at else None,
        "usage": _usage(s, now, full),
        "watcher": (s.watcher or {}).get("state"), "missed_signals": s.missed_signals,
        "apps": sum(1 for a in apps if a.get("role") == "app" and not a.get("ignored")),
        "open_incidents": open_incidents, "fingerprint": s.fingerprint,
        "missing": sum(1 for c in caps if not c.get("available")),
    }


def list_servers(store: Store) -> Dict[str, Any]:
    open_by_server: Dict[str, int] = collections.Counter(r["server"] for r in incidents.listing(store, limit=100000))
    return {"servers": [_server_json(s, open_by_server.get(s.name, 0)) for s in store.servers()],
            "add_hint": os.environ.get("HOLMES_FLEET_CMD", "holmes-fleet") + " add web-01 holmes@10.0.0.5",
            "puller": puller_status(store), "agent_latest": AGENT_VERSION}


def list_apps(store: Store) -> Dict[str, Any]:
    """Every app on every server, just enough to find one and go to it (the UI's search)."""
    out = []
    for s in store.servers():
        for a in (s.inventory or {}).get("apps", []):
            if isinstance(a, dict) and a.get("id"):
                out.append({"server": s.name, "id": str(a["id"]), "name": str(a.get("name") or a["id"]),
                            "state": str(a.get("state") or "unknown"), "role": a.get("role"),
                            "project": _opt_str(a.get("project")), "image": _opt_str(a.get("image"))})
    return {"apps": out}


def server_detail(store: Store, name: str) -> Dict[str, Any]:
    try:
        s = store.server(name)
    except StoreError:
        raise HttpError(404, f"there is no server named {name!r}") from None
    active = incidents.listing(store, server=name, limit=100000)
    open_by_app: Dict[str, int] = collections.Counter()
    for inc in active:
        for kind, ident, _ in _loads(inc["subjects"], []):
            if kind == "app":
                open_by_app[ident] += 1
    out = _server_json(s, len(active), full=True)
    inv = s.inventory or {}
    usage = (s.watcher or {}).get("usage")
    live = usage.get("apps") if isinstance(usage, dict) and isinstance(usage.get("apps"), dict) else {}
    out["host"] = inv.get("host") if isinstance(inv.get("host"), dict) else {}
    out["capabilities"] = [{k: c.get(k) for k in ("name", "available", "detail", "hint")}
                           for c in inv.get("capabilities", []) if isinstance(c, dict)]
    out["inventory_at"] = s.inventory_at
    out["app_list"] = [_app_json(a, open_by_app, live.get(str(a.get("id"))))
                       for a in inv.get("apps", []) if isinstance(a, dict)]
    recent = store.query("SELECT * FROM incidents WHERE server=? ORDER BY opened_at DESC LIMIT 20", (name,))
    ids = [r["id"] for r in recent]
    summaries, messages = _summaries(store, ids), _messages(store, ids)
    out["incidents"] = [incident_json(r, summaries.get(r["id"]), messages.get(r["id"])) for r in recent]
    out["settings"] = ({**s.config, "at": s.config_at} if s.config else None)
    out["changes"] = changes.listing(store, name)
    out["mutes"] = [mute_json(m) for m in incidents.mutes(store, server=name)]
    out["puller"] = puller_status(store)
    out["agent_latest"] = AGENT_VERSION
    return out


def overview(store: Store, user: str) -> Dict[str, Any]:
    servers = store.servers()
    active = incidents.listing(store, limit=100000)
    by_severity = collections.Counter(r["severity"] for r in active)
    cmd = os.environ.get("HOLMES_FLEET_CMD", "holmes-fleet")
    puller = {**puller_status(store), "start_hint": os.environ.get("HOLMES_FLEET_START") or f"{cmd} run"}
    return {"user": user, "version": __version__, "cmd": cmd, "puller": puller, "ai": ai_status(store),
            "servers": {"total": len(servers), "problems": sum(1 for s in servers if s.error_kind)},
            "incidents": {"open": len(active), **{k: by_severity.get(k, 0) for k in ("critical", "high", "medium",
                                                                                     "low")}}}


# ------------------------------------------------------------- the server


class FleetUI(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: Tuple[str, int], store: Store, ui_dir: Optional[str],
                 hosts: Tuple[str, ...] = (), clock: Callable[[], float] = time.time) -> None:
        super().__init__(address, Handler)
        self.store = store
        self.ui_dir = os.path.realpath(ui_dir) if ui_dir else None
        self.hosts = tuple(h.lower() for h in LOOPBACK + hosts)
        self.guard = LoginGuard(clock)
        self.clock = clock


ROUTES: List[Tuple[str, "re.Pattern[str]", str]] = [
    ("GET", re.compile(r"^/api/me$"), "me"),
    ("POST", re.compile(r"^/api/login$"), "login"),
    ("POST", re.compile(r"^/api/logout$"), "logout"),
    ("GET", re.compile(r"^/api/overview$"), "overview"),
    ("GET", re.compile(r"^/api/incidents$"), "incidents"),
    ("GET", re.compile(r"^/api/incidents/(\d+)$"), "incident"),
    ("POST", re.compile(r"^/api/incidents/(\d+)/(acknowledge|resolve|investigate|delete|noise|unmute)$"), "action"),
    ("POST", re.compile(r"^/api/incidents/(\d+)/chat$"), "ask"),
    ("POST", re.compile(r"^/api/incidents/(\d+)/fix$"), "fix"),
    ("POST", re.compile(r"^/api/incidents/(\d+)/plan$"), "plan"),
    ("POST", re.compile(r"^/api/plans/(\d+)/(approve|cancel)$"), "plan_decision"),
    ("GET", re.compile(r"^/api/incidents/(\d+)/evidence/([^/]+)/([^/]+)$"), "evidence"),
    ("GET", re.compile(r"^/api/servers$"), "servers"),
    ("GET", re.compile(r"^/api/apps$"), "apps"),
    ("POST", re.compile(r"^/api/servers/add$"), "add_server"),
    ("GET", re.compile(r"^/api/servers/([^/]+)$"), "server"),
    ("POST", re.compile(r"^/api/servers/([^/]+)/settings$"), "settings"),
    ("POST", re.compile(r"^/api/servers/([^/]+)/unmute$"), "unmute_one"),
    ("POST", re.compile(r"^/api/servers/([^/]+)/remove$"), "remove_server"),
    ("GET", re.compile(r"^/api/changes/(\d+)$"), "change"),
    ("POST", re.compile(r"^/api/servers/([^/]+)/look$"), "look"),
    ("GET", re.compile(r"^/api/looks/(\d+)$"), "look_result"),
    ("GET", re.compile(r"^/api/conversations$"), "conversations"),
    ("POST", re.compile(r"^/api/conversations$"), "start_conversation"),
    ("GET", re.compile(r"^/api/conversations/(\d+)$"), "conversation"),
    ("POST", re.compile(r"^/api/conversations/(\d+)/(ask|incident|delete)$"), "conversation_action"),
]


class Handler(BaseHTTPRequestHandler):
    server: FleetUI
    server_version = "holmes-fleet"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 60  # a client that stops sending mid-request doesn't hold a thread forever
    _raw = b""

    # plumbing ------------------------------------------------------------

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - the base class's name
        pass  # the page polls: one line per change is logged in _route instead

    def _send(self, status: int, body: bytes, content_type: str, headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: Any, headers: Optional[Dict[str, str]] = None) -> None:
        body = json.dumps(payload, default=str).encode()
        self._send(status, body, "application/json", {"Cache-Control": "no-store", **(headers or {})})

    def _error(self, status: int, message: str) -> None:
        self._json(status, {"error": message})

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        if host.startswith("["):
            name = host[1:].split("]", 1)[0]
        else:
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        return name in self.server.hosts

    def _token(self) -> Optional[str]:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        try:
            jar = http.cookies.SimpleCookie(raw)
        except http.cookies.CookieError:
            return None
        return jar[COOKIE].value if COOKIE in jar else None

    def _read_body(self) -> None:
        """Read the whole body first, whatever the route: on a kept-alive connection, unread bytes
        would be taken for the start of the next request."""
        self._raw = b""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self.close_connection = True
            raise HttpError(400, "bad Content-Length") from None
        if length < 0 or length > MAX_BODY:
            self.close_connection = True  # not worth reading: drop the connection after the answer
            raise HttpError(413, "request too large")
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            raise HttpError(411, "send a Content-Length")
        self._raw = self.rfile.read(length) if length else b""

    def _body(self) -> Dict[str, Any]:
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            raise HttpError(415, "send JSON")
        data = _loads(self._raw.decode("utf-8", errors="replace"), None) if self._raw else {}
        if not isinstance(data, dict):
            raise HttpError(400, "send a JSON object")
        return data

    def _same_origin(self) -> bool:
        if self.headers.get("X-Requested-With") != "holmes-fleet":
            return False
        origin = self.headers.get("Origin")
        if origin is None:
            return True  # browsers send Origin on POST; non-browser clients have no cookies to abuse
        return urlsplit(origin).netloc.lower() == (self.headers.get("Host") or "").lower()

    # requests ------------------------------------------------------------

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        path = urlsplit(self.path).path
        try:
            if method == "POST":
                self._read_body()
            if path == "/healthz":  # the container's health check: no login, no data
                self._send(200, b"ok", "text/plain")
                return
            if not self._host_ok():
                raise HttpError(421, "open the UI at http://127.0.0.1:<port> (other host names: FLEET_UI_HOSTS)")
            if path.startswith("/api/"):
                self._route(method, path)
            elif method == "GET":
                self._static(path)
            else:
                raise HttpError(405, "method not allowed")
        except HttpError as e:
            self._error(e.status, e.message)
        except (StoreError, ChangeError) as e:
            self._error(400, str(e))
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            log.exception("%s %s", method, path)
            self._error(500, "something went wrong on the control plane; see: ./fleet logs ui")

    def _route(self, method: str, path: str) -> None:
        found = [(verb, pattern.match(path), name) for verb, pattern, name in ROUTES if pattern.match(path)]
        if not found:
            raise HttpError(404, "no such API")
        mine = [(m, n) for verb, m, n in found if verb == method]  # a server may be named "add"
        if not mine:
            raise HttpError(405, "method not allowed")
        match, name = mine[0]
        if method == "POST" and not self._same_origin():
            raise HttpError(403, "refused: the request did not come from the UI's own page")
        store = self.server.store
        if name == "login":
            self._login()
            return
        token = self._token()
        user = users.session_user(store, token, self.server.clock())
        if name == "logout":
            users.end_session(store, token)
            self._json(200, {"ok": True}, {"Set-Cookie": f"{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"})
            return
        if user is None:
            raise HttpError(401, "log in first")
        args = tuple(unquote(a) for a in match.groups())  # the page encodes names (encodeURIComponent)
        query = {k: v[-1] for k, v in parse_qs(urlsplit(self.path).query).items()}
        if name == "me":
            self._json(200, {"user": user, "approver": users.is_approver(store, user)})
        elif name == "overview":
            self._json(200, overview(store, user))
        elif name == "incidents":
            self._json(200, list_incidents(store, query))
        elif name == "incident":
            detail = incident_detail(store, int(args[0]))
            detail["can_approve"] = users.is_approver(store, user)
            self._json(200, detail)
        elif name == "evidence":
            self._json(200, evidence(store, int(args[0]), args[1], args[2]))
        elif name == "servers":
            self._json(200, list_servers(store))
        elif name == "apps":
            self._json(200, list_apps(store))
        elif name == "server":
            self._json(200, server_detail(store, args[0]))
        elif name == "action":
            self._action(user, int(args[0]), args[1])
        elif name == "ask":
            self._ask(user, int(args[0]))
        elif name == "fix":
            self._fix(user, int(args[0]), self._body())
            self._json(200, {"result": "recorded"})
        elif name == "plan":
            if incidents.get(store, int(args[0])) is None:
                raise HttpError(404, f"there is no incident #{args[0]} (it may have been deleted)")
            body = self._body()
            report_id = body.get("report") if isinstance(body.get("report"), int) else None
            try:
                plan_id = plans.request(store, int(args[0]), str(body.get("option") or ""), user, report_id=report_id)
            except plans.PlanError as e:
                raise HttpError(409 if "already" in str(e) or "newer" in str(e) else 400, str(e)) from None
            log.info("%s asked the AI to carry out a fix for #%s (plan #%d)", user, args[0], plan_id)
            self._json(200, {"plan": plan_id})
        elif name == "plan_decision":
            self._plan_decision(user, int(args[0]), args[1])
        elif name == "conversations":
            rows = conversations.listing(store, server=query.get("server") or None, app=query.get("app") or None)
            self._json(200, {"conversations": [conversations.summary_json(r) for r in rows]})
        elif name == "start_conversation":
            body = self._body()
            try:
                conversation_id = conversations.start(store, user, str(body.get("text") or ""),
                                                      server=_opt_str(body.get("server")), app=_opt_str(body.get("app")))
            except conversations.ConversationError as e:
                raise HttpError(400, str(e)) from None
            log.info("%s started conversation #%d", user, conversation_id)
            self._json(200, {"conversation": conversation_id})
        elif name == "conversation":
            self._json(200, conversation_detail(store, int(args[0])))
        elif name == "conversation_action":
            self._conversation_action(user, int(args[0]), args[1])
        elif name == "change":
            change = changes.get(store, int(args[0]))
            if change is None:
                raise HttpError(404, "no such change")
            self._json(200, change)
        elif name == "look":
            body = self._body()
            try:
                store.server(args[0])
            except StoreError:
                raise HttpError(404, f"there is no server named {args[0]!r}") from None
            try:
                look_id = looks.request(store, args[0], str(body.get("tool") or ""), body.get("args"), user,
                                        cmd=os.environ.get("HOLMES_FLEET_CMD", "holmes-fleet"))
            except looks.LookError as e:
                raise HttpError(400, str(e)) from None
            self._json(200, {"look": look_id})
        elif name == "look_result":
            # waits until it is done (at most 20 s), so the page needn't ask again and again
            look = looks.wait(store, int(args[0]), timeout=20.0 if query.get("wait") else 0.0)
            if look is None:
                raise HttpError(404, "no such look (they are kept a day)")
            self._json(200, look)
        else:
            self._server_change(user, name, args)

    def _login(self) -> None:
        body = self._body()
        name = str(body.get("user") or "").strip().lower()[:64]
        password = str(body.get("password") or "")[:users.MAX_PASSWORD]
        address = self.client_address[0]
        guard = self.server.guard
        wait = guard.wait_for(name, address)
        if wait:
            raise HttpError(429, f"too many failed logins; try again in {max(1, wait // 60)} min")
        store = self.server.store
        if not users.count(store):
            raise HttpError(403, "no users yet; on the control plane run:  "
                            + os.environ.get("HOLMES_FLEET_CMD", "holmes-fleet") + " user add NAME")
        if not users.check_login(store, name, password):
            guard.failed(name, address)
            log.warning("failed login for %r from %s", name, address)
            raise HttpError(401, "wrong user name or password")
        guard.succeeded(name)
        token = users.new_session(store, name, self.server.clock())
        log.info("%s logged in from %s", name, address)
        self._json(200, {"user": name}, {
            "Set-Cookie": f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={users.LIFETIME}"})

    def _action(self, user: str, incident_id: int, action: str) -> None:
        store = self.server.store
        if incidents.get(store, incident_id) is None:
            raise HttpError(404, f"there is no incident #{incident_id} (it may have been deleted)")
        if action == "acknowledge":
            result = incidents.acknowledge(store, incident_id, by=user)
        elif action == "resolve":
            fix = self._body().get("fix")
            if isinstance(fix, dict):  # what fixed it, said while resolving: watched like any fix
                self._fix(user, incident_id, fix)
            result = incidents.resolve(store, incident_id, by=user)
        elif action == "investigate":
            result = investigations.request(store, incident_id, by=user)
        elif action == "noise":
            result = incidents.mark_noise(store, incident_id, by=user)
            if result == "connectivity":
                raise HttpError(400, "a server that can't be reached, or isn't being watched, is never noise: "
                                     "fix the connection or start the watcher again, or remove the server")
            if result == "nothing":
                raise HttpError(400, "this incident was opened by hand and has no alerts to mute: resolve it instead")
        elif action == "unmute":
            result = incidents.unmute(store, incident_id, by=user)
        else:
            result = "deleted" if incidents.delete(store, [incident_id]) else "missing"
        log.info("%s: %s #%d -> %s", user, action, incident_id, result)
        self._json(200, {"result": result})

    def _server_change(self, user: str, name: str, args: Tuple[str, ...]) -> None:
        """Adding a server and changing its rules are carried out by the puller; removing is done here."""
        store = self.server.store
        body = self._body()
        if name == "add_server":
            step = body.get("step")
            if step == "scan":
                change_id = changes.request_scan(store, str(body.get("name") or ""), str(body.get("address") or ""),
                                                 user)
            elif step == "add":
                change_id = changes.request_add(store, str(body.get("name") or ""), str(body.get("address") or ""),
                                                str(body.get("fingerprint") or ""), user)
            else:
                raise HttpError(400, "step is scan or add")
            log.info("%s: %s %s", user, step, body.get("name"))
            self._json(200, {"change": change_id})
            return
        server = args[0]
        try:
            store.server(server)
        except StoreError:
            raise HttpError(404, f"there is no server named {server!r}") from None
        if name == "settings":
            change_id = changes.request_config(store, server, body.get("patch"), user)
            log.info("%s: change #%d for %s", user, change_id, server)
            self._json(200, {"change": change_id})
        elif name == "unmute_one":
            found = incidents.unmute_one(store, server, str(body.get("fingerprint") or ""), user)
            self._json(200, {"result": "unmuted" if found else "not muted"})
        elif name == "remove_server":
            store.remove_server(server, delete_data=False)
            log.info("%s removed the server %s (its incidents and evidence are kept)", user, server)
            self._json(200, {"result": "removed"})

    def _plan_decision(self, user: str, plan_id: int, decision: str) -> None:
        store = self.server.store
        if decision == "cancel":
            result = plans.cancel(store, plan_id, user)
            if result == "missing":
                raise HttpError(404, "no such plan")
            self._json(200, {"result": result})
            return
        try:
            steps = plans.approve(store, plan_id, user)
        except plans.PlanError as e:
            raise HttpError(403 if "only approvers" in str(e) else 409, str(e)) from None
        log.warning("%s approved plan #%d: %s", user, plan_id, "; ".join(s["summary"] for s in steps))
        self._json(200, {"result": "approved"})

    def _fix(self, user: str, incident_id: int, body: Dict[str, Any]) -> None:
        """An engineer says what they did: one of the AI report's options, or something else."""
        store = self.server.store
        option = body.get("option")
        title = str(body.get("title") or "")
        investigation_id = None
        if option is not None:
            report = investigations.latest_report(store, incident_id)
            if report is not None and isinstance(body.get("report"), int) and body["report"] != report["id"]:
                raise HttpError(409, "a newer AI report came in since the page was loaded: reload and look at "
                                     "its options")
            parts = investigations.split_report(report["report"] or "") if report is not None else None
            chosen = next((o for o in (parts or {}).get("options", []) if o["id"] == option), None)
            if chosen is None:
                raise HttpError(400, f"the AI report of #{incident_id} has no option {str(option)[:4]}; reload the page")
            title, investigation_id = chosen["title"], report["id"]
        try:
            fixes.record(store, incident_id, user, title, option=option if option is not None else None,
                         investigation_id=investigation_id, note=str(body.get("note") or ""))
        except fixes.FixError as e:
            raise HttpError(404 if "no incident" in str(e) else 400, str(e)) from None
        log.info("%s: fix for #%d (%s)", user, incident_id, option or "something else")

    def _ask(self, user: str, incident_id: int) -> None:
        text = str(self._body().get("text") or "")
        result = chat.ask(self.server.store, incident_id, text, user)
        if result == "missing":
            raise HttpError(404, f"there is no incident #{incident_id} (it may have been deleted)")
        if result != "asked":
            raise HttpError(409 if result == "busy" else 400, {
                "busy": "wait for the answer to the last question first",
                "empty": "type a question", "too long": f"keep it under {chat.MAX_QUESTION} characters"}[result])
        log.info("%s asked about #%d", user, incident_id)
        self._json(200, {"result": result})

    def _conversation_action(self, user: str, conversation_id: int, action: str) -> None:
        store = self.server.store
        if conversations.get(store, conversation_id) is None:
            raise HttpError(404, f"there is no conversation #{conversation_id} (it may have been deleted)")
        body = self._body()
        if action == "ask":
            result = conversations.ask(store, conversation_id, str(body.get("text") or ""), user)
            if result != "asked":
                raise HttpError(409 if result == "busy" else 404 if result == "missing" else 400, {
                    "busy": "wait for the answer to the last question first", "missing": "the conversation was deleted",
                    "empty": "type a question", "too long": f"keep it under {chat.MAX_QUESTION} characters"}[result])
            self._json(200, {"result": result})
        elif action == "incident":
            try:
                incident_id = conversations.open_incident(
                    store, conversation_id, user, str(body.get("title") or ""),
                    severity=str(body.get("severity") or "medium"), server=_opt_str(body.get("server")))
            except conversations.ConversationError as e:
                raise HttpError(409 if "already open" in str(e) else 400, str(e)) from None
            log.info("%s opened incident #%d from conversation #%d", user, incident_id, conversation_id)
            self._json(200, {"incident": incident_id})
        else:
            conversations.delete(store, [conversation_id])
            log.info("%s deleted conversation #%d", user, conversation_id)
            self._json(200, {"result": "deleted"})

    # the page ------------------------------------------------------------

    def _static(self, path: str) -> None:
        root = self.server.ui_dir
        if root is None or not os.path.isfile(os.path.join(root, "index.html")):
            self._send(503, b"The UI is not built. In local-sre/fleet-ui: npm ci && npm run build "
                            b"(the container image has it built).", "text/plain; charset=utf-8")
            return
        rel = path.lstrip("/") or "index.html"
        target = os.path.realpath(os.path.join(root, rel))
        if not target.startswith(root + os.sep) or not os.path.isfile(target):
            if rel.startswith("assets/") or "." in os.path.basename(rel):
                raise HttpError(404, "not found")
            target = os.path.join(root, "index.html")  # the page handles its own routes
        content_type = mimetypes.guess_type(target)[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in ("application/javascript", "image/svg+xml"):
            content_type += "; charset=utf-8"
        headers = {"Cache-Control": "public, max-age=31536000, immutable" if rel.startswith("assets/")
                   else "no-cache", "Vary": "Accept-Encoding"}
        source = target
        if "gzip" in (self.headers.get("Accept-Encoding") or "") and os.path.isfile(target + ".gz"):
            source = target + ".gz"
            headers["Content-Encoding"] = "gzip"
        with open(source, "rb") as f:
            self._send(200, f.read(), content_type, headers)


# ------------------------------------------------------------------- main


def default_ui_dir() -> str:
    env = os.environ.get("HOLMES_FLEET_UI_DIR")
    if env:
        return env
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "local-sre", "fleet-ui", "dist")


def parse_listen(text: str) -> Tuple[str, int]:
    host, _, port = text.rpartition(":")
    try:
        number = int(port)
    except ValueError:
        raise ValueError(f"--listen is HOST:PORT, e.g. 127.0.0.1:8090 (got {text!r})") from None
    return (host.strip("[]") or "127.0.0.1"), number


def write_status(store: Store, url: str) -> None:
    path = os.path.join(store.home, STATUS_FILE)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"ts": time.time(), "url": url}, f)
    os.replace(path + ".tmp", path)


def read_status(store: Store, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """What the running UI said about itself in the last 90 s; None if it isn't running."""
    try:
        with open(os.path.join(store.home, STATUS_FILE)) as f:
            status = json.load(f)
        if (now or time.time()) - float(status["ts"]) > 90:
            return None
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return status if isinstance(status, dict) else None


def serve(store: Store, listen: str, ui_dir: Optional[str] = None, stop: Optional[threading.Event] = None) -> int:
    host, port = parse_listen(listen)
    hosts = tuple(h.strip() for h in os.environ.get("FLEET_UI_HOSTS", "").split(",") if h.strip())
    httpd = FleetUI((host, port), store, ui_dir or default_ui_dir(), hosts)
    url = os.environ.get("HOLMES_FLEET_UI_URL") or f"http://{'127.0.0.1' if host in ('', '0.0.0.0') else host}:{port}"
    stop = stop or threading.Event()

    def heartbeat() -> None:
        while not stop.is_set():
            try:
                write_status(store, url)
            except OSError:
                log.exception("writing %s", STATUS_FILE)
            stop.wait(30)

    threading.Thread(target=heartbeat, daemon=True).start()
    threading.Thread(target=lambda: (stop.wait(), httpd.shutdown()), daemon=True).start()
    if host not in LOOPBACK and host not in ("", "0.0.0.0", "::"):
        log.warning("listening on %s: anyone who can reach it gets the login page", host)
    log.info("UI at %s (listening on %s:%d); %d user(s)", url, host, port, users.count(store))
    if not users.count(store):
        log.warning("no users yet: %s user add NAME", os.environ.get("HOLMES_FLEET_CMD", "holmes-fleet"))
    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        httpd.server_close()
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="holmes-fleet ui")
    parser.add_argument("--listen", default="127.0.0.1:8090")
    parser.add_argument("--home")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    store = Store(args.home)
    try:
        return serve(store, args.listen)
    finally:
        store.close()


if __name__ == "__main__":
    sys.exit(main())
