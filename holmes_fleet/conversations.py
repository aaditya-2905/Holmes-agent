"""Ask the AI about anything: a conversation about a server, one of its apps, or the whole fleet.

Standard library only. An engineer doesn't need an incident to ask "why is api slow since this morning?" or
"what does nginx proxy to?": a conversation is a scope (fleet, server or app) plus chat messages (chat.py), which
the investigator answers with the same read-only tools it uses for incidents. Conversations are kept until someone
deletes them, like incidents.

When the AI finds a real problem, the engineer opens an incident from the conversation: a normal incident (category
"manual") that is investigated at once, gets the report with two ways to fix it and the approval flow, and is
resolved by people only (nothing in it fires, so it must not close on its own).
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from holmes_fleet import chat, investigations
from holmes_fleet.incidents import ACTIVE, MANUAL, SEVERITY_ORDER
from holmes_fleet.store import Store, StoreError

MAX_TITLE = 120
MAX_INCIDENT_TITLE = 200
TRANSCRIPT = 12          # messages of the conversation an incident opened from it carries
TRANSCRIPT_CHARS = 1500  # per message


class ConversationError(ValueError):
    pass


def _title(text: str) -> str:
    line = next((ln.strip() for ln in text.strip().splitlines() if ln.strip()), "")
    return line if len(line) <= MAX_TITLE else line[:MAX_TITLE - 1].rstrip() + "…"


def scope(store: Store, server: Optional[str], app: Optional[str]) -> Tuple[Optional[str], Optional[str],
                                                                         Optional[str]]:
    """(server, app id, app name) checked against the store: the server must exist, the app be in its inventory."""
    server = (server or "").strip() or None
    app = (app or "").strip() or None
    if server is None:
        if app is not None:
            raise ConversationError("an app is always on a server: say which")
        return None, None, None
    try:
        s = store.server(server)
    except StoreError:
        raise ConversationError(f"there is no server named {server!r}") from None
    if app is None:
        return s.name, None, None
    found = next((a for a in (s.inventory or {}).get("apps", []) if isinstance(a, dict) and a.get("id") == app), None)
    if found is None:
        raise ConversationError(f"{s.name} has no app {app!r} (as of its last pull)")
    return s.name, app, str(found.get("name") or app)


def start(store: Store, by: str, text: str, server: Optional[str] = None, app: Optional[str] = None,
          now: Optional[float] = None) -> int:
    """A new conversation with its first question. Returns its id."""
    now = now or time.time()
    problem = chat.check_text(text)
    if problem:
        raise ConversationError("type a question" if problem == "empty"
                                else f"keep it under {chat.MAX_QUESTION} characters")
    server, app, app_name = scope(store, server, app)
    with store.tx() as db:
        cur = db.execute("INSERT INTO conversations (title, server, app, app_name, created_by, created_at, last_at) "
                         "VALUES (?,?,?,?,?,?,?)", (_title(text), server, app, app_name, by, now, now))
        conversation_id = int(cur.lastrowid)
        chat.add_question(db, "conversation_id", conversation_id, text, by, now)
    return conversation_id


def ask(store: Store, conversation_id: int, text: str, by: str, now: Optional[float] = None) -> str:
    """Returns asked | empty | too long | busy (one question at a time) | missing."""
    now = now or time.time()
    problem = chat.check_text(text)
    if problem:
        return problem
    with store.tx() as db:
        if db.execute("SELECT 1 FROM conversations WHERE id=?", (conversation_id,)).fetchone() is None:
            return "missing"
        result = chat.add_question(db, "conversation_id", conversation_id, text, by, now)
        if result == "asked":
            db.execute("UPDATE conversations SET last_at=MAX(last_at, ?) WHERE id=?", (now, conversation_id))
    return result


def get(store: Store, conversation_id: int) -> Optional[Any]:
    rows = store.query("SELECT * FROM conversations WHERE id=?", (conversation_id,))
    return rows[0] if rows else None


def listing(store: Store, server: Optional[str] = None, app: Optional[str] = None, limit: int = 200) -> List[Any]:
    """Newest first, with how many questions each has and whether one is waiting for the AI."""
    where: List[str] = []
    params: List[Any] = []
    if server:
        where.append("c.server=?")
        params.append(server)
    if app:
        where.append("c.app=?")
        params.append(app)
    sql = ("SELECT c.*, (SELECT COUNT(*) FROM chat m WHERE m.conversation_id=c.id AND m.role='engineer') AS questions, "
           "EXISTS (SELECT 1 FROM chat m WHERE m.conversation_id=c.id AND m.status IN ('waiting','answering')) "
           "AS pending FROM conversations c" + (" WHERE " + " AND ".join(where) if where else "")
           + " ORDER BY c.last_at DESC, c.id DESC LIMIT ?")
    return store.query(sql, tuple(params) + (limit,))


def delete(store: Store, conversation_ids: Sequence[int]) -> int:
    """Delete conversations with their messages; an incident opened from one is kept. Returns how many."""
    removed = 0
    with store.tx() as db:
        for conversation_id in conversation_ids:
            if db.execute("DELETE FROM conversations WHERE id=?", (conversation_id,)).rowcount:
                db.execute("DELETE FROM chat WHERE conversation_id=?", (conversation_id,))
                removed += 1
    return removed


def describe(row: Any) -> str:
    """What it is about, in words: the whole fleet, server web-01, app api on web-01."""
    if row["server"] is None:
        return "the whole fleet"
    if row["app"] is None:
        return f"server {row['server']}"
    return f"app {row['app_name'] or row['app']} (id {row['app']}) on {row['server']}"


def transcript(store: Store, conversation_id: int) -> List[str]:
    """The last messages, for an incident opened from the conversation: what the engineer and the AI found."""
    rows = store.query("SELECT * FROM chat WHERE conversation_id=? AND status IN ('answered','done') "
                       "ORDER BY id DESC LIMIT ?", (conversation_id, TRANSCRIPT))
    out = []
    for m in reversed(rows):
        text = m["text"] if len(m["text"]) <= TRANSCRIPT_CHARS else m["text"][:TRANSCRIPT_CHARS] + " […]"
        out.append(f"**{'AI' if m['role'] == 'ai' else m['author']}:** {text}")
    return out


def open_incident(store: Store, conversation_id: int, by: str, title: str, severity: str = "medium",
                  server: Optional[str] = None, now: Optional[float] = None) -> int:
    """Open an incident from a conversation and have the AI investigate it. Returns the incident's id.

    The incident is on the conversation's server (or ``server`` for a conversation about the whole fleet), about its
    app or the host. It takes no alerts: those open incidents of their own (see ``same_scope``), and only people
    resolve it.
    """
    now = now or time.time()
    title = " ".join(title.split())
    if not title:
        raise ConversationError("give the incident a title")
    if len(title) > MAX_INCIDENT_TITLE:
        raise ConversationError(f"keep the title under {MAX_INCIDENT_TITLE} characters")
    if severity not in SEVERITY_ORDER:
        raise ConversationError(f"severity is one of: {', '.join(SEVERITY_ORDER)}")
    conv = get(store, conversation_id)
    if conv is None:
        raise ConversationError("missing")
    target = conv["server"] or (server or "").strip()
    if not target:
        raise ConversationError("this conversation is about the whole fleet: say which server the incident is on")
    target = scope(store, target, None)[0] or target  # a server removed since can't have an incident
    subject = ["app", conv["app"], conv["app_name"] or conv["app"]] if conv["app"] else ["host", "host", target]
    with store.tx() as db:
        current = db.execute("SELECT incident_id FROM conversations WHERE id=?", (conversation_id,)).fetchone()
        if current is None:
            raise ConversationError("missing")
        if current["incident_id"] is not None and db.execute(
                f"SELECT 1 FROM incidents WHERE id=? AND status IN ({','.join('?' * len(ACTIVE))})",
                (current["incident_id"],) + ACTIVE).fetchone():
            raise ConversationError(f"incident #{current['incident_id']} is already open for this conversation")
        cur = db.execute(
            "INSERT INTO incidents (server, title, severity, category, status, opened_at, last_signal_at, "
            "last_activity_at, subjects, categories, firing, investigation) "
            "VALUES (?,?,?,?, 'open', ?,?,?, ?, ?, '[]', 'none')",
            (target, f"{target}: {title}", severity, MANUAL, now, now, now, json.dumps([subject]), json.dumps([MANUAL])))
        incident_id = int(cur.lastrowid)
        db.execute("INSERT INTO incident_events VALUES (?,?,?,?)", (
            incident_id, now, "opened", f"opened by {by} from the conversation \"{conv['title']}\""))
        db.execute("UPDATE conversations SET incident_id=? WHERE id=?", (incident_id, conversation_id))
    investigations.request(store, incident_id, now=now, by=by)
    return incident_id


def same_scope(store: Store, conv: Any, limit: int = 5) -> List[Any]:
    """Incidents still open about what the conversation is about, newest first, so nobody opens a second one.

    About an app: the ones that involve it. About a server: all of that server's. About the whole fleet: none (the
    server isn't chosen yet). The incident opened from this conversation is left out.
    """
    if conv["server"] is None:
        return []
    rows = store.query(f"SELECT * FROM incidents WHERE server=? AND status IN ({','.join('?' * len(ACTIVE))}) "
                       "ORDER BY last_activity_at DESC", (conv["server"],) + ACTIVE)
    out = []
    for row in rows:
        if row["id"] == conv["incident_id"]:
            continue
        if conv["app"] and not any(s[:2] == ["app", conv["app"]] for s in json.loads(row["subjects"] or "[]")):
            continue
        out.append(row)
    return out[:limit]


def of_incident(store: Store, incident_id: int) -> Optional[Any]:
    """The conversation an incident was opened from, if any."""
    rows = store.query("SELECT * FROM conversations WHERE incident_id=? ORDER BY id DESC LIMIT 1", (incident_id,))
    return rows[0] if rows else None


def summary_json(row: Any) -> Dict[str, Any]:
    out = {k: row[k] for k in ("id", "title", "server", "app", "app_name", "created_by", "created_at", "last_at",
                               "incident_id")}
    keys = row.keys()
    if "questions" in keys:
        out["questions"] = row["questions"]
        out["pending"] = bool(row["pending"])
    return out
