"""Chat with the AI: about an incident, or in a conversation about a server or an app (conversations.py).

Standard library only. A question is a row in the store, like an investigation:
the UI (holmes_fleet/web.py) writes it, the investigator (the only process with
the LLM key) answers it, and the UI shows the answer when it is there. One
question at a time per incident or conversation; engineers' questions have no
limits, but what they cost counts toward the daily budget of the automatic
investigations.

A message belongs to an incident (incident_id) or to a conversation
(conversation_id): exactly one of the two is set.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional, Tuple

from holmes_fleet.store import Store, record_spend

MAX_QUESTION = 4000
HISTORY = 20  # earlier messages the AI sees


def check_text(text: str) -> Optional[str]:
    """None if it can be asked, else why not: empty | too long."""
    text = text.strip()
    if not text:
        return "empty"
    if len(text) > MAX_QUESTION:
        return "too long"
    return None


def _column(row: Any) -> Tuple[str, int]:
    """Which thread a message belongs to: ("incident_id", id) or ("conversation_id", id)."""
    if row["conversation_id"] is not None:
        return "conversation_id", row["conversation_id"]
    return "incident_id", row["incident_id"]


def add_question(db, column: str, thread_id: int, text: str, author: str, now: float) -> str:
    """In an open transaction: asked | busy (one question at a time). The text must have passed check_text."""
    if db.execute(f"SELECT 1 FROM chat WHERE {column}=? AND status IN ('waiting','answering')",
                  (thread_id,)).fetchone():
        return "busy"
    db.execute(f"INSERT INTO chat ({column}, role, author, text, ts, status) VALUES (?, 'engineer', ?, ?, ?, "
               "'waiting')", (thread_id, author, text.strip(), now))
    return "asked"


def ask(store: Store, incident_id: int, text: str, author: str, now: Optional[float] = None) -> str:
    """About an incident. Returns asked | empty | too long | busy (one question at a time) | missing."""
    now = now or time.time()
    problem = check_text(text)
    if problem:
        return problem
    with store.tx() as db:
        if db.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone() is None:
            return "missing"
        return add_question(db, "incident_id", incident_id, text, author, now)


def conversation(store: Store, incident_id: int) -> List[Any]:
    """The chat about an incident, oldest first."""
    return store.query("SELECT * FROM chat WHERE incident_id=? ORDER BY id", (incident_id,))


def messages_of(store: Store, conversation_id: int) -> List[Any]:
    """The messages of a conversation, oldest first."""
    return store.query("SELECT * FROM chat WHERE conversation_id=? ORDER BY id", (conversation_id,))


def next_question(store: Store) -> Optional[Any]:
    """The oldest waiting question, marked answering; None if there is none."""
    with store.tx() as db:
        row = db.execute("SELECT * FROM chat WHERE status='waiting' ORDER BY id LIMIT 1").fetchone()
        if row is None:
            return None
        db.execute("UPDATE chat SET status='answering' WHERE id=?", (row["id"],))
    return row


def history(store: Store, question: Any) -> List[Tuple[str, str]]:
    """(role, text) of the earlier exchanges in the same thread, oldest first: what the AI is reminded of."""
    column, thread_id = _column(question)
    rows = store.query(f"SELECT role, text FROM chat WHERE {column}=? AND id < ? AND status IN ('answered','done') "
                       "ORDER BY id DESC LIMIT ?", (thread_id, question["id"], HISTORY))
    return [(r["role"], r["text"]) for r in reversed(rows)]


def set_progress(store: Store, question_id: int, text: str) -> None:
    with store.tx() as db:
        db.execute("UPDATE chat SET progress=? WHERE id=? AND status='answering'", (text[:300], question_id))


def answer(store: Store, question: Any, text: str, model: str, cost: float = 0.0,
           tool_calls: Optional[List[Dict[str, Any]]] = None, now: Optional[float] = None) -> None:
    now = now or time.time()
    with store.tx() as db:
        record_spend(db, now, "chat", cost)  # spent even if what it was for is gone
        if db.execute("SELECT 1 FROM chat WHERE id=?", (question["id"],)).fetchone() is None:
            return  # the incident or the conversation was deleted meanwhile
        db.execute("UPDATE chat SET status='answered', progress=NULL WHERE id=?", (question["id"],))
        db.execute("INSERT INTO chat (incident_id, conversation_id, role, author, text, ts, status, cost, tool_calls) "
                   "VALUES (?, ?, 'ai', ?, ?, ?, 'done', ?, ?)",
                   (question["incident_id"], question["conversation_id"], model, text, now, cost,
                    json.dumps(tool_calls or [])[:100000]))
        if question["conversation_id"] is not None:
            db.execute("UPDATE conversations SET last_at=MAX(last_at, ?) WHERE id=?", (now, question["conversation_id"]))


def fail(store: Store, question: Any, error: str, cost: float = 0.0) -> None:
    with store.tx() as db:
        record_spend(db, time.time(), "chat", cost)
        db.execute("UPDATE chat SET status='failed', progress=NULL, error=?, cost=? WHERE id=?",
                   (error[:1000], cost, question["id"]))


def recover(store: Store) -> int:
    """At start: questions left half-answered by a stopped investigator are marked failed."""
    rows = store.query("SELECT * FROM chat WHERE status='answering'")
    for row in rows:
        fail(store, row, "interrupted: the investigator stopped while it was answering")
    return len(rows)


def message_json(m: Any) -> Dict[str, Any]:
    """For the UI: a message, with what the AI looked at to answer it."""
    out = {k: m[k] for k in ("id", "role", "author", "text", "ts", "status", "progress", "error", "cost")}
    try:
        calls = json.loads(m["tool_calls"] or "[]")
    except ValueError:
        calls = []
    out["tool_calls"] = [{"call": str(c.get("call", ""))[:300], "status": c.get("status")}
                         for c in calls if isinstance(c, dict)][:100]
    return out
