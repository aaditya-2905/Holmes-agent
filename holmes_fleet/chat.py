"""Chat about an incident: engineers ask in the UI, the investigator answers.

Standard library only. A question is a row in the store, like an investigation:
the UI (holmes_fleet/web.py) writes it, the investigator (the only process with
the LLM key) answers it, and the UI shows the answer when it is there. One
question at a time per incident; engineers' questions have no limits, but what
they cost counts toward the daily budget of the automatic investigations.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional, Tuple

from holmes_fleet.store import Store

MAX_QUESTION = 4000
HISTORY = 20  # earlier messages the AI sees


def ask(store: Store, incident_id: int, text: str, author: str, now: Optional[float] = None) -> str:
    """Returns asked | empty | too long | busy (one question at a time) | missing."""
    now = now or time.time()
    text = text.strip()
    if not text:
        return "empty"
    if len(text) > MAX_QUESTION:
        return "too long"
    with store.tx() as db:
        if db.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone() is None:
            return "missing"
        if db.execute("SELECT 1 FROM chat WHERE incident_id=? AND status IN ('waiting','answering')",
                      (incident_id,)).fetchone():
            return "busy"
        db.execute("INSERT INTO chat (incident_id, role, author, text, ts, status) VALUES (?, 'engineer', ?, ?, ?, "
                   "'waiting')", (incident_id, author, text, now))
    return "asked"


def conversation(store: Store, incident_id: int) -> List[Any]:
    return store.query("SELECT * FROM chat WHERE incident_id=? ORDER BY id", (incident_id,))


def next_question(store: Store) -> Optional[Any]:
    """The oldest waiting question, marked answering; None if there is none."""
    with store.tx() as db:
        row = db.execute("SELECT * FROM chat WHERE status='waiting' ORDER BY id LIMIT 1").fetchone()
        if row is None:
            return None
        db.execute("UPDATE chat SET status='answering' WHERE id=?", (row["id"],))
    return row


def history(store: Store, question: Any) -> List[Tuple[str, str]]:
    """(role, text) of the earlier exchanges on the incident, oldest first: what the AI is reminded of."""
    rows = store.query("SELECT role, text FROM chat WHERE incident_id=? AND id < ? AND status IN ('answered','done') "
                       "ORDER BY id DESC LIMIT ?", (question["incident_id"], question["id"], HISTORY))
    return [(r["role"], r["text"]) for r in reversed(rows)]


def set_progress(store: Store, question_id: int, text: str) -> None:
    with store.tx() as db:
        db.execute("UPDATE chat SET progress=? WHERE id=? AND status='answering'", (text[:300], question_id))


def answer(store: Store, question: Any, text: str, model: str, cost: float = 0.0,
           tool_calls: Optional[List[Dict[str, Any]]] = None, now: Optional[float] = None) -> None:
    now = now or time.time()
    with store.tx() as db:
        if db.execute("SELECT 1 FROM chat WHERE id=?", (question["id"],)).fetchone() is None:
            return  # the incident was deleted meanwhile
        db.execute("UPDATE chat SET status='answered', progress=NULL WHERE id=?", (question["id"],))
        db.execute("INSERT INTO chat (incident_id, role, author, text, ts, status, cost, tool_calls) "
                   "VALUES (?, 'ai', ?, ?, ?, 'done', ?, ?)",
                   (question["incident_id"], model, text, now, cost, json.dumps(tool_calls or [])[:100000]))


def fail(store: Store, question: Any, error: str, cost: float = 0.0) -> None:
    with store.tx() as db:
        db.execute("UPDATE chat SET status='failed', progress=NULL, error=?, cost=? WHERE id=?",
                   (error[:1000], cost, question["id"]))


def recover(store: Store) -> int:
    """At start: questions left half-answered by a stopped investigator are marked failed."""
    rows = store.query("SELECT * FROM chat WHERE status='answering'")
    for row in rows:
        fail(store, row, "interrupted: the investigator stopped while it was answering")
    return len(rows)
