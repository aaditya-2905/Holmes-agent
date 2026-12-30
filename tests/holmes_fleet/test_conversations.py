import json
import sqlite3
import time

import pytest

from holmes_fleet import chat, conversations, incidents, investigations
from holmes_fleet.conversations import ConversationError
from holmes_fleet.incidents import IncidentEngine
from holmes_fleet.investigations import Limits
from holmes_fleet.store import Store, clean_signal
from tests.holmes_fleet.test_web import fast_hashes, fleet, store, ui  # noqa: F401 - fixtures

API = ("app", "docker:api", "api")


def _signal(store, seq, rule, subject=API, severity="high", status="firing", ts=None, received=None):
    raw = {"id": f"20261230T000000-{seq:010d}", "seq": seq, "ts": ts or time.time(), "rule": rule, "status": status,
           "severity": severity, "subject": dict(zip(("kind", "id", "name"), subject)), "message": f"{rule} {status}",
           "evidence": None, "value": 97.5, "threshold": 90}
    store.add_signals("web-01", [clean_signal(raw)], seq, received_at=received)


# ------------------------------------------------------------- the store


def test_a_conversation_has_a_scope_and_one_question_at_a_time(fleet):
    store, _ = fleet
    with pytest.raises(ConversationError, match="type a question"):
        conversations.start(store, "alice", "  ")
    with pytest.raises(ConversationError, match="under 4000"):
        conversations.start(store, "alice", "x" * 4001)
    with pytest.raises(ConversationError, match="no server named 'nope'"):
        conversations.start(store, "alice", "hi", server="nope")
    with pytest.raises(ConversationError, match="no app 'docker:gone'"):
        conversations.start(store, "alice", "hi", server="web-01", app="docker:gone")
    with pytest.raises(ConversationError, match="always on a server"):
        conversations.start(store, "alice", "hi", app="docker:api")

    fleet_wide = conversations.start(store, "bob", "Which server has the least free disk?")
    about_api = conversations.start(store, "alice", "\n  Why is api slow since this morning?\nIt was fine yesterday.",
                                    server="web-01", app="docker:api", now=time.time() + 5)
    conv = conversations.get(store, about_api)
    assert conv["title"] == "Why is api slow since this morning?" and conv["app_name"] == "api"
    assert conversations.describe(conv) == "app api (id docker:api) on web-01"
    assert conversations.describe(conversations.get(store, fleet_wide)) == "the whole fleet"
    assert conversations.ask(store, about_api, "and memory?", "alice") == "busy"
    assert conversations.ask(store, about_api, " ", "alice") == "empty"
    assert conversations.ask(store, 999, "hi", "alice") == "missing"

    rows = conversations.listing(store)
    assert [r["id"] for r in rows] == [about_api, fleet_wide]  # newest first
    assert rows[0]["questions"] == 1 and rows[0]["pending"] == 1
    assert [r["id"] for r in conversations.listing(store, server="web-01", app="docker:api")] == [about_api]
    long_one = conversations.start(store, "alice", "y" * 300)
    assert len(conversations.get(store, long_one)["title"]) == conversations.MAX_TITLE


def test_answers_and_history_stay_in_their_own_conversation(fleet):
    store, _ = fleet
    one = conversations.start(store, "alice", "first?", server="web-01")
    other = conversations.start(store, "bob", "other?")
    chat.ask(store, 1, "about the incident?", "carol")
    q = chat.next_question(store)
    assert q["conversation_id"] == one and q["incident_id"] is None
    chat.answer(store, q, "answer one", "m", cost=0.25, tool_calls=[{"tool": "x", "call": "fleet_apps(server=web-01)",
                                                                       "status": "success"}], now=time.time() + 60)
    assert conversations.get(store, one)["last_at"] > conversations.get(store, other)["last_at"]
    assert conversations.ask(store, one, "second?", "alice") == "asked"
    chat.answer(store, chat.next_question(store), "answer other", "m")   # bob's
    chat.answer(store, chat.next_question(store), "answer incident", "m")  # carol's, on incident #1
    second = chat.next_question(store)
    assert chat.history(store, second) == [("engineer", "first?"), ("ai", "answer one")]
    assert [m["text"] for m in chat.conversation(store, 1)] == ["about the incident?", "answer incident"]
    ai = chat.message_json(chat.messages_of(store, one)[1])
    assert ai["tool_calls"] == [{"call": "fleet_apps(server=web-01)", "status": "success"}]
    assert investigations.spent(store)[1] == 0.25  # a conversation's cost counts toward the budget

    assert conversations.delete(store, [one, 999]) == 1
    assert conversations.get(store, one) is None and chat.messages_of(store, one) == []
    assert [m["text"] for m in chat.conversation(store, 1)] == ["about the incident?", "answer incident"]


def test_an_incident_opened_from_a_conversation(fleet):
    store, _ = fleet
    conv_id = conversations.start(store, "alice", "Why does api answer slowly?", server="web-01", app="docker:api")
    chat.answer(store, chat.next_question(store), "Its connection pool is exhausted: 50 of 50 in use.", "m")
    with pytest.raises(ConversationError, match="title"):
        conversations.open_incident(store, conv_id, "alice", "  ")
    with pytest.raises(ConversationError, match="severity"):
        conversations.open_incident(store, conv_id, "alice", "pool", severity="urgent")
    conv = conversations.get(store, conv_id)
    assert [r["id"] for r in conversations.same_scope(store, conv)] == [1]  # the fixture's own incident on api
    inc_id = conversations.open_incident(store, conv_id, "alice", "api   connection pool exhausted", severity="high")
    with pytest.raises(ConversationError, match="already open"):
        conversations.open_incident(store, conv_id, "alice", "again")
    assert [r["id"] for r in conversations.same_scope(store, conversations.get(store, conv_id))] == [1]

    inc = incidents.get(store, inc_id)
    assert inc["title"] == "web-01: api connection pool exhausted" and inc["category"] == "manual"
    assert json.loads(inc["subjects"]) == [["app", "docker:api", "api"]] and inc["investigation"] == "queued"
    assert conversations.of_incident(store, inc_id)["id"] == conv_id
    assert [e["text"] for e in incidents.timeline(store, inc_id)][:2] == [
        'opened by alice from the conversation "Why does api answer slowly?"', "AI investigation asked for by alice"]
    job = investigations.next_job(store, Limits(), time.time())
    assert job.incident_id == inc_id and job.trigger == "engineer"
    assert conversations.transcript(store, conv_id) == [
        "**alice:** Why does api answer slowly?", "**AI:** Its connection pool is exhausted: 50 of 50 in use."]

    # nothing fires for it, so it never resolves on its own; alerts about the same app don't join it
    incidents.delete(store, [1])
    engine = IncidentEngine(store, lambda: time.time() + 86400)
    engine.process()
    assert incidents.get(store, inc_id)["status"] != "resolved"
    _signal(store, 10, "error_burst", severity="critical")
    result = engine.process()
    inc = incidents.get(store, inc_id)
    assert inc["severity"] == "high" and inc["signal_count"] == 0 and inc["firing"] == "[]"
    assert len(result.opened) == 1 and result.opened[0] != inc_id  # the alert has an incident of its own
    assert incidents.mark_noise(store, inc_id, "alice") == "nothing"  # no alerts in it to mute

    other = conversations.start(store, "alice", "anything wrong anywhere?")
    assert conversations.same_scope(store, conversations.get(store, other)) == []  # no server chosen yet
    with pytest.raises(ConversationError, match="say which server"):
        conversations.open_incident(store, other, "alice", "disk", server="")
    host = conversations.open_incident(store, other, "alice", "disk filling up", server="db-01")
    assert json.loads(incidents.get(store, host)["subjects"]) == [["host", "host", "db-01"]]
    assert incidents.mark_noise(store, host, "alice") == "nothing"
    incidents.delete(store, [host])
    assert conversations.get(store, other)["incident_id"] is None  # deleting the incident keeps the conversation

    on_db = conversations.start(store, "alice", "how is db-01?", server="db-01")
    store.remove_server("db-01", delete_data=False)
    with pytest.raises(ConversationError, match="no server named 'db-01'"):
        conversations.open_incident(store, on_db, "alice", "db is down")


def test_schema_8_chat_is_rebuilt_with_its_messages(tmp_path):
    home = tmp_path / "home"
    Store(str(home)).close()
    db = sqlite3.connect(str(home / "fleet.db"))  # schema 8: chat rows always belong to an incident
    db.executescript("""
        DROP TABLE chat; DROP TABLE conversations;
        CREATE TABLE chat (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL, role TEXT NOT NULL,
            author TEXT NOT NULL, text TEXT NOT NULL, ts REAL NOT NULL, status TEXT NOT NULL, progress TEXT,
            cost REAL NOT NULL DEFAULT 0, tool_calls TEXT NOT NULL DEFAULT '[]', error TEXT);
        INSERT INTO chat (incident_id, role, author, text, ts, status, cost) VALUES (4, 'engineer', 'a', 'q', 1, 'answered', 0);
        INSERT INTO chat (incident_id, role, author, text, ts, status, cost) VALUES (4, 'ai', 'm', 'x', 2, 'done', 0.5);
        INSERT INTO chat (incident_id, role, author, text, ts, status, cost) VALUES (4, 'ai', 'm', 'gone', 3, 'done', 0);
        DELETE FROM chat WHERE text='gone';
        UPDATE meta SET value='8' WHERE key='schema_version';""")
    db.commit()
    db.close()
    store = Store(str(home))
    columns = {r["name"]: r for r in store.query("PRAGMA table_info(chat)")}
    assert "conversation_id" in columns and columns["incident_id"]["notnull"] == 0
    assert [(m["id"], m["text"], m["cost"]) for m in chat.conversation(store, 4)] == [(1, "q", 0.0), (2, "x", 0.5)]
    assert store.query("SELECT value FROM meta WHERE key='schema_version'")[0]["value"] == "10"
    assert investigations.spent(store, 3)[1] == 0.5  # costs so far moved to the ledger, once
    conv = conversations.start(store, "alice", "hi")
    assert chat.messages_of(store, conv)[0]["id"] == 4  # the deleted message's id isn't given out again
    store.close()
    again = Store(str(home))
    assert investigations.spent(again, 3)[1] == 0.5
    assert {r["name"] for r in again.query("PRAGMA index_list(chat)")} >= {
        "chat_by_incident", "chat_by_status", "chat_by_conversation"}


# ---------------------------------------------------------------- the UI


def test_conversations_in_the_ui(ui, fleet):
    store, _ = fleet
    _, c = ui
    c.login()
    assert c.json("POST", "/api/conversations", {"text": "hi", "server": "nope"}) == (
        400, {"error": "there is no server named 'nope'"})
    status, body = c.json("POST", "/api/conversations", {"text": "How is api doing?", "server": "web-01",
                                                         "app": "docker:api"})
    assert status == 200
    conv_id = body["conversation"]
    assert c.json("POST", f"/api/conversations/{conv_id}/ask", {"text": "and?"})[0] == 409
    chat.answer(store, chat.next_question(store), "Fine: 100 MB, no restarts.", "m",
                tool_calls=[{"tool": "fleet_apps", "call": "fleet_apps(server=web-01)", "status": "success"}])
    assert c.json("POST", f"/api/conversations/{conv_id}/ask", {"text": "Its logs?"}) == (200, {"result": "asked"})

    status, detail = c.json("GET", f"/api/conversations/{conv_id}")
    assert status == 200 and detail["app_name"] == "api" and detail["incident"] is None
    assert [(i["id"], i["severity"]) for i in detail["open_here"]] == [(1, "critical")]  # already open about api
    assert [(m["role"], m["status"]) for m in detail["messages"]] == [
        ("engineer", "answered"), ("ai", "done"), ("engineer", "waiting")]
    assert detail["messages"][1]["tool_calls"] == [{"call": "fleet_apps(server=web-01)", "status": "success"}]
    listed = c.json("GET", "/api/conversations?server=web-01")[1]["conversations"]
    assert [x["id"] for x in listed] == [conv_id] and listed[0]["pending"] is True
    assert c.json("GET", "/api/conversations?server=db-01")[1]["conversations"] == []

    status, body = c.json("POST", f"/api/conversations/{conv_id}/incident", {"title": "api is slow", "severity": "low"})
    assert status == 200
    inc = c.json("GET", f"/api/incidents/{body['incident']}")[1]
    assert inc["category"] == "manual" and inc["conversation"] == {"id": conv_id, "title": "How is api doing?"}
    assert c.json("POST", f"/api/conversations/{conv_id}/incident", {"title": "again"})[0] == 409
    assert c.json("GET", f"/api/conversations/{conv_id}")[1]["incident"]["id"] == body["incident"]
    assert c.json("POST", f"/api/incidents/{body['incident']}/noise", {})[0] == 400

    assert c.json("POST", f"/api/conversations/{conv_id}/delete", {}) == (200, {"result": "deleted"})
    assert c.json("GET", f"/api/conversations/{conv_id}")[0] == 404
    assert c.json("POST", f"/api/conversations/{conv_id}/ask", {"text": "hi"})[0] == 404
