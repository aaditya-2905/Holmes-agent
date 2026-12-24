"""What was done about an incident, and whether it held.

Standard library only. An AI report offers two ways to fix the problem (see
investigations.split_report). The engineer decides: they do it themselves and
say which one they did (or that they fixed it another way), and the control
plane then watches the incident:

  watching    for WATCH_FOR after the fix
  held        nothing came back in that time, and nothing was still firing
  came_back   the problem came back, or was still firing at the end; also a fix that held at first but
              whose problem came back within LATER (a restart that buys an hour is not a fix)
  replaced    another fix was recorded before this one could be judged

Every step goes on the incident's timeline, and what was tried, with how it
went, is given to the AI in later investigations of this incident and of
similar ones, so it does not offer a fix that already failed as if it were new.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from holmes_fleet.store import Store

WATCH_FOR = 1800.0   # a fix that holds this long, with nothing firing, held
GRACE = 120.0        # signals this soon after the fix are the fix itself (a restart) or its tail
LATER = 86400.0      # a fix that held is still marked as not holding if the problem comes back this soon
SKEW = 60.0          # how far the server's clock may be from the control plane's
MAX_TITLE = 200
MAX_NOTE = 2000
OPTION = re.compile(r"^[A-D]$")
SIMILAR_DAYS = 30
STATUS_WORDS = {"watching": "watching", "held": "held", "came_back": "did not hold", "replaced": "not judged"}


class FixError(ValueError):
    pass


def _event(db, incident_id: int, ts: float, text: str) -> None:
    db.execute("INSERT INTO incident_events VALUES (?,?,?,?)", (incident_id, ts, "fix", text[:2000]))


def record(store: Store, incident_id: int, by: str, title: str, option: Optional[str] = None,
           investigation_id: Optional[int] = None, note: Optional[str] = None, how: str = "engineer",
           now: Optional[float] = None) -> int:
    """An engineer did something about the incident: start watching whether it holds."""
    now = now or time.time()
    title = " ".join((title or "").split())[:MAX_TITLE]
    note = (note or "").strip()[:MAX_NOTE] or None
    if option is not None and not OPTION.match(option):
        raise FixError("option is A, B, C or D")
    if not title:
        raise FixError("say what was done")
    with store.tx() as db:
        if db.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone() is None:
            raise FixError(f"there is no incident #{incident_id}")
        replaced = db.execute("UPDATE fixes SET status='replaced', checked_at=?, "
                              "detail='another fix came after it before it could be judged' "
                              "WHERE incident_id=? AND status='watching'", (now, incident_id)).rowcount
        fix_id = db.execute(
            "INSERT INTO fixes (incident_id, investigation_id, option, title, how, by, note, status, applied_at) "
            "VALUES (?,?,?,?,?,?,?, 'watching', ?)",
            (incident_id, investigation_id, option, title, how, by, note, now)).lastrowid
        what = f"option {option}: {title}" if option else title
        who = f"The AI carried out {what} (approved by {by})" if how == "ai" else f"{by} fixed it with {what}"
        _event(db, incident_id, now, f"{who}. Watching for {WATCH_FOR / 60:.0f} min whether it holds"
               + (" (the earlier fix is no longer judged)" if replaced else ""))
    assert fix_id is not None
    return fix_id


def _came_back(db, fix: Any, category: Callable[[str], str]) -> Optional[Tuple[float, str]]:
    """The first signal after the fix (and its grace) that means the problem is back: one in the fix's incident,
    or, as a recurrence can open a new incident, one on the same app (or host, disk) of the same kind of problem.

    It must have happened after the fix too, by the server's clock: a signal from before it, pulled late (the
    server was unreachable), is not the problem coming back.
    """
    subjects = [s[:2] for s in json.loads(fix["subjects"] or "[]")]
    kinds = {category(r) for r in (fix["rules"] or "").split(",") if r} | set(json.loads(fix["categories"] or "[]"))
    start = fix["applied_at"] + GRACE
    others = [(r["applied_at"], r["applied_at"] + GRACE) for r in db.execute(
        "SELECT applied_at FROM fixes WHERE incident_id=? AND id<>?", (fix["incident_id"], fix["id"]))]
    rows = db.execute("SELECT ts, received_at, rule, message, subject_kind, subject_id, subject_name, incident_id "
                      "FROM signals WHERE server=? AND status IN ('firing','event') AND received_at > ? "
                      "AND received_at <= ? AND ts > ? ORDER BY received_at LIMIT 5000",
                      (fix["server"], start, fix["applied_at"] + LATER, start - SKEW)).fetchall()
    for row in rows:
        if any(a <= row["received_at"] <= b for a, b in others):
            continue  # the tail of a later fix (its own restart), not this one failing
        if row["incident_id"] != fix["incident_id"] and not (
                [row["subject_kind"], row["subject_id"]] in subjects and category(row["rule"]) in kinds):
            continue
        return row["received_at"], (f"{row['rule'].replace('_', ' ')} on {row['subject_name']}: "
                                    f"{row['message']}")[:500]
    return None


def _still_firing(db, fix: Any) -> List[str]:
    """The incident's alerts that are firing at the end of the watch. Also those the server still reports
    firing when the incident was resolved by hand: a threshold alert is not sent again while it stays up."""
    firing = set(json.loads(fix["firing"] or "[]")) if fix["incident_status"] != "resolved" else set()
    row = db.execute("SELECT watcher FROM servers WHERE name=?", (fix["server"],)).fetchone()
    watcher = json.loads(row["watcher"]) if row and row["watcher"] else {}
    now_firing = watcher.get("firing") if isinstance(watcher, dict) else None
    if isinstance(now_firing, list) and now_firing:
        mine = {r["fingerprint"] for r in db.execute(
            "SELECT DISTINCT fingerprint FROM signals WHERE incident_id=? AND status='firing'", (fix["incident_id"],))}
        firing |= mine & {f for f in now_firing if isinstance(f, str)}
    return sorted(firing)


def check(store: Store, now: Optional[float] = None, category: Callable[[str], str] = lambda rule: rule) -> List[int]:
    """Judge the fixes being watched. Returns the ids that were judged. category: what kind of problem a rule
    is (incidents.category), so a recurrence under a related rule counts too."""
    now = now or time.time()
    judged = []
    with store.tx() as db:
        for fix in db.execute("SELECT f.*, i.firing, i.status AS incident_status, i.server, i.subjects, "
                              "i.categories, (SELECT group_concat(DISTINCT rule) FROM signals "
                              "WHERE incident_id=i.id) AS rules FROM fixes f "
                              "JOIN incidents i ON i.id=f.incident_id WHERE f.status='watching' "
                              "OR (f.status='held' AND f.applied_at >= ?)", (now - LATER,)).fetchall():
            back = _came_back(db, fix, category)
            firing = _still_firing(db, fix) if back is None and fix["status"] == "watching" else []
            if back is not None:
                at, what = back
                status, detail = "came_back", f"came back {_ago(at - fix['applied_at'])} later: {what}"
                if fix["status"] == "held":
                    detail = f"held for {_ago(WATCH_FOR)}, then {detail}"
            elif fix["status"] == "held":
                continue
            elif now - fix["applied_at"] < WATCH_FOR:
                continue
            elif firing:
                names = ", ".join(f.split(":", 1)[0].replace("_", " ") for f in firing)
                status, detail = "came_back", f"still firing {_ago(WATCH_FOR)} later: {names}"
            else:
                status, detail = "held", f"nothing came back in {_ago(WATCH_FOR)}"
            db.execute("UPDATE fixes SET status=?, checked_at=?, detail=? WHERE id=?",
                       (status, now, detail, fix["id"]))
            what = f"option {fix['option']}: {fix['title']}" if fix["option"] else fix["title"]
            _event(db, fix["incident_id"], now, ("The fix held: " if status == "held" else "The fix did not hold: ")
                   + f"{what} ({detail})")
            judged.append(fix["id"])
    return judged


def _ago(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 90:
        return f"{seconds:.0f} s"
    if seconds < 5400:
        return f"{seconds / 60:.0f} min"
    if seconds < 172800:
        return f"{seconds / 3600:.1f} h"
    return f"{seconds / 86400:.0f} days"


def of_incident(store: Store, incident_id: int) -> List[Any]:
    return store.query("SELECT * FROM fixes WHERE incident_id=? ORDER BY id", (incident_id,))


def fix_json(row: Any) -> Dict[str, Any]:
    return {k: row[k] for k in ("id", "investigation_id", "option", "title", "how", "by", "note", "status",
                                "applied_at", "checked_at", "detail")}


def delete_for(db, incident_ids: Sequence[int]) -> None:
    for incident_id in incident_ids:
        db.execute("DELETE FROM fixes WHERE incident_id=?", (incident_id,))


# ------------------------------------------------------- for the AI


def _line(fix: Any, when) -> str:
    what = f"option {fix['option']} of the AI report: {fix['title']}" if fix["option"] else fix["title"]
    who = f"the AI (approved by {fix['by']})" if fix["how"] == "ai" else fix["by"]
    line = f"- {when(fix['applied_at'])} {who} did {what}: {STATUS_WORDS.get(fix['status'], fix['status'])}"
    if fix["detail"] and fix["status"] != "watching":
        line += f" ({fix['detail']})"
    if fix["note"]:
        line += f"\n    their note: {' '.join(fix['note'].split())[:500]}"
    return line


def tried(store: Store, incident: Any, when, now: Optional[float] = None) -> List[str]:
    """What was done about this incident and about similar ones (same server, same app or host), as text."""
    now = now or time.time()
    lines: List[str] = []
    own = of_incident(store, incident["id"])
    if own:
        lines.append("On this incident:")
        lines += [_line(f, when) for f in own]
    subjects = {(k, i) for k, i, _ in json.loads(incident["subjects"])}
    rows = store.query("SELECT f.*, i.title AS incident_title, i.subjects, i.opened_at FROM fixes f "
                       "JOIN incidents i ON i.id=f.incident_id WHERE i.server=? AND i.id != ? AND f.applied_at >= ? "
                       "ORDER BY f.applied_at DESC LIMIT 200",
                       (incident["server"], incident["id"], now - SIMILAR_DAYS * 86400))
    similar = [r for r in rows if subjects & {(k, i) for k, i, _ in json.loads(r["subjects"])}][:12]
    if similar:
        lines.append(f"On similar incidents of the last {SIMILAR_DAYS} days (same server and app):")
        for r in similar:
            lines.append(f"- incident #{r['incident_id']} ({r['incident_title'][:120]}):")
            lines.append("  " + _line(r, when))
    return lines
