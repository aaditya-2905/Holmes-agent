"""AI investigations: the queue, the limits, and the reports.

Standard library only: the command line uses it to ask for an investigation and to
show reports; the investigator (holmes_fleet/investigator.py, which needs Holmes)
uses it to take the next job and to save the result.

What gets investigated:
  - high and critical incidents, automatically, once their evidence is in (the
    server adds the logs from after the event within about 4 minutes). One
    automatic investigation per incident, at most ``auto_per_hour`` an hour, and
    none once ``daily_budget_usd`` has been spent in the last 24 h: the rest wait
    in the queue while their incident is open;
  - any incident an engineer asks for (``investigate N``): right away, no limit.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

from holmes_fleet.store import Store, record_spend

log = logging.getLogger("holmes_fleet.investigations")

SETTLE_MIN = 60.0     # let related signals join the incident first
SETTLE_MAX = 300.0    # don't wait longer than this for the "after" logs
STATUS_FILE = "investigator.json"
STATUS_STALE = 90.0
SEVERITY_FIRST = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"


@dataclass
class Limits:
    auto_per_hour: int = 6
    daily_budget_usd: float = 10.0   # 0: no budget
    max_steps: int = 30              # LLM calls in one investigation
    timeout_minutes: float = 10.0

    ENV = {"auto_per_hour": "FLEET_AI_AUTO_PER_HOUR", "daily_budget_usd": "FLEET_AI_DAILY_BUDGET_USD",
           "max_steps": "FLEET_AI_MAX_STEPS", "timeout_minutes": "FLEET_AI_TIMEOUT_MINUTES"}

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Tuple["Limits", List[str]]:
        """The limits, and a note for each value that was ignored."""
        limits, notes = cls(), []
        bounds = {"auto_per_hour": (0, 1000), "daily_budget_usd": (0, 100000), "max_steps": (3, 200),
                  "timeout_minutes": (1, 120)}
        for name, var in cls.ENV.items():
            raw = env.get(var, "").strip()
            if not raw:
                continue
            kind = type(getattr(limits, name))
            low, high = bounds[name]
            try:
                value = kind(float(raw)) if kind is int else float(raw)
            except ValueError:
                notes.append(f"{var}={raw!r} is not a number; using {getattr(limits, name)}")
                continue
            if not low <= value <= high:
                notes.append(f"{var}={raw} is outside {low}-{high}; using {getattr(limits, name)}")
                continue
            setattr(limits, name, value)
        return limits, notes

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Job:
    id: int
    incident_id: int
    trigger: str  # auto | engineer


# ------------------------------------------------------------------ queue


def request(store: Store, incident_id: int, now: Optional[float] = None, by: Optional[str] = None) -> str:
    """An engineer asks. Returns queued | already queued | running | missing."""
    now = now or time.time()
    with store.tx() as db:
        inc = db.execute("SELECT investigation FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if inc is None:
            return "missing"
        if inc["investigation"] == "running":
            return "running"
        if db.execute("SELECT 1 FROM investigations WHERE incident_id=? AND status='queued'",
                      (incident_id,)).fetchone():
            return "already queued"
        db.execute("INSERT INTO investigations (incident_id, trigger, status, requested_at, requested_by) "
                   "VALUES (?, 'engineer', 'queued', ?, ?)", (incident_id, now, by))
        db.execute("UPDATE incidents SET investigation='queued' WHERE id=?", (incident_id,))
        _event(db, incident_id, now, "investigation", f"AI investigation asked for by {by or 'an engineer'}")
    return "queued"


def spent(store: Store, now: Optional[float] = None) -> Tuple[int, float]:
    """Investigations started in the last 24 h, and what the AI cost in that time.

    The cost comes from the spend ledger (investigations, questions and the fixes the AI prepared), so deleting an
    incident or a conversation doesn't give its money back to the budget.
    """
    now = now or time.time()
    row = store.query("SELECT COUNT(*) AS n FROM investigations WHERE started_at >= ?", (now - 86400,))[0]
    cost = store.query("SELECT COALESCE(SUM(cost), 0) AS cost FROM spend WHERE ts >= ?", (now - 86400,))[0]
    return row["n"], cost["cost"]


def auto_paused(store: Store, limits: Limits, now: Optional[float] = None) -> Optional[str]:
    """Why automatic investigations are waiting right now, or None."""
    now = now or time.time()
    last_hour = store.query("SELECT COUNT(*) AS n FROM investigations WHERE trigger='auto' AND started_at >= ?",
                            (now - 3600,))[0]["n"]
    if last_hour >= limits.auto_per_hour:
        return (f"{last_hour} automatic investigation(s) in the last hour, the limit is {limits.auto_per_hour}; "
                "the others wait")
    _, cost = spent(store, now)
    if limits.daily_budget_usd and cost >= limits.daily_budget_usd:
        return (f"${cost:.2f} spent in the last 24 h, the budget is ${limits.daily_budget_usd:.2f}; "
                "automatic investigations wait")
    return None


def _settled(store: Store, incident_id: int, now: float) -> bool:
    row = store.query("SELECT MIN(received_at) AS first, COALESCE(SUM(evidence='pending'), 0) AS pending "
                      "FROM signals WHERE incident_id=?", (incident_id,))[0]
    if row["first"] is None:
        return True
    age = now - row["first"]
    return age >= SETTLE_MAX or (age >= SETTLE_MIN and not row["pending"])


def next_job(store: Store, limits: Limits, now: Optional[float] = None) -> Optional[Job]:
    """Take the next investigation and mark it running: engineers' requests first."""
    now = now or time.time()
    queued = store.query("SELECT id, incident_id FROM investigations WHERE status='queued' "
                         "ORDER BY requested_at, id LIMIT 1")
    if queued:
        return _start(store, queued[0]["incident_id"], "engineer", now, queued[0]["id"])
    if auto_paused(store, limits, now):
        return None
    for inc in store.query(f"SELECT id FROM incidents WHERE investigation='wanted' AND status != 'resolved' "
                           f"ORDER BY {SEVERITY_FIRST}, opened_at"):
        if _settled(store, inc["id"], now):
            return _start(store, inc["id"], "auto", now)
    return None


def _exists(db, incident_id: int) -> bool:
    return db.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone() is not None


def _start(store: Store, incident_id: int, trigger: str, now: float, job_id: Optional[int] = None) -> Optional[Job]:
    with store.tx() as db:
        if not _exists(db, incident_id):  # deleted meanwhile
            if job_id is not None:
                db.execute("DELETE FROM investigations WHERE id=?", (job_id,))
            return None
        if job_id is None:
            job_id = db.execute("INSERT INTO investigations (incident_id, trigger, status, requested_at) "
                                "VALUES (?, ?, 'queued', ?)", (incident_id, trigger, now)).lastrowid
        db.execute("UPDATE investigations SET status='running', started_at=? WHERE id=?", (now, job_id))
        db.execute("UPDATE incidents SET investigation='running', "
                   "status=CASE status WHEN 'open' THEN 'investigating' ELSE status END WHERE id=?", (incident_id,))
        who = "automatic"
        if trigger != "auto":
            row = db.execute("SELECT requested_by FROM investigations WHERE id=?", (job_id,)).fetchone()
            who = f"asked for by {(row and row['requested_by']) or 'an engineer'}"
        _event(db, incident_id, now, "investigation", f"AI investigation started ({who})")
    assert job_id is not None
    return Job(job_id, incident_id, trigger)


def finish(store: Store, job: Job, report: str, model: str, cost: float = 0.0, tokens: int = 0,
           llm_calls: int = 0, tool_calls: Optional[List[Dict[str, Any]]] = None,
           now: Optional[float] = None) -> None:
    now = now or time.time()
    summary, confidence = parse_report(report)
    with store.tx() as db:
        record_spend(db, now, "investigation", cost)
        if not _exists(db, job.incident_id):  # deleted while the AI was on it
            return
        db.execute("UPDATE investigations SET status='done', finished_at=?, model=?, report=?, summary=?, "
                   "confidence=?, cost=?, tokens=?, llm_calls=?, tool_calls=? WHERE id=?",
                   (now, model, report, summary, confidence, cost, tokens, llm_calls,
                    json.dumps(tool_calls or [])[:200000], job.id))
        db.execute("UPDATE incidents SET investigation='done', status=CASE WHEN status IN ('open','investigating') "
                   "THEN 'investigated' ELSE status END WHERE id=?", (job.incident_id,))
        _event(db, job.incident_id, now, "investigation", "AI report ready: " + (summary or "see the report"))


def fail(store: Store, job: Job, error: str, model: Optional[str] = None, cost: float = 0.0,
         now: Optional[float] = None) -> None:
    now = now or time.time()
    with store.tx() as db:
        record_spend(db, now, "investigation", cost)
        if not _exists(db, job.incident_id):
            return
        db.execute("UPDATE investigations SET status='failed', finished_at=?, model=?, error=?, cost=? WHERE id=?",
                   (now, model, error[:2000], cost, job.id))
        db.execute("UPDATE incidents SET investigation='failed', status=CASE status WHEN 'investigating' "
                   "THEN 'open' ELSE status END WHERE id=?", (job.incident_id,))
        _event(db, job.incident_id, now, "investigation", f"AI investigation failed: {error[:300]}")


def recover(store: Store, now: Optional[float] = None) -> int:
    """At start: investigations left running by a stopped investigator are marked failed."""
    now = now or time.time()
    stale = store.query("SELECT id, incident_id, trigger FROM investigations WHERE status='running'")
    for row in stale:
        fail(store, Job(row["id"], row["incident_id"], row["trigger"]),
             "interrupted: the investigator stopped while it was running", now=now)
    return len(stale)


def set_progress(store: Store, job: Job, text: str) -> None:
    """What the AI is doing right now, for the UI."""
    with store.tx() as db:
        db.execute("UPDATE investigations SET progress=? WHERE id=? AND status='running'", (text[:300], job.id))


def latest(store: Store, incident_id: int) -> Optional[Any]:
    rows = store.query("SELECT * FROM investigations WHERE incident_id=? ORDER BY id DESC LIMIT 1", (incident_id,))
    return rows[0] if rows else None


def latest_report(store: Store, incident_id: int) -> Optional[Any]:
    rows = store.query("SELECT * FROM investigations WHERE incident_id=? AND status='done' ORDER BY id DESC LIMIT 1",
                       (incident_id,))
    return rows[0] if rows else None


def _event(db, incident_id: int, ts: float, kind: str, text: str) -> None:
    db.execute("INSERT INTO incident_events VALUES (?,?,?,?)", (incident_id, ts, kind, text[:2000]))


# ----------------------------------------------------------------- report

_SECTION = re.compile(r"^#{1,3}\s*(.+?)\s*$", re.M)
_CONFIDENCE = re.compile(r"confidence\W{0,6}(high|medium|low)\b", re.I)


def parse_report(report: str) -> Tuple[Optional[str], Optional[str]]:
    """The summary (first paragraph under "Summary") and the root cause confidence."""
    summary = None
    sections = list(_SECTION.finditer(report))
    for i, m in enumerate(sections):
        if m.group(1).strip("*: ").lower() == "summary":
            end = sections[i + 1].start() if i + 1 < len(sections) else len(report)
            body = report[m.end():end].strip()
            summary = " ".join(body.split("\n\n")[0].split())[:500] or None
            break
    if summary is None:
        first = report.strip().split("\n\n")[0] if report.strip() else ""
        summary = " ".join(first.split())[:500] or None
    found = _CONFIDENCE.search(report)
    return summary, found.group(1).lower() if found else None


_FIX_SECTION = ("how to fix it", "how to fix", "ways to fix it", "fix options", "options", "recommended actions",
                "remediation")
# An option's heading: "### Option A: ...", "**Option A — ...**", or a line "Option 1: ..." (a separator after the
# letter, so a sentence such as "Option B is safer" or "Option A now, then B" inside a body is not a heading).
_OPTION = re.compile(r"^(?:(?:#{2,4}[ \t]*|\*\*)Option[ \t]+([A-D1-4])\b[ \t]*[:.)\-\u2013\u2014]?"
                     r"|Option[ \t]+([A-D1-4])[ \t]*[:.)\-\u2013\u2014])[ \t]*(.*?)[ \t]*(?:\*\*)?[ \t]*$",
                     re.M | re.I)
_RISK = re.compile(r"risk\W{0,6}(low|medium|high)\b", re.I)
# "**Recommended:** B", "Recommendation — B", "### Recommended"; not "- Recommended limit: 512Mi" in a step
_PICK = re.compile(r"^(?:#{1,4}[ \t]*)?(?:\*\*|__)?[ \t]*(?:recommended|recommendation|my pick|which one)"
                   r"(?:\*\*|__)?[ \t]*(?:[:\u2013\u2014-]|\*\*|__|$).*$", re.M | re.I)
_PICKED = re.compile(r"option[ \t]+([A-D1-4])\b", re.I)
_CODE = re.compile(r"```[^\n]*\n(.*?)```", re.S)


def _fix_section(report: str) -> Optional[Tuple[int, int, int]]:
    """(start of the heading, start of the body, end) of the "How to fix it" section, if there is one."""
    sections = [m for m in _SECTION.finditer(report) if not _OPTION.match(m.group(0))]
    for i, m in enumerate(sections):
        if m.group(1).strip("*: ").lower() in _FIX_SECTION and m.group(0).lstrip().startswith("##"):
            level = len(m.group(0)) - len(m.group(0).lstrip("#"))
            end = len(report)
            for later in sections[i + 1:]:
                if len(later.group(0)) - len(later.group(0).lstrip("#")) <= level:
                    end = later.start()
                    break
            return m.start(), m.end(), end
    return None


def split_report(report: str) -> Dict[str, Any]:
    """The report around its fix options, for the UI to show the options as choices.

    {"before": markdown, "intro": markdown, "options": [{"id", "title", "body", "risk", "commands"}],
     "pick": "A" | None, "recommended": text | None, "after": markdown}. A report without two or more options (an
    older one, or a model that ignored the format) comes back whole in "before", with no options.
    """
    whole = {"before": report, "intro": "", "options": [], "pick": None, "recommended": None, "after": ""}
    found = _fix_section(report)
    if found is None:
        return whole
    start, body_at, end = found
    body = report[body_at:end]
    fenced = [(c.start(), c.end()) for c in re.finditer(r"```.*?(?:```|\Z)", body, re.S)]
    heads = []
    for m in _OPTION.finditer(body):
        letter = _letter(m.group(1) or m.group(2))
        if any(a <= m.start() < b for a, b in fenced):
            continue  # a line in a code block
        if any(_letter(h.group(1) or h.group(2)) == letter for h in heads):
            continue  # the same option named again (e.g. "Option B: ..." in a sentence): part of the body
        heads.append(m)
    if len(heads) < 2:
        return whole
    recommended = None
    options = []
    for i, m in enumerate(heads):
        text = body[m.end():heads[i + 1].start() if i + 1 < len(heads) else len(body)]
        if i == len(heads) - 1:
            pick = _PICK.search(text)
            if pick is not None:
                recommended = text[pick.start():].strip()
                text = text[:pick.start()]
        letter = _letter(m.group(1) or m.group(2))
        risk = _RISK.search(text)
        options.append({"id": letter, "title": m.group(3).strip("*: ") or f"Option {letter}",
                        "body": text.strip(), "risk": risk.group(1).lower() if risk else None,
                        "commands": [c.strip() for c in _CODE.findall(text) if c.strip()]})
    intro = body[:heads[0].start()]
    if recommended is None:
        found_pick = _PICK.search(intro)
        if found_pick:
            recommended = intro[found_pick.start():].strip()
            intro = intro[:found_pick.start()]
    picked = _PICKED.search(recommended or "")
    pick = _letter(picked.group(1)) if picked else None
    pick = pick if any(o["id"] == pick for o in options) else None
    return {"before": report[:start].rstrip(), "intro": intro.strip(), "options": options, "pick": pick,
            "recommended": recommended.strip() if recommended else None,
            "after": report[end:].strip()}


def _letter(found: str) -> str:
    """Options are A-D; "Option 1" is A."""
    found = found.upper()
    return "ABCD"[int(found) - 1] if found.isdigit() else found


# ----------------------------------------------------------------- status


def write_status(store: Store, status: Dict[str, Any]) -> None:
    path = os.path.join(store.home, STATUS_FILE)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({**status, "ts": time.time()}, f)
    os.replace(path + ".tmp", path)


def read_status(store: Store, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """What the running investigator last said about itself; None if it isn't running."""
    try:
        with open(os.path.join(store.home, STATUS_FILE)) as f:
            status = json.load(f)
        ts = float(status["ts"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not isinstance(status, dict) or (now or time.time()) - ts > STATUS_STALE:
        return None
    return status
