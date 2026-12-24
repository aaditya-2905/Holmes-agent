import pytest

from holmes_fleet import fixes, incidents, investigations
from holmes_fleet.client import Address
from holmes_fleet.fixes import GRACE, WATCH_FOR, FixError
from holmes_fleet.incidents import IncidentEngine
from holmes_fleet.investigator import CHAT_PROMPT, SYSTEM_PROMPT, FleetTools, _when, incident_context
from holmes_fleet.store import Store, clean_signal

ED = "AAAAC3NzaC1lZDI1NTE5AAAAIK/J7AyfW/uZ7/ozrZFuXU/YewDEV5MZ7E6tJ84vxM4b"
T0 = 1_800_000_000.0
WORKER = ("app", "docker:worker", "worker")
HOST = ("host", "host", "web-01")

REPORT = """## Summary
The worker runs out of memory every hour.

## Root cause
**Confidence: high**. Its 256 MB limit is too small.

## Impact
Jobs wait while it restarts.

## How to fix it

### Option A: Restart the worker
- **Fixes:** the impact now
- **Steps:**
  1. As your user on web-01:
     ```
     docker restart worker
     ```
- **Risk:** low, a few seconds of queue delay
- **Undo:** nothing to undo
- **Check:** `docker ps` shows it up

### Option B: Raise the memory limit to 512 MB
- **Fixes:** the cause
- **Steps:**
  1. In compose.yaml set `mem_limit: 512m`, then:
     ```
     docker compose up -d worker
     ```
- **Risk:** medium: the worker is recreated
- **Undo:** set it back and run the same command
- **Check:** no OOM kill for a day

**Recommended:** Option B: A only buys an hour.

## Timeline
- 10:00 OOM kill

## Evidence
- kernel.log: "Killed process 42"

## Open questions
None
"""


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


@pytest.fixture
def fleet(tmp_path):
    store = Store(str(tmp_path / "home"))
    store.add_server("web-01", Address("holmes", "web-01"), f"holmes-fleet-web-01 ssh-ed25519 {ED}", "f")
    clock = Clock()
    engine = IncidentEngine(store, clock)
    seq = {"n": 0}

    def signal(rule="oom_kill", status="event", subject=WORKER, after=0.0, ts=None):
        clock.t += after
        seq["n"] += 1
        sid = f"20261222T000000-{seq['n']:010d}"
        raw = {"id": sid, "seq": seq["n"], "ts": clock.t if ts is None else ts, "rule": rule, "status": status, "severity": "high",
               "subject": dict(zip(("kind", "id", "name"), subject)), "message": f"{rule} {status}"}
        store.add_signals("web-01", [clean_signal(raw)], seq["n"], received_at=clock.t)
        engine.process()
        return sid

    yield store, engine, clock, signal
    store.close()


def _events(store, incident_id=1):
    return [e["text"] for e in incidents.timeline(store, incident_id) if e["kind"] == "fix"]


def test_split_report_finds_the_two_options():
    parts = investigations.split_report(REPORT)
    assert [o["id"] for o in parts["options"]] == ["A", "B"]
    a, b = parts["options"]
    assert a["title"] == "Restart the worker" and a["risk"] == "low" and a["commands"] == ["docker restart worker"]
    assert b["title"] == "Raise the memory limit to 512 MB" and b["risk"] == "medium"
    assert "Recommended" not in b["body"]
    assert parts["pick"] == "B" and parts["recommended"].startswith("**Recommended:** Option B")
    assert parts["before"].endswith("Jobs wait while it restarts.") and "How to fix it" not in parts["before"]
    assert parts["after"].startswith("## Timeline") and parts["after"].endswith("None")


@pytest.mark.parametrize("heading", ["**Option A: Restart the worker**", "### Option 1 - Restart the worker",
                                     "#### option a) Restart the worker"])
def test_split_report_takes_what_models_write(heading):
    report = REPORT.replace("### Option A: Restart the worker", heading)
    if "1" in heading:
        report = report.replace("### Option B:", "### Option 2:")
    parts = investigations.split_report(report)
    assert [(o["id"], o["title"]) for o in parts["options"]][0] == ("A", "Restart the worker")
    assert len(parts["options"]) == 2


def test_reports_without_options_stay_whole():
    old = "## Summary\nx\n\n## Recommended actions\n1. Restart it\n\n## Open questions\nNone"
    assert investigations.split_report(old) == {"before": old, "intro": "", "options": [], "pick": None,
                                                "recommended": None, "after": ""}
    one = REPORT.split("### Option B")[0]
    assert investigations.split_report(one)["options"] == []
    assert investigations.split_report("")["options"] == []


def test_a_fix_that_holds(fleet):
    store, engine, clock, signal = fleet
    signal()
    fixes.record(store, 1, "alice", "Raise the memory limit to 512 MB", option="B", note="also pinned the image",
                 now=clock.t)
    assert _events(store) == ["alice fixed it with option B: Raise the memory limit to 512 MB. Watching for 30 min "
                              "whether it holds"]
    clock.t += WATCH_FOR - 1
    engine.process()
    assert fixes.of_incident(store, 1)[0]["status"] == "watching"
    clock.t += 2
    engine.process()
    [fix] = fixes.of_incident(store, 1)
    assert (fix["status"], fix["detail"]) == ("held", "nothing came back in 30 min")
    assert _events(store)[-1] == "The fix held: option B: Raise the memory limit to 512 MB (nothing came back in 30 min)"


def test_a_fix_that_does_not_hold(fleet):
    store, engine, clock, signal = fleet
    signal()
    fixes.record(store, 1, "alice", "Restart the worker", option="A", now=clock.t)
    signal("app_restarted", after=GRACE - 10)  # the restart itself: not the problem coming back
    assert fixes.of_incident(store, 1)[0]["status"] == "watching"
    signal(after=600)
    [fix] = fixes.of_incident(store, 1)
    assert fix["status"] == "came_back"
    assert fix["detail"] == "came back 12 min later: oom kill on worker: oom_kill event"
    assert _events(store)[-1].startswith("The fix did not hold: option A: Restart the worker (came back 12 min")


def test_still_firing_at_the_end_did_not_hold(fleet):
    store, engine, clock, signal = fleet
    signal("app_memory", "firing")
    fixes.record(store, 1, "bob", "cleared the cache", now=clock.t)
    clock.t += WATCH_FOR + 1
    engine.process()
    [fix] = fixes.of_incident(store, 1)
    assert (fix["status"], fix["detail"]) == ("came_back", "still firing 30 min later: app memory")


def test_a_later_fix_replaces_the_one_being_watched(fleet):
    store, engine, clock, signal = fleet
    signal()
    fixes.record(store, 1, "alice", "Restart the worker", option="A", now=clock.t)
    fixes.record(store, 1, "bob", "Raise the memory limit", option="B", now=clock.t + 60)
    first, second = fixes.of_incident(store, 1)
    assert first["status"] == "replaced" and second["status"] == "watching"
    assert _events(store)[-1].endswith("(the earlier fix is no longer judged)")


def test_bad_fixes_are_refused(fleet):
    store, _, clock, signal = fleet
    signal()
    with pytest.raises(FixError, match="say what was done"):
        fixes.record(store, 1, "alice", "  ")
    with pytest.raises(FixError, match="option is"):
        fixes.record(store, 1, "alice", "x", option="Z")
    with pytest.raises(FixError, match="no incident #9"):
        fixes.record(store, 9, "alice", "x")


def test_deleting_the_incident_deletes_its_fixes(fleet):
    store, _, clock, signal = fleet
    signal()
    fixes.record(store, 1, "alice", "Restart the worker", now=clock.t)
    incidents.delete(store, [1])
    assert store.query("SELECT COUNT(*) AS n FROM fixes")[0]["n"] == 0


def test_the_ai_is_told_what_was_tried_here_and_on_similar_incidents(fleet):
    store, engine, clock, signal = fleet
    signal()
    fixes.record(store, 1, "alice", "Restart the worker", option="A", note="it was at 255 MB", now=clock.t)
    signal(after=600)  # came back
    incidents.resolve(store, 1, now=clock.t, by="alice")
    clock.t += 3 * 86400  # past the reopen window: a new incident for the same app
    signal()
    signal("disk_space", "firing", ("disk", "/", "/"), after=1)  # #3, other subject: not similar
    assert [i["id"] for i in incidents.listing(store)] == [3, 2]
    inc2 = incidents.get(store, 2)
    lines = fixes.tried(store, inc2, _when, now=clock.t)
    assert lines[0] == "On similar incidents of the last 30 days (same server and app):"
    assert lines[1].startswith("- incident #1 (web-01: worker")
    assert "alice did option A of the AI report: Restart the worker: did not hold (came back 10 min later" in lines[2]
    assert "their note: it was at 255 MB" in lines[2]
    assert fixes.tried(store, incidents.get(store, 3), _when, now=clock.t) == []

    class Tools:  # what incident_context needs besides the store
        def evidence_manifest(self):
            return []

        def servers(self, params):
            return "web-01"

    context = incident_context(store, 2, Tools(), now=clock.t)
    assert "## What was tried (fixes the engineers did, and whether they held)" in context
    assert "Restart the worker: did not hold" in context


def test_fixes_in_the_incident_history_tool(fleet):
    store, engine, clock, signal = fleet
    signal()
    investigations.finish(store, investigations._start(store, 1, "auto", clock.t), REPORT, "m", now=clock.t)
    fixes.record(store, 1, "alice", "Raise the memory limit to 512 MB", option="B", now=clock.t)
    clock.t += 3 * 86400
    signal()
    text = FleetTools(store, None, 2, clock).incident_history({})
    assert "fix by alice: option B: Raise the memory limit to 512 MB -> held (nothing came back in 30 min)" in text


def test_prompt_asks_for_two_options():
    assert "## How to fix it" in SYSTEM_PROMPT and "### Option A:" in SYSTEM_PROMPT
    assert "## Recommended actions" not in SYSTEM_PROMPT
    assert "did not hold, do not offer it again" in SYSTEM_PROMPT
    assert "another way to fix it" in CHAT_PROMPT
    # the parser understands the format the prompt asks for
    assert len(investigations.split_report(REPORT)["options"]) == 2


def test_a_fix_that_held_but_the_problem_came_back_within_a_day(fleet):
    store, engine, clock, signal = fleet
    signal()
    fixes.record(store, 1, "alice", "Restart the worker", option="A", now=clock.t)
    clock.t += WATCH_FOR + 1
    engine.process()
    assert fixes.of_incident(store, 1)[0]["status"] == "held"
    signal(after=1800)  # an hour after the restart: it only bought time
    [fix] = fixes.of_incident(store, 1)
    assert fix["status"] == "came_back"
    assert fix["detail"] == "held for 30 min, then came back 60 min later: oom kill on worker: oom_kill event"
    assert _events(store)[-1].startswith("The fix did not hold: option A: Restart the worker (held for 30 min")


def test_a_fix_that_held_for_a_day_stays_held(fleet):
    store, engine, clock, signal = fleet
    signal()
    fixes.record(store, 1, "alice", "Raise the limit", now=clock.t)
    clock.t += WATCH_FOR + 1
    engine.process()
    incidents.resolve(store, 1, now=clock.t, by="alice")
    signal(after=fixes.LATER)  # a day later: a new problem, not this fix failing
    assert fixes.of_incident(store, 1)[0]["status"] == "held"


def test_what_is_and_is_not_an_option():
    report = (
        "## Summary\nOOM.\n\n## How to fix it\nBoth need sudo on web-01.\n\n"
        "### Option 1: Restart\n- Risk: low\nOption 2 is better long-term, but needs a deploy.\n"
        "Option A now, then B.\n```\n## Option 2: not a heading\n```\n\n"
        "### Option 2: Raise the limit\n- Recommended limit: 512Mi (peak 410Mi)\n- Risk: medium\n"
        "```\ndocker update --memory 512m worker\n```\n\n**Recommended:** Option 2.\n"
    )
    parts = investigations.split_report(report)
    assert [(o["id"], o["title"]) for o in parts["options"]] == [("A", "Restart"), ("B", "Raise the limit")]
    assert parts["intro"] == "Both need sudo on web-01."
    assert "Option 2 is better long-term" in parts["options"][0]["body"]
    assert "Option A now, then B." in parts["options"][0]["body"]
    b = parts["options"][1]
    assert "Recommended limit: 512Mi" in b["body"] and b["risk"] == "medium"
    assert b["commands"] == ["docker update --memory 512m worker"]
    assert parts["recommended"] == "**Recommended:** Option 2." and parts["pick"] == "B"


# ----------------------------------------------------- found in review


def test_resolved_by_hand_while_the_server_still_fires_did_not_hold(fleet):
    store, engine, clock, signal = fleet
    signal("host_memory", "firing", HOST)
    fixes.record(store, 1, "alice", "killed the leaking cron job", now=clock.t)
    incidents.resolve(store, 1, now=clock.t, by="alice")  # the alert is not sent again while it stays up
    store.update_server("web-01", watcher={"state": "running", "firing": ["host_memory:host:host"]})
    clock.t += WATCH_FOR + 1
    engine.process()
    fix = fixes.of_incident(store, 1)[0]
    assert fix["status"] == "came_back" and "still firing" in fix["detail"]


def test_a_recurrence_in_a_new_incident_still_counts(fleet):
    store, engine, clock, signal = fleet
    signal()  # OOM, incident #1
    clock.t += 4000
    engine.process()
    assert incidents.get(store, 1)["status"] == "resolved"
    clock.t = T0 + 20 * 3600  # the fix, the next morning
    fixes.record(store, 1, "alice", "Raise the memory limit", option="B", now=clock.t)
    clock.t += WATCH_FOR + 1
    engine.process()
    assert fixes.of_incident(store, 1)[0]["status"] == "held"
    signal(after=6 * 3600)  # the same OOM: too late to reopen #1, so it opens a new incident
    assert store.query("SELECT incident_id FROM signals ORDER BY rowid DESC LIMIT 1")[0]["incident_id"] != 1
    fix = fixes.of_incident(store, 1)[0]
    assert fix["status"] == "came_back" and "held for" in fix["detail"]
    signal("host_cpu", "firing", HOST, after=60)  # something else on the server is not this problem
    assert fixes.of_incident(store, 1)[0]["detail"] == fix["detail"]


def test_a_signal_from_before_the_fix_pulled_late_is_not_the_problem_back(fleet):
    store, engine, clock, signal = fleet
    signal()
    clock.t += 600
    fix_at = clock.t
    fixes.record(store, 1, "alice", "restart", now=fix_at)
    signal(after=GRACE + 300, ts=fix_at - 300)  # from 5 min before the fix, pulled 7 min after it
    assert fixes.of_incident(store, 1)[0]["status"] == "watching"
    signal(after=60)  # a real one, after the fix
    assert fixes.of_incident(store, 1)[0]["status"] == "came_back"


def test_a_backlog_alert_the_agent_no_longer_fires_opens_nothing(fleet):
    store, engine, clock, signal = fleet
    store.update_server("web-01", backlog_seq=2, watcher={"state": "running", "firing": ["host_disk:disk:/"]})
    signal("host_memory", "firing", HOST)  # forgotten by an agent restart: no "resolved" will ever come
    signal("host_disk", "firing", ("disk", "/", "/"))  # still firing now
    rows = {r["rule"]: r["incident_id"] for r in store.query("SELECT rule, incident_id FROM signals")}
    assert rows["host_memory"] == 0 and rows["host_disk"] > 0
