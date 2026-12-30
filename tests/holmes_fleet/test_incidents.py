import io
import json
import os
import sqlite3
import tarfile

import pytest

from holmes_fleet import cli, incidents
from holmes_fleet.client import Address
from holmes_fleet.incidents import QUIET_AFTER_CLEAR, QUIET_AFTER_EVENT, UNREACHABLE_AFTER, IncidentEngine
from holmes_fleet.store import Store, StoreError, clean_signal, export_to, import_from

ED = "AAAAC3NzaC1lZDI1NTE5AAAAIK/J7AyfW/uZ7/ozrZFuXU/YewDEV5MZ7E6tJ84vxM4b"
T0 = 1_800_000_000.0


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


@pytest.fixture
def fleet(tmp_path):
    store = Store(str(tmp_path / "home"))
    for name in ("web-01", "db-01"):
        store.add_server(name, Address("holmes", name), f"holmes-fleet-{name} ssh-ed25519 {ED}", "f")
    clock = Clock()
    engine = IncidentEngine(store, clock)
    seq = {"n": 0}

    def signal(rule, status="firing", subject=("host", "host", "host"), severity="high", server="web-01",
               after=0.0, repeat_of=None, evidence=False, message=None):
        clock.t += after
        seq["n"] += 1
        sid = f"20261222T000000-{seq['n']:010d}"
        raw = {"id": sid, "seq": seq["n"], "ts": clock.t, "rule": rule, "status": status, "severity": severity,
               "subject": dict(zip(("kind", "id", "name"), subject)), "message": message or f"{rule} {status}",
               "repeat_of": repeat_of, "evidence": sid if evidence else None}
        store.add_signals(server, [clean_signal(raw)], seq["n"], received_at=clock.t)
        return sid

    return store, engine, clock, signal


API = ("app", "docker:api", "api")
WORKER = ("app", "docker:worker", "worker")


def _all(store):
    return incidents.listing(store, include_resolved=True)


def test_memory_then_oom_then_crash_is_one_incident(fleet):
    store, engine, clock, signal = fleet
    signal("host_memory", severity="high")
    signal("oom_kill", "event", API, "critical", after=60)
    signal("container_died", "event", API, "high", after=5)
    result = engine.process()
    assert len(result.opened) == 1
    [inc] = _all(store)
    assert inc["signal_count"] == 3 and inc["severity"] == "critical"
    assert inc["title"] == "web-01: api ran out of memory (OOM kill)"
    assert sorted(json.loads(inc["categories"])) == ["crash", "memory"]
    assert inc["investigation"] == "wanted"
    kinds = [e["kind"] for e in incidents.timeline(store, inc["id"])]
    assert kinds == ["opened", "signal", "severity", "signal"]


def test_unrelated_problems_stay_apart(fleet):
    store, engine, clock, signal = fleet
    signal("oom_kill", "event", API, "critical")
    signal("container_died", "event", WORKER, "high", after=30)  # other app, no host signal: its own problem
    signal("oom_kill", "event", API, "critical", server="db-01")  # same app id, other server
    signal("disk_space", subject=("disk", "/", "/"), after=10)  # disk: other kind of problem
    engine.process()
    assert len(_all(store)) == 4


def test_repeats_are_counted_not_duplicated(fleet):
    store, engine, clock, signal = fleet
    first = signal("error_burst", subject=API)
    engine.process()
    signal("oom_kill", "event", API, "critical", after=3600 * 3)  # same app, still open -> same incident
    signal("oom_kill", "event", API, "critical", after=10, repeat_of=first)
    engine.process()
    [inc] = _all(store)
    assert inc["signal_count"] == 3
    assert [e["kind"] for e in incidents.timeline(store, inc["id"])][-1] == "repeat"


def test_correlation_window(fleet):
    store, engine, clock, signal = fleet
    signal("host_memory")
    signal("oom_kill", "event", API, "critical", after=incidents.CORRELATION_WINDOW + 1)
    engine.process()
    assert len(_all(store)) == 2


def test_auto_resolve_after_clear_and_quiet(fleet):
    store, engine, clock, signal = fleet
    signal("host_cpu", severity="medium")
    engine.process()
    signal("host_cpu", "resolved", after=300)
    engine.process()
    [inc] = _all(store)
    assert inc["status"] == "open" and json.loads(inc["firing"]) == []
    assert inc["investigation"] == "none"  # medium: only on request
    clock.t += QUIET_AFTER_CLEAR - 1
    assert engine.process().resolved == []
    clock.t += 2
    assert engine.process().resolved == [inc["id"]]
    inc = incidents.get(store, inc["id"])
    assert inc["status"] == "resolved" and inc["resolved_by"] == "auto"


def test_events_stay_open_longer(fleet):
    store, engine, clock, signal = fleet
    signal("oom_kill", "event", API, "critical")
    engine.process()
    clock.t += QUIET_AFTER_CLEAR + 1
    assert engine.process().resolved == []
    clock.t += QUIET_AFTER_EVENT
    assert len(engine.process().resolved) == 1


def test_still_firing_never_auto_resolves(fleet):
    store, engine, clock, signal = fleet
    signal("host_memory")
    engine.process()
    clock.t += 10 * QUIET_AFTER_EVENT
    assert engine.process().resolved == []


def test_recurrence_reopens_within_a_day(fleet):
    store, engine, clock, signal = fleet
    signal("container_died", "event", API, "high")
    engine.process()
    clock.t += QUIET_AFTER_EVENT + 1
    engine.process()
    [inc] = _all(store)
    assert inc["status"] == "resolved"
    signal("container_died", "event", API, "high", after=600)
    result = engine.process()
    assert result.reopened == [inc["id"]] and result.opened == []
    inc = incidents.get(store, inc["id"])
    assert inc["status"] == "open" and inc["reopen_count"] == 1 and inc["resolved_at"] is None
    # much later it is a new problem
    clock.t += QUIET_AFTER_EVENT + 1
    engine.process()
    signal("container_died", "event", API, "high", after=incidents.REOPEN_WINDOW + 1)
    assert len(engine.process().opened) == 1


def test_late_resolved_signal_is_filed_quietly(fleet):
    store, engine, clock, signal = fleet
    signal("host_memory")
    engine.process()
    [inc] = _all(store)
    incidents.resolve(store, inc["id"])
    signal("host_memory", "resolved", after=60)
    result = engine.process()
    assert result.reopened == [] and result.opened == []
    assert incidents.get(store, inc["id"])["signal_count"] == 1
    assert all(r["incident_id"] is not None for r in store.signals())


def test_server_unreachable_incident(fleet):
    store, engine, clock, signal = fleet
    store.update_server("db-01", unreachable_since=clock.t, error_kind="unreachable",
                        last_error="db-01 is unreachable: Connection refused")
    clock.t += UNREACHABLE_AFTER - 1
    assert engine.process().opened == []
    clock.t += 2
    opened = engine.process().opened
    assert len(opened) == 1
    inc = incidents.get(store, opened[0])
    assert inc["title"] == "db-01: server can't be reached" and inc["severity"] == "high"
    assert engine.process().opened == []  # not raised twice
    clock.t += 300
    store.update_server("db-01", unreachable_since=None, error_kind=None, last_error=None)
    engine.process()
    assert json.loads(incidents.get(store, inc["id"])["firing"]) == []
    clock.t += QUIET_AFTER_CLEAR + 1
    assert engine.process().resolved == [inc["id"]]


def test_host_key_change_is_critical(fleet):
    store, engine, clock, signal = fleet
    store.update_server("web-01", unreachable_since=clock.t, error_kind="host_key", last_error="different host key")
    clock.t += UNREACHABLE_AFTER
    [incident_id] = engine.process().opened
    assert incidents.get(store, incident_id)["severity"] == "critical"


def test_stopped_watcher_is_an_incident(fleet):
    store, engine, clock, signal = fleet
    assert engine.process().opened == []  # never pulled yet: unknown, nothing raised
    store.update_server("web-01", watcher={"state": "running", "last_check": clock.t})
    assert engine.process().opened == []
    clock.t += 600
    store.update_server("web-01", watcher={"state": "not running", "last_check": clock.t - 400})
    [incident_id] = engine.process().opened
    inc = incidents.get(store, incident_id)
    assert inc["title"] == "web-01: nothing is being watched (the holmes-node watcher stopped)"
    assert inc["severity"] == "high" and inc["category"] == "monitoring"
    assert inc["investigation"] == "none"  # not automatic: the AI could only say the watcher stopped
    assert inc["opened_at"] == clock.t - 400  # since its last check
    assert "systemctl --user status holmes-node" in incidents.timeline(store, incident_id)[0]["text"]
    assert engine.process().opened == [] and engine.process().updated == []  # not raised twice
    assert incidents.mark_noise(store, incident_id, "alice") == "connectivity"  # never noise

    # unreachable: the watcher's state is unknown, so the incident is left as it is
    store.update_server("web-01", unreachable_since=clock.t)
    clock.t += 60
    engine.process()
    assert json.loads(incidents.get(store, incident_id)["firing"])
    store.update_server("web-01", unreachable_since=None, watcher={"state": "running", "last_check": clock.t})
    engine.process()
    assert json.loads(incidents.get(store, incident_id)["firing"]) == []
    clock.t += QUIET_AFTER_CLEAR + 1
    assert engine.process().resolved == [incident_id]


def test_watcher_that_never_started_and_manual_resolve(fleet):
    store, engine, clock, signal = fleet
    store.update_server("db-01", watcher={"state": "never started"})
    [incident_id] = engine.process().opened
    assert "has never started" in incidents.timeline(store, incident_id)[0]["text"]
    assert incidents.resolve(store, incident_id, by="alice") == "resolved"
    for _ in range(3):  # resolved by hand while it is still stopped: not reopened on every pull
        clock.t += 30
        result = engine.process()
        assert result.opened == [] and result.reopened == []
    # a host problem on the same server is a separate incident, not merged into this one
    signal("host_memory", server="db-01")
    [other] = engine.process().opened
    assert other != incident_id


def test_reboot_without_the_watcher_is_its_own_incident(fleet):
    store, engine, clock, signal = fleet
    store.update_server("web-01", watcher={"state": "running", "last_check": clock.t})
    store.update_server("web-01", unreachable_since=clock.t, error_kind="unreachable", last_error="no answer")
    clock.t += UNREACHABLE_AFTER
    [down] = engine.process().opened
    clock.t += 60  # back up, but the watcher didn't come back with it
    store.update_server("web-01", unreachable_since=None, error_kind=None, last_error=None,
                        watcher={"state": "not running", "last_check": clock.t - 90})
    [stopped] = engine.process().opened
    assert stopped != down
    assert incidents.get(store, stopped)["title"].endswith("nothing is being watched (the holmes-node watcher stopped)")
    assert json.loads(incidents.get(store, down)["firing"]) == []  # the unreachable one cleared


def test_operator_actions(fleet):
    store, engine, clock, signal = fleet
    signal("oom_kill", "event", API, "critical", evidence=True)
    engine.process()
    [inc] = _all(store)
    sig = store.signals()[0]
    evidence = store.evidence_dir("web-01", sig["id"])
    os.makedirs(evidence)
    open(os.path.join(evidence, "x.log"), "w").write("x")
    assert incidents.acknowledge(store, inc["id"]) == "acknowledged"
    assert incidents.acknowledge(store, inc["id"]) == "acknowledged"
    signal("oom_kill", "event", API, "critical", after=60)
    engine.process()
    assert incidents.get(store, inc["id"])["status"] == "acknowledged"  # new signals don't undo the ack
    assert incidents.resolve(store, inc["id"]) == "resolved"
    assert incidents.get(store, inc["id"])["resolved_by"] == "user"
    assert incidents.acknowledge(store, 999) == "missing"
    assert incidents.delete(store, [inc["id"], 999]) == 1
    assert _all(store) == [] and store.signals() == [] and not os.path.exists(evidence)


def test_schema_1_database_is_upgraded(tmp_path):
    home = tmp_path / "home"
    store = Store(str(home))
    store.close()
    db = sqlite3.connect(str(home / "fleet.db"))
    db.execute("DROP INDEX signals_unplaced")
    db.execute("ALTER TABLE signals DROP COLUMN incident_id")
    db.execute("UPDATE meta SET value='1'")
    db.commit()
    db.close()
    store = Store(str(home))
    cols = {r["name"] for r in store.query("PRAGMA table_info(signals)")}
    assert "incident_id" in cols
    assert store.query("SELECT value FROM meta WHERE key='schema_version'")[0]["value"] == "10"


def test_cli_incident_views(fleet, monkeypatch):
    store, engine, clock, signal = fleet
    signal("host_memory")
    signal("oom_kill", "event", API, "critical", after=30, message="api was killed: out of memory")
    engine.process()
    monkeypatch.setenv("HOLMES_FLEET_CMD", "./fleet")
    out = io.StringIO()
    cli.overview(store, out)
    text = out.getvalue()
    assert "OPEN INCIDENTS (1)" in text and "api ran out of memory" in text and "./fleet incident <#>" in text
    assert "open, AI queued" in text
    out = io.StringIO()
    args = type("A", (), {"id": "#1"})()
    assert cli.cmd_incident(store, args, out) == 0
    text = out.getvalue()
    assert "TIMELINE" in text and "api was killed" in text and "affects:" in text and "./fleet ack 1" in text
    out = io.StringIO()
    assert cli.cmd_ack(store, args, out) == 0 and "acknowledged" in out.getvalue()
    out = io.StringIO()
    cli.cmd_incidents(store, type("A", (), {"server": None, "all": False, "limit": 10})(), out)
    assert "acknowledged" in out.getvalue()
    with pytest.raises(Exception, match="no incident #7"):
        cli._incident(store, "7")


def test_export_import_round_trip(fleet, tmp_path):
    store, engine, clock, signal = fleet
    signal("oom_kill", "event", API, "critical", evidence=True)
    engine.process()
    sig = store.signals()[0]
    os.makedirs(store.evidence_dir("web-01", sig["id"]))
    open(os.path.join(store.evidence_dir("web-01", sig["id"]), "a.log"), "w").write("evidence")
    buf = io.BytesIO()
    export_to(store, buf)
    buf.seek(0)
    target = str(tmp_path / "moved")
    assert import_from(target, buf) == 2
    moved = Store(target)
    assert [i["title"] for i in incidents.listing(moved)] == ["web-01: api ran out of memory (OOM kill)"]
    assert open(os.path.join(moved.evidence_dir("web-01", sig["id"]), "a.log")).read() == "evidence"
    assert oct(os.stat(os.path.join(target, "fleet.db")).st_mode & 0o777) == "0o600"
    buf.seek(0)
    with pytest.raises(StoreError, match="already has servers"):
        import_from(target, buf)


@pytest.mark.parametrize("name", ["../escape.txt", "/etc/evil", "other/file", "ssh/../../x"])
def test_import_refuses_foreign_archives(tmp_path, name):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(name)
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))
    buf.seek(0)
    with pytest.raises(StoreError, match="not a holmes-fleet backup"):
        import_from(str(tmp_path / "home"), buf)
    assert not (tmp_path / "escape.txt").exists()
