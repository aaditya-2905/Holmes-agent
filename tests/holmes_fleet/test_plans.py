import json
import sqlite3
import time

import pytest

from holmes_fleet import changes, fixes, incidents, investigations, plans, settings, users
from holmes_fleet.client import Address, RpcError
from holmes_fleet.incidents import IncidentEngine
from holmes_fleet.investigations import Limits
from holmes_fleet.investigator import Investigator, PlanTools, ToolFailure, fleet_toolset, plan_specs
from holmes_fleet.plans import PLAN_TTL, PlanError
from holmes_fleet.puller import Puller
from holmes_fleet.store import Store, clean_signal
from holmes_node.config import DEFAULT_RULES
from tests.holmes_fleet.test_fixes import ED, REPORT
from tests.holmes_fleet.test_investigator import FakeLLM, _llm

WORKER = {"id": "docker:worker", "name": "worker", "kind": "container", "runtime": "docker", "role": "app",
          "state": "running"}
API = {"id": "docker:api", "name": "api", "kind": "container", "runtime": "docker", "role": "app", "state": "running"}
NGINX = {"id": "systemd:system:nginx.service", "name": "nginx", "kind": "service", "runtime": "systemd",
         "unit": "nginx.service", "role": "app", "state": "running"}


class FakeAgent:
    """What the puller talks to: config.get / config.set / inventory / action.run, recorded."""

    def __init__(self, allowed):
        self.allowed = allowed
        self.config = {}
        self.calls = []
        self.refuse = None

    def __call__(self, server):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass

    def call(self, method, params=None, timeout=None):
        self.calls.append((method, params))
        if method == "config.get":
            return {"path": "/home/holmes/.config/holmes-node/config.json", "config": self.config,
                    "remote_changes": True, "error": None, "defaults": DEFAULT_RULES, "actions": self.allowed}
        if method == "config.set":
            self.config = params["config"]
            return {"saved": True, "note": "the watcher applies it within one check"}
        if method == "inventory":
            return {"apps": [WORKER, API, NGINX]}
        if method == "action.run":
            if self.refuse:
                raise RpcError(-32001, self.refuse)
            return {"action": "restart", "app": params["app"], "ok": True, "state": "running",
                    "detail": f"{params['app'].split(':')[-1]} is running again"}
        raise AssertionError(method)


@pytest.fixture
def fleet(tmp_path):
    store = Store(str(tmp_path / "home"))
    store.add_server("web-01", Address("holmes", "10.0.0.5"), f"holmes-fleet-web-01 ssh-ed25519 {ED}", "f")
    agent = FakeAgent({"restart_containers": ["worker"], "restart_units": [], "problem": None, "file": "x"})
    store.update_server("web-01", inventory={"apps": [WORKER, API, NGINX]}, inventory_at=time.time(),
                        config=settings.clean_state(agent.call("config.get")))
    raw = {"id": "20261222T000000-0000000001", "seq": 1, "ts": time.time() - 900, "rule": "oom_kill",
           "status": "event", "severity": "high", "subject": {"kind": "app", "id": "docker:worker", "name": "worker"},
           "message": "oom kill"}
    store.add_signals("web-01", [clean_signal(raw)], 1)
    IncidentEngine(store).process()
    job = investigations._start(store, 1, "auto", time.time() - 800)
    investigations.finish(store, job, REPORT, "m")
    users.add(store, "alice", "a-long-password")
    users.add(store, "bob", "b-long-password")
    users.set_approver(store, "alice")
    agent.calls.clear()
    yield store, agent
    store.close()


def _tools(store):
    return PlanTools(store, None, 1, "web-01")


def _events(store):
    return [e["text"] for e in incidents.timeline(store, 1) if e["kind"] == "fix"]


def _ready_plan(store, steps=None, option="A"):
    plan_id = plans.request(store, 1, option, "bob")
    plan = plans.next_plan(store)
    tools = _tools(store)
    for step in steps if steps is not None else [("restart", "docker:worker")]:
        tools.plan_restart({"app": step[1], "why": "frees its memory"})
    plans.planned(store, plan, tools.steps, "**What I will do:** restart the worker.", "m", cost=0.01)
    return plan_id


# ----------------------------------------------------------- the steps


def test_the_ai_can_only_add_steps_the_server_allows(fleet):
    store, _ = fleet
    tools = _tools(store)
    assert tools.plan_restart({"app": "docker:worker", "why": "x"}) == (
        "Added step 1: Restart the container worker on web-01. It runs only after an approver approves the plan.")
    with pytest.raises(ToolFailure, match="already in the plan"):
        tools.plan_restart({"app": "docker:worker", "why": "again"})
    with pytest.raises(ToolFailure) as refused:
        tools.plan_restart({"app": "docker:api"})
    assert "does not allow restarting the container api" in str(refused.value)
    assert "./fleet install web-01 you@10.0.0.5 --allow-restarts api" in str(refused.value)
    with pytest.raises(ToolFailure, match="--allow-restarts nginx.service"):
        tools.plan_restart({"app": "systemd:system:nginx.service"})
    with pytest.raises(ToolFailure, match="no app 'docker:ghost'"):
        tools.plan_restart({"app": "docker:ghost"})

    assert "host memory (whole server): fires above 90" in tools.plan_rule(
        {"rule": "host_memory", "threshold": "90", "resolve_threshold": 85, "why": "it fires too easily"})
    with pytest.raises(ToolFailure, match="clear at or below"):
        tools.plan_rule({"rule": "host_memory", "threshold": 60})
    with pytest.raises(ToolFailure, match="which setting"):
        tools.plan_rule({"rule": "host_memory"})
    assert "Added step 3" in tools.plan_ignore_app({"app": "docker:api", "why": "a test container"})
    assert [s["kind"] for s in tools.steps] == ["restart", "setting", "setting"]
    tools.plan_rule({"rule": "app_memory_limit", "app": "docker:worker", "threshold": 95})
    tools.plan_rule({"rule": "app_cpu", "app": "docker:worker", "threshold": 95})
    with pytest.raises(ToolFailure, match="at most 5 steps"):
        tools.plan_rule({"rule": "host_cpu", "threshold": 95})


def test_a_server_whose_agent_is_older_allows_no_restarts(fleet):
    store, _ = fleet
    store.update_server("web-01", config={**store.server("web-01").config, "actions": None})
    with pytest.raises(PlanError, match="too old to restart anything"):
        plans.restart_step(store.server("web-01"), "docker:worker")


def test_the_plan_tools_are_valid_for_holmes(fleet):
    store, _ = fleet
    tools = _tools(store)
    toolset = fleet_toolset(tools, extra=plan_specs(tools))
    names = {t.name for t in toolset.tools}
    assert {"fleet_plan_restart", "fleet_plan_rule", "fleet_plan_ignore_app", "fleet_apps"} <= names


# ----------------------------------------------------------------- flow


def test_from_asking_to_a_watched_fix(fleet):
    store, agent = fleet
    plan_id = _ready_plan(store)
    plan = plans.get(store, plan_id)
    assert plan["status"] == "ready" and json.loads(plan["steps"])[0]["summary"].startswith("Restart the container")

    with pytest.raises(PlanError, match="only approvers.*bob is not one.*alice"):
        plans.approve(store, plan_id, "bob")
    plans.approve(store, plan_id, "alice")
    with pytest.raises(PlanError, match="approved, not waiting"):
        plans.approve(store, plan_id, "alice")
    [change] = store.query("SELECT * FROM changes")
    assert change["kind"] == "plan" and json.loads(change["payload"]) == {"plan": plan_id}

    applier = changes.Applier(store, Puller(store, connect=agent))
    assert applier.run_once()
    assert changes.get(store, change["id"])["status"] == "done"
    assert ("action.run", {"action": "restart", "app": "docker:worker"}) in agent.calls
    plan = plans.get(store, plan_id)
    assert plan["status"] == "done" and json.loads(plan["steps"])[0]["result"] == "worker is running again"
    [fix] = fixes.of_incident(store, 1)
    assert (fix["how"], fix["by"], fix["option"], fix["status"], fix["title"]) == (
        "ai", "alice", "A", "watching", "Restart the worker")
    assert plan["fix_id"] == fix["id"]
    events = _events(store)
    assert events[0] == "bob asked the AI to carry out option A: Restart the worker"
    assert events[1] == "The AI prepared 1 step(s) for option A; waiting for approval"
    assert events[2].startswith("alice approved the AI's steps for option A: Restart the container worker")
    assert events[3] == "Done: Restart the container worker on web-01: worker is running again"
    assert events[4].startswith("The AI carried out option A: Restart the worker (approved by alice). Watching")
    assert "the AI (approved by alice) did option A" in "\n".join(fixes.tried(store, incidents.get(store, 1), str))


def test_settings_steps_go_through_config_set(fleet):
    store, agent = fleet
    plan_id = plans.request(store, 1, "B", "bob")
    plan = plans.next_plan(store)
    tools = _tools(store)
    tools.plan_rule({"rule": "restart_loop", "app": "docker:worker", "restarts": 5, "why": "x"})
    plans.planned(store, plan, tools.steps, "note", "m")
    plans.approve(store, plan_id, "alice")
    changes.Applier(store, Puller(store, connect=agent)).run_once()
    assert agent.config == {"apps": {"docker:worker": {"rules": {"restart_loop": {"restarts": 5}}}}}
    assert plans.get(store, plan_id)["status"] == "done"


def test_a_failing_step_stops_the_rest(fleet):
    store, agent = fleet
    plan_id = plans.request(store, 1, "A", "bob")
    plan = plans.next_plan(store)
    tools = _tools(store)
    tools.plan_restart({"app": "docker:worker"})
    tools.plan_rule({"rule": "app_memory_limit", "app": "docker:worker", "threshold": 95})
    plans.planned(store, plan, tools.steps, "note", "m")
    plans.approve(store, plan_id, "alice")
    agent.refuse = "docker:worker was restarted 60 s ago; one restart per 5 min"
    changes.Applier(store, Puller(store, connect=agent)).run_once()
    plan = plans.get(store, plan_id)
    first, second = json.loads(plan["steps"])
    assert plan["status"] == "failed" and "restarted 60 s ago" in first["error"] and "result" not in second
    assert agent.config == {}  # the second step never ran
    assert fixes.of_incident(store, 1) == []
    assert _events(store)[-1].startswith("Carrying out option A stopped: step 1 (Restart the container worker")
    assert store.query("SELECT status FROM changes")[0]["status"] == "failed"


def test_steps_are_checked_again_when_approved(fleet):
    store, _ = fleet
    plan_id = _ready_plan(store)
    config = store.server("web-01").config
    store.update_server("web-01", config={**config, "actions": {**config["actions"], "restart_containers": []}})
    with pytest.raises(PlanError, match="does not allow restarting the container worker"):
        plans.approve(store, plan_id, "alice")
    assert plans.get(store, plan_id)["status"] == "ready" and store.query("SELECT * FROM changes") == []


def test_an_old_plan_is_not_approved(fleet):
    store, _ = fleet
    plan_id = _ready_plan(store)
    with pytest.raises(PlanError, match="ask the AI again"):
        plans.approve(store, plan_id, "alice", now=time.time() + PLAN_TTL + 1)
    assert plans.plan_json(plans.get(store, plan_id), now=time.time() + PLAN_TTL + 1)["status"] == "expired"


def test_one_at_a_time_cancel_and_nothing_to_do(fleet):
    store, _ = fleet
    plans.request(store, 1, "A", "bob")
    with pytest.raises(PlanError, match="already working on a fix"):
        plans.request(store, 1, "B", "bob")
    with pytest.raises(PlanError, match="no option C"):
        plans.request(store, 1, "C", "bob")
    first = plans.next_plan(store)
    assert plans.cancel(store, first["id"], "bob") == "cancelled"
    plans.planned(store, first, [], "note", "m")  # the AI finishes after the cancel: ignored
    assert plans.get(store, first["id"])["status"] == "cancelled"

    plan_id = _ready_plan(store, steps=[])
    assert plans.get(store, plan_id)["status"] == "cannot"
    assert _events(store)[-1] == "The AI can't carry out option A itself: do it yourself (see its note)"
    ready = _ready_plan(store)
    newer = plans.request(store, 1, "B", "bob")  # a ready one is replaced by a new request
    assert plans.get(store, ready)["status"] == "cancelled" and plans.get(store, newer)["status"] == "queued"


def test_deleting_the_incident_deletes_its_plans(fleet):
    store, _ = fleet
    _ready_plan(store)
    incidents.delete(store, [1])
    assert store.query("SELECT COUNT(*) AS n FROM plans")[0]["n"] == 0


def test_approvers(fleet):
    store, _ = fleet
    assert users.approvers(store) == ["alice"] and users.is_approver(store, "alice")
    assert not users.is_approver(store, "bob") and not users.is_approver(store, None)
    users.set_approver(store, "alice", False)
    assert users.approvers(store) == []


# ----------------------------------------------------------- the AI


def test_the_ai_prepares_the_steps(fleet):
    store, _ = fleet
    plan_id = plans.request(store, 1, "A", "bob")
    fake = FakeLLM([
        {"tools": [("fleet_plan_restart", {"app": "docker:api", "why": "wrong app"}),
                   ("fleet_plan_restart", {"app": "docker:worker", "why": "frees its memory"})]},
        {"content": "**What I will do:** restart the worker.\n**What it changes, and the risk:** a few seconds.\n"
                    "**What is left for you:** raise its memory limit."},
    ])
    try:
        llm, model = _llm(fake)
        investigator = Investigator(store, llm, model, Limits())
        assert investigator.plan_once() and not investigator.plan_once()
    finally:
        fake.close()
    first = fake.requests[0]
    system, user = first["messages"][0]["content"], first["messages"][1]["content"]
    assert "nothing runs until an approver" in system
    assert "Carry out option A" in user and "### Option A: Restart the worker" in user
    assert "## What may be restarted on web-01\nthe container worker" in user
    assert {t["function"]["name"] for t in first["tools"]} >= {"fleet_plan_restart", "fleet_plan_rule"}
    results = [m["content"] for m in fake.requests[1]["messages"] if m["role"] == "tool"]
    assert any("does not allow restarting the container api" in r for r in results)
    plan = plans.get(store, plan_id)
    assert plan["status"] == "ready" and plan["explanation"].startswith("**What I will do:**")
    assert [s["app"] for s in json.loads(plan["steps"])] == ["docker:worker"]
    assert investigations.spent(store)[1] == pytest.approx(plan["cost"])


# ----------------------------------------------------- found in review


def test_a_plan_never_stays_applying_when_the_puller_fails_around_the_steps(fleet, monkeypatch):
    store, agent = fleet
    pid = _ready_plan(store)
    plans.approve(store, pid, "alice")

    def busy(*a, **k):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(plans, "save_steps", busy)
    changes.Applier(store, Puller(store, connect=agent)).run_once()
    assert plans.get(store, pid)["status"] == "failed"
    monkeypatch.undo()
    assert plans.request(store, 1, "A", "bob")  # the incident is not locked


def test_an_approved_plan_can_be_cancelled_and_a_stale_approval_is_not_run(fleet):
    store, agent = fleet
    pid = _ready_plan(store)
    plans.approve(store, pid, "alice")
    assert plans.cancel(store, pid, "alice") == "cancelled"
    assert changes.Applier(store, Puller(store, connect=agent)).run_once()
    assert store.query("SELECT status FROM changes")[0]["status"] == "done"  # nothing ran, nothing failed
    assert not any(c[0] == "action.run" for c in agent.calls)

    pid = _ready_plan(store)
    plans.approve(store, pid, "alice")
    later = time.time() + 3 * 86400  # the puller was down for three days
    changes.Applier(store, Puller(store, connect=agent), clock=lambda: later).run_once()
    plan = plans.get(store, pid)
    assert plan["status"] == "failed" and "ask the AI again" in plan["error"]
    assert not any(c[0] == "action.run" for c in agent.calls)


class _Killed(BaseException):
    pass


def test_a_restart_cut_short_by_the_puller_dying_is_not_run_twice(fleet):
    store, agent = fleet
    pid = _ready_plan(store)
    plans.approve(store, pid, "alice")
    real, restarts = agent.call, []

    def call(method, params=None, timeout=None):
        if method == "action.run":
            restarts.append(1)
            real(method, params, timeout)
            raise _Killed()  # the control plane dies right after the node restarted the app
        return real(method, params, timeout)

    agent.call = call
    with pytest.raises(_Killed):
        changes.Applier(store, Puller(store, connect=agent)).run_once()
    assert changes.recover(store) == 1
    changes.Applier(store, Puller(store, connect=agent)).run_once()
    plan = plans.get(store, pid)
    assert len(restarts) == 1
    assert plan["status"] == "failed" and "whether it happened is not known" in plan["error"]


def test_a_cancel_while_preparing_stays_a_cancel_and_its_cost_counts(fleet):
    store, _ = fleet
    pid = plans.request(store, 1, "A", "bob")
    plan = plans.next_plan(store)
    plans.cancel(store, pid, "bob")
    assert plans.set_progress(store, pid, "reading logs") is False  # tells the AI to stop
    plans.planned(store, plan, [], "note", "m", cost=0.75)
    plans.fail(store, plan, "interrupted", 0.25)
    row = plans.get(store, pid)
    assert row["status"] == "cancelled" and row["cost"] == pytest.approx(1.0)


def test_setting_steps_are_checked_together(fleet):
    store, _ = fleet
    tools = _tools(store)
    tools.plan_rule({"rule": "host_memory", "threshold": 78, "why": "x"})
    with pytest.raises(ToolFailure, match="together with the steps before it"):
        tools.plan_rule({"rule": "host_memory", "resolve_threshold": 79, "why": "y"})
    with pytest.raises(ToolFailure, match="real number"):
        tools.plan_rule({"rule": "host_cpu", "threshold": "nan", "why": "x"})
