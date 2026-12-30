"""Letting the AI carry out a fix, step by step, once an approver said yes.

Standard library only. The engineer picks an option of the AI report and clicks "Let the AI do it":

  queued     waiting for the investigator (the only process with the LLM key)
  planning   the AI checks the server and turns the option into steps (tools below)
  ready      the steps are shown; an approver approves them, or anyone cancels
  cannot     the AI found nothing it may do for this option: the engineer does it
  approved   handed to the puller (holmes_fleet/changes.py, kind "plan"), which holds the SSH key
  applying   the steps run in order; the first one that fails stops the rest
  done       every step ran: recorded as a fix (fixes.py) and watched like one
  failed     planning or a step failed (see error and the steps)
  cancelled

The AI never writes a command that runs. A step is one of two kinds, checked here when the AI adds
it, again when it is approved, and again by holmes-node on the server:

  setting   a change to holmes-node's own alert rules (a settings.py patch), through config.set
  restart   restart one app, only if the server's root-owned /etc/holmes-node/actions.json lists it

Only approvers (``./fleet user approver NAME``) can approve. A plan that waited over PLAN_TTL is
not approved: the AI prepares it again from how things are now.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

from holmes_fleet import fixes, investigations, settings, users
from holmes_fleet.settings import ChangeError
from holmes_fleet.store import Server, Store, record_spend

PLAN_TTL = 3600.0
MAX_STEPS = 5
ACTIVE = ("queued", "planning", "approved", "applying")
RULE_VALUES = ("threshold", "for_seconds", "resolve_threshold", "resolve_for_seconds", "cooldown_seconds", "restarts",
               "window_seconds", "min_per_minute", "baseline_factor")


class PlanError(ValueError):
    pass


def _event(db, incident_id: int, ts: float, text: str) -> None:
    db.execute("INSERT INTO incident_events VALUES (?,?,?,?)", (incident_id, ts, "fix", text[:2000]))


# ------------------------------------------------------------ the steps


def allowed_text(server: Server) -> str:
    """What the AI may restart on this server, in words."""
    actions = (server.config or {}).get("actions")
    if not isinstance(actions, dict):
        return (f"nothing: the agent on {server.name} is too old to restart anything (./fleet install upgrades it)")
    if actions.get("problem"):
        return f"nothing: {actions['problem']}"
    containers = actions.get("restart_containers")
    parts = (["every container"] if containers == "all" else [f"the container {c}" for c in containers or []])
    parts += [f"the service {u}" for u in actions.get("restart_units") or []]
    return ", ".join(parts) or "nothing (no restarts are allowed on this server)"


def _how_to_allow(server: Server, app: Dict[str, Any]) -> str:
    what = app.get("unit") if app.get("kind") != "container" else app.get("name")
    return f"./fleet install {server.name} you@{server.address.host} --allow-restarts {what}"


def restart_step(server: Server, app_id: str, why: str = "") -> Dict[str, Any]:
    apps = {a.get("id"): a for a in (server.inventory or {}).get("apps", []) if isinstance(a, dict)}
    app = apps.get(app_id)
    if app is None:
        raise PlanError(f"there is no app {app_id!r} on {server.name}; the ids are in fleet_apps")
    actions = (server.config or {}).get("actions")
    if not isinstance(actions, dict) or actions.get("problem"):
        raise PlanError(f"{server.name} allows no restarts: {allowed_text(server)}")
    name = str(app.get("name") or app_id)
    if app.get("kind") == "container":
        containers = actions.get("restart_containers")
        ok, what = containers == "all" or name in (containers or []), f"the container {name}"
    elif app.get("unit") and str(app.get("runtime", "")).startswith("systemd"):
        ok, what = app.get("unit") in (actions.get("restart_units") or []), f"the service {app.get('unit')}"
    else:
        raise PlanError(f"{app_id} is neither a container nor a systemd service: it can't be restarted")
    if not ok:
        raise PlanError(f"{server.name} does not allow restarting {what}. It allows restarting: "
                        f"{allowed_text(server)}. The engineer can allow it with: {_how_to_allow(server, app)}")
    return {"kind": "restart", "server": server.name, "app": app_id,
            "summary": f"Restart {what} on {server.name}", "why": why[:500]}


def setting_step(server: Server, patch: Dict[str, Any], why: str = "") -> Dict[str, Any]:
    state = server.config
    if state is None:
        raise PlanError(f"{server.name} has not reported its settings yet")
    if state.get("error"):
        raise PlanError(f"the config file on {server.name} is not valid: {state['error']}")
    if not state.get("remote_changes", True):
        raise PlanError(f"{server.name} does not allow changes from the control plane (\"remote_changes\": false)")
    try:
        settings.apply(state.get("config") or {}, patch, state.get("defaults"))
    except ChangeError as e:
        raise PlanError(str(e)) from None
    return {"kind": "setting", "server": server.name, "patch": patch,
            "summary": f"{settings.describe(patch)} on {server.name} (a holmes-fleet alert setting)",
            "why": why[:500]}


def check_all(store: Store, steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Every step checked again, and the setting steps together: each one against the config as the steps
    before it leave it, so a plan can't pass step by step and then fail half-way through."""
    out: List[Dict[str, Any]] = []
    configs: Dict[str, Any] = {}
    for step in steps:
        step = recheck(store, step)
        if step["kind"] == "setting":
            state = store.server(step["server"]).config or {}
            base = configs.get(step["server"], state.get("config") or {})
            try:
                configs[step["server"]] = settings.apply(base, step["patch"], state.get("defaults"))
            except ChangeError as e:
                raise PlanError(f"together with the steps before it, \"{step['summary']}\" would not be valid: "
                                f"{e}") from None
        out.append(step)
    return out


def recheck(store: Store, step: Dict[str, Any]) -> Dict[str, Any]:
    """A step checked again against the server as it is now."""
    server = store.server(step.get("server"))
    if step.get("kind") == "restart":
        return {**restart_step(server, str(step.get("app")), step.get("why", "")), **_kept(step)}
    if step.get("kind") == "setting":
        return {**setting_step(server, step.get("patch"), step.get("why", "")), **_kept(step)}
    raise PlanError(f"unknown kind of step {step.get('kind')!r}")


def _kept(step: Dict[str, Any]) -> Dict[str, Any]:
    return {k: step[k] for k in ("result", "error", "started", "reported") if k in step}


# ---------------------------------------------------------------- flow


def request(store: Store, incident_id: int, option: str, by: str, now: Optional[float] = None,
            report_id: Optional[int] = None) -> int:
    """The engineer asks the AI to carry out one option of the latest report (report_id: the one they read)."""
    now = now or time.time()
    report = investigations.latest_report(store, incident_id)
    if report is None:
        raise PlanError(f"incident #{incident_id} has no AI report to take an option from")
    if report_id is not None and report_id != report["id"]:
        raise PlanError("a newer AI report came in since the page was loaded: reload and look at its options")
    chosen = next((o for o in investigations.split_report(report["report"] or "")["options"] if o["id"] == option),
                  None)
    if chosen is None:
        raise PlanError(f"the AI report of #{incident_id} has no option {str(option)[:4]}; reload the page")
    with store.tx() as db:
        if db.execute(f"SELECT 1 FROM plans WHERE incident_id=? AND status IN ({','.join('?' * len(ACTIVE))})",
                      (incident_id,) + ACTIVE).fetchone():
            raise PlanError("the AI is already working on a fix for this incident; wait for it, or cancel it")
        db.execute("UPDATE plans SET status='cancelled', decided_at=? WHERE incident_id=? AND status='ready'",
                   (now, incident_id))
        plan_id = db.execute(
            "INSERT INTO plans (incident_id, investigation_id, option, title, requested_by, requested_at, status) "
            "VALUES (?,?,?,?,?,?, 'queued')",
            (incident_id, report["id"], option, chosen["title"], by, now)).lastrowid
        _event(db, incident_id, now, f"{by} asked the AI to carry out option {option}: {chosen['title']}")
    assert plan_id is not None
    return plan_id


def next_plan(store: Store) -> Optional[Any]:
    with store.tx() as db:
        row = db.execute("SELECT * FROM plans WHERE status='queued' ORDER BY id LIMIT 1").fetchone()
        if row is None:
            return None
        db.execute("UPDATE plans SET status='planning' WHERE id=?", (row["id"],))
    return get(store, row["id"])


def get(store: Store, plan_id: int) -> Optional[Any]:
    rows = store.query("SELECT * FROM plans WHERE id=?", (plan_id,))
    return rows[0] if rows else None


def set_progress(store: Store, plan_id: int, text: str) -> bool:
    """False once the plan is no longer being prepared (cancelled): the AI should stop."""
    with store.tx() as db:
        return db.execute("UPDATE plans SET progress=? WHERE id=? AND status='planning'",
                          (text[:300], plan_id)).rowcount > 0


def planned(store: Store, plan: Any, steps: List[Dict[str, Any]], explanation: str, model: str, cost: float = 0.0,
            now: Optional[float] = None) -> None:
    now = now or time.time()
    status = "ready" if steps else "cannot"
    with store.tx() as db:
        record_spend(db, now, "plan", cost)
        row = db.execute("SELECT status FROM plans WHERE id=?", (plan["id"],)).fetchone()
        if row is None:
            return  # the incident was deleted meanwhile
        if row["status"] != "planning":  # cancelled meanwhile: only what it cost is kept
            db.execute("UPDATE plans SET cost=cost+? WHERE id=?", (cost, plan["id"]))
            return
        db.execute("UPDATE plans SET status=?, steps=?, explanation=?, model=?, cost=?, ready_at=?, progress=NULL "
                   "WHERE id=?", (status, json.dumps(steps), explanation[:20000], model, cost, now, plan["id"]))
        _event(db, plan["incident_id"], now,
               f"The AI prepared {len(steps)} step(s) for option {plan['option']}; waiting for approval" if steps
               else f"The AI can't carry out option {plan['option']} itself: do it yourself (see its note)")


def fail(store: Store, plan: Any, error: str, cost: float = 0.0, now: Optional[float] = None) -> None:
    now = now or time.time()
    with store.tx() as db:
        record_spend(db, now, "plan", cost)
        db.execute("UPDATE plans SET cost=cost+? WHERE id=?", (cost, plan["id"]))
        if db.execute("UPDATE plans SET status='failed', error=?, finished_at=?, progress=NULL WHERE id=? "
                      "AND status IN ('queued','planning')", (error[:2000], now, plan["id"])).rowcount == 0:
            return  # cancelled meanwhile: that stays what it says
        _event(db, plan["incident_id"], now, f"The AI couldn't prepare option {plan['option']}: {error[:300]}")


def recover(store: Store, now: Optional[float] = None) -> int:
    """At start of the investigator: plans it was preparing are marked failed."""
    rows = store.query("SELECT * FROM plans WHERE status='planning'")
    for row in rows:
        fail(store, row, "interrupted: the investigator stopped while it was preparing the steps", now=now)
    return len(rows)


def expired(plan: Any, now: float) -> bool:
    return plan["status"] == "ready" and plan["ready_at"] is not None and now - plan["ready_at"] > PLAN_TTL


def approve(store: Store, plan_id: int, by: str, now: Optional[float] = None) -> List[Dict[str, Any]]:
    """An approver says yes: the steps are checked again and handed to the puller. Returns the steps."""
    now = now or time.time()
    if not users.is_approver(store, by):
        raise PlanError(f"only approvers can let the AI change a server, and {by} is not one "
                        f"({'; '.join(users.approvers(store)) or 'there are none yet'}). "
                        "On the control plane: ./fleet user approver NAME")
    plan = get(store, plan_id)
    if plan is None:
        raise PlanError(f"there is no plan #{plan_id}")
    if plan["status"] != "ready":
        raise PlanError(f"this plan is {plan['status']}, not waiting for approval")
    if expired(plan, now):
        raise PlanError(f"this plan was prepared over {PLAN_TTL / 60:.0f} min ago and the server may have changed: "
                        "ask the AI again")
    steps = check_all(store, json.loads(plan["steps"]))
    with store.tx() as db:
        waiting = db.execute("SELECT COUNT(*) AS n FROM changes WHERE status IN ('waiting','applying')").fetchone()
        if waiting["n"] >= 50:
            raise PlanError(f"{waiting['n']} changes are already waiting; is the puller running?")
        if db.execute("UPDATE plans SET status='approved', steps=?, decided_by=?, decided_at=? WHERE id=? "
                      "AND status='ready'", (json.dumps(steps), by, now, plan_id)).rowcount == 0:
            raise PlanError("this plan was cancelled or approved meanwhile")
        _event(db, plan["incident_id"], now, f"{by} approved the AI's steps for option {plan['option']}: "
               + "; ".join(s["summary"] for s in steps))
        db.execute("INSERT INTO changes (server, kind, payload, summary, requested_by, requested_at, status) "
                   "VALUES (?, 'plan', ?, ?, ?, ?, 'waiting')",
                   (steps[0]["server"], json.dumps({"plan": plan_id}),
                    f"option {plan['option']} of incident #{plan['incident_id']}: {plan['title']}"[:500], by, now))
    return steps


def cancel(store: Store, plan_id: int, by: str, now: Optional[float] = None) -> str:
    now = now or time.time()
    with store.tx() as db:
        plan = db.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
        if plan is None:
            return "missing"
        if plan["status"] not in ("queued", "planning", "ready", "approved"):  # not once it is running
            return plan["status"]
        db.execute("UPDATE plans SET status='cancelled', decided_by=?, decided_at=?, progress=NULL WHERE id=?",
                   (by, now, plan_id))
        _event(db, plan["incident_id"], now, f"{by} cancelled the AI's steps for option {plan['option']}")
    return "cancelled"


# --------------------------------------------------- carried out (puller)


def start_run(store: Store, plan_id: int, now: Optional[float] = None) -> Any:
    """The puller takes the plan. An approval it couldn't act on for over PLAN_TTL (the puller was down) is not
    carried out: the server may have changed since it was checked."""
    now = now or time.time()
    with store.tx() as db:
        plan = db.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
        if plan is not None and plan["status"] == "approved" and now - (plan["decided_at"] or now) > PLAN_TTL:
            error = (f"approved {(now - plan['decided_at']) / 60:.0f} min ago, but the puller wasn't running; not "
                     "carried out, as the server may have changed since: ask the AI again")
            db.execute("UPDATE plans SET status='failed', error=?, finished_at=? WHERE id=?", (error, now, plan_id))
            _event(db, plan["incident_id"], now, f"Option {plan['option']} was not carried out: {error}")
        else:
            db.execute("UPDATE plans SET status='applying' WHERE id=? AND status IN ('approved','applying')",
                       (plan_id,))
    return get(store, plan_id)


def abort(store: Store, plan_id: int, error: str, now: Optional[float] = None) -> None:
    """The puller failed outside a step (e.g. the database was busy): the plan must not stay "applying"."""
    now = now or time.time()
    with store.tx() as db:
        plan = db.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
        if plan is None or plan["status"] not in ("approved", "applying"):
            return
        db.execute("UPDATE plans SET status='failed', error=?, finished_at=?, progress=NULL WHERE id=?",
                   (error[:2000], now, plan_id))
        _event(db, plan["incident_id"], now, f"Carrying out option {plan['option']} stopped: {error[:500]}")


def save_steps(store: Store, plan_id: int, steps: List[Dict[str, Any]], progress: Optional[str]) -> None:
    with store.tx() as db:
        db.execute("UPDATE plans SET steps=?, progress=? WHERE id=?", (json.dumps(steps), progress, plan_id))


def finish_run(store: Store, plan_id: int, steps: List[Dict[str, Any]], error: Optional[str],
               now: Optional[float] = None) -> None:
    """The steps ran (or one failed): on the timeline, and if all ran, recorded as a fix and watched."""
    now = now or time.time()
    plan = get(store, plan_id)
    if plan is None:
        return
    with store.tx() as db:
        for step in steps:
            if step.get("result") and not step.get("reported"):
                _event(db, plan["incident_id"], now, f"Done: {step['summary']}: {step['result']}")
                step["reported"] = True
        db.execute("UPDATE plans SET status=?, steps=?, error=?, finished_at=?, progress=NULL WHERE id=?",
                   ("failed" if error else "done", json.dumps(steps), error, now, plan_id))
        if error:
            _event(db, plan["incident_id"], now, f"Carrying out option {plan['option']} stopped: {error[:500]}")
    if error is None and db_exists(store, plan["incident_id"]):
        fix_id = fixes.record(store, plan["incident_id"], plan["decided_by"] or "an approver", plan["title"],
                              option=plan["option"], investigation_id=plan["investigation_id"], how="ai", now=now)
        with store.tx() as db:
            db.execute("UPDATE plans SET fix_id=? WHERE id=?", (fix_id, plan_id))


def db_exists(store: Store, incident_id: int) -> bool:
    return bool(store.query("SELECT 1 FROM incidents WHERE id=?", (incident_id,)))


# ------------------------------------------------------------------- UI


def of_incident(store: Store, incident_id: int) -> List[Any]:
    return store.query("SELECT * FROM plans WHERE incident_id=? ORDER BY id", (incident_id,))


def plan_json(row: Any, now: Optional[float] = None) -> Dict[str, Any]:
    now = now or time.time()
    out = {k: row[k] for k in ("id", "investigation_id", "option", "title", "requested_by", "requested_at",
                               "explanation", "progress", "error", "model", "cost", "ready_at", "decided_by",
                               "decided_at", "finished_at", "fix_id")}
    out["status"] = "expired" if expired(row, now) else row["status"]
    out["steps"] = [{k: s.get(k) for k in ("kind", "summary", "why", "result", "error")}
                    for s in json.loads(row["steps"] or "[]")]
    out["expires_at"] = row["ready_at"] + PLAN_TTL if row["ready_at"] else None
    return out


def delete_for(db, incident_ids: List[int]) -> None:
    for incident_id in incident_ids:
        db.execute("DELETE FROM plans WHERE incident_id=?", (incident_id,))
