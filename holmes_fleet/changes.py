"""Changes asked for in the UI and carried out by the puller.

The UI holds no SSH key and never connects to a server. It writes a change
here; the puller, which holds the key, carries it out within a second or two
and records the outcome:

  config  a rule or log-source change for one server (a patch, see settings.py),
          applied through the agent's own checked ``config.set``
  scan    read a new server's host keys, so an engineer can compare the fingerprint
  add     pin the confirmed host key, add the server and pull it once
  plan    the AI's steps for a fix, once an approver approved them (plans.py): each checked again,
          then run in order through the agent (config.set, or action.run for a restart)

One change at a time, oldest first. A change that was being carried out when
the puller stopped is tried again when it starts (they can all be repeated; a
plan skips the steps that already ran).
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from holmes_fleet import plans, settings
from holmes_fleet.client import FleetError
from holmes_fleet.puller import Puller
from holmes_fleet.settings import ChangeError
from holmes_fleet.sshkeys import SshKeyError, ensure_key, known_hosts_line, pick, scan
from holmes_fleet.store import NAME, Store, StoreError, parse_address

log = logging.getLogger("holmes_fleet.changes")

POLL = 1.0
MAX_WAITING = 50
FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
INSTALL = 'sh holmes_node/install.sh --key "{key}"'


def _insert(store: Store, server: str, kind: str, payload: Dict[str, Any], summary: str, by: str,
            now: Optional[float] = None) -> int:
    with store.tx() as db:
        waiting = db.execute("SELECT COUNT(*) AS n FROM changes WHERE status IN ('waiting','applying')").fetchone()
        if waiting["n"] >= MAX_WAITING:
            raise ChangeError(f"{waiting['n']} changes are already waiting; is the puller running?")
        return db.execute(
            "INSERT INTO changes (server, kind, payload, summary, requested_by, requested_at, status) "
            "VALUES (?,?,?,?,?,?, 'waiting')",
            (server, kind, json.dumps(payload), summary[:500], by, now or time.time())).lastrowid


def request_config(store: Store, name: str, patch: Any, by: str, now: Optional[float] = None) -> int:
    """Queue a rule or log-source change, after checking it against what the server last reported."""
    server = store.server(name)
    state = server.config
    if state is None:
        raise ChangeError(f"{name} has not reported its settings yet; they show up after its first pull")
    if state.get("error"):
        raise ChangeError(f"the config file on {name} is not valid, fix it there first: {state['error']}")
    if not state.get("remote_changes", True):
        raise ChangeError(f"{name} does not allow changes from the control plane (\"remote_changes\": false in "
                          f"{state.get('path') or 'its config file'}); change that file on the server instead")
    settings.apply(state.get("config") or {}, patch, state.get("defaults"))
    return _insert(store, name, "config", patch, settings.describe(patch), by, now)


def _new_server(store: Store, name: str, address: str) -> Dict[str, Any]:
    name = (name or "").strip().lower()
    if not NAME.match(name):
        raise ChangeError("a server name uses lowercase letters, digits, '-', '_' and '.' (e.g. web-01)")
    if store.query("SELECT 1 FROM servers WHERE name=?", (name,)):
        raise ChangeError(f"there is already a server named {name}")
    parsed = parse_address(address or "")
    return {"name": name, "user": parsed.user, "host": parsed.host, "port": parsed.port, "address": str(parsed)}


def request_scan(store: Store, name: str, address: str, by: str, now: Optional[float] = None) -> int:
    """Step 1 of adding a server: read its host keys (nothing is trusted yet)."""
    target = _new_server(store, name, address)
    return _insert(store, target["name"], "scan", target, f"read the host key of {target['address']}", by, now)


def request_add(store: Store, name: str, address: str, fingerprint: str, by: str,
                now: Optional[float] = None) -> int:
    """Step 2: an engineer compared the fingerprint; pin it, add the server, pull it once."""
    target = _new_server(store, name, address)
    fingerprint = (fingerprint or "").strip()
    if not FINGERPRINT.match(fingerprint):
        raise ChangeError("the fingerprint looks like SHA256:… (what ssh-keygen -lf shows on the server)")
    target["fingerprint"] = fingerprint
    return _insert(store, target["name"], "add", target, f"add {target['name']} ({target['address']})", by, now)


def change_json(row: Any) -> Dict[str, Any]:
    out = {k: row[k] for k in ("id", "server", "kind", "summary", "requested_by", "requested_at", "status",
                               "error", "done_at")}
    out["result"] = json.loads(row["result"]) if row["result"] else None
    return out


def get(store: Store, change_id: int) -> Optional[Dict[str, Any]]:
    rows = store.query("SELECT * FROM changes WHERE id=?", (change_id,))
    return change_json(rows[0]) if rows else None


def listing(store: Store, server: str, limit: int = 20) -> List[Dict[str, Any]]:
    rows = store.query("SELECT * FROM changes WHERE server=? AND kind='config' ORDER BY id DESC LIMIT ?",
                       (server, limit))
    return [change_json(r) for r in rows]


def recover(store: Store) -> int:
    """Changes cut off by a restart are tried again (all of them can be repeated safely)."""
    with store.tx() as db:
        return db.execute("UPDATE changes SET status='waiting' WHERE status='applying'").rowcount


class Applier:
    def __init__(self, store: Store, puller: Optional[Puller] = None,
                 scanner: Callable[[str, int], Any] = scan, clock: Callable[[], float] = time.time) -> None:
        self.store = store
        self.puller = puller or Puller(store)
        self.scanner = scanner
        self.clock = clock

    def _take(self) -> Optional[Any]:
        with self.store.tx() as db:
            row = db.execute("SELECT * FROM changes WHERE status='waiting' ORDER BY id LIMIT 1").fetchone()
            if row is not None:
                db.execute("UPDATE changes SET status='applying' WHERE id=?", (row["id"],))
        return row

    def _finish(self, change_id: int, status: str, result: Optional[Dict[str, Any]] = None,
                error: Optional[str] = None) -> None:
        with self.store.tx() as db:
            db.execute("UPDATE changes SET status=?, result=?, error=?, done_at=? WHERE id=?",
                       (status, json.dumps(result) if result is not None else None,
                        error[:2000] if error else None, self.clock(), change_id))

    def run_once(self) -> bool:
        """Carry out the oldest waiting change; False if there was none."""
        row = self._take()
        if row is None:
            return False
        payload = json.loads(row["payload"])
        try:
            if row["kind"] == "config":
                result = self._config(row["server"], payload)
            elif row["kind"] == "scan":
                result = self._scan(payload)
            elif row["kind"] == "add":
                result = self._add(payload)
            elif row["kind"] == "plan":
                result = self._plan(int(payload["plan"]))
            else:
                raise ChangeError(f"unknown kind of change {row['kind']!r}")
        except (ChangeError, StoreError, SshKeyError, FleetError) as e:
            log.warning("change #%d (%s) failed: %s", row["id"], row["summary"], e)
            self._failed(row, payload, str(e))
            return True
        except Exception as e:  # recorded, so the engineer sees it, and the next change still runs
            log.exception("change #%d (%s)", row["id"], row["summary"])
            self._failed(row, payload, f"{type(e).__name__}: {e}")
            return True
        log.info("change #%d done (asked for by %s): %s", row["id"], row["requested_by"], row["summary"])
        self._finish(row["id"], "done", result)
        return True

    def _failed(self, row: Any, payload: Dict[str, Any], error: str) -> None:
        self._finish(row["id"], "failed", error=error)
        if row["kind"] == "plan":  # a plan must never stay "applying" with nothing running it
            try:
                plans.abort(self.store, int(payload["plan"]), error, now=self.clock())
            except Exception:
                log.exception("change #%d: marking its plan failed", row["id"])

    def _config(self, name: str, patch: Dict[str, Any]) -> Dict[str, Any]:
        server = self.store.server(name)
        with self.puller.connect(server) as conn:
            state = settings.clean_state(conn.call("config.get"))
            if state["error"]:
                raise ChangeError(f"the config file on {name} is not valid, fix it there first: {state['error']}")
            if not state["remote_changes"]:
                raise ChangeError(f"{name} does not allow changes from the control plane (\"remote_changes\": "
                                  f"false in {state['path'] or 'its config file'})")
            new = settings.apply(state["config"], patch, state["defaults"])
            saved = conn.call("config.set", {"config": new})
            state = settings.clean_state(conn.call("config.get"))
            inventory = conn.call("inventory")
        now = self.clock()
        fields: Dict[str, Any] = {"config": state, "config_at": now}
        if isinstance(inventory, dict):
            fields.update(inventory=inventory, inventory_at=now)
        self.store.update_server(name, **fields)
        note = saved.get("note") if isinstance(saved, dict) else None
        return {"note": str(note or "the agent applies it within one check")[:200]}

    def _plan(self, plan_id: int) -> Dict[str, Any]:
        """Run an approved plan's steps in order; the first that fails stops the rest."""
        plan = plans.start_run(self.store, plan_id, now=self.clock())
        if plan is None or plan["status"] == "cancelled":
            return {"steps": 0, "note": "cancelled before it ran" if plan else "its incident was deleted"}
        if plan["status"] != "applying":
            raise ChangeError(plan["error"] or f"plan #{plan_id} is {plan['status']}, not approved")
        steps = json.loads(plan["steps"])
        error = None
        for i, step in enumerate(steps):
            if step.get("result"):
                continue  # ran before a restart of the puller
            if step.get("kind") == "restart" and step.get("started") and not step.get("error"):
                # the puller stopped while this restart was under way: it may well have happened, and asking
                # again would only meet the agent's cooldown; say so instead of guessing
                step["error"] = ("the control plane stopped while this restart was under way, so whether it "
                                 "happened is not known: look at the app")
                error = f"step {i + 1} ({step['summary']}): {step['error']}"
                break
            if step.get("kind") == "restart":
                step["started"] = self.clock()
            plans.save_steps(self.store, plan_id, steps, f"step {i + 1} of {len(steps)}: {step['summary']}")
            try:
                step = plans.recheck(self.store, step)  # the server as it is now, not as it was at approval
                if step["kind"] == "setting":
                    note = self._config(step["server"], step["patch"])["note"]
                    step["result"] = f"saved; {note}"
                else:
                    server = self.store.server(step["server"])
                    with self.puller.connect(server) as conn:
                        done = conn.call("action.run", {"action": "restart", "app": step["app"]}, timeout=120)
                        inventory = conn.call("inventory")
                    if isinstance(inventory, dict):
                        self.store.update_server(server.name, inventory=inventory, inventory_at=self.clock())
                    detail = str((done or {}).get("detail") or "restarted")[:300] if isinstance(done, dict) else ""
                    if isinstance(done, dict) and done.get("ok") is False:
                        raise ChangeError(detail or "it is not running after the restart")
                    step["result"] = detail or "restarted"
                steps[i] = step
            except Exception as e:  # anything: recorded on the plan and its incident, and the rest is not run
                if not isinstance(e, (ChangeError, StoreError, FleetError, plans.PlanError)):
                    log.exception("plan #%d, step %d", plan_id, i + 1)
                step["error"] = str(e)[:1000]
                steps[i] = step
                error = f"step {i + 1} ({step['summary']}): {e}"
                break
            plans.save_steps(self.store, plan_id, steps, None)
        plans.finish_run(self.store, plan_id, steps, error, now=self.clock())
        if error:
            raise ChangeError(error)
        return {"steps": len(steps)}

    def _scan(self, target: Dict[str, Any]) -> Dict[str, Any]:
        keys = self.scanner(target["host"], target["port"])
        best = pick(keys)
        return {"keys": [{"type": k.key_type, "label": k.label, "fingerprint": k.fingerprint} for k in keys],
                "fingerprint": best.fingerprint if best else None,
                "compare": f"ssh-keygen -lf /etc/ssh/ssh_host_{best.label.lower()}_key.pub" if best else None}

    def _add(self, target: Dict[str, Any]) -> Dict[str, Any]:
        name = target["name"]
        address = parse_address(target["address"])
        keys = self.scanner(address.host, address.port)
        key = pick(keys, target["fingerprint"])
        if key is None:
            found = ", ".join(f"{k.label} {k.fingerprint}" for k in keys)
            raise ChangeError(f"{address.host}:{address.port} no longer presents {target['fingerprint']} "
                              f"(it presents: {found}). Not trusted: check the server and start again")
        public = ensure_key(self.store.key_path)
        existing = self.store.query("SELECT fingerprint FROM servers WHERE name=?", (name,))
        if existing and existing[0]["fingerprint"] != key.fingerprint:
            raise ChangeError(f"there is already a server named {name}")
        if not existing:  # else: added before a restart cut this change off
            self.store.add_server(name, address, known_hosts_line(name, key), key.fingerprint)
        result = self.puller.pull(name)
        out: Dict[str, Any] = {"connected": result.ok, "signals": result.new_signals,
                               "error": result.error, "error_kind": result.error_kind}
        if result.ok:
            s = self.store.server(name)
            out.update(agent_version=s.agent_version, hostname=s.hostname,
                       apps=sum(1 for a in (s.inventory or {}).get("apps", []) if a.get("role") == "app"))
        elif result.error_kind == "auth":
            out["install"] = INSTALL.format(key=public)
        return out

    def run(self, stop: Optional[threading.Event] = None) -> None:
        stop = stop or threading.Event()
        again = recover(self.store)
        if again:
            log.info("%d change(s) cut off by a restart: trying again", again)
        while not stop.is_set():
            try:
                if self.run_once():
                    continue
            except Exception:  # the store itself failed; keep the thread alive
                log.exception("carrying out changes")
            stop.wait(POLL)
