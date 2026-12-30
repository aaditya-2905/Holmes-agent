"""holmes-fleet command line.

  holmes-fleet                         every server at a glance, open incidents
  holmes-fleet incidents [--all]       open incidents (--all: also resolved)
  holmes-fleet incident N              one incident: AI report, timeline, evidence
  holmes-fleet investigate N           have the AI investigate it now (high/critical ones: automatic)
  holmes-fleet ack N / resolve N       someone is on it / it's fixed (reopens if it comes back)
  holmes-fleet delete N                delete an incident with its evidence
  holmes-fleet add NAME USER@HOST      add a server (checks and pins its host key)
  holmes-fleet run                     keep pulling from all servers (every 30 s)
  holmes-fleet pull [NAME]             pull once now
  holmes-fleet signals [NAME]          what the servers detected
  holmes-fleet show SIGNAL             one signal with its evidence files
  holmes-fleet key                     the control plane's public key, for install.sh
  holmes-fleet trust NAME              re-pin a server's host key after a reinstall
  holmes-fleet remove NAME             stop watching a server
  holmes-fleet ui                      the web UI (http://127.0.0.1:8090)
  holmes-fleet user add NAME           a UI login (also: user password NAME, user remove NAME, user list)
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import signal
import sys
import tarfile
import threading
import time
from typing import List, Optional

from holmes_fleet import __version__
from holmes_fleet import changes, incidents, investigations, looks, users, web
from holmes_fleet.client import Address, FleetError, command_name
from holmes_fleet.incidents import IncidentEngine
from holmes_fleet.puller import Puller, PullResult
from holmes_fleet.sshkeys import SshKeyError, ensure_key, known_hosts_line, pick, scan
from holmes_fleet.store import Server, Store, StoreError, default_home, export_to, import_from, parse_address

STALE = 120.0  # a running puller writes its status every pull


# ------------------------------------------------------------------ helpers


def _ago(ts: Optional[float], now: Optional[float] = None) -> str:
    if not ts:
        return "never"
    seconds = max(0, int((now or time.time()) - ts))
    if seconds < 90:
        return f"{seconds}s ago"
    if seconds < 5400:
        return f"{seconds // 60} min ago"
    if seconds < 172800:
        return f"{seconds // 3600} h ago"
    return f"{seconds // 86400} days ago"


def _for(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 90:
        return f"{seconds}s"
    if seconds < 5400:
        return f"{seconds // 60} min"
    if seconds < 172800:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} days"


def _table(rows: List[List[str]], out) -> None:
    if not rows:
        return
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        out.write("  " + "  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip() + "\n")


def _confirm(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    try:
        return input(question).strip().lower() in ("y", "yes")
    except EOFError:
        return False


def C() -> str:
    return command_name()


def _start_hint() -> str:
    return os.environ.get("HOLMES_FLEET_START") or f"{C()} run"


def _ai_start_hint() -> str:
    return os.environ.get("HOLMES_FLEET_AI_START") or "python3 -m holmes_fleet.investigator"


def _ai_setup_hint() -> str:
    return (os.environ.get("HOLMES_FLEET_AI_SETUP")
            or "set MODEL and the provider's API key (e.g. ANTHROPIC_API_KEY) for the investigator, then restart it")


def _ai_line(store: Store, now: float) -> str:
    status = investigations.read_status(store, now)
    if status is None:
        return f"NOT RUNNING · start it with:  {_ai_start_hint()}"
    if not status.get("configured"):
        return f"NOT SET UP ({status.get('problem') or 'no model'}) · {_ai_setup_hint()}"
    count, cost = investigations.spent(store, now)
    line = f"{status.get('model')} · {count} investigation(s) in the last 24 h" + (f", ${cost:.2f}" if cost else "")
    if status.get("busy"):
        line += f" · investigating #{status['busy']} now"
    if status.get("paused"):
        line += f"\n            automatic investigations wait: {status['paused']}"
    return line


def _ui_line(store: Store, now: float) -> str:
    status = web.read_status(store, now)
    if status is None:
        return f"NOT RUNNING · start it with:  {os.environ.get('HOLMES_FLEET_UI_START') or C() + ' ui'}"
    count = users.count(store)
    who = f"{count} user(s)" if count else f"no users yet, add one:  {C()} user add NAME"
    return f"{status.get('url')} · {who}"


def _status_path(store: Store) -> str:
    return os.path.join(store.home, "puller.json")


def _write_status(store: Store, results: List[PullResult]) -> None:
    tmp = _status_path(store) + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"pid": os.getpid(), "ts": time.time(), "servers": len(results)}, f)
    os.replace(tmp, _status_path(store))


def _puller_running(store: Store) -> Optional[float]:
    try:
        with open(_status_path(store)) as f:
            status = json.load(f)
        pid, ts = int(status["pid"]), float(status["ts"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return None
    except PermissionError:
        pass
    return ts if time.time() - ts < STALE else None


def _short_rule(row) -> str:
    text = row["rule"].replace("_", " ")
    if row["status"] == "resolved":
        text += " (resolved)"
    elif row["repeat_of"]:
        text += " (repeat)"
    return text


def _signal_row(row) -> List[str]:
    return [time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["ts"])), row["server"], row["severity"],
            _short_rule(row), row["subject_name"], row["message"][:100], row["id"]]


def _server_state(s: Server, now: float) -> str:
    if s.last_attempt_at is None:
        return "not pulled yet"
    if s.error_kind:
        label = {"unreachable": "UNREACHABLE", "auth": "KEY REFUSED", "host_key": "HOST KEY CHANGED",
                 "agent": "AGENT PROBLEM", "protocol": "AGENT PROBLEM"}.get(s.error_kind, "ERROR")
        since = s.unreachable_since or s.last_attempt_at
        return f"{label} for {_for(now - since)}"
    return "ok"


# ----------------------------------------------------------------- commands


def overview(store: Store, out=None) -> int:
    out = out or sys.stdout
    now = time.time()
    servers = store.servers()
    out.write(f"holmes-fleet {__version__} · {len(servers)} server(s) · data in {store.home}\n\n")
    if not servers:
        out.write(f"  AI:       {_ai_line(store, now)}\n")
        out.write(f"  UI:       {_ui_line(store, now)}\n\n")
        if C() == "./fleet":
            out.write("No servers yet. Install the agent on one and add it, with your own login there:\n"
                      "  ./fleet install web-01 you@10.0.0.5\n"
                      "(agent installed already:  ./fleet add web-01 holmes@10.0.0.5)\n")
        else:
            out.write(f"No servers yet. Add the first one:\n  {C()} add web-01 holmes@10.0.0.5\n")
        return 0
    running = _puller_running(store)
    if running:
        out.write(f"  Pulling:  running · last round {_ago(running, now)}\n")
    else:
        out.write(f"  Pulling:  NOT RUNNING · start it with:  {_start_hint()}\n")
    out.write(f"  AI:       {_ai_line(store, now)}\n")
    out.write(f"  UI:       {_ui_line(store, now)}\n\n")
    active = incidents.listing(store)
    per_server: dict = {}
    for inc in active:
        per_server[inc["server"]] = per_server.get(inc["server"], 0) + 1
    rows = [["SERVER", "ADDRESS", "STATUS", "WATCHER", "APPS", "INCIDENTS", "LAST PULL"]]
    for s in servers:
        apps = "-"
        if s.inventory:
            apps = str(sum(1 for a in s.inventory.get("apps", []) if a.get("role") == "app" and not a.get("ignored")))
        watcher = (s.watcher or {}).get("state", "-")
        if watcher == "not running":
            watcher = "NOT RUNNING"
        rows.append([s.name, str(s.address), _server_state(s, now), watcher, apps,
                     str(per_server.get(s.name, 0)), _ago(s.last_ok_at, now)])
    _table(rows, out)
    problems = [s for s in servers if s.last_error]
    if problems:
        out.write("\n")
        for s in problems:
            out.write(f"  {s.name}: {s.last_error}\n")
    missed = [s for s in servers if s.missed_signals]
    for s in missed:
        out.write(f"  {s.name}: {s.missed_signals} signal(s) were lost on the server before they could be pulled\n")
    out.write("\n")
    if active:
        out.write(f"  OPEN INCIDENTS ({len(active)})\n")
        _incident_table(active, out, now)
        out.write(f"\nOne incident:  {C()} incident <#>    All, also resolved:  {C()} incidents --all\n")
    else:
        out.write("  Open incidents: none\n")
        out.write(f"\nPast incidents:  {C()} incidents --all\n")
    return 0


def _incident_table(rows, out, now: float) -> None:
    table = [["#", "SEVERITY", "STATUS", "TITLE", "SINCE", "SIGNALS"]]
    for inc in rows:
        status = inc["status"]
        if status == "open" and inc["investigation"] in ("wanted", "queued"):
            status = "open, AI queued"
        elif status == "open" and inc["investigation"] == "failed":
            status = "open, AI failed"
        elif status == "investigated":
            status = "AI report ready"
        if inc["reopen_count"]:
            status += f" (reopened {inc['reopen_count']}x)"
        table.append([str(inc["id"]), inc["severity"], status, inc["title"][:90],
                      _ago(inc["opened_at"], now), str(inc["signal_count"])])
    _table(table, out)


def _install_hint(store: Store, server: Server, out) -> None:
    public = ensure_key(store.key_path)
    out.write(
        f"\n{server.name} does not accept the control plane yet. On {server.address.host}, copy the holmes_node\n"
        f"folder there and, as the user {server.address.user}, run:\n\n"
        f"  sh holmes_node/install.sh --key \"{public}\"\n\n"
        f"Then check:  {C()} pull {server.name}\n"
    )


def _pin(name: str, address: Address, fingerprint: Optional[str], assume_yes: bool, out):
    keys = scan(address.host, address.port)
    key = pick(keys, fingerprint)
    if fingerprint:
        if key is None:
            found = ", ".join(f"{k.label} {k.fingerprint}" for k in keys)
            raise SshKeyError(f"{address.host}:{address.port} does NOT present {fingerprint} (it presents: {found}). "
                              "Not trusted: check the address, or the fingerprint you were given")
        return key
    assert key is not None
    out.write(f"{name} ({address.host}:{address.port}) presents this host key:\n\n"
              f"  {key.label}  {key.fingerprint}\n\n"
              f"Compare it on the server (any admin login):\n"
              f"  ssh-keygen -lf /etc/ssh/ssh_host_{key.label.lower()}_key.pub\n\n")
    if assume_yes:
        out.write("Trusted without checking (--yes).\n")
        return key
    if not sys.stdin.isatty():
        raise SshKeyError("not trusted: confirm it in a terminal, or pass --fingerprint SHA256:... "
                          "(what ssh-keygen -lf shows on the server)")
    if not _confirm("Is it the same? [y/N] "):
        raise SshKeyError("not trusted; nothing was added")
    return key


def cmd_add(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    address = parse_address(args.address)
    name = args.name
    if any(s.name == name for s in store.servers()):
        raise StoreError(f"there is already a server named {name} ({C()} remove {name} first)")
    ensure_key(store.key_path)
    key = _pin(name, address, args.fingerprint, args.yes, out)
    server = store.add_server(name, address, known_hosts_line(name, key), key.fingerprint)
    out.write(f"Added {name} ({address}), host key pinned.\n")
    result = Puller(store).pull(name)
    IncidentEngine(store).process()
    if result.ok:
        s = store.server(name)
        apps = sum(1 for a in (s.inventory or {}).get("apps", []) if a.get("role") == "app")
        out.write(f"Connected: holmes-node {s.agent_version} on {s.hostname}, watcher "
                  f"{(s.watcher or {}).get('state', '?')}, {apps} apps, {result.new_signals} signal(s) pulled.\n")
        if _puller_running(store):
            out.write("The running puller keeps it up to date from now on.\n")
        else:
            out.write(f"Keep it up to date with:  {_start_hint()}\n")
    elif result.error_kind == "auth":
        _install_hint(store, server, out)
    else:
        out.write(f"Not connected yet: {result.error}\nTry again with:  {C()} pull {name}\n")
    return 0


def cmd_trust(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    server = store.server(args.name)
    out.write(f"Pinned now: {server.fingerprint}\n")
    key = _pin(server.name, server.address, args.fingerprint, args.yes, out)
    if key.fingerprint == server.fingerprint:
        out.write("The server presents the pinned key; nothing changed.\n")
        return 0
    store.set_host_key(server.name, known_hosts_line(server.name, key), key.fingerprint)
    out.write(f"{server.name}: new host key pinned ({key.fingerprint}).\n")
    return 0


def cmd_remove(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    server = store.server(args.name)
    what = "and DELETE all its signals and evidence" if args.delete_data else "(its signals and evidence are kept)"
    if not args.yes and not _confirm(f"Stop watching {server.name} {what}? [y/N] "):
        out.write("Nothing changed." + ("" if sys.stdin.isatty() else " Pass --yes to confirm.") + "\n")
        return 1
    store.remove_server(server.name, args.delete_data)
    out.write(f"Removed {server.name}.\n")
    return 0


def _print_results(results: List[PullResult], out) -> int:
    failed = 0
    for r in results:
        if r.ok:
            out.write(f"  {r.server}: ok, {r.new_signals} new signal(s), {r.evidence_files} evidence file(s)\n")
        else:
            failed += 1
            out.write(f"  {r.server}: {r.error}\n")
        for note in r.notes:
            out.write(f"    note: {note}\n")
    return 1 if failed else 0


def cmd_pull(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    names = [store.server(args.name).name] if args.name else None
    results = Puller(store).pull_all(names)
    IncidentEngine(store).process()
    if not results:
        out.write(f"No servers yet. Add one:  {C()} add web-01 holmes@10.0.0.5\n")
        return 0
    return _print_results(results, out)


def cmd_run(store: Store, args: argparse.Namespace) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    interval = max(5.0, args.interval)
    logging.getLogger("holmes_fleet").info("pulling every server every %.0fs (servers added later included); "
                                           "data in %s", interval, store.home)
    engine = IncidentEngine(store)
    log = logging.getLogger("holmes_fleet")

    def after_round(results: List[PullResult]) -> None:
        changed = engine.process()
        for incident_id in changed.opened:
            inc = incidents.get(store, incident_id)
            log.warning("incident #%d opened (%s): %s", incident_id, inc["severity"], inc["title"])
        for incident_id in changed.reopened:
            log.warning("incident #%d reopened: %s", incident_id, incidents.get(store, incident_id)["title"])
        for incident_id in changed.resolved:
            log.info("incident #%d resolved automatically", incident_id)
        _write_status(store, results)

    puller = Puller(store)
    try:
        ensure_key(store.key_path)  # servers added from the UI need it for the agent's install command
    except SshKeyError as e:
        log.warning("%s", e)
    applier = threading.Thread(target=changes.Applier(store, puller).run, args=(stop,), name="changes", daemon=True)
    applier.start()
    # the UI's looks have their own thread and sessions: a plan's restart (up to 2 min) doesn't hold them up
    looker = threading.Thread(target=looks.Looker(store, puller).run, args=(stop,), name="looks", daemon=True)
    looker.start()
    puller.run(stop, interval=interval, on_cycle=after_round)
    applier.join(timeout=30)
    looker.join(timeout=10)
    return 0


def cmd_signals(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    if args.name:
        store.server(args.name)
    rows = store.signals(args.name, limit=args.limit)
    if args.json:
        for r in rows:
            item = dict(r)
            item["data"] = json.loads(item["data"])
            out.write(json.dumps(item) + "\n")
        return 0
    if not rows:
        out.write("Nothing detected yet.\n")
        return 0
    _table([["TIME", "SERVER", "SEVERITY", "WHAT", "APP / HOST", "DETAILS", "ID"]] + [_signal_row(r) for r in rows], out)
    return 0


def cmd_show(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    rows = store.find_signal(args.id)
    if not rows:
        sys.stderr.write(f"holmes-fleet: no signal {args.id!r}; see: {C()} signals\n")
        return 1
    if len(rows) > 1:
        out.write("More than one signal starts with that; be more specific:\n")
        _table([_signal_row(r) for r in rows], out)
        return 1
    r = rows[0]
    data = json.loads(r["data"])
    out.write(f"{_short_rule(r)} · {r['severity']} · {r['server']} · {r['subject_name']}\n")
    out.write(f"  {r['message']}\n\n")
    facts = [("when", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))), ("id", r["id"]),
             ("subject", f"{r['subject_kind']} {r['subject_id']}"),
             ("value", "" if data.get("value") is None else f"{data['value']:g}"),
             ("threshold", "" if data.get("threshold") is None else f"{data['threshold']:g}"),
             ("repeat of", r["repeat_of"] or "")]
    for key, value in facts:
        if value:
            out.write(f"  {key + ':':<12}{value}\n")
    details = data.get("details") or {}
    if details:
        out.write("  details:    " + json.dumps(details, default=str)[:500] + "\n")
    out.write("\n  EVIDENCE\n")
    directory = store.evidence_dir(r["server"], r["id"])
    if r["evidence"] == "none":
        out.write("    none captured (repeats and resolved alerts don't capture evidence)\n")
    elif r["evidence"] == "gone":
        out.write("    deleted on the server before it could be pulled\n")
    elif not os.path.isdir(directory):
        out.write("    not pulled yet\n")
    else:
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".part"):
                out.write(f"    {os.path.join(directory, name)}  ({os.path.getsize(os.path.join(directory, name))} bytes)\n")
        if r["evidence"] == "pending":
            out.write("    (still syncing: logs from after the event arrive within a few minutes)\n")
    return 0


def cmd_incidents(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    if args.server:
        store.server(args.server)
    rows = incidents.listing(store, include_resolved=args.all, server=args.server, limit=args.limit)
    if not rows:
        out.write("No open incidents." + ("" if args.all else f"  Past ones:  {C()} incidents --all") + "\n")
        return 0
    _incident_table(rows, out, time.time())
    out.write(f"\nOne incident:  {C()} incident <#>\n")
    return 0


def _incident(store: Store, ident: str):
    try:
        number = int(ident.lstrip("#"))
    except ValueError:
        raise StoreError(f"{ident!r} is not an incident number; see: {C()} incidents") from None
    inc = incidents.get(store, number)
    if inc is None:
        raise StoreError(f"no incident #{number}; see: {C()} incidents --all")
    return inc


def _when(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def cmd_incident(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    inc = _incident(store, args.id)
    out.write(f"#{inc['id']}  {inc['title']}\n")
    status = inc["status"]
    if inc["status"] == "resolved":
        how = {"auto": "automatically", "noise": "as noise: its alerts are muted"}.get(inc["resolved_by"],
                                                                                      "by an engineer")
        status += f" ({how}, {_when(inc['resolved_at'])})"
    facts = [
        ("severity", inc["severity"]), ("status", status), ("server", inc["server"]),
        ("affects", ", ".join(f"{k} {n}" if k != "host" else "the host" for k, _, n in json.loads(inc["subjects"]))),
        ("kind", ", ".join(json.loads(inc["categories"]))),
        ("started", _when(inc["opened_at"])), ("last signal", _when(inc["last_signal_at"])),
        ("still firing", ", ".join(f.split(":", 1)[0].replace("_", " ") for f in json.loads(inc["firing"]))),
        ("reopened", f"{inc['reopen_count']} time(s)" if inc["reopen_count"] else ""),
        ("AI", _investigation_state(store, inc)),
    ]
    for key, value in facts:
        if value:
            out.write(f"  {key + ':':<15}{value}\n")
    report = investigations.latest_report(store, inc["id"])
    if report is not None:
        _print_report(report, out)
    out.write("\n  TIMELINE\n")
    _table([[_when(e["ts"]), e["kind"], e["text"][:140]] for e in incidents.timeline(store, inc["id"])], out)
    sigs = incidents.signals_of(store, inc["id"])
    files = [(sig, incidents.evidence_files(store, sig)) for sig in sigs]
    files = [(sig, f) for sig, f in files if f]
    out.write("\n  EVIDENCE\n")
    if not files:
        pending = any(sig["evidence"] == "pending" for sig in sigs)
        out.write("    not pulled yet\n" if pending else "    none captured for these signals\n")
    for sig, paths in files:
        out.write(f"    {sig['rule'].replace('_', ' ')} at {_when(sig['ts'])}:\n")
        for path in paths:
            out.write(f"      {path}\n")
    again = "investigate again" if report is not None else "investigate"
    out.write(f"\n  {C()} ack {inc['id']}   ·   {C()} resolve {inc['id']}   ·   {C()} delete {inc['id']}"
              f"   ·   {C()} investigate {inc['id']} ({again})\n")
    return 0


def _investigation_state(store: Store, inc) -> str:
    state = inc["investigation"]
    last = investigations.latest(store, inc["id"])
    status = investigations.read_status(store)
    waiting = ""
    if state in ("wanted", "queued"):
        if status is None:
            waiting = f" (the investigator is not running: {_ai_start_hint()})"
        elif not status.get("configured"):
            waiting = f" (AI is not set up: {_ai_setup_hint()})"
        elif state == "wanted" and status.get("paused"):
            waiting = f" ({status['paused']})"
    if state == "wanted":
        return "automatic: starts once the evidence is in, a few minutes after it opened" + waiting
    if state == "queued":
        return "queued" + waiting
    if state == "running" and last is not None:
        return f"investigating since {_ago(last['started_at'])}"
    if state == "failed" and last is not None:
        return f"failed: {last['error']}  (try again: {C()} investigate {inc['id']})"
    if state == "done":
        return "report below"
    if inc["category"] == "connectivity":
        return f"not automatic for unreachable servers; ask:  {C()} investigate {inc['id']}"
    if inc["category"] == "monitoring":
        return f"not automatic when the watcher stopped (start it again); ask:  {C()} investigate {inc['id']}"
    return f"not automatic for {inc['severity']} incidents; ask:  {C()} investigate {inc['id']}"


def _took(seconds: Optional[float]) -> str:
    if seconds is None:
        return "?"
    seconds = int(seconds)
    return f"{seconds}s" if seconds < 90 else f"{seconds // 60} min {seconds % 60}s"


def _print_report(inv, out) -> None:
    who = "automatic" if inv["trigger"] == "auto" else "asked for by an engineer"
    facts = [who, inv["model"] or "?", _when(inv["finished_at"]), f"took {_took(inv['finished_at'] - inv['started_at'])}"]
    if inv["cost"]:
        facts.append(f"${inv['cost']:.2f}")
    facts.append(f"{len(json.loads(inv['tool_calls']))} tool call(s)")
    out.write(f"\n  AI REPORT  ({' · '.join(facts)})\n\n")
    for line in (inv["report"] or "").splitlines():
        out.write(("    " + line).rstrip() + "\n")


def cmd_investigate(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    inc = _incident(store, args.id)
    result = investigations.request(store, inc["id"])
    number = inc["id"]
    out.write({"running": f"#{number} is being investigated right now.\n",
               "already queued": f"#{number} is already waiting for the AI.\n"}.get(
        result, f"#{number} is queued for the AI.\n"))
    status = investigations.read_status(store)
    if status is None:
        out.write(f"The investigator is not running, so it waits. Start it with:  {_ai_start_hint()}\n")
        return 0
    if not status.get("configured"):
        out.write(f"AI is not set up ({status.get('problem') or 'no model'}), so it waits: {_ai_setup_hint()}\n")
        return 0
    if args.no_wait or not (sys.stdin.isatty() and sys.stdout.isatty()):
        out.write(f"The report will be in:  {C()} incident {number}\n")
        return 0
    job = investigations.latest(store, number)
    started = time.time()
    try:
        while job is not None and job["status"] in ("queued", "running"):
            phase = "waiting for its turn" if job["status"] == "queued" else "investigating"
            out.write(f"\r  {phase}... {_took(time.time() - started)}  (Ctrl-C stops waiting; the AI carries on)  ")
            out.flush()
            time.sleep(2)
            job = store.query("SELECT * FROM investigations WHERE id=?", (job["id"],))[0]
    except KeyboardInterrupt:
        out.write(f"\nStopped waiting. The report will be in:  {C()} incident {number}\n")
        return 0
    out.write("\r" + " " * 90 + "\r")
    if job is None or job["status"] != "done":
        out.write(f"The investigation failed: {job['error'] if job is not None else 'unknown'}\n")
        return 1
    _print_report(job, out)
    out.write(f"\n  Everything about #{number}:  {C()} incident {number}\n")
    return 0


def cmd_ack(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    inc = _incident(store, args.id)
    result = incidents.acknowledge(store, inc["id"])
    out.write({"acknowledged": f"#{inc['id']} acknowledged.\n",
               "resolved": f"#{inc['id']} is already resolved.\n"}.get(result, f"#{inc['id']} was already {result}.\n"))
    return 0


def cmd_resolve(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    inc = _incident(store, args.id)
    result = incidents.resolve(store, inc["id"])
    out.write(f"#{inc['id']} resolved. If the problem comes back, it reopens.\n" if result == "resolved"
              and inc["status"] != "resolved" else f"#{inc['id']} was already resolved.\n")
    return 0


def cmd_delete(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    found = [_incident(store, i) for i in args.ids]
    names = ", ".join(f"#{i['id']}" for i in found)
    if not args.yes and not _confirm(f"Delete {names} with their signals and evidence, for good? [y/N] "):
        out.write("Nothing deleted." + ("" if sys.stdin.isatty() else " Pass --yes to confirm.") + "\n")
        return 1
    incidents.delete(store, [i["id"] for i in found])
    out.write(f"Deleted {names}.\n")
    return 0


def _new_password(name: str) -> str:
    if not sys.stdin.isatty():  # scripts: the password is the first line of stdin
        return sys.stdin.readline().rstrip("\n")
    while True:
        first = getpass.getpass(f"Password for {name} (at least {users.MIN_PASSWORD} characters): ")
        try:
            users.check_password_rules(first)
        except StoreError as e:
            sys.stderr.write(f"{e}\n")
            continue
        if getpass.getpass("Again: ") == first:
            return first
        sys.stderr.write("They don't match; try again.\n")


def cmd_user(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    if args.action == "list":
        rows = users.listing(store)
        if not rows:
            out.write(f"No users yet. Add one:  {C()} user add NAME\n")
            return 0
        _table([["USER", "ADDED", "LAST LOGIN", "LOGGED IN", "APPROVES AI FIXES"]] + [
            [r["name"], _ago(r["created_at"]), _ago(r["last_login_at"]), "yes" if r["sessions"] else "no",
             "yes" if r["approver"] else "no"]
            for r in rows], out)
        return 0
    if not args.name:
        raise StoreError(f"which user?  {C()} user {args.action} NAME")
    name = args.name.lower()
    if args.action == "add":
        if not users.NAME.match(name):
            raise StoreError("user names use lowercase letters, digits, '.', '_', '-' and '@' (e.g. alice)")
        if store.query("SELECT 1 FROM users WHERE name=?", (name,)):
            raise StoreError(f"there is already a user named {name}; to change the password:  "
                             f"{C()} user password {name}")
        users.add(store, name, _new_password(name))
        status = web.read_status(store)
        out.write(f"Added {name}." + (f" Log in at {status.get('url')}" if status else "") + "\n")
    elif args.action == "password":
        if not store.query("SELECT 1 FROM users WHERE name=?", (name,)):
            raise StoreError(f"no user named {name!r}; see:  {C()} user list")
        users.set_password(store, name, _new_password(name))
        out.write(f"Changed the password of {name}; their sessions were logged out.\n")
    elif args.action == "remove":
        users.remove(store, name)
        out.write(f"Removed {name}; their sessions were logged out.\n")
    elif args.action == "approver":
        users.set_approver(store, name, not args.off)
        out.write(f"{name} can now approve the AI's fixes (restarts and alert settings on a server).\n" if not args.off
                  else f"{name} can no longer approve the AI's fixes.\n")
    return 0


def cmd_ui(store: Store, args: argparse.Namespace, out=None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    return web.serve(store, args.listen)


def cmd_key(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    public = ensure_key(store.key_path)
    out.write(f"{public}\n\nOn each server, as the user that runs the agent:\n"
              f"  sh holmes_node/install.sh --key \"{public}\"\n")
    return 0


def cmd_call(store: Store, args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    server = store.server(args.name)
    params = json.loads(args.params) if args.params else {}
    with Puller(store).ssh_connection(server) as conn:
        result = conn.call(args.method, params)
    out.write(json.dumps(result, indent=2, default=str) + "\n")
    return 0


def cmd_export(store: Store, args: argparse.Namespace) -> int:
    if sys.stdout.isatty():
        sys.stderr.write(f"holmes-fleet: send it to a file:  {C()} export > holmes-fleet-backup.tar.gz\n")
        return 1
    export_to(store, sys.stdout.buffer)
    sys.stdout.buffer.flush()
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="holmes-fleet", description="The Holmes control plane: watches your servers.",
                                     epilog="With no command: every server at a glance.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--home", help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="cmd", metavar="COMMAND")

    add = sub.add_parser("add", help="add a server (checks and pins its host key)")
    add.add_argument("name", help="a short name, e.g. web-01")
    add.add_argument("address", help="USER@HOST or USER@HOST:PORT; USER runs the agent there, e.g. holmes@10.0.0.5")
    add.add_argument("--fingerprint", help="the host key fingerprint to expect (SHA256:...), instead of asking")
    add.add_argument("--yes", action="store_true", help=argparse.SUPPRESS)

    sub.add_parser("run", help="keep pulling from all servers").add_argument(
        "--interval", type=float, default=30.0, help="seconds between rounds (default 30)")
    pull = sub.add_parser("pull", help="pull once now")
    pull.add_argument("name", nargs="?", help="only this server")

    incs = sub.add_parser("incidents", help="open incidents (--all: also resolved)")
    incs.add_argument("server", nargs="?", help="only this server")
    incs.add_argument("--all", action="store_true", help="include resolved incidents")
    incs.add_argument("--limit", type=int, default=100, help=argparse.SUPPRESS)
    one = sub.add_parser("incident", help="one incident: timeline, evidence")
    one.add_argument("id", help="incident number")
    ack = sub.add_parser("ack", help="acknowledge an incident (someone is on it)")
    ack.add_argument("id")
    res = sub.add_parser("resolve", help="resolve an incident (it reopens if the problem comes back)")
    res.add_argument("id")
    inv = sub.add_parser("investigate", help="have the AI investigate an incident now")
    inv.add_argument("id", help="incident number")
    inv.add_argument("--no-wait", action="store_true", help="queue it and return; the report shows in: incident N")
    dele = sub.add_parser("delete", help="delete incidents with their evidence")
    dele.add_argument("ids", nargs="+", metavar="id")
    dele.add_argument("--yes", action="store_true", help="don't ask")

    sigs = sub.add_parser("signals", help="what the servers detected")
    sigs.add_argument("name", nargs="?", help="only this server")
    sigs.add_argument("--limit", type=int, default=50, help="how many (newest), default 50")
    sigs.add_argument("--json", action="store_true", help="machine-readable output (one per line)")

    show = sub.add_parser("show", help="one signal with its evidence")
    show.add_argument("id", help="signal id (or its first characters)")

    sub.add_parser("key", help="the control plane's public key, for install.sh")

    trust = sub.add_parser("trust", help="re-pin a server's host key (after a reinstall)")
    trust.add_argument("name")
    trust.add_argument("--fingerprint", help="the fingerprint to expect, instead of asking")
    trust.add_argument("--yes", action="store_true", help=argparse.SUPPRESS)

    remove = sub.add_parser("remove", help="stop watching a server")
    remove.add_argument("name")
    remove.add_argument("--delete-data", action="store_true", help="also delete its signals and evidence")
    remove.add_argument("--yes", action="store_true", help="don't ask")

    ui = sub.add_parser("ui", help="the web UI")
    ui.add_argument("--listen", default="127.0.0.1:8090", help="HOST:PORT (default 127.0.0.1:8090)")
    user = sub.add_parser("user", help="UI logins: user add NAME, user password NAME, user remove NAME, user list, "
                                       "user approver NAME [--off] (may approve the AI's fixes)")
    user.add_argument("action", choices=("add", "password", "remove", "list", "approver"))
    user.add_argument("name", nargs="?")
    user.add_argument("--off", action="store_true", help="with approver: no longer an approver")

    call = sub.add_parser("call", help=argparse.SUPPRESS)  # for debugging: holmes-fleet call web-01 tool.run '{"tool":"disk"}'
    call.add_argument("name")
    call.add_argument("method")
    call.add_argument("params", nargs="?")
    hidden = ("call", "status")

    exp = sub.add_parser("export", help="back up everything as tar.gz on stdout (to move the control plane)")
    imp = sub.add_parser("import", help="restore an export (stdin) into an empty data folder")
    sub.add_parser("status")  # same as no command; lets wrappers always pass one
    del exp, imp
    sub._choices_actions = [a for a in sub._choices_actions if a.dest not in hidden]  # keep them out of --help

    args = parser.parse_args(argv)
    if args.cmd == "import":
        if sys.stdin.isatty():
            sys.stderr.write(f"holmes-fleet: give it the file:  {C()} import < holmes-fleet-backup.tar.gz\n")
            return 1
        try:
            servers = import_from(args.home or default_home(), sys.stdin.buffer)
        except (StoreError, OSError, tarfile.TarError) as e:
            sys.stderr.write(f"holmes-fleet: {e}\n")
            return 1
        print(f"Restored: {servers} server(s), with their incidents and evidence.")
        return 0
    try:
        store = Store(args.home)
    except OSError as e:
        sys.stderr.write(f"holmes-fleet: cannot open the data folder: {e}\n")
        return 1
    commands = {"incidents": cmd_incidents, "incident": cmd_incident, "investigate": cmd_investigate,
                "ack": cmd_ack, "resolve": cmd_resolve,
                "delete": cmd_delete, "add": cmd_add, "run": cmd_run, "pull": cmd_pull, "signals": cmd_signals, "show": cmd_show,
                "key": cmd_key, "export": cmd_export, "trust": cmd_trust, "remove": cmd_remove, "call": cmd_call,
                "user": cmd_user, "ui": cmd_ui}
    try:
        if args.cmd in (None, "status"):
            return overview(store)
        return commands[args.cmd](store, args)
    except (StoreError, SshKeyError, FleetError) as e:
        sys.stderr.write(f"holmes-fleet: {e}\n")
        return 1
    except ValueError as e:  # bad JSON for call
        sys.stderr.write(f"holmes-fleet: {e}\n")
        return 1
    finally:
        store.close()
