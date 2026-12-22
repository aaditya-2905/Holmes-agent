"""holmes-fleet command line.

  holmes-fleet                         every server at a glance, open alerts
  holmes-fleet add NAME USER@HOST      add a server (checks and pins its host key)
  holmes-fleet run                     keep pulling from all servers (every 30 s)
  holmes-fleet pull [NAME]             pull once now
  holmes-fleet signals [NAME]          what the servers detected
  holmes-fleet show SIGNAL             one signal with its evidence files
  holmes-fleet key                     the control plane's public key, for install.sh
  holmes-fleet trust NAME              re-pin a server's host key after a reinstall
  holmes-fleet remove NAME             stop watching a server
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import signal
import sys
import threading
import time
from typing import List, Optional

from holmes_fleet import __version__
from holmes_fleet.client import Address, FleetError
from holmes_fleet.puller import Puller, PullResult
from holmes_fleet.sshkeys import SshKeyError, ensure_key, known_hosts_line, pick, scan
from holmes_fleet.store import Server, Store, StoreError

USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}\$?$")  # also domain logins: jo@corp.example
HOST = re.compile(r"^(?:\[(?P<v6>[0-9a-fA-F:.]+)\]|(?P<host>[A-Za-z0-9][A-Za-z0-9.-]{0,252}))(?::(?P<port>\d{1,5}))?$")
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


def parse_address(text: str) -> Address:
    user, at, rest = text.strip().rpartition("@")
    m = HOST.match(rest)
    if not at or not USER.match(user) or not m:
        raise StoreError(f"{text!r} is not USER@HOST or USER@HOST:PORT (e.g. holmes@10.0.0.5)")
    port = int(m.group("port") or 22)
    if not 0 < port < 65536:
        raise StoreError(f"port {port} is out of range")
    return Address(user, m.group("v6") or m.group("host"), port)


def _confirm(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    try:
        return input(question).strip().lower() in ("y", "yes")
    except EOFError:
        return False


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
        out.write("No servers yet. Add the first one:\n  holmes-fleet add web-01 holmes@10.0.0.5\n")
        return 0
    running = _puller_running(store)
    if running:
        out.write(f"  Pulling:  running · last round {_ago(running, now)}\n\n")
    else:
        out.write("  Pulling:  NOT RUNNING · start it with:  holmes-fleet run\n\n")
    alerts = store.open_alerts()
    per_server = {}
    for a in alerts:
        per_server[a["server"]] = per_server.get(a["server"], 0) + 1
    counts = store.counts()
    rows = [["SERVER", "ADDRESS", "STATUS", "WATCHER", "APPS", "OPEN ALERTS", "LAST 24 H", "LAST PULL"]]
    for s in servers:
        apps = "-"
        if s.inventory:
            apps = str(sum(1 for a in s.inventory.get("apps", []) if a.get("role") == "app" and not a.get("ignored")))
        watcher = (s.watcher or {}).get("state", "-")
        if watcher == "not running":
            watcher = "NOT RUNNING"
        rows.append([s.name, str(s.address), _server_state(s, now), watcher, apps,
                     str(per_server.get(s.name, 0)), str(counts.get(s.name, (0, 0))[0]), _ago(s.last_ok_at, now)])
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
    if alerts:
        out.write(f"  OPEN ALERTS ({len(alerts)})\n")
        _table([[r[1], r[2], r[3], r[4], r[5]] for r in (_signal_row(a) for a in alerts)], out)
    else:
        out.write("  Open alerts: none\n")
    out.write("\nAll signals:  holmes-fleet signals    One signal:  holmes-fleet show <id>\n")
    return 0


def _install_hint(store: Store, server: Server, out) -> None:
    public = ensure_key(store.key_path)
    out.write(
        f"\n{server.name} does not accept the control plane yet. On {server.address.host}, copy the holmes_node\n"
        f"folder there and, as the user {server.address.user}, run:\n\n"
        f"  sh holmes_node/install.sh --key \"{public}\"\n\n"
        f"Then check:  holmes-fleet pull {server.name}\n"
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
        raise StoreError(f"there is already a server named {name} (holmes-fleet remove {name} first)")
    ensure_key(store.key_path)
    key = _pin(name, address, args.fingerprint, args.yes, out)
    server = store.add_server(name, address, known_hosts_line(name, key), key.fingerprint)
    out.write(f"Added {name} ({address}), host key pinned.\n")
    result = Puller(store).pull(name)
    if result.ok:
        s = store.server(name)
        apps = sum(1 for a in (s.inventory or {}).get("apps", []) if a.get("role") == "app")
        out.write(f"Connected: holmes-node {s.agent_version} on {s.hostname}, watcher "
                  f"{(s.watcher or {}).get('state', '?')}, {apps} apps, {result.new_signals} signal(s) pulled.\n"
                  "Keep it updated with:  holmes-fleet run\n")
    elif result.error_kind == "auth":
        _install_hint(store, server, out)
    else:
        out.write(f"Not connected yet: {result.error}\nTry again with:  holmes-fleet pull {name}\n")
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
    if not results:
        out.write("No servers yet. Add one:  holmes-fleet add web-01 holmes@10.0.0.5\n")
        return 0
    return _print_results(results, out)


def cmd_run(store: Store, args: argparse.Namespace) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    interval = max(5.0, args.interval)
    logging.getLogger("holmes_fleet").info("pulling %d server(s) every %.0fs; data in %s; Ctrl+C to stop",
                                           len(store.servers()), interval, store.home)
    Puller(store).run(stop, interval=interval, on_cycle=lambda results: _write_status(store, results))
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
        sys.stderr.write(f"holmes-fleet: no signal {args.id!r}; see: holmes-fleet signals\n")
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

    call = sub.add_parser("call", help=argparse.SUPPRESS)  # for debugging: holmes-fleet call web-01 tool.run '{"tool":"disk"}'
    call.add_argument("name")
    call.add_argument("method")
    call.add_argument("params", nargs="?")
    sub._choices_actions = [a for a in sub._choices_actions if a.dest != "call"]  # keep it out of --help

    args = parser.parse_args(argv)
    try:
        store = Store(args.home)
    except OSError as e:
        sys.stderr.write(f"holmes-fleet: cannot open the data folder: {e}\n")
        return 1
    commands = {"add": cmd_add, "run": cmd_run, "pull": cmd_pull, "signals": cmd_signals, "show": cmd_show,
                "key": cmd_key, "trust": cmd_trust, "remove": cmd_remove, "call": cmd_call}
    try:
        if args.cmd is None:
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
