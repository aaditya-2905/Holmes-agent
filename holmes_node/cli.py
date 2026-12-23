"""holmes-node command line.

  holmes-node                    what's going on: watcher, open alerts, recent signals
  holmes-node inventory [APP]    apps on this server (or one app in detail)
  holmes-node watch              start watching (run it as a service; see FLEET_PLAN.md)
  holmes-node signals            what the watcher has detected
  holmes-node authorize KEY      let the control plane connect (adds its key, locked down)
  holmes-node serve              what the control plane talks to over SSH (not for people)

Every command prints for people by default; add --json for machines.
"""

from __future__ import annotations

import argparse
import grp
import json
import logging
import os
import signal
import stat
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple

from holmes_node import __version__
from holmes_node.access import AccessError, allowed_keys, authorize, default_command, revoke
from holmes_node.config import ConfigError, Reloader, default_path, default_state_dir, load
from holmes_node.discovery import Discovery
from holmes_node.models import App, Inventory
from holmes_node.serve import Session, last_contact
from holmes_node.spool import Spool
from holmes_node.watcher import Watcher

RUNTIME_LABEL = {"systemd": "service", "systemd-user": "user service", "docker": "docker", "podman": "podman"}
FOUND_VIA = {
    "journal": "systemd journal",
    "open_fd": "file the app has open",
    "unit_stdout": "unit file",
    "logs_directory": "unit LogsDirectory=",
    "argv": "command line",
    "conventional_dir": "usual location",
    "container_runtime": "container runtime",
    "container_mount": "container mount",
    "override": "your config",
}


# ------------------------------------------------------------------ helpers


def _size(value: Optional[int]) -> str:
    if value is None:
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit in ("B", "KB", "MB") else f"{value:.1f} {unit}"
        value /= 1024
    return "-"


def _ago(ts: float, now: Optional[float] = None) -> str:
    seconds = max(0, int((now or time.time()) - ts))
    if seconds < 90:
        return f"{seconds}s ago"
    if seconds < 5400:
        return f"{seconds // 60} min ago"
    if seconds < 172800:
        return f"{seconds // 3600} h ago"
    return f"{seconds // 86400} days ago"


def _table(rows: List[List[str]], out) -> None:
    if not rows:
        return
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        out.write("  " + "  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip() + "\n")


def _logs_summary(app: App) -> str:
    if not app.log_sources:
        return "none found"
    readable = sum(1 for s in app.log_sources if s.readable)
    if readable == len(app.log_sources):
        return "ok"
    return f"{readable} of {len(app.log_sources)} readable"


def _group_for(path: str) -> Optional[str]:
    """The group that would grant read access to ``path`` (file or the folder of a glob)."""
    target = path.split("*", 1)[0]
    if not os.path.exists(target):
        target = os.path.dirname(target.rstrip("/"))
    try:
        st = os.stat(target)
    except OSError:
        return None
    if not st.st_mode & stat.S_IRGRP:
        return None
    try:
        return grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        return None


def access_fixes(inv: Inventory) -> List[Tuple[str, str]]:
    """What the agent can't see yet, and the one command that fixes each."""
    user = str(inv.host.get("agent_user", "<agent-user>"))
    groups = set(inv.host.get("agent_groups") or [])
    caps = {c.name: c for c in inv.capabilities}
    fixes: List[Tuple[str, str]] = []
    journal = caps.get("system_journal")
    if journal is not None and not journal.available:
        fixes.append(("service logs and kernel messages", f"sudo usermod -aG systemd-journal {user}"))
    wanted: Dict[str, List[str]] = {}
    acl: List[str] = []
    for app in inv.apps:
        if app.role != "app":
            continue
        for s in app.log_sources:
            if s.readable or s.kind not in ("file", "glob"):
                continue
            group = _group_for(s.ref)
            if group and group not in groups and group not in ("root",):
                wanted.setdefault(group, []).append(app.name)
            else:
                acl.append(os.path.dirname(s.ref.split("*", 1)[0].rstrip("/")) or s.ref)
    for group, apps in sorted(wanted.items()):
        names = ", ".join(sorted(set(apps)))
        fixes.append((f"log files of {names}", f"sudo usermod -aG {group} {user}"))
    for folder in sorted(set(acl)):
        fixes.append((f"log files in {folder}", f"sudo setfacl -R -m u:{user}:rX -m d:u:{user}:rX {folder}"))
    for name, cap in caps.items():
        if name.startswith("container_api:") and not cap.available and "Permission denied" in cap.detail:
            sock = name.split(":", 1)[1]
            fixes.append((f"containers ({sock}), read-only and without the docker group, which is as powerful as root",
                          "from the control plane: ./fleet install <this server> <you@server> (it adds the Docker gateway)"))
        if name == "podman_api" and not cap.available:
            fixes.append(("rootless Podman containers", "as each container owner: systemctl --user enable --now podman.socket"))
    return fixes


def _find_app(inv: Inventory, query: str) -> List[App]:
    q = query.lower()
    exact = [a for a in inv.apps if a.name.lower() == q or a.id.lower() == q]
    return exact or [a for a in inv.apps if q in a.id.lower()]


def _human_signal(item: dict) -> List[str]:
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(item.get("ts", 0)))
    rule = str(item.get("rule", "")).replace("_", " ")
    status = item.get("status", "")
    if status == "resolved":
        rule += " (resolved)"
    elif item.get("repeat_of"):
        rule += " (repeat)"
    subject = (item.get("subject") or {}).get("name", "")
    return [when, str(item.get("severity", "")), rule, subject, str(item.get("message", ""))]


def _alive(pid: object) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, owned by someone else
    return True


def open_alerts(items: List[dict]) -> List[dict]:
    """Alerts still firing: the last state per fingerprint is "firing"."""
    last: Dict[str, dict] = {}
    for item in items:
        if item.get("status") in ("firing", "resolved"):
            last[item.get("fingerprint", "")] = item
    return [i for i in last.values() if i.get("status") == "firing"]


# ----------------------------------------------------------------- commands


def print_inventory(inv: Inventory, show_all: bool, out=sys.stdout) -> None:
    h = inv.host
    out.write(f"{h['hostname']} · {h['os']} · {h['cpus']} CPU · {_size(h['memory_bytes'])} RAM\n\n")
    apps = [a for a in inv.apps if show_all or a.role == "app"]
    out.write(f"APPS ({len(apps)})\n")
    rows = [["NAME", "TYPE", "STATE", "MEMORY", "RESTARTS", "LOGS"]]
    for a in apps:
        rows.append([
            a.name, RUNTIME_LABEL.get(a.runtime, a.runtime), a.state or "-", _size(a.resources.memory_bytes),
            "-" if a.restart_count is None else str(a.restart_count), _logs_summary(a),
        ])
    _table(rows, out)
    hidden = len(inv.apps) - len(apps)
    if hidden:
        out.write(f"  + {hidden} OS services (add --all to show)\n")
    fixes = access_fixes(inv)
    if fixes:
        out.write("\nTO SEE EVERYTHING, run once (then restart the watcher):\n")
        for what, command in fixes:
            out.write(f"  {what}:\n    {command}\n")
    out.write("\nDetails for one app: holmes-node inventory <name>\n")


def print_app(app: App, out=sys.stdout) -> None:
    out.write(f"{app.name}  ({RUNTIME_LABEL.get(app.runtime, app.runtime)}, {app.state})\n")
    if app.description:
        out.write(f"  {app.description}\n")
    r = app.resources
    facts = [
        ("id", app.id),
        ("runs as", app.owner or "-"),
        ("image", app.image or ""),
        ("memory", f"{_size(r.memory_bytes)}" + (f" of {_size(r.memory_limit_bytes)} limit" if r.memory_limit_bytes else "")),
        ("restarts", "-" if app.restart_count is None else str(app.restart_count)),
        ("OOM kills", "-" if r.oom_kills is None else str(r.oom_kills)),
        ("last exit code", "" if app.exit_code is None else str(app.exit_code)),
    ]
    for key, value in facts:
        if value:
            out.write(f"  {key + ':':<16}{value}\n")
    out.write("\n  LOGS\n")
    if not app.log_sources:
        out.write("    none found; add one in ~/.config/holmes-node/config.json (\"logs\")\n")
    for s in app.log_sources:
        mark = "✓" if s.readable else "✗"
        ref = s.ref
        if s.kind == "container":
            ref = f"{s.ref.split(':', 1)[0]} logs of container {s.ref.rsplit(':', 1)[-1][:12]}"
        elif s.kind == "journal":
            ref = "journal " + s.ref
        found = FOUND_VIA.get(s.via, s.via.replace("_", " "))
        note = f" — {s.note}" if s.note and not s.readable else ""
        out.write(f"    {mark} {ref}  ({found}){note}\n")
    if app.processes:
        out.write("\n  PROCESSES\n")
        for p in app.processes:
            out.write(f"    {p.pid:>7}  {p.user:<12} {p.cmdline or p.comm}\n")


def control_plane_line(state_dir: str, now: float) -> str:
    keys = allowed_keys()
    if not keys:
        return ("  Control plane:  not connected yet\n"
                "                  allow it with:  holmes-node authorize '<its public key>'\n")
    kinds = "CA" if all(k.ca for k in keys) else ("key" if len(keys) == 1 else "keys")
    text = f"  Control plane:  {len(keys)} {kinds} allowed"
    contact = last_contact(state_dir)
    if contact:
        text += f" · last contact {_ago(float(contact.get('ts', 0)), now)} from {contact.get('peer', '?')}"
    else:
        text += " · has not connected yet"
    return text + "\n"


def print_overview(state_dir: str, out=sys.stdout) -> int:
    now = time.time()
    out.write(f"holmes-node {__version__} on {os.uname().nodename}\n\n")
    status: Optional[dict] = None
    try:
        with open(os.path.join(state_dir, "status.json")) as f:
            status = json.load(f)
    except (OSError, ValueError):
        pass
    if status is None:
        out.write("  Watcher:        not started yet\n                  start it with:  holmes-node watch\n")
    else:
        last = "last check " + _ago(float(status.get("ts", 0)), now)
        if _alive(status.get("pid")) and now - float(status.get("ts", 0)) < 3 * 60:
            out.write(f"  Watcher:        running · {status.get('apps_watched', 0)} apps watched · {last}\n")
        else:
            out.write(f"  Watcher:        NOT RUNNING ({last})\n                  start it with:  holmes-node watch\n")
    out.write(control_plane_line(state_dir, now))
    items = Spool(state_dir).since(0, limit=100000) if os.path.isdir(state_dir) else []
    alerts = open_alerts(items)
    out.write("\n")
    if alerts:
        out.write(f"  OPEN ALERTS ({len(alerts)})\n")
        _table([[r[1], r[2], r[3], r[4]] for r in (_human_signal(a) for a in alerts)], out)
    else:
        out.write("  Open alerts: none\n")
    recent = [i for i in items if now - float(i.get("ts", 0)) <= 86400]
    out.write("\n")
    if recent:
        out.write(f"  LAST 24 HOURS ({len(recent)} signals, newest first)\n")
        _table([_human_signal(i) for i in reversed(recent[-10:])], out)
        if len(recent) > 10:
            out.write("  … more with:  holmes-node signals\n")
    else:
        out.write("  Last 24 hours: nothing detected\n")
    out.write("\nApps on this server:  holmes-node inventory\n")
    return 0


def _watch(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    try:
        config = load(args.config)
    except ConfigError as e:
        sys.stderr.write(f"holmes-node: config error: {e}\n")
        return 2
    if args.interval:
        config.sample_interval = max(2.0, args.interval)
    watcher = Watcher(config, Spool(args.state_dir))
    if args.once:
        # Two cycles: rates (CPU, errors) need a previous sample.
        watcher.cycle()
        recorded = watcher.cycle()
        if args.json:
            json.dump({"status": watcher.last_cycle, "signals": [s.to_dict() for s in recorded]}, sys.stdout, indent=2, default=str)
            sys.stdout.write("\n")
        else:
            sys.stdout.write(
                f"Checked {watcher.last_cycle['apps_watched']} apps in {watcher.last_cycle['duration_seconds']}s: "
                f"{len(recorded)} new signal(s).\n"
            )
            _table([_human_signal(s.to_dict()) for s in recorded], sys.stdout)
        return 0
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    logging.getLogger("holmes_node").info(
        "watching every %.0fs; data in %s; press Ctrl+C to stop", config.sample_interval, args.state_dir
    )
    watcher.run(stop, reload=Reloader(args.config or default_path()))
    return 0


def _serve(args: argparse.Namespace) -> int:
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    # stdout carries the protocol: keep stray prints off it.
    wfile = os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    sys.stdout = sys.stderr
    if sys.stdin.isatty():
        sys.stderr.write(
            "holmes-node serve answers the control plane (one JSON-RPC request per line). To try it:\n"
            '  {"jsonrpc":"2.0","id":1,"method":"hello"}\n'
        )
    return Session(args.state_dir).serve(sys.stdin.buffer, wfile)


def _authorize(args: argparse.Namespace, out=None) -> int:
    out = out or sys.stdout
    try:
        if args.remove:
            removed = revoke(args.remove)
            out.write(f"Removed {removed} control plane key(s).\n" if removed else "No matching control plane key.\n")
            return 0
        if not args.key:
            keys = allowed_keys()
            if not keys:
                out.write("No control plane key yet. Add one with:  holmes-node authorize '<its public key>'\n")
            for k in keys:
                what = "CA (any key it signs)" if k.ca else "key"
                out.write(f"  {k.key_type} {k.fingerprint}  {what}" + (f"  from {k.source}" if k.source else "") + "\n")
            return 0
        launcher = args.launcher or default_command()
        if not launcher:
            sys.stderr.write("holmes-node: install it first (sh install.sh); the key needs the installed command\n")
            return 1
        result = authorize(args.key, launcher, ca=args.ca, source=args.source)
    except AccessError as e:
        sys.stderr.write(f"holmes-node: {e}\n")
        return 1
    except OSError as e:
        sys.stderr.write(f"holmes-node: cannot update ~/.ssh/authorized_keys: {e}\n")
        return 1
    out.write({
        "added": "Control plane key added. It can only run 'holmes-node serve': no shell, no forwarding.\n",
        "updated": "Control plane key updated.\n",
        "unchanged": "Control plane key was already there.\n",
    }[result])
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="holmes-node",
        description="Watches this server's apps and records problems for the Holmes control plane.",
        epilog="With no command: show what's going on.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--state-dir", default=default_state_dir(), help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command")

    inv = sub.add_parser("inventory", help="apps on this server, or one app in detail")
    inv.add_argument("app", nargs="?", help="app name (or part of its id)")
    inv.add_argument("--all", action="store_true", help="include OS services")
    inv.add_argument("--json", action="store_true", help="machine-readable output")

    watch = sub.add_parser("watch", help="start watching (keeps running)")
    watch.add_argument("--once", action="store_true", help="check twice and exit")
    watch.add_argument("--interval", type=float, help="seconds between checks (default 10)")
    watch.add_argument("--config", help="config file (default ~/.config/holmes-node/config.json)")
    watch.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    watch.add_argument("-v", "--verbose", action="store_true", help=argparse.SUPPRESS)

    sigs = sub.add_parser("signals", help="what the watcher has detected")
    sigs.add_argument("--since", type=int, default=0, help=argparse.SUPPRESS)
    sigs.add_argument("--limit", type=int, default=50, help="how many (newest), default 50")
    sigs.add_argument("--json", action="store_true", help="machine-readable output (one per line)")

    auth = sub.add_parser("authorize", help="let the control plane connect (no KEY: list allowed keys)")
    auth.add_argument("key", nargs="?", help="its public key, or the path of its .pub file")
    auth.add_argument("--ca", action="store_true", help="the key is an SSH CA: trust any key it signs")
    auth.add_argument("--from", dest="source", help="only from these addresses, e.g. 203.0.113.7")
    auth.add_argument("--remove", metavar="KEY", help="remove a key ('all' removes every control plane key)")
    auth.add_argument("--launcher", help=argparse.SUPPRESS)

    srv = sub.add_parser("serve", help="answer the control plane over stdin/stdout (started by sshd)")

    for p in (watch, sigs, srv):
        p.add_argument("--state-dir", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.command is None:
        return print_overview(args.state_dir)
    if args.command == "inventory":
        inventory = Discovery().inventory()
        if args.app:
            matches = _find_app(inventory, args.app)
            if args.json:
                json.dump([inventory.to_dict()["apps"][inventory.apps.index(a)] for a in matches], sys.stdout, indent=2)
                sys.stdout.write("\n")
                return 0 if matches else 1
            if not matches:
                sys.stderr.write(f"holmes-node: no app matches {args.app!r}; see: holmes-node inventory\n")
                return 1
            for i, app in enumerate(matches):
                if i:
                    sys.stdout.write("\n")
                print_app(app)
            return 0
        if args.json:
            data = inventory.to_dict()
            if not args.all:
                data["apps"] = [a for a in data["apps"] if a["role"] == "app"]
            json.dump(data, sys.stdout, indent=2)
            sys.stdout.write("\n")
        else:
            print_inventory(inventory, args.all)
        return 0
    if args.command == "watch":
        return _watch(args)
    if args.command == "serve":
        return _serve(args)
    if args.command == "authorize":
        return _authorize(args)
    if args.command == "signals":
        items = Spool(args.state_dir).since(args.since, limit=1000000) if os.path.isdir(args.state_dir) else []
        items = items[-args.limit:]
        if args.json:
            for item in items:
                sys.stdout.write(json.dumps(item, default=str) + "\n")
        elif not items:
            sys.stdout.write("Nothing detected yet.\n")
        else:
            _table([["TIME", "SEVERITY", "WHAT", "APP / HOST", "DETAILS"]] + [_human_signal(i) for i in items], sys.stdout)
        return 0
    return 2
