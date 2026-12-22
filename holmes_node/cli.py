"""holmes-node command line."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
from typing import List, Optional

from holmes_node import __version__
from holmes_node.config import ConfigError, default_state_dir, load
from holmes_node.discovery import Discovery
from holmes_node.models import Inventory
from holmes_node.spool import Spool
from holmes_node.watcher import Watcher


def _mb(value: Optional[int]) -> str:
    return "-" if value is None else f"{value / 1024 / 1024:.0f}M"


def print_inventory(inv: Inventory, show_all: bool, out=sys.stdout) -> None:
    h = inv.host
    out.write(f"{h['hostname']}  {h['os']}  kernel {h['kernel']}  {h['cpus']} CPU  {_mb(h['memory_bytes'])} RAM\n")
    out.write(f"agent user: {h['agent_user']}  groups: {', '.join(h['agent_groups']) or '-'}\n\n")
    out.write("CAPABILITIES\n")
    for c in inv.capabilities:
        mark = "ok " if c.available else "-- "
        out.write(f"  {mark} {c.name}  {c.detail}\n")
        if c.hint:
            out.write(f"       hint: {c.hint}\n")
    apps = [a for a in inv.apps if show_all or a.role == "app"]
    hidden = len(inv.apps) - len(apps)
    out.write(f"\nAPPS ({len(apps)}{f', {hidden} system hidden, use --all' if hidden else ''})\n")
    for a in apps:
        restarts = "-" if a.restart_count is None else str(a.restart_count)
        oom = a.resources.oom_kills
        out.write(
            f"  {a.id}\n"
            f"      state={a.state} owner={a.owner or '-'} mem={_mb(a.resources.memory_bytes)}"
            f" limit={_mb(a.resources.memory_limit_bytes)} restarts={restarts}"
            f" oom_kills={'-' if oom is None else oom}"
            f"{' image=' + a.image if a.image else ''}\n"
        )
        for s in a.log_sources:
            mark = "r" if s.readable else "x"
            note = f"  ({s.note})" if s.note else ""
            out.write(f"      [{mark}] {s.kind:<9} {s.ref}  via {s.via}{note}\n")


def _watch(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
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
        json.dump({"status": watcher.last_cycle, "signals": [s.to_dict() for s in recorded]}, sys.stdout, indent=2, default=str)
        sys.stdout.write("\n")
        return 0
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    logging.getLogger("holmes_node").info(
        "watching every %.0fs, state in %s", config.sample_interval, args.state_dir
    )
    watcher.run(stop)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="holmes-node", description="Holmes fleet node agent")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    inv = sub.add_parser("inventory", help="discover apps, log sources and capabilities")
    inv.add_argument("--json", action="store_true", help="print JSON")
    inv.add_argument("--all", action="store_true", help="include OS services")

    watch = sub.add_parser("watch", help="run the watcher: sample, detect, capture evidence")
    watch.add_argument("--once", action="store_true", help="run two cycles and print the result")
    watch.add_argument("--interval", type=float, help="seconds between samples (default from config: 10)")
    watch.add_argument("--config", help="config file (default ~/.config/holmes-node/config.json)")
    watch.add_argument("--state-dir", default=default_state_dir(), help="spool directory")
    watch.add_argument("-v", "--verbose", action="store_true")

    sigs = sub.add_parser("signals", help="print spooled signals")
    sigs.add_argument("--since", type=int, default=0, help="only signals with seq greater than this")
    sigs.add_argument("--limit", type=int, default=100)
    sigs.add_argument("--state-dir", default=default_state_dir())

    status = sub.add_parser("status", help="print the watcher's last cycle")
    status.add_argument("--state-dir", default=default_state_dir())
    args = parser.parse_args(argv)

    if args.command == "inventory":
        inventory = Discovery().inventory()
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
    if args.command == "signals":
        for item in Spool(args.state_dir).since(args.since, args.limit):
            sys.stdout.write(json.dumps(item, default=str) + "\n")
        return 0
    if args.command == "status":
        try:
            with open(os.path.join(args.state_dir, "status.json")) as f:
                sys.stdout.write(f.read() + "\n")
        except OSError:
            sys.stderr.write("holmes-node: no status yet; is 'holmes-node watch' running?\n")
            return 1
        return 0
    return 2
