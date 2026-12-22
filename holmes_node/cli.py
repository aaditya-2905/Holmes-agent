"""holmes-node command line."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from holmes_node import __version__
from holmes_node.discovery import Discovery
from holmes_node.models import Inventory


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


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="holmes-node", description="Holmes fleet node agent")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    inv = sub.add_parser("inventory", help="discover apps, log sources and capabilities")
    inv.add_argument("--json", action="store_true", help="print JSON")
    inv.add_argument("--all", action="store_true", help="include OS services")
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
    return 2
