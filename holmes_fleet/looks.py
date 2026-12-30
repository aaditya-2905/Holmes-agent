"""Looking at a server from the UI, without the AI ("see it yourself", 3l).

The UI holds no SSH key and never connects to a server. An engineer's look (the processes, a config file, an app's
logs) is a row here; the puller process, which holds the key, runs it through the agent within a fraction of a
second and stores the answer for the page to read:

  tool    one of holmes-node's read-only tools (nodetools.NODE_TOOLS), with its parameters
  logs    an app's logs (the agent's logs.tail)

The agent checks each request again (its allow-list, its path policy, masking), exactly as for the AI, and writes
it to its audit log. Here, the answer is also turned into rows where the output has a known shape (processes,
ports, timers, folders, files), so the page can show tables; ``output`` keeps the text as the agent sent it.

Answers are kept 15 minutes, the rows (who looked at what, when) a day. Looks at one server run one at a time on
one SSH session, kept open while the engineer keeps looking; different servers run side by side.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from holmes_fleet.client import Connection, FleetError, RpcError
from holmes_fleet.nodetools import NODE_TOOL_ARGS, NODE_TOOL_BOOLEANS, NODE_TOOL_INTEGERS, NODE_TOOLS, needs
from holmes_fleet.puller import Puller
from holmes_fleet.store import Server, Store, StoreError

log = logging.getLogger("holmes_fleet.looks")

LOOK_TOOLS = tuple(NODE_TOOLS) + ("logs",)
LOG_ARGS = ("app", "lines", "source")
MAX_WAITING = 40  # in all
MAX_PER_USER = 8  # waiting or running, per engineer
POLL = 0.1
WORKERS = 6
IDLE = 90.0  # an unused session is closed after this
RESULT_TTL = 900.0
KEEP = 86400.0
CALL_TIMEOUT = 100.0  # du on a large folder may take its full minute


class LookError(ValueError):
    """A look that can't be asked for (unknown tool, bad parameter, an agent too old): said to the engineer."""


def _args(tool: str, raw: Any) -> Dict[str, Any]:
    """The parameters, checked for shape only (the agent checks what they mean)."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise LookError("args must be an object")
    allowed = LOG_ARGS if tool == "logs" else NODE_TOOL_ARGS
    out: Dict[str, Any] = {}
    for key, value in raw.items():
        if value is None or value == "":
            continue
        if key not in allowed:
            raise LookError(f"{tool} takes no {key!r}")
        if key in NODE_TOOL_INTEGERS or key in ("source",):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10 ** 7:
                raise LookError(f"{key} must be a whole number")
        elif key in NODE_TOOL_BOOLEANS:
            if not isinstance(value, bool):
                raise LookError(f"{key} must be true or false")
        elif not isinstance(value, str) or len(value) > 1024 or "\x00" in value:
            raise LookError(f"{key} must be text of at most 1024 characters")
        out[key] = value
    if tool == "logs" and not isinstance(out.get("app"), str):
        raise LookError("logs need an app")
    return out


def request(store: Store, server: str, tool: str, args: Any, by: str, cmd: str = "./fleet",
            now: Optional[float] = None) -> int:
    """Queue a look; the puller runs it within a fraction of a second."""
    s = store.server(server)  # StoreError when there is none
    if tool not in LOOK_TOOLS:
        raise LookError(f"unknown tool {tool!r}")
    clean = _args(tool, args)
    need = needs(tool, clean, s.agent_version)
    if need:
        raise LookError(f"this needs holmes-node {need} or newer on {s.name}, which runs {s.agent_version}. Update it on "
                        f"the control plane: {cmd} install {s.name} you@{s.address.host}")
    with store.tx() as db:
        waiting = db.execute("SELECT COUNT(*) AS n FROM looks WHERE status IN ('waiting','running')").fetchone()["n"]
        mine = db.execute("SELECT COUNT(*) AS n FROM looks WHERE status IN ('waiting','running') AND requested_by=?",
                          (by,)).fetchone()["n"]
        if waiting >= MAX_WAITING:
            raise LookError(f"{waiting} looks are already waiting; is the puller running?")
        if mine >= MAX_PER_USER:
            raise LookError("you have several looks still running; wait for them")
        return db.execute(
            "INSERT INTO looks (server, tool, args, requested_by, requested_at, status) VALUES (?,?,?,?,?, 'waiting')",
            (s.name, tool, json.dumps(clean, sort_keys=True), by, now or time.time())).lastrowid


def look_json(row: Any) -> Dict[str, Any]:
    out = {k: row[k] for k in ("id", "server", "tool", "requested_by", "requested_at", "status", "error", "done_at")}
    out["args"] = json.loads(row["args"])
    out["result"] = json.loads(row["result"]) if row["result"] else None
    return out


def get(store: Store, look_id: int) -> Optional[Dict[str, Any]]:
    rows = store.query("SELECT * FROM looks WHERE id=?", (look_id,))
    return look_json(rows[0]) if rows else None


def wait(store: Store, look_id: int, timeout: float = 20.0, poll: float = POLL,
         clock: Callable[[], float] = time.monotonic) -> Optional[Dict[str, Any]]:
    """The look, once it is done or failed, or as it is after ``timeout`` seconds (the page asks again)."""
    until = clock() + timeout
    while True:
        look = get(store, look_id)
        if look is None or look["status"] in ("done", "failed") or clock() >= until:
            return look
        time.sleep(poll)


def recover(store: Store, now: Optional[float] = None) -> int:
    """Looks cut off by a restart, or waiting so long that the page gave up, are not run: it asks again if it still
    wants them. Ones asked for a moment ago run."""
    now = now or time.time()
    with store.tx() as db:
        return db.execute("UPDATE looks SET status='failed', error=?, done_at=? WHERE status='running' "
                          "OR (status='waiting' AND requested_at < ?)",
                          ("the puller restarted before this ran; ask again", now, now - 60)).rowcount


def purge(store: Store, now: Optional[float] = None) -> None:
    now = now or time.time()
    with store.tx() as db:
        db.execute("UPDATE looks SET result=NULL WHERE result IS NOT NULL AND done_at < ?", (now - RESULT_TTL,))
        db.execute("DELETE FROM looks WHERE requested_at < ?", (now - KEEP,))


# --------------------------------------------------------------- parsing


def _number(text: str) -> Optional[float]:
    try:
        return float(text)
    except ValueError:
        return None


def _processes(output: str) -> Optional[Dict[str, Any]]:
    lines = output.splitlines()
    if not lines or not lines[0].split()[:2] == ["PID", "PPID"]:
        return None
    rows = []
    for line in lines[1:]:
        p = line.split(None, 8)
        if len(p) < 9 or not p[0].isdigit():
            continue
        rows.append({"pid": int(p[0]), "ppid": int(p[1]) if p[1].isdigit() else None, "user": p[2],
                     "cpu": _number(p[3]), "mem": _number(p[4]), "rss_kb": int(p[5]) if p[5].isdigit() else None,
                     "elapsed": p[6], "stat": p[7], "command": p[8]})
    return {"rows": rows}


_PROC = re.compile(r'\("([^"]*)",pid=(\d+)')


def _split_address(text: str) -> Tuple[str, str]:
    host, _, port = text.rpartition(":")
    return host.strip("[]") or "*", port


def _ports(output: str) -> Optional[Dict[str, Any]]:
    lines = output.splitlines()
    if not lines or not lines[0].startswith("Netid"):
        return None
    rows = []
    for line in lines[1:]:
        p = line.split(None, 6)
        if len(p) < 6:
            continue
        address, port = _split_address(p[4])
        rows.append({"proto": p[0], "state": p[1], "address": address, "port": int(port) if port.isdigit() else None,
                     "processes": [{"name": n, "pid": int(pid)} for n, pid in _PROC.findall(p[6] if len(p) > 6 else "")]})
    return {"rows": rows}


_WHEN = r"(\w{3} \d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?: \S+)?|-|n/a)"
_TIMER = re.compile(r"^" + _WHEN + r"\s+(.*?)\s+" + _WHEN + r"\s+(.*?)\s+(\S+\.timer)\s+(\S*)\s*$")


def _timers(output: str) -> Optional[Dict[str, Any]]:
    """systemctl list-timers: LEFT and PASSED are right-aligned, so rows are read by their shape, not by columns."""
    lines = output.splitlines()
    if not lines or not lines[0].startswith("NEXT"):
        return None
    rows = []
    for line in lines[1:]:
        if not line.strip():
            break
        m = _TIMER.match(line)
        if m is None:
            continue
        cells = ["" if c in ("-", "n/a") else c for c in m.groups()]
        rows.append(dict(zip(["next", "left", "last", "passed", "unit", "activates"], cells)))
    return {"rows": rows}


def _disk(output: str) -> Optional[Dict[str, Any]]:
    lines = output.splitlines()
    if not lines or not lines[0].startswith("Filesystem"):
        return None
    rows = []
    for line in lines[1:]:
        p = line.split(None, 6)
        if len(p) == 7:
            rows.append({"device": p[0], "type": p[1], "size": p[2], "used": p[3], "free": p[4],
                         "used_pct": _number(p[5].rstrip("%")), "mount": p[6]})
    return {"rows": rows}


_LS = re.compile(r"^(?P<mode>[-dlcbps][-rwxsStT]{9})[.+@]?\s+\d+\s+(?P<user>\S+)\s+(?P<group>\S+)\s+"
                 r"(?P<size>\d+|\d+,\s*\d+)\s+(?P<date>\d{4}-\d\d-\d\d \d\d:\d\d)\s(?P<name>.*)$")
_KINDS = {"d": "dir", "-": "file", "l": "link"}


def _list_dir(output: str) -> Optional[Dict[str, Any]]:
    rows = []
    for line in output.splitlines():
        m = _LS.match(line)
        if not m:
            continue
        name, _, link = m.group("name").partition(" -> ")
        if name in (".", ".."):
            continue
        size = m.group("size")
        rows.append({"name": name, "kind": _KINDS.get(m.group("mode")[0], "other"), "mode": m.group("mode")[1:],
                     "owner": f"{m.group('user')}:{m.group('group')}", "size": int(size) if size.isdigit() else None,
                     "mtime": m.group("date"), "link": link or None})
    if not rows and not output.startswith("total"):
        return None
    return {"rows": rows}


def _container_files(output: str) -> Optional[Dict[str, Any]]:
    lines = output.splitlines()
    if len(lines) < 2 or not lines[1].startswith("KIND  MODE"):
        return None
    rows = []
    for line in lines[2:]:
        p = line.split("  ", 5)
        if len(p) < 6:
            continue
        name, _, link = p[5].partition(" -> ")
        rows.append({"name": name, "kind": p[0], "mode": None if p[1] == "-" else p[1], "owner": p[2],
                     "size": int(p[3]) if p[3].isdigit() else None,
                     "mtime": None if p[4] == "-" else p[4].replace("T", " "), "link": link or None})
    return {"rows": rows, "note": lines[0], "cut": "listing was cut" in lines[0]}


_UNITS = {"KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3, "TB": 1024 ** 4}


def _dir_sizes(output: str) -> Optional[Dict[str, Any]]:
    rows, notes = [], []
    for line in output.splitlines():
        m = re.match(r"^\s*([\d.]+) (KB|MB|GB|TB)  (.*)$", line)
        if m:
            rows.append({"bytes": int(float(m.group(1)) * _UNITS[m.group(2)]), "path": m.group(3)})
        elif line.strip():
            notes.append(line)
    return {"rows": rows, "notes": notes[:20]} if rows else None


_NUMBERED = re.compile(r"^\s*(\d+)  (.*)$")


def _file(output: str) -> Optional[Dict[str, Any]]:
    """read_file and container_file: "head", "(note)", then numbered lines."""
    lines = output.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines or lines[0].startswith("["):
        return None
    if len(lines) >= 2 and lines[1].startswith("[") and lines[1].endswith("]"):
        return {"head": lines[0], "note": lines[1].strip("[]"), "lines": [], "shown": False}
    if len(lines) < 2 or not (lines[1].startswith("(") and lines[1].endswith(")")):
        return None
    numbered = []
    for line in lines[2:]:
        m = _NUMBERED.match(line)
        if m is None:
            if line.startswith("[... output cut"):
                break
            return None
        numbered.append([int(m.group(1)), m.group(2)])
    note = lines[1][1:-1]
    more = re.search(r"more from from_line=(\d+)", note)
    total = re.search(r" of (\d+)|the file has (\d+) lines", note)
    return {"head": lines[0], "note": note, "lines": numbered, "shown": True,
            "more_from": int(more.group(1)) if more else None,
            "total": int(next(g for g in total.groups() if g)) if total else None}


def _network(output: str) -> Optional[Dict[str, Any]]:
    rows = []
    for line in output.splitlines():
        p = line.split()
        if len(p) >= 2:
            rows.append({"name": p[0], "state": p[1], "addresses": p[2:]})
    return {"rows": rows} if rows else None


def _json(output: str) -> Optional[Any]:
    try:
        return json.loads(output)
    except ValueError:
        return None


def _find_files(output: str) -> Optional[Dict[str, Any]]:
    paths = [line for line in output.splitlines() if line.startswith("/")]
    notes = [line for line in output.splitlines() if line and not line.startswith("/")]
    return {"paths": paths, "notes": notes}


PARSERS: Dict[str, Callable[[str], Optional[Any]]] = {
    "processes": _processes,
    "ports": _ports,
    "timers": _timers,
    "disk": _disk,
    "list_dir": _list_dir,
    "container_files": _container_files,
    "dir_sizes": _dir_sizes,
    "read_file": _file,
    "container_file": _file,
    "network": _network,
    "container_inspect": _json,
    "docker_disk": _json,
    "find_files": _find_files,
}


def parse(tool: str, output: str) -> Optional[Any]:
    """Rows from a tool's output, where it has a known shape; None when it can't be read (the page shows the text)."""
    parser = PARSERS.get(tool)
    if parser is None:
        return None
    try:
        return parser(output)
    except (ValueError, IndexError, KeyError, StopIteration):
        log.warning("could not read the output of %s", tool, exc_info=True)
        return None


# ------------------------------------------------------------- running


class Looker:
    """Runs the UI's looks in the puller process: one SSH session per server, kept open while it is used."""

    def __init__(self, store: Store, puller: Optional[Puller] = None, clock: Callable[[], float] = time.time,
                 workers: int = WORKERS) -> None:
        self.store = store
        self.puller = puller or Puller(store)
        self.clock = clock
        self.workers = workers
        self._sessions: Dict[str, Tuple[Connection, float]] = {}
        self._busy: Set[str] = set()
        self._guard = threading.Lock()
        self._last_purge = 0.0

    # sessions ----------------------------------------------------------

    def _call(self, server: Server, method: str, params: Dict[str, Any]) -> Any:
        with self._guard:
            held = self._sessions.pop(server.name, None)
        reused = held is not None
        conn = held[0] if held else self.puller.connect(server).__enter__()
        try:
            result = conn.call(method, params, timeout=CALL_TIMEOUT)
        except RpcError:
            self._keep(server.name, conn)
            raise
        except FleetError as e:
            conn.close()
            if not reused or e.kind in ("auth", "host_key"):
                raise
            conn = self.puller.connect(server).__enter__()  # the kept session had dropped: once more, fresh
            try:
                result = conn.call(method, params, timeout=CALL_TIMEOUT)
            except RpcError:
                self._keep(server.name, conn)
                raise
            except FleetError:
                conn.close()
                raise
        self._keep(server.name, conn)
        return result

    def _keep(self, name: str, conn: Connection) -> None:
        with self._guard:
            old = self._sessions.pop(name, None)
            self._sessions[name] = (conn, time.monotonic())
        if old is not None and old[0] is not conn:
            old[0].close()

    def close_idle(self, idle: float = IDLE) -> None:
        now = time.monotonic()
        with self._guard:
            stale = [n for n, (_, at) in self._sessions.items() if now - at > idle and n not in self._busy]
            conns = [self._sessions.pop(n)[0] for n in stale]
        for conn in conns:
            conn.close()

    def close(self) -> None:
        with self._guard:
            conns = [c for c, _ in self._sessions.values()]
            self._sessions.clear()
        for conn in conns:
            conn.close()

    # looks -------------------------------------------------------------

    def _claim(self) -> List[Any]:
        """The oldest waiting look of each server that has none running."""
        claimed = []
        with self.store.tx() as db:
            rows = db.execute("SELECT * FROM looks WHERE status='waiting' ORDER BY id LIMIT 200").fetchall()
            with self._guard:
                for row in rows:
                    if row["server"] in self._busy or len(self._busy) >= self.workers:
                        continue
                    self._busy.add(row["server"])
                    db.execute("UPDATE looks SET status='running' WHERE id=?", (row["id"],))
                    claimed.append(row)
        return claimed

    def run_one(self, row: Any) -> None:
        try:
            result, error = self._run(row), None
        except (FleetError, StoreError) as e:
            result, error = None, str(e)
        except Exception as e:  # recorded for the engineer; the next look still runs
            log.exception("look #%d (%s on %s)", row["id"], row["tool"], row["server"])
            result, error = None, f"{type(e).__name__}: {e}"
        finally:
            with self._guard:
                self._busy.discard(row["server"])
        with self.store.tx() as db:
            db.execute("UPDATE looks SET status=?, result=?, error=?, done_at=? WHERE id=?",
                       ("failed" if error else "done", json.dumps(result) if result is not None else None,
                        error[:2000] if error else None, self.clock(), row["id"]))

    def _run(self, row: Any) -> Dict[str, Any]:
        server = self.store.server(row["server"])
        args = json.loads(row["args"])
        if row["tool"] == "logs":
            answer = self._call(server, "logs.tail", args)
            return {"sources": answer.get("sources", []) if isinstance(answer, dict) else []}
        answer = self._call(server, "tool.run", {"tool": row["tool"], "args": args})
        answer = answer if isinstance(answer, dict) else {}
        output = str(answer.get("output", ""))
        return {"command": answer.get("command"), "exit_code": answer.get("exit_code"), "output": output,
                "parsed": parse(row["tool"], output)}

    def run_once(self, pool: Optional[ThreadPoolExecutor] = None) -> int:
        rows = self._claim()
        for row in rows:
            if pool is None:
                self.run_one(row)
            else:
                pool.submit(self.run_one, row)
        return len(rows)

    def run(self, stop: Optional[threading.Event] = None) -> None:
        stop = stop or threading.Event()
        cut = recover(self.store, self.clock())
        if cut:
            log.info("%d look(s) cut off by a restart: marked failed", cut)
        with ThreadPoolExecutor(max_workers=self.workers, thread_name_prefix="look") as pool:
            while not stop.is_set():
                try:
                    self.run_once(pool)
                    self.close_idle()
                    if self.clock() - self._last_purge > 60:
                        self._last_purge = self.clock()
                        purge(self.store, self.clock())
                except Exception:  # the store itself failed; keep the thread alive
                    log.exception("running looks")
                stop.wait(POLL)
        self.close()
