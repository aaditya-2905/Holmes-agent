"""``holmes-node serve``: answers the control plane over SSH.

sshd starts it for each connection (forced command, see access.py) with the
connection on stdin/stdout. The protocol is JSON-RPC 2.0, one JSON object per
line in each direction:

    -> {"jsonrpc": "2.0", "id": 1, "method": "signals.since", "params": {"seq": 41}}
    <- {"jsonrpc": "2.0", "id": 1, "result": {"signals": [...], "last_seq": 43, ...}}

The control plane is not trusted. It names apps, log sources, evidence files
and tools by id; it never sends a path to read or a command to run. Everything
that leaves is masked, and every call is written to <state>/audit.log. The one
thing it can change is restarting an app that root listed in
/etc/holmes-node/actions.json (``action.run``, see actions.py).
"""

from __future__ import annotations

import json
import os
import pwd
import time
import traceback
from typing import Any, Callable, Dict, List, Optional, Tuple

from holmes_node import __version__
from holmes_node.actions import ActionError, Restarter
from holmes_node.config import (
    DEFAULT_RULES,
    Config,
    ConfigError,
    apply_log_overrides,
    default_path,
    load,
    read_raw,
    save,
)
from holmes_node.discovery import Discovery
from holmes_node.evidence import read_log
from holmes_node.models import App, Inventory
from holmes_node.redact import redact_text
from holmes_node.spool import Spool
from holmes_node.tools import TOOLS, Context, ToolError, run_tool

PROTOCOL = 1
MAX_REQUEST = 1024 * 1024
MAX_CHUNK = 1024 * 1024
MAX_LOG_TEXT = 512 * 1024
INVENTORY_TTL = 15.0
AUDIT_ROTATE = 5 * 1024 * 1024

# JSON-RPC error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
REFUSED = -32001
NOT_FOUND = -32002


class RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _int_param(params: Dict[str, Any], key: str, default: int, low: int, high: int) -> int:
    value = params.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise RpcError(INVALID_PARAMS, f"{key} must be a whole number from {low} to {high}")
    return value


def _str_param(params: Dict[str, Any], key: str) -> str:
    value = params.get(key)
    if not isinstance(value, str) or not value:
        raise RpcError(INVALID_PARAMS, f"{key} is required (a string)")
    return value


def _utf8_cut(data: bytes) -> bytes:
    """Drop a trailing partial UTF-8 character so a chunk always decodes cleanly."""
    for back in range(1, 4):
        if len(data) < back:
            break
        byte = data[-back]
        if byte & 0xC0 == 0x80:  # continuation byte: keep looking for the lead byte
            continue
        if byte & 0x80 == 0:  # ASCII
            return data
        needed = 2 if byte & 0xE0 == 0xC0 else 3 if byte & 0xF0 == 0xE0 else 4
        return data if back >= needed else data[:-back]
    return data


def _user_name() -> str:
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return str(os.getuid())


class Session(Context):
    def __init__(
        self,
        state_dir: str,
        config_path: Optional[str] = None,
        discovery: Optional[Discovery] = None,
        clock: Callable[[], float] = time.time,
        peer: Optional[str] = None,
        restarter: Optional[Restarter] = None,
    ) -> None:
        self.state_dir = state_dir
        self.restarter = restarter or Restarter(state_dir, clock=clock)
        self.config_path = config_path or default_path()
        self.discovery = discovery or Discovery()
        self.clock = clock
        self.peer = peer if peer is not None else (os.environ.get("SSH_CONNECTION", "local").split(" ")[0])
        self.spool = Spool(state_dir)
        self._inventory: Optional[Tuple[float, Inventory, Config]] = None
        self.methods: Dict[str, Callable[[Dict[str, Any]], Any]] = {
            "hello": self.hello,
            "inventory": self.inventory,
            "signals.since": self.signals_since,
            "evidence.list": self.evidence_list,
            "evidence.get": self.evidence_get,
            "logs.tail": self.logs_tail,
            "tools.list": self.tools_list,
            "tool.run": self.tool_run,
            "config.get": self.config_get,
            "config.set": self.config_set,
            "action.run": self.action_run,
        }

    # ------------------------------------------------------------ helpers

    def _current(self) -> Tuple[Inventory, Config]:
        now = self.clock()
        if self._inventory is None or now - self._inventory[0] > INVENTORY_TTL:
            try:
                config = load(self.config_path)
            except ConfigError:
                config = Config()  # a broken file must not stop the control plane from seeing the server
            inv = self.discovery.inventory()
            for app in inv.apps:
                apply_log_overrides(config, app)
            self._inventory = (now, inv, config)
        return self._inventory[1], self._inventory[2]

    def apps(self) -> List[App]:
        return list(self._current()[0].apps)

    def app(self, app_id: str) -> App:
        inv, _ = self._current()
        for app in inv.apps:
            if app.id == app_id:
                return app
        raise RpcError(NOT_FOUND, f"no app {app_id!r} on this server; see the inventory method for ids")

    def _evidence_dir(self, params: Dict[str, Any]) -> str:
        signal_id = _str_param(params, "signal_id")
        path = self.spool.evidence_dir(signal_id)
        if path is None:
            raise RpcError(NOT_FOUND, f"no evidence for signal {signal_id!r} (never captured, or already pruned)")
        return path

    def _watcher_status(self) -> Dict[str, Any]:
        try:
            with open(os.path.join(self.state_dir, "status.json")) as f:
                status = json.load(f)
        except (OSError, ValueError):
            return {"state": "never started"}
        ts = float(status.get("ts", 0))
        pid = status.get("pid")
        alive = False
        if isinstance(pid, int) and pid > 0:
            try:
                os.kill(pid, 0)
                alive = True
            except PermissionError:
                alive = True
            except ProcessLookupError:
                alive = False
        running = alive and self.clock() - ts < 180
        usage = status.get("usage") if running and isinstance(status.get("usage"), dict) else None
        return {"state": "running" if running else "not running", "last_check": ts,
                "apps_watched": status.get("apps_watched"), "firing": status.get("firing", []), "usage": usage}

    # ------------------------------------------------------------ methods

    def hello(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "agent": "holmes-node",
            "version": __version__,
            "protocol": PROTOCOL,
            "hostname": os.uname().nodename,
            "user": _user_name(),
            "time": self.clock(),
            "last_seq": self.spool.seq,
            "watcher": self._watcher_status(),
            "methods": sorted(self.methods),
        }

    def inventory(self, params: Dict[str, Any]) -> Dict[str, Any]:
        inv, config = self._current()
        data = inv.to_dict()
        for app in data["apps"]:
            app["ignored"] = config.ignored(app["id"])
        return data

    def signals_since(self, params: Dict[str, Any]) -> Dict[str, Any]:
        seq = _int_param(params, "seq", 0, 0, 2**62)
        limit = _int_param(params, "limit", 500, 1, 1000)
        items = self.spool.since(seq, limit=limit + 1)
        oldest = self.spool.oldest_seq()
        return {
            "signals": items[:limit],
            "more": len(items) > limit,
            "last_seq": self.spool.seq if not items else max(self.spool.seq, items[-1]["seq"]),
            "oldest_seq": oldest,
            # signals between the cursor and the oldest kept one were pruned before being pulled
            "missed": bool(oldest is not None and oldest > seq + 1 and seq > 0),
        }

    def evidence_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        path = self._evidence_dir(params)
        files = []
        for name in sorted(os.listdir(path)):
            full = os.path.join(path, name)
            if os.path.isfile(full) and not os.path.islink(full):
                files.append({"name": name, "bytes": os.path.getsize(full)})
        return {"signal_id": params["signal_id"], "files": files}

    def evidence_get(self, params: Dict[str, Any]) -> Dict[str, Any]:
        path = self._evidence_dir(params)
        name = _str_param(params, "name")
        if "/" in name or name.startswith(".") or "\x00" in name:
            raise RpcError(INVALID_PARAMS, "name must be a file name from evidence.list")
        full = os.path.join(path, name)
        if os.path.islink(full) or not os.path.isfile(full):
            raise RpcError(NOT_FOUND, f"no evidence file {name!r} for this signal")
        offset = _int_param(params, "offset", 0, 0, 2**40)
        max_bytes = _int_param(params, "max_bytes", MAX_CHUNK, 1, MAX_CHUNK)
        size = os.path.getsize(full)
        with open(full, "rb") as f:
            f.seek(offset)
            chunk = f.read(max_bytes)
        if offset + len(chunk) < size:
            chunk = _utf8_cut(chunk)
        end = offset + len(chunk)
        return {"name": name, "size": size, "offset": offset, "next_offset": end, "eof": end >= size,
                "data": chunk.decode("utf-8", "replace")}

    def logs_tail(self, params: Dict[str, Any]) -> Dict[str, Any]:
        app = self.app(_str_param(params, "app"))
        lines = _int_param(params, "lines", 200, 1, 5000)
        since = params.get("since")
        if since is not None and (isinstance(since, bool) or not isinstance(since, (int, float)) or since < 0):
            raise RpcError(INVALID_PARAMS, "since must be a unix time in seconds")
        indexes = list(range(len(app.log_sources)))
        if "source" in params:
            index = _int_param(params, "source", 0, 0, max(0, len(app.log_sources) - 1))
            if not app.log_sources:
                raise RpcError(NOT_FOUND, f"{app.id} has no log sources")
            indexes = [index]
        out: List[Dict[str, Any]] = []
        for i in indexes[:8]:
            source = app.log_sources[i]
            entry: Dict[str, Any] = {"source": i, "kind": source.kind, "ref": source.ref, "via": source.via,
                                     "readable": source.readable}
            if source.readable:
                text = read_log(source.kind, source.ref, since, lines)
                data = text.encode("utf-8", "replace")
                if len(data) > MAX_LOG_TEXT:
                    text = "[... cut, kept the last 512 KB ...]\n" + data[-MAX_LOG_TEXT:].decode("utf-8", "replace")
                entry["text"] = redact_text(text)
            else:
                entry["note"] = source.note or "the agent's user cannot read this source"
            out.append(entry)
        return {"app": app.id, "sources": out}

    def tools_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {"tools": [tool.describe() for tool in TOOLS.values()]}

    def tool_run(self, params: Dict[str, Any]) -> Dict[str, Any]:
        name = params.get("tool")
        try:
            result = run_tool(name, params.get("args"), self)
        except ToolError as e:
            raise RpcError(INVALID_PARAMS, str(e)) from e
        return {"tool": name, **result.to_dict()}

    def config_get(self, params: Dict[str, Any]) -> Dict[str, Any]:
        try:
            raw = read_raw(self.config_path)
            error = None
        except ConfigError as e:
            raw, error = {}, str(e)
        return {"path": self.config_path, "config": raw, "remote_changes": raw.get("remote_changes", True) is not False,
                "error": error, "defaults": DEFAULT_RULES, "actions": self.restarter.allowed().to_dict()}

    def action_run(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Restart one app, if this server's root-owned allow file lists it (see actions.py)."""
        if set(params) - {"action", "app"} or params.get("action") != "restart":
            raise RpcError(INVALID_PARAMS, 'the only action is {"action": "restart", "app": ID}')
        self._inventory = None  # the app as it is now, not as it was 15 s ago
        app = self.app(_str_param(params, "app"))
        try:
            return self.restarter.restart(app)
        except ActionError as e:
            raise RpcError(REFUSED, str(e)) from e
        finally:
            self._inventory = None

    def config_set(self, params: Dict[str, Any]) -> Dict[str, Any]:
        new = params.get("config")
        if not isinstance(new, dict):
            raise RpcError(INVALID_PARAMS, "config must be an object (the whole file)")
        try:
            current = read_raw(self.config_path)
        except ConfigError:
            current = {}
        if current.get("remote_changes", True) is False:
            raise RpcError(REFUSED, f"this server does not allow remote config changes (remote_changes is false "
                                    f"in {self.config_path})")
        try:
            save(new, self.config_path)
        except ConfigError as e:
            raise RpcError(INVALID_PARAMS, f"config refused: {e}") from e
        self._inventory = None
        return {"saved": True, "path": self.config_path, "note": "the watcher applies it within one check"}

    # ------------------------------------------------------------- wiring

    def handle(self, raw: bytes) -> Optional[Dict[str, Any]]:
        """One request line -> one response (None for a notification)."""
        started = self.clock()
        req_id: Any = None
        method = "?"
        params: Dict[str, Any] = {}
        try:
            try:
                req = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as e:
                raise RpcError(PARSE_ERROR, f"not valid JSON: {e}") from e
            if not isinstance(req, dict):
                raise RpcError(INVALID_REQUEST, "send one JSON object per line (batches are not supported)")
            req_id = req.get("id")
            method = req.get("method")
            if not isinstance(method, str):
                method = "?"
                raise RpcError(INVALID_REQUEST, "method is required")
            params = req.get("params") or {}
            if not isinstance(params, dict):
                raise RpcError(INVALID_PARAMS, "params must be an object")
            handler = self.methods.get(method)
            if handler is None:
                raise RpcError(METHOD_NOT_FOUND, f"unknown method {method!r}; known: {', '.join(sorted(self.methods))}")
            result = handler(params)
            response: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "result": result}
            self._audit(method, params, started, None)
        except RpcError as e:
            response = {"jsonrpc": "2.0", "id": req_id, "error": {"code": e.code, "message": e.message}}
            self._audit(method, params, started, e.message)
        except Exception as e:  # a bug must not end the session
            detail = f"{type(e).__name__}: {e}"
            response = {"jsonrpc": "2.0", "id": req_id, "error": {"code": INTERNAL_ERROR, "message": detail}}
            self._audit(method, params, started, detail + " | " + traceback.format_exc(limit=3).replace("\n", " "))
        if isinstance(req_id, (int, str)) or "error" in response:
            return response
        return None  # notification: no id, no answer

    def _audit(self, method: str, params: Dict[str, Any], started: float, error: Optional[str]) -> None:
        shown = json.dumps(params, default=str, separators=(",", ":"))
        entry = {"ts": round(started, 3), "peer": self.peer, "method": method,
                 "params": shown if len(shown) <= 300 else shown[:300] + "…",
                 "ok": error is None, "ms": int((self.clock() - started) * 1000)}
        if error:
            entry["error"] = error[:1000]
        path = os.path.join(self.state_dir, "audit.log")
        try:
            if os.path.getsize(path) > AUDIT_ROTATE:
                os.replace(path, path + ".1")
        except OSError:
            pass
        try:
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps(entry, separators=(",", ":")) + "\n")
        except OSError:
            pass

    def serve(self, rfile, wfile) -> int:
        while True:
            line = rfile.readline(MAX_REQUEST + 1)
            if not line:
                return 0
            if len(line) > MAX_REQUEST:
                while line and not line.endswith(b"\n"):  # skip the rest of the oversized line
                    line = rfile.readline(MAX_REQUEST)
                response: Optional[Dict[str, Any]] = {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": INVALID_REQUEST, "message": "request larger than 1 MB"},
                }
            elif not line.strip():
                continue
            else:
                response = self.handle(line)
            if response is None:
                continue
            try:
                wfile.write(json.dumps(response, default=str, separators=(",", ":")).encode("utf-8") + b"\n")
                wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                return 0


def last_contact(state_dir: str) -> Optional[Dict[str, Any]]:
    """The newest audit entry, for the overview (reads only the end of the file)."""
    path = os.path.join(state_dir, "audit.log")
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 4096))
            tail = f.read().splitlines()
    except OSError:
        return None
    for raw in reversed(tail):
        try:
            return json.loads(raw)
        except ValueError:
            continue
    return None
