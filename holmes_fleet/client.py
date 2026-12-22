"""One SSH session to a server's agent, speaking JSON-RPC (see holmes_node/serve.py).

The OpenSSH client does the transport. It is run with no user config
(``-F /dev/null``), only the control plane key, only the pinned host key, no
agent, no forwarding and no password prompts, so nothing on this machine's
SSH setup can weaken it.
"""

from __future__ import annotations

import json
import os
import select
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional

PROTOCOL = 1
MAX_RESPONSE = 32 * 1024 * 1024
CALL_TIMEOUT = 90.0
CONNECT_TIMEOUT = 15


def command_name() -> str:
    """How the operator runs this tool, for hints: "holmes-fleet", or "./fleet" in the container setup."""
    return os.environ.get("HOLMES_FLEET_CMD") or "holmes-fleet"


class FleetError(Exception):
    """Something the operator should read; ``kind`` says what went wrong."""

    def __init__(self, message: str, kind: str = "error") -> None:
        super().__init__(message)
        self.kind = kind  # unreachable | auth | host_key | agent | protocol | refused | error


class RpcError(FleetError):
    """The agent answered with an error (bad request, refused by its policy, not found)."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message, "refused" if code == -32001 else "agent")
        self.code = code


@dataclass
class Address:
    user: str
    host: str
    port: int = 22

    def __str__(self) -> str:
        return f"{self.user}@{self.host}" + (f":{self.port}" if self.port != 22 else "")


def ssh_argv(address: Address, key_path: str, known_hosts: str, host_alias: str) -> List[str]:
    return [
        "ssh", "-F", "/dev/null", "-T",
        "-i", key_path,
        "-o", "IdentitiesOnly=yes",
        "-o", "IdentityAgent=none",
        "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f"HostKeyAlias={host_alias}",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "UpdateHostKeys=no",
        "-o", "CheckHostIP=no",
        "-o", "BatchMode=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "ClearAllForwardings=yes",
        "-o", f"ConnectTimeout={CONNECT_TIMEOUT}",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=3",
        "-o", "LogLevel=ERROR",
        "-p", str(address.port),
        "-l", address.user,
        "--", address.host,
    ]


def explain(stderr: str, returncode: Optional[int], server: str) -> FleetError:
    """Turn ssh's error output into one plain sentence."""
    text = stderr.strip()
    last = text.splitlines()[-1] if text else ""
    low = text.lower()
    if "remote host identification has changed" in low or "host key verification failed" in low \
            or "host key for" in low and "has changed" in low:
        return FleetError(
            f"{server} presented a different host key than the one pinned: connection refused. If the server "
            f"was reinstalled, check its new fingerprint and run: {command_name()} trust {server}", "host_key")
    if "permission denied" in low:
        return FleetError(
            f"{server} did not accept the control plane key. Install the agent there with it "
            f"({command_name()} key shows how)", "auth")
    for marker in ("could not resolve", "connection refused", "timed out", "no route to host",
                   "network is unreachable", "connection closed", "connection reset", "kex_exchange_identification",
                   "broken pipe"):
        if marker in low:
            return FleetError(f"{server} is unreachable: {last}", "unreachable")
    if returncode == 255:
        return FleetError(f"{server}: ssh failed: {last or 'no details'}", "unreachable")
    if returncode in (126, 127) or "not found" in low:
        return FleetError(f"{server}: the agent is not installed where the key expects it ({last})", "agent")
    return FleetError(f"{server}: the agent stopped answering" + (f" ({last})" if last else ""), "agent")


class Connection:
    """``with Connection(argv, "web-01") as c: c.call("hello")``"""

    def __init__(self, argv: List[str], server: str, env: Optional[Dict[str, str]] = None,
                 timeout: float = CALL_TIMEOUT) -> None:
        self.argv = argv
        self.server = server
        self.timeout = timeout
        self._env = env
        self._proc: Optional[subprocess.Popen] = None
        self._buf = b""
        self._next_id = 0
        self._stderr: Deque[str] = deque(maxlen=200)

    def __enter__(self) -> "Connection":
        try:
            self._proc = subprocess.Popen(
                self.argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                bufsize=0, env=self._env,
            )
        except FileNotFoundError as e:
            raise FleetError(f"{self.argv[0]} is not installed on the control plane", "error") from e
        threading.Thread(target=self._drain_stderr, daemon=True).start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _drain_stderr(self) -> None:
        assert self._proc is not None and self._proc.stderr is not None
        for raw in iter(self._proc.stderr.readline, b""):
            self._stderr.append(raw.decode("utf-8", "replace").rstrip()[:500])

    def close(self) -> None:
        proc = self._proc
        if proc is None:
            return
        self._proc = None
        try:
            if proc.stdin:
                proc.stdin.close()
            proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            proc.kill()
            proc.wait()

    def _failure(self) -> FleetError:
        proc = self._proc
        code = None
        if proc is not None:
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            time.sleep(0.05)  # let the stderr reader catch the last lines
        return explain("\n".join(self._stderr), code, self.server)

    def _read_line(self, deadline: float) -> bytes:
        assert self._proc is not None and self._proc.stdout is not None
        fd = self._proc.stdout.fileno()
        while b"\n" not in self._buf:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FleetError(f"{self.server}: no answer within {self.timeout:.0f}s", "unreachable")
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                continue
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                raise self._failure()
            self._buf += chunk
            if len(self._buf) > MAX_RESPONSE:
                raise FleetError(f"{self.server}: answer larger than 32 MB, refused", "protocol")
        line, _, self._buf = self._buf.partition(b"\n")
        return line

    def call(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Any:
        if self._proc is None or self._proc.stdin is None:
            raise FleetError(f"{self.server}: not connected", "error")
        self._next_id += 1
        request = {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params or {}}
        try:
            self._proc.stdin.write(json.dumps(request).encode() + b"\n")
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError):
            raise self._failure() from None
        deadline = time.monotonic() + (timeout or self.timeout)
        line = self._read_line(deadline)
        try:
            response = json.loads(line)
        except ValueError:
            raise FleetError(f"{self.server}: the agent sent something that is not JSON-RPC", "protocol") from None
        if not isinstance(response, dict) or response.get("id") != self._next_id:
            raise FleetError(f"{self.server}: the agent's answer does not match the request", "protocol")
        error = response.get("error")
        if error is not None:
            if not isinstance(error, dict):
                raise FleetError(f"{self.server}: malformed error from the agent", "protocol")
            raise RpcError(int(error.get("code", -32603)), str(error.get("message", ""))[:2000])
        return response.get("result")
