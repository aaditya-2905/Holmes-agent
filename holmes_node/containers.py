"""Client for Docker-compatible APIs (Docker, rootless Docker, Podman).

Reads only (GET), except post(), which holmes_node/actions.py uses for one thing: restarting a
container that root allowed in /etc/holmes-node/actions.json. The values of containers' environment
variables are never returned (only their names, see tools.container_summary).
"""

from __future__ import annotations

import base64
import glob
import http.client
import json
import os
import socket
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from holmes_node.docker_gateway import read_archive

_TIMEOUT = 5.0

# The read-only gateway (docker_gateway.py) first: with it, the agent needs no access to Docker itself.
GATEWAY_SOCKETS = (
    "/run/holmes-docker-gateway/docker.sock",
    "/run/docker-proxy/docker.sock",
)
# Sockets of a runtime that runs as root: a gateway in front of one makes it unnecessary to try it directly.
ROOT_SOCKETS = ("/run/docker.sock", "/var/run/docker.sock", "/run/podman/podman.sock")
CANDIDATE_SOCKETS = GATEWAY_SOCKETS + (
    "/run/docker.sock",
    "/var/run/docker.sock",
    "/run/podman/podman.sock",
    "/run/user/*/docker.sock",
    "/run/user/*/podman/podman.sock",
)


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = _TIMEOUT) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


class ApiError(Exception):
    pass


@dataclass
class ContainerInfo:
    id: str
    name: str
    image: str
    state: str
    runtime: str  # docker | podman
    socket: str
    exit_code: Optional[int] = None
    oom_killed: bool = False
    restart_count: Optional[int] = None
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    log_driver: Optional[str] = None
    labels: Dict[str, str] = field(default_factory=dict)
    mounts: List[Dict[str, str]] = field(default_factory=list)
    user: Optional[str] = None


class ContainerApi:
    def __init__(self, socket_path: str) -> None:
        self.socket = socket_path
        self.runtime = "docker"

    def get_raw(self, path: str, max_bytes: int = 8 * 1024 * 1024) -> bytes:
        """GET ``path`` and return the body; raise ApiError on any failure."""
        conn = _UnixHTTPConnection(self.socket)
        try:
            conn.request("GET", path, headers={"Host": "localhost"})
            resp = conn.getresponse()
            body = resp.read(max_bytes + 1)
        except (OSError, http.client.HTTPException) as e:
            raise ApiError(f"GET {path} on {self.socket}: {e}") from e
        finally:
            conn.close()
        if len(body) > max_bytes:
            raise ApiError(f"GET {path} on {self.socket}: response over {max_bytes} bytes")
        if resp.status != 200:
            raise ApiError(
                f"GET {path} on {self.socket}: HTTP {resp.status} {body[:300].decode('utf-8', 'replace')}"
            )
        return body

    def post(self, path: str, timeout: float = _TIMEOUT) -> None:
        """POST ``path`` with no body (a restart); raise ApiError unless it succeeded."""
        conn = _UnixHTTPConnection(self.socket, timeout=timeout)
        try:
            conn.request("POST", path, headers={"Host": "localhost", "Content-Length": "0"})
            resp = conn.getresponse()
            body = resp.read(64 * 1024)
        except (OSError, http.client.HTTPException) as e:
            raise ApiError(f"POST {path} on {self.socket}: {e}") from e
        finally:
            conn.close()
        if resp.status not in (200, 204):
            raise ApiError(f"POST {path} on {self.socket}: HTTP {resp.status} "
                           f"{body[:300].decode('utf-8', 'replace')}")

    @property
    def is_gateway(self) -> bool:
        real = os.path.realpath(self.socket)
        return any(real == os.path.realpath(g) for g in GATEWAY_SOCKETS)

    def files(self, container_id: str, path: str) -> Dict[str, Any]:
        """A file inside a container (its bytes, when small enough) or the names in a folder (docker_gateway's
        read_archive). Through the gateway, which reads the archive itself; on a socket of the agent's own (rootless
        Podman, the docker group), from the runtime's archive, read here the same way and never kept whole."""
        cid = quote(container_id, safe="")
        if self.is_gateway:
            found = self.get(f"/containers/{cid}/files?path={quote(path, safe='/')}", max_bytes=4 * 1024 * 1024)
            if not isinstance(found, dict):
                raise ApiError(f"files of {container_id}: malformed answer")
            data = found.get("data")
            found["data"] = base64.b64decode(data) if isinstance(data, str) else None
            return found
        target = f"/containers/{cid}/archive?path={quote(path, safe='/')}"
        conn = _UnixHTTPConnection(self.socket, timeout=30)
        try:
            conn.request("GET", target, headers={"Host": "localhost"})
            resp = conn.getresponse()
            if resp.status != 200:
                body = resp.read(64 * 1024)
                raise ApiError(f"GET {target} on {self.socket}: HTTP {resp.status} "
                               f"{body[:300].decode('utf-8', 'replace')}")
            return read_archive(resp, path)
        except (OSError, http.client.HTTPException) as e:
            raise ApiError(f"GET {target} on {self.socket}: {e}") from e
        finally:
            conn.close()

    def disk_use(self) -> Any:
        """GET /system/df: the runtime adds up every image, container and volume, which can take a while."""
        conn = _UnixHTTPConnection(self.socket, timeout=60)
        try:
            conn.request("GET", "/system/df", headers={"Host": "localhost"})
            resp = conn.getresponse()
            body = resp.read(16 * 1024 * 1024 + 1)
        except (OSError, http.client.HTTPException) as e:
            raise ApiError(f"GET /system/df on {self.socket}: {e}") from e
        finally:
            conn.close()
        if resp.status != 200 or len(body) > 16 * 1024 * 1024:
            raise ApiError(f"GET /system/df on {self.socket}: HTTP {resp.status} {body[:300].decode('utf-8', 'replace')}")
        try:
            return json.loads(body)
        except ValueError as e:
            raise ApiError(f"GET /system/df on {self.socket}: invalid JSON") from e

    def get(self, path: str, max_bytes: int = 8 * 1024 * 1024) -> Any:
        body = self.get_raw(path, max_bytes)
        try:
            return json.loads(body)
        except ValueError as e:
            raise ApiError(f"GET {path} on {self.socket}: invalid JSON") from e

    def exits(self, container_id: str, since: float, until: float) -> List[Tuple[str, Optional[int]]]:
        """How a container stopped between two times: ("die", exit code) and ("oom", None), oldest first.

        From the runtime's events: after a restart the container's own state shows exit code 0 again,
        whatever the code was. Works on Docker's socket and through holmes-docker-gateway.
        """
        filters = json.dumps({"type": ["container"], "container": [container_id], "event": ["die", "oom"]},
                             separators=(",", ":"))
        query = urlencode([("since", f"{since:.0f}"), ("until", f"{until:.0f}"), ("filters", filters)])
        body = self.get_raw("/events?" + query, max_bytes=1024 * 1024)
        out: List[Tuple[str, Optional[int]]] = []
        for line in body.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            actor = event.get("Actor") if isinstance(event.get("Actor"), dict) else {}
            attrs = actor.get("Attributes") if isinstance(actor.get("Attributes"), dict) else {}
            action = str(event.get("Action") or event.get("status") or "")
            code = event.get("exitCode", attrs.get("exitCode", attrs.get("containerExitCode")))
            try:
                number: Optional[int] = int(code) if code is not None else None
            except (TypeError, ValueError):
                number = None
            if action in ("die", "oom"):
                out.append((action, number))
        return out

    def probe(self) -> str:
        """Return "docker" or "podman"; raise ApiError if unusable."""
        version = self.get("/version")
        names = [str(c.get("Name", "")) for c in version.get("Components") or []]
        platform = str((version.get("Platform") or {}).get("Name", ""))
        if any("podman" in n.lower() for n in names) or "podman" in platform.lower():
            self.runtime = "podman"
        else:
            self.runtime = "docker"
        return self.runtime

    def containers(self, inspect_limit: int = 200) -> List[ContainerInfo]:
        listing = self.get("/containers/json?all=1")
        out: List[ContainerInfo] = []
        for i, item in enumerate(listing):
            cid = item.get("Id", "")
            names = item.get("Names") or []
            name = (names[0] if names else cid[:12]).lstrip("/")
            info = ContainerInfo(
                id=cid,
                name=name,
                image=item.get("Image", ""),
                state=item.get("State", ""),
                runtime=self.runtime,
                socket=self.socket,
                labels=_safe_labels(item.get("Labels") or {}),
            )
            if i < inspect_limit:
                self._inspect_into(info)
            out.append(info)
        return out

    def _inspect_into(self, info: ContainerInfo) -> None:
        try:
            data = self.get("/containers/" + quote(info.id, safe="") + "/json")
        except ApiError:
            return
        state = data.get("State") or {}
        info.exit_code = state.get("ExitCode")
        info.oom_killed = bool(state.get("OOMKilled"))
        info.started_at = state.get("StartedAt")
        info.finished_at = state.get("FinishedAt")
        info.restart_count = data.get("RestartCount")
        info.log_driver = ((data.get("HostConfig") or {}).get("LogConfig") or {}).get("Type")
        info.user = (data.get("Config") or {}).get("User") or None
        info.mounts = [
            {
                "type": str(m.get("Type", "")),
                "source": str(m.get("Source", "")),
                "destination": str(m.get("Destination", "")),
            }
            for m in data.get("Mounts") or []
        ]


_LABEL_KEEP_PREFIXES = (
    "com.docker.compose.project",
    "com.docker.compose.service",
    "io.podman.compose.project",
    "io.podman.compose.service",
    "PODMAN_SYSTEMD_UNIT",
    "org.opencontainers.image.title",
    "org.opencontainers.image.version",
    "holmes.",
)


def _safe_labels(labels: Dict[str, Any]) -> Dict[str, str]:
    """Keep only labels useful for grouping; labels can carry secrets."""
    return {
        k: str(v)[:200]
        for k, v in labels.items()
        if any(k.startswith(p) for p in _LABEL_KEEP_PREFIXES)
    }


def candidate_sockets(extra: Optional[List[str]] = None) -> List[str]:
    paths: List[str] = []
    docker_host = os.environ.get("DOCKER_HOST", "")
    if docker_host.startswith("unix://"):
        paths.append(docker_host[len("unix://"):])
    for pattern in list(extra or []) + list(CANDIDATE_SOCKETS):
        paths.extend(sorted(glob.glob(pattern)) if "*" in pattern else [pattern])
    seen = set()
    unique = []
    for p in paths:
        real = os.path.realpath(p)
        if real in seen or not os.path.exists(p):
            continue
        seen.add(real)
        unique.append(p)
    return unique
