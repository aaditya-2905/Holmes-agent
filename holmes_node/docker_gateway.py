"""holmes-docker-gateway: read-only access to Docker for the agent, without the docker group.

Anyone who can talk to Docker's socket is root on the server: they can start a privileged container. So
the agent's user is never given that socket. This gateway is: it runs as its own user (holmes-gw, in
the docker group, nothing else) and offers the agent a socket of its own on which only this works:

    GET /_ping, /version                              is Docker there, and which runtime
    GET /containers/json                              the containers: id, name, image, state
    GET /containers/ID/json                           one container's state, limits, mounts and ports
    GET /containers/ID/logs?stdout&stderr&tail&since  its logs, read once (never followed)
    GET /events?since&until&filters                   how given containers stopped (die, oom), over a past
                                                      window of at most an hour: type, time and exit code only
    GET /system/df                                    disk used by images, containers, volumes and build cache
    GET /containers/ID/files?path=P                   (this gateway's own) one file inside a container, at most
                                                      2 MB, or the names in one of its folders; read from the
                                                      runtime's archive API, never passed on whole

And one change, only where root allowed it:

    POST /containers/ID/restart?t=N                   restart a container that /etc/holmes-node/actions.json
                                                      (root-owned) lists, at most once per 5 minutes

Without that file nothing is restarted. Anything else (starting, stopping, exec, images, volumes, following events)
is refused. Environment variables, which often hold passwords, are removed from every answer (only their names
are kept), and so are labels other than the Compose project and service. Files that hold credentials (keys,
.env files, /run/secrets, ...) are refused inside containers too.

It is one self-contained file (standard library only, Python 3.7+), installed root-owned outside the agent's
home so the agent's user can't change what the gateway runs. systemd starts it on the first connection
(holmes-docker-gateway.socket, which makes the socket readable by the agent's group only).
Run by hand for a test: python3 docker_gateway.py --listen /tmp/gw.sock
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import http.client
import io
import json
import logging
import os
import re
import socket
import posixpath
import sys
import tarfile
import threading
import time
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingMixIn, UnixStreamServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

log = logging.getLogger("holmes-docker-gateway")

UPSTREAMS = ("/run/docker.sock", "/var/run/docker.sock", "/run/podman/podman.sock")
LISTEN = "/run/holmes-docker-gateway/docker.sock"
MAX_JSON = 16 * 1024 * 1024  # a container listing or inspect
MAX_LOGS = 64 * 1024 * 1024  # one logs answer; the agent asks for a tail
MAX_ERROR = 64 * 1024
UPSTREAM_TIMEOUT = 30.0
CLIENT_TIMEOUT = 30.0
MAX_CONCURRENT = 16
MAX_EVENTS = 1024 * 1024  # one events answer, before it is cut down to type, time and exit code
EVENTS_WINDOW = 3600  # an events question covers at most this many seconds
EVENTS_AHEAD = 5  # and ends at most this far in the future (Docker holds the answer open until then)
EVENT_KINDS = ("die", "oom")
ALLOW_FILE = "/etc/holmes-node/actions.json"  # the same file holmes_node/actions.py reads
RESTART_COOLDOWN = 300.0
RESTART_TIMEOUT = 60.0
MAX_FILE = 2 * 1024 * 1024  # a file inside a container: larger ones are described, not read
MAX_SCAN = 128 * 1024 * 1024  # how much of a folder's archive is read to list it
MAX_ENTRIES = 2000  # names listed from one folder
MAX_ENV_NAMES = 300
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}$")

# Inside containers, never: the same credentials the agent's own policy refuses (holmes_node/policy.py, which
# checks first; this is the gateway's own line), matched on the whole path and on the file name, lowercased.
FILE_DENY = (
    "/proc", "/proc/*", "/sys", "/sys/*", "/dev", "/dev/*", "/run/secrets", "/run/secrets/*", "/var/run/secrets",
    "/var/run/secrets/*", "/etc/shadow*", "/etc/gshadow*", "/etc/sudoers*", "/etc/ssh/ssh_host_*_key",
    "/etc/ssl/private/*", "*/.ssh/*", "*/.gnupg/*", "*/.aws/*", "*/.kube/*", "*/.docker/config.json",
    "*/.netrc", "*/.pgpass", "*/.my.cnf", "*/.git-credentials", "*/.vault-token", "*.key", "*.pem", "*.p12", "*.pfx",
    "*.jks", "*.keystore", "*.keytab", "*.kdbx", "*.keyring", "id_rsa*", "id_ed25519*", "id_ecdsa*", "*.env", ".env",
    ".env.*", "*secret*", "*credential*", "*password*", "*htpasswd*", "*kubeconfig*", "*/token", "*node-token",
)

# The same labels the agent keeps (holmes_node.containers): the rest can carry secrets.
LABEL_KEEP_PREFIXES = (
    "com.docker.compose.project",
    "com.docker.compose.service",
    "io.podman.compose.project",
    "io.podman.compose.service",
    "PODMAN_SYSTEMD_UNIT",
    "org.opencontainers.image.title",
    "org.opencontainers.image.version",
    "holmes.",
)

_ID = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
_API_VERSION = re.compile(r"^/v[0-9]{1,2}\.[0-9]{1,3}(?=/)")
_FLAG = re.compile(r"^(0|1|true|false)$")
_COUNT = re.compile(r"^([0-9]{1,9}|all)$")
_TIME = re.compile(r"^[0-9]{1,12}(\.[0-9]{1,9})?$")
# path -> (route name, allowed query parameters with the values each accepts)
ROUTES: List[Tuple["re.Pattern[str]", str, Dict[str, "re.Pattern[str]"]]] = [
    (re.compile(r"^/_ping$"), "ping", {}),
    (re.compile(r"^/version$"), "version", {}),
    (re.compile(r"^/system/df$"), "df", {}),
    (re.compile(r"^/containers/json$"), "list", {"all": _FLAG, "limit": _COUNT}),
    (re.compile(r"^/containers/" + _ID + r"/json$"), "inspect", {}),
    (re.compile(r"^/containers/" + _ID + r"/logs$"), "logs", {
        "stdout": _FLAG, "stderr": _FLAG, "timestamps": _FLAG, "tail": _COUNT, "since": _TIME, "until": _TIME,
    }),
]
REFUSED = ("holmes-docker-gateway allows only reading containers: GET /containers/json, "
           "/containers/ID/json, /containers/ID/logs (no follow), /containers/ID/files?path=P (a file or a folder's "
           "names, never credentials), /system/df and /events (die and oom of given containers, over a past "
           "window); and POST /containers/ID/restart of the containers root allowed")
_CONTAINER_ID = re.compile("^" + _ID + "$")
_RESTART = re.compile(r"^/containers/(" + _ID + r")/restart$")
_FILES = re.compile(r"^/containers/(" + _ID + r")/files$")
_STOP_SECONDS = re.compile(r"^[0-9]{1,2}$")


def allowed_containers(path: str = ALLOW_FILE, require_root: bool = True) -> Any:
    """"all", or the names of the containers root allows restarting; [] when nothing is (or the file is unsafe)."""
    try:
        if require_root:
            for p in (path, os.path.dirname(path)):
                st = os.stat(p)
                if st.st_uid != 0 or st.st_mode & 0o022:
                    log.warning("%s is not root's alone: no restarts", p)
                    return []
        with open(path, "rb") as f:
            data = json.loads(f.read(65536))
    except (OSError, ValueError):
        return []
    restart = data.get("restart") if isinstance(data, dict) else None
    names = restart.get("containers", []) if isinstance(restart, dict) else []
    if names == "all":
        return "all"
    return [n for n in names if isinstance(n, str) and _CONTAINER_ID.match(n)] if isinstance(names, list) else []


def restart_target(target: str) -> Tuple[str, str]:
    """(container id, upstream path) of a restart request, or Refused."""
    if len(target) > 2048:
        raise Refused(414, "request target too long")
    parts = urlsplit(target)
    found = _RESTART.match(_API_VERSION.sub("", parts.path, count=1))
    if found is None:
        raise Refused(403, REFUSED)
    args = parse_qsl(parts.query, keep_blank_values=True)
    if any(k != "t" or not _STOP_SECONDS.match(v) for k, v in args):
        raise Refused(403, f"{REFUSED}; a restart takes only t (seconds to stop, 0-99)")
    stop = dict(args).get("t", "10")
    return found.group(1), f"/containers/{found.group(1)}/restart?t={stop}"


class Refused(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def file_path_ok(path: str) -> bool:
    """A path inside a container that may be asked for: absolute, one spelling, not a credential."""
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or len(path) > 1024:
        return False
    if path != "/" and (posixpath.normpath(path) != path or path.startswith("//")):
        return False
    lowered = path.lower()
    for pattern in FILE_DENY:
        if fnmatch.fnmatchcase(lowered, pattern) or fnmatch.fnmatchcase(posixpath.basename(lowered), pattern):
            return False
    base = posixpath.basename(lowered)
    return "passwd" not in base or path in ("/etc/passwd", "/etc/passwd-")


def files_target(target: str) -> Tuple[str, str]:
    """(container id, path inside it) of a files request, or Refused."""
    if len(target) > 2048:
        raise Refused(414, "request target too long")
    parts = urlsplit(target)
    found = _FILES.match(_API_VERSION.sub("", parts.path, count=1))
    if found is None:
        raise Refused(403, REFUSED)
    args = parse_qsl(parts.query, keep_blank_values=True)
    if len(args) != 1 or args[0][0] != "path":
        raise Refused(403, f"{REFUSED}; files take exactly one path")
    path = args[0][1]
    if not file_path_ok(path):
        raise Refused(403, f"{path[:200]} is refused: credentials, secrets and /proc, /sys, /dev are never read")
    return found.group(1), path


class _Capped(io.RawIOBase):
    """At most ``limit`` bytes of a stream, then the end, remembering that it was cut."""

    def __init__(self, raw: Any, limit: int) -> None:
        self.raw = raw
        self.left = limit
        self.cut = False

    def readable(self) -> bool:
        return True

    def readinto(self, buf: Any) -> int:
        if self.left <= 0:
            self.cut = True
            return 0
        data = self.raw.read(min(len(buf), self.left, 65536))
        if not data:
            return 0
        n = len(data)
        buf[:n] = data
        self.left -= n
        return n


def _kind(member: tarfile.TarInfo) -> str:
    return ("dir" if member.isdir() else "file" if member.isreg() else "link" if member.issym() or member.islnk()
            else "other")


def _entry(name: str, member: Optional[tarfile.TarInfo]) -> Dict[str, Any]:
    if member is None:  # a folder known only from the paths below it
        return {"name": name, "kind": "dir", "size": None, "mode": None, "mtime": None, "owner": None, "link": None}
    owner = f"{member.uname or member.uid}:{member.gname or member.gid}"
    return {"name": name, "kind": _kind(member), "size": member.size if member.isreg() else None,
            "mode": member.mode & 0o7777, "mtime": int(member.mtime), "owner": owner,
            "link": member.linkname[:500] if member.issym() or member.islnk() else None}


def read_archive(stream: Any, path: str, max_file: int = MAX_FILE, max_scan: int = MAX_SCAN,
                 max_entries: int = MAX_ENTRIES) -> Dict[str, Any]:
    """What a runtime's archive of ``path`` (a tar stream) holds: the file and its bytes (when it is a regular file
    of at most max_file bytes), or the names directly in the folder. Reads at most max_scan bytes."""
    capped = _Capped(stream, max_scan)
    base = posixpath.basename(path.rstrip("/"))
    out: Dict[str, Any] = {"path": path, "kind": "dir", "entries": [], "cut": False, "data": None}
    children: Dict[str, Optional[tarfile.TarInfo]] = {}
    first = True
    try:
        with tarfile.open(fileobj=io.BufferedReader(capped, 65536), mode="r|") as tar:
            for member in tar:
                name = member.name
                while name.startswith("./"):
                    name = name[2:]
                name = name.strip("/")
                if first:
                    first = False
                    if base and name == base:  # the target itself: a file, a link, or the folder's own entry
                        out.update(_entry(base, member))
                        out["path"] = path
                        if member.isreg() and member.size <= max_file:
                            f = tar.extractfile(member)
                            out["data"] = f.read(max_file + 1) if f else None
                        if not member.isdir():
                            out.pop("entries")
                            return out
                        continue
                rel = name[len(base) + 1:] if base and name.startswith(base + "/") else name
                if not rel:
                    continue
                head, _, rest = rel.partition("/")
                if head not in children or (not rest and children[head] is None):
                    if head not in children and len(children) >= max_entries:
                        out["cut"] = True
                        break
                    children[head] = None if rest else member
    except tarfile.TarError:
        if not capped.cut and first:
            raise
        out["cut"] = True
    out["cut"] = out["cut"] or capped.cut
    out["entries"] = sorted((_entry(n, m) for n, m in children.items()), key=lambda e: (e["kind"] != "dir", e["name"]))
    return out


def env_names(env: Any) -> List[str]:
    """The names of a container's environment variables, never their values."""
    names: List[str] = []
    for item in env if isinstance(env, list) else []:
        name = str(item).split("=", 1)[0]
        if _ENV_NAME.match(name) and name not in names:
            names.append(name)
        if len(names) >= MAX_ENV_NAMES:
            break
    return names


def scrub_df(data: Any) -> Dict[str, Any]:
    """Docker's disk use, without labels or mount points."""
    data = data if isinstance(data, dict) else {}
    usage = lambda v: v.get("UsageData") if isinstance(v.get("UsageData"), dict) else {}  # noqa: E731
    return {
        "LayersSize": data.get("LayersSize"),
        "Images": [dict(_pick(i, ("Id", "Size", "SharedSize", "Containers", "Created")),
                        RepoTags=[str(t)[:200] for t in (i.get("RepoTags") or [])[:5]])
                   for i in data.get("Images") or [] if isinstance(i, dict)],
        "Containers": [_pick(c, ("Id", "Names", "Image", "State", "SizeRw", "SizeRootFs"))
                       for c in data.get("Containers") or [] if isinstance(c, dict)],
        "Volumes": [{"Name": str(v.get("Name", ""))[:200], "Driver": v.get("Driver"),
                     "Size": usage(v).get("Size"), "RefCount": usage(v).get("RefCount")}
                    for v in data.get("Volumes") or [] if isinstance(v, dict)],
        "BuildCache": [_pick(b, ("Type", "Size", "InUse", "Shared")) for b in data.get("BuildCache") or []
                       if isinstance(b, dict)],
    }


def _events_query(query: str, now: float) -> str:
    """since, until and filters of an events question, checked: given containers' die/oom, a bounded past window."""
    args = dict(parse_qsl(query, keep_blank_values=True))
    if set(args) != {"since", "until", "filters"}:
        raise Refused(403, f"{REFUSED}; events need exactly since, until and filters")
    if not (_TIME.match(args["since"]) and _TIME.match(args["until"])):
        raise Refused(403, f"{REFUSED}; since and until are Unix times")
    since, until = float(args["since"]), float(args["until"])
    if not (since < until <= now + EVENTS_AHEAD and until - since <= EVENTS_WINDOW):
        raise Refused(403, f"{REFUSED}; events cover a past window of at most {EVENTS_WINDOW} s")
    try:
        filters = json.loads(args["filters"])
    except ValueError:
        raise Refused(403, f"{REFUSED}; filters must be JSON") from None
    ids = filters.get("container") if isinstance(filters, dict) else None
    if (not isinstance(filters, dict) or set(filters) != {"type", "container", "event"}
            or filters["type"] != ["container"]
            or not isinstance(filters["event"], list) or not filters["event"]
            or any(e not in EVENT_KINDS for e in filters["event"])
            or not isinstance(ids, list) or not 0 < len(ids) <= 50
            or not all(isinstance(i, str) and _CONTAINER_ID.match(i) for i in ids)):
        raise Refused(403, f"{REFUSED}; events filters: type container, the containers, event die and/or oom")
    clean = json.dumps({"type": ["container"], "container": ids, "event": filters["event"]}, separators=(",", ":"))
    return urlencode([("since", args["since"]), ("until", args["until"]), ("filters", clean)])


def route(target: str, now: Optional[float] = None) -> Tuple[str, str]:
    """(route name, upstream path with only the allowed query) for a request target, or Refused."""
    if len(target) > 2048:
        raise Refused(414, "request target too long")
    parts = urlsplit(target)
    path = _API_VERSION.sub("", parts.path, count=1)
    if path == "/events":
        return "events", "/events?" + _events_query(parts.query, time.time() if now is None else now)
    for pattern, name, allowed in ROUTES:
        if not pattern.match(path):
            continue
        query = []
        for key, value in parse_qsl(parts.query, keep_blank_values=True):
            check = allowed.get(key)
            if check is None or not check.match(value):
                raise Refused(403, f"{REFUSED}; not allowed here: {key}={value[:40]}")
            query.append((key, value))
        return name, path + ("?" + urlencode(query) if query else "")
    raise Refused(403, REFUSED)


def _labels(labels: Any) -> Dict[str, str]:
    if not isinstance(labels, dict):
        return {}
    return {str(k): str(v)[:200] for k, v in labels.items() if str(k).startswith(LABEL_KEEP_PREFIXES)}


def _pick(data: Any, keys: Tuple[str, ...]) -> Dict[str, Any]:
    data = data if isinstance(data, dict) else {}
    return {k: data[k] for k in keys if k in data}


def scrub_list(items: Any) -> List[Dict[str, Any]]:
    out = []
    for c in items if isinstance(items, list) else []:
        item = _pick(c, ("Id", "Names", "Image", "ImageID", "State", "Status", "Created"))
        item["Labels"] = _labels((c or {}).get("Labels"))
        out.append(item)
    return out


def scrub_events(body: bytes) -> bytes:
    """Docker's events, one JSON object a line, cut down to what happened when: no labels, no image, no name."""
    out = []
    for line in body.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        actor = event.get("Actor") if isinstance(event.get("Actor"), dict) else {}
        attrs = actor.get("Attributes") if isinstance(actor.get("Attributes"), dict) else {}
        code = attrs.get("exitCode", attrs.get("containerExitCode"))
        item = {"Type": event.get("Type"), "Action": event.get("Action") or event.get("status"),
                "id": actor.get("ID") or event.get("id"), "time": event.get("time"), "timeNano": event.get("timeNano"),
                "exitCode": str(code)[:12] if code is not None else None}
        out.append(json.dumps(item))
    return ("\n".join(out) + ("\n" if out else "")).encode()


def scrub_inspect(data: Any) -> Dict[str, Any]:
    """Only what the agent reads: no environment, no command-line secrets beyond what ps shows anyway."""
    data = data if isinstance(data, dict) else {}
    config = data.get("Config") if isinstance(data.get("Config"), dict) else {}
    host = data.get("HostConfig") if isinstance(data.get("HostConfig"), dict) else {}
    net = data.get("NetworkSettings") if isinstance(data.get("NetworkSettings"), dict) else {}
    log_config = host.get("LogConfig") if isinstance(host.get("LogConfig"), dict) else {}
    out = _pick(data, ("Id", "Name", "Created", "RestartCount", "Image"))
    out["State"] = _pick(data.get("State"), ("Status", "Running", "Paused", "Restarting", "OOMKilled", "Dead",
                                             "Pid", "ExitCode", "Error", "StartedAt", "FinishedAt", "Health"))
    out["Config"] = _pick(config, ("Image", "User", "Cmd", "Entrypoint", "WorkingDir"))
    out["Config"]["Labels"] = _labels(config.get("Labels"))
    out["Config"]["EnvNames"] = env_names(config.get("Env"))  # names only: the values often hold passwords
    out["HostConfig"] = _pick(host, ("RestartPolicy", "Memory", "MemorySwap", "NanoCpus", "CpuQuota",
                                     "CpuPeriod", "PidsLimit"))
    out["HostConfig"]["LogConfig"] = {"Type": log_config.get("Type")}  # its options can hold credentials
    out["Mounts"] = [_pick(m, ("Type", "Source", "Destination", "RW"))
                     for m in data.get("Mounts") or [] if isinstance(m, dict)]
    networks = net.get("Networks") if isinstance(net.get("Networks"), dict) else {}
    out["NetworkSettings"] = {"Ports": net.get("Ports"), "Networks": {str(n): {} for n in networks}}
    return out


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("localhost", timeout=UPSTREAM_TIMEOUT)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


class Handler(BaseHTTPRequestHandler):
    server: "Gateway"
    protocol_version = "HTTP/1.0"  # one request per connection; a logs answer ends when the connection closes
    server_version = "holmes-docker-gateway"
    sys_version = ""
    timeout = CLIENT_TIMEOUT

    def address_string(self) -> str:  # a Unix socket has no client address
        return "local"

    def log_request(self, code: Any = "-", size: Any = "-") -> None:  # the agent polls: don't log each read
        pass

    def log_message(self, format: str, *args: Any) -> None:
        log.warning("%s", format % args)

    def _send(self, status: int, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _refuse(self, status: int, message: str) -> None:
        log.warning("refused %s %s: %s", self.command, self.path[:200], message)
        self._send(status, json.dumps({"message": message}).encode())

    def do_GET(self) -> None:
        if not self.server.slots.acquire(blocking=False):
            self._send(503, json.dumps({"message": "holmes-docker-gateway is busy, try again"}).encode())
            return
        try:
            self._get()
        finally:
            self.server.slots.release()

    def _get(self) -> None:
        if _FILES.match(_API_VERSION.sub("", urlsplit(self.path).path, count=1)):
            self._files()
            return
        try:
            name, path = route(self.path)
        except Refused as e:
            self._refuse(e.status, str(e))
            return
        conn = _UnixConnection(self.server.upstream)
        try:
            conn.request("GET", path, headers={"Host": "docker"})
            resp = conn.getresponse()
            if resp.status != 200:
                self._send(resp.status, resp.read(MAX_ERROR), resp.getheader("Content-Type", "application/json"))
            elif name == "logs":
                self._stream(resp)
            elif name == "events":
                body = resp.read(MAX_EVENTS + 1)
                if len(body) > MAX_EVENTS:
                    self._send(502, json.dumps({"message": f"answer over {MAX_EVENTS} bytes"}).encode())
                    return
                self._send(200, scrub_events(body))
            else:
                body = resp.read(MAX_JSON + 1)
                if len(body) > MAX_JSON:
                    self._send(502, json.dumps({"message": f"answer over {MAX_JSON} bytes"}).encode())
                    return
                if name in ("list", "inspect", "df"):
                    data = json.loads(body)
                    scrub = scrub_list if name == "list" else scrub_inspect if name == "inspect" else scrub_df
                    body = json.dumps(scrub(data)).encode()
                self._send(200, body, resp.getheader("Content-Type", "application/json"))
        except (OSError, http.client.HTTPException, ValueError) as e:
            log.warning("GET %s on %s failed: %s", path, self.server.upstream, e)
            try:
                self._send(502, json.dumps({"message": f"GET {path} on {self.server.upstream}: {e}"}).encode())
            except OSError:
                pass  # the agent went away
        finally:
            conn.close()

    def _files(self) -> None:
        """One file inside a container, or the names in one of its folders, as JSON (never the archive itself)."""
        try:
            cid, path = files_target(self.path)
        except Refused as e:
            self._refuse(e.status, str(e))
            return
        conn = _UnixConnection(self.server.upstream)
        upstream = f"/containers/{cid}/archive?path={quote(path, safe='/')}"
        try:
            conn.request("GET", upstream, headers={"Host": "docker"})
            resp = conn.getresponse()
            if resp.status != 200:
                self._send(resp.status, resp.read(MAX_ERROR), resp.getheader("Content-Type", "application/json"))
                return
            found = read_archive(resp, path)
        except (OSError, http.client.HTTPException, tarfile.TarError) as e:
            log.warning("GET %s on %s failed: %s", upstream, self.server.upstream, e)
            try:
                self._send(502, json.dumps({"message": f"reading {path} in {cid}: {e}"}).encode())
            except OSError:
                pass
            return
        finally:
            conn.close()
        if found["kind"] == "dir" and not file_path_ok(path.rstrip("/") + "/x"):
            self._refuse(403, f"{path} holds credentials: not listed")
            return
        data = found.pop("data")
        if data is not None:
            found["data"] = base64.b64encode(data).decode()
        self._send(200, json.dumps(found).encode())

    def _stream(self, resp: http.client.HTTPResponse) -> None:
        self.send_response(200)
        self.send_header("Content-Type", resp.getheader("Content-Type", "application/octet-stream"))
        self.end_headers()
        sent = 0
        try:
            while sent < MAX_LOGS:
                chunk = resp.read(min(65536, MAX_LOGS - sent))
                if not chunk:
                    break
                self.wfile.write(chunk)
                sent += len(chunk)
        except (OSError, http.client.HTTPException) as e:  # the answer has begun: closing is all that's left
            log.warning("logs cut short after %d bytes: %s", sent, e)

    def do_POST(self) -> None:
        if not self.server.slots.acquire(blocking=False):
            self._send(503, json.dumps({"message": "holmes-docker-gateway is busy, try again"}).encode())
            return
        try:
            self._restart()
        finally:
            self.server.slots.release()

    def _upstream(self, method: str, path: str, timeout: float = UPSTREAM_TIMEOUT) -> Tuple[int, bytes]:
        conn = _UnixConnection(self.server.upstream)
        conn.timeout = timeout
        try:
            conn.request(method, path, headers={"Host": "docker", "Content-Length": "0"} if method == "POST"
                         else {"Host": "docker"})
            resp = conn.getresponse()
            return resp.status, resp.read(MAX_JSON)
        finally:
            conn.close()

    def _restart(self) -> None:
        if self.headers.get("Content-Length", "0") not in ("", "0") or self.headers.get("Transfer-Encoding"):
            self._refuse(400, "a restart has no body")
            return
        try:
            cid, path = restart_target(self.path)
        except Refused as e:
            self._refuse(e.status, str(e))
            return
        allowed = self.server.allowed()
        try:
            status, body = self._upstream("GET", f"/containers/{cid}/json")
            if status != 200:
                self._send(status, body[:MAX_ERROR])
                return
            info = json.loads(body)
            name = str(info.get("Name") or "").lstrip("/")
            full_id = str(info.get("Id") or "")
            if allowed != "all" and name not in allowed:
                self._refuse(403, f"restarting {name or cid} is not allowed ({ALLOW_FILE} does not list it)")
                return
            now = time.monotonic()
            with self.server.lock:
                last = self.server.restarted.get(full_id)
                if last is not None and now - last < RESTART_COOLDOWN:
                    self._refuse(429, f"{name} was restarted {now - last:.0f} s ago; once per "
                                      f"{RESTART_COOLDOWN / 60:.0f} min")
                    return
                self.server.restarted[full_id] = now
            log.warning("restarting %s (%s) for the agent", name, full_id[:12])
            status, body = self._upstream("POST", path, timeout=RESTART_TIMEOUT)
            self._send(status, body[:MAX_ERROR] if status >= 300 else b"")
        except (OSError, http.client.HTTPException, ValueError) as e:
            log.warning("restart of %s failed: %s", cid, e)
            try:
                self._send(502, json.dumps({"message": f"restart {cid} on {self.server.upstream}: {e}"}).encode())
            except OSError:
                pass

    def _not_allowed(self) -> None:
        self._refuse(405, REFUSED)

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _not_allowed


class Gateway(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True

    def __init__(self, listen: Any, upstream: str, allowed: Any = allowed_containers) -> None:
        """listen: a path to create, or a socket systemd already opened. allowed: what may be restarted, read
        again for each restart (so a change to the file needs no restart of the gateway)."""
        self.upstream = upstream
        self.allowed = allowed
        self.restarted: Dict[str, float] = {}
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT)
        if isinstance(listen, socket.socket):
            UnixStreamServer.__init__(self, "", Handler, bind_and_activate=False)
            self.socket.close()
            self.socket = listen
        else:
            if os.path.exists(listen):
                os.unlink(listen)
            UnixStreamServer.__init__(self, listen, Handler)
            os.chmod(listen, 0o660)


def activated_socket() -> Optional[socket.socket]:
    """The socket systemd passed (socket activation), if any."""
    if os.environ.get("LISTEN_PID") == str(os.getpid()) and os.environ.get("LISTEN_FDS") == "1":
        return socket.socket(fileno=3)
    return None


def default_upstream() -> Optional[str]:
    return next((p for p in UPSTREAMS if os.path.exists(p)), None)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--upstream", help="the runtime's socket (default: the first of %s)" % ", ".join(UPSTREAMS))
    parser.add_argument("--listen", help="a socket path to create, when not started by systemd")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    upstream = args.upstream or default_upstream()
    if not upstream:
        log.error("no container runtime socket found (looked for %s)", ", ".join(UPSTREAMS))
        return 1
    listen: Any = activated_socket() or args.listen
    if listen is None:
        log.error("not started by systemd and no --listen PATH given")
        return 2
    server = Gateway(listen, upstream)
    allowed = allowed_containers()
    log.info("read-only access to %s for the agent (container listing, state and logs); restarts: %s", upstream,
             "every container" if allowed == "all" else ", ".join(allowed) or "none")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
