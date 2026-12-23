import http.client
import json
import shutil
import socket
import struct
import tempfile
import threading
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingMixIn, UnixStreamServer

import pytest

from holmes_node import containers, docker_gateway
from holmes_node.cgroups import CgroupReader
from holmes_node.containers import ContainerApi
from holmes_node.discovery import Discovery
from holmes_node.docker_gateway import Gateway, Refused, route, scrub_events, scrub_inspect, scrub_list
from holmes_node.logwatch import demux_docker_stream
from holmes_node.procfs import ProcReader

CID = "f" * 64


def _frame(text, stream=1):
    data = text.encode()
    return struct.pack(">BxxxI", stream, len(data)) + data


LOGS = _frame("2026-12-23T10:00:00.000000001Z first line\n") + _frame("2026-12-23T10:00:01.0Z error: boom\n", 2)

UPSTREAM = {
    "/_ping": (b"OK", "text/plain"),
    "/version": ({"Version": "27.0", "Components": [{"Name": "Engine"}]}, None),
    "/containers/json?all=1": ([{
        "Id": CID, "Names": ["/lawflow-redis-1"], "Image": "redis:7.4.9-alpine", "State": "running",
        "Command": "redis-server --requirepass hunter2",
        "Labels": {"com.docker.compose.project": "lawflow", "com.docker.compose.service": "redis",
                   "traefik.http.middlewares.auth.basicauth.users": "admin:$apr1$hunter2"},
    }], None),
    f"/containers/{CID}/json": ({
        "Id": CID, "Name": "/lawflow-redis-1", "RestartCount": 2, "Created": "2026-12-01T00:00:00Z",
        "State": {"Status": "running", "Running": True, "OOMKilled": False, "ExitCode": 0,
                  "StartedAt": "2026-12-22T09:00:00Z"},
        "Config": {"Image": "redis:7.4.9-alpine", "User": "999", "Env": ["REDIS_PASSWORD=hunter2"],
                   "Cmd": ["redis-server"], "Labels": {"com.docker.compose.service": "redis", "secret": "hunter2"}},
        "HostConfig": {"LogConfig": {"Type": "awslogs", "Config": {"awslogs-credentials": "hunter2"}},
                       "Memory": 0, "Binds": ["/srv:/srv"], "Privileged": False},
        "Mounts": [{"Type": "bind", "Source": "/srv/redis", "Destination": "/data", "RW": True}],
        "NetworkSettings": {"Ports": {"6379/tcp": None}, "Networks": {"lawflow_default": {"IPAddress": "172.18.0.2"}}},
        "GraphDriver": {"Data": {"UpperDir": "/var/lib/docker/overlay2/x"}},
    }, None),
    f"/containers/{CID}/logs?stdout=1&stderr=1&timestamps=1&tail=200": (LOGS, "application/vnd.docker.multiplexed-stream"),
}
NOW = 1798000000.0
EVENTS_QUERY = ("since=1797999990&until=1798000001&filters=%7B%22type%22%3A%5B%22container%22%5D%2C%22container%22"
                "%3A%5B%22" + CID + "%22%5D%2C%22event%22%3A%5B%22die%22%2C%22oom%22%5D%7D")
EVENTS = [
    {"status": "die", "id": CID, "from": "redis:7", "Type": "container", "Action": "die",
     "Actor": {"ID": CID, "Attributes": {"exitCode": "0", "name": "lawflow-redis-1", "secret": "hunter2"}},
     "time": 1797999995, "timeNano": 1797999995000000000},
    {"Type": "container", "Action": "die", "Actor": {"ID": CID, "Attributes": {"exitCode": "137"}}, "time": 1797999998},
]
UPSTREAM["/events?" + EVENTS_QUERY] = ("\n".join(json.dumps(e) for e in EVENTS).encode() + b"\n", "application/json")


class _Server(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True


def _upstream_handler(seen):
    class Handler(BaseHTTPRequestHandler):
        def address_string(self):
            return "unix"

        def log_message(self, *args):
            pass

        def _reply(self):
            seen.append((self.command, self.path))
            if self.command == "POST" and self.path == f"/containers/{CID}/restart?t=10":
                self.send_response(204)
                self.end_headers()
                return
            body, ctype = UPSTREAM.get(self.path, (None, None))
            if self.command != "GET" or body is None:
                self.send_response(404)
                self.send_header("Content-Length", "24")
                self.end_headers()
                self.wfile.write(b'{"message":"no such one"}'[:24])
                return
            if not isinstance(body, bytes):
                body, ctype = json.dumps(body).encode(), "application/json"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = do_DELETE = _reply

    return Handler


@pytest.fixture
def short_dir():
    """Socket paths must stay under 108 bytes: pytest's tmp_path can be longer."""
    d = tempfile.mkdtemp(prefix="hgw")
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def gateway(short_dir):
    """(gateway socket, upstream socket, requests the upstream saw)"""
    seen = []
    up_path, gw_path = short_dir + "/docker.sock", short_dir + "/gw.sock"
    upstream = _Server(up_path, _upstream_handler(seen))
    gw = Gateway(gw_path, up_path)
    for s in (upstream, gw):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield gw_path, up_path, seen
    for s in (gw, upstream):
        s.shutdown()
        s.server_close()


def _request(sock_path, method, path):
    conn = http.client.HTTPConnection("localhost", timeout=5)
    conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.sock.connect(sock_path)
    conn.request(method, path)
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, body


# ------------------------------------------------------------------ routes


@pytest.mark.parametrize("target, name, upstream", [
    ("/_ping", "ping", "/_ping"),
    ("/version", "version", "/version"),
    ("/v1.43/version", "version", "/version"),
    ("/containers/json?all=1", "list", "/containers/json?all=1"),
    (f"/containers/{CID}/json", "inspect", f"/containers/{CID}/json"),
    ("/containers/lawflow-redis-1/json", "inspect", "/containers/lawflow-redis-1/json"),
    (f"/containers/{CID}/logs?stdout=1&stderr=1&timestamps=1&since=1766484000.123456&tail=200", "logs",
     f"/containers/{CID}/logs?stdout=1&stderr=1&timestamps=1&since=1766484000.123456&tail=200"),
])
def test_allowed_routes(target, name, upstream):
    assert route(target) == (name, upstream)


def test_events_only_how_given_containers_stopped_over_a_past_window():
    assert route("/events?" + EVENTS_QUERY, now=NOW) == ("events", "/events?" + EVENTS_QUERY)
    filters = '{"type":["container"],"container":["%s"],"event":["die"]}' % CID
    for query in [
        "since=1797999990&filters=" + filters,                                     # no until: would never end
        f"since=1797999990&until={NOW + 60:.0f}&filters=" + filters,              # held open for a minute
        f"since={NOW - 7200:.0f}&until={NOW:.0f}&filters=" + filters,             # more than an hour
        f"since={NOW:.0f}&until={NOW - 10:.0f}&filters=" + filters,               # backwards
        f"since={NOW - 10:.0f}&until={NOW:.0f}&filters=" + filters.replace("die", "start"),
        f"since={NOW - 10:.0f}&until={NOW:.0f}&filters=" + filters.replace('"container":["%s"],' % CID, ""),
        f"since={NOW - 10:.0f}&until={NOW:.0f}&filters=" + filters.replace("container", "image", 1),
        f"since={NOW - 10:.0f}&until={NOW:.0f}&filters=" + filters.replace(CID, "../x"),
        f"since={NOW - 10:.0f}&until={NOW:.0f}&filters=nope",
        f"since={NOW - 10:.0f}&until={NOW:.0f}&filters=" + filters + "&type=network",
    ]:
        with pytest.raises(Refused):
            route("/events?" + query.replace('"', "%22").replace(" ", ""), now=NOW)


def test_events_keep_only_what_happened():
    body = scrub_events(UPSTREAM["/events?" + EVENTS_QUERY][0] + b"not json\n")
    assert b"hunter2" not in body and b"lawflow" not in body and b"redis" not in body
    events = [json.loads(line) for line in body.splitlines()]
    assert [(e["Action"], e["exitCode"], e["id"]) for e in events] == [("die", "0", CID), ("die", "137", CID)]


@pytest.mark.parametrize("target", [
    f"/containers/{CID}/logs?follow=1",                  # would hold a connection open forever
    f"/containers/{CID}/logs?stdout=1&details=1",        # parameters not on the list
    f"/containers/{CID}/logs?tail=1;rm",                  # values not of their kind
    "/containers/json?filters=%7B%7D",
    f"/containers/{CID}/exec",
    f"/containers/{CID}/archive?path=/etc/shadow",
    f"/containers/{CID}/export",
    "/containers/..%2F..%2Fimages/json",
    "/images/json",
    "/info",
    "/events",
    "/secrets",
    "/" + "a" * 3000,
])
def test_everything_else_is_refused(target):
    with pytest.raises(Refused):
        route(target)


def test_scrubbing_removes_secrets():
    listing = scrub_list(UPSTREAM["/containers/json?all=1"][0])
    inspect = scrub_inspect(UPSTREAM[f"/containers/{CID}/json"][0])
    for data in (listing, inspect):
        assert "hunter2" not in json.dumps(data)
    assert listing[0]["Names"] == ["/lawflow-redis-1"] and listing[0]["Labels"]["com.docker.compose.project"] == "lawflow"
    assert inspect["State"]["Running"] and inspect["RestartCount"] == 2 and inspect["Config"]["User"] == "999"
    assert inspect["HostConfig"]["LogConfig"] == {"Type": "awslogs"}
    assert "Binds" not in inspect["HostConfig"] and "GraphDriver" not in inspect
    assert inspect["NetworkSettings"]["Networks"] == {"lawflow_default": {}}
    assert scrub_inspect(None)["State"] == {} and scrub_list("nonsense") == []


def test_labels_kept_match_the_agent():
    assert docker_gateway.LABEL_KEEP_PREFIXES == containers._LABEL_KEEP_PREFIXES


# --------------------------------------------------------- through the socket


def test_agent_reads_containers_through_the_gateway(gateway):
    gw, _, seen = gateway
    api = ContainerApi(gw)
    assert api.probe() == "docker"
    [c] = api.containers()
    assert (c.name, c.image, c.restart_count, c.log_driver) == ("lawflow-redis-1", "redis:7.4.9-alpine", 2, "awslogs")
    raw = api.get_raw(f"/containers/{CID}/logs?stdout=1&stderr=1&timestamps=1&tail=200")
    assert [line.split(" ", 1)[1] for line in demux_docker_stream(raw)] == ["first line", "error: boom"]
    assert all(method == "GET" for method, _ in seen)


def test_agent_reads_exit_codes_through_the_gateway(gateway, monkeypatch):
    gw, _, _ = gateway
    monkeypatch.setattr(docker_gateway.time, "time", lambda: NOW)
    assert ContainerApi(gw).exits(CID, NOW - 10, NOW + 1) == [("die", 0), ("die", 137)]


def test_refused_requests_never_reach_docker(gateway):
    gw, _, seen = gateway
    for method, path in [("POST", f"/containers/{CID}/stop"), ("DELETE", f"/containers/{CID}"),
                         ("POST", "/containers/create"), ("GET", f"/containers/{CID}/logs?follow=true"),
                         ("GET", "/images/json")]:
        status, body = _request(gw, method, path)
        assert status in (403, 405) and b"only reading containers" in body
    assert seen == []


def test_docker_errors_are_passed_on(gateway):
    gw, _, _ = gateway
    status, body = _request(gw, "GET", "/containers/nope/json")
    assert status == 404 and b"no such one" in body


def test_docker_down_is_a_clear_error(short_dir):
    gw_path = short_dir + "/gw.sock"
    gw = Gateway(gw_path, short_dir + "/missing.sock")
    threading.Thread(target=gw.serve_forever, daemon=True).start()
    try:
        status, body = _request(gw_path, "GET", "/version")
        assert status == 502 and b"missing.sock" in body
    finally:
        gw.shutdown()
        gw.server_close()


def test_socket_from_systemd(short_dir, gateway):
    _, up_path, _ = gateway
    path = short_dir + "/activated.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(8)
    gw = Gateway(listener, up_path)
    threading.Thread(target=gw.serve_forever, daemon=True).start()
    try:
        assert _request(path, "GET", "/_ping") == (200, b"OK")
    finally:
        gw.shutdown()
        gw.server_close()


def test_main_needs_a_runtime(monkeypatch):
    monkeypatch.setattr(docker_gateway, "UPSTREAMS", ("/nonexistent/docker.sock",))
    assert docker_gateway.main(["--listen", "/nonexistent/gw.sock"]) == 1


# ---------------------------------------------------------------- discovery


def test_discovery_uses_the_gateway_and_skips_docker_itself(gateway, tmp_path):
    gw, up_path, _ = gateway
    cg = tmp_path / "cgroup"
    cg.mkdir()
    (cg / "cgroup.controllers").write_text("cpu memory\n")

    class NoSystemd:
        def available(self):
            return True

        def show(self, units, user=False):
            return {}

        def failed_units(self, user=False):
            return []

    inv = Discovery(cgroups=CgroupReader(str(cg)), proc=ProcReader(str(tmp_path / "proc")), systemd=NoSystemd(),
                    sockets=[gw, up_path], gateways=[gw], root_sockets=[up_path],
                    journal_readable=True, own_uid=999).inventory()
    caps = {c.name: c for c in inv.capabilities}
    assert caps[f"container_api:{gw}"].available and "read-only gateway" in caps[f"container_api:{gw}"].detail
    assert f"container_api:{up_path}" not in caps  # not tried: the gateway reads it
    assert [a.name for a in inv.apps if a.kind == "container"] == ["lawflow-redis-1"]


def test_discovery_explains_a_gateway_that_is_down(tmp_path):
    missing = str(tmp_path / "gw.sock")
    open(missing, "w").close()
    cg = tmp_path / "cgroup"
    cg.mkdir()
    disc = Discovery(cgroups=CgroupReader(str(cg)), proc=ProcReader(str(tmp_path / "proc")), sockets=[missing],
                     gateways=[missing], journal_readable=True, own_uid=999)
    _, caps = disc._containers()
    assert not caps[0].available and "holmes-docker-gateway" in caps[0].hint
