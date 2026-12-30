"""Looking at a server from the UI (looks.py): queued by the page, run by the puller through a real agent."""

import json
import os
import signal
import subprocess
import sys
import threading
import time

import pytest

from holmes_fleet import looks, users, web
from holmes_fleet.client import Address, Connection
from holmes_fleet.looks import LookError, Looker
from holmes_fleet.puller import Puller
from holmes_fleet.store import Store
from tests.holmes_fleet.test_web import Client

ED = "AAAAC3NzaC1lZDI1NTE5AAAAIK/J7AyfW/uZ7/ozrZFuXU/YewDEV5MZ7E6tJ84vxM4b"
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(autouse=True)
def fast_hashes(monkeypatch):
    monkeypatch.setattr(users, "ITERATIONS", 1000)
    users._DUMMY.clear()


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "home"))
    for name in ("web-01", "old-01"):
        s.add_server(name, Address("holmes", name), f"holmes-fleet-{name} ssh-ed25519 {ED}", "SHA256:f")
    s.update_server("web-01", agent_version="0.5.0", last_ok_at=time.time())
    s.update_server("old-01", agent_version="0.3.1", last_ok_at=time.time())
    yield s
    s.close()


@pytest.fixture
def looker(store, tmp_path):
    """A Looker whose web-01 is a real holmes-node serve on this machine (no SSH in between)."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "PYTHONPATH": REPO,
           "HOLMES_NODE_STATE": str(tmp_path / "node-state"), "HOLMES_NODE_CONFIG": str(tmp_path / "node.json")}
    opened = []

    def connect(server):
        opened.append(server.name)
        if server.name != "web-01":
            return Connection(["false"], server.name, timeout=5)
        return Connection([sys.executable, "-m", "holmes_node", "serve"], server.name, env=env, timeout=30)

    lk = Looker(store, Puller(store, connect=connect))
    yield lk, opened
    lk.close()


def _run(store, lk, tool, args=None, server="web-01", by="alice"):
    look_id = looks.request(store, server, tool, args or {}, by)
    while lk.run_once():
        pass
    return looks.get(store, look_id)


def test_requests_are_checked_before_they_are_queued(store):
    with pytest.raises(LookError, match="unknown tool 'rm'"):
        looks.request(store, "web-01", "rm", {}, "alice")
    with pytest.raises(LookError, match="takes no 'command'"):
        looks.request(store, "web-01", "processes", {"command": "id"}, "alice")
    with pytest.raises(LookError, match="lines must be a whole number"):
        looks.request(store, "web-01", "journal", {"lines": "100; rm"}, "alice")
    with pytest.raises(LookError, match="user must be true or false"):
        looks.request(store, "web-01", "timers", {"user": "yes"}, "alice")
    with pytest.raises(LookError, match="logs need an app"):
        looks.request(store, "web-01", "logs", {}, "alice")
    # an agent too old for a tool: said at once, with how to update it
    with pytest.raises(LookError, match=r"needs holmes-node 0\.4\.0 or newer on old-01, which runs 0\.3\.1\. "
                                        r"Update it on the control plane: \./fleet install old-01 you@old-01"):
        looks.request(store, "old-01", "read_file", {"path": "/etc/hostname"}, "alice")
    looks.request(store, "old-01", "processes", {}, "alice")  # old tools still work there
    for _ in range(looks.MAX_PER_USER - 1):
        looks.request(store, "web-01", "uptime", {}, "alice")
    with pytest.raises(LookError, match="several looks still running"):
        looks.request(store, "web-01", "uptime", {}, "alice")
    looks.request(store, "web-01", "uptime", {}, "bob")  # others are not held up


def test_looks_run_through_the_agent_and_come_back_as_rows(store, looker, tmp_path):
    lk, opened = looker
    procs = _run(store, lk, "processes", {"sort": "memory", "limit": 5})
    assert procs["status"] == "done", procs["error"]
    rows = procs["result"]["parsed"]["rows"]
    assert 1 <= len(rows) <= 5 and all(isinstance(r["pid"], int) and r["command"] for r in rows)
    assert procs["result"]["output"].startswith("    PID")

    disk = _run(store, lk, "disk")
    assert disk["status"] == "done" and disk["result"]["parsed"]["rows"][0]["mount"].startswith("/")

    folder = tmp_path / "srv" / "shop"
    folder.mkdir(parents=True)
    (folder / "app.conf").write_text("listen 8080\ndb_password = hunter2\n# end\n")
    (folder / "conf.d").mkdir()
    listing = _run(store, lk, "list_dir", {"path": str(folder)})
    names = {r["name"]: r for r in listing["result"]["parsed"]["rows"]}
    assert names["conf.d"]["kind"] == "dir" and names["app.conf"]["kind"] == "file" and names["app.conf"]["size"] == 40

    read = _run(store, lk, "read_file", {"path": str(folder / "app.conf")})
    parsed = read["result"]["parsed"]
    assert parsed["lines"] == [[1, "listen 8080"], [2, "db_password = [REDACTED]"], [3, "# end"]]
    assert parsed["total"] == 3 and parsed["more_from"] is None and str(folder / "app.conf") in parsed["head"]
    assert "hunter2" not in json.dumps(read)
    page = _run(store, lk, "read_file", {"path": str(folder / "app.conf"), "lines": 1, "from_line": 2})
    assert page["result"]["parsed"]["lines"] == [[2, "db_password = [REDACTED]"]]
    assert page["result"]["parsed"]["more_from"] == 3

    # the agent's own policy decides: a refusal comes back as the look's error
    refused = _run(store, lk, "read_file", {"path": "/etc/shadow"})
    assert refused["status"] == "failed" and "path policy" in refused["error"]
    # all of that on one session, kept open while the engineer keeps looking
    assert opened == ["web-01"]


def test_a_server_that_cant_be_reached_fails_the_look(store, looker):
    lk, _ = looker
    store.update_server("old-01", agent_version="0.5.0")
    look = _run(store, lk, "uptime", server="old-01")
    assert look["status"] == "failed" and look["error"]


def test_a_dropped_session_is_opened_again_once(store, looker):
    lk, opened = looker
    assert _run(store, lk, "uptime")["status"] == "done"
    lk._sessions["web-01"][0].close()  # the network dropped it while nobody looked
    assert _run(store, lk, "uptime")["status"] == "done"
    assert opened == ["web-01", "web-01"]
    lk.close_idle(idle=0)
    assert not lk._sessions


def test_parsers_read_what_the_tools_print():
    ports = looks.parse("ports", (
        "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n"
        'tcp   LISTEN 0      511          0.0.0.0:80        0.0.0.0:*    users:(("nginx",pid=812,fd=6),("nginx",pid=811,fd=6))\n'
        "tcp   LISTEN 0      4096            [::]:22           [::]:*\n"
        "udp   UNCONN 0      0      127.0.0.53%lo:53        0.0.0.0:*\n"))
    assert ports["rows"][0] == {"proto": "tcp", "state": "LISTEN", "address": "0.0.0.0", "port": 80,
                                "processes": [{"name": "nginx", "pid": 812}, {"name": "nginx", "pid": 811}]}
    assert ports["rows"][1]["address"] == "::" and ports["rows"][1]["port"] == 22
    assert ports["rows"][2]["address"] == "127.0.0.53%lo" and ports["rows"][2]["port"] == 53

    timers = looks.parse("timers", (
        "NEXT                            LEFT LAST                              PASSED UNIT                  ACTIVATES\n"
        "Wed 2026-12-30 13:00:00 IST 4min 46s Wed 2026-12-30 12:50:00 IST     5min ago sysstat-collect.timer sysstat-collect.service\n"
        "-                                  - Tue 2026-12-29 03:10:01 IST          1d ago apt-daily.timer       apt-daily.service\n"
        "\n2 timers listed.\n"))
    assert timers["rows"][0]["unit"] == "sysstat-collect.timer" and timers["rows"][0]["left"] == "4min 46s"
    assert timers["rows"][1]["next"] == "" and timers["rows"][1]["passed"] == "1d ago"

    files = looks.parse("container_files", (
        "/etc/nginx in web: 3 entries\nKIND  MODE  OWNER  SIZE  MODIFIED  NAME\n"
        "dir  rwxr-xr-x  root:root  -  2026-12-01T10:00  conf.d\n"
        "file  rw-r--r--  root:root  1477  2026-12-01T10:00  nginx.conf\n"
        "link  rwxrwxrwx  root:root  -  2026-12-01T10:00  modules -> /usr/lib/nginx/modules\n"))
    assert [r["name"] for r in files["rows"]] == ["conf.d", "nginx.conf", "modules"]
    assert files["rows"][1]["size"] == 1477 and files["rows"][2]["link"] == "/usr/lib/nginx/modules"

    sizes = looks.parse("dir_sizes", "    1.5 GB  /var/lib/docker\n  12.0 KB  /var/lib/misc\ndu: cannot read x\n")
    assert sizes["rows"][0] == {"bytes": int(1.5 * 1024 ** 3), "path": "/var/lib/docker"} and sizes["notes"]

    binary = looks.parse("read_file", "/srv/x.bin  10 bytes  modified ...\n[binary file: not shown]\n")
    assert binary == {"head": "/srv/x.bin  10 bytes  modified ...", "note": "binary file: not shown", "lines": [],
                      "shown": False}
    assert looks.parse("read_file", "[/srv/x: permission denied for the agent's user]\n") is None
    assert looks.parse("processes", "something else\n") is None
    assert looks.parse("uptime", " 10:00 up 1 day\n") is None  # shown as text


def test_logs_of_an_app(store, looker):
    lk, _ = looker
    look = _run(store, lk, "logs", {"app": "docker:nope", "lines": 50})
    assert look["status"] == "failed" and "no app 'docker:nope'" in look["error"]


def test_restart_and_purge(store, looker):
    lk, _ = looker
    looks.request(store, "web-01", "uptime", {}, "alice", now=time.time() - 120)
    fresh = looks.request(store, "web-01", "uptime", {}, "alice")
    assert looks.recover(store) == 1  # the one the page gave up on; the fresh one still runs
    old = store.query("SELECT * FROM looks ORDER BY id")[0]
    assert old["status"] == "failed" and "ask again" in old["error"]
    assert looks.get(store, fresh)["status"] == "waiting"
    done = _run(store, lk, "uptime")
    looks.purge(store, now=time.time() + looks.RESULT_TTL + 1)
    assert looks.get(store, done["id"])["result"] is None  # the answer goes, who looked stays
    looks.purge(store, now=time.time() + looks.KEEP + 1)
    assert store.query("SELECT COUNT(*) AS n FROM looks")[0]["n"] == 0


def test_the_page_asks_and_waits_for_the_answer(store, looker, tmp_path):
    lk, _ = looker
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("<!doctype html>")
    server = web.FleetUI(("127.0.0.1", 0), store, str(dist))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stop = threading.Event()
    runner = threading.Thread(target=lk.run, args=(stop,), daemon=True)
    try:
        users.add(store, "alice", "correct horse")
        client = Client(server.server_address[1])
        assert client.json("POST", "/api/servers/web-01/look", {"tool": "uptime"})[0] == 401
        client.login()
        status, body = client.json("POST", "/api/servers/web-01/look", {"tool": "read_file", "args": {"path": "/etc/shadow"}})
        assert status == 200
        runner.start()
        status, look = client.json("GET", f"/api/looks/{body['look']}?wait=1")
        assert status == 200 and look["status"] == "failed" and "path policy" in look["error"]
        assert look["requested_by"] == "alice" and look["args"] == {"path": "/etc/shadow"}
        status, body = client.json("POST", "/api/servers/web-01/look", {"tool": "uptime"})
        status, look = client.json("GET", f"/api/looks/{body['look']}?wait=1")
        assert look["status"] == "done" and "load average" in look["result"]["output"]
        assert client.json("POST", "/api/servers/nope/look", {"tool": "uptime"})[0] == 404
        status, body = client.json("POST", "/api/servers/old-01/look", {"tool": "find_files", "args": {"path": "/etc"}})
        assert status == 400 and "needs holmes-node 0.4.0" in body["error"]
        assert client.json("GET", "/api/looks/999")[0] == 404
    finally:
        stop.set()
        server.shutdown()
        server.server_close()


def test_fleet_run_starts_the_looker_and_stops_cleanly(tmp_path):
    """``holmes-fleet run`` (the fleet container) starts the looks thread with the puller, and stops on SIGTERM."""
    env = dict(os.environ, HOLMES_FLEET_HOME=str(tmp_path / "home"), PYTHONPATH=REPO)
    proc = subprocess.Popen([sys.executable, "-m", "holmes_fleet", "run"], env=env, cwd=REPO,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        line = proc.stderr.readline()
        assert "pulling every server" in line, line
        time.sleep(1)  # the looks thread is started before the first round
        assert proc.poll() is None
        proc.send_signal(signal.SIGTERM)
        _, err = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == 0, err
    assert "Traceback" not in err, err
