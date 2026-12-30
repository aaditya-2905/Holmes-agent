import gzip
import http.client
import io
import json
import os
import sqlite3
import threading
import time

import pytest

import holmes_node
from holmes_fleet import chat, cli, fixes, incidents, investigations, plans, users, web
from holmes_fleet.client import Address
from holmes_fleet.incidents import IncidentEngine
from holmes_fleet.investigations import Limits
from holmes_fleet.store import Store, StoreError, clean_signal
from tests.holmes_fleet.test_fixes import REPORT as FIX_REPORT

ED = "AAAAC3NzaC1lZDI1NTE5AAAAIK/J7AyfW/uZ7/ozrZFuXU/YewDEV5MZ7E6tJ84vxM4b"
METRICS = [{"ts": 1000.0 + i * 10, "cpu_pct": 10.0 + i, "mem_used_pct": 50.0 + i, "disks": [{"mount": "/",
                                                                                         "used_pct": 40}]}
           for i in range(5)]


@pytest.fixture(autouse=True)
def fast_hashes(monkeypatch):
    monkeypatch.setattr(users, "ITERATIONS", 1000)
    users._DUMMY.clear()


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "home"))
    yield s
    s.close()


def _signal(store, seq, rule, subject=("app", "docker:api", "api"), severity="high", status="firing",
            server="web-01", files=None, ts=None):
    sid = f"20261222T000000-{seq:010d}"
    raw = {"id": sid, "seq": seq, "ts": ts or time.time() - 600 + seq, "rule": rule, "status": status,
           "severity": severity, "subject": dict(zip(("kind", "id", "name"), subject)),
           "message": f"{rule} {status}", "evidence": sid if files else None, "value": 97.5, "threshold": 90}
    store.add_signals(server, [clean_signal(raw)], seq)
    for name, text in (files or {}).items():
        directory = store.evidence_dir(server, sid)
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, name), "w") as f:
            f.write(text)
    IncidentEngine(store).process()
    return sid


@pytest.fixture
def fleet(store):
    """web-01 with an inventory, db-01; #1 critical (api, with evidence), #2 medium (disk) on db-01."""
    inventory = {
        "host": {"hostname": "web-01", "os": "Ubuntu 24.04", "kernel": "6.8", "cpus": 4, "memory_bytes": 8 << 30},
        "capabilities": [{"name": "system_journal", "available": False, "detail": "", "hint": "add to adm"},
                         {"name": "cgroups", "available": True, "detail": "v2", "hint": ""}],
        "apps": [{"id": "docker:api", "name": "api", "kind": "container", "runtime": "docker", "role": "app",
                  "state": "running", "resources": {"memory_bytes": 100 << 20},
                  "log_sources": [{"kind": "file", "ref": "/srv/api.log", "via": "argv", "readable": False,
                                   "note": "permission denied"}]},
                 {"id": "systemd:system:cron.service", "name": "cron", "kind": "service", "runtime": "systemd",
                  "role": "system", "state": "running", "resources": {}}]}
    for name in ("web-01", "db-01"):
        store.add_server(name, Address("holmes", name), f"holmes-fleet-{name} ssh-ed25519 {ED}", "SHA256:f")
    store.update_server("web-01", last_attempt_at=time.time(), last_ok_at=time.time(), inventory=inventory,
                        inventory_at=time.time(), watcher={"state": "running"}, agent_version="0.1.0")
    sid = _signal(store, 1, "oom_kill", status="event", severity="critical", files={
        "host_metrics.json": json.dumps(METRICS), "kernel.log": "line 1\nKilled process 42 (api)\n",
        "app.json": '{"id":"docker:api","state":"running"}', "processes.txt": "PID USER\n"})
    _signal(store, 2, "disk_space", subject=("disk", "/var", "/var"), severity="medium", server="db-01")
    store.update_server("db-01", last_attempt_at=time.time(), error_kind="unreachable", last_error="timed out",
                        unreachable_since=time.time() - 300)
    IncidentEngine(store).process()  # #3: db-01 can't be reached
    return store, sid


class Client:
    """A browser stand-in: keeps the cookie, sends what the page sends."""

    def __init__(self, port):
        self.port = port
        self.cookie = None
        self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)

    def request(self, method, path, body=None, headers=None, raw=None):
        h = {"Host": f"127.0.0.1:{self.port}"}
        if method == "POST":
            h["X-Requested-With"] = "holmes-fleet"
            h["Origin"] = f"http://127.0.0.1:{self.port}"
        if body is not None:
            h["Content-Type"] = "application/json"
        if self.cookie:
            h["Cookie"] = f"{web.COOKIE}={self.cookie}"
        h.update(headers or {})
        h = {k: v for k, v in h.items() if v is not None}
        self.conn.request(method, path, body=raw if raw is not None else
                          (json.dumps(body).encode() if body is not None else None), headers=h)
        res = self.conn.getresponse()
        data = res.read()
        cookie = res.getheader("Set-Cookie")
        if cookie and cookie.startswith(f"{web.COOKIE}="):
            self.cookie = cookie.split(";")[0].split("=", 1)[1] or None
        return res, data

    def json(self, method, path, body=None, **kw):
        res, data = self.request(method, path, body, **kw)
        return res.status, (json.loads(data) if data and res.getheader("Content-Type") == "application/json"
                            else data)

    def login(self, user="alice", password="correct horse"):
        return self.json("POST", "/api/login", {"user": user, "password": password})


@pytest.fixture
def ui(store, tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>fleet</title>")
    (dist / "assets" / "app-1.js").write_text("console.log(1)")
    with gzip.open(dist / "assets" / "app-1.js.gz", "wb") as f:
        f.write(b"console.log(1)")
    (tmp_path / "secret.txt").write_text("nope")
    server = web.FleetUI(("127.0.0.1", 0), store, str(dist))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    users.add(store, "alice", "correct horse")
    yield server, Client(server.server_address[1])
    server.shutdown()
    server.server_close()


# ------------------------------------------------------------------ users


def test_passwords_and_users(store):
    hashed = users.hash_password("s3cret pass")
    assert hashed.startswith("pbkdf2_sha256$1000$") and "s3cret" not in hashed
    assert users.verify_password("s3cret pass", hashed) and not users.verify_password("wrong", hashed)
    assert not users.verify_password("x", "garbage")
    users.add(store, "alice", "correct horse")
    for name, password, message in (("alice", "another one", "already"), ("Bad Name", "correct horse", "user names"),
                                    ("bob", "short", "at least 8")):
        with pytest.raises(StoreError, match=message):
            users.add(store, name, password)
    assert users.check_login(store, "alice", "correct horse")
    assert not users.check_login(store, "alice", "wrong") and not users.check_login(store, "nobody", "x")
    assert not users.check_login(store, "'; DROP TABLE users; --", "x")
    assert users.count(store) == 1


def test_sessions_expire_and_end(store):
    users.add(store, "alice", "correct horse")
    t = 1_000_000.0
    token = users.new_session(store, "alice", t)
    assert store.query("SELECT token FROM sessions")[0]["token"] != token  # only the hash is stored
    assert users.session_user(store, token, t + 60) == "alice"
    assert users.session_user(store, token, t + users.IDLE - 1) == "alice"  # use keeps it alive
    assert users.session_user(store, token, t + users.IDLE * 2 - 2) == "alice"
    assert users.session_user(store, token, t + users.LIFETIME + 1) is None  # 7 days at most, used or not
    assert users.session_user(store, "made-up", t) is None and users.session_user(store, None, t) is None
    idle = users.new_session(store, "alice", t)
    assert users.session_user(store, idle, t + users.IDLE + 1) is None
    kept = users.new_session(store, "alice", t)
    users.set_password(store, "alice", "a new password")
    assert users.session_user(store, kept, t + 1) is None  # changing the password logs out everywhere
    again = users.new_session(store, "alice", t)
    users.remove(store, "alice")
    assert users.session_user(store, again, t + 1) is None
    with pytest.raises(StoreError):
        users.remove(store, "alice")


def test_login_guard():
    now = [0.0]
    guard = web.LoginGuard(lambda: now[0])
    for _ in range(guard.PER_USER):
        assert guard.wait_for("alice", "10.0.0.1") == 0
        guard.failed("alice", "10.0.0.1")
    assert guard.wait_for("alice", "10.0.0.2") > 0  # per user, from anywhere
    assert guard.wait_for("bob", "10.0.0.1") == 0
    now[0] += guard.WINDOW + 1
    assert guard.wait_for("alice", "10.0.0.1") == 0
    for i in range(guard.PER_ADDRESS):
        guard.failed(f"user{i}", "10.0.0.9")
    assert guard.wait_for("someone-else", "10.0.0.9") > 0  # spraying names from one address


# ------------------------------------------------------- the HTTP surface


def test_login_logout_and_cookie(ui):
    _, c = ui
    assert c.json("GET", "/api/overview")[0] == 401
    assert c.login(password="wrong") == (401, {"error": "wrong user name or password"})
    res, _ = c.request("POST", "/api/login", {"user": "ALICE ", "password": "correct horse"})
    assert res.status == 200
    cookie = res.getheader("Set-Cookie")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Path=/" in cookie
    assert c.json("GET", "/api/me") == (200, {"user": "alice", "approver": False})
    # on the same kept-alive connection: a body the route doesn't need must not leak into the next request
    assert c.json("POST", "/api/logout", {})[0] == 200
    assert c.cookie is None
    assert c.login(password="wrong")[0] == 401
    assert c.login()[0] == 200


def test_login_is_throttled(ui):
    _, c = ui
    for _ in range(web.LoginGuard.PER_USER):
        assert c.login(password="wrong")[0] == 401
    status, body = c.login()
    assert status == 429 and "too many failed logins" in body["error"]


def test_no_users_yet(store, tmp_path, monkeypatch):
    monkeypatch.setenv("HOLMES_FLEET_CMD", "./fleet")
    server = web.FleetUI(("127.0.0.1", 0), store, None)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        c = Client(server.server_address[1])
        status, body = c.login()
        assert status == 403 and "./fleet user add NAME" in body["error"]
        res, data = c.request("GET", "/")
        assert res.status == 503 and b"npm run build" in data
    finally:
        server.shutdown()
        server.server_close()


def test_requests_from_elsewhere_are_refused(ui):
    _, c = ui
    c.login()
    status, body = c.json("GET", "/api/me", headers={"Host": "evil.example:8090"})  # DNS rebinding
    assert status == 421
    assert c.json("GET", "/api/me", headers={"Host": f"localhost:{c.port}"})[0] == 200
    assert c.json("GET", "/api/me", headers={"Host": f"[::1]:{c.port}"})[0] == 200
    # CSRF: another site can't add the custom header, and its Origin is its own
    assert c.json("POST", "/api/incidents/1/resolve", {}, headers={"X-Requested-With": None})[0] == 403
    assert c.json("POST", "/api/incidents/1/resolve", {}, headers={"Origin": "http://evil.example"})[0] == 403
    assert c.json("POST", "/api/incidents/1/chat", raw=b"text=hi",
                  headers={"Content-Type": "application/x-www-form-urlencoded"})[0] == 415
    res, _ = c.request("POST", "/api/login", raw=b"{}", headers={"Content-Length": str(web.MAX_BODY + 1)})
    assert res.status == 413 and res.getheader("Connection") == "close"  # not read: the connection is dropped
    assert c.json("GET", "/api/incidents/1/resolve")[0] == 405
    assert c.json("GET", "/api/nothing")[0] == 404


def test_hosts_from_env(store):
    server = web.FleetUI(("127.0.0.1", 0), store, None, hosts=("fleet.corp.example",))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        c = Client(server.server_address[1])
        assert c.json("GET", "/api/me", headers={"Host": "fleet.corp.example"})[0] == 401  # answered: log in
        assert c.json("GET", "/api/me", headers={"Host": "other.example"})[0] == 421
    finally:
        server.shutdown()
        server.server_close()


def test_static_files(ui):
    _, c = ui
    res, data = c.request("GET", "/")
    assert res.status == 200 and b"<title>fleet</title>" in data
    assert res.getheader("Cache-Control") == "no-cache"
    assert "script-src 'self'" in res.getheader("Content-Security-Policy")
    assert res.getheader("X-Frame-Options") == "DENY" and res.getheader("X-Content-Type-Options") == "nosniff"
    res, data = c.request("GET", "/assets/app-1.js", headers={"Accept-Encoding": "gzip"})
    assert res.getheader("Content-Encoding") == "gzip" and gzip.decompress(data) == b"console.log(1)"
    assert "immutable" in res.getheader("Cache-Control") and res.getheader("Content-Type").startswith("text/javascript")
    res, data = c.request("GET", "/assets/app-1.js")
    assert data == b"console.log(1)" and res.getheader("Content-Encoding") is None
    assert c.request("GET", "/assets/missing.js")[0].status == 404
    assert c.request("GET", "/../secret.txt")[0].status == 404
    assert c.request("GET", "/%2e%2e/secret.txt")[0].status == 404
    res, data = c.request("GET", "/servers")  # the page's own routes get the page
    assert b"<title>fleet</title>" in data
    assert c.request("GET", "/healthz")[1] == b"ok"


# ---------------------------------------------------------------- the API


def test_overview(ui, fleet):
    store, _ = fleet
    _, c = ui
    c.login()
    status, o = c.json("GET", "/api/overview")
    assert status == 200 and o["user"] == "alice"
    assert o["servers"] == {"total": 2, "problems": 1}
    assert o["incidents"]["open"] == 3 and o["incidents"]["critical"] == 1  # db-01 is also unreachable
    assert o["puller"]["running"] is False and o["ai"]["state"] == "not_running"
    with open(os.path.join(store.home, "puller.json"), "w") as f:
        json.dump({"pid": 999999, "ts": time.time()}, f)  # its pid is in another container: only the time counts
    investigations.write_status(store, {"configured": False, "problem": "MODEL is not set"})
    o = c.json("GET", "/api/overview")[1]
    assert o["puller"]["running"] is True and o["ai"]["state"] == "not_set_up"
    assert o["ai"]["problem"] == "MODEL is not set"


def test_incident_list_and_filters(ui, fleet):
    store, _ = fleet
    _, c = ui
    c.login()
    status, body = c.json("GET", "/api/incidents")
    assert status == 200 and body["counts"] == {"open": 3, "resolved": 0}
    assert [i["severity"] for i in body["incidents"]] == ["critical", "high", "medium"]  # most severe first
    first = body["incidents"][0]
    assert first["title"] == "web-01: api ran out of memory (OOM kill)"
    assert first["subjects"] == [{"kind": "app", "id": "docker:api", "name": "api"}]
    fired = {s["message"] for s in incidents.signals_of(store, 1)}
    assert first["message"] in fired  # what happened, for the row, before there is a report

    def ids(**q):
        qs = "&".join(f"{k}={v}" for k, v in q.items())
        return [i["id"] for i in c.json("GET", f"/api/incidents?{qs}")[1]["incidents"]]

    assert ids(server="db-01") == [3, 2]
    assert ids(severity="critical") == [1]
    assert sorted(ids(severity="medium,critical")) == [1, 2]
    assert ids(q="oom") == [1] and ids(q="%23" + "2") == [2] and ids(q="var") == [2]
    assert ids(q="%25") == []  # a literal % matches nothing, not everything
    assert ids(app="docker:api") == [1] and ids(app="docker:ap") == []  # whole ids only
    incidents.resolve(store, 1)
    assert ids(view="resolved") == [1] and len(ids(view="all")) == 3 and 1 not in ids()
    assert c.json("GET", "/api/incidents?view=nope")[0] == 400
    assert c.json("GET", "/api/incidents?severity=urgent")[0] == 400


def test_incident_detail_and_evidence(ui, fleet):
    store, sid = fleet
    _, c = ui
    c.login()
    investigations.request(store, 1, by="alice")
    job = investigations.next_job(store, Limits())
    investigations.set_progress(store, job, "fleet_servers()")
    detail = c.json("GET", "/api/incidents/1")[1]
    assert detail["investigation"] == "running" and detail["investigations"][0]["progress"] == "fleet_servers()"
    assert detail["investigations"][0]["requested_by"] == "alice" and detail["report"] is None
    investigations.finish(store, job, "## Summary\nThe api ran out of memory.\n\n**Confidence: high**", "m",
                          cost=0.5)
    chat.ask(store, 1, "why?", "alice")

    detail = c.json("GET", "/api/incidents/1")[1]
    assert detail["status"] == "investigated" and detail["summary"] == "The api ran out of memory."
    assert detail["report"]["report"].startswith("## Summary") and detail["report"]["confidence"] == "high"
    assert [e["kind"] for e in detail["timeline"]][:2] == ["opened", "investigation"]
    assert detail["chat"][0]["text"] == "why?" and detail["chat"][0]["status"] == "waiting"
    signal = detail["signals"][0]
    assert signal["id"] == sid and signal["value"] == 97.5 and signal["threshold"] == 90
    assert {f["name"]: f["kind"] for f in signal["files"]} == {
        "app.json": "json", "host_metrics.json": "metrics", "kernel.log": "log", "processes.txt": "text"}
    assert detail["ai"]["state"] == "not_running"
    listed = c.json("GET", "/api/incidents")[1]["incidents"][0]
    assert listed["summary"] == "The api ran out of memory." and listed["confidence"] == "high"

    metrics = c.json("GET", f"/api/incidents/1/evidence/{sid}/host_metrics.json")[1]
    assert metrics["kind"] == "metrics" and metrics["samples"] == METRICS and "text" not in metrics
    log = c.json("GET", f"/api/incidents/1/evidence/{sid}/kernel.log")[1]
    assert log["text"] == "line 1\nKilled process 42 (api)\n" and log["truncated"] is False
    app = c.json("GET", f"/api/incidents/1/evidence/{sid}/app.json")[1]
    assert app["text"] == json.dumps({"id": "docker:api", "state": "running"}, indent=2)
    assert c.json("GET", f"/api/incidents/2/evidence/{sid}/kernel.log")[0] == 404  # not that incident's signal
    assert c.json("GET", f"/api/incidents/1/evidence/{sid}/..%2F..%2Ffleet.db")[0] == 404
    assert c.json("GET", f"/api/incidents/1/evidence/{sid}/secret.txt")[0] == 404
    assert c.json("GET", f"/api/incidents/1/evidence/{sid}/kernel%2Elog")[0] == 200  # names arrive encoded
    assert c.json("GET", "/api/incidents/99")[0] == 404


def test_big_evidence_is_cut_to_the_newest_lines(ui, fleet, monkeypatch):
    store, sid = fleet
    _, c = ui
    c.login()
    monkeypatch.setattr(web, "MAX_EVIDENCE", 50)
    with open(os.path.join(store.evidence_dir("web-01", sid), "kernel.log"), "w") as f:
        f.write("".join(f"line {i:03d}\n" for i in range(100)))
    body = c.json("GET", f"/api/incidents/1/evidence/{sid}/kernel.log")[1]
    assert body["truncated"] is True and body["text"].endswith("line 099\n")
    assert body["text"].startswith("line ")  # starts on a whole line


def test_actions_record_who(ui, fleet):
    store, _ = fleet
    _, c = ui
    c.login()
    assert c.json("POST", "/api/incidents/1/acknowledge", {}) == (200, {"result": "acknowledged"})
    assert c.json("POST", "/api/incidents/1/investigate", {}) == (200, {"result": "queued"})
    assert c.json("POST", "/api/incidents/1/investigate", {}) == (200, {"result": "already queued"})
    assert c.json("POST", "/api/incidents/1/resolve", {}) == (200, {"result": "resolved"})
    texts = [e["text"] for e in incidents.timeline(store, 1)]
    assert "acknowledged by alice" in texts and "resolved by alice" in texts
    assert "AI investigation asked for by alice" in texts
    assert c.json("POST", "/api/incidents/1/chat", {"text": "why?"}) == (200, {"result": "asked"})
    assert c.json("POST", "/api/incidents/1/chat", {"text": "and?"})[0] == 409
    assert c.json("POST", "/api/incidents/2/chat", {"text": " "})[0] == 400
    assert c.json("POST", "/api/incidents/1/delete", {}) == (200, {"result": "deleted"})
    assert incidents.get(store, 1) is None
    assert c.json("POST", "/api/incidents/1/resolve", {})[0] == 404
    assert c.json("POST", "/api/incidents/1/chat", {"text": "hi"})[0] == 404


def test_servers(ui, fleet):
    _, c = ui
    c.login()
    servers = {s["name"]: s for s in c.json("GET", "/api/servers")[1]["servers"]}
    web01, db01 = servers["web-01"], servers["db-01"]
    assert web01["state"] == "ok" and web01["apps"] == 1 and web01["missing"] == 1 and web01["open_incidents"] == 1
    assert web01["os"] == "Ubuntu 24.04" and web01["memory_bytes"] == 8 << 30
    assert db01["state"] == "unreachable" and db01["error"] == "timed out" and db01["since"]
    detail = c.json("GET", "/api/servers/web-01")[1]
    apps = {a["id"]: a for a in detail["app_list"]}
    assert apps["docker:api"]["open_incidents"] == 1 and apps["docker:api"]["memory_bytes"] == 100 << 20
    assert apps["docker:api"]["log_sources"][0]["note"] == "permission denied"
    assert apps["systemd:system:cron.service"]["role"] == "system"
    assert [cap["name"] for cap in detail["capabilities"] if not cap["available"]] == ["system_journal"]
    assert [i["id"] for i in detail["incidents"]] == [1]
    assert c.json("GET", "/api/servers/nope")[0] == 404
    assert web01["usage"] is None and apps["docker:api"]["project"] is None  # an older agent: no usage
    assert detail["agent_latest"] == holmes_node.__version__ != "0.1.0"


def test_the_row_says_what_fired_not_that_it_cleared(ui, fleet):
    store, _ = fleet
    _, c = ui
    c.login()
    before = c.json("GET", "/api/incidents/2")[1]["message"]
    with store.tx() as db:
        db.execute("INSERT INTO signals SELECT server, 'cleared-1', seq+100, ts+60, rule, 'resolved', severity, "
                   "subject_kind, subject_id, subject_name, fingerprint, 'back to normal', repeat_of, evidence, "
                   "evidence_synced_at, data, received_at, incident_id FROM signals WHERE incident_id=2 LIMIT 1")
    assert before and c.json("GET", "/api/incidents/2")[1]["message"] == before
    assert c.json("GET", "/api/servers/db-01")[1]["incidents"][-1]["message"] == before


def test_every_app_can_be_found(ui, fleet):
    _, c = ui
    assert c.json("GET", "/api/apps")[0] == 401
    c.login()
    apps = c.json("GET", "/api/apps")[1]["apps"]
    assert {(a["server"], a["id"], a["name"], a["state"], a["role"]) for a in apps} == {
        ("web-01", "docker:api", "api", "running", "app"),
        ("web-01", "systemd:system:cron.service", "cron", "running", "system")}


def test_server_usage_and_projects(ui, fleet):
    store, _ = fleet
    _, c = ui
    c.login()
    inventory = store.server("web-01").inventory
    inventory["host"]["uptime_seconds"] = 3600
    inventory["apps"][0]["labels"] = {"com.docker.compose.project": "shop", "com.docker.compose.service": "api"}
    usage = {"ts": 5.0, "host": {"cpu_pct": 37.25, "mem_used_pct": 81.0, "mem_total_bytes": 8 << 30,
                                 "mem_available_bytes": 1 << 30, "swap_used_pct": None, "load1": 1.5,
                                 "psi_cpu": 2.0, "psi_memory": "x", "psi_io": float("nan")},
             "disks": [{"mount": "/", "device": "/dev/sda1", "fstype": "ext4", "used_pct": 40.0,
                        "inodes_used_pct": 3.0, "free_bytes": 50 << 30},
                       {"mount": "/var", "device": "/dev/sdb1", "fstype": "xfs", "used_pct": 93.0,
                        "inodes_used_pct": None, "free_bytes": 1 << 30}, "junk"],
             "apps": {"docker:api": {"cpu_pct": 4.0, "memory_bytes": 200 << 20, "mem_limit_pct": 20.0}},
             "trend": {"step": 60, "cpu_pct": [None, 30.0, 37.0], "mem_used_pct": [80.0, 81.0, 150.0]}}
    store.update_server("web-01", inventory=inventory, watcher={"state": "running", "usage": usage})
    web01 = {s["name"]: s for s in c.json("GET", "/api/servers")[1]["servers"]}["web-01"]
    u = web01["usage"]
    assert (u["cpu_pct"], u["mem_used_pct"], u["load1"], u["stale"]) == (37.2, 81.0, 1.5, False)
    assert u["disk"]["mount"] == "/var" and "trend" not in u and "disks" not in u  # the list gets the busiest disk
    assert web01["booted_at"] and web01["booted_at"] < time.time() - 3000
    detail = c.json("GET", "/api/servers/web-01")[1]
    u = detail["usage"]
    assert [d["mount"] for d in u["disks"]] == ["/var", "/"]
    assert u["psi_memory"] is None and u["psi_io"] is None and u["psi_cpu"] == 2.0
    assert u["trend"]["cpu_pct"] == [None, 30.0, 37.0] and u["trend"]["mem_used_pct"][-1] == 100.0
    api = {a["id"]: a for a in detail["app_list"]}["docker:api"]
    assert (api["project"], api["service"], api["cpu_pct"], api["memory_bytes"]) == ("shop", "api", 4.0, 200 << 20)
    cron = {a["id"]: a for a in detail["app_list"]}["systemd:system:cron.service"]
    assert cron["project"] is None and cron["cpu_pct"] is None
    store.update_server("web-01", last_ok_at=time.time() - 3600)
    assert c.json("GET", "/api/servers/web-01")[1]["usage"]["stale"] is True


def test_settings_changes_are_queued_for_the_puller(ui, fleet):
    store, _ = fleet
    _, c = ui
    c.login()
    patch = {"op": "rule", "rule": "app_cpu", "app": "docker:api", "values": {"threshold": 95}}
    status, body = c.json("POST", "/api/servers/web-01/settings", {"patch": patch})
    assert status == 400 and "first pull" in body["error"]
    store.update_server("web-01", config={"config": {}, "remote_changes": True, "path": "/home/holmes/c.json",
                                          "error": None, "defaults": {}}, config_at=time.time())
    status, body = c.json("POST", "/api/servers/web-01/settings", {"patch": patch})
    assert status == 200
    change = c.json("GET", f"/api/changes/{body['change']}")[1]
    assert (change["status"], change["requested_by"], change["summary"]) == (
        "waiting", "alice", "app cpu for docker:api: fires above 95")
    status, body = c.json("POST", "/api/servers/web-01/settings",
                          {"patch": {"op": "log_add", "app": "docker:api", "path": "/etc/shadow"}})
    assert status == 400 and "refused" in body["error"]
    detail = c.json("GET", "/api/servers/web-01")[1]
    assert detail["settings"]["path"] == "/home/holmes/c.json" and detail["settings"]["at"]
    assert [ch["status"] for ch in detail["changes"]] == ["waiting"] and detail["puller"]["running"] is False
    assert c.json("POST", "/api/servers/nope/settings", {"patch": patch})[0] == 404
    assert c.json("GET", "/api/changes/999")[0] == 404


def test_add_and_remove_a_server(ui, fleet):
    store, _ = fleet
    _, c = ui
    c.login()
    status, body = c.json("POST", "/api/servers/add", {"step": "scan", "name": "app-02", "address": "holmes@10.0.0.9"})
    assert status == 200 and c.json("GET", f"/api/changes/{body['change']}")[1]["kind"] == "scan"
    status, body = c.json("POST", "/api/servers/add", {"step": "add", "name": "app-02", "address": "holmes@10.0.0.9",
                                                       "fingerprint": "nope"})
    assert status == 400 and "SHA256" in body["error"]
    assert c.json("POST", "/api/servers/add", {"step": "scan", "name": "web-01", "address": "h@x"})[1]["error"] == \
        "there is already a server named web-01"
    assert c.json("POST", "/api/servers/add", {"step": "scan", "name": "x", "address": "-oProxyCommand=sh"})[0] == 400
    assert c.json("POST", "/api/servers/add", {"step": "trust-me"})[0] == 400
    # a server may be named "add": its page still opens
    store.add_server("add", Address("holmes", "10.0.0.7"), f"holmes-fleet-add ssh-ed25519 {ED}", "SHA256:f")
    assert c.json("GET", "/api/servers/add")[1]["name"] == "add"
    assert c.json("POST", "/api/servers/add/remove", {})[1] == {"result": "removed"}
    assert c.json("GET", "/api/servers/add")[0] == 404
    assert c.json("GET", "/api/servers")[1]["puller"] == {"running": False, "last_round": None}


def test_noise_from_the_page(ui, fleet):
    store, _ = fleet
    _, c = ui
    c.login()
    assert c.json("POST", "/api/incidents/1/noise", {})[1] == {"result": "noise"}
    detail = c.json("GET", "/api/incidents/1")[1]
    assert detail["resolved_by"] == "noise" and detail["status"] == "resolved"
    assert [(m["rule"], m["subject"]["id"], m["created_by"]) for m in detail["mutes"]] == [
        ("oom_kill", "docker:api", "alice")]
    server = c.json("GET", "/api/servers/web-01")[1]
    assert [m["fingerprint"] for m in server["mutes"]] == ["oom_kill:app:docker:api"]
    status, body = c.json("POST", "/api/incidents/3/noise", {})  # db-01 can't be reached
    assert status == 400 and "never noise" in body["error"]
    assert c.json("POST", "/api/servers/web-01/unmute", {"fingerprint": "oom_kill:app:docker:api"})[1] == {
        "result": "unmuted"}
    assert c.json("GET", "/api/servers/web-01")[1]["mutes"] == []
    assert c.json("POST", "/api/incidents/1/unmute", {})[1] == {"result": "unmuted"}
    assert c.json("GET", "/api/incidents/1")[1]["resolved_by"] == "user"


# --------------------------------------------------------------- the CLI


def test_cli_users_and_ui_line(store, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("correct horse\n"))
    cli.cmd_user(store, cli.argparse.Namespace(action="add", name="Alice"))
    assert "Added alice." in capsys.readouterr().out
    assert users.check_login(store, "alice", "correct horse")
    with pytest.raises(StoreError, match="already a user named alice"):
        cli.cmd_user(store, cli.argparse.Namespace(action="add", name="alice"))
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    with pytest.raises(StoreError, match="at least 8"):
        cli.cmd_user(store, cli.argparse.Namespace(action="password", name="alice"))
    monkeypatch.setattr("sys.stdin", io.StringIO("another password\n"))
    cli.cmd_user(store, cli.argparse.Namespace(action="password", name="alice"))
    assert users.check_login(store, "alice", "another password")
    cli.cmd_user(store, cli.argparse.Namespace(action="list", name=None))
    assert "alice" in capsys.readouterr().out
    cli.overview(store)
    assert "UI:       NOT RUNNING · start it with:  holmes-fleet ui" in capsys.readouterr().out
    web.write_status(store, "http://127.0.0.1:8090")
    cli.overview(store)
    assert "UI:       http://127.0.0.1:8090 · 1 user(s)" in capsys.readouterr().out
    cli.cmd_user(store, cli.argparse.Namespace(action="remove", name="alice"))
    cli.overview(store)
    assert "no users yet, add one:  holmes-fleet user add NAME" in capsys.readouterr().out


def test_schema_3_database_is_upgraded(tmp_path):
    home = tmp_path / "home"
    Store(str(home)).close()
    db = sqlite3.connect(str(home / "fleet.db"))  # make it look like schema 3: no chat, users, changes, mutes
    db.executescript("DROP TABLE chat; DROP TABLE users; DROP TABLE sessions; DROP TABLE changes; DROP TABLE mutes; "
                     "ALTER TABLE investigations DROP COLUMN requested_by; ALTER TABLE investigations DROP COLUMN "
                     "progress; ALTER TABLE servers DROP COLUMN config; ALTER TABLE servers DROP COLUMN config_at; "
                     "UPDATE meta SET value='3' WHERE key='schema_version';")
    db.close()
    store = Store(str(home))
    columns = {r["name"] for r in store.query("PRAGMA table_info(investigations)")}
    assert {"requested_by", "progress"} <= columns
    assert {"config", "config_at"} <= {r["name"] for r in store.query("PRAGMA table_info(servers)")}
    assert store.query("SELECT COUNT(*) AS n FROM mutes")[0]["n"] == 0
    assert store.query("SELECT value FROM meta WHERE key='schema_version'")[0]["value"] == "10"
    users.add(store, "alice", "correct horse")
    store.close()


def test_fix_options_and_saying_what_was_done(ui, fleet):
    store, _ = fleet
    _, c = ui
    c.login()
    assert c.json("POST", "/api/incidents/1/fix", {"option": "A"})[0] == 400  # no report yet
    job = investigations.next_job(store, Limits(), time.time() + 600)
    investigations.finish(store, job, FIX_REPORT, "m")
    detail = c.json("GET", "/api/incidents/1")[1]
    parts = detail["report"]["parts"]
    assert [o["id"] for o in parts["options"]] == ["A", "B"] and parts["pick"] == "B"
    assert detail["fixes"] == [] and detail["fix_watch_seconds"] == fixes.WATCH_FOR

    assert c.json("POST", "/api/incidents/1/fix", {"option": "C"})[0] == 400
    assert c.json("POST", "/api/incidents/1/fix", {"title": "  "})[0] == 400
    assert c.json("POST", "/api/incidents/9/fix", {"title": "x"})[0] == 404
    # an option of a report the engineer did not read (a newer one came in) is refused, for fixes and plans
    stale = {"option": "A", "report": job.id + 1}
    assert c.json("POST", "/api/incidents/1/fix", stale)[0] == 409
    assert c.json("POST", "/api/incidents/1/plan", stale)[0] == 409
    assert c.json("POST", "/api/incidents/1/fix", {"option": "A", "report": job.id, "note": "took 5 s"}) == (
        200, {"result": "recorded"})
    [fix] = c.json("GET", "/api/incidents/1")[1]["fixes"]
    assert (fix["option"], fix["title"], fix["by"], fix["note"], fix["status"]) == (
        "A", "Restart the worker", "alice", "took 5 s", "watching")
    assert fix["investigation_id"] == job.id

    # resolving can say what fixed it: watched like any fix, and the earlier one is no longer judged
    assert c.json("POST", "/api/incidents/1/resolve", {"fix": {"title": "raised the limit"}}) == (
        200, {"result": "resolved"})
    first, second = c.json("GET", "/api/incidents/1")[1]["fixes"]
    assert first["status"] == "replaced" and (second["title"], second["option"]) == ("raised the limit", None)
    assert incidents.get(store, 1)["status"] == "resolved"


def test_letting_the_ai_do_it_needs_an_approver(ui, fleet):
    store, _ = fleet
    _, c = ui
    c.login()
    job = investigations.next_job(store, Limits(), time.time() + 600)
    investigations.finish(store, job, FIX_REPORT, "m")
    assert c.json("POST", "/api/incidents/1/plan", {"option": "Z"})[0] == 400
    assert c.json("POST", "/api/incidents/9/plan", {"option": "A"})[0] == 404
    status, body = c.json("POST", "/api/incidents/1/plan", {"option": "A"})
    assert status == 200
    assert c.json("POST", "/api/incidents/1/plan", {"option": "B"})[0] == 409  # one at a time

    store.update_server("web-01", config={"config": {}, "remote_changes": True, "defaults": {}, "error": None,
                                          "actions": {"restart_containers": ["api"], "restart_units": []}})
    plan = plans.next_plan(store)
    plans.planned(store, plan, [plans.restart_step(store.server("web-01"), "docker:api", "frees memory")],
                  "**What I will do:** restart api.", "m")
    detail = c.json("GET", "/api/incidents/1")[1]
    [shown] = detail["plans"]
    assert (shown["id"], shown["status"], shown["option"]) == (body["plan"], "ready", "A")
    assert shown["steps"] == [{"kind": "restart", "summary": "Restart the container api on web-01",
                               "why": "frees memory", "result": None, "error": None}]
    assert detail["can_approve"] is False and detail["approvers"] == []

    status, refused = c.json("POST", f"/api/plans/{plan['id']}/approve", {})
    assert status == 403 and "only approvers" in refused["error"]
    users.set_approver(store, "alice")
    assert c.json("GET", "/api/me")[1] == {"user": "alice", "approver": True}
    assert c.json("POST", f"/api/plans/{plan['id']}/approve", {}) == (200, {"result": "approved"})
    assert store.query("SELECT kind FROM changes")[0]["kind"] == "plan"
    # until the puller takes it, an approved plan can still be called off
    assert c.json("POST", f"/api/plans/{plan['id']}/cancel", {}) == (200, {"result": "cancelled"})
    assert c.json("POST", "/api/plans/99/cancel", {})[0] == 404
