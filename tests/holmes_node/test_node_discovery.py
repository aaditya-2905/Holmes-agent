import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingMixIn, UnixStreamServer

import pytest

from holmes_node.cgroups import CgroupReader
from holmes_node.cli import main
from holmes_node.containers import ApiError, ContainerApi
from holmes_node.discovery import Discovery, _role, container_label
from holmes_node.logs import LogDiscoverer, dedupe, looks_like_log_file, name_candidates
from holmes_node.models import LogSource, ProcessInfo
from holmes_node.policy import is_glob_allowed, is_log_override_allowed, is_path_allowed
from holmes_node.procfs import ProcReader
from holmes_node.systemd import logs_directories, unit_file_outputs

DOCKER_ID = "a" * 64
PODMAN_ID = "b" * 64
QUADLET_ID = "c" * 64
EXITED_ID = "d" * 64


# --------------------------------------------------------------- fixtures


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def _cgroup(root, rel, pids=(), memory=1048576, oom_kill=0, populated=True):
    d = os.path.join(root, rel.lstrip("/"))
    os.makedirs(d, exist_ok=True)
    _write(os.path.join(d, "cgroup.procs"), "".join(f"{p}\n" for p in pids))
    _write(os.path.join(d, "cgroup.events"), f"populated {1 if populated else 0}\nfrozen 0\n")
    _write(os.path.join(d, "memory.current"), f"{memory}\n")
    _write(os.path.join(d, "memory.max"), "max\n")
    _write(os.path.join(d, "memory.events"), f"low 0\nhigh 0\nmax 0\noom 0\noom_kill {oom_kill}\n")
    _write(os.path.join(d, "cpu.stat"), "usage_usec 5000\nuser_usec 3000\nsystem_usec 2000\n")
    _write(os.path.join(d, "memory.pressure"), "some avg10=1.50 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
    return d


def _proc(root, pid, comm, argv, uid=0):
    d = os.path.join(root, str(pid))
    os.makedirs(d, exist_ok=True)
    _write(os.path.join(d, "comm"), comm + "\n")
    with open(os.path.join(d, "cmdline"), "wb") as f:
        f.write(b"\x00".join(a.encode() for a in argv) + b"\x00")
    _write(os.path.join(d, "status"), f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")


@pytest.fixture
def fake_host(tmp_path):
    cg = str(tmp_path / "cgroup")
    proc = str(tmp_path / "proc")
    os.makedirs(cg)
    _write(os.path.join(cg, "cgroup.controllers"), "cpu memory pids\n")
    _cgroup(cg, "/system.slice/billing.service", pids=[100], oom_kill=2)
    _cgroup(cg, "/system.slice/dbus.service", pids=[101])
    _cgroup(cg, "/system.slice/old.service", populated=False)
    _cgroup(cg, "/system.slice/system-getty.slice/getty@tty1.service", pids=[102])
    _cgroup(cg, f"/system.slice/docker-{DOCKER_ID}.scope", pids=[200])
    # nested systemd inside a container must not be walked into
    _cgroup(cg, f"/system.slice/docker-{DOCKER_ID}.scope/system.slice/inner.service", pids=[201])
    _cgroup(cg, "/system.slice/web.service", pids=[300])
    _cgroup(cg, f"/system.slice/web.service/libpod-payload-{QUADLET_ID}", pids=[301])
    _cgroup(cg, "/user.slice/user-1001.slice/user@1001.service/app.slice/worker.service", pids=[400])
    _cgroup(
        cg,
        f"/user.slice/user-1001.slice/user@1001.service/user.slice/libpod-{PODMAN_ID}.scope",
        pids=[500],
    )
    _cgroup(cg, "/user.slice/user-1001.slice/session-3.scope", pids=[600])
    _proc(proc, 100, "billing", ["/opt/billing/bin/billing", "--log-file=" + str(tmp_path / "var/log/billing/app.log"), "--db-password=s3cr3t-db"], uid=1001)
    _proc(proc, 101, "dbus-daemon", ["/usr/bin/dbus-daemon"])
    _proc(proc, 200, "nginx", ["nginx", "-g", "daemon off;"])
    _proc(proc, 300, "conmon", ["conmon"])
    _proc(proc, 400, "worker", ["/home/svc/worker"], uid=1001)
    _proc(proc, 500, "redis-server", ["redis-server"], uid=1001)
    os.makedirs(tmp_path / "var/log/billing")
    _write(str(tmp_path / "var/log/billing/app.log"), "started\n")
    return tmp_path, cg, proc


class FakeSystemd:
    def __init__(self, props=None, failed=()):
        self.props = props or {}
        self.failed = list(failed)

    def available(self):
        return True

    def show(self, units, user=False):
        return {u: self.props[u] for u in units if u in self.props and not user}

    def failed_units(self, user=False):
        return [] if user else self.failed


# ------------------------------------------------------------------ policy


@pytest.mark.parametrize(
    "path",
    ["/var/log/nginx/error.log", "/opt/app/logs/app.log", "/srv/x/out.log", "/home/svc/app/logs/a.log"],
)
def test_policy_allows_log_paths(path):
    assert is_path_allowed(path)


@pytest.mark.parametrize(
    "path",
    [
        "/etc/shadow",
        "/etc/passwd",
        "/root/app.log",
        "/home/svc/.ssh/id_rsa",
        "/home/svc/.aws/credentials",
        "/opt/app/server.key",
        "/opt/app/tls.pem",
        "/opt/app/.env",
        "/opt/app/db_password.txt",
        "relative/app.log",
        "/proc/1/environ",
        "/var/log/../../etc/shadow",
        "/home/svc/.vault-token",
        "/home/svc/.bash_history",
        "/home/svc/.npmrc",
        "/home/svc/.config/gh/hosts.yml",
        "/home/svc/.config/containers/auth.json",
        "/var/lib/docker/containers/abc/config.v2.json",
        "/opt/app/kubeconfig",
    ],
)
def test_policy_refuses_sensitive_paths(path):
    assert not is_path_allowed(path)


def test_policy_resolves_symlinks(tmp_path):
    secret = tmp_path / "x.key"
    secret.write_text("k")
    link = tmp_path / "app.log"
    link.symlink_to(secret)
    assert not is_path_allowed(str(link), allowed_roots=(str(tmp_path),))


@pytest.mark.parametrize(
    "path, allowed",
    [
        ("/srv/api/logs/*.log", True),
        ("/srv/api/logs/*", True),
        ("/var/log/api/current.out", True),
        ("/opt/api/log/app", True),
        ("/home/*/.vault-token", False),
        ("/home/*/.bash_history", False),
        ("/opt/app/config.yaml", False),
        ("/srv/api/logs/server.key", False),
        ("/etc/app/logs/x.log", False),
    ],
)
def test_log_override_policy(path, allowed):
    assert is_log_override_allowed(path) is allowed


def test_glob_policy():
    assert is_glob_allowed("/var/log/nginx/*.log")
    assert not is_glob_allowed("/etc/*")
    assert not is_glob_allowed("/var/log/../etc/*")
    assert not is_glob_allowed("/home/*/.ssh/*")
    assert not is_glob_allowed("*.log")


# ----------------------------------------------------------------- cgroups


def test_cgroup_workloads_classified(fake_host):
    _, cg, _ = fake_host
    by_name = {w.name: w for w in CgroupReader(cg).workloads()}
    assert by_name["billing.service"].runtime == "systemd"
    assert by_name["getty@tty1.service"].kind == "unit"
    assert "old.service" not in by_name  # not populated
    assert "inner.service" not in by_name  # inside a container
    assert by_name[DOCKER_ID].runtime == "docker"
    assert by_name[PODMAN_ID].runtime == "podman" and by_name[PODMAN_ID].uid == 1001
    assert by_name["worker.service"].runtime == "systemd-user" and by_name["worker.service"].uid == 1001
    assert by_name["web.service"].container_ids == [QUADLET_ID]
    assert not any(n.startswith("session-") for n in by_name)


def test_cgroup_resources(fake_host):
    _, cg, _ = fake_host
    r = CgroupReader(cg).resources("/system.slice/billing.service")
    assert r.memory_bytes == 1048576
    assert r.memory_limit_bytes is None  # "max"
    assert r.oom_kills == 2
    assert r.cpu_usage_usec == 5000
    assert r.memory_pressure_avg10 == 1.5


def test_cgroup_pids_recursive(fake_host):
    _, cg, _ = fake_host
    assert sorted(CgroupReader(cg).pids("/system.slice/web.service")) == [300, 301]


# -------------------------------------------------------------------- logs


def test_name_candidates():
    assert name_candidates("grafana-server.service") == ["grafana-server", "grafana"]
    assert name_candidates("getty@tty1.service") == ["getty"]
    assert name_candidates("root", "python3", "") == []
    assert name_candidates("mysqld") == ["mysqld", "mysql"]


def test_looks_like_log_file():
    assert looks_like_log_file("/opt/a/app.log")
    assert looks_like_log_file("/opt/a/logs/current")
    assert not looks_like_log_file("/var/lib/mysql/ibdata.ibd")
    assert not looks_like_log_file("/opt/a/logs/settings.yaml")


def test_unit_file_outputs_and_logs_directory(tmp_path):
    unit = tmp_path / "billing.service"
    unit.write_text("[Service]\nExecStart=/x\nStandardOutput=append:/var/log/billing/out.log\n")
    dropin = tmp_path / "override.conf"
    dropin.write_text("[Service]\nStandardError=file:/var/log/billing/err.log\n")
    props = {"FragmentPath": str(unit), "DropInPaths": str(dropin), "LogsDirectory": "billing other:alias"}
    assert unit_file_outputs(props) == ["/var/log/billing/out.log", "/var/log/billing/err.log"]
    assert logs_directories(props) == ["/var/log/billing", "/var/log/other"]
    assert logs_directories(props, "/home/svc") == [
        "/home/svc/.local/state/log/billing",
        "/home/svc/.local/state/log/other",
    ]


def test_unit_logs_from_argv_and_conventional_dir(fake_host):
    tmp_path, _, proc = fake_host
    var_log = str(tmp_path / "var/log")
    finder = LogDiscoverer(
        ProcReader(proc),
        system_journal_readable=False,
        own_uid=999,
        var_log=var_log,
        opt_dir=str(tmp_path / "opt"),
        path_allowed=lambda p: is_path_allowed(p, allowed_roots=(str(tmp_path),)),
        glob_allowed=lambda p: is_glob_allowed(p, allowed_roots=(str(tmp_path),)),
    )
    sources = finder.for_unit("billing.service", {}, [100], 1001, False, "billing", [], [], ["billing"])
    kinds = [(s.kind, s.via) for s in sources]
    assert ("journal", "journal") in kinds
    assert sources[0].readable is False and "systemd-journal" in sources[0].note
    globs = [s for s in sources if s.kind == "glob"]
    assert [g.ref for g in globs] == [os.path.join(os.path.realpath(var_log), "billing", "*.log")]
    assert globs[0].via == "conventional_dir" and globs[0].readable
    # the argv file is covered by the glob, so it is not listed twice
    assert not any(s.kind == "file" for s in sources)


def test_log_discovery_drops_policy_violations(tmp_path):
    secret = tmp_path / "logs" / "server.key"
    secret.parent.mkdir()
    secret.write_text("k")
    finder = LogDiscoverer(
        ProcReader(str(tmp_path / "proc")),
        path_allowed=lambda p: is_path_allowed(p, allowed_roots=(str(tmp_path),)),
        glob_allowed=lambda p: is_glob_allowed(p, allowed_roots=(str(tmp_path),)),
    )
    sources = []
    finder._add_file(sources, str(secret), "argv")
    assert sources == []


def test_dedupe_keeps_first_and_drops_covered_files():
    s = [
        LogSource("file", "/var/log/a/x.log", "open_fd", True),
        LogSource("glob", "/var/log/a/*.log", "conventional_dir", True),
        LogSource("glob", "/var/log/a/*.log", "argv", True),
        LogSource("file", "/var/log/b.log", "argv", True),
    ]
    out = dedupe(s)
    assert [(x.kind, x.ref, x.via) for x in out] == [
        ("glob", "/var/log/a/*.log", "conventional_dir"),
        ("file", "/var/log/b.log", "argv"),
    ]


# -------------------------------------------------------- container API


class _ThreadingUnixServer(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True


def _api_handler(routes, seen):
    class Handler(BaseHTTPRequestHandler):
        def address_string(self):
            return "unix"

        def log_message(self, *args):
            pass

        def _reply(self):
            seen.append((self.command, self.path))
            if self.command != "GET" or self.path not in routes:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'{"message":"not found"}')
                return
            body = json.dumps(routes[self.path]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _reply
        do_POST = _reply

    return Handler


@pytest.fixture
def fake_api(tmp_path):
    def start(routes):
        path = str(tmp_path / "api.sock")
        seen = []
        server = _ThreadingUnixServer(path, _api_handler(routes, seen))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        started.append(server)
        return path, seen

    started = []
    yield start
    for s in started:
        s.shutdown()
        s.server_close()


DOCKER_ROUTES = {
    "/version": {"Version": "27.0", "Components": [{"Name": "Engine"}]},
    "/containers/json?all=1": [
        {
            "Id": DOCKER_ID,
            "Names": ["/checkout-api"],
            "Image": "registry.local/checkout:1.4",
            "State": "running",
            "Labels": {"com.docker.compose.service": "checkout", "DB_PASSWORD": "hunter2"},
        },
        {"Id": EXITED_ID, "Names": ["/nightly-job"], "Image": "jobs:2", "State": "exited", "Labels": {}},
    ],
    f"/containers/{DOCKER_ID}/json": {
        "State": {"ExitCode": 0, "OOMKilled": False, "StartedAt": "2026-12-22T09:00:00Z"},
        "RestartCount": 3,
        "HostConfig": {"LogConfig": {"Type": "json-file"}},
        "Config": {"User": "1000", "Env": ["DB_PASSWORD=hunter2"]},
        "Mounts": [{"Type": "bind", "Source": "/srv/checkout/logs", "Destination": "/app/logs"}],
    },
    f"/containers/{EXITED_ID}/json": {
        "State": {"ExitCode": 137, "OOMKilled": True},
        "RestartCount": 0,
        "HostConfig": {"LogConfig": {"Type": "journald"}},
        "Config": {},
        "Mounts": [],
    },
}


def test_container_api_reads_and_hides_secrets(fake_api):
    path, seen = fake_api(DOCKER_ROUTES)
    api = ContainerApi(path)
    assert api.probe() == "docker"
    containers = {c.name: c for c in api.containers()}
    checkout = containers["checkout-api"]
    assert checkout.restart_count == 3 and checkout.user == "1000"
    assert checkout.labels == {"com.docker.compose.service": "checkout"}
    assert "hunter2" not in json.dumps(checkout.__dict__)
    assert containers["nightly-job"].oom_killed and containers["nightly-job"].exit_code == 137
    assert all(method == "GET" for method, _ in seen)


def test_container_api_detects_podman(fake_api):
    path, _ = fake_api({"/version": {"Components": [{"Name": "Podman Engine"}]}})
    assert ContainerApi(path).probe() == "podman"


def test_container_api_error_is_descriptive(fake_api):
    path, _ = fake_api({})
    with pytest.raises(ApiError) as e:
        ContainerApi(path).get("/version")
    assert "HTTP 404" in str(e.value) and path in str(e.value)


def test_container_api_unreachable_socket(tmp_path):
    with pytest.raises(ApiError):
        ContainerApi(str(tmp_path / "missing.sock")).get("/version")


# --------------------------------------------------------------- discovery


def test_inventory_end_to_end(fake_host, fake_api):
    tmp_path, cg, proc = fake_host
    sock, _ = fake_api(DOCKER_ROUTES)
    systemd = FakeSystemd(
        props={
            "billing.service": {"Id": "billing.service", "ActiveState": "active", "SubState": "running", "NRestarts": "4", "MainPID": "100", "User": "billing", "Description": "Billing"},
            "web.service": {"Id": "web.service", "ActiveState": "active", "SubState": "running", "NRestarts": "0"},
            "dbus.service": {"Id": "dbus.service", "ActiveState": "active", "SubState": "running"},
            "payments.service": {"Id": "payments.service", "ActiveState": "failed", "SubState": "failed", "ExecMainStatus": "1", "NRestarts": "5"},
        },
        failed=["payments.service"],
    )
    inv = Discovery(
        cgroups=CgroupReader(cg),
        proc=ProcReader(proc),
        systemd=systemd,
        sockets=[sock],
        journal_readable=False,
        own_uid=999,
    ).inventory()
    apps = {a.id: a for a in inv.apps}

    billing = apps["systemd:system:billing.service"]
    assert billing.state == "running" and billing.restart_count == 4 and billing.owner == "billing"
    assert billing.resources.oom_kills == 2 and billing.processes[0].pid == 100
    assert "s3cr3t-db" not in billing.processes[0].cmdline and "[REDACTED]" in billing.processes[0].cmdline

    assert apps["systemd:system:dbus.service"].role == "system"
    assert apps["systemd:system:payments.service"].state == "failed"
    assert apps["systemd:system:payments.service"].exit_code == 1

    web = apps["systemd:system:web.service"]  # quadlet container merged into its unit
    assert web.container_id == QUADLET_ID

    checkout = apps["docker:checkout-api"]
    assert checkout.restart_count == 3 and checkout.cgroup.endswith(f"docker-{DOCKER_ID}.scope")
    assert any(s.kind == "container" for s in checkout.log_sources)

    nightly = apps["docker:nightly-job"]  # exited: from the API only
    assert nightly.state == "exited" and nightly.exit_code == 137 and nightly.labels["oom_killed"] == "true"
    # journald log driver + runtime API: one source only, so lines aren't counted twice
    assert [s.kind for s in nightly.log_sources if s.kind in ("container", "journal")] == ["container"]

    assert apps["systemd:user:1001:worker.service"].runtime == "systemd-user"
    assert f"podman:1001:{PODMAN_ID[:12]}" in apps

    caps = {c.name: c for c in inv.capabilities}
    assert not caps["system_journal"].available and "systemd-journal" in caps["system_journal"].hint
    assert caps[f"container_api:{sock}"].available
    assert not caps["podman_api"].available and "podman.socket" in caps["podman_api"].hint
    assert not caps["other_users_services"].available
    assert inv.apps[0].role == "app"
    json.dumps(inv.to_dict())  # serializable


def test_other_users_desktop_services_are_not_missing(fake_host):
    tmp_path, cg, proc = fake_host
    _cgroup(cg, "/user.slice/user-1002.slice/user@1002.service/session.slice/pipewire.service", pids=[700])
    _proc(proc, 700, "pipewire", ["/usr/bin/pipewire"], uid=1002)
    disc = dict(cgroups=CgroupReader(cg), proc=ProcReader(proc), systemd=FakeSystemd(), sockets=[],
                journal_readable=True)
    # as user 1001, whose worker.service is its own: the only other user's service is a desktop one
    caps = {c.name: c for c in Discovery(own_uid=1001, **disc).inventory().capabilities}
    assert caps["other_users_services"].available and "desktop or session" in caps["other_users_services"].detail
    # as another user, 1001's worker.service is an app it can't fully see: that is worth saying, by name
    caps = {c.name: c for c in Discovery(own_uid=999, **disc).inventory().capabilities}
    assert not caps["other_users_services"].available and "worker" in caps["other_users_services"].detail


def _ps(*cmdlines):
    return [ProcessInfo(pid=i + 1, comm=c.split()[0][:15] if c else "", cmdline=c, user="www-data") for i, c in enumerate(cmdlines)]


@pytest.mark.parametrize(
    "cmdlines, label",
    [
        (["redis-server *:6379"], "redis-server"),
        (["mysqld"], "mysqld"),
        (["bash ./entrypoint.sh", "./qdrant"], "qdrant"),
        (["frankenphp run --config /etc/caddy/Caddyfile"], "frankenphp"),
        (["php-fpm: master process (/usr/local/etc/php-fpm.conf)", "php-fpm: pool www"], "php-fpm"),
        (["runuser -u www-data -- php artisan queue:work --tries=3", "php artisan queue:work --tries=3"],
         "php artisan queue:work"),
        (["php artisan queue:work redis --queue=ai --sleep=3 --tries=1"], "php artisan queue:work"),
        (["sh -c while true; do php artisan schedule:run --verbose --no-interaction; sleep 60; done", "sleep 60"],
         "php artisan schedule:run"),
        (["/usr/bin/tini -- python3.12 -m celery worker", "python3.12 -m celery worker"], "python3.12 celery worker"),
        (["node /app/dist/server.js"], "node server.js"),
        (["/sbin/docker-init -- sleep infinity", "sleep infinity"], ""),
        ([], ""),
    ],
)
def test_container_label(cmdlines, label):
    assert container_label(_ps(*cmdlines)) == label


def test_container_without_runtime_access_is_named_after_what_runs(fake_host):
    tmp_path, cg, proc = fake_host
    inv = Discovery(
        cgroups=CgroupReader(cg), proc=ProcReader(proc), systemd=FakeSystemd(), sockets=[],
        journal_readable=False, own_uid=999,
    ).inventory()
    app = {a.id: a for a in inv.apps}[f"docker:{DOCKER_ID[:12]}"]  # the id stays the short id
    assert app.name == f"nginx ({DOCKER_ID[:12]})"
    assert "can't read the container runtime" in app.description
    assert app.owner == "root"  # rootful and uid 0: really root; any other uid inside is not a host user
    rootless = {a.id: a for a in inv.apps}[f"podman:1001:{PODMAN_ID[:12]}"]
    assert rootless.name == f"redis-server ({PODMAN_ID[:12]})" and rootless.owner  # the user running Podman


@pytest.mark.skipif(not os.path.isfile("/sys/fs/cgroup/cgroup.controllers"), reason="needs cgroup v2")
def test_cli_inventory_on_this_host(capsys):
    assert main(["inventory", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["host"]["hostname"] == socket.gethostname()
    assert all(a["role"] == "app" for a in data["apps"])
    assert any(c["name"] == "cgroup_v2" and c["available"] for c in data["capabilities"])


@pytest.mark.parametrize(
    "unit, user_unit, role",
    [
        ("holmes-docker-gateway.service", False, "system"),  # our own read-only Docker gateway
        ("holmes-node.service", True, "system"),
        ("dbus.service", False, "system"),
        ("billing.service", False, "app"),
    ],
)
def test_own_and_os_services_are_not_apps(unit, user_unit, role):
    assert _role(unit, user_unit) == role
