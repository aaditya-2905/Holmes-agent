import base64
import io
import json
import os
import struct
import subprocess

import pytest

from holmes_node import access, serve
from holmes_node.config import Config, Reloader
from holmes_node.models import App, Capability, Inventory, LogSource
from holmes_node.rules import Signal, Subject
from holmes_node.serve import Session, _utf8_cut
from holmes_node.spool import Spool
from holmes_node.tools import container_summary

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class FakeDiscovery:
    def __init__(self, apps):
        self.apps = apps
        self.calls = 0

    def inventory(self):
        self.calls += 1
        return Inventory(host={"hostname": "web-01"}, capabilities=[Capability("x", True)],
                         apps=[App(**a.__dict__) for a in self.apps], collected_at="", agent_version="t")


@pytest.fixture
def setup(tmp_path):
    logdir = tmp_path / "logs"
    logdir.mkdir()
    log = logdir / "app.log"
    log.write_text("".join(f"line {i}\n" for i in range(50)) + "ERROR db password=hunter2 failed\n")
    apps = [
        App(id="systemd:system:billing.service", name="billing", kind="service", runtime="systemd",
            log_sources=[LogSource("file", str(log), "argv", True),
                         LogSource("journal", "_SYSTEMD_UNIT=billing.service", "journal", False, "needs group")]),
        App(id="docker:api", name="api", kind="container", runtime="docker", container_id="c" * 64),
    ]
    state = tmp_path / "state"
    cfg = tmp_path / "config.json"
    session = Session(str(state), config_path=str(cfg), discovery=FakeDiscovery(apps), peer="10.0.0.5")
    return session, tmp_path


def call(session, method, params=None, req_id=1):
    req = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        req["params"] = params
    return session.handle(json.dumps(req).encode())


def test_hello_and_protocol_errors(setup):
    session, _ = setup
    hello = call(session, "hello")["result"]
    assert hello["protocol"] == 1 and "signals.since" in hello["methods"]
    assert hello["watcher"]["state"] == "never started"
    assert call(session, "nope")["error"]["code"] == serve.METHOD_NOT_FOUND
    assert session.handle(b"{not json")["error"]["code"] == serve.PARSE_ERROR
    assert session.handle(b"[1,2]")["error"]["code"] == serve.INVALID_REQUEST
    assert call(session, "hello", [1])["error"]["code"] == serve.INVALID_PARAMS
    # a notification (no id) gets no answer
    assert session.handle(b'{"jsonrpc":"2.0","method":"hello"}') is None


def test_hello_passes_on_usage_only_while_the_watcher_runs(setup):
    session, tmp_path = setup
    usage = {"ts": 1.0, "host": {"cpu_pct": 12.5}, "disks": [], "apps": {}, "trend": {}}
    status = {"ts": session.clock(), "pid": os.getpid(), "apps_watched": 2, "firing": [], "usage": usage}
    (tmp_path / "state" / "status.json").write_text(json.dumps(status))
    watcher = call(session, "hello")["result"]["watcher"]
    assert watcher["state"] == "running" and watcher["usage"] == usage
    (tmp_path / "state" / "status.json").write_text(json.dumps({**status, "ts": session.clock() - 600}))
    watcher = call(session, "hello")["result"]["watcher"]
    assert watcher["state"] == "not running" and watcher["usage"] is None


def test_serve_loop_one_line_per_answer_and_oversized(setup):
    session, _ = setup
    big = b'{"x":"' + b"a" * (serve.MAX_REQUEST + 10) + b'"}\n'
    rfile = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"hello"}\n\n' + big + b'{"jsonrpc":"2.0","id":2,"method":"tools.list"}\n')
    wfile = io.BytesIO()
    assert session.serve(rfile, wfile) == 0
    lines = [json.loads(line) for line in wfile.getvalue().splitlines()]
    assert [r.get("id") for r in lines] == [1, None, 2]
    assert "larger than 1 MB" in lines[1]["error"]["message"]


def test_signals_since_paging_and_missed(setup):
    session, _ = setup
    spool = session.spool
    for i in range(5):
        spool.append(Signal("oom_kill", "firing", "critical", Subject("app", "a", "a"), f"m{i}", 1000.0 + i))
    first = call(session, "signals.since", {"seq": 0, "limit": 2})["result"]
    assert [s["seq"] for s in first["signals"]] == [1, 2] and first["more"] and first["last_seq"] == 5
    rest = call(session, "signals.since", {"seq": 2})["result"]
    assert [s["seq"] for s in rest["signals"]] == [3, 4, 5] and not rest["more"] and not rest["missed"]
    assert call(session, "signals.since", {"seq": -1})["error"]["code"] == serve.INVALID_PARAMS
    # the oldest kept signal is newer than the cursor: some were pruned before being pulled
    os.replace(spool.signals_path, spool.signals_path + ".bak")
    with open(spool.signals_path + ".bak") as src, open(spool.signals_path, "w") as dst:
        dst.writelines(src.readlines()[3:])
    assert call(session, "signals.since", {"seq": 1})["result"]["missed"] is True


def test_evidence_list_get_and_refusals(setup):
    session, tmp_path = setup
    d = session.spool.evidence_dir("sig1", create=True)
    text = "é" * 100  # 2 bytes each
    with open(os.path.join(d, "app.log"), "w") as f:
        f.write(text)
    os.symlink("/etc/passwd", os.path.join(d, "link.log"))
    listed = call(session, "evidence.list", {"signal_id": "sig1"})["result"]["files"]
    assert listed == [{"name": "app.log", "bytes": 200}]
    got = call(session, "evidence.get", {"signal_id": "sig1", "name": "app.log", "max_bytes": 51})["result"]
    assert got["data"] == "é" * 25 and got["next_offset"] == 50 and not got["eof"]
    got = call(session, "evidence.get", {"signal_id": "sig1", "name": "app.log", "offset": 50})["result"]
    assert got["data"] == "é" * 75 and got["eof"]
    for params, code in [
        ({"signal_id": "../x", "name": "a"}, serve.NOT_FOUND),
        ({"signal_id": "sig1", "name": "../../config.json"}, serve.INVALID_PARAMS),
        ({"signal_id": "sig1", "name": "link.log"}, serve.NOT_FOUND),
        ({"signal_id": "nope", "name": "a"}, serve.NOT_FOUND),
    ]:
        assert call(session, "evidence.get", params)["error"]["code"] == code, params


def test_utf8_cut():
    assert _utf8_cut("aé".encode()[:2]) == b"a"
    assert _utf8_cut("a€".encode()[:3]) == b"a"
    assert _utf8_cut("a€".encode()) == "a€".encode()
    assert _utf8_cut(b"abc") == b"abc"


def test_logs_tail_masks_and_reports_unreadable(setup):
    session, _ = setup
    result = call(session, "logs.tail", {"app": "systemd:system:billing.service", "lines": 3})["result"]
    file_src, journal_src = result["sources"]
    assert "hunter2" not in file_src["text"] and "[REDACTED]" in file_src["text"]
    assert "line 49" in file_src["text"] and "line 40" not in file_src["text"]
    assert journal_src["readable"] is False and "text" not in journal_src and journal_src["note"] == "needs group"
    one = call(session, "logs.tail", {"app": "systemd:system:billing.service", "source": 0})["result"]
    assert len(one["sources"]) == 1
    assert call(session, "logs.tail", {"app": "nope"})["error"]["code"] == serve.NOT_FOUND
    assert call(session, "logs.tail", {"app": "systemd:system:billing.service", "source": 9})["error"]["code"] == serve.INVALID_PARAMS


def test_inventory_is_cached_and_marks_ignored(setup):
    session, tmp_path = setup
    (tmp_path / "config.json").write_text(json.dumps({"apps": {"docker:api": {"ignore": True}}}))
    inv = call(session, "inventory")["result"]
    assert {a["id"]: a["ignored"] for a in inv["apps"]} == {"systemd:system:billing.service": False, "docker:api": True}
    call(session, "inventory")
    assert session.discovery.calls == 1


def test_tools(setup):
    session, _ = setup
    names = {t["name"] for t in call(session, "tools.list")["result"]["tools"]}
    assert {"disk", "journal", "processes", "container_inspect", "list_dir"} <= names
    up = call(session, "tool.run", {"tool": "uptime"})["result"]
    assert up["command"] == "uptime" and "load average" in up["output"]
    ps = call(session, "tool.run", {"tool": "processes", "args": {"limit": 3}})["result"]
    assert len(ps["output"].splitlines()) == 4 and "PID" in ps["output"]
    refused = [
        {"tool": "rm"},
        {"tool": "uptime", "args": {"x": 1}},
        {"tool": "service_status", "args": {"unit": "--help"}},
        {"tool": "service_status", "args": {"unit": "nginx; reboot"}},
        {"tool": "journal", "args": {"lines": 10 ** 9}},
        {"tool": "journal", "args": {"unit": "a.service", "user_unit": "b.service"}},
        {"tool": "list_dir", "args": {"path": "/etc/ssl/private"}},
        {"tool": "list_dir", "args": {"path": os.path.expanduser("~/.ssh")}},
        {"tool": "dir_sizes", "args": {"path": "relative"}},
        {"tool": "container_inspect", "args": {"app": "systemd:system:billing.service"}},
        {"tool": "processes", "args": "x"},
    ]
    for params in refused:
        assert call(session, "tool.run", params)["error"]["code"] == serve.INVALID_PARAMS, params
    assert call(session, "tool.run", {"tool": "container_inspect", "args": {"app": "x"}})["error"]["code"] == serve.NOT_FOUND


def test_list_dir_and_dir_sizes(setup):
    session, tmp_path = setup
    listing = call(session, "tool.run", {"tool": "list_dir", "args": {"path": str(tmp_path / "logs")}})["result"]
    assert "app.log" in listing["output"] and listing["exit_code"] == 0
    sizes = call(session, "tool.run", {"tool": "dir_sizes", "args": {"path": str(tmp_path)}})["result"]
    assert "logs" in sizes["output"] and "KB" in sizes["output"]


def test_container_summary_keeps_only_environment_names():
    data = {"Name": "/api", "Id": "a" * 64, "Config": {"Image": "api:1", "Env": ["DB_PASSWORD=hunter2"], "Labels": {"k": "v"},
                                                         "Cmd": ["serve"]},
            "State": {"Status": "exited", "OOMKilled": True, "ExitCode": 137,
                      "Health": {"Status": "unhealthy", "FailingStreak": 3, "Log": [{"ExitCode": 1, "Output": "boom"}]}},
            "HostConfig": {"Memory": 64 << 20}, "Mounts": [{"Type": "volume", "Source": "/v", "Destination": "/d", "RW": True}]}
    out = json.dumps(container_summary(data))
    assert "hunter2" not in out and '"k"' not in out
    s = container_summary(data)
    assert s["env_names"] == ["DB_PASSWORD"]
    assert container_summary({"Config": {"EnvNames": ["A", "B=x"]}})["env_names"] == ["A", "B"]  # through the gateway
    assert s["name"] == "api" and s["state"]["OOMKilled"] and s["health"]["last_checks"][0]["output"] == "boom"
    assert s["limits"]["Memory"] == 64 << 20 and s["command"] == "serve"


def test_config_get_set_and_lock(setup):
    session, tmp_path = setup
    path = tmp_path / "config.json"
    ok = call(session, "config.set", {"config": {"rules": {"host_memory": {"threshold": 85}}}})["result"]
    assert ok["saved"] and json.loads(path.read_text())["rules"]["host_memory"]["threshold"] == 85
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    got = call(session, "config.get")["result"]
    assert got["config"]["rules"]["host_memory"]["threshold"] == 85 and got["remote_changes"]
    bad = call(session, "config.set", {"config": {"logs": {"a": {"add": ["/etc/shadow"]}}}})
    assert bad["error"]["code"] == serve.INVALID_PARAMS and "refused" in bad["error"]["message"]
    assert json.loads(path.read_text())["rules"]["host_memory"]["threshold"] == 85  # unchanged
    path.write_text(json.dumps({"remote_changes": False}))
    locked = call(session, "config.set", {"config": {}})
    assert locked["error"]["code"] == serve.REFUSED
    assert call(session, "config.get")["result"]["remote_changes"] is False


def test_audit_log(setup):
    session, _ = setup
    call(session, "hello")
    call(session, "nope")
    path = os.path.join(session.state_dir, "audit.log")
    entries = [json.loads(line) for line in open(path)]
    assert [(e["method"], e["ok"], e["peer"]) for e in entries] == [("hello", True, "10.0.0.5"), ("nope", False, "10.0.0.5")]
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    assert serve.last_contact(session.state_dir)["method"] == "nope"


def test_internal_error_keeps_session(setup):
    session, _ = setup
    session.methods["boom"] = lambda p: 1 / 0
    assert call(session, "boom")["error"]["code"] == serve.INTERNAL_ERROR
    assert "result" in call(session, "hello")


def test_reloader(tmp_path):
    path = tmp_path / "c.json"
    reload = Reloader(str(path))
    assert reload() is None
    path.write_text(json.dumps({"rules": {"host_cpu": {"threshold": 95}}}))
    cfg = reload()
    assert isinstance(cfg, Config) and cfg.rule("host_cpu")["threshold"] == 95
    assert reload() is None
    path.write_text("{bad json and longer")
    assert reload() is None  # invalid: keep the old config


# ------------------------------------------------------------------ access


def _key(kind="ssh-ed25519", seed=b"k"):
    blob = struct.pack(">I", len(kind)) + kind.encode() + struct.pack(">I", 32) + seed * 32
    return f"{kind} {base64.b64encode(blob).decode()} someone@laptop"


def test_parse_public_key():
    assert access.parse_public_key(_key())[0] == "ssh-ed25519"
    for bad in ["", "hello", "ssh-ed25519 !!!", "-----BEGIN OPENSSH PRIVATE KEY-----",
                _key().replace("ssh-ed25519", "ssh-rsa", 1)]:
        with pytest.raises(access.AccessError):
            access.parse_public_key(bad)


def test_authorize_lines(tmp_path):
    path = str(tmp_path / ".ssh" / "authorized_keys")
    launcher = "/home/holmes/.local/bin/holmes-node"
    assert access.authorize(_key(), launcher, path=path) == "added"
    assert access.authorize(_key(), launcher, path=path) == "unchanged"
    assert access.authorize(_key(), launcher, source="203.0.113.7", path=path) == "updated"
    lines = open(path).read().splitlines()
    assert lines == [f'restrict,command="{launcher} serve",from="203.0.113.7" ' + " ".join(_key().split()[:2])
                     + " holmes-control-plane"]
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    assert oct(os.stat(os.path.dirname(path)).st_mode & 0o777) == "0o700"
    access.authorize(_key(seed=b"c"), launcher, ca=True, path=path)
    keys = access.allowed_keys(path)
    assert [(k.ca, k.source) for k in keys] == [(False, "203.0.113.7"), (True, None)]
    assert keys[0].fingerprint.startswith("SHA256:")
    assert access.revoke(_key(), path=path) == 1
    assert access.revoke("all", path=path) == 1
    assert access.allowed_keys(path) == []


def test_authorize_keeps_other_keys_and_refuses_shell_keys(tmp_path):
    path = tmp_path / "authorized_keys"
    own = _key(seed=b"o").replace("someone@laptop", "admin's key")
    path.write_text(own + "\n")
    with pytest.raises(access.AccessError, match="normal shell"):
        access.authorize(own, "/x/holmes-node", path=str(path))
    access.authorize(_key(), "/x/holmes-node", path=str(path))
    assert access.revoke("all", path=str(path)) == 1
    assert path.read_text() == own + "\n"


def test_authorize_rejects_bad_options():
    for launcher, source in [('/x/"evil', None), ("relative/holmes-node", None), ("/x/holmes-node", 'a" b')]:
        with pytest.raises(access.AccessError):
            access.key_line("ssh-ed25519", "AAAA", launcher, source=source)
    assert "'/x y/holmes-node' serve" in access.key_line("ssh-ed25519", "AAAA", "/x y/holmes-node")


# ----------------------------------------------------------------- install


def _fake_bin(folder, linger):
    folder.mkdir()
    log = folder / "calls.log"
    (folder / "systemctl").write_text(f'#!/bin/sh\necho "systemctl $*" >> {log}\nexit 0\n')
    (folder / "loginctl").write_text(
        f'#!/bin/sh\necho "loginctl $*" >> {log}\n'
        + ('case "$*" in *show-user*) echo yes;; esac\nexit 0\n' if linger else "exit 1\n")
    )
    for f in ("systemctl", "loginctl"):
        os.chmod(folder / f, 0o755)
    return log


@pytest.mark.skipif(os.getuid() == 0, reason="the installer refuses root")
@pytest.mark.parametrize("linger", [True, False])
def test_install_upgrade_uninstall(tmp_path, linger):
    home = tmp_path / "home"
    home.mkdir()
    calls = _fake_bin(tmp_path / "fakebin", linger)
    env = {"HOME": str(home), "PATH": f"{tmp_path / 'fakebin'}:/usr/bin:/bin", "XDG_RUNTIME_DIR": str(tmp_path)}
    script = os.path.join(REPO, "holmes_node", "install.sh")
    run = lambda *a: subprocess.run(["sh", script, *a], env=env, capture_output=True, text=True, timeout=60)

    first = run("--key", _key())
    assert first.returncode == 0, first.stderr
    launcher = home / ".local" / "bin" / "holmes-node"
    assert subprocess.run([str(launcher), "--version"], capture_output=True, text=True, env=env).stdout.strip()
    keys = (home / ".ssh" / "authorized_keys").read_text()
    assert f'restrict,command="{launcher} serve"' in keys
    assert (home / ".config" / "systemd" / "user" / "holmes-node.service").exists()
    if linger:
        assert "running (user service" in first.stdout
        assert "systemctl --user restart holmes-node.service" in calls.read_text()
    else:
        assert "NOT STARTED" in first.stdout and "sudo loginctl enable-linger" in first.stdout
        assert "User=" in (home / ".local" / "share" / "holmes-node" / "holmes-node.service").read_text()

    # serve answers through the installed command
    hello = subprocess.run([str(launcher), "serve"], input='{"jsonrpc":"2.0","id":1,"method":"hello"}\n',
                           capture_output=True, text=True, env=env, timeout=30)
    assert json.loads(hello.stdout)["result"]["agent"] == "holmes-node"

    again = run()  # upgrade in place, key untouched
    assert again.returncode == 0, again.stderr
    assert (home / ".ssh" / "authorized_keys").read_text() == keys

    gone = run("--uninstall")
    assert gone.returncode == 0, gone.stderr
    assert not launcher.exists() and (home / ".ssh" / "authorized_keys").read_text() == ""
    assert not (home / ".local" / "share" / "holmes-node" / "lib").exists()


@pytest.mark.skipif(os.getuid() == 0, reason="the installer refuses root")
def test_install_rejects_bad_key(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    _fake_bin(tmp_path / "fakebin", True)
    env = {"HOME": str(home), "PATH": f"{tmp_path / 'fakebin'}:/usr/bin:/bin"}
    out = subprocess.run(["sh", os.path.join(REPO, "holmes_node", "install.sh"), "--key", "not a key"],
                         env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode != 0 and "expected a public key" in out.stderr
