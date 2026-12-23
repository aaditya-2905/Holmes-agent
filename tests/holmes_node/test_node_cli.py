import base64
import io
import json
import os
import struct
import time

from holmes_node import cli
from holmes_node.models import App, Capability, Inventory, LogSource, Resources
from holmes_node.rules import Signal, Subject
from holmes_node.spool import Spool


def _inv(tmp_path):
    logdir = tmp_path / "log" / "billing"
    logdir.mkdir(parents=True)
    os.chmod(logdir, 0o750)
    apps = [
        App(id="docker:api", name="api", kind="container", runtime="docker", state="running",
            restart_count=2, resources=Resources(memory_bytes=200 * 1024 * 1024),
            log_sources=[LogSource("container", "docker:/run/docker.sock:" + "a" * 64, "container_runtime", True)]),
        App(id="systemd:system:billing.service", name="billing", kind="service", runtime="systemd",
            state="running", log_sources=[
                LogSource("journal", "_SYSTEMD_UNIT=billing.service", "journal", False, "needs group"),
                LogSource("glob", str(logdir / "*.log"), "conventional_dir", False),
            ]),
        App(id="systemd:system:dbus.service", name="dbus", kind="service", runtime="systemd", role="system"),
    ]
    return Inventory(
        host={"hostname": "web-01", "os": "Ubuntu", "cpus": 4, "memory_bytes": 8 << 30,
              "agent_user": "holmes", "agent_groups": ["holmes"]},
        capabilities=[Capability("system_journal", False, "", "hint")],
        apps=apps, collected_at="", agent_version="t",
    )


def test_inventory_table_and_fixes(tmp_path):
    out = io.StringIO()
    cli.print_inventory(_inv(tmp_path), show_all=False, out=out)
    text = out.getvalue()
    assert "api" in text and "billing" in text and "dbus" not in text
    assert "+ 1 OS services" in text and "200 MB" in text
    assert "sudo usermod -aG systemd-journal holmes" in text
    assert "0 of 2 readable" in text


def test_app_detail_is_plain(tmp_path):
    out = io.StringIO()
    cli.print_app(_inv(tmp_path).apps[0], out=out)
    text = out.getvalue()
    assert "docker logs of container aaaaaaaaaaaa" in text and "(container runtime)" in text
    assert "a" * 64 not in text


def test_find_app():
    inv = _inv_simple()
    assert [a.id for a in cli._find_app(inv, "API")] == ["docker:api"]
    assert [a.id for a in cli._find_app(inv, "billing.service")] == ["systemd:system:billing.service"]
    assert cli._find_app(inv, "nope") == []


def _inv_simple():
    return Inventory(host={}, capabilities=[], collected_at="", agent_version="t", apps=[
        App(id="docker:api", name="api", kind="container", runtime="docker"),
        App(id="systemd:system:billing.service", name="billing", kind="service", runtime="systemd"),
    ])


def test_overview_before_anything_ran(tmp_path):
    out = io.StringIO()
    cli.print_overview(str(tmp_path / "none"), out=out)
    text = out.getvalue()
    assert "not started yet" in text and "holmes-node watch" in text
    assert "Open alerts: none" in text and "nothing detected" in text


def test_overview_shows_open_alerts_and_dead_watcher(tmp_path):
    spool = Spool(str(tmp_path))
    sub = Subject("app", "docker:api", "api")
    now = time.time()
    spool.append(Signal("error_burst", "firing", "high", sub, "40 errors", now - 60))
    spool.append(Signal("host_memory", "firing", "high", Subject("host", "host", "web-01"), "92%", now - 50))
    spool.append(Signal("host_memory", "resolved", "high", Subject("host", "host", "web-01"), "back", now - 10))
    with open(tmp_path / "status.json", "w") as f:
        json.dump({"ts": now - 5, "apps_watched": 3, "pid": 999999999}, f)
    out = io.StringIO()
    cli.print_overview(str(tmp_path), out=out)
    text = out.getvalue()
    assert "OPEN ALERTS (1)" in text and "error burst" in text
    assert "NOT RUNNING" in text  # pid is not alive
    assert "LAST 24 HOURS (3 signals" in text


def test_overview_running_watcher(tmp_path):
    with open(tmp_path / "status.json", "w") as f:
        json.dump({"ts": time.time(), "apps_watched": 3, "pid": os.getpid()}, f)
    out = io.StringIO()
    cli.print_overview(str(tmp_path), out=out)
    assert "running · 3 apps watched" in out.getvalue()


def test_signals_command(tmp_path, capsys):
    assert cli.main(["--state-dir", str(tmp_path), "signals"]) == 0
    assert "Nothing detected yet." in capsys.readouterr().out
    Spool(str(tmp_path)).append(Signal("oom_kill", "event", "critical", Subject("app", "docker:api", "api"), "killed", 1.0))
    assert cli.main(["--state-dir", str(tmp_path), "signals"]) == 0
    assert "oom kill" in capsys.readouterr().out
    assert cli.main(["--state-dir", str(tmp_path), "signals", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["rule"] == "oom_kill"


def test_unknown_app_is_a_clear_error(capsys, monkeypatch):
    monkeypatch.setattr(cli, "Discovery", lambda: type("D", (), {"inventory": staticmethod(_inv_simple)})())
    assert cli.main(["inventory", "nope"]) == 1
    assert "no app matches 'nope'" in capsys.readouterr().err


def test_authorize_command(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    blob = base64.b64encode(struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + b"k" * 32).decode()
    key = f"ssh-ed25519 {blob} me@laptop"
    assert cli.main(["authorize", "--launcher", "/opt/x/holmes-node", "--from", "10.0.0.5", key]) == 0
    assert "can only run 'holmes-node serve'" in capsys.readouterr().out
    line = (tmp_path / ".ssh" / "authorized_keys").read_text()
    assert line.startswith('restrict,command="/opt/x/holmes-node serve",from="10.0.0.5" ssh-ed25519 ')
    assert cli.main(["authorize"]) == 0
    assert "from 10.0.0.5" in capsys.readouterr().out
    assert cli.main(["authorize", "not a key", "--launcher", "/x/holmes-node"]) == 1
    assert cli.main(["authorize", "--remove", "all"]) == 0
    assert "Removed 1" in capsys.readouterr().out
    out = io.StringIO()
    out.write(cli.control_plane_line(str(tmp_path / "state"), time.time()))
    assert "not connected yet" in out.getvalue()
