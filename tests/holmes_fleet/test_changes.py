import json
import os
import sys
import time

import pytest

from holmes_fleet import changes, incidents, investigations, settings
from holmes_fleet.client import Address, Connection, FleetError
from holmes_fleet.incidents import IncidentEngine
from holmes_fleet.puller import Puller
from holmes_fleet.settings import ChangeError
from holmes_fleet.sshkeys import HostKey, SshKeyError
from holmes_fleet.store import Store, clean_signal

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ED = "AAAAC3NzaC1lZDI1NTE5AAAAIK/J7AyfW/uZ7/ozrZFuXU/YewDEV5MZ7E6tJ84vxM4b"
KEY = HostKey("ssh-ed25519", ED)


# ---------------------------------------------------------------- patches


def test_rule_changes_for_the_server_and_for_an_app():
    cfg = settings.apply({}, {"op": "rule", "rule": "host_memory", "values": {"threshold": 85, "for_seconds": 300}})
    assert cfg == {"rules": {"host_memory": {"threshold": 85, "for_seconds": 300}}}
    cfg = settings.apply(cfg, {"op": "rule", "rule": "host_memory", "values": {"for_seconds": None}})
    assert cfg == {"rules": {"host_memory": {"threshold": 85}}}
    cfg = settings.apply(cfg, {"op": "rule", "rule": "app_cpu", "app": "docker:api",
                               "values": {"enabled": False, "severity": "low"}})
    assert cfg["apps"] == {"docker:api": {"rules": {"app_cpu": {"enabled": False, "severity": "low"}}}}
    cfg = settings.apply(cfg, {"op": "rule", "rule": "app_cpu", "app": "docker:api", "reset": True})
    cfg = settings.apply(cfg, {"op": "rule", "rule": "host_memory", "reset": True})
    assert cfg == {}  # nothing left over: the file stays as small as one written by hand


def test_other_settings_in_the_file_are_kept():
    raw = {"remote_changes": True, "sample_interval": 15, "rules": {"host_cpu": {"threshold": 95}}}
    cfg = settings.apply(raw, {"op": "ignore", "app": "systemd:system:backup.service", "value": True})
    assert cfg["sample_interval"] == 15 and cfg["rules"] == {"host_cpu": {"threshold": 95}}
    assert cfg["apps"] == {"systemd:system:backup.service": {"ignore": True}}
    assert settings.apply(cfg, {"op": "ignore", "app": "systemd:system:backup.service", "value": False}) == {
        "remote_changes": True, "sample_interval": 15, "rules": {"host_cpu": {"threshold": 95}}}
    assert raw == {"remote_changes": True, "sample_interval": 15, "rules": {"host_cpu": {"threshold": 95}}}


def test_log_sources():
    cfg = settings.apply({}, {"op": "log_add", "app": "docker:api", "path": " /srv/api/logs/*.log "})
    cfg = settings.apply(cfg, {"op": "log_add", "app": "docker:api", "path": "/srv/api/logs/*.log"})  # once
    assert cfg == {"logs": {"docker:api": {"add": ["/srv/api/logs/*.log"]}}}
    cfg = settings.apply(cfg, {"op": "log_disable", "app": "docker:api", "ref": "docker:api", "value": True})
    assert cfg["logs"]["docker:api"]["disable"] == ["docker:api"]
    cfg = settings.apply(cfg, {"op": "log_disable", "app": "docker:api", "ref": "docker:api", "value": False})
    cfg = settings.apply(cfg, {"op": "log_remove", "app": "docker:api", "path": "/srv/api/logs/*.log"})
    assert cfg == {}
    with pytest.raises(ChangeError, match="nothing to remove"):
        settings.apply({}, {"op": "log_remove", "app": "docker:api", "path": "/srv/x.log"})


@pytest.mark.parametrize("patch, words", [
    ({"op": "log_add", "app": "docker:api", "path": "/etc/shadow"}, "refused"),
    ({"op": "log_add", "app": "docker:api", "path": "/home/u/.ssh/id_rsa.log"}, "refused"),
    ({"op": "log_add", "app": "docker:api", "path": "/srv/api/config.yaml"}, "refused"),  # not a log
    ({"op": "rule", "rule": "host_memory", "values": {"threshold": "high"}}, "number"),
    ({"op": "rule", "rule": "host_memory", "values": {"metric": "cpu_pct"}}, "can't be set"),
    ({"op": "rule", "rule": "host_memory", "values": {"severity": "apocalyptic"}}, "severity"),
    ({"op": "rule", "rule": "host_memory", "values": {"threshold": 70}}, "clear at or below"),  # clears at 75
    ({"op": "rule", "rule": "app_cpu", "app": "docker:api", "values": {"resolve_threshold": 90}}, "for docker:api"),
    ({"op": "rule", "rule": "no_such_rule", "values": {"threshold": 1}}, "no rule"),
    ({"op": "rule", "rule": "host_memory", "values": {}}, "nothing to change"),
    ({"op": "ignore", "app": "docker:api", "value": "yes"}, "true"),
    ({"op": "ignore", "app": "two words", "value": True}, "which app"),
    ({"op": "format_disk"}, "op is"),
    ("not an object", "JSON object"),
])
def test_bad_changes_are_refused(patch, words):
    with pytest.raises(ChangeError, match=words):
        settings.apply({}, patch)


def test_a_broken_file_on_the_server_is_not_made_worse():
    with pytest.raises(ChangeError, match="unexpected shape"):
        settings.apply({"apps": ["oops"]}, {"op": "ignore", "app": "docker:api", "value": True})
    with pytest.raises(ChangeError):
        settings.apply({"rules": "oops"}, {"op": "ignore", "app": "docker:api", "value": True})


def test_describe_for_people():
    assert settings.describe({"op": "rule", "rule": "host_memory", "values": {"threshold": 85, "for_seconds": 300}}) \
        == "host memory (whole server): fires above 85, for 5 min"
    assert settings.describe({"op": "rule", "rule": "app_cpu", "app": "docker:api", "values": {"enabled": False}}) \
        == "app cpu for docker:api: off"
    assert settings.describe({"op": "rule", "rule": "app_cpu", "app": "docker:api", "reset": True}) \
        == "app cpu for docker:api: back to the default"
    assert settings.describe({"op": "log_add", "app": "docker:api", "path": "/srv/a.log"}) \
        == "docker:api: also read /srv/a.log"


def test_clean_state_does_not_trust_the_server():
    assert settings.clean_state("nope")["error"]
    state = settings.clean_state({"config": {"x": 1}, "remote_changes": False, "path": "p" * 2000, "defaults": [],
                                  "error": None})
    assert state["remote_changes"] is False and len(state["path"]) == 500 and state["defaults"] == {}
    huge = settings.clean_state({"config": {"apps": {f"a{i}": {"ignore": True} for i in range(20000)}}})
    assert "too large" in huge["error"] and huge["config"] == {}


# ------------------------------------------------------- through a real agent


@pytest.fixture
def node(tmp_path):
    """A real holmes-node serve, started like sshd would, without SSH in between."""
    config = tmp_path / "node-config.json"
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "PYTHONPATH": REPO,
           "HOLMES_NODE_STATE": str(tmp_path / "node-state"), "HOLMES_NODE_CONFIG": str(config)}
    argv = [sys.executable, "-m", "holmes_node", "serve"]
    return config, (lambda server: Connection(argv, server.name, env=env, timeout=30))


@pytest.fixture
def fleet(tmp_path, node):
    config, connect = node
    store = Store(str(tmp_path / "home"))
    store.add_server("web-01", Address("holmes", "10.0.0.5"), f"holmes-fleet-web-01 ssh-ed25519 {ED}", KEY.fingerprint)
    puller = Puller(store, connect=connect)
    yield store, puller, config
    store.close()


def test_rule_change_end_to_end(fleet):
    store, puller, config = fleet
    with pytest.raises(ChangeError, match="first pull"):
        changes.request_config(store, "web-01", {"op": "ignore", "app": "docker:api", "value": True}, "alice")
    assert puller.pull("web-01").ok
    state = store.server("web-01").config
    assert state["remote_changes"] and state["config"] == {} and state["defaults"]["host_memory"]["threshold"] == 80

    with pytest.raises(ChangeError, match="clear at or below"):  # checked before it is queued
        changes.request_config(store, "web-01", {"op": "rule", "rule": "host_memory", "values": {"threshold": 60}},
                               "alice")
    first = changes.request_config(store, "web-01", {"op": "rule", "rule": "host_memory",
                                                     "values": {"threshold": 90, "resolve_threshold": 85}}, "alice")
    second = changes.request_config(store, "web-01", {"op": "log_add", "app": "docker:api",
                                                      "path": "/srv/api/logs/*.log"}, "bob")
    applier = changes.Applier(store, puller)
    assert applier.run_once() and applier.run_once() and not applier.run_once()
    assert [changes.get(store, i)["status"] for i in (first, second)] == ["done", "done"]
    on_disk = json.loads(config.read_text())
    assert on_disk == {"rules": {"host_memory": {"threshold": 90, "resolve_threshold": 85}},
                       "logs": {"docker:api": {"add": ["/srv/api/logs/*.log"]}}}
    assert oct(os.stat(config).st_mode & 0o777) == "0o600"
    assert store.server("web-01").config["config"] == on_disk  # the UI shows it at once
    listed = changes.listing(store, "web-01")
    assert [c["requested_by"] for c in listed] == ["bob", "alice"]
    assert listed[1]["summary"] == "host memory (whole server): fires above 90, clears below 85"

    # someone edits the file by hand on the server meanwhile: their edit is kept
    config.write_text(json.dumps({**on_disk, "sample_interval": 20}))
    changes.request_config(store, "web-01", {"op": "rule", "rule": "host_memory", "reset": True}, "alice")
    applier.run_once()
    assert json.loads(config.read_text()) == {"logs": {"docker:api": {"add": ["/srv/api/logs/*.log"]}},
                                              "sample_interval": 20}


def test_a_server_can_refuse_changes(fleet):
    store, puller, config = fleet
    puller.pull("web-01")
    change = changes.request_config(store, "web-01", {"op": "ignore", "app": "docker:api", "value": True}, "alice")
    config.write_text(json.dumps({"remote_changes": False}))  # locked after it was queued
    changes.Applier(store, puller).run_once()
    failed = changes.get(store, change)
    assert failed["status"] == "failed" and "does not allow changes" in failed["error"]
    assert json.loads(config.read_text()) == {"remote_changes": False}
    store.update_server("web-01", inventory_at=None)
    puller.pull("web-01")
    with pytest.raises(ChangeError, match="does not allow"):  # now known: refused at once
        changes.request_config(store, "web-01", {"op": "ignore", "app": "docker:api", "value": True}, "alice")
    config.write_text("{broken")
    store.update_server("web-01", inventory_at=None)
    puller.pull("web-01")
    with pytest.raises(ChangeError, match="not valid, fix it there first"):
        changes.request_config(store, "web-01", {"op": "ignore", "app": "docker:api", "value": True}, "alice")


def test_unreachable_server_fails_the_change_and_the_next_one_runs(fleet):
    store, puller, _ = fleet
    puller.pull("web-01")
    first = changes.request_config(store, "web-01", {"op": "ignore", "app": "a:b", "value": True}, "alice")
    second = changes.request_config(store, "web-01", {"op": "ignore", "app": "a:c", "value": True}, "alice")

    def down(server):
        raise FleetError("web-01 can't be reached (timed out)", "unreachable")

    applier = changes.Applier(store, Puller(store, connect=down))
    applier.run_once()
    assert changes.get(store, first)["error"] == "web-01 can't be reached (timed out)"
    changes.Applier(store, puller).run_once()
    assert changes.get(store, second)["status"] == "done"


def test_restart_retries_a_change_cut_off(fleet):
    store, puller, _ = fleet
    puller.pull("web-01")
    change = changes.request_config(store, "web-01", {"op": "ignore", "app": "a:b", "value": True}, "alice")
    store.query("UPDATE changes SET status='applying' WHERE id=?", (change,))
    store._db.commit()
    assert changes.recover(store) == 1 and changes.get(store, change)["status"] == "waiting"


def test_removing_a_server_drops_its_waiting_changes(fleet):
    store, puller, _ = fleet
    puller.pull("web-01")
    change = changes.request_config(store, "web-01", {"op": "ignore", "app": "a:b", "value": True}, "alice")
    store.remove_server("web-01", delete_data=False)
    assert changes.get(store, change)["error"] == "the server was removed"


# ------------------------------------------------------------ adding a server


def test_add_a_server_from_the_ui(tmp_path, node):
    _, connect = node
    store = Store(str(tmp_path / "home"))
    applier = changes.Applier(store, Puller(store, connect=connect), scanner=lambda host, port: [KEY])
    with pytest.raises(Exception, match="not USER@HOST"):
        changes.request_scan(store, "web-01", "-oProxyCommand=x", "alice")
    with pytest.raises(ChangeError, match="server name"):
        changes.request_scan(store, "Web 01", "holmes@10.0.0.5", "alice")
    scan = changes.request_scan(store, "web-01", "holmes@10.0.0.5:2222", "alice")
    applier.run_once()
    found = changes.get(store, scan)
    assert found["status"] == "done" and found["result"]["fingerprint"] == KEY.fingerprint
    assert found["result"]["compare"] == "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
    assert store.servers() == []  # nothing trusted yet

    with pytest.raises(ChangeError, match="SHA256"):
        changes.request_add(store, "web-01", "holmes@10.0.0.5:2222", "MD5:aa", "alice")
    add = changes.request_add(store, "web-01", "holmes@10.0.0.5:2222", KEY.fingerprint, "alice")
    applier.run_once()
    done = changes.get(store, add)
    assert done["status"] == "done" and done["result"]["connected"] and done["result"]["agent_version"]
    server = store.server("web-01")
    assert (server.address.port, server.fingerprint) == (2222, KEY.fingerprint)
    assert open(store.known_hosts).read() == f"holmes-fleet-web-01 ssh-ed25519 {ED}\n"
    assert server.config is not None  # its settings are there for the UI at once
    with pytest.raises(ChangeError, match="already a server"):
        changes.request_scan(store, "web-01", "holmes@10.0.0.6", "alice")
    store.close()


def test_add_refuses_a_key_that_changed_after_it_was_compared(tmp_path):
    store = Store(str(tmp_path / "home"))
    other = HostKey("ecdsa-sha2-nistp256", "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=")
    applier = changes.Applier(store, Puller(store, connect=None), scanner=lambda host, port: [other])
    add = changes.request_add(store, "web-01", "holmes@10.0.0.5", KEY.fingerprint, "alice")
    applier.run_once()
    failed = changes.get(store, add)
    assert failed["status"] == "failed" and "no longer presents" in failed["error"] and store.servers() == []

    def no_answer(host, port):
        raise SshKeyError("10.0.0.5:22 did not answer within 10s")

    scan = changes.request_scan(store, "web-01", "holmes@10.0.0.5", "alice")
    changes.Applier(store, scanner=no_answer).run_once()
    assert changes.get(store, scan)["error"] == "10.0.0.5:22 did not answer within 10s"
    store.close()


def test_add_explains_the_install_when_the_key_is_refused(tmp_path):
    store = Store(str(tmp_path / "home"))

    def refused(server):
        raise FleetError("web-01 refused the control plane's key", "auth")

    applier = changes.Applier(store, Puller(store, connect=refused), scanner=lambda host, port: [KEY])
    add = changes.request_add(store, "web-01", "holmes@10.0.0.5", KEY.fingerprint, "alice")
    applier.run_once()
    result = changes.get(store, add)["result"]
    assert result["connected"] is False and result["error_kind"] == "auth"
    public = open(store.key_path + ".pub").read().strip()
    assert result["install"] == f'sh holmes_node/install.sh --key "{public}"'
    assert store.server("web-01").fingerprint == KEY.fingerprint  # added: the puller keeps trying
    store.close()


# --------------------------------------------------------------- noise


def _signal(store, seq, rule="host_memory", subject=("host", "host", "web-01"), status="firing", ts=None,
            severity="high"):
    raw = {"id": f"20261222T000000-{seq:010d}", "seq": seq, "ts": ts or time.time() - 1000 + seq, "rule": rule,
           "status": status, "severity": severity, "subject": dict(zip(("kind", "id", "name"), subject)),
           "message": f"{rule} {status}"}
    store.add_signals("web-01", [clean_signal(raw)], seq)
    return IncidentEngine(store).process()


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "home"))
    s.add_server("web-01", Address("holmes", "10.0.0.5"), f"holmes-fleet-web-01 ssh-ed25519 {ED}", "f")
    yield s
    s.close()


def test_noise_mutes_the_alerts_of_an_incident(store):
    _signal(store, 1)
    _signal(store, 2, rule="oom_kill", subject=("app", "docker:api", "api"), status="event", severity="critical")
    assert incidents.get(store, 1)["investigation"] == "wanted"
    investigations.request(store, 1, by="bob")
    assert incidents.mark_noise(store, 1, "alice") == "noise"
    inc = incidents.get(store, 1)
    assert (inc["status"], inc["resolved_by"], inc["investigation"]) == ("resolved", "noise", "none")
    assert investigations.latest(store, 1) is None  # bob's request, not started yet, is dropped
    timeline = incidents.timeline(store, 1)[-1]
    assert timeline["kind"] == "noise" and "alice" in timeline["text"] and "oom kill on docker:api" in timeline["text"]
    assert incidents.mark_noise(store, 1, "alice") == "already"

    _signal(store, 3, status="resolved")
    _signal(store, 4)  # would normally reopen #1
    result = _signal(store, 5, rule="oom_kill", subject=("app", "docker:api", "api"), status="event")
    assert not result.opened and not result.reopened
    assert [r["id"] for r in store.query("SELECT id FROM incidents")] == [1]
    assert incidents.get(store, 1)["status"] == "resolved"
    hits = {m["fingerprint"]: m["hits"] for m in incidents.mutes(store, server="web-01")}
    assert hits == {"host_memory:host:host": 1, "oom_kill:app:docker:api": 1}
    assert len(incidents.signals_of(store, 1)) == 5  # recorded with the noise incident

    # something else on the same host is not muted, and does not reopen the noise incident either
    result = _signal(store, 6, rule="host_swap")
    assert result.opened == [2]

    assert incidents.unmute(store, 1, "alice") == "unmuted"
    assert incidents.mutes(store, server="web-01") == [] and incidents.get(store, 1)["resolved_by"] == "user"
    # opens incidents again: here it joins #2, the memory problem still open on this host
    assert _signal(store, 7, rule="oom_kill", subject=("app", "docker:api", "api"), status="event").updated == [2]


def test_unmute_one_alert_and_delete(store):
    _signal(store, 1)
    _signal(store, 2, rule="host_swap")
    incidents.mark_noise(store, 1, "alice")
    assert incidents.unmute_one(store, "web-01", "host_swap:host:host", "bob")
    assert not incidents.unmute_one(store, "web-01", "host_swap:host:host", "bob")
    assert [m["fingerprint"] for m in incidents.mutes(store)] == ["host_memory:host:host"]
    assert "unmuted by bob: host swap" in incidents.timeline(store, 1)[-1]["text"]
    incidents.delete(store, [1])
    assert incidents.mutes(store) == []  # deleting the noise incident unmutes what it muted


def test_unreachable_is_never_noise(store):
    store.update_server("web-01", unreachable_since=time.time() - 600, last_error="timed out",
                        error_kind="unreachable")
    IncidentEngine(store).process()
    assert incidents.mark_noise(store, 1, "alice") == "connectivity"
    assert incidents.mark_noise(store, 99, "alice") == "missing"
