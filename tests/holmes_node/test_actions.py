import json
import os
import shutil
import tempfile
import threading

import pytest

from holmes_node import actions
from holmes_node.actions import ActionError, Allowed, Restarter, load_allowed
from holmes_node.docker_gateway import Gateway, Refused, allowed_containers, restart_target
from holmes_node.models import App, Inventory, LogSource
from holmes_node.serve import REFUSED, RpcError, Session
from tests.holmes_node.test_docker_gateway import CID, _request, _Server, _upstream_handler


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def short_dir():
    d = tempfile.mkdtemp(prefix="hact")
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def docker(short_dir):
    """(gateway socket, what the upstream Docker saw, the gateway's allow list to change)"""
    seen, allow = [], {"containers": ["lawflow-redis-1"]}
    up_path, gw_path = short_dir + "/docker.sock", short_dir + "/gw.sock"
    upstream = _Server(up_path, _upstream_handler(seen))
    gw = Gateway(gw_path, up_path, allowed=lambda: allow["containers"])
    for s in (upstream, gw):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield gw_path, seen, allow
    for s in (gw, upstream):
        s.shutdown()
        s.server_close()


def _container(sock, name="lawflow-redis-1"):
    return App(id=f"docker:{name}", name=name, kind="container", runtime="docker", container_id=CID,
               log_sources=[LogSource("container", f"docker:{sock}:{CID}", "container_runtime", True)])


def _unit(unit="nginx.service", runtime="systemd", owner=None):
    return App(id=f"systemd:system:{unit}", name=unit, kind="service", runtime=runtime, unit=unit, owner=owner)


def _write(tmp_path, data):
    path = tmp_path / "actions.json"
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    return str(path)


# ------------------------------------------------------------ allow file


def test_nothing_is_allowed_without_the_file(tmp_path):
    allowed = load_allowed(str(tmp_path / "missing.json"))
    assert (allowed.containers, allowed.units, allowed.problem) == ([], [], None)
    assert not allowed.container("api")


def test_the_allow_file(tmp_path):
    path = _write(tmp_path, {"restart": {"containers": ["api", "bad name;rm"], "units": ["nginx.service", "x.timer"]}})
    allowed = load_allowed(path, require_root=False)
    assert (allowed.containers, allowed.units) == (["api"], ["nginx.service"])
    assert load_allowed(_write(tmp_path, {"restart": {"containers": "all"}}), require_root=False).container("any")
    assert "nothing allowed" in load_allowed(_write(tmp_path, "[1, 2"), require_root=False).problem
    assert load_allowed(_write(tmp_path, {"restart": {"containers": "all"}}), require_root=False).to_dict() == {
        "restart_containers": "all", "restart_units": [], "problem": None, "file": actions.ALLOW_FILE}


def test_a_file_the_agent_could_write_allows_nothing(tmp_path):
    path = _write(tmp_path, {"restart": {"containers": "all"}})  # owned by the test's user, not root
    allowed = load_allowed(path)
    assert allowed.problem and "must belong to root" in allowed.problem and not allowed.container("x")
    assert allowed_containers(path) == []  # the gateway reads it the same way
    assert allowed_containers(path, require_root=False) == "all"


# --------------------------------------------------------------- restarts


def test_only_what_is_allowed_and_once_per_cooldown(tmp_path, docker):
    gw, seen, _ = docker
    clock = Clock()
    restarter = Restarter(str(tmp_path), allowed=lambda: Allowed(["lawflow-redis-1"], ["nginx.service"]), clock=clock,
                          sleep=lambda s: None)
    with pytest.raises(ActionError, match="container api is not allowed"):
        restarter.restart(_container(gw, "api"))
    with pytest.raises(ActionError, match="php.service is not allowed"):
        restarter.check(_unit("php.service"))
    with pytest.raises(ActionError, match="neither a container nor a systemd service"):
        restarter.check(App(id="x", name="x", kind="process", runtime="none"))
    with pytest.raises(ActionError, match="service of the user bob"):
        restarter.restart(_unit("nginx.service", "systemd-user", owner="bob"))

    done = restarter.restart(_container(gw))
    assert done == {"action": "restart", "app": "docker:lawflow-redis-1", "ok": True, "state": "running",
                    "detail": "lawflow-redis-1 is running again"}
    assert ("POST", f"/containers/{CID}/restart?t=10") in seen
    clock.t += 60
    with pytest.raises(ActionError, match="restarted 60 s ago; one restart per 5 min"):
        restarter.restart(_container(gw))
    clock.t += actions.COOLDOWN
    restarter.check(_container(gw))  # allowed again


def test_the_gateway_checks_for_itself(tmp_path, docker):
    gw, seen, allow = docker
    agent = Restarter(str(tmp_path), allowed=lambda: Allowed("all"), sleep=lambda s: None)
    allow["containers"] = []  # root's file lists nothing: whatever the agent thinks, the gateway says no
    with pytest.raises(ActionError, match="restarting lawflow-redis-1 is not allowed"):
        agent.restart(_container(gw))
    assert not any(m == "POST" for m, _ in seen)

    allow["containers"] = "all"
    assert _request(gw, "POST", f"/containers/{CID}/restart?t=10")[0] == 204
    status, body = _request(gw, "POST", f"/containers/{CID}/restart?t=10")
    assert status == 429 and b"once per 5 min" in body  # a second one, even straight to the gateway
    assert [p for m, p in seen if m == "POST"] == [f"/containers/{CID}/restart?t=10"]


@pytest.mark.parametrize("target", [f"/containers/{CID}/restart?t=10&signal=KILL", f"/containers/{CID}/restart?t=999",
                                    f"/containers/{CID}/kill", f"/containers/{CID}/stop", "/containers/create",
                                    f"/containers/{CID}/restart/../stop"])
def test_restart_requests_are_checked(target):
    with pytest.raises(Refused):
        restart_target(target)


def test_restart_target():
    assert restart_target(f"/v1.43/containers/{CID}/restart?t=5") == (CID, f"/containers/{CID}/restart?t=5")
    assert restart_target(f"/containers/{CID}/restart") == (CID, f"/containers/{CID}/restart?t=10")


def test_a_service_is_restarted_with_systemctl(tmp_path):
    log = tmp_path / "calls"
    fake = tmp_path / "systemctl"
    fake.write_text(f'#!/bin/sh\necho "$@" >> {log}\ncase "$*" in *show*) echo active ;; esac\n')
    fake.chmod(0o755)
    restarter = Restarter(str(tmp_path), allowed=lambda: Allowed([], ["nginx.service"]), systemctl=str(fake),
                          sleep=lambda s: None)
    assert restarter.restart(_unit())["ok"] is True
    assert log.read_text().splitlines() == ["--no-ask-password restart nginx.service",
                                            "show -p ActiveState --value nginx.service"]


def test_a_user_service_reaches_the_user_manager(tmp_path, monkeypatch):
    # systemctl --user fails with "Failed to connect to bus" unless XDG_RUNTIME_DIR is passed on
    runtime = tmp_path / "run"
    runtime.mkdir()
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    fake = tmp_path / "systemctl"
    fake.write_text('#!/bin/sh\n[ -n "$XDG_RUNTIME_DIR" ] || { echo "Failed to connect to bus"; exit 1; }\n'
                    'case "$*" in *show*) echo active ;; esac\n')
    fake.chmod(0o755)
    restarter = Restarter(str(tmp_path), allowed=lambda: Allowed([], ["worker.service"]), systemctl=str(fake),
                          sleep=lambda s: None)
    app = _unit("worker.service", runtime="systemd-user", owner=actions._me())
    assert restarter.restart(app)["ok"] is True
    other = _unit("worker.service", runtime="systemd-user", owner="someone-else")
    with pytest.raises(ActionError, match="only the agent's own user services"):
        Restarter(str(tmp_path / "x"), allowed=lambda: Allowed([], ["worker.service"]), systemctl=str(fake)).restart(other)


def test_a_refused_systemctl_says_how_to_allow_it(tmp_path):
    fake = tmp_path / "systemctl"
    fake.write_text("#!/bin/sh\necho 'Failed to restart nginx.service: Access denied'\nexit 1\n")
    fake.chmod(0o755)
    restarter = Restarter(str(tmp_path), allowed=lambda: Allowed([], ["nginx.service"]), systemctl=str(fake))
    with pytest.raises(ActionError, match="polkit does not allow it"):
        restarter.restart(_unit())


# ------------------------------------------------------------ over the RPC


class FakeDiscovery:
    def __init__(self, apps):
        self.apps = apps

    def inventory(self):
        return Inventory(host={}, capabilities=[], apps=self.apps, collected_at="", agent_version="")


def test_action_run_method(tmp_path, docker):
    gw, _, _ = docker
    restarter = Restarter(str(tmp_path), allowed=lambda: Allowed(["lawflow-redis-1"]), sleep=lambda s: None)
    session = Session(str(tmp_path / "state"), config_path=str(tmp_path / "node.json"),
                      discovery=FakeDiscovery([_container(gw), _container(gw, "api")]), restarter=restarter)
    assert session.config_get({})["actions"]["restart_containers"] == ["lawflow-redis-1"]
    with pytest.raises(RpcError, match="the only action is"):
        session.action_run({"action": "stop", "app": "docker:api"})
    with pytest.raises(RpcError, match="the only action is"):
        session.action_run({"action": "restart", "app": "docker:api", "signal": "KILL"})
    with pytest.raises(RpcError) as refused:
        session.action_run({"action": "restart", "app": "docker:api"})
    assert refused.value.code == REFUSED
    assert session.action_run({"action": "restart", "app": "docker:lawflow-redis-1"})["ok"] is True
    assert "action.run" in session.hello({})["methods"]
    assert os.path.exists(os.path.join(str(tmp_path), actions.STATE_FILE))
