import io
import json
import os
import sys
import time

import pytest

from holmes_fleet import cli, users
from holmes_fleet.client import PROTOCOL, Address, Connection, FleetError, explain, ssh_argv
from holmes_fleet.incidents import IncidentEngine
from holmes_fleet.puller import Puller
from holmes_fleet.sshkeys import HostKey, known_hosts_line, parse_scan, pick
from holmes_fleet.store import Store, StoreError, clean_signal
from holmes_node.rules import Signal, Subject
from holmes_node.spool import Spool

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ED = "AAAAC3NzaC1lZDI1NTE5AAAAIK/J7AyfW/uZ7/ozrZFuXU/YewDEV5MZ7E6tJ84vxM4b"


# ------------------------------------------------------------------ pieces


def test_parse_address():
    a = cli.parse_address("holmes@10.0.0.5")
    assert (a.user, a.host, a.port) == ("holmes", "10.0.0.5", 22) and str(a) == "holmes@10.0.0.5"
    a = cli.parse_address("holmes@[2001:db8::1]:2222")
    assert (a.host, a.port) == ("2001:db8::1", 2222) and str(a) == "holmes@2001:db8::1:2222"
    a = cli.parse_address("jo.smith@corp.example@web-01.corp.example")
    assert (a.user, a.host) == ("jo.smith@corp.example", "web-01.corp.example")
    for bad in ["10.0.0.5", "holmes@", "-oProxyCommand=x@h", "holmes@-oProxyCommand=x", "h@host:99999", "a b@h"]:
        with pytest.raises(StoreError):
            cli.parse_address(bad)


def test_ssh_argv_is_locked_down():
    argv = ssh_argv(Address("holmes", "web", 2222), "/k", "/kh", "holmes-fleet-web")
    text = " ".join(argv)
    for option in ["-F /dev/null", "IdentitiesOnly=yes", "IdentityAgent=none", "StrictHostKeyChecking=yes",
                   "BatchMode=yes", "PasswordAuthentication=no", "ForwardAgent=no", "ClearAllForwardings=yes",
                   "HostKeyAlias=holmes-fleet-web", "GlobalKnownHostsFile=/dev/null", "UserKnownHostsFile=/kh"]:
        assert option in text
    assert argv[-2:] == ["--", "web"] and argv[argv.index("-p") + 1] == "2222"


def test_explain_ssh_errors():
    assert explain("@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\nHost key verification failed.", 255, "w").kind == "host_key"
    assert explain("holmes@w: Permission denied (publickey).", 255, "w").kind == "auth"
    assert explain("ssh: connect to host w port 22: Connection refused", 255, "w").kind == "unreachable"
    assert explain("ssh: Could not resolve hostname w", 255, "w").kind == "unreachable"
    assert explain("sh: 1: /home/holmes/.local/bin/holmes-node: not found", 127, "w").kind == "agent"
    assert "holmes-fleet trust w" in str(explain("Host key verification failed.", 255, "w"))


def test_scan_parsing_and_pick():
    rsa = "AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7"
    keys = parse_scan(f"# web:22 SSH-2.0\nweb ssh-rsa {rsa}\nweb ssh-ed25519 {ED}\nweb ssh-ed25519 !!bad\n")
    assert [k.key_type for k in keys] == ["ssh-ed25519", "ssh-rsa"]
    assert pick(keys).key_type == "ssh-ed25519"
    fp = keys[1].fingerprint
    assert pick(keys, fp) is keys[1] and pick(keys, fp[len("SHA256:"):]) is keys[1]
    assert pick(keys, "SHA256:nope") is None
    assert known_hosts_line("web-01", keys[0]) == f"holmes-fleet-web-01 ssh-ed25519 {ED}"


def test_clean_signal_checks_everything():
    good = {"id": "20261222T101010-abcdef0123", "seq": 3, "ts": 1000.5, "rule": "oom_kill", "status": "event",
            "severity": "critical", "subject": {"kind": "app", "id": "docker:api", "name": "api"}, "message": "m",
            "evidence": "20261222T101010-abcdef0123", "details": {"x": 1}}
    c = clean_signal(good)
    assert c["evidence"] == "pending" and c["fingerprint"] == "oom_kill:app:docker:api" and json.loads(c["data"])["details"] == {"x": 1}
    assert clean_signal({**good, "evidence": "../other"})["evidence"] == "none"
    assert clean_signal({**good, "severity": "apocalyptic"})["severity"] == "medium"
    assert clean_signal({**good, "message": "x" * 10000})["message"] == "x" * 2000
    assert "dropped" in clean_signal({**good, "details": {"big": "y" * 100000}})["data"]
    for bad in [None, [], {**good, "id": "../../etc"}, {**good, "seq": 0}, {**good, "seq": True}, {**good, "ts": "now"},
                {**good, "status": "whatever"}, {**good, "rule": 5}]:
        assert clean_signal(bad) is None, bad


def test_store_servers_and_known_hosts(tmp_path):
    store = Store(str(tmp_path / "home"))
    line = f"holmes-fleet-web-01 ssh-ed25519 {ED}"
    store.add_server("web-01", Address("holmes", "10.0.0.5"), line, "SHA256:x")
    assert open(store.known_hosts).read() == line + "\n"
    assert oct(os.stat(store.db_path).st_mode & 0o777) == "0o600"
    with pytest.raises(StoreError):
        store.add_server("web-01", Address("holmes", "x"), line, "f")
    with pytest.raises(StoreError):
        store.add_server("Web 01", Address("holmes", "x"), line, "f")
    with pytest.raises(StoreError):
        store.update_server("web-01", host="evil")
    store.remove_server("web-01", delete_data=False)
    assert open(store.known_hosts).read() == ""
    with pytest.raises(StoreError):
        store.server("web-01")


def _sig(seq, rule="host_memory", status="firing", ts=1000.0, sid=None, evidence=None):
    sid = sid or f"20261222T000000-{seq:010d}"
    return {"id": sid, "seq": seq, "ts": ts, "rule": rule, "status": status, "severity": "high",
            "subject": {"kind": "host", "id": "host", "name": "host"}, "message": f"m{seq}", "evidence": evidence}


def test_open_alerts_and_find(tmp_path):
    store = Store(str(tmp_path / "home"))
    store.add_server("web-01", Address("h", "a"), f"holmes-fleet-web-01 ssh-ed25519 {ED}", "f")
    store.add_server("db-01", Address("h", "b"), f"holmes-fleet-db-01 ssh-ed25519 {ED}", "f")
    store.add_signals("web-01", [clean_signal(_sig(1)), clean_signal(_sig(2, status="resolved")),
                                 clean_signal(_sig(3, rule="host_cpu"))], 3)
    store.add_signals("db-01", [clean_signal(_sig(1))], 1)
    assert store.add_signals("db-01", [clean_signal(_sig(1))], 1) == 0  # duplicates ignored
    open_ = store.open_alerts()
    assert sorted((r["server"], r["rule"]) for r in open_) == [("db-01", "host_memory"), ("web-01", "host_cpu")]
    assert len(store.find_signal("20261222T000000-0000000003")) == 1
    assert len(store.find_signal("2026")) == 4 and store.find_signal("%%%%") == []  # both servers
    assert store.server("web-01").cursor == 3


# --------------------------------------------------------- puller: real agent


@pytest.fixture
def node(tmp_path):
    """A real holmes-node serve, started like sshd would, without SSH in between."""
    state = tmp_path / "node-state"
    spool = Spool(str(state))
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "PYTHONPATH": REPO,
           "HOLMES_NODE_STATE": str(state), "HOLMES_NODE_CONFIG": str(tmp_path / "node-config.json")}
    argv = [sys.executable, "-m", "holmes_node", "serve"]
    return spool, (lambda server: Connection(argv, server.name, env=env, timeout=30))


def _fleet(tmp_path, connect, clock=time.time):
    store = Store(str(tmp_path / "home"))
    store.add_server("web-01", Address("holmes", "10.0.0.5"), f"holmes-fleet-web-01 ssh-ed25519 {ED}", "SHA256:x")
    return store, Puller(store, connect=connect, clock=clock)


def _record(spool, rule, status="firing", ts=None, evidence_files=None):
    sig = Signal(rule, status, "high", Subject("app", "docker:api", "api"), f"{rule} happened", ts or time.time())
    if evidence_files:
        sig.id = f"{time.strftime('%Y%m%dT%H%M%S')}-{abs(hash((rule, sig.ts))) % 10**10:010d}"
        d = spool.evidence_dir(sig.id, create=True)
        for name, text in evidence_files.items():
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        sig.evidence = sig.id
    return spool.append(sig)


def test_pull_signals_and_evidence_end_to_end(tmp_path, node):
    spool, connect = node
    big = "é" * (700 * 1024)  # 1.4 MB: more than one chunk, multi-byte at the edges
    first = _record(spool, "oom_kill", "event", evidence_files={"signal.json": "{}", "logs_before_00.log": big})
    _record(spool, "host_memory")
    store, puller = _fleet(tmp_path, connect)

    result = puller.pull("web-01")
    assert result.ok, result.error
    assert result.new_signals == 2 and result.evidence_files == 2
    server = store.server("web-01")
    assert server.cursor == 2 and server.agent_version and server.inventory["apps"] is not None
    assert server.last_ok_at and server.last_error is None
    copied = os.path.join(store.evidence_dir("web-01", first.id), "logs_before_00.log")
    assert open(copied, encoding="utf-8").read() == big
    assert oct(os.stat(copied).st_mode & 0o777) == "0o600"
    assert [r["evidence"] for r in store.signals("web-01")] == ["pending", "none"]

    # the "after" logs arrive later and are picked up; nothing is pulled twice
    with open(os.path.join(spool.evidence_dir(first.id), "logs_after_00.log"), "w") as f:
        f.write("after\n")
    again = puller.pull("web-01")
    assert again.ok and again.new_signals == 0 and again.evidence_files == 1


def test_history_from_before_the_server_was_added_opens_nothing(tmp_path, node):
    """Added (or added again under another name): what the agent had before is history, not news."""
    spool, connect = node
    t = time.time() - 3600
    _record(spool, "app_restarted", "event", ts=t)  # dealt with long ago
    sig = Signal("error_burst", "firing", "high", Subject("app", "docker:web", "web"), "errors", t + 1)
    spool.append(sig)
    spool.append(Signal("error_burst", "resolved", "high", Subject("app", "docker:web", "web"), "back to 0", t + 60))
    spool.append(Signal("host_memory", "firing", "high", Subject("host", "host", "web-01"), "memory 92%", t + 120))
    store, puller = _fleet(tmp_path, connect)
    result = puller.pull("web-01")
    assert result.ok and any("kept as history" in n for n in result.notes)
    assert store.server("web-01").backlog_seq == 4
    IncidentEngine(store).process()
    # only the alert that is still firing is a problem now
    # (this test agent runs no watcher: the control plane's own "nothing is watched" incident is not counted)
    agent = "SELECT * FROM incidents WHERE id IN (SELECT incident_id FROM signals WHERE seq > 0)"
    incs = store.query(agent)
    assert [r["status"] for r in incs] == ["open"]
    placed = {r["rule"] + ":" + r["status"]: r["incident_id"] for r in store.query("SELECT * FROM signals WHERE seq > 0")}
    assert placed == {"app_restarted:event": 0, "error_burst:firing": 0, "error_burst:resolved": 0,
                      "host_memory:firing": incs[0]["id"]}

    # what happens after it was added counts as usual, and a later pull doesn't move the line
    _record(spool, "app_restarted", "event")
    assert puller.pull("web-01").ok and store.server("web-01").backlog_seq == 4
    IncidentEngine(store).process()
    assert len(store.query(agent)) == 2


def test_evidence_completes_after_settling(tmp_path, node):
    spool, connect = node
    _record(spool, "oom_kill", "event", ts=time.time() - 600, evidence_files={"signal.json": "{}"})
    store, puller = _fleet(tmp_path, connect)
    assert puller.pull("web-01").ok
    assert store.signals("web-01")[0]["evidence"] == "complete"


def test_agent_reset_starts_over(tmp_path, node):
    spool, connect = node
    _record(spool, "host_memory")
    store, puller = _fleet(tmp_path, connect)
    store.update_server("web-01", cursor=50)  # as if the agent had been reinstalled with an empty spool
    result = puller.pull("web-01")
    assert result.ok and any("starting over" in n for n in result.notes)
    assert store.server("web-01").cursor == 1 and result.new_signals == 1


def test_signals_deleted_before_pull_are_counted(tmp_path, node):
    spool, connect = node
    for _ in range(4):
        _record(spool, "host_memory")
    lines = open(spool.signals_path).readlines()
    with open(spool.signals_path, "w") as f:
        f.writelines(lines[2:])  # seq 1 and 2 pruned on the server
    store, puller = _fleet(tmp_path, connect)
    store.update_server("web-01", cursor=1)  # seq 1 was pulled earlier; seq 2 never was
    result = puller.pull("web-01")
    assert result.ok and result.new_signals == 2
    assert store.server("web-01").missed_signals == 1
    assert any("deleted on the server" in n for n in result.notes)


# ------------------------------------------------- puller: failing / hostile


def _script_agent(script):
    return lambda server: Connection([sys.executable, "-c", script], server.name, timeout=3)


HOSTILE = r'''
import json, sys
for line in sys.stdin:
    req = json.loads(line)
    m = req["method"]
    if m == "hello":
        r = {"agent": "holmes-node", "protocol": 1, "version": "9", "hostname": "x" * 1000, "last_seq": 5,
             "watcher": {"state": "running"}}
    elif m == "inventory":
        r = {"apps": []}
    elif m == "signals.since":
        ok = {"id": "20261222T000000-aaaaaaaaaa", "seq": 4, "ts": 1000, "rule": "oom_kill", "status": "event",
              "severity": "critical", "subject": {"kind": "app", "id": "a", "name": "a"}, "message": "m",
              "evidence": "20261222T000000-aaaaaaaaaa"}
        r = {"signals": [ok, {"id": "../../evil", "seq": 5, "ts": 1, "rule": "x", "status": "event"}, "junk"],
             "more": False, "last_seq": 5}
    elif m == "evidence.list":
        r = {"files": [{"name": "../../../escape.txt", "bytes": 3}, {"name": ".hidden", "bytes": 3},
                       {"name": "huge.log", "bytes": 10**9}, {"name": "ok.log", "bytes": 2}]}
    elif m == "evidence.get":
        r = {"data": "hi", "eof": True, "next_offset": 2, "size": 2}
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": r}), flush=True)
'''


def test_hostile_agent_cannot_escape_or_corrupt(tmp_path):
    store, puller = _fleet(tmp_path, _script_agent(HOSTILE))
    result = puller.pull("web-01")
    assert result.ok, result.error
    assert result.new_signals == 1 and store.server("web-01").cursor == 5
    assert len(store.server("web-01").hostname) == 255
    directory = store.evidence_dir("web-01", "20261222T000000-aaaaaaaaaa")
    assert sorted(os.listdir(directory)) == ["ok.log"]
    assert not any("escape" in name for _, _, files in os.walk(tmp_path) for name in files)
    assert any("refused" in n for n in result.notes) and any("too large" in n for n in result.notes)
    assert any("malformed" in n for n in result.notes)


def test_unreachable_and_refused_are_recorded(tmp_path):
    store, puller = _fleet(tmp_path, lambda s: Connection(
        ["sh", "-c", "echo 'holmes@web: Permission denied (publickey).' >&2; exit 255"], s.name, timeout=3))
    result = puller.pull("web-01")
    assert not result.ok and result.error_kind == "auth"
    server = store.server("web-01")
    assert server.error_kind == "auth" and server.unreachable_since
    first_since = server.unreachable_since
    puller.pull("web-01")
    assert store.server("web-01").unreachable_since == first_since  # "since" keeps the first failure


def test_silent_server_times_out(tmp_path):
    store, puller = _fleet(tmp_path, lambda s: Connection(["sleep", "10"], s.name, timeout=0.5))
    started = time.monotonic()
    result = puller.pull("web-01")
    assert not result.ok and result.error_kind == "unreachable" and time.monotonic() - started < 8


def test_wrong_protocol_is_refused(tmp_path):
    script = HOSTILE.replace('"protocol": 1', '"protocol": 7')
    store, puller = _fleet(tmp_path, _script_agent(script))
    result = puller.pull("web-01")
    assert not result.ok and "protocol 7" in result.error


def test_pull_all_isolates_failures(tmp_path, node):
    spool, connect = node
    _record(spool, "host_memory")
    store, _ = _fleet(tmp_path, connect)
    store.add_server("db-01", Address("holmes", "db"), f"holmes-fleet-db-01 ssh-ed25519 {ED}", "f")

    def connect_by_name(server):
        if server.name == "db-01":
            return Connection(["sh", "-c", "echo 'ssh: connect to host db port 22: Connection refused' >&2; exit 255"],
                              server.name, timeout=3)
        return connect(server)

    results = {r.server: r for r in Puller(store, connect=connect_by_name).pull_all()}
    assert results["web-01"].ok and results["db-01"].error_kind == "unreachable"


# -------------------------------------------------------------------- cli


def test_overview_and_show(tmp_path, node, monkeypatch):
    spool, connect = node
    sig = _record(spool, "oom_kill", "event", evidence_files={"signal.json": "{}"})
    _record(spool, "host_memory")
    store, puller = _fleet(tmp_path, connect)
    puller.pull("web-01")
    IncidentEngine(store).process()
    out = io.StringIO()
    cli.overview(store, out)
    text = out.getvalue()
    assert "web-01" in text and "holmes@10.0.0.5" in text and "ok" in text
    assert "OPEN INCIDENTS (2)" in text and "NOT RUNNING" in text
    assert "nothing is being watched" in text  # this test agent's watcher never started
    out = io.StringIO()
    assert cli.cmd_show(store, type("A", (), {"id": sig.id})(), out) == 0
    assert "signal.json" in out.getvalue() and "oom kill" in out.getvalue()
    out = io.StringIO()
    cli.cmd_signals(store, type("A", (), {"name": "web-01", "limit": 10, "json": False})(), out)
    assert sig.id in out.getvalue()


def test_overview_shows_problems(tmp_path):
    store, puller = _fleet(tmp_path, lambda s: Connection(
        ["sh", "-c", "echo 'Host key verification failed.' >&2; exit 255"], s.name, timeout=3))
    puller.pull("web-01")
    out = io.StringIO()
    cli.overview(store, out)
    assert "HOST KEY CHANGED for" in out.getvalue() and "holmes-fleet trust web-01" in out.getvalue()


def test_add_refuses_unexpected_fingerprint(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "scan", lambda host, port: [HostKey("ssh-ed25519", ED)])
    home = str(tmp_path / "home")
    rc = cli.main(["--home", home, "add", "web-01", "holmes@10.0.0.5", "--fingerprint", "SHA256:somethingelse"])
    assert rc == 1 and "does NOT present" in capsys.readouterr().err
    assert Store(home).servers() == []


def test_add_without_terminal_needs_fingerprint(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "scan", lambda host, port: [HostKey("ssh-ed25519", ED)])
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    rc = cli.main(["--home", str(tmp_path / "home"), "add", "web-01", "holmes@10.0.0.5"])
    assert rc == 1 and "--fingerprint" in capsys.readouterr().err


def test_add_with_fingerprint_pins_and_explains_install(tmp_path, monkeypatch, capsys):
    key = HostKey("ssh-ed25519", ED)
    monkeypatch.setattr(cli, "scan", lambda host, port: [key])
    monkeypatch.setattr(Puller, "ssh_connection", lambda self, s: Connection(
        ["sh", "-c", "echo 'Permission denied (publickey).' >&2; exit 255"], s.name, timeout=3))
    home = str(tmp_path / "home")
    assert cli.main(["--home", home, "add", "web-01", "holmes@10.0.0.5", "--fingerprint", key.fingerprint]) == 0
    out = capsys.readouterr().out
    assert "host key pinned" in out and "sh holmes_node/install.sh --key \"ssh-ed25519 " in out
    assert open(os.path.join(home, "ssh", "known_hosts")).read() == f"holmes-fleet-web-01 ssh-ed25519 {ED}\n"


def test_remove_needs_confirmation(tmp_path, monkeypatch, capsys):
    store, _ = _fleet(tmp_path, None)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert cli.main(["--home", store.home, "remove", "web-01"]) == 1
    assert cli.main(["--home", store.home, "remove", "web-01", "--yes", "--delete-data"]) == 0
    assert Store(store.home).servers() == []


def test_user_approver(tmp_path, capsys):
    store = Store(str(tmp_path / "home"))
    users.add(store, "alice", "a long enough password")
    args = lambda action, off=False: type("A", (), {"action": action, "name": "alice", "off": off})()  # noqa: E731
    assert not users.is_approver(store, "alice")
    assert cli.cmd_user(store, args("approver")) == 0
    assert users.is_approver(store, "alice") and users.approvers(store) == ["alice"]
    cli.cmd_user(store, args("list"))
    assert "APPROVES AI FIXES" in capsys.readouterr().out
    assert cli.cmd_user(store, args("approver", off=True)) == 0
    assert not users.is_approver(store, "alice")
    with pytest.raises(StoreError):
        cli.cmd_user(store, type("A", (), {"action": "approver", "name": "bob", "off": False})())


class _SpoolAgent:
    """An agent whose spool can be wiped, as a reinstall does."""

    def __init__(self):
        self.signals = []

    def add(self, seq, rule, status, ts):
        self.signals.append({"id": f"20261222T000000-{seq:010d}x{int(ts)}", "seq": seq, "ts": ts, "rule": rule,
                             "status": status, "severity": "high",
                             "subject": {"kind": "app", "id": "docker:api", "name": "api"}, "message": rule})

    def __call__(self, server):
        agent = self

        class Conn:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def call(self, method, params=None):
                last = max([s["seq"] for s in agent.signals] or [0])
                if method == "hello":
                    return {"agent": "holmes-node", "protocol": PROTOCOL, "version": "x", "hostname": "h",
                            "last_seq": last, "watcher": {"state": "running", "last_check": 0}}
                if method == "inventory":
                    return {"apps": []}
                if method == "config.get":
                    return {}
                if method == "signals.since":
                    return {"signals": [s for s in agent.signals if s["seq"] > params["seq"]], "more": False,
                            "last_seq": last}
                raise AssertionError(method)

        return Conn()


def test_a_reinstalled_agents_new_problems_are_news_not_history(tmp_path):
    store = Store(str(tmp_path / "home"))
    store.add_server("web-01", Address("holmes", "10.0.0.5"), f"holmes-fleet-web-01 ssh-ed25519 {ED}", "f")
    agent, now = _SpoolAgent(), time.time()
    for i in range(1, 51):
        agent.add(i, "app_restarted", "event", now - 7200 + i)
    puller = Puller(store, connect=agent)
    assert puller.pull("web-01").ok and store.server("web-01").backlog_seq == 50
    IncidentEngine(store).process()
    agent.signals = []  # reinstalled: the counter starts at 1 again
    agent.add(1, "oom_kill", "event", now)
    result = puller.pull("web-01")
    assert result.ok and any("starting over" in n for n in result.notes)
    IncidentEngine(store).process()
    assert store.query("SELECT incident_id FROM signals WHERE rule='oom_kill'")[0]["incident_id"] > 0
