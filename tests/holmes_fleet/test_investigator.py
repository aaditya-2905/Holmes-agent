import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from holmes_fleet import chat, cli, conversations, incidents, investigations
from holmes_fleet.client import Address, Connection
from holmes_fleet.incidents import IncidentEngine
from holmes_fleet.investigations import SETTLE_MAX, SETTLE_MIN, Limits
from holmes_fleet.investigator import (
    ASK_PROMPT,
    CHAT_PROMPT,
    NODE_TOOLS,
    FleetTools,
    Investigator,
    Sessions,
    ToolFailure,
    fleet_toolset,
    incident_context,
    limit_lines,
    load_llm,
    render_json,
)
from holmes_fleet.store import Store, clean_signal
from holmes_node.tools import TOOLS

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ED = "AAAAC3NzaC1lZDI1NTE5AAAAIK/J7AyfW/uZ7/ozrZFuXU/YewDEV5MZ7E6tJ84vxM4b"
T0 = time.time() - 3600

REPORT = """## Summary
api was killed by the OOM killer because its 64 MB limit is too small for the nightly import.

## Root cause
**Confidence: high**
The import loads the whole file into memory.

## Impact
api was down for 20 s.

## Timeline
- 10:00:01 import started

## Evidence
- kernel.log: "Killed process 4242 (api)"

## Recommended actions
1. Raise the limit.

## Open questions
None
"""


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def fleet(tmp_path):
    store = Store(str(tmp_path / "home"))
    for name in ("web-01", "db-01"):
        store.add_server(name, Address("holmes", name), f"holmes-fleet-{name} ssh-ed25519 {ED}", "f")
    clock = Clock()
    engine = IncidentEngine(store, clock)
    seq = {"n": 0}

    def signal(rule, status="firing", subject=("app", "docker:api", "api"), severity="high", server="web-01",
               evidence=None, after=0.0):
        clock.t += after
        seq["n"] += 1
        sid = f"20261222T000000-{seq['n']:010d}"
        raw = {"id": sid, "seq": seq["n"], "ts": clock.t, "rule": rule, "status": status, "severity": severity,
               "subject": dict(zip(("kind", "id", "name"), subject)), "message": f"{rule} {status}",
               "evidence": sid if evidence is not None else None, "value": 97.5, "threshold": 90}
        store.add_signals(server, [clean_signal(raw)], seq["n"], received_at=clock.t)
        if evidence:
            directory = store.evidence_dir(server, sid)
            os.makedirs(directory)
            for name, text in evidence.items():
                with open(os.path.join(directory, name), "w") as f:
                    f.write(text)
        engine.process()
        return sid

    return store, clock, signal


def _incident(store):
    return incidents.listing(store, include_resolved=True)[0]


# ------------------------------------------------------------------ queue


def test_limits_from_env():
    limits, notes = Limits.from_env({"FLEET_AI_AUTO_PER_HOUR": "2", "FLEET_AI_DAILY_BUDGET_USD": "1.5",
                                     "FLEET_AI_MAX_STEPS": "abc", "FLEET_AI_TIMEOUT_MINUTES": "9999"})
    assert limits.auto_per_hour == 2 and limits.daily_budget_usd == 1.5
    assert limits.max_steps == 30 and limits.timeout_minutes == 10
    assert len(notes) == 2 and "FLEET_AI_MAX_STEPS" in notes[0]


def test_automatic_investigation_waits_for_evidence(fleet):
    store, clock, signal = fleet
    sid = signal("container_died", evidence={"kernel.log": "x"})
    inc = _incident(store)
    assert inc["investigation"] == "wanted"
    assert investigations.next_job(store, Limits(), clock()) is None  # too new
    clock.t += SETTLE_MIN + 1
    assert investigations.next_job(store, Limits(), clock()) is None  # evidence still pending
    store.set_evidence("web-01", sid, "complete")
    job = investigations.next_job(store, Limits(), clock())
    assert job is not None and job.trigger == "auto" and job.incident_id == inc["id"]
    assert _incident(store)["status"] == "investigating" and _incident(store)["investigation"] == "running"
    assert investigations.next_job(store, Limits(), clock()) is None  # one automatic run per incident


def test_pending_evidence_does_not_block_forever(fleet):
    store, clock, signal = fleet
    signal("container_died", evidence={"kernel.log": "x"})
    clock.t += SETTLE_MAX
    assert investigations.next_job(store, Limits(), clock()) is not None


def test_low_severity_resolved_and_unreachable_are_not_automatic(fleet):
    store, clock, signal = fleet
    signal("app_restarted", severity="medium")
    signal("host_memory", subject=("host", "host", "host"), server="db-01")
    resolved = [i for i in incidents.listing(store) if i["server"] == "db-01"][0]
    incidents.resolve(store, resolved["id"])
    signal("server_unreachable", subject=("server", "web-01", "web-01"), severity="critical", server="web-01",
           after=10)
    clock.t += SETTLE_MAX
    assert investigations.next_job(store, Limits(), clock()) is None
    states = {i["title"]: i["investigation"] for i in incidents.listing(store, include_resolved=True)}
    assert states == {"web-01: api restarted": "none", "db-01: memory use is high": "wanted",
                      "web-01: server can't be reached": "none"}


def test_engineer_requests_go_first_and_ignore_limits(fleet):
    store, clock, signal = fleet
    signal("container_died")
    signal("host_memory", subject=("host", "host", "host"), server="db-01", severity="medium")
    medium = [i for i in incidents.listing(store) if i["severity"] == "medium"][0]
    assert investigations.request(store, medium["id"], clock()) == "queued"
    assert investigations.request(store, medium["id"], clock()) == "already queued"
    clock.t += SETTLE_MAX
    paused = Limits(auto_per_hour=0)
    assert investigations.auto_paused(store, paused, clock())
    job = investigations.next_job(store, paused, clock())
    assert job.incident_id == medium["id"] and job.trigger == "engineer"
    assert investigations.request(store, medium["id"], clock()) == "running"
    assert investigations.next_job(store, paused, clock()) is None  # the automatic one waits
    assert investigations.request(store, 999) == "missing"


def test_hourly_limit_and_daily_budget(fleet):
    store, clock, signal = fleet
    for i, server in enumerate(("web-01", "db-01")):
        signal("host_memory", subject=("host", "host", "host"), server=server, after=1)
    clock.t += SETTLE_MAX
    limits = Limits(auto_per_hour=1, daily_budget_usd=1.0)
    first = investigations.next_job(store, limits, clock())
    investigations.finish(store, first, REPORT, "m", cost=0.40, now=clock())
    assert investigations.next_job(store, limits, clock()) is None
    assert "limit is 1" in investigations.auto_paused(store, limits, clock())
    clock.t += 3601
    assert investigations.auto_paused(store, limits, clock()) is None
    with store.tx() as db:  # spent more than the budget in the last 24 h
        db.execute("UPDATE spend SET cost=2.0")
    assert "budget is $1.00" in investigations.auto_paused(store, limits, clock())
    assert investigations.next_job(store, Limits(auto_per_hour=1, daily_budget_usd=0), clock()) is not None


def test_finish_fail_and_recover(fleet):
    store, clock, signal = fleet
    signal("container_died")
    clock.t += SETTLE_MAX
    job = investigations.next_job(store, Limits(), clock())
    investigations.finish(store, job, REPORT, "anthropic/x", cost=0.12, tokens=900, llm_calls=3,
                          tool_calls=[{"tool": "fleet_apps"}], now=clock())
    inc = _incident(store)
    assert inc["status"] == "investigated" and inc["investigation"] == "done"
    report = investigations.latest_report(store, inc["id"])
    assert report["summary"].startswith("api was killed by the OOM killer") and report["confidence"] == "high"
    assert any("AI report ready: api was killed" in e["text"] for e in incidents.timeline(store, inc["id"]))

    # an acknowledged incident stays acknowledged; a failure puts "investigating" back to "open"
    investigations.request(store, inc["id"], clock())
    incidents.acknowledge(store, inc["id"])
    job = investigations.next_job(store, Limits(), clock())
    assert _incident(store)["status"] == "acknowledged"
    investigations.fail(store, job, "RateLimitError: slow down", "m", now=clock())
    assert _incident(store)["status"] == "acknowledged" and _incident(store)["investigation"] == "failed"
    assert investigations.latest_report(store, inc["id"])["id"] == report["id"]  # the good report is kept

    signal("container_died", subject=("app", "docker:worker", "worker"), server="db-01")
    clock.t += SETTLE_MAX
    job = investigations.next_job(store, Limits(), clock())
    assert investigations.recover(store, clock()) == 1
    other = incidents.get(store, job.incident_id)
    assert other["status"] == "open" and other["investigation"] == "failed"
    assert "interrupted" in investigations.latest(store, other["id"])["error"]


def test_delete_removes_investigations(fleet):
    store, clock, signal = fleet
    signal("container_died")
    inc = _incident(store)
    investigations.request(store, inc["id"])
    incidents.delete(store, [inc["id"]])
    assert store.query("SELECT COUNT(*) AS n FROM investigations")[0]["n"] == 0


def test_incident_deleted_while_investigating(fleet):
    store, clock, signal = fleet
    signal("container_died")
    clock.t += SETTLE_MAX
    job = investigations.next_job(store, Limits(), clock())
    incidents.delete(store, [job.incident_id])
    investigations.finish(store, job, REPORT, "m", now=clock())
    investigations.fail(store, job, "x", now=clock())
    assert store.query("SELECT COUNT(*) AS n FROM incident_events")[0]["n"] == 0
    assert store.query("SELECT COUNT(*) AS n FROM investigations")[0]["n"] == 0


def test_schema_2_unreachable_incidents_are_no_longer_wanted(fleet):
    store, clock, signal = fleet
    signal("server_unreachable", subject=("server", "web-01", "web-01"))
    with store.tx() as db:  # as phase 2b left it
        db.execute("UPDATE incidents SET investigation='wanted'")
        db.execute("UPDATE meta SET value='2' WHERE key='schema_version'")
    upgraded = Store(store.home)
    assert _incident(upgraded)["investigation"] == "none"
    upgraded.close()


def test_parse_report():
    assert investigations.parse_report(REPORT) == (
        "api was killed by the OOM killer because its 64 MB limit is too small for the nightly import.", "high")
    assert investigations.parse_report("# Summary\n\nDisk full.\n\nmore\n## Root cause\nConfidence: LOW") == (
        "Disk full.", "low")
    assert investigations.parse_report("No headings at all.\n\nSecond") == ("No headings at all.", None)
    assert investigations.parse_report("") == (None, None)


# ---------------------------------------------------------- output shaping


def test_limit_lines():
    text = "\n".join(f"line {i} {'ERROR' if i % 10 == 0 else 'ok'}" for i in range(1000))
    assert limit_lines(text, 5).splitlines()[1:] == [f"line {i} ok" for i in range(995, 1000)]
    assert "showing the last 5 of 1000" in limit_lines(text, 5)
    assert limit_lines(text, 2, from_start=True).splitlines()[1:] == ["line 0 ERROR", "line 1 ok"]
    grepped = limit_lines(text, 3, grep="error")
    assert "100 of 1000 lines match" in grepped and grepped.splitlines()[-1] == "line 990 ERROR"
    assert limit_lines(text, 3, grep="[unclosed").endswith("(no matching lines)")  # bad regex: literal
    assert len(limit_lines("x" * 100_000, 10)) < 41_000


def test_render_json_metrics_as_table():
    samples = [{"ts": 1797931250.4, "cpu_pct": None, "mem_used_pct": 52.8,
                "disks": [{"mount": "/", "used_pct": 72.8}]},
               {"ts": 1797931252.0, "cpu_pct": 16.6, "mem_used_pct": 52.9, "disks": []}]
    table = render_json(json.dumps(samples)).splitlines()
    assert table[0] == "time (server clock)\tcpu_pct\tmem_used_pct\tdisks used %"
    assert table[1].endswith("\t-\t52.8\t/=72.8") and len(table) == 3
    assert render_json('{"a": {"b": 1}}') == '{\n "a": {\n  "b": 1\n }\n}'
    assert render_json("not json") == "not json"


def test_node_tool_list_matches_the_agent():
    assert set(NODE_TOOLS) == set(TOOLS)


# ----------------------------------------------------- tools, real agent


@pytest.fixture
def node_fleet(tmp_path, fleet):
    """The fleet above, with web-01 answered by a real holmes-node serve (no SSH in between)."""
    store, clock, signal = fleet
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "PYTHONPATH": REPO,
           "HOLMES_NODE_STATE": str(tmp_path / "node-state"), "HOLMES_NODE_CONFIG": str(tmp_path / "node.json")}
    argv = [sys.executable, "-m", "holmes_node", "serve"]
    opened = []

    def connect(server):
        if server.name != "web-01":
            return Connection(["false"], server.name, timeout=5)
        opened.append(server.name)
        return Connection(argv, server.name, env=env, timeout=30)

    return store, clock, signal, connect, opened


def test_tools_against_a_real_agent(node_fleet, tmp_path):
    store, clock, signal, connect, opened = node_fleet
    sid = signal("oom_kill", "event", severity="critical",
                 evidence={"kernel.log": "Out of memory: Killed process 4242 (api)\n",
                           "host_metrics.json": json.dumps([{"ts": 1797931250, "mem_used_pct": 97.1}])})
    inc = _incident(store)
    sessions = Sessions(store, connect)
    tools = FleetTools(store, sessions, inc["id"], time.time)
    try:
        assert "Killed process 4242" in tools.read_evidence({"file": f"{sid}/kernel.log"})
        assert "mem_used_pct" in tools.read_evidence({"file": f"{sid}/host_metrics.json"}).splitlines()[0]
        for bad in (f"{sid}/../../../fleet.db", "kernel.log", f"{sid}/nope.log"):
            with pytest.raises(ToolFailure, match="not an evidence file"):
                tools.read_evidence({"file": bad})

        uptime = tools.run_tool({"server": "web-01", "tool": "uptime"})
        assert uptime.startswith("$ uptime  (on web-01, exit code 0)")
        with pytest.raises(ToolFailure, match="unknown tool 'rm'"):
            tools.run_tool({"server": "web-01", "tool": "rm"})
        with pytest.raises(ToolFailure, match="web-01 refused tool.run"):
            tools.run_tool({"server": "web-01", "tool": "list_dir", "path": "/root/.ssh"})
        config = tmp_path / "srv" / "app.conf"
        config.parent.mkdir()
        config.write_text("listen 8080\ndb_password = hunter2\n")
        read = tools.run_tool({"server": "web-01", "tool": "read_file", "path": str(config), "find": "password"})
        assert "     2  db_password = [REDACTED]" in read and "hunter2" not in read
        assert "is closed" in tools.run_tool({"server": "web-01", "tool": "port_check", "port": 1})
        with pytest.raises(ToolFailure, match="not an address of this server"):
            tools.run_tool({"server": "web-01", "tool": "port_check", "port": 80, "address": "192.0.2.1"})
        store.update_server("web-01", agent_version="0.3.1")  # an agent from before these tools
        with pytest.raises(ToolFailure, match=r"read_file needs holmes-node 0\.4\.0 or newer, and web-01 runs 0\.3\.1"):
            tools.run_tool({"server": "web-01", "tool": "read_file", "path": str(config)})
        with pytest.raises(ToolFailure, match="connections needs holmes-node 0.4.0"):
            tools.run_tool({"server": "web-01", "tool": "connections", "port": 22})
        assert "exit code 0" in tools.run_tool({"server": "web-01", "tool": "connections"})
        with pytest.raises(ToolFailure, match="no server named 'mars'; the servers are: db-01, web-01"):
            tools.apps({"server": "mars"})
        with pytest.raises(ToolFailure, match="web-01 refused logs.tail .*; fleet_apps lists the app ids on web-01"):
            tools.app_logs({"server": "web-01", "app": "docker:does-not-exist"})
        assert isinstance(tools.apps({"server": "web-01", "include_system": True}), str)
        assert opened == ["web-01"]  # one session for all those calls

        # db-01 can't be reached: the stored inventory is used, and said so
        store.update_server("db-01", inventory={"apps": [{"id": "docker:pg", "name": "pg", "role": "app",
                                                         "runtime": "docker", "kind": "container",
                                                         "state": "running", "log_sources": []}]},
                            inventory_at=clock())
        text = tools.apps({"server": "db-01"})
        assert "live inventory failed" in text and "- pg: id=docker:pg" in text

        assert "oom_kill (event, critical)" in tools.signal_history({"server": "web-01", "hours": 48})
        assert tools.incident_history({}).startswith("No other incidents")
        servers = tools.servers({})
        assert "- db-01: reachable" in servers and "- web-01" in servers

        context = incident_context(store, inc["id"], tools, time.time())
        assert f"- {sid}/kernel.log (" in context and "value 97.5, threshold 90" in context
        assert context.startswith("# Incident #1: web-01: api ran out of memory (OOM kill)\n")
    finally:
        sessions.close()


def test_toolset_is_valid_for_holmes(node_fleet):
    store, _, signal, connect, _ = node_fleet
    signal("container_died")
    toolset = fleet_toolset(FleetTools(store, Sessions(store, connect), 1))
    names = [t.name for t in toolset.tools]
    assert names == ["fleet_read_evidence", "fleet_servers", "fleet_apps", "fleet_app_logs", "fleet_run_tool",
                     "fleet_signal_history", "fleet_incident_history"]
    for tool in toolset.tools:
        spec = tool.get_openai_format()
        assert spec["function"]["name"] == tool.name and spec["function"]["parameters"]["type"] == "object"


# ------------------------------------------------ whole investigation, fake LLM


class FakeLLM:
    """OpenAI-compatible: answers each chat request with the next scripted reply; records the requests."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append(body)
                reply = fake.replies.pop(0) if fake.replies else {"content": "## Summary\nout of script"}
                message = {"role": "assistant", "content": reply.get("content")}
                if reply.get("tools"):
                    message["tool_calls"] = [
                        {"id": f"call_{len(fake.requests)}_{i}", "type": "function",
                         "function": {"name": name, "arguments": json.dumps(args)}}
                        for i, (name, args) in enumerate(reply["tools"])]
                data = json.dumps({
                    "id": "x", "object": "chat.completion", "created": int(time.time()), "model": body["model"],
                    "choices": [{"index": 0, "message": message,
                                 "finish_reason": reply.get("finish_reason")
                                 or ("tool_calls" if reply.get("tools") else "stop")}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"

    def close(self):
        self.server.shutdown()


def _llm(fake):
    llm, model, problem = load_llm({"MODEL": "openai/fleet-test-model", "API_KEY": "test", "API_BASE": fake.url})
    assert problem is None, problem
    return llm, model


def test_load_llm_without_model():
    assert load_llm({}) == (None, "", "MODEL is not set")


def test_full_investigation(node_fleet):
    store, clock, signal, connect, _ = node_fleet
    clock.t = time.time()
    sid = signal("oom_kill", "event", severity="critical",
                 evidence={"kernel.log": "Out of memory: Killed process 4242 (api) total-vm:900000kB\n"})
    inc = _incident(store)
    fake = FakeLLM([
        {"tools": [("fleet_read_evidence", {"file": f"{sid}/kernel.log"}),
                   ("fleet_run_tool", {"server": "web-01", "tool": "memory"}),
                   ("fleet_run_tool", {"server": "web-01", "tool": "rm", "path": "/"})]},
        {"content": REPORT},
    ])
    try:
        llm, model = _llm(fake)
        assert investigations.request(store, inc["id"]) == "queued"
        investigator = Investigator(store, llm, model, Limits(), connect=connect)
        job = investigator.run_once()
        assert job is not None and investigator.run_once() is None
    finally:
        fake.close()

    first, second = fake.requests
    assert first["messages"][0]["role"] == "system" and "## Open questions" in first["messages"][0]["content"]
    assert f"{sid}/kernel.log" in first["messages"][1]["content"]
    assert {t["function"]["name"] for t in first["tools"]} >= {"fleet_read_evidence", "fleet_run_tool"}
    results = {m["tool_call_id"]: m["content"] for m in second["messages"] if m["role"] == "tool"}
    texts = list(results.values())
    assert any("Killed process 4242" in t for t in texts)
    assert any("$ free -m  (on web-01, exit code 0)" in t for t in texts)
    assert any("unknown tool 'rm'" in t for t in texts)

    inc = incidents.get(store, inc["id"])
    assert inc["status"] == "investigated" and inc["investigation"] == "done"
    report = investigations.latest_report(store, inc["id"])
    assert report["report"].strip() == REPORT.strip() and report["model"] == "openai/fleet-test-model"
    assert report["llm_calls"] == 2 and report["tokens"] == 240
    calls = json.loads(report["tool_calls"])  # in the order they finished: they run in parallel
    assert sorted(c["tool"] for c in calls) == ["fleet_read_evidence", "fleet_run_tool", "fleet_run_tool"]
    assert sorted(c["status"] for c in calls) == ["error", "success", "success"]


def test_empty_report_is_asked_for_once_more(node_fleet):
    store, clock, signal, connect, _ = node_fleet
    clock.t = time.time()
    sid = signal("error_burst", evidence={"logs_after_00.log": "upstream: Connection refused\n"})
    inc = _incident(store)
    fake = FakeLLM([
        {"tools": [("fleet_read_evidence", {"file": f"{sid}/logs_after_00.log"})]},
        {"content": "", "finish_reason": "length"},  # a thinking model that thought until its tokens ran out
        {"content": REPORT},
    ])
    try:
        llm, model = _llm(fake)
        investigations.request(store, inc["id"])
        Investigator(store, llm, model, Limits(), connect=connect).run_once()
    finally:
        fake.close()
    last = fake.requests[-1]
    assert len(fake.requests) == 3 and not last.get("tools")
    assert last["messages"][-1]["role"] == "user" and "Write the final report now" in last["messages"][-1]["content"]
    assert any("Connection refused" in str(m.get("content")) for m in last["messages"] if m["role"] == "tool")
    report = investigations.latest_report(store, inc["id"])
    assert report["report"].strip() == REPORT.strip() and report["llm_calls"] == 3
    assert [c["tool"] for c in json.loads(report["tool_calls"])] == ["fleet_read_evidence"]


def test_still_empty_says_why(node_fleet, monkeypatch):
    store, _, signal, connect, _ = node_fleet
    monkeypatch.setenv("OVERRIDE_MAX_OUTPUT_TOKEN", "8192")
    signal("error_burst")
    inc = _incident(store)
    fake = FakeLLM([{"content": "", "finish_reason": "length"}, {"content": "", "finish_reason": "length"}])
    try:
        llm, model = _llm(fake)
        investigations.request(store, inc["id"])
        Investigator(store, llm, model, Limits(), connect=connect).run_once()
    finally:
        fake.close()
    error = investigations.latest(store, inc["id"])["error"]
    assert "used all its output tokens (8192, OVERRIDE_MAX_OUTPUT_TOKEN)" in error
    assert incidents.get(store, inc["id"])["investigation"] == "failed"


def test_failed_llm_is_recorded(node_fleet):
    store, clock, signal, connect, _ = node_fleet
    signal("container_died")
    inc = _incident(store)
    investigations.request(store, inc["id"])
    llm, model, _ = load_llm({"MODEL": "openai/fleet-test-model", "API_KEY": "t",
                              "API_BASE": "http://127.0.0.1:9/v1"})  # nothing listens there
    Investigator(store, llm, model, Limits(), connect=connect).run_once()
    inc = incidents.get(store, inc["id"])
    assert inc["investigation"] == "failed" and inc["status"] == "open"
    assert investigations.latest(store, inc["id"])["error"]


def test_timeout_stops_the_investigation(node_fleet, monkeypatch):
    store, clock, signal, connect, _ = node_fleet
    signal("container_died")
    inc = _incident(store)
    investigations.request(store, inc["id"])
    real = FleetTools.incident_history

    def slow(self, params):
        time.sleep(0.5)
        return real(self, params)

    monkeypatch.setattr(FleetTools, "incident_history", slow)
    # different arguments each time: Holmes answers a repeated identical call itself, without the tool
    fake = FakeLLM([{"tools": [("fleet_incident_history", {"days": d})]} for d in range(1, 51)])
    try:
        llm, model = _llm(fake)
        Investigator(store, llm, model, Limits(timeout_minutes=0.02), connect=connect).run_once()  # ~1 s
    finally:
        fake.close()
    last = investigations.latest(store, inc["id"])
    assert last["status"] == "failed" and "FLEET_AI_TIMEOUT_MINUTES" in last["error"]
    assert len(fake.requests) < 10


def test_stop_interrupts_the_investigation(node_fleet):
    store, clock, signal, connect, _ = node_fleet
    signal("container_died")
    inc = _incident(store)
    investigations.request(store, inc["id"])
    fake = FakeLLM([])
    try:
        llm, model = _llm(fake)
        investigator = Investigator(store, llm, model, Limits(), connect=connect)
        investigator.stop()
        investigator.run_once()
    finally:
        fake.close()
    assert investigations.latest(store, inc["id"])["error"] == "interrupted: the investigator was stopped"
    assert fake.requests == []


# --------------------------------------------------------------------- CLI


def test_cli_investigate_and_report(fleet, monkeypatch, capsys):
    store, clock, signal = fleet
    monkeypatch.setenv("HOLMES_FLEET_AI_START", "./fleet start")
    signal("container_died", severity="medium")
    number = str(_incident(store)["id"])

    cli.cmd_investigate(store, cli.argparse.Namespace(id=number, no_wait=False))
    out = capsys.readouterr().out
    assert "#1 is queued for the AI." in out and "investigator is not running" in out and "./fleet start" in out

    cli.overview(store)
    assert "AI:       NOT RUNNING · start it with:  ./fleet start" in capsys.readouterr().out
    investigations.write_status(store, {"configured": False, "problem": "MODEL is not set"})
    cli.overview(store)
    assert "AI:       NOT SET UP (MODEL is not set)" in capsys.readouterr().out
    investigations.write_status(store, {"configured": True, "model": "anthropic/claude-sonnet-4-5", "busy": 1,
                                        "paused": None})
    cli.overview(store)
    out = capsys.readouterr().out
    assert "anthropic/claude-sonnet-4-5 · 0 investigation(s) in the last 24 h · investigating #1 now" in out
    assert "open, AI queued" in out

    job = investigations.next_job(store, Limits(), clock())
    investigations.finish(store, job, REPORT, "anthropic/claude-sonnet-4-5", cost=0.12, now=clock() + 80)
    cli.cmd_incident(store, cli.argparse.Namespace(id=number))
    out = capsys.readouterr().out
    assert "AI:            report below" in out
    assert "AI REPORT  (asked for by an engineer · anthropic/claude-sonnet-4-5 · " in out
    assert "took 80s · $0.12 · 0 tool call(s))" in out
    assert "    ## Root cause\n    **Confidence: high**" in out
    assert "investigate 1 (investigate again)" in out
    cli.cmd_incidents(store, cli.argparse.Namespace(server=None, all=False, limit=100))
    assert "AI report ready" in capsys.readouterr().out


def test_cli_incident_states(fleet, capsys):
    store, clock, signal = fleet
    signal("container_died")
    cli.cmd_incident(store, cli.argparse.Namespace(id="1"))
    assert "automatic: starts once the evidence is in" in capsys.readouterr().out
    signal("app_restarted", severity="medium", server="db-01")
    cli.cmd_incident(store, cli.argparse.Namespace(id="2"))
    assert "not automatic for medium incidents; ask:  holmes-fleet investigate 2" in capsys.readouterr().out
    clock.t += SETTLE_MAX
    job = investigations.next_job(store, Limits(), clock())
    investigations.fail(store, job, "AuthenticationError: bad key", now=clock())
    cli.cmd_incident(store, cli.argparse.Namespace(id="1"))
    assert "failed: AuthenticationError: bad key  (try again: holmes-fleet investigate 1)" in capsys.readouterr().out


# ------------------------------------------------------------------- chat


def test_chat_answers_with_context_and_history(node_fleet, monkeypatch):
    store, clock, signal, connect, _ = node_fleet
    clock.t = time.time()
    sid = signal("oom_kill", "event", severity="critical", evidence={"kernel.log": "Killed process 4242 (api)\n"})
    inc = _incident(store)
    investigations.request(store, inc["id"], by="bob")
    job = investigations.next_job(store, Limits(), clock())
    investigations.finish(store, job, REPORT, "openai/fleet-test-model", now=clock())
    progress = []
    real_progress = chat.set_progress
    monkeypatch.setattr(chat, "set_progress", lambda st, qid, text: (progress.append(text), real_progress(st, qid, text)))

    assert chat.ask(store, inc["id"], "Is it still happening?", "alice") == "asked"
    assert chat.ask(store, inc["id"], "And now?", "alice") == "busy"  # one question at a time
    fake = FakeLLM([{"tools": [("fleet_run_tool", {"server": "web-01", "tool": "memory"})]},
                    {"content": "**No.** Memory is fine now."}, {"content": "Raise the limit to 128 MB."}])
    try:
        llm, model = _llm(fake)
        investigator = Investigator(store, llm, model, Limits(), connect=connect)
        assert investigator.chat_once() is True
        assert chat.ask(store, inc["id"], "What should I change?", "alice") == "asked"
        assert investigator.chat_once() is True
        assert investigator.chat_once() is False  # nothing waiting
    finally:
        fake.close()

    first, _, third = fake.requests
    assert first["messages"][0]["content"] == CHAT_PROMPT
    context = first["messages"][1]["content"]
    assert f"# Incident #{inc['id']}" in context and f"{sid}/kernel.log" in context
    assert "## The AI report" in context and "nightly import" in context
    assert first["messages"][-1] == {"role": "user", "content": "Is it still happening?"}
    history = [(m["role"], m["content"]) for m in third["messages"][3:]]
    assert history == [("user", "Is it still happening?"), ("assistant", "**No.** Memory is fine now."),
                       ("user", "What should I change?")]
    assert progress == ["fleet_run_tool(server=web-01, tool=memory)"]

    msgs = chat.conversation(store, inc["id"])
    assert [(m["role"], m["status"], m["author"]) for m in msgs] == [
        ("engineer", "answered", "alice"), ("ai", "done", "openai/fleet-test-model"),
        ("engineer", "answered", "alice"), ("ai", "done", "openai/fleet-test-model")]
    assert msgs[1]["text"] == "**No.** Memory is fine now." and msgs[0]["progress"] is None
    assert [c["tool"] for c in json.loads(msgs[1]["tool_calls"])] == ["fleet_run_tool"]
    events = [e["text"] for e in incidents.timeline(store, inc["id"])]
    assert "AI investigation asked for by bob" in events and "AI investigation started (asked for by bob)" in events


def test_chat_failure_and_recovery(node_fleet):
    store, clock, signal, connect, _ = node_fleet
    signal("container_died")
    inc = _incident(store)
    assert chat.ask(store, inc["id"], "  ", "alice") == "empty"
    assert chat.ask(store, inc["id"], "x" * 5000, "alice") == "too long"
    assert chat.ask(store, 999, "hi", "alice") == "missing"
    chat.ask(store, inc["id"], "why?", "alice")
    llm, model, _ = load_llm({"MODEL": "openai/fleet-test-model", "API_KEY": "t", "API_BASE": "http://127.0.0.1:9/v1"})
    Investigator(store, llm, model, Limits(), connect=connect).chat_once()
    failed = chat.conversation(store, inc["id"])
    assert len(failed) == 1 and failed[0]["status"] == "failed" and failed[0]["error"]

    chat.ask(store, inc["id"], "again?", "alice")
    chat.next_question(store)  # the investigator took it, then stopped
    assert chat.recover(store) == 1
    assert chat.conversation(store, inc["id"])[-1]["error"].startswith("interrupted")
    incidents.delete(store, [inc["id"]])
    assert store.query("SELECT COUNT(*) AS n FROM chat")[0]["n"] == 0


def test_a_conversation_is_answered_about_its_scope(node_fleet):
    store, clock, signal, connect, _ = node_fleet
    clock.t = time.time()
    store.update_server("web-01", inventory={"host": {}, "apps": [
        {"id": "docker:api", "name": "api", "kind": "container", "runtime": "docker", "role": "app",
         "state": "running", "resources": {}}]}, inventory_at=clock.t)
    signal("error_burst")  # incident #1, on api
    conv = conversations.start(store, "alice", "Why is api slow?", server="web-01", app="docker:api", now=clock.t)
    fake = FakeLLM([{"tools": [("fleet_run_tool", {"server": "web-01", "tool": "uptime"})]},
                    {"content": "It is not slow now: the load is low."}])
    try:
        llm, model = _llm(fake)
        assert Investigator(store, llm, model, Limits(), connect=connect, clock=clock).chat_once() is True
    finally:
        fake.close()

    first = fake.requests[0]
    assert first["messages"][0]["content"] == ASK_PROMPT
    context = first["messages"][1]["content"]
    assert context.startswith("# What we are talking about: app api (id docker:api) on web-01\n")
    assert "- api: id=docker:api" in context and "- error_burst on api: 1x" in context
    assert "- #1 high open: web-01: api: sudden burst of errors" in context
    assert first["messages"][-1] == {"role": "user", "content": "Why is api slow?"}
    assert "fleet_read_evidence" not in [t["function"]["name"] for t in first["tools"]]  # no incident, no evidence
    answer = chat.messages_of(store, conv)[-1]
    assert answer["text"] == "It is not slow now: the load is low." and answer["conversation_id"] == conv
    assert [c["tool"] for c in json.loads(answer["tool_calls"])] == ["fleet_run_tool"]

    # an incident opened from it tells the investigation what the conversation found
    inc_id = conversations.open_incident(store, conv, "alice", "api is slow", now=clock.t)
    context = incident_context(store, inc_id, FleetTools(store, Sessions(store, connect), inc_id, clock), clock.t)
    assert "## How it was opened" in context and "about app api (id docker:api) on web-01" in context
    assert "**alice:** Why is api slow?" in context and "**AI:** It is not slow now: the load is low." in context
    tools = FleetTools(store, Sessions(store, connect), None, clock)
    history = tools.incident_history({})  # in a conversation, every incident counts
    assert "#1 " in history and "#2 " in history


def test_chat_cost_counts_toward_the_budget(fleet):
    store, clock, signal = fleet
    signal("container_died")
    inc = _incident(store)
    chat.ask(store, inc["id"], "why?", "alice")
    chat.answer(store, chat.next_question(store), "because", "m", cost=10.5)
    assert investigations.spent(store)[1] == 10.5
    assert "budget" in investigations.auto_paused(store, Limits(daily_budget_usd=10))
    chat.ask(store, inc["id"], "and now?", "alice")
    late = chat.next_question(store)
    incidents.delete(store, [inc["id"]])  # deleting it doesn't give the money back
    chat.answer(store, late, "too late", "m", cost=0.5)  # nor does an answer that finishes after the delete
    assert investigations.spent(store)[1] == 11.0
    assert investigations.spent(store, time.time() + 86401)[1] == 0
