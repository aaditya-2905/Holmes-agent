import json
import os
import struct
import subprocess
import threading

import pytest

from holmes_node.config import Config, ConfigError, load
from holmes_node.containers import ApiError, ContainerInfo
from holmes_node.evidence import EvidenceCollector, top_processes
from holmes_node import logwatch
from holmes_node.logwatch import FileTailer, JournalReader, demux_docker_stream, is_error_line, parse_rfc3339
from holmes_node.metrics import AppSample, HostSample, HostSampler
from holmes_node.models import App, Capability, Inventory, LogSource, Resources
from holmes_node.procfs import ProcReader
from holmes_node.redact import redact_text
from holmes_node.rules import (
    ErrorBurstDetector,
    RestartLoopDetector,
    Signal,
    Subject,
    ThresholdEvaluator,
    new_signal_id,
)
from holmes_node.spool import Spool
from holmes_node.watcher import OOM_ATTRIBUTION_SECONDS, Watcher

# ------------------------------------------------------------------ redact


@pytest.mark.parametrize(
    "text, secret",
    [
        ("connect failed password=hunter2 retry", "hunter2"),
        ("DB_PASSWORD: 's3cr3t value'", "s3cr3t value"),
        ('{"api_key": "abcd1234efgh", "user": "x"}', "abcd1234efgh"),
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload", "eyJhbGciOiJIUzI1NiJ9"),
        ("postgres://app:pa55word@db:5432/main", "pa55word"),
        ("mysql -u root --password s3cr3tpw -h db", "s3cr3tpw"),
        ("key AKIAABCDEFGHIJKLMNOP used", "AKIAABCDEFGHIJKLMNOP"),
        ("token ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "MIIEow"),
        ("session_id=0123456789abcdef", "0123456789abcdef"),
    ],
)
def test_redact_masks_secrets(text, secret):
    out = redact_text(text)
    assert secret not in out
    assert "[REDACTED]" in out


def test_redact_keeps_ordinary_lines():
    line = "GET /api/orders 200 12ms user=alice tokens_used=0"
    assert "alice" in redact_text(line)
    assert redact_text("ERROR ledger sync failed: upstream timeout") == "ERROR ledger sync failed: upstream timeout"


# ------------------------------------------------------------------ config


def test_config_defaults_and_overrides(tmp_path):
    path = tmp_path / "c.json"
    path.write_text(json.dumps({
        "rules": {"host_memory": {"threshold": 85}},
        "apps": {"docker:api": {"rules": {"app_memory_limit": {"threshold": 95}}}, "docker:batch": {"ignore": True}},
        "logs": {"docker:api": {"add": ["/srv/api/logs/*.log"]}},
    }))
    cfg = load(str(path))
    assert cfg.rule("host_memory")["threshold"] == 85
    assert cfg.rule("host_cpu")["threshold"] == 90
    assert cfg.rule("app_memory_limit", "docker:api")["threshold"] == 95
    assert cfg.rule("app_memory_limit", "docker:other")["threshold"] == 90
    assert cfg.ignored("docker:batch") and not cfg.ignored("docker:api")
    assert load(str(tmp_path / "missing.json")).rule("host_memory")["threshold"] == 80


@pytest.mark.parametrize(
    "data, message",
    [
        ({"rules": {"nope": {}}}, "unknown rule"),
        ({"apps": {"x": {"rules": {"nope": {}}}}}, "unknown rule"),
        ({"logs": {"x": {"add": ["/etc/shadow"]}}}, "refused"),
        ({"logs": {"x": {"add": ["/home/*/.ssh/*"]}}}, "refused"),
        ({"sample_interval": 1}, "at least 2"),
    ],
)
def test_config_rejects_bad_input(data, message):
    with pytest.raises(ConfigError) as e:
        Config.from_dict(data)
    assert message in str(e.value)


# ------------------------------------------------------------------- rules

RULE = {"metric": "mem_used_pct", "threshold": 80, "for_seconds": 120, "resolve_threshold": 75,
        "resolve_for_seconds": 300, "severity": "high"}
HOST = Subject("host", "host", "web-01")


def test_threshold_needs_sustained_breach():
    ev = ThresholdEvaluator()
    assert ev.update("host_memory", RULE, HOST, 85, 0) is None
    assert ev.update("host_memory", RULE, HOST, 79, 60) is None  # dipped: timer resets
    assert ev.update("host_memory", RULE, HOST, 85, 70) is None
    assert ev.update("host_memory", RULE, HOST, 90, 150) is None  # only 80s
    sig = ev.update("host_memory", RULE, HOST, 88, 190)
    assert sig.status == "firing" and sig.value == 88 and sig.severity == "high"
    assert ev.update("host_memory", RULE, HOST, 95, 200) is None  # already firing


def test_threshold_hysteresis_and_resolve():
    ev = ThresholdEvaluator()
    ev.update("host_memory", RULE, HOST, 85, 0)
    assert ev.update("host_memory", RULE, HOST, 85, 120).status == "firing"
    assert ev.update("host_memory", RULE, HOST, 78, 130) is None  # below 80 but not below 75
    assert ev.update("host_memory", RULE, HOST, 70, 140) is None
    assert ev.update("host_memory", RULE, HOST, 77, 300) is None  # back above 75: resolve timer resets
    assert ev.update("host_memory", RULE, HOST, 70, 310) is None
    sig = ev.update("host_memory", RULE, HOST, 70, 610)
    assert sig.status == "resolved" and sig.details["peak"] == 85
    assert ev.firing() == []


def test_threshold_disabled_or_missing_value():
    ev = ThresholdEvaluator()
    assert ev.update("x", dict(RULE, enabled=False), HOST, 99, 0) is None
    assert ev.update("x", dict(RULE, for_seconds=0), HOST, None, 0) is None


def test_restart_loop():
    det = RestartLoopDetector()
    app = Subject("app", "docker:api", "api")
    rule = {"restarts": 3, "window_seconds": 600, "resolve_for_seconds": 900}
    det.restarted("docker:api", 0)
    det.restarted("docker:api", 100)
    assert det.evaluate(rule, app, 100) is None
    det.restarted("docker:api", 200)
    sig = det.evaluate(rule, app, 200)
    assert sig.status == "firing" and sig.value == 3
    assert det.evaluate(rule, app, 500) is None
    assert det.evaluate(rule, app, 1101).status == "resolved"


def test_error_burst_against_baseline():
    det = ErrorBurstDetector()
    app = Subject("app", "docker:api", "api")
    rule = {"min_per_minute": 10, "baseline_factor": 5, "resolve_for_seconds": 300}
    t0 = 60 * 1000
    for m in range(60):  # a noisy app: 4 errors every minute for an hour
        det.add("docker:api", 4, t0 + m * 60)
    now = t0 + 61 * 60 + 30
    det.add("docker:api", 12, now)
    assert det.evaluate(rule, app, now, []) is None  # 12 < 5 x 4
    det.add("docker:api", 15, now + 5)
    sig = det.evaluate(rule, app, now + 5, ["ERROR x"])
    assert sig.status == "firing" and sig.details["samples"] == ["ERROR x"]
    assert det.evaluate(rule, app, now + 200, []) is None  # quiet timer starts
    assert det.evaluate(rule, app, now + 520, []).status == "resolved"


@pytest.mark.parametrize(
    "line",
    [
        "2026-12-22 ERROR payment declined",
        "Traceback (most recent call last):",
        'level=error msg="db down"',
        '{"level":"error","msg":"x"}',
        "2026/12/22 10:00:00 [error] 12#12: upstream timed out",
        '10.0.0.1 - - [22/Dec/2026] "GET /api HTTP/1.1" 502 157',
        "java.lang.OutOfMemoryError: Java heap space",
        "panic: runtime error: index out of range",
    ],
)
def test_error_lines(line):
    assert is_error_line(line)


@pytest.mark.parametrize(
    "line",
    [
        "INFO 0 errors in batch",
        "error_count=0",
        '10.0.0.1 - - "GET /api HTTP/1.1" 200 5021',
        "WARN slow query 1500ms",
    ],
)
def test_not_error_lines(line):
    assert not is_error_line(line)


# ------------------------------------------------------------------- logs


def test_file_tailer_starts_at_end_and_follows_rotation(tmp_path):
    log = tmp_path / "app.log"
    log.write_text("old ERROR line\n")
    src = [LogSource("file", str(log), "test", True)]
    tailer = FileTailer()
    tailer._expand = lambda s: [s.ref]  # tmp_path is outside the default policy roots
    assert tailer.read_new(src) == []
    with open(log, "a") as f:
        f.write("ERROR one\npartial")
    assert tailer.read_new(src) == ["ERROR one"]
    with open(log, "a") as f:
        f.write(" line\n")
    assert tailer.read_new(src) == ["partial line"]
    os.rename(log, tmp_path / "app.log.1")
    log.write_text("ERROR after rotation\n")
    assert tailer.read_new(src) == ["ERROR after rotation"]
    log.write_text("")  # truncated
    assert tailer.read_new(src) == []


def test_demux_docker_stream():
    def frame(stream, text):
        data = text.encode()
        return bytes([stream, 0, 0, 0]) + struct.pack(">I", len(data)) + data

    raw = frame(1, "2026-12-22T09:00:00.1Z hello\n") + frame(2, "2026-12-22T09:00:01Z ERROR x\n")
    assert demux_docker_stream(raw) == ["2026-12-22T09:00:00.1Z hello", "2026-12-22T09:00:01Z ERROR x"]
    assert demux_docker_stream(b"tty line 1\ntty line 2\n") == ["tty line 1", "tty line 2"]


def test_parse_rfc3339():
    assert parse_rfc3339("1970-01-01T00:00:10.500000000Z") == 10.5
    assert parse_rfc3339("2026-12-22T09:02:23.175454847Z") > parse_rfc3339("2026-12-22T09:02:23.175454Z")
    assert parse_rfc3339("garbage") is None


# ----------------------------------------------------------------- metrics


class _StatVfs:
    def __init__(self, blocks, bfree, bavail, files=100, ffree=50, frsize=4096):
        self.f_blocks, self.f_bfree, self.f_bavail = blocks, bfree, bavail
        self.f_files, self.f_ffree, self.f_frsize = files, ffree, frsize


def _fake_proc(root, idle):
    os.makedirs(os.path.join(root, "pressure"), exist_ok=True)
    with open(os.path.join(root, "stat"), "w") as f:
        f.write(f"cpu  {1000 - idle} 0 0 {idle} 0 0 0 0 0 0\n")
    with open(os.path.join(root, "meminfo"), "w") as f:
        f.write("MemTotal: 1000 kB\nMemFree: 50 kB\nMemAvailable: 150 kB\nSwapTotal: 100 kB\nSwapFree: 25 kB\n")
    with open(os.path.join(root, "loadavg"), "w") as f:
        f.write("1.50 1.00 0.50 1/100 123\n")
    with open(os.path.join(root, "vmstat"), "w") as f:
        f.write("nr_free_pages 1\noom_kill 3\n")
    with open(os.path.join(root, "pressure", "memory"), "w") as f:
        f.write("some avg10=12.50 avg60=0 avg300=0 total=1\nfull avg10=1.00 avg60=0 avg300=0 total=1\n")
    with open(os.path.join(root, "mounts"), "w") as f:
        f.write("/dev/sda1 / ext4 rw 0 0\n/dev/sda1 /var/lib/docker ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\nsrv:/x /mnt nfs4 rw 0 0\n")


def test_host_sampler(tmp_path):
    root = str(tmp_path)
    _fake_proc(root, idle=900)
    sampler = HostSampler(root, clock=lambda: 1.0, statvfs=lambda m: _StatVfs(1000, 100, 50))
    first = sampler.sample()
    assert first.cpu_pct is None  # needs two samples
    assert first.mem_used_pct == 85.0 and first.swap_used_pct == 75.0
    assert first.psi_memory == 12.5 and first.oom_kills_total == 3 and first.load1 == 1.5
    assert [d.mount for d in first.disks] == ["/"]  # deduped device, no tmpfs/nfs
    assert first.disks[0].used_pct == round(100 * 900 / 950, 1) and first.disks[0].inodes_used_pct == 50.0
    with open(os.path.join(root, "stat"), "w") as f:  # +1000 jiffies, 100 of them idle
        f.write("cpu  1000 0 0 1000 0 0 0 0 0 0\n")
    assert sampler.sample().cpu_pct == 90.0


# ------------------------------------------------------------------- spool


def _sig(rule="oom_kill", status="event", ts=1000.0, app="docker:api"):
    return Signal(rule, status, "critical", Subject("app", app, app), "msg", ts)


def test_spool_sequence_survives_restart(tmp_path):
    spool = Spool(str(tmp_path / "state"))
    a = spool.append(_sig(ts=1))
    b = spool.append(_sig(ts=2))
    assert (a.seq, b.seq) == (1, 2) and a.id != b.id
    assert oct(os.stat(tmp_path / "state").st_mode)[-3:] == "700"
    again = Spool(str(tmp_path / "state"))
    assert again.append(_sig(ts=3)).seq == 3
    assert [s["seq"] for s in again.since(1)] == [2, 3]
    assert again.since(0, limit=1)[0]["fingerprint"] == "oom_kill:app:docker:api"


def test_spool_evidence_dir_rejects_traversal(tmp_path):
    spool = Spool(str(tmp_path))
    assert spool.evidence_dir("../x", create=True) is None
    assert spool.evidence_dir(".hidden", create=True) is None
    assert spool.evidence_dir("20261222T000000-abc", create=True).endswith("20261222T000000-abc")


def test_spool_prune_by_age_and_size(tmp_path):
    spool = Spool(str(tmp_path))
    for i, name in enumerate(["old", "mid", "new"]):
        d = spool.evidence_dir(name, create=True)
        with open(os.path.join(d, "f"), "wb") as f:
            f.write(b"x" * 1000)
        os.utime(d, (1000 + i * 100, 1000 + i * 100))
    assert spool.prune(retention_days=1, retention_bytes=10**9, now=1000 + 86400 + 50) == 1
    assert sorted(os.listdir(spool.evidence_root)) == ["mid", "new"]
    assert spool.prune(retention_days=30, retention_bytes=1500, now=2000) == 1
    assert os.listdir(spool.evidence_root) == ["new"]


# ---------------------------------------------------------------- evidence


def test_evidence_files_are_redacted_and_private(tmp_path):
    log = tmp_path / "logs" / "app.log"
    log.parent.mkdir()
    log.write_text("".join(f"ERROR failed password=hunter{i}\n" for i in range(500)))
    app = App(id="systemd:system:api.service", name="api", kind="service", runtime="systemd",
              log_sources=[LogSource("file", str(log), "test", True)])
    collector = EvidenceCollector(ProcReader(str(tmp_path / "proc")))
    collector._log = lambda kind, ref, since: open(ref).read()  # skip the path policy for tmp_path
    out = tmp_path / "ev"
    out.mkdir()
    names = collector.capture(str(out), _sig(app=app.id), app, [{"ts": 1000.0}], [{"ts": 999.0}])
    assert {"signal.json", "host_metrics.json", "app.json", "app_metrics.json", "processes.txt"} <= set(names)
    text = (out / names[-1]).read_text()
    assert "hunter" not in text and text.count("[REDACTED]") == 500
    assert all(oct(os.stat(out / n).st_mode)[-3:] == "600" for n in names)


def test_top_processes_reads_fake_proc(tmp_path):
    proc = tmp_path / "proc" / "42"
    proc.mkdir(parents=True)
    (proc / "statm").write_text("1000 256 0 0 0 0 0\n")
    (proc / "stat").write_text("42 (java) S 1 1 1 0 -1 0 0 0 0 0 500 300 0 0 20 0 1 0 0 0 0\n")
    (proc / "comm").write_text("java\n")
    (proc / "cmdline").write_bytes(b"java\x00-jar\x00app.jar\x00")
    (proc / "status").write_text("Uid:\t0\t0\t0\t0\n")
    out = top_processes(ProcReader(str(tmp_path / "proc")))
    assert "java -jar app.jar" in out and "by memory" in out


# ------------------------------------------------------------- the watcher

CID = "e" * 64


class FakeDiscovery:
    def __init__(self, apps):
        self.apps = apps

    def inventory(self):
        return Inventory(host={"hostname": "web-01"}, capabilities=[Capability("x", True)],
                         apps=[App(**a.__dict__) for a in self.apps], collected_at="", agent_version="test")


class FakeHost:
    def __init__(self):
        self.oom = 0
        self.mem = 50.0

    def sample(self):
        return HostSample(ts=0, cpu_pct=10.0, mem_used_pct=self.mem, mem_available_bytes=1, mem_total_bytes=2,
                          swap_used_pct=None, load1=0.0, psi_cpu=0.0, psi_memory=0.0, psi_io=0.0,
                          oom_kills_total=self.oom, disks=[])


class FakeEvidence:
    def __init__(self):
        self.calls = []

    def capture(self, directory, sig, app, host_history, app_history, phase="before"):
        self.calls.append((sig.rule, phase))
        with open(os.path.join(directory, f"{phase}.txt"), "w") as f:
            f.write(sig.message)
        return [f"{phase}.txt"]


class FakeLogs:
    def poll(self, apps, now):
        return {}


class Clock:
    def __init__(self):
        self.t = 10_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def watcher(tmp_path, monkeypatch):
    clock = Clock()
    apps = [
        App(id="docker:api", name="api", kind="container", runtime="docker", state="running",
            container_id=CID, restart_count=0,
            log_sources=[LogSource("container", f"docker:/x.sock:{CID}", "container_runtime", True)]),
        App(id="systemd:system:billing.service", name="billing", kind="service", runtime="systemd",
            unit="billing.service", state="running"),
        App(id="systemd:system:dbus.service", name="dbus", kind="service", runtime="systemd",
            unit="dbus.service", role="system"),
    ]
    w = Watcher(Config.from_dict({"sample_interval": 10}), Spool(str(tmp_path / "state")),
                discovery=FakeDiscovery(apps), host_sampler=FakeHost(), logwatch=FakeLogs(),
                evidence=FakeEvidence(), clock=clock)
    w.containers = {CID: ContainerInfo(CID, "api", "img", "running", "docker", "/x.sock", restart_count=0)}
    w.units = {"systemd:system:billing.service": {"ActiveState": "active", "SubState": "running", "NRestarts": "0"}}
    monkeypatch.setattr(w, "_container_states", lambda: w.containers)
    monkeypatch.setattr(w, "_unit_states", lambda: w.units)
    w.clock_obj = clock
    return w


def _step(w, seconds=10):
    w.clock_obj.t += seconds
    return w.cycle()


def test_watcher_container_oom_is_one_incident_not_two(watcher):
    _step(watcher)
    watcher.host_sampler.oom = 1  # kernel counter moves first ...
    _step(watcher)
    watcher.containers[CID] = ContainerInfo(CID, "api", "img", "exited", "docker", "/x.sock", exit_code=137,
                                            oom_killed=True, restart_count=0, finished_at="t1")
    got = _step(watcher)  # ... and Docker reports the OOM a cycle later
    assert sorted(s.rule for s in got) == ["container_died", "oom_kill"]
    assert all(s.subject.id == "docker:api" and s.evidence for s in got)
    for _ in range(int(OOM_ATTRIBUTION_SECONDS / 10) + 2):
        assert _step(watcher) == []  # no extra "outside watched apps" OOM
    assert watcher.spool.since(0)[-1]["rule"] == "oom_kill"


def test_watcher_unclaimed_host_oom_is_reported_after_wait(watcher):
    _step(watcher)
    watcher.host_sampler.oom = 2
    assert _step(watcher) == []
    signals = []
    for _ in range(4):
        signals += _step(watcher)
    assert [(s.rule, s.subject.kind, s.value) for s in signals] == [("oom_kill", "host", 2.0)]


def test_watcher_restarts_loop_and_unit_failure(watcher):
    _step(watcher)
    got = []
    for n in (1, 2, 3):
        watcher.units["systemd:system:billing.service"]["NRestarts"] = str(n)
        got += _step(watcher)
    rules = [s.rule for s in got]
    assert rules.count("app_restarted") == 3 and rules.count("restart_loop") == 1
    restarts = [s for s in got if s.rule == "app_restarted"]
    assert restarts[0].evidence and restarts[1].repeat_of == restarts[0].id and not restarts[1].evidence
    watcher.units["systemd:system:billing.service"].update(ActiveState="failed", SubState="failed", Result="exit-code")
    failed = _step(watcher)
    assert [s.rule for s in failed] == ["unit_failed"] and "exit-code" in failed[0].message


@pytest.mark.parametrize("exits, alerted, says", [
    ([("die", 0)], False, None),                               # stopped itself and was started again: its job
    ([("die", 0), ("die", 0)], False, None),                   # an older clean exit in the window too
    ([("die", 1)], True, "after exit code 1"),                 # crashed
    ([("die", 0), ("die", 137)], True, "after exit code 137"),  # the last one was killed
    ([("oom", None), ("die", 0)], True, None),                 # out of memory
    ([], True, None),                                          # the runtime didn't say how it stopped
    (None, True, None),                                        # couldn't ask
])
def test_container_restart_after_a_clean_exit_is_not_alerted(watcher, monkeypatch, exits, alerted, says):
    asked = []
    monkeypatch.setattr(watcher, "_exits", lambda c, since, now: asked.append((c.id, since, now)) or exits)
    _step(watcher)
    watcher.containers[CID] = ContainerInfo(CID, "api", "img", "running", "docker", "/x.sock", restart_count=1)
    got = [s for s in _step(watcher) if s.rule == "app_restarted"]
    assert asked and asked[0][0] == CID and asked[0][2] - asked[0][1] == 10  # since the last check
    assert bool(got) == alerted
    if says:
        assert says in got[0].message


def test_clean_exits_still_count_towards_a_restart_loop(watcher, monkeypatch):
    monkeypatch.setattr(watcher, "_exits", lambda c, since, now: [("die", 0)])
    _step(watcher)
    got = []
    for n in (1, 2, 3):
        watcher.containers[CID] = ContainerInfo(CID, "api", "img", "running", "docker", "/x.sock", restart_count=n)
        got += _step(watcher)
    assert [s.rule for s in got] == ["restart_loop"]  # a worker that exits at once, again and again


def test_watcher_host_memory_fires_and_captures_after_logs(watcher):
    watcher.host_sampler.mem = 92.0
    signals = []
    for _ in range(14):
        signals += _step(watcher)
    firing = [s for s in signals if s.rule == "host_memory"]
    assert len(firing) == 1 and firing[0].status == "firing" and firing[0].evidence
    assert ("host_memory", "before") in watcher.evidence.calls
    # host signals have no app, so no "after" app logs
    assert ("host_memory", "after") not in watcher.evidence.calls
    status = json.loads(open(os.path.join(watcher.spool.dir, "status.json")).read())
    assert status["firing"] == ["host_memory:host:host"] and status["apps_watched"] == 2


def test_watcher_status_has_usage_and_an_hour_of_trend(watcher, monkeypatch):
    assert watcher.usage(0) is None  # nothing sampled yet
    for app in watcher.discovery.apps:
        app.cgroup = f"/system.slice/{app.name}"
    monkeypatch.setattr(watcher.app_sampler, "sample", lambda app_id, cgroup: AppSample(
        ts=0, memory_bytes=100 << 20, mem_limit_pct=None, cpu_cores=0.05, cpu_host_pct=1.25, psi_memory=0.0,
        oom_kills=0))
    watcher.host_sampler.mem = 40.0
    for _ in range(6):
        _step(watcher)  # one minute at 40 %
    watcher.host_sampler.mem = 70.0
    for _ in range(6):
        _step(watcher)  # the next at 70 %
    status = json.loads(open(os.path.join(watcher.spool.dir, "status.json")).read())
    usage = status["usage"]
    assert usage["ts"] == watcher.clock_obj.t
    assert usage["host"]["mem_used_pct"] == 70.0 and usage["host"]["cpu_pct"] == 10.0
    assert set(usage["apps"]) == {"docker:api", "systemd:system:billing.service"}  # watched apps only, no dbus
    assert usage["apps"]["docker:api"] == {"cpu_pct": 1.2, "memory_bytes": 100 << 20, "mem_limit_pct": None}
    mem = usage["trend"]["mem_used_pct"]
    assert usage["trend"]["step"] == 60 and len(mem) == 60
    assert mem[-1] == 70.0 and mem[-2] == 40.0 and mem[0] is None  # oldest minutes: not running yet
    json.dumps(usage)  # all plain JSON


def test_watcher_after_capture_for_app_signals(watcher):
    _step(watcher)
    watcher.containers[CID] = ContainerInfo(CID, "api", "img", "exited", "docker", "/x.sock", exit_code=1,
                                            restart_count=0, finished_at="t1")
    _step(watcher)
    assert ("container_died", "after") not in watcher.evidence.calls
    for _ in range(13):
        _step(watcher)
    assert ("container_died", "after") in watcher.evidence.calls


def test_watcher_ignores_system_services_and_ignored_apps(watcher):
    watcher.config.apps["docker:api"] = {"ignore": True}
    _step(watcher)
    assert set(watcher.apps) == {"systemd:system:billing.service", "systemd:system:dbus.service"}
    assert [a.id for a in watcher._watched()] == ["systemd:system:billing.service"]


def test_watcher_clean_exit_is_not_a_crash(watcher):
    _step(watcher)
    watcher.containers[CID] = ContainerInfo(CID, "api", "img", "exited", "docker", "/x.sock", exit_code=0,
                                            restart_count=0, finished_at="t1")
    assert _step(watcher) == []


# --------------------------------------------------------- review fixes


def test_ignored_container_does_not_rediscover_every_cycle(watcher, monkeypatch):
    other = "f" * 64
    watcher.containers[other] = ContainerInfo(other, "redis", "redis", "running", "docker", "/x.sock")
    calls = []
    real = watcher.discovery.inventory
    monkeypatch.setattr(watcher.discovery, "inventory", lambda: calls.append(1) or real())
    for _ in range(5):
        _step(watcher)
    # first cycle + one re-discovery for the new id, then quiet
    assert len(calls) == 2


def test_alerts_close_when_app_disappears(watcher):
    _step(watcher)
    sub = Subject("app", "docker:api", "api")
    rule = dict(watcher.config.rule("app_memory_limit"), for_seconds=0)
    watcher.thresholds.update("app_memory_limit", rule, sub, 99, 0)
    watcher.thresholds.update("app_memory_limit", rule, sub, 99, 1)
    watcher.bursts._firing["docker:api"] = 1.0
    watcher.discovery.apps = [a for a in watcher.discovery.apps if a.id != "docker:api"]
    watcher._inventory_due = True
    got = _step(watcher)
    closed = sorted((s.rule, s.status) for s in got if s.subject.id == "docker:api")
    assert closed == [("app_memory_limit", "resolved"), ("error_burst", "resolved")]
    assert all(s.details["reason"] == "subject_gone" for s in got if s.subject.id == "docker:api")
    assert watcher.thresholds.firing() == []


def test_alerts_close_when_disk_unmounted(watcher):
    sub = Subject("disk", "/data", "/data")
    rule = dict(watcher.config.rule("disk_space"), for_seconds=0)
    watcher.thresholds.update("disk_space", rule, sub, 99, 0)
    watcher.thresholds.update("disk_space", rule, sub, 99, 1)
    got = _step(watcher)  # FakeHost reports no disks
    assert [(s.rule, s.status, s.subject.id) for s in got] == [("disk_space", "resolved", "/data")]


def test_same_cycle_cgroup_and_runtime_oom_is_one_signal(watcher):
    _step(watcher)
    sub = Subject("app", "docker:api", "api")
    signals = [
        Signal("oom_kill", "event", "", sub, "cgroup", 1.0, details={"source": "cgroup", "count": 1}),
        Signal("oom_kill", "event", "", sub, "runtime", 1.0, details={"source": "container_runtime"}),
    ]
    merged = Watcher.merge_app_ooms(signals)
    assert len(merged) == 1 and merged[0].details["also_reported_by"] == ["container_runtime"]


def test_runtime_oom_claim_does_not_hide_another_host_oom(watcher):
    _step(watcher)
    sub = Subject("app", "docker:api", "api")
    now = watcher.clock_obj.t
    watcher._pending_host_oom = [(now, 2)]  # two kernel OOM kills: one in api, one elsewhere
    cgroup = Signal("oom_kill", "event", "", sub, "x", now, details={"source": "cgroup", "count": 1})
    runtime = Signal("oom_kill", "event", "", sub, "x", now, details={"source": "container_runtime"})
    assert watcher.attribute_ooms([cgroup], now) == []
    assert watcher.attribute_ooms([runtime], now + 10) == []
    out = watcher.attribute_ooms([], now + OOM_ATTRIBUTION_SECONDS + 1)
    assert [(s.subject.kind, s.value) for s in out] == [("host", 1.0)]


def test_signal_ids_are_unique_within_a_cycle():
    sub = Subject("app", "docker:api", "api")
    ids = {new_signal_id(Signal("oom_kill", "event", "", sub, "m", 5.0)) for _ in range(50)}
    assert len(ids) == 50


def test_journal_timeout_is_retried(monkeypatch):
    reader = JournalReader()
    reader.cursor = "c1"

    def boom(*a, **k):
        raise subprocess.TimeoutExpired("journalctl", 20)

    monkeypatch.setattr(subprocess, "run", boom)
    assert reader.read_new() == [] and reader.available

    def missing(*a, **k):
        raise FileNotFoundError("journalctl")

    monkeypatch.setattr(subprocess, "run", missing)
    assert reader.read_new() == [] and not reader.available


def test_container_log_overflow_skips_ahead(monkeypatch):
    reader = logwatch.ContainerLogReader()
    assert reader.read_new("/x.sock", CID, 100.0) == []

    def too_big(self, path, max_bytes):
        raise ApiError("response over limit")

    monkeypatch.setattr(logwatch.ContainerApi, "get_raw", too_big)
    assert reader.read_new("/x.sock", CID, 200.0) == []
    assert reader._since[CID] == 200.0


def test_watcher_applies_reloaded_config(watcher):
    _step(watcher)
    assert "docker:api" in watcher.apps
    stop = threading.Event()
    reloads = iter([Config.from_dict({"apps": {"docker:api": {"ignore": True}}})])

    def reload():
        stop.set()  # one cycle is enough
        return next(reloads, None)

    watcher.run(stop, reload=reload)
    assert "docker:api" not in watcher.apps
