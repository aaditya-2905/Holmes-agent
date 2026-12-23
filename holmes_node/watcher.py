"""The always-on loop: sample, detect, capture evidence, spool.

Every ``sample_interval`` seconds (10 by default):
  1. sample the host and every app's cgroup
  2. check container and unit state for crashes, restarts, failures, OOM kills
  3. read new log lines and count errors per app
  4. evaluate the rules; for each new problem capture evidence and spool a signal
  5. add the "after" logs to evidence captured two minutes earlier

The full inventory (apps and log sources) is refreshed every
``inventory_interval`` seconds, or sooner when a new container shows up.
Rules apply to apps (role "app") and to the host; OS services are not
alerted on individually, but they still count towards host rules.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from holmes_node.cgroups import CgroupReader
from holmes_node.config import Config, apply_log_overrides
from holmes_node.containers import ApiError, ContainerApi, ContainerInfo
from holmes_node.discovery import Discovery
from holmes_node.evidence import EvidenceCollector, HistoryBuffer
from holmes_node.logwatch import LogWatcher
from holmes_node.metrics import AppSample, AppSampler, HostSample, HostSampler
from holmes_node.models import App, Inventory
from holmes_node.rules import (
    Cooldown,
    ErrorBurstDetector,
    RestartLoopDetector,
    Signal,
    Subject,
    ThresholdEvaluator,
    new_signal_id,
)
from holmes_node.spool import Spool
from holmes_node.systemd import Systemd

log = logging.getLogger("holmes_node.watcher")

AFTER_SECONDS = 120
# A container's cgroup can vanish before its OOM is seen there, and Docker may
# report OOMKilled a cycle later than the kernel counter moves. Host-level OOM
# kills wait this long for an app to claim them before being reported as
# "outside watched apps".
OOM_ATTRIBUTION_SECONDS = 30
MAX_CAPTURES_PER_CYCLE = 5
PRUNE_EVERY = 3600

HOST_RULES = ("host_memory", "host_cpu", "host_memory_pressure", "host_io_pressure", "host_swap")
DISK_RULES = ("disk_space", "disk_inodes")
APP_RULES = ("app_memory_limit", "app_cpu", "app_memory_pressure")

# The usage snapshot in status.json (the control plane shows it): the latest
# figures, and the last hour as one averaged point a minute.
TREND_STEP = 60
TREND_POINTS = 60
USAGE_HOST_KEYS = ("cpu_pct", "mem_used_pct", "mem_total_bytes", "mem_available_bytes", "swap_used_pct", "load1",
                   "psi_cpu", "psi_memory", "psi_io")
MAX_USAGE_DISKS = 24


def _r(value: Any) -> Any:
    return round(value, 1) if isinstance(value, float) else value


@dataclass
class _AppState:
    state: str
    restart_count: Optional[int]
    oom_killed: bool = False
    finished_at: Optional[str] = None
    active_state: Optional[str] = None
    seen_at: float = 0.0


class Watcher:
    def __init__(
        self,
        config: Config,
        spool: Spool,
        discovery: Optional[Discovery] = None,
        host_sampler: Optional[HostSampler] = None,
        cgroups: Optional[CgroupReader] = None,
        systemd: Optional[Systemd] = None,
        logwatch: Optional[LogWatcher] = None,
        evidence: Optional[EvidenceCollector] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self.spool = spool
        self.clock = clock
        self.cgroups = cgroups or CgroupReader()
        self.systemd = systemd or Systemd()
        self.discovery = discovery or Discovery(cgroups=self.cgroups, systemd=self.systemd)
        self.host_sampler = host_sampler or HostSampler(clock=clock)
        self.app_sampler = AppSampler(self.cgroups, clock=clock)
        self.logwatch = logwatch or LogWatcher()
        self.evidence = evidence or EvidenceCollector()
        self.history = HistoryBuffer(config.history_seconds, config.sample_interval)
        self.thresholds = ThresholdEvaluator()
        self.cooldown = Cooldown()
        self.loops = RestartLoopDetector()
        self.bursts = ErrorBurstDetector()
        self.inventory: Optional[Inventory] = None
        self.apps: Dict[str, App] = {}
        self._inventory_at = 0.0
        self._inventory_due = True
        self._prev: Dict[str, _AppState] = {}
        self._host_oom: Optional[int] = None
        self._app_oom: Dict[str, int] = {}
        self._pending_host_oom: List[Tuple[float, int]] = []
        # [ts, app id, unclaimed count, source] for app OOM kills, matched against host OOMs
        self._oom_claims: List[list] = []
        self._unknown_containers: set = set()
        self._after: List[Tuple[float, Signal, Optional[str]]] = []
        self._host_subject = Subject("host", "host", "host")
        self._pruned_at = 0.0
        self.last_cycle: Dict[str, object] = {}
        self._last_host: Optional[HostSample] = None
        self._last_apps: Dict[str, AppSample] = {}
        self._trend: Deque[Tuple[float, Optional[float], Optional[float]]] = deque(
            maxlen=int(TREND_STEP * TREND_POINTS / max(config.sample_interval, 1)) + 1)
        self.running = False  # True inside run(); "holmes-node" uses the pid to tell if it's alive

    # ---------------------------------------------------------- inventory

    def refresh_inventory(self, now: float) -> List[Signal]:
        """Re-discover apps. Returns "resolved" signals for alerts on apps that are gone."""
        inv = self.discovery.inventory()
        for app in inv.apps:
            apply_log_overrides(self.config, app)
        old = self.apps
        self.inventory = inv
        self.apps = {a.id: a for a in inv.apps if not self.config.ignored(a.id)}
        self._inventory_at = now
        self._inventory_due = False
        keep = set(self.apps)
        self.app_sampler.forget(keep)
        self.history.forget(keep)
        log.info("inventory: %d apps (%d watched)", len(inv.apps), len(self._watched()))
        signals = []
        for app_id in sorted(set(old) - keep):
            gone = old[app_id]
            signals += self._gone(Subject("app", app_id, gone.name), now, "no longer exists on this server")
            self._prev.pop(app_id, None)
            self._app_oom.pop(app_id, None)
        return signals

    def _gone(self, subject: Subject, now: float, why: str) -> List[Signal]:
        """Close every alert still open for a subject that disappeared."""
        rules = self.thresholds.drop_subject(subject.kind, subject.id)
        if subject.kind == "app":
            if self.loops.forget(subject.id):
                rules.append("restart_loop")
            if self.bursts.forget(subject.id):
                rules.append("error_burst")
        return [
            Signal(rule, "resolved", self.config.rule(rule).get("severity", "medium"), subject,
                   f"{subject.name} {why}; closing the alert", now, details={"reason": "subject_gone"})
            for rule in rules
        ]

    def _watched(self) -> List[App]:
        return [a for a in self.apps.values() if a.role == "app"]

    # ------------------------------------------------------------- state

    def _container_states(self) -> Dict[str, ContainerInfo]:
        sockets = set()
        for app in self.apps.values():
            for s in app.log_sources:
                if s.kind == "container":
                    sockets.add(s.ref.partition(":")[2].rpartition(":")[0])
        out: Dict[str, ContainerInfo] = {}
        for sock in sockets:
            api = ContainerApi(sock)
            try:
                api.probe()
                for c in api.containers():
                    out[c.id] = c
            except ApiError as e:
                log.warning("container state: %s", e)
        return out

    def _unit_states(self) -> Dict[str, Dict[str, str]]:
        system = [a.unit for a in self._watched() if a.runtime == "systemd" and a.unit]
        user = [
            a.unit for a in self._watched()
            if a.runtime == "systemd-user" and a.unit and a.id.startswith(f"systemd:user:{os.getuid()}:")
        ]
        states = {f"systemd:system:{u}": p for u, p in self.systemd.show(system).items()} if system else {}
        if user:
            for u, p in self.systemd.show(user, user=True).items():
                states[f"systemd:user:{os.getuid()}:{u}"] = p
        return states

    def check_state(self, now: float) -> List[Signal]:
        signals: List[Signal] = []
        containers = self._container_states()
        # A container no app accounts for means something new started: re-discover. Ids
        # that stay unaccounted for after that (ignored apps, extra containers inside a
        # unit) must not trigger a re-discovery on every cycle.
        all_apps = self.inventory.apps if self.inventory else []
        known_ids = {a.container_id for a in all_apps if a.container_id}
        unknown = {cid for cid in containers if cid not in known_ids}
        if unknown - self._unknown_containers:
            self._inventory_due = True
        self._unknown_containers = unknown
        units = self._unit_states()

        for app in self._watched():
            subject = Subject("app", app.id, app.name)
            prev = self._prev.get(app.id)
            cur: Optional[_AppState] = None
            container = containers.get(app.container_id) if app.kind == "container" and app.container_id else None
            if container is not None:
                c = container
                cur = _AppState(c.state, c.restart_count, c.oom_killed, c.finished_at, seen_at=now)
                app.state, app.restart_count, app.exit_code = c.state, c.restart_count, c.exit_code
                if prev:
                    new_finish = c.finished_at and c.finished_at != prev.finished_at
                    if prev.state == "running" and c.state in ("exited", "dead") and (c.exit_code or c.oom_killed):
                        signals.append(Signal(
                            "container_died", "event", "", subject,
                            f"{app.name} stopped with exit code {c.exit_code}{' (OOM killed)' if c.oom_killed else ''}",
                            now, float(c.exit_code or 0), details={"exit_code": c.exit_code, "oom_killed": c.oom_killed},
                        ))
                    if c.oom_killed and new_finish:
                        signals.append(Signal(
                            "oom_kill", "event", "", subject, f"{app.name} was killed by the OOM killer", now,
                            details={"source": "container_runtime", "finished_at": c.finished_at},
                        ))
            elif app.unit and app.id in units:
                p = units[app.id]
                restarts = _int(p.get("NRestarts"))
                cur = _AppState(p.get("SubState") or "", restarts, active_state=p.get("ActiveState"), seen_at=now)
                app.state, app.restart_count = cur.state, restarts
                if prev and p.get("ActiveState") == "failed" and prev.active_state != "failed":
                    signals.append(Signal(
                        "unit_failed", "event", "", subject,
                        f"{app.unit} entered the failed state (result {p.get('Result', '?')}, exit status {p.get('ExecMainStatus', '?')})",
                        now, details={"result": p.get("Result"), "exit_status": p.get("ExecMainStatus")},
                    ))
            if cur is None:
                continue
            if prev and prev.restart_count is not None and cur.restart_count is not None and cur.restart_count > prev.restart_count:
                delta = cur.restart_count - prev.restart_count
                self.loops.restarted(app.id, now, delta)  # clean or not: a worker that keeps exiting is a loop
                exits = self._exits(container, prev.seen_at, now) if container is not None else None
                restarted = self._restart_signal(app, subject, delta, cur.restart_count, exits, now)
                if restarted:
                    signals.append(restarted)
            self._prev[app.id] = cur
            loop = self.loops.evaluate(self.config.rule("restart_loop", app.id), subject, now)
            if loop:
                signals.append(loop)
        return signals

    def _exits(self, c: ContainerInfo, since: float, now: float) -> Optional[List[Tuple[str, Optional[int]]]]:
        """How the container stopped since the last check (die / oom events), or None if the runtime won't say."""
        until = now + 1
        try:
            return ContainerApi(c.socket).exits(c.id, max(since - 5, until - 3599), until)
        except ApiError as e:
            log.warning("exit codes of %s: %s", c.name, e)
            return None

    @staticmethod
    def _restart_signal(app: App, subject: Subject, delta: int, total: int,
                        exits: Optional[List[Tuple[str, Optional[int]]]], now: float) -> Optional[Signal]:
        """A restart is news unless every exit behind it was clean (code 0, no OOM): a worker that stops itself
        on a timer and is started again (queue:work --max-time) is doing its job. Unknown exits are news."""
        codes = [code for kind, code in exits if kind == "die"][-delta:] if exits is not None else []
        oom = exits is not None and any(kind == "oom" for kind, _ in exits)
        if exits is not None and len(codes) >= delta and all(code == 0 for code in codes) and not oom:
            log.info("%s restarted %d time(s) after exiting cleanly (code 0): not alerted", app.name, delta)
            return None
        known = [str(c) for c in codes if c is not None]
        after = f", after exit code {', '.join(known)}" if known else ""
        return Signal(
            "app_restarted", "event", "", subject,
            f"{app.name} restarted {delta} time(s) (total {total}){after}", now, float(total),
            details={"exit_codes": codes} if exits is not None else {},
        )

    # ----------------------------------------------------------- sampling

    def sample(self, now: float) -> List[Signal]:
        signals: List[Signal] = []
        host = self.host_sampler.sample()
        self.history.add_host(host.to_dict())
        self._last_host = host
        self._last_apps = {}
        self._trend.append((now, host.cpu_pct, host.mem_used_pct))
        host_subject = Subject("host", "host", (self.inventory.host.get("hostname") if self.inventory else "host") or "host")
        for name in HOST_RULES:
            rule = self.config.rule(name)
            sig = self.thresholds.update(name, rule, host_subject, getattr(host, rule["metric"], None), now)
            if sig:
                signals.append(sig)
        mounts = {d.mount for d in host.disks}
        for mount in self.thresholds.subjects("disk"):
            if mount not in mounts:
                signals += self._gone(Subject("disk", mount, mount), now, "is no longer mounted")
        for disk in host.disks:
            subject = Subject("disk", disk.mount, f"{disk.mount} ({disk.device})")
            for name in DISK_RULES:
                rule = self.config.rule(name)
                sig = self.thresholds.update(name, rule, subject, getattr(disk, rule["metric"], None), now)
                if sig:
                    sig.details["free_bytes"] = disk.free_bytes
                    signals.append(sig)
        if host.oom_kills_total is not None:
            prev, self._host_oom = self._host_oom, host.oom_kills_total
            if prev is not None and host.oom_kills_total > prev:
                self._pending_host_oom.append((now, host.oom_kills_total - prev))
        self._host_subject = host_subject

        for app in self._watched():
            if not app.cgroup:
                continue
            s = self.app_sampler.sample(app.id, app.cgroup)
            if s.memory_bytes is None and s.cpu_usage_missing():
                continue  # cgroup is gone (container exited); inventory will catch up
            self.history.add_app(app.id, s.to_dict())
            self._last_apps[app.id] = s
            subject = Subject("app", app.id, app.name)
            for name in APP_RULES:
                rule = self.config.rule(name, app.id)
                sig = self.thresholds.update(name, rule, subject, getattr(s, rule["metric"], None), now)
                if sig:
                    signals.append(sig)
            if s.oom_kills is not None:
                prev_oom = self._app_oom.get(app.id)
                self._app_oom[app.id] = s.oom_kills
                if prev_oom is not None and s.oom_kills > prev_oom:
                    signals.append(Signal(
                        "oom_kill", "event", "", subject,
                        f"{s.oom_kills - prev_oom} process(es) in {app.name} killed by the OOM killer", now,
                        float(s.oom_kills), details={"source": "cgroup", "count": s.oom_kills - prev_oom},
                    ))
        return signals

    @staticmethod
    def merge_app_ooms(signals: List[Signal]) -> List[Signal]:
        """The cgroup counter and the container runtime can report the same OOM kill in one
        cycle; keep one signal per app (the cgroup one, which has the exact count)."""
        out: List[Signal] = []
        seen: Dict[str, Signal] = {}
        for sig in signals:
            if sig.rule == "oom_kill" and sig.subject.kind == "app":
                first = seen.get(sig.subject.id)
                if first is not None:
                    first.details.setdefault("also_reported_by", []).append(sig.details.get("source"))
                    continue
                seen[sig.subject.id] = sig
            out.append(sig)
        return out

    def _claim_oom(self, sig: Signal, now: float) -> None:
        source = sig.details.get("source")
        count = max(1, int(sig.details.get("count", 1)))
        recent = [c for c in self._oom_claims if c[1] == sig.subject.id and abs(c[0] - now) <= OOM_ATTRIBUTION_SECONDS]
        if source == "container_runtime" and recent:
            return  # the cgroup counter already claimed this kill
        if source == "cgroup":
            for c in recent:
                if c[3] == "container_runtime":
                    self._oom_claims.remove(c)  # replace the runtime's guess with the exact count
        self._oom_claims.append([now, sig.subject.id, count, source])

    def attribute_ooms(self, signals: List[Signal], now: float) -> List[Signal]:
        """Report host OOM kills that no app claimed within OOM_ATTRIBUTION_SECONDS."""
        for sig in signals:
            if sig.rule == "oom_kill" and sig.subject.kind == "app":
                self._claim_oom(sig, now)
        out: List[Signal] = []
        still_pending = []
        for ts, count in self._pending_host_oom:
            # claims from shortly before or after the kernel counter moved
            for claim in self._oom_claims:
                if count <= 0:
                    break
                if claim[2] > 0 and abs(claim[0] - ts) <= OOM_ATTRIBUTION_SECONDS:
                    used = min(count, claim[2])
                    claim[2] -= used
                    count -= used
            if count <= 0:
                continue
            if now - ts < OOM_ATTRIBUTION_SECONDS:
                still_pending.append((ts, count))
                continue
            out.append(Signal(
                "oom_kill", "event", "", self._host_subject,
                f"the kernel OOM killer ran {count} time(s) outside watched apps", now,
                float(count), details={"source": "vmstat", "first_seen": ts},
            ))
        self._pending_host_oom = still_pending
        self._oom_claims = [c for c in self._oom_claims if now - c[0] <= 2 * OOM_ATTRIBUTION_SECONDS]
        return out

    def check_logs(self, now: float) -> List[Signal]:
        signals: List[Signal] = []
        counters = self.logwatch.poll(self._watched(), now)
        for app in self._watched():
            counter = counters.get(app.id)
            if counter:
                self.bursts.add(app.id, counter.count, now)
            sig = self.bursts.evaluate(
                self.config.rule("error_burst", app.id), Subject("app", app.id, app.name), now,
                list(counter.samples) if counter else [],
            )
            if sig:
                signals.append(sig)
        return signals

    # ---------------------------------------------------------- recording

    def record(self, signals: List[Signal], now: float) -> List[Signal]:
        captures = 0
        out = []
        for sig in signals:
            subject_app = self.apps.get(sig.subject.id) if sig.subject.kind == "app" else None
            rule = self.config.rule(sig.rule, subject_app.id if subject_app else None)
            if not sig.severity:
                sig.severity = rule.get("severity", "medium")
            if rule.get("enabled", True) is False:
                continue
            sig.id = new_signal_id(sig)
            if sig.status == "event":
                first = self.cooldown.check(sig, float(rule.get("cooldown_seconds", 300)))
                if first:
                    sig.repeat_of = first
            if sig.status in ("firing", "event") and not sig.repeat_of:
                if captures < MAX_CAPTURES_PER_CYCLE:
                    sig.evidence = self._capture(sig, subject_app)
                    captures += 1
                else:
                    sig.details["evidence_skipped"] = "too many signals in one cycle"
                if sig.status == "event":
                    self.cooldown.record(sig)
            self.spool.append(sig)
            log.warning("signal %s %s %s: %s", sig.severity, sig.status, sig.fingerprint, sig.message)
            out.append(sig)
        return out

    def _capture(self, sig: Signal, app: Optional[App]) -> Optional[str]:
        directory = self.spool.evidence_dir(sig.id, create=True)
        if not directory:
            return None
        try:
            self.evidence.capture(
                directory, sig, app, list(self.history.host),
                self.history.app(app.id) if app else [], phase="before",
            )
        except Exception:  # evidence must never stop the watcher
            log.exception("evidence capture failed for %s", sig.id)
        self._after.append((sig.ts + AFTER_SECONDS, sig, app.id if app else None))
        return sig.id

    def capture_after(self, now: float) -> None:
        due = [item for item in self._after if item[0] <= now]
        self._after = [item for item in self._after if item[0] > now]
        for _, sig, app_id in due:
            directory = self.spool.evidence_dir(sig.id)
            app = self.apps.get(app_id) if app_id else None
            if directory and app:
                try:
                    self.evidence.capture(directory, sig, app, [], [], phase="after")
                except Exception:
                    log.exception("after-capture failed for %s", sig.id)

    # -------------------------------------------------------------- cycle

    def cycle(self) -> List[Signal]:
        start = self.clock()
        signals: List[Signal] = []
        if self._inventory_due or start - self._inventory_at >= self.config.inventory_interval:
            signals += self.refresh_inventory(start)
        signals += self.sample(start)
        signals += self.check_state(start)
        signals = self.merge_app_ooms(signals)
        signals += self.attribute_ooms(signals, start)
        signals += self.check_logs(start)
        recorded = self.record(signals, start)
        self.capture_after(start)
        if start - self._pruned_at >= PRUNE_EVERY:
            self.spool.prune(self.config.retention_days, self.config.retention_bytes, start)
            self._pruned_at = start
        self.last_cycle = {
            "ts": start,
            "duration_seconds": round(self.clock() - start, 3),
            "apps_watched": len(self._watched()),
            "signals": len(recorded),
            "firing": [f"{r}:{s}" for r, s in self.thresholds.firing()],
            "seq": self.spool.seq,
            "pid": os.getpid() if self.running else None,
            "usage": self.usage(start),
        }
        self._write_status()
        return recorded

    def usage(self, now: float) -> Optional[Dict[str, Any]]:
        """What the server uses right now, per disk and per watched app, and the last hour's CPU and memory."""
        host = self._last_host
        if host is None:
            return None
        buckets: List[List[Tuple[Optional[float], Optional[float]]]] = [[] for _ in range(TREND_POINTS)]
        for ts, cpu, mem in self._trend:
            back = int((now - ts) // TREND_STEP)
            if 0 <= back < TREND_POINTS:
                buckets[TREND_POINTS - 1 - back].append((cpu, mem))

        def mean(values: List[Optional[float]]) -> Optional[float]:
            known = [v for v in values if v is not None]
            return round(sum(known) / len(known), 1) if known else None

        return {
            "ts": now,
            "host": {k: _r(getattr(host, k)) for k in USAGE_HOST_KEYS},
            "disks": [{k: _r(v) for k, v in asdict(d).items()} for d in host.disks[:MAX_USAGE_DISKS]],
            "apps": {app_id: {"cpu_pct": _r(s.cpu_host_pct), "memory_bytes": s.memory_bytes,
                              "mem_limit_pct": _r(s.mem_limit_pct)}
                     for app_id, s in self._last_apps.items()},
            "trend": {"step": TREND_STEP, "cpu_pct": [mean([c for c, _ in b]) for b in buckets],
                      "mem_used_pct": [mean([m for _, m in b]) for b in buckets]},
        }

    def _write_status(self) -> None:
        path = os.path.join(self.spool.dir, "status.json")
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.last_cycle, f)
        os.replace(tmp, path)

    def apply_config(self, config: Config) -> None:
        """Use a changed config from the next cycle on (log overrides and ignores need a re-scan)."""
        self.config = config
        self._inventory_due = True

    def run(self, stop: Optional[threading.Event] = None, reload: Optional[Callable[[], Optional[Config]]] = None) -> None:
        stop = stop or threading.Event()
        self.running = True
        while not stop.is_set():
            started = self.clock()
            if reload is not None:
                changed = reload()
                if changed is not None:
                    self.apply_config(changed)
            try:
                self.cycle()
            except Exception:
                log.exception("watch cycle failed")
            stop.wait(max(0.5, self.config.sample_interval - (self.clock() - started)))


def _int(value: Optional[str]) -> Optional[int]:
    try:
        return int(value) if value not in (None, "") else None
    except ValueError:
        return None
