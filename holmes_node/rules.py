"""Rule evaluation: sustained thresholds with hysteresis, and one-shot events.

A threshold rule fires only after its condition has held for ``for_seconds``,
and resolves only after the value has stayed on the other side of
``resolve_threshold`` for ``resolve_for_seconds``. That stops a value
hovering around the threshold from opening and closing alerts every minute.
"""

from __future__ import annotations

import hashlib
import itertools
import os
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class Subject:
    kind: str  # host | disk | app
    id: str  # "host", a mount point, or an app id
    name: str


@dataclass
class Signal:
    rule: str
    status: str  # firing | resolved | event
    severity: str
    subject: Subject
    message: str
    ts: float
    value: Optional[float] = None
    threshold: Optional[float] = None
    details: Dict[str, Any] = field(default_factory=dict)
    # set by the spool / watcher
    id: str = ""
    seq: int = 0
    evidence: Optional[str] = None
    repeat_of: Optional[str] = None

    @property
    def fingerprint(self) -> str:
        return f"{self.rule}:{self.subject.kind}:{self.subject.id}"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d


_ID_COUNTER = itertools.count()
_ID_SALT = os.urandom(8).hex()


def new_signal_id(sig: Signal) -> str:
    """Unique per signal, even for two signals of the same rule in the same cycle."""
    raw = f"{sig.fingerprint}|{sig.status}|{sig.ts:.6f}|{_ID_SALT}|{next(_ID_COUNTER)}"
    return time.strftime("%Y%m%dT%H%M%S", time.gmtime(sig.ts)) + "-" + hashlib.sha1(raw.encode()).hexdigest()[:10]


@dataclass
class _Track:
    state: str = "ok"  # ok | pending | firing | resolving
    since: float = 0.0
    peak: Optional[float] = None


class ThresholdEvaluator:
    def __init__(self) -> None:
        self._tracks: Dict[Tuple[str, str], _Track] = {}

    def firing(self) -> List[Tuple[str, str]]:
        return [k for k, t in self._tracks.items() if t.state in ("firing", "resolving")]

    def update(
        self, rule_name: str, rule: Dict[str, Any], subject: Subject, value: Optional[float], now: float
    ) -> Optional[Signal]:
        if not rule.get("enabled", True) or value is None:
            return None
        key = (rule_name, f"{subject.kind}:{subject.id}")
        t = self._tracks.setdefault(key, _Track())
        threshold = float(rule["threshold"])
        resolve_at = float(rule.get("resolve_threshold", threshold))
        breach = value > threshold
        clear = value < resolve_at

        if t.state == "ok":
            if breach:
                t.state, t.since, t.peak = "pending", now, value
        elif t.state == "pending":
            if not breach:
                t.state = "ok"
            else:
                t.peak = max(t.peak or value, value)
                if now - t.since >= float(rule.get("for_seconds", 0)):
                    t.state = "firing"
                    return Signal(
                        rule_name, "firing", rule.get("severity", "medium"), subject,
                        f"{rule.get('metric', rule_name)} is {value:g} (> {threshold:g} for {int(now - t.since)}s)",
                        now, value, threshold, {"pending_since": t.since},
                    )
        elif t.state == "firing":
            t.peak = max(t.peak or value, value)
            if clear:
                t.state, t.since = "resolving", now
        elif t.state == "resolving":
            if not clear:
                t.state = "firing"
            elif now - t.since >= float(rule.get("resolve_for_seconds", 0)):
                peak = t.peak
                self._tracks[key] = _Track()
                return Signal(
                    rule_name, "resolved", rule.get("severity", "medium"), subject,
                    f"{rule.get('metric', rule_name)} back to {value:g} (< {resolve_at:g}); peak {peak:g}",
                    now, value, threshold, {"peak": peak},
                )
        return None

    def drop_subject(self, kind: str, subject_id: str) -> List[str]:
        """Forget a subject that no longer exists; returns the rules that were firing for it."""
        firing = []
        for key in [k for k in self._tracks if k[1] == f"{kind}:{subject_id}"]:
            if self._tracks[key].state in ("firing", "resolving"):
                firing.append(key[0])
            del self._tracks[key]
        return firing

    def subjects(self, kind: str) -> List[str]:
        prefix = kind + ":"
        return sorted({k[1][len(prefix):] for k in self._tracks if k[1].startswith(prefix)})


class Cooldown:
    """Event rules: the first event of a fingerprint gets evidence; repeats inside
    the cooldown are still recorded but point at the first one."""

    def __init__(self) -> None:
        self._last: Dict[str, Tuple[float, str]] = {}

    def check(self, sig: Signal, cooldown_seconds: float) -> Optional[str]:
        prev = self._last.get(sig.fingerprint)
        if prev and sig.ts - prev[0] < cooldown_seconds:
            return prev[1]
        return None

    def record(self, sig: Signal) -> None:
        self._last[sig.fingerprint] = (sig.ts, sig.id)


class RestartLoopDetector:
    def __init__(self) -> None:
        self._restarts: Dict[str, List[float]] = {}
        self._firing: Dict[str, float] = {}

    def forget(self, app_id: str) -> bool:
        """Drop an app; True if it had a restart loop open."""
        self._restarts.pop(app_id, None)
        return self._firing.pop(app_id, None) is not None

    def restarted(self, app_id: str, now: float, count: int = 1) -> None:
        self._restarts.setdefault(app_id, []).extend([now] * max(count, 1))

    def evaluate(self, rule: Dict[str, Any], subject: Subject, now: float) -> Optional[Signal]:
        if not rule.get("enabled", True):
            return None
        window = float(rule.get("window_seconds", 600))
        times = [t for t in self._restarts.get(subject.id, []) if now - t <= max(window, float(rule.get("resolve_for_seconds", 900)))]
        self._restarts[subject.id] = times
        recent = [t for t in times if now - t <= window]
        if subject.id not in self._firing:
            if len(recent) >= int(rule.get("restarts", 3)):
                self._firing[subject.id] = now
                return Signal(
                    "restart_loop", "firing", rule.get("severity", "critical"), subject,
                    f"{subject.name} restarted {len(recent)} times in {int(window)}s", now,
                    float(len(recent)), float(rule.get("restarts", 3)),
                )
        else:
            last = times[-1] if times else self._firing[subject.id]
            if now - last >= float(rule.get("resolve_for_seconds", 900)):
                del self._firing[subject.id]
                return Signal(
                    "restart_loop", "resolved", rule.get("severity", "critical"), subject,
                    f"{subject.name} has not restarted for {int(now - last)}s", now,
                )
        return None


class ErrorBurstDetector:
    """Per-app error counts per minute against the app's own recent baseline."""

    def __init__(self) -> None:
        self._minutes: Dict[str, Dict[int, int]] = {}
        self._firing: Dict[str, float] = {}
        self._quiet_since: Dict[str, float] = {}

    def forget(self, app_id: str) -> bool:
        """Drop an app; True if it had an error burst open."""
        self._minutes.pop(app_id, None)
        self._quiet_since.pop(app_id, None)
        return self._firing.pop(app_id, None) is not None

    def add(self, app_id: str, count: int, now: float) -> None:
        if count <= 0:
            return
        minute = int(now // 60)
        buckets = self._minutes.setdefault(app_id, {})
        buckets[minute] = buckets.get(minute, 0) + count

    def rate(self, app_id: str, now: float) -> Tuple[int, float]:
        """Errors in the last 60 s, and the average per minute over the hour before that."""
        minute = int(now // 60)
        buckets = self._minutes.get(app_id, {})
        for m in [m for m in buckets if m < minute - 62]:
            del buckets[m]
        frac = (now % 60) / 60.0
        current = buckets.get(minute, 0) + int(round(buckets.get(minute - 1, 0) * (1 - frac)))
        history = [buckets.get(m, 0) for m in range(minute - 61, minute - 1)]
        baseline = sum(history) / 60.0
        return current, baseline

    def evaluate(self, rule: Dict[str, Any], subject: Subject, now: float, samples: List[str]) -> Optional[Signal]:
        if not rule.get("enabled", True):
            return None
        current, baseline = self.rate(subject.id, now)
        minimum = int(rule.get("min_per_minute", 10))
        factor = float(rule.get("baseline_factor", 5))
        burst = current >= minimum and current >= factor * max(baseline, 1.0)
        if subject.id not in self._firing:
            if burst:
                self._firing[subject.id] = now
                self._quiet_since.pop(subject.id, None)
                return Signal(
                    "error_burst", "firing", rule.get("severity", "high"), subject,
                    f"{subject.name}: {current} error lines in the last minute (usual {baseline:.1f}/min)",
                    now, float(current), float(minimum), {"baseline_per_minute": round(baseline, 2), "samples": samples[-20:]},
                )
        else:
            if current < minimum / 2:
                quiet = self._quiet_since.setdefault(subject.id, now)
                if now - quiet >= float(rule.get("resolve_for_seconds", 300)):
                    del self._firing[subject.id]
                    del self._quiet_since[subject.id]
                    return Signal(
                        "error_burst", "resolved", rule.get("severity", "high"), subject,
                        f"{subject.name}: errors back to {current}/min", now, float(current),
                    )
            else:
                self._quiet_since.pop(subject.id, None)
        return None
