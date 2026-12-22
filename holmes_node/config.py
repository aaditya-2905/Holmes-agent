"""Agent configuration: rule defaults, per-app overrides, log overrides.

The file is JSON (stdlib only) at $HOLMES_NODE_CONFIG or
~/.config/holmes-node/config.json. It is optional; missing keys use the
defaults below. Later the control plane writes it through ``config.set``,
which validates log paths against the local policy.

Example:
{
  "rules": {"host_memory": {"threshold": 85}},
  "apps": {
    "docker:checkout-api": {"rules": {"app_memory_limit": {"threshold": 95}}},
    "systemd:system:backup.service": {"ignore": true}
  },
  "logs": {
    "systemd:system:billing.service": {"add": ["/srv/billing/logs/*.log"], "disable": []}
  }
}
"""

from __future__ import annotations

import copy
import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from holmes_node.policy import is_log_override_allowed

# Threshold rules: fire when ``metric op threshold`` holds for ``for_seconds``,
# resolve when it has stayed past ``resolve_threshold`` for ``resolve_for_seconds``.
DEFAULT_RULES: Dict[str, Dict[str, Any]] = {
    # host
    "host_memory": {"scope": "host", "metric": "mem_used_pct", "threshold": 80, "for_seconds": 120,
                    "resolve_threshold": 75, "resolve_for_seconds": 300, "severity": "high"},
    "host_cpu": {"scope": "host", "metric": "cpu_pct", "threshold": 90, "for_seconds": 180,
                 "resolve_threshold": 80, "resolve_for_seconds": 300, "severity": "medium"},
    "host_memory_pressure": {"scope": "host", "metric": "psi_memory", "threshold": 20, "for_seconds": 60,
                             "resolve_threshold": 5, "resolve_for_seconds": 300, "severity": "high"},
    "host_io_pressure": {"scope": "host", "metric": "psi_io", "threshold": 40, "for_seconds": 180,
                         "resolve_threshold": 15, "resolve_for_seconds": 300, "severity": "medium"},
    "host_swap": {"scope": "host", "metric": "swap_used_pct", "threshold": 80, "for_seconds": 300,
                  "resolve_threshold": 60, "resolve_for_seconds": 600, "severity": "medium"},
    "disk_space": {"scope": "disk", "metric": "used_pct", "threshold": 90, "for_seconds": 60,
                   "resolve_threshold": 85, "resolve_for_seconds": 300, "severity": "high"},
    "disk_inodes": {"scope": "disk", "metric": "inodes_used_pct", "threshold": 90, "for_seconds": 60,
                    "resolve_threshold": 85, "resolve_for_seconds": 300, "severity": "high"},
    # per app
    "app_memory_limit": {"scope": "app", "metric": "mem_limit_pct", "threshold": 90, "for_seconds": 60,
                         "resolve_threshold": 80, "resolve_for_seconds": 300, "severity": "high"},
    "app_cpu": {"scope": "app", "metric": "cpu_host_pct", "threshold": 80, "for_seconds": 300,
                "resolve_threshold": 60, "resolve_for_seconds": 300, "severity": "medium"},
    "app_memory_pressure": {"scope": "app", "metric": "psi_memory", "threshold": 30, "for_seconds": 60,
                            "resolve_threshold": 5, "resolve_for_seconds": 300, "severity": "high"},
    # events (fire immediately)
    "oom_kill": {"scope": "event", "severity": "critical", "cooldown_seconds": 300},
    "container_died": {"scope": "event", "severity": "high", "cooldown_seconds": 300},
    "app_restarted": {"scope": "event", "severity": "medium", "cooldown_seconds": 300},
    "unit_failed": {"scope": "event", "severity": "high", "cooldown_seconds": 300},
    "restart_loop": {"scope": "event", "severity": "critical", "restarts": 3, "window_seconds": 600,
                     "resolve_for_seconds": 900},
    "error_burst": {"scope": "event", "severity": "high", "min_per_minute": 10, "baseline_factor": 5,
                    "resolve_for_seconds": 300},
}


def default_path() -> str:
    env = os.environ.get("HOLMES_NODE_CONFIG")
    if env:
        return env
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "holmes-node", "config.json")


def default_state_dir() -> str:
    env = os.environ.get("HOLMES_NODE_STATE")
    if env:
        return env
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "holmes-node")


class ConfigError(ValueError):
    pass


@dataclass
class Config:
    rules: Dict[str, Dict[str, Any]] = field(default_factory=lambda: copy.deepcopy(DEFAULT_RULES))
    apps: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    logs: Dict[str, Dict[str, List[str]]] = field(default_factory=dict)
    sample_interval: float = 10.0
    inventory_interval: float = 300.0
    history_seconds: int = 3600
    retention_days: int = 7
    retention_bytes: int = 500 * 1024 * 1024

    def rule(self, name: str, app_id: Optional[str] = None) -> Dict[str, Any]:
        merged = dict(self.rules.get(name, {}))
        if app_id:
            merged.update(((self.apps.get(app_id) or {}).get("rules") or {}).get(name, {}))
        return merged

    def ignored(self, app_id: str) -> bool:
        return bool((self.apps.get(app_id) or {}).get("ignore"))

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Config":
        cfg = cls()
        for name, override in (data.get("rules") or {}).items():
            if name not in cfg.rules:
                raise ConfigError(f"unknown rule {name!r}; known: {', '.join(sorted(cfg.rules))}")
            if not isinstance(override, dict):
                raise ConfigError(f"rule {name!r} must be an object")
            cfg.rules[name].update(override)
        cfg.apps = dict(data.get("apps") or {})
        for app_id, entry in cfg.apps.items():
            for name in ((entry or {}).get("rules") or {}):
                if name not in cfg.rules:
                    raise ConfigError(f"app {app_id!r}: unknown rule {name!r}")
        cfg.logs = {}
        for app_id, entry in (data.get("logs") or {}).items():
            add = [str(p) for p in (entry or {}).get("add", [])]
            for p in add:
                if not is_log_override_allowed(p):
                    raise ConfigError(
                        f"app {app_id!r}: log path {p!r} is refused: it must be a log file or a pattern "
                        "of log files (*.log, *.out, *.err, or inside a log/ or logs/ folder) under an "
                        "allowed folder, and not a credential file"
                    )
            cfg.logs[app_id] = {"add": add, "disable": [str(p) for p in (entry or {}).get("disable", [])]}
        for key in ("sample_interval", "inventory_interval", "history_seconds", "retention_days", "retention_bytes"):
            if key in data:
                setattr(cfg, key, type(getattr(cfg, key))(data[key]))
        if cfg.sample_interval < 2:
            raise ConfigError("sample_interval must be at least 2 seconds")
        return cfg


def load(path: Optional[str] = None) -> Config:
    path = path or default_path()
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return Config()
    except ValueError as e:
        raise ConfigError(f"{path}: invalid JSON: {e}") from e
    return Config.from_dict(data)
