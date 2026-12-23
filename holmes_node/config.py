"""Agent configuration: rule defaults, per-app overrides, log overrides.

The file is JSON (stdlib only) at $HOLMES_NODE_CONFIG or
~/.config/holmes-node/config.json. It is optional; missing keys use the
defaults below. Later the control plane writes it through ``config.set``,
which validates log paths against the local policy. A server admin can
forbid that with ``"remote_changes": false`` in this file.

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
import logging
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from holmes_node.models import App, LogSource
from holmes_node.policy import is_log_override_allowed

log = logging.getLogger("holmes_node.config")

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


SEVERITIES = ("low", "medium", "high", "critical")
_FIXED_KEYS = ("scope", "metric")


def _check_rule(where: str, name: str, override: Any) -> Dict[str, Any]:
    """A rule override may change only the rule's own settings, with values of the right type."""
    if not isinstance(override, dict):
        raise ConfigError(f"{where}rule {name!r} must be an object")
    default = DEFAULT_RULES[name]
    for key, value in override.items():
        if key == "enabled":
            if not isinstance(value, bool):
                raise ConfigError(f"{where}rule {name!r}: enabled must be true or false")
        elif key == "severity":
            if value not in SEVERITIES:
                raise ConfigError(f"{where}rule {name!r}: severity must be one of {', '.join(SEVERITIES)}")
        elif key in _FIXED_KEYS or key not in default:
            settable = sorted(k for k in default if k not in _FIXED_KEYS) + ["enabled"]
            raise ConfigError(f"{where}rule {name!r}: {key!r} can't be set; settable: {', '.join(settable)}")
        elif isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            raise ConfigError(f"{where}rule {name!r}: {key} must be a number of 0 or more")
    return override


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
    remote_changes: bool = True  # may the control plane change this file (config.set)?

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
        if not isinstance(data, dict):
            raise ConfigError("the config must be a JSON object")
        for name, override in (data.get("rules") or {}).items():
            if name not in cfg.rules:
                raise ConfigError(f"unknown rule {name!r}; known: {', '.join(sorted(cfg.rules))}")
            cfg.rules[name].update(_check_rule("", name, override))
        cfg.apps = _object(data, "apps")
        for app_id, entry in cfg.apps.items():
            if not isinstance(entry, dict):
                raise ConfigError(f"app {app_id!r} must be an object")
            if "ignore" in entry and not isinstance(entry["ignore"], bool):
                raise ConfigError(f"app {app_id!r}: ignore must be true or false")
            for name, override in _object(entry, "rules", f"app {app_id!r}: ").items():
                if name not in cfg.rules:
                    raise ConfigError(f"app {app_id!r}: unknown rule {name!r}")
                _check_rule(f"app {app_id!r}: ", name, override)
        cfg.logs = {}
        for app_id, entry in _object(data, "logs").items():
            if not isinstance(entry, dict):
                raise ConfigError(f"logs for {app_id!r} must be an object")
            for key in ("add", "disable"):
                if not isinstance(entry.get(key, []), list):
                    raise ConfigError(f"logs for {app_id!r}: {key} must be a list of paths")
            add = [str(p) for p in entry.get("add", [])]
            for p in add:
                if not is_log_override_allowed(p):
                    raise ConfigError(
                        f"app {app_id!r}: log path {p!r} is refused: it must be a log file or a pattern "
                        "of log files (*.log, *.out, *.err, or inside a log/ or logs/ folder) under an "
                        "allowed folder, and not a credential file"
                    )
            cfg.logs[app_id] = {"add": add, "disable": [str(p) for p in entry.get("disable", [])]}
        if "remote_changes" in data:
            if not isinstance(data["remote_changes"], bool):
                raise ConfigError("remote_changes must be true or false")
            cfg.remote_changes = data["remote_changes"]
        for key in ("sample_interval", "inventory_interval", "history_seconds", "retention_days", "retention_bytes"):
            if key in data:
                value = data[key]
                if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
                    raise ConfigError(f"{key} must be a number of 0 or more")
                setattr(cfg, key, type(getattr(cfg, key))(value))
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


def _object(data: Dict[str, Any], key: str, where: str = "") -> Dict[str, Any]:
    value = data.get(key) or {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where}{key} must be an object")
    return dict(value)


def read_raw(path: Optional[str] = None) -> Dict[str, Any]:
    """The config file as written (empty if there is none)."""
    try:
        with open(path or default_path()) as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except ValueError as e:
        raise ConfigError(f"{path or default_path()}: invalid JSON: {e}") from e
    return data if isinstance(data, dict) else {}


def save(data: Dict[str, Any], path: Optional[str] = None) -> Config:
    """Validate and write the config atomically (mode 0600). Raises ConfigError if invalid."""
    cfg = Config.from_dict(data)
    path = path or default_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)
    return cfg


class Reloader:
    """Called before each watch cycle: returns the new Config when the file changed, else None.
    An invalid file is reported and ignored, so a bad edit never stops the watcher."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path or default_path()
        self._stamp = self._stat()

    def _stat(self) -> Optional[tuple]:
        try:
            st = os.stat(self.path)
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size, st.st_ino)

    def __call__(self) -> Optional[Config]:
        stamp = self._stat()
        if stamp == self._stamp:
            return None
        self._stamp = stamp
        try:
            cfg = load(self.path)
        except ConfigError as e:
            log.error("config not reloaded, keeping the previous one: %s", e)
            return None
        log.info("config reloaded from %s", self.path)
        return cfg


def apply_log_overrides(config: Config, app: App) -> None:
    """Add and remove an app's log sources as the config says (each added path re-checked)."""
    override = config.logs.get(app.id)
    if not override:
        return
    disabled = set(override.get("disable", []))
    app.log_sources = [s for s in app.log_sources if s.ref not in disabled]
    for ref in override.get("add", []):
        is_glob = any(c in ref for c in "*?[")
        if not is_log_override_allowed(ref):
            log.warning("log override %s for %s refused by the local path policy", ref, app.id)
            continue
        readable = os.access(os.path.dirname(ref) if is_glob else ref, os.R_OK)
        app.log_sources.append(LogSource("glob" if is_glob else "file", ref, "override", readable))
