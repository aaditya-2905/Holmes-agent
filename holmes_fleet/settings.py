"""Changing a server's agent config from the UI, one small change at a time.

A change is a patch, not a whole file, so two engineers changing different
rules don't overwrite each other: the puller reads the server's current file,
applies the patch and writes it back through the agent's ``config.set``, which
checks it again against the server's own policy. The control plane checks it
first too, so a mistake is reported at once instead of after a round trip.

Patches:
  {"op": "rule", "rule": "host_memory", "app": null, "values": {"threshold": 85, "for_seconds": null}}
      change a rule's settings for the whole server, or (with "app") for one app; null = back to the default
  {"op": "rule", "rule": "app_cpu", "app": "docker:api", "reset": true}
      every setting of that rule back to the default
  {"op": "ignore", "app": "docker:api", "value": true}                no alerts for this app (false: alerts again)
  {"op": "log_add", "app": "docker:api", "path": "/srv/api/logs/*.log"}  read more logs for this app
  {"op": "log_remove", "app": "docker:api", "path": "/srv/api/logs/*.log"}  stop reading an added path
  {"op": "log_disable", "app": "docker:api", "ref": "...", "value": true}   turn a found source off (false: on)
"""

from __future__ import annotations

import copy
import json
import math
from typing import Any, Dict, List, Optional

from holmes_node.config import DEFAULT_RULES, Config, ConfigError

MAX_STATE_JSON = 256 * 1024
MAX_PATH = 1024

# for people: what each setting means, as the UI shows it
_WORDS = {
    "threshold": "fires above {v:g}", "for_seconds": "for {d}", "resolve_threshold": "clears below {v:g}",
    "resolve_for_seconds": "clears after {d}", "cooldown_seconds": "repeats within {d} are counted, not alerted",
    "restarts": "{v:g} restarts", "window_seconds": "within {d}", "min_per_minute": "at least {v:g} error lines a minute",
    "baseline_factor": "{v:g}x the usual rate", "severity": "severity {v}",
}


class ChangeError(ValueError):
    pass


def _app(value: Any, required: bool = True) -> Optional[str]:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not 0 < len(value) <= 256 or not value.isprintable() or " " in value:
        raise ChangeError("which app? (its id, e.g. docker:checkout-api)")
    return value


def _object(holder: Dict[str, Any], key: str) -> Dict[str, Any]:
    value = holder.setdefault(key, {})
    if not isinstance(value, dict):
        raise ChangeError(f"the config file on the server has {key!r} in an unexpected shape; fix it there first")
    return value


def _paths(entry: Dict[str, Any], key: str) -> List[str]:
    value = entry.get(key, [])
    if not isinstance(value, list):
        raise ChangeError(f"the config file on the server has logs.{key} in an unexpected shape; fix it there first")
    return list(value)


def apply(raw: Any, patch: Any, defaults: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The config file after the patch. Raises ChangeError if the patch, or the result, is not valid."""
    if not isinstance(patch, dict):
        raise ChangeError("a change is a JSON object")
    defaults = defaults if isinstance(defaults, dict) and defaults else DEFAULT_RULES
    new: Dict[str, Any] = copy.deepcopy(raw) if isinstance(raw, dict) else {}
    op = patch.get("op")
    if op == "rule":
        rule = patch.get("rule")
        if not isinstance(rule, str) or rule not in defaults:
            raise ChangeError(f"there is no rule {rule!r}")
        app = _app(patch.get("app"), required=False)
        if app:
            holder = _object(_object(_object(new, "apps"), app), "rules")
        else:
            holder = _object(new, "rules")
        current = holder.get(rule) or {}
        if not isinstance(current, dict):
            raise ChangeError(f"the config file on the server has rule {rule!r} in an unexpected shape")
        current = dict(current)
        if patch.get("reset") is True:
            current = {}
        else:
            values = patch.get("values")
            if not isinstance(values, dict) or not values:
                raise ChangeError("nothing to change")
            for key, value in values.items():
                if value is None:
                    current.pop(key, None)
                elif isinstance(value, float) and not math.isfinite(value):  # NaN never compares: it never fires
                    raise ChangeError(f"{key} must be a real number, got {value!r}")
                else:
                    current[key] = value
        if current:
            holder[rule] = current
        else:
            holder.pop(rule, None)
    elif op == "ignore":
        app = _app(patch.get("app"))
        value = patch.get("value")
        if not isinstance(value, bool):
            raise ChangeError("value is true (no alerts for this app) or false (alerts again)")
        entry = _object(_object(new, "apps"), app)
        if value:
            entry["ignore"] = True
        else:
            entry.pop("ignore", None)
    elif op in ("log_add", "log_remove", "log_disable"):
        app = _app(patch.get("app"))
        entry = _object(_object(new, "logs"), app)
        add, disable = _paths(entry, "add"), _paths(entry, "disable")
        if op in ("log_add", "log_remove"):
            path = patch.get("path")
            if not isinstance(path, str) or not path.strip() or len(path) > MAX_PATH:
                raise ChangeError("which file or pattern? (e.g. /srv/billing/logs/*.log)")
            path = path.strip()
            if op == "log_add" and path not in add:
                add.append(path)
            elif op == "log_remove":
                if path not in add:
                    raise ChangeError(f"{path} was not added from here, so there is nothing to remove")
                add.remove(path)
        else:
            ref = patch.get("ref")
            value = patch.get("value")
            if not isinstance(ref, str) or not ref or len(ref) > MAX_PATH or not isinstance(value, bool):
                raise ChangeError("which log source, and off (true) or back on (false)?")
            if value and ref not in disable:
                disable.append(ref)
            elif not value and ref in disable:
                disable.remove(ref)
        entry.pop("add", None)
        entry.pop("disable", None)
        if add:
            entry["add"] = add
        if disable:
            entry["disable"] = disable
    else:
        raise ChangeError("op is rule, ignore, log_add, log_remove or log_disable")
    _tidy(new)
    check(new, defaults)
    return new


def _tidy(cfg: Dict[str, Any]) -> None:
    """Drop what became empty, so the file stays as small as someone would write it by hand."""
    apps, logs = cfg.get("apps"), cfg.get("logs")
    for app, entry in list(apps.items()) if isinstance(apps, dict) else []:
        if isinstance(entry, dict) and "rules" in entry and not entry["rules"]:
            del entry["rules"]
        if entry == {}:
            del apps[app]
    for app, entry in list(logs.items()) if isinstance(logs, dict) else []:
        if entry == {}:
            del logs[app]
    for key in ("rules", "apps", "logs"):
        if cfg.get(key) == {}:
            del cfg[key]


def effective(cfg: Dict[str, Any], defaults: Dict[str, Any], rule: str, app: Optional[str] = None) -> Dict[str, Any]:
    merged = dict(defaults.get(rule) or {})
    merged.update((cfg.get("rules") or {}).get(rule) or {})
    if app:
        merged.update((((cfg.get("apps") or {}).get(app) or {}).get("rules") or {}).get(rule) or {})
    return merged


def check(cfg: Dict[str, Any], defaults: Optional[Dict[str, Any]] = None) -> None:
    """What the agent checks, plus: an alert must clear below where it fires, or it would flap."""
    defaults = defaults or DEFAULT_RULES
    try:
        Config.from_dict(cfg)
    except ConfigError as e:
        raise ChangeError(str(e)) from None
    except (AttributeError, TypeError, ValueError) as e:
        raise ChangeError(f"the config would not be valid: {e}") from None
    apps = [None] + list(cfg.get("apps") or {})
    for rule, spec in defaults.items():
        if not isinstance(spec, dict) or "threshold" not in spec or "resolve_threshold" not in spec:
            continue
        for app in apps:
            merged = effective(cfg, defaults, rule, app)
            if merged["resolve_threshold"] > merged["threshold"]:
                where = f" for {app}" if app else ""
                raise ChangeError(f"{rule.replace('_', ' ')}{where}: it must clear at or below where it fires "
                                  f"(fires above {merged['threshold']:g}, clears below {merged['resolve_threshold']:g})")


def _duration(seconds: Any) -> str:
    seconds = float(seconds)
    if seconds < 90:
        return f"{seconds:g} s"
    if seconds < 7200:
        return f"{seconds / 60:g} min"
    return f"{seconds / 3600:g} h"


def describe(patch: Dict[str, Any]) -> str:
    """One line for people: what the change does."""
    op = patch.get("op")
    app = patch.get("app")
    if op == "rule":
        name = str(patch.get("rule", "")).replace("_", " ")
        where = f"{name} for {app}" if app else f"{name} (whole server)"
        if patch.get("reset"):
            return f"{where}: back to the default"
        parts = []
        for key, value in (patch.get("values") or {}).items():
            if value is None:
                parts.append(f"{key.replace('_', ' ')} back to the default")
            elif key == "enabled":
                parts.append("on" if value else "off")
            elif key in _WORDS and isinstance(value, (int, float, str)) and not isinstance(value, bool):
                try:
                    parts.append(_WORDS[key].format(v=value, d=_duration(value) if key.endswith("seconds") else ""))
                except (ValueError, TypeError):
                    parts.append(f"{key} {value}")
            else:
                parts.append(f"{key} {value}")
        return f"{where}: {', '.join(parts)}"
    if op == "ignore":
        return f"{app}: no alerts" if patch.get("value") else f"{app}: alerts again"
    if op == "log_add":
        return f"{app}: also read {patch.get('path')}"
    if op == "log_remove":
        return f"{app}: stop reading {patch.get('path')}"
    if op == "log_disable":
        return f"{app}: {'turn off' if patch.get('value') else 'turn back on'} log source {patch.get('ref')}"
    return str(op)


def _actions(raw: Any) -> Optional[Dict[str, Any]]:
    """What the server allows the AI to restart (holmes_node/actions.py); None from agents before 0.3.0."""
    if not isinstance(raw, dict):
        return None
    containers = raw.get("restart_containers")
    if containers != "all":
        containers = [str(c)[:128] for c in containers[:200]] if isinstance(containers, list) else []
    units = raw.get("restart_units")
    return {"restart_containers": containers,
            "restart_units": [str(u)[:200] for u in units[:200]] if isinstance(units, list) else [],
            "problem": str(raw["problem"])[:500] if raw.get("problem") else None,
            "file": str(raw.get("file") or "")[:200]}


def clean_state(state: Any) -> Dict[str, Any]:
    """The agent's config.get answer, checked before it is stored (servers are not trusted)."""
    if not isinstance(state, dict):
        return {"config": {}, "remote_changes": False, "path": "", "defaults": {},
                "error": "the agent's answer to config.get was not understood"}
    config = state.get("config") if isinstance(state.get("config"), dict) else {}
    defaults = state.get("defaults") if isinstance(state.get("defaults"), dict) else {}
    out = {
        "config": config,
        "remote_changes": state.get("remote_changes") is not False,
        "path": str(state.get("path") or "")[:500],
        "error": str(state["error"])[:2000] if state.get("error") else None,
        "defaults": {k: v for k, v in defaults.items() if isinstance(k, str) and isinstance(v, dict)},
        "actions": _actions(state.get("actions")),
    }
    if len(json.dumps(out, default=str)) > MAX_STATE_JSON:
        return {"config": {}, "remote_changes": False, "path": out["path"], "defaults": {},
                "error": "the config file on the server is too large to show here (over 256 KB)"}
    return out
