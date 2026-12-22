"""Keep the agent's own credentials out of tool output (opt-in: HOLMES_PROTECT_SECRETS=true).

Bash and script tools run as the same OS user as the Holmes server, so anything the server
can read, an auto-approved `grep`/`tail`/`jq` can read too: the LLM API key and other keys in
the server's environment, and the token in its kubeconfig. Tool output goes to the LLM
provider, so those credentials would leave the host. Three layers, all enabled by the flag:

1. `tool_subprocess_env()`: tool subprocesses get the server's environment minus variables
   whose names look like credentials, so `echo $X` and `/proc/self/environ` show nothing.
2. `make_process_undumpable()`: the server marks itself non-dumpable, which makes
   `/proc/<server pid>/environ` (and /mem, /fd...) owned by root and unreadable to the tools.
3. `redact()`: tool results are scrubbed of the exact values of those credentials and of
   the kubeconfig's tokens, keys and passwords before they reach the LLM.

Layer 3 is a backstop for straightforward reads (e.g. `grep token $KUBECONFIG`); a determined
transformation of a file the server can read (splitting or re-encoding it) is not caught, which
is why a read-only kubeconfig identity is still recommended.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import logging
import os
import re
import threading
from typing import Any, Dict, FrozenSet, Optional, Tuple

import yaml

from holmes.common.env_vars import load_bool

PROTECT_SECRETS = load_bool("HOLMES_PROTECT_SECRETS", False)

REDACTED = "[REDACTED]"

# Variable names that hold credentials. Matched case-insensitively against the whole name.
_SENSITIVE_NAME = re.compile(
    r"(API_?KEY|ACCESS_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|PRIVATE_?KEY|SIGNING_?KEY"
    r"|CREDENTIAL|SESSION_?KEY|AUTH|DSN|^CERTIFICATE$|_KEY$)",
    re.IGNORECASE,
)
# Values too short or too generic to redact safely (would mangle normal output).
_MIN_SECRET_LEN = 8
_NOT_SECRET_VALUES = frozenset({"true", "false", "none", "null", "dummy", "changeme"})

# kubeconfig user fields that carry credentials.
_KUBECONFIG_SECRET_FIELDS = ("token", "client-key-data", "client-certificate-data", "password")

_PR_SET_DUMPABLE = 4


def is_sensitive_name(name: str) -> bool:
    return bool(_SENSITIVE_NAME.search(name))


def _passthrough() -> FrozenSet[str]:
    """Credential variables that tools genuinely need (e.g. AWS keys for `aws eks get-token`),
    from HOLMES_PROTECT_SECRETS_PASSTHROUGH="AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY".
    They stay in tool environments; their values are still redacted from tool output."""
    raw = os.environ.get("HOLMES_PROTECT_SECRETS_PASSTHROUGH", "")
    return frozenset(n.strip() for n in raw.split(",") if n.strip())


def tool_subprocess_env() -> Optional[Dict[str, str]]:
    """Environment for tool subprocesses: None (inherit) unless protection is enabled."""
    if not PROTECT_SECRETS:
        return None
    keep = _passthrough()
    return {k: v for k, v in os.environ.items() if k in keep or not is_sensitive_name(k)}


def make_process_undumpable() -> bool:
    """prctl(PR_SET_DUMPABLE, 0): /proc/<this pid>/* becomes root-owned, so child tools running
    as the same user can't read this process's environment or memory. Linux only."""
    if not PROTECT_SECRETS:
        return False
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        if libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE) failed")
    except (OSError, AttributeError) as e:
        logging.warning("HOLMES_PROTECT_SECRETS: could not make the server non-dumpable: %s", e)
        return False
    return True


def _usable(value: str) -> bool:
    value = value.strip()
    return len(value) >= _MIN_SECRET_LEN and value.lower() not in _NOT_SECRET_VALUES


def _kubeconfig_secrets(path: str) -> FrozenSet[str]:
    try:
        with open(path) as f:
            config = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError):
        return frozenset()
    found = set()
    for user in config.get("users") or []:
        fields = (user or {}).get("user") or {}
        for field in _KUBECONFIG_SECRET_FIELDS:
            value = fields.get(field)
            if isinstance(value, str) and _usable(value):
                found.add(value.strip())
    return frozenset(found)


class _SecretCache:
    """Secret values, refreshed when the kubeconfig file changes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._kube_key: Optional[Tuple[str, float]] = None
        self._kube_secrets: FrozenSet[str] = frozenset()

    def values(self) -> Tuple[str, ...]:
        env_secrets = {v.strip() for k, v in os.environ.items() if is_sensitive_name(k) and _usable(v)}
        kubeconfig = os.environ.get("KUBECONFIG") or os.path.expanduser("~/.kube/config")
        paths = [p for p in kubeconfig.split(os.pathsep) if p]
        with self._lock:
            try:
                key = (kubeconfig, max(os.stat(p).st_mtime for p in paths if os.path.exists(p)))
            except ValueError:  # no kubeconfig file exists
                key = (kubeconfig, 0.0)
            if key != self._kube_key:
                secrets: set = set()
                for p in paths:
                    secrets |= _kubeconfig_secrets(p)
                self._kube_secrets = frozenset(secrets)
                self._kube_key = key
            kube_secrets = self._kube_secrets
        # Longest first, so a secret that contains another is replaced whole.
        return tuple(sorted(env_secrets | kube_secrets, key=len, reverse=True))


_cache = _SecretCache()


def redact(data: Any) -> Any:
    """Replace known secret values in tool output.

    Strings and the string leaves of dicts, lists and tuples are scrubbed in place. Any other
    object is checked through str(); if that contains a secret, the redacted string is
    returned instead of the object."""
    if not PROTECT_SECRETS or data is None:
        return data
    secrets = _cache.values()
    if not secrets:
        return data
    return _redact(data, secrets)


def _redact(data: Any, secrets: Tuple[str, ...]) -> Any:
    if isinstance(data, str):
        for secret in secrets:
            if secret in data:
                data = data.replace(secret, REDACTED)
        return data
    if isinstance(data, dict):
        return {k: _redact(v, secrets) for k, v in data.items()}
    if isinstance(data, list):
        return [_redact(v, secrets) for v in data]
    if isinstance(data, tuple):
        return tuple(_redact(v, secrets) for v in data)
    if isinstance(data, (int, float, bool)):
        return data
    text = str(data)
    if any(secret in text for secret in secrets):
        return _redact(text, secrets)
    return data
