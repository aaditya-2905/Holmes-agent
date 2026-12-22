"""Local path policy: which files the agent may ever read.

The server enforces this itself, so neither the control plane nor a
compromised investigation can make the agent read credentials. Every log
path, whether discovered or sent by the control plane, goes through
``is_path_allowed``.
"""

from __future__ import annotations

import fnmatch
import os
from typing import Iterable, Sequence, Tuple

DEFAULT_ALLOWED_ROOTS: Tuple[str, ...] = (
    "/var/log",
    "/opt",
    "/srv",
    "/home",
    "/var/lib",
    "/var/www",
    "/usr/local",
    "/tmp",
    "/run/log",
)

# Matched against the full real path and against the basename.
DENY_PATTERNS: Tuple[str, ...] = (
    "/etc/shadow*",
    "/etc/gshadow*",
    "/etc/sudoers*",
    "/root/*",
    "*/.ssh/*",
    "*/.gnupg/*",
    "*/.aws/*",
    "*/.kube/*",
    "*/.docker/config.json",
    "*/.config/gcloud/*",
    "*/.netrc",
    "*/.pgpass",
    "*/.my.cnf",
    "*/.git-credentials",
    "*/.vault-token",
    "*/.npmrc",
    "*/.pypirc",
    "*/.s3cfg",
    "*/.boto",
    "*/.config/gh/*",
    "*/.config/rclone/*",
    "*/.config/containers/auth.json",
    "*/.terraform.d/*",
    "*_history",
    ".*_history",
    "*/.lesshst",
    "*kubeconfig*",
    "*.htpasswd",
    ".htpasswd",
    "*.ovpn",
    # container definitions include their environment variables
    "*/config.v2.json",
    "*/hostconfig.json",
    "*/userdata/config.json",
    "*/containers/auth.json",
    "*.key",
    "*.pem",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "*.env",
    ".env",
    ".env.*",
    "*secret*",
    "*credential*",
    "*password*",
    "*.kdbx",
    "/proc/*",
    "/sys/*",
    "/dev/*",
)


def _denied(path: str, deny: Iterable[str]) -> bool:
    base = os.path.basename(path)
    lowered = path.lower()
    for pattern in deny:
        if fnmatch.fnmatchcase(lowered, pattern) or fnmatch.fnmatchcase(
            base.lower(), pattern
        ):
            return True
    return False


def is_path_allowed(
    path: str,
    allowed_roots: Sequence[str] = DEFAULT_ALLOWED_ROOTS,
    deny: Sequence[str] = DENY_PATTERNS,
) -> bool:
    """True if ``path`` may be read as a log file.

    The path is resolved (symlinks, ``..``) before checking, so a link from
    /var/log/app.log to /etc/shadow is refused. Relative paths are refused.
    """
    if not path or not os.path.isabs(path) or "\x00" in path:
        return False
    real = os.path.realpath(path)
    for candidate in {os.path.normpath(path), real}:
        if _denied(candidate, deny):
            return False
        if not any(
            candidate == root or candidate.startswith(root.rstrip("/") + "/")
            for root in allowed_roots
        ):
            return False
    return True


def is_glob_allowed(
    pattern: str,
    allowed_roots: Sequence[str] = DEFAULT_ALLOWED_ROOTS,
    deny: Sequence[str] = DENY_PATTERNS,
) -> bool:
    """True if a glob's fixed prefix lies under an allowed root.

    Each match is still checked with ``is_path_allowed`` when expanded.
    """
    if not pattern or not os.path.isabs(pattern) or "\x00" in pattern:
        return False
    if ".." in pattern.split("/"):
        return False
    prefix = pattern.split("*", 1)[0].split("?", 1)[0].split("[", 1)[0]
    prefix_dir = prefix if prefix.endswith("/") else os.path.dirname(prefix)
    if _denied(pattern, deny):
        return False
    return any(
        prefix_dir.rstrip("/") == root.rstrip("/")
        or prefix_dir.startswith(root.rstrip("/") + "/")
        for root in allowed_roots
    )


_LOG_SUFFIXES = (".log", ".out", ".err")


def is_log_override_allowed(path: str) -> bool:
    """For log paths added by hand or by the control plane: the general policy, and the path
    must look like a log (so an override can't point the agent at an arbitrary file)."""
    lowered = path.lower()
    parts = lowered.split("/")
    looks_like_log = lowered.endswith(_LOG_SUFFIXES) or lowered.endswith(".log*") or any(
        p in ("log", "logs") for p in parts[:-1]
    )
    if not looks_like_log:
        return False
    if any(c in path for c in "*?["):
        return is_glob_allowed(path)
    return is_path_allowed(path)
