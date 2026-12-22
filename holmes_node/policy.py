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
