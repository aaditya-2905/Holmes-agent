"""Local path policy: which files the agent may ever read.

The server enforces this itself, so neither the control plane nor a
compromised investigation can make the agent read credentials. Every log
path, whether discovered or sent by the control plane, goes through
``is_path_allowed``.
"""

from __future__ import annotations

import fnmatch
import os
import posixpath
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


# Configuration the AI may read (tools.py: read_file, find_files, list_dir): the folders above, plus /etc and
# systemd's own unit folders, and where common /etc links point (os-release, resolv.conf). The OS still decides
# too: the agent never runs as root, so it reads only what its user can read.
CONFIG_ROOTS: Tuple[str, ...] = DEFAULT_ALLOWED_ROOTS + (
    "/etc", "/usr/lib/systemd", "/lib/systemd", "/usr/lib/os-release", "/run/systemd/resolve")

# Under /etc, on top of DENY_PATTERNS: keys and connection secrets that don't look like it by name.
CONFIG_DENY: Tuple[str, ...] = DENY_PATTERNS + (
    "/etc/ssh/ssh_host_*_key",
    "/etc/ssl/private/*",
    "/etc/pki/*/private/*",
    "/etc/letsencrypt/accounts/*",
    "/etc/letsencrypt/keys/*",
    "/etc/ipsec.d/private/*",
    "/etc/wireguard/*",
    "/etc/openvpn/*",
    "/etc/networkmanager/system-connections/*",  # Wi-Fi and VPN passwords (paths are matched lowercased)
    "/etc/ppp/*",
    "/etc/security/opasswd",
    "/etc/rancher/*",
    "/etc/kubernetes/*.conf",
    "/etc/kubernetes/pki/*",
    "/etc/mysql/debian.cnf",
    "/var/lib/rancher/*",
    "*.keytab",
    "*htpasswd*",
    "*htdigest*",
    "*.keyring",
    "*.keys",
    "*sasl_passwd*",
    "*userlist.txt",
    "*/token",
    "*node-token",
    "*/smbpasswd",
    "*/passwd.client",
)

# Read whole, these are data rather than configuration: listed, never shown.
DATA_DENY: Tuple[str, ...] = ("*.sql", "*.dump", "*.csv", "*.tsv", "*.db", "*.sqlite", "*.sqlite3", "*.mdb",
                              "*.ldif")


def _password_file(path: str) -> bool:
    """Files named like passwd hold passwords (htpasswd.users, sasl_passwd), except the world-readable user list."""
    return any("passwd" in os.path.basename(p).lower() and p not in ("/etc/passwd", "/etc/passwd-")
               for p in {os.path.normpath(path), os.path.realpath(path)})


def is_config_allowed(path: str) -> bool:
    """True if a configuration file or folder may be looked at (folders listed, files read)."""
    return is_path_allowed(path, CONFIG_ROOTS, CONFIG_DENY) and not _password_file(path)


def is_config_readable(path: str) -> bool:
    """True if a file's content may be shown: configuration, not credentials or data."""
    return is_path_allowed(path, CONFIG_ROOTS, CONFIG_DENY + DATA_DENY)


# Inside a container (tools.py: container_files, container_file), read through the runtime's archive API. A
# container's files are its own, so any folder may be listed, but the same credentials stay refused, plus where
# orchestrators put secrets. These paths are the container's: they are never resolved on the server.
CONTAINER_DENY: Tuple[str, ...] = CONFIG_DENY + (
    "/run/secrets", "/run/secrets/*", "/var/run/secrets", "/var/run/secrets/*", "/proc", "/sys", "/dev",
)


def is_container_path_allowed(path: str, content: bool = False, folder: bool = False) -> bool:
    """True if a path inside a container may be listed (or, with content, shown). ``folder``: also refuse a folder
    whose files would all be refused (like ~/.ssh)."""
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or len(path) > 1024:
        return False
    if path != "/" and (posixpath.normpath(path) != path or path.startswith("//")):
        return False  # "..", "//", "/./" or a trailing slash: one spelling per path, so the patterns can't be dodged
    deny = CONTAINER_DENY + (DATA_DENY if content else ())
    if _denied(path, deny) or (folder and _denied(path.rstrip("/") + "/x", deny)):
        return False
    base = posixpath.basename(path).lower()
    return "passwd" not in base or path in ("/etc/passwd", "/etc/passwd-")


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
