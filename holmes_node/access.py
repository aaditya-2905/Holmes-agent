"""Who may connect: the control plane's key in ~/.ssh/authorized_keys.

Every line this writes is locked down by sshd itself:

    restrict,command="/home/holmes/.local/bin/holmes-node serve" ssh-ed25519 AAAA... holmes-control-plane

``restrict`` turns off shells, PTYs and every kind of forwarding; ``command``
means the key can only ever start ``holmes-node serve``, whatever the client
asks for. With ``--ca`` the line trusts any key the control plane's SSH CA
signs (``cert-authority``); ``--from`` limits the source addresses.
No sshd_config change and no root are needed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import shlex
import struct
import sys
from dataclasses import dataclass
from typing import List, Optional, Tuple

MARKER = "holmes-control-plane"
KEY_TYPES = (
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
)
_FROM = re.compile(r"^[A-Za-z0-9.:/*?!,_-]{1,500}$")


class AccessError(ValueError):
    pass


@dataclass
class AllowedKey:
    key_type: str
    fingerprint: str
    ca: bool
    source: Optional[str]


def authorized_keys_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".ssh", "authorized_keys")


def parse_public_key(text: str) -> Tuple[str, str]:
    """``ssh-ed25519 AAAA... comment`` (or the path of a .pub file) -> (type, base64 blob)."""
    text = text.strip()
    if text and os.path.isfile(text):
        with open(text) as f:
            text = f.read().strip()
    parts = text.split()
    if len(parts) < 2 or parts[0] not in KEY_TYPES:
        raise AccessError(
            "expected a public key such as 'ssh-ed25519 AAAA... comment' (the .pub file, never the private key)"
        )
    key_type, blob = parts[0], parts[1]
    try:
        raw = base64.b64decode(blob, validate=True)
        (length,) = struct.unpack(">I", raw[:4])
        inner = raw[4 : 4 + length].decode("ascii")
    except (binascii.Error, struct.error, UnicodeDecodeError) as e:
        raise AccessError("the public key is damaged (its base64 part does not decode)") from e
    if inner != key_type:
        raise AccessError(f"the key says {key_type} but its data is a {inner} key")
    return key_type, blob


def fingerprint(blob: str) -> str:
    digest = hashlib.sha256(base64.b64decode(blob)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def default_command() -> Optional[str]:
    """The installed launcher, as the forced command for sshd to run."""
    candidates = [os.path.abspath(sys.argv[0])] if os.path.basename(sys.argv[0]) == "holmes-node" else []
    candidates.append(os.path.join(os.path.expanduser("~"), ".local", "bin", "holmes-node"))
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def key_line(key_type: str, blob: str, launcher: str, ca: bool = False, source: Optional[str] = None) -> str:
    if any(c in launcher for c in '"\\\n') or not os.path.isabs(launcher):
        raise AccessError(f"cannot use {launcher!r} as the forced command (absolute path without quotes needed)")
    options = (["cert-authority"] if ca else []) + ["restrict", f'command="{shlex.quote(launcher)} serve"']
    if source:
        if not _FROM.match(source):
            raise AccessError("--from must be addresses or patterns such as 203.0.113.7,10.0.0.0/8")
        options.append(f'from="{source}"')
    return f"{','.join(options)} {key_type} {blob} {MARKER}"


def _read(path: str) -> List[str]:
    try:
        with open(path) as f:
            return f.read().splitlines()
    except FileNotFoundError:
        return []


def _write(path: str, lines: List[str]) -> None:
    folder = os.path.dirname(path)
    if not os.path.isdir(folder):
        os.makedirs(folder, mode=0o700)
    os.chmod(folder, 0o700)
    tmp = path + ".holmes-tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("".join(line + "\n" for line in lines))
    os.replace(tmp, path)


def _blob_of(line: str) -> Optional[str]:
    """The base64 key of an authorized_keys line (options may contain quoted spaces)."""
    try:
        parts = shlex.split(line, comments=False, posix=True)
    except ValueError:
        parts = line.split()
    for i, part in enumerate(parts[:-1]):
        if part in KEY_TYPES:
            return parts[i + 1]
    return None


def _ours(line: str) -> bool:
    return line.rstrip().endswith(" " + MARKER)


def authorize(key: str, launcher: str, ca: bool = False, source: Optional[str] = None,
              path: Optional[str] = None) -> str:
    """Add (or update) the control plane's key. Returns "added", "updated" or "unchanged"."""
    path = path or authorized_keys_path()
    key_type, blob = parse_public_key(key)
    line = key_line(key_type, blob, launcher, ca, source)
    lines = _read(path)
    result = "added"
    kept = []
    for existing in lines:
        if _blob_of(existing) != blob:
            kept.append(existing)
        elif not _ours(existing):
            raise AccessError(
                "this key already logs in to this account with a normal shell; give the control plane "
                "its own key (ssh-keygen -t ed25519 -f holmes-control-plane)"
            )
        else:
            result = "unchanged" if existing == line else "updated"
    if result != "unchanged":
        _write(path, kept + [line])
    return result


def revoke(key: str, path: Optional[str] = None) -> int:
    """Remove the control plane's key ("all": every key this tool added). Returns how many."""
    path = path or authorized_keys_path()
    lines = _read(path)
    if key == "all":
        keep = [line for line in lines if not _ours(line)]
    else:
        _, blob = parse_public_key(key)
        keep = [line for line in lines if not (_ours(line) and _blob_of(line) == blob)]
    removed = len(lines) - len(keep)
    if removed:
        _write(path, keep)
    return removed


def allowed_keys(path: Optional[str] = None) -> List[AllowedKey]:
    out = []
    for line in _read(path or authorized_keys_path()):
        if not _ours(line):
            continue
        blob = _blob_of(line)
        if not blob:
            continue
        key_type = next((t for t in KEY_TYPES if f" {t} {blob}" in line), "?")
        options = line.split(f" {key_type} {blob}", 1)[0]
        source = re.search(r'from="([^"]*)"', options)
        out.append(AllowedKey(key_type, fingerprint(blob), "cert-authority" in options,
                              source.group(1) if source else None))
    return out
