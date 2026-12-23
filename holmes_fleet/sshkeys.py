"""The control plane's own SSH key, and pinning each server's host key.

Host keys are pinned under an alias (``holmes-fleet-<name>``), not under the
address, so a server keeps its identity when its IP changes and two servers
can never share a pin. Only the key the operator confirmed is pinned.
"""

from __future__ import annotations

import base64
import hashlib
import os
import subprocess
from dataclasses import dataclass
from typing import List, Optional

KEY_ORDER = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512",
             "ssh-rsa")
KEY_NAMES = {"ssh-ed25519": "ED25519", "ssh-rsa": "RSA", "rsa-sha2-512": "RSA"}


class SshKeyError(Exception):
    pass


@dataclass
class HostKey:
    key_type: str
    blob: str

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.blob)

    @property
    def label(self) -> str:
        return KEY_NAMES.get(self.key_type, "ECDSA" if self.key_type.startswith("ecdsa") else self.key_type)


def fingerprint(blob: str) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")


def alias(name: str) -> str:
    return f"holmes-fleet-{name}"


def ensure_key(key_path: str) -> str:
    """Create the control plane key on first use; returns the public key line."""
    if not os.path.exists(key_path):
        os.makedirs(os.path.dirname(key_path), mode=0o700, exist_ok=True)
        try:
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "holmes-control-plane", "-f", key_path],
                check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
            )
        except FileNotFoundError as e:
            raise SshKeyError("ssh-keygen is not installed (package openssh-client)") from e
        except subprocess.CalledProcessError as e:
            raise SshKeyError(f"ssh-keygen failed: {e.stderr.decode(errors='replace').strip()}") from e
    os.chmod(key_path, 0o600)
    with open(key_path + ".pub") as f:
        return f.read().strip()


def scan(host: str, port: int, timeout: int = 10) -> List[HostKey]:
    """The host keys a server presents, best type first. Nothing is trusted yet."""
    try:
        proc = subprocess.run(
            ["ssh-keyscan", "-T", str(timeout), "-p", str(port), "-t", "ed25519,ecdsa,rsa", "--", host],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout + 10,
        )
    except FileNotFoundError as e:
        raise SshKeyError("ssh-keyscan is not installed (package openssh-client)") from e
    except subprocess.TimeoutExpired as e:
        raise SshKeyError(f"{host}:{port} did not answer within {timeout}s") from e
    keys = parse_scan(proc.stdout.decode("utf-8", "replace"))
    if not keys:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise SshKeyError(f"could not get a host key from {host}:{port}" + (f" ({detail[-1]})" if detail else "")
                        + "; is SSH running there and reachable from here?")
    return keys


def parse_scan(text: str) -> List[HostKey]:
    keys = []
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 3 and parts[1] in KEY_ORDER:
            try:
                base64.b64decode(parts[2], validate=True)
            except ValueError:
                continue
            keys.append(HostKey(parts[1], parts[2]))
    keys.sort(key=lambda k: KEY_ORDER.index(k.key_type))
    return keys


def pick(keys: List[HostKey], wanted: Optional[str] = None) -> Optional[HostKey]:
    """The key to pin: the one matching ``wanted`` (a fingerprint), else the best one."""
    if wanted:
        wanted = wanted.strip()
        if not wanted.startswith("SHA256:"):
            wanted = "SHA256:" + wanted
        return next((k for k in keys if k.fingerprint == wanted), None)
    return keys[0] if keys else None


def known_hosts_line(name: str, key: HostKey) -> str:
    return f"{alias(name)} {key.key_type} {key.blob}"
