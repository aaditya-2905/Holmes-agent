"""UI users and their sessions. Standard library only.

Users are added from the command line (``./fleet user add NAME``); the UI has no
sign-up page. Approvers (``./fleet user approver NAME``) are the only users who can let
the AI carry out a fix on a server. Passwords are stored as PBKDF2-SHA256 hashes. A session is a random
token in an HttpOnly cookie; the store keeps only its SHA-256, so a copy of the
database can't be used to log in. Sessions end after 12 h without use, after 7
days at most, and when the user is removed or changes password.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from typing import Any, List, Optional

from holmes_fleet.store import Store, StoreError

ITERATIONS = 600_000
NAME = re.compile(r"^[a-z0-9][a-z0-9._@-]{0,63}$")
MIN_PASSWORD = 8
MAX_PASSWORD = 1024
IDLE = 12 * 3600
LIFETIME = 7 * 86400
SEEN_EVERY = 60  # don't write on every request


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def hash_password(password: str, iterations: Optional[int] = None) -> str:
    rounds = iterations or ITERATIONS
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
    return f"pbkdf2_sha256${rounds}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, rounds, salt, digest = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        computed = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(rounds))
        return hmac.compare_digest(computed, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


# Checked when the user doesn't exist, so a wrong name takes as long as a wrong password.
_DUMMY: List[str] = []


def _dummy() -> str:
    if not _DUMMY:
        _DUMMY.append(hash_password(secrets.token_hex(16)))
    return _DUMMY[0]


def check_password_rules(password: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise StoreError(f"use at least {MIN_PASSWORD} characters")
    if len(password) > MAX_PASSWORD:
        raise StoreError(f"use at most {MAX_PASSWORD} characters")


# ------------------------------------------------------------------ users


def add(store: Store, name: str, password: str, now: Optional[float] = None) -> None:
    if not NAME.match(name):
        raise StoreError("user names use lowercase letters, digits, '.', '_', '-' and '@' (e.g. alice)")
    check_password_rules(password)
    hashed = hash_password(password)
    with store.tx() as db:
        if db.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
            raise StoreError(f"there is already a user named {name}; to change the password: user password {name}")
        db.execute("INSERT INTO users (name, password, created_at) VALUES (?,?,?)", (name, hashed, now or time.time()))


def set_password(store: Store, name: str, password: str) -> None:
    check_password_rules(password)
    hashed = hash_password(password)
    with store.tx() as db:
        if db.execute("UPDATE users SET password=? WHERE name=?", (hashed, name)).rowcount == 0:
            raise StoreError(f"no user named {name!r}")
        db.execute("DELETE FROM sessions WHERE user=?", (name,))  # logged out everywhere


def remove(store: Store, name: str) -> None:
    with store.tx() as db:
        if db.execute("DELETE FROM users WHERE name=?", (name,)).rowcount == 0:
            raise StoreError(f"no user named {name!r}")
        db.execute("DELETE FROM sessions WHERE user=?", (name,))


def set_approver(store: Store, name: str, on: bool = True) -> None:
    """Approvers are the only users who can let the AI change a server (holmes_fleet/plans.py)."""
    with store.tx() as db:
        if db.execute("UPDATE users SET approver=? WHERE name=?", (1 if on else 0, name)).rowcount == 0:
            raise StoreError(f"no user named {name!r}")


def is_approver(store: Store, name: Optional[str]) -> bool:
    return bool(name) and bool(store.query("SELECT 1 FROM users WHERE name=? AND approver=1", (name,)))


def approvers(store: Store) -> List[str]:
    return [r["name"] for r in store.query("SELECT name FROM users WHERE approver=1 ORDER BY name")]


def listing(store: Store) -> List[Any]:
    return store.query("SELECT u.name, u.created_at, u.last_login_at, u.approver, "
                       "(SELECT COUNT(*) FROM sessions s WHERE s.user=u.name) AS sessions FROM users u ORDER BY name")


def count(store: Store) -> int:
    return store.query("SELECT COUNT(*) AS n FROM users")[0]["n"]


def check_login(store: Store, name: str, password: str) -> bool:
    rows = store.query("SELECT password FROM users WHERE name=?", (name,)) if NAME.match(name or "") else []
    if not rows:
        verify_password(password, _dummy())
        return False
    return verify_password(password, rows[0]["password"])


# --------------------------------------------------------------- sessions


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_session(store: Store, name: str, now: Optional[float] = None) -> str:
    """Start a session; returns the token for the cookie."""
    now = now or time.time()
    token = secrets.token_urlsafe(32)
    with store.tx() as db:
        db.execute("DELETE FROM sessions WHERE seen_at < ? OR created_at < ?", (now - IDLE, now - LIFETIME))
        db.execute("INSERT INTO sessions VALUES (?,?,?,?)", (_digest(token), name, now, now))
        db.execute("UPDATE users SET last_login_at=? WHERE name=?", (now, name))
    return token


def session_user(store: Store, token: Optional[str], now: Optional[float] = None) -> Optional[str]:
    """The user a cookie belongs to, or None (expired, logged out, or the user was removed)."""
    if not token or len(token) > 200:
        return None
    now = now or time.time()
    rows = store.query("SELECT s.user, s.created_at, s.seen_at FROM sessions s JOIN users u ON u.name=s.user "
                       "WHERE s.token=?", (_digest(token),))
    if not rows:
        return None
    row = rows[0]
    if now - row["seen_at"] > IDLE or now - row["created_at"] > LIFETIME:
        end_session(store, token)
        return None
    if now - row["seen_at"] > SEEN_EVERY:
        with store.tx() as db:
            db.execute("UPDATE sessions SET seen_at=? WHERE token=?", (now, _digest(token)))
    return row["user"]


def end_session(store: Store, token: Optional[str]) -> None:
    if token:
        with store.tx() as db:
            db.execute("DELETE FROM sessions WHERE token=?", (_digest(token),))
