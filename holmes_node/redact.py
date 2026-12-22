"""Mask credentials in text before it is written to the spool or sent anywhere.

This runs on the server, so evidence never leaves it unmasked. The control
plane masks again (holmes/utils/secret_guard.py).
"""

from __future__ import annotations

import re
from typing import List, Pattern, Tuple

MASK = "[REDACTED]"

_KEY_WORDS = r"(?:PASS(?:WORD|WD)?|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH(?:ORIZATION)?|SESSION_?ID|COOKIE)"

_RULES: List[Tuple[Pattern[str], str]] = [
    # -----BEGIN ... PRIVATE KEY----- blocks
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
        "-----BEGIN PRIVATE KEY-----" + MASK + "-----END PRIVATE KEY-----",
    ),
    # Authorization: Bearer xxx / Basic xxx
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*)(bearer|basic|token|digest)\s+[^\s,;\"']+"), r"\1\2 " + MASK),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/]{8,}=*"), r"\1 " + MASK),
    # "password": "x"  /  'api_key': 'x'
    (
        re.compile(r"(?i)([\"'][\w.-]*" + _KEY_WORDS + r"[\w.-]*[\"']\s*:\s*)([\"'])(?:\\.|(?!\2).)*\2"),
        r"\1\2" + MASK + r"\2",
    ),
    # PASSWORD=x  db.password: x  --api-key=x  token x
    (
        re.compile(r"(?i)(\b[\w.-]*" + _KEY_WORDS + r"[\w.-]*\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"),
        r"\1" + MASK,
    ),
    (re.compile(r"(?i)(--?[\w-]*" + _KEY_WORDS + r"[\w-]*\s+)([^\s-][^\s]*)"), r"\1" + MASK),
    # scheme://user:password@host
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)([^\s@/]+)(@)"), r"\1" + MASK + r"\3"),
    # well-known token shapes
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), MASK),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), MASK),
    (re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat|glpat|xox[abpr]|sk-[a-z]*)[-_][A-Za-z0-9_-]{16,}"), MASK),
]


def redact_text(text: str) -> str:
    for pattern, replacement in _RULES:
        text = pattern.sub(replacement, text)
    return text
