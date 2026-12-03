"""Redaction applied to everything that leaves the process toward a model or a log."""
from __future__ import annotations

import re
from typing import Any

_SECRET_KEY_RE = re.compile(r"(pass(word|wd)?|secret|token|authorization|cookie|api[-_]?key|sid)$", re.IGNORECASE)
_BEARER_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_SIP_PASS_RE = re.compile(r"sip:([^@:\s]+):[^@\s]+@", re.IGNORECASE)
_NUMBER_RE = re.compile(r"\+?\d{8,15}")


def redact_string(s: str) -> str:
    s = _BEARER_RE.sub(r"\1 ***", s)
    s = _JWT_RE.sub("***jwt***", s)
    return _SIP_PASS_RE.sub(r"sip:\1:***@", s)


def redact_deep(value: Any, depth: int = 0) -> Any:
    """Drops values of secret-looking keys and scrubs secret-looking strings (recursively)."""
    if depth > 12:
        return "***depth***"
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, (list, tuple)):
        return [redact_deep(v, depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: ("***" if _SECRET_KEY_RE.search(str(k)) else redact_deep(v, depth + 1)) for k, v in value.items()}
    return value


def mask_numbers(s: str) -> str:
    """Optional number masking (keep last 4 digits). Enabled with NOMAD_MASK_NUMBERS=1."""

    def repl(m: re.Match[str]) -> str:
        t = m.group(0)
        plus = "+" if t.startswith("+") else ""
        digits = t.lstrip("+")
        return plus + "*" * max(0, len(digits) - 4) + digits[-4:]

    return _NUMBER_RE.sub(repl, s)
