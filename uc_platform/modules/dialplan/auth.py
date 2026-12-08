"""Local Dialplan Manager users (Python port of lib_auth.ps1).

The users file format is unchanged, so a dialplan_users.json written by the
PowerShell admin script works here and the other way round.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path

from .sbc import now_iso

ITERATIONS = 310000
MIN_PASSWORD = 12
ROLES = ("operator", "admin")


class AuthError(Exception):
    pass


def load_users(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    stored = json.loads(path.read_text("utf-8-sig") or "{}")
    users = stored.get("users") if isinstance(stored, dict) else None
    if isinstance(users, dict):  # PowerShell may write a one-element array as an object
        users = [users]
    return [u for u in users or [] if isinstance(u, dict)]


def _write(path: Path, users: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(16)}.tmp")
    tmp.write_text(json.dumps({"version": 1, "users": users}, indent=2), "utf-8")
    os.replace(tmp, path)


def _secret(password: str) -> bytes:
    """The PBKDF2 input exactly as lib_auth.ps1 produces it.

    In PowerShell, Get-AuthPasswordBytes returns a byte[] that the pipeline unrolls
    into object[], so Rfc2898DeriveBytes binds to its string overload and hashes the
    UTF-8 bytes written as space-separated decimals ("116 101 115 ..."). The mapping
    is one-to-one, so the strength is unchanged; it is reproduced so that users
    files stay interchangeable between the two implementations.
    """
    return " ".join(str(b) for b in password.encode()).encode()


def hash_password(password: str) -> dict:
    if len(password.encode()) < MIN_PASSWORD:
        raise AuthError(f"Local user passwords must contain at least {MIN_PASSWORD} characters.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", _secret(password), salt, ITERATIONS, 32)
    return {"algorithm": "PBKDF2-SHA256", "iterations": ITERATIONS,
            "salt": base64.b64encode(salt).decode(), "hash": base64.b64encode(digest).decode()}


def check_password(password: str, record: dict | None) -> bool:
    if not isinstance(record, dict) or record.get("algorithm") != "PBKDF2-SHA256":
        return False
    try:
        salt = base64.b64decode(record["salt"])
        expected = base64.b64decode(record["hash"])
        actual = hashlib.pbkdf2_hmac("sha256", _secret(password), salt, int(record["iterations"]), len(expected))
    except (KeyError, ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def find_user(path: Path, username: str, enabled_only: bool = True) -> dict | None:
    key = username.strip().lower()
    for u in load_users(path):
        if u.get("key") == key and (u.get("enabled") or not enabled_only):
            return u
    return None


def set_user(path: Path, username: str, password: str, role: str = "operator") -> None:
    name = username.strip()
    if not re.fullmatch(r"[a-zA-Z0-9._@-]{3,64}", name):
        raise AuthError("Username must be 3-64 characters using letters, numbers, dot, underscore, @, or hyphen.")
    if role not in ROLES:
        raise AuthError("Role must be operator or admin.")
    key = name.lower()
    users = load_users(path)
    existing = next((u for u in users if u.get("key") == key), None)
    record = hash_password(password)
    now = now_iso()
    users = [u for u in users if u.get("key") != key]
    users.append({"key": key, "username": name, "role": role, "enabled": True, "password": record,
                  "createdAt": existing.get("createdAt", now) if existing else now, "updatedAt": now})
    _write(path, users)


def set_enabled(path: Path, username: str, enabled: bool) -> None:
    key = username.strip().lower()
    users = load_users(path)
    hit = [u for u in users if u.get("key") == key]
    if not hit:
        raise AuthError(f"Local user '{username}' does not exist.")
    for u in hit:
        u["enabled"] = enabled
        u["updatedAt"] = now_iso()
    _write(path, users)


def remove_user(path: Path, username: str) -> None:
    key = username.strip().lower()
    users = load_users(path)
    kept = [u for u in users if u.get("key") != key]
    if len(kept) == len(users):
        raise AuthError(f"Local user '{username}' does not exist.")
    _write(path, kept)
