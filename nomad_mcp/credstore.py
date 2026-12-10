"""Remembered logins in Windows Credential Manager (DPAPI, readable only by this Windows user).

Passwords never touch a plain file. A small index (system + scope names only, no secrets) lists what is stored so the
dashboard can show and forget entries. On non-Windows systems remembering is unavailable and every call is a no-op.
"""
from __future__ import annotations

import ctypes
import json
import os
import sys
from pathlib import Path

PREFIX = "nomad-portal:"
_TYPE_GENERIC = 1
_PERSIST_LOCAL_MACHINE = 2   # this Windows user on this computer only (not roamed)


def available() -> bool:
    return sys.platform == "win32"


def _target(system: str, scope: str) -> str:
    return f"{PREFIX}{system}:{scope}"


def index_file() -> Path:
    from .common import ROOT
    return Path(os.environ.get("NOMAD_SAVED_LOGINS_FILE") or ROOT / "data" / "nomad_saved_logins.json")


def saved() -> list[dict[str, str]]:
    try:
        rows = json.loads(index_file().read_text(encoding="utf-8")).get("logins", [])
        return [{"system": str(r["system"]), "scope": str(r["scope"])} for r in rows]
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        return []


def _write_index(rows: list[dict[str, str]]) -> None:
    f = index_file()
    f.parent.mkdir(parents=True, exist_ok=True)
    uniq = sorted({(r["system"], r["scope"]) for r in rows})
    tmp = f.with_suffix(".tmp")
    tmp.write_text(json.dumps({"logins": [{"system": s, "scope": sc} for s, sc in uniq]}, indent=1), encoding="utf-8")
    os.replace(tmp, f)


if available():
    from ctypes import wintypes

    class _CRED(ctypes.Structure):
        _fields_ = [("Flags", wintypes.DWORD), ("Type", wintypes.DWORD), ("TargetName", wintypes.LPWSTR),
                    ("Comment", wintypes.LPWSTR), ("LastWritten", wintypes.FILETIME),
                    ("CredentialBlobSize", wintypes.DWORD), ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                    ("Persist", wintypes.DWORD), ("AttributeCount", wintypes.DWORD), ("Attributes", ctypes.c_void_p),
                    ("TargetAlias", wintypes.LPWSTR), ("UserName", wintypes.LPWSTR)]

    _adv = ctypes.WinDLL("advapi32", use_last_error=True)
    _adv.CredWriteW.argtypes = [ctypes.POINTER(_CRED), wintypes.DWORD]
    _adv.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(_CRED))]
    _adv.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    _adv.CredFree.argtypes = [ctypes.c_void_p]


def load(system: str, scope: str) -> dict[str, str] | None:
    if not available():
        return None
    p = ctypes.POINTER(_CRED)()
    if not _adv.CredReadW(_target(system, scope), _TYPE_GENERIC, 0, ctypes.byref(p)):
        return None
    try:
        blob = ctypes.string_at(p.contents.CredentialBlob, p.contents.CredentialBlobSize)
        creds = json.loads(blob.decode("utf-8"))
        return {str(k): str(v) for k, v in creds.items()} if isinstance(creds, dict) else None
    except ValueError:
        return None
    finally:
        _adv.CredFree(p)


def store(system: str, scope: str, creds: dict[str, str]) -> bool:
    if not available():
        return False
    blob = json.dumps(creds).encode("utf-8")
    buf = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
    c = _CRED(Type=_TYPE_GENERIC, TargetName=_target(system, scope), Comment="Nomad portal login",
              CredentialBlobSize=len(blob), CredentialBlob=ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)),
              Persist=_PERSIST_LOCAL_MACHINE, UserName=creds.get("username", ""))
    if not _adv.CredWriteW(ctypes.byref(c), 0):
        return False
    _write_index([*saved(), {"system": system, "scope": scope}])
    return True


def forget(system: str, scope: str | None = None) -> int:
    rows = saved()
    gone = [r for r in rows if r["system"] == system and (scope is None or r["scope"] == scope)]
    if available():
        for r in gone or ([{"system": system, "scope": scope}] if scope else []):
            _adv.CredDeleteW(_target(r["system"], r["scope"]), _TYPE_GENERIC, 0)
    _write_index([r for r in rows if r not in gone])
    return len(gone)
