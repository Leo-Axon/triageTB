"""AudioCodes SBC (Mediant) management REST, read-only. Ported from tools/axon-sbc-mcp and tools/axon-sbc/*.ps1.

- HTTP Basic on every request (no login endpoint); GET /api/v1/status verifies the login.
- GET of the INI file only. No PUT/POST, firmware or reboot calls exist in this module.
- TLS is always verified (the original used insecure TLS). Mediant boxes ship a self-signed certificate with no
  hostname, so on first contact the certificate is fetched (no credentials sent), its SHA-256 fingerprint is shown in
  the login pop-up, and after a successful login it is pinned in data/sbc_certs/<host id>.pem. Later connections
  trust only that certificate. NOMAD_CA_BUNDLE (a real CA) takes precedence over pinning.
- The INI shows configuration only, not what the SBC actually executed on a call.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from nomad_portal.core.ini_parser import filter_extract, parse_ini, table_summary

from .. import inventory
from ..common import ROOT, ca_bundle, case_path, error, resolve_case_file, result
from ..login import VAULT, AuthFailed, Field

SYSTEM = "sbc"
FIELDS = [Field("username", "SBC Local User (REST)"), Field("password", "Password", secret=True)]
INI_PATHS = ("/api/v1/files/ini", "/api/v1/files/iniFile", "/api/v1/files/configuration")
_INI_HEAD = re.compile(r"Ini File|INI File|\[ SYSTEM Params \]|\[IPGroup\]|FORMAT IPGroup|Board:", re.I)


def _client(verify: ssl.SSLContext | str | bool = True) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=120.0, verify=verify)


def _pin_file(host: inventory.Host) -> Path:
    d = Path(os.environ.get("NOMAD_SBC_CERT_DIR") or ROOT / "data" / "sbc_certs")
    return d / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', host.id)}.pem"


def _tls(pem: str | None) -> ssl.SSLContext | str | bool:
    """Verification for one SBC: a real CA bundle if configured, else trust exactly the pinned certificate."""
    if os.environ.get("NOMAD_CA_BUNDLE") or not pem:
        return ca_bundle()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False   # Mediant self-signed certs carry no hostname; the pin replaces the name check
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=pem)
    return ctx


def _fetch_cert(fqdn: str) -> tuple[str, str]:
    """Read the server certificate without sending anything. Returns (PEM, SHA-256 fingerprint)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((fqdn, 443), timeout=10) as s, ctx.wrap_socket(s, server_hostname=fqdn) as t:
        der = t.getpeercert(True)
    fp = hashlib.sha256(der).hexdigest().upper()
    return ssl.DER_cert_to_PEM_cert(der), ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))


def _pinned(host: inventory.Host) -> str | None:
    f = _pin_file(host)
    return f.read_text(encoding="ascii") if f.is_file() else None


def _basic(creds: dict[str, str]) -> str:
    return "Basic " + base64.b64encode(f"{creds['username']}:{creds['password']}".encode()).decode()


async def _auth(host: inventory.Host) -> tuple[str, ssl.SSLContext | str | bool]:
    pem = _pinned(host)
    new_pem, hint = None, "Local Users REST account on this SBC. INI download needs Security Administrator. Memory only."
    if not pem and not os.environ.get("NOMAD_CA_BUNDLE") and not VAULT.get(SYSTEM, host.id):
        new_pem, fp = await asyncio.to_thread(_fetch_cert, host.fqdn)   # network errors propagate: not a login problem
        hint += f" First connection: certificate SHA-256 {fp}. Logging in trusts this certificate for {host.id}."
    tls = _tls(pem or new_pem)

    async def verify(creds: dict[str, str]) -> dict[str, object]:
        hdr = _basic(creds)
        async with _client(tls) as c:
            r = await c.get(f"https://{host.fqdn}/api/v1/status", headers={"Authorization": hdr})
        if r.status_code == 401:
            raise AuthFailed("SBC rejected the user/password (or it is not a REST Local User).")
        if "html" in r.headers.get("content-type", ""):
            raise AuthFailed("SBC answered with HTML: REST is disabled on this box.")
        if new_pem:
            f = _pin_file(host)
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(new_pem, encoding="ascii")
        return {"basic": hdr}

    if not VAULT.get(SYSTEM, host.id):
        # Reachability first, so an unreachable box never shows a login pop-up (raises ConnectError/Timeout).
        async with _client(tls) as c:
            await c.get(f"https://{host.fqdn}/api/v1/status", timeout=10.0)
    e = await VAULT.ensure(SYSTEM, host.id, f"AudioCodes SBC {host.id}", FIELDS, hint, verify)
    return str(e.session["basic"]), tls


async def download_ini(sbc: str, case_key: str) -> dict[str, Any]:
    host = inventory.get(SYSTEM, sbc)
    try:
        hdr, tls = await _auth(host)
    except httpx.ConnectError as ex:
        if "CERTIFICATE" in str(ex).upper():
            if _pinned(host):
                return error(f"The certificate of {host.id} no longer matches the pinned one. If the SBC certificate was "
                             f"replaced on purpose, delete {_pin_file(host).name} under data/sbc_certs and log in again.")
            return error("TLS certificate not trusted for this SBC. Set NOMAD_CA_BUNDLE to the internal CA file.")
        raise
    last = 0
    async with _client(tls) as c:
        for p in INI_PATHS:
            r = await c.get(f"https://{host.fqdn}{p}", headers={"Authorization": hdr, "Accept": "application/octet-stream, text/plain, */*"})
            last = r.status_code
            if r.status_code == 401:
                VAULT.drop(SYSTEM, host.id)
                return result("auth_expired", "SBC rejected the stored login.", notes=["Call nomad_login for sbc."])
            if r.status_code == 403:
                return result("not_checked", f"Authenticated but not allowed to read the INI on {host.id} (HTTP 403).",
                              notes=["Privileges are per SBC; this account needs Security Administrator here."])
            if r.status_code == 200 and len(r.content) > 80 and _INI_HEAD.search(r.content[:4000].decode("utf-8", "replace")):
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                path = case_path(case_key, "sbc", f"{host.fqdn}-{stamp}.ini")
                path.write_bytes(r.content)
                summary = table_summary(parse_ini(r.content.decode("utf-8", "replace")))
                return result("ok", f"INI saved ({len(r.content)} bytes) from {p}", saved_path=str(path),
                              data={"tables": summary}, tags=["sbc-ini"],
                              notes=["Configuration only. Use sbc_extract_ini to read specific tables."])
    return error(f"Could not GET the INI from {host.id} (last HTTP {last}).")


def extract_ini(ini_path: str, tables: list[str] | None = None, ip_group: str = "", manipulation_set: str = "") -> dict[str, Any]:
    p = resolve_case_file(ini_path)
    ex = filter_extract(parse_ini(p.read_text("utf-8", "replace")), tables=tables or None,
                        ip_group=ip_group or None, manipulation_set=manipulation_set or None)
    out = {name: {"columns": t.columns, "rows": t.rows[:200], "row_count": len(t.rows)} for name, t in ex.tables.items()}
    return result("ok" if out else "empty", f"{len(out)} table(s) extracted from {p.name}", data=out, tags=["sbc-ini"],
                  notes=["Configuration only, not what the SBC executed. Pair with SIP evidence before blaming the SBC."])
