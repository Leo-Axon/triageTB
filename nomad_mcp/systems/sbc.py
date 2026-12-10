"""AudioCodes SBC (Mediant) management REST, read-only. Ported from tools/axon-sbc-mcp and tools/axon-sbc/*.ps1.

- HTTP Basic on every request (no login endpoint); GET /api/v1/status verifies the login.
- GET of the INI file only. No PUT/POST, firmware or reboot calls exist in this module.
- TLS is verified. Management hosts that use a private CA need NOMAD_CA_BUNDLE (the original used insecure TLS).
- The INI shows configuration only, not what the SBC actually executed on a call.
"""
from __future__ import annotations

import base64
import re
from datetime import datetime, timezone
from typing import Any

import httpx

from nomad_portal.core.ini_parser import filter_extract, parse_ini, table_summary

from .. import inventory
from ..common import ca_bundle, case_path, error, resolve_case_file, result
from ..login import VAULT, AuthFailed, Field

SYSTEM = "sbc"
FIELDS = [Field("username", "SBC Local User (REST)"), Field("password", "Password", secret=True)]
INI_PATHS = ("/api/v1/files/ini", "/api/v1/files/iniFile", "/api/v1/files/configuration")
_INI_HEAD = re.compile(r"Ini File|INI File|\[ SYSTEM Params \]|\[IPGroup\]|FORMAT IPGroup|Board:", re.I)


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=120.0, verify=ca_bundle())


def _basic(creds: dict[str, str]) -> str:
    return "Basic " + base64.b64encode(f"{creds['username']}:{creds['password']}".encode()).decode()


async def _auth(host: inventory.Host) -> str:
    async def verify(creds: dict[str, str]) -> dict[str, object]:
        hdr = _basic(creds)
        async with _client() as c:
            r = await c.get(f"https://{host.fqdn}/api/v1/status", headers={"Authorization": hdr})
        if r.status_code == 401:
            raise AuthFailed("SBC rejected the user/password (or it is not a REST Local User).")
        if "html" in r.headers.get("content-type", ""):
            raise AuthFailed("SBC answered with HTML: REST is disabled on this box.")
        return {"basic": hdr}

    if not VAULT.get(SYSTEM, host.id):
        # Reachability first, so an unreachable box never shows a login pop-up (raises ConnectError/Timeout).
        async with httpx.AsyncClient(timeout=10.0, verify=ca_bundle()) as c:
            await c.get(f"https://{host.fqdn}/api/v1/status")
    e = await VAULT.ensure(SYSTEM, host.id, f"AudioCodes SBC {host.id}", FIELDS,
                           "Local Users REST account on this SBC. INI download needs Security Administrator. Memory only.", verify)
    return str(e.session["basic"])


async def download_ini(sbc: str, case_key: str) -> dict[str, Any]:
    host = inventory.get(SYSTEM, sbc)
    try:
        hdr = await _auth(host)
    except httpx.ConnectError as ex:
        if "CERTIFICATE" in str(ex).upper():
            return error("TLS certificate not trusted for this SBC. Set NOMAD_CA_BUNDLE to the internal CA file.")
        raise
    last = 0
    async with _client() as c:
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
