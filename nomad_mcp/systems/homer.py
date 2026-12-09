"""Homer (SIP capture). Ported from tools/homer-mcp (homer-client.ts) and tools/homer/*.ps1.

Login: POST /api/v3/auth {username,password} -> JWT. One pop-up covers all Homer hosts (same account);
the token is obtained per host on first use. Read-only: search + PCAP export.
"""
from __future__ import annotations

import time
from typing import Any

import httpx

from .. import inventory
from ..common import PCAP_MAGICS, ca_bundle, case_path, content_disposition_name, error, result
from ..login import VAULT, AuthFailed, Field

SYSTEM = "homer"
FIELDS = [Field("username", "Homer username"), Field("password", "Homer password", secret=True)]
HINT = "Your Homer account (same on every Homer host). Used to get a token per host; kept in memory only."
DEFAULT_LIMIT = 200


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=60.0, verify=ca_bundle())


async def _auth(fqdn: str, creds: dict[str, str]) -> str:
    async with _client() as c:
        r = await c.post(f"https://{fqdn}/api/v3/auth", json={"username": creds["username"], "password": creds["password"]})
    if r.status_code in (401, 403):
        raise AuthFailed("Homer rejected the username/password.")
    r.raise_for_status()
    tok = r.json().get("token") if r.headers.get("content-type", "").startswith("application/json") else None
    if not tok:
        raise AuthFailed("Homer login returned no token.")
    return tok


async def _token(host: inventory.Host) -> str:
    async def verify(creds: dict[str, str]) -> dict[str, object]:
        return {f"token:{host.fqdn}": await _auth(host.fqdn, creds)}

    e = await VAULT.ensure(SYSTEM, "*", "Homer", FIELDS, HINT, verify)
    key = f"token:{host.fqdn}"
    if key not in e.session:
        e.session[key] = await _auth(host.fqdn, e.creds)
    return str(e.session[key])


async def _post(host: inventory.Host, path: str, payload: dict) -> httpx.Response:
    tok = await _token(host)
    async with _client() as c:
        r = await c.post(f"https://{host.fqdn}{path}", json=payload, headers={"Authorization": f"Bearer {tok}"})
    if r.status_code == 401:  # token expired: refresh once with the in-memory login
        e = VAULT.get(SYSTEM)
        if e:
            e.session.pop(f"token:{host.fqdn}", None)
            tok = await _token(host)
            async with _client() as c:
                r = await c.post(f"https://{host.fqdn}{path}", json=payload, headers={"Authorization": f"Bearer {tok}"})
    return r


def _window(from_ms: int | None, to_ms: int | None, days: float) -> tuple[int, int]:
    to = to_ms if to_ms and to_ms > 0 else int(time.time() * 1000)
    fr = from_ms if from_ms and from_ms > 0 else int(to - days * 86_400_000)
    return fr, to


async def search_call(homer_host: str, call_id: str, from_ms: int | None = None, to_ms: int | None = None,
                      days: float = 7, limit: int = DEFAULT_LIMIT) -> dict[str, Any]:
    host = inventory.get(SYSTEM, homer_host)
    if not call_id.strip():
        return error("call_id is required.")
    limit = max(1, min(int(limit), 1000))
    fr, to = _window(from_ms, to_ms, days)
    payload = {
        "config": {"protocol_id": {"name": "SIP", "value": 1}, "protocol_profile": {"name": "call", "value": "call"},
                   "searchbutton": False, "title": "CALL 2 SIP SEARCH"},
        "param": {"limit": limit, "orlogic": False, "search": {"1_call": [
            {"name": "data_header.callid", "value": call_id.strip(), "func": None, "type": "string", "hepid": 1}]},
            "timezone": {"value": -180, "name": "Local"}, "transaction": {}, "location": {}},
        "timestamp": {"from": fr, "to": to},
    }
    r = await _post(host, "/api/v3/search/call/data", payload)
    window = {"host": host.fqdn, "from_ms": fr, "to_ms": to}
    if r.status_code == 401:
        return result("auth_expired", f"Homer token rejected on {host.fqdn}.", notes=["Call nomad_login for homer."], window=window)
    if r.status_code not in (200, 201):  # Homer 7 answers searches with 201 Created
        return error(f"Homer search HTTP {r.status_code}.", window=window)
    body = r.json()
    rows = body.get("data") if isinstance(body.get("data"), list) else []
    if not rows:
        return result("empty", "No SIP messages for this Call-ID in this window on this host.", window=window,
                      notes=["Absence on one host/window only. The call may be on another Homer host or outside the window."])
    preview = [{k: r_.get(k) for k in ("create_date", "method", "srcIp", "srcPort", "dstIp", "dstPort")}
               | {"callid": r_.get("callid") or r_.get("sid")} for r_ in rows[:60]]
    truncated = len(rows) >= limit
    return result("truncated" if truncated else "ok",
                  f"{len(rows)} SIP rows on {host.fqdn}" + (" (row limit reached; results incomplete)" if truncated else ""),
                  data={"preview": preview, "row_count": len(rows), "total": body.get("total", len(rows))},
                  notes=["CCS-side capture point only; do not conclude carrier/SBC behaviour from Homer alone."],
                  window=window, tags=["sip", "sdp"])


async def export_pcap(homer_host: str, call_id: str, case_key: str, from_ms: int | None = None,
                      to_ms: int | None = None, days: float = 7) -> dict[str, Any]:
    host = inventory.get(SYSTEM, homer_host)
    fr, to = _window(from_ms, to_ms, days)
    payload = {"param": {"location": {}, "search": {"1_call": {"id": 0, "callid": [call_id.strip()]}},
                         "transaction": {"call": True, "registration": False, "rest": False}},
               "timestamp": {"from": fr, "to": to}}
    r = await _post(host, "/api/v3/export/call/messages/pcap", payload)
    if r.status_code == 401:
        return result("auth_expired", f"Homer token rejected on {host.fqdn}.")
    if r.status_code != 200:
        return error(f"Homer PCAP export HTTP {r.status_code}.")
    buf = r.content
    if len(buf) < 24:
        return result("empty", "Homer returned an empty PCAP for this Call-ID/window.")
    magic = buf[:4].hex().upper()
    name = content_disposition_name(r.headers.get("content-disposition")) or f"{call_id}.pcap"
    p = case_path(case_key, "homer", name)
    p.write_bytes(buf)
    return result("ok", f"PCAP saved ({len(buf)} bytes).", saved_path=str(p), looks_like_pcap=magic in PCAP_MAGICS,
                  tags=["sip", "sdp"])
