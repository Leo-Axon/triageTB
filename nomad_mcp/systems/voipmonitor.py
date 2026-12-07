"""VoIPMonitor (RTP/media capture). Ported from tools/voipmonitor-mcp (voipmonitor-client.ts).

Login: POST php/model/sql.php module=bypass_login -> SID (needed for CDR LISTING).
getPCAP needs user+password on every request (VoIPMonitor API design), so the login stays in memory
for this process only.
"""
from __future__ import annotations

import gzip
import json
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from .. import inventory
from ..common import PCAP_MAGICS, ca_bundle, case_path, content_disposition_name, error, result
from ..login import VAULT, AuthFailed, Field

SYSTEM = "voipmonitor"
FIELDS = [Field("username", "VoIPMonitor username"), Field("password", "VoIPMonitor password", secret=True)]
HINT = "Your VoIPMonitor web account for this host. Kept in memory only."


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=90.0, verify=ca_bundle())


async def _login(fqdn: str, creds: dict[str, str]) -> str:
    async with _client() as c:
        r = await c.post(f"https://{fqdn}/php/model/sql.php",
                         data={"module": "bypass_login", "user": creds["username"], "pass": creds["password"]})
    try:
        sid = r.json().get("SID")
    except ValueError:
        sid = None
    if not sid:
        raise AuthFailed("VoIPMonitor rejected the login.")
    return str(sid)


async def _entry(host: inventory.Host):
    async def verify(creds: dict[str, str]) -> dict[str, object]:
        return {"sid": await _login(host.fqdn, creds)}
    return await VAULT.ensure(SYSTEM, host.fqdn, f"VoIPMonitor ({host.fqdn})", FIELDS, HINT, verify)


def _stamp(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%S")


async def search_cdr(voip_host: str, call_id: str = "", date_from: str = "", date_to: str = "",
                     days: float = 1, limit: int = 50) -> dict[str, Any]:
    host = inventory.get(SYSTEM, voip_host)
    now = datetime.now(timezone.utc)
    fr, to = (date_from, date_to) if date_from and date_to else (_stamp(now - timedelta(days=days)), _stamp(now))
    limit = max(1, min(int(limit), 500))
    e = await _entry(host)

    async def attempt(sid: str) -> tuple[int, dict]:
        form = {"task": "LISTING", "module": "CDR", "fdatefrom": fr, "fdateto": to, "limit": str(limit)}
        if call_id:
            form["fcallid"] = call_id
        async with _client() as c:
            r = await c.post(f"https://{host.fqdn}/php/model/sql.php", data=form, headers={"Cookie": f"PHPSESSID={sid}"})
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, {"error": f"non-JSON HTTP {r.status_code}"}

    code, body = await attempt(str(e.session["sid"]))
    if code == 401 or "session" in json.dumps(body.get("error", "")).lower() or "access denied" in json.dumps(body).lower():
        try:
            e.session["sid"] = await _login(host.fqdn, e.creds)
        except AuthFailed:
            VAULT.drop(SYSTEM, host.fqdn)
            return result("auth_expired", f"VoIPMonitor session expired on {host.fqdn}.", notes=["Call nomad_login for voipmonitor."])
        code, body = await attempt(str(e.session["sid"]))
    window = {"host": host.fqdn, "from": fr, "to": to}
    if str(body.get("success")).lower() != "true":
        return error(f"VoIPMonitor CDR search failed: {str(body.get('error') or body)[:200]}", window=window)
    rows = body.get("results") or body.get("data") or []
    if not rows:
        return result("empty", "No CDRs for this filter/window on this sensor host.", window=window,
                      notes=["Absence on one sensor/window only; the call may be captured by another region's sensor."])
    keep = ("id", "calldate", "callend", "caller", "called", "fbasename", "duration", "connect_duration",
            "sipcallerip", "sipcalledip", "lastSIPresponse", "lastSIPresponseNum", "a_mos_f1_mult10", "b_mos_f1_mult10",
            "a_lost", "b_lost", "a_avgjitter_mult10", "b_avgjitter_mult10")
    preview = [{k: r.get(k) for k in keep if k in r} for r in rows[:60]]
    truncated = len(rows) >= limit
    return result("truncated" if truncated else "ok", f"{len(rows)} CDRs on {host.fqdn}", window=window,
                  data={"rows": preview, "total": body.get("total", len(rows))}, tags=["media", "rtp", "sip"],
                  notes=["MOS/loss/jitter fields are per leg (a/b). Pair with SIP/SDP before concluding a media fault."])


async def export_pcap(voip_host: str, cdr_id: int, case_key: str) -> dict[str, Any]:
    host = inventory.get(SYSTEM, voip_host)
    e = await _entry(host)
    params = json.dumps({"cdrId": str(int(cdr_id)), "cidMerge": True})
    async with _client() as c:
        r = await c.post(f"https://{host.fqdn}/php/api.php", params={"task": "getPCAP", "params": params},
                         data={"user": e.creds["username"], "password": e.creds["password"]})
    if r.status_code in (401, 403):
        return result("auth_expired", "VoIPMonitor rejected the stored login for getPCAP.")
    data = r.content
    if r.status_code != 200 or len(data) < 24:
        return error(f"getPCAP HTTP {r.status_code}, {len(data)} bytes.")
    gz = data[:2] == b"\x1f\x8b"
    if gz:
        data = gzip.decompress(data)
    if data[:1] == b"{":
        return result("empty", f"Sensor has no PCAP for cdr {cdr_id}.", notes=["Try Homer for SIP if the sensor has no spool file."])
    magic = data[:4].hex().upper()
    if magic not in PCAP_MAGICS | {"504B0304"}:
        return error(f"Not a PCAP/ZIP (magic={magic}).")
    ext = "zip" if magic == "504B0304" else "pcap"
    name = content_disposition_name(r.headers.get("content-disposition")) or f"cdr{cdr_id}.{ext}"
    if gz:
        name = name.removesuffix(".gz")
    p = case_path(case_key, "voipmonitor", name)
    p.write_bytes(data)
    return result("ok", f"PCAP saved ({len(data)} bytes).", saved_path=str(p), tags=["media", "rtp", "sip", "sdp"])
