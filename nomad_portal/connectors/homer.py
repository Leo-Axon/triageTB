"""Live Homer connector (read-only). NOT VERIFIED against a real server: written from Homer 7 API knowledge
(POST /api/v3/auth -> token; POST /api/v3/search/call/data). Verify before relying on it.

Safety properties:
- Hosts come from the inventory file only (allowlist); the model supplies a host *id*, never a URL.
- TLS verification is always on. There is no insecure option.
- Login keeps the returned token only; the password is discarded.
- Results flag truncation instead of silently returning a partial list.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import httpx

from ..models import ToolResult
from .base import Connector, LoginError, LoginField, ToolDef

LIMIT = 200
DEFAULT_WINDOW_S = 7 * 86400


def load_hosts(path: Path) -> dict[str, str]:
    """Inventory format: {"homer": {"<id>": {"host": "homer-x.example.com"}}}. File is git-ignored."""
    if not path.exists():
        return {}
    raw = json.loads(path.read_text("utf-8")).get("homer", {})
    return {hid: str(v["host"]) for hid, v in raw.items() if isinstance(v, dict) and v.get("host")}


class HomerConnector(Connector):
    def __init__(self, hosts: dict[str, str], client: httpx.AsyncClient | None = None) -> None:
        super().__init__(
            id="homer", label="Homer (SIP capture)", kind="live", verified=False,
            description="Search SIP messages by Call-ID on an inventoried Homer host (read-only).",
            login_fields=[LoginField(name="username", label="Homer username"),
                          LoginField(name="password", label="Homer password", secret=True)],
            login_hint="Your own Homer account. The password is used once to obtain a token and is not stored.",
            tools=[ToolDef(
                "homer_search_call", "Search SIP messages for one Call-ID on a Homer host id from the inventory (read-only).",
                {"type": "object", "properties": {"homer_host_id": {"type": "string", **({"enum": sorted(hosts)} if hosts else {})},
                                                  "call_id": {"type": "string"},
                                                  "from_epoch_s": {"type": "integer"}, "to_epoch_s": {"type": "integer"}},
                 "required": ["homer_host_id", "call_id"]}, self._search)])
        self.hosts = hosts
        self._client = client
        self._login_host = next(iter(hosts.values()), "")

    def _http(self) -> httpx.AsyncClient:
        return self._client or httpx.AsyncClient(timeout=30.0, verify=True)

    async def login(self, fields: dict[str, str]) -> dict[str, str]:
        if not self.hosts:
            raise LoginError("No Homer hosts are configured in the inventory file.")
        tokens: dict[str, str] = {}
        async with self._http() as c:
            for hid, host in self.hosts.items():
                try:
                    r = await c.post(f"https://{host}/api/v3/auth",
                                     json={"username": fields.get("username", ""), "password": fields.get("password", "")})
                except httpx.HTTPError as e:
                    raise LoginError(f"Could not reach {hid}: {type(e).__name__}") from None
                if r.status_code == 200 and isinstance(r.json(), dict) and r.json().get("token"):
                    tokens[hid] = r.json()["token"]
        if not tokens:
            raise LoginError("Login failed on every Homer host (check username/password and VPN).")
        return {f"token:{hid}": t for hid, t in tokens.items()}

    async def _search(self, args: dict[str, Any], creds: dict[str, str] | None) -> ToolResult:
        hid = str(args.get("homer_host_id", ""))
        host = self.hosts.get(hid)
        if host is None:
            return ToolResult(status="error", summary=f"Unknown Homer host id {hid!r}.", notes=["Only inventoried hosts are allowed."])
        token = (creds or {}).get(f"token:{hid}")
        if not token:
            return ToolResult(status="auth_expired", summary=f"No valid Homer login for {hid}.", notes=["Log in again."], tags=["sip"])
        call_id = str(args.get("call_id", "")).strip()
        if not call_id:
            return ToolResult(status="error", summary="call_id is required.")
        to_s = int(args.get("to_epoch_s") or time.time())
        from_s = int(args.get("from_epoch_s") or to_s - DEFAULT_WINDOW_S)
        payload = {
            "config": {"protocol_id": {"name": "SIP", "value": 1}, "protocol_profile": {"name": "call", "value": "call"}},
            "param": {"limit": LIMIT, "orlogic": False, "transaction": {}, "location": {},
                      "search": {"1_call": [{"name": "data_header.callid", "value": call_id, "type": "string", "hepid": 1}]}},
            "timestamp": {"from": from_s * 1000, "to": to_s * 1000},
        }
        async with self._http() as c:
            try:
                r = await c.post(f"https://{host}/api/v3/search/call/data", json=payload,
                                 headers={"Authorization": f"Bearer {token}"})
            except httpx.HTTPError as e:
                return ToolResult(status="error", summary=f"Homer unreachable: {type(e).__name__}", tags=["sip"])
        if r.status_code == 401:
            return ToolResult(status="auth_expired", summary=f"Homer session for {hid} expired.", notes=["Log in again."], tags=["sip"])
        if r.status_code not in (200, 201):  # Homer 7 answers searches with 201 Created
            return ToolResult(status="error", summary=f"Homer returned HTTP {r.status_code}.", tags=["sip"])
        body = r.json()
        rows = body.get("data") if isinstance(body.get("data"), list) else []
        window = {"from_epoch_s": from_s, "to_epoch_s": to_s, "host_id": hid}
        if not rows:
            return ToolResult(status="empty", summary="No SIP messages in this window on this host.", tags=["sip"],
                              notes=["Absence in this window/host only; the call may be on another host or window."], data={"window": window, "rows": []})
        truncated = len(rows) >= LIMIT
        return ToolResult(
            status="truncated" if truncated else "ok", summary=f"{len(rows)} Homer rows" + (" (LIMIT REACHED; results incomplete)" if truncated else ""),
            data={"window": window, "rows": rows, "truncated": truncated},
            notes=["CCS-side capture only."] + (["Result hit the row limit; narrow the window and retry."] if truncated else []),
            tags=["sip", "sdp"])
