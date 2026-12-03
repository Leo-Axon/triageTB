"""Demo connectors: synthetic data only (documentation IP ranges, 555-01xx style numbers).

They exercise the real portal machinery: the login modal, per-connector sessions, the read-only tool contract,
and the ported parsers (DID normalization, INI extraction, dialplan comparison).

Scenario DEMO-0001: an inbound call is rejected with 404. The SBC strips the leading '+' from the called number,
but CCS routing and the dialplan only know the '+1' form. This mirrors a class of real DID-format problems.
"""
from __future__ import annotations

from typing import Any

from ..core.dialplan import compare_routing_to_dialplan, dest_covered, extract_dialplan_xml
from ..core.did_normalize import classify_did_match, did_variants
from ..core.ini_parser import filter_extract, parse_ini, table_summary
from ..models import ToolResult
from .base import Connector, LoginError, LoginField, ToolDef

DEMO_CALL_ID = "demo-call-0001@198.51.100.5"
CARRIER, SBC, KAM, FS = "203.0.113.10", "198.51.100.5", "198.51.100.20", "198.51.100.30"

_SDP = "m=audio 40000 RTP/AVP 0 8 (PCMU, PCMA)"
HOMER_ROWS: list[dict[str, Any]] = [
    {"t_ms": 0, "src": CARRIER, "dst": SBC, "msg": "INVITE", "ruri": "sip:+15555550142@sbc.example.invalid", "sdp": _SDP},
    {"t_ms": 20, "src": SBC, "dst": KAM, "msg": "INVITE", "ruri": "sip:5555550142@ccs.example.invalid", "sdp": _SDP},
    {"t_ms": 25, "src": KAM, "dst": FS, "msg": "INVITE", "ruri": "sip:5555550142@ccs.example.invalid", "sdp": _SDP},
    {"t_ms": 40, "src": FS, "dst": KAM, "msg": "404 Not Found", "reason": "no route for destination"},
    {"t_ms": 42, "src": KAM, "dst": SBC, "msg": "404 Not Found"},
    {"t_ms": 45, "src": SBC, "dst": CARRIER, "msg": "404 Not Found"},
]

CCS_STORED = {"cnc-demo-01": ["+15555550142", "+15555550143"]}
DIALPLAN_XML = {
    "cnc-demo-01": '<extension name="in"><condition field="destination_number" expression="^\\+1555555014[23]$">'
    '<action application="bridge" data="sip:agents@198.51.100.40"/></condition></extension>'
}

SBC_INI = """\
; Board: Mediant VE
; Software Version: 7.40A.500.123
[ IPGroup ]
FORMAT IPGroup_Index = IPGroup_Name, IPGroup_Type;
IPGroup 0 = "Carrier-Demo", 0;
IPGroup 1 = "CCS-Kamailio-Demo", 0;
[ \\IPGroup ]
[ MessageManipulations ]
FORMAT MessageManipulations_Index = MessageManipulations_ManSetID, MessageManipulations_Name, MessageManipulations_Action;
MessageManipulations 0 = 4, "strip-plus-one-from-ruri", "Modify";
MessageManipulations 1 = 7, "unrelated-rule", "Modify";
[ \\MessageManipulations ]
"""


def _demo_login(fields: dict[str, str]) -> dict[str, str]:
    if fields.get("username") != "demo" or fields.get("password") != "demo":
        raise LoginError("Invalid demo credentials (use username 'demo' and password 'demo').")
    return {"session": "demo-session"}  # session material only; the password is discarded


class _Demo(Connector):
    async def login(self, fields: dict[str, str]) -> dict[str, str]:
        return _demo_login(fields)


_LOGIN = [
    LoginField(name="username", label="Username", placeholder="demo"),
    LoginField(name="password", label="Password", secret=True, placeholder="demo"),
]
_HINT = "Demo system: sign in with username demo / password demo. Nothing real is contacted."


async def _homer_search(args: dict[str, Any], _creds: dict[str, str] | None) -> ToolResult:
    call_id = str(args.get("call_id", "")).strip()
    if call_id != DEMO_CALL_ID:
        return ToolResult(status="empty", summary=f"No SIP messages found for Call-ID {call_id!r} in the window.",
                          notes=["Zero hits is absence in THIS window and host only; it does not prove the call never happened."],
                          tags=["sip"], data={"rows": []})
    return ToolResult(status="ok", summary=f"{len(HOMER_ROWS)} SIP messages for the call; final response 404 Not Found.",
                      data={"call_id": DEMO_CALL_ID, "rows": HOMER_ROWS, "truncated": False},
                      notes=["CCS-side capture: proves only the segments Homer can see."], tags=["sip", "sdp"])


async def _ccs_lookup_did(args: dict[str, Any], _creds: dict[str, str] | None) -> ToolResult:
    cnc, did = str(args.get("cnc_id", "")), str(args.get("did", ""))
    stored = CCS_STORED.get(cnc)
    if stored is None:
        return ToolResult(status="empty", summary=f"CNC {cnc!r} not found.", tags=["ccs-db"], data={"match": "none"})
    m = classify_did_match(did, stored)
    return ToolResult(status="ok", summary=f"DID {did} vs stored routing values for {cnc}: match={m['match']}.",
                      data={"queried_did": did, "stored_dids": stored, "variants_tried": did_variants(did), **m},
                      notes=["match=normalized means the stored form differs from the queried form."], tags=["ccs-db"])


async def _ccs_compare_dialplan(args: dict[str, Any], _creds: dict[str, str] | None) -> ToolResult:
    cnc, signaled = str(args.get("cnc_id", "")), str(args.get("signaled_dest", ""))
    xml = DIALPLAN_XML.get(cnc)
    if xml is None:
        return ToolResult(status="empty", summary=f"No dialplan for {cnc!r}.", tags=["ccs-db"])
    facts = extract_dialplan_xml(xml, f"{cnc}/inbound")
    cmp = compare_routing_to_dialplan(CCS_STORED.get(cnc, []), facts, did_variants)
    return ToolResult(
        status="ok",
        summary=f"Routing vs dialplan: {cmp.vs_routing}; signaled destination {signaled!r} "
                f"{'IS' if dest_covered(signaled, facts) else 'is NOT'} matched by the dialplan.",
        data={"vs_routing": cmp.vs_routing, "match_mode": cmp.match_mode, "dest_expressions": facts.dest_expressions,
              "signaled_dest": signaled, "signaled_dest_matches_dialplan": dest_covered(signaled, facts)},
        notes=["Dialplan XML body is never returned, only extracted facts."], tags=["ccs-db"])


async def _sbc_extract(args: dict[str, Any], _creds: dict[str, str] | None) -> ToolResult:
    ex = filter_extract(parse_ini(SBC_INI), tables=args.get("tables") or None,
                        ip_group=args.get("ip_group"), manipulation_set=args.get("manipulation_set"))
    tables = {k: {"columns": t.columns, "rows": t.rows} for k, t in ex.tables.items()}
    return ToolResult(status="ok", summary="SBC INI extracted (config only; says nothing about what happened on a live session).",
                      data={"summary": table_summary(ex), "tables": tables},
                      notes=["INI answers config/manipulation questions. A live reject/drop on the SBC still needs an OVOC trace."],
                      tags=["sbc-ini"])


def demo_connectors() -> list[Connector]:
    return [
        _Demo(id="homer", label="Homer (SIP capture)", kind="demo", description="Search SIP messages by Call-ID. Demo data.",
              login_fields=_LOGIN, login_hint=_HINT, tools=[ToolDef(
                  "homer_search_call", "Search SIP messages for one Call-ID (read-only).",
                  {"type": "object", "properties": {"call_id": {"type": "string"}}, "required": ["call_id"]}, _homer_search)]),
        _Demo(id="ccs_db", label="CCS database (read-only)", kind="demo", description="Named lookups for DID routing and dialplan. Demo data.",
              login_fields=_LOGIN, login_hint=_HINT, tools=[
                  ToolDef("ccs_lookup_did", "Compare a DID with the routing values stored for a CNC (read-only).",
                          {"type": "object", "properties": {"cnc_id": {"type": "string"}, "did": {"type": "string"}},
                           "required": ["cnc_id", "did"]}, _ccs_lookup_did),
                  ToolDef("ccs_compare_dialplan", "Compare stored routing with the CNC dialplan and test a signaled destination.",
                          {"type": "object", "properties": {"cnc_id": {"type": "string"}, "signaled_dest": {"type": "string"}},
                           "required": ["cnc_id", "signaled_dest"]}, _ccs_compare_dialplan)]),
        _Demo(id="sbc", label="AudioCodes SBC config", kind="demo", description="Extract named INI tables. Demo data.",
              login_fields=_LOGIN, login_hint=_HINT, tools=[ToolDef(
                  "sbc_extract_tables", "Extract IPGroup / MessageManipulations etc. from the SBC INI (read-only).",
                  {"type": "object", "properties": {"tables": {"type": "array", "items": {"type": "string"}},
                                                    "ip_group": {"type": "string"}, "manipulation_set": {"type": "string"}}}, _sbc_extract)]),
    ]
