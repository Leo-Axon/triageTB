"""Nomad MCP server (stdio). Register in Claude Code with .mcp.json (see .mcp.json.example).

Every tool is read-only. Each result gets an evidence id (E1, E2, ...) recorded in this process, so
validate_report can check citations against what was really retrieved; the model cannot invent evidence.
"""
from __future__ import annotations

import functools
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from nomad_portal.agent.validator import validate_report as _validate
from nomad_portal.audit import Audit
from nomad_portal.models import Evidence, Report, ToolResult

from . import inventory
from .common import ROOT, case_path, error, result
from .login import VAULT, AuthFailed, NotChecked
from .systems import audio, ccs_db, cloudwatch, homer, voipmonitor
from .systems import sbc as sbc_mod

INSTRUCTIONS = """Nomad: read-only Ops UC call-triage tools (Homer, VoIPMonitor, CCS DB, AudioCodes SBC, CloudWatch, audio).
Rules enforced by these tools:
- Hosts must come from resolve_host; never invent hostnames.
- When a system needs a login, a browser pop-up opens for the USER. Never ask the user for passwords in chat.
- status not_checked / auth_expired / error means the source was NOT checked. Absence of evidence is not evidence.
- Every result carries an evidence_id. Cite those ids in claims, then call validate_report before presenting a
  conclusion; report the validated confidences, not your own.
- Nothing here writes to Jira, Slack or Drive. Posting is a separate, human-approved step."""

mcp = MCPServer(name="nomad", instructions=INSTRUCTIONS, version="0.1.0")
RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)
LOCAL = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)

AUDIT = Audit(ROOT / "data" / "mcp_audit.jsonl")
LEDGER: list[Evidence] = []


def _record(tool: str, args: dict, out: dict) -> dict:
    eid = f"E{len(LEDGER) + 1}"
    tr = ToolResult(status=out["status"], summary=out["summary"], data=out.get("data"), notes=out.get("notes", []),
                    tags=out.get("tags", []))
    LEDGER.append(Evidence(id=eid, connector=tool.split("_")[0], tool=tool, args=args,
                           at=datetime.now(timezone.utc).isoformat(), result=tr))
    AUDIT.log("tool", evidence_id=eid, tool=tool, args=args, status=out["status"], summary=out["summary"])
    return {"evidence_id": eid, **out}


def evidence_tool(fn: Callable[..., Awaitable[dict]]) -> Callable[..., Awaitable[dict]]:
    """Map failures to honest statuses and record every outcome (including failures) as evidence."""
    @functools.wraps(fn)
    async def wrapper(**kwargs: Any) -> dict:
        try:
            out = await fn(**kwargs)
        except NotChecked as ex:
            out = result("not_checked", str(ex), notes=["Not checked is not the same as clean."])
        except AuthFailed as ex:
            out = result("auth_expired", str(ex), notes=["Call nomad_login to try the login again."])
        except (LookupError, ValueError, FileNotFoundError) as ex:
            out = error(str(ex))
        except httpx.ConnectError as ex:
            hint = ("TLS certificate not trusted; set NOMAD_CA_BUNDLE." if "CERTIFICATE" in str(ex).upper()
                    else "network unreachable (VPN not connected or no route to this host). This is not a login problem.")
            out = result("error", f"Could not connect: {hint}")
        except (httpx.TimeoutException, TimeoutError):
            out = result("error", "Timed out talking to the system.")
        except Exception as ex:  # noqa: BLE001  never leak internals/creds; type name only
            print(f"[nomad] {fn.__name__} failed: {type(ex).__name__}", file=sys.stderr)
            out = result("error", f"Unexpected {type(ex).__name__}.")
        return _record(fn.__name__, kwargs, out)
    return wrapper


# ---------------- session / inventory ----------------

@mcp.tool(annotations=LOCAL)
async def nomad_status() -> dict:
    """Which systems are logged in this session (no secrets), plus evidence count and inventory sizes."""
    return {"logged_in": VAULT.status(), "skipped": sorted(f"{s}:{sc}" for s, sc in VAULT.skipped),
            "evidence_count": len(LEDGER), "inventory": {s: len(inventory.hosts(s)) for s in inventory.SYSTEMS}}


@mcp.tool(annotations=LOCAL)
async def nomad_login(system: str, scope: str = "") -> dict:
    """Forget a login (or a skip) so the next tool call opens the browser pop-up again.
    system: homer | voipmonitor | ccs_db | sbc. scope: host id / cluster (optional)."""
    n = VAULT.drop(system, scope or None)
    return {"ok": True, "cleared": n, "note": "The next call to that system will open the login pop-up for the user."}


@mcp.tool(annotations=LOCAL)
async def resolve_host(system: str, query: str = "") -> dict:
    """List inventoried hosts for a system (homer, voipmonitor, ccs_db, sbc, cloudwatch), filtered by region
    (e.g. us-gov-east-1, 'gov west'), cluster token (ccs-05, ccs-06b-west), label or FQDN fragment."""
    try:
        found = inventory.search(system, query)
    except ValueError as ex:
        return error(str(ex))
    return {"system": system, "count": len(found), "hosts": [h.public() for h in found[:40]],
            "note": "Use the id or fqdn exactly. Hosts outside the inventory are refused."}


# ---------------- Homer ----------------

@mcp.tool(annotations=RO)
@evidence_tool
async def homer_search_call(homer_host: str, call_id: str, from_ms: int = 0, to_ms: int = 0, days: float = 7, limit: int = 200) -> dict:
    """Search Homer SIP messages for one Call-ID. homer_host from resolve_host. Default window: last 7 days."""
    return await homer.search_call(homer_host, call_id, from_ms or None, to_ms or None, days, limit)


@mcp.tool(annotations=RO)
@evidence_tool
async def homer_export_pcap(homer_host: str, call_id: str, case_key: str, from_ms: int = 0, to_ms: int = 0, days: float = 7) -> dict:
    """Export the SIP messages of one Call-ID as PCAP into cases/<case_key>/Homer/."""
    return await homer.export_pcap(homer_host, call_id, case_key, from_ms or None, to_ms or None, days)


# ---------------- VoIPMonitor ----------------

@mcp.tool(annotations=RO)
@evidence_tool
async def voipmonitor_search_cdr(voip_host: str, call_id: str = "", date_from: str = "", date_to: str = "", days: float = 1, limit: int = 50) -> dict:
    """Search VoIPMonitor CDRs (MOS, loss, jitter per leg). Dates 'YYYY-MM-DDTHH:MM:SS' UTC, else last `days`."""
    return await voipmonitor.search_cdr(voip_host, call_id, date_from, date_to, days, limit)


@mcp.tool(annotations=RO)
@evidence_tool
async def voipmonitor_export_pcap(voip_host: str, cdr_id: int, case_key: str) -> dict:
    """Download the PCAP (SIP+RTP) of one CDR into cases/<case_key>/VoIPMonitor/."""
    return await voipmonitor.export_pcap(voip_host, cdr_id, case_key)


# ---------------- CCS DB ----------------

@mcp.tool(annotations=RO)
@evidence_tool
async def ccs_db_list_schemas(cluster: str) -> dict:
    """SHOW TABLES in the v1 CCS databases of one cluster (cluster id from resolve_host ccs_db)."""
    return await ccs_db.list_schemas(cluster)


@mcp.tool(annotations=RO)
@evidence_tool
async def ccs_db_show_columns(cluster: str, database: str, table: str) -> dict:
    """SHOW COLUMNS for one table in a v1 CCS database."""
    return await ccs_db.show_columns(cluster, database, table)


@mcp.tool(annotations=RO)
@evidence_tool
async def ccs_db_lookup_cnc(cluster: str, cnc_uuid: str, case_key: str = "") -> dict:
    """CNC -> queues, routing TRIGGER_URI, outbound caller ID. Read-only, allowlisted SQL."""
    return await ccs_db.lookup_cnc(cluster, cnc_uuid, case_key or None)


@mcp.tool(annotations=RO)
@evidence_tool
async def ccs_db_lookup_did(cluster: str, cnc_uuid: str, did: str, case_key: str = "") -> dict:
    """DID + CNC -> routing row (exact vs normalized match) and dialplan XML vs routing comparison."""
    return await ccs_db.lookup_did(cluster, cnc_uuid, did, case_key or None)


@mcp.tool(annotations=RO)
@evidence_tool
async def ccs_db_lookup_dialplan(cluster: str, cnc_uuid: str, case_key: str = "") -> dict:
    """CNC dialplan facts extracted from XML (dests, patterns, SIP URIs, CLID) compared with routing. No XML returned."""
    return await ccs_db.lookup_dialplan(cluster, cnc_uuid, case_key or None)


# ---------------- SBC ----------------

@mcp.tool(annotations=RO)
@evidence_tool
async def sbc_download_ini(sbc_host: str, case_key: str) -> dict:
    """GET the running INI from an AudioCodes SBC (id from resolve_host sbc) into cases/<case_key>/SBC/. Read-only."""
    return await sbc_mod.download_ini(sbc_host, case_key)


@mcp.tool(annotations=LOCAL)
@evidence_tool
async def sbc_extract_ini(ini_path: str, tables: list[str] | None = None, ip_group: str = "", manipulation_set: str = "") -> dict:
    """Extract INI tables (IPGroup, MessageManipulations, ...) from a saved INI under the cases folder."""
    return sbc_mod.extract_ini(ini_path, tables, ip_group, manipulation_set)


# ---------------- CloudWatch ----------------

@mcp.tool(annotations=RO)
@evidence_tool
async def cloudwatch_lookup(cluster: str, identifiers: list[str], start_utc: str, end_utc: str, symptom: str = "call-id",
                            log_group_kind: str = "application", limit: int = 500, case_key: str = "") -> dict:
    """Logs Insights over the cluster's Container Insights group. symptom: call-id|media|whisper|lifecycle|recording.
    Times ISO UTC. Uses the user's own saml2aws session; if expired, ask the user to run saml2aws login."""
    return await cloudwatch.lookup(cluster, identifiers, start_utc, end_utc, symptom, log_group_kind, limit, case_key or None)


@mcp.tool(annotations=RO)
@evidence_tool
async def cloudwatch_whoami(cluster: str) -> dict:
    """Check that the user's AWS session for this cluster's profile is active."""
    return await cloudwatch.whoami(cluster)


# ---------------- audio ----------------

@mcp.tool(annotations=LOCAL)
@evidence_tool
async def audio_measure(media_path: str, case_key: str = "") -> dict:
    """Audio metrics per channel (RMS, peak, LUFS, silence, band ratio, one-way silence) for a recording under the cases folder."""
    return await audio.measure(media_path, case_key or None)


# ---------------- validation ----------------

@mcp.tool(annotations=LOCAL)
async def validate_report(summary: str, claims: list[dict], overall_confidence: int, next_steps: list[str] | None = None,
                          case_key: str = "") -> dict:
    """Check a draft conclusion against the evidence actually retrieved in this session.
    claims: [{"text", "category" (sip_signaling|rtp_media|sbc_fault|did_routing|ccs_config|other), "confidence" 0-100,
    "evidence": ["E1", ...]}], claims[0] = primary root cause. Returns capped confidences and problems; present these."""
    try:
        rep = Report(summary=summary, claims=claims, overall_confidence=overall_confidence, next_steps=next_steps or [])
    except Exception as ex:  # noqa: BLE001
        return error(f"invalid report: {ex}")
    v = _validate(rep, LEDGER)
    out = v.model_dump(mode="json", by_alias=True)
    out["not_checked_sources"] = [f"{e.id} {e.tool}: {e.result.summary}" for e in LEDGER if e.result.status in ("not_checked", "auth_expired", "error")]
    if case_key:
        p = case_path(case_key, "reports", f"validated-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.json")
        p.write_text(json.dumps({"report": out, "evidence": [e.model_dump(mode="json") for e in LEDGER]}, indent=2, default=str), "utf-8")
        out["saved_path"] = str(p)
    AUDIT.log("validate", case_key=case_key, overall=v.overall_confidence, adjustments=len(v.adjustments), problems=v.problems)
    return out


def main() -> None:
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    mcp.run("stdio")


if __name__ == "__main__":
    main()
