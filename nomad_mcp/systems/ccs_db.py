"""CCS DB (MySQL on CCS cluster RDS), read-only. Ported from tools/ccs-db-mcp (client.ts) and tools/ccs-db/*.ps1.

- Only allowlisted SQL from config/inventory/ccs_db_schema.json plus generated SHOW statements; every statement
  passes assert_read_only_sql. The model never supplies SQL.
- Username is the same on every cluster; the password differs per cluster, so the pop-up is per cluster
  (username prefilled after the first login).
- Dialplan XML is parsed in-process; the XML body and extension passwords are never returned.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

import pymysql
import pymysql.cursors

from nomad_portal.core.did_normalize import classify_did_match, did_variants
from nomad_portal.core.dialplan import DialplanFacts, compare_routing_to_dialplan, extract_dialplan_xml
from nomad_portal.core.sql_guard import V1_DATABASES, assert_read_only_sql, show_columns_sql

from .. import inventory
from ..common import case_path, error, inventory_dir, result
from ..login import VAULT, AuthFailed, Field

SYSTEM = "ccs_db"
FIELDS = [Field("username", "CCS DB username (same on every cluster)"),
          Field("password", "Password for this cluster", secret=True)]
DB = "ccs_api_service_db"


def _schema() -> dict:
    p = inventory_dir() / "ccs_db_schema.json"
    return json.loads(p.read_text("utf-8-sig")) if p.exists() else {}


def _lookup(name: str) -> dict:
    q = _schema().get("lookups", {}).get(name)
    if not q:
        raise LookupError(f"lookup {name!r} not in ccs_db_schema.json")
    return {**q, "sql": q["sql"].replace("?", "%s")}  # schema file uses '?' placeholders; PyMySQL uses %s


def _connect(host: inventory.Host, creds: dict[str, str], database: str | None):
    return pymysql.connect(host=host.fqdn, port=int(host.extra.get("port", 3306)), user=creds["username"],
                           password=creds["password"], database=database, connect_timeout=15, read_timeout=60,
                           cursorclass=pymysql.cursors.DictCursor, client_flag=0, ssl={"ssl": {}} if host.extra.get("tls") else None)


def _query_sync(host: inventory.Host, creds: dict[str, str], database: str | None, sql: str, params: list | None = None) -> list[dict]:
    conn = _connect(host, creds, database)
    try:
        with conn.cursor() as cur:
            cur.execute(assert_read_only_sql(sql), params or None)
            return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()


async def _creds(host: inventory.Host) -> dict[str, str]:
    prefill = {}
    for (s, _), e in list(VAULT._data.items()):  # reuse the username typed for another cluster
        if s == SYSTEM:
            prefill = {"username": e.creds.get("username", "")}
            break

    async def verify(creds: dict[str, str]) -> dict[str, object]:
        try:
            await asyncio.to_thread(_query_sync, host, creds, None, "SELECT 1 AS ok")
        except pymysql.err.OperationalError as ex:
            if ex.args and ex.args[0] == 1045:
                raise AuthFailed("CCS DB rejected the username/password for this cluster.") from None
            raise
        return {}

    e = await VAULT.ensure(SYSTEM, host.id, f"CCS DB {host.id} ({host.region})", FIELDS,
                           "Read-only MySQL login for this cluster. Kept in memory only.", verify, prefill)
    return e.creds


async def _q(host: inventory.Host, database: str | None, sql: str, params: list | None = None) -> list[dict]:
    creds = await _creds(host)
    return await asyncio.to_thread(_query_sync, host, creds, database, sql, params)


def _stored_candidates(trigger_uri: Any, trigger_uris: Any) -> list[str]:
    out: list[str] = []
    if isinstance(trigger_uri, str) and trigger_uri.strip():
        out.append(trigger_uri.strip())

    def walk(o: Any) -> None:
        if isinstance(o, str) and o.strip():
            out.append(o.strip())
        elif isinstance(o, list):
            for x in o:
                walk(x)
        elif isinstance(o, dict):
            for x in o.values():
                walk(x)

    if isinstance(trigger_uris, str):
        try:
            walk(json.loads(trigger_uris))
        except ValueError:
            out.append(trigger_uris)
    elif trigger_uris is not None:
        walk(trigger_uris)
    return list(dict.fromkeys(out))


def _merge(parts: list[DialplanFacts]) -> DialplanFacts:
    m = DialplanFacts(source="+".join(p.source for p in parts), char_length=sum(p.char_length for p in parts))
    for p in parts:
        for attr in ("dest_expressions", "numbers", "sip_uris"):
            for v in getattr(p, attr):
                if v not in getattr(m, attr):
                    getattr(m, attr).append(v)
    return m


async def _dialplan(host: inventory.Host, cnc: str) -> dict[str, Any]:
    meta, cnc_xml, routing = _lookup("dialplanOutboundMeta"), _lookup("dialplanCncTable"), _lookup("routingDests")
    ob_rows = await _q(host, meta["database"], meta["sql"], [cnc])
    cnc_rows = await _q(host, cnc_xml["database"], cnc_xml["sql"], [cnc])
    r_rows = await _q(host, routing["database"], routing["sql"], [cnc])
    ob = ob_rows[0] if ob_rows else {}
    parts = [extract_dialplan_xml(ob.get("DIALPLAN_RULES_XML"), "cnc_dialplan_outbound.DIALPLAN_RULES_XML"),
             extract_dialplan_xml(ob.get("ADVANCED_DIALPLAN_XML"), "cnc_dialplan_outbound.ADVANCED_DIALPLAN_XML"),
             extract_dialplan_xml((cnc_rows[0] if cnc_rows else {}).get("DIALPLAN_OUTBOUND"), "cnc_table.DIALPLAN_OUTBOUND")]
    facts = _merge(parts)
    routing_dests: list[str] = []
    for r in r_rows:
        for d in _stored_candidates(r.get("TRIGGER_URI"), r.get("TRIGGER_URIS")):
            if d not in routing_dests:
                routing_dests.append(d)
    cmp = compare_routing_to_dialplan(routing_dests, facts, did_variants)
    return {
        "cnc_uuid": cnc,
        "default_outbound_caller_id": ob.get("DEFAULT_OUTBOUND_CALLER_ID"),
        "default_itsp_id": ob.get("DEFAULT_ITSP_ID"), "sbc_type": ob.get("SBC_TYPE"),
        "xml_sources": {p.source: (p.skipped or p.char_length) for p in parts},
        "dest_expressions": facts.dest_expressions, "numbers_from_xml": facts.numbers, "sip_uris": facts.sip_uris,
        "routing_dests": routing_dests, "vs_routing": cmp.vs_routing, "xml_match_mode": cmp.match_mode,
        "routing_not_covered_by_xml": cmp.routing_not_covered, "xml_numbers_not_in_routing": cmp.xml_numbers_not_in_routing,
        "note": "Raw XML is not returned. Inbound dests: TRIGGER_* must match the XML (enumerated or pattern). "
                "Outbound CLID is DEFAULT_OUTBOUND_CALLER_ID.",
    }


def _save(case_key: str | None, name: str, payload: Any) -> str | None:
    if not case_key:
        return None
    p = case_path(case_key, "ccs_db", name)
    p.write_text(json.dumps(payload, indent=2, default=str), "utf-8")
    return str(p)


async def list_schemas(cluster: str) -> dict[str, Any]:
    host = inventory.get(SYSTEM, cluster)
    tables = {}
    for db in V1_DATABASES:
        try:
            tables[db] = [next(iter(r.values())) for r in await _q(host, db, "SHOW TABLES")]
        except pymysql.err.MySQLError as ex:
            tables[db] = f"not accessible ({ex.args[0] if ex.args else type(ex).__name__})"
    return result("ok", f"v1 schemas on {host.id}", data=tables, tags=["ccs-db"])


async def show_columns(cluster: str, database: str, table: str) -> dict[str, Any]:
    host = inventory.get(SYSTEM, cluster)
    sql = show_columns_sql(database, table)
    rows = await _q(host, database, sql)
    return result("ok" if rows else "empty", f"{len(rows)} columns in {database}.{table}",
                  data=[{"Field": r.get("Field"), "Type": r.get("Type")} for r in rows], tags=["ccs-db"])


async def lookup_cnc(cluster: str, cnc_uuid: str, case_key: str | None = None) -> dict[str, Any]:
    host = inventory.get(SYSTEM, cluster)
    q = _lookup("cnc")
    rows = await _q(host, q["database"], q["sql"], [cnc_uuid])
    saved = _save(case_key, f"{host.id}-cnc-{cnc_uuid}.json", rows)
    if not rows:
        return result("empty", f"CNC {cnc_uuid} not found on {host.id}.", notes=["Check the cluster: the CNC may live on another one."])
    return result("ok", f"{len(rows)} queue/routing rows for CNC on {host.id}", data=rows, saved_path=saved, tags=["ccs-db"])


async def lookup_did(cluster: str, cnc_uuid: str, did: str, case_key: str | None = None) -> dict[str, Any]:
    host = inventory.get(SYSTEM, cluster)
    variants = did_variants(did)[:8]
    if not variants:
        return error("did has no digits.")
    in_list = ", ".join(["%s"] * len(variants))
    json_or = " OR ".join(["JSON_SEARCH(TRIGGER_URIS, 'one', %s) IS NOT NULL"] * len(variants))
    sql = ("SELECT QUEUE_ID, CNC_ID, CALL_TYPE, QUEUE_STRATEGY, QUEUE_PRIORITY, TRIGGER_URI, TRIGGER_URIS "
           f"FROM queues_routing_configuration WHERE CNC_ID = %s AND (TRIGGER_URI IN ({in_list}) OR {json_or})")
    raw = await _q(host, DB, sql, [cnc_uuid, *variants, *variants])
    rows = []
    for r in raw:
        cls = classify_did_match(did, _stored_candidates(r.get("TRIGGER_URI"), r.get("TRIGGER_URIS")))
        rows.append({k: v for k, v in r.items() if k != "TRIGGER_URIS"} | {"queried_did": did, **cls})
    dialplan = await _dialplan(host, cnc_uuid)
    notes = []
    kinds = {r.get("match") for r in rows}
    if not rows:
        notes.append("DID not routed on this CNC (tried +/digit variants).")
    elif "normalized" in kinds and "exact" not in kinds:
        notes.append("Normalized match only: stored form differs from the queried form (e.g. 1571... vs +1571...). "
                     "If signaling used the queried form, CCS may not route it. Confirm the signaled form in SIP.")
    if dialplan["vs_routing"] == "mismatch":
        notes.append("Dialplan XML and routing TRIGGER_* disagree: possible no-complete cause.")
    saved = _save(case_key, f"{host.id}-did.json", {"did": did, "variants": variants, "rows": rows, "dialplan": dialplan})
    return result("ok" if rows else "empty", f"DID {did}: {len(rows)} routing row(s) on {host.id}; dialplan {dialplan['vs_routing']}",
                  data={"match": "exact" if "exact" in kinds else "normalized" if "normalized" in kinds else "none",
                        "rows": rows, "dialplan": dialplan}, notes=notes, saved_path=saved, tags=["ccs-db"])


async def lookup_dialplan(cluster: str, cnc_uuid: str, case_key: str | None = None) -> dict[str, Any]:
    host = inventory.get(SYSTEM, cluster)
    d = await _dialplan(host, cnc_uuid)
    saved = _save(case_key, f"{host.id}-dialplan-{cnc_uuid}.json", d)
    notes = ["DEFAULT_OUTBOUND_CALLER_ID is outbound CLID; DIALPLAN_OUTBOUND_EDITABLE is only an edit flag."]
    if d["vs_routing"] == "mismatch":
        notes.append("Routing and dialplan XML disagree: treat as a possible no-complete cause.")
    return result("ok", f"dialplan vs routing: {d['vs_routing']} ({d['xml_match_mode']})", data=d, notes=notes,
                  saved_path=saved, tags=["ccs-db"])
