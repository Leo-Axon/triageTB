"""Tests for the local Nomad MCP server. No network: httpx MockTransport, fake MySQL, fake AWS CLI."""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import httpx
import pytest

from nomad_mcp import inventory, login
from nomad_mcp.common import resolve_case_file
from nomad_mcp.systems import audio, ccs_db, cloudwatch, homer, sbc, voipmonitor

REAL_TLS = sbc._tls

PASSWORD = "S3cret-Pa55-xyz"
TEST_PEM = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    inv = tmp_path / "inv"
    inv.mkdir()
    (inv / "homer.json").write_text(json.dumps({"hosts": [
        {"fqdn": "homer-a.example.test", "region": "us-gov-east-1", "env": "gov-prod", "label": "06b"},
        {"fqdn": "homer-b.example.test", "region": "us-gov-west-1", "env": "gov-prod", "label": "06b"}]}))
    (inv / "voipmonitor.json").write_text(json.dumps({"hosts": [
        {"fqdn": "voip-a.example.test", "region": "us-gov-east-1", "env": "gov-prod"}]}))
    (inv / "ccs_db.json").write_text(json.dumps({"port": 3306, "hosts": [
        {"id": "ccs-05", "cluster": "ccs-05", "aliases": ["ccs-5"], "region": "us-gov-east-1", "host": "db.example.test"}]}))
    (inv / "ccs_db_schema.json").write_text(json.dumps({"lookups": {
        "dialplanOutboundMeta": {"database": "ccs_api_service_db", "sql": "SELECT CNC_ID, DEFAULT_OUTBOUND_CALLER_ID, ADVANCED_DIALPLAN_XML, DIALPLAN_RULES_XML FROM cnc_dialplan_outbound WHERE CNC_ID = ?"},
        "dialplanCncTable": {"database": "ccs_api_service_db", "sql": "SELECT CNC_ID, DIALPLAN_OUTBOUND FROM cnc_table WHERE CNC_ID = ?"},
        "routingDests": {"database": "ccs_api_service_db", "sql": "SELECT QUEUE_ID, TRIGGER_URI, TRIGGER_URIS FROM queues_routing_configuration WHERE CNC_ID = ?"},
        "cnc": {"database": "ccs_api_service_db", "sql": "SELECT * FROM cnc_table WHERE CNC_ID = ?"}}}))
    (inv / "sbc.json").write_text(json.dumps({"hosts": [
        {"id": "gov-east-sbc-01", "region": "us-gov-east-1", "env": "gov-prod", "mgmtFqdn": "sbc-mgmt.example.test"}]}))
    (inv / "cloudwatch.json").write_text(json.dumps({"hosts": [
        {"id": "ccs-06b", "eksCluster": "ccs-06b-prod-us-gov-east-1", "region": "us-gov-east-1", "profile": "test-profile"}]}))
    monkeypatch.setenv("NOMAD_INVENTORY_DIR", str(inv))
    monkeypatch.setenv("NOMAD_CASES_DIR", str(tmp_path / "cases"))
    monkeypatch.setenv("NOMAD_NO_ACCOUNT_FILE", str(tmp_path / "no_account.json"))
    monkeypatch.setenv("NOMAD_SBC_CERT_DIR", str(tmp_path / "sbc_certs"))
    from nomad_mcp import credstore
    fake_store: dict = {}
    monkeypatch.setattr(credstore, "load", lambda sy, sc: fake_store.get((sy, sc)))
    monkeypatch.setattr(credstore, "store", lambda sy, sc, c: fake_store.__setitem__((sy, sc), dict(c)) or True)
    monkeypatch.setattr(credstore, "forget", lambda sy, sc=None: fake_store.pop((sy, sc), None) and 1 or 0)
    monkeypatch.setattr(credstore, "STORE_FOR_TESTS", fake_store, raising=False)
    from nomad_mcp.systems import sbc as _sbc
    monkeypatch.setattr(_sbc, "_fetch_cert", lambda fqdn: (TEST_PEM, "AB:CD"))
    monkeypatch.setattr(_sbc, "_tls", lambda pem: True)
    (tmp_path / "cases").mkdir()
    inventory.hosts.cache_clear()
    login.VAULT.__init__()
    from nomad_mcp import server
    server.LEDGER.clear()
    monkeypatch.setattr(server, "AUDIT", server.Audit(tmp_path / "audit.jsonl"))
    yield tmp_path
    inventory.hosts.cache_clear()


def popup_answers(monkeypatch, *answers):
    """Replace the browser pop-up with scripted answers; records how often it was opened."""
    calls = []

    def fake(title, fields, hint, prefill):
        calls.append({"title": title, "prefill": prefill})
        a = answers[min(len(calls) - 1, len(answers) - 1)]
        return dict(a) if isinstance(a, dict) else a
    monkeypatch.setattr(login, "ask_in_browser", fake)
    return calls


def mock_http(monkeypatch, module, handler):
    def client(*_a, **_k):
        return httpx.AsyncClient(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(module, "_client", client)


async def call(name, **args):
    from nomad_mcp import server
    r = await server.mcp.call_tool(name, args)
    return json.loads(r.content[0].text)


# ---------------- inventory ----------------

def test_inventory_exact_alias_and_refusal():
    assert inventory.get("ccs_db", "ccs-5").id == "ccs-05"
    with pytest.raises(LookupError, match="ambiguous"):
        inventory.get("homer", "06b")
    with pytest.raises(LookupError, match="not in the"):
        inventory.get("homer", "evil.example.com")
    assert [h.fqdn for h in inventory.search("homer", "gov west")] == ["homer-b.example.test"]


def test_case_files_cannot_escape(env):
    with pytest.raises(ValueError):
        resolve_case_file(str(env / "inv" / "homer.json"))


# ---------------- login pop-up (real local HTTP server) ----------------

def _drive_popup(action: str, origin: str | None = None, path_suffix: str = ""):
    box = {}

    def on_url(url):
        def go():
            u = url + path_suffix
            try:
                box["get"] = urllib.request.urlopen(u).status
            except urllib.error.HTTPError as e:
                box["get"] = e.code
            data = f"username=alice&password={PASSWORD}&_action={action}".encode()
            req = urllib.request.Request(url, data=data, method="POST")
            if origin:
                req.add_header("Origin", origin)
            try:
                box["post"] = urllib.request.urlopen(req).status
            except urllib.error.HTTPError as e:
                box["post"] = e.code
        threading.Thread(target=go, daemon=True).start()

    fields = [login.Field("username", "User"), login.Field("password", "Password", secret=True)]
    creds = login.ask_in_browser("Test", fields, "hint", {}, timeout=5, open_browser=False, on_url=on_url)
    return creds, box


def test_popup_returns_typed_credentials():
    creds, box = _drive_popup("login")
    assert box["get"] == 200 and creds == {"username": "alice", "password": PASSWORD}


def test_popup_skip_and_wrong_path():
    creds, box = _drive_popup("skip", path_suffix="x")
    assert creds is None and box["get"] == 404


def test_popup_refuses_foreign_origin():
    creds, box = _drive_popup("login", origin="https://evil.example.com")
    assert box["post"] == 403 and creds is None


# ---------------- Homer ----------------

def homer_handler(auth_ok=True, rows=3):
    def h(req: httpx.Request):
        if req.url.path == "/api/v3/auth":
            body = json.loads(req.content)
            ok = auth_ok and body["password"] == PASSWORD
            return httpx.Response(200 if ok else 401, json={"token": "jwt-token-abc"} if ok else {})
        assert req.headers["Authorization"] == "Bearer jwt-token-abc"
        return httpx.Response(200, json={"data": [{"method": "INVITE", "srcIp": "198.51.100.1", "callid": "c1"}] * rows})
    return h


async def test_homer_popup_login_then_search(monkeypatch, env):
    calls = popup_answers(monkeypatch, {"username": "alice", "password": PASSWORD})
    mock_http(monkeypatch, homer, homer_handler())
    r = await call("homer_search_call", homer_host="homer-a.example.test", call_id="c1")
    assert r["status"] == "ok" and r["evidence_id"] == "E1" and r["data"]["row_count"] == 3
    r2 = await call("homer_search_call", homer_host="homer-b.example.test", call_id="c1")
    assert r2["status"] == "ok" and len(calls) == 1  # one pop-up for all Homer hosts
    blob = json.dumps([r, r2]) + (env / "audit.jsonl").read_text()
    assert PASSWORD not in blob and "jwt-token-abc" not in blob


async def test_homer_wrong_password_is_dropped(monkeypatch):
    popup_answers(monkeypatch, {"username": "alice", "password": "wrong"})
    mock_http(monkeypatch, homer, homer_handler())
    r = await call("homer_search_call", homer_host="homer-a.example.test", call_id="c1")
    assert r["status"] == "auth_expired" and login.VAULT.get("homer") is None


async def test_skip_is_not_checked_and_remembered(monkeypatch):
    calls = popup_answers(monkeypatch, None)
    mock_http(monkeypatch, homer, homer_handler())
    r1 = await call("homer_search_call", homer_host="homer-a.example.test", call_id="c1")
    r2 = await call("homer_search_call", homer_host="homer-a.example.test", call_id="c2")
    assert r1["status"] == r2["status"] == "not_checked" and len(calls) == 1
    await call("nomad_login", system="homer")
    await call("homer_search_call", homer_host="homer-a.example.test", call_id="c3")
    assert len(calls) == 2


async def test_homer_empty_and_truncated(monkeypatch):
    popup_answers(monkeypatch, {"username": "alice", "password": PASSWORD})
    mock_http(monkeypatch, homer, homer_handler(rows=0))
    r = await call("homer_search_call", homer_host="homer-a.example.test", call_id="c1")
    assert r["status"] == "empty" and "another Homer host" in r["notes"][0]
    mock_http(monkeypatch, homer, homer_handler(rows=5))
    r = await call("homer_search_call", homer_host="homer-a.example.test", call_id="c1", limit=5)
    assert r["status"] == "truncated"


async def test_homer_export_pcap_saved_in_case(monkeypatch, env):
    popup_answers(monkeypatch, {"username": "alice", "password": PASSWORD})

    def h(req):
        if req.url.path == "/api/v3/auth":
            return httpx.Response(200, json={"token": "jwt-token-abc"})
        return httpx.Response(200, content=bytes.fromhex("D4C3B2A1") + b"\0" * 40,
                              headers={"content-disposition": 'attachment; filename="../../evil.pcap"'})
    mock_http(monkeypatch, homer, h)
    r = await call("homer_export_pcap", homer_host="homer-a.example.test", call_id="c1", case_key="REP-123")
    assert r["status"] == "ok" and r["looks_like_pcap"]
    assert r["saved_path"].endswith("evil.pcap") and str(env / "cases" / "REP-123" / "Homer") in r["saved_path"]


# ---------------- VoIPMonitor ----------------

async def test_voipmonitor_search(monkeypatch):
    popup_answers(monkeypatch, {"username": "bob", "password": PASSWORD})

    def h(req):
        form = dict(x.split("=") for x in req.content.decode().split("&"))
        if form.get("module") == "bypass_login":
            return httpx.Response(200, json={"SID": "sid123"})
        assert req.headers["cookie"] == "PHPSESSID=sid123"
        return httpx.Response(200, json={"success": True, "results": [{"id": 7, "a_mos_f1_mult10": 41, "secret_col": "x"}]})
    mock_http(monkeypatch, voipmonitor, h)
    r = await call("voipmonitor_search_cdr", voip_host="voip-a.example.test", call_id="c1")
    assert r["status"] == "ok" and r["data"]["rows"] == [{"id": 7, "a_mos_f1_mult10": 41}] and "media" in r["tags"]


# ---------------- CCS DB ----------------

async def test_ccs_did_normalized_match_and_dialplan(monkeypatch):
    popup_answers(monkeypatch, {"username": "ro", "password": PASSWORD})
    seen = []

    def fake_query(host, creds, database, sql, params=None):
        seen.append(sql)
        if sql.startswith("SELECT 1"):
            return [{"ok": 1}]
        if "JSON_SEARCH" in sql:
            return [{"QUEUE_ID": "q1", "TRIGGER_URI": "+15555550142", "TRIGGER_URIS": None}]
        if "cnc_dialplan_outbound" in sql:
            return [{"DEFAULT_OUTBOUND_CALLER_ID": "+15555550100", "DIALPLAN_RULES_XML":
                     '<condition field="destination_number" expression="^\\+15555550142$"/>', "ADVANCED_DIALPLAN_XML": None}]
        if "queues_routing_configuration" in sql:
            return [{"TRIGGER_URI": "+15555550142", "TRIGGER_URIS": None}]
        return []
    monkeypatch.setattr(ccs_db, "_query_sync", fake_query)
    r = await call("ccs_db_lookup_did", cluster="ccs-5", cnc_uuid="cnc-1", did="5555550142")
    assert r["status"] == "ok" and r["data"]["match"] == "normalized"
    assert r["data"]["dialplan"]["vs_routing"] == "aligned"
    assert all("%s" in s or s.startswith("SELECT 1") for s in seen)  # '?' placeholders converted


async def test_remembered_login_skips_popup_and_bad_one_is_forgotten(monkeypatch):
    from nomad_mcp import credstore
    calls = popup_answers(monkeypatch, {"username": "ac", "password": PASSWORD, "_remember": "1"})
    seen = []

    def h(req):
        seen.append(req.headers.get("authorization"))
        return httpx.Response(200, json={}) if req.url.path == "/api/v1/status" else httpx.Response(403)
    mock_http(monkeypatch, sbc, h)
    await call("sbc_download_ini", sbc_host="gov-east-sbc-01", case_key="REP-1")
    assert len(calls) == 1 and credstore.STORE_FOR_TESTS[("sbc", "gov-east-sbc-01")] == {"username": "ac", "password": PASSWORD}
    login.VAULT.__init__()  # next run: no pop-up
    await call("sbc_download_ini", sbc_host="gov-east-sbc-01", case_key="REP-1")
    assert len(calls) == 1
    credstore.STORE_FOR_TESTS[("sbc", "gov-east-sbc-01")] = {"username": "ac", "password": "old"}
    login.VAULT.__init__()

    def h2(req):
        ok = req.headers.get("authorization") in (None, sbc._basic({"username": "ac", "password": PASSWORD}))
        return httpx.Response(200 if ok else 401, json={}) if req.url.path == "/api/v1/status" else httpx.Response(403)
    mock_http(monkeypatch, sbc, h2)
    await call("sbc_download_ini", sbc_host="gov-east-sbc-01", case_key="REP-1")
    assert len(calls) == 2 and credstore.STORE_FOR_TESTS[("sbc", "gov-east-sbc-01")]["password"] == PASSWORD


def test_credstore_roundtrip_in_windows_credential_manager(tmp_path, monkeypatch):
    import importlib, sys
    import nomad_mcp.credstore as real
    real = importlib.reload(real)
    if not real.available():
        return
    monkeypatch.setenv("NOMAD_SAVED_LOGINS_FILE", str(tmp_path / "saved.json"))
    try:
        assert real.store("pytest-nomad", "x", {"username": "u", "password": PASSWORD})
        assert real.load("pytest-nomad", "x") == {"username": "u", "password": PASSWORD}
        assert real.saved() == [{"system": "pytest-nomad", "scope": "x"}]
        assert PASSWORD not in (tmp_path / "saved.json").read_text()
    finally:
        real.forget("pytest-nomad", "x")
    assert real.load("pytest-nomad", "x") is None and real.saved() == []


async def test_no_account_stops_asking(monkeypatch):
    calls = popup_answers(monkeypatch, login.NO_ACCOUNT)
    r = await call("ccs_db_lookup_cnc", cluster="ccs-05", cnc_uuid="2ea2b4ba-f2ba-474a-9cbf-9342c1162626", case_key="REP-1")
    assert r["status"] == "not_checked" and "no account" in r["summary"]
    login.VAULT.__init__()  # a new run (new MCP process) must still not ask
    r = await call("ccs_db_lookup_cnc", cluster="ccs-05", cnc_uuid="2ea2b4ba-f2ba-474a-9cbf-9342c1162626", case_key="REP-1")
    assert r["status"] == "not_checked" and len(calls) == 1 and login.no_account_systems() == ["ccs_db"]
    login.set_no_account("ccs_db", False)
    assert login.no_account_systems() == []


async def test_ccs_sql_guard_blocks_writes():
    from nomad_portal.core.sql_guard import assert_read_only_sql
    with pytest.raises(ValueError):
        assert_read_only_sql("SELECT 1; DROP TABLE x")


# ---------------- SBC ----------------

async def test_sbc_pins_certificate_after_login(monkeypatch, env):
    calls = popup_answers(monkeypatch, {"username": "ac", "password": PASSWORD})
    seen = {}
    monkeypatch.setattr(login, "ask_in_browser", lambda t, f, hint, p: (seen.setdefault("hint", hint), calls.append(1))
                        and {"username": "ac", "password": PASSWORD})

    def h(req):
        return httpx.Response(200, json={}) if req.url.path == "/api/v1/status" else httpx.Response(403)
    mock_http(monkeypatch, sbc, h)
    await call("sbc_download_ini", sbc_host="gov-east-sbc-01", case_key="REP-1")
    assert "AB:CD" in seen["hint"]
    assert (env / "sbc_certs" / "gov-east-sbc-01.pem").read_text() == TEST_PEM


def test_sbc_tls_trusts_only_the_pin(monkeypatch):
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "ACL_1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    monkeypatch.delenv("NOMAD_CA_BUNDLE", raising=False)
    ctx = REAL_TLS(pem)
    assert ctx.verify_mode.name == "CERT_REQUIRED" and not ctx.check_hostname and ctx.cert_store_stats()["x509"] == 1
    assert REAL_TLS(None) is True


async def test_sbc_unreachable_is_network_error_without_popup(monkeypatch):
    from nomad_mcp import login
    asked = []
    monkeypatch.setattr(login, "ask_in_browser", lambda *a, **k: asked.append(1))

    def h(req):
        raise httpx.ConnectError("no route", request=req)
    mock_http(monkeypatch, sbc, h)
    r = await call("sbc_download_ini", sbc_host="gov-east-sbc-01", case_key="REP-1")
    assert r["status"] == "error" and "not a login problem" in r["summary"] and not asked

async def test_sbc_403_is_not_checked(monkeypatch):
    popup_answers(monkeypatch, {"username": "ac", "password": PASSWORD})

    def h(req):
        return httpx.Response(200, json={}) if req.url.path == "/api/v1/status" else httpx.Response(403)
    mock_http(monkeypatch, sbc, h)
    r = await call("sbc_download_ini", sbc_host="gov-east-sbc-01", case_key="REP-1")
    assert r["status"] == "not_checked" and "Security Administrator" in r["notes"][0]


async def test_sbc_ini_download_and_extract(monkeypatch):
    popup_answers(monkeypatch, {"username": "ac", "password": PASSWORD})
    ini = ";Board: Mediant\n[ IPGroup ]\nFORMAT Index = Name, Type;\nIPGroup 0 = \"Carrier\", 0;\n[ \\IPGroup ]\n"

    def h(req):
        return httpx.Response(200, json={}) if req.url.path == "/api/v1/status" else httpx.Response(200, text=ini * 5)
    mock_http(monkeypatch, sbc, h)
    r = await call("sbc_download_ini", sbc_host="gov-east-sbc-01", case_key="REP-1")
    assert r["status"] == "ok" and "sbc-ini" in r["tags"]
    x = await call("sbc_extract_ini", ini_path=r["saved_path"], tables=["IPGroup"])
    assert x["status"] == "ok" and "IPGroup" in x["data"]


# ---------------- CloudWatch ----------------

def test_cloudwatch_query_escapes_identifiers():
    q = cloudwatch.build_query("media", ["a.b/c|d"], 50)
    assert "a\\.b\\/c\\|d" in q and "rtpPacketLoss" in q and q.endswith("limit 50")


async def test_cloudwatch_expired_session(monkeypatch):
    async def fake_aws(args, profile, region):
        raise cloudwatch.AwsAuthExpired(profile)
    monkeypatch.setattr(cloudwatch, "_aws", fake_aws)
    r = await call("cloudwatch_lookup", cluster="ccs-06b", identifiers=["c1"], start_utc="2026-12-01T00:00:00Z",
                   end_utc="2026-12-01T01:00:00Z")
    assert r["status"] == "auth_expired" and any("saml2aws login -a test-profile" in n for n in r["notes"])


# ---------------- audio ----------------

def test_audio_parse_and_one_way():
    log = ("[Parsed_astats_0 @ 1] Overall\nRMS level dB: -20.5\nPeak level dB: -3.0\nNumber of clipped samples: 0\nNumber of samples: 10\n"
           "[Parsed_astats_1 @ 2] Overall\nRMS level dB: -22.0\nPeak level dB: -5\nNumber of samples: 10\n"
           "[Parsed_astats_2 @ 3] Overall\nRMS level dB: -45.0\nPeak level dB: -20\nNumber of samples: 10\n"
           "silence_duration: 1.5\n    I:         -23.0 LUFS\n")
    ch0 = {"index": 0, **audio.parse_channel_log(log, 16000)}
    assert ch0["band_delta_db"] == -23.0 and "dull_spectrum" in ch0["hints"] and ch0["silence_duration_s"] == 1.5
    dead = log.replace("-20.5", "-inf")
    ch1 = {"index": 1, **audio.parse_channel_log(dead, 16000)}
    assert ch1["digital_silence"]
    audio.one_way_hint([ch0, ch1])
    assert "one_way_silence" in ch1["hints"]


# ---------------- validation ----------------

async def test_validate_report_uses_real_evidence(monkeypatch):
    popup_answers(monkeypatch, None)
    mock_http(monkeypatch, homer, homer_handler())
    await call("homer_search_call", homer_host="homer-a.example.test", call_id="c1")  # E1 not_checked
    from nomad_mcp import server
    r = await server.mcp.call_tool("validate_report", {
        "summary": "x", "overall_confidence": 95, "claims": [
            {"text": "SIP 404 at FreeSWITCH", "category": "sip_signaling", "confidence": 95, "evidence": ["E1"]},
            {"text": "made up", "category": "other", "confidence": 90, "evidence": ["E99"]}]})
    v = json.loads(r.content[0].text)
    assert v["claims"][0]["confidence"] == 49 and v["overall_confidence"] == 49
    assert any("E99" in p for p in v["problems"]) and v["not_checked_sources"]
