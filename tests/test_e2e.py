"""End-to-end through the HTTP API with the offline scripted agent and demo connectors."""
import time

import pytest
from fastapi.testclient import TestClient

from nomad_portal.config import load_settings
from nomad_portal.server import create_app

H = {"X-Requested-With": "nomad"}
TICKET = {"key": "DEMO-0001", "ticket_text": "Inbound call rejected 404. Call-ID: demo-call-0001@198.51.100.5"}


@pytest.fixture()
def client(tmp_path):
    app = create_app(load_settings({"NOMAD_DATA_DIR": str(tmp_path)}))
    with TestClient(app) as c:
        c.get("/api/config")  # establishes the session cookie
        c.tmp = tmp_path  # type: ignore[attr-defined]
        yield c


def wait_for(client, cid, pred, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        data = client.get(f"/api/cases/{cid}").json()
        if pred(data):
            return data
        time.sleep(0.05)
    raise AssertionError(f"timeout; last state: {data['status']} waiting={data['waiting_for_login']}")


def login(client, connector, user="demo", password="demo"):
    return client.post(f"/api/connectors/{connector}/login", headers=H, json={"fields": {"username": user, "password": password}})


def test_full_flow_pauses_for_login_then_completes(client):
    cid = client.post("/api/cases", headers=H, json=TICKET).json()["id"]
    state = wait_for(client, cid, lambda d: d["waiting_for_login"])
    assert state["waiting_for_login"] == "homer" and state["status"] == "running"

    assert login(client, "homer").status_code == 200
    state = wait_for(client, cid, lambda d: d["waiting_for_login"] in ("ccs_db",))
    assert login(client, "ccs_db").status_code == 200
    wait_for(client, cid, lambda d: d["waiting_for_login"] == "sbc")
    assert login(client, "sbc").status_code == 200

    done = wait_for(client, cid, lambda d: d["status"] == "awaiting_approval")
    assert [e["result"]["status"] for e in done["evidence"]] == ["ok", "ok", "ok", "ok"]
    rep = done["report"]
    assert rep["problems"] == []
    # The demo agent's last claim is deliberately overconfident: the validator must cap it in code.
    rtp = next(c for c in rep["claims"] if c["category"] == "rtp_media")
    assert rtp["confidence"] == 79
    assert any(a["claim_index"] == 3 and a["from"] == 85 and a["to"] == 79 for a in rep["adjustments"])
    assert rep["claims"][0]["category"] == "did_routing" and rep["claims"][0]["confidence"] == 92


def test_skipping_login_records_not_checked_and_caps_confidence(client):
    cid = client.post("/api/cases", headers=H, json=TICKET).json()["id"]
    for connector in ("homer", "ccs_db", "sbc"):
        wait_for(client, cid, lambda d, c=connector: d["waiting_for_login"] == c)
        assert client.post(f"/api/cases/{cid}/skip_auth", headers=H, json={"connector": connector}).status_code == 200
    done = wait_for(client, cid, lambda d: d["status"] == "awaiting_approval")
    assert {e["result"]["status"] for e in done["evidence"]} == {"not_checked"}
    # Nothing was actually checked, so nothing may be claimed with confidence.
    assert max(c["confidence"] for c in done["report"]["claims"]) <= 49
    assert "Not checked" in done["comment_preview"]


def test_wrong_credentials_are_rejected_and_not_stored(client):
    r = login(client, "homer", password="wrong")
    assert r.status_code == 401 and "wrong" not in r.text
    cfg = client.get("/api/config").json()
    assert next(c for c in cfg["connectors"] if c["id"] == "homer")["logged_in"] is False


def test_login_is_rate_limited(client):
    codes = [login(client, "homer", password="x").status_code for _ in range(7)]
    assert codes[:5] == [401] * 5 and codes[5:] == [429, 429]


def test_publish_requires_approval_and_matching_report(client):
    cid = client.post("/api/cases", headers=H, json=TICKET).json()["id"]
    for connector in ("homer", "ccs_db", "sbc"):
        wait_for(client, cid, lambda d, c=connector: d["waiting_for_login"] == c)
        login(client, connector)
    wait_for(client, cid, lambda d: d["status"] == "awaiting_approval")

    assert client.post(f"/api/cases/{cid}/publish", headers=H).status_code == 409  # not approved yet
    assert client.post(f"/api/cases/{cid}/approve", headers=H).status_code == 200
    # Tamper with the report after approval: the approval no longer matches, so publishing must refuse.
    case = client.app.state.store.get(cid)
    case.report.summary = "tampered after approval"
    r = client.post(f"/api/cases/{cid}/publish", headers=H)
    assert r.status_code == 409 and "approved report" in r.json()["detail"]
    assert not list((client.tmp / "published").glob("*.md"))  # type: ignore[attr-defined]


def test_approve_then_publish_writes_demo_sink(client):
    cid = client.post("/api/cases", headers=H, json=TICKET).json()["id"]
    for connector in ("homer", "ccs_db", "sbc"):
        wait_for(client, cid, lambda d, c=connector: d["waiting_for_login"] == c)
        login(client, connector)
    wait_for(client, cid, lambda d: d["status"] == "awaiting_approval")
    client.post(f"/api/cases/{cid}/approve", headers=H)
    r = client.post(f"/api/cases/{cid}/publish", headers=H)
    assert r.status_code == 200 and r.json()["status"] == "published"
    out = list((client.tmp / "published").glob("*.md"))  # type: ignore[attr-defined]
    assert len(out) == 1 and "Nomad triage draft" in out[0].read_text("utf-8")


def test_state_changing_calls_need_the_csrf_header(client):
    assert client.post("/api/cases", json=TICKET).status_code == 403


def test_cases_are_private_to_their_session(client, tmp_path):
    cid = client.post("/api/cases", headers=H, json=TICKET).json()["id"]
    with TestClient(client.app) as other:
        other.get("/api/config")
        assert other.get(f"/api/cases/{cid}").status_code == 404
        assert other.post(f"/api/cases/{cid}/approve", headers=H).status_code == 404
        assert other.get("/api/cases").json() == []


def test_no_credential_ever_reaches_disk(client):
    cid = client.post("/api/cases", headers=H, json=TICKET).json()["id"]
    wait_for(client, cid, lambda d: d["waiting_for_login"] == "homer")
    login(client, "homer", password="demo")
    wait_for(client, cid, lambda d: d["waiting_for_login"] == "ccs_db")
    login(client, "ccs_db", password="wrong-password-xyz")  # a failed attempt must not be stored either
    client.post(f"/api/cases/{cid}/skip_auth", headers=H, json={"connector": "ccs_db"})
    for p in client.tmp.rglob("*"):  # type: ignore[attr-defined]
        if p.is_file():
            text = p.read_text("utf-8", errors="ignore")
            assert "wrong-password-xyz" not in text, p
            assert '"password"' not in text or '"password": "***"' in text, p


def test_security_headers(client):
    r = client.get("/")
    assert "default-src 'self'" in r.headers["content-security-policy"] and r.headers["x-content-type-options"] == "nosniff"
    c = client.get("/api/config")
    assert c.json()["mode"] == "demo"
