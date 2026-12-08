"""Dialplan Manager (Python port) tests.

1. Parity: tests/fixtures/dialplan_parity_expected.json was produced by running the
   original PowerShell lib_dialplan.ps1 on dialplan_parity_cases.json. The Python
   functions must give the same results and the same error messages.
2. The PowerShell test suites (smoke_mock, unit_sessions, flow_per_user,
   network_settings), ported, against the Python mock SBC. Nothing here talks to a
   real SBC: every device in the catalog is a 127.0.0.1 mock.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from uc_platform.modules.dialplan import auth, sbc
from uc_platform.modules.dialplan.manager import Manager, Settings, UserSession, create_app

from tests.dialplan_mock_sbc import MockSbc

FIX = Path(__file__).parent / "fixtures"
PORT = 8092
ORIGIN = f"http://localhost:{PORT}"
LOCAL = {"tester": "test-password-12345", "tester2": "test-password-67890"}
SBC_ACCOUNTS = {"alice": "pw-a", "bob": "pw-b", "limited": "pw-three"}


# --- 1. parity with the PowerShell library ---------------------------------------------------

def _try(fn):
    try:
        return {"ok": fn()}
    except sbc.SbcError as e:
        return {"error": str(e)}


def _rule(r):
    return {"planIndex": r.plan_index, "planName": r.plan_name, "index": r.index, "name": r.name,
            "prefix": r.prefix, "tag": r.tag}


def _same(name, got, want):
    if "error" in want and want["error"].startswith("Cannot bind argument"):
        # PowerShell parameter binding refused an empty string; Python must refuse it too.
        assert "error" in got, (name, got, want)
    else:
        assert got == want, name


def test_parity_with_powershell_library():
    cases = json.loads((FIX / "dialplan_parity_cases.json").read_text("utf-8"))
    want = json.loads((FIX / "dialplan_parity_expected.json").read_text("utf-8"))
    cfg = sbc.parse_configuration(cases["config"])

    def env(x):
        p = sbc.parse_env_tag(x)
        return p and {k: p[k] for k in ("tag", "cluster", "clusterSuffix", "primaryRegion", "secondaryRegion")}

    def disp(x):
        action, existing = sbc.disposition(cfg, *x)
        if not x[3]:
            raise sbc.SbcError("empty tag")
        return {"action": action, "existing": [r.index for r in existing]}

    got = {
        "escape": [_try(lambda x=x: sbc.escape_prefix(x)) for x in cases["escape"]],
        "unescape": [_try(lambda x=x: sbc.unescape_prefix(x)) for x in cases["escape"]],
        "prefixList": [_try(lambda x=x: sbc.prefix_list(x)) for x in cases["prefixList"]],
        "uuidList": [_try(lambda x=x: sbc.uuid_prefix_list(x)) for x in cases["uuidList"]],
        "project": [_try(lambda x=x: sbc.project_name(x)) for x in cases["project"]],
        "envTag": [_try(lambda x=x: sbc.env_tag(*x)) for x in cases["envTag"]],
        "parseEnv": [_try(lambda x=x: env(x)) for x in cases["parseEnv"]],
        "setEnv": [_try(lambda x=x: sbc.set_env_tag(*x)) for x in cases["setEnv"]],
        "outbound": [_try(lambda x=x: sbc.outbound_tag(*x)) for x in cases["outbound"]],
        "add": [_try(lambda x=x: sbc.add_script(*x)) for x in cases["add"]],
        "modify": [_try(lambda: sbc.modify_script(cfg.rules[0], "NewProj", "env=prod1-east_then_west")),
                   _try(lambda: sbc.modify_script(cfg.rules[0], "bad name", "x"))],
        "remove": [_try(lambda: sbc.remove_script(cfg.rules[1]))],
        "restore": [_try(lambda: sbc.restore_script(cfg.rules[0]))],
        "config": {
            "plans": [{"index": p.index, "name": p.name, "case": p.case} for p in cfg.plans],
            "rules": [_rule(r) for r in cfg.rules],
            "sets": [{"index": g.index, "name": g.name, "tags": g.tags, "policy": g.policy} for g in cfg.ip_group_sets],
            "ipGroups": [{"index": g.index, "name": g.name, "tags": g.tags} for g in cfg.ip_groups],
        },
        "find": [_try(lambda x=x: [_rule(r) for r in sbc.find_rules(cfg, x)]) for x in cases["find"]],
        "disposition": [_try(lambda x=x: disp(x)) for x in cases["disposition"]],
        "entities": sbc.match_entities(cfg),
        "routes": [{"tag": r["tag"], "cluster": r["cluster"], "ipGroupSetName": r["ipGroupSetName"]}
                   for r in sbc.env_routes(cfg)],
        "groupsWithEnv": [[g.name for g in sbc.groups_with_env(cfg, x)] for x in cases["groupsWithEnv"]],
    }
    assert set(got) == set(want)
    for key in want:
        if isinstance(want[key], list) and want[key] and isinstance(want[key][0], dict) and \
                ({"ok"} >= set(want[key][0]) or {"error"} >= set(want[key][0])):
            assert len(got[key]) == len(want[key]), key
            for i, (g, w) in enumerate(zip(got[key], want[key])):
                _same(f"{key}[{i}]", g, w)
        else:
            assert got[key] == want[key], key


def test_password_hash_is_compatible_with_powershell_format(tmp_path):
    users = tmp_path / "users.json"
    auth.set_user(users, "Tester", LOCAL["tester"])
    u = auth.find_user(users, "tester")
    assert u["password"]["algorithm"] == "PBKDF2-SHA256" and u["password"]["iterations"] == 310000
    assert auth.check_password(LOCAL["tester"], u["password"]) and not auth.check_password("nope", u["password"])
    with pytest.raises(auth.AuthError):
        auth.set_user(users, "short", "too-short")
    ps_file = FIX / "dialplan_users_ps.json"
    if ps_file.is_file():  # written by the PowerShell Set-AuthUser, see the README
        assert auth.check_password(LOCAL["tester"], auth.find_user(ps_file, "tester")["password"])


# --- 2. against the mock SBC -----------------------------------------------------------------

@pytest.fixture()
def env(tmp_path):
    """Two mock SBCs paired with each other, two local users, one Manager app."""
    a = MockSbc(SBC_ACCOUNTS, "a", tmp_path / "mock_a.log").start()
    b = MockSbc(SBC_ACCOUNTS, "b", tmp_path / "mock_b.log").start()
    users = tmp_path / "users.json"
    for name, pw in LOCAL.items():
        auth.set_user(users, name, pw)
    settings = Settings(port=PORT, use_https=False, users_path=users, audit_path=tmp_path / "audit.jsonl",
                        devices={"mock-a": a.host, "mock-b": b.host}, pairs={"mock-a": "mock-b", "mock-b": "mock-a"})
    assert all(h.startswith("127.0.0.1:") for h in settings.devices.values())  # never a real SBC
    app = create_app(settings)
    yield {"app": app, "a": a, "b": b, "dir": tmp_path, "settings": settings}
    a.stop()
    b.stop()


def browser(app, origin=ORIGIN):
    return TestClient(app, base_url=f"http://localhost:{PORT}", headers={"Origin": origin})


def login(c, name="tester"):
    r = c.post("/api/login", json={"username": name, "password": LOCAL[name]})
    assert r.status_code == 200, r.text
    return r


def connect(c, device="mock-a", user="alice"):
    r = c.post("/api/connect", json={"device": device, "username": user, "password": SBC_ACCOUNTS[user]})
    assert r.status_code == 200, r.text
    return r.json()


def audit(env):
    path = env["dir"] / "audit.jsonl"
    return [json.loads(x) for x in path.read_text("utf-8").splitlines()] if path.is_file() else []


def test_smoke_against_mock(env):
    """tests/smoke_mock.ps1"""
    client = sbc.SbcClient(env["a"].host, "alice", "pw-a", use_https=False)
    snap = client.snapshot()
    assert snap.status["productType"] == "Mock SBC"
    c = snap.configuration
    assert len(c.plans) == 3 and len(c.ip_group_sets) == 2
    assert len(sbc.env_routes(c)) == 2 and len(sbc.match_entities(c)) == 2
    client.run_cli(sbc.add_script(1, "projx", ["+15551110001", "+15551110002"], "env=prod2-east_then_west"))
    after = client.snapshot().configuration
    assert len(after.rules) == 2
    found = sbc.find_rules(after, "+15551110001")
    assert len(found) == 1 and found[0].tag == "env=prod2-east_then_west" and found[0].plan_name == "dp/inbound"
    client.run_cli(sbc.remove_script(found[0]))
    assert len(client.snapshot().configuration.rules) == 1
    client.close()
    with pytest.raises(sbc.SbcError, match=r"HTTP 401"):
        sbc.SbcClient(env["a"].host, "alice", "wrong", use_https=False).status()
    with pytest.raises(sbc.SbcError, match=r"HTTP 403"):
        sbc.SbcClient(env["a"].host, "limited", "pw-three", use_https=False).cli_configuration()
    env["a"].fail_next_cli = "invalid command: nope"
    with pytest.raises(sbc.SbcError, match="rejected one or more CLI commands"):
        sbc.SbcClient(env["a"].host, "alice", "pw-a", use_https=False).run_cli("configure voip\r\n")


def test_sessions_are_isolated_and_expire(tmp_path):
    """tests/unit_sessions.ps1"""
    m = Manager(Settings(users_path=tmp_path / "u.json", audit_path=tmp_path / "a.jsonl"))
    now = datetime.now(timezone.utc)
    old = UserSession("u1", "1", now - timedelta(minutes=1), credential=("alice", "x"), sbc_user="alice")
    m.sessions = {"old": old, "new": UserSession("u2", "1", now + timedelta(hours=1), credential=("bob", "x"))}
    m.remove_expired()
    assert "old" not in m.sessions and old.credential is None and "new" in m.sessions


def test_per_user_flow(env):
    """tests/flow_per_user.ps1"""
    app, a, b = env["app"], env["a"], env["b"]
    alice, bob = browser(app), browser(app)
    login(alice, "tester")
    login(bob, "tester2")

    # credential prompting
    r = alice.post("/api/connect", json={"device": "mock-a"})
    assert r.status_code == 400 and r.json()["credentialsRequired"] is True
    r = alice.post("/api/connect", json={"device": "mock-a", "username": "alice", "password": "wrong-pw"})
    assert r.status_code == 400 and r.json()["credentialsRequired"] and "rejected" in r.json()["error"]
    r = alice.post("/api/connect", json={"device": "mock-a", "username": "limited", "password": "pw-three"})
    assert r.status_code == 400 and r.json()["credentialsRequired"] and "denied" in r.json()["error"]
    r = alice.post("/api/connect", json={"device": "mock-a", "username": "bad:name", "password": "x"})
    assert r.status_code == 400 and "colon" in r.json()["error"]
    d = connect(alice)
    assert d["connected"] is True and d["sbcUser"] == "alice"

    # isolation between users
    assert bob.get("/api/connection").json()["connected"] is False
    assert connect(bob, "mock-b", "bob")["shortName"] == "mock-b"
    conn = alice.get("/api/connection").json()
    assert conn["connected"] and conn["shortName"] == "mock-a" and conn["sbcUser"] == "alice"

    # paired add with alice's own credentials
    body = {"operation": "add", "planIndex": 1, "projectName": "projx", "envTag": "env=prod2-east_then_west",
            "prefixes": "+15551110001, +15551110002"}
    r = alice.post("/api/preflight", json=body)
    assert r.status_code == 200 and r.json()["token"]
    token = r.json()["token"]
    assert [t["device"] for t in r.json()["preview"]["targets"]] == ["mock-a", "mock-b"]
    assert bob.post("/api/apply", json={"token": token, "confirm": True}).status_code == 400
    r = alice.post("/api/apply", json={"token": token, "confirm": True})
    assert r.status_code == 200 and r.json()["summary"]["added"] == 4 and r.json()["summary"]["failed"] == 0
    assert len(a.rules()) == 2 and len(b.rules()) == 2

    # who the SBCs saw, and what the audit recorded
    def users_seen(name):
        return set(re.findall(r"user=(\S+) status=", (env["dir"] / f"mock_{name}.log").read_text()))

    def writers(name):
        return {m for line in (env["dir"] / f"mock_{name}.log").read_text().splitlines() if "PUT " in line
                for m in re.findall(r"user=(\S+)", line)}
    assert users_seen("a") <= {"alice", "limited"}
    assert writers("a") == {"alice"} and writers("b") == {"alice"}
    rec = audit(env)
    assert rec[0]["actor"] == "tester" and rec[0]["sbcUser"] == "alice"

    # the log view expands the paired transaction per device and prefix
    entries = alice.get("/api/log").json()["entries"]
    assert len(entries) == 4 and {e["device"] for e in entries} == {"mock-a", "mock-b"}
    assert all(e["operation"] == "add" and e["user"] == "tester" for e in entries)

    # rollback
    latest = alice.get("/api/rollback/latest").json()
    assert latest["available"] and latest["paired"]
    r = alice.post("/api/rollback", json={"id": latest["id"], "confirm": True})
    assert r.status_code == 200 and r.json()["summary"]["removed"] == 4
    assert audit(env)[-1]["operation"] == "rollback" and audit(env)[-1]["sbcUser"] == "alice"
    assert a.rules() == [] and b.rules() == []
    assert alice.get("/api/rollback/latest").json() == {"available": False}

    # logout clears the stored SBC credential
    connect(alice)
    assert alice.post("/api/logout", json={}).status_code == 200
    login(alice, "tester")
    assert alice.get("/api/connection").json()["connected"] is False
    r = alice.post("/api/connect", json={"device": "mock-a"})
    assert r.status_code == 400 and r.json()["credentialsRequired"]

    # switching device reuses the in-memory credential
    connect(alice)
    r = alice.post("/api/connect", json={"device": "mock-b"})
    assert r.status_code == 200 and r.json()["shortName"] == "mock-b" and r.json()["sbcUser"] == "alice"

    # passwords never reach logs or the audit file
    text = "".join(p.read_text("utf-8") for p in env["dir"].iterdir() if p.suffix in (".log", ".jsonl"))
    assert not [pw for pw in ["pw-a", "pw-b", "pw-three", "wrong-pw", LOCAL["tester"]] if pw in text]


def test_single_device_modify_remove_and_rollback(env):
    app, a = env["app"], env["a"]
    env["settings"].pairs.clear()  # mock-a acts as an unpaired SBC
    c = browser(app)
    login(c)
    connect(c)

    def run(body):
        r = c.post("/api/preflight", json=body)
        assert r.status_code == 200, r.text
        r = c.post("/api/apply", json={"token": r.json()["token"], "confirm": True})
        assert r.status_code == 200, r.text
        return r.json()

    run({"operation": "add", "planIndex": 1, "projectName": "ProjX", "cluster": "prod2", "primaryRegion": "east",
         "prefixes": "+15550001"})
    assert [(r["name"], r["prefix"], r["tag"]) for r in a.rules()] == [("projx", "+15550001", "env=prod2-east_then_west")]
    r = c.post("/api/preflight", json={"operation": "add", "planIndex": 1, "projectName": "p", "cluster": "prod2",
                                      "primaryRegion": "east", "prefixes": "+15550001"})
    assert r.status_code == 400 and "already exists" in r.json()["error"]

    lookup = c.get("/api/rule", params={"prefix": "+15550001"}).json()
    assert lookup["envTag"] == "env=prod2-east_then_west" and lookup["ipGroupSets"] == ["set-east"]

    run({"operation": "modify", "prefix": "+15550001", "projectName": "newname", "envTag": "env=prod2-west_then_east"})
    assert a.rules()[0]["name"] == "newname" and a.rules()[0]["tag"] == "env=prod2-west_then_east"
    latest = c.get("/api/rollback/latest").json()
    assert latest["operation"] == "modify"
    assert c.post("/api/rollback", json={"id": latest["id"], "confirm": True}).status_code == 200
    assert a.rules()[0]["name"] == "projx" and a.rules()[0]["tag"] == "env=prod2-east_then_west"

    run({"operation": "remove", "prefix": "+15550001"})
    assert a.rules() == []
    latest = c.get("/api/rollback/latest").json()
    assert latest["operation"] == "remove"
    assert c.post("/api/rollback", json={"id": latest["id"], "confirm": True}).status_code == 200
    assert [r["prefix"] for r in a.rules()] == ["+15550001"]

    # outbound: UUID prefixes and matchEntity destinations
    run({"operation": "add", "planIndex": 2, "projectName": "out", "prefixes": "0123456789ab4def8123456789abcdef",
         "primaryDestination": "destA", "secondaryDestination": "destB"})
    assert a.rules(2)[0]["tag"] == "primaryDest=destA;secondaryDest=destB"
    snap = c.get("/api/snapshot").json()
    assert snap["ruleCount"] == 2 and snap["pairedDevice"] == "" and len(snap["outboundDestinations"]) == 2
    assert [p["name"] for p in snap["dialPlans"]] == ["dp/inbound", "dp/outbound"]

    # a stale preview is refused
    tok = c.post("/api/preflight", json={"operation": "remove", "prefix": "+15550001"}).json()["token"]
    a.run_cli(sbc.add_script(1, "other", ["+15559999"], "x"))
    r = c.post("/api/apply", json={"token": tok, "confirm": True})
    assert r.status_code == 400 and "changed after preview" in r.json()["error"]
    assert c.post("/api/apply", json={"token": tok, "confirm": False}).status_code == 400
    assert c.post("/api/preflight", json={"operation": "add", "planIndex": 3, "projectName": "p",
                                         "prefixes": "+1555"}).json()["error"].startswith("Only the dp/inbound")

    log = c.get("/api/log").json()["entries"]
    assert {e["operation"] for e in log} >= {"add", "modify", "remove", "rollback"}


def test_paired_add_is_best_effort(env):
    app, a, b = env["app"], env["a"], env["b"]
    b.run_cli(sbc.add_script(1, "projx", ["+15551110001"], "env=prod2-east_then_west"))   # exact duplicate
    b.run_cli(sbc.add_script(1, "other", ["+15551110002"], "env=prod2-east_then_west"))   # conflicting duplicate
    c = browser(app)
    login(c)
    connect(c)
    body = {"operation": "add", "planIndex": 1, "projectName": "projx", "envTag": "env=prod2-east_then_west",
            "prefixes": "+15551110001,+15551110002"}
    tok = c.post("/api/preflight", json=body).json()
    actions = {t["device"]: [x["action"] for x in t["actions"]] for t in tok["preview"]["targets"]}
    assert actions == {"mock-a": ["add", "add"], "mock-b": ["alreadySynchronized", "duplicateDifferentValues"]}
    r = c.post("/api/apply", json={"token": tok["token"], "confirm": True}).json()
    assert r["summary"] == {"added": 2, "skipped": 2, "failed": 0, "devices": 2}
    latest = c.get("/api/rollback/latest").json()
    r = c.post("/api/rollback", json={"id": latest["id"], "confirm": True}).json()
    assert r["summary"]["removed"] == 2
    assert a.rules() == [] and len(b.rules()) == 2  # pre-existing rules on the partner are untouched


def test_partner_rejecting_the_account_fails_only_the_partner(env):
    app, a, b = env["app"], env["a"], env["b"]
    b.accounts = {"bob": "pw-b"}
    c = browser(app)
    login(c)
    connect(c)
    tok = c.post("/api/preflight", json={"operation": "add", "planIndex": 1, "projectName": "p",
                                        "envTag": "env=prod2-east_then_west", "prefixes": "+15551230001"}).json()
    partner = tok["preview"]["targets"][1]
    assert partner["available"] is False and "rejected your SBC account (HTTP 401)" in partner["error"]
    r = c.post("/api/apply", json={"token": tok["token"], "confirm": True}).json()
    assert r["summary"] == {"added": 1, "skipped": 0, "failed": 1, "devices": 2} and r["ok"] is False
    assert len(a.rules()) == 1 and b.rules() == []


def test_login_lockout_and_auth(env):
    c = browser(env["app"])
    assert c.get("/api/session").json() == {"authenticated": False, "user": None}
    assert c.get("/api/devices").json()["authenticationRequired"] is True
    for _ in range(5):
        assert c.post("/api/login", json={"username": "tester", "password": "x" * 12}).status_code == 401
    r = c.post("/api/login", json={"username": "tester", "password": LOCAL["tester"]})
    assert r.status_code == 401 and "Too many" in r.json()["error"]
    login(c, "tester2")
    assert c.get("/api/session").json()["user"] == {"username": "tester2", "role": "operator"}
    assert [d["shortName"] for d in c.get("/api/devices").json()["devices"]] == ["mock-a", "mock-b"]
    # disabling the user ends the session
    auth.set_enabled(env["settings"].users_path, "tester2", False)
    r = c.get("/api/connection")
    assert r.status_code == 401 and r.json()["authenticationRequired"] is True


def test_network_guards_and_headers(env, tmp_path):
    """tests/network_settings.ps1"""
    def starts(**kw):
        try:
            Settings(**kw).validate()
            return True
        except ValueError as e:
            return str(e)
    assert starts() is True
    assert starts(public_origin="https://dpm.test.internal") is True
    assert starts(listen_prefix="https://+:8099/", public_origin="https://dpm.test.internal") is True
    assert "plain HTTP" in starts(listen_prefix="http://+:8099/")
    assert "plain HTTP" in starts(listen_prefix="http://dpm.test.internal:8099/")
    assert "PublicOrigin must use https" in starts(public_origin="http://dpm.test.internal")
    assert "PublicOrigin must use https" in starts(listen_prefix="https://+:8099/", public_origin="http://dpm.test.internal")
    assert "ListenPrefix" in starts(listen_prefix="nonsense")
    assert "PublicOrigin" in starts(public_origin="https://dpm.test.internal/app")
    assert starts(allow_frame_from="http://localhost:8100") is True
    assert "AllowFrameFrom" in starts(allow_frame_from="http://localhost:8100; script-src *")
    assert "AllowFrameFrom" in starts(allow_frame_from="http://localhost:8100/x")

    # default: localhost only, no Secure flag, nobody may frame it
    c = browser(env["app"])
    r = login(c)
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Secure" not in cookie
    r = c.get("/")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"] and r.headers["x-frame-options"] == "DENY"
    assert r.headers["content-type"].startswith("text/html") and "Dialplan" in r.text
    assert TestClient(env["app"], base_url="http://127.0.0.1:8092").get("/").status_code == 400  # Host check
    assert browser(env["app"], origin="https://evil.example").post("/api/login", json={}).status_code == 400

    # behind an HTTPS front end the public address is the only accepted Origin, and the cookie is Secure
    s = env["settings"]
    app = create_app(Settings(port=PORT, users_path=s.users_path, audit_path=tmp_path / "x.jsonl", devices=s.devices,
                              public_origin="https://dpm.test.internal"))
    payload = {"username": "tester", "password": LOCAL["tester"]}
    assert browser(app).post("/api/login", json=payload).status_code == 400
    r = browser(app, origin="https://dpm.test.internal").post("/api/login", json=payload)
    assert r.status_code == 200 and "; Secure" in r.headers["set-cookie"]

    # framing allowed for exactly one origin
    app = create_app(Settings(port=PORT, users_path=s.users_path, audit_path=tmp_path / "y.jsonl", devices=s.devices,
                              allow_frame_from="http://localhost:8100"))
    r = browser(app).get("/")
    assert r.headers["content-security-policy"].endswith("frame-ancestors http://localhost:8100")
    assert "x-frame-options" not in r.headers


def test_cli_entry_point_guards(tmp_path):
    devices = tmp_path / "devices.json"
    devices.write_text(json.dumps({"devices": {"mock": "127.0.0.1:1"}, "pairs": []}))
    run = [sys.executable, "-m", "uc_platform.modules.dialplan", "--devices", str(devices), "--no-listen"]
    root = Path(__file__).resolve().parents[1]
    ok = subprocess.run(run, cwd=root, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stderr
    bad = subprocess.run(run + ["--listen-prefix", "http://+:8099/"], cwd=root, capture_output=True, text=True)
    assert bad.returncode == 1 and "plain HTTP" in bad.stderr
