import json
import sys
import time

import pytest
from fastapi.testclient import TestClient

from uc_platform import server
from uc_platform.modules.nomad import runner
from uc_platform.modules.nomad.agent import DemoScript, Run, StreamParser, build_prompt, phase_of

H = {"x-requested-with": "uc"}


def replay(key="REP-1"):
    run = Run(key=key, runner="demo")
    p = StreamParser(run)
    for _, ev in DemoScript.events(key):
        p.apply(ev)
    return run


def test_phase_mapping():
    assert phase_of("mcp__nomad__homer_search_call") == "sip"
    assert phase_of("mcp__nomad__cloudwatch_whoami") == "scope"
    assert phase_of("mcp__nomad__cloudwatch_lookup") == "config"
    assert phase_of("mcp__nomad__validate_report") == "validate"
    assert phase_of("mcp__claude_ai_Atlassian__getJiraIssue") == "ticket"
    assert phase_of("Read") is None


def test_parser_builds_steps_and_findings():
    run = replay()
    run.status = "done"
    snap = run.snapshot()
    states = {p["id"]: p["state"] for p in snap["phases"]}
    assert states == {"ticket": "completed", "scope": "completed", "sip": "completed", "media": "completed",
                      "config": "completed", "validate": "completed"}
    assert snap["findings"]["overall_confidence"] == 72
    assert [e["id"] for e in snap["evidence"]] == ["E1", "E2", "E3", "E4"]
    assert snap["evidence"][2]["status"] == "not_checked"
    assert "DEMO" in snap["answer"]
    ticket = snap["phases"][0]["calls"][0]
    assert "silence" not in ticket["summary"]  # ticket body is not kept


def test_running_and_pending_states():
    run = Run(key="REP-2", runner="claude")
    p = StreamParser(run)
    p.apply({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "id": "t1", "name": "mcp__nomad__homer_search_call", "input": {"password": "x"}}]}})
    states = {x["id"]: x["state"] for x in run.phases()}
    assert states["sip"] == "running" and states["media"] == "pending"
    p.apply({"type": "user", "message": {"content": [
        {"type": "tool_result", "tool_use_id": "t1", "is_error": True, "content": "Permission to use tool denied"}]}})
    assert run.calls[0].status == "denied"
    run.status = "done"
    assert {x["id"]: x["state"] for x in run.phases()}["media"] == "not_run"


def test_init_reports_missing_mcp():
    run = Run(key="REP-3", runner="claude")
    StreamParser(run).apply({"type": "system", "subtype": "init", "mcp_servers": [{"name": "nomad", "status": "failed"}]})
    assert run.mcp_status == "failed" and "will not work" in run.notes[0]


def test_prompt_and_command():
    assert "Do not fetch it from Jira" in build_prompt("REP-9", "body")
    assert "Axon Jira or Atlassian connector" in build_prompt("REP-9")
    assert "mcp__claude_ai_Axon_Jira__get_jira_issue" in runner.DEFAULT_JIRA_TOOLS
    assert not any(w in runner.DEFAULT_JIRA_TOOLS for w in ("add_jira_comment", "create_", "update_", "transition_",
                                                             "delete_", "addOrEdit", "editJira"))


def test_jira_note_only_when_no_jira_connector_is_signed_in():
    run = Run(key="REP-4", runner="claude")
    StreamParser(run).apply({"type": "system", "subtype": "init", "mcp_servers": [
        {"name": "nomad", "status": "connected"}, {"name": "claude.ai Atlassian", "status": "needs-auth"},
        {"name": "claude.ai Axon Jira", "status": "connected"}]})
    assert run.notes == []
    run = Run(key="REP-5", runner="claude")
    StreamParser(run).apply({"type": "system", "subtype": "init", "mcp_servers": [
        {"name": "nomad", "status": "connected"}, {"name": "claude.ai Axon Jira", "status": "needs-auth"}]})
    assert "No Jira connector is signed in" in run.notes[0]
    assert phase_of("mcp__claude_ai_Axon_Jira__get_jira_issue") == "ticket"
    cfg = runner.RunnerConfig(repo_root=server.ROOT, mcp_config=server.ROOT / ".mcp.json.example", work_dir=server.ROOT)
    if runner.claude_executable():
        cmd = runner.command(cfg)
        assert "-p" in cmd and "Bash" in cmd[cmd.index("--disallowedTools") + 1]
        assert not any("REP-" in c for c in cmd)  # the prompt goes over stdin


def test_normalize_key():
    assert server.normalize_key("12345") == "REP-12345"
    assert server.normalize_key(" rep-7 ") == "REP-7"
    with pytest.raises(Exception):
        server.normalize_key("REP-1; rm -rf")


@pytest.fixture()
def client(tmp_path):
    cfg = runner.RunnerConfig(repo_root=tmp_path, mcp_config=tmp_path / "missing.json", work_dir=tmp_path / "w")
    app = server.create_app(data_dir=tmp_path, cfg=cfg)
    return TestClient(app), app


def wait(c, rid, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        r = c.get(f"/api/nomad/runs/{rid}").json()
        if r["status"] != "running":
            return r
        time.sleep(0.2)
    raise AssertionError("run did not finish")


def test_api_guards(client):
    c, _ = client
    assert c.post("/api/settings", json={"runner": "demo"}).status_code == 403
    assert c.get("/api/platform", headers={"host": "evil.example:8100"}).status_code == 421
    st = c.get("/api/platform").json()["modules"][0]["status"]
    assert st["state"] == "offline"
    assert c.post("/api/nomad/runs", json={"key": "REP-1"}, headers=H).status_code == 503


def test_demo_run_end_to_end(client, monkeypatch):
    c, _ = client
    monkeypatch.setattr("uc_platform.modules.nomad.agent.DemoScript.events",
                        staticmethod(lambda key, _e=DemoScript.events: [(0, ev) for _, ev in _e(key)]))
    assert c.post("/api/settings", json={"runner": "demo"}, headers=H).json()["runner"] == "demo"
    r = c.post("/api/nomad/runs", json={"key": "4242"}, headers=H).json()
    assert r["key"] == "REP-4242"
    done = wait(c, r["id"])
    assert done["status"] == "done" and done["steps_done"] == 6
    assert c.get("/api/nomad/runs").json()[0]["confidence"] == 72


def test_claude_runner_subprocess(client, tmp_path, monkeypatch):
    """Exercise the real subprocess path with a stand-in for `claude` that emits stream-json."""
    c, app = client
    fake = tmp_path / "fake_claude.py"
    events = [
        {"type": "system", "subtype": "init", "mcp_servers": [{"name": "nomad", "status": "connected"}]},
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "a", "name": "mcp__nomad__resolve_host",
                                                      "input": {"system": "homer", "key": "x"}}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "a", "content": [
            {"type": "text", "text": json.dumps({"evidence_id": "E1", "status": "ok", "summary": "resolved"})}]}]}},
        {"type": "result", "subtype": "success", "result": "## Summary\nok", "total_cost_usd": 0.01},
    ]
    fake.write_text("import sys, json\nprompt = sys.stdin.read()\nassert 'REP-77' in prompt\n"
                    + "".join(f"print({json.dumps(json.dumps(e))})\n" for e in events), "utf-8")
    monkeypatch.setattr(runner, "command", lambda cfg: [sys.executable, str(fake)])
    monkeypatch.setattr(runner, "readiness", lambda cfg: {"ready": True, "checks": {}})
    r = c.post("/api/nomad/runs", json={"key": "REP-77"}, headers=H).json()
    done = wait(c, r["id"])
    assert done["status"] == "done", done
    assert done["evidence"][0]["id"] == "E1" and done["answer"].startswith("## Summary")


def dialplan_client(tmp_path, monkeypatch, url):
    monkeypatch.setenv("UC_DIALPLAN_URL", url)
    cfg = runner.RunnerConfig(repo_root=tmp_path, mcp_config=tmp_path / "missing.json", work_dir=tmp_path / "w")
    return TestClient(server.create_app(data_dir=tmp_path, cfg=cfg))


def test_dialplan_tool_status_and_frame_policy(tmp_path, monkeypatch):
    import socket

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    url = f"http://127.0.0.1:{listener.getsockname()[1]}"
    c = dialplan_client(tmp_path, monkeypatch, url)

    r = c.get("/api/platform")
    mods = {m["id"]: m for m in r.json()["modules"]}
    assert r.json()["modules"][0]["id"] == "nomad"
    assert mods["dialplan"]["kind"] == "tool" and mods["dialplan"]["url"] == url
    assert mods["dialplan"]["status"]["state"] == "online"
    csp = r.headers["content-security-policy"]
    assert f"frame-src {url};" in csp and "frame-ancestors 'none'" in csp  # may frame only Dialplan; cannot be framed

    listener.close()
    assert c.get("/api/platform").json()["modules"][1]["status"]["state"] == "offline"


@pytest.mark.parametrize("bad", ["http://localhost:8091/app", "http://localhost:8091; script-src *", "ftp://x", ""])
def test_dialplan_url_is_one_origin(tmp_path, monkeypatch, bad):
    monkeypatch.setenv("UC_DIALPLAN_URL", bad)
    with pytest.raises(ValueError):
        server.dialplan_origin()


def test_read_only_tool_check():
    from uc_platform.modules.nomad.agent import is_read_only_tool
    assert is_read_only_tool("mcp__claude_ai_Axon_Jira__get_jira_issue")
    assert is_read_only_tool("mcp__claude_ai_Atlassian__searchJiraIssuesUsingJql")
    for t in ("mcp__claude_ai_Axon_Jira__add_jira_comment", "mcp__claude_ai_Atlassian__editJiraIssue",
              "mcp__claude_ai_Axon_Jira__get_jira_issue,Bash", "mcp__nomad__homer_search_call", "Bash",
              "mcp__claude_ai_Slack__send_slack_message", "mcp__claude_ai_X__getAndDelete"):
        assert not is_read_only_tool(t), t


def test_access_issues_and_retry(client, tmp_path, monkeypatch):
    c, app = client
    denied_tool = "mcp__claude_ai_Axon_Jira__get_jira_issue"
    events = [
        {"type": "system", "subtype": "init", "mcp_servers": [{"name": "nomad", "status": "connected"},
                                                             {"name": "claude.ai Axon Jira", "status": "connected"}]},
        {"type": "assistant", "message": {"content": [
            {"type": "tool_use", "id": "j", "name": denied_tool, "input": {"issue_key": "REP-8"}},
            {"type": "tool_use", "id": "w", "name": "mcp__claude_ai_Axon_Jira__add_jira_comment", "input": {}},
            {"type": "tool_use", "id": "h", "name": "mcp__nomad__homer_search_call", "input": {}}]}},
        {"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": "j", "is_error": True, "content": "Permission to use tool denied"},
            {"type": "tool_result", "tool_use_id": "w", "is_error": True, "content": "Permission to use tool denied"},
            {"type": "tool_result", "tool_use_id": "h", "content": [{"type": "text", "text": json.dumps(
                {"evidence_id": "E1", "status": "auth_expired", "summary": "Homer login expired."})}]}]}},
        {"type": "result", "subtype": "success", "result": "stopped"},
    ]
    fake = tmp_path / "fake_claude2.py"
    fake.write_text("import sys\nsys.stdin.read()\n" + "".join(f"print({json.dumps(json.dumps(e))})\n" for e in events),
                    "utf-8")
    seen = []
    monkeypatch.setattr(runner, "command", lambda cfg: [sys.executable, str(fake), "--allowedTools", "mcp__nomad"])
    real = runner.with_extra_tools
    monkeypatch.setattr(runner, "with_extra_tools", lambda cmd, extra: seen.append(real(cmd, extra)) or real(cmd, extra))
    monkeypatch.setattr(runner, "readiness", lambda cfg: {"ready": True, "checks": {}})
    first = wait(c, c.post("/api/nomad/runs", json={"key": "REP-8"}, headers=H).json()["id"])
    kinds = {(i["kind"], i.get("tool")): i for i in first["access_issues"]}
    assert kinds[("tool_denied", denied_tool)]["read_only"] is True and kinds[("tool_denied", denied_tool)]["jira"]
    assert kinds[("tool_denied", "mcp__claude_ai_Axon_Jira__add_jira_comment")]["read_only"] is False
    assert ("system_login", "mcp__nomad__homer_search_call") in kinds

    bad = c.post(f"/api/nomad/runs/{first['id']}/retry", headers=H,
                 json={"allow_tools": ["mcp__claude_ai_Axon_Jira__add_jira_comment"]})
    assert bad.status_code == 400
    assert c.post(f"/api/nomad/runs/{first['id']}/retry", json={}).status_code == 403  # CSRF header required
    r = c.post(f"/api/nomad/runs/{first['id']}/retry", headers=H, json={"allow_tools": [denied_tool]})
    assert r.status_code == 200
    second = wait(c, r.json()["id"])
    assert second["retry_of"] == first["id"] and second["extra_tools"] == [denied_tool]
    assert seen[-1][seen[-1].index("--allowedTools") + 1] == f"mcp__nomad,{denied_tool}"


def test_no_account_list_and_ask_again(client, tmp_path, monkeypatch):
    monkeypatch.setenv("NOMAD_NO_ACCOUNT_FILE", str(tmp_path / "na.json"))
    from nomad_mcp import login
    login.set_no_account("ccs_db", True)
    c, _ = client
    h = {"x-requested-with": "uc"}
    assert c.get("/api/platform").json()["settings"]["no_account"] == ["ccs_db"]
    assert c.delete("/api/nomad/no-account/sbc", headers=h).status_code == 404
    assert c.delete("/api/nomad/no-account/ccs_db", headers=h).json() == {"no_account": []}


def test_access_issue_kinds_for_aws_and_systems():
    from uc_platform.modules.nomad.agent import aws_profile, system_of
    assert system_of("mcp__nomad__cloudwatch_lookup") == "cloudwatch"
    assert system_of("mcp__nomad__ccs_db_lookup_cnc") == "ccs_db"
    assert system_of("mcp__nomad__sbc_download_ini") == "sbc"
    assert aws_profile("AWS session expired for carbyne-gov.") == "carbyne-gov"


def test_delete_runs_from_history(client, tmp_path):
    c, app = client
    h = {"x-requested-with": "uc"}
    from uc_platform.modules.nomad.agent import Run
    for i, st in enumerate(("done", "failed", "running")):
        r = Run(id=f"r{i}", module="nomad", key="REP-1", runner="demo", status=st, created_at=f"2026-01-0{i+1}T00:00:00+00:00")
        (tmp_path / "uc_runs" / f"r{i}.json").write_text(r.model_dump_json(), "utf-8")
    from uc_platform import server
    cfg = server.runner.RunnerConfig(repo_root=tmp_path, mcp_config=tmp_path / "missing.json", work_dir=tmp_path / "w")
    from fastapi.testclient import TestClient
    c = TestClient(server.create_app(data_dir=tmp_path, cfg=cfg))
    assert c.delete("/api/nomad/runs/r0", headers=h).json() == {"deleted": 1}
    assert not (tmp_path / "uc_runs" / "r0.json").exists()
    assert c.delete("/api/nomad/runs/r9", headers=h).status_code == 404
    assert c.delete("/api/nomad/runs", headers=h).json() == {"deleted": 2}   # r1 + the restarted "running" one
    assert c.get("/api/nomad/runs").json() == []
