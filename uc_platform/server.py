"""UC Intelligence Platform web server. Local only: binds to 127.0.0.1 and rejects other Host headers."""
from __future__ import annotations

import asyncio
import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from nomad_mcp import credstore
from nomad_mcp.login import no_account_systems, set_no_account
from nomad_portal.audit import Audit

from . import modules
from .modules.nomad import runner
from .modules.nomad.agent import CASE_KEY, Run

ROOT = Path(__file__).resolve().parent.parent
STATIC = Path(__file__).parent / "static"
PORT = int(os.environ.get("UC_PORT", "8100"))
DIALPLAN_URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?$")


def dialplan_origin() -> str:
    """Where Dialplan Manager listens. One bare origin, because it also goes into the CSP frame-src."""
    url = os.environ.get("UC_DIALPLAN_URL", "http://localhost:8091").rstrip("/")
    if not DIALPLAN_URL_RE.match(url):
        raise ValueError(f"UC_DIALPLAN_URL must look like http://localhost:8091 (one origin, no path): {url!r}")
    return url


async def tcp_reachable(url: str, timeout: float = 0.7) -> bool:
    """True if something accepts connections at the URL's host and port. Sends no data."""
    parts = urlsplit(url)
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)), timeout)
    except (OSError, asyncio.TimeoutError):
        return False
    writer.close()
    return True


class Investigate(BaseModel):
    key: str = Field(min_length=1, max_length=48)
    ticket_text: str = Field(default="", max_length=20_000)


class Retry(BaseModel):
    allow_tools: list[str] = Field(default_factory=list, max_length=20)
    ticket_text: str = Field(default="", max_length=20_000)


class SettingsBody(BaseModel):
    runner: Literal["claude", "demo"] | None = None
    model: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9._\[\]-]*$")


def normalize_key(raw: str) -> str:
    k = raw.strip()
    if k.isdigit():
        k = f"REP-{k}"
    k = k.upper() if k.upper().startswith("REP-") else k.lower()
    if not CASE_KEY.match(k):
        raise HTTPException(422, "Use a Jira key like REP-12345 (or P1-short-name).")
    return k


def create_app(data_dir: Path | None = None, cfg: runner.RunnerConfig | None = None) -> FastAPI:
    data = data_dir or Path(os.environ.get("UC_DATA_DIR", ROOT / "data"))
    runs_dir = data / "uc_runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    cfg = cfg or runner.RunnerConfig.from_env(ROOT, data)
    audit = Audit(data / "uc_audit.jsonl")
    dialplan_url = dialplan_origin()
    state: dict[str, Any] = {"runner": os.environ.get("UC_NOMAD_RUNNER", "claude")}
    runs: dict[str, Run] = {}
    handles: dict[str, runner.Handle] = {}
    lock = threading.Lock()

    for p in sorted(runs_dir.glob("*.json")):  # history from earlier sessions
        try:
            r = Run.model_validate_json(p.read_text("utf-8"))
            if r.status == "running":
                r.status, r.error = "failed", "Dashboard restarted while this run was active."
            runs[r.id] = r
        except ValueError:
            continue

    def save(run: Run) -> None:
        (runs_dir / f"{run.id}.json").write_text(run.model_dump_json(indent=1), "utf-8")

    def done(run: Run) -> None:
        save(run)
        audit.log("nomad_run_end", run=run.id, key=run.key, status=run.status, calls=len(run.calls),
                  confidence=(run.findings or {}).get("overall_confidence"))

    app = FastAPI(title="UC Intelligence Platform", docs_url=None, redoc_url=None, openapi_url=None)
    allowed_hosts = {f"127.0.0.1:{PORT}", f"localhost:{PORT}", "testserver"}

    @app.middleware("http")
    async def guard(request: Request, call_next):  # type: ignore[no-untyped-def]
        if request.headers.get("host") not in allowed_hosts:  # DNS-rebinding protection
            return Response("bad host", status_code=421)
        if request.method in ("POST", "PUT", "DELETE") and request.headers.get("x-requested-with") != "uc":
            return Response("missing x-requested-with header", status_code=403)
        resp = await call_next(request)
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self'; script-src 'self'; "
                                                   f"img-src 'self' data:; frame-src {dialplan_url}; frame-ancestors 'none'")
        return resp

    def active() -> Run | None:
        return next((r for r in runs.values() if r.status == "running"), None)

    def module_status() -> dict[str, Any]:
        rd = runner.readiness(cfg)
        if state["runner"] == "demo":
            return {"state": "demo", "label": "Demo", "detail": "Synthetic replay. No real systems are queried.", **rd}
        if rd["ready"]:
            return {"state": "online", "label": "Online", "detail": "Claude Code + nomad MCP ready.", **rd}
        missing = [k for k, v in rd["checks"].items() if not v]
        return {"state": "offline", "label": "Offline", "detail": "Missing: " + ", ".join(missing), **rd}

    async def dialplan_status() -> dict[str, Any]:
        if await tcp_reachable(dialplan_url):
            return {"state": "online", "label": "Online", "detail": f"Listening at {dialplan_url}."}
        return {"state": "offline", "label": "Offline",
                "detail": f"Nothing is listening at {dialplan_url}. Start it with: python -m uc_platform.modules.dialplan --allow-frame-from http://localhost:{PORT}"}

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/api/platform")
    async def platform() -> dict[str, Any]:
        mods = modules.public()
        for m in mods:
            if m["id"] == "nomad":
                m["status"] = module_status()
            elif m["id"] == "dialplan":
                m["status"], m["url"] = await dialplan_status(), dialplan_url
        return {"name": "UC Intelligence Platform", "modules": mods,
                "settings": {"runner": state["runner"], "model": cfg.model, "mcp_config": str(cfg.mcp_config),
                             "no_account": no_account_systems(), "saved_logins": credstore.saved(),
                             "can_remember": credstore.available()}}

    @app.post("/api/settings")
    async def settings(body: SettingsBody) -> dict[str, Any]:
        if body.runner:
            state["runner"] = body.runner
        if body.model is not None:
            cfg.model = body.model
        audit.log("settings", runner=state["runner"], model=cfg.model)
        return {"runner": state["runner"], "model": cfg.model}

    @app.post("/api/nomad/no-account/{system}")
    async def mark_no_account(system: Literal["ccs_db", "sbc", "homer", "voipmonitor"]) -> dict[str, Any]:
        left = set_no_account(system, True)
        audit.log("no_account_set", system=system)
        return {"no_account": left}

    @app.delete("/api/nomad/no-account/{system}")
    async def ask_again(system: str) -> dict[str, Any]:
        if system not in no_account_systems():
            raise HTTPException(404, "That system is not marked as having no account.")
        left = set_no_account(system, False)
        audit.log("no_account_cleared", system=system)
        return {"no_account": left}

    @app.delete("/api/nomad/saved-logins/{system}/{scope}")
    async def forget_login(system: str, scope: str) -> dict[str, Any]:
        if {"system": system, "scope": scope} not in credstore.saved():
            raise HTTPException(404, "No remembered login for that system.")
        credstore.forget(system, scope)
        audit.log("saved_login_forgotten", system=system, scope=scope)
        return {"saved_logins": credstore.saved()}

    def start_run(key: str, ticket_text: str, extra_tools: list[str] | None = None,
                  retry_of: str | None = None) -> dict[str, Any]:
        with lock:
            if active():
                raise HTTPException(409, "An investigation is already running. Wait for it or stop it.")
            if state["runner"] == "claude" and not runner.readiness(cfg)["ready"]:
                raise HTTPException(503, module_status()["detail"])
            run = Run(key=key, runner=state["runner"], ticket_pasted=bool(ticket_text.strip()),
                      extra_tools=extra_tools or [], retry_of=retry_of)
            runs[run.id] = run
        audit.log("nomad_run_start", run=run.id, key=key, runner=run.runner, ticket_pasted=run.ticket_pasted,
                  retry_of=retry_of, extra_tools=run.extra_tools)
        handles[run.id] = runner.start(run, cfg, ticket_text, done)
        return run.snapshot()

    @app.post("/api/nomad/runs")
    async def investigate(body: Investigate) -> dict[str, Any]:
        return start_run(normalize_key(body.key), body.ticket_text)

    @app.post("/api/nomad/runs/{rid}/retry")
    async def retry(rid: str, body: Retry) -> dict[str, Any]:
        """Run the same case again after an access problem. Only read-only tools that this run was denied can
        be allowed, and only for the new run; the default allow list is not changed."""
        old = get_run(rid)
        if old.status == "running":
            raise HTTPException(409, "This run is still going.")
        allowable = {i["tool"] for i in old.access_issues() if i["kind"] == "tool_denied" and i["read_only"]}
        bad = [t for t in body.allow_tools if t not in allowable]
        if bad:
            raise HTTPException(400, "Only read-only tools this run was denied can be allowed: " + ", ".join(bad[:3]))
        extra = sorted(set(old.extra_tools) | set(body.allow_tools))
        return start_run(old.key, body.ticket_text, extra, retry_of=old.id)

    @app.get("/api/nomad/runs")
    async def list_runs() -> list[dict[str, Any]]:
        out = sorted(runs.values(), key=lambda r: r.created_at, reverse=True)[:50]
        return [{"id": r.id, "key": r.key, "status": r.status, "runner": r.runner, "created_at": r.created_at,
                 "confidence": (r.findings or {}).get("overall_confidence")} for r in out]

    def forget_run(r: Run) -> None:
        runs.pop(r.id, None)
        (runs_dir / f"{r.id}.json").unlink(missing_ok=True)

    @app.delete("/api/nomad/runs/{rid}")
    async def delete_run(rid: str) -> dict[str, Any]:
        """Remove a finished run from the history. Case reports under cases/ are kept."""
        with lock:
            r = get_run(rid)
            if r.status == "running":
                raise HTTPException(409, "Stop the run before deleting it.")
            forget_run(r)
        audit.log("nomad_run_deleted", run=rid, key=r.key)
        return {"deleted": 1}

    @app.delete("/api/nomad/runs")
    async def clear_runs() -> dict[str, Any]:
        with lock:
            done = [r for r in runs.values() if r.status != "running"]
            for r in done:
                forget_run(r)
        audit.log("nomad_runs_cleared", count=len(done))
        return {"deleted": len(done)}

    def get_run(rid: str) -> Run:
        r = runs.get(rid)
        if r is None:
            raise HTTPException(404, "run not found")
        return r

    @app.get("/api/nomad/runs/{rid}")
    async def run_detail(rid: str) -> dict[str, Any]:
        return get_run(rid).snapshot()

    @app.post("/api/nomad/runs/{rid}/cancel")
    async def cancel(rid: str) -> dict[str, Any]:
        r = get_run(rid)
        h = handles.get(rid)
        if r.status != "running" or h is None:
            raise HTTPException(409, "run is not active")
        h.cancel()
        audit.log("nomad_run_cancel", run=rid)
        return {"ok": True}

    @app.get("/api/nomad/runs/{rid}/events")
    async def events(rid: str, request: Request) -> StreamingResponse:
        r = get_run(rid)

        async def gen():  # type: ignore[no-untyped-def]
            seen = -1
            while not await request.is_disconnected():
                if r.version != seen:
                    seen = r.version
                    yield f"event: run\ndata: {json.dumps(r.snapshot(), default=str)}\n\n"
                if r.status != "running":
                    yield "event: end\ndata: {}\n\n"
                    return
                await asyncio.sleep(0.4)

        return StreamingResponse(gen(), media_type="text/event-stream")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    app.state.runs, app.state.cfg, app.state.handles = runs, cfg, handles
    return app


def start_dialplan() -> None:
    """Run the Python Dialplan Manager beside the platform unless UC_DIALPLAN_AUTOSTART=0
    or UC_DIALPLAN_URL points somewhere other than this machine's localhost."""
    url = dialplan_origin()
    m = re.fullmatch(r"http://localhost:(\d+)", url)
    if os.environ.get("UC_DIALPLAN_AUTOSTART", "1") == "0" or not m:
        return
    from .modules.dialplan import embedded

    _, message = embedded.start(int(m[1]), f"http://localhost:{PORT}")
    print(f"  {message}")


def main() -> None:
    import uvicorn

    print(f"UC Intelligence Platform: http://localhost:{PORT}")
    start_dialplan()
    uvicorn.run(create_app(), host="127.0.0.1", port=PORT, log_level="warning")


if __name__ == "__main__":
    main()
