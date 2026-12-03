"""FastAPI app. Local, single-user prototype: binds to 127.0.0.1 and uses a per-browser session cookie.

Team use needs real SSO and per-user authorization; that is a deployment decision, not something to fake here.
"""
from __future__ import annotations

import asyncio
import json
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .agent.anthropic_llm import AnthropicLlm
from .agent.llm import LlmClient
from .agent.orchestrator import AuthGate, Orchestrator
from .agent.scripted import ScriptedLlm
from .audit import Audit
from .config import Settings, load_settings
from .connectors.base import Connector, LoginError
from .connectors.registry import PLANNED, build_connectors
from .publish import DemoPublisher, render_comment, report_hash
from .models import Approval
from .sessions import Session, SessionStore
from .store import CaseStore, now

COOKIE = "nomad_sid"
STATIC = Path(__file__).parent / "static"
LOGIN_FAIL_LIMIT = 5
LOGIN_FAIL_WINDOW_S = 60


class LoginBody(BaseModel):
    fields: dict[str, str] = Field(default_factory=dict)


class NewCase(BaseModel):
    key: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    ticket_text: str = Field(min_length=1, max_length=20_000)


class SkipBody(BaseModel):
    connector: str


def create_app(settings: Settings | None = None, llm: LlmClient | None = None,
               connectors: dict[str, Connector] | None = None) -> FastAPI:
    s = settings or load_settings()
    sessions = SessionStore()
    audit = Audit(s.data_dir / "audit.jsonl")
    store = CaseStore(s.data_dir)
    conns = connectors if connectors is not None else build_connectors(s)
    model: LlmClient = llm or (AnthropicLlm(s.model) if s.llm == "anthropic" else ScriptedLlm())
    gate = AuthGate()
    orch = Orchestrator(s, sessions, audit, store, conns, model, gate)
    publisher = DemoPublisher(s.data_dir)
    fails: dict[str, deque[float]] = defaultdict(deque)
    tasks: set[asyncio.Task[None]] = set()

    app = FastAPI(title="Nomad Portal", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.orch, app.state.sessions, app.state.store, app.state.gate = orch, sessions, store, gate

    @app.middleware("http")
    async def guard(request: Request, call_next):  # type: ignore[no-untyped-def]
        # CSRF: state-changing calls must carry a custom header a cross-site form cannot set.
        if request.method in ("POST", "PUT", "DELETE") and request.headers.get("x-requested-with") != "nomad":
            return Response("missing x-requested-with header", status_code=403)
        resp = await call_next(request)
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'"
        return resp

    def session_of(request: Request, response: Response | None = None) -> Session:
        sess = sessions.get(request.cookies.get(COOKIE))
        if sess is None:
            sess = sessions.create()
            if response is not None:
                response.set_cookie(COOKIE, sess.id, httponly=True, samesite="strict", max_age=8 * 3600)
        return sess

    def case_of(request: Request, cid: str):  # type: ignore[no-untyped-def]
        sess = sessions.get(request.cookies.get(COOKIE))
        case = store.get(cid)
        if sess is None or case is None or case.owner != sess.id:
            raise HTTPException(404, "case not found")
        return sess, case

    def public_case(case) -> dict[str, Any]:  # type: ignore[no-untyped-def]
        d = case.model_dump(mode="json", by_alias=True, exclude={"owner"})
        d["waiting_for_login"] = gate.waiting_for(case.id)
        if case.report:
            d["comment_preview"] = render_comment(case)
        return d

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/api/config")
    async def config(request: Request, response: Response) -> dict[str, Any]:
        sess = session_of(request, response)
        logged = set(sessions.logged_in(sess.id))
        return {"mode": s.mode, "llm": model.name, "user": sess.user,
                "connectors": [c.public(c.id in logged) for c in conns.values()], "planned": PLANNED}

    @app.post("/api/connectors/{cid}/login")
    async def login(cid: str, body: LoginBody, request: Request, response: Response) -> dict[str, Any]:
        sess = session_of(request, response)
        conn = conns.get(cid)
        if conn is None or not conn.requires_login:
            raise HTTPException(404, "unknown connector")
        q = fails[sess.id]
        while q and time.time() - q[0] > LOGIN_FAIL_WINDOW_S:
            q.popleft()
        if len(q) >= LOGIN_FAIL_LIMIT:
            raise HTTPException(429, "too many failed logins; wait a minute")
        wanted = {f.name for f in conn.login_fields}
        try:
            material = await conn.login({k: v for k, v in body.fields.items() if k in wanted})
        except LoginError as e:
            q.append(time.time())
            audit.log("connector_login_failed", user=sess.user, connector=cid)
            raise HTTPException(401, str(e)) from None
        sessions.set_creds(sess.id, cid, material)
        audit.log("connector_login", user=sess.user, connector=cid)  # never logs what was typed
        for c in store.list_for(sess.id):  # resume any run that was paused waiting for this login
            if gate.waiting_for(c.id) == cid:
                gate.resolve(c.id, True)
        return {"ok": True}

    @app.post("/api/connectors/{cid}/logout")
    async def logout(cid: str, request: Request, response: Response) -> dict[str, bool]:
        sess = session_of(request, response)
        sessions.clear_creds(sess.id, cid)
        audit.log("connector_logout", user=sess.user, connector=cid)
        return {"ok": True}

    @app.post("/api/cases")
    async def new_case(body: NewCase, request: Request, response: Response) -> dict[str, Any]:
        sess = session_of(request, response)
        case = store.create(body.key, body.ticket_text, sess.id)
        t = asyncio.create_task(orch.run(case.id))
        tasks.add(t)
        t.add_done_callback(tasks.discard)
        return public_case(case)

    @app.get("/api/cases")
    async def list_cases(request: Request, response: Response) -> list[dict[str, Any]]:
        sess = session_of(request, response)
        return [{"id": c.id, "key": c.key, "status": c.status, "created_at": c.created_at,
                 "confidence": c.report.overall_confidence if c.report else None} for c in store.list_for(sess.id)]

    @app.get("/api/cases/{cid}")
    async def get_case(cid: str, request: Request) -> dict[str, Any]:
        return public_case(case_of(request, cid)[1])

    @app.get("/api/cases/{cid}/events")
    async def events(cid: str, request: Request) -> StreamingResponse:
        _, case = case_of(request, cid)

        async def gen():  # type: ignore[no-untyped-def]
            sent = 0
            last_wait: str | None = "__init__"
            while True:
                if await request.is_disconnected():
                    return
                while sent < len(case.steps):
                    yield f"event: step\ndata: {case.steps[sent].model_dump_json()}\n\n"
                    sent += 1
                wait = gate.waiting_for(case.id)
                if wait != last_wait:
                    last_wait = wait
                    yield f"event: auth\ndata: {json.dumps({'connector': wait})}\n\n"
                if case.status != "running" and sent >= len(case.steps):
                    yield f"event: done\ndata: {json.dumps({'status': case.status})}\n\n"
                    return
                await asyncio.sleep(0.3)

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.post("/api/cases/{cid}/skip_auth")
    async def skip_auth(cid: str, body: SkipBody, request: Request) -> dict[str, bool]:
        _, case = case_of(request, cid)
        if gate.waiting_for(case.id) != body.connector:
            raise HTTPException(409, "the run is not waiting for that connector")
        return {"ok": gate.resolve(case.id, False)}

    @app.post("/api/cases/{cid}/approve")
    async def approve(cid: str, request: Request) -> dict[str, Any]:
        sess, case = case_of(request, cid)
        if case.status != "awaiting_approval" or case.report is None:
            raise HTTPException(409, "nothing to approve")
        if case.report.problems:
            raise HTTPException(409, "the report has validation problems: " + "; ".join(case.report.problems))
        case.approval = Approval(by=sess.user, at=now(), report_hash=report_hash(case))
        case.status = "approved"
        store.save(case)
        audit.log("approved", case=case.id, user=sess.user, report_hash=case.approval.report_hash)
        return public_case(case)

    @app.post("/api/cases/{cid}/publish")
    async def publish(cid: str, request: Request) -> dict[str, Any]:
        sess, case = case_of(request, cid)
        if case.status != "approved":
            raise HTTPException(409, "approve the report first")
        try:
            path = publisher.publish(case)
        except PermissionError as e:
            audit.log("publish_refused", case=case.id, user=sess.user, reason=str(e))
            raise HTTPException(409, str(e)) from None
        case.status = "published"
        store.save(case)
        audit.log("published", case=case.id, user=sess.user, target=path.name)
        return {**public_case(case), "published_to": path.name}

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


def main() -> None:
    import uvicorn

    s = load_settings()
    print(f"Nomad Portal: mode={s.mode} llm={s.llm}. Open http://127.0.0.1:8000")
    uvicorn.run(create_app(s), host="127.0.0.1", port=8000, log_level="warning")


if __name__ == "__main__":
    main()
