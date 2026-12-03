"""Runs one case: model <-> read-only tools loop, with login pauses, evidence capture and validation.

Design notes
- The model can only call tools registered by connectors (plus submit_report). Anything else is refused.
- Every tool result becomes numbered Evidence (E1, E2, ...) so claims can cite it and the validator can check it.
- If a tool needs a login the user has not done, the run PAUSES and the UI shows the login modal. The user can
  log in (run resumes) or skip (the tool result becomes not_checked, which is missing evidence, not a clean result).
- Credentials are looked up through the owning browser session at call time; they are never put on the case,
  in the transcript, in the audit log, or in anything sent to the model.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

from ..audit import Audit
from ..config import Settings
from ..connectors.base import Connector, ToolDef
from ..models import Evidence, Report, Step, ToolResult
from ..redact import mask_numbers, redact_deep
from ..sessions import SessionStore
from ..store import CaseStore, now
from .llm import Call, LlmClient, Msg
from .playbook import SYSTEM_PROMPT
from .validator import validate_report

MAX_TURNS = 14
MAX_TOOL_CALLS = 25
AUTH_TIMEOUT_S = 300.0

SUBMIT_REPORT = {
    "name": "submit_report",
    "description": "Submit the final structured triage report. Call exactly once, when the investigation is done.",
    "input_schema": Report.model_json_schema(),
}


class AuthGate:
    """Lets a paused run wait for the user to log in (or skip) a connector."""

    def __init__(self) -> None:
        self._w: dict[str, tuple[str, asyncio.Future[bool]]] = {}

    async def wait(self, case_id: str, connector_id: str, timeout: float = AUTH_TIMEOUT_S) -> bool:
        fut: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        self._w[case_id] = (connector_id, fut)
        try:
            return await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            return False
        finally:
            self._w.pop(case_id, None)

    def waiting_for(self, case_id: str) -> str | None:
        w = self._w.get(case_id)
        return w[0] if w else None

    def resolve(self, case_id: str, ok: bool) -> bool:
        w = self._w.get(case_id)
        if w and not w[1].done():
            w[1].set_result(ok)
            return True
        return False


def check_args(schema: dict[str, Any], args: dict[str, Any]) -> str | None:
    """Minimal argument check (required keys, basic types). Connectors still validate their own inputs."""
    if not isinstance(args, dict):
        return "arguments must be an object"
    for k in schema.get("required", []):
        if k not in args:
            return f"missing required argument {k!r}"
    types = {"string": str, "integer": int, "array": list, "object": dict, "boolean": bool}
    for k, spec in schema.get("properties", {}).items():
        if k in args and (t := types.get(spec.get("type", ""))) and not isinstance(args[k], t):
            return f"argument {k!r} must be {spec['type']}"
        if k in args and "enum" in spec and spec["enum"] and args[k] not in spec["enum"]:
            return f"argument {k!r} must be one of the inventoried values"
    return None


class Orchestrator:
    def __init__(self, settings: Settings, sessions: SessionStore, audit: Audit, store: CaseStore,
                 connectors: dict[str, Connector], llm: LlmClient, gate: AuthGate) -> None:
        self.s, self.sessions, self.audit, self.store = settings, sessions, audit, store
        self.connectors, self.llm, self.gate = connectors, llm, gate
        self.skipped: dict[str, set[str]] = {}  # case id -> connectors the user chose not to log in to
        self.tools: dict[str, tuple[Connector, ToolDef]] = {
            t.name: (c, t) for c in connectors.values() for t in c.tools if t.read_only
        }

    def tool_specs(self) -> list[dict[str, Any]]:
        specs = [{"name": t.name, "description": t.description, "input_schema": t.input_schema} for _, t in self.tools.values()]
        return specs + [SUBMIT_REPORT]

    def _step(self, case_id: str, kind: str, text: str) -> None:
        c = self.store.get(case_id)
        if c:
            c.steps.append(Step(at=now(), kind=kind, text=text))  # type: ignore[arg-type]
            self.store.save(c)

    async def run(self, case_id: str) -> None:
        case = self.store.get(case_id)
        if case is None:
            return
        try:
            await self._run(case_id)
        except Exception as e:  # noqa: BLE001 - last-resort guard: never leave a case "running"
            case = self.store.get(case_id)
            if case:
                case.status, case.pending_auth = "failed", None
                case.error = f"{type(e).__name__}: {str(e)[:200]}"
                self._step(case_id, "error", "The investigation stopped unexpectedly.")
                self.store.save(case)
            self.audit.log("case_failed", case=case_id, error=type(e).__name__)

    async def _run(self, case_id: str) -> None:
        case = self.store.get(case_id)
        assert case is not None
        self.audit.log("case_started", case=case.id, key=case.key, llm=self.llm.name, mode=self.s.mode)
        self._step(case.id, "info", f"Started investigation of {case.key} with {self.llm.name}.")
        history: list[Msg] = [{"role": "user", "text": f"Ticket {case.key}:\n\n{case.ticket_text}"}]
        specs = self.tool_specs()
        calls_made = nudges = 0

        for _ in range(MAX_TURNS):
            turn = await self.llm.step(SYSTEM_PROMPT, history, specs)
            history.append({"role": "assistant", "text": turn.text, "calls": turn.calls})
            if not turn.calls:
                if nudges >= 2:
                    raise RuntimeError("model finished without submitting a report")
                nudges += 1
                history.append({"role": "user", "text": "Continue the investigation or submit your report with submit_report."})
                continue
            for call in turn.calls:
                if call.name == "submit_report":
                    err = self._finish(case.id, call)
                    if err is None:
                        return
                    history.append({"role": "tool", "call_id": call.id, "name": call.name, "content": json.dumps({"error": err})})
                    continue
                calls_made += 1
                if calls_made > MAX_TOOL_CALLS:
                    raise RuntimeError("tool call budget exceeded")
                content = await self._call_tool(case.id, call)
                history.append({"role": "tool", "call_id": call.id, "name": call.name, "content": content})
        raise RuntimeError("turn budget exceeded without a report")

    def _finish(self, case_id: str, call: Call) -> str | None:
        case = self.store.get(case_id)
        assert case is not None
        try:
            report = Report.model_validate(call.args)
        except ValueError as e:
            return f"report did not match the schema: {str(e)[:300]}"
        validated = validate_report(report, case.evidence)
        case.report, case.status, case.pending_auth = validated, "awaiting_approval", None
        self.store.save(case)
        self._step(case.id, "report", f"Report ready (confidence {validated.overall_confidence}%). "
                                      f"{len(validated.adjustments)} confidence adjustment(s), {len(validated.problems)} problem(s).")
        self.audit.log("report_ready", case=case.id, confidence=validated.overall_confidence,
                       adjustments=len(validated.adjustments), problems=validated.problems)
        return None

    async def _call_tool(self, case_id: str, call: Call) -> str:
        case = self.store.get(case_id)
        assert case is not None
        entry = self.tools.get(call.name)
        if entry is None:
            return json.dumps({"error": f"unknown tool {call.name!r}; only registered read-only tools can be called"})
        conn, tool = entry
        if (msg := check_args(tool.input_schema, call.args)) is not None:
            return json.dumps({"error": f"bad arguments for {call.name}: {msg}"})

        creds = self.sessions.get_creds(case.owner, conn.id) if conn.requires_login else None
        if conn.requires_login and creds is None:
            skipped = self.skipped.setdefault(case.id, set())
            if conn.id not in skipped:  # ask once per case; a skip is remembered so the user is not nagged
                case.pending_auth = conn.id
                self.store.save(case)
                self._step(case.id, "auth", f"Waiting for you to log in to {conn.label} (or skip it).")
                self.audit.log("auth_required", case=case.id, connector=conn.id)
                ok = await self.gate.wait(case.id, conn.id)
                case.pending_auth = None
                creds = self.sessions.get_creds(case.owner, conn.id) if ok else None
                if creds is None:
                    skipped.add(conn.id)
                    self._step(case.id, "auth", f"{conn.label}: not logged in; recorded as not checked.")
            if creds is None:
                result = ToolResult(status="not_checked", summary=f"{conn.label} was not checked (user did not log in).",
                                    notes=["Missing evidence, not a clean result."], tags=[])
                return self._record(case.id, conn, tool, call, result)

        try:
            result = await tool.fn(call.args, creds)
        except Exception as e:  # noqa: BLE001 - tool failures become evidence, not crashes
            result = ToolResult(status="error", summary=f"{call.name} failed: {type(e).__name__}", notes=[str(e)[:200]])
        if result.status == "auth_expired":
            self.sessions.clear_creds(case.owner, conn.id)
        return self._record(case.id, conn, tool, call, result)

    def _record(self, case_id: str, conn: Connector, tool: ToolDef, call: Call, result: ToolResult) -> str:
        case = self.store.get(case_id)
        assert case is not None
        result = ToolResult.model_validate(redact_deep(result.model_dump()))
        ev = Evidence(id=f"E{len(case.evidence) + 1}", connector=conn.id, tool=tool.name,
                      args=redact_deep(call.args), at=now(), result=result)
        case.evidence.append(ev)
        self.store.save(case)
        self._step(case.id, "tool", f"{ev.id} {tool.name}: {result.status}: {result.summary}")
        self.audit.log("tool_call", case=case.id, evidence=ev.id, connector=conn.id, tool=tool.name,
                       args=call.args, status=result.status)

        payload = json.dumps({"evidence_id": ev.id, "status": result.status, "summary": result.summary,
                              "notes": result.notes, "data": result.data}, default=str)
        if self.s.mask_numbers:
            payload = mask_numbers(payload)
        if len(payload) > self.s.max_tool_chars:
            payload = json.dumps({"evidence_id": ev.id, "status": "truncated", "summary": result.summary,
                                  "notes": result.notes + ["data omitted: too large for the model; narrow the query"],
                                  "data": None})
        return payload
