from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

# "Absence is not evidence": only "ok" / "empty" count as a source that was actually checked.
ToolStatus = Literal["ok", "empty", "truncated", "auth_expired", "not_checked", "error"]
UNCHECKED: frozenset[str] = frozenset({"auth_expired", "not_checked", "error"})


class ToolResult(BaseModel):
    status: ToolStatus
    summary: str
    data: Any = None
    notes: list[str] = Field(default_factory=list)
    # Evidence tags consumed by the validator: "sip", "sdp", "media", "sbc-ini", "ovoc", "ccs-db", ...
    tags: list[str] = Field(default_factory=list)


class Evidence(BaseModel):
    id: str  # E1, E2, ...
    connector: str
    tool: str
    args: dict[str, Any]
    at: str
    result: ToolResult


ClaimCategory = Literal["sip_signaling", "rtp_media", "sbc_fault", "did_routing", "ccs_config", "other"]


class Claim(BaseModel):
    text: str
    category: ClaimCategory
    confidence: int = Field(ge=0, le=100)
    evidence: list[str] = Field(default_factory=list)


class Report(BaseModel):
    """claims[0] is the primary root-cause claim."""

    summary: str
    claims: list[Claim]
    overall_confidence: int = Field(ge=0, le=100)
    next_steps: list[str] = Field(default_factory=list)


class Adjustment(BaseModel):
    claim_index: int
    from_: int = Field(alias="from")
    to: int
    reason: str

    model_config = {"populate_by_name": True}


class ValidatedReport(Report):
    adjustments: list[Adjustment] = Field(default_factory=list)
    problems: list[str] = Field(default_factory=list)


class Step(BaseModel):
    at: str
    kind: Literal["info", "tool", "auth", "report", "error", "approval"]
    text: str


class Approval(BaseModel):
    by: str
    at: str
    report_hash: str


CaseStatus = Literal["running", "awaiting_approval", "approved", "published", "failed"]


class CaseState(BaseModel):
    id: str
    key: str
    ticket_text: str
    owner: str  # session id of the creator; credentials are looked up through it, never stored on the case
    created_at: str
    status: CaseStatus = "running"
    steps: list[Step] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    report: ValidatedReport | None = None
    approval: Approval | None = None
    error: str | None = None
    pending_auth: str | None = None  # connector id the run is currently waiting on
