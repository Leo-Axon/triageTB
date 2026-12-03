"""Deterministic guardrails over the model's report. These rules used to live only in prompts.

- Every cited evidence id must exist; a claim with no valid, checked citation is capped at 49.
- Hard caps (<80) when required evidence is missing:
    rtp_media    needs media evidence (tag "media") AND SIP/SDP evidence (tag "sdp")
    sbc_fault    needs SBC config (tag "sbc-ini") or an OVOC trace (tag "ovoc")
    did_routing  a DID that matched only after normalization needs SIP evidence of the signaled destination
    ccs_config   cannot cite evidence that was not actually checked (auth_expired / not_checked / error)
- Evidence that was not actually checked never raises confidence.
- overall_confidence is limited by the primary claim (claims[0]) after validation.
"""
from __future__ import annotations

from ..models import UNCHECKED, Adjustment, Claim, Evidence, Report, ValidatedReport

CAP = 79
NO_EVIDENCE_CAP = 49


def _clamp(n: int | float) -> int:
    return max(0, min(100, round(n)))


def validate_report(report: Report, evidence: list[Evidence]) -> ValidatedReport:
    by_id = {e.id: e for e in evidence}
    adjustments: list[Adjustment] = []
    problems: list[str] = []
    claims: list[Claim] = []

    for i, claim in enumerate(report.claims):
        conf = _clamp(claim.confidence)

        def cap(to: int, reason: str) -> None:
            nonlocal conf
            if conf > to:
                adjustments.append(Adjustment(claim_index=i, **{"from": conf}, to=to, reason=reason))
                conf = to

        cited: list[Evidence] = []
        for eid in claim.evidence:
            ev = by_id.get(eid)
            if ev is None:
                problems.append(f'claim {i + 1} cites unknown evidence "{eid}"')
            else:
                cited.append(ev)
        checked = [e for e in cited if e.result.status not in UNCHECKED]
        tags = {t for e in checked for t in e.result.tags}

        if not checked:
            cap(NO_EVIDENCE_CAP, "no valid, checked evidence cited")
        if claim.category == "rtp_media" and not ("media" in tags and "sdp" in tags):
            cap(CAP, "RTP/media conclusion needs both media evidence and SIP/SDP evidence")
        if claim.category == "sbc_fault" and not ({"sbc-ini", "ovoc"} & tags):
            cap(CAP, "blaming the SBC needs its config (INI) or an OVOC trace")
        if claim.category == "did_routing":
            normalized = any(isinstance(e.result.data, dict) and e.result.data.get("match") == "normalized" for e in checked)
            if normalized and "sip" not in tags:
                cap(CAP, "DID matched only after normalization; cite SIP evidence showing the signaled destination vs the stored value")
        if claim.category == "ccs_config" and any(e.result.status in UNCHECKED for e in cited):
            cap(CAP, "CCS evidence was not actually checked (auth/connectivity); missing evidence is not an empty result")

        claims.append(claim.model_copy(update={"confidence": conf}))

    if not claims:
        problems.append("report has no claims")
    primary = claims[0].confidence if claims else 0
    reported = _clamp(report.overall_confidence)
    overall = min(reported, primary)
    if overall < reported:
        adjustments.append(Adjustment(claim_index=0, **{"from": reported}, to=overall, reason="overall confidence limited by primary claim"))
    return ValidatedReport(
        summary=report.summary,
        claims=claims,
        overall_confidence=overall,
        next_steps=report.next_steps,
        adjustments=adjustments,
        problems=problems,
    )
