from datetime import datetime, timezone

from nomad_portal.agent.validator import CAP, NO_EVIDENCE_CAP, validate_report
from nomad_portal.models import Claim, Evidence, Report, ToolResult


def ev(id_, status="ok", tags=(), data=None):
    return Evidence(
        id=id_, connector="c", tool="t", args={}, at=datetime.now(timezone.utc).isoformat(),
        result=ToolResult(status=status, summary="s", tags=list(tags), data=data),
    )


def report(*claims, overall=95):
    return Report(summary="s", claims=list(claims), overall_confidence=overall)


def test_well_supported_claim_keeps_confidence():
    r = validate_report(report(Claim(text="x", category="sip_signaling", confidence=90, evidence=["E1"]), overall=90), [ev("E1", tags=["sip"])])
    assert r.claims[0].confidence == 90 and r.overall_confidence == 90 and not r.adjustments


def test_unknown_citation_is_a_problem_and_caps_at_49():
    r = validate_report(report(Claim(text="x", category="other", confidence=95, evidence=["E9"])), [])
    assert r.claims[0].confidence == NO_EVIDENCE_CAP
    assert any("E9" in p for p in r.problems)


def test_uncited_claim_is_capped():
    r = validate_report(report(Claim(text="x", category="other", confidence=95)), [])
    assert r.claims[0].confidence == NO_EVIDENCE_CAP


def test_unchecked_evidence_never_supports_a_claim():
    for status in ("auth_expired", "not_checked", "error"):
        r = validate_report(
            report(Claim(text="x", category="sip_signaling", confidence=95, evidence=["E1"])),
            [ev("E1", status=status, tags=["sip"])],
        )
        assert r.claims[0].confidence == NO_EVIDENCE_CAP, status


def test_rtp_needs_media_and_sdp():
    c = Claim(text="one-way audio", category="rtp_media", confidence=92, evidence=["E1"])
    assert validate_report(report(c), [ev("E1", tags=["media"])]).claims[0].confidence == CAP
    assert validate_report(report(c), [ev("E1", tags=["sdp"])]).claims[0].confidence == CAP
    both = Claim(text="one-way audio", category="rtp_media", confidence=92, evidence=["E1", "E2"])
    assert validate_report(report(both), [ev("E1", tags=["media"]), ev("E2", tags=["sdp"])]).claims[0].confidence == 92


def test_blaming_sbc_needs_ini_or_ovoc():
    c = Claim(text="SBC dropped it", category="sbc_fault", confidence=90, evidence=["E1"])
    assert validate_report(report(c), [ev("E1", tags=["sip"])]).claims[0].confidence == CAP
    assert validate_report(report(c), [ev("E1", tags=["sbc-ini"])]).claims[0].confidence == 90
    assert validate_report(report(c), [ev("E1", tags=["ovoc"])]).claims[0].confidence == 90


def test_normalized_did_match_needs_sip_evidence():
    c = Claim(text="stored with +1", category="did_routing", confidence=90, evidence=["E1"])
    db = ev("E1", tags=["ccs-db"], data={"match": "normalized"})
    assert validate_report(report(c), [db]).claims[0].confidence == CAP
    c2 = Claim(text="stored with +1", category="did_routing", confidence=90, evidence=["E1", "E2"])
    assert validate_report(report(c2), [db, ev("E2", tags=["sip"])]).claims[0].confidence == 90


def test_ccs_claim_citing_unchecked_source_is_capped():
    c = Claim(text="cfg", category="ccs_config", confidence=90, evidence=["E1", "E2"])
    r = validate_report(report(c), [ev("E1", tags=["sip"]), ev("E2", status="auth_expired", tags=["ccs-db"])])
    assert r.claims[0].confidence == CAP


def test_overall_is_limited_by_primary_claim():
    primary = Claim(text="p", category="sbc_fault", confidence=90, evidence=["E1"])
    other = Claim(text="o", category="sip_signaling", confidence=95, evidence=["E1"])
    r = validate_report(report(primary, other, overall=95), [ev("E1", tags=["sip"])])
    assert r.claims[0].confidence == CAP and r.claims[1].confidence == 95 and r.overall_confidence == CAP


def test_empty_report_is_flagged():
    r = validate_report(Report(summary="s", claims=[], overall_confidence=90), [])
    assert r.overall_confidence == 0 and r.problems
