"""Offline demo agent. It is NOT an AI: it replays a fixed investigation of the synthetic DEMO-0001 ticket so the
portal (login modal, evidence, validator, approval) can be exercised without a model, network, or real data.
The last claim is deliberately overconfident so the validator's cap is visible in the demo.
"""
from __future__ import annotations

import json
from typing import Any

from .llm import Call, Msg, Turn

PLAN = [
    ("homer_search_call", {"call_id": "demo-call-0001@198.51.100.5"}),
    ("ccs_lookup_did", {"cnc_id": "cnc-demo-01", "did": "5555550142"}),
    ("ccs_compare_dialplan", {"cnc_id": "cnc-demo-01", "signaled_dest": "5555550142"}),
    ("sbc_extract_tables", {"tables": ["IPGroup", "MessageManipulations"], "manipulation_set": "4"}),
]


def _evidence_ids(history: list[Msg]) -> dict[str, str]:
    """tool name -> evidence id, read back from the tool results the orchestrator already produced."""
    out: dict[str, str] = {}
    for m in history:
        if m["role"] == "tool":
            try:
                out[m["name"]] = json.loads(m["content"]).get("evidence_id", "")
            except (ValueError, AttributeError):
                pass
    return out


class ScriptedLlm:
    name = "scripted-demo (no model)"

    async def step(self, system: str, history: list[Msg], tools: list[dict[str, Any]]) -> Turn:
        done = _evidence_ids(history)
        for name, args in PLAN:
            if name not in done:
                return Turn(text=f"Checking {name}.", calls=[Call(id=f"s-{name}", name=name, args=args)])
        ids = done
        h, d, p, s = (ids.get(k, "") for k in ("homer_search_call", "ccs_lookup_did", "ccs_compare_dialplan", "sbc_extract_tables"))
        report = {
            "summary": "The call is rejected with 404 inside CCS because the SBC delivers the called number without '+1', "
                       "while CCS routing and the dialplan only recognise the '+1' form.",
            "overall_confidence": 92,
            "claims": [
                {"category": "did_routing", "confidence": 92, "evidence": [h, d, p],
                 "text": "FreeSWITCH returns 404: the signaled destination 5555550142 does not match the dialplan pattern, "
                         "which requires +15555550142 (the stored routing value)."},
                {"category": "sbc_fault", "confidence": 85, "evidence": [h, s],
                 "text": "The SBC configuration contains a manipulation rule that strips the leading '+1', consistent with the number "
                         "change visible in Homer between SBC ingress and egress. The SBC did not originate the 404; it relayed it. "
                         "The INI shows configuration only, not what the SBC actually executed."},
                {"category": "sip_signaling", "confidence": 90, "evidence": [h],
                 "text": "The 404 originates at FreeSWITCH and is relayed back through Kamailio and the SBC to the carrier."},
                {"category": "rtp_media", "confidence": 85, "evidence": [h],
                 "text": "No evidence of a media (RTP) problem: the call never reached answer."},
            ],
            "next_steps": [
                "Decide where to fix: add the 10-digit form to the CNC dialplan/routing, or stop stripping '+1' on the SBC leg.",
                "Confirm with an OVOC trace if you need proof of the SBC-side behaviour beyond its configuration.",
            ],
        }
        return Turn(text="Submitting report.", calls=[Call(id="s-report", name="submit_report", args=report)])
