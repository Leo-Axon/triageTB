"""The only 'write' in the portal, and it is technically gated.

publish() refuses unless a human Approval exists AND it was made for exactly the report being published
(hash match). This is enforced here in code, not by asking the model to behave.
The demo publisher writes a markdown file under data/published/. A real Jira publisher is intentionally not
implemented yet: it needs a service account and the InfoSec decision.
"""
from __future__ import annotations

import json
from pathlib import Path

from .audit import sha256
from .models import CaseState


def report_hash(case: CaseState) -> str:
    assert case.report is not None
    return sha256(json.dumps(case.report.model_dump(mode="json", by_alias=True), sort_keys=True))


def render_comment(case: CaseState) -> str:
    r = case.report
    assert r is not None
    lines = [f"*Nomad triage draft for {case.key}* (confidence {r.overall_confidence}%)", "", r.summary, ""]
    for i, c in enumerate(r.claims, 1):
        cites = ", ".join(c.evidence) or "none"
        lines.append(f"{i}. [{c.category}, {c.confidence}%] {c.text} (evidence: {cites})")
    if r.adjustments:
        lines += ["", "Confidence adjusted by automatic checks:"]
        lines += [f"- claim {a.claim_index + 1}: {a.from_}% -> {a.to}% ({a.reason})" for a in r.adjustments]
    unchecked = [e for e in case.evidence if e.result.status in ("auth_expired", "not_checked", "error")]
    if unchecked:
        lines += ["", "Not checked (missing evidence, not a clean result):"]
        lines += [f"- {e.id} {e.tool}: {e.result.summary}" for e in unchecked]
    if r.next_steps:
        lines += ["", "Next steps:"] + [f"- {s}" for s in r.next_steps]
    return "\n".join(lines)


class DemoPublisher:
    def __init__(self, root: Path) -> None:
        self.dir = root / "published"
        self.dir.mkdir(parents=True, exist_ok=True)

    def publish(self, case: CaseState) -> Path:
        if case.report is None:
            raise PermissionError("no report to publish")
        if case.report.problems:
            raise PermissionError("report has validation problems; fix them before publishing")
        if case.approval is None:
            raise PermissionError("publishing requires a human approval")
        if case.approval.report_hash != report_hash(case):
            raise PermissionError("the approved report is not the report being published")
        path = self.dir / f"{case.key}-{case.id}.md"
        path.write_text(render_comment(case), "utf-8")
        return path
