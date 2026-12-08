"""Module registry. To add an agent or tool to the platform, add a ModuleInfo here and an API router + page panel."""
from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class ModuleInfo:
    id: str
    name: str
    agent: str
    description: str
    icon: str  # name of an inline SVG icon in static/app.js
    kind: str = "agent"  # "agent" has its own API and panel; "tool" is an existing local app shown in a frame
    url: str = ""  # tools only: where the app listens (server.py fills in the configured value)


MODULES: list[ModuleInfo] = [
    ModuleInfo(id="nomad", name="Incident Investigation", agent="Nomad",
               description="Call-triage agent for REP tickets: SIP, media, routing and config evidence.",
               icon="search"),
    ModuleInfo(id="dialplan", name="Dialplan Manager", agent="Dialplan Manager",
               description="Preview, apply and roll back AudioCodes SBC dial-plan changes with an audit trail.",
               icon="sliders", kind="tool"),
]


def public() -> list[dict[str, str]]:
    return [asdict(m) for m in MODULES]
