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


MODULES: list[ModuleInfo] = [
    ModuleInfo(id="nomad", name="Incident Investigation", agent="Nomad",
               description="Call-triage agent for REP tickets: SIP, media, routing and config evidence.",
               icon="search"),
]


def public() -> list[dict[str, str]]:
    return [asdict(m) for m in MODULES]
