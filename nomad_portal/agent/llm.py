"""Neutral transcript + model interface. The orchestrator knows nothing about any model vendor."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class Call:
    id: str
    name: str
    args: dict[str, Any]


@dataclass
class Turn:
    text: str | None = None
    calls: list[Call] = field(default_factory=list)


# Messages are plain dicts:
#   {"role": "user", "text": str}
#   {"role": "assistant", "text": str | None, "calls": [Call, ...]}
#   {"role": "tool", "call_id": str, "name": str, "content": str}
Msg = dict[str, Any]


class LlmClient(Protocol):
    name: str

    async def step(self, system: str, history: list[Msg], tools: list[dict[str, Any]]) -> Turn: ...
