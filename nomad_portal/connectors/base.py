from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Literal

from pydantic import BaseModel

from ..models import ToolResult


class LoginError(Exception):
    """Raised by Connector.login. The message must never contain what the user typed."""


class LoginField(BaseModel):
    name: str
    label: str
    secret: bool = False
    placeholder: str = ""


ToolFn = Callable[[dict[str, Any], dict[str, str] | None], Awaitable[ToolResult]]


@dataclass
class ToolDef:
    """A narrow, read-only capability. The model chooses parameters; it never supplies queries or URLs."""

    name: str
    description: str
    input_schema: dict[str, Any]
    fn: ToolFn
    read_only: bool = True  # tools that mutate anything are not allowed in this portal


@dataclass
class Connector:
    id: str
    label: str
    kind: Literal["demo", "live"]
    description: str
    login_fields: list[LoginField] = field(default_factory=list)
    login_hint: str = ""
    tools: list[ToolDef] = field(default_factory=list)
    verified: bool = True  # False = written from API knowledge, not yet exercised against the real system

    @property
    def requires_login(self) -> bool:
        return bool(self.login_fields)

    async def login(self, fields: dict[str, str]) -> dict[str, str]:
        """Verify what the user typed and return the session material to keep (never the password)."""
        return {}

    def public(self, logged_in: bool) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "kind": self.kind,
            "description": self.description,
            "requires_login": self.requires_login,
            "login_fields": [f.model_dump() for f in self.login_fields],
            "login_hint": self.login_hint,
            "logged_in": logged_in or not self.requires_login,
            "verified": self.verified,
            "tools": [t.name for t in self.tools],
        }


def not_checked(summary: str, *notes: str) -> ToolResult:
    return ToolResult(status="not_checked", summary=summary, notes=list(notes))
