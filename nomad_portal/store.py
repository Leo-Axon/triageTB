from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from pathlib import Path

from .models import CaseState


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class CaseStore:
    """In-memory cases, persisted as JSON under data/cases. Cases never contain credentials."""

    def __init__(self, root: Path) -> None:
        self.dir = root / "cases"
        self.dir.mkdir(parents=True, exist_ok=True)
        self._cases: dict[str, CaseState] = {}
        for p in self.dir.glob("*.json"):
            try:
                c = CaseState.model_validate_json(p.read_text("utf-8"))
            except ValueError:
                continue
            if c.status == "running":  # the process died mid-run; do not pretend it is still going
                c.status, c.error, c.pending_auth = "failed", "interrupted by server restart", None
            self._cases[c.id] = c

    def create(self, key: str, ticket_text: str, owner: str) -> CaseState:
        c = CaseState(id=secrets.token_hex(6), key=key, ticket_text=ticket_text, owner=owner, created_at=now())
        self._cases[c.id] = c
        self.save(c)
        return c

    def get(self, cid: str) -> CaseState | None:
        return self._cases.get(cid)

    def list_for(self, owner: str) -> list[CaseState]:
        return sorted((c for c in self._cases.values() if c.owner == owner), key=lambda c: c.created_at, reverse=True)

    def save(self, c: CaseState) -> None:
        tmp = self.dir / f"{c.id}.json.tmp"
        tmp.write_text(c.model_dump_json(indent=2), "utf-8")
        tmp.replace(self.dir / f"{c.id}.json")
