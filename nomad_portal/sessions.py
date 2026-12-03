"""In-memory credential vault, one per browser session.

Credentials are NEVER written to disk, logs, audit events, or sent to a model. Only the connector's own
login() output (e.g. a short-lived token) is stored, never the password the user typed.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field

TTL_S = 8 * 3600
IDLE_S = 3600


@dataclass
class Session:
    id: str
    user: str
    created: float
    last_seen: float
    creds: dict[str, dict[str, str]] = field(default_factory=dict)  # connector id -> session material

    def __repr__(self) -> str:  # never leak credentials through repr()/logging
        return f"Session(id={self.id[:6]}…, user={self.user!r}, connectors={list(self.creds)})"


class SessionStore:
    def __init__(self) -> None:
        self._s: dict[str, Session] = {}

    def create(self, user: str = "local-user") -> Session:
        now = time.time()
        s = Session(id=secrets.token_hex(24), user=user, created=now, last_seen=now)
        self._s[s.id] = s
        return s

    def get(self, sid: str | None) -> Session | None:
        if not sid:
            return None
        s = self._s.get(sid)
        if not s:
            return None
        now = time.time()
        if now - s.created > TTL_S or now - s.last_seen > IDLE_S:
            del self._s[sid]
            return None
        s.last_seen = now
        return s

    def set_creds(self, sid: str, connector_id: str, material: dict[str, str]) -> None:
        if (s := self._s.get(sid)) is not None:
            s.creds[connector_id] = material

    def get_creds(self, sid: str, connector_id: str) -> dict[str, str] | None:
        s = self.get(sid)
        return s.creds.get(connector_id) if s else None

    def clear_creds(self, sid: str, connector_id: str) -> None:
        if (s := self._s.get(sid)) is not None:
            s.creds.pop(connector_id, None)

    def logged_in(self, sid: str) -> list[str]:
        s = self.get(sid)
        return list(s.creds) if s else []
