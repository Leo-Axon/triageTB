"""In-memory credential vault and the local browser login pop-up.

- The pop-up is a one-shot page on 127.0.0.1 with an unguessable path; it closes after one submit or a timeout.
- Credentials go straight from the browser form into this process's memory. They are never written to disk,
  never logged, and never returned to the model.
- A login is verified against the real system before it is kept; a wrong password is dropped immediately.
"""
from __future__ import annotations

import asyncio
import html
import json
import os
import secrets
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Awaitable, Callable
from urllib.parse import parse_qs

import httpx

from . import credstore

POPUP_TIMEOUT_S = 180
SESSION_TTL_S = 8 * 3600
MAX_POPUPS_PER_10_MIN = 4
NO_ACCOUNT = {"_no_account": "1"}   # pop-up answer: the user has no account for this system


def no_account_file() -> Path:
    from .common import ROOT
    return Path(os.environ.get("NOMAD_NO_ACCOUNT_FILE") or ROOT / "data" / "nomad_no_account.json")


def no_account_systems() -> list[str]:
    """Systems the user marked "I don't have an account" (persisted, no secrets). Cleared from the dashboard."""
    try:
        data = json.loads(no_account_file().read_text(encoding="utf-8"))
        return sorted({str(x) for x in data.get("systems", [])})
    except (OSError, ValueError, AttributeError):
        return []


def set_no_account(system: str, on: bool) -> list[str]:
    cur = set(no_account_systems())
    cur = cur | {system} if on else cur - {system}
    f = no_account_file()
    f.parent.mkdir(parents=True, exist_ok=True)
    tmp = f.with_suffix(".tmp")
    tmp.write_text(json.dumps({"systems": sorted(cur)}, indent=1), encoding="utf-8")
    os.replace(tmp, f)
    return sorted(cur)


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    secret: bool = False


class NotChecked(Exception):
    """User skipped or did not answer the login pop-up."""


class AuthFailed(Exception):
    """The system rejected the credentials."""


@dataclass
class Entry:
    creds: dict[str, str]
    session: dict[str, object] = field(default_factory=dict)   # tokens / SIDs derived from creds
    created: float = field(default_factory=time.time)

    def __repr__(self) -> str:  # never leak secrets via logs or tracebacks
        return f"Entry(fields={sorted(self.creds)}, session_keys={sorted(self.session)})"


class Vault:
    def __init__(self) -> None:
        self._data: dict[tuple[str, str], Entry] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._popups: dict[str, list[float]] = {}
        self.skipped: set[tuple[str, str]] = set()

    def get(self, system: str, scope: str = "*") -> Entry | None:
        e = self._data.get((system, scope))
        if e and time.time() - e.created > SESSION_TTL_S:
            self._data.pop((system, scope), None)
            return None
        return e

    def drop(self, system: str, scope: str | None = None) -> int:
        keys = [k for k in self._data if k[0] == system and (scope is None or k[1] == scope)]
        for k in keys:
            self._data.pop(k, None)
        self.skipped = {k for k in self.skipped if not (k[0] == system and (scope is None or k[1] == scope))}
        return len(keys)

    def status(self) -> list[dict]:
        return [{"system": s, "scope": sc, "logged_in_minutes_ago": int((time.time() - e.created) / 60)}
                for (s, sc), e in sorted(self._data.items())]

    def lock(self, system: str) -> asyncio.Lock:
        return self._locks.setdefault(system, asyncio.Lock())

    def _rate_ok(self, system: str) -> bool:
        now = time.time()
        recent = [t for t in self._popups.get(system, []) if now - t < 600]
        self._popups[system] = recent
        if len(recent) >= MAX_POPUPS_PER_10_MIN:
            return False
        recent.append(now)
        return True

    async def ensure(self, system: str, scope: str, title: str, fields: list[Field], hint: str,
                     verify: Callable[[dict[str, str]], Awaitable[dict[str, object]]],
                     prefill: dict[str, str] | None = None) -> Entry:
        """Return a verified entry, opening the pop-up if needed. Raises NotChecked / AuthFailed."""
        async with self.lock(system):
            e = self.get(system, scope)
            if e:
                return e
            stored = credstore.load(system, scope)
            if stored:
                try:
                    session = await _check(title, verify, stored)
                except AuthFailed:
                    credstore.forget(system, scope)   # password changed: ask again below
                    hint = "The remembered login was rejected, so it was forgotten. " + hint
                else:
                    e = Entry(creds=stored, session=session)
                    self._data[(system, scope)] = e
                    return e
            if system in no_account_systems():
                raise NotChecked(f"{title}: no account for this system yet (marked by the user). "
                                 "Not checked; re-enable it in the dashboard Settings once an account exists.")
            if (system, scope) in self.skipped:
                raise NotChecked(f"{title}: skipped by the user earlier in this session (call nomad_login to retry).")
            if not self._rate_ok(system):
                raise NotChecked(f"{title}: too many login pop-ups in 10 minutes; wait and call nomad_login.")
            creds = await asyncio.to_thread(ask_in_browser, title, fields, hint, prefill or {})
            if creds == NO_ACCOUNT:
                set_no_account(system, True)
                raise NotChecked(f"{title}: the user has no account for this system. Not checked.")
            if creds is None:
                self.skipped.add((system, scope))
                raise NotChecked(f"{title}: the user skipped the login or it timed out.")
            remember = creds.pop("_remember", "") == "1"
            session = await _check(title, verify, creds)
            if remember:
                credstore.store(system, scope, creds)
            e = Entry(creds=creds, session=session)
            self._data[(system, scope)] = e
            return e


async def _check(title: str, verify: Callable[[dict[str, str]], Awaitable[dict[str, object]]],
                 creds: dict[str, str]) -> dict[str, object]:
    try:
        return await verify(creds)
    except AuthFailed:
        raise
    except (httpx.TransportError, TimeoutError, OSError):
        raise  # unreachable is not a bad password: let the caller report it as a network error
    except Exception as ex:  # Never include creds in the message.
        raise AuthFailed(f"{title}: login could not be verified ({type(ex).__name__}).") from None


VAULT = Vault()


# ---------------- browser pop-up ----------------

_PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>Nomad login</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{{color-scheme:light dark;--bg:#f5f6f8;--card:#fff;--fg:#1d2330;--mut:#5d6575;--acc:#2f5bd3;--bd:#d6dae2}}
@media (prefers-color-scheme:dark){{:root{{--bg:#14171d;--card:#1d222b;--fg:#e6e9ef;--mut:#9aa3b2;--acc:#7c9cff;--bd:#323a47}}}}
body{{margin:0;font:15px/1.45 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg);display:grid;place-items:center;min-height:100vh}}
form{{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:24px;width:min(380px,92vw)}}
h1{{font-size:18px;margin:0 0 4px}} p{{color:var(--mut);margin:0 0 16px;font-size:13px}}
label{{display:block;font-size:13px;margin:12px 0 4px}}
input{{width:100%;box-sizing:border-box;padding:9px 10px;border:1px solid var(--bd);border-radius:8px;background:transparent;color:inherit;font:inherit}}
.row{{display:flex;gap:8px;margin-top:20px}} button{{flex:1;padding:10px;border-radius:8px;border:1px solid var(--bd);font:inherit;cursor:pointer;background:transparent;color:inherit}}
label.remember{{display:flex;gap:8px;align-items:flex-start;color:var(--mut)}} label.remember input{{width:auto;margin-top:3px}}
button.none{{width:100%;margin-top:8px;border:0;color:var(--mut);text-decoration:underline;padding:6px}}
button.go{{background:var(--acc);border-color:var(--acc);color:#fff}}
</style></head><body><form method="post" autocomplete="off">
<h1>{title}</h1><p>{hint}</p>{inputs}
<div class="row"><button class="go" name="_action" value="login">Log in</button>
<button name="_action" value="skip" formnovalidate>Skip (mark not checked)</button></div>
<button class="none" name="_action" value="noaccount" formnovalidate>I don't have an account (stop asking)</button>
</form></body></html>"""

_DONE = """<!doctype html><html><head><meta charset="utf-8"><title>Nomad</title></head>
<body style="font:15px system-ui;padding:40px">{msg} You can close this tab.</body></html>"""


def ask_in_browser(title: str, fields: list[Field], hint: str, prefill: dict[str, str],
                   timeout: float = POPUP_TIMEOUT_S, open_browser: bool = True,
                   on_url: Callable[[str], None] | None = None) -> dict[str, str] | None:
    nonce = secrets.token_urlsafe(24)
    done = threading.Event()
    box: dict[str, object] = {}

    inputs = "".join(
        f'<label for="{f.name}">{html.escape(f.label)}</label>'
        f'<input id="{f.name}" name="{f.name}" type="{"password" if f.secret else "text"}" required'
        f'{"" if f.secret else " value=" + chr(34) + html.escape(prefill.get(f.name, "")) + chr(34)}>'
        for f in fields)
    if credstore.available():
        inputs += ('<label class="remember"><input type="checkbox" name="_remember" value="1" checked> '
                   'Remember on this computer (Windows Credential Manager, only your Windows account can read it)</label>')
    page = _PAGE.format(title=html.escape(title), hint=html.escape(hint), inputs=inputs).encode()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # keep stdio clean; never log requests
            pass

        def _send(self, code: int, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._send(200 if self.path == f"/login/{nonce}" and not done.is_set() else 404,
                       page if self.path == f"/login/{nonce}" and not done.is_set() else b"not found")

        def do_POST(self):
            if self.path != f"/login/{nonce}" or done.is_set():
                return self._send(404, b"not found")
            origin = self.headers.get("Origin")
            if origin not in (None, "null", f"http://127.0.0.1:{self.server.server_address[1]}"):
                return self._send(403, b"forbidden")
            n = min(int(self.headers.get("Content-Length") or 0), 16_384)
            form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}
            if form.get("_action") == "noaccount":
                box["creds"] = dict(NO_ACCOUNT)
                self._send(200, _DONE.format(msg="Noted. Nomad will not ask for this system again until you re-enable it in Settings.").encode())
            elif form.get("_action") == "skip":
                box["creds"] = None
                self._send(200, _DONE.format(msg="Skipped. The system will be reported as not checked.").encode())
            else:
                box["creds"] = {f.name: form.get(f.name, "") for f in fields}
                if form.get("_remember") == "1":
                    box["creds"]["_remember"] = "1"
                self._send(200, _DONE.format(msg="Received. Nomad is verifying the login.").encode())
            done.set()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    url = f"http://127.0.0.1:{srv.server_address[1]}/login/{nonce}"
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        print(f"[nomad] login needed for {title}: {url}", file=sys.stderr)
        if on_url:
            on_url(url)
        if open_browser:
            webbrowser.open(url)
        done.wait(timeout)
    finally:
        srv.shutdown()
        srv.server_close()
    return box.get("creds") if done.is_set() else None  # type: ignore[return-value]
