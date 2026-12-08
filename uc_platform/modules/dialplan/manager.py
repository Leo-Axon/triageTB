"""Dialplan Manager service (Python port of dialplan_manager.ps1).

Same HTTP API, same browser UI (static/dialplan.html), same audit and users
file formats. Each signed-in local user has their own SBC connection, SBC
credentials (memory only), selected device and pending previews.
"""
from __future__ import annotations

import contextlib
import json
import logging
import re
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response

from . import auth
from .sbc import (Rule, SbcClient, SbcError, Snapshot, add_script, assert_cli_safe, disposition, env_routes, env_tag,
                  find_rules, groups_with_env, ieq, match_entities, modify_script, now_iso, outbound_tag,
                  parse_env_tag, prefix_list, project_name, remove_script, restore_script, rule_dto,
                  rule_from_dto, set_env_tag, unescape_prefix, uuid_prefix_list)

log = logging.getLogger("dialplan")
HTML = Path(__file__).with_name("static") / "dialplan.html"
SESSION_HOURS = 8
PENDING_SECONDS = 300
MAX_BODY = 262144
LOOPBACK = ("localhost", "127.0.0.1", "[::1]")
_ORIGIN = r"(https?)://([^/:\s;,]+|\[[^\]]+\])(:\d+)?"


class ApiError(Exception):
    """kind: auth (401 + authenticationRequired), login (401), sbc (400 + credentialsRequired)."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


# --- settings -------------------------------------------------------------------------------

@dataclass
class Settings:
    port: int = 8091
    use_https: bool = True
    validate_certificate: bool = False
    users_path: Path = Path("dialplan_users.json")
    audit_path: Path = Path("dialplan_audit.jsonl")
    listen_prefix: str = ""
    public_origin: str = ""
    allow_frame_from: str = ""
    devices: dict[str, str] = field(default_factory=dict)
    pairs: dict[str, str] = field(default_factory=dict)
    # derived by validate()
    listen_scheme: str = "http"
    listen_host: str = "localhost"
    listen_port: int = 8091
    cookie_secure: bool = False

    def validate(self) -> "Settings":
        """Startup guards from the PowerShell manager. Raises ValueError with the same wording."""
        prefix = self.listen_prefix or f"http://localhost:{self.port}/"
        origin = (self.public_origin or f"http://localhost:{self.port}").rstrip("/")
        m = re.fullmatch(r"(https?)://([^/:\s]+|\[[^\]]+\])(:\d+)?/", prefix)
        if not m:
            raise ValueError(f"ListenPrefix '{prefix}' must look like http://localhost:8091/ or https://+:8091/ "
                             "(scheme, host, optional port, trailing slash).")
        self.listen_scheme, self.listen_host = m[1], m[2]
        self.listen_port = int(m[3][1:]) if m[3] else (443 if m[1] == "https" else 80)
        o = re.fullmatch(r"(https?)://([^/:\s]+|\[[^\]]+\])(:\d+)?", origin)
        if not o:
            raise ValueError(f"PublicOrigin '{origin}' must look like https://host[:port] with no path.")
        if self.listen_host not in LOOPBACK and self.listen_scheme != "https":
            raise ValueError("Refusing to accept network connections over plain HTTP, because sign-in and SBC passwords "
                             "would travel unencrypted. Use an https:// ListenPrefix, or keep the listener on localhost "
                             "behind an HTTPS reverse proxy and set -PublicOrigin.")
        if o[2] not in LOOPBACK and o[1] != "https":
            raise ValueError("PublicOrigin must use https:// unless it is localhost, because sign-in and SBC passwords "
                             "would travel unencrypted.")
        frame = self.allow_frame_from.rstrip("/")
        if self.allow_frame_from and not re.fullmatch(_ORIGIN, frame):
            raise ValueError(f"AllowFrameFrom '{self.allow_frame_from}' must look like http://localhost:8100 (one origin, no path).")
        self.listen_prefix, self.public_origin, self.allow_frame_from = prefix, origin, frame
        self.cookie_secure = o[1] == "https"
        return self


def load_devices(path: Path) -> tuple[dict[str, str], dict[str, str]]:
    """{"devices": {"short-name": "host[:port]"}, "pairs": [["a", "b"]]} -> (catalog, symmetric pairs)."""
    data = json.loads(path.read_text("utf-8-sig"))
    devices = {str(k): str(v) for k, v in (data.get("devices") or {}).items()}
    pairs: dict[str, str] = {}
    for a, b in data.get("pairs") or []:
        if a not in devices or b not in devices:
            raise ValueError(f"Pair {a} / {b} names a device that is not in the catalog.")
        pairs[a], pairs[b] = b, a
    return devices, pairs


# --- per-user state -------------------------------------------------------------------------

@dataclass
class UserSession:
    user_key: str
    user_version: str
    expires_at: datetime
    client: SbcClient | None = None
    active_device: str = ""
    active_short: str = ""
    pending: dict = field(default_factory=dict)
    credential: tuple[str, str] | None = None
    sbc_user: str = ""
    actor: str = ""

    def close(self) -> None:
        if self.client:
            try:
                self.client.close()
            except Exception:
                pass
        self.client = None
        self.credential = None
        self.pending = {}


@dataclass
class DeviceContext:
    short: str
    fqdn: str
    client: SbcClient
    snapshot: Snapshot


def _s(body: dict, key: str) -> str:
    """PowerShell [string]$Body.key."""
    v = body.get(key)
    if v is None:
        return ""
    if isinstance(v, bool):
        return "True" if v else "False"
    return str(v)


def _int(v) -> int:
    if v is None or v == "":
        return 0
    try:
        return int(v)
    except (TypeError, ValueError):
        try:
            return round(float(v))
        except (TypeError, ValueError):
            raise SbcError(f"'{v}' is not a number.") from None


def _list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _http_code(message: str, codes: str) -> str | None:
    m = re.search(rf"HTTP\s+({codes})", message)
    return m[1] if m else None


class Manager:
    def __init__(self, settings: Settings, client_factory: Callable[..., SbcClient] | None = None):
        self.cfg = settings
        self.sessions: dict[str, UserSession] = {}
        self.login_failures: dict[str, dict] = {}
        self.lock = threading.RLock()
        self._factory = client_factory or (lambda host, user, pw: SbcClient(
            host, user, pw, settings.use_https, settings.validate_certificate))

    # --- local sessions ---------------------------------------------------------------------

    def remove_session(self, token: str) -> None:
        s = self.sessions.pop(token, None)
        if s:
            s.close()

    def remove_expired(self) -> None:
        now = datetime.now(timezone.utc)
        for token in [t for t, s in self.sessions.items() if now > s.expires_at]:
            self.remove_session(token)

    @staticmethod
    def token_of(cookie_header: str) -> str:
        for part in (cookie_header or "").split(";"):
            if m := re.fullmatch(r"ac_session=(.+)", part.strip()):
                return m[1]
        return ""

    def authenticate(self, token: str, allow_missing: bool = False) -> tuple[dict, UserSession] | None:
        def fail(msg):
            if allow_missing:
                return None
            raise ApiError("auth", msg)
        s = self.sessions.get(token) if token else None
        if not s:
            return fail("Local authentication is required.")
        if datetime.now(timezone.utc) > s.expires_at:
            self.remove_session(token)
            return fail("Your local session expired. Sign in again.")
        user = auth.find_user(self.cfg.users_path, s.user_key)
        if not user or str(user.get("updatedAt")) != s.user_version:
            self.remove_session(token)
            return fail("Your local account is disabled or no longer exists.")
        s.actor = str(user.get("username") or "")
        return user, s

    def login(self, body: dict) -> tuple[str, dict]:
        username = _s(body, "username").strip()
        key = username.lower()
        now = datetime.now(timezone.utc)
        fail = self.login_failures.get(key)
        if fail and fail["locked_until"] > now:
            raise ApiError("login", "Too many failed attempts. Try again in 15 minutes.")
        user = auth.find_user(self.cfg.users_path, key)
        password = _s(body, "password")
        body["password"] = ""
        if not (user and auth.check_password(password, user.get("password"))):
            fail = fail or {"count": 0, "locked_until": datetime.min.replace(tzinfo=timezone.utc)}
            fail["count"] += 1
            if fail["count"] >= 5:
                fail["locked_until"], fail["count"] = now + timedelta(minutes=15), 0
            self.login_failures[key] = fail
            raise ApiError("login", "Invalid username or password.")
        self.login_failures.pop(key, None)
        token = secrets.token_urlsafe(32)
        self.sessions[token] = UserSession(key, str(user.get("updatedAt")), now + timedelta(hours=SESSION_HOURS))
        return token, {"username": user.get("username"), "role": user.get("role")}

    # --- devices ----------------------------------------------------------------------------

    def _host(self, short: str) -> str:
        if short not in self.cfg.devices:
            raise SbcError(f"Unknown device '{short}'.")
        return self.cfg.devices[short]

    def paired(self, short: str) -> str:
        return self.cfg.pairs.get(short, "")

    @staticmethod
    def credential_from(body: dict) -> tuple[str, str] | None:
        try:
            username = _s(body, "username").strip()
            password = _s(body, "password")
            if not username and not password:
                return None
            if not username or not password:
                raise ApiError("sbc", "Enter both your SBC username and password.")
            if len(username) > 128 or re.search(r"[:\x00-\x1f\x7f]", username):
                raise ApiError("sbc", "The SBC username contains characters that cannot be used, such as a colon.")
            return username, password
        finally:
            if "password" in body:
                body["password"] = ""

    def connect(self, s: UserSession, short: str, credential: tuple[str, str] | None) -> dict:
        host = self._host(short)
        credential = credential or s.credential
        if not credential:
            raise ApiError("sbc", "Enter your SBC username and password to connect.")
        self.disconnect(s, save=True)
        client = self._factory(host, *credential)
        try:
            snap = client.snapshot()
        except Exception as e:
            client.close()
            code = _http_code(str(e), "401|403")
            if code:
                s.credential, s.sbc_user = None, ""
                raise ApiError("sbc", f"{short} rejected your SBC username or password." if code == "401" else
                               f"{short} accepted your login but denied REST API or configuration access. Your SBC "
                               "account needs that permission (Security Administrator was required in testing).") from None
            raise
        s.client, s.active_device, s.active_short = client, host, short
        s.credential, s.sbc_user = credential, credential[0]
        st = snap.status
        return {"connected": True, "shortName": short, "device": host, "sbcUser": credential[0],
                "status": {k: str(st.get(k) or "") for k in ("productType", "versionID", "operationalState")}}

    def disconnect(self, s: UserSession, save: bool) -> None:
        if save and s.client:
            s.client.run_cli("do write\r\n")
        if s.client:
            try:
                s.client.close()
            except Exception:
                pass
        s.client, s.active_device, s.active_short, s.pending = None, "", "", {}

    @staticmethod
    def require_connected(s: UserSession) -> SbcClient:
        if not s.client:
            raise SbcError("Select and connect to a device first.")
        return s.client

    def temp_context(self, s: UserSession, short: str) -> DeviceContext:
        host = self._host(short)
        if not s.credential:
            raise ApiError("sbc", "Connect to an SBC with your own account first.")
        client = self._factory(host, *s.credential)
        try:
            return DeviceContext(short, host, client, client.snapshot())
        except Exception as e:
            client.close()
            if code := _http_code(str(e), "401|403"):
                raise SbcError(f"{short} rejected your SBC account (HTTP {code}). Paired changes need an account "
                               "that is valid on both SBCs.") from None
            raise

    # --- reads ------------------------------------------------------------------------------

    def public_snapshot(self, s: UserSession) -> dict:
        snap = self.require_connected(s).snapshot()
        c, st = snap.configuration, snap.status
        return {
            "connected": True, "device": s.active_short, "fqdn": s.active_device, "retrievedAt": snap.retrieved_at,
            "status": {k: str(st.get(k) or "") for k in ("productType", "versionID", "operationalState", "highAvailability")},
            "dialPlans": [{"index": p.index, "name": p.name} for p in c.plans
                          if p.name.lower() in ("dp/inbound", "dp/outbound")],
            "ipGroupSets": [{"index": g.index, "name": g.name, "tags": g.tags} for g in c.ip_group_sets],
            "inboundRoutes": env_routes(c),
            "pairedDevice": self.paired(s.active_short),
            "outboundDestinations": [{"value": e["value"], "ipGroupName": e["ipGroupName"], "ipGroupIndex": e["ipGroupIndex"]}
                                     for e in match_entities(c)],
            "ruleCount": len(c.rules),
        }

    @staticmethod
    def unique_rule(cfg, prefix: str) -> Rule:
        found = find_rules(cfg, prefix)
        if not found:
            raise SbcError(f"Prefix '{prefix}' was not found in any Dial Plan.")
        if len(found) > 1:
            raise SbcError(f"Prefix '{prefix}' exists in more than one Dial Plan; the operation is ambiguous.")
        if not ieq(found[0].plan_name, "dp/inbound"):
            raise SbcError(f"Prefix '{prefix}' exists in '{found[0].plan_name}', not dp/inbound.")
        return found[0]

    def rule_lookup(self, s: UserSession, prefix: str) -> dict:
        client = self.require_connected(s)
        if not prefix:
            raise SbcError("Prefix is required.")
        cfg = client.snapshot().configuration
        rule = self.unique_rule(cfg, prefix)
        env = next((p for p in rule.tag.split(";") if re.match(r"\s*env=", p, re.I)), "")
        groups = groups_with_env(cfg, env.strip()) if env else []
        return {"record": rule_dto(rule), "envTag": env, "ipGroupSets": [g.name for g in groups]}

    # --- preflight --------------------------------------------------------------------------

    @staticmethod
    def resolve_env(cfg, body: dict) -> tuple[str, list]:
        tag = _s(body, "envTag").strip().lower() if _s(body, "envTag") else env_tag(_s(body, "cluster"), _s(body, "primaryRegion"))
        if not parse_env_tag(tag):
            raise SbcError(f"Invalid env tag '{tag}'.")
        groups = groups_with_env(cfg, tag)
        if not groups:
            raise SbcError(f"No IP Group Set carries the required tag '{tag}'.")
        return tag, groups

    @staticmethod
    def target_plan(short: str, cfg, prefixes: list[str], project: str, tag: str, error: str = "") -> dict:
        plan = cfg.plan_named("dp/inbound") if cfg else None
        groups = groups_with_env(cfg, tag) if cfg else []
        if not error and not plan:
            error = f"dp/inbound does not exist on {short}."
        if not error and not groups:
            error = f"No IP Group Set on {short} carries '{tag}'."
        actions = []
        for p in prefixes:
            if error:
                actions.append({"prefix": p, "displayPrefix": unescape_prefix(p), "action": "cannotApply",
                                "reason": error, "existing": []})
                continue
            action, existing = disposition(cfg, p, "dp/inbound", project, tag)
            reason = {"alreadySynchronized": "The exact rule already exists.",
                      "duplicateDifferentValues": "The prefix already exists with different plan, project, or tag values."
                      }.get(action, "")
            actions.append({"prefix": p, "displayPrefix": unescape_prefix(p), "action": action, "reason": reason,
                            "existing": [rule_dto(r) for r in existing]})
        return {"device": short, "available": not error, "error": error,
                "planIndex": plan.index if plan else -1, "planName": "dp/inbound",
                "ipGroupSets": [g.name for g in groups], "configurationHash": cfg.hash() if cfg else "",
                "actions": actions}

    def paired_preflight(self, s: UserSession, primary_cfg, partner: str, prefixes, project, tag) -> list[dict]:
        targets = [self.target_plan(s.active_short, primary_cfg, prefixes, project, tag)]
        ctx = None
        try:
            ctx = self.temp_context(s, partner)
            targets.append(self.target_plan(partner, ctx.snapshot.configuration, prefixes, project, tag))
        except Exception as e:
            targets.append(self.target_plan(partner, None, prefixes, project, tag, str(e)))
        finally:
            if ctx:
                ctx.client.close()
        return targets

    def preflight(self, s: UserSession, body: dict) -> dict:
        cfg = self.require_connected(s).snapshot().configuration
        op = _s(body, "operation").strip().lower()
        if op == "add":
            plan_index = _int(body.get("planIndex"))
            plan = cfg.plan(plan_index)
            if not plan or plan.name.lower() not in ("dp/inbound", "dp/outbound"):
                raise SbcError("Only the dp/inbound and dp/outbound Dial Plans can be changed by this tool.")
            project = project_name(_s(body, "projectName"))
            outbound = ieq(plan.name, "dp/outbound")
            partner = "" if outbound else self.paired(s.active_short)
            prefixes = uuid_prefix_list(_s(body, "prefixes")) if outbound else prefix_list(_s(body, "prefixes"))
            if not partner:
                for p in prefixes:
                    if found := find_rules(cfg, p):
                        raise SbcError(f"Prefix '{unescape_prefix(p)}' already exists in Dial Plan "
                                       f"'{found[0].plan_name}' under '{found[0].name}' project.")
            if outbound:
                entities = match_entities(cfg)
                primary, secondary = _s(body, "primaryDestination"), _s(body, "secondaryDestination")
                pe = next((e for e in entities if ieq(e["value"], primary)), None)
                se = next((e for e in entities if ieq(e["value"], secondary)), None)
                if not pe:
                    raise SbcError(f"Primary destination '{primary}' is not a matchEntity tag on any IP Group.")
                if not se:
                    raise SbcError(f"Secondary destination '{secondary}' is not a matchEntity tag on any IP Group.")
                tag = outbound_tag(primary, secondary)
                selection = {"primaryIpGroup": pe["ipGroupName"], "secondaryIpGroup": se["ipGroupName"]}
            else:
                tag, groups = self.resolve_env(cfg, body)
                selection = {"ipGroupSets": [g.name for g in groups]}
            if partner:
                targets = self.paired_preflight(s, cfg, partner, prefixes, project, tag)
                data = {"paired": True, "primaryDevice": s.active_short, "partnerDevice": partner,
                        "planName": "dp/inbound", "projectName": project, "prefixes": prefixes, "tag": tag}
                preview = {
                    "operation": "add", "mode": "paired best-effort", "primaryDevice": s.active_short,
                    "partnerDevice": partner, "projectName": project, "dialPlanName": "dp/inbound", "tag": tag,
                    "targets": [{"device": t["device"], "planIndex": t["planIndex"], "ipGroupSets": t["ipGroupSets"],
                                 "available": t["available"], "error": t["error"],
                                 "actions": [{"prefix": a["displayPrefix"], "action": a["action"], "reason": a["reason"],
                                              "existing": a["existing"]} for a in t["actions"]]} for t in targets],
                }
            else:
                data = {"planIndex": plan_index, "planName": plan.name, "projectName": project,
                        "prefixes": prefixes, "tag": tag}
                preview = {"operation": "add", "projectName": project, "dialPlanName": plan.name,
                           "prefixes": [unescape_prefix(p) for p in prefixes], "storedPrefixes": prefixes,
                           "tag": tag, "destinations": selection}
        elif op == "modify":
            rule = self.unique_rule(cfg, _s(body, "prefix"))
            project = project_name(_s(body, "projectName"))
            env, groups = self.resolve_env(cfg, body)
            new_tag = set_env_tag(rule.tag, env)
            data = {"rule": rule_dto(rule), "projectName": project, "tag": new_tag}
            preview = {"operation": "modify", "before": rule_dto(rule),
                       "after": {"projectName": project, "prefix": rule.prefix, "tag": new_tag},
                       "ipGroupSets": [g.name for g in groups]}
        elif op == "remove":
            rule = self.unique_rule(cfg, _s(body, "prefix"))
            data = {"rule": rule_dto(rule)}
            preview = {"operation": "remove", "record": rule_dto(rule)}
        else:
            raise SbcError(f"Unsupported operation '{op}'.")
        token = uuid.uuid4().hex
        s.pending[token] = {"operation": op, "data": data, "hash": cfg.hash(), "created": time.monotonic()}
        return {"token": token, "preview": preview, "expiresInSeconds": PENDING_SECONDS}

    # --- apply ------------------------------------------------------------------------------

    def audit(self, s: UserSession, op: str, device: str, before, after, ok: bool, detail: str, **extra) -> dict:
        record = {"id": uuid.uuid4().hex, "timestamp": now_iso(), "operation": op, "device": device,
                  "actor": s.actor, "succeeded": ok, "before": before, "after": after, "detail": detail,
                  **extra, "sbcUser": s.sbc_user}
        path = self.cfg.audit_path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.lock, open(path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(record, separators=(",", ":")) + "\n")
        return record

    def _pending_fresh(self, s: UserSession, token: str) -> tuple[dict, Snapshot]:
        pending = s.pending.get(token)
        if not pending:
            raise SbcError("The confirmation token is missing or expired.")
        if time.monotonic() - pending["created"] > PENDING_SECONDS:
            s.pending.pop(token, None)
            raise SbcError("The confirmation token expired. Run preflight again.")
        snap = self.require_connected(s).snapshot()
        if not pending["data"].get("paired") and snap.configuration.hash() != pending["hash"]:
            s.pending.pop(token, None)
            raise SbcError("The SBC configuration changed after preview. Run preflight again.")
        return pending, snap

    @staticmethod
    def _outcome(device, prefix, status, reason, existing=None, created=None) -> dict:
        return {"device": device, "prefix": prefix, "displayPrefix": unescape_prefix(prefix), "status": status,
                "reason": reason, "existing": existing or [], "createdRule": created}

    def _paired_target_add(self, ctx: DeviceContext, data: dict) -> list[dict]:
        out = []
        cfg = ctx.snapshot.configuration
        plan = cfg.plan_named("dp/inbound")
        error = ""
        if not plan:
            error = f"dp/inbound does not exist on {ctx.short}."
        elif not groups_with_env(cfg, data["tag"]):
            error = f"No IP Group Set on {ctx.short} carries '{data['tag']}'."
        for p in data["prefixes"]:
            if error:
                out.append(self._outcome(ctx.short, p, "failed", error))
                continue
            action, existing = disposition(cfg, p, "dp/inbound", data["projectName"], data["tag"])
            if action != "add":
                reason = ("The exact rule already exists." if action == "alreadySynchronized" else
                          "The prefix already exists with different plan, project, or tag values.")
                out.append(self._outcome(ctx.short, p, "skipped", reason, [rule_dto(r) for r in existing]))
                continue
            try:
                ctx.client.run_cli(add_script(plan.index, data["projectName"], [p], data["tag"]))
                verified = ctx.client.snapshot()
                hits = [r for r in find_rules(verified.configuration, p) if r.plan_index == plan.index
                        and r.name == data["projectName"] and r.tag == data["tag"]]
                if len(hits) != 1:
                    raise SbcError("Post-write verification did not find exactly one matching rule.")
                out.append(self._outcome(ctx.short, p, "added", "Added and verified.", created=rule_dto(hits[0])))
                ctx.snapshot, cfg = verified, verified.configuration
            except Exception as e:
                out.append(self._outcome(ctx.short, p, "failed", str(e)))
                try:
                    ctx.snapshot = ctx.client.snapshot()
                    cfg = ctx.snapshot.configuration
                except Exception:
                    pass
        return out

    def _paired_add(self, s: UserSession, data: dict, primary: Snapshot) -> dict:
        outcomes = self._paired_target_add(DeviceContext(s.active_short, s.active_device, s.client, primary), data)
        ctx = None
        try:
            ctx = self.temp_context(s, data["partnerDevice"])
            outcomes += self._paired_target_add(ctx, data)
        except Exception as e:
            outcomes += [self._outcome(data["partnerDevice"], p, "failed", str(e)) for p in data["prefixes"]]
        finally:
            if ctx:
                ctx.client.close()
        created = [{**o["createdRule"], "device": o["device"]} for o in outcomes if o["status"] == "added"]
        n = {k: sum(1 for o in outcomes if o["status"] == k) for k in ("added", "skipped", "failed")}
        record = self.audit(s, "add", data["primaryDevice"], None, created, n["failed"] == 0,
                            f"Paired add: {n['added']} added, {n['skipped']} skipped, {n['failed']} failed.",
                            paired=True, partnerDevice=data["partnerDevice"], tag=data["tag"],
                            projectName=data["projectName"], outcomes=outcomes)
        return {"ok": n["failed"] == 0, "operation": "add", "paired": True, "transactionId": record["id"],
                "before": None, "after": created, "outcomes": outcomes, "summary": {**n, "devices": 2}}

    def apply(self, s: UserSession, body: dict) -> dict:
        if not body.get("confirm"):
            raise SbcError("Explicit confirmation is required.")
        token = _s(body, "token")
        pending, snap = self._pending_fresh(s, token)
        op, data, client = pending["operation"], pending["data"], s.client
        before = after = None
        result: dict = {}
        try:
            if op == "add" and data.get("paired"):
                return self._paired_add(s, data, snap)
            if op == "add":
                result = client.run_cli(add_script(data["planIndex"], data["projectName"], data["prefixes"], data["tag"]))
                cfg = client.snapshot().configuration
                created = []
                for p in data["prefixes"]:
                    hits = [r for r in find_rules(cfg, p) if r.plan_index == data["planIndex"]
                            and ieq(r.name, data["projectName"]) and ieq(r.tag, data["tag"])]
                    if len(hits) != 1:
                        wanted = {unescape_prefix(x) for x in data["prefixes"]}
                        undo = [r for r in client.snapshot().configuration.rules if r.plan_index == data["planIndex"]
                                and ieq(r.name, data["projectName"]) and ieq(r.tag, data["tag"])
                                and unescape_prefix(r.prefix) in wanted]
                        for r in sorted(undo, key=lambda r: r.index, reverse=True):
                            try:
                                client.run_cli(remove_script(r))
                            except Exception:
                                pass
                        raise SbcError(f"Add verification failed for prefix '{unescape_prefix(p)}'; "
                                       "compensating rollback was attempted.")
                    created.append(hits[0])
                after = [rule_dto(r) for r in created]
            elif op == "modify":
                original = rule_from_dto(data["rule"])
                before = rule_dto(original)
                result = client.run_cli(modify_script(original, data["projectName"], data["tag"]))
                hits = find_rules(client.snapshot().configuration, original.prefix)
                if len(hits) != 1 or not ieq(hits[0].name, data["projectName"]) or not ieq(hits[0].tag, data["tag"]):
                    try:
                        client.run_cli(modify_script(original, original.name, original.tag))
                    except Exception:
                        pass
                    raise SbcError("Modify verification failed; compensating rollback was attempted.")
                after = rule_dto(hits[0])
            elif op == "remove":
                original = rule_from_dto(data["rule"])
                before = rule_dto(original)
                result = client.run_cli(remove_script(original))
                if find_rules(client.snapshot().configuration, original.prefix):
                    raise SbcError("Remove verification failed; the prefix is still present.")
            self.audit(s, op, s.active_short, before, after, True, str(result.get("description") or ""))
            return {"ok": True, "operation": op, "before": before, "after": after}
        except Exception as e:
            self.audit(s, op, s.active_short, before, after, False, str(e))
            raise
        finally:
            s.pending.pop(token, None)

    # --- rollback ---------------------------------------------------------------------------

    def _records(self) -> list[dict]:
        path = self.cfg.audit_path
        if not path.is_file():
            return []
        out = []
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                if line.strip():
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(rec, dict):
                        out.append(rec)
        return out

    def latest_rollback(self, s: UserSession) -> dict | None:
        rolled_back = set()
        for rec in reversed(self._records()):
            op = rec.get("operation")
            if op == "rollback" and rec.get("detail") and rec.get("succeeded"):
                rolled_back.add(str(rec["detail"]))
                continue
            paired_add = op == "add" and bool(rec.get("paired"))
            devices = {str((o or {}).get("device")) for o in _list(rec.get("outcomes"))} if paired_add else set()
            same = str(rec.get("device")) in (s.active_short, s.active_device) or s.active_short in devices
            eligible = bool(_list(rec.get("after"))) if paired_add else bool(rec.get("succeeded"))
            if same and eligible and op in ("add", "modify", "remove") and str(rec.get("id")) not in rolled_back:
                return rec
        return None

    def rollback_preview(self, s: UserSession) -> dict:
        self.require_connected(s)
        rec = self.latest_rollback(s)
        if not rec:
            return {"available": False}
        return {"available": True, "id": rec.get("id"), "operation": rec.get("operation"),
                "timestamp": rec.get("timestamp"), "before": rec.get("before"), "after": rec.get("after"),
                "paired": bool(rec.get("paired")), "outcomes": _list(rec.get("outcomes"))}

    def _paired_rollback(self, s: UserSession, rec: dict) -> dict:
        by_device: dict[str, list[dict]] = {}
        for dto in _list(rec.get("after")):
            by_device.setdefault(str(dto.get("device")), []).append(dto)
        outcomes = []

        def outcome(device, prefix, status, reason):
            outcomes.append({"device": device, "prefix": prefix, "displayPrefix": unescape_prefix(prefix),
                             "status": status, "reason": reason})

        for device, dtos in by_device.items():
            ctx, temporary = None, False
            try:
                if device == s.active_short:
                    ctx = DeviceContext(s.active_short, s.active_device, s.client, s.client.snapshot())
                else:
                    ctx, temporary = self.temp_context(s, device), True
                for dto in dtos:
                    prefix = str(dto.get("prefix") or "")
                    try:
                        hits = find_rules(ctx.snapshot.configuration, prefix)
                        if not hits:
                            outcome(device, prefix, "alreadyAbsent", "The rule was already absent.")
                            continue
                        exact = [r for r in hits if r.plan_name == str(dto.get("dialPlanName"))
                                 and r.name == str(dto.get("projectName")) and r.tag == str(dto.get("tag"))]
                        if len(hits) != 1 or len(exact) != 1:
                            raise SbcError("The current rule no longer matches the rule created by this transaction.")
                        ctx.client.run_cli(remove_script(exact[0]))
                        verified = ctx.client.snapshot()
                        if find_rules(verified.configuration, prefix):
                            raise SbcError("The prefix still exists after rollback.")
                        ctx.snapshot = verified
                        outcome(device, prefix, "removed", "Removed and verified.")
                    except Exception as e:
                        outcome(device, prefix, "failed", str(e))
            except Exception as e:
                for dto in dtos:
                    outcome(device, str(dto.get("prefix") or ""), "failed", str(e))
            finally:
                if temporary and ctx:
                    ctx.client.close()
        n = {k: sum(1 for o in outcomes if o["status"] == k) for k in ("removed", "alreadyAbsent", "failed")}
        self.audit(s, "rollback", str(rec.get("device")), rec.get("after"), None, n["failed"] == 0, str(rec.get("id")),
                   paired=True, outcomes=outcomes)
        return {"ok": n["failed"] == 0, "rolledBackOperation": rec.get("operation"), "id": rec.get("id"),
                "paired": True, "outcomes": outcomes, "summary": {**n, "devices": len(by_device)}}

    def rollback(self, s: UserSession, body: dict) -> dict:
        client = self.require_connected(s)
        if not body.get("confirm"):
            raise SbcError("Explicit rollback confirmation is required.")
        rec = self.latest_rollback(s)
        if not rec or str(rec.get("id")) != _s(body, "id"):
            raise SbcError("The rollback record is no longer current.")
        if rec.get("paired"):
            return self._paired_rollback(s, rec)
        op = str(rec.get("operation"))
        cfg = client.snapshot().configuration
        if op == "add":
            after = _list(rec.get("after"))
            for dto in after:
                hits = find_rules(cfg, str(dto.get("prefix")))
                if len(hits) != 1 or not ieq(hits[0].name, str(dto.get("projectName"))) or not ieq(hits[0].tag, str(dto.get("tag"))):
                    raise SbcError(f"Added prefix '{dto.get('prefix')}' no longer matches its audit record.")
            for dto in after:
                client.run_cli(remove_script(rule_from_dto(dto)))
        elif op == "modify":
            a = rec.get("after") or {}
            hits = find_rules(cfg, str(a.get("prefix")))
            if len(hits) != 1 or not ieq(hits[0].name, str(a.get("projectName"))) or not ieq(hits[0].tag, str(a.get("tag"))):
                raise SbcError("Modified record no longer matches its audit state.")
            old = rule_from_dto(rec.get("before") or {})
            client.run_cli(modify_script(old, old.name, old.tag))
        elif op == "remove":
            b = rec.get("before") or {}
            if find_rules(cfg, str(b.get("prefix"))):
                raise SbcError("Removed prefix already exists; rollback would create a duplicate.")
            client.run_cli(restore_script(rule_from_dto(b)))
        else:
            raise SbcError("Unsupported rollback operation.")
        verified = client.snapshot().configuration
        if op == "add":
            for dto in _list(rec.get("after")):
                if find_rules(verified, str(dto.get("prefix"))):
                    raise SbcError(f"Rollback verification failed for '{dto.get('prefix')}'.")
        else:
            b = rec.get("before") or {}
            hits = find_rules(verified, str(b.get("prefix")))
            if len(hits) != 1 or not ieq(hits[0].name, str(b.get("projectName"))) or not ieq(hits[0].tag, str(b.get("tag"))):
                raise SbcError("Rollback verification failed.")
        self.audit(s, "rollback", s.active_short, rec.get("after"), rec.get("before"), True, str(rec.get("id")))
        return {"ok": True, "rolledBackOperation": op, "id": rec.get("id")}

    # --- audit log view ---------------------------------------------------------------------

    def audit_log(self) -> dict:
        entries = []
        for rec in self._records():
            try:
                entries += self._log_entries(rec)
            except Exception:
                continue

        def when(e):
            try:
                return datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))
            except (ValueError, AttributeError):
                return datetime.min.replace(tzinfo=timezone.utc)
        entries.sort(key=when, reverse=True)
        return {"entries": entries[:200]}

    @staticmethod
    def _log_entries(rec: dict) -> list[dict]:
        user = str(rec.get("actor") or "") or "legacy/unknown"
        op = str(rec.get("operation") or "")
        ts = str(rec.get("timestamp") or "")
        if rec.get("paired") and "outcomes" in rec:
            out = []
            for o in _list(rec.get("outcomes")):
                prefix = str(o.get("displayPrefix") if "displayPrefix" in o else o.get("prefix"))
                status = str(o.get("status"))
                if op == "rollback":
                    change = {"removed": f"Rolled back {prefix}; removed the rule created by transaction {rec.get('detail')}.",
                              "alreadyAbsent": f"Rollback skipped {prefix} because it was already absent."
                              }.get(status, f"Rollback failed for {prefix}: {o.get('reason')}")
                    label = "rollback failed" if status == "failed" else "rollback"
                else:
                    if status == "added":
                        change = f"Added {prefix} to dp/inbound under '{rec.get('projectName')}' project; tag '{rec.get('tag')}'."
                    elif status == "skipped":
                        ex = _list(o.get("existing"))
                        extra = (f" Existing: plan '{ex[0].get('dialPlanName')}', project '{ex[0].get('projectName')}', "
                                 f"tag '{ex[0].get('tag')}'.") if ex else ""
                        change = f"Skipped {prefix}: {o.get('reason')}{extra}"
                    else:
                        change = f"Failed to add {prefix}: {o.get('reason')}"
                    label = {"added": "add", "skipped": "skip"}.get(status, "add failed")
                out.append({"timestamp": ts, "user": user, "device": str(o.get("device")), "operation": label,
                            "succeeded": status != "failed", "change": change})
            return out
        before, after = rec.get("before") or {}, rec.get("after")
        if not rec.get("succeeded"):
            change = "Failed: " + str(rec.get("detail") or "")
        elif op == "add":
            items = _list(after)
            first = items[0] if items else {}
            change = (f"Added {', '.join(str(i.get('prefix')) for i in items)} to {first.get('dialPlanName', '')} "
                      f"under '{first.get('projectName', '')}' project; tag '{first.get('tag', '')}'.")
        elif op == "modify":
            a = after or {}
            change = (f"Modified {a.get('prefix')}: project '{before.get('projectName')}' to '{a.get('projectName')}'; "
                      f"tag '{before.get('tag')}' to '{a.get('tag')}'.")
        elif op == "remove":
            change = f"Removed {before.get('prefix')} from {before.get('dialPlanName')} under '{before.get('projectName')}' project."
        elif op == "rollback":
            change = f"Rolled back operation {rec.get('detail')}."
        else:
            change = str(rec.get("detail") or "")
        return [{"timestamp": ts, "user": user, "device": str(rec.get("device")), "operation": op,
                 "succeeded": bool(rec.get("succeeded")), "change": change}]

    # --- HTTP dispatch ----------------------------------------------------------------------

    def handle(self, method: str, path: str, query: str, headers: dict[str, str], body: bytes) -> tuple[int, object, dict]:
        """Returns (status, payload, extra headers). payload is a dict (JSON) or str (HTML)."""
        extra: dict[str, str] = {}
        try:
            with self.lock:
                return self._route(method, path, query, headers, body, extra)
        except ApiError as e:
            payload = {"error": str(e)}
            if e.kind == "auth":
                payload["authenticationRequired"] = True
            if e.kind == "sbc":
                payload["credentialsRequired"] = True
            log.warning("%s %s failed: %s", method, path, e)
            return (400 if e.kind == "sbc" else 401), payload, extra
        except Exception as e:  # mirrors the PowerShell catch-all: 400 with the message
            msg = re.sub(r"(?i)authorization:\s*basic\s+\S+", "authorization: [redacted]", str(e) or type(e).__name__)
            log.warning("%s %s failed: %s", method, path, msg)
            return 400, {"error": msg}, extra

    def _body(self, headers: dict[str, str], raw: bytes) -> dict:
        if int(headers.get("content-length") or 0) > MAX_BODY or len(raw) > MAX_BODY:
            raise SbcError("Request body exceeds 256 KB.")
        text = raw.decode("utf-8-sig", errors="replace").strip()
        if not text:
            return {}
        try:
            data = json.loads(text)
        except ValueError:
            raise SbcError("The request body is not valid JSON.") from None
        if not isinstance(data, dict):
            raise SbcError("The request body is not valid JSON.")
        return data

    def _cookie(self, value: str, max_age: int) -> str:
        secure = "; Secure" if self.cfg.cookie_secure else ""
        return f"ac_session={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"

    def _route(self, method, path, query, headers, raw, extra) -> tuple[int, object, dict]:
        self.remove_expired()
        if method not in ("GET", "HEAD"):
            expected = self.cfg.public_origin
            if headers.get("origin", "") != expected and not headers.get("referer", "").startswith(expected + "/"):
                raise SbcError("State-changing requests are allowed only from the local manager.")
        token = self.token_of(headers.get("cookie", ""))
        s: UserSession | None = None
        if path.startswith("/api/") and path not in ("/api/login", "/api/session"):
            _, s = self.authenticate(token)
        key = f"{method} {path}"

        if key == "GET /":
            return 200, HTML.read_text("utf-8"), extra
        if key == "GET /api/session":
            hit = self.authenticate(token, allow_missing=True)
            user = {"username": hit[0].get("username"), "role": hit[0].get("role")} if hit else None
            return 200, {"authenticated": bool(hit), "user": user}, extra
        if key == "POST /api/login":
            new_token, user = self.login(self._body(headers, raw))
            extra["set-cookie"] = self._cookie(new_token, SESSION_HOURS * 3600)
            return 200, {"authenticated": True, "user": user}, extra
        if s is None:
            return 404, {"error": "Not found."}, extra
        if key == "POST /api/logout":
            self.disconnect(s, save=False)
            s.credential, s.sbc_user = None, ""
            self.remove_session(token)
            extra["set-cookie"] = self._cookie("", 0)
            return 200, {"authenticated": False}, extra
        if key == "GET /api/devices":
            return 200, {"devices": [{"shortName": d, "connected": d == s.active_short} for d in self.cfg.devices]}, extra
        if key == "GET /api/connection":
            return 200, {"connected": bool(s.client), "shortName": s.active_short, "device": s.active_device,
                         "sbcUser": s.sbc_user}, extra
        if key == "POST /api/connect":
            body = self._body(headers, raw)
            cred = self.credential_from(body)
            return 200, self.connect(s, _s(body, "device"), cred), extra
        if key == "POST /api/disconnect":
            body = self._body(headers, raw)
            save = bool(body["save"]) if "save" in body else True
            self.disconnect(s, save=save)
            return 200, {"connected": False, "saved": save}, extra
        if key == "GET /api/snapshot":
            return 200, self.public_snapshot(s), extra
        if key == "GET /api/rule":
            prefix = (parse_qs(query).get("prefix") or [""])[0]
            return 200, self.rule_lookup(s, prefix), extra
        if key == "GET /api/log":
            return 200, self.audit_log(), extra
        if key == "POST /api/preflight":
            self.require_connected(s)
            return 200, self.preflight(s, self._body(headers, raw)), extra
        if key == "POST /api/apply":
            self.require_connected(s)
            return 200, self.apply(s, self._body(headers, raw)), extra
        if key == "GET /api/rollback/latest":
            return 200, self.rollback_preview(s), extra
        if key == "POST /api/rollback":
            self.require_connected(s)
            return 200, self.rollback(s, self._body(headers, raw)), extra
        return 404, {"error": "Not found."}, extra

    def shutdown(self) -> None:
        for token in list(self.sessions):
            self.remove_session(token)


# --- ASGI app -------------------------------------------------------------------------------

def create_app(settings: Settings, client_factory=None):

    settings.validate()
    manager = Manager(settings, client_factory)
    @contextlib.asynccontextmanager
    async def lifespan(_app):
        yield
        manager.shutdown()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.manager = manager
    any_host = settings.listen_host in ("+", "*")
    default_port = 443 if settings.listen_scheme == "https" else 80
    allowed_hosts = {f"{settings.listen_host}:{settings.listen_port}".lower()}
    if settings.listen_port == default_port:
        allowed_hosts.add(settings.listen_host.lower())
    frame = settings.allow_frame_from or "'none'"
    csp = ("default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
           f"connect-src 'self'; frame-ancestors {frame}")

    def respond(status: int, payload, extra: dict) -> Response:
        if isinstance(payload, str):
            body, ctype = payload.encode(), "text/html; charset=utf-8"
        else:
            body, ctype = json.dumps(payload, separators=(",", ":")).encode(), "application/json; charset=utf-8"
        headers = {"cache-control": "no-store", "x-content-type-options": "nosniff", "content-security-policy": csp,
                   **extra}
        if not settings.allow_frame_from:
            headers["x-frame-options"] = "DENY"
        return Response(body, status_code=status, media_type=None, headers={**headers, "content-type": ctype})

    @app.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
    async def everything(request: Request, path: str):
        host = request.headers.get("host", "").lower()
        if not any_host and host not in allowed_hosts:
            return Response("Bad Request - Invalid Hostname", status_code=400, media_type="text/plain")
        raw = await request.body()
        headers = {k.lower(): v for k, v in request.headers.items()}
        status, payload, extra = await run_in_threadpool(
            manager.handle, request.method, request.url.path, request.url.query, headers, raw)
        return respond(status, payload, extra)

    return app
