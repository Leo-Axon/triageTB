"""AudioCodes SBC access and dial-plan logic (Python port of lib_dialplan.ps1).

Everything except SbcClient is pure: parsing the CLI configuration, validating
input, and generating CLI scripts. String comparisons follow the PowerShell
original: `-eq`/`-match` are case-insensitive there, `-ceq` is case-sensitive.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx

I = re.IGNORECASE


class SbcError(Exception):
    """An error whose message is safe to show to the user."""


def ieq(a: str, b: str) -> bool:
    return (a or "").casefold() == (b or "").casefold()


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")


# --- parsed configuration -------------------------------------------------------------------

@dataclass
class Plan:
    index: int
    name: str = ""
    case: str = ""


@dataclass
class Rule:
    plan_index: int
    plan_name: str
    index: int
    name: str = ""
    prefix: str = ""
    tag: str = ""


@dataclass
class IpGroupSet:
    index: int
    name: str = ""
    tags: str = ""
    policy: str = ""


@dataclass
class IpGroup:
    index: int
    name: str = ""
    tags: str = ""


@dataclass
class Configuration:
    plans: list[Plan] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    ip_group_sets: list[IpGroupSet] = field(default_factory=list)
    ip_groups: list[IpGroup] = field(default_factory=list)

    def plan(self, index: int) -> Plan | None:
        return next((p for p in self.plans if p.index == index), None)

    def plan_named(self, name: str) -> Plan | None:
        return next((p for p in self.plans if ieq(p.name, name)), None)

    def hash(self) -> str:
        import hashlib
        stable = {
            "plans": [[p.index, p.name, p.case] for p in sorted(self.plans, key=lambda p: p.index)],
            "rules": [[r.plan_index, r.plan_name, r.index, r.name, r.prefix, r.tag]
                      for r in sorted(self.rules, key=lambda r: (r.plan_index, r.index))],
            "groups": [[g.index, g.name, g.tags, g.policy] for g in sorted(self.ip_group_sets, key=lambda g: g.index)],
            "ipGroups": [[g.index, g.name, g.tags] for g in sorted(self.ip_groups, key=lambda g: g.index)],
        }
        return hashlib.sha256(json.dumps(stable, separators=(",", ":")).encode()).hexdigest()


def cli_value(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1].replace('\\"', '"')
    return v


def _m(pattern: str, line: str):
    return re.match(pattern, line, I)


def parse_configuration(text: str) -> Configuration:
    cfg = Configuration()
    plan = rule = group = ipg = None
    for raw in re.split(r"\r?\n", text or ""):
        line = raw.strip()
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        if m := _m(r"^sbc\s+dial-plan\s+(\d+)\s*$", line):
            group = ipg = rule = None
            plan = Plan(int(m[1]))
            cfg.plans.append(plan)
            continue
        if plan and (m := _m(r"^dial-plan-rule\s+(\d+)\s*$", line)):
            rule = Rule(plan.index, plan.name, int(m[1]))
            cfg.rules.append(rule)
            continue
        if m := _m(r"^sbc\s+routing\s+ip-group-set\s+(\d+)\s*$", line):
            plan = rule = ipg = None
            group = IpGroupSet(int(m[1]))
            cfg.ip_group_sets.append(group)
            continue
        if m := _m(r"^ip-group\s+(\d+)\s*$", line):
            plan = rule = group = None
            ipg = IpGroup(int(m[1]))
            cfg.ip_groups.append(ipg)
            continue

        is_exit = line.casefold() == "exit"
        if rule:
            if m := _m(r"^name\s+(.+)$", line):
                rule.name = cli_value(m[1])
            elif m := _m(r"^prefix\s+(.+)$", line):
                rule.prefix = cli_value(m[1])
            elif m := _m(r"^tag\s+(.+)$", line):
                rule.tag = cli_value(m[1])
            elif is_exit:
                rule = None
        elif plan:
            if m := _m(r"^name\s+(.+)$", line):
                plan.name = cli_value(m[1])
                for r in cfg.rules:
                    if r.plan_index == plan.index and not r.plan_name:
                        r.plan_name = plan.name
            elif m := _m(r"^prefix-case-sensitivity\s+(.+)$", line):
                plan.case = cli_value(m[1])
            elif is_exit:
                plan = None
        elif group:
            if m := _m(r"^name\s+(.+)$", line):
                group.name = cli_value(m[1])
            elif m := _m(r"^tags?\s+(.+)$", line):
                group.tags = cli_value(m[1])
            elif m := _m(r"^policy\s+(.+)$", line):
                group.policy = cli_value(m[1])
            elif is_exit:
                group = None
        elif ipg:
            if m := _m(r"^name\s+(.+)$", line):
                ipg.name = cli_value(m[1])
            elif m := _m(r"^tags?\s+(.+)$", line):
                ipg.tags = cli_value(m[1])
            elif is_exit:
                ipg = None

    for r in cfg.rules:
        if not r.plan_name and (p := cfg.plan(r.plan_index)):
            r.plan_name = p.name
    return cfg


# --- prefixes, tags and names ---------------------------------------------------------------

def escape_prefix(prefix: str) -> str:
    value = prefix.strip().lower()
    if not value:
        raise SbcError("Prefix cannot be empty.")
    if re.search(r"[\s,\"';]", value) or "\r" in value or "\n" in value:
        raise SbcError(f"Prefix '{prefix}' contains an unsupported character.")
    value = re.sub(r"\\([nzx-])", r"\1", value, flags=I)
    if "\\" in value:
        raise SbcError(f"Prefix '{prefix}' contains an unsupported escape sequence.")
    if not re.fullmatch(r"[0-9a-z+*#._\[\](){}?-]+", value):
        raise SbcError(f"Prefix '{prefix}' contains an unsupported character.")
    return re.sub(r"([nzx-])", r"\\\1", value)


def unescape_prefix(prefix: str) -> str:
    return re.sub(r"\\([nzx-])", r"\1", (prefix or "").lower(), flags=I)


def prefix_list(csv: str) -> list[str]:
    values, seen = [], set()
    for item in csv.split(","):
        raw = item.strip()
        if re.fullmatch(r"\+?\d+", raw) and not re.fullmatch(r"\+[1-9]\d{1,14}", raw):
            raise SbcError(f"Number '{raw}' must use +E.164 format: a plus sign followed by 2-15 digits, starting with 1-9.")
        escaped = escape_prefix(item)
        key = unescape_prefix(escaped)
        if key in seen:
            raise SbcError(f"Prefix '{item}' occurs more than once in the request.")
        seen.add(key)
        values.append(escaped)
    return values


def uuid_prefix_list(csv: str) -> list[str]:
    values, seen = [], set()
    for item in csv.split(","):
        value = item.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}", value):
            raise SbcError(f"Outbound prefix '{item}' must be a UUIDv4 represented by exactly 32 hexadecimal characters without hyphens.")
        if value in seen:
            raise SbcError(f"Outbound prefix '{item}' occurs more than once in the request.")
        seen.add(value)
        values.append(value)
    return values


def assert_cli_safe(value: str, label: str = "Value") -> None:
    if re.search(r"[\"\r\n\x00]", value):
        raise SbcError(f"{label} contains a character that cannot be safely used in an AudioCodes CLI script.")


def match_entities(cfg: Configuration) -> list[dict]:
    out: list[dict] = []
    for g in cfg.ip_groups:
        for part in g.tags.split(";"):
            if (m := re.fullmatch(r"matchEntity=(.+)", part.strip(), I)) and (value := m[1].strip()):
                if not any(ieq(e["value"], value) for e in out):
                    out.append({"value": value, "ipGroupName": g.name, "ipGroupIndex": g.index})
    return out


def outbound_tag(primary: str, secondary: str) -> str:
    primary, secondary = primary.strip(), secondary.strip()
    assert_cli_safe(primary, "Primary destination")
    assert_cli_safe(secondary, "Secondary destination")
    if not primary or ";" in primary:
        raise SbcError("Primary destination matchEntity is invalid.")
    if not secondary or ";" in secondary:
        raise SbcError("Secondary destination matchEntity is invalid.")
    return f"primaryDest={primary};secondaryDest={secondary}"


def project_name(name: str) -> str:
    value = name.strip().lower()
    if not re.fullmatch(r"[a-z0-9._-]{1,15}", value):
        raise SbcError("Project name must be 1-15 characters using only letters, numbers, dot, underscore, or hyphen; spaces are not allowed.")
    return value


def env_tag(cluster: str, primary_region: str) -> str:
    value = re.sub(r"\s+", "", cluster.strip().lower())
    m = re.fullmatch(r"(?:prod)?([1-9]\d*[a-z]*)", value)
    if not m:
        raise SbcError("Cluster must be prod1, prod2, prod3b, prod5b, and so on.")
    region = primary_region.strip().lower()
    if region not in ("east", "west"):
        raise SbcError("Primary region must be east or west.")
    secondary = "west" if region == "east" else "east"
    return f"env=prod{m[1]}-{region}_then_{secondary}"


def parse_env_tag(tag: str) -> dict | None:
    value = (tag or "").strip().lower()
    m = re.fullmatch(r"env=(prod[1-9]\d*[a-z]*)-(.+?)_then_(.+)", value)
    if not m:
        return None
    cluster, primary, secondary = m[1], m[2], m[3]
    part = r"[a-z0-9][a-z0-9._-]*"
    if not re.fullmatch(part, primary) or not re.fullmatch(part, secondary):
        return None
    return {"tag": value, "cluster": cluster, "clusterSuffix": cluster[4:],
            "primaryRegion": primary, "secondaryRegion": secondary}


def env_routes(cfg: Configuration) -> list[dict]:
    routes = []
    for g in cfg.ip_group_sets:
        for part in g.tags.split(";"):
            if parsed := parse_env_tag(part):
                routes.append({**parsed, "ipGroupSetName": g.name, "ipGroupSetIndex": g.index})
    return routes


def set_env_tag(existing: str, new_env: str) -> str:
    parsed = parse_env_tag(new_env)
    if not parsed:
        raise SbcError(f"Invalid env tag '{new_env}'.")
    parts, replaced = [], False
    for part in (existing or "").split(";"):
        if not part:
            continue
        if re.match(r"\s*env=", part, I):
            if not replaced:
                parts.append(parsed["tag"])
                replaced = True
        else:
            parts.append(part)
    if not replaced:
        parts.insert(0, parsed["tag"])
    return ";".join(parts)


def find_rules(cfg: Configuration, prefix: str) -> list[Rule]:
    search = prefix.strip()
    if re.fullmatch(r"\d+", search):
        search = "+" + search
    target = unescape_prefix(escape_prefix(search))
    return [r for r in cfg.rules if unescape_prefix(r.prefix) == target]


def disposition(cfg: Configuration, prefix: str, plan_name: str, project: str, tag: str) -> tuple[str, list[Rule]]:
    found = find_rules(cfg, prefix)
    if not found:
        return "add", []
    exact = [r for r in found if ieq(r.plan_name, plan_name) and r.name == project and r.tag == tag]
    if len(found) == 1 and len(exact) == 1:
        return "alreadySynchronized", found
    return "duplicateDifferentValues", found


def groups_with_env(cfg: Configuration, env: str) -> list[IpGroupSet]:
    want = env.lower()
    return [g for g in cfg.ip_group_sets if want in [p.strip().lower() for p in g.tags.split(";")]]


# --- CLI scripts ----------------------------------------------------------------------------

def _script(lines: list[str]) -> str:
    return "\r\n".join(lines) + "\r\n"


def add_script(plan_index: int, project: str, prefixes: list[str], tag: str) -> str:
    project = project_name(project)
    assert_cli_safe(tag, "Tag")
    lines = ["configure voip", f"sbc dial-plan {plan_index}"]
    for p in prefixes:
        lines += ["dial-plan-rule new", f'name "{project}"', f'prefix "{escape_prefix(p)}"', f'tag "{tag}"', "activate", "exit"]
    return _script(lines + ["activate", "exit", "do write"])


def modify_script(rule: Rule, project: str, tag: str) -> str:
    project = project_name(project)
    assert_cli_safe(tag, "Tag")
    return _script(["configure voip", f"sbc dial-plan {rule.plan_index}", f"dial-plan-rule {rule.index}",
                    f'name "{project}"', f'tag "{tag}"', "activate", "exit", "activate", "exit", "do write"])


def remove_script(rule: Rule) -> str:
    return _script(["configure voip", f"sbc dial-plan {rule.plan_index}", f'no dial-plan-rule "{rule.index}"',
                    "activate", "exit", "do write"])


def restore_script(rule: Rule) -> str:
    return add_script(rule.plan_index, rule.name, [rule.prefix], rule.tag)


# --- DTOs -----------------------------------------------------------------------------------

def rule_dto(r: Rule | None) -> dict | None:
    if r is None:
        return None
    return {"projectName": r.name, "dialPlanName": r.plan_name, "planIndex": r.plan_index, "ruleIndex": r.index,
            "prefix": r.prefix, "displayPrefix": unescape_prefix(r.prefix), "tag": r.tag}


def rule_from_dto(d: dict) -> Rule:
    return Rule(plan_index=int(d.get("planIndex") or 0), plan_name=str(d.get("dialPlanName") or ""),
                index=int(d.get("ruleIndex") or 0), name=str(d.get("projectName") or ""),
                prefix=str(d.get("prefix") or ""), tag=str(d.get("tag") or ""))


# --- REST client ----------------------------------------------------------------------------

@dataclass
class Snapshot:
    status: dict
    configuration: Configuration
    retrieved_at: str


class SbcClient:
    """One authenticated connection to one SBC. The password lives only in the auth header."""

    def __init__(self, device: str, username: str, password: str, use_https: bool = True,
                 validate_certificate: bool = False, timeout: float = 45.0):
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        scheme = "https" if use_https else "http"
        self.device = device
        self._client = httpx.Client(base_url=f"{scheme}://{device.strip().rstrip('/')}", verify=validate_certificate,
                                    timeout=timeout, headers={"Authorization": f"Basic {token}"})

    def close(self) -> None:
        self._client.close()

    @staticmethod
    def _check(resp: httpx.Response, operation: str) -> None:
        if resp.is_success:
            return
        body = resp.text[:2048] if resp.text else ""
        msg = f"AudioCodes API {operation} failed with HTTP {resp.status_code} ({resp.reason_phrase})"
        if body:
            msg += ": " + re.sub(r"[\r\n]+", " ", body)
        raise SbcError(msg)

    def _send(self, method: str, path: str, operation: str, **kw) -> httpx.Response:
        try:
            r = self._client.request(method, path, **kw)
        except httpx.HTTPError as e:
            raise SbcError(f"AudioCodes API {operation} could not reach {self.device}: {type(e).__name__}") from None
        self._check(r, operation)
        return r

    @staticmethod
    def _json(r: httpx.Response, operation: str) -> dict:
        try:
            data = r.json()
        except ValueError:
            raise SbcError(f"AudioCodes API {operation} returned a response that is not JSON.") from None
        if not isinstance(data, dict):
            raise SbcError(f"AudioCodes API {operation} returned unexpected JSON.")
        return data

    def status(self) -> dict:
        return self._json(self._send("GET", "/api/v1/status", "status discovery"), "status discovery")

    def cli_configuration(self) -> str:
        return self._send("GET", "/api/v1/files/cliScript", "CLI configuration download").text

    def run_cli(self, script: str) -> dict:
        if not script:
            raise SbcError("CLI script is empty.")
        if "\x00" in script:
            raise SbcError("CLI script contains a null character.")
        files = {"file": ("cli.txt", script.encode(), "application/octet-stream")}
        op = "incremental CLI upload"
        result = self._json(self._send("PUT", "/api/v1/files/cliScript/incremental", op, files=files), op)
        output = str(result.get("output") or "")
        if re.search(r"(^|\W)(error|invalid command|failed|failure|not found)(\W|$)", output, I | re.M):
            raise SbcError("AudioCodes rejected one or more CLI commands: " + re.sub(r"[\r\n]+", " ", output))
        return result

    def snapshot(self) -> Snapshot:
        status = self.status()
        return Snapshot(status, parse_configuration(self.cli_configuration()), now_iso())
