"""CloudWatch Logs Insights over Container Insights groups. Ported from tools/cloudwatch-mcp and tools/cloudwatch/*.ps1.

Auth is the user's own AWS SAML/SSO session (saml2aws). No credentials pass through Nomad: if the session
is missing or expired the tool says so and returns auth_expired with the command the user runs.
Read-only: logs start-query / get-query-results, sts get-caller-identity.
"""
from __future__ import annotations

import asyncio
import json
import re
import shutil
import time
from datetime import datetime
from typing import Any

from .. import inventory
from ..common import case_path, error, result

SYSTEM = "cloudwatch"
SYMPTOMS = ("call-id", "media", "whisper", "lifecycle", "recording")
_SYMPTOM_FILTER = {
    "media": "rtpPacketLoss|packet loss|srtp|MEDIA_END|MEDIA_TIMEOUT|jitter",
    "whisper": "whisper|barge|X-Action|makeWhisper|CallMonitoring|not on a call",
    "lifecycle": "CALL_|JOIN_QUEUE|EXIT_QUEUE|INVITE|BYE |CANCEL|disconnected",
    "recording": "mediaFileUrl|MEDIA_|reporty-media-platform",
}
_EXPIRED = re.compile(r"ExpiredToken|expired|InvalidClientTokenId|security token|Unable to locate credentials|SSO session", re.I)


class AwsAuthExpired(Exception):
    pass


def classify_pod(s: str) -> str:
    s = (s or "").lower()
    for needle, name in (("voipmonitor", "voipmonitor-sensor"), ("rtpengine", "rtpengine"), ("rtp-engine", "rtpengine"),
                         ("kame", "Kamailio"), ("kamailio", "Kamailio"), ("fscc", "FreeSWITCH"), ("fsconf", "FreeSWITCH"),
                         ("freeswitch", "FreeSWITCH"), ("fs-cc", "FreeSWITCH"), ("freepbx", "FreePBX"), ("pbx", "FreePBX"),
                         ("records", "records-service"), ("ccs-api", "ccs-api"), ("ccsapi", "ccs-api")):
        if needle in s:
            return name
    return "other"


def _escape_re(raw: str) -> str:
    return re.sub(r"[.*+?^${}()|\[\]\\/]", lambda m: "\\" + m.group(0), raw)


def build_query(symptom: str, identifiers: list[str], limit: int) -> str:
    ids = [i.strip() for i in identifiers if i.strip()]
    if not ids:
        raise ValueError("need at least one identifier (Call-ID / GUID / reportID)")
    alt = "|".join(_escape_re(i) for i in ids)
    like = lambda p: f"(@message like /{p}/ or log like /{p}/)"  # noqa: E731
    q = f"fields @timestamp, kubernetes.pod_name, kubernetes.container_name, log\n| filter {like(alt)}"
    if symptom in _SYMPTOM_FILTER:
        q += f"\n| filter {like(_SYMPTOM_FILTER[symptom])}"
    return q + f"\n| sort @timestamp asc\n| limit {max(1, min(int(limit), 10000))}"


async def _aws(args: list[str], profile: str, region: str) -> Any:
    exe = shutil.which("aws")
    if not exe:
        raise RuntimeError("AWS CLI not found on PATH")
    proc = await asyncio.create_subprocess_exec(exe, *args, "--profile", profile, "--region", region, "--output", "json",
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await asyncio.wait_for(proc.communicate(), timeout=120)
    if proc.returncode != 0:
        msg = (err or out).decode("utf-8", "replace")
        if _EXPIRED.search(msg):
            raise AwsAuthExpired(profile)
        raise RuntimeError(f"aws {' '.join(args[:2])} failed: {msg[:300]}")
    return json.loads(out or b"null")


def _epoch(iso: str) -> int:
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp())


def _login_hint(profile: str) -> list[str]:
    return [f"The AWS session for profile '{profile}' is missing or expired.",
            f"Ask the user to run in a terminal: saml2aws login -a {profile}  (then retry).",
            "Do not conclude 'no logs' from this."]


async def lookup(cluster: str, identifiers: list[str], start_utc: str, end_utc: str, symptom: str = "call-id",
                 log_group_kind: str = "application", limit: int = 500, case_key: str | None = None) -> dict[str, Any]:
    host = inventory.get(SYSTEM, cluster)
    if symptom not in SYMPTOMS:
        return error(f"symptom must be one of {SYMPTOMS}")
    if log_group_kind not in ("application", "dataplane"):
        return error("log_group_kind must be application or dataplane")
    profile, region = host.env, host.region   # env holds the AWS profile for cloudwatch rows
    group = f"/aws/containerinsights/{host.fqdn}/{log_group_kind}"
    try:
        sql = build_query(symptom, identifiers, limit)
        start, end = _epoch(start_utc), _epoch(end_utc)
    except ValueError as ex:
        return error(str(ex))
    window = {"cluster": host.id, "log_group": group, "start_utc": start_utc, "end_utc": end_utc}
    try:
        qid = (await _aws(["logs", "start-query", "--log-group-name", group, "--start-time", str(start),
                           "--end-time", str(end), "--query-string", sql], profile, region))["queryId"]
        deadline = time.time() + 180
        while True:
            got = await _aws(["logs", "get-query-results", "--query-id", qid], profile, region)
            if got.get("status") in ("Complete", "Failed", "Cancelled", "Timeout") or time.time() > deadline:
                break
            await asyncio.sleep(2)
    except AwsAuthExpired:
        return result("auth_expired", f"AWS session expired for {profile}.", notes=_login_hint(profile), window=window)
    if got.get("status") != "Complete":
        return error(f"Insights query ended with status {got.get('status')}.", window=window)
    rows = [{f["field"]: f["value"] for f in r} for r in got.get("results", [])]
    matched = (got.get("statistics") or {}).get("recordsMatched", len(rows))
    events = []
    media_urls: list[str] = []
    for r in rows:
        log = r.get("log") or r.get("@message") or ""
        for u in re.findall(r"https?://[^\s\"']*MEDIA_[^\s\"']+|s3://[^\s\"']+", log):
            if u not in media_urls:
                media_urls.append(u)
        pod = r.get("kubernetes.pod_name", "")
        events.append({"ts": r.get("@timestamp"), "component": classify_pod(f"{pod} {r.get('kubernetes.container_name', '')}"),
                       "pod": pod, "excerpt": log[:400]})
    saved = None
    if case_key:
        p = case_path(case_key, "cloudwatch", f"{host.id}-{symptom}-{start}.json")
        p.write_text(json.dumps({"window": window, "query": sql, "rows": rows}, indent=2), "utf-8")
        saved = str(p)
    if not rows:
        return result("empty", "No matching log events in this group/window.", window=window, saved_path=saved,
                      notes=["Absence in this log group/window only. Try the other region or log_group_kind, or widen the window."])
    truncated = matched > len(rows)
    comps = sorted({e["component"] for e in events})
    return result("truncated" if truncated else "ok", f"{len(rows)} events ({', '.join(comps)})", window=window,
                  data={"events": events[:150], "media_urls": media_urls, "records_matched": matched},
                  saved_path=saved, tags=["logs"] + (["media"] if symptom == "media" else []))


async def whoami(cluster: str) -> dict[str, Any]:
    host = inventory.get(SYSTEM, cluster)
    try:
        j = await _aws(["sts", "get-caller-identity"], host.env, host.region)
    except AwsAuthExpired:
        return result("auth_expired", f"AWS session expired for {host.env}.", notes=_login_hint(host.env))
    return result("ok", f"AWS session active for profile {host.env}", data={"account": j.get("Account"), "arn": j.get("Arn")})
