"""Shared helpers: settings, result envelope, redaction, case artifact paths."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from nomad_portal.redact import redact_deep

ROOT = Path(__file__).resolve().parent.parent
MAX_RESULT_CHARS = 60_000

STATUSES = ("ok", "empty", "truncated", "auth_expired", "not_checked", "error")


def inventory_dir() -> Path:
    return Path(os.environ.get("NOMAD_INVENTORY_DIR") or ROOT / "config" / "inventory")


def cases_root() -> Path:
    return Path(os.environ.get("NOMAD_CASES_DIR") or ROOT / "cases")


def ca_bundle() -> str | bool:
    """TLS verification is always on. A private CA (e.g. SBC management) is supported via NOMAD_CA_BUNDLE."""
    path = os.environ.get("NOMAD_CA_BUNDLE")
    return path if path else True


def result(status: str, summary: str, data: Any = None, notes: list[str] | None = None, **extra: Any) -> dict:
    """Uniform tool result. Absence is not evidence: callers must use not_checked/auth_expired/error honestly."""
    assert status in STATUSES, status
    out: dict[str, Any] = {"status": status, "summary": summary}
    if notes:
        out["notes"] = notes
    if data is not None:
        out["data"] = data
    out.update(extra)
    out = redact_deep(out)
    text = json.dumps(out, default=str)
    if len(text) > MAX_RESULT_CHARS:
        out["data"] = {"omitted": f"result too large ({len(text)} chars); narrow the query or use the saved file"}
        out.setdefault("notes", []).append("Payload truncated for the model; full data is in saved_path if present.")
        if out["status"] == "ok":
            out["status"] = "truncated"
    return out


def error(summary: str, **extra: Any) -> dict:
    return result("error", summary, **extra)


# ---- case artifacts: cases/REP-<id>/<Platform>/<file> ----

PLATFORM_FOLDERS = {
    "homer": "Homer", "voipmonitor": "VoIPMonitor", "cloudwatch": "CloudWatch", "sbc": "SBC",
    "ccs_db": "CCS-DB", "recording": "Recording", "audio": "ffmpeg", "reports": "Reports", "agent": "Agent",
}


def normalize_case_key(raw: str) -> str:
    k = raw.strip().upper()
    m = re.fullmatch(r"REP-(\d+)", k) or re.fullmatch(r"(\d+)", k)
    if m:
        return f"REP-{m.group(1)}"
    m = re.fullmatch(r"P1-([A-Z0-9][A-Z0-9-]{0,60})", k)
    if m:
        return f"P1-{m.group(1)}"
    raise ValueError(f"case key must look like REP-95525 or P1-<slug> (got {raw!r})")


def safe_name(raw: str) -> str:
    base = re.sub(r"^.*[\\/]", "", raw)
    s = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("_.")
    return s[:150] or "artifact"


def case_path(case_key: str, platform: str, file_name: str) -> Path:
    folder = PLATFORM_FOLDERS[platform]
    d = cases_root() / normalize_case_key(case_key) / folder
    d.mkdir(parents=True, exist_ok=True)
    p = (d / safe_name(file_name)).resolve()
    if cases_root().resolve() not in p.parents:
        raise ValueError("path escapes the cases folder")
    return p


def resolve_case_file(path: str) -> Path:
    """Only files under the cases folder may be read by tools (no arbitrary file reads)."""
    p = Path(path)
    if not p.is_absolute():
        p = cases_root() / p
    p = p.resolve()
    if cases_root().resolve() not in p.parents:
        raise ValueError(f"file must be under the cases folder ({cases_root()})")
    if not p.is_file():
        raise FileNotFoundError(f"not found: {p}")
    return p


def content_disposition_name(header: str | None) -> str | None:
    if not header:
        return None
    m = re.search(r"filename\*\s*=\s*[^']*''([^;]+)", header, re.I)
    if m:
        from urllib.parse import unquote
        return safe_name(unquote(m.group(1).strip()))
    m = re.search(r'filename\s*=\s*"?([^";]+)"?', header, re.I)
    return safe_name(m.group(1).strip()) if m else None


PCAP_MAGICS = {"D4C3B2A1", "A1B2C3D4", "0A0D0D0A"}
