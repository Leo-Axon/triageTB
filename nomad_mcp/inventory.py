"""Host inventory (allowlist). The model passes a host id or FQDN; only inventoried hosts are ever contacted.

Files live in config/inventory/ (git-ignored), copied from the original project's tools/*/hosts.json.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache

from .common import inventory_dir

REGION_ALIASES = {
    "us-gove": "us-gov-east-1", "us-gov-east": "us-gov-east-1", "gov-east": "us-gov-east-1", "gov east": "us-gov-east-1",
    "us-govw": "us-gov-west-1", "us-gov-west": "us-gov-west-1", "gov-west": "us-gov-west-1", "gov west": "us-gov-west-1",
    "us-east": "us-east-2", "eu-west": "eu-west-1", "eu-central": "eu-central-1",
}

SYSTEMS = ("homer", "voipmonitor", "ccs_db", "sbc", "cloudwatch")


@dataclass
class Host:
    system: str
    id: str
    fqdn: str
    region: str = ""
    env: str = ""
    aliases: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)

    def public(self) -> dict:
        return {"id": self.id, "fqdn": self.fqdn, "region": self.region, "env": self.env, "aliases": self.aliases}


def normalize_region(raw: str) -> str:
    k = raw.strip().lower().replace("_", "-")
    return REGION_ALIASES.get(k, k)


def _load(name: str) -> dict:
    p = inventory_dir() / f"{name}.json"
    if not p.exists():
        return {}
    return json.loads(p.read_text("utf-8-sig"))


@lru_cache(maxsize=None)
def hosts(system: str) -> tuple[Host, ...]:
    raw = _load(system)
    out: list[Host] = []
    for h in raw.get("hosts", []):
        if system in ("homer", "voipmonitor"):
            fq = h["fqdn"]
            out.append(Host(system, h.get("label") and f"{h['region']}-{h['label']}" or fq, fq, h.get("region", ""),
                            h.get("env", ""), [x for x in [h.get("label"), h.get("ccsClusterHint")] if x], h))
        elif system == "ccs_db":
            out.append(Host(system, h["id"], h["host"], h.get("region", ""), h.get("env", ""),
                            list(h.get("aliases", [])) + [h.get("cluster", "")], {**h, "port": h.get("port", raw.get("port", 3306))}))
        elif system == "sbc":
            out.append(Host(system, h["id"], h["mgmtFqdn"], h.get("region", ""), h.get("env", ""),
                            [x for x in [h.get("sipFqdn"), h.get("pubFqdn")] if x], h))
        elif system == "cloudwatch":
            out.append(Host(system, h["id"], h["eksCluster"], h.get("region", ""), h.get("profile", ""),
                            list(h.get("aliases", [])), h))
    return tuple(out)


def get(system: str, key: str) -> Host:
    """Exact lookup by id, FQDN or alias. Raises if not inventoried (never invents hostnames)."""
    k = key.strip().lower()
    exact = [h for h in hosts(system) if k in (h.id.lower(), h.fqdn.lower())]
    if exact:
        return exact[0]
    by_alias = [h for h in hosts(system) if k in (a.lower() for a in h.aliases if a)]
    if len(by_alias) == 1:
        return by_alias[0]
    if len(by_alias) > 1:
        raise LookupError(f"{key!r} is ambiguous in the {system} inventory: {[h.id for h in by_alias]}. Pass the id.")
    raise LookupError(f"{key!r} is not in the {system} inventory. Use resolve_host to list valid hosts.")


def search(system: str, query: str = "") -> list[Host]:
    """Loose search for resolve_host: region (with aliases), cluster token, label or FQDN fragment."""
    if system not in SYSTEMS:
        raise ValueError(f"system must be one of {SYSTEMS}")
    q = query.strip().lower()
    if not q:
        return list(hosts(system))
    region = normalize_region(q)
    out = []
    for h in hosts(system):
        hay = " ".join([h.id, h.fqdn, h.region, h.env, *h.aliases]).lower()
        if q in hay or region == h.region.lower() or (region in q and h.region and h.region.lower() in q):
            out.append(h)
    return out
