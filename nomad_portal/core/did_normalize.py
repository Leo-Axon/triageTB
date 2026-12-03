"""DID forms to compare against stored routing values (exact vs '+' / NANP '1'). Ported from ccs-db-mcp."""
from __future__ import annotations

import re
from typing import Literal, TypedDict

DidMatchKind = Literal["exact", "normalized", "none"]


class DidMatch(TypedDict, total=False):
    match: DidMatchKind
    stored_did: str


def did_variants(raw: str) -> list[str]:
    text = raw.strip()
    seen: dict[str, None] = {}

    def add(s: str) -> None:
        t = s.strip()
        if t:
            seen[t] = None

    add(text)
    digits = re.sub(r"\D", "", text)
    if digits:
        add(digits)
        add("+" + digits)
        if len(digits) == 11 and digits.startswith("1"):
            ten = digits[1:]
            add(ten)
            add("+1" + ten)
            add("1" + ten)
        elif len(digits) == 10:
            add("1" + digits)
            add("+1" + digits)
    return list(seen)


def classify_did_match(queried: str, stored_values: list[str]) -> DidMatch:
    q = queried.strip()
    variants = set(did_variants(q))
    for stored in stored_values:
        if stored == q:
            return {"match": "exact", "stored_did": stored}
    for stored in stored_values:
        if stored in variants or any(v == q or v in variants for v in did_variants(stored)):
            return {"match": "normalized", "stored_did": stored}
    return {"match": "none"}
