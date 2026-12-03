"""Dialplan XML facts + routing comparison (ported from ccs-db-mcp).

Never returns the XML body or secrets. Change vs the original: dest-expression regexes are ALWAYS evaluated
when present. The original switched to "enumerated" mode whenever any 10-15 digit number appeared in the XML
and then ignored the expressions, which could report a false mismatch for routes covered by a pattern.
Expressions are matched unanchored (search semantics), as FreeSWITCH/PCRE does.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Literal

MAX_XML_CHARS = 1_500_000

_DEST_EXPR_RE = re.compile(
    r"""field\s*=\s*["']destination_number["'][^>]*expression\s*=\s*["']([^"']+)["']"""
    r"""|expression\s*=\s*["']([^"']+)["'][^>]*field\s*=\s*["']destination_number["']""",
    re.IGNORECASE,
)
_SIP_RE = re.compile(r"""sip:[^\s"'<>]+""", re.IGNORECASE)
_DIGIT_RE = re.compile(r"\+?\d{8,15}")


@dataclass
class DialplanFacts:
    source: str
    char_length: int
    skipped: str | None = None
    dest_expressions: list[str] = field(default_factory=list)
    numbers: list[str] = field(default_factory=list)
    sip_uris: list[str] = field(default_factory=list)


def _redact_sip(uri: str) -> str:
    m = re.match(r"^sip:([^@]+)@(.+)$", uri, re.IGNORECASE)
    return f"sip:***@{m.group(2)}" if m and ":" in m.group(1) else uri


def _add(into: list[str], value: str) -> None:
    t = value.strip()
    if t and t not in into:
        into.append(t)


def extract_dialplan_xml(xml: str | None, source: str) -> DialplanFacts:
    facts = DialplanFacts(source=source, char_length=len(xml) if isinstance(xml, str) else 0)
    if not xml:
        facts.skipped = "empty"
        return facts
    if len(xml) > MAX_XML_CHARS:
        facts.skipped = f"xml longer than {MAX_XML_CHARS} chars; not parsed"
        return facts
    for m in _DEST_EXPR_RE.finditer(xml):
        expr = (m.group(1) or m.group(2) or "").strip()
        if not expr:
            continue
        _add(facts.dest_expressions, expr)
        for d in _DIGIT_RE.findall(expr):
            _add(facts.numbers, d)
    for m in _SIP_RE.finditer(xml):
        _add(facts.sip_uris, _redact_sip(m.group(0)))
    return facts


def _expr_matches(dest: str, expr: str) -> bool:
    try:
        rx = re.compile(expr)
    except re.error:
        return False
    digits = re.sub(r"\D", "", dest)
    return any(rx.search(c) for c in (dest, digits) if c)


def dest_covered(dest: str, facts: DialplanFacts) -> bool:
    """True if the destination is matched by any dest-expression or equals an enumerated number (digit-normalized)."""
    digits = re.sub(r"\D", "", dest)
    if any(_expr_matches(dest, e) for e in facts.dest_expressions):
        return True
    return bool(digits) and any(re.sub(r"\D", "", n) == digits for n in facts.numbers)


@dataclass
class RoutingComparison:
    vs_routing: Literal["aligned", "mismatch", "routing-only", "xml-only", "both-empty"]
    match_mode: Literal["pattern", "enumerated", "both", "none"]
    routing_not_covered: list[str]
    xml_numbers_not_in_routing: list[str]


def compare_routing_to_dialplan(
    routing_dests: list[str],
    facts: DialplanFacts,
    variants: Callable[[str], list[str]],
) -> RoutingComparison:
    xml_did_like = [d for d in facts.numbers if 10 <= len(re.sub(r"\D", "", d)) <= 15]
    has_enum = bool(xml_did_like)
    has_pat = bool(facts.dest_expressions)
    mode = "both" if has_enum and has_pat else "pattern" if has_pat else "enumerated" if has_enum else "none"

    xml_vars = {v for d in xml_did_like for v in variants(d)}
    routing_vars = {v for d in routing_dests for v in variants(d)}

    def covered(d: str) -> bool:
        return any(v in xml_vars for v in variants(d)) or any(_expr_matches(d, e) for e in facts.dest_expressions)

    not_covered = [d for d in routing_dests if not covered(d)]
    # Digits pulled out of regexes are fragments, so only enumerated numbers are reported as unmatched.
    xml_not_in_routing = (
        [d for d in xml_did_like if not any(v in routing_vars for v in variants(d))] if has_enum else []
    )

    if mode == "none":
        return RoutingComparison("routing-only" if routing_dests else "both-empty", mode, list(routing_dests), [])
    if not routing_dests:
        return RoutingComparison("xml-only", mode, not_covered, xml_not_in_routing)
    aligned = not not_covered and not xml_not_in_routing
    return RoutingComparison("aligned" if aligned else "mismatch", mode, not_covered, xml_not_in_routing)
