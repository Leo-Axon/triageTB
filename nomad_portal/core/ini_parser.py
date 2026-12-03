"""Deterministic AudioCodes Mediant INI extractor (FORMAT tables + header comments).

Ported from axon-sbc-mcp. Change vs the original: the manipulation-set filter no longer matches the row's
own "Index" column (it could select a row whose Index merely equalled the set id).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

DEFAULT_TABLES = [
    "IPGroup", "ProxySet", "SIPInterface", "IP2IPRouting", "MessageManipulations",
    "SRD", "MediaRealm", "IpProfile", "Classification",
]

_ALIASES = {
    "ipgroup": "IPGroup", "proxyset": "ProxySet", "sipinterface": "SIPInterface",
    "ip2iprouting": "IP2IPRouting", "messagemanipulations": "MessageManipulations",
    "srd": "SRD", "mediarealm": "MediaRealm", "cpmediarealm": "MediaRealm",
    "ipprofile": "IpProfile", "classification": "Classification",
}

Row = dict[str, str]


@dataclass
class Table:
    name: str
    columns: list[str]
    rows: list[Row] = field(default_factory=list)


@dataclass
class IniExtract:
    firmware: str | None = None
    board: str | None = None
    header_comments: dict[str, str] = field(default_factory=dict)
    tables: dict[str, Table] = field(default_factory=dict)


def _split_csv(line: str) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    in_q = False
    i = 0
    while i < len(line):
        c = line[i]
        if in_q:
            if c == '"' and i + 1 < len(line) and line[i + 1] == '"':
                cur.append('"')
                i += 1
            elif c == '"':
                in_q = False
            else:
                cur.append(c)
        elif c == '"':
            in_q = True
        elif c == ",":
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur).strip())
    return out


def _alias(name: str) -> str:
    key = re.sub(r"[^A-Za-z0-9]", "", name).lower()
    return _ALIASES.get(key, re.sub(r"\s+", "", name))


def parse_ini(text: str) -> IniExtract:
    lines = text.splitlines()
    header: dict[str, str] = {}
    for line in lines[:80]:
        m = re.match(r"^;\s*([^:]+):\s*(.+)$", line)
        if m:
            header[m.group(1).strip()] = m.group(2).strip()
    ex = IniExtract(
        firmware=header.get("Software Version") or header.get("Version"),
        board=header.get("Board") or header.get("Board Type"),
        header_comments=header,
    )

    section = ""
    cols: list[str] | None = None
    prefix = ""
    for raw in lines:
        line = re.sub(r";\s*$", "", raw.strip())
        if not line or line.startswith(";"):
            continue
        if re.match(r"^\[\s*\\(.+?)\s*\]$", line):
            section, cols, prefix = "", None, ""
            continue
        sec = re.match(r"^\[\s*(.+?)\s*\]$", line)
        if sec:
            section, cols, prefix = sec.group(1).strip(), None, ""
            continue
        named = re.match(r"^FORMAT\s+(\S+)_Index\s*=\s*(.*)$", line, re.IGNORECASE)
        bare = re.match(r"^FORMAT\s+Index\s*=\s*(.*)$", line, re.IGNORECASE)
        if named or (bare and section):
            prefix = named.group(1) if named else re.sub(r"\s+", "", section)
            cols = ["Index", *_split_csv(named.group(2) if named else bare.group(1))]  # type: ignore[union-attr]
            name = _alias(prefix)
            ex.tables[name] = Table(name=name, columns=cols)
            continue
        if cols and prefix:
            rm = re.match(rf"^{re.escape(prefix)}\s+(\d+)\s*=\s*(.*)$", line, re.IGNORECASE)
            if rm:
                values = [rm.group(1), *_split_csv(rm.group(2))]
                ex.tables[_alias(prefix)].rows.append(
                    {c: (values[i] if i < len(values) else "") for i, c in enumerate(cols)}
                )
    return ex


def _row_name(row: Row) -> str:
    for k, v in row.items():
        if re.search(r"Name$", k, re.IGNORECASE):
            return v or ""
    return ""


def filter_extract(
    full: IniExtract,
    tables: list[str] | None = None,
    ip_group: str | None = None,
    manipulation_set: str | None = None,
) -> IniExtract:
    want = [_alias(t) for t in (tables or DEFAULT_TABLES)]
    out: dict[str, Table] = {}
    for name in want:
        t = full.tables.get(name)
        if not t:
            continue
        rows = t.rows
        if ip_group and name == "IPGroup":
            needle = ip_group.lower()
            rows = [r for r in rows if needle in _row_name(r).lower()]
        if manipulation_set and name == "MessageManipulations":
            rows = [
                r for r in rows
                if any(re.search(r"ManSet|ManipulationSet|SetId", k, re.IGNORECASE) and v == manipulation_set
                       for k, v in r.items())
            ]
        out[name] = Table(name=t.name, columns=t.columns, rows=rows)
    return IniExtract(full.firmware, full.board, full.header_comments, out)


def table_summary(ex: IniExtract) -> dict:
    return {
        "firmware": ex.firmware,
        "board": ex.board,
        "table_counts": {k: len(t.rows) for k, t in ex.tables.items()},
        "ip_group_names": [n for n in (_row_name(r) for r in ex.tables.get("IPGroup", Table("", [])).rows) if n][:40],
    }
