"""Read-only SQL guard (ported from the original ccs-db-mcp). Pure functions: no network, no credentials."""
from __future__ import annotations

import re

V1_DATABASES = ("ccs_api_service_db", "freeswitch-cc", "freeswitch-conf")

_WRITE_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|REPLACE|GRANT|REVOKE|LOAD\s+DATA|"
    r"INTO\s+OUTFILE|INTO\s+DUMPFILE|FOR\s+UPDATE|LOCK\s+TABLES|UNLOCK\s+TABLES|LOCK\s+IN\s+SHARE)\b",
    re.IGNORECASE,
)
_IDENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ALLOWED_PREFIXES = ("SELECT ", "SHOW DATABASES", "SHOW TABLES", "SHOW COLUMNS")


def is_v1_database(name: str) -> bool:
    return name in V1_DATABASES


def assert_safe_ident(name: str, label: str) -> str:
    s = name.strip()
    if not _IDENT_RE.match(s):
        raise ValueError(f"{label} must be a simple identifier (got {name!r})")
    return s


def quote_ident(name: str) -> str:
    return "`" + name.replace("`", "") + "`"


def assert_read_only_sql(sql: str) -> str:
    """Normalize and refuse anything that is not a single read-only statement."""
    trimmed = re.sub(r";+\s*$", "", sql.strip())
    if not trimmed:
        raise ValueError("empty SQL refused")
    if ";" in trimmed:
        raise ValueError("stacked queries refused")
    if _WRITE_RE.search(trimmed):
        raise ValueError("write or lock SQL refused")
    upper = re.sub(r"\s+", " ", trimmed).strip().upper()
    if not upper.startswith(_ALLOWED_PREFIXES):
        raise ValueError("only SELECT / SHOW DATABASES / SHOW TABLES / SHOW COLUMNS allowed")
    return trimmed


def show_columns_sql(database: str, table: str) -> str:
    db = assert_safe_ident(database, "database")
    tbl = assert_safe_ident(table, "table")
    if not is_v1_database(db):
        raise ValueError(f"columns only for v1 databases; not {db}")
    return f"SHOW COLUMNS FROM {quote_ident(tbl)} FROM {quote_ident(db)}"
