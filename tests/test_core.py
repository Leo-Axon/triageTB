import pytest

from nomad_portal.core.dialplan import compare_routing_to_dialplan, extract_dialplan_xml
from nomad_portal.core.did_normalize import classify_did_match, did_variants
from nomad_portal.core.ini_parser import filter_extract, parse_ini
from nomad_portal.core.sql_guard import assert_read_only_sql, show_columns_sql

# ---- sql guard -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1",
        "select * from t where a = ?",
        "SELECT a FROM t;",
        "SHOW TABLES FROM `x`",
        "SHOW COLUMNS FROM `t` FROM `d`",
    ],
)
def test_sql_guard_allows_read_only(sql):
    assert assert_read_only_sql(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "",
        "DELETE FROM t",
        "SELECT 1; DROP TABLE t",
        "SELECT * FROM t FOR UPDATE",
        "SELECT * INTO OUTFILE '/tmp/x' FROM t",
        "UPDATE t SET a=1",
        "WITH x AS (SELECT 1) SELECT * FROM x",  # CTE not on the allow-list
        "CALL proc()",
    ],
)
def test_sql_guard_refuses_everything_else(sql):
    with pytest.raises(ValueError):
        assert_read_only_sql(sql)


def test_show_columns_only_for_known_databases():
    assert "freeswitch-cc" in show_columns_sql("freeswitch-cc", "dialplan")
    with pytest.raises(ValueError):
        show_columns_sql("mysql", "user")
    with pytest.raises(ValueError):
        show_columns_sql("freeswitch-cc", "t; DROP TABLE x")


# ---- DID normalization -------------------------------------------------------------------------


def test_did_variants_cover_plus_and_nanp():
    v = set(did_variants("5555550142"))
    assert {"5555550142", "15555550142", "+15555550142"} <= v
    v = set(did_variants("+15555550142"))
    assert {"5555550142", "15555550142", "+15555550142"} <= v


def test_did_match_kinds():
    assert classify_did_match("+15555550142", ["+15555550142"]) == {"match": "exact", "stored_did": "+15555550142"}
    assert classify_did_match("5555550142", ["+15555550142"]) == {"match": "normalized", "stored_did": "+15555550142"}
    assert classify_did_match("5555550199", ["+15555550142"]) == {"match": "none"}


# ---- INI parser --------------------------------------------------------------------------------

INI = """\
; Board: Mediant VE
; Software Version: 7.40A.500.123
[ IPGroup ]
FORMAT IPGroup_Index = IPGroup_Name, IPGroup_Type;
IPGroup 0 = "Carrier-A", 1;
IPGroup 1 = "CCS-Kamailio", 0;
[ \\IPGroup ]
[ MessageManipulations ]
FORMAT MessageManipulations_Index = MessageManipulations_ManSetID, MessageManipulations_Name;
MessageManipulations 0 = 1, "strip-plus";
MessageManipulations 1 = 0, "add-tenant";
MessageManipulations 2 = 1, "other";
[ \\MessageManipulations ]
"""


def test_ini_parses_header_and_tables():
    ex = parse_ini(INI)
    assert ex.firmware == "7.40A.500.123" and ex.board == "Mediant VE"
    assert [r["IPGroup_Name"] for r in ex.tables["IPGroup"].rows] == ["Carrier-A", "CCS-Kamailio"]


def test_manipulation_set_filter_ignores_row_index():
    """Regression: the original matched the row's own Index column, so set '1' also selected Index=1."""
    ex = filter_extract(parse_ini(INI), tables=["MessageManipulations"], manipulation_set="1")
    names = [r["MessageManipulations_Name"] for r in ex.tables["MessageManipulations"].rows]
    assert names == ["strip-plus", "other"]  # not "add-tenant" (whose Index happens to be 1)


# ---- dialplan comparison -----------------------------------------------------------------------

XML_PATTERN_AND_NUMBER = """
<condition field="destination_number" expression="^(\\+?1?555555\\d{4})$">
<action application="bridge" data="sip:***@198.51.100.7"/>
<condition field="destination_number" expression="^5555550142$">
"""


def test_dialplan_pattern_is_not_ignored_when_enumerated_numbers_exist():
    """Regression: any 10-15 digit number in the XML used to disable pattern matching entirely."""
    facts = extract_dialplan_xml(XML_PATTERN_AND_NUMBER, "t")
    assert facts.dest_expressions and facts.numbers
    cmp = compare_routing_to_dialplan(["+15555559999"], facts, did_variants)
    assert cmp.match_mode == "both"
    assert cmp.routing_not_covered == []  # covered by the regex even though 5555559999 is not enumerated


def test_dialplan_flags_uncovered_destination():
    facts = extract_dialplan_xml('<c field="destination_number" expression="^5555550142$"/>', "t")
    cmp = compare_routing_to_dialplan(["5555550142", "5555550777"], facts, did_variants)
    assert cmp.vs_routing == "mismatch" and cmp.routing_not_covered == ["5555550777"]


def test_dialplan_never_returns_sip_passwords():
    facts = extract_dialplan_xml('<a data="sip:user:hunter2@198.51.100.7"/>', "t")
    assert all("hunter2" not in u for u in facts.sip_uris)


def test_dialplan_empty_and_oversized_are_skipped_not_empty_results():
    assert extract_dialplan_xml(None, "t").skipped == "empty"
    assert "not parsed" in (extract_dialplan_xml("x" * 1_600_000, "t").skipped or "")
