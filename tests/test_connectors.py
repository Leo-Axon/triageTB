import httpx
import pytest

from nomad_portal.agent.anthropic_llm import to_anthropic_messages
from nomad_portal.agent.llm import Call
from nomad_portal.agent.orchestrator import check_args
from nomad_portal.connectors.base import LoginError
from nomad_portal.connectors.homer import LIMIT, HomerConnector


def transport(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_homer_login_keeps_token_not_password():
    def handler(req):
        assert req.url.path == "/api/v3/auth"
        return httpx.Response(200, json={"token": "tok-abc"})

    conn = HomerConnector({"h1": "homer.example.invalid"}, client=transport(handler))
    material = await conn.login({"username": "u", "password": "super-secret-pw"})
    assert material == {"token:h1": "tok-abc"} and "super-secret-pw" not in str(material)


async def test_homer_login_failure_never_echoes_the_password():
    conn = HomerConnector({"h1": "homer.example.invalid"}, client=transport(lambda r: httpx.Response(401, json={})))
    with pytest.raises(LoginError) as e:
        await conn.login({"username": "u", "password": "super-secret-pw"})
    assert "super-secret-pw" not in str(e.value)


async def test_homer_search_flags_truncation_and_uses_inventory_hosts_only():
    seen = {}

    def handler(req):
        seen["host"], seen["auth"] = req.url.host, req.headers["authorization"]
        return httpx.Response(200, json={"data": [{"i": i} for i in range(LIMIT)]})

    conn = HomerConnector({"h1": "homer.example.invalid"}, client=transport(handler))
    tool = conn.tools[0]
    res = await tool.fn({"homer_host_id": "h1", "call_id": "abc"}, {"token:h1": "tok"})
    assert res.status == "truncated" and res.data["truncated"] is True
    assert seen == {"host": "homer.example.invalid", "auth": "Bearer tok"}
    bad = await tool.fn({"homer_host_id": "https://evil.example", "call_id": "abc"}, {"token:h1": "tok"})
    assert bad.status == "error"  # the model cannot point the connector at an arbitrary URL


async def test_homer_401_becomes_auth_expired_not_empty():
    conn = HomerConnector({"h1": "homer.example.invalid"}, client=transport(lambda r: httpx.Response(401)))
    res = await conn.tools[0].fn({"homer_host_id": "h1", "call_id": "abc"}, {"token:h1": "tok"})
    assert res.status == "auth_expired"


async def test_homer_empty_is_absence_with_a_caveat():
    conn = HomerConnector({"h1": "homer.example.invalid"}, client=transport(lambda r: httpx.Response(200, json={"data": []})))
    res = await conn.tools[0].fn({"homer_host_id": "h1", "call_id": "abc"}, {"token:h1": "tok"})
    assert res.status == "empty" and any("Absence" in n for n in res.notes)


def test_check_args():
    schema = {"required": ["a"], "properties": {"a": {"type": "string"}, "b": {"type": "string", "enum": ["x"]}}}
    assert check_args(schema, {}) and check_args(schema, {"a": 1}) and check_args(schema, {"a": "s", "b": "y"})
    assert check_args(schema, {"a": "s", "b": "x"}) is None


def test_anthropic_message_conversion_merges_tool_results():
    hist = [
        {"role": "user", "text": "ticket"},
        {"role": "assistant", "text": "checking", "calls": [Call("1", "a", {}), Call("2", "b", {})]},
        {"role": "tool", "call_id": "1", "name": "a", "content": "{}"},
        {"role": "tool", "call_id": "2", "name": "b", "content": "{}"},
    ]
    out = to_anthropic_messages(hist)
    assert [m["role"] for m in out] == ["user", "assistant", "user"]
    assert [b["type"] for b in out[1]["content"]] == ["text", "tool_use", "tool_use"]
    assert [b["tool_use_id"] for b in out[2]["content"]] == ["1", "2"]
