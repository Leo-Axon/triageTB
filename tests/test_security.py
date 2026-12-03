import json

import pytest

from nomad_portal.audit import Audit
from nomad_portal.config import ConfigError, load_settings
from nomad_portal.redact import mask_numbers, redact_deep, redact_string
from nomad_portal.sessions import SessionStore


def test_redact_removes_secret_keys_and_strings():
    out = redact_deep({"password": "p", "nested": {"api_key": "k", "ok": "fine"}, "h": "Bearer abcdef123456789"})
    assert out["password"] == "***" and out["nested"]["api_key"] == "***" and out["nested"]["ok"] == "fine"
    assert "abcdef123456789" not in out["h"]
    assert "hunter2" not in redact_string("INVITE sip:alice:hunter2@host")
    assert "***jwt***" in redact_string("t=eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0NTY3.SflKxwRJSMeKKF2QT4")


def test_mask_numbers_keeps_last_four():
    assert mask_numbers("to +15555550142 ok") == "to +*******0142 ok"


def test_audit_never_writes_secrets(tmp_path):
    a = Audit(tmp_path / "audit.jsonl")
    a.log("login", connector="homer", password="s3cret", token="eyJabcdefghij.klmnopqrstuv.wxyz0123456789")
    text = (tmp_path / "audit.jsonl").read_text()
    assert "s3cret" not in text and "klmnopqrstuv" not in text
    assert json.loads(text)["event"] == "login"


def test_session_vault_does_not_leak_through_repr():
    store = SessionStore()
    s = store.create()
    store.set_creds(s.id, "homer", {"token": "SUPERSECRETTOKEN"})
    assert "SUPERSECRETTOKEN" not in repr(store.get(s.id))
    assert store.get_creds(s.id, "homer") == {"token": "SUPERSECRETTOKEN"}
    store.clear_creds(s.id, "homer")
    assert store.get_creds(s.id, "homer") is None


def test_unknown_session_is_rejected():
    assert SessionStore().get("nope") is None


def test_live_mode_refuses_to_start_without_approval():
    with pytest.raises(ConfigError):
        load_settings({"NOMAD_MODE": "live", "NOMAD_LLM": "anthropic", "ANTHROPIC_API_KEY": "x"})
    with pytest.raises(ConfigError):  # approval alone is not enough without a real model
        load_settings({"NOMAD_MODE": "live", "NOMAD_LIVE_APPROVED": "yes"})
    assert load_settings({"NOMAD_MODE": "live", "NOMAD_LIVE_APPROVED": "yes", "NOMAD_LLM": "anthropic", "ANTHROPIC_API_KEY": "x"}).live


def test_defaults_are_safe():
    s = load_settings({})
    assert s.mode == "demo" and s.llm == "scripted" and not s.live
