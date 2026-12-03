"""Runtime configuration. Safe by default: demo mode, no model, no real connectors.

NOMAD_MODE=demo|live        demo = synthetic data + demo connectors only (default)
NOMAD_LIVE_APPROVED=yes     REQUIRED to start in live mode; set only after InfoSec / IT approval
NOMAD_LLM=scripted|anthropic  scripted = deterministic offline demo agent (default); anthropic = real model
ANTHROPIC_API_KEY / NOMAD_MODEL   model access for NOMAD_LLM=anthropic
NOMAD_MASK_NUMBERS=1        mask phone numbers (keep last 4) before tool output reaches the model
NOMAD_DATA_DIR              where cases and the audit log are kept (default ./data)
NOMAD_HOSTS_FILE            host inventory for live connectors (default ./config/hosts.json, git-ignored)
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Settings:
    mode: str
    llm: str
    model: str
    mask_numbers: bool
    data_dir: Path
    hosts_file: Path
    max_tool_chars: int = 24_000

    @property
    def live(self) -> bool:
        return self.mode == "live"


def load_settings(env: dict[str, str] | None = None) -> Settings:
    e = dict(os.environ if env is None else env)
    mode = e.get("NOMAD_MODE", "demo").strip().lower()
    if mode not in ("demo", "live"):
        raise ConfigError(f"NOMAD_MODE must be demo or live (got {mode!r})")
    if mode == "live" and e.get("NOMAD_LIVE_APPROVED", "").strip().lower() != "yes":
        raise ConfigError(
            "Refusing to start in live mode: real connectors move customer data and need InfoSec/IT approval. "
            "Set NOMAD_LIVE_APPROVED=yes only after that approval exists."
        )
    llm = e.get("NOMAD_LLM", "scripted").strip().lower()
    if llm not in ("scripted", "anthropic"):
        raise ConfigError(f"NOMAD_LLM must be scripted or anthropic (got {llm!r})")
    if mode == "live" and llm == "scripted":
        raise ConfigError("Live mode needs a real model (NOMAD_LLM=anthropic); the scripted agent only knows the demo case")
    if llm == "anthropic" and not e.get("ANTHROPIC_API_KEY"):
        raise ConfigError("NOMAD_LLM=anthropic requires ANTHROPIC_API_KEY")
    root = Path(e.get("NOMAD_DATA_DIR", "data"))
    return Settings(
        mode=mode,
        llm=llm,
        model=e.get("NOMAD_MODEL", "claude-sonnet-5-5"),
        mask_numbers=e.get("NOMAD_MASK_NUMBERS", "") == "1",
        data_dir=root,
        hosts_file=Path(e.get("NOMAD_HOSTS_FILE", "config/hosts.json")),
    )
