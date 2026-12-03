"""Anthropic adapter. Only used when NOMAD_LLM=anthropic. Customer data may reach the model on this path, so it is
gated behind explicit configuration (and, for live connectors, NOMAD_LIVE_APPROVED=yes)."""
from __future__ import annotations

from typing import Any

from .llm import Call, Msg, Turn


def to_anthropic_messages(history: list[Msg]) -> list[dict[str, Any]]:
    """Neutral transcript -> Messages API shape. Consecutive tool results merge into one user turn."""
    out: list[dict[str, Any]] = []
    for m in history:
        role = m["role"]
        if role == "user":
            out.append({"role": "user", "content": [{"type": "text", "text": m["text"]}]})
        elif role == "assistant":
            blocks: list[dict[str, Any]] = []
            if m.get("text"):
                blocks.append({"type": "text", "text": m["text"]})
            for c in m.get("calls", []):
                blocks.append({"type": "tool_use", "id": c.id, "name": c.name, "input": c.args})
            out.append({"role": "assistant", "content": blocks})
        elif role == "tool":
            block = {"type": "tool_result", "tool_use_id": m["call_id"], "content": m["content"]}
            if out and out[-1]["role"] == "user" and out[-1]["content"] and out[-1]["content"][0].get("type") == "tool_result":
                out[-1]["content"].append(block)
            else:
                out.append({"role": "user", "content": [block]})
    return out


class AnthropicLlm:
    def __init__(self, model: str, client: Any | None = None) -> None:
        self.model = model
        self.name = f"anthropic:{model}"
        if client is None:
            import anthropic

            client = anthropic.AsyncAnthropic()  # reads ANTHROPIC_API_KEY from the environment
        self._client = client

    async def step(self, system: str, history: list[Msg], tools: list[dict[str, Any]]) -> Turn:
        resp = await self._client.messages.create(
            model=self.model, max_tokens=4096, system=system,
            messages=to_anthropic_messages(history),
            tools=[{"name": t["name"], "description": t["description"], "input_schema": t["input_schema"]} for t in tools],
        )
        text_parts: list[str] = []
        calls: list[Call] = []
        for b in resp.content:
            if b.type == "text":
                text_parts.append(b.text)
            elif b.type == "tool_use":
                calls.append(Call(id=b.id, name=b.name, args=dict(b.input)))
        return Turn(text="\n".join(text_parts) or None, calls=calls)
