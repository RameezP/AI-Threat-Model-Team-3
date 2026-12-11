"""
SHIM — stands in for Team 1's `app/agents/base_agent.py`.

Same class name, same attributes, same method signatures: subclass it exactly
as you will subclass the real one. At integration this file is deleted, and the
real `BaseAgent` adds what this one leaves out:

  * **redaction** of credentials and personal data before any text leaves the
    process (SRS §3.4). This shim sends your prompt as-is — so never put real
    secrets or customer data into a prompt while developing.
  * JSON recovery (balanced-block extraction, comma repair, one repair
    round-trip). This shim only strips code fences.
  * retries, timeouts per provider, and the Azure OpenAI option.

Do not add behaviour here. Anything your agent needs belongs in your agent.

Settings (environment variables): OLLAMA_BASE_URL (default
http://localhost:11434), OLLAMA_MODEL (default llama3), LLM_TIMEOUT_SECONDS.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from abc import ABC
from dataclasses import dataclass, field
from typing import Any

import httpx

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3")
LLM_TIMEOUT_SECONDS = float(os.getenv("LLM_TIMEOUT_SECONDS", "120"))

_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)


class LLMResponseError(RuntimeError):
    """The model's reply could not be used. Same name as Team 1's."""


@dataclass
class _Call:
    """What one model call leaves behind for the audit log."""

    provider: str
    model: str
    purpose: str
    attempts: int
    duration_seconds: float
    prompt_sha256: str
    prompt_chars: int
    response_chars: int
    redactions: dict = field(default_factory=dict)


class BaseAgent(ABC):
    """
    Shared plumbing: the model boundary and provenance accounting.

    Subclasses set `name`, `artefact_type` and `prompt_template_version`, then
    use `_json()` / `_text()` for every model call — never `httpx`, `ollama`
    or `openai` directly.
    """

    name: str = "agent"
    artefact_type: str = ""
    prompt_template_version: str = "v0"

    def __init__(self) -> None:
        self._calls: list[_Call] = []

    # ── Model boundary ────────────────────────────────────────────

    def _json(
        self,
        user_prompt: str,
        system_prompt: str = "",
        *,
        purpose: str,
        temperature: float = 0.1,
        max_tokens: int = 4096,
        allow_list: bool = False,
    ) -> Any:
        """Call the model and parse JSON, recording the call for the audit log."""
        text = self._call(user_prompt, system_prompt, purpose, temperature, max_tokens, json_mode=True)
        try:
            data = json.loads(_FENCE.sub("", text.strip()))
        except json.JSONDecodeError as exc:
            raise LLMResponseError(f"{self.name}:{purpose}: the reply was not valid JSON") from exc
        if isinstance(data, list) and not allow_list:
            raise LLMResponseError(
                "Expected a JSON object but the model returned an array. "
                "Pass allow_list=True if an array is valid for this call."
            )
        if not isinstance(data, (dict, list)):
            raise LLMResponseError(f"{self.name}:{purpose}: expected a JSON object or array")
        return data

    def _text(
        self,
        user_prompt: str,
        system_prompt: str = "",
        *,
        purpose: str,
        temperature: float = 0.3,
        max_tokens: int = 512,
    ) -> str:
        """Call the model for prose, recording the call for the audit log."""
        return self._call(user_prompt, system_prompt, purpose, temperature, max_tokens, json_mode=False)

    def _call(self, user_prompt, system_prompt, purpose, temperature, max_tokens, json_mode) -> str:
        messages = ([{"role": "system", "content": system_prompt}] if system_prompt else []) + [
            {"role": "user", "content": user_prompt}
        ]
        body = {
            "model": OLLAMA_MODEL,
            "stream": False,
            "messages": messages,
            "options": {"temperature": temperature, "num_predict": max_tokens},
        }
        if json_mode:
            body["format"] = "json"

        started = time.perf_counter()
        response = httpx.post(f"{OLLAMA_BASE_URL}/api/chat", json=body, timeout=LLM_TIMEOUT_SECONDS)
        response.raise_for_status()
        reply = response.json()["message"]["content"]

        prompt = f"{system_prompt}\n\n{user_prompt}"
        self._calls.append(_Call(
            provider="ollama",
            model=OLLAMA_MODEL,
            purpose=f"{self.name}:{purpose}",
            attempts=1,
            duration_seconds=time.perf_counter() - started,
            prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            prompt_chars=len(prompt),
            response_chars=len(reply),
        ))
        return reply

    # ── Provenance ────────────────────────────────────────────────

    def reset_calls(self) -> None:
        """Clear recorded calls. The orchestrator calls this before every run."""
        self._calls = []

    def audit_meta(self) -> dict:
        """
        Everything SRS §3.4 wants logged about this agent's model usage. The
        orchestrator merges it into the `agent_output` audit entry — which is
        why `name` must equal f"{step}_agent".
        """
        base = {
            "agent": self.name,
            "prompt_template_version": self.prompt_template_version,
            "llm_calls": len(self._calls),
        }
        if not self._calls:
            return base

        redactions: dict[str, int] = {}
        for call in self._calls:
            for label, count in call.redactions.items():
                redactions[label] = redactions.get(label, 0) + count

        base.update({
            "llm_provider": self._calls[0].provider,
            "llm_model": self._calls[0].model,
            "llm_attempts": sum(c.attempts for c in self._calls),
            "llm_seconds": round(sum(c.duration_seconds for c in self._calls), 2),
            "redactions": redactions,
            "prompts": [
                {
                    "purpose": c.purpose,
                    "sha256": c.prompt_sha256,
                    "prompt_chars": c.prompt_chars,
                    "response_chars": c.response_chars,
                }
                for c in self._calls
            ],
        })
        return base
