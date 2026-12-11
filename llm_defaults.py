"""
Model settings for Team 3's entry points, matching Team 1's `.env.example`
(OLLAMA_MODEL=llama3.1:8b, LLM_TIMEOUT_SECONDS=300, OLLAMA_BASE_URL=http://localhost:11434).

Team 1's shim (`app/agents/base_agent.py`) reads these ONCE when it is imported,
so `apply()` must run before any `app.agents` import. Values already set in the
environment win. Nothing secret lives here.
"""

from __future__ import annotations

import os

DEFAULTS = {
    "OLLAMA_BASE_URL": "http://localhost:11434",
    "OLLAMA_MODEL": "llama3.1:8b",
    "LLM_TIMEOUT_SECONDS": "300",
}


def apply() -> None:
    for key, value in DEFAULTS.items():
        os.environ.setdefault(key, value)
