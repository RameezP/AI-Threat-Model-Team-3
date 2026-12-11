"""
CONTRACT — a copy of `AgentOutput` from Team 1's `app/orchestrator/orchestrator.py`.
Do not edit, and do not import it from your agents: agents return a record,
and the orchestrator builds this from it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class AgentOutput:
    """What the orchestrator persists for one agent run."""

    content: dict
    confidence: float = 0.0
    usecase_id: str = "UC-01"
    llm_meta: Optional[dict] = None
    extra_columns: dict = field(default_factory=dict)
    prompt_template_version: Optional[str] = None
