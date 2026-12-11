"""
One switch for Team 3's model use. AI drafting is the DEFAULT: the model drafts,
code checks the draft against the inputs, and a human approves (every record has
needs_review=True; requirements start as `proposed`, issues as `open`, the TARA
report unsigned).

    TEAM3_USE_LLM unset or "1"  -> the model drafts (llama3.1:8b via Team 1's BaseAgent)
    TEAM3_USE_LLM="0"           -> deterministic templates only (tests, offline)

A model failure never loses a result: the code-built draft is kept and the reason
is recorded on the item.
"""

from __future__ import annotations

import os


def use_llm_default() -> bool:
    return os.getenv("TEAM3_USE_LLM", "1").strip() != "0"
