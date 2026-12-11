"""Makes `loader` and `app` importable when pytest runs from team3/, and keeps unit tests offline.

AI drafting is the default for real runs (see app/agents/llm_mode.py). Unit tests pin the deterministic
mode so they run without Ollama; the AI paths are tested with scripted model replies.
"""

import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
os.environ["TEAM3_USE_LLM"] = "0"
