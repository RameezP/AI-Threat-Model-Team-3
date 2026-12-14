"""
Knowledge-base context for the Requirements Agent. YOURS.

Reads the frozen snapshot written by `tools/export_kb.py` (data/kb/kb_snapshot.json:
ATT&CK and CAPEC entries from Team 1's KB, read-only) and turns the patterns a
threat cites into a short, prompt-sized block: what the attack is, what it
needs, and the official mitigations for it.

Only code chooses what goes in. The model may cite a mitigation only by an id
this block gave it (checked in requirement_agent.py).
"""

from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass, field
from typing import Optional

#: Llama 3.1 8B on Ollama: keep the whole prompt small.
DESC_CHARS = 420
MIT_DESC_CHARS = 200
MAX_MITIGATIONS = 6


def _cut(text: str, n: int) -> str:
    text = (text or "").strip()
    if len(text) <= n:
        return text
    cut = text[:n].rsplit(". ", 1)[0]
    return (cut if len(cut) > n // 2 else text[:n].rsplit(" ", 1)[0]) + "…"


@dataclass
class ThreatKB:
    """What the KB says about one threat's cited patterns."""
    pattern_ids: list[str] = field(default_factory=list)          # cited and found
    missing: list[str] = field(default_factory=list)              # cited, not in the KB
    mitigation_ids: list[str] = field(default_factory=list)       # offered to the model
    text: str = ""                                                # the prompt block

    @property
    def found(self) -> bool:
        return bool(self.pattern_ids)


class KnowledgeBase:
    def __init__(self, snapshot: dict, source: str = "") -> None:
        self.patterns: dict = snapshot.get("patterns", {})
        self.releases: list = snapshot.get("releases", [])
        self.sha256: str = snapshot.get("patterns_sha256", "")
        self.source = source

    @classmethod
    def load(cls, path) -> Optional["KnowledgeBase"]:
        p = pathlib.Path(path)
        if not p.is_file():
            return None
        return cls(json.loads(p.read_text(encoding="utf-8")), source=str(p))

    def version(self) -> str:
        rel = ", ".join(f"{r['family']} {r['version']}" for r in self.releases)
        return f"{rel or 'no release info'}; snapshot sha256 {self.sha256[:12]}"

    def for_threat(self, threat: dict) -> ThreatKB:
        out = ThreatKB()
        blocks = []
        for ref in threat.get("references") or []:
            pid = ref.get("reference_id")
            p = self.patterns.get(pid)
            if not pid:
                continue
            if not p or p.get("missing"):
                out.missing.append(pid)
                continue
            out.pattern_ids.append(pid)
            lines = [f"Attack pattern {pid} ({p.get('family')}): {p.get('name')}",
                     f"  What it is: {_cut(p.get('description', ''), DESC_CHARS)}"]
            det = p.get("details") or {}
            if det.get("prerequisites"):
                pre = det["prerequisites"]
                pre = "; ".join(pre) if isinstance(pre, list) else str(pre)
                lines.append(f"  Attacker needs: {_cut(pre, 220)}")
            if det.get("consequences"):
                imp = sorted({i for c in det["consequences"] if isinstance(c, dict) for i in c.get("impacts", [])})
                if imp:
                    lines.append(f"  Impact: {', '.join(imp)}")
            mits = [m for m in p.get("mitigations", []) if m["id"] not in out.mitigation_ids][:MAX_MITIGATIONS]
            if mits:
                lines.append("  Official mitigations (choose the ones that fit this asset):")
                for m in mits:
                    out.mitigation_ids.append(m["id"])
                    lines.append(f"  - {m['id']} {m['name']}: {_cut(m.get('description', ''), MIT_DESC_CHARS)}")
            else:
                lines.append("  Official mitigations: none listed in the KB; derive the control from the attack.")
            blocks.append("\n".join(lines))
        out.text = "\n".join(blocks)
        return out
