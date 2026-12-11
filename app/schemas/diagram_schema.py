"""
SHIM — only the part of Team 1's `app/schemas/diagram_schema.py` that the asset
schema imports. The real module also defines the DiagramSet contract (Phase 6).
Do not edit.
"""

from __future__ import annotations

from enum import Enum


class DiagramType(str, Enum):
    DFD = "dfd"
    SEQUENCE = "sequence"
    STATE = "state"
    FLOWCHART = "flowchart"
