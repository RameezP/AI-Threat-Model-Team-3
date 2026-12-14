"""
Consistency Agent output — SRS §3.2 steps 9 and 10. YOURS.

Started from Team 1's draft; its fields keep their names and meaning (the
orchestrator reads `issues` for `issues_found` and the count with
`status == "resolved"` for `issues_resolved`). Additions are optional.

Fits Team 1's table `consistency_artefacts`.
"""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

from app.schemas.common import ArtefactRecord

IssueKind = Literal[
    # Team 1 draft
    "missing_asset", "untreated_threat", "orphan", "contradiction", "stale_assumption", "stale_artefact",
    # Team 3 additions
    "broken_reference",    # an id that points at nothing (asset source → diagram element, …)
    "unthreatened_flow",   # a trust-boundary-crossing flow whose data has no approved threat
    "missing_data",        # a value the inputs leave empty (e.g. damage-scenario severity)
    "duplicate_requirement",  # two Team 3 requirements that say the same thing
    "weak_requirement",       # a Team 3 requirement with no wording, low confidence, or a measure that misses the threat
    "cross_usecase",          # the same asset is described or rated differently in another use case
]


class ConsistencyIssue(BaseModel):
    id: str = Field(..., description="'CI-01'")
    kind: IssueKind
    severity: Literal["low", "medium", "high"]
    affected_ids: list[str]
    description: str
    evidence: str = Field(..., description="The IDs or text that show it — never a bare claim")
    proposed_fix: str
    status: Literal["open", "resolved"] = "open"
    # ── Team 3 additions ──
    check: str = Field(default="", description="Which check found it, e.g. 'C3 diagram coverage'")
    elements: list[str] = Field(default_factory=list, description="Exact diagram elements involved (qualified)")
    source: Literal["rule", "model"] = "rule"
    severity_reason: str = Field(default="", description="Why this severity, in words")
    confidence: float = Field(default=0.95, ge=0.0, le=1.0,
                              description="How far the finding can be trusted: exact data match high, "
                                          "name or text matching lower, model findings lowest")


class ChangeImpact(BaseModel):
    changed: str = Field(..., description="Which artefact changed, e.g. 'asset'")
    from_version: int
    to_version: int
    affected_ids: list[str] = Field(default_factory=list, description="Downstream items to re-validate")
    # ── Team 3 additions ──
    changed_ids: list[str] = Field(default_factory=list, description="Ids added, removed or modified")
    reasons: dict[str, str] = Field(default_factory=dict, description="affected id -> why it is affected")
    precise: bool = Field(default=True, description="False when only versions were known, not the content diff")


class CheckRun(BaseModel):
    id: str
    name: str
    ran: bool
    issues: int = 0
    skipped_reason: Optional[str] = None


class ConsistencyReport(ArtefactRecord):
    usecase_id: str
    issues: list[ConsistencyIssue] = Field(default_factory=list)
    change_impact: list[ChangeImpact] = Field(default_factory=list)
    # ── Team 3 additions ──
    checks: list[CheckRun] = Field(default_factory=list, description="Every check, whether it ran, and why not")
    counts: dict[str, int] = Field(default_factory=dict)
    confidence_factors: dict[str, float] = Field(default_factory=dict, description="factor -> value (1.0 = no doubt)")
    confidence_reasons: list[str] = Field(default_factory=list, description="One line per factor below 1.0")
