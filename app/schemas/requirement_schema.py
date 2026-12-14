"""
Requirements Agent output — SRS §2.8. YOURS.

Started from Team 1's draft; the draft's fields are kept with the same names
and meaning (the orchestrator, the contract checker and the kit's Trace/Audit
and Consistency code read them). Everything added is optional or defaulted.

Fits Team 1's table `requirement_artefacts`: the record is stored as
`content_json`, and `total_requirements = len(record.requirements)`.
"""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

from app.schemas.asset_schema import KBCitation
from app.schemas.common import ArtefactRecord

Treatment = Literal["Reduce", "Share", "Retain", "Avoid"]
RequirementType = Literal["security_control", "risk_sharing", "risk_acceptance", "risk_avoidance"]


class SecurityRequirement(BaseModel):
    # ── Team 1 draft fields (unchanged) ──
    id: str = Field(..., description="'SR-01'")
    requirement: str = Field(..., description="A testable 'shall' statement")
    source_threats: list[str] = Field(
        ..., min_length=1, description="Threat IDs, e.g. ['T1'] — must exist in the approved threat list"
    )
    assets: list[str] = Field(default_factory=list, description="Asset IDs, carried forward for tracing")
    risk_level: Optional[str] = Field(default=None, description="Copied from the approved risk artefact")
    protection_level: Optional[str] = Field(
        default=None, description="e.g. 'SESIP 4' — copied from the compliance mapping, never re-derived"
    )
    verification: str = Field(..., description="How it will be verified (SRS §3.2 step 7)")
    kb_citation: Optional[KBCitation] = None
    rationale: str = Field(default="", description="SRS §3.4 explainability")
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    needs_review: bool = True

    # ── Team 3 additions ──
    usecase_id: str = ""
    qid: str = Field(default="", description="'UC-01/SR-01' — ids repeat across use cases")
    status: Literal["proposed", "approved", "rejected"] = Field(
        default="proposed", description="A human approves the wording (SRS §3.2 step 7)")
    requirement_type: RequirementType = "security_control"
    threat_qids: list[str] = Field(default_factory=list)
    asset_qids: list[str] = Field(default_factory=list)
    asset_names: list[str] = Field(default_factory=list)
    risk_ids: list[str] = Field(default_factory=list, description="Team 2 risk_id(s) this requirement treats")
    treatment: Optional[Treatment] = None
    residual_risk: Optional[str] = None
    # Required attack resistance — copied verbatim from Team 2's compliance mapping (rule-based, never the model)
    required_resistance: Optional[str] = None
    jil_attack_potential: Optional[str] = None
    sesip_level: Optional[str] = None
    cc_eal: Optional[str] = None
    assurance_component: Optional[str] = None
    compliance_rule_id: Optional[str] = None
    # "llm": written by the model and passed the checks; "failed": the model could not produce wording that
    # passes them, so a human must write it (edit) or reject it; "template": offline / --no-llm mode only.
    wording_source: Literal["template", "llm", "human", "failed"] = "template"
    wording_note: str = Field(default="", description="What went wrong with the model's wording, if anything")
    draft_text: str = Field(default="", description="The model's first, full wording, before it was toned down")
    draft_verification: str = Field(default="", description="The verification of that first draft")
    kb_patterns: list[str] = Field(default_factory=list,
                                   description="KB attack patterns given to the model (the threat's citations)")
    kb_mitigations: list[str] = Field(default_factory=list,
                                      description="Official KB mitigations the model used (only ids it was given)")
    evidence: list[str] = Field(default_factory=list, description="Input fields the requirement was built from")
    completeness: dict[str, bool] = Field(default_factory=dict, description="The checks behind `confidence`")
    confidence_factors: dict[str, float] = Field(
        default_factory=dict, description="The factors `confidence` multiplies (each 1.0 when nothing is wrong)")
    confidence_reasons: list[str] = Field(default_factory=list, description="Why the confidence is below 0.95")


class RejectedRequirement(BaseModel):
    threat_id: str
    reason: str


class RequirementSet(ArtefactRecord):
    usecase_id: str
    # Backward links by VERSION, not just ID: "which baseline was this derived
    # from?" is an audit question, and the Consistency Agent needs it to spot
    # stale artefacts.
    threat_version: int
    risk_version: int
    compliance_version: int
    requirements: list[SecurityRequirement] = Field(default_factory=list)
    untreated_threats: list[str] = Field(
        default_factory=list, description="Threat IDs that need treatment but got no requirement"
    )
    # ── Team 3 additions ──
    asset_version: Optional[int] = None
    source_versions: dict[str, int] = Field(default_factory=dict)
    rejected: list[RejectedRequirement] = Field(
        default_factory=list, description="Requirements refused because a cited id does not exist")
    wording_mode: Literal["template", "llm"] = "template"
    kb_version: str = Field(default="", description="KB releases and snapshot hash the model was given (AI mode)")
