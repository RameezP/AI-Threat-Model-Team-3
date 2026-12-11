"""
SHIM — Team 1's `app/schemas/asset_schema.py`: the asset-table contract, which
is Team 1's final handoff. Same classes and fields. Do not edit.

Reuse `KBCitation` for your own SRS §3.4 citations.
Non-negotiables of the real contract:
  * `kb_citation` is mandatory on every asset.
  * At least one security attribute (C/I/A/Auth) per asset.
  * At least one damage scenario per asset.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator

from app.core.clock import utcnow
from app.schemas.common import ApprovalStatus
from app.schemas.diagram_schema import DiagramType


class SecurityAttribute(str, Enum):
    CONFIDENTIALITY = "C"
    INTEGRITY = "I"
    AVAILABILITY = "A"
    AUTHENTICITY = "Auth"


class DamageSeverity(str, Enum):
    NEGLIGIBLE = "Negligible"
    MODERATE = "Moderate"
    MAJOR = "Major"
    SEVERE = "Severe"


class ImpactCategory(str, Enum):
    SAFETY = "Safety"
    FINANCIAL = "Financial"
    OPERATIONAL = "Operational"
    PRIVACY = "Privacy"


class SourceKind(str, Enum):
    ENTITY = "entity"
    FLOW = "flow"
    USECASE = "usecase"
    KNOWLEDGE_BASE = "knowledge_base"


class KBCitation(BaseModel):
    """Knowledge-base citation (SRS §3.4)."""

    source: str = Field(..., description="'CAPEC' | 'ATT&CK' | 'ISO-21434' | 'STRIDE' | 'INTERNAL'")
    reference_id: str = Field(..., description="e.g. 'CAPEC-94', 'T1078'")
    description: str = Field(..., description="One line: what this citation says")
    url: Optional[str] = Field(default=None)


class DamageScenario(BaseModel):
    violated_attribute: SecurityAttribute
    scenario: str
    severity: DamageSeverity
    impact_categories: list[ImpactCategory] = Field(default_factory=list)


class AssetSource(BaseModel):
    kind: SourceKind
    element_id: Optional[str] = None
    element_name: str = ""
    diagram: Optional[DiagramType] = None
    rationale: str = ""


class SecurityAsset(BaseModel):
    id: str
    name: str
    location: str
    description: str = ""
    attributes: list[SecurityAttribute] = Field(..., min_length=1)
    damage_scenarios: list[DamageScenario] = Field(..., min_length=1)
    kb_citation: KBCitation
    source: AssetSource
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    needs_review: bool = True
    ai_rationale: str = ""

    @field_validator("attributes")
    @classmethod
    def must_have_attributes(cls, value):
        if not value:
            raise ValueError("Every asset must have at least one security attribute (C/I/A/Auth)")
        return value

    @field_validator("damage_scenarios")
    @classmethod
    def must_have_damage_scenario(cls, value):
        if not value:
            raise ValueError("Every asset must have at least one damage scenario")
        return value

    class Config:
        use_enum_values = True


class AssetTable(BaseModel):
    """Team 1's handoff. Parse the `assets` input with `AssetTable.model_validate(...)`."""

    session_id: str
    usecase_id: str
    diagram_version: int
    assets: list[SecurityAsset] = Field(..., min_length=1)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    needs_review: bool = True
    ai_rationale: str = ""
    version: int = 1
    parent_version_id: Optional[str] = None
    approval_status: ApprovalStatus = ApprovalStatus.PENDING
    approved_by: Optional[str] = None
    approved_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utcnow)

    class Config:
        use_enum_values = True
