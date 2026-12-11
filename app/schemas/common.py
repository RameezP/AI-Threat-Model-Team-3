"""
SHIM — Team 1's `app/schemas/common.py`, with the same class names, fields and
defaults. Do not edit. At integration this file is deleted and Team 1's real
module is used.

Required-ness: only the identity fields (`id`, `session_id`) are required.
Content fields are optional on purpose — an AI draft awaiting review is
*expected* to be incomplete, and a missing value must become an open question,
never an invented one.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from app.core.clock import utcnow


class ApprovalStatus(str, Enum):
    """Human-in-the-loop state of an artefact. Mirrors the DB status strings."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class OpenQuestion(BaseModel):
    """One thing the input did not settle — recorded instead of a guess."""

    field: str = Field(..., description="Schema field this question resolves")
    question: str = Field(..., description="The question put to the engineer")
    srs_ref: str = Field(default="", description="Template clause it comes from, e.g. '2.8'")
    asked_at: Optional[datetime] = Field(default=None)
    answer: Optional[str] = Field(default=None)
    answered_at: Optional[datetime] = Field(default=None)

    @property
    def resolved(self) -> bool:
        return self.answer is not None and self.answer.strip() != ""


class ExternalInterface(BaseModel):
    """One external interface of the product (item definition, SRS §2.1)."""

    name: str
    protocol: Optional[str] = None
    direction: Optional[str] = None
    peers: list[str] = Field(default_factory=list)


class FlowStep(BaseModel):
    """One step of a use-case flow (SRS §2.2)."""

    step_number: int = Field(..., ge=1)
    action: str
    actor: Optional[str] = None


class ArtefactRecord(BaseModel):
    """
    The AI-metadata and traceability spine every artefact carries. Subclass it.
    It mirrors the database columns every artefact table has.
    """

    model_config = ConfigDict(use_enum_values=True)

    # Identity — the only genuinely required fields
    id: str = Field(..., description="Artefact identifier, e.g. 'REQ-01'")
    session_id: str = Field(..., description="Parent TARA session ID")

    # AI metadata (SRS §3.4)
    confidence: float = Field(
        default=0.0, ge=0.0, le=1.0,
        description="Computed in code — never asked of the model",
    )
    needs_review: bool = Field(
        default=True, description="True until a human approves. AI output always starts True."
    )
    ai_rationale: str = Field(default="", description="Short explanation of how the input was used")
    open_questions: list[OpenQuestion] = Field(default_factory=list)

    # Traceability & versioning (SRS §3.4) — the orchestrator manages these
    version: int = Field(default=1, ge=1)
    parent_version_id: Optional[str] = Field(default=None)
    approval_status: ApprovalStatus = Field(default=ApprovalStatus.PENDING)
    approved_by: Optional[str] = Field(default=None)
    approved_at: Optional[datetime] = Field(default=None)
    created_at: datetime = Field(default_factory=utcnow)

    def unresolved_required_fields(self) -> list[str]:
        """
        Not available for Team 3 artefacts. In the main system this delegates to
        Team 1's `coverage.py`, which only knows the item definition and the use
        case, and raises for any other type. Compute completeness yourself.
        """
        raise NotImplementedError(
            "coverage.py does not know Team 3 artefact types — compute completeness in your agent"
        )

    def is_complete(self) -> bool:
        return not self.unresolved_required_fields()
