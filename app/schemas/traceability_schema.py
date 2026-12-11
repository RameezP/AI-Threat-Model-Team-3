"""
Trace/Audit Agent output — SRS §2.9, §3.2 step 8, §3.5 items 8–9. YOURS.

Started from Team 1's draft; the draft's fields keep their names and meaning
(the orchestrator reads `orphans` for `orphan_count` and `report_markdown` for
`is_tara_report`; the kit's Consistency code reads `orphans[].kind/id/reason`).
Everything added is optional or defaulted.

Fits Team 1's table `trace_audit_artefacts`:
`orphan_count = len(record.orphans)`, `is_tara_report = record.report_markdown is not None`.
"""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

from app.schemas.common import ArtefactRecord


class TraceRow(BaseModel):
    # ── Team 1 draft fields ──
    usecase_id: str
    asset_id: str
    threat_id: str
    risk_level: str
    requirement_ids: list[str] = Field(default_factory=list)
    # ── Team 3 additions: the full asset → threat → risk → compliance → requirement chain ──
    asset_qid: str = ""
    asset_name: str = ""
    threat_qid: str = ""
    threat_scenario: str = ""
    risk_id: Optional[str] = None
    treatment: Optional[str] = None
    residual_risk: Optional[str] = None
    compliance_rule_id: Optional[str] = None
    required_resistance: Optional[str] = None
    sesip_level: Optional[str] = None
    cc_eal: Optional[str] = None
    requirement_qids: list[str] = Field(default_factory=list)
    complete: bool = Field(default=False, description="Every link present for this row's treatment")


class Orphan(BaseModel):
    kind: Literal["asset", "threat", "risk", "compliance", "requirement"]
    id: str
    reason: str
    qid: str = ""


class VersionCheck(BaseModel):
    artefact: str = Field(..., description="Which artefact was checked, e.g. 'requirement'")
    field: str = Field(..., description="The field that records the baseline, e.g. 'threat_version'")
    built_against: Optional[int] = None
    current: Optional[int] = None
    status: Literal["ok", "stale", "missing"]


class ChainReport(BaseModel):
    team: Literal["team1", "team2"]
    status: Literal["intact", "broken", "not_supplied", "not_recomputable"]
    summary: str
    claimed: Optional[str] = None
    entries_checked: int = 0
    first_broken_seq: Optional[int] = None
    problems: list[str] = Field(default_factory=list)
    detail: dict = Field(default_factory=dict)


class TraceabilityMatrix(ArtefactRecord):
    # ── Team 1 draft fields ──
    usecase_id: str
    rows: list[TraceRow] = Field(default_factory=list)
    orphans: list[Orphan] = Field(
        default_factory=list, description="SRS §3.5 item 8: must be empty for the use case to be done"
    )
    source_versions: dict[str, int] = Field(default_factory=dict)
    decision_log: list[dict] = Field(default_factory=list, description="Human approvals and rejections")
    audit_chain: str = Field(default="", description="e.g. 'chain intact across 41 entries'")
    report_markdown: Optional[str] = Field(default=None, description="The TARA report, once generated")
    # ── Team 3 additions ──
    links: dict = Field(default_factory=dict, description="{'forward': {asset_qid: …}, 'backward': {req_qid: …}}")
    version_checks: list[VersionCheck] = Field(default_factory=list)
    chains: list[ChainReport] = Field(default_factory=list, description="Each team's audit chain, never merged")
    counts: dict[str, int] = Field(default_factory=dict)
    trace_complete: bool = Field(default=False, description="No orphans, no stale or missing versions, chains intact")
    summary: str = Field(default="", description="Executive summary of the TARA report (model draft or code)")
    summary_source: Literal["template", "llm", "human"] = "template"
    summary_note: str = Field(default="", description="Why the model's summary was not used, if it was not")
