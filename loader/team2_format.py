"""
Team 2 export format — the ONE place that knows Team 2's field names.

If Team 2 changes its export, only this module changes. Everything downstream
reads the documents returned here, which keep the shape Team 3's agents
consume (``threats[] / risks[] / mappings[]`` with the SRS field names) and
carry every original field through untouched.

Source: ``outputs/demo/team2/export/<project>_<UC>/`` —
``threats.json, risks.json, compliance.json, versions.json, audit_trail.json, export_notes.json``.
"""

from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass

from .errors import LoaderError
from .ids import ASSET_RE, THREAT_RE, USECASE_RE, check_format, check_unique, qid

# ── Team 2's field names (agreed in trc_agents/docs/Handover_For_Team3.md, Data_Reference.md) ──
THREAT_REQUIRED = ("id", "scenario", "asset_ids", "stride", "attack_vector", "references")
RISK_REQUIRED = ("threat_id", "impact", "overall_impact", "attack_feasibility", "risk_level",
                 "treatment", "treatment_source")
RISK_OPTIONAL = ("risk_id", "computed_risk_level", "adjusted", "adjustment_reason", "residual_risk",
                 "rank_in_asset", "justification", "approved_by")
IMPACT_AXES = ("safety", "financial", "operational", "privacy")
COMPLIANCE_REQUIRED = ("threat_id", "required_resistance", "jil_attack_potential", "sesip_level", "cc_eal")
COMPLIANCE_OPTIONAL = ("assurance_component", "attacker_class", "rule_id", "overridden", "override_reason",
                       "citations", "rules_version", "confirmed_by")
VERSION_KEYS = ("asset", "usecase", "diagram", "item_definition", "threat", "risk", "compliance")
#: ISO/SAE 21434 §15.9 risk treatment options. Anything else is refused.
TREATMENTS = ("Reduce", "Share", "Retain", "Avoid")
FILES = ("threats.json", "risks.json", "compliance.json", "versions.json", "audit_trail.json", "export_notes.json")


@dataclass
class Team2UseCase:
    folder: pathlib.Path
    usecase_id: str
    session_id: str
    threats: dict          # {session_id, project_id, usecase_id, asset_version, threats:[…]}
    risks: dict            # {…, threat_version, risks:[…]}
    compliance: dict       # {…, risk_version, mappings:[…]}
    versions: dict         # Team 2's versions.json (what Team 2 built against + its own versions)
    audit: dict            # {audit_chain (claim), entries:[…]} — a view, not re-hashable
    notes: dict            # {problems:[…], retired_threat_ids:[…]}


def _read(folder: pathlib.Path, name: str) -> dict:
    path = folder / name
    if not path.is_file():
        raise LoaderError(f"Team 2 export: missing {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise LoaderError(f"Team 2 export: {path} is not valid JSON ({exc})") from exc


def _require(record: dict, fields: tuple, where: str) -> None:
    missing = [f for f in fields if f not in record]
    if missing:
        raise LoaderError(f"{where}: missing field(s) {missing}")


def _list(doc: dict, key: str, where: str) -> list:
    value = doc.get(key)
    if not isinstance(value, list):
        raise LoaderError(f"{where}: expected a list under {key!r}")
    return value


def load_usecase(folder: str | pathlib.Path, usecase_id: str) -> Team2UseCase:
    """Read and validate one use case of Team 2's export. Raises :class:`LoaderError` on any problem."""
    folder = pathlib.Path(folder)
    check_format("use case", usecase_id, USECASE_RE, str(folder))
    if not folder.is_dir():
        raise LoaderError(f"Team 2 export folder not found: {folder}")
    th, rk, cp, vs, au, no = (_read(folder, f) for f in FILES)

    # Every document must be for the same session and use case.
    session_id = th.get("session_id")
    for name, doc in (("threats.json", th), ("risks.json", rk), ("compliance.json", cp)):
        if doc.get("usecase_id") != usecase_id:
            raise LoaderError(f"{folder / name}: usecase_id {doc.get('usecase_id')!r} != {usecase_id}")
        if doc.get("session_id") != session_id:
            raise LoaderError(f"{folder / name}: session_id {doc.get('session_id')!r} != {session_id!r}")

    # Threats
    threats = _list(th, "threats", f"{folder / 'threats.json'}")
    for i, t in enumerate(threats):
        where = f"{folder / 'threats.json'} threats[{i}]"
        _require(t, THREAT_REQUIRED, where)
        check_format("threat", t["id"], THREAT_RE, where)
        if not isinstance(t["asset_ids"], list) or not t["asset_ids"]:
            raise LoaderError(f"{where} ({t['id']}): asset_ids must be a non-empty list")
        for a in t["asset_ids"]:
            check_format("asset", a, ASSET_RE, f"{where} ({t['id']})")
        for r in t["references"] or []:
            _require(r, ("source", "reference_id"), f"{where} ({t['id']}) reference")
    check_unique([t["id"] for t in threats], "threat", str(folder / "threats.json"))

    # Risks
    risks = _list(rk, "risks", f"{folder / 'risks.json'}")
    for i, r in enumerate(risks):
        where = f"{folder / 'risks.json'} risks[{i}]"
        _require(r, RISK_REQUIRED, where)
        if r["treatment"] not in TREATMENTS:
            raise LoaderError(f"{where} ({r['threat_id']}): treatment {r['treatment']!r} is not one of {TREATMENTS}")
        if not isinstance(r["impact"], dict) or set(r["impact"]) - set(IMPACT_AXES):
            raise LoaderError(f"{where} ({r['threat_id']}): impact must be a dict over {IMPACT_AXES}")
        if not r.get("risk_level"):
            raise LoaderError(f"{where} ({r['threat_id']}): empty risk_level")
    check_unique([r["threat_id"] for r in risks], "risk threat", str(folder / "risks.json"))

    # Compliance
    mappings = _list(cp, "mappings", f"{folder / 'compliance.json'}")
    for i, m in enumerate(mappings):
        _require(m, COMPLIANCE_REQUIRED, f"{folder / 'compliance.json'} mappings[{i}]")
    check_unique([m["threat_id"] for m in mappings], "compliance threat", str(folder / "compliance.json"))

    # Versions
    missing = [k for k in VERSION_KEYS if not isinstance(vs.get(k), int)]
    if missing:
        raise LoaderError(f"{folder / 'versions.json'}: missing or non-integer version(s) {missing}")

    # Qualified ids next to the originals.
    for t in threats:
        t["qid"] = qid(usecase_id, t["id"])
        t["asset_qids"] = [qid(usecase_id, a) for a in t["asset_ids"]]
    for r in risks:
        r["threat_qid"] = qid(usecase_id, r["threat_id"])
    for m in mappings:
        m["threat_qid"] = qid(usecase_id, m["threat_id"])

    if not isinstance(au.get("entries"), list):
        raise LoaderError(f"{folder / 'audit_trail.json'}: no 'entries' list")

    return Team2UseCase(folder=folder, usecase_id=usecase_id, session_id=session_id, threats=th, risks=rk,
                        compliance=cp, versions=vs, audit=au, notes=no)


def load_state_audit_log(scrs_path: str | pathlib.Path) -> list[dict]:
    """Team 2's full audit log from its shared-state file (SCRS), for chain verification."""
    path = pathlib.Path(scrs_path)
    if not path.is_file():
        raise LoaderError(f"Team 2 state file not found: {path}")
    state = json.loads(path.read_text(encoding="utf-8"))
    log = state.get("audit_log")
    if not isinstance(log, list):
        raise LoaderError(f"{path}: no 'audit_log' list")
    return log
