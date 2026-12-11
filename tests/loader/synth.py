"""Small synthetic Team 1 / Team 2 inputs, so loader tests need no real data."""

from __future__ import annotations

import hashlib
import json
import pathlib

from loader.chains import TEAM1_GENESIS, team1_entry_hash

SID = "sess-1"


def _w(path: pathlib.Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")


def team1_audit(usecases: list[str], extra: list[dict] | None = None) -> list[dict]:
    raw = [{"event_type": "human_approval", "actor": "Reviewer", "artefact_type": "item_definition",
            "artefact_id": "db-item", "detail": {"step": "item_definition", "version": 1}}]
    for uc in usecases:
        for atype in ("usecase", "diagram", "asset"):
            raw.append({"event_type": "human_approval", "actor": "Reviewer", "artefact_type": atype,
                        "artefact_id": f"db-{atype}-{uc}", "detail": {"version": 1, "usecase_id": uc}})
    raw += extra or []
    out, prev = [], TEAM1_GENESIS
    for i, e in enumerate(raw, start=1):
        e = {"seq": i, "llm_provider": None, "llm_model": None, "prompt_template_v": None,
             "created_at": f"2026-11-27T10:00:{i:02d}+00:00", **e}
        e["prev_hash"] = prev
        e["entry_hash"] = team1_entry_hash(e, SID, prev)
        prev = e["entry_hash"]
        out.append(e)
    return out


def team2_log(n: int = 3) -> list[dict]:
    log, prev = [], None
    for i in range(n):
        e = {"run_id": "r", "tid": f"T{i + 1}", "action": "write", "prev_hash": prev, "timestamp": f"t{i}"}
        e["entry_hash"] = hashlib.sha256(json.dumps(e, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        prev = e["entry_hash"]
        log.append(e)
    return log


def make_world(root: pathlib.Path, usecases=("UC-01", "UC-02"), treatments=None, audit_extra=None,
               team1_versions_in_team2=None) -> dict:
    """Write a Team 1 export, a Team 2 export and a Team 2 state file; return a loader config."""
    t1 = root / "t1" / f"session_{SID}"
    _w(t1 / "item_definition.json", {"id": "ITEM-01", "session_id": SID, "version": 1, "approval_status": "pending"})
    _w(t1 / "audit_trail.json", {"audit_chain": "claimed", "entries": team1_audit(list(usecases), audit_extra)})
    log = team2_log(3)
    _w(root / "SCRS.json", {"audit_log": log})
    for uc in usecases:
        _w(t1 / uc / "usecase.json", {"id": uc, "session_id": SID, "version": 1})
        _w(t1 / uc / "diagrams.json", {"id": "DS-01", "session_id": SID, "usecase_id": uc, "version": 1,
                                       "entities": [{"id": "E1"}], "data_flows": [{"id": "F1"}]})
        # The same local ids in every use case, on purpose (pitfall 1).
        _w(t1 / uc / "assets.json", {"id": "AT-01", "session_id": SID, "usecase_id": uc, "version": 1, "assets": [
            {"id": "AS-1", "damage_scenarios": [{"severity": None}]},
            {"id": "AS-2", "damage_scenarios": [{"severity": None}]},
            {"id": "AS-3", "damage_scenarios": []}]})
        _w(t1 / uc / "versions.json", {"item_definition": 1, "usecase": 1, "diagram": 1, "asset": 1})
        e = root / "t2" / f"P_{uc}"
        tr = (treatments or {}).get(uc, ["Reduce", "Share"])
        base = {"session_id": SID, "project_id": "P", "usecase_id": uc}
        _w(e / "threats.json", base | {"asset_version": 1, "threats": [
            {"id": f"T{i + 1}", "scenario": "s", "asset_ids": [f"AS-{i + 1}"], "stride": ["S"],
             "attack_vector": "v", "references": [{"source": "CAPEC", "reference_id": "CAPEC-94"}]}
            for i in range(len(tr))]})
        _w(e / "risks.json", base | {"threat_version": 1, "risks": [
            {"threat_id": f"T{i + 1}", "impact": {"safety": None, "financial": "Major", "operational": None,
                                                  "privacy": None},
             "overall_impact": "Major", "attack_feasibility": "Medium", "risk_level": "Medium",
             "treatment": t, "treatment_source": "test", "risk_id": f"RISK-{i + 1}", "residual_risk": "Low"}
            for i, t in enumerate(tr)]})
        _w(e / "compliance.json", base | {"risk_version": 1, "mappings": [
            {"threat_id": "T1", "required_resistance": "Basic", "jil_attack_potential": "Basic",
             "sesip_level": "SESIP 2", "cc_eal": "EAL2"}]})
        v1 = team1_versions_in_team2 or {"asset": 1, "usecase": 1, "diagram": 1, "item_definition": 1}
        _w(e / "versions.json", v1 | {"threat": 2, "risk": 2, "compliance": 2})
        _w(e / "audit_trail.json", {"audit_chain": "claimed", "entries": [
            {"seq": 1, "event_type": "human_approval", "entry_hash": log[0]["entry_hash"]}]})
        _w(e / "export_notes.json", {"problems": [], "retired_threat_ids": []})
    return {"product": "p", "usecases": list(usecases), "output_root": str(root / "out"),
            "team1": {"kind": "export", "session_dir": str(t1)},
            "team2": {"export_root": str(root / "t2"), "project_id": "P", "state_file": str(root / "SCRS.json")}}
