"""
Everything one security requirement (SR) is connected to, joined in code for the SR Explorer tab.

Read-only: it reads Team 1/Team 2's exported inputs (input/<product>/<UC>/), Team 3's outputs
(output/<product>/<UC>/), the review log and the knowledge-base snapshot. It writes nothing and never
touches Team 1's database. Every section says which file and field it came from (`sources`).
"""

from __future__ import annotations

import json
import pathlib
import re
from typing import Optional

KB_DESC = 420
MIT_DESC = 260


class NotFound(LookupError):
    pass


def _read(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8-sig")) if path.is_file() else None


def _content(doc):
    return (doc or {}).get("content", doc) if isinstance(doc, dict) else doc


def _norm(name) -> str:
    return re.sub(r"\s+", " ", str(name or "").strip().lower())


def _base(el: str) -> str:
    return str(el).split("#")[0]


def _clip(text, n: int) -> str:
    text = str(text or "")
    return text if len(text) <= n else text[: n - 1].rstrip() + "…"


def requirement_ids(out_dir: pathlib.Path) -> list[dict]:
    """The picker list: id, asset names, risk level, status, wording source, confidence."""
    reqs = (_content(_read(out_dir / "requirements.json")) or {}).get("requirements", [])
    return [{"id": r["id"], "asset_names": r.get("asset_names") or [], "risk_level": r.get("risk_level"),
             "status": r.get("status"), "wording_source": r.get("wording_source"),
             "confidence": r.get("confidence"), "source_threats": r.get("source_threats") or []} for r in reqs]


def build(uc: str, sr_id: str, *, input_root: pathlib.Path, out_root: pathlib.Path,
          kb_path: Optional[pathlib.Path] = None, usecases: Optional[list[str]] = None,
          review_state: Optional[dict] = None) -> dict:
    in_dir, out_dir = input_root / uc, out_root / uc
    reqs_doc = _content(_read(out_dir / "requirements.json"))
    if not reqs_doc:
        raise NotFound(f"no requirements for {uc} yet - run the agents first")
    req = next((r for r in reqs_doc.get("requirements", []) if r["id"] == sr_id), None)
    if req is None:
        raise NotFound(f"{sr_id} is not a requirement of {uc}")

    r = lambda n: _read(in_dir / n) or {}  # noqa: E731
    assets = {a["id"]: a for a in r("assets.json").get("assets", [])}
    threats = {t["id"]: t for t in r("threats.json").get("threats", [])}
    risks = {x["threat_id"]: x for x in r("risks.json").get("risks", [])}
    maps = {x["threat_id"]: x for x in r("compliance.json").get("mappings", [])}
    diagrams = r("diagrams.json")
    trace = _content(_read(out_dir / "trace_audit.json")) or {}
    cons = _content(_read(out_dir / "consistency.json")) or {}
    gaps: list[str] = []

    tids = list(req.get("source_threats") or [])
    t_out = []
    for tid in tids:
        t = threats.get(tid)
        if not t:
            gaps.append(f"threat {tid} is not in threats.json")
            continue
        t_out.append({k: t.get(k) for k in ("id", "scenario", "stride", "attack_vector", "applicability_reason",
                                            "references", "citation", "team2_tid", "confidence",
                                            "validation_status", "approved_by", "approved_at", "asset_ids")})
    aids = list(dict.fromkeys([a for t in t_out for a in t.get("asset_ids") or []] + list(req.get("assets") or [])))
    a_out = []
    for aid in aids:
        a = assets.get(aid)
        if not a:
            gaps.append(f"asset {aid} is not in assets.json")
            continue
        src = a.get("source") or {}
        a_out.append({"id": aid, "name": a.get("name"), "attributes": a.get("attributes") or [],
                      "location": a.get("location"), "description": a.get("description"),
                      "damage_scenarios": [{"scenario": d.get("scenario"), "severity": d.get("severity")}
                                           for d in a.get("damage_scenarios") or []],
                      "elements": list(src.get("elements") or ([src["element_id"]] if src.get("element_id") else [])),
                      "element_type": src.get("element_type"), "confidence": a.get("confidence")})
    risk_out, comp_out = [], []
    for tid in tids:
        if tid in risks:
            x = risks[tid]
            risk_out.append({k: x.get(k) for k in ("threat_id", "risk_id", "impact", "overall_impact",
                                                   "attack_feasibility", "risk_level", "computed_risk_level",
                                                   "adjusted", "adjustment_reason", "treatment", "treatment_source",
                                                   "residual_risk", "justification")})
        else:
            gaps.append(f"no risk record for {tid}")
        if tid in maps:
            x = maps[tid]
            comp_out.append({k: x.get(k) for k in ("threat_id", "rule_id", "required_resistance",
                                                   "jil_attack_potential", "attacker_class", "sesip_level", "cc_eal",
                                                   "assurance_component", "asset_criticality", "overridden",
                                                   "override_reason", "justification")}
                            | {"citations": [{k: c.get(k) for k in ("standard", "doc", "locator", "supports")}
                                             for c in x.get("citations") or []]})
        elif (risks.get(tid) or {}).get("treatment") == "Reduce":
            gaps.append(f"no compliance mapping for {tid} although it is treated by Reduce")

    return {
        "usecase_id": uc,
        "requirement": req,
        "review": _review(review_state, sr_id),
        "threats": t_out,
        "assets": a_out,
        "risks": risk_out,
        "compliance": comp_out,
        "knowledge_base": _kb(kb_path, req, t_out),
        "diagram": _diagram(diagrams, a_out),
        "trace": {"rows": [row for row in trace.get("rows", []) if sr_id in (row.get("requirement_ids") or [])],
                  "approvals": _approvals(trace, tids)},
        "issues": _issues(cons, uc, sr_id, tids, aids),
        "other_usecases": _others(uc, a_out, input_root, out_root, usecases or []),
        "gaps": gaps,
        "sources": {
            "requirement": f"output/{uc}/requirements.json → requirements[{sr_id}]",
            "threats": f"input/{uc}/threats.json (Team 2)", "assets": f"input/{uc}/assets.json (Team 1)",
            "risks": f"input/{uc}/risks.json (Team 2)", "compliance": f"input/{uc}/compliance.json (Team 2)",
            "diagram": f"input/{uc}/diagrams.json (Team 1)", "trace": f"output/{uc}/trace_audit.json",
            "issues": f"output/{uc}/consistency.json", "knowledge_base": "data/kb/kb_snapshot.json (Team 1 KB)",
        },
    }


def _review(state: Optional[dict], sr_id: str) -> dict:
    if not state:
        return {"status": None, "note": "no review opened for this run"}
    r = next((x for x in state.get("requirements") or [] if x.get("id") == sr_id), None) or {}
    return {"run_id": state.get("run_id"), "status": r.get("status"), "approved_by": r.get("approved_by"),
            "approved_at": r.get("approved_at"), "rejection_reason": r.get("rejection_reason"),
            "wording_source": r.get("wording_source"), "signed": bool(state.get("signed"))}


def _kb(kb_path: Optional[pathlib.Path], req: dict, threats: list[dict]) -> dict:
    snap = _read(kb_path) if kb_path else None
    ids = list(dict.fromkeys(list(req.get("kb_patterns") or [])
                             + [ref.get("reference_id") for t in threats for ref in t.get("references") or []
                                if ref.get("reference_id")]))
    if not snap:
        return {"available": False, "patterns": [{"id": i} for i in ids], "mitigations_used": []}
    pats, mits = [], {}
    for i in ids:
        p = (snap.get("patterns") or {}).get(i)
        if not p or p.get("missing"):
            pats.append({"id": i, "missing": True})
            continue
        pats.append({"id": i, "family": p.get("family"), "name": p.get("name"), "url": p.get("url"),
                     "description": _clip(p.get("description"), KB_DESC),
                     "related_attack": p.get("related_attack") or [], "related_cwe": p.get("related_cwe") or [],
                     "mitigations_offered": [m.get("id") for m in p.get("mitigations") or []]})
        for m in p.get("mitigations") or []:
            mits.setdefault(m.get("id"), m)
    used = [{"id": m, "name": (mits.get(m) or {}).get("name"),
             "description": _clip((mits.get(m) or {}).get("description"), MIT_DESC)}
            for m in req.get("kb_mitigations") or []]
    rel = snap.get("releases")
    return {"available": True, "patterns": pats, "mitigations_used": used,
            "releases": rel if isinstance(rel, list) else rel}


def _diagram(diagrams: dict, assets: list[dict]) -> dict:
    if not diagrams:
        return {"available": False}
    els = {e for a in assets for e in a["elements"]}
    flows = diagrams.get("data_flows") or []
    hot_flows = {f["id"] for f in flows if f["id"] in {_base(e) for e in els}}
    hot_ents = {_base(e) for e in els} - hot_flows
    for f in flows:
        if f["id"] in hot_flows:
            hot_ents |= {f.get("source"), f.get("destination")}
    return {
        "available": True,
        "entities": [{k: e.get(k) for k in ("id", "name", "entity_type", "trust_boundary", "description")}
                     for e in diagrams.get("entities") or []],
        "flows": [{k: f.get(k) for k in ("id", "name", "source", "destination", "protocol", "payload_fields",
                                         "from_boundary", "to_boundary", "crosses_trust_boundary",
                                         "security_controls")} for f in flows],
        "boundaries": [{k: b.get(k) for k in ("id", "name", "members")}
                       for b in diagrams.get("trust_boundaries") or []],
        "highlight": {"entities": sorted(x for x in hot_ents if x), "flows": sorted(hot_flows),
                      "payloads": sorted(e for e in els if "#" in e)},
    }


def _approvals(trace: dict, tids: list[str]) -> list[dict]:
    """Human approvals behind this SR: the latest Team 1 approval per artefact, Team 2's for its threat(s)."""
    out, latest = [], {}
    for e in trace.get("decision_log") or []:
        if e.get("team") == "team1" and e.get("artefact_type") in ("item_definition", "usecase", "diagram", "asset"):
            latest[e["artefact_type"]] = e
        elif e.get("team") == "team2" and e.get("subject") in tids:
            out.append(e)
    order = ("item_definition", "usecase", "diagram", "asset")
    return [latest[k] for k in order if k in latest] + out


def _issues(cons: dict, uc: str, sr_id: str, tids: list[str], aids: list[str]) -> list[dict]:
    mine = {f"{uc}/{x}" for x in [sr_id, *tids, *aids]}
    return [{k: i.get(k) for k in ("id", "check", "kind", "severity", "description", "severity_reason",
                                   "proposed_fix", "affected_ids", "status", "confidence")}
            for i in cons.get("issues") or [] if mine & set(i.get("affected_ids") or [])]


def _others(uc: str, assets: list[dict], input_root: pathlib.Path, out_root: pathlib.Path,
            usecases: list[str]) -> list[dict]:
    names = {_norm(a["name"]): a for a in assets}
    out = []
    for ouc in usecases:
        if ouc == uc:
            continue
        oa = (_read(input_root / ouc / "assets.json") or {}).get("assets", [])
        ot = (_read(input_root / ouc / "threats.json") or {}).get("threats", [])
        orisk = {x["threat_id"]: x for x in (_read(input_root / ouc / "risks.json") or {}).get("risks", [])}
        oreq = (_content(_read(out_root / ouc / "requirements.json")) or {}).get("requirements", [])
        for a in oa:
            mine = names.get(_norm(a.get("name")))
            if not mine:
                continue
            ths = [t for t in ot if a["id"] in (t.get("asset_ids") or [])]
            tid_set = {t["id"] for t in ths}
            out.append({"usecase_id": ouc, "asset_id": a["id"], "name": a.get("name"), "same_as": mine["id"],
                        "attributes": a.get("attributes") or [],
                        "attributes_differ": sorted(a.get("attributes") or []) != sorted(mine["attributes"]),
                        "threats": [{"id": t["id"], "scenario": t.get("scenario"), "stride": t.get("stride"),
                                     "risk_level": (orisk.get(t["id"]) or {}).get("risk_level"),
                                     "treatment": (orisk.get(t["id"]) or {}).get("treatment")} for t in ths],
                        "requirements": [{"id": x["id"], "text": _clip(x.get("requirement"), 200),
                                          "status": x.get("status")}
                                         for x in oreq if tid_set & set(x.get("source_threats") or [])],
                        "has_run": bool(oreq)})
    return out
