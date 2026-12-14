"""
Assemble one input folder per use case and its manifest.

Writes ``<output_root>/<UC>/``:
  item_definition.json  usecase.json  diagrams.json  assets.json      (Team 1, approved content)
  threats.json  risks.json  compliance.json                           (Team 2, parsed by team2_format)
  versions.json                                                       (Team 1 versions + Team 2 versions)
  audit_team1.json  audit_team2.json                                  (each chain verified separately)
  manifest.json                                                       (provenance, hashes, checks, findings)

Hard errors (LoaderError) for inputs that cannot be trusted: missing/unapproved
artefacts, malformed records, session or use-case mismatch, a broken audit chain.
Data findings that the agents must report (orphans, missing severities, stale
baselines, dangling links) are recorded in the manifest, never "fixed".
"""

from __future__ import annotations

import copy
import hashlib
import json
import pathlib
from datetime import datetime, timezone
from typing import Optional

from . import chains, team2_format
from .errors import LoaderError
from .ids import qid
from .team1_source import ApiSource, DbSource, ExportSource, Team1Bundle

LOADER_VERSION = "loader-v1"
TEAM1_VERSION_KEYS = ("item_definition", "usecase", "diagram", "asset")


def _dump(path: pathlib.Path, obj) -> str:
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _finding(code: str, severity: str, message: str, ids: Optional[list[str]] = None) -> dict:
    return {"code": code, "severity": severity, "message": message, "ids": ids or []}


def team1_source_from_config(cfg: dict):
    t1 = cfg["team1"]
    if t1["kind"] == "export":
        return ExportSource(t1["session_dir"])
    if t1["kind"] == "api":
        return ApiSource(t1["base_url"], t1["session_id"])
    if t1["kind"] == "db":
        return DbSource(t1.get("container", "team3_demo_db"), t1["session_id"])
    raise LoaderError(f"team1.kind must be 'export', 'api' or 'db', got {t1['kind']!r}")


def cross_checks(uc: str, t1: Team1Bundle, t2: team2_format.Team2UseCase) -> list[dict]:
    """Consistency between Team 1 and Team 2 for one use case. Findings only — nothing is changed."""
    out: list[dict] = []
    assets = t1.usecases[uc]["assets"]["assets"]
    asset_ids = [a["id"] for a in assets]
    threats = t2.threats["threats"]
    threat_ids = {t["id"] for t in threats}
    risk_by_threat = {r["threat_id"]: r for r in t2.risks["risks"]}
    mapped = {m["threat_id"] for m in t2.compliance["mappings"]}

    # Team 2 must have built against the versions Team 1 approved.
    t1v = t1.versions[uc]
    for key in TEAM1_VERSION_KEYS:
        if t2.versions.get(key) != t1v[key]:
            out.append(_finding("stale_team2_baseline", "error",
                                f"Team 2 built against {key} v{t2.versions.get(key)}, Team 1's approved {key} is v{t1v[key]}",
                                [qid(uc, key)]))
    if t2.threats.get("asset_version") not in (None, t1v["asset"]):
        out.append(_finding("stale_team2_baseline", "error",
                            f"threats.json asset_version={t2.threats.get('asset_version')}, Team 1 asset is v{t1v['asset']}",
                            [qid(uc, "asset")]))

    unknown = sorted({a for t in threats for a in t["asset_ids"] if a not in asset_ids})
    if unknown:
        out.append(_finding("threat_targets_unknown_asset", "error",
                            "Threats target asset ids that are not in Team 1's approved asset table",
                            [qid(uc, a) for a in unknown]))
    for name, recs in (("risk", t2.risks["risks"]), ("compliance", t2.compliance["mappings"])):
        dangling = [r["threat_id"] for r in recs if r["threat_id"] not in threat_ids]
        if dangling:
            out.append(_finding(f"{name}_for_unknown_threat", "error",
                                f"{name} records cite threats that are not in threats.json",
                                [qid(uc, t) for t in dangling]))
    no_risk = sorted(threat_ids - set(risk_by_threat), key=lambda s: int(s[1:]))
    if no_risk:
        out.append(_finding("threat_without_risk", "warning", "Approved threats with no risk record",
                            [qid(uc, t) for t in no_risk]))
    reduce_unmapped = sorted((t for t, r in risk_by_threat.items() if r["treatment"] == "Reduce" and t not in mapped),
                             key=lambda s: int(s[1:]))
    if reduce_unmapped:
        out.append(_finding("reduce_without_compliance", "warning",
                            "Risks treated by Reduce with no required-resistance mapping",
                            [qid(uc, t) for t in reduce_unmapped]))

    targeted = {a for t in threats for a in t["asset_ids"]}
    untargeted = [a for a in asset_ids if a not in targeted]
    if untargeted:
        out.append(_finding("asset_without_threat", "info",
                            f"{len(untargeted)} of {len(asset_ids)} assets have no approved threat (orphans to report, not fix)",
                            [qid(uc, a) for a in untargeted]))
    no_sev = [a["id"] for a in assets
              if not any(ds.get("severity") for ds in a.get("damage_scenarios") or [])]
    if no_sev:
        out.append(_finding("asset_severity_missing", "warning",
                            f"{len(no_sev)} of {len(asset_ids)} assets have no damage-scenario severity; "
                            "use Team 2's risk impact, never invent one",
                            [qid(uc, a) for a in no_sev]))
    for p in t2.notes.get("problems") or []:
        out.append(_finding("team2_export_problem", "warning", json.dumps(p, ensure_ascii=False)))
    if t2.notes.get("retired_threat_ids"):
        out.append(_finding("team2_retired_threats", "info", "Retired threat numbers (keep, do not reuse)",
                            [qid(uc, t) for t in t2.notes["retired_threat_ids"]]))
    return out


def _qualify_team1(uc: str, arts: dict) -> dict:
    arts = copy.deepcopy(arts)
    for a in arts["assets"].get("assets", []):
        a["qid"] = qid(uc, a["id"])
    for key in ("entities", "data_flows", "trust_boundaries"):
        for el in arts["diagrams"].get(key) or []:
            if isinstance(el, dict) and "id" in el:
                el["qid"] = qid(uc, el["id"])
    return arts


def resolve_paths(cfg: dict, base_dir: pathlib.Path) -> dict:
    """Relative source paths in sources.json are relative to sources.json's folder, not the current folder."""
    out = json.loads(json.dumps(cfg))
    for section, key in (("team1", "session_dir"), ("team2", "export_root"), ("team2", "state_file")):
        value = out.get(section, {}).get(key)
        if value and not pathlib.Path(value).is_absolute():
            out[section][key] = str((pathlib.Path(base_dir) / value).resolve())
    return out


def build(cfg: dict, base_dir: pathlib.Path, allow_broken_chain: bool = False) -> dict:
    """Load everything and write the per-use-case input folders. Returns a summary per use case."""
    cfg = resolve_paths(cfg, base_dir)
    usecases: list[str] = cfg["usecases"]
    out_root = (base_dir / cfg["output_root"]).resolve()
    t2cfg = cfg["team2"]

    t1 = team1_source_from_config(cfg).load(usecases)

    # ── audit chains: verified once each, kept apart ──
    c1 = chains.verify_team1(t1.audit_entries, t1.session_id, t1.source, t1.audit_claimed)
    full_log = team2_format.load_state_audit_log(t2cfg["state_file"])
    c2 = chains.verify_team2(full_log, f"team2-state:{t2cfg['state_file']}")
    for c in (c1, c2):
        if not c.ok and not allow_broken_chain:
            raise LoaderError(f"{c.team} audit chain failed verification: {c.summary}; first problems: {c.problems[:3]}")

    loaded_at = datetime.now(timezone.utc).isoformat()
    summary: dict[str, dict] = {}
    for uc in usecases:
        folder = pathlib.Path(t2cfg["export_root"]) / f"{t2cfg['project_id']}_{uc}"
        t2 = team2_format.load_usecase(folder, uc)
        if t2.session_id != t1.session_id:
            raise LoaderError(f"{folder}: Team 2 session {t2.session_id!r} is not Team 1's {t1.session_id!r}")
        membership = chains.team2_export_membership(t2.audit["entries"], full_log)
        if not membership["ok"] and not allow_broken_chain:
            raise LoaderError(f"{folder / 'audit_trail.json'}: {len(membership['missing_seqs'])} exported entries are "
                              f"not in Team 2's verified chain (seqs {membership['missing_seqs'][:10]})")

        arts = _qualify_team1(uc, t1.usecases[uc])
        versions = dict(t1.versions[uc]) | {k: t2.versions[k] for k in ("threat", "risk", "compliance")}
        uc_seqs = [e["seq"] for e in t1.audit_entries if (e.get("detail") or {}).get("usecase_id") == uc]

        d = out_root / uc
        d.mkdir(parents=True, exist_ok=True)
        files = {
            "item_definition.json": t1.item_definition,
            "usecase.json": arts["usecase"],
            "diagrams.json": arts["diagrams"],
            "assets.json": arts["assets"],
            "threats.json": t2.threats,
            "risks.json": t2.risks,
            "compliance.json": t2.compliance,
            "versions.json": versions,
            "audit_team1.json": {"team": "team1", "verification": c1.as_dict(), "audit_chain": c1.summary,
                                 "usecase_entry_seqs": uc_seqs, "entries": t1.audit_entries},
            "audit_team2.json": {"team": "team2", "verification": c2.as_dict(), "audit_chain": c2.summary,
                                 "claimed_by_export": t2.audit.get("audit_chain"),
                                 "export_membership": membership, "entries": t2.audit["entries"]},
        }
        hashes = {name: _dump(d / name, obj) for name, obj in files.items()}
        findings = cross_checks(uc, t1, t2)
        manifest = {
            "loader_version": LOADER_VERSION,
            "loaded_at": loaded_at,
            "product": cfg["product"],
            "session_id": t1.session_id,
            "usecase_id": uc,
            "sources": {"team1": t1.source, "team2_export": str(folder), "team2_state": t2cfg["state_file"]},
            "versions": versions,
            "approvals": {"team1": t1.approvals[uc],
                          "team2": {"threats": sorted({t.get("approved_by") for t in t2.threats["threats"]} - {None}),
                                    "risks": sorted({r.get("approved_by") for r in t2.risks["risks"]} - {None}),
                                    "compliance": sorted({m.get("confirmed_by") for m in t2.compliance["mappings"]} - {None})},
                          "policy": cfg.get("approval_policy", "")},
            "audit_chains": {"team1": c1.as_dict(), "team2": c2.as_dict(), "team2_export_membership": membership},
            "counts": {"assets": len(arts["assets"].get("assets", [])),
                       "entities": len(arts["diagrams"].get("entities") or []),
                       "data_flows": len(arts["diagrams"].get("data_flows") or []),
                       "threats": len(t2.threats["threats"]), "risks": len(t2.risks["risks"]),
                       "compliance": len(t2.compliance["mappings"])},
            "findings": findings,
            "files_sha256": hashes,
        }
        _dump(d / "manifest.json", manifest)
        summary[uc] = {"folder": str(d), "counts": manifest["counts"],
                       "findings": {f["code"]: len(f["ids"]) or 1 for f in findings},
                       "team1_chain": c1.summary, "team2_chain": c2.summary,
                       "team2_export_in_chain": f"{membership['found_in_verified_chain']}/{membership['exported_entries']}"}
    return summary
