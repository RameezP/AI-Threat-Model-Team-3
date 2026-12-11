"""Loader tests — one or more per pitfall in the task brief §3. No model, no database."""

from __future__ import annotations

import hashlib
import json
import pathlib

import pytest

from loader.build import build
from loader.errors import LoaderError
from loader.team1_source import ApiSource

from . import synth

TEAM3 = pathlib.Path(__file__).resolve().parents[2]


def _read(p: pathlib.Path):
    return json.loads(p.read_text(encoding="utf-8"))


def _rewrite(path: pathlib.Path, fn) -> None:
    obj = _read(path)
    fn(obj)
    path.write_text(json.dumps(obj), encoding="utf-8")


@pytest.fixture
def world(tmp_path):
    return tmp_path, synth.make_world(tmp_path)


def run(cfg, root, **kw):
    return build(cfg, base_dir=root, **kw)


# ── Pitfall 1: ids repeat across use cases ──────────────────────────

def test_ids_are_qualified_per_usecase_and_originals_kept(world):
    root, cfg = world
    run(cfg, root)
    for uc in ("UC-01", "UC-02"):
        assets = _read(root / "out" / uc / "assets.json")["assets"]
        assert [a["id"] for a in assets] == ["AS-1", "AS-2", "AS-3"]
        assert [a["qid"] for a in assets] == [f"{uc}/AS-1", f"{uc}/AS-2", f"{uc}/AS-3"]
        threats = _read(root / "out" / uc / "threats.json")["threats"]
        assert threats[0]["id"] == "T1" and threats[0]["qid"] == f"{uc}/T1"
        assert threats[0]["asset_qids"] == [f"{uc}/AS-1"]
        risks = _read(root / "out" / uc / "risks.json")["risks"]
        assert risks[0]["threat_qid"] == f"{uc}/T1"


def test_each_usecase_loaded_separately(world):
    root, cfg = world
    run(cfg, root)
    m1, m2 = (_read(root / "out" / uc / "manifest.json") for uc in ("UC-01", "UC-02"))
    assert m1["usecase_id"] == "UC-01" and m2["usecase_id"] == "UC-02"
    assert m1["sources"]["team2_export"].endswith("P_UC-01")


# ── Pitfall 2: treatments other than Reduce ─────────────────────────

@pytest.mark.parametrize("treatment", ["Share", "Retain", "Avoid"])
def test_non_reduce_treatments_accepted(tmp_path, treatment):
    cfg = synth.make_world(tmp_path, treatments={"UC-01": ["Reduce", treatment], "UC-02": ["Reduce"]})
    run(cfg, tmp_path)
    risks = _read(tmp_path / "out" / "UC-01" / "risks.json")["risks"]
    assert [r["treatment"] for r in risks] == ["Reduce", treatment]


def test_unknown_treatment_refused(tmp_path):
    cfg = synth.make_world(tmp_path, treatments={"UC-01": ["Mitigate"], "UC-02": ["Reduce"]})
    with pytest.raises(LoaderError, match="treatment 'Mitigate'"):
        run(cfg, tmp_path)


def test_reduce_without_compliance_is_a_finding(tmp_path):
    cfg = synth.make_world(tmp_path, treatments={"UC-01": ["Reduce", "Reduce"], "UC-02": ["Reduce"]})
    run(cfg, tmp_path)
    f = {x["code"]: x for x in _read(tmp_path / "out" / "UC-01" / "manifest.json")["findings"]}
    assert f["reduce_without_compliance"]["ids"] == ["UC-01/T2"]


# ── Pitfall 3: severity is empty — never invented ───────────────────

def test_missing_severity_flagged_not_invented(world):
    root, cfg = world
    run(cfg, root)
    assets = _read(root / "out" / "UC-01" / "assets.json")["assets"]
    assert all(ds.get("severity") is None for a in assets for ds in a["damage_scenarios"])
    f = {x["code"]: x for x in _read(root / "out" / "UC-01" / "manifest.json")["findings"]}
    assert f["asset_severity_missing"]["ids"] == ["UC-01/AS-1", "UC-01/AS-2", "UC-01/AS-3"]


# ── Pitfall 4: orphans are reported, not fixed ──────────────────────

def test_orphan_asset_reported_and_kept(world):
    root, cfg = world
    run(cfg, root)
    f = {x["code"]: x for x in _read(root / "out" / "UC-01" / "manifest.json")["findings"]}
    assert f["asset_without_threat"]["ids"] == ["UC-01/AS-3"]
    assert len(_read(root / "out" / "UC-01" / "assets.json")["assets"]) == 3


def test_threat_on_unknown_asset_is_a_finding(world):
    root, cfg = world
    _rewrite(root / "t2" / "P_UC-01" / "threats.json",
             lambda d: d["threats"][0].update(asset_ids=["AS-99"]))
    run(cfg, root)
    f = {x["code"]: x for x in _read(root / "out" / "UC-01" / "manifest.json")["findings"]}
    assert f["threat_targets_unknown_asset"]["ids"] == ["UC-01/AS-99"]


# ── Pitfall 5: two audit chains, verified separately ────────────────

def test_both_chains_verified_and_kept_apart(world):
    root, cfg = world
    run(cfg, root)
    a1 = _read(root / "out" / "UC-01" / "audit_team1.json")
    a2 = _read(root / "out" / "UC-01" / "audit_team2.json")
    assert a1["verification"]["ok"] and a1["verification"]["team"] == "team1"
    assert a2["verification"]["ok"] and a2["verification"]["team"] == "team2"
    assert a2["export_membership"] == {"exported_entries": 1, "found_in_verified_chain": 1,
                                       "missing_seqs": [], "ok": True}
    assert not ({e.get("entry_hash") for e in a1["entries"]} & {e.get("entry_hash") for e in a2["entries"]})


def test_tampered_team1_entry_stops_loading(world):
    root, cfg = world
    path = pathlib.Path(cfg["team1"]["session_dir"]) / "audit_trail.json"
    _rewrite(path, lambda d: d["entries"][1].update(actor="Mallory"))
    with pytest.raises(LoaderError, match="team1 audit chain failed.*seq 2"):
        run(cfg, root)


def test_broken_chain_recorded_when_allowed(tmp_path):
    noise = [{"event_type": "clarification_asked", "actor": "agent", "artefact_type": None,
              "artefact_id": None, "detail": {}} for _ in range(2)]
    cfg, root = synth.make_world(tmp_path, audit_extra=noise), tmp_path
    path = pathlib.Path(cfg["team1"]["session_dir"]) / "audit_trail.json"
    _rewrite(path, lambda d: d["entries"].pop(-2))  # delete a middle, non-approval entry
    run(cfg, root, allow_broken_chain=True)
    m = _read(root / "out" / "UC-01" / "manifest.json")
    assert m["audit_chains"]["team1"]["ok"] is False
    assert m["audit_chains"]["team2"]["ok"] is True


def test_tampered_team2_state_stops_loading(world):
    root, cfg = world
    _rewrite(root / "SCRS.json", lambda d: d["audit_log"][0].update(action="approve"))
    with pytest.raises(LoaderError, match="team2 audit chain failed"):
        run(cfg, root)


def test_team2_export_entry_not_in_chain_stops_loading(world):
    root, cfg = world
    _rewrite(root / "t2" / "P_UC-02" / "audit_trail.json",
             lambda d: d["entries"][0].update(entry_hash="f" * 64))
    with pytest.raises(LoaderError, match="not in Team 2's verified chain"):
        run(cfg, root)


# ── Approved inputs only ────────────────────────────────────────────

def test_unapproved_team1_artefact_refused(world):
    root, cfg = world
    path = pathlib.Path(cfg["team1"]["session_dir"]) / "audit_trail.json"
    path.write_text(json.dumps({"entries": synth.team1_audit(["UC-01"])}), encoding="utf-8")
    with pytest.raises(LoaderError, match="no human_approval .* usecase UC-02 v1"):
        run(cfg, root)


def test_newer_approved_version_means_stale_export(tmp_path):
    cfg = synth.make_world(tmp_path, audit_extra=[
        {"event_type": "human_approval", "actor": "R", "artefact_type": "asset", "artefact_id": "x",
         "detail": {"version": 2, "usecase_id": "UC-01"}}])
    with pytest.raises(LoaderError, match="stale"):
        run(cfg, tmp_path)


def test_rejection_after_approval_refused(tmp_path):
    cfg = synth.make_world(tmp_path, audit_extra=[
        {"event_type": "human_rejection", "actor": "R", "artefact_type": "diagram", "artefact_id": "x",
         "detail": {"version": 1, "usecase_id": "UC-02"}}])
    with pytest.raises(LoaderError, match="rejected after approval"):
        run(cfg, tmp_path)


def test_api_source_refuses_pending_artefact():
    def fetch(url):
        if url.endswith("/audit"):
            return {"entries": [], "verification": {"summary": "x"}}
        return {"artefact": {"approval_status": "pending", "version": 1, "content": {"id": "ITEM-01"}}}
    with pytest.raises(LoaderError, match="not approved"):
        ApiSource("http://localhost:8000", "s", fetch=fetch).load(["UC-01"])


# ── Consistency between teams ───────────────────────────────────────

def test_stale_team2_baseline_is_a_finding(tmp_path):
    cfg = synth.make_world(tmp_path, team1_versions_in_team2={"asset": 2, "usecase": 1, "diagram": 1,
                                                              "item_definition": 1})
    run(cfg, tmp_path)
    f = {x["code"]: x for x in _read(tmp_path / "out" / "UC-01" / "manifest.json")["findings"]}
    assert f["stale_team2_baseline"]["severity"] == "error"


def test_session_mismatch_refused(world):
    root, cfg = world
    for name in ("threats.json", "risks.json", "compliance.json"):
        _rewrite(root / "t2" / "P_UC-01" / name, lambda d: d.update(session_id="other"))
    with pytest.raises(LoaderError, match="is not Team 1's"):
        run(cfg, root)


def test_team2_missing_field_named_in_error(world):
    root, cfg = world
    _rewrite(root / "t2" / "P_UC-01" / "risks.json", lambda d: d["risks"][0].pop("risk_level"))
    with pytest.raises(LoaderError, match=r"missing field\(s\) \['risk_level'\]"):
        run(cfg, root)


def test_versions_merge_both_teams(world):
    root, cfg = world
    run(cfg, root)
    assert _read(root / "out" / "UC-01" / "versions.json") == {
        "item_definition": 1, "usecase": 1, "diagram": 1, "asset": 1, "threat": 2, "risk": 2, "compliance": 2}


def test_manifest_hashes_match_files(world):
    root, cfg = world
    run(cfg, root)
    d = root / "out" / "UC-01"
    m = _read(d / "manifest.json")
    assert len(m["files_sha256"]) == 10
    for name, digest in m["files_sha256"].items():
        assert hashlib.sha256((d / name).read_bytes()).hexdigest() == digest


# ── The real demo data (skipped when not on this machine) ───────────

REAL_CFG = TEAM3 / "sources.json"


def _real_available() -> bool:
    if not REAL_CFG.is_file():
        return False
    cfg = _read(REAL_CFG)
    return all(pathlib.Path(p).exists() for p in (cfg["team1"].get("session_dir", "-"),
                                                  cfg["team2"]["export_root"], cfg["team2"]["state_file"]))


@pytest.mark.skipif(not _real_available(), reason="demo data not on this machine")
def test_real_demo_data(tmp_path):
    cfg = _read(REAL_CFG) | {"output_root": str(tmp_path)}
    summary = build(cfg, base_dir=TEAM3)
    assert {uc: s["counts"]["assets"] for uc, s in summary.items()} == {"UC-01": 21, "UC-02": 15, "UC-03": 19}
    for uc, s in summary.items():
        assert s["counts"]["threats"] == s["counts"]["risks"] == s["counts"]["compliance"] == 10
        assert s["team1_chain"] == "chain intact across 100 entries"
        assert s["team2_chain"].startswith("chain intact across 123 entries")
        assert s["team2_export_in_chain"] == "41/41"
    assert summary["UC-01"]["findings"]["asset_without_threat"] == 11
