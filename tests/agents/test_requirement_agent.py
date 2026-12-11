"""Requirements Agent — deterministic mode (no model) and the model boundary with a scripted reply."""

from __future__ import annotations

import copy
import json
import pathlib

import pytest

from app.agents.requirement_agent import CONFIDENCE_CEILING, RequirementAgent

TEAM3 = pathlib.Path(__file__).resolve().parents[2]
INPUT = TEAM3 / "input" / "smart_door_lock"


def load(uc: str) -> dict:
    d = INPUT / uc
    r = lambda n: json.loads((d / n).read_text(encoding="utf-8"))  # noqa: E731
    return {"session_id": "s", "usecase": r("usecase.json"), "assets": r("assets.json"), "threats": r("threats.json"),
            "risks": r("risks.json"), "compliance": r("compliance.json"), "versions": r("versions.json")}


def mini(treatments=("Reduce",), with_mapping=True) -> dict:
    """Small synthetic input: one threat per treatment, each on its own asset."""
    threats, risks, maps, assets = [], [], [], []
    for i, tr in enumerate(treatments, start=1):
        assets.append({"id": f"AS-{i}", "name": f"asset {i}"})
        threats.append({"id": f"T{i}", "scenario": f"Scenario {i}", "attack_vector": "BLE link",
                        "stride": ["T"], "asset_ids": [f"AS-{i}"],
                        "references": [{"source": "CAPEC", "reference_id": "CAPEC-94"}], "citation": "CAPEC-94: x"})
        risks.append({"threat_id": f"T{i}", "risk_id": f"RISK-{i}", "risk_level": "High", "treatment": tr,
                      "residual_risk": "Low"})
        if with_mapping and tr == "Reduce":
            maps.append({"threat_id": f"T{i}", "required_resistance": "Resistant to Moderate attackers",
                         "jil_attack_potential": "High", "sesip_level": "SESIP 4", "cc_eal": "EAL4+",
                         "assurance_component": "AVA_VAN.4", "rule_id": "CR-1"})
    return {"session_id": "s", "usecase": {"id": "UC-01"}, "assets": {"assets": assets},
            "threats": {"threats": threats}, "risks": {"risks": risks}, "compliance": {"mappings": maps},
            "versions": {"asset": 1, "threat": 3, "risk": 4, "compliance": 5}}


needs_input = pytest.mark.skipif(not INPUT.is_dir(), reason="run `python -m loader` first")


# ── real demo data ──────────────────────────────────────────────────

@needs_input
@pytest.mark.parametrize("uc", ["UC-01", "UC-02", "UC-03"])
def test_one_requirement_per_approved_threat_with_valid_links(uc):
    inp = load(uc)
    rec = RequirementAgent(use_llm=False).run(**inp)
    threats = {t["id"]: t for t in inp["threats"]["threats"]}
    risks = {r["threat_id"]: r for r in inp["risks"]["risks"]}
    maps = {m["threat_id"]: m for m in inp["compliance"]["mappings"]}
    assets = {a["id"] for a in inp["assets"]["assets"]}

    assert len(rec.requirements) == len(threats) == 10
    assert [r.id for r in rec.requirements] == [f"SR-{i:02d}" for i in range(1, 11)]
    assert [r.source_threats[0] for r in rec.requirements] == [f"T{i}" for i in range(1, 11)]
    for r in rec.requirements:
        tid = r.source_threats[0]
        assert set(r.assets) == set(threats[tid]["asset_ids"]) <= assets
        assert r.risk_ids == [risks[tid]["risk_id"]]
        assert r.risk_level == risks[tid]["risk_level"] and r.treatment == "Reduce"
        assert r.residual_risk == risks[tid]["residual_risk"]
        # standards levels copied verbatim, never re-derived
        for f in ("required_resistance", "sesip_level", "cc_eal", "assurance_component", "jil_attack_potential"):
            assert getattr(r, f) == maps[tid][f]
        assert r.sesip_level in r.requirement and r.cc_eal in r.requirement
        assert r.status == "proposed" and r.needs_review
        assert " shall " in r.requirement and "TODO" not in r.requirement + r.verification
        assert r.kb_citation.reference_id == threats[tid]["references"][0]["reference_id"]
        assert r.qid == f"{uc}/{r.id}" and r.threat_qids == [f"{uc}/{tid}"]
        assert 0 < r.confidence <= CONFIDENCE_CEILING
    assert rec.untreated_threats == [] and rec.rejected == []
    assert rec.confidence == CONFIDENCE_CEILING
    assert (rec.threat_version, rec.risk_version, rec.compliance_version) == (10, 10, 10)


@needs_input
def test_deterministic_without_a_model():
    a = RequirementAgent(use_llm=False)
    a.reset_calls()
    r1 = a.run(**load("UC-01")).model_dump(mode="json", exclude={"created_at"})
    r2 = a.run(**load("UC-01")).model_dump(mode="json", exclude={"created_at"})
    assert r1 == r2
    assert a.audit_meta()["llm_calls"] == 0


@needs_input
def test_same_local_ids_in_two_usecases_stay_apart():
    r1 = RequirementAgent(use_llm=False).run(**load("UC-01"))
    r2 = RequirementAgent(use_llm=False).run(**load("UC-02"))
    assert r1.requirements[0].id == r2.requirements[0].id == "SR-01"
    assert r1.requirements[0].qid != r2.requirements[0].qid
    assert r1.requirements[0].asset_qids[0].startswith("UC-01/")


# ── treatments ──────────────────────────────────────────────────────

def test_every_treatment_gets_a_requirement_of_its_type():
    rec = RequirementAgent(use_llm=False).run(**mini(("Reduce", "Share", "Retain", "Avoid")))
    assert [r.requirement_type for r in rec.requirements] == [
        "security_control", "risk_sharing", "risk_acceptance", "risk_avoidance"]
    reduce, share, retain, avoid = rec.requirements
    assert "SESIP 4" in reduce.requirement and "AVA_VAN.4" in reduce.verification
    for r in (share, retain, avoid):
        assert r.sesip_level is None and "SESIP" not in r.requirement  # no resistance for non-Reduce
        assert " shall " in r.requirement and r.completeness["resistance_present"]
    assert any("shared risk of T2" in q.question for q in rec.open_questions)


def test_reduce_without_resistance_mapping_is_incomplete_and_asked():
    rec = RequirementAgent(use_llm=False).run(**mini(("Reduce",), with_mapping=False))
    r = rec.requirements[0]
    assert r.completeness["resistance_present"] is False
    assert r.confidence < CONFIDENCE_CEILING and rec.confidence == 0.0
    assert any(q.field == "SR-01.required_resistance" for q in rec.open_questions)


# ── refusing what cannot be traced ──────────────────────────────────

def test_requirement_citing_unknown_asset_is_refused():
    inp = mini(("Reduce", "Reduce"))
    inp["threats"]["threats"][1]["asset_ids"] = ["AS-99"]
    rec = RequirementAgent(use_llm=False).run(**inp)
    assert [r.source_threats for r in rec.requirements] == [["T1"]]
    assert rec.rejected[0].threat_id == "T2" and "AS-99" in rec.rejected[0].reason
    assert rec.untreated_threats == ["T2"]


def test_threat_without_risk_is_untreated_not_invented():
    inp = mini(("Reduce", "Reduce"))
    inp["risks"]["risks"].pop()
    rec = RequirementAgent(use_llm=False).run(**inp)
    assert len(rec.requirements) == 1 and rec.untreated_threats == ["T2"]
    assert any(q.field == "risks[T2]" for q in rec.open_questions)
    assert rec.confidence == pytest.approx(CONFIDENCE_CEILING / 2)


def test_unknown_treatment_is_refused():
    inp = mini(("Reduce",))
    inp["risks"]["risks"][0]["treatment"] = "Mitigate"
    rec = RequirementAgent(use_llm=False).run(**inp)
    assert rec.requirements == [] and "Mitigate" in rec.rejected[0].reason


# ── the model boundary, with a scripted model ───────────────────────

def scripted(reply):
    class Scripted(RequirementAgent):
        def _json(self, *args, **kwargs):
            if isinstance(reply, Exception):
                raise reply
            return reply
    a = Scripted(use_llm=True)
    a.reset_calls()
    return a


def test_model_wording_used_and_resistance_still_appended_by_code():
    a = scripted({"requirement": "The asset 1 firmware shall be signature-checked before every boot.",
                  "verification": "Test: boot a modified image over the BLE link; boot must be refused."})
    r = a.run(**mini(("Reduce",))).requirements[0]
    assert r.wording_source == "llm"
    assert r.requirement.startswith("The asset 1 firmware shall")
    assert r.requirement.endswith("assurance: SESIP 4, EAL4+, AVA_VAN.4).")


@pytest.mark.parametrize("reply,reason", [
    ({"requirement": "Block CAPEC-999 attacks on the asset; it shall be safe.", "verification": "Test."},
     "identifiers not in the facts"),
    ({"requirement": "The asset should be protected against tampering always.", "verification": "Test."},
     "no 'shall'"),
    ({"requirement": "The asset shall comply with clause 9.5 of the standard here.", "verification": "Test."},
     "clause"),
    ({"requirement": "", "verification": ""}, "empty"),
])
def test_bad_model_wording_falls_back_to_template_with_reason(reply, reason):
    r = scripted(reply).run(**mini(("Reduce",))).requirements[0]
    assert r.wording_source == "template" and reason in r.wording_note
    assert r.requirement.startswith("The integrity and authenticity of the asset 1 shall")


def test_model_failure_keeps_the_requirement():
    r = scripted(RuntimeError("ollama down")).run(**mini(("Reduce",))).requirements[0]
    assert r.wording_source == "template" and "RuntimeError" in r.wording_note


def test_ai_is_the_default_and_can_be_switched_off(monkeypatch):
    monkeypatch.delenv("TEAM3_USE_LLM", raising=False)
    assert RequirementAgent().use_llm is True
    monkeypatch.setenv("TEAM3_USE_LLM", "0")
    assert RequirementAgent().use_llm is False


def test_input_dicts_not_mutated():
    inp = mini(("Reduce", "Share"))
    before = copy.deepcopy(inp)
    RequirementAgent(use_llm=False).run(**inp)
    assert inp == before


def test_template_kept_next_to_ai_wording():
    good = {"requirement": "Asset 1 shall reject any modified message received over the BLE link.",
            "verification": "Send modified messages over the BLE link and check each one is rejected."}
    ai = scripted(good).run(**mini(("Reduce",))).requirements[0]
    assert ai.wording_source == "llm", ai.wording_note
    assert ai.requirement.startswith(good["requirement"]) and ai.template_text
    assert ai.template_text != ai.requirement and "resistant to" in ai.template_text   # same resistance clause
    plain = RequirementAgent(use_llm=False).run(**mini(("Reduce",))).requirements[0]
    assert plain.template_text == "" and ai.template_text == plain.requirement
