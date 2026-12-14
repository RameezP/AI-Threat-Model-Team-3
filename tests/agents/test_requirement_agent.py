"""Requirements Agent — deterministic mode (no model) and the model boundary with a scripted reply."""

from __future__ import annotations

import copy
import json
import pathlib

import pytest

from app.agents.kb_context import KnowledgeBase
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

KB = KnowledgeBase({"releases": [{"family": "CAPEC", "version": "3.9"}], "patterns_sha256": "ab" * 32,
                    "patterns": {"CAPEC-94": {
                        "id": "CAPEC-94", "family": "CAPEC", "name": "Adversary in the Middle",
                        "description": "An adversary sits between two parties and relays or changes messages.",
                        "details": {"prerequisites": ["radio range"]},
                        "mitigations": [{"id": "M1041", "name": "Encrypt Sensitive Information",
                                         "description": "Encrypt data in transit."},
                                        {"id": "M0802", "name": "Communication Authenticity",
                                         "description": "Authenticate every message."}]}}})

GOOD_WRITE = {"requirement": "The lock shall accept a command to asset 1 over the BLE link only after verifying a per-message "
                             "authentication code bound to a fresh session key, so that a relayed or altered "
                             "command is completely rejected.",
              "verification": "Test: relay and alter commands over the BLE link; pass if each is rejected.",
              "mitigations_used": ["M0802", "M9999"]}
GOOD_TONE = {"requirement": "The lock shall accept a command to asset 1 over the BLE link only after verifying its message "
                            "authentication code under a fresh session key.",
             "verification": "Test: relay and alter commands over the BLE link; pass if each one is rejected."}


def scripted(*replies, kb=KB):
    """Replies are consumed in order: the write call, then the tone call (plus retries)."""
    queue = list(replies)

    class Scripted(RequirementAgent):
        prompts: list = []

        def _json(self, user_prompt, system_prompt="", **kwargs):
            self.prompts.append((kwargs.get("purpose"), user_prompt))
            reply = queue.pop(0) if queue else RuntimeError("no more scripted replies")
            if isinstance(reply, Exception):
                raise reply
            return reply
    a = Scripted(use_llm=True, kb=kb)
    a.prompts = []
    a.reset_calls()
    return a


def test_model_writes_from_kb_then_tones_down_and_code_appends_resistance():
    a = scripted(GOOD_WRITE, GOOD_TONE)
    rec = a.run(**mini(("Reduce",)))
    r = rec.requirements[0]
    assert [p for p, _ in a.prompts] == ["write", "tone"]
    write_prompt = a.prompts[0][1]
    assert "Adversary in the Middle" in write_prompt and "M0802 Communication Authenticity" in write_prompt
    assert "asset 1" in write_prompt and "BLE link" in write_prompt
    assert r.wording_source == "llm" and "template_text" not in r.model_dump()
    assert r.requirement.startswith(GOOD_TONE["requirement"])
    assert r.requirement.endswith("assurance: SESIP 4, EAL4+, AVA_VAN.4).")       # resistance: code, not model
    assert r.draft_text == GOOD_WRITE["requirement"]                               # the full draft is kept
    assert r.kb_patterns == ["CAPEC-94"] and r.kb_mitigations == ["M0802"]         # M9999 was never offered
    assert "M9999" in r.wording_note and "kb:M0802" in r.evidence
    assert rec.kb_version.startswith("CAPEC 3.9")


@pytest.mark.parametrize("reply,reason", [
    ({"requirement": "Block CAPEC-999 attacks on the asset; it shall be safe.", "verification": "Test."},
     "identifiers"),
    ({"requirement": "The asset shall apply mitigation M0802 to every message.", "verification": "Test."},
     "identifiers"),
    ({"requirement": "The asset should be protected against tampering always.", "verification": "Test."},
     "no 'shall'"),
    ({"requirement": "The asset shall comply with clause 9.5 of the standard here.", "verification": "Test."},
     "clause"),
    ({"requirement": "", "verification": ""}, "empty"),
])
def test_bad_draft_is_retried_then_left_for_a_human(reply, reason):
    a = scripted(reply, reply, reply)
    r = a.run(**mini(("Reduce",))).requirements[0]
    assert [p for p, _ in a.prompts] == ["write", "write", "write"]
    assert "refused by the checks" in a.prompts[1][1] and reason in a.prompts[1][1]
    assert r.wording_source == "failed" and reason in r.wording_note
    assert r.requirement == ""                                                     # no template fallback
    assert r.completeness["verification_present"] is False


def test_retry_can_fix_a_bad_draft():
    bad = {"requirement": "The asset should be fine.", "verification": "Test."}
    a = scripted(bad, GOOD_WRITE, GOOD_TONE)
    r = a.run(**mini(("Reduce",))).requirements[0]
    assert [p for p, _ in a.prompts] == ["write", "write", "tone"] and r.wording_source == "llm"


def test_tone_down_that_overclaims_or_fails_keeps_the_first_draft():
    overclaim = {"requirement": "The asset 1 shall guarantee that relayed commands are completely rejected.",
                 "verification": "Test it."}
    r = scripted(GOOD_WRITE, overclaim, RuntimeError("ollama down")).run(**mini(("Reduce",))).requirements[0]
    assert r.wording_source == "llm" and "tone-down refused" in r.wording_note
    assert r.requirement.startswith(GOOD_WRITE["requirement"])


def test_model_down_leaves_the_requirement_for_a_human():
    r = scripted(RuntimeError("down"), RuntimeError("down"), RuntimeError("down")).run(**mini(("Reduce",))).requirements[0]
    assert r.wording_source == "failed" and "RuntimeError" in r.wording_note
    assert r.source_threats == ["T1"] and r.required_resistance        # links and levels are still there


def test_threat_whose_pattern_is_not_in_the_kb_says_so():
    a = scripted(GOOD_WRITE, GOOD_TONE, kb=KnowledgeBase({"patterns": {}}))
    r = a.run(**mini(("Reduce",))).requirements[0]
    assert "CAPEC-94 are not in the knowledge base" in a.prompts[0][1]
    assert r.kb_patterns == [] and r.kb_mitigations == []


def test_each_treatment_asks_for_its_own_goal():
    a = scripted(*[GOOD_WRITE, GOOD_TONE] * 4)
    a.run(**mini(("Reduce", "Share", "Retain", "Avoid")))
    writes = [u for p, u in a.prompts if p == "write"]
    assert "technical security control" in writes[0] and "who takes responsibility" in writes[1]
    assert "accept this risk" in writes[2] and "removed or permanently disabled" in writes[3]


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


@needs_input
def test_kb_snapshot_covers_the_demo_threats():
    kb = KnowledgeBase.load(TEAM3 / "data" / "kb" / "kb_snapshot.json")
    assert kb is not None, "run `python tools/export_kb.py`"
    for uc in ("UC-01", "UC-02", "UC-03"):
        for t in load(uc)["threats"]["threats"]:
            k = kb.for_threat(t)
            assert k.found or k.missing                       # every citation is either found or reported
            assert len(k.text) < 3000                         # keeps the prompt small for an 8B model


def test_prompt_carries_diagram_flows_item_definition_and_the_owners_reasoning():
    inp = mini(("Reduce",))
    inp["assets"]["assets"][0] |= {"source": {"elements": ["F1#2"]},
                                   "damage_scenarios": [{"scenario": "the door opens"}, {"scenario": "keys leak"}]}
    inp["threats"]["threats"][0]["applicability_reason"] = "Applies because AS-1 relays BLE frames (CAPEC-94)."
    inp["risks"]["risks"][0]["treatment_source"] = "Decided by Dana: add a control on the BLE link."
    diagrams = {"entities": [{"id": "E1", "name": "phone"}, {"id": "P3", "name": "lock firmware"}],
                "data_flows": [{"id": "F1", "source": "E1", "destination": "P3", "protocol": "BLE",
                                "payload_fields": ["unlock command"], "crosses_trust_boundary": True,
                                "security_controls": []}]}
    item = {"in_scope": ["lock firmware", "secure element"], "out_scope": ["home router"],
            "assumptions": ["Phone OS gives secure storage"]}
    a = scripted(GOOD_WRITE, GOOD_TONE)
    a.diagrams, a.item_definition = diagrams, item
    a.run(**inp)
    prompt = a.prompts[0][1]
    assert "phone -> lock firmware over BLE, carries unlock command, crosses a trust boundary" in prompt
    assert "the product contains: lock firmware, secure element" in prompt and "home router" in prompt
    assert "Phone OS gives secure storage" in prompt
    assert "the door opens" in prompt and "keys leak" in prompt
    assert "Applies because relays BLE frames." in prompt and "add a control on the BLE link" in prompt
    assert "AS-1" not in prompt.split("Knowledge base:")[0] and "F1" not in prompt   # ids stripped from facts


def test_requirement_that_does_not_name_its_asset_is_sent_back():
    off = {"requirement": "The smart door lock shall use network segmentation between the cloud and the lock.",
           "verification": "Review the network configuration.", "mitigations_used": []}
    a = scripted(off, GOOD_WRITE, GOOD_TONE)
    r = a.run(**mini(("Reduce",))).requirements[0]
    assert "does not name its asset (asset 1)" in a.prompts[1][1] and r.wording_source == "llm"


def test_prompt_says_mitigations_are_optional_and_gives_the_threat_type_hint():
    a = scripted(GOOD_WRITE, GOOD_TONE)
    a.run(**mini(("Reduce",)))
    assert 'It must name the asset "asset 1"' in a.prompts[0][1]
    assert "For tampering, the usual kind of measure is integrity and authenticity" in a.prompts[0][1]
    from app.agents import team3_prompts as P
    assert "options, not orders" in P.REQ_WRITE_SYSTEM


def test_mitigation_written_with_its_name_is_read_by_id():
    write = dict(GOOD_WRITE, mitigations_used=["M0802 Communication Authenticity"])
    r = scripted(write, GOOD_TONE).run(**mini(("Reduce",))).requirements[0]
    assert r.kb_mitigations == ["M0802"] and "ignored" not in r.wording_note


BASE = {"requirement": "The lock firmware shall verify the signature of the asset 1 received over the BLE link "
                       "before each use.",
        "verification": "Test: alter the asset 1 over the BLE link; pass if the lock firmware rejects it."}


@pytest.mark.parametrize("bad,reason", [
    (dict(BASE, verification="Analyse the BLE link design."), "no pass/fail result"),
    (dict(BASE, verification="Test: review the BLE link; pass if it meets the required security standards."),
     "vague"),
    (dict(BASE, verification="Test: review the BLE link; pass if it is properly implemented."), "vague"),
    (dict(BASE, requirement="The lock firmware shall encrypt the asset 1 with AES-256 before each use."),
     "invents details"),
    (dict(BASE, verification="Test: send 100 commands over the BLE link; pass if all are rejected."),
     "invents details"),
    (dict(BASE, verification="Test: power-cycle the device; pass if it boots."), "does not reproduce the attack"),
    (dict(BASE, requirement="The asset 1 shall verify its own signature over the BLE link before each use."),
     "not a component"),
    (dict(BASE, requirement="The lock firmware shall encrypt the asset 1."), "too thin"),
    (dict(BASE, requirement="The lock firmware shall verify the signature of the asset 1 before each use, always."),
     "at which entry point"),
    (dict(BASE, requirement="The lock firmware shall stop adversary middle attacks on the asset 1 over the BLE link."),
     "attack-pattern wording"),
])
def test_weak_wording_is_sent_back_with_the_reason(bad, reason):
    a = scripted(bad, BASE, BASE)
    a.diagrams = {"entities": [{"id": "P3", "name": "lock firmware", "entity_type": "process"}]}
    r = a.run(**mini(("Reduce",))).requirements[0]
    assert reason in a.prompts[1][1], a.prompts[1][1][-200:]
    assert r.wording_source == "llm" and r.requirement.startswith(BASE["requirement"])


def test_passive_with_the_asset_as_subject_is_fine():
    ok = dict(BASE, requirement="The asset 1 shall be verified by its signature before each use over the BLE link.")
    r = scripted(ok, ok).run(**mini(("Reduce",))).requirements[0]
    assert r.wording_source == "llm" and r.requirement.startswith(ok["requirement"])


def test_confidence_is_high_when_everything_passes_first_time():
    inp = mini(("Reduce",))
    inp["threats"]["threats"][0]["confidence"] = 1.0
    r = scripted(GOOD_WRITE, GOOD_TONE).run(**inp).requirements[0]
    assert r.confidence == CONFIDENCE_CEILING
    assert set(r.confidence_factors) == {"completeness", "inputs", "attempts", "tone_down", "knowledge_base",
                                         "protective_action", "fits_threat_type", "mitigation"}
    assert r.confidence_reasons == ["every check passed on the first attempt"]


def test_confidence_drops_with_retries_refused_tone_down_and_weak_inputs():
    inp = mini(("Reduce",))
    inp["threats"]["threats"][0]["confidence"] = 0.6
    bad = {"requirement": "The asset should be fine.", "verification": "Test."}
    r = scripted(bad, dict(GOOD_WRITE, mitigations_used=[]), RuntimeError("x"), RuntimeError("x")).run(**inp).requirements[0]
    f = r.confidence_factors
    assert f["attempts"] == 0.9 and f["tone_down"] == 0.9 and f["mitigation"] == 0.95 and f["inputs"] == 0.8
    assert r.confidence == round(CONFIDENCE_CEILING * 0.9 * 0.9 * 0.95 * 0.8, 4)
    joined = " | ".join(r.confidence_reasons)
    assert "2 attempts" in joined and "tone-down was refused" in joined and "rated its threat/asset at 0.60" in joined


def test_failed_wording_has_zero_confidence():
    r = scripted(*[RuntimeError("down")] * 3).run(**mini(("Reduce",))).requirements[0]
    assert r.confidence == 0.0 and any("could not write" in x for x in r.confidence_reasons)


def test_requirement_without_a_protective_action_scores_low():
    inp = mini(("Reduce",))
    inp["threats"]["threats"][0]["confidence"] = 1.0
    plain = {"requirement": "The lock shall access the asset 1 over the BLE link to read and update it when asked.",
             "verification": "Test: send a forged command over the BLE link; pass if the lock ignores it."}
    r = scripted(plain, plain).run(**inp).requirements[0]
    assert r.confidence_factors["protective_action"] == 0.6 and r.confidence_factors["fits_threat_type"] == 0.85
    assert r.confidence < 0.5 and any("no protective action" in x for x in r.confidence_reasons)
