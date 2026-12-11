"""Consistency Agent — deterministic checks C1–C11, change impact, and the evidence rule of the model check."""

from __future__ import annotations

import copy
import json
import pathlib

import pytest

from app.agents.consistency_agent import CHECKS, CONFIDENCE_CEILING, ConsistencyAgent
from app.agents.requirement_agent import RequirementAgent
from app.agents.trace_audit_agent import TraceAuditAgent
from loader.team2_format import load_usecase

from .test_trace_audit_agent import INPUT, needs_input, real

TEAM3 = pathlib.Path(__file__).resolve().parents[2]
EDGE = TEAM3 / "fixtures" / "team2_edge_cases"
ASSETS3 = {"assets": [{"id": f"AS-{i}", "name": f"asset {i}", "attributes": ["C", "I", "A", "Auth"],
                       "source": {"elements": [f"DS{i}"]}, "damage_scenarios": [{"severity": "Major"}]}
                      for i in (1, 2, 3)]}


def real_inputs(uc: str) -> dict:
    k, t2 = real(uc)
    d = INPUT / uc
    r = lambda n: json.loads((d / n).read_text(encoding="utf-8"))  # noqa: E731
    trace = TraceAuditAgent(team2_audit=t2).run(**k).model_dump(mode="json")
    return {"session_id": k["session_id"], "item_definition": r("item_definition.json"), "usecase": k["usecase"],
            "diagrams": r("diagrams.json"), "assets": k["assets"], "threats": k["threats"], "risks": k["risks"],
            "compliance": k["compliance"], "requirements": k["requirements"], "traceability": trace,
            "versions": k["versions"]}


def diagram3() -> dict:
    return {"version": 1, "usecase_version": 1, "item_definition_version": 1,
            "entities": [{"id": "E1", "entity_type": "external_entity", "name": "user", "trust_boundary": "External"},
                         {"id": "P1", "entity_type": "process", "name": "app", "trust_boundary": "TB1"}]
            + [{"id": f"DS{i}", "entity_type": "data_store", "name": f"store {i}", "trust_boundary": "TB1"}
               for i in (1, 2, 3)],
            "data_flows": [{"id": "F1", "name": "login", "source": "E1", "destination": "P1",
                            "from_boundary": "External", "to_boundary": "TB1", "payload_fields": []}],
            "trust_boundaries": [{"id": "TB1", "members": ["P1", "DS1", "DS2", "DS3"]},
                                 {"id": "External", "members": ["E1"]}]}


def edge_inputs(folder: str = "edge_set") -> dict:
    """Team 2's edge cases (Share/Retain/Avoid, threat without risk, Reduce without resistance, 2-asset threat)."""
    t2 = load_usecase(EDGE / folder / "UC-01", "UC-01")
    versions = dict(t2.versions) | {"requirement": 1}
    base = {"session_id": "edge", "usecase": {"id": "UC-01", "version": 1, "item_definition_version": 1},
            "assets": copy.deepcopy(ASSETS3), "threats": t2.threats, "risks": t2.risks, "compliance": t2.compliance}
    reqs = RequirementAgent(use_llm=False).run(**base, versions=versions).model_dump(mode="json")
    trace = TraceAuditAgent().run(**base, requirements=reqs, versions=versions, audit_trail=[],
                                  audit_chain="").model_dump(mode="json")
    return base | {"item_definition": {"assumptions": [], "out_scope": []}, "diagrams": diagram3(),
                   "requirements": reqs, "traceability": trace, "versions": versions}


def run(inp: dict, **kw):
    return ConsistencyAgent(use_llm=False, **kw).run(**inp)


def by_check(rep, check):
    return [i for i in rep.issues if i.check == check]


# ── real demo data ──────────────────────────────────────────────────

@needs_input
@pytest.mark.parametrize("uc,orphans,flows", [("UC-01", 11, 6), ("UC-02", 5, 3), ("UC-03", 9, 5)])
def test_real_usecases(uc, orphans, flows):
    rep = run(real_inputs(uc))
    assert all(c.ran for c in rep.checks) and rep.confidence == CONFIDENCE_CEILING
    assert len(by_check(rep, "C1")) == orphans
    assert len(by_check(rep, "C5")) == flows
    assert not by_check(rep, "C4") and not by_check(rep, "C6") and not by_check(rep, "C9") and not by_check(rep, "C10")
    # pitfall 3: severity is empty everywhere -> reported, never invented
    sev = by_check(rep, "C11")
    assert len(sev) == 1 and sev[0].kind == "missing_data" and "severity" in sev[0].evidence
    # every issue cites qualified ids and evidence
    assert all(i.affected_ids and all(a.startswith(f"{uc}/") for a in i.affected_ids) and i.evidence for i in rep.issues)
    assert [i.id for i in rep.issues] == [f"CI-{n:02d}" for n in range(1, len(rep.issues) + 1)]


@needs_input
def test_real_uc02_payloads_not_assets():
    rep = run(real_inputs("UC-02"))
    refs = {a for i in by_check(rep, "C3") for a in i.affected_ids}
    assert {"UC-02/F1#2", "UC-02/F4#2", "UC-02/F4#3"} <= refs           # guest ID, OTA signature, version
    assert all(i.elements for i in by_check(rep, "C3"))


@needs_input
def test_real_attribute_contradiction_names_both_sides():
    rep = run(real_inputs("UC-01"))
    c7 = {tuple(i.affected_ids) for i in by_check(rep, "C7")}
    assert ("UC-01/T4", "UC-01/AS-17") in c7 and ("UC-01/T9", "UC-01/AS-9") in c7


# ── each check on targeted inputs ───────────────────────────────────

def test_edge_set_share_retain_avoid_and_gaps():
    rep = run(edge_inputs())
    c1 = {(i.affected_ids[0], i.severity) for i in by_check(rep, "C1")}
    assert ("UC-01/T4", "high") in c1                                   # threat without risk
    assert ("UC-01/T5", "high") in c1                                   # Reduce without resistance
    assert not [i for i in by_check(rep, "C2")]                         # Share/Retain/Avoid got requirements
    assert {r["requirement_type"] for r in rep_reqs(edge_inputs())} >= {"risk_sharing", "risk_acceptance",
                                                                         "risk_avoidance"}


def rep_reqs(inp):
    return inp["requirements"]["requirements"]


def test_untreated_threat_by_level():
    inp = edge_inputs()
    inp["requirements"] = copy.deepcopy(inp["requirements"])
    inp["requirements"]["requirements"] = [r for r in rep_reqs(inp) if r["source_threats"] != ["T1"]]
    rep = run(inp)
    c2 = by_check(rep, "C2")
    assert len(c2) == 1 and c2[0].affected_ids == ["UC-01/T1"] and c2[0].kind == "untreated_threat"


def test_missing_data_store_and_payload():
    inp = edge_inputs()
    inp["diagrams"]["entities"].append({"id": "DS4", "entity_type": "data_store", "name": "logs", "trust_boundary": "TB1"})
    inp["diagrams"]["data_flows"][0]["payload_fields"] = ["password"]
    rep = run(inp)
    c3 = {(i.affected_ids[0], i.severity) for i in by_check(rep, "C3")}
    assert c3 == {("UC-01/DS4", "high"), ("UC-01/F1#1", "medium")}


def test_excluded_elements_are_not_missing():
    inp = edge_inputs()
    inp["diagrams"]["entities"].append({"id": "DS4", "entity_type": "data_store", "name": "logs"})
    inp["assets"]["excluded"] = [{"element": "DS4", "name": "logs", "reason": "no secrets"}]
    assert not by_check(run(inp), "C3")


def test_broken_asset_reference():
    inp = edge_inputs()
    inp["assets"]["assets"][0]["source"] = {"elements": ["DS9", "F1#4"]}
    c4 = by_check(run(inp), "C4")
    assert len(c4) == 1 and "DS9" in c4[0].description and "F1#4" in c4[0].description and c4[0].severity == "high"


def test_unthreatened_boundary_flow():
    inp = edge_inputs()
    inp["assets"]["assets"].append({"id": "AS-4", "name": "token", "attributes": ["C"],
                                    "source": {"elements": ["F1#1"]}, "damage_scenarios": [{"severity": "Major"}]})
    inp["diagrams"]["data_flows"][0]["payload_fields"] = ["token"]
    c5 = by_check(run(inp), "C5")
    assert len(c5) == 1 and c5[0].affected_ids == ["UC-01/AS-4"] and c5[0].elements == ["UC-01/F1"]


def test_diagram_integrity():
    inp = edge_inputs()
    inp["diagrams"]["entities"][1]["trust_boundary"] = "TB2"            # P1 listed as member of TB1
    inp["diagrams"]["data_flows"].append({"id": "F2", "name": "x", "source": "P1", "destination": "P9"})
    kinds = sorted((i.kind, i.affected_ids[0]) for i in by_check(run(inp), "C6"))
    assert ("broken_reference", "UC-01/F2") in kinds and ("contradiction", "UC-01/P1") in kinds
    assert ("contradiction", "UC-01/F1") in kinds                       # F1 says to_boundary TB1, P1 now TB2


def test_attribute_vs_stride():
    inp = edge_inputs()
    t = rep_threat(inp)
    inp["assets"]["assets"] = [a | {"attributes": ["I"]} if a["id"] in t["asset_ids"] else a
                               for a in inp["assets"]["assets"]]
    c7 = by_check(run(inp), "C7")
    assert c7 and all(i.kind == "contradiction" for i in c7)


def rep_threat(inp):
    return next(t for t in inp["threats"]["threats"] if "I" in t.get("stride", []))


def test_risk_record_coherence():
    inp = edge_inputs()
    inp["risks"] = copy.deepcopy(inp["risks"])
    r = inp["risks"]["risks"][0]
    r |= {"risk_level": "Low", "residual_risk": "High", "computed_risk_level": "Medium", "adjusted": False}
    rep = run(inp)
    descs = " ".join(i.description for i in by_check(rep, "C8"))
    assert "above its risk" in descs and "not marked as adjusted" in descs


def test_requirement_assumption_drift():
    inp = edge_inputs()
    inp["compliance"] = copy.deepcopy(inp["compliance"])
    m = inp["compliance"]["mappings"][0]
    m["required_resistance"] = "Basic"
    c9 = by_check(run(inp), "C9")
    assert c9 and c9[0].kind == "stale_assumption" and f"UC-01/{m['threat_id']}" in c9[0].affected_ids


def test_stale_versions_produce_issue_and_imprecise_impact():
    inp = edge_inputs()
    inp["versions"] = dict(inp["versions"]) | {"threat": inp["versions"]["threat"] + 1}
    rep = run(inp)
    c10 = by_check(rep, "C10")
    assert c10 and all(i.kind == "stale_artefact" and i.severity == "high" for i in c10)
    imp = [c for c in rep.change_impact if c.changed == "threat"]
    assert imp and not imp[0].precise and any(a.startswith("UC-01/SR-") for a in imp[0].affected_ids)


def test_no_diagrams_lowers_confidence_and_says_why():
    inp = edge_inputs()
    inp["diagrams"] = None
    rep = run(inp)
    skipped = {c.id: c.skipped_reason for c in rep.checks if not c.ran}
    assert set(skipped) == {"C3", "C4", "C5", "C6"} and all("no approved diagrams" in v for v in skipped.values())
    assert rep.confidence == round(CONFIDENCE_CEILING * (len(CHECKS) - 4) / len(CHECKS), 4)


# ── change impact on Team 2's real before/after pair ────────────────

def test_change_impact_before_after():
    b, a = (load_usecase(EDGE / s / "UC-01", "UC-01") for s in ("before", "after"))
    reqs = RequirementAgent(use_llm=False).run(session_id="s", usecase={"id": "UC-01"}, assets=ASSETS3,
                                               threats=b.threats, risks=b.risks, compliance=b.compliance,
                                               versions=b.versions).model_dump(mode="json")
    expected = json.loads((EDGE / "before_after_changes.json").read_text(encoding="utf-8"))
    ci = ConsistencyAgent(use_llm=False).change_impact(
        changed="threat", before=b.threats, after=a.threats, from_version=12, to_version=17, usecase_id="UC-01",
        assets=ASSETS3, threats=b.threats, risks=b.risks, compliance=b.compliance, requirements=reqs)
    want = {f"UC-01/{t}" for t, _ in expected["threats_added"] + expected["threats_removed_or_retired"]
            + expected["threats_changed"]}
    assert set(ci.changed_ids) == want and ci.precise
    assert {"UC-01/SR-02", "UC-01/SR-11", "UC-01/compliance:T2", "UC-01/compliance:T11"} <= set(ci.affected_ids)
    assert "UC-01/SR-01" not in ci.affected_ids                         # unchanged threat -> not affected
    assert all(i.startswith("UC-01/") for i in ci.affected_ids)
    assert "removed" in ci.reasons["UC-01/T11"] and "added" in ci.reasons["UC-01/T13"]


def test_change_impact_diagram_element_reaches_requirements():
    inp = edge_inputs()
    before = inp["diagrams"]
    after = copy.deepcopy(before)
    after["entities"][2]["name"] = "renamed store"                      # DS1 -> asset AS-1
    ci = ConsistencyAgent(use_llm=False).change_impact(
        changed="diagram", before=before, after=after, from_version=1, to_version=2, usecase_id="UC-01",
        **{k: inp[k] for k in ("assets", "threats", "risks", "compliance", "requirements")})
    assert ci.changed_ids == ["UC-01/DS1"] and "UC-01/AS-1" in ci.affected_ids
    assert any(a.startswith("UC-01/SR-") for a in ci.affected_ids)


def test_change_impact_rejects_unknown_artefact():
    with pytest.raises(ValueError, match="unsupported artefact"):
        ConsistencyAgent(use_llm=False).change_impact(changed="usecase", before={}, after={}, from_version=1,
                                                      to_version=2, usecase_id="UC-01", assets={}, threats={},
                                                      risks={}, compliance={}, requirements={})


# ── optional model check: the evidence rule ─────────────────────────

class FakeModel(ConsistencyAgent):
    def __init__(self, reply):
        super().__init__(use_llm=True)
        self.reply = reply

    def _json(self, *a, **k):
        return self.reply


def test_model_findings_need_verbatim_quotes():
    inp = edge_inputs()
    t = inp["threats"]["threats"][0]
    inp["item_definition"] = {"assumptions": ["The log content is trusted and never read by outsiders"], "out_scope": []}
    good = {"statement_id": "assumptions[0]", "statement_quote": "log content is trusted",
            "threat_id": t["id"], "threat_quote": t["scenario"][:20], "explanation": "x"}
    invented = good | {"statement_quote": "the log is fully encrypted"}
    wrong_id = good | {"threat_id": "T99"}
    rep = FakeModel({"findings": [good, invented, wrong_id]}).run(**inp)
    m1 = [i for i in rep.issues if i.source == "model"]
    assert len(m1) == 1 and m1[0].severity == "low" and m1[0].affected_ids == [f"UC-01/{t['id']}"]
    assert rep.confidence == CONFIDENCE_CEILING                         # model check never adds confidence


def test_model_failure_is_reported_not_silent():
    class Boom(FakeModel):
        def _json(self, *a, **k):
            raise TimeoutError("slow")
    inp = edge_inputs()
    inp["item_definition"] = {"assumptions": ["anything at all"], "out_scope": []}
    rep = Boom({}).run(**inp)
    m1 = next(c for c in rep.checks if c.id == "M1")
    assert not m1.ran and "TimeoutError" in m1.skipped_reason


def test_inputs_not_mutated_and_deterministic():
    inp = edge_inputs()
    before = copy.deepcopy(inp)
    a = run(inp).model_dump(mode="json", exclude={"created_at"})
    b = run(inp).model_dump(mode="json", exclude={"created_at"})
    assert inp == before and a == b


def test_model_findings_on_unrelated_pairs_are_dropped():
    """Seen live (llama3.1:8b): 'smartphone OS' out of scope paired with 'eavesdropping on internal API logs'."""
    inp = edge_inputs()
    t = inp["threats"]["threats"][0]
    inp["item_definition"] = {"assumptions": [], "out_scope": ["smartphone OS"]}
    unrelated = {"statement_id": "out_scope[0]", "statement_quote": "smartphone OS",
                 "threat_id": t["id"], "threat_quote": t["scenario"][:20], "explanation": "x"}
    rep = FakeModel({"findings": [unrelated]}).run(**inp)
    assert not [i for i in rep.issues if i.source == "model"]
