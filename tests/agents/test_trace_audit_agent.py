"""Trace/Audit Agent — all deterministic; no model involved."""

from __future__ import annotations

import copy
import json
import pathlib

import pytest

from app.agents.requirement_agent import RequirementAgent
from app.agents.trace_audit_agent import CONFIDENCE_CEILING, TraceAuditAgent

from .test_requirement_agent import mini

TEAM3 = pathlib.Path(__file__).resolve().parents[2]
INPUT = TEAM3 / "input" / "smart_door_lock"
needs_input = pytest.mark.skipif(not INPUT.is_dir(), reason="run `python -m loader` first")


def real(uc: str):
    d = INPUT / uc
    r = lambda n: json.loads((d / n).read_text(encoding="utf-8"))  # noqa: E731
    base = {"session_id": r("manifest.json")["session_id"], "usecase": r("usecase.json"), "assets": r("assets.json"),
            "threats": r("threats.json"), "risks": r("risks.json"), "compliance": r("compliance.json")}
    versions = r("versions.json")
    reqs = RequirementAgent(use_llm=False).run(**base, versions=versions).model_dump(mode="json")
    a1 = r("audit_team1.json")
    kwargs = base | {"requirements": reqs, "versions": versions | {"requirement": 1},
                     "audit_trail": a1["entries"], "audit_chain": a1["audit_chain"]}
    return kwargs, r("audit_team2.json")


def synthetic(treatments=("Reduce", "Share"), extra_asset=True):
    inp = mini(treatments)
    if extra_asset:
        inp["assets"]["assets"].append({"id": "AS-9", "name": "spare"})
    inp["versions"] |= {"item_definition": 1, "usecase": 1, "diagram": 1, "requirement": 1}
    inp["threats"]["asset_version"] = 1
    inp["risks"]["threat_version"] = 3
    inp["compliance"]["risk_version"] = 4
    reqs = RequirementAgent(use_llm=False).run(**{k: inp[k] for k in (
        "session_id", "usecase", "assets", "threats", "risks", "compliance", "versions")}).model_dump(mode="json")
    return {k: inp[k] for k in ("session_id", "usecase", "assets", "threats", "risks", "compliance", "versions")} | {
        "requirements": reqs, "audit_trail": [], "audit_chain": ""}


# ── real demo data ──────────────────────────────────────────────────

@needs_input
@pytest.mark.parametrize("uc,orphan_assets", [("UC-01", 11), ("UC-02", 5), ("UC-03", 9)])
def test_real_trace(uc, orphan_assets):
    kwargs, team2 = real(uc)
    rec = TraceAuditAgent(team2_audit=team2, product="CSDL-100").run(**kwargs)
    assert len(rec.rows) == 10 and all(r.complete for r in rec.rows)
    assert all(r.requirement_ids and r.risk_id and r.compliance_rule_id for r in rec.rows)
    assert [o.kind for o in rec.orphans] == ["asset"] * orphan_assets      # only the real orphans
    assert all(o.qid.startswith(f"{uc}/AS-") for o in rec.orphans)
    assert all(v.status == "ok" for v in rec.version_checks)
    assert [(c.team, c.status) for c in rec.chains] == [("team1", "intact"), ("team2", "intact")]
    assert rec.chains[0].summary == "chain intact across 100 entries"
    assert {d["team"] for d in rec.decision_log} == {"team1", "team2"}
    assert rec.trace_complete is False                                      # orphan assets remain
    assert rec.report_markdown and f"{uc}" in rec.report_markdown and "not** been signed off" in rec.report_markdown
    assert 0 < rec.confidence < CONFIDENCE_CEILING


@needs_input
def test_team1_decisions_are_filtered_to_the_usecase():
    kwargs, team2 = real("UC-02")
    rec = TraceAuditAgent(team2_audit=team2).run(**kwargs)
    t1 = [d for d in rec.decision_log if d["team"] == "team1"]
    assert t1 and all(d["usecase_id"] in (None, "UC-02") for d in t1)


@needs_input
def test_tampered_team1_entry_breaks_chain_and_zeroes_confidence():
    kwargs, team2 = real("UC-01")
    kwargs["audit_trail"] = copy.deepcopy(kwargs["audit_trail"])
    kwargs["audit_trail"][5]["actor"] = "Mallory"
    rec = TraceAuditAgent(team2_audit=team2).run(**kwargs)
    assert rec.chains[0].status == "broken" and rec.chains[0].first_broken_seq == 6
    assert rec.confidence == 0.0 and not rec.trace_complete


# ── orphans and links ───────────────────────────────────────────────

def test_full_chain_links_both_directions():
    rec = TraceAuditAgent().run(**synthetic())
    fwd, back = rec.links["forward"], rec.links["backward"]
    assert fwd["UC-01/AS-1"] == {"threats": ["UC-01/T1"], "requirements": ["UC-01/SR-01"]}
    assert back["UC-01/SR-01"] == {"threats": ["UC-01/T1"], "assets": ["UC-01/AS-1"], "risks": ["RISK-1"],
                                   "compliance": ["CR-1"]}
    assert rec.rows[1].treatment == "Share" and rec.rows[1].complete       # Share needs no resistance


def test_orphan_kinds():
    k = synthetic(("Reduce", "Reduce", "Reduce"))
    k["requirements"]["requirements"] = [r for r in k["requirements"]["requirements"] if r["source_threats"] != ["T2"]]
    k["compliance"]["mappings"] = [m for m in k["compliance"]["mappings"] if m["threat_id"] != "T3"]
    k["risks"]["risks"].append({"threat_id": "T7", "risk_level": "Low", "treatment": "Retain"})
    k["requirements"]["requirements"].append({"id": "SR-09", "requirement": "x shall y", "source_threats": ["T8"],
                                              "verification": "v"})
    rec = TraceAuditAgent().run(**k)
    got = {(o.kind, o.id) for o in rec.orphans}
    assert got == {("asset", "AS-9"), ("threat", "T2"), ("compliance", "T3"), ("risk", "T7"), ("requirement", "SR-09")}
    assert not rec.trace_complete


def test_requirement_citing_wrong_asset_or_risk_is_orphan():
    k = synthetic(("Reduce", "Reduce"))
    k["requirements"]["requirements"][0]["assets"] = ["AS-2"]          # AS-2 belongs to T2, not T1
    k["requirements"]["requirements"][1]["risk_ids"] = ["RISK-1"]      # T2's risk is RISK-2
    rec = TraceAuditAgent().run(**k)
    reasons = {o.id: o.reason for o in rec.orphans if o.kind == "requirement"}
    assert "not targeted by its threat" in reasons["SR-01"] and "RISK-1" in reasons["SR-02"]


def test_threat_without_risk_and_unknown_asset():
    k = synthetic(("Reduce", "Reduce"))
    k["risks"]["risks"].pop()
    k["threats"]["threats"][0]["asset_ids"] = ["AS-77"]
    rec = TraceAuditAgent().run(**k)
    reasons = [o.reason for o in rec.orphans if o.kind == "threat"]
    assert any("AS-77" in r for r in reasons) and any("no risk value" in r for r in reasons)


# ── versions ────────────────────────────────────────────────────────

def test_stale_and_missing_versions_reported():
    k = synthetic()
    k["versions"] = dict(k["versions"]) | {"threat": 4}   # threats re-approved after requirements were derived
    k["versions"].pop("diagram")
    rec = TraceAuditAgent().run(**k)
    status = {(v.artefact, v.field): v.status for v in rec.version_checks}
    assert status[("requirement", "threat_version")] == "stale"
    assert status[("risk", "threat_version")] == "stale"
    assert status[("diagram", "versions")] == "missing"
    assert not rec.trace_complete and "| stale |" in rec.report_markdown


# ── chains ──────────────────────────────────────────────────────────

def test_team2_chain_not_supplied_is_never_reported_intact():
    rec = TraceAuditAgent().run(**synthetic(extra_asset=False))
    assert rec.chains[1].status == "not_supplied" and not rec.trace_complete


def test_team2_chain_broken_when_export_entry_missing():
    t2 = {"verification": {"ok": True, "summary": "chain intact across 3 entries"},
          "export_membership": {"ok": False, "found_in_verified_chain": 0, "exported_entries": 1}, "entries": []}
    rec = TraceAuditAgent(team2_audit=t2).run(**synthetic(extra_asset=False))
    assert rec.chains[1].status == "broken" and rec.confidence == 0.0


def test_entries_without_hashes_are_not_recomputable():
    k = synthetic(extra_asset=False)
    k["audit_trail"] = [{"seq": 1, "event_type": "human_approval", "actor": "x", "detail": {"version": 1}}]
    k["audit_chain"] = "chain intact across 1 entries"
    rec = TraceAuditAgent().run(**k)
    assert rec.chains[0].status == "not_recomputable" and "chain intact across 1" in rec.chains[0].summary


def test_complete_when_everything_traces():
    t2 = {"verification": {"ok": True, "summary": "ok"}, "export_membership": {"ok": True}, "entries": []}
    from tests.loader.synth import team1_audit
    k = synthetic(extra_asset=False)
    k["session_id"] = "sess-1"
    k["audit_trail"] = team1_audit(["UC-01"])
    rec = TraceAuditAgent(team2_audit=t2).run(**k)
    assert rec.orphans == [] and rec.trace_complete and rec.confidence == CONFIDENCE_CEILING


def test_inputs_not_mutated_and_deterministic():
    k = synthetic()
    before = copy.deepcopy(k)
    a = TraceAuditAgent().run(**k).model_dump(mode="json", exclude={"created_at"})
    b = TraceAuditAgent().run(**k).model_dump(mode="json", exclude={"created_at"})
    assert k == before and a == b


# ── AI executive summary ────────────────────────────────────────────

class Scripted(TraceAuditAgent):
    def __init__(self, reply, **kw):
        super().__init__(use_llm=True, **kw)
        self.reply = reply

    def _json(self, *a, **k):
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def test_ai_summary_kept_when_grounded():
    k = synthetic()
    text = ("Two proposed requirements trace to 2 approved threats on 3 assets; 2 of 2 trace rows are complete. "
            "One asset, AS-9, has no threat. Expert sign-off is still pending.")
    rec = Scripted({"summary": text}).run(**k)
    assert rec.summary == text and rec.summary_source == "llm" and rec.summary_note == ""
    assert text in rec.report_markdown and "Drafted by the AI" in rec.report_markdown


@pytest.mark.parametrize("text,why", [
    ("All 14 threats are traced to requirements and the report is ready for the expert to review now.", "numbers"),
    ("Requirements trace to threats; AS-42 has no threat. Expert sign-off is still pending for this report.",
     "identifiers"),
    ("Requirements trace to the approved threats. The use case is certified and ready for release today.",
     "sign-off, certification"),
    ("Requirements trace to the approved threats and there are no orphans at all. Expert sign-off is pending.",
     "complete traceability"),
    ("too short", "length"),
])
def test_ai_summary_refused_when_not_grounded(text, why):
    rec = Scripted({"summary": text}).run(**synthetic())
    assert rec.summary_source == "template" and why in rec.summary_note
    assert rec.summary == TraceAuditAgent._code_summary(rec) and "Expert sign-off is pending" in rec.summary


def test_ai_summary_model_failure_keeps_code_summary():
    rec = Scripted(TimeoutError("slow")).run(**synthetic())
    assert rec.summary_source == "template" and "TimeoutError" in rec.summary_note and rec.summary


def test_negated_signoff_is_allowed():
    text = ("Two proposed requirements trace to 2 approved threats; 2 of 2 trace rows are complete. "
            "The report has not been signed off yet and awaits the expert.")
    assert Scripted({"summary": text}).run(**synthetic()).summary_source == "llm"


def test_ai_summary_does_not_change_confidence_or_findings():
    k = synthetic()
    a = TraceAuditAgent(use_llm=False).run(**k)
    b = Scripted({"summary": "x" * 10}).run(**k)
    assert a.confidence == b.confidence and a.orphans == b.orphans and a.rows == b.rows


def test_ai_summary_with_id_range_is_refused():
    """Seen live (UC-01): 'AS-15 to AS-19' swept in AS-17, which is not an orphan."""
    text = ("Two proposed requirements trace to 2 approved threats; 2 of 2 trace rows are complete. "
            "Orphans are AS-1 to AS-9. Expert sign-off is still pending.")
    rec = Scripted({"summary": text}).run(**synthetic())
    assert rec.summary_source == "template" and "id range" in rec.summary_note
