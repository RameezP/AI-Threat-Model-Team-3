"""
Trace/Audit Agent — SRS §3.1, §3.2 step 8, §3.5 items 8–9. YOURS.

The matrix, links, orphans, version checks, chain verification and the report
structure are deterministic code (SRS §3.4). The model (by DEFAULT, see
`llm_mode.py`) drafts the report's executive summary from those computed facts;
code checks the draft (every number and id must be in the facts; no claim of
sign-off, certification, compliance or complete traceability that the facts do
not support) and keeps a code-written summary, with the reason, if it fails.

Produces:
  * the traceability matrix: asset → threat → risk → compliance → requirement,
    one row per (threat, asset), with forward and backward link indexes;
  * orphans: assets without threats, threats without risk or requirement,
    "Reduce" risks without a required resistance, risk/compliance records for
    unknown threats, requirements that do not trace to an existing threat,
    asset or risk;
  * version checks: every artefact's recorded baseline against the approved
    versions (missing or stale);
  * audit chains, each team's on its own: Team 1's is recomputed here from the
    entries; Team 2's comes from the loader's verification of Team 2's full
    chain (passed to the constructor, because the agreed `run()` arguments
    carry only one audit trail — see NOTES_FOR_TEAM1_TEAM2.md);
  * the decision log (human approvals/rejections) and the TARA report in Markdown.

Approvals are reported as recorded (actor names verbatim). The report never
claims expert sign-off: it ends with a pending sign-off block.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Optional

from app.agents.audit_chains import verify_team1
from app.agents.base_agent import BaseAgent
from app.agents.llm_mode import use_llm_default
from app.agents.team3_prompts import TRACE_AUDIT_PROMPT_VERSION, TRACE_SUMMARY_SYSTEM, TRACE_SUMMARY_USER
from app.schemas.traceability_schema import ChainReport, Orphan, TraceabilityMatrix, TraceRow, VersionCheck

CONFIDENCE_CEILING = 0.95
DECISIONS = ("human_approval", "human_rejection")
NUMBER = re.compile(r"(?<![\w.-])\d+(?:\.\d+)?(?![\w-])")
ITEM_ID = re.compile(r"\b(?:UC-\d+|AS-\d+|SR-\d+|RISK-[\w-]+|CR-[\w-]+|T\d+|F\d+|DS\d+|P\d+|TB\d+|E\d+)\b")
NEGATED_SIGNOFF = re.compile(r"\b(?:not|never|yet to be|awaiting|pending)\b[^.]{0,40}?\bsign(?:ed)?[- ]?off\b"
                             r"|\bsign[- ]?off\b[^.]{0,30}?\b(?:pending|outstanding|required|not)\b", re.IGNORECASE)
FALSE_CLAIM = re.compile(r"\bcertif\w*|\bcompliant\b|\bsigned[- ]?off\b", re.IGNORECASE)
COMPLETE_CLAIM = re.compile(r"(?<!not )\b(?:fully traced|traceability is complete|complete traceability|no orphans)\b",
                            re.IGNORECASE)
#: "AS-15 to AS-19" — seen live (llama3.1:8b, UC-01): the range included AS-17, which is not an orphan.
ID_RANGE = re.compile(r"\b([A-Z]{1,4}-?\d+)\s*(?:to|through|until|-|–|—|\.\.)\s*([A-Z]{1,4}-?\d+)\b")
EXPECTED_VERSIONS = ("item_definition", "usecase", "diagram", "asset", "threat", "risk", "compliance", "requirement")


def _tkey(tid: str) -> int:
    return int(tid[1:]) if tid[1:].isdigit() else 10**6


def _akey(aid: str) -> int:
    tail = aid.split("-")[-1]
    return int(tail) if tail.isdigit() else 10**6


def _md(text) -> str:
    """Table-safe Markdown cell."""
    return str(text if text is not None else "—").replace("|", "\\|").replace("\n", " ")


class TraceAuditAgent(BaseAgent):
    name = "trace_audit_agent"
    artefact_type = "trace_audit"
    prompt_template_version = TRACE_AUDIT_PROMPT_VERSION

    def __init__(self, team2_audit: Optional[dict] = None, product: str = "",
                 use_llm: Optional[bool] = None) -> None:
        """
        team2_audit: the loader's ``audit_team2.json`` — Team 2's verified chain result,
            export membership and per-use-case entries. ``None`` when the caller has none
            (then Team 2's chain is reported as not supplied, never as intact).
        """
        super().__init__()
        self.team2_audit = team2_audit
        self.product = product
        self.use_llm = use_llm_default() if use_llm is None else use_llm

    def run(
        self,
        *,
        session_id: str,
        usecase: dict,
        assets: dict,
        threats: dict,
        risks: dict,
        compliance: dict,
        requirements: dict,
        versions: dict,
        audit_trail: list[dict],
        audit_chain: str,
    ) -> TraceabilityMatrix:
        uc = usecase["id"]
        q = lambda local: f"{uc}/{local}"  # noqa: E731

        asset_list = sorted(assets.get("assets", []), key=lambda a: _akey(a["id"]))
        asset_by_id = {a["id"]: a for a in asset_list}
        threat_list = sorted(threats.get("threats", []), key=lambda t: _tkey(t["id"]))
        threat_by_id = {t["id"]: t for t in threat_list}
        risk_list = risks.get("risks", [])
        risk_by_threat = {r["threat_id"]: r for r in risk_list}
        map_list = compliance.get("mappings", [])
        map_by_threat = {m["threat_id"]: m for m in map_list}
        req_list = [r for r in requirements.get("requirements", []) if r.get("status", "proposed") != "rejected"]

        reqs_by_threat: dict[str, list[str]] = defaultdict(list)
        for r in req_list:
            for tid in r.get("source_threats", []):
                reqs_by_threat[tid].append(r["id"])

        # ── matrix ──
        rows: list[TraceRow] = []
        for t in threat_list:
            risk, mapping = risk_by_threat.get(t["id"]), map_by_threat.get(t["id"])
            treatment = (risk or {}).get("treatment")
            for aid in t.get("asset_ids", []):
                rids = reqs_by_threat.get(t["id"], [])
                complete = (aid in asset_by_id and risk is not None and bool(rids)
                            and (treatment != "Reduce" or mapping is not None))
                rows.append(TraceRow(
                    usecase_id=uc, asset_id=aid, asset_qid=q(aid),
                    asset_name=(asset_by_id.get(aid) or {}).get("name", ""),
                    threat_id=t["id"], threat_qid=q(t["id"]), threat_scenario=t.get("scenario", ""),
                    risk_level=(risk or {}).get("risk_level", "unrated"),
                    risk_id=(risk or {}).get("risk_id"), treatment=treatment,
                    residual_risk=(risk or {}).get("residual_risk"),
                    compliance_rule_id=(mapping or {}).get("rule_id"),
                    required_resistance=(mapping or {}).get("required_resistance"),
                    sesip_level=(mapping or {}).get("sesip_level"), cc_eal=(mapping or {}).get("cc_eal"),
                    requirement_ids=rids, requirement_qids=[q(r) for r in rids], complete=complete,
                ))

        # ── orphans ──
        orphans: list[Orphan] = []

        def orphan(kind: str, local: str, reason: str) -> None:
            orphans.append(Orphan(kind=kind, id=local, qid=q(local), reason=reason))

        targeted = {aid for t in threat_list for aid in t.get("asset_ids", [])}
        for a in asset_list:
            if a["id"] not in targeted:
                orphan("asset", a["id"], f"No approved threat targets asset {a['id']} ({a.get('name', '')}).")
        for t in threat_list:
            unknown = [a for a in t.get("asset_ids", []) if a not in asset_by_id]
            if unknown:
                orphan("threat", t["id"], f"Targets asset(s) {unknown} that are not in the approved asset table.")
            risk = risk_by_threat.get(t["id"])
            if risk is None:
                orphan("threat", t["id"], "The threat has no risk value, so no treatment decision.")
                continue
            if not reqs_by_threat.get(t["id"]):
                orphan("threat", t["id"], f"Treated by {risk.get('treatment')}, but no requirement traces to it.")
            if risk.get("treatment") == "Reduce" and t["id"] not in map_by_threat:
                orphan("compliance", t["id"], "Treated by Reduce, but has no required attack resistance mapping.")
        for r in risk_list:
            if r["threat_id"] not in threat_by_id:
                orphan("risk", r["threat_id"], "A risk value for a threat that is not in the approved threat list.")
        for m in map_list:
            if m["threat_id"] not in threat_by_id:
                orphan("compliance", m["threat_id"], "A resistance mapping for a threat that is not approved.")
        for r in req_list:
            reason = self._requirement_trace_problem(r, threat_by_id, asset_by_id, risk_by_threat)
            if reason:
                orphan("requirement", r["id"], reason)

        # ── version checks ──
        checks = self._version_checks(versions, threats, risks, compliance, requirements)

        # ── audit chains, separately ──
        chains = [self._team1_chain(audit_trail, audit_chain, session_id), self._team2_chain()]

        # ── decision log (both teams, labelled, never merged into one chain) ──
        decision_log = [self._decision("team1", e) for e in audit_trail
                        if e.get("event_type") in DECISIONS
                        and (e.get("detail") or {}).get("usecase_id") in (None, uc)]
        if self.team2_audit:
            decision_log += [self._decision("team2", e) for e in self.team2_audit.get("entries", [])
                             if e.get("event_type") in DECISIONS]

        # ── links ──
        forward = {q(a["id"]): {"threats": [q(t["id"]) for t in threat_list if a["id"] in t.get("asset_ids", [])],
                                "requirements": sorted({q(r) for t in threat_list if a["id"] in t.get("asset_ids", [])
                                                        for r in reqs_by_threat.get(t["id"], [])})}
                   for a in asset_list}
        backward = {q(r["id"]): {"threats": [q(t) for t in r.get("source_threats", [])],
                                 "assets": [q(a) for a in r.get("assets", [])],
                                 "risks": list(r.get("risk_ids", [])),
                                 "compliance": [m.get("rule_id") for t in r.get("source_threats", [])
                                                if (m := map_by_threat.get(t))]}
                    for r in req_list}

        # ── confidence (computed): traced share, zero if any chain is broken ──
        traced = len(asset_list) + len(threat_list) + len(risk_list) + len(map_list) + len(req_list)
        bad_versions = sum(1 for c in checks if c.status != "ok")
        denominator = traced + len(checks)
        confidence = CONFIDENCE_CEILING * (1 - (len(orphans) + bad_versions) / denominator) if denominator else 0.0
        if any(c.status == "broken" for c in chains):
            confidence = 0.0
        trace_complete = not orphans and bad_versions == 0 and all(c.status == "intact" for c in chains)

        counts = {"assets": len(asset_list), "threats": len(threat_list), "risks": len(risk_list),
                  "compliance": len(map_list), "requirements": len(req_list), "rows": len(rows),
                  "complete_rows": sum(r.complete for r in rows), "orphans": len(orphans),
                  "version_problems": bad_versions, "decisions": len(decision_log)}
        record = TraceabilityMatrix(
            id="TRACE-01", session_id=session_id, usecase_id=uc, rows=rows, orphans=orphans,
            source_versions={k: v for k, v in versions.items() if isinstance(v, int)},
            decision_log=decision_log, audit_chain=chains[0].summary,
            links={"forward": forward, "backward": backward}, version_checks=checks, chains=chains,
            counts=counts, trace_complete=trace_complete, confidence=round(max(confidence, 0.0), 4),
            ai_rationale=(f"{len(rows)} trace row(s) ({counts['complete_rows']} complete), {len(orphans)} orphan(s), "
                          f"{bad_versions} version problem(s); Team 1 chain {chains[0].status}, "
                          f"Team 2 chain {chains[1].status}. All computed in code"
                          + ("; the model drafted the executive summary." if self.use_llm else "; no model used.")),
        )
        facts = self._summary_facts(record, risk_list)
        record.summary, record.summary_source, record.summary_note = self._code_summary(record), "template", ""
        if self.use_llm:
            record.summary, record.summary_source, record.summary_note = self._model_summary(record, facts)
        record.report_markdown = self._report(record, usecase, requirements)
        return record

    # ── executive summary ───────────────────────────────────────────

    @staticmethod
    def _summary_facts(rec: TraceabilityMatrix, risk_list: list[dict]) -> str:
        c = rec.counts
        levels, treatments = defaultdict(int), defaultdict(int)
        for r in risk_list:
            levels[str(r.get("risk_level"))] += 1
            treatments[str(r.get("treatment"))] += 1
        kinds = defaultdict(list)
        for o in rec.orphans:
            kinds[o.kind].append(o.id)
        lines = [f"- assets: {c['assets']}; approved threats: {c['threats']}; risks: {c['risks']}; "
                 f"resistance mappings: {c['compliance']}; proposed requirements: {c['requirements']}",
                 f"- trace rows complete: {c['complete_rows']} of {c['rows']}",
                 "- risk levels: " + ", ".join(f"{k} {v}" for k, v in sorted(levels.items())),
                 "- treatments: " + ", ".join(f"{k} {v}" for k, v in sorted(treatments.items())),
                 f"- orphans: {c['orphans']}" + "".join(f"; {k} without link: {', '.join(v)}" for k, v in kinds.items()),
                 f"- version problems: {c['version_problems']}",
                 f"- traceability complete: {'yes' if rec.trace_complete else 'no'}"]
        lines += [f"- {ch.team} audit chain: {ch.status} ({ch.summary})" for ch in rec.chains]
        lines += ["- expert sign-off: pending"]
        return "\n".join(lines)

    @staticmethod
    def _code_summary(rec: TraceabilityMatrix) -> str:
        c = rec.counts
        kinds = defaultdict(int)
        for o in rec.orphans:
            kinds[o.kind] += 1
        orphan_txt = ", ".join(f"{v} {k}{'s' if v != 1 else ''}" for k, v in kinds.items()) or "none"
        return (f"{c['requirements']} proposed requirements trace to {c['threats']} approved threats on "
                f"{c['assets']} assets; {c['complete_rows']} of {c['rows']} trace rows are complete. "
                f"Orphans: {orphan_txt}. Version problems: {c['version_problems']}. "
                f"Team 1 audit chain {rec.chains[0].status}, Team 2 audit chain {rec.chains[1].status}. "
                "Expert sign-off is pending.")

    def _model_summary(self, rec: TraceabilityMatrix, facts: str) -> tuple[str, str, str]:
        fallback = self._code_summary(rec)
        try:
            reply = self._json(TRACE_SUMMARY_USER.format(usecase=rec.usecase_id, facts=facts), TRACE_SUMMARY_SYSTEM,
                               purpose="executive_summary", temperature=0.1, max_tokens=500)
        except Exception as exc:  # noqa: BLE001 - the code summary is kept, with the reason
            return fallback, "template", f"model call failed: {type(exc).__name__}"
        text = " ".join(str(reply.get("summary", "")).split())
        problem = self.check_summary(text, facts, rec)
        if problem:
            return fallback, "template", f"model summary refused: {problem}"
        return text, "llm", ""

    @staticmethod
    def check_summary(text: str, facts: str, rec: TraceabilityMatrix) -> Optional[str]:
        """Rules the model's summary must pass. Returns the first violation, or None."""
        if not 80 <= len(text) <= 1500:
            return "length out of bounds"
        if len(re.findall(r"[.!?](?:\s|$)", text)) > 7:
            return "too many sentences"
        allowed_numbers = set(NUMBER.findall(facts)) | {"1", "2"} | {u.split("-")[1] for u in ITEM_ID.findall(facts)
                                                                    if u.startswith("UC-")}
        bad = sorted({n for n in NUMBER.findall(ITEM_ID.sub(" ", text)) if n not in allowed_numbers})
        if bad:
            return f"numbers not in the facts: {bad}"
        if ID_RANGE.search(text):
            return f"uses an id range ({ID_RANGE.search(text).group(0)}); every id must be listed"
        bad = sorted({i for i in ITEM_ID.findall(text) if i not in facts and i != rec.usecase_id})
        if bad:
            return f"identifiers not in the facts: {bad}"
        if FALSE_CLAIM.search(NEGATED_SIGNOFF.sub(" ", text)):
            return "claims sign-off, certification or compliance"
        if not rec.trace_complete and COMPLETE_CLAIM.search(text):
            return "claims complete traceability, but it is not complete"
        return None

    # ── helpers ─────────────────────────────────────────────────────

    @staticmethod
    def _requirement_trace_problem(r: dict, threat_by_id: dict, asset_by_id: dict, risk_by_threat: dict) -> Optional[str]:
        sources = r.get("source_threats") or []
        if not sources:
            return "Cites no threat."
        unknown = [t for t in sources if t not in threat_by_id]
        if unknown:
            return f"Cites threat(s) {unknown} that are not approved."
        threat_assets = {a for t in sources for a in threat_by_id[t].get("asset_ids", [])}
        bad_assets = [a for a in r.get("assets", []) if a not in asset_by_id or a not in threat_assets]
        if bad_assets:
            return f"Cites asset(s) {bad_assets} not in the asset table or not targeted by its threat(s)."
        known_risks = {risk_by_threat[t].get("risk_id") for t in sources if t in risk_by_threat}
        bad_risks = [x for x in r.get("risk_ids", []) if x not in known_risks]
        if bad_risks:
            return f"Cites risk id(s) {bad_risks} that do not belong to its threat(s)."
        return None

    @staticmethod
    def _version_checks(versions: dict, threats: dict, risks: dict, compliance: dict,
                        requirements: dict) -> list[VersionCheck]:
        out = [VersionCheck(artefact=k, field="versions", status="missing")
               for k in EXPECTED_VERSIONS if not isinstance(versions.get(k), int)]
        pairs = [("threat", "asset_version", threats, "asset"),
                 ("risk", "threat_version", risks, "threat"),
                 ("compliance", "risk_version", compliance, "risk"),
                 ("requirement", "threat_version", requirements, "threat"),
                 ("requirement", "risk_version", requirements, "risk"),
                 ("requirement", "compliance_version", requirements, "compliance"),
                 ("requirement", "asset_version", requirements, "asset")]
        for artefact, field, doc, upstream in pairs:
            built, current = doc.get(field), versions.get(upstream)
            if built is None:
                if artefact == "requirement" and field == "asset_version":
                    continue  # optional in the requirement schema
                out.append(VersionCheck(artefact=artefact, field=field, current=current, status="missing"))
            elif current is None:
                continue  # already reported as missing above
            else:
                out.append(VersionCheck(artefact=artefact, field=field, built_against=built, current=current,
                                        status="ok" if built == current else "stale"))
        return out

    @staticmethod
    def _team1_chain(entries: list[dict], claimed: str, session_id: str) -> ChainReport:
        if not entries:
            return ChainReport(team="team1", status="not_supplied", summary="no Team 1 audit entries supplied",
                               claimed=claimed)
        if not all("entry_hash" in e and "prev_hash" in e for e in entries):
            return ChainReport(team="team1", status="not_recomputable", claimed=claimed,
                               entries_checked=len(entries),
                               summary=f"entries carry no hashes; orchestrator reports: {claimed or 'nothing'}")
        res = verify_team1(entries, session_id, "run(audit_trail)", claimed)
        return ChainReport(team="team1", status="intact" if res.ok else "broken", summary=res.summary,
                           claimed=claimed, entries_checked=res.entries_checked,
                           first_broken_seq=res.first_broken_seq, problems=res.problems[:20])

    def _team2_chain(self) -> ChainReport:
        a = self.team2_audit
        if not a:
            return ChainReport(team="team2", status="not_supplied",
                               summary="Team 2's audit chain was not supplied to this agent")
        v, m = a.get("verification") or {}, a.get("export_membership") or {}
        ok = bool(v.get("ok")) and bool(m.get("ok"))
        return ChainReport(
            team="team2", status="intact" if ok else "broken",
            summary=(f"{v.get('summary', 'unverified')}; {m.get('found_in_verified_chain', 0)}/"
                     f"{m.get('exported_entries', 0)} exported entries found in it"),
            claimed=a.get("claimed_by_export"), entries_checked=v.get("entries_checked", 0),
            first_broken_seq=v.get("first_broken_seq"), problems=list(v.get("problems") or [])[:20],
            detail={"source": v.get("source"), "export_membership": m})

    @staticmethod
    def _decision(team: str, e: dict) -> dict:
        d = e.get("detail") or {}
        return {"team": team, "seq": e.get("seq"), "event": e.get("event_type"), "actor": e.get("actor"),
                "artefact_type": e.get("artefact_type"), "version": d.get("version"),
                "usecase_id": d.get("usecase_id"), "subject": d.get("threat_id"), "at": e.get("created_at")}

    # ── TARA report ─────────────────────────────────────────────────

    def _report(self, rec: TraceabilityMatrix, usecase: dict, requirements: dict) -> str:
        uc, c = rec.usecase_id, rec.counts
        L: list[str] = []
        L += [f"# TARA report — {self.product or 'product'} · {uc}: {usecase.get('title', '')}".rstrip(": "), "",
              f"Session `{rec.session_id}` · generated by `{self.name}` ({self.prompt_template_version}) · "
              f"status: **draft, awaiting expert sign-off**", "",
              "## Executive summary", "",
              rec.summary, "",
              ("*Drafted by the AI from the computed facts below and checked by code; verify before signing.*"
               if rec.summary_source == "llm" else
               "*Written by code from the computed facts below*"
               + (f" ({rec.summary_note})." if rec.summary_note else ".")), ""]
        L += ["## 1. Summary", "",
              "| Item | Value |", "|---|---|",
              f"| Assets / threats / risks / compliance / requirements | {c['assets']} / {c['threats']} / {c['risks']} / "
              f"{c['compliance']} / {c['requirements']} |",
              f"| Trace rows complete | {c['complete_rows']} / {c['rows']} |",
              f"| Orphans | {c['orphans']} |",
              f"| Version problems | {c['version_problems']} |",
              f"| Team 1 audit chain | {_md(rec.chains[0].summary)} |",
              f"| Team 2 audit chain | {_md(rec.chains[1].summary)} |",
              f"| Traceability complete (SRS §3.5 item 8) | {'yes' if rec.trace_complete else 'no'} |",
              f"| Confidence (computed) | {rec.confidence} |", ""]
        L += ["## 2. Traceability matrix (asset → threat → risk → resistance → requirement)", "",
              "| Asset | Threat | Risk | Treatment | Residual | Required resistance | Requirement |",
              "|---|---|---|---|---|---|---|"]
        for r in rec.rows:
            res = f"{r.required_resistance} ({r.sesip_level}, {r.cc_eal})" if r.required_resistance else "—"
            L.append(f"| {r.asset_id} {_md(r.asset_name)} | {r.threat_id} {_md(r.threat_scenario)} | "
                     f"{_md(r.risk_level)} | {_md(r.treatment)} | {_md(r.residual_risk)} | {_md(res)} | "
                     f"{', '.join(r.requirement_ids) or '**none**'} |")
        L += ["", "## 3. Security requirements", ""]
        for r in requirements.get("requirements", []):
            L += [f"**{r['id']}** ({', '.join(r.get('source_threats', []))}; {r.get('status', 'proposed')}) — "
                  f"{_md(r.get('requirement'))}", "",
                  f"*Verification:* {_md(r.get('verification'))}", ""]
        L += ["## 4. Orphans", ""]
        if rec.orphans:
            L += ["| Kind | Id | Reason |", "|---|---|---|"]
            L += [f"| {o.kind} | {o.id} | {_md(o.reason)} |" for o in rec.orphans]
            L += ["", "Orphans are reported, not resolved: the expert decides (link, treat, or record why none is needed)."]
        else:
            L.append("None.")
        L += ["", "## 5. Version baselines", "", "| Artefact | Field | Built against | Current | Status |",
              "|---|---|---|---|---|"]
        L += [f"| {v.artefact} | {v.field} | {_md(v.built_against)} | {_md(v.current)} | {v.status} |"
              for v in rec.version_checks]
        L += ["", "## 6. Audit chains (verified separately)", ""]
        for ch in rec.chains:
            L.append(f"- **{ch.team}**: {ch.status} — {_md(ch.summary)}"
                     + (f" (claimed: {_md(ch.claimed)})" if ch.claimed else ""))
        L += ["", "## 7. Decision log", "", "| Team | Seq | Event | Actor | Artefact | Version | Subject | At |",
              "|---|---|---|---|---|---|---|---|"]
        L += [f"| {d['team']} | {_md(d['seq'])} | {d['event']} | {_md(d['actor'])} | {_md(d['artefact_type'])} | "
              f"{_md(d['version'])} | {_md(d.get('subject') or d.get('usecase_id'))} | {_md(d['at'])} |"
              for d in rec.decision_log]
        L += ["", "Approver names are reproduced as recorded.", "",
              "## 8. Expert sign-off", "",
              "This report was generated by code from approved inputs and has **not** been signed off.", "",
              "| Reviewer | Decision | Date |", "|---|---|---|", "| | | |", ""]
        return "\n".join(L)
