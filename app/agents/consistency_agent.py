"""
Consistency Agent — SRS §3.1, §3.2 steps 9 (consistency & gap check) and 10
(change-impact analysis). YOURS.

Deterministic checks (each listed in `checks`, with whether it ran and why not):

  C1  orphans                 — carried from the Trace/Audit matrix, ONE issue per kind; assets already
                                reported under C5 (with their boundary flow) are not repeated here
  C2  untreated threats       — Medium/High risks with no requirement
  C3  diagram coverage        — DFD data stores and flow payloads that are neither an asset nor excluded
  C4  broken references       — asset sources pointing at diagram elements that do not exist
  C5  unthreatened flows      — trust-boundary-crossing flows whose data no approved threat covers;
                                flows with the same crossing and the same assets are one issue
  C6  diagram integrity       — flow ends, flow boundaries and trust-boundary membership agree
  C7  attribute vs STRIDE     — a threat violates a property its asset does not claim (e.g. I on an asset without C)
  C8  risk record coherence   — residual above risk, unexplained or unreasoned adjustments, resistance without Reduce
  C9  requirement vs inputs   — values a requirement copied no longer match its risk / compliance record
  C10 stale artefacts         — every recorded baseline against the approved versions (+ change impact)
  C11 missing data            — empty damage-scenario severities, threats without a catalogue reference
  C12 requirement quality     — Team 3's own requirements: duplicates, no wording, low confidence, a measure
                                that does not fit the threat type
  C13 across use cases        — the same asset (by name) in the other use cases of the product: different
                                security attributes, different risk or treatment for the same STRIDE type.
                                Needs `other_usecases`; skipped (and said so) without it.

Severity is not flat. Every issue says why in `severity_reason`. For gaps (C1, C5) it rises when the data
crosses in from outside the product, carries a command or a credential, or another use case rates a
threat on the same asset High.

Model check (on by DEFAULT, see `llm_mode.py`; ``use_llm=False`` / ``TEAM3_USE_LLM=0`` turns it off):

  M1  prose contradictions    — between the item definition's assumptions/scope and the approved threats.
      Code keeps a finding only if both quotes are verbatim, the two sides share a specific (not generic
      security) word, and they are about the same component (the phone's storage is not the lock's).

Change impact (step 10): `change_impact(...)` diffs two versions of one artefact and walks the
link graph (diagram element → asset → threat → risk → compliance → requirement). `run()` adds an
imprecise impact entry for every stale baseline it finds, because without the old content only the
versions are known.

Confidence — how far the report can be trusted, as 0.95 × factors (each with a reason):
  coverage       checks that ran ÷ checks possible
  input_data     lowered when inputs the checks weigh by are empty (damage severities, catalogue refs)
  matching       lowered by findings that rest on name or text matching rather than exact ids
  model          lowered when the model check was on but could not run
Each issue carries its own `confidence` too (exact id match 0.95, name/text match 0.75–0.8, model 0.5).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Optional

from app.agents.base_agent import BaseAgent
from app.agents.llm_mode import use_llm_default
from app.agents.team3_prompts import CONSISTENCY_PROMPT_VERSION, CONSISTENCY_SYSTEM, CONSISTENCY_USER
from app.schemas.consistency_schema import ChangeImpact, CheckRun, ConsistencyIssue, ConsistencyReport

CONFIDENCE_CEILING = 0.95
CHECKS = [
    ("C1", "orphans"), ("C2", "untreated threats"), ("C3", "diagram coverage"), ("C4", "broken references"),
    ("C5", "unthreatened boundary flows"), ("C6", "diagram integrity"), ("C7", "attribute vs STRIDE"),
    ("C8", "risk record coherence"), ("C9", "requirement vs inputs"), ("C10", "stale artefacts"),
    ("C11", "missing data"), ("C12", "requirement quality"), ("C13", "across use cases"),
]
NEEDS_DIAGRAMS = {"C3", "C4", "C5", "C6"}
#: STRIDE category -> the security property a threat of that category violates.
STRIDE_ATTRIBUTE = {"S": "Auth", "T": "I", "I": "C", "D": "A"}
RISK_ORDER = {"very low": 1, "low": 2, "medium": 3, "high": 4, "very high": 5}
WORD = re.compile(r"[a-z0-9]{4,}")
#: Words that say nothing about WHICH thing a statement is about (M1 relevance rule).
GENERIC = {"secure", "security", "unauthorized", "unauthorised", "attacker", "attack", "threat", "sensitive",
           "protect", "protected", "protection", "information", "system", "manipulation", "leak"}
#: Component head words; a statement and a threat about different ones are unrelated (M1).
COMPONENT_WORDS = {"phone": "phone", "smartphone": "phone", "router": "router", "mobile": "app", "app": "app",
                   "cloud": "cloud", "lock": "lock", "element": "secure element", "bootloader": "lock",
                   "firmware": "lock", "ota": "ota", "ble": "ble", "wi-fi": "wifi", "wifi": "wifi", "email": "email"}
#: Data that makes an unthreatened crossing serious: it carries a command or a credential.
CRITICAL = re.compile(r"\b(unlock|lock command|command|key|keys|e-key|token|credential|password|secret|nonce|mac|"
                      r"signature|firmware|permission|permissions)\b", re.I)
#: Issue confidence by how the finding was made.
ISSUE_CONF = {"exact": 0.95, "name": 0.8, "text": 0.75, "model": 0.5}
LOW_REQ_CONFIDENCE = 0.7
#: Severity reasons for checks whose severity follows directly from the data.
DEFAULT_WHY = {
    ("C2", "high"): "the untreated threat is rated High or above",
    ("C2", "medium"): "the untreated threat is rated Medium",
    ("C3", "high"): "a whole data store is missing from the asset table",
    ("C3", "medium"): "the payload crosses a trust boundary",
    ("C3", "low"): "the payload stays inside one trust zone",
    "C4": "a broken id hides what the asset really is",
    ("C6", "high"): "a flow end that does not exist breaks every check that walks the diagram",
    ("C6", "medium"): "the zone of an element is ambiguous, so boundary checks may be wrong",
    ("C8", "high"): "the residual risk is above the risk it should reduce",
    "C8": "the risk record contradicts itself",
    "C9": "the requirement rests on values that changed",
    "C10": "an artefact was built on an older approved version",
    ("C11", "medium"): "threats without a catalogue reference cannot be checked against the knowledge base",
    ("C11", "low"): "missing input, not a finding about the product",
}
DUPLICATE_JACCARD = 0.7
STOPWORDS = {"with", "from", "that", "this", "into", "through", "there", "their", "data", "have", "user",
             "access", "only", "will", "shall", "gives", "provides", "via"}
PAYLOAD_REF = re.compile(r"^(?P<el>[A-Za-z]+\d+)(?:#(?P<idx>\d+))?$")


def _tkey(tid: str) -> int:
    return int(tid[1:]) if tid[1:].isdigit() else 10**6


def _canon(obj) -> str:
    drop = {"qid", "asset_qids", "threat_qid", "approved_at", "approved_by", "confirmed_by"}
    clean = {k: v for k, v in obj.items() if k not in drop} if isinstance(obj, dict) else obj
    return json.dumps(clean, sort_keys=True, ensure_ascii=False, default=str)


class ConsistencyAgent(BaseAgent):
    name = "consistency_agent"
    artefact_type = "consistency"
    prompt_template_version = CONSISTENCY_PROMPT_VERSION

    def __init__(self, use_llm: Optional[bool] = None, other_usecases: Optional[dict] = None) -> None:
        """
        other_usecases: {usecase_id: {"assets": …, "threats": …, "risks": …}} for the product's other use
        cases (Team 1/Team 2 inputs). Used by C13 only; the current use case is ignored if present.
        """
        super().__init__()
        self.use_llm = use_llm_default() if use_llm is None else use_llm
        self.other_usecases = other_usecases or {}

    def run(
        self,
        *,
        session_id: str,
        item_definition: dict,
        usecase: dict,
        diagrams: Optional[dict],
        assets: dict,
        threats: dict,
        risks: dict,
        compliance: dict,
        requirements: dict,
        traceability: dict,
        versions: dict,
    ) -> ConsistencyReport:
        uc = usecase["id"]
        self._uc = uc
        self._issues: list[ConsistencyIssue] = []
        ctx = self._context(assets, threats, risks, compliance, requirements)
        ctx["others"] = {k: self._context(v.get("assets") or {}, v.get("threats") or {}, v.get("risks") or {}, {},
                                          {}) for k, v in sorted(self.other_usecases.items()) if k != uc}
        ctx["flow_gaps"] = self._flow_gaps(diagrams, ctx) if diagrams else []
        runs: list[CheckRun] = []
        impacts: list[ChangeImpact] = []

        def do(cid: str, name: str, fn) -> None:
            if cid in NEEDS_DIAGRAMS and not diagrams:
                runs.append(CheckRun(id=cid, name=name, ran=False, skipped_reason="no approved diagrams supplied"))
                return
            if cid == "C13" and not ctx["others"]:
                runs.append(CheckRun(id=cid, name=name, ran=False,
                                     skipped_reason="no other use cases of the product supplied"))
                return
            before = len(self._issues)
            fn()
            runs.append(CheckRun(id=cid, name=name, ran=True, issues=len(self._issues) - before))

        do("C1", "orphans", lambda: self._c1_orphans(traceability, ctx))
        do("C2", "untreated threats", lambda: self._c2_untreated(ctx))
        do("C3", "diagram coverage", lambda: self._c3_coverage(diagrams, assets))
        do("C4", "broken references", lambda: self._c4_references(diagrams, assets))
        do("C5", "unthreatened boundary flows", lambda: self._c5_flows(ctx))
        do("C6", "diagram integrity", lambda: self._c6_diagram(diagrams))
        do("C7", "attribute vs STRIDE", lambda: self._c7_attributes(ctx))
        do("C8", "risk record coherence", lambda: self._c8_risks(ctx))
        do("C9", "requirement vs inputs", lambda: self._c9_requirements(ctx))
        do("C10", "stale artefacts", lambda: impacts.extend(
            self._c10_stale(item_definition, usecase, diagrams, assets, threats, risks, compliance,
                            requirements, traceability, versions, ctx)))
        do("C11", "missing data", lambda: self._c11_missing(ctx))
        do("C12", "requirement quality", lambda: self._c12_requirement_quality(ctx))
        do("C13", "across use cases", lambda: self._c13_cross_usecase(ctx))
        m1_note = None
        if self.use_llm:
            before = len(self._issues)
            m1_note = self._m1_prose(item_definition, ctx, diagrams)
            runs.append(CheckRun(id="M1", name="prose contradictions (model)", ran=m1_note is None,
                                 issues=len(self._issues) - before, skipped_reason=m1_note))

        ran = sum(1 for r in runs if r.ran and r.id.startswith("C"))
        factors, reasons = self._confidence(runs, ran, ctx, m1_note)
        confidence = CONFIDENCE_CEILING
        for v in factors.values():
            confidence *= v
        sev = defaultdict(int)
        for i in self._issues:
            sev[i.severity] += 1
        skipped = [f"{r.id} ({r.skipped_reason})" for r in runs if not r.ran]
        return ConsistencyReport(
            id="CONS-01", session_id=session_id, usecase_id=uc, issues=self._issues, change_impact=impacts,
            checks=runs, counts={"issues": len(self._issues), "high": sev["high"], "medium": sev["medium"],
                                 "low": sev["low"], "checks_run": ran, "checks_possible": len(CHECKS)},
            confidence=round(confidence, 4), confidence_factors=factors, confidence_reasons=reasons,
            ai_rationale=(f"{ran}/{len(CHECKS)} deterministic checks ran; {len(self._issues)} issue(s) "
                          f"({sev['high']} high, {sev['medium']} medium, {sev['low']} low); "
                          f"{len(impacts)} change-impact entr(y/ies)."
                          + (f" Skipped: {', '.join(skipped)}." if skipped else "")
                          + (" Model prose check on." if self.use_llm else " No model used.")),
        )

    def _confidence(self, runs: list[CheckRun], ran: int, ctx: dict, m1_note: Optional[str]):
        """Report confidence factors (1.0 = no doubt), each below 1.0 with a reason."""
        f: dict[str, float] = {}
        why: list[str] = []
        f["coverage"] = round(ran / len(CHECKS), 4)
        if ran < len(CHECKS):
            why.append(f"coverage {f['coverage']:.2f}: {len(CHECKS) - ran} of {len(CHECKS)} checks could not run ("
                       + ", ".join(r.id for r in runs if not r.ran and r.id.startswith("C")) + ")")
        data = 1.0
        assets = ctx["assets"]
        if assets:
            no_sev = sum(1 for a in assets.values()
                         if not any(d.get("severity") for d in a.get("damage_scenarios") or []))
            if no_sev:
                data -= 0.1 * no_sev / len(assets)
                why.append(f"input_data: {no_sev}/{len(assets)} assets have no damage severity, so severity is "
                           "weighed by data type and boundary only")
        threats = ctx["threat_list"]
        if threats:
            no_ref = sum(1 for t in threats if not t.get("references"))
            if no_ref:
                data -= 0.05 * no_ref / len(threats)
                why.append(f"input_data: {no_ref}/{len(threats)} threats cite no catalogue entry")
        f["input_data"] = round(data, 4)
        if self._issues:
            fuzzy = [i for i in self._issues if i.confidence < ISSUE_CONF["exact"]]
            f["matching"] = round(1 - 0.2 * len(fuzzy) / len(self._issues), 4)
            if fuzzy:
                why.append(f"matching: {len(fuzzy)} of {len(self._issues)} findings rest on name, text or model "
                           "matching rather than exact ids (" + ", ".join(i.id for i in fuzzy) + ")")
        else:
            f["matching"] = 1.0
        f["model"] = 0.9 if (self.use_llm and m1_note) else 1.0
        if f["model"] < 1:
            why.append(f"model: the prose check could not run ({m1_note})")
        return f, why

    # ── helpers ─────────────────────────────────────────────────────

    def _q(self, local: str) -> str:
        return f"{self._uc}/{local}"

    def _add(self, check: str, kind: str, severity: str, affected: list[str], description: str, evidence: str,
             fix: str, elements: Optional[list[str]] = None, source: str = "rule", why: str = "",
             conf: str = "exact") -> None:
        self._issues.append(ConsistencyIssue(
            id=f"CI-{len(self._issues) + 1:02d}", check=check, kind=kind, severity=severity,
            affected_ids=[self._q(a) if "/" not in a else a for a in affected], description=description,
            evidence=evidence, proposed_fix=fix, elements=[self._q(e) for e in (elements or [])], source=source,
            severity_reason=why or DEFAULT_WHY.get((check, severity), DEFAULT_WHY.get(check, "")),
            confidence=ISSUE_CONF[conf]))

    @staticmethod
    def _norm(name: str) -> str:
        return re.sub(r"\s+", " ", str(name or "").strip().lower())

    def _other_high(self, ctx: dict, aid: str) -> list[str]:
        """Threats another use case rates High (or above) on an asset with the same name."""
        name = self._norm(ctx["assets"].get(aid, {}).get("name"))
        out = []
        for ouc, octx in ctx["others"].items():
            for oa in octx["assets"].values():
                if self._norm(oa.get("name")) != name:
                    continue
                for t in octx["threat_list"]:
                    lvl = str(octx["risks"].get(t["id"], {}).get("risk_level", ""))
                    if oa["id"] in t.get("asset_ids", []) and RISK_ORDER.get(lvl.lower(), 0) >= RISK_ORDER["high"]:
                        out.append(f"{ouc} rates {t['id']} ({'/'.join(t.get('stride') or [])}) on "
                                   f"'{oa.get('name')}' {lvl}")
        return out

    def _aggravating(self, ctx: dict, asset_ids: list[str], outer: Optional[str] = None) -> list[str]:
        """Reasons an unthreatened item is serious, in words."""
        out = []
        if outer:
            out.append(f"it enters from outside the product ({outer})")
        crit = [f"{a} '{ctx['assets'][a].get('name')}'" for a in asset_ids
                if a in ctx["assets"] and CRITICAL.search(str(ctx["assets"][a].get("name", "")))]
        if crit:
            out.append("it carries a command or credential: " + ", ".join(crit))
        hot = [h for a in asset_ids for h in self._other_high(ctx, a)]
        if hot:
            out.append("another use case rates a threat on the same data High: " + "; ".join(hot[:3]))
        return out

    @staticmethod
    def _context(assets, threats, risks, compliance, requirements) -> dict:
        threat_list = sorted(threats.get("threats", []), key=lambda t: _tkey(t["id"]))
        reqs = [r for r in requirements.get("requirements", []) if r.get("status", "proposed") != "rejected"]
        covered = defaultdict(list)
        for r in reqs:
            for t in r.get("source_threats", []):
                covered[t].append(r["id"])
        return {
            "assets": {a["id"]: a for a in assets.get("assets", [])},
            "threats": {t["id"]: t for t in threat_list},
            "threat_list": threat_list,
            "risks": {r["threat_id"]: r for r in risks.get("risks", [])},
            "maps": {m["threat_id"]: m for m in compliance.get("mappings", [])},
            "reqs": reqs,
            "covered": covered,
            "targeted": {a for t in threat_list for a in t.get("asset_ids", [])},
        }

    @staticmethod
    def _source_elements(asset: dict) -> list[str]:
        src = asset.get("source") or {}
        els = list(src.get("elements") or [])
        if src.get("element_id") and src["element_id"] not in [e.split("#")[0] for e in els]:
            els.append(src["element_id"])
        return els

    # ── C1–C11 ──────────────────────────────────────────────────────

    def _c1_orphans(self, traceability: dict, ctx: dict) -> None:
        in_c5 = {a for g in ctx["flow_gaps"] for a in g["carried"]}
        by_kind: dict[str, list] = defaultdict(list)
        skipped = []
        for o in traceability.get("orphans", []):
            if o["kind"] == "asset" and o["id"] in in_c5:
                skipped.append(o["id"])
                continue
            by_kind[o["kind"]].append(o)
        for kind, items in by_kind.items():
            ids = [o["id"] for o in items]
            evidence = "Trace/Audit orphans: " + "; ".join(f"{o['id']}: {o['reason']}" for o in items)
            if kind == "asset":
                reasons = self._aggravating(ctx, ids)
                sev = "medium" if reasons else "low"
                named = ", ".join(f"{a} '{ctx['assets'].get(a, {}).get('name', '?')}'" for a in ids)
                self._add("C1", "orphan", sev, ids,
                          f"{len(ids)} asset(s) have no approved threat and no requirement: {named}."
                          + (f" (Assets {', '.join(skipped)} are reported under C5 with their boundary flow.)"
                             if skipped else ""),
                          evidence, "Add a threat for each asset, or record why none applies.",
                          why=("; ".join(reasons) if reasons else
                               "no command or credential, no boundary crossing, no High rating elsewhere"))
            else:
                self._add("C1", "orphan", "high", ids,
                          f"{len(ids)} {kind}(s) not fully traced: {', '.join(ids)}.", evidence,
                          "Link each one, or record why it needs no link.",
                          why=f"a {kind} without its links breaks the trace chain the audit relies on")

    def _c2_untreated(self, ctx: dict) -> None:
        for tid, risk in ctx["risks"].items():
            if tid not in ctx["threats"] or ctx["covered"].get(tid):
                continue
            level = str(risk.get("risk_level", ""))
            if RISK_ORDER.get(level.lower(), 0) >= RISK_ORDER["medium"]:
                self._add("C2", "untreated_threat", "high" if RISK_ORDER[level.lower()] >= 4 else "medium", [tid],
                          f"{tid} is rated {level} ({risk.get('treatment')}) but no requirement treats it.",
                          f"risks[{tid}].risk_level={level}, treatment={risk.get('treatment')}; no requirement "
                          f"cites {tid}", "Derive a requirement, or record a Share/Retain/Avoid decision with rationale.")

    def _c3_coverage(self, diagrams: dict, assets: dict) -> None:
        covered = set()
        for a in assets.get("assets", []):
            for el in self._source_elements(a):
                covered.add(el)

        excluded = {x.get("element") for x in assets.get("excluded", []) if x.get("element")}
        boundary = {f["id"]: (f.get("from_boundary"), f.get("to_boundary")) for f in diagrams.get("data_flows", [])}
        for e in diagrams.get("entities", []):
            if e.get("entity_type") == "data_store" and e["id"] not in covered and e["id"] not in excluded:
                self._add("C3", "missing_asset", "high", [e["id"]],
                          f"Data store {e['id']} '{e.get('name')}' is neither an asset nor excluded.",
                          f"diagram.entities[{e['id']}] entity_type=data_store, sensitivity={e.get('sensitivity')}; "
                          "no asset source or exclusion names it",
                          "Add it to the asset table, or exclude it with a reason.", elements=[e["id"]])
        for f in diagrams.get("data_flows", []):
            fb, tb = boundary[f["id"]]
            crossing = fb is not None and tb is not None and fb != tb
            for idx, field in enumerate(f.get("payload_fields") or [], start=1):
                ref = f"{f['id']}#{idx}"
                if ref in covered or f["id"] in covered or ref in excluded:
                    continue
                self._add("C3", "missing_asset", "medium" if crossing else "low", [ref],
                          f"Payload '{field}' of flow {f['id']} ({f.get('name')}) is not an asset.",
                          f"diagram.data_flows[{f['id']}].payload_fields[{idx - 1}]='{field}'"
                          + (f", crosses {fb}→{tb}" if crossing else "") + "; no asset source names it",
                          "Add the data item as an asset, or exclude it with a reason.", elements=[f["id"]])

    def _c4_references(self, diagrams: dict, assets: dict) -> None:
        entities = {e["id"] for e in diagrams.get("entities", [])}
        flows = {f["id"]: f for f in diagrams.get("data_flows", [])}
        for a in assets.get("assets", []):
            bad = []
            for el in self._source_elements(a):
                m = PAYLOAD_REF.match(el)
                if not m:
                    bad.append(el)
                    continue
                base, idx = m.group("el"), m.group("idx")
                if base not in entities and base not in flows:
                    bad.append(el)
                elif idx and (base not in flows or int(idx) > len(flows[base].get("payload_fields") or [])):
                    bad.append(el)
            if bad:
                self._add("C4", "broken_reference", "high", [a["id"]],
                          f"Asset {a['id']} '{a.get('name')}' cites diagram element(s) that do not exist: {bad}.",
                          f"assets[{a['id']}].source.elements={self._source_elements(a)}",
                          "Correct the asset's source, or re-run the Asset Agent on the approved diagram.",
                          elements=[b.split('#')[0] for b in bad])

    def _flow_gaps(self, diagrams: dict, ctx: dict) -> list[dict]:
        """Boundary-crossing flows whose assets no threat targets; same crossing + same assets = one group."""
        on_flow = defaultdict(set)
        for a in ctx["assets"].values():
            for el in self._source_elements(a):
                on_flow[el.split("#")[0]].add(a["id"])
        groups: dict[tuple, dict] = {}
        for f in diagrams.get("data_flows", []):
            fb, tb = f.get("from_boundary"), f.get("to_boundary")
            if fb is None or tb is None or fb == tb:
                continue
            carried = sorted(on_flow.get(f["id"], set()), key=lambda s: int(s.split("-")[1]))
            if carried and not (set(carried) & ctx["targeted"]):
                g = groups.setdefault((fb, tb, tuple(carried)), {"from": fb, "to": tb, "carried": carried,
                                                                 "flows": []})
                g["flows"].append(f)
        return list(groups.values())

    def _c5_flows(self, ctx: dict) -> None:
        for g in ctx["flow_gaps"]:
            fb, tb, carried, flows = g["from"], g["to"], g["carried"], g["flows"]
            outer = fb if fb.lower() == "external" else (tb if tb.lower() == "external" else None)
            reasons = self._aggravating(ctx, carried, outer)
            names = ", ".join(f"{f['id']} ({f.get('name')})" for f in flows)
            what = ", ".join(f"{a} {ctx['assets'][a].get('name')!r}" for a in carried)
            label = "Flow" if len(flows) == 1 else "Flows"
            self._add("C5", "unthreatened_flow", "high" if reasons else "medium", carried,
                      f"{label} {names} cross{'es' if len(flows) == 1 else ''} {fb}→{tb}, but none of the assets "
                      f"carried ({what}) has an "
                      "approved threat.",
                      "; ".join(f"diagram.data_flows[{f['id']}] {f.get('source')}→{f.get('destination')}"
                                for f in flows) + f" carry {carried}; threats target none of them",
                      "Ask Team 2 to analyse this boundary crossing, or record why it is out of scope.",
                      elements=[f["id"] for f in flows],
                      why=("; ".join(reasons) if reasons else
                           "crosses a trust boundary, but carries no command or credential and no other use case "
                           "rates a High threat on it"))

    def _c6_diagram(self, diagrams: dict) -> None:
        ents = {e["id"]: e for e in diagrams.get("entities", [])}
        members = {}
        for tb in diagrams.get("trust_boundaries", []):
            for m in tb.get("members", []):
                members[m] = tb["id"]
        for e in ents.values():
            stated, listed = e.get("trust_boundary"), members.get(e["id"])
            if stated and listed and stated != listed:
                self._add("C6", "contradiction", "medium", [e["id"]],
                          f"{e['id']} '{e.get('name')}' is placed in {stated} but listed as a member of {listed}.",
                          f"entities[{e['id']}].trust_boundary={stated}; trust_boundaries[{listed}].members has it",
                          "Fix the diagram so the element is in one zone.", elements=[e["id"]])
        for f in diagrams.get("data_flows", []):
            missing = [x for x in (f.get("source"), f.get("destination")) if x not in ents]
            if missing:
                self._add("C6", "broken_reference", "high", [f["id"]],
                          f"Flow {f['id']} connects element(s) {missing} that are not in the diagram.",
                          f"data_flows[{f['id']}] source={f.get('source')}, destination={f.get('destination')}",
                          "Fix the flow's endpoints.", elements=[f["id"]])
                continue
            for end, key in ((f["source"], "from_boundary"), (f["destination"], "to_boundary")):
                stated, actual = f.get(key), ents[end].get("trust_boundary")
                if stated is not None and actual is not None and stated != actual:
                    self._add("C6", "contradiction", "medium", [f["id"]],
                              f"Flow {f['id']} says {key}={stated}, but {end} is in {actual}.",
                              f"data_flows[{f['id']}].{key}={stated}; entities[{end}].trust_boundary={actual}",
                              "Fix the flow's boundary or the element's zone.", elements=[f["id"], end])

    def _c7_attributes(self, ctx: dict) -> None:
        for t in ctx["threat_list"]:
            for aid in t.get("asset_ids", []):
                a = ctx["assets"].get(aid)
                if not a:
                    continue
                attrs = set(a.get("attributes") or [])
                for s in t.get("stride") or []:
                    need = STRIDE_ATTRIBUTE.get(str(s).upper()[:1])
                    if need and need not in attrs:
                        lvl = str(ctx["risks"].get(t["id"], {}).get("risk_level") or "unrated")
                        high = RISK_ORDER.get(lvl.lower(), 0) >= RISK_ORDER["high"]
                        self._add("C7", "contradiction", "medium" if high else "low", [t["id"], aid],
                                  f"{t['id']} is a STRIDE-{s} threat (violates {need}) on {aid} '{a.get('name')}', "
                                  f"but the asset table does not list {need} for it.",
                                  f"threats[{t['id']}].stride={t.get('stride')}; assets[{aid}].attributes={sorted(attrs)}",
                                  f"Either add {need} to {aid}'s security attributes (Team 1), or re-classify the "
                                  "threat (Team 2).",
                                  why=f"{t['id']} is rated {lvl}: " + ("a High risk rests on a property the asset "
                                      "does not claim" if high else "the mismatch matters less below High"))

    def _c8_risks(self, ctx: dict) -> None:
        for tid, r in ctx["risks"].items():
            lvl, res = RISK_ORDER.get(str(r.get("risk_level", "")).lower()), RISK_ORDER.get(str(r.get("residual_risk", "")).lower())
            if lvl and res and res > lvl:
                self._add("C8", "contradiction", "high", [tid],
                          f"Residual risk of {tid} ({r['residual_risk']}) is above its risk ({r['risk_level']}).",
                          f"risks[{tid}].risk_level={r['risk_level']}, residual_risk={r['residual_risk']}",
                          "Re-assess the residual risk.")
            computed = r.get("computed_risk_level")
            if computed and computed != r.get("risk_level") and not r.get("adjusted"):
                self._add("C8", "contradiction", "medium", [tid],
                          f"{tid}'s risk level ({r.get('risk_level')}) differs from the computed level ({computed}) "
                          "but is not marked as adjusted.",
                          f"risks[{tid}].risk_level={r.get('risk_level')}, computed_risk_level={computed}, adjusted=False",
                          "Record the adjustment and its reason, or restore the computed level.")
            if r.get("adjusted") and not r.get("adjustment_reason"):
                self._add("C8", "missing_data", "low", [tid], f"{tid}'s risk was adjusted without a reason.",
                          f"risks[{tid}].adjusted=True, adjustment_reason empty", "Record why it was adjusted.")
            if tid in ctx["maps"] and r.get("treatment") != "Reduce":
                self._add("C8", "contradiction", "low", [tid],
                          f"{tid} has a required attack resistance but is treated by {r.get('treatment')}, not Reduce.",
                          f"risks[{tid}].treatment={r.get('treatment')}; compliance mapping rule "
                          f"{ctx['maps'][tid].get('rule_id')}", "Drop the resistance record, or change the treatment.")

    def _c9_requirements(self, ctx: dict) -> None:
        fields = (("risk_level", "risks", "risk_level"), ("treatment", "risks", "treatment"),
                  ("residual_risk", "risks", "residual_risk"),
                  ("required_resistance", "maps", "required_resistance"), ("sesip_level", "maps", "sesip_level"),
                  ("cc_eal", "maps", "cc_eal"), ("assurance_component", "maps", "assurance_component"))
        for req in ctx["reqs"]:
            for tid in req.get("source_threats", []):
                for rfield, table, sfield in fields:
                    if rfield not in req or req[rfield] is None:
                        continue
                    src = ctx[table].get(tid)
                    if src is not None and src.get(sfield) != req[rfield]:
                        self._add("C9", "stale_assumption", "high", [req["id"], tid],
                                  f"{req['id']} assumes {rfield}={req[rfield]!r}, but {tid}'s record now says "
                                  f"{src.get(sfield)!r}.",
                                  f"requirements[{req['id']}].{rfield}={req[rfield]!r}; {table}[{tid}].{sfield}="
                                  f"{src.get(sfield)!r}", "Re-derive the requirement from the current record.")

    def _c10_stale(self, item_definition, usecase, diagrams, assets, threats, risks, compliance, requirements,
                   traceability, versions, ctx) -> list[ChangeImpact]:
        pairs = [
            ("usecase", usecase, "item_definition_version", "item_definition"),
            ("diagram", diagrams or {}, "usecase_version", "usecase"),
            ("diagram", diagrams or {}, "item_definition_version", "item_definition"),
            ("asset", assets, "diagram_version", "diagram"),
            ("threat", threats, "asset_version", "asset"),
            ("risk", risks, "threat_version", "threat"),
            ("compliance", compliance, "risk_version", "risk"),
            ("requirement", requirements, "threat_version", "threat"),
            ("requirement", requirements, "risk_version", "risk"),
            ("requirement", requirements, "compliance_version", "compliance"),
            ("requirement", requirements, "asset_version", "asset"),
        ]
        pairs += [("trace_audit", {"v": v}, "v", k) for k, v in (traceability.get("source_versions") or {}).items()
                  if k != "trace_audit"]
        impacts = []
        for artefact, doc, field, upstream in pairs:
            built, current = doc.get(field), versions.get(upstream)
            if not isinstance(built, int) or not isinstance(current, int) or built == current:
                continue
            label = "trace_audit.source_versions" if artefact == "trace_audit" else f"{artefact}.{field}"
            self._add("C10", "stale_artefact", "high", [artefact],
                      f"The {artefact} artefact was built against {upstream} v{built}; the approved {upstream} is "
                      f"v{current}.", f"{label}={built}; versions.{upstream}={current}",
                      f"Re-run the {artefact} step against {upstream} v{current}.")
            impact = self.downstream_of(upstream, None, ctx)
            impacts.append(ChangeImpact(changed=upstream, from_version=built, to_version=current,
                                        affected_ids=impact["affected"], reasons=impact["reasons"], precise=False))
        return impacts

    def _c11_missing(self, ctx: dict) -> None:
        no_sev = [a for a in ctx["assets"]
                  if not any(ds.get("severity") for ds in ctx["assets"][a].get("damage_scenarios") or [])]
        if no_sev:
            self._add("C11", "missing_data", "low", no_sev,
                      f"{len(no_sev)} of {len(ctx['assets'])} assets have no damage-scenario severity.",
                      "assets[*].damage_scenarios[*].severity empty for " + ", ".join(no_sev),
                      "Team 1 to rate the damage scenarios; Team 3 uses Team 2's risk impact meanwhile and "
                      "invents none.")
        no_ref = [t["id"] for t in ctx["threat_list"] if not t.get("references")]
        if no_ref:
            self._add("C11", "missing_data", "medium", no_ref, "Threats without a catalogue reference (SRS §3.4 citations).",
                      f"threats[{', '.join(no_ref)}].references empty", "Team 2 to cite a CAPEC/ATT&CK/CWE entry.")

    # ── C12: Team 3's own requirements ──────────────────────────────

    def _req_core(self, req: dict) -> set:
        """Content words of the requirement sentence, without the resistance clause and the asset's own name."""
        text = re.split(r"\bThe protection shall be resistant\b", str(req.get("requirement") or ""))[0]
        own = set()
        for n in req.get("asset_names") or []:
            own |= self._content_words(str(n))
        return self._content_words(text) - own

    def _c12_requirement_quality(self, ctx: dict) -> None:
        reqs = ctx["reqs"]
        for r in reqs:
            if r.get("wording_source") == "failed" or not str(r.get("requirement") or "").strip():
                self._add("C12", "weak_requirement", "high", [r["id"]] + list(r.get("source_threats") or []),
                          f"{r['id']} has no usable wording: every model draft was refused.",
                          f"requirements[{r['id']}].wording_source={r.get('wording_source')!r}; "
                          f"note: {str(r.get('wording_note') or '')[:200]}",
                          "A reviewer writes the requirement, or rejects it with a reason.",
                          why="the threat has no requirement anyone can approve until a human writes one")
                continue
            factors = r.get("confidence_factors") or {}
            misses = [k for k in ("protective_action", "fits_threat_type") if factors.get(k, 1.0) < 1.0]
            if misses:
                stride = "/".join(s for t in r.get("source_threats") or []
                                  for s in (ctx["threats"].get(t, {}).get("stride") or []))
                self._add("C12", "weak_requirement", "medium", [r["id"]] + list(r.get("source_threats") or []),
                          f"{r['id']}'s measure may not address its STRIDE-{stride or '?'} threat.",
                          f"requirements[{r['id']}].confidence_factors: "
                          + ", ".join(f"{k}={factors[k]}" for k in misses)
                          + f"; text: \"{str(r.get('requirement'))[:160]}\"",
                          "Reword it so the measure stops the threat (e.g. authenticate for spoofing, verify "
                          "integrity for tampering, encrypt or restrict access for disclosure).",
                          why="a requirement that does not stop its threat leaves the risk untreated", conf="text")
            elif r.get("confidence") is not None and float(r["confidence"]) < LOW_REQ_CONFIDENCE:
                self._add("C12", "weak_requirement", "low", [r["id"]],
                          f"{r['id']} has low confidence ({float(r['confidence']):.0%}).",
                          f"requirements[{r['id']}].confidence={r['confidence']}; reasons: "
                          + "; ".join(r.get("confidence_reasons") or ["none recorded"]),
                          "Review the wording closely before approving it.",
                          why=f"below {LOW_REQ_CONFIDENCE:.0%}; the requirement agent's own checks raised doubts")
        # duplicates: the same sentence for different assets says nothing specific about either
        cores = [(r, self._req_core(r)) for r in reqs if r.get("wording_source") != "failed"]
        seen: set = set()
        for i, (a, wa) in enumerate(cores):
            if a["id"] in seen or len(wa) < 4:
                continue
            group = [a]
            for b, wb in cores[i + 1:]:
                if b["id"] not in seen and len(wb) >= 4 and len(wa & wb) / len(wa | wb) >= DUPLICATE_JACCARD:
                    group.append(b)
            if len(group) < 2:
                continue
            seen |= {g["id"] for g in group}
            ids = [g["id"] for g in group]
            self._add("C12", "duplicate_requirement", "medium",
                      ids + sorted({t for g in group for t in g.get("source_threats") or []}, key=_tkey),
                      f"{', '.join(ids)} state the same measure for different assets, so none says what is "
                      "specific to its threat.",
                      " | ".join(f"{g['id']}: \"{str(g.get('requirement')).split('. The protection')[0][:140]}\""
                                 for g in group),
                      "Make each one specific to its asset and threat, or merge them into one requirement "
                      "that names every asset.",
                      why="near-identical wording usually means the model fell back to a generic measure",
                      conf="text")

    # ── C13: across the product's use cases ─────────────────────────

    def _c13_cross_usecase(self, ctx: dict) -> None:
        attr_rows, attr_ids, risk_rows, risk_ids, worst = [], [], [], [], 0
        treat_diff = False
        for aid, a in ctx["assets"].items():
            name, attrs = self._norm(a.get("name")), sorted(a.get("attributes") or [])
            mine = {s: t for t in ctx["threat_list"] if aid in t.get("asset_ids", [])
                    for s in (t.get("stride") or [])}
            for ouc, octx in ctx["others"].items():
                for oa in octx["assets"].values():
                    if self._norm(oa.get("name")) != name:
                        continue
                    oattrs = sorted(oa.get("attributes") or [])
                    if oattrs != attrs:
                        attr_rows.append(f"{aid} '{a.get('name')}' is {','.join(attrs)} here but "
                                         f"{','.join(oattrs)} in {ouc} ({oa['id']})")
                        attr_ids += [aid, f"{ouc}/{oa['id']}"]
                    for ot in octx["threat_list"]:
                        if oa["id"] not in ot.get("asset_ids", []):
                            continue
                        for s in ot.get("stride") or []:
                            t = mine.get(s)
                            if not t:
                                continue
                            r1, r2 = ctx["risks"].get(t["id"], {}), octx["risks"].get(ot["id"], {})
                            l1, l2 = str(r1.get("risk_level", "")), str(r2.get("risk_level", ""))
                            gap = abs(RISK_ORDER.get(l1.lower(), 0) - RISK_ORDER.get(l2.lower(), 0))
                            tdiff = r1.get("treatment") != r2.get("treatment")
                            if gap or tdiff:
                                worst, treat_diff = max(worst, gap), treat_diff or tdiff
                                risk_rows.append(f"{aid} '{a.get('name')}' STRIDE-{s}: {t['id']} {l1}/"
                                                 f"{r1.get('treatment')} here, {ouc} {ot['id']} {l2}/"
                                                 f"{r2.get('treatment')}")
                                risk_ids += [t["id"], f"{ouc}/{ot['id']}"]
        if attr_rows:
            self._add("C13", "cross_usecase", "medium", list(dict.fromkeys(attr_ids)),
                      f"{len(attr_rows)} asset(s) have different security attributes in another use case.",
                      "; ".join(attr_rows),
                      "Team 1 to agree one set of attributes per asset across the product, or record why the "
                      "use case changes them.",
                      why="the same data cannot need a property in one use case and not in another without a "
                          "reason; C7 and severity depend on it", conf="name")
        if risk_rows:
            sev = "medium" if worst >= 2 or treat_diff else "low"
            self._add("C13", "cross_usecase", sev, list(dict.fromkeys(risk_ids)),
                      f"{len(risk_rows)} threat(s) of the same STRIDE type on the same asset are rated differently "
                      "in another use case.",
                      "; ".join(risk_rows),
                      "Team 2 to confirm each difference is intended (different attack path or feasibility), "
                      "or align the ratings.",
                      why=("a treatment differs, or ratings are two or more levels apart" if sev == "medium" else
                           "one level apart; can be a real difference in feasibility between use cases"),
                      conf="name")

    # ── M1: the optional model check ────────────────────────────────

    def _m1_prose(self, item_definition: dict, ctx: dict, diagrams: Optional[dict] = None) -> Optional[str]:
        statements = {f"assumptions[{i}]": s for i, s in enumerate(item_definition.get("assumptions") or [])}
        statements |= {f"out_scope[{i}]": s for i, s in enumerate(item_definition.get("out_scope") or [])}
        statements = {k: (v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)) for k, v in statements.items()}
        threat_text = {t["id"]: f"{t.get('scenario', '')} via {t.get('attack_vector', '')}" for t in ctx["threat_list"]}
        if not statements or not threat_text:
            return "no assumptions/scope statements or no threats to compare"
        prompt = CONSISTENCY_USER.format(
            statements="\n".join(f"- {k}: {v}" for k, v in statements.items()),
            threats="\n".join(f"- {k}: {v}" for k, v in threat_text.items()))
        try:
            reply = self._json(prompt, CONSISTENCY_SYSTEM, purpose="contradictions", temperature=0.0, max_tokens=800)
        except Exception as exc:  # noqa: BLE001
            return f"model call failed: {type(exc).__name__}"
        for f in (reply.get("findings") or [])[:10]:
            sid, tid = str(f.get("statement_id", "")), str(f.get("threat_id", ""))
            sq, tq = str(f.get("statement_quote", "")).strip(), str(f.get("threat_quote", "")).strip()
            # Evidence rule: both quotes must be verbatim (case-insensitive) and long enough to mean something.
            if (sid not in statements or tid not in threat_text or len(sq) < 8 or len(tq) < 8
                    or sq.lower() not in statements[sid].lower() or tq.lower() not in threat_text[tid].lower()):
                continue
            if not self._m1_related(statements[sid], ctx["threats"][tid], threat_text[tid], ctx):
                continue
            self._add("M1", "stale_assumption", "low", [tid],
                      f"The item definition's {sid} may contradict {tid}: {str(f.get('explanation', ''))[:300]}",
                      f'item_definition.{sid}: "{sq}" | {tid}: "{tq}"',
                      "Expert to confirm: revise the assumption, or explain why the threat is still in scope.",
                      source="model", conf="model",
                      why="a model finding; code confirmed the quotes and that both sides name the same component")
        return None

    def _m1_related(self, statement: str, threat: dict, threat_text: str, ctx: dict) -> bool:
        """
        Relevance rule: the two sides must share a specific word (generic security words do not count) and,
        when the statement names a component, the threat side must name the same one. "Phone OS gives secure
        storage" is about the phone; a threat on the lock's secure storage is not related to it.
        """
        shared = (self._content_words(statement) & self._content_words(threat_text)) - GENERIC
        if not shared:
            return False
        side = " ".join([threat_text] + [f"{ctx['assets'].get(a, {}).get('name', '')} "
                                         f"{ctx['assets'].get(a, {}).get('location', '')}"
                                         for a in threat.get("asset_ids", [])])
        mine, theirs = self._components(statement), self._components(side)
        return not mine or bool(mine & theirs)

    @staticmethod
    def _components(text: str) -> set:
        return {COMPONENT_WORDS[w] for w in re.findall(r"[a-z][a-z0-9-]*", text.lower()) if w in COMPONENT_WORDS}

    @staticmethod
    def _content_words(text: str) -> set:
        return {w for w in WORD.findall(text.lower()) if w not in STOPWORDS}

    # ── change impact (SRS §3.2 step 10) ────────────────────────────

    def downstream_of(self, changed: str, ids: Optional[set], ctx: dict, diagrams: Optional[dict] = None) -> dict:
        """
        Everything downstream of `ids` in artefact `changed` (None = every item of it).
        Returns {"affected": [qualified ids], "reasons": {id: why}}.
        """
        q = self._q
        reasons: dict[str, str] = {}

        def hit(key: str, why: str) -> None:
            reasons.setdefault(key, why)

        threats_hit: set = set()
        if changed in ("item_definition", "usecase", "diagram", "asset"):
            asset_ids = set(ctx["assets"]) if ids is None or changed in ("item_definition", "usecase") else set()
            if changed == "diagram" and ids is not None:
                for a in ctx["assets"].values():
                    if {e.split("#")[0] for e in self._source_elements(a)} & ids:
                        asset_ids.add(a["id"])
            elif changed == "asset" and ids is not None:
                asset_ids = set(ids)
            for a in sorted(asset_ids, key=lambda s: int(s.split("-")[1]) if s.split("-")[-1].isdigit() else 0):
                if changed != "asset" or ids is None:
                    hit(q(a), f"its source changed ({changed})")
            threats_hit = {t["id"] for t in ctx["threat_list"] if set(t.get("asset_ids", [])) & asset_ids}
            for t in threats_hit:
                hit(q(t), f"targets changed asset(s) {sorted(set(ctx['threats'][t]['asset_ids']) & asset_ids)}")
        elif changed == "threat":
            threats_hit = set(ctx["threats"]) if ids is None else set(ids)
        elif changed in ("risk", "compliance"):
            threats_hit = set(ctx["risks"] if changed == "risk" else ctx["maps"]) if ids is None else set(ids)
        for t in sorted(threats_hit, key=_tkey):
            if changed in ("item_definition", "usecase", "diagram", "asset", "threat"):
                r = ctx["risks"].get(t)
                if r:
                    hit(q(r.get("risk_id") or f"risk:{t}"), f"risk of {t}, which is affected")
            if changed != "compliance" and t in ctx["maps"]:
                hit(q(f"compliance:{t}"), f"resistance mapping of {t}, which is affected")
            for sr in ctx["covered"].get(t, []):
                hit(q(sr), f"derived from {t}, which is affected")
        if reasons:
            hit(q("TRACE-01"), "the traceability matrix joins the affected items")
            hit(q("CONS-01"), "this consistency report checks them")
        return {"affected": list(reasons), "reasons": reasons}

    def change_impact(self, *, changed: str, before: dict, after: dict, from_version: int, to_version: int,
                      usecase_id: str, assets: dict, threats: dict, risks: dict, compliance: dict,
                      requirements: dict) -> ChangeImpact:
        """
        Diff two versions of one artefact (`changed` in asset | diagram | threat | risk | compliance) and
        list every downstream item to re-validate. `assets … requirements` are the existing artefacts that
        hang off it (typically built against `before`). The link graph is the union of `before` and
        `after`, so items that hung off a removed or changed record are found too. Pure: no side effects.
        """
        self._uc = usecase_id
        key = {"asset": ("assets", "id"), "threat": ("threats", "id"), "risk": ("risks", "threat_id"),
               "compliance": ("mappings", "threat_id")}
        if changed == "diagram":
            def items(doc):
                return {x["id"]: x for k in ("entities", "data_flows") for x in doc.get(k) or []}
        elif changed in key:
            lst, k = key[changed]

            def items(doc):
                return {x[k]: x for x in doc.get(lst) or []}
        else:
            raise ValueError(f"change_impact: unsupported artefact {changed!r}")
        b, a = items(before), items(after)
        added, removed = set(a) - set(b), set(b) - set(a)
        modified = {i for i in set(a) & set(b) if _canon(a[i]) != _canon(b[i])}
        changed_ids = added | removed | modified

        graph = {"asset": assets, "threat": threats, "risk": risks, "compliance": compliance}
        if changed in key:
            lst, _ = key[changed]
            graph[changed] = {lst: list((b | a).values())}       # union: after wins, removed items kept
        ctx = self._context(graph["asset"], graph["threat"], graph["risk"], graph["compliance"], requirements)
        down = self.downstream_of(changed, changed_ids, ctx)
        tag = {i: ("added" if i in added else "removed" if i in removed else "modified") for i in changed_ids}
        reasons = {self._q(i): f"{tag[i]} in {changed} v{from_version}->v{to_version}" for i in changed_ids}
        reasons |= {k: v for k, v in down["reasons"].items() if k not in reasons}
        return ChangeImpact(changed=changed, from_version=from_version, to_version=to_version,
                            changed_ids=sorted(self._q(i) for i in changed_ids),
                            affected_ids=[k for k in down["affected"] if k not in {self._q(i) for i in changed_ids}],
                            reasons=reasons, precise=True)
