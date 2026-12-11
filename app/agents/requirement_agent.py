"""
Requirements Agent — SRS §3.1, §3.2 step 7. YOURS.

One requirement per approved threat, derived from the threat, its risk
(level, treatment, residual risk) and, for "Reduce", its required attack
resistance (JIL / SESIP / CC EAL / AVA_VAN).

Deterministic code decides (SRS §3.4 determinism boundary):
  * which threats get a requirement, and of which type (by treatment);
  * every link — threat, asset, risk id, compliance rule — validated against the inputs;
    a requirement citing an id that does not exist is refused, never kept;
  * the resistance level, copied verbatim from Team 2's compliance mapping;
  * numbering (SR-01… in threat order), confidence and completeness.

Wording and verification are drafted by the model by DEFAULT (llama3.1:8b via
Team 1's BaseAgent; see `llm_mode.py`). Code first builds a template draft from
the facts, the model rewrites it, and code checks the reply (one "shall"
sentence, no identifiers or clause numbers that are not in the facts). If the
check or the call fails, the template is kept and the reason recorded. The
template is always stored next to the model's wording (`template_text`) so the
reviewer can compare. The resistance clause is always appended by code.
``use_llm=False`` / ``TEAM3_USE_LLM=0`` gives the templates only.

Every requirement starts with ``status="proposed"`` — a human approves the wording.
"""

from __future__ import annotations

import re
from typing import Optional

from app.agents.base_agent import BaseAgent
from app.agents.llm_mode import use_llm_default
from app.agents import team3_prompts as P
from app.agents.team3_prompts import REQUIREMENT_PROMPT_VERSION
from app.schemas.asset_schema import KBCitation
from app.schemas.common import OpenQuestion
from app.schemas.requirement_schema import RejectedRequirement, RequirementSet, SecurityRequirement

#: Full confidence belongs only to a human-approved artefact.
CONFIDENCE_CEILING = 0.95
TYPE_BY_TREATMENT = {"Reduce": "security_control", "Share": "risk_sharing",
                     "Retain": "risk_acceptance", "Avoid": "risk_avoidance"}
STRIDE_ORDER = "STRIDE"
#: Identifier-like tokens the model must not invent.
ID_TOKEN = re.compile(r"\b(?:UC-\d+|AS-\d+|SR-\d+|DS-?\d+|T\d+(?:\.\d+)?|CAPEC-\d+|CWE-\d+|EAL\s?\d\+?|"
                      r"SESIP\s?\d|AVA_[A-Z]+\.\d|ISO(?:/SAE)?\s?\d+)\b", re.IGNORECASE)
FORBIDDEN = re.compile(r"§|\bclause\b", re.IGNORECASE)


def _threat_key(tid: str) -> int:
    return int(tid[1:]) if tid[1:].isdigit() else 10**6


def _lc_first(text: str) -> str:
    """'Unauthorized access' -> 'unauthorized access', but keep 'OTA update' / 'BLE …'."""
    text = (text or "").strip().rstrip(".")
    if len(text) > 1 and text[0].isupper() and not text[1].isupper():
        return text[0].lower() + text[1:]
    return text


def _primary_stride(stride: list[str]) -> str:
    letters = [s.strip().upper()[:1] for s in stride or [] if s]
    letters = [s for s in letters if s in STRIDE_ORDER]
    return letters[0] if letters else "T"


class RequirementAgent(BaseAgent):
    name = "requirement_agent"
    artefact_type = "requirement"
    prompt_template_version = REQUIREMENT_PROMPT_VERSION

    def __init__(self, use_llm: Optional[bool] = None) -> None:
        super().__init__()
        self.use_llm = use_llm_default() if use_llm is None else use_llm

    # ── the contract ─────────────────────────────────────────────────

    def run(
        self,
        *,
        session_id: str,
        usecase: dict,
        assets: dict,
        threats: dict,
        risks: dict,
        compliance: dict,
        versions: dict,
    ) -> RequirementSet:
        uc = usecase["id"]
        asset_by_id = {a["id"]: a for a in assets.get("assets", [])}
        risk_by_threat = {r["threat_id"]: r for r in risks.get("risks", [])}
        mapping_by_threat = {m["threat_id"]: m for m in compliance.get("mappings", [])}
        threat_list = sorted(threats.get("threats", []), key=lambda t: _threat_key(t["id"]))
        threat_ids = {t["id"] for t in threat_list}

        requirements: list[SecurityRequirement] = []
        rejected: list[RejectedRequirement] = []
        untreated: list[str] = []
        questions: list[OpenQuestion] = []

        for threat in threat_list:
            tid = threat["id"]
            risk = risk_by_threat.get(tid)
            if risk is None:
                untreated.append(tid)
                questions.append(OpenQuestion(field=f"risks[{tid}]", srs_ref="2.6",
                                              question=f"{tid} has no approved risk value, so no treatment is known. "
                                                       "Rate it, or retire the threat."))
                continue
            problem = self._invalid_links(threat, risk, mapping_by_threat.get(tid), asset_by_id, threat_ids)
            if problem:
                rejected.append(RejectedRequirement(threat_id=tid, reason=problem))
                untreated.append(tid)
                continue
            req = self._derive(uc, len(requirements) + 1, threat, risk, mapping_by_threat.get(tid), asset_by_id)
            if req.treatment == "Reduce" and not req.required_resistance:
                questions.append(OpenQuestion(field=f"{req.id}.required_resistance", srs_ref="2.7",
                                              question=f"{tid} is treated by Reduce but has no required attack "
                                                       "resistance in the compliance mapping."))
            if req.treatment == "Share":
                questions.append(OpenQuestion(field=f"{req.id}.requirement", srs_ref="2.6",
                                              question=f"Which party takes the shared risk of {tid}?"))
            requirements.append(req)

        # Set-level confidence: share of approved threats covered by a complete requirement.
        complete = sum(1 for r in requirements if all(r.completeness.values()))
        confidence = CONFIDENCE_CEILING * complete / len(threat_list) if threat_list else 0.0
        by_type = {}
        for r in requirements:
            by_type[r.requirement_type] = by_type.get(r.requirement_type, 0) + 1

        return RequirementSet(
            id="REQ-01",
            session_id=session_id,
            usecase_id=uc,
            threat_version=versions["threat"],
            risk_version=versions["risk"],
            compliance_version=versions["compliance"],
            asset_version=versions.get("asset"),
            source_versions={k: v for k, v in versions.items() if isinstance(v, int)},
            requirements=requirements,
            untreated_threats=untreated,
            rejected=rejected,
            open_questions=questions,
            wording_mode="llm" if self.use_llm else "template",
            confidence=round(confidence, 4),
            ai_rationale=(
                f"{len(requirements)} requirement(s) for {len(threat_list)} approved threat(s) of {uc} "
                f"({', '.join(f'{v} {k}' for k, v in sorted(by_type.items())) or 'none'}); "
                f"{complete} complete; {len(rejected)} refused for unknown ids; {len(untreated)} untreated. "
                f"Wording: {'model-rephrased where it passed the checks' if self.use_llm else 'deterministic templates'}; "
                "links, levels and confidence computed in code."
            ),
        )

    # ── deterministic parts ─────────────────────────────────────────

    @staticmethod
    def _invalid_links(threat: dict, risk: dict, mapping: Optional[dict], asset_by_id: dict,
                       threat_ids: set) -> Optional[str]:
        """A requirement may only cite ids that exist in the approved inputs."""
        unknown = [a for a in threat.get("asset_ids") or [] if a not in asset_by_id]
        if not threat.get("asset_ids"):
            return "the threat targets no asset"
        if unknown:
            return f"asset id(s) {unknown} are not in the approved asset table"
        if threat["id"] not in threat_ids:  # defensive: the caller iterates the approved list
            return f"threat {threat['id']!r} is not in the approved threat list"
        # risk and mapping are looked up by this threat's id, so their threat link is valid by construction.
        if risk.get("treatment") not in TYPE_BY_TREATMENT:
            return f"unknown treatment {risk.get('treatment')!r}"
        return None

    def _derive(self, uc: str, n: int, threat: dict, risk: dict, mapping: Optional[dict],
                asset_by_id: dict) -> SecurityRequirement:
        tid, treatment = threat["id"], risk["treatment"]
        sr = f"SR-{n:02d}"
        asset_ids = list(threat["asset_ids"])
        names = [asset_by_id[a].get("name") or a for a in asset_ids]
        fill = {
            "asset": " and ".join(names),
            "scenario": _lc_first(threat.get("scenario", "")),
            "vector": _lc_first(threat.get("attack_vector") or "exposed interface"),
            "level": risk.get("risk_level"),
            "residual": risk.get("residual_risk") or "not stated",
        }
        stride = _primary_stride(threat.get("stride"))
        m = mapping if (mapping and treatment == "Reduce") else None

        if treatment == "Reduce":
            text, verify = P.REDUCE_CONTROL[stride].format(**fill), P.REDUCE_VERIFY[stride].format(**fill)
        elif treatment == "Share":
            text, verify = P.SHARE_TEXT.format(**fill), P.SHARE_VERIFY
        elif treatment == "Retain":
            text, verify = P.RETAIN_TEXT.format(**fill), P.RETAIN_VERIFY
        else:
            text, verify = P.AVOID_TEXT.format(**fill), P.AVOID_VERIFY.format(**fill)

        source, note, template_text = "template", "", text
        if self.use_llm:
            text, verify, source, note = self._rephrase(threat, risk, fill, names, text, verify)

        if m:
            res = {"required_resistance_lc": _lc_first(m.get("required_resistance", "")),
                   "jil": m.get("jil_attack_potential"), "sesip": m.get("sesip_level"),
                   "eal": m.get("cc_eal"), "ava": m.get("assurance_component") or "AVA_VAN"}
            text = f"{text} {P.RESISTANCE_CLAUSE.format(**res)}"
            template_text = f"{template_text} {P.RESISTANCE_CLAUSE.format(**res)}"
            if m.get("assurance_component"):
                verify = f"{verify}{P.RESISTANCE_VERIFY.format(**res)}"

        ref = (threat.get("references") or [None])[0]
        citation = KBCitation(
            source=ref["source"], reference_id=ref["reference_id"],
            description=threat.get("citation") or f"Carried forward from {tid}",
        ) if ref else None

        completeness = {
            "links_validated": True,
            "verification_present": bool(verify.strip()),
            "kb_citation_present": citation is not None,
            # Only a Reduce decision needs a required attack resistance.
            "resistance_present": (treatment != "Reduce") or bool(m and m.get("required_resistance")),
        }
        evidence = [f"{uc}/{tid}.scenario", f"{uc}/{tid}.attack_vector", f"{uc}/{tid}.stride={stride}",
                    f"risks[{tid}].risk_level={risk.get('risk_level')}", f"risks[{tid}].treatment={treatment}"]
        if m:
            evidence.append(f"compliance[{tid}].rule_id={m.get('rule_id')}")

        return SecurityRequirement(
            id=sr,
            qid=f"{uc}/{sr}",
            usecase_id=uc,
            requirement=text,
            source_threats=[tid],
            threat_qids=[f"{uc}/{tid}"],
            assets=asset_ids,
            asset_qids=[f"{uc}/{a}" for a in asset_ids],
            asset_names=names,
            risk_ids=[risk["risk_id"]] if risk.get("risk_id") else [],
            risk_level=risk.get("risk_level"),
            treatment=treatment,
            residual_risk=risk.get("residual_risk"),
            requirement_type=TYPE_BY_TREATMENT[treatment],
            protection_level=m.get("sesip_level") if m else None,
            required_resistance=m.get("required_resistance") if m else None,
            jil_attack_potential=m.get("jil_attack_potential") if m else None,
            sesip_level=m.get("sesip_level") if m else None,
            cc_eal=m.get("cc_eal") if m else None,
            assurance_component=m.get("assurance_component") if m else None,
            compliance_rule_id=m.get("rule_id") if m else None,
            verification=verify,
            kb_citation=citation,
            rationale=(f"{tid} ({stride}) on {', '.join(asset_ids)} is rated {risk.get('risk_level')} "
                       f"and treated by {treatment}"
                       + (f"; Team 2 rule {m.get('rule_id')} requires {m.get('required_resistance')}" if m else "")
                       + "."),
            wording_source=source,
            wording_note=note,
            template_text=template_text if source == "llm" else "",
            evidence=evidence,
            completeness=completeness,
            confidence=round(CONFIDENCE_CEILING * sum(completeness.values()) / len(completeness), 4),
            status="proposed",
        )

    # ── the one place the model is used ─────────────────────────────

    def _rephrase(self, threat: dict, risk: dict, fill: dict, names: list[str], draft: str,
                  draft_verify: str) -> tuple[str, str, str, str]:
        facts = "\n".join([
            f"- asset: {fill['asset']}",
            f"- attack scenario: {fill['scenario']}",
            f"- attack vector: {fill['vector']}",
            f"- STRIDE: {', '.join(threat.get('stride') or [])}",
            f"- risk level: {risk.get('risk_level')}, treatment: {risk.get('treatment')}",
        ])
        try:
            reply = self._json(P.REQUIREMENT_USER.format(facts=facts, draft=draft, draft_verify=draft_verify),
                               P.REQUIREMENT_SYSTEM, purpose="derive", temperature=0.1, max_tokens=400)
        except Exception as exc:  # noqa: BLE001 — a model failure must not lose the requirement
            return draft, draft_verify, "template", f"model call failed: {type(exc).__name__}"
        text = str(reply.get("requirement", "")).strip()
        verify = str(reply.get("verification", "")).strip()
        allowed = f"{facts}\n{draft}\n{draft_verify}".lower()
        problem = self.check_model_wording(text, verify, allowed)
        if problem:
            return draft, draft_verify, "template", f"model wording refused: {problem}"
        return text, verify, "llm", ""

    @staticmethod
    def check_model_wording(text: str, verify: str, allowed_lower: str) -> Optional[str]:
        """Rules the model's reply must pass. Returns the first violation, or None."""
        if not text or not verify:
            return "empty requirement or verification"
        if " shall " not in f" {text.lower()} ":
            return "the requirement has no 'shall'"
        if not (30 <= len(text) <= 600) or len(verify) > 600:
            return "length out of bounds"
        if text.count(". ") > 1:
            return "more than one sentence"
        for part in (text, verify):
            if FORBIDDEN.search(part):
                return "cites a clause number"
            invented = [t for t in ID_TOKEN.findall(part) if t.lower() not in allowed_lower]
            if invented:
                return f"identifiers not in the facts: {sorted(set(invented))}"
        return None
