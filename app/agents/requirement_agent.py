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

Wording and verification are written by the model by DEFAULT (llama3.1:8b via
Team 1's BaseAgent; see `llm_mode.py`), in two calls per requirement (req-v2):

  1. write  — from the threat facts (asset, damage scenario, attack, risk, treatment)
              and the knowledge base: the attack pattern the threat cites and its
              official ATT&CK mitigations (`kb_context.py`, frozen by tools/export_kb.py);
  2. tone   — the model rewrites its own draft as plain, measured engineering text.

Code checks every reply (one "shall" sentence, no identifiers, clause numbers or
levels; mitigation ids only from those offered) and sends a refused reply back
once with the reason. If the tone-down cannot pass, the first draft is kept; if
no draft passes, the requirement is marked ``wording_source="failed"`` with no
text, and the reviewer must write it or reject it. There is no template in AI
mode. The first draft is kept next to the final wording (`draft_text`) so the
reviewer can compare, and the resistance clause is always appended by code.
``use_llm=False`` / ``TEAM3_USE_LLM=0`` (tests, offline) uses deterministic templates.

Every requirement starts with ``status="proposed"`` — a human approves the wording.
"""

from __future__ import annotations

import re
from typing import Optional

from app.agents.base_agent import BaseAgent
from app.agents.kb_context import KnowledgeBase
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
#: KB ids (ATT&CK techniques, mitigations, CAPEC, CWE) the model sees in its prompt but must not write.
KB_TOKEN = re.compile(r"\b(?:M\d{4}|T\d{4}(?:\.\d{3})?|CAPEC-\d+|CWE-\d+|STRIDE-[A-Z]-\d+)\b", re.IGNORECASE)
#: Exaggeration the tone-down pass must remove.
OVERCLAIM = re.compile(r"\b(?:guarantee[sd]?|completely|impossible|100\s?%|state-of-the-art|bullet-?proof)\b",
                       re.IGNORECASE)
#: Any identifier-like token, removed from free text before it goes into a prompt.
ANY_ID = re.compile(r"\s*\(?\b(?:UC|AS|SR|DS|TB|RISK|THR)-[\w-]+\)?|\s*\(?\b(?:CAPEC|CWE)-\d+\)?"
                    r"|\s*\(?\bT\d{4}(?:\.\d{3})?\b\)?|\s*\(?\b[EPF]\d+(?:#\d+)?\b\)?")
MAX_FLOWS = 3
MAX_DAMAGE = 3


#: Verification phrases that promise nothing checkable.
VAGUE = re.compile(r"(?:required|relevant|applicable)\s+(?:security\s+)?(?:standards?|requirements?)|"
                   r"meets?\s+the\s+(?:security\s+)?(?:standards?|requirements?)|"
                   r"(?:properly|correctly|adequately|appropriately)\s+(?:implemented|configured|protected|secured)|"
                   r"(?:functions?|functioning|works?|working|operates?)\s+as\s+(?:intended|expected)|\bis\s+secure\b",
                   re.IGNORECASE)
#: Specifics a model likes to invent: algorithms, protocol versions, and numbers with units.
INVENTED = re.compile(r"\b(?:AES|RSA|ECDSA|ECDH|ECC|3?DES|SHA-?\d+|MD5|HMAC|PBKDF2|bcrypt|Argon2|ChaCha20|"
                      r"Curve25519|TLS\s?1\.\d)\b|\b\d+(?:[.,]\d+)?\s?-?(?:bits?|bytes?|days?|hours?|minutes?|"
                      r"seconds?|ms|weeks?|months?|years?|times|attempts|tries|characters?|%)\b|\b\d+\b",
                      re.IGNORECASE)
#: A security requirement must DO something protective; these stems cover the usual measures.
PROTECTIVE = re.compile(r"\b(?:verif|authentic|authori[sz]|encrypt|decrypt|sign|restrict|den(?:y|ies)|reject|refus|"
                        r"block|limit|isolat|protect|detect|log|record|monitor|remov|disabl|validat|check|"
                        r"least privilege|access control|rate)", re.IGNORECASE)
#: Measures that answer each STRIDE type (stems).
FITS = {"S": r"authentic|verif|sign|challenge|pair",
        "T": r"verif|integrit|sign|authentic|mac\b|hash|check|validat|detect",
        "R": r"log|record|audit|sign|timestamp",
        "I": r"encrypt|restrict|access|authori[sz]|confidential|den(?:y|ies)",
        "D": r"limit|rate|throttl|recover|timeout|quota|availab",
        "E": r"authori[sz]|privilege|restrict|permission|den(?:y|ies)|access"}
STOP = {"with", "from", "into", "over", "that", "this", "via", "through", "their", "about", "after", "before",
        "unauthorized", "unauthorised", "attacker", "data", "flow", "access", "lock", "smart", "door"}


def _content_words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z]{4,}", (text or "").lower()) if w not in STOP}


def _names_asset(text: str, name: str) -> bool:
    """The asset's name, or every word of it (3+ letters, plural allowed), appears in the text."""
    low = text.lower()
    if str(name).lower() in low:
        return True
    words = [w for w in re.findall(r"[a-z0-9]+", str(name).lower()) if len(w) >= 3]
    return bool(words) and all(re.search(rf"\b{re.escape(w)}s?\b", low) for w in words)


def _no_ids(text: str) -> str:
    return re.sub(r"\s{2,}", " ", ANY_ID.sub("", text or "")).strip()


STRIDE_WORDS = {"S": "spoofing", "T": "tampering", "R": "repudiation", "I": "information disclosure",
                "D": "denial of service", "E": "elevation of privilege"}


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

    def __init__(self, use_llm: Optional[bool] = None, kb: Optional[KnowledgeBase] = None,
                 product: str = "connected smart door lock", diagrams: Optional[dict] = None,
                 item_definition: Optional[dict] = None) -> None:
        """diagrams / item_definition are not run() arguments (the contract fixes those), so the
        orchestrator hands them over here, like the KB. Both are optional: without them the model
        gets the threat, asset and risk facts only."""
        super().__init__()
        self.use_llm = use_llm_default() if use_llm is None else use_llm
        self.kb = kb
        self.product = product
        self.diagrams = diagrams or {}
        self.item_definition = item_definition or {}
        self._usecase = ""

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
        self._usecase = f"{uc} {usecase.get('title') or ''}".strip()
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

        if self.use_llm:
            failed = sum(r.wording_source == "failed" for r in requirements)
            wording = ("written by the model from the threat and the knowledge base, then toned down"
                       + (f"; {failed} need human wording" if failed else ""))
        else:
            wording = "deterministic templates (offline mode)"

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
            kb_version=(self.kb.version() if self.kb else "no KB snapshot") if self.use_llm else "",
            confidence=round(confidence, 4),
            ai_rationale=(
                f"{len(requirements)} requirement(s) for {len(threat_list)} approved threat(s) of {uc} "
                f"({', '.join(f'{v} {k}' for k, v in sorted(by_type.items())) or 'none'}); "
                f"{complete} complete; {len(rejected)} refused for unknown ids; {len(untreated)} untreated. "
                f"Wording: {wording}; "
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

        kbt = self.kb.for_threat(threat) if (self.use_llm and self.kb) else None
        ai_run: Optional[dict] = None
        draft_text = draft_verify = ""
        kb_mits: list[str] = []
        if self.use_llm:
            w = self._write(threat, risk, fill, [asset_by_id[a] for a in asset_ids], kbt)
            text, verify, source, note = w["requirement"], w["verification"], w["source"], w["note"]
            draft_text, draft_verify, kb_mits = w["draft"], w["draft_verification"], w["mitigations"]
            ai_run = w
        else:
            if treatment == "Reduce":
                text, verify = P.REDUCE_CONTROL[stride].format(**fill), P.REDUCE_VERIFY[stride].format(**fill)
            elif treatment == "Share":
                text, verify = P.SHARE_TEXT.format(**fill), P.SHARE_VERIFY
            elif treatment == "Retain":
                text, verify = P.RETAIN_TEXT.format(**fill), P.RETAIN_VERIFY
            else:
                text, verify = P.AVOID_TEXT.format(**fill), P.AVOID_VERIFY.format(**fill)
            source, note = "template", ""

        if m and source != "failed":
            res = {"required_resistance_lc": _lc_first(m.get("required_resistance", "")),
                   "jil": m.get("jil_attack_potential"), "sesip": m.get("sesip_level"),
                   "eal": m.get("cc_eal"), "ava": m.get("assurance_component") or "AVA_VAN"}
            text = f"{text} {P.RESISTANCE_CLAUSE.format(**res)}"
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
        if kbt:
            evidence += [f"kb:{x}" for x in kbt.pattern_ids] + [f"kb:{x}" for x in kb_mits]

        confidence, factors, reasons = self._confidence(completeness, threat,
                                                        [asset_by_id[a] for a in asset_ids], kbt, ai_run, source)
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
            draft_text=draft_text,
            draft_verification=draft_verify,
            kb_patterns=kbt.pattern_ids if kbt else [],
            kb_mitigations=kb_mits,
            evidence=evidence,
            completeness=completeness,
            confidence=confidence,
            confidence_factors=factors,
            confidence_reasons=reasons,
            status="proposed",
        )

    # ── the model: write from the KB, then tone down ─────────────────

    def _confidence(self, completeness: dict, threat: dict, assets: list[dict], kbt,
                    ai_run: Optional[dict], source: str) -> tuple[float, dict, list[str]]:
        """Per-requirement confidence, computed in code from signals the run already has.

        score = 0.95 x completeness x inputs x (AI mode: attempts x tone-down x KB x mitigation).
        Every factor is 1.0 when nothing is wrong; each one below 1.0 comes with a reason."""
        factors: dict[str, float] = {}
        reasons: list[str] = []

        def factor(name: str, value: float, why: str = "") -> None:
            factors[name] = round(value, 3)
            if value < 1.0 and why:
                reasons.append(why)

        missing = [k for k, ok in completeness.items() if not ok]
        factor("completeness", sum(completeness.values()) / len(completeness),
               f"missing: {', '.join(m.replace('_', ' ') for m in missing)}")
        confs = [c for c in [threat.get("confidence")] + [a.get("confidence") for a in assets]
                 if isinstance(c, (int, float))]
        lowest = min(confs) if confs else 1.0
        factor("inputs", 0.5 + 0.5 * lowest, f"Team 1 rated its threat/asset at {lowest:.2f}")
        if self.use_llm:
            if source == "failed":
                factor("ai_wording", 0.0, "the AI could not write wording that passes the checks")
            else:
                tries = (ai_run or {}).get("tries", 1)
                factor("attempts", {1: 1.0, 2: 0.9}.get(tries, 0.8),
                       f"the AI needed {tries} attempts to pass the checks")
                factor("tone_down", 1.0 if (ai_run or {}).get("toned", True) else 0.9,
                       "the tone-down was refused; the first draft is used")
                if self.kb is None:
                    factor("knowledge_base", 0.85, "no knowledge-base snapshot was available")
                elif kbt is not None and not kbt.found:
                    factor("knowledge_base", 0.9,
                           f"the cited pattern ({', '.join(kbt.missing) or 'none'}) is not in the knowledge base")
                else:
                    factor("knowledge_base", 1.0)
                letter = _primary_stride(threat.get("stride"))
                text = (ai_run or {}).get("requirement", "")
                factor("protective_action", 1.0 if PROTECTIVE.search(text) else 0.6,
                       "the requirement states no protective action (verify, encrypt, restrict, deny…)")
                factor("fits_threat_type", 1.0 if re.search(FITS.get(letter, "."), text, re.IGNORECASE) else 0.85,
                       f"the measure does not look like an answer to {STRIDE_WORDS.get(letter, 'this threat')}")
                offered = (ai_run or {}).get("offered") or []
                used = (ai_run or {}).get("mitigations") or []
                factor("mitigation", 0.95 if offered and not used else 1.0,
                       "no official mitigation was used, although some were offered")
        score = CONFIDENCE_CEILING
        for v in factors.values():
            score *= v
        if not reasons:
            reasons.append("every check passed on the first attempt")
        return round(score, 4), factors, reasons

    def _flows_for(self, asset: dict) -> list[str]:
        """The diagram data flows an asset comes from (asset.source.elements), in plain words."""
        flows = {f["id"]: f for f in self.diagrams.get("data_flows") or []}
        names = {e["id"]: e.get("name") or e["id"] for e in self.diagrams.get("entities") or []}
        src = asset.get("source") or {}
        elems = [str(e).split("#")[0] for e in (src.get("elements") or [])]
        if src.get("element_id"):
            elems.append(str(src["element_id"]))
        picked = [flows[e] for e in dict.fromkeys(elems) if e in flows]
        # an entity (data store, process): the flows into or out of it
        for e in dict.fromkeys(elems):
            if e in names and e not in flows:
                picked += [f for f in flows.values() if e in (f.get("source"), f.get("destination"))]
        out = []
        for f in list({f["id"]: f for f in picked}.values())[:MAX_FLOWS]:
            line = (f"{names.get(f.get('source'), 'unknown')} -> {names.get(f.get('destination'), 'unknown')}"
                    f" over {f.get('protocol') or 'an unstated protocol'}")
            if f.get("payload_fields"):
                line += f", carries {', '.join(map(str, f['payload_fields']))}"
            if f.get("crosses_trust_boundary"):
                line += ", crosses a trust boundary"
            line += f"; controls already in place: {', '.join(map(str, f.get('security_controls') or [])) or 'none stated'}"
            out.append(_no_ids(line))
        return out

    def _components(self) -> list[str]:
        """What can be the subject of a requirement: the item definition's in-scope parts and the diagram's
        processes and data stores (not external entities such as the homeowner)."""
        out = [str(c) for c in self.item_definition.get("in_scope") or []]
        for e in self.diagrams.get("entities") or []:
            if e.get("entity_type") != "external_entity" and e.get("name"):
                out.append(str(e["name"]))
        out.append("lock")
        return list(dict.fromkeys(o for o in out if o))

    @staticmethod
    def _kb_phrases(kbt, facts_low: str) -> list[str]:
        """Two-word phrases from the cited attack patterns' names that are not product words."""
        if not kbt or not kbt.found:
            return []
        phrases = set()
        for line in kbt.text.splitlines():
            if line.startswith("Attack pattern "):
                name = line.split(": ", 1)[-1].lower()
                words = [w for w in re.findall(r"[a-z]+", name) if len(w) >= 4]
                phrases |= {f"{a} {b}" for a, b in zip(words, words[1:])}
        return sorted(p for p in phrases if p not in facts_low)

    def _system(self) -> list[str]:
        """Item definition: what the product contains and what is assumed, so the model does not invent it."""
        i = self.item_definition
        lines = []
        if i.get("in_scope"):
            lines.append(f"- the product contains: {', '.join(map(str, i['in_scope']))}")
        if i.get("out_scope"):
            lines.append(f"- outside the product (do not put requirements on): {', '.join(map(str, i['out_scope']))}")
        if i.get("assumptions"):
            lines.append(f"- assumptions: {'; '.join(map(str, i['assumptions']))}")
        return lines

    def _facts(self, threat: dict, risk: dict, fill: dict, assets: list[dict]) -> str:
        lines = self._system()
        for a in assets:
            lines.append(f"- asset: {a.get('name') or a.get('id')}")
            if a.get("location"):
                lines.append(f"  where: {_no_ids(a['location'])}")
            attrs = [k for k, v in (a.get("security_attributes") or {}).items() if v]
            if attrs:
                lines.append(f"  must keep: {', '.join(attrs)}")
            for d in (a.get("damage_scenarios") or [])[:MAX_DAMAGE]:
                if isinstance(d, dict) and d.get("scenario"):
                    lines.append(f"  damage if attacked: {d['scenario']}")
            for f in self._flows_for(a):
                lines.append(f"  data flow: {f}")
        stride = ", ".join(STRIDE_WORDS.get(s.strip().upper()[:1], s) for s in threat.get("stride") or [])
        lines += [f"- attack: {fill['scenario']}",
                  f"- entry point: {fill['vector']}",
                  f"- threat type: {stride or 'not stated'}"]
        if threat.get("applicability_reason"):
            lines.append(f"- why this attack applies here: {_no_ids(threat['applicability_reason'])}")
        lines += [f"- risk: {risk.get('risk_level')} (impact {risk.get('overall_impact') or 'not stated'}, "
                  f"feasibility {risk.get('attack_feasibility') or 'not stated'}), residual risk {fill['residual']}",
                  f"- decision: {risk.get('treatment')}"]
        if risk.get("treatment_source"):
            lines.append(f"- the risk owner's decision: {_no_ids(risk['treatment_source'])}")
        return "\n".join(lines)

    def _ask(self, user: str, system: str, purpose: str, check, max_tokens: int,
             attempts: int = 2) -> tuple[Optional[dict], str, int]:
        """One call, and retries with the refusal reason. Returns (reply, problem, calls used)."""
        problem = ""
        for attempt in range(attempts):
            prompt = user + (P.REQ_RETRY.format(problem=problem) if attempt else "")
            try:
                reply = self._json(prompt, system, purpose=purpose, temperature=0.2, max_tokens=max_tokens)
            except Exception as exc:  # noqa: BLE001 — a model failure must not lose the requirement
                problem = f"model call failed: {type(exc).__name__}"
                continue
            problem = check(reply) or ""
            if not problem:
                return reply, "", attempt + 1
        return None, problem, attempts

    def _write(self, threat: dict, risk: dict, fill: dict, assets: list[dict], kbt) -> dict:
        offered = set(kbt.mitigation_ids) if kbt else set()
        kb_text = kbt.text if (kbt and kbt.found) else ""
        if kbt and kbt.missing:
            kb_text += ("\n" if kb_text else "") + f"(The cited pattern(s) {', '.join(kbt.missing)} are not in the " \
                                                    "knowledge base; derive the measure from the threat facts.)"
        facts = self._facts(threat, risk, fill, assets)
        letter = _primary_stride(threat.get("stride"))
        names = [a.get("name") or a.get("id") for a in assets]
        components = self._components()
        user = P.REQ_WRITE_USER.format(product=self.product, usecase=self._usecase or "not stated", facts=facts,
                                       kb=kb_text or "(no knowledge-base entry for this threat)",
                                       goal=P.TREATMENT_GOAL.get(risk.get("treatment"), P.TREATMENT_GOAL["Reduce"]),
                                       asset=" / ".join(names), threat_type=STRIDE_WORDS.get(letter, "this threat"),
                                       type_hint=P.STRIDE_HINT.get(letter, P.STRIDE_HINT["T"]),
                                       components=", ".join(components) or "not stated",
                                       attack=fill["scenario"], entry=fill["vector"])
        facts_low = f"{facts}\n{user}".lower()
        ctx = {"allowed": f"{facts_low}\n{kb_text.lower()}",
               "components": [c.lower() for c in components],
               "attack_words": _content_words(f"{fill['scenario']} {fill['vector']}"),
               "kb_phrases": self._kb_phrases(kbt, facts_low)}

        def check_write(r: dict) -> Optional[str]:
            return self.check_model_wording(str(r.get("requirement", "")).strip(),
                                            str(r.get("verification", "")).strip(), names, ctx)

        draft, problem, tries = self._ask(user, P.REQ_WRITE_SYSTEM, "write", check_write, 500, attempts=3)
        if draft is None:
            return {"requirement": "", "verification": "", "source": "failed", "draft": "",
                    "draft_verification": "", "mitigations": [], "tries": tries, "toned": False,
                    "offered": sorted(offered),
                    "note": f"the model could not write a requirement that passes the checks ({problem}); "
                            "write it by hand or reject it"}
        d_text, d_verify = str(draft["requirement"]).strip(), str(draft["verification"]).strip()
        used = draft.get("mitigations_used") or []
        # the model sometimes writes "M0802 Communication Authenticity": keep the id
        used = [(re.search(r"\bM\d{4}\b", str(x).upper()) or re.search(r".+", str(x).strip().upper() or "?")).group(0)
                for x in used if isinstance(x, (str, int))] if isinstance(used, list) else []
        mits = [x for x in dict.fromkeys(used) if x in offered]
        notes = [f"ignored mitigation id(s) the model was not given: {sorted(set(used) - offered)}"] \
            if set(used) - offered else []

        def check_tone(r: dict) -> Optional[str]:
            t, v = str(r.get("requirement", "")).strip(), str(r.get("verification", "")).strip()
            return self.check_model_wording(t, v, names, ctx) or (
                "it still overclaims" if OVERCLAIM.search(f"{t} {v}") else None) or (
                "it is longer than the draft" if len(t) > max(len(d_text), 60) * 1.1 else None)

        toned, problem, _ = self._ask(P.REQ_TONE_USER.format(requirement=d_text, verification=d_verify),
                                   P.REQ_TONE_SYSTEM, "tone", check_tone, 400)
        if toned is None:
            notes.append(f"tone-down refused ({problem}); the first draft is used")
            text, verify = d_text, d_verify
        else:
            text, verify = str(toned["requirement"]).strip(), str(toned["verification"]).strip()
        return {"requirement": text, "verification": verify, "source": "llm", "note": "; ".join(notes),
                "draft": d_text, "draft_verification": d_verify, "mitigations": mits,
                "tries": tries, "toned": toned is not None, "offered": sorted(offered)}

    @staticmethod
    def check_model_wording(text: str, verify: str, asset_names: Optional[list] = None,
                            ctx: Optional[dict] = None) -> Optional[str]:
        """Rules every model reply must pass. Returns the first violation, or None.

        ctx (AI mode): allowed (facts + KB text, lower case), components (names that may be the subject),
        attack_words (content words of the attack and entry point), kb_phrases (attack-pattern name
        phrases that are not product words)."""
        if not text or not verify:
            return "empty requirement or verification"
        if " shall " not in f" {text.lower()} ":
            return "the requirement has no 'shall'"
        if not (30 <= len(text) <= 600) or len(verify) > 600:
            return "length out of bounds"
        if text.count(". ") > 1:
            return "more than one sentence"
        if asset_names and not any(_names_asset(text, n) for n in asset_names if n):
            return f"the requirement does not name its asset ({' / '.join(str(n) for n in asset_names)})"
        for part in (text, verify):
            if FORBIDDEN.search(part):
                return "cites a clause number"
            ids = sorted(set(ID_TOKEN.findall(part)) | set(KB_TOKEN.findall(part)))
            if ids:
                return f"contains identifiers or levels: {ids}"
        if not ctx:
            return None
        allowed = ctx.get("allowed", "")
        invented = sorted({m.group(0) for part in (text, verify) for m in INVENTED.finditer(part)
                           if m.group(0).lower() not in allowed})
        if invented:
            return f"invents details that are not in the facts: {invented}"
        if not re.search(r"\bpass(?:es)?\s+(?:if|when)\b", verify, re.IGNORECASE):
            return "the verification has no pass/fail result (write 'Test: <action>; pass if <result>.')"
        vague = VAGUE.search(verify)
        if vague:
            return f"the verification is vague ('{vague.group(0)}'): say what is observed"
        if ctx.get("attack_words") and not (_content_words(verify) & ctx["attack_words"]):
            return "the verification does not reproduce the attack at its entry point"
        if len(text.split()) < 12:
            return ("the requirement is too thin: say where (the entry point or data flow) and against what "
                    "(the attack) the measure applies")
        if ctx.get("attack_words") and not (_content_words(text) & ctx["attack_words"]):
            return "the requirement does not say at which entry point or against which attack the measure applies"
        subject, _, rest = text.partition(" shall ")
        if not rest.lstrip().lower().startswith("be ") and ctx.get("components"):
            subj = subject.lower()
            if not any(c in subj for c in ctx["components"]):
                return (f"the subject '{subject.strip()}' is not a component that can act; write "
                        "'The <component> shall …' or the passive 'The <asset> shall be …'")
        low = text.lower()
        leaked = sorted(ph for ph in ctx.get("kb_phrases", ()) if ph in low)
        if leaked:
            return f"uses attack-pattern wording instead of the product's: {leaked}"
        return None
