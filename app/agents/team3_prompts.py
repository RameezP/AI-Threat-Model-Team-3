"""
Team 3 prompt templates and their versions. YOURS.

Bump a version every time its template changes: the audit log records which
version produced each artefact (SRS §3.4 auditability). Keep prompts minimal.
Team 1 measured that adding one worked example to a prompt made the model
start inventing a field it was never asked about (0 of 4 clean runs, against
4 of 4 without it). Enforce rules in code; ask the model only for language.
"""

# req-v1: deterministic STRIDE/treatment templates + optional model rephrasing.
REQUIREMENT_PROMPT_VERSION = "req-v1"
# trace-v2: matrix, orphans, versions and chains in code; the model drafts the report's executive summary.
TRACE_AUDIT_PROMPT_VERSION = "trace-v2"
# cons-v1: checks C1-C11 in code; the optional model check M1 uses the two prompts below.
CONSISTENCY_PROMPT_VERSION = "cons-v1"

# ── Requirements Agent: deterministic wording (the default, no model) ──────
# {asset}, {scenario}, {vector} are filled from the approved threat and asset.

REDUCE_CONTROL = {
    "S": "The {asset} shall only accept requests over the {vector} from authenticated and authorised peers, "
         "so that {scenario} is prevented.",
    "T": "The integrity and authenticity of the {asset} shall be verified before it is used, "
         "so that {scenario} via the {vector} is detected and rejected.",
    "R": "Every security-relevant action on the {asset} shall be recorded in a tamper-evident log that "
         "identifies its originator, so that {scenario} via the {vector} cannot be repudiated.",
    "I": "The {asset} shall be disclosed only to authorised entities and protected in transit and at rest, "
         "so that {scenario} via the {vector} discloses no protected data.",
    "D": "The {asset} shall remain available when the {vector} is abused, by rate-limiting requests and "
         "degrading safely, so that {scenario} does not deny service.",
    "E": "Access to the {asset} through the {vector} shall be limited to explicitly authorised roles with "
         "least privilege, so that {scenario} grants no additional rights.",
}
REDUCE_VERIFY = {
    "S": "Test: attempt {scenario} via the {vector} with an unauthenticated, spoofed or replayed peer; "
         "the request must be rejected.",
    "T": "Test: present a modified {asset} via the {vector}; the modification must be detected and the "
         "{asset} rejected.",
    "R": "Test: perform an action, then try to alter or delete its log record; the alteration must be detected.",
    "I": "Test: attempt {scenario} via the {vector} as an unauthorised actor; no protected data may be disclosed.",
    "D": "Test: load and abuse test of the {vector}; the service must stay available or degrade safely.",
    "E": "Test: attempt {scenario} via the {vector} with a lower-privileged role; access must be denied.",
}
RESISTANCE_CLAUSE = ("The protection shall be {required_resistance_lc} (JIL attack potential: {jil}; "
                     "assurance: {sesip}, {eal}, {ava}).")
RESISTANCE_VERIFY = " Vulnerability analysis at {ava} against attack potential {jil}."

SHARE_TEXT = ("Responsibility for treating the risk of {scenario} on the {asset} shall be assigned to a named "
              "external party in a cybersecurity interface agreement, and the residual risk ({residual}) "
              "shall be recorded.")
SHARE_VERIFY = "Review: the signed cybersecurity interface agreement names the responsible party and the shared risk."
RETAIN_TEXT = ("The decision to retain the risk of {scenario} on the {asset} (risk {level}, residual {residual}) "
               "shall be documented with its rationale as a cybersecurity claim and re-assessed whenever the "
               "threat or its risk changes.")
RETAIN_VERIFY = "Review: the risk-acceptance record states the rationale, the approver and the re-assessment trigger."
AVOID_TEXT = ("The {vector} enabling {scenario} on the {asset} shall be removed or permanently disabled in the "
              "released product.")
AVOID_VERIFY = "Review and test: the {vector} is absent or disabled in the released configuration."

# ── Requirements Agent: optional model rephrasing (--llm) ──────────────────

REQUIREMENT_SYSTEM = (
    "You write security requirements for an ISO/SAE 21434 TARA. Reply with JSON only: "
    '{"requirement": "...", "verification": "..."}. '
    "The requirement is ONE testable sentence containing 'shall'. "
    "Do not add identifiers, standards, clause numbers or levels that are not in the facts."
)
REQUIREMENT_USER = (
    "Facts:\n{facts}\n\n"
    "Draft requirement: {draft}\n"
    "Draft verification: {draft_verify}\n\n"
    "Rewrite both so they are specific to the asset and the attack, keep them testable, and keep the meaning."
)


# ── Consistency Agent, optional model check M1 (prose contradictions) ──
CONSISTENCY_SYSTEM = (
    "You compare security statements for contradictions. You only report a contradiction when an "
    "assumption or scope statement and a threat cannot both hold. Quote both sides word for word. "
    "Answer with JSON only."
)

CONSISTENCY_USER = """Item-definition statements:
{statements}

Approved threats:
{threats}

List every pair where the threat contradicts the statement (for example the statement says something is
trusted or out of scope, and the threat attacks exactly that). If there is none, return an empty list.

Reply as JSON: {{"findings": [{{"statement_id": "...", "statement_quote": "...", "threat_id": "...",
"threat_quote": "...", "explanation": "..."}}]}}"""


# ── Trace/Audit Agent: executive summary of the TARA report (model draft, checked in code) ──
TRACE_SUMMARY_SYSTEM = (
    "You write the executive summary of a cybersecurity TARA report (ISO/SAE 21434) for a security expert. "
    "Use only the facts given. Do not invent numbers, identifiers, standards or approvals. Never say the report "
    "is signed off, certified or compliant. Answer with JSON only."
)

TRACE_SUMMARY_USER = """Facts for {usecase}:
{facts}

Write 3 to 5 plain sentences: what is covered, what is traced, what is missing (orphans, version problems),
the state of both audit chains, and that expert sign-off is still pending. Use the numbers and ids exactly as
given.

Reply as JSON: {{"summary": "..."}}"""
