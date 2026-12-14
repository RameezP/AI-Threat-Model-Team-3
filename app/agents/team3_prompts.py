"""
Team 3 prompt templates and their versions. YOURS.

Bump a version every time its template changes: the audit log records which
version produced each artefact (SRS §3.4 auditability). Keep prompts minimal.
Team 1 measured that adding one worked example to a prompt made the model
start inventing a field it was never asked about (0 of 4 clean runs, against
4 of 4 without it). Enforce rules in code; ask the model only for language.
"""

# req-v1: deterministic STRIDE/treatment templates + optional model rephrasing.
# req-v2: the model writes each requirement from the threat facts and the knowledge base (cited attack
#         pattern + its official mitigations), then a second call tones it down. No template in AI mode.
REQUIREMENT_PROMPT_VERSION = "req-v2"
# trace-v2: matrix, orphans, versions and chains in code; the model drafts the report's executive summary.
TRACE_AUDIT_PROMPT_VERSION = "trace-v2"
# cons-v1: checks C1-C11 in code; the optional model check M1 uses the two prompts below.
CONSISTENCY_PROMPT_VERSION = "cons-v1"

# ── Requirements Agent: deterministic wording (offline / --no-llm mode only) ──────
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

# ── Requirements Agent, AI mode (req-v2): write from the KB, then tone down ──

#: What a requirement must achieve, by Team 2's treatment decision.
TREATMENT_GOAL = {
    "Reduce": "a technical security control on the asset that stops or detects this attack",
    "Share": "who takes responsibility for this risk (for example the cloud provider or the installer) and what "
             "they must do, written as an obligation in the cybersecurity interface agreement",
    "Retain": "that the decision to accept this risk is recorded with its rationale, the approver and when it is "
              "re-assessed",
    "Avoid": "that the feature or interface that enables this attack is removed or permanently disabled",
}

REQ_WRITE_SYSTEM = (
    "You are a cybersecurity engineer writing ISO/SAE 21434 cybersecurity requirements for a connected product. "
    "Use only the threat facts and the knowledge-base entries you are given. "
    'Reply with JSON only: {"requirement": "...", "verification": "...", "mitigations_used": ["..."]}. '
    "requirement: ONE sentence: 'The <component> shall <measure> <the asset> ...'. The subject is a component "
    "of the product that performs the measure (from the list you are given), never the data itself; data may "
    "only be the subject in the passive ('The <asset> shall be <verified/encrypted> by ...'). Name the asset "
    "exactly as given and say where it applies (the entry point or data flow) and what it prevents. "
    "The measure must stop THIS attack at THIS entry point and match the threat type; if the "
    "attack reads, lists or leaks data, restrict who can access it, not only how it is transported. "
    "The official mitigations are options, not orders: use one only if it directly stops this attack on this "
    "asset; otherwise ignore them all. Describe the product in its own words, not the attack-pattern names. "
    "verification: 'Test: <what the tester does, reproducing the attack at the entry point>; pass if <the "
    "observable result>.' One or two sentences, with a concrete pass/fail result. Never write 'meets the "
    "required standards', 'properly implemented', 'works as intended' or similar. "
    "Do not invent details that are not in the facts: no algorithm names, key lengths, time periods or other "
    "numbers. mitigations_used: the ids of the official mitigations you used, or an empty list. "
    "Never write identifiers (threat, asset, CAPEC, ATT&CK or mitigation ids), standards, clause numbers or "
    "assurance levels in the requirement or the verification."
)
REQ_WRITE_USER = """Product: {product}. Use case: {usecase}.
Components that can carry a requirement: {components}.

Threat facts:
{facts}

Knowledge base:
{kb}

The requirement must state {goal}.
It must name the asset "{asset}". For {threat_type}, the usual kind of measure is {type_hint}.
The verification must reproduce the attack ("{attack}" via {entry}) and say what result passes."""

#: The kind of measure that answers each STRIDE type (a hint, not a template).
STRIDE_HINT = {
    "S": "authentication of the sender or device (for example a cryptographic challenge-response)",
    "T": "integrity and authenticity protection (for example a signature or MAC check before use)",
    "R": "tamper-evident logging of who did what and when",
    "I": "confidentiality: access control and encryption",
    "D": "availability: rate limiting, resource limits and recovery",
    "E": "authorisation: least privilege and checks before privileged actions",
}

REQ_TONE_SYSTEM = (
    "You edit cybersecurity requirements so they read as plain, measured engineering text. "
    'Reply with JSON only: {"requirement": "...", "verification": "..."}. '
    "requirement: ONE sentence containing 'shall', at most 45 words. Keep the subject component, the asset "
    "name exactly, the measure and the meaning. "
    "Remove exaggeration and absolute claims (completely, fully, guarantee, impossible, any and all, robust, "
    "state-of-the-art), filler and repetition. Add nothing new: no algorithms, key lengths, numbers or ids. "
    "verification: keep the form 'Test: <action>; pass if <observable result>.' and its concrete result."
)
REQ_TONE_USER = """Requirement: {requirement}
Verification: {verification}"""

#: Sent back once when a reply fails the code checks.
REQ_RETRY = "\n\nYour previous reply was refused by the checks: {problem}. Write it again and fix that."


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
