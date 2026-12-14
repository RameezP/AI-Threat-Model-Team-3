# Team 3 — Requirements · Trace/Audit · Consistency (CSDL-100 smart door lock)

Everything Team 3 builds lives in this folder. Nothing outside `team3/` is
modified; Team 1 and Team 2 data are only read.

## Status

| Phase | What | State |
|---|---|---|
| 1 | Loader → `input/smart_door_lock/UC-0x/` | done |
| 2 | Starter-kit contract check on the loaded inputs | done — PASSED for UC-01..03 (stub agents) |
| 3a | Requirements Agent | done — 10 requirements per use case, contract PASSED |
| 3b | Trace/Audit Agent | done — matrix, orphans, versions, both chains, TARA report; contract PASSED |
| 3c | Consistency Agent | done — 13 checks in code, change impact, optional model check; contract PASSED |
| 4 | `run_all.py` → `output/smart_door_lock/UC-0x/` + summaries | done |
| 5 | AI as the default (Llama drafts, code checks, human approves) | done — contract PASSED in AI mode |
| 6 | `review.py`: human approval in the terminal | done |
| 7 | `audit.py`: all four audit trails in the terminal, re-verified live | done — 124 tests pass. **Demo walkthrough: [DEMO.md](DEMO.md)** |

## Fresh clone (teammates)

The input data is in the repo (`data/`: unchanged copies of Team 1's approved
export and Team 2's export + state file), and `sources.json` points to it with
paths relative to itself. So, after cloning:

```powershell
cd AI-Threat-Model-Team-3
py -3.11 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
ollama pull llama3.1:8b
.venv\Scripts\python run_all.py --no-llm     # 5 s check without the AI
.venv\Scripts\python run_all.py              # the real run, AI drafts (~4 min)
```

## Setup (Windows, Python 3.11)

```powershell
cd team3
py -3.11 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

## How the agents work: AI drafts, code checks, a human approves

AI is the default. For every agent, **code computes the facts** (links, ids,
resistance levels, orphans, versions, audit chains, the 11 consistency checks,
confidence). **Llama (llama3.1:8b via Team 1's BaseAgent) drafts the text**,
**code checks every draft** against those facts, and **a human approves**:
requirements stay `proposed`, issues `open`, the TARA report unsigned, every
record `needs_review=True`.

| Agent | What the AI drafts | What code checks before keeping it |
|---|---|---|
| Requirements | each requirement and its verification, written from the threat facts and the knowledge base (cited attack pattern + its official ATT&CK mitigations), then toned down in a second call | one "shall" sentence, no ids, clause numbers or levels; mitigation ids only from those offered; the tone-down may not overclaim or grow; the first draft is kept (`draft_text`) for the reviewer to compare |
| Trace/Audit | the TARA report's executive summary | every number and id must be in the facts, no id ranges, no claim of sign-off / certification / compliance / complete traceability that the facts do not support |
| Consistency | contradictions between item-definition assumptions/scope and threats (M1) | both quotes verbatim, the two sides share a specific word and the same component; reported as `low`, "expert to confirm" |

If a draft fails a check or the model call fails, it is sent back once with the
reason. Requirements then have no template to fall back on (req-v2): a failed
tone-down keeps the first draft, and a requirement with no passing draft is
marked `wording_source: "failed"`, for the reviewer to write or reject. For the
summary and M1, the code-written version is kept. The reason is recorded on the item (`wording_note`, `summary_note`,
M1's `skipped_reason`) and shown in the summary. The AI never changes a
link, a finding, a version check or a confidence value.

Model settings follow Team 1's `.env.example` (`OLLAMA_MODEL=llama3.1:8b`,
`LLM_TIMEOUT_SECONDS=300`), applied by `llm_defaults.py`; values already set
in the environment win. `TEAM3_USE_LLM=0` (or `run_all.py --no-llm`) gives
the code-only version, e.g. offline. Unit tests pin it (see `conftest.py`) and
test the AI paths with scripted model replies.

## Run the demo

Needs Ollama running with `llama3.1:8b` (`ollama list` shows it).

```powershell
.venv\Scripts\python run_all.py            # AI: load inputs, run the 3 agents for UC-01..03 (~4 min, 36 model calls)
.venv\Scripts\python review.py UC-01 --reviewer "Your Name"   # the human approves, in the terminal
.venv\Scripts\python audit.py UC-01        # the audit: Team 1, Team 2, our agents, our human review - re-verified now
.venv\Scripts\python -m pytest tests       # 124 tests, offline, no database (~4 s)
.venv\Scripts\python check_inputs.py       # Team 1's contract checker, AI mode (~4 min; TEAM3_USE_LLM=0 for ~5 s)
.venv\Scripts\python tools\untouched.py compare evidence\repo_before.sha256   # proof: nothing outside team3/ changed
```

`run_all.py` writes to `output/smart_door_lock/`:

| File | What |
|---|---|
| `summary.md` | one table across the use cases |
| `run_manifest.json` | mode and model, input file hashes, versions, chain results, table columns, confidences, model calls and failures, output file hashes |
| `UC-0x/requirements.json` · `trace_audit.json` · `consistency.json` | the row the orchestrator would store: `content` + `confidence` + `extra_columns` (`total_requirements`; `orphan_count`, `is_tara_report`; `issues_found`, `issues_resolved`) + `llm_meta`, built with Team 1's own `AgentOutput` |
| `UC-0x/tara_report.md` | the TARA report with its executive summary (draft; empty sign-off block) |
| `UC-0x/summary.md` | one page for the reviewer: each requirement's AI wording with its first draft and the knowledge base it used, orphans, issues by severity, what the human still has to approve |

Options: `UC-02` (one use case), `--no-load` (reuse `input/`), `--out DIR`,
`--no-llm` (code only, ~5 s).

Before the run, AI mode checks that Ollama answers and the model is installed,
and refuses to start otherwise, saying what to do. After the run it lists model
failures and exits 3 if no model call succeeded. Errors stop the run with the
use case and step named (exit 2); output folders are replaced only after every
use case ran.

**Live result (2026-12-11, llama3.1:8b):** 36 calls, 0 failures, about 4 min
for UC-01..03. 30/30 requirement wordings passed the checks. The executive
summary was kept for UC-02 and UC-03 (checked against the data: correct); for
UC-01 the model wrote "AS-15 to AS-19", a range that took in AS-17, which is not
an orphan. The id-range rule was added for exactly that, so UC-01 uses the
code-written summary and says why. (That run used req-v1, which reworded a
code template; req-v2 below writes from the knowledge base instead.)

## Web console (buttons instead of the terminal)

```powershell
.venv\Scripts\python -m pip install -r requirements.txt     # once: adds fastapi + uvicorn
.venv\Scripts\python serve.py                                # API on 8300 + frontend on 8090
```

Open http://127.0.0.1:8090. Everything the terminal does is a button: run tests, run the
agents (AI or code-only, per use case), human review and sign-off, the audit (re-verified on every
click), the contract check. The browser computes nothing: `api/` calls the same functions as the
scripts (`review.decide_requirement`, `audit.collect`, ...) and runs `run_all.py`, `check_inputs.py`
and `pytest` as background jobs (one at a time, live log). Decisions made in the browser and in
`review.py` go to the same hash-chained `decisions.json`, so `audit.py` and `review.py --status` see
them. API reference: http://127.0.0.1:8300/api/docs. Backend tests: `tests/api/`.

**SR Explorer** (sidebar, or "Open in SR Explorer" on a requirement): pick any SR and see what it is
connected to — asset, threat, risk, compliance, knowledge-base patterns and mitigations, trace row,
the human approvals behind it, open consistency issues, and the same asset in the other use cases.
Two visuals: the trace chain (asset → threat → risk → compliance → SR → verification, coloured by
team, issue counts on the boxes) and a data-flow map by trust zone with the SR's asset and flows
highlighted. `GET /api/usecases/{uc}/sr/{id}` joins it in code (`api/sr_context.py`, read-only,
every section names its source file); missing links are listed, never invented.

## Load the inputs

```powershell
.venv\Scripts\python -m loader            # reads sources.json
.venv\Scripts\python -m pytest tests      # offline, no database
```

**Where Team 1 comes from** (`sources.json` → `team1.kind`):

| kind | reads | needs |
|---|---|---|
| `db` (default) | Team 1's tables in **`team3_demo_db`**, our own Postgres copy restored from Team 1's full dump — newest *approved* row per artefact + the session's audit log, `SELECT` only in `BEGIN READ ONLY … ROLLBACK` | Docker: `powershell -File tools\demo_db.ps1 start` (first time also `restore`) |
| `export` | Team 1's JSON export in `data/team1/session_…/` | nothing |
| `api` | Team 1's read API (GET only) | Team 1's backend running |

`db` and `export` give byte-identical inputs (checked by `tests/loader`, which also compares the live
database with the export when `team3_demo_db` is running); only the recorded source differs. Team 1's
own `threat_postgres` is never used. Team 2 is still read from its export (`data/team2/`): Team 2 does
not write to the database.

## Contract check (Phase 2)

```powershell
.venv\Scripts\python check_inputs.py      # kit checker on input/<UC>, report in output/contract_check/
```

`app/`, `contract/`, `fixtures/csdl100/` and `tests/kit/` are copied unchanged from
`handover/team3_starter/`. `contract/` and the SHIM files (`app/agents/base_agent.py`,
`app/schemas/{common,asset_schema,diagram_schema}.py`, `app/core/clock.py`) are
Team 1's — never edit them. `check_inputs.py` only swaps the checker's
`inputs()` function for the loaded data.
`fixtures/team2_edge_cases/` is Team 2's edge-case set (copied unchanged; synthetic
except `before/`), used by the Consistency tests.

`sources.json` says where the data comes from:

| Input | Source |
|---|---|
| Team 1 (item definition, use cases, diagrams, assets, audit log) | Team 1's "Option A" export of session `4a3ef5b1-…` (`team1.kind = "export"`). Switch to `"api"` to read Team 1's running API (GET only). |
| Team 2 (threats, risks, compliance, versions, audit view) | `outputs/demo/team2/export/CSDL-100_UC-0x/` |
| Team 2 full audit chain | `outputs/demo/team2/demo_output/SCRS_demo.json` |

## What the loader writes, per use case

`item_definition.json  usecase.json  diagrams.json  assets.json` (Team 1) ·
`threats.json  risks.json  compliance.json` (Team 2) · `versions.json` (both) ·
`audit_team1.json  audit_team2.json` (each chain verified on its own) ·
`manifest.json` (sources, versions, approvals, chain results, findings, SHA-256 of every file).

Original ids are kept; a qualified `qid` (`UC-01/AS-1`, `UC-01/T1`) is added,
because the same ids repeat in every use case.

## Rules the loader enforces

* **Approved only, proven.** The `approval_status` inside Team 1's content is a
  creation-time snapshot (`pending`). Approval is taken from Team 1's audit log:
  a `human_approval` for that exact type, use case and version, no later
  rejection, no newer approved version — otherwise it stops.
* **Both audit chains recomputed, never merged.** Team 1: from its export
  (rule of `app/core/audit_logger.py`). Team 2: the full chain from its state
  file (rule of `trc_agents/scrp/integrity.py`), plus every entry of the
  per-use-case export must be in that verified chain. A broken chain stops
  loading (`--allow-broken-chain` records it instead).
* **Team 2's field names are parsed in one module**, `loader/team2_format.py`.
  Treatments must be Reduce / Share / Retain / Avoid.
* **Findings are reported, never fixed:** assets without threats, missing
  severities, stale baselines, links to unknown ids — in `manifest.json`.
* **Approvers:** "Demo Reviewer" approvals are accepted as verified for this
  demo (team decision); the approver names are recorded verbatim.

## Requirements Agent (Phase 3a)

`app/agents/requirement_agent.py` — one requirement per approved threat.

* **Code decides:** type by treatment (Reduce → security control, Share → risk
  sharing, Retain → risk acceptance, Avoid → risk avoidance); links to threat,
  asset and Team 2 `risk_id`, validated against the inputs (a requirement citing
  an unknown id is refused and listed in `rejected`); the required resistance
  (JIL / SESIP / EAL / AVA_VAN) copied verbatim from Team 2 and appended by code;
  numbering `SR-01…` in threat order; per-requirement `completeness` and the
  computed `confidence` (≤ 0.95). Every requirement is `status: "proposed"`.
* **Wording (req-v2, AI mode):** two model calls per requirement.
  1. *Write*: the prompt has the threat facts (asset, where it is, the
     properties it must keep, the damage scenario, the attack, entry point,
     STRIDE type, risk and Team 2's treatment decision) and the knowledge base:
     the attack pattern the threat cites and its official ATT&CK mitigations
     (`data/kb/kb_snapshot.json`, see below). The model returns the requirement,
     its verification and the mitigation ids it used.
  2. *Tone down*: the model rewrites its own draft as one plain sentence of at
     most 45 words, without absolute claims.

  Code refuses replies without "shall", with any identifier, clause number or
  level, or with more than one sentence, and sends them back once with the
  reason. Only mitigation ids that were offered are kept (`kb_mitigations`).
  The first draft is kept in `draft_text`, and the resistance clause is still
  appended by code. There is no template in AI mode: when nothing passes, the
  requirement is `wording_source: "failed"` and the reviewer writes it or
  rejects it. `--no-llm` (tests, offline) still uses the deterministic
  templates.
* **Knowledge base:** `python tools/export_kb.py` reads Team 1's KB
  (`kb_entries`, `kb_relationships`, read-only transaction through
  `docker exec threat_postgres psql`) and freezes what the threats cite into
  `data/kb/kb_snapshot.json`, together with the ATT&CK and CAPEC releases and a
  SHA-256. The snapshot is committed, so a fresh clone runs without Team 1's
  database. Re-run the export after Team 1 re-imports the KB. Of the 15 patterns
  cited by UC-01..03, 13 are in the KB; CWE-1193 and CWE-1231 are not, and the
  prompt says so.
* **What else the model is given:** the item definition (what is in and out of
  scope, the assumptions), the asset's data flows from Team 1's diagrams
  (endpoints, protocol, payload, trust-boundary crossing, controls in place), up
  to three damage scenarios, why the attack pattern applies, and the risk
  owner's decision text. Ids are removed from this free text. The KB
  mitigations are offered as options, not orders, with a hint for the STRIDE
  type. Code sends back a requirement that does not name its asset.
* **Live result (req-v2, 2026-12-14, llama3.1:8b, UC-01):** 26 calls, about
  3 min, 10/10 passed the checks, and every requirement names its asset with a
  measure that fits the threat type (e.g. SR-07: the signature is verified
  before the firmware update). The earlier req-v2 trials, without the
  asset check and the "options, not orders" rule, picked network segmentation
  for three threats because their cited ATT&CK technique only lists network
  mitigations.
* **Live measurement** (`tools/live_requirements.py`, llama3.1:8b via Ollama,
  UC-01, one run, 2026-12-11): 10/10 model wordings passed the checks, 63 s.
  One run of ten is a small sample; in it the model sometimes dropped the
  "so that <threat>" clause (e.g. SR-01), which a reviewer should watch for.

## Trace/Audit Agent (Phase 3b)

`app/agents/trace_audit_agent.py` — everything below is code; the model only drafts the report's executive summary (checked, see above).

* **Matrix:** one row per (threat, asset): asset → threat → risk (`risk_id`,
  level, treatment, residual) → required resistance (rule, SESIP, EAL) →
  requirement(s); a row is `complete` when every link its treatment needs is
  present. `links.forward` (asset → threats, requirements) and `links.backward`
  (requirement → threats, assets, risks, compliance rules).
* **Orphans:** assets without threats; threats without risk, without
  requirement, or on unknown assets; Reduce without a resistance mapping;
  risk/compliance records for unknown threats; requirements citing unknown
  threats, assets not targeted by their threat, or foreign risk ids.
* **Versions:** every artefact's recorded baseline vs. the approved versions →
  `ok` / `stale` / `missing`.
* **Audit chains, kept apart:** Team 1's is recomputed by the agent from the
  entries (`app/agents/audit_chains.py`, shared with the loader); Team 2's
  verified result is passed to the constructor
  (`TraceAuditAgent(team2_audit=…)`), because the agreed `run()` arguments carry
  one audit trail. Without it Team 2's chain is reported `not_supplied`, never
  intact. A broken chain sets confidence to 0.
* **Decision log** of both teams' approvals/rejections (labelled by team,
  Team 1 filtered to the use case), actor names verbatim.
* **TARA report** (`report_markdown`, so `is_tara_report = True`): summary,
  matrix, requirements with verification, orphans, version baselines, chains,
  decision log, and an empty expert sign-off block — it never claims sign-off.
* `trace_complete` (SRS §3.5 item 8) is true only with no orphans, no version
  problems and both chains intact. For the demo it is false: the orphan assets
  (UC-01 11, UC-02 5, UC-03 9) are real findings for the expert.

## Consistency Agent (Phase 3c)

`app/agents/consistency_agent.py`. Every issue has a severity, the check that
found it, qualified `affected_ids`, the exact diagram `elements`, `evidence`
quoting the input fields, and a proposed fix. All issues start `open`
(`issues_resolved = 0`); resolving them is the expert's job.

Every issue also says **why** it got its severity (`severity_reason`) and how far it can be
trusted (`confidence`: exact id match 0.95, asset-name match 0.8, text similarity 0.75, model 0.5).

| Check | Finds | Severity |
|---|---|---|
| C1 | orphans from the Trace/Audit matrix — **one issue per kind**; assets already under C5 are not repeated | assets: medium if a command/credential or rated High in another use case, else low; others: high |
| C2 | Medium/High risks with no requirement | by risk level |
| C3 | data stores / flow payloads that are neither asset nor excluded | store high; payload medium if it crosses a boundary, else low |
| C4 | asset sources pointing at diagram elements that do not exist | high |
| C5 | boundary-crossing flows whose assets have no threat — same crossing + same assets = one issue | high if it enters from External, carries a command/credential, or another use case rates the data High; else medium |
| C6 | flow ends, flow boundaries and zone membership disagree | medium / high |
| C7 | STRIDE category violates a property the asset does not claim | medium if the threat is High, else low |
| C8 | residual above risk, unmarked adjustments, resistance without Reduce | high / medium / low |
| C9 | values a requirement copied no longer match its risk/compliance record | high |
| C10 | stale baselines, plus an (imprecise) change-impact entry each | high |
| C11 | empty damage-scenario severities, threats without a catalogue reference | low / medium |
| C12 | Team 3's own requirements: no wording (high), measure misses the STRIDE type (medium), near-duplicates (medium), confidence < 70 % (low) | as listed |
| C13 | the same asset (by name) in the product's other use cases: different C/I/A/Auth, or the same STRIDE type rated / treated differently | attributes medium; ratings low, medium if 2+ levels apart or treatment differs |
| M1 | *optional model:* item-definition assumption/scope vs threat contradictions — kept only with verbatim quotes, a shared specific word and the **same component** | low |

`run_all.py` passes every use case's Team 1/Team 2 inputs to the agent
(`other_usecases`) so C13 can run; without them C13 is skipped and says so.

Demo result: UC-01 11 issues with Llama wording (was 21; 12 with template wording, which adds a duplicate), UC-02 13, UC-03 10 (template wording). UC-01: the
unlock tap from outside (F1), the app→cloud command (F2) and the BLE unlock (F12)
crossing boundaries with no threat are **high**; C12 flags requirements that state the
same measure for two assets when the model falls back to generic wording; UC-01 and UC-03 disagree on the e-key database's and
audit log's attributes.

**Confidence** = 0.95 × coverage (checks run ÷ 13) × input_data (lowered by empty
damage severities / missing catalogue refs) × matching (share of findings that
rest on names, text or the model) × model (0.9 if the model check could not
run). Each factor below 1.0 has a reason in `confidence_reasons`.

**Change impact** (SRS step 10): `ConsistencyAgent().change_impact(changed=…,
before=…, after=…, …)` diffs two versions of an asset table, diagram, threat,
risk or compliance list and walks diagram element → asset → threat → risk →
resistance → requirement over the union of both versions, so items hanging off
a removed record are found too. On Team 2's real before/after pair it finds
exactly the threats Team 2 reports (T2 changed, T11 retired, T13 added) and
flags SR-02 and SR-11 plus their risk and resistance records.

**M1 (on by default; `TEAM3_USE_LLM=0` turns it off).** Code keeps a model finding only if
both quotes are verbatim and the two sides share a content word. Live with
llama3.1:8b: before the word rule 3 of 4 UC-01 findings were unrelated pairs;
after it, one finding per use case remains (phone "secure storage" assumption vs
the lock's secure-storage threat), 13–18 s per use case.

## Layout

```
team3/
  loader/            team1_source.py · team2_format.py · chains.py · ids.py · build.py
  app/agents/        requirement_agent.py · trace_audit_agent.py · consistency_agent.py ·
                     audit_chains.py · team3_prompts.py · llm_mode.py (the AI switch) (+ Team 1's shims, unchanged)
  app/schemas/       requirement_schema.py · traceability_schema.py · consistency_schema.py
  tests/loader/      pitfall tests on synthetic data + one test on the real demo data
  tests/agents/      one file per agent (synthetic, edge-case and real data)
  fixtures/          csdl100/ (kit) · team2_edge_cases/ (Team 2)
  run_all.py         Phase 4: everything, per use case (AI by default)
  review.py          human approval in the terminal -> reviews/ (hash-chained decision log)
  audit.py           the four audit trails in the terminal, re-verified when run
  DEMO.md            the demo, step by step
  llm_defaults.py    Team 1's model settings for our entry points
  check_inputs.py    Phase 2: the kit's contract checker on the loaded inputs
  tools/             untouched.py (proof nothing outside team3/ changed) · live_requirements.py
  evidence/          repo_before.sha256 — hashes of all 812 files outside team3/, taken before Phase 1
  tests/test_run_all.py   end to end, stale-file cleanup, error exits, model preflight
  input/             written by the loader (generated, git-ignored)
  output/            written by run_all.py / check_inputs.py (generated, git-ignored)
  reviews/           written by review.py (git-ignored: holds reviewer names)
  data/              Team 1 and Team 2 inputs (unchanged copies), used by sources.json
  sources.json       where the inputs come from (paths relative to this file)
  NOTES_FOR_TEAM1_TEAM2.md
```
