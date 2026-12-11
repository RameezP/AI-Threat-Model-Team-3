# Team 3 demo — step by step in the terminal

What the demo shows: **AI drafts → code checks → a human approves in the terminal.**
Everything runs in PowerShell from the `team3` folder. Allow about 15 minutes in total.

## 0. Before you start (once)

```powershell
ollama list                                   # llama3.1:8b must be listed; if Ollama is not running, start it
cd AI-Threat-Model-Team-3                     # the cloned folder (on Rameez's machine: ...\team3)
```

## 1. The AI drafts (about 4 minutes)

```powershell
.venv\Scripts\python run_all.py
```

It loads Team 1's and Team 2's approved exports (and re-verifies both audit chains), then for UC-01, UC-02
and UC-03 runs Requirements → Trace/Audit → Consistency. Llama writes the requirement wording, the TARA
executive summary and the contradiction check; code checks every draft. Expected:

```
UC-01: {'total_requirements': 10, 'orphan_count': 11, 'is_tara_report': True, 'issues_found': 21, ...} | chains {'team1': 'intact', 'team2': 'intact'} | model calls 12
```

Show `output\smart_door_lock\summary.md`, then `output\smart_door_lock\UC-01\summary.md`. Everything is still
**draft**: requirements `proposed`, issues `open`, the report unsigned.

Tip: run this step before the audience arrives; the review below works on the saved output.
Without Ollama: `.venv\Scripts\python run_all.py --no-llm` (code only, 5 s).

## 2. The human approves — in the terminal

```powershell
.venv\Scripts\python review.py UC-01 --reviewer "Your Name"
```

**Part 1 — each requirement.** The screen shows the threat, asset, risk, resistance level, the AI's
wording, the code template beside it, the verification and the computed confidence:

| Key | Does |
|---|---|
| `a` | approve the AI wording |
| `t` | approve the code template instead (e.g. when the AI dropped something) |
| `e` | type your own wording (must contain "shall") |
| `r` | reject (a reason of at least 3 words is required) |
| `s` / `q` | skip / save and quit — every decision is already saved; run the same command to resume |

Good moment for the audience: **SR-01** — the AI wording dropped "disclosed only to authorised
entities"; press `t` to approve the template instead.

**Part 2 — each consistency issue** (high first): `Enter` keeps it open, `r` marks it resolved (with a note),
`s` skips the rest.

**Part 3 — sign-off.** Only possible when all requirements are decided. Type your own name to sign the
TARA report (or press Enter to leave it unsigned).

Then:

```powershell
.venv\Scripts\python review.py --status
```

```
UC-01: requirements 9 approved, 1 rejected, 0 undecided | issues resolved 1/21 | TARA SIGNED | log intact, 32 decisions
```

Results are in `reviews\smart_door_lock\UC-01\<run>\`: `decisions.json` (every decision, who, when;
hash-chained), `approved_requirements.json`, `consistency_reviewed.json` and `tara_report_signed.md`.
The AI's drafts in `output\` stay untouched as evidence. If someone edits `decisions.json` afterwards,
the next `review.py` refuses it. If `run_all.py` runs again, the outputs change, and the review starts
fresh for the new run (old decisions stay with the old run).

## 2b. See the audit in the terminal

```powershell
.venv\Scripts\python audit.py UC-01
```

It re-verifies every audit trail **now**, from the files, and prints the key events:

| Trail | What you see | Verified by |
|---|---|---|
| TEAM 1 | approvals of item definition, use case, diagram, assets (who, when, version) | recomputing all 100 hashes of Team 1's chain |
| TEAM 2 | threat approvals and rejections (with the reviewer's reason) | recomputing Team 2's 123-entry chain; all 41 entries of the use case must be in it |
| TEAM 3 agents | model, calls, seconds, prompt version, confidence, table columns per agent | each output file's SHA-256 against `run_manifest.json` |
| TEAM 3 review | every human decision from `review.py` (who, when, approved/rejected, why) | recomputing the decision log's hash chain |

Ends with one `[OK    ]` or `[BROKEN]` line per trail. Full detail of one trail:

```powershell
.venv\Scripts\python audit.py UC-01 --team1       # add --verbose for Team 1's clarification Q&A
.venv\Scripts\python audit.py UC-01 --team2
.venv\Scripts\python audit.py UC-01 --agents      # also lists each prompt's SHA-256
.venv\Scripts\python audit.py UC-01 --review
.venv\Scripts\python audit.py UC-01 --all
```

**Show that tampering is caught** (on a copy you put back afterwards):

```powershell
$log = (Get-ChildItem reviews\smart_door_lock\UC-01\*\decisions.json | Select-Object -First 1).FullName
Copy-Item $log "$log.bak"
(Get-Content $log -Raw) -replace '"decision": "open"', '"decision": "resolved"' | Set-Content $log -Encoding utf8
.venv\Scripts\python audit.py UC-01 --review      # [BROKEN] ... content does not match its hash
Move-Item "$log.bak" $log -Force                   # put the real log back
.venv\Scripts\python audit.py UC-01 --review      # [OK    ] again
```

(This marks issues as resolved behind the reviewer's back; the hash chain exposes it.)

## 3. The tests pass

```powershell
.venv\Scripts\python -m pytest tests -q
```

`124 passed` in about 5 s, offline. The tests pin code-only mode and replay scripted model answers, so they
check our rules, not Llama's mood. What they prove:

| File | Tests | Proves |
|---|---|---|
| `tests/loader/test_loader.py` | 25 | inputs are refused when unapproved, stale, tampered (broken audit chain), with unknown ids or treatments; ids are kept apart per use case; empty severity is reported, never invented; the real demo data loads |
| `tests/agents/test_requirement_agent.py` | 19 | one requirement per threat, all four treatments (Reduce/Share/Retain/Avoid), unknown ids rejected, resistance copied exactly, AI wording refused when it invents ids or has no "shall", model failure keeps the requirement, AI is the default |
| `tests/agents/test_trace_audit_agent.py` | 25 | every link asset → threat → risk → compliance → requirement, every kind of orphan, stale versions, a tampered audit entry is caught, the two teams' chains stay separate, the AI summary is refused when it invents numbers/ids, uses an id range, or claims sign-off |
| `tests/agents/test_consistency_agent.py` | 24 | each of the 11 checks finds what it should on real and edge-case data (from Team 2), change impact on Team 2's real before/after pair, AI findings need word-for-word quotes |
| `tests/test_review.py` | 8 | every review choice, quit and resume, no sign-off while requirements are undecided, a tampered decision log is refused, changed outputs are refused |
| `tests/test_audit.py` | 9 | the audit view verifies all four trails, and shows BROKEN after a Team 1 entry, a review decision or an agent output is changed |
| `tests/test_run_all.py` | 8 | the full run writes every file, no stale files, clear errors (unknown use case, missing inputs, Ollama down, wrong model) |
| `tests/test_contract_on_inputs.py` + `tests/kit/` | 6 | Team 1's contract checker passes on our real inputs and on the kit's sample data |

## 4. It fits Team 1's contract

```powershell
.venv\Scripts\python check_inputs.py
```

About 4 minutes with AI (`$env:TEAM3_USE_LLM = "0"` first for a 5-second run). Ends with
`SUMMARY: UC-01 PASSED, UC-02 PASSED, UC-03 PASSED`.

Team 1's orchestrator will call our agents. `contract/check_contract.py` is Team 1's own checker, copied
unchanged; it checks for each agent that it:

* is **pure** — no database, orchestrator or model-client imports (the model only through Team 1's `BaseAgent`);
* has the **right names** (`requirement_agent` / `requirement`, …) and a prompt version;
* takes **exactly the arguments** the orchestrator passes to `run()`, keyword-only;
* **runs** and returns a record with the same session id, `needs_review = True`, a confidence between 0 and
  0.95, and JSON that can be stored;
* fills **Team 1's table columns** with the right types — `total_requirements`; `orphan_count`,
  `is_tara_report`; `issues_found`, `issues_resolved`.

`check_inputs.py` only swaps the checker's sample data for our real loaded inputs.

## 5. Nothing of Team 1 or Team 2 was touched

```powershell
.venv\Scripts\python tools\untouched.py compare evidence\repo_before.sha256
```

`NO CHANGES OUTSIDE team3/ (812 files identical to repo_before.sha256)` — every file outside `team3/`
compared by SHA-256 with the snapshot taken before we started.
