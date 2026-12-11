# Notes for Team 1 and Team 2

Things Team 3 noticed while loading your data. Team 3 has not changed any of
your files; each item is a suggestion for you to decide on.

## For Team 2

1. **The per-use-case `audit_trail.json` cannot be verified on its own.**
   Its entries are re-shaped (`event_type`, `actor`, `detail`, `created_at`)
   from the hashed SCRS entries (`run_id`, `tid`, `action`, `content_hash`,
   `timestamp`, …) and carry no `prev_hash`, so `entry_hash` cannot be
   recomputed and the links cannot be followed. Each file also holds only that
   use case's 41 of 123 entries, so `seq` has gaps. Today Team 3 verifies the
   full chain from `outputs/demo/team2/demo_output/SCRS_demo.json` (123/123
   intact) and checks that every exported `entry_hash` is in it (41/41 per use
   case).
   *Suggestion:* include the original hashed entry (or at least `prev_hash`
   and the hashed fields) in the export, or ship the full chain with it.
2. **Approver names differ in form.** Threats carry
   `local:Demo Reviewer (unverified)`; risks and compliance carry
   `Demo Reviewer`. A consistent identity format would make the decision log
   cleaner.
3. **Consistency findings for Team 2 to review** (not errors in the export; the
   expert decides): boundary-crossing flows whose assets have no threat (UC-01
   F1, F2, F4, F12, F15, F18; UC-02 F1, F3, F17; UC-03 F4, F8, F9, F19, F20), and
   Information-disclosure threats on assets whose security attributes do not
   include C (UC-01 T4→AS-17 `event`, T9→AS-9 `key ID`; UC-02 T3→AS-13; UC-03
   T9→AS-6 `version`). Either the threat class or the asset attributes need a
   second look.

## For Team 1

1. **`approval_status` inside `content_json` stays `pending` after approval.**
   In the Option A export every artefact's content says `pending` /
   `approved_by: null`, although the audit log approves each one. Team 3
   therefore proves approval from the audit log. *Suggestion:* add the row's
   `approval_status`, `approved_by` and `approved_at` to each exported file.
2. **`GET /api/v1/sessions/{id}/artefacts/{step}` returns the newest artefact
   of any status.** A consumer that wants the approved one cannot ask for it.
   *Suggestion:* an `approved_only=true` query parameter.
3. **Trace/Audit `run()` gets one `audit_trail` and one `audit_chain`.** Team 2's
   decisions are in a separate chain (its SCRS), so through the agreed
   arguments the Trace/Audit Agent can only see Team 1's log. For the Phase 2
   contract check Team 3 passes Team 1's log and its recomputed chain result.
   *To agree:* once Team 2's steps are wired into the orchestrator, will its
   decisions be in the same `audit_log`, or should `run()` get a second pair
   (`team2_audit_trail`, `team2_audit_chain`)? Team 3 will not change the
   signature on its own. Meanwhile the agent takes Team 2's verified chain
   result through its constructor (`TraceAuditAgent(team2_audit=…)`), which the
   contract does not constrain; when the orchestrator constructs it without one,
   Team 2's chain is reported as `not_supplied` and the trace is not complete.
4. **`diagrams` is now the real DiagramSet.** The kit passes `None` (written
   before Phase 6). Team 3 passes the approved DiagramSet, as the orchestrator
   will; the contract still passes.
5. **Damage-scenario severity is empty on every asset** (UC-01 21/21, UC-02
   15/15, UC-03 19/19). Team 3 never invents it; the Consistency Agent reports it
   as `missing_data`.
6. **UC-02 flow payloads that are not assets and not excluded:** `guest ID`
   (F1#2), OTA `signature`/`version` (F4#2–3, F18#2–3), `mechanical rotation`
   (F5#1). The exclusions name the whole flow, not its payloads.
7. **Team 3's agents call the model by default.** `RequirementAgent()`,
   `TraceAuditAgent()` and `ConsistencyAgent()` constructed with no arguments (as
   the orchestrator does) use the model through BaseAgent, with your
   `OLLAMA_MODEL` / `LLM_TIMEOUT_SECONDS`: about 12 calls and ~80 s per use case
   with llama3.1:8b. Each record's `llm_meta` lists the calls. If the model
   fails, the agents still return a complete record (code-written text, reason
   noted). `TEAM3_USE_LLM=0` switches them to code only.
