# CSDL-100 fixtures — the SRS worked example, machine-readable

These stand in for everything upstream of Team 3 while Teams 1 and 2 are still
building. All values come from the SRS (`AI_Assisted_Threat_Modelling_v01.pdf`).
Each file below is one of four kinds:

| Kind | Meaning |
|---|---|
| **Verbatim** | Transcribed as written in the SRS. |
| **Team 1 format** | Validated against Team 1's real Pydantic model — exactly what the orchestrator will hand you. |
| **Provisional** | The values are the SRS's, but the field names are a proposal, because Team 2 has not published its schema yet. Replace these when it does. |
| **Derived / placeholder** | Filled by a stated rule, because the SRS table leaves it blank. |

| File | Stands in for | Kind |
|---|---|---|
| `item_definition.json` | SRS §2.1 — Team 1's approved item definition | Team 1 format (Team 1's own fixture) |
| `usecase_uc01.json` | SRS §2.2 — Team 1's approved use case | Team 1 format (Team 1's own fixture) |
| `assets.json` | SRS §2.4 — Team 1's approved asset table | Team 1 format, validated against the real `AssetTable` · some fields derived (below) |
| `threats.json` | SRS §2.5 — Team 2's threat list | **Provisional** |
| `risks.json` | SRS §2.6 — Team 2's risk values | **Provisional** · treatment derived (below) |
| `compliance.json` | SRS §2.7 — Team 2's JIL/SESIP/EAL mapping | **Provisional** — the SRS maps only T1, T3 and T6 |
| `versions.json` | The version of each approved upstream artefact | All 1 |
| `audit_trail_sample.json` | `orchestrator.get_audit_trail()` | **Sample** — real entries carry more fields |
| `expected_requirements.json` | SRS §2.8 | Verbatim — ground truth, **not an input** |
| `expected_traceability.json` | SRS §2.9 | Verbatim — ground truth, **not an input** |

## Derived and placeholder fields

SRS §2.4 gives each asset an ID, name, location, attributes and a damage phrase
— nothing else. Team 1's asset contract needs more, so these fields follow one
stated rule each:

- **severity** — the highest impact rating (§2.6) among the threats targeting the asset.
- **impact_categories** — the impact axes those threats rate.
- **kb_citation** — the first reference of the first threat targeting the asset (§2.5).
- **source** — DFD element where the SRS diagram shows one (AS-1 → flow F5,
  AS-3 → flow F12, AS-6 → store DS2). Otherwise `knowledge_base`, with the reason.

**Two things to know:**

1. **AS-4 (audit log) is targeted by no threat in §2.5.** Its severity is
   therefore a placeholder, and it is a genuine **orphan** in the SRS worked
   example — which is presumably why the §2.9 matrix leaves it out. Your
   Trace/Audit Agent should report it; the expert decides what to do with it.
2. **Treatment decisions are not in the SRS.** §2.6 gives the
   Reduce/Share/Retain/Avoid template but no per-threat decision. Every risk is
   set to `Reduce`, because §2.8 derives a requirement for every threat, and
   each risk says so in `treatment_source`.
