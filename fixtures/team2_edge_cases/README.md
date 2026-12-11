# Edge cases (SYNTHETIC test data, except `before/`)

Made on 2026-12-11 for Team 3's tests. Reason texts start with "SYNTHETIC", and the actor of the synthetic entries is "Synthetic Reviewer (synthetic data)". Do not read any threat, rating or class here as a real result.

How they were made: a copy of the real approved state of the sample run (smart door lock, project CSDL-100) was changed with Team 2's own state code (re-approval, supersede, retire, reject, add), then exported with the normal export code. The audit chain of every set is intact. Only one thing was edited by hand: `asset_ids` of T9 in `edge_set/UC-01/threats.json` (two assets), because the code writes one asset per threat.

| Folder | Content |
|---|---|
| `edge_set/UC-01/` | cases a to e in one export: T6 Share, T7 Retain, T8 Avoid; T4 without risk; T5 Reduce without resistance record; T11 retired (risk left in place); T9 with two assets (hand edit); two synthetic rejections (risk of T2, resistance of T3) next to one real scripted threat rejection |
| `before/UC-01/` | **real** export (not synthetic), same as `session_unrecorded_import_2026-12-09/UC-01` |
| `after/UC-01/` | synthetic: T2 edited (risk and resistance of T2 retired as stale), T13 added with risk and resistance, T11 retired with its risk and resistance |
| `before_after_changes.json` | differences computed from the two exports (versions, threats added, retired, changed, problems, audit counts) |

Versions are counts of change events, not v5 and v6: threat 12 to 17, risk 12 to 15, compliance 12 to 15.
