"""
Audit-chain verification — one function per team, never merged.

Both teams use an unkeyed SHA-256 hash chain, but over different fields and
with different canonical forms. The rules below are re-implemented from the
teams' own code (read, not imported) so Team 3 stays independent of it:

* Team 1 — ``app/core/audit_logger.py::compute_entry_hash``. Genesis ``"0"*64``.
* Team 2 — ``trc_agents/scrp/integrity.py::_entry_hash``. Genesis ``None``.
  Optional HMAC key (``AUDIT_HMAC_KEY`` on Team 2's side); none was used for the demo.

Team 2's per-use-case ``audit_trail.json`` is a re-shaped view of its log
(different field names, no ``prev_hash``), so it cannot be re-hashed. It is
checked instead by membership: every exported ``entry_hash`` must occur in the
verified full chain read from Team 2's state file (SCRS).
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Optional

TEAM1_GENESIS = "0" * 64


@dataclass
class ChainResult:
    team: str
    source: str
    ok: bool
    entries_checked: int
    summary: str
    first_broken_seq: Optional[int] = None
    problems: list[str] = field(default_factory=list)
    claimed: Optional[str] = None

    def as_dict(self) -> dict:
        return asdict(self)


# ── Team 1 ──────────────────────────────────────────────────────────


def _team1_iso(value: Any) -> str:
    # Team 1 hashes datetime.isoformat(); exported strings round-trip through it.
    return datetime.fromisoformat(str(value)).isoformat()


def team1_entry_hash(entry: dict, session_id: str, prev_hash: str) -> str:
    payload = {
        "session_id": entry.get("session_id", session_id),
        "seq": entry["seq"],
        "event_type": entry["event_type"],
        "actor": entry["actor"],
        "artefact_type": entry.get("artefact_type"),
        "artefact_id": entry.get("artefact_id"),
        # the API/export calls it `detail`, the table column is `detail_json`
        "detail_json": (entry["detail"] if "detail" in entry else entry.get("detail_json")) or {},
        "llm_provider": entry.get("llm_provider"),
        "llm_model": entry.get("llm_model"),
        "prompt_template_v": entry.get("prompt_template_v"),
        "created_at": _team1_iso(entry["created_at"]),
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_team1(entries: list[dict], session_id: str, source: str, claimed: Optional[str] = None) -> ChainResult:
    """Recompute Team 1's chain, oldest entry first."""
    prev, problems, first_bad = TEAM1_GENESIS, [], None
    expected_seq = 1
    for e in entries:
        seq = e.get("seq")
        if seq != expected_seq:
            problems.append(f"seq {seq}: expected seq {expected_seq} (entry missing or reordered)")
        if e.get("prev_hash") != prev:
            problems.append(f"seq {seq}: prev_hash does not match the previous entry_hash")
        elif e.get("entry_hash") != team1_entry_hash(e, session_id, prev):
            problems.append(f"seq {seq}: entry_hash does not match its content (edited entry)")
        if problems and first_bad is None:
            first_bad = seq
        prev = e.get("entry_hash")
        expected_seq = (seq or expected_seq) + 1
    ok = not problems and bool(entries)
    if not entries:
        problems.append("no entries")
    summary = (f"chain intact across {len(entries)} entries" if ok
               else f"chain BROKEN at seq {first_bad} ({len(problems)} problem(s))")
    return ChainResult("team1", source, ok, len(entries), summary, first_bad, problems, claimed)


# ── Team 2 ──────────────────────────────────────────────────────────


def _team2_digest(obj: Any, key: Optional[str]) -> str:
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    if key:
        return hmac.new(key.encode("utf-8"), data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def verify_team2(log: list[dict], source: str, key: Optional[str] = None) -> ChainResult:
    """Recompute Team 2's full chain from its state file's ``audit_log``."""
    prev, problems, first_bad = None, [], None
    for idx, e in enumerate(log, start=1):
        body = {k: v for k, v in e.items() if k != "entry_hash"}
        if e.get("prev_hash") != prev:
            problems.append(f"entry {idx}: prev_hash does not match the previous entry_hash")
        elif e.get("entry_hash") != _team2_digest(body, key):
            problems.append(f"entry {idx}: entry_hash does not match its content (edited entry)")
        if problems and first_bad is None:
            first_bad = idx
        prev = e.get("entry_hash")
    ok = not problems and bool(log)
    if not log:
        problems.append("no entries")
    summary = (f"chain intact across {len(log)} entries" + (" (HMAC)" if key else " (unkeyed)") if ok
               else f"chain BROKEN at entry {first_bad} ({len(problems)} problem(s))")
    return ChainResult("team2", source, ok, len(log), summary, first_bad, problems)


def team2_export_membership(export_entries: list[dict], full_log: list[dict]) -> dict:
    """Every exported entry must be an entry of the verified full chain."""
    known = {e.get("entry_hash") for e in full_log}
    missing = [e.get("seq") for e in export_entries if e.get("entry_hash") not in known]
    return {
        "exported_entries": len(export_entries),
        "found_in_verified_chain": len(export_entries) - len(missing),
        "missing_seqs": missing,
        "ok": not missing and bool(export_entries),
    }
