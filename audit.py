"""
See the audit in the terminal. Every chain is re-verified NOW, from the files, when you run this.

    python audit.py UC-01              # overview: all four audit trails, verified, with their key events
    python audit.py UC-01 --team1      # Team 1's audit log for this use case (approvals, agent runs, ...)
    python audit.py UC-01 --team2      # Team 2's decisions (threat/risk/compliance approvals, rejections)
    python audit.py UC-01 --agents     # Team 3's agent runs: model, calls, time, prompt hashes, confidence
    python audit.py UC-01 --review     # the human review decisions made with review.py
    python audit.py UC-01 --all        # everything above, in full
    add --verbose to include Team 1's clarification questions and answers

The four trails (kept separate, never merged into one chain):

  team1    Team 1's hash-chained audit log, recomputed entry by entry (SHA-256, genesis 0*64)
  team2    Team 2's full hash-chained log (its state file), recomputed; plus: every entry of the
           per-use-case export must appear in it
  agents   Team 3's run: each output file's SHA-256 against run_manifest.json; model and prompts used
  review   Team 3's human decisions (review.py), hash-chained, recomputed

Exit code 0 when every trail verifies, 1 when one is broken or missing. Read-only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import textwrap
from typing import Optional

TEAM3 = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(TEAM3))

from loader.build import resolve_paths  # noqa: E402
from loader.chains import team2_export_membership, verify_team1, verify_team2  # noqa: E402
from loader.team2_format import load_state_audit_log  # noqa: E402
from review import DecisionLog, ReviewError  # noqa: E402

KEY_EVENTS = {"session_created", "usecases_discovered", "agent_output", "human_approval", "human_rejection",
              "usecase_complete", "pipeline_complete", "artefact_versioned"}
WIDTH = 150


class AuditError(RuntimeError):
    pass


def _short(ts: Optional[str]) -> str:
    return (ts or "")[:19].replace("T", " ")


def _detail(e: dict) -> str:
    d = e.get("detail") or {}
    if not isinstance(d, dict):
        return str(d)
    parts = []
    for k in ("usecase_id", "threat_id", "version", "reason", "question", "answer"):
        if d.get(k) not in (None, ""):
            parts.append(f"{k}={d[k]}")
    return "; ".join(parts) or ", ".join(f"{k}={v}" for k, v in list(d.items())[:3])


def _row(*cols, widths=(4, 19, 22, 34, 16)) -> str:
    head = " ".join(str(c)[:w].ljust(w) for c, w in zip(cols, widths))
    rest = " ".join(str(c) for c in cols[len(widths):])
    line = f"  {head} {rest}"
    return line if len(line) <= WIDTH else line[:WIDTH - 1] + "…"


def _verdict(ok: Optional[bool], text: str) -> str:
    mark = "OK    " if ok else ("BROKEN" if ok is False else "--    ")
    return f"[{mark}] {text}"


# ── the four trails ─────────────────────────────────────────────────

def team1(in_dir: pathlib.Path, uc: str, session_id: str, show: bool, verbose: bool) -> bool:
    doc = json.loads((in_dir / "audit_team1.json").read_text(encoding="utf-8-sig"))
    entries = doc["entries"]
    res = verify_team1(entries, session_id, "input/audit_team1.json", doc.get("audit_chain"))
    print("\n=== TEAM 1 audit log (Team 1's orchestrator) ===")
    print(_verdict(res.ok, f"recomputed now: {res.summary}"))
    if not res.ok:
        for p in res.problems[:10]:
            print(f"         {p}")
    mine = set(doc.get("usecase_entry_seqs") or [])
    shown = [e for e in entries if (e["seq"] in mine or not (e.get("detail") or {}).get("usecase_id"))
             and (verbose or e["event_type"] in KEY_EVENTS)]
    print(f"  {len(mine)} entries belong to {uc}; showing {len(shown) if show else 'key'} "
          f"{'entries' if show else 'approvals'} (all teams' use cases share one session log)")
    if not show:
        shown = [e for e in shown if e["event_type"] in ("human_approval", "human_rejection")]
    print(_row("seq", "time (UTC)", "event", "actor", "artefact", "detail"))
    for e in shown:
        print(_row(e["seq"], _short(e.get("created_at")), e["event_type"], e.get("actor"),
                   e.get("artefact_type") or "", _detail(e)))
    if shown:
        print(f"  first hash {entries[0]['entry_hash'][:16]}…  last hash {entries[-1]['entry_hash'][:16]}…")
    return res.ok


def team2(in_dir: pathlib.Path, cfg: dict, show: bool) -> Optional[bool]:
    """`cfg` has its paths already resolved (loader.build.resolve_paths)."""
    doc = json.loads((in_dir / "audit_team2.json").read_text(encoding="utf-8-sig"))
    state = pathlib.Path(cfg["team2"]["state_file"])
    print("\n=== TEAM 2 audit log (Team 2's TRC engine) ===")
    if state.is_file():
        full = load_state_audit_log(state)
        res = verify_team2(full, f"team2-state:{state.name}")
        member = team2_export_membership(doc["entries"], full)
        ok = res.ok and member["ok"]
        print(_verdict(res.ok, f"recomputed now from {state.name}: {res.summary}"))
        print(_verdict(member["ok"], f"{member['found_in_verified_chain']}/{member['exported_entries']} entries of this "
                                     "use case's export found in that chain"
                                     + (f"; missing seq {member['missing_seqs']}" if member["missing_seqs"] else "")))
    else:
        v = doc.get("verification") or {}
        ok = None
        print(_verdict(None, f"state file not found ({state}); loader's result: {v.get('summary')}"))
    shown = doc["entries"] if show else [e for e in doc["entries"] if e.get("event_type") == "human_rejection"
                                         or (e.get("event_type") == "human_approval"
                                             and e.get("artefact_type") == "threat")][:12]
    print(f"  {len(doc['entries'])} entries for this use case; showing "
          f"{'all' if show else 'threat approvals and rejections (--team2 for all)'}")
    print(_row("seq", "time (UTC)", "event", "actor", "artefact", "detail"))
    for e in shown:
        print(_row(e.get("seq"), _short(e.get("created_at")), e.get("event_type"), e.get("actor"),
                   e.get("artefact_type") or "", _detail(e)))
    return ok   # None when the state file is not there: shown as not checked, not as broken


def agents(out_root: pathlib.Path, uc: str, show: bool) -> bool:
    print("\n=== TEAM 3 agent runs (run_all.py) ===")
    man_path = out_root / "run_manifest.json"
    if not man_path.is_file():
        print(_verdict(False, f"no run found ({man_path}) - run `python run_all.py`"))
        return False
    man = json.loads(man_path.read_text(encoding="utf-8-sig"))
    info = man["usecases"].get(uc)
    if not info:
        print(_verdict(False, f"{uc} not in the last run"))
        return False
    bad = [n for n, h in info["output_files_sha256"].items()
           if not (out_root / uc / n).is_file()
           or hashlib.sha256((out_root / uc / n).read_bytes()).hexdigest() != h]
    ok = not bad
    print(_verdict(ok, f"{len(info['output_files_sha256'])} output files match run_manifest.json" if ok
                   else f"changed or missing since the run: {bad}"))
    print(f"  run at {_short(man['run_at'])} UTC · mode {man['mode']}" + (f" · model {man.get('model')}" if man.get("model") else "")
          + f" · Team 1 session {info['session_id']}")
    print(f"  inputs used: " + ", ".join(f"{k} v{v}" for k, v in sorted(info["versions"].items())))
    print(_row("", "agent", "prompt version", "model calls / seconds", "confidence", "table columns",
               widths=(0, 19, 16, 22, 11)))
    for name in ("requirements", "trace_audit", "consistency"):
        row = json.loads((out_root / uc / f"{name}.json").read_text(encoding="utf-8-sig")) if not bad else None
        meta = (row or {}).get("llm_meta") or {}
        print(_row("", meta.get("agent", name), meta.get("prompt_template_version", ""),
                   f"{meta.get('llm_calls', 0)} / {meta.get('llm_seconds', 0)} s", (row or {}).get("confidence", ""),
                   json.dumps((row or {}).get("extra_columns", {})), widths=(0, 19, 16, 22, 11)))
        if show:
            for p in meta.get("prompts", []):
                print(f"      {p['purpose']:<38} prompt sha256 {p['sha256'][:16]}…  "
                      f"{p['prompt_chars']} chars in, {p['response_chars']} out")
    fails = {k: v for k, v in (info.get("model_failures") or {}).items() if v}
    print(f"  model failures: {fails or 'none'} (a failed draft keeps the code-written text, reason noted on the item)")
    return ok


def review(out_root: pathlib.Path, review_root: pathlib.Path, uc: str, show: bool) -> Optional[bool]:
    print("\n=== TEAM 3 human review (review.py) ===")
    folder = review_root / uc
    logs = sorted(folder.glob("*/decisions.json"), key=lambda p: p.stat().st_mtime) if folder.is_dir() else []
    if not logs:
        print(_verdict(None, f"no review yet - run: python review.py {uc} --reviewer \"Your Name\""))
        return None
    ok_all = True
    current = None
    man_path = out_root / "run_manifest.json"
    if man_path.is_file():
        try:
            from review import load_run
            current = load_run(out_root, uc)["run_id"]
        except ReviewError:
            current = None
    for path in logs:
        try:
            doc = json.loads(path.read_text(encoding="utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            ok_all = False
            print(_verdict(False, f"{path.parent.name}: decision log is not readable JSON any more ({exc.msg if hasattr(exc, 'msg') else exc})"))
            continue
        log = DecisionLog.__new__(DecisionLog)
        log.path, log.run_id, log.usecase_id, log.entries = path, doc.get("run_id"), uc, doc.get("entries", [])
        problem = log.verify()
        ok_all &= problem is None
        tag = "current run" if log.run_id == current else "earlier run"
        print(_verdict(problem is None, f"run {log.run_id} ({tag}): "
                       + (f"chain intact across {len(log.entries)} decisions" if problem is None
                          else f"chain BROKEN: {problem}")))
        if not show and log.run_id != current:
            continue
        entries = log.entries if show else [e for e in log.entries if e["kind"] != "issue" or e["decision"] == "resolved"]
        print(_row("seq", "time (UTC)", "decision", "reviewer", "item", "detail"))
        for e in entries:
            detail = e.get("reason") or (f"wording: {e['wording_source']}" if e.get("wording_source") else "")
            print(_row(e["seq"], _short(e["at"]), f"{e['kind']} {e['decision']}", e["reviewer"], e["item"], detail))
        hidden = len(log.entries) - len(entries)
        if hidden:
            print(f"  ({hidden} issues kept open not shown; --review for all)")
    return ok_all


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Show and re-verify the audit trails in the terminal.")
    ap.add_argument("usecase")
    for flag in ("team1", "team2", "agents", "review"):
        ap.add_argument(f"--{flag}", action="store_true", help=f"only the {flag} trail, in full")
    ap.add_argument("--all", action="store_true", help="every trail, in full")
    ap.add_argument("--verbose", action="store_true", help="include Team 1's clarification Q&A")
    ap.add_argument("--config", default=str(TEAM3 / "sources.json"))
    ap.add_argument("--out", default=None)
    ap.add_argument("--reviews", default=None)
    args = ap.parse_args(argv)
    cfg_path = pathlib.Path(args.config)
    cfg = resolve_paths(json.loads(cfg_path.read_text(encoding="utf-8-sig")), cfg_path.resolve().parent)
    if args.usecase not in cfg["usecases"]:
        print(f"AUDIT ERROR: {args.usecase} is not one of {cfg['usecases']}", file=sys.stderr)
        return 2
    product = cfg.get("product", "product")
    in_dir = cfg_path.resolve().parent / cfg["output_root"] / args.usecase
    out_root = pathlib.Path(args.out) if args.out else TEAM3 / "output" / product
    review_root = pathlib.Path(args.reviews) if args.reviews else TEAM3 / "reviews" / product
    if not (in_dir / "manifest.json").is_file():
        print(f"AUDIT ERROR: no loaded inputs in {in_dir} - run `python run_all.py` first", file=sys.stderr)
        return 2
    session_id = json.loads((in_dir / "manifest.json").read_text(encoding="utf-8-sig"))["session_id"]

    picked = {f for f in ("team1", "team2", "agents", "review") if getattr(args, f)}
    run_all = args.all or not picked
    full = args.all or bool(picked)
    print(f"AUDIT {product} {args.usecase} · session {session_id} · every chain re-verified now")
    results = {}
    if run_all or "team1" in picked:
        results["team1"] = team1(in_dir, args.usecase, session_id, full, args.verbose)
    if run_all or "team2" in picked:
        results["team2"] = team2(in_dir, cfg, full)
    if run_all or "agents" in picked:
        results["agents"] = agents(out_root, args.usecase, full)
    if run_all or "review" in picked:
        results["review"] = review(out_root, review_root, args.usecase, full)

    print("\n=== Result ===")
    for k, v in results.items():
        print("  " + _verdict(v, {"team1": "Team 1 audit chain", "team2": "Team 2 audit chain",
                                   "agents": "Team 3 agent outputs", "review": "Team 3 human review log"}[k]
                              + ("" if v is not None else " (nothing to check yet)")))
    return 1 if any(v is False for v in results.values()) else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
