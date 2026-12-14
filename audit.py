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


# ── the four trails, as data (the web API returns these; the terminal prints them) ──

def _event(e: dict) -> dict:
    return {"seq": e.get("seq"), "at": e.get("created_at"), "event": e.get("event_type"), "actor": e.get("actor"),
            "artefact": e.get("artefact_type") or "", "detail": _detail(e)}


def team1_data(in_dir: pathlib.Path, uc: str, session_id: str, show: bool, verbose: bool) -> dict:
    doc = json.loads((in_dir / "audit_team1.json").read_text(encoding="utf-8-sig"))
    entries = doc["entries"]
    res = verify_team1(entries, session_id, "input/audit_team1.json", doc.get("audit_chain"))
    mine = set(doc.get("usecase_entry_seqs") or [])
    shown = [e for e in entries if (e["seq"] in mine or not (e.get("detail") or {}).get("usecase_id"))
             and (verbose or e["event_type"] in KEY_EVENTS)]
    if not show:
        shown = [e for e in shown if e["event_type"] in ("human_approval", "human_rejection")]
    return {"ok": res.ok, "summary": res.summary, "problems": list(res.problems), "mine_count": len(mine),
            "total_entries": len(entries), "entries": [_event(e) for e in shown],
            "first_hash": entries[0]["entry_hash"] if entries else None,
            "last_hash": entries[-1]["entry_hash"] if entries else None}


def team2_data(in_dir: pathlib.Path, cfg: dict, show: bool) -> dict:
    """`cfg` has its paths already resolved (loader.build.resolve_paths).
    ok is None when Team 2's state file is not there: not checked, which is not the same as broken."""
    doc = json.loads((in_dir / "audit_team2.json").read_text(encoding="utf-8-sig"))
    state = pathlib.Path(cfg["team2"]["state_file"])
    out = {"state_file": state.name, "state_found": state.is_file(), "exported_entries": len(doc["entries"])}
    if state.is_file():
        full = load_state_audit_log(state)
        res = verify_team2(full, f"team2-state:{state.name}")
        member = team2_export_membership(doc["entries"], full)
        out |= {"ok": res.ok and member["ok"], "chain_ok": res.ok, "summary": res.summary,
                "problems": list(res.problems), "membership_ok": member["ok"],
                "membership": f"{member['found_in_verified_chain']}/{member['exported_entries']} entries of this "
                              "use case's export found in that chain"
                              + (f"; missing seq {member['missing_seqs']}" if member["missing_seqs"] else "")}
    else:
        v = doc.get("verification") or {}
        out |= {"ok": None, "chain_ok": None, "summary": f"state file not found ({state}); loader's result: "
                f"{v.get('summary')}", "problems": [], "membership_ok": None, "membership": ""}
    shown = doc["entries"] if show else [e for e in doc["entries"] if e.get("event_type") == "human_rejection"
                                         or (e.get("event_type") == "human_approval"
                                             and e.get("artefact_type") == "threat")][:12]
    out["entries"] = [_event(e) for e in shown]
    return out


def agents_data(out_root: pathlib.Path, uc: str) -> dict:
    """ok is None when there is no run to check yet, False when an output file changed after the run."""
    man_path = out_root / "run_manifest.json"
    if not man_path.is_file():
        return {"ok": None, "has_run": False, "summary": f"no run found ({man_path}) - run `python run_all.py`",
                "steps": [], "model_failures": {}}
    man = json.loads(man_path.read_text(encoding="utf-8-sig"))
    info = man["usecases"].get(uc)
    if not info:
        return {"ok": None, "has_run": False, "summary": f"{uc} not in the last run", "steps": [],
                "model_failures": {}}
    bad = [n for n, h in info["output_files_sha256"].items()
           if not (out_root / uc / n).is_file()
           or hashlib.sha256((out_root / uc / n).read_bytes()).hexdigest() != h]
    steps = []
    for name in ("requirements", "trace_audit", "consistency"):
        row = json.loads((out_root / uc / f"{name}.json").read_text(encoding="utf-8-sig")) if not bad else None
        meta = (row or {}).get("llm_meta") or {}
        steps.append({"agent": name, "agent_name": meta.get("agent", name),
                      "prompt_version": meta.get("prompt_template_version", ""),
                      "llm_calls": meta.get("llm_calls", 0), "llm_seconds": meta.get("llm_seconds", 0),
                      "confidence": (row or {}).get("confidence", ""), "extra_columns": (row or {}).get("extra_columns", {}),
                      "prompts": meta.get("prompts", [])})
    return {"ok": not bad, "has_run": True, "changed_files": bad,
            "summary": (f"{len(info['output_files_sha256'])} output files match run_manifest.json" if not bad
                        else f"changed or missing since the run: {bad}"),
            "run_at": info.get("run_at", man["run_at"]), "mode": info.get("mode", man["mode"]),
            "model": info.get("model", man.get("model")), "session_id": info["session_id"],
            "versions": info["versions"], "steps": steps,
            "model_failures": {k: v for k, v in (info.get("model_failures") or {}).items() if v}}


def review_data(out_root: pathlib.Path, review_root: pathlib.Path, uc: str, show: bool) -> dict:
    """ok is None when nobody has reviewed this use case yet."""
    folder = review_root / uc
    logs = sorted(folder.glob("*/decisions.json"), key=lambda p: p.stat().st_mtime) if folder.is_dir() else []
    if not logs:
        return {"ok": None, "summary": f"no review yet - run: python review.py {uc} --reviewer \"Your Name\"",
                "runs": []}
    current = None
    if (out_root / "run_manifest.json").is_file():
        try:
            from review import load_run
            current = load_run(out_root, uc)["run_id"]
        except ReviewError:
            current = None
    runs, ok_all = [], True
    for path in logs:
        try:
            doc = json.loads(path.read_text(encoding="utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            ok_all = False
            runs.append({"run_id": path.parent.name, "current": path.parent.name == current, "ok": False,
                         "summary": f"decision log is not readable JSON any more "
                                    f"({exc.msg if hasattr(exc, 'msg') else exc})", "entries": [], "hidden": 0,
                         "unreadable": True})
            continue
        log = DecisionLog.__new__(DecisionLog)
        log.path, log.run_id, log.usecase_id, log.entries = path, doc.get("run_id"), uc, doc.get("entries", [])
        problem = log.verify()
        ok_all &= problem is None
        is_current = log.run_id == current
        entries = log.entries if show else [e for e in log.entries if e["kind"] != "issue" or e["decision"] == "resolved"]
        runs.append({"run_id": log.run_id, "current": is_current, "ok": problem is None,
                     "summary": (f"chain intact across {len(log.entries)} decisions" if problem is None
                                 else f"chain BROKEN: {problem}"),
                     "decisions": len(log.entries),
                     "entries": [{"seq": e.get("seq"), "at": e.get("at"), "kind": e.get("kind"),
                                  "decision": e.get("decision"), "reviewer": e.get("reviewer"), "item": e.get("item"),
                                  "detail": e.get("reason") or (f"wording: {e['wording_source']}"
                                                                if e.get("wording_source") else ""),
                                  "entry_hash": e.get("entry_hash")} for e in entries],
                     "hidden": len(log.entries) - len(entries)})
    bad = [r for r in runs if not r["ok"]]
    return {"ok": ok_all, "runs": runs,
            "summary": (f"{len(runs)} review log(s), every chain intact" if not bad
                        else f"{len(bad)} of {len(runs)} review log(s) broken")}


def _paths(cfg_path: pathlib.Path, uc: str, out: Optional[str], reviews: Optional[str]):
    cfg = resolve_paths(json.loads(cfg_path.read_text(encoding="utf-8-sig")), cfg_path.resolve().parent)
    if uc not in cfg["usecases"]:
        raise AuditError(f"{uc} is not one of {cfg['usecases']}")
    product = cfg.get("product", "product")
    in_dir = cfg_path.resolve().parent / cfg["output_root"] / uc
    out_root = pathlib.Path(out) if out else TEAM3 / "output" / product
    review_root = pathlib.Path(reviews) if reviews else TEAM3 / "reviews" / product
    if not (in_dir / "manifest.json").is_file():
        raise AuditError(f"no loaded inputs in {in_dir} - run `python run_all.py` first")
    session_id = json.loads((in_dir / "manifest.json").read_text(encoding="utf-8-sig"))["session_id"]
    return cfg, product, in_dir, out_root, review_root, session_id


def collect(uc: str, config: pathlib.Path = TEAM3 / "sources.json", out: Optional[str] = None,
            reviews: Optional[str] = None, full: bool = True, verbose: bool = False) -> dict:
    """All four trails, re-verified now, as data. Raises AuditError when there is nothing loaded to check."""
    cfg, product, in_dir, out_root, review_root, session_id = _paths(pathlib.Path(config), uc, out, reviews)
    import datetime as dt
    return {"usecase": uc, "product": product, "session_id": session_id,
            "verified_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "trails": {"team1": team1_data(in_dir, uc, session_id, full, verbose),
                       "team2": team2_data(in_dir, cfg, full),
                       "agents": agents_data(out_root, uc),
                       "review": review_data(out_root, review_root, uc, full)}}


# ── the four trails, printed ────────────────────────────────────────

def team1(in_dir: pathlib.Path, uc: str, session_id: str, show: bool, verbose: bool) -> bool:
    d = team1_data(in_dir, uc, session_id, show, verbose)
    print("\n=== TEAM 1 audit log (Team 1's orchestrator) ===")
    print(_verdict(d["ok"], f"recomputed now: {d['summary']}"))
    if not d["ok"]:
        for p in d["problems"][:10]:
            print(f"         {p}")
    shown = d["entries"]
    print(f"  {d['mine_count']} entries belong to {uc}; showing {len(shown) if show else 'key'} "
          f"{'entries' if show else 'approvals'} (all teams' use cases share one session log)")
    print(_row("seq", "time (UTC)", "event", "actor", "artefact", "detail"))
    for e in shown:
        print(_row(e["seq"], _short(e["at"]), e["event"], e["actor"], e["artefact"], e["detail"]))
    if shown:
        print(f"  first hash {d['first_hash'][:16]}…  last hash {d['last_hash'][:16]}…")
    return d["ok"]


def team2(in_dir: pathlib.Path, cfg: dict, show: bool) -> Optional[bool]:
    """`cfg` has its paths already resolved (loader.build.resolve_paths)."""
    d = team2_data(in_dir, cfg, show)
    print("\n=== TEAM 2 audit log (Team 2's TRC engine) ===")
    if d["state_found"]:
        print(_verdict(d["chain_ok"], f"recomputed now from {d['state_file']}: {d['summary']}"))
        print(_verdict(d["membership_ok"], d["membership"]))
    else:
        print(_verdict(None, d["summary"]))
    print(f"  {d['exported_entries']} entries for this use case; showing "
          f"{'all' if show else 'threat approvals and rejections (--team2 for all)'}")
    print(_row("seq", "time (UTC)", "event", "actor", "artefact", "detail"))
    for e in d["entries"]:
        print(_row(e["seq"], _short(e["at"]), e["event"], e["actor"], e["artefact"], e["detail"]))
    return d["ok"]   # None when the state file is not there: shown as not checked, not as broken


def agents(out_root: pathlib.Path, uc: str, show: bool) -> bool:
    d = agents_data(out_root, uc)
    print("\n=== TEAM 3 agent runs (run_all.py) ===")
    if not d["has_run"]:
        print(_verdict(False, d["summary"]))
        return False
    print(_verdict(d["ok"], d["summary"]))
    print(f"  run at {_short(d['run_at'])} UTC · mode {d['mode']}" + (f" · model {d['model']}" if d.get("model") else "")
          + f" · Team 1 session {d['session_id']}")
    print(f"  inputs used: " + ", ".join(f"{k} v{v}" for k, v in sorted(d["versions"].items())))
    print(_row("", "agent", "prompt version", "model calls / seconds", "confidence", "table columns",
               widths=(0, 19, 16, 22, 11)))
    for s in d["steps"]:
        print(_row("", s["agent_name"], s["prompt_version"], f"{s['llm_calls']} / {s['llm_seconds']} s",
                   s["confidence"], json.dumps(s["extra_columns"]), widths=(0, 19, 16, 22, 11)))
        if show:
            for p in s["prompts"]:
                print(f"      {p['purpose']:<38} prompt sha256 {p['sha256'][:16]}…  "
                      f"{p['prompt_chars']} chars in, {p['response_chars']} out")
    print(f"  model failures: {d['model_failures'] or 'none'} (a failed draft keeps the code-written text, reason noted on the item)")
    return d["ok"]


def review(out_root: pathlib.Path, review_root: pathlib.Path, uc: str, show: bool) -> Optional[bool]:
    d = review_data(out_root, review_root, uc, show)
    print("\n=== TEAM 3 human review (review.py) ===")
    if not d["runs"]:
        print(_verdict(None, d["summary"]))
        return None
    for r in d["runs"]:
        if r.get("unreadable"):
            print(_verdict(False, f"{r['run_id']}: {r['summary']}"))
            continue
        print(_verdict(r["ok"], f"run {r['run_id']} ({'current run' if r['current'] else 'earlier run'}): {r['summary']}"))
        if not show and not r["current"]:
            continue
        print(_row("seq", "time (UTC)", "decision", "reviewer", "item", "detail"))
        for e in r["entries"]:
            print(_row(e["seq"], _short(e["at"]), f"{e['kind']} {e['decision']}", e["reviewer"], e["item"], e["detail"]))
        if r["hidden"]:
            print(f"  ({r['hidden']} issues kept open not shown; --review for all)")
    return d["ok"]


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
    try:
        cfg, product, in_dir, out_root, review_root, session_id = _paths(pathlib.Path(args.config), args.usecase,
                                                                         args.out, args.reviews)
    except AuditError as exc:
        print(f"AUDIT ERROR: {exc}", file=sys.stderr)
        return 2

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
