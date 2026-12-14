"""
Human-in-the-loop review in the terminal: the step where a person approves what the AI drafted.

    python review.py UC-01 --reviewer "Your Name"     # review one use case (resumable: quit any time)
    python review.py --status                         # what is decided, per use case

Three parts, in order:

  1. Requirements   each AI-written requirement is shown with its first, longer draft, the knowledge-base
                    entries it used, its threat, risk and resistance level. You choose:
                      a  approve the AI wording           e  edit: type your own wording
                      r  reject (a reason is required)    s  skip for now      q  save and quit
                    (a requirement the AI could not word has no [a]: write it with e, or reject it;
                     runs made before req-v2 also offer t, the old code template)
  2. Issues         each consistency issue (high first). Enter keeps it open; r marks it resolved
                    (a note is required); s skips the rest.
  3. Sign-off       only when every requirement is decided: type your name to sign the TARA report.

Every decision is saved at once to reviews/<product>/<UC>/<run>/decisions.json as a hash-chained log
(each entry hashes the previous one), so a later edit of the file is detected. The review belongs to
one run of run_all.py: if the outputs change, the old decisions stay with the old run and the review
starts fresh. Results, written next to the log:

    approved_requirements.json   the requirements with status approved/rejected, approver, time, wording source
    consistency_reviewed.json    the issues with status open/resolved -> Team 1's `issues_resolved` column
    tara_report_signed.md        the TARA report with the sign-off filled in (only once signed)

The agents' own outputs in output/ are never changed: they stay the AI-drafted evidence.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import pathlib
import sys
import textwrap
from typing import Callable, Optional

TEAM3 = pathlib.Path(__file__).resolve().parent
GENESIS = "0" * 64
SEV_ORDER = {"high": 0, "medium": 1, "low": 2}
WIDTH = 100


class ReviewError(RuntimeError):
    pass


# ── the decision log (hash-chained, append-only) ────────────────────

def _hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                          .encode("utf-8")).hexdigest()


class DecisionLog:
    def __init__(self, path: pathlib.Path, run_id: str, usecase_id: str):
        self.path, self.run_id, self.usecase_id = path, run_id, usecase_id
        self.entries: list[dict] = []
        if path.is_file():
            try:
                doc = json.loads(path.read_text(encoding="utf-8-sig"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ReviewError(f"decision log {path} is not readable JSON any more: {exc}") from exc
            if doc.get("run_id") != run_id or doc.get("usecase_id") != usecase_id:
                raise ReviewError(f"{path} belongs to another run or use case")
            self.entries = doc.get("entries", [])
            problem = self.verify()
            if problem:
                raise ReviewError(f"decision log {path} was changed after it was written: {problem}")

    def verify(self) -> Optional[str]:
        prev = GENESIS
        for i, e in enumerate(self.entries, start=1):
            if e.get("seq") != i:
                return f"entry {i} has seq {e.get('seq')}"
            if e.get("prev_hash") != prev:
                return f"entry {i} does not link to entry {i - 1}"
            if _hash(e) != e.get("entry_hash"):
                return f"entry {i} content does not match its hash"
            prev = e["entry_hash"]
        return None

    def add(self, kind: str, item: str, decision: str, reviewer: str, **extra) -> dict:
        entry = {"seq": len(self.entries) + 1, "kind": kind, "item": item, "decision": decision,
                 "reviewer": reviewer, "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                 **extra, "prev_hash": self.entries[-1]["entry_hash"] if self.entries else GENESIS}
        entry["entry_hash"] = _hash(entry)
        self.entries.append(entry)
        self.save()
        return entry

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        doc = {"usecase_id": self.usecase_id, "run_id": self.run_id, "chain": "sha256, genesis 0*64",
               "entries": self.entries}
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8", newline="\n")
        tmp.replace(self.path)

    def latest(self, kind: str) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for e in self.entries:
            if e["kind"] == kind:
                out[e["item"]] = e
        return out


# ── loading one run's outputs ───────────────────────────────────────

def load_run(out_root: pathlib.Path, uc: str) -> dict:
    d = out_root / uc
    manifest_path = out_root / "run_manifest.json"
    if not (d / "requirements.json").is_file() or not manifest_path.is_file():
        raise ReviewError(f"no outputs for {uc} in {out_root} - run `python run_all.py` first")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    info = manifest["usecases"].get(uc)
    if not info:
        raise ReviewError(f"{uc} is not in {manifest_path}")
    files = {}
    for name in ("requirements.json", "trace_audit.json", "consistency.json", "tara_report.md"):
        raw = (d / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != info["output_files_sha256"][name]:
            raise ReviewError(f"{d / name} differs from what run_all.py wrote (run_manifest.json) - re-run it")
        files[name] = raw
    run_id = hashlib.sha256(b"".join(files[n] for n in sorted(files))).hexdigest()[:16]
    return {"dir": d, "run_id": run_id, "run_at": info.get("run_at", manifest["run_at"]),
            "mode": info.get("mode", manifest.get("mode")), "model": info.get("model", manifest.get("model")),
            "requirements": json.loads(files["requirements.json"])["content"],
            "trace": json.loads(files["trace_audit.json"])["content"],
            "consistency": json.loads(files["consistency.json"])["content"],
            "tara_report": files["tara_report.md"].decode("utf-8")}


# ── terminal helpers ────────────────────────────────────────────────

def _wrap(label: str, text: str) -> str:
    return textwrap.fill(str(text), width=WIDTH, initial_indent=f"  {label:<14}", subsequent_indent=" " * 16)


def _ask(ask: Callable[[str], str], prompt: str, choices: set[str], default: Optional[str] = None) -> str:
    while True:
        ans = ask(prompt).strip().lower()
        if not ans and default:
            return default
        if ans in choices:
            return ans
        print(f"  please type one of: {', '.join(sorted(choices))}")


def _ask_text(ask: Callable[[str], str], prompt: str, check: Callable[[str], Optional[str]]) -> Optional[str]:
    """Free text with a rule; empty input cancels."""
    while True:
        ans = " ".join(ask(prompt).split())
        if not ans:
            return None
        problem = check(ans)
        if not problem:
            return ans
        print(f"  not accepted: {problem}")


def _need_words(n: int) -> Callable[[str], Optional[str]]:
    return lambda s: None if len(s.split()) >= n else f"please write at least {n} words"


def _shall(s: str) -> Optional[str]:
    if " shall " not in f" {s.lower()} ":
        return "a requirement must contain 'shall'"
    return None if len(s) >= 30 else "too short for a requirement"


# ── decisions (one rule set, used by the terminal and by the web API) ──

def _clean(s: Optional[str]) -> str:
    return " ".join((s or "").split())


def _reviewer(name: Optional[str]) -> str:
    name = _clean(name)
    if len(name) < 2:
        raise ReviewError("a reviewer name of at least 2 characters is required - every decision is recorded with it")
    return name


def _open_for_decisions(log: DecisionLog) -> None:
    if log.latest("signoff"):
        raise ReviewError("the TARA report is already signed for this run; its decisions are closed")


def decide_requirement(run: dict, log: DecisionLog, reviewer: str, req_id: str, action: str,
                       text: Optional[str] = None, reason: Optional[str] = None) -> dict:
    """action: approve (the drafted wording) | template | edit (text) | reject (reason). One decision per requirement."""
    reviewer = _reviewer(reviewer)
    _open_for_decisions(log)
    r = next((x for x in run["requirements"]["requirements"] if x["id"] == req_id), None)
    if r is None:
        raise ReviewError(f"{req_id} is not a requirement of this run")
    if req_id in log.latest("requirement"):
        e = log.latest("requirement")[req_id]
        raise ReviewError(f"{req_id} is already decided ({e['decision']} by {e['reviewer']}, entry {e['seq']}); "
                          "decisions are append-only")
    if action == "approve":
        if r["wording_source"] == "failed" or not r["requirement"].strip():
            raise ReviewError(f"{req_id} has no wording to approve (the AI could not write one): "
                              "write it with edit, or reject it")
        return log.add("requirement", req_id, "approved", reviewer, wording_source=r["wording_source"],
                       text=r["requirement"])
    if action == "template":
        if r["wording_source"] != "llm" or not r.get("template_text"):
            raise ReviewError(f"{req_id} has no code template (templates are not used from req-v2 on)")
        return log.add("requirement", req_id, "approved", reviewer, wording_source="template", text=r["template_text"])
    if action == "edit":
        text = _clean(text)
        problem = _shall(text)
        if problem:
            raise ReviewError(f"wording not accepted: {problem}")
        return log.add("requirement", req_id, "approved", reviewer, wording_source="human", text=text)
    if action == "reject":
        reason = _clean(reason)
        problem = _need_words(3)(reason)
        if problem:
            raise ReviewError(f"reason not accepted: {problem}")
        return log.add("requirement", req_id, "rejected", reviewer, reason=reason)
    raise ReviewError(f"unknown action {action!r}: use approve, template, edit or reject")


def decide_issue(run: dict, log: DecisionLog, reviewer: str, issue_id: str, action: str,
                 note: Optional[str] = None) -> dict:
    """action: open (keep it open) | resolve (note of at least 3 words). One decision per issue."""
    reviewer = _reviewer(reviewer)
    _open_for_decisions(log)
    if not any(i["id"] == issue_id for i in run["consistency"]["issues"]):
        raise ReviewError(f"{issue_id} is not a consistency issue of this run")
    if issue_id in log.latest("issue"):
        e = log.latest("issue")[issue_id]
        raise ReviewError(f"{issue_id} is already decided ({e['decision']} by {e['reviewer']}, entry {e['seq']})")
    if action == "open":
        return log.add("issue", issue_id, "open", reviewer)
    if action == "resolve":
        note = _clean(note)
        problem = _need_words(3)(note)
        if problem:
            raise ReviewError(f"note not accepted: {problem}")
        return log.add("issue", issue_id, "resolved", reviewer, reason=note)
    raise ReviewError(f"unknown action {action!r}: use open or resolve")


def signoff_facts(run: dict, log: DecisionLog) -> dict:
    trace = run["trace"]
    open_high = [i["id"] for i in run["consistency"]["issues"] if i["severity"] == "high"
                 and log.latest("issue").get(i["id"], {}).get("decision") != "resolved"]
    undecided = [r["id"] for r in run["requirements"]["requirements"] if r["id"] not in log.latest("requirement")]
    return {"orphans": len(trace["orphans"]), "trace_complete": trace["trace_complete"],
            "open_high_issues": open_high, "undecided": undecided,
            "chains": [{"team": c["team"], "status": c["status"]} for c in trace["chains"]]}


def why_not_sign(run: dict, log: DecisionLog) -> Optional[str]:
    if log.latest("signoff"):
        e = list(log.latest("signoff").values())[-1]
        return f"already {e['decision']} by {e['reviewer']} at {e['at']}"
    undecided = signoff_facts(run, log)["undecided"]
    if undecided:
        return f"{len(undecided)} requirement(s) undecided ({', '.join(undecided)})"
    return None


def sign_off(run: dict, log: DecisionLog, reviewer: str, typed_name: str, comment: str = "") -> dict:
    reviewer = _reviewer(reviewer)
    problem = why_not_sign(run, log)
    if problem:
        raise ReviewError(f"cannot sign: {problem}")
    if _clean(typed_name) != reviewer:
        raise ReviewError(f"not signed: the name typed does not match the reviewer ({reviewer})")
    facts = signoff_facts(run, log)
    return log.add("signoff", "TARA", "signed", reviewer, reason=_clean(comment),
                   open_findings={"orphans": facts["orphans"], "open_high_issues": len(facts["open_high_issues"])})


def review_state(run: dict, log: DecisionLog) -> dict:
    """Everything a review screen shows, computed here (never in the browser)."""
    req_dec, issue_dec = log.latest("requirement"), log.latest("issue")
    _reqs, _cons, counts = merged(run, log)
    issues = sorted(run["consistency"]["issues"], key=lambda i: (SEV_ORDER[i["severity"]], i["id"]))
    sign = list(log.latest("signoff").values())
    why = why_not_sign(run, log)
    return {"usecase_id": log.usecase_id, "run_id": log.run_id, "run_at": run["run_at"], "mode": run["mode"],
            "model": run.get("model"),
            "requirements": [r | {"decision": req_dec.get(r["id"])} for r in run["requirements"]["requirements"]],
            "issues": [i | {"decision": issue_dec.get(i["id"])} for i in issues],
            "counts": counts | {"issues_decided": len(issue_dec)},
            "can_sign": why is None, "why_not": why, "signed": sign[-1] if sign else None,
            "signoff_summary": signoff_facts(run, log), "chain_ok": log.verify() is None,
            "decisions": len(log.entries)}


def open_review(out_root: pathlib.Path, review_root: pathlib.Path, uc: str) -> tuple[dict, DecisionLog]:
    run = load_run(out_root, uc)
    log = DecisionLog(review_root / uc / run["run_id"] / "decisions.json", run["run_id"], uc)
    return run, log


# ── the three parts (terminal) ──────────────────────────────────────

def review_requirements(run: dict, log: DecisionLog, reviewer: str, ask) -> bool:
    """Returns False if the reviewer quit."""
    reqs = run["requirements"]["requirements"]
    done = log.latest("requirement")
    todo = [r for r in reqs if r["id"] not in done]
    print(f"\n=== Part 1 - Requirements: {len(reqs) - len(todo)} of {len(reqs)} decided ===")
    for n, r in enumerate(todo, start=1):
        print("\n" + "-" * WIDTH)
        print(f"{r['id']}  ({n}/{len(todo)} left)   threat {', '.join(r['source_threats'])} on "
              f"{', '.join(f'{a} {nm}' for a, nm in zip(r['assets'], r.get('asset_names') or r['assets']))}")
        print(f"  risk {r.get('risk_level')} / treatment {r.get('treatment')} / residual {r.get('residual_risk')}"
              + (f" / {r['required_resistance']} ({r.get('sesip_level')}, {r.get('cc_eal')})"
                 if r.get("required_resistance") else ""))
        ai = r["wording_source"] == "llm"
        failed = r["wording_source"] == "failed"
        if failed:
            print(_wrap("Wording:", "(none - the AI could not write one that passes the checks)"))
        else:
            print(_wrap("AI wording:" if ai else "Wording:", r["requirement"]))
        if r.get("draft_text") and r["draft_text"] not in r["requirement"]:
            print(_wrap("First draft:", r["draft_text"]))
        if ai and r.get("template_text"):
            print(_wrap("Template:", r["template_text"]))
        if r.get("kb_patterns") or r.get("kb_mitigations"):
            print(_wrap("Knowledge base:", f"{', '.join(r.get('kb_patterns') or []) or 'none'}; mitigations used: "
                                           f"{', '.join(r.get('kb_mitigations') or []) or 'none'}"))
        if r.get("wording_note"):
            print(_wrap("Note:", r["wording_note"]))
        if not failed:
            print(_wrap("Verification:", r["verification"]))
        print(f"  confidence {r['confidence']} (computed)")
        choices = ({"e", "r", "s", "q"} | ({"a"} if not failed else set())
                   | ({"t"} if ai and r.get("template_text") else set()))
        menu = (("[a]pprove | " if "a" in choices else "") + ("use [t]emplate | " if "t" in choices else "")
                + "[e]dit | [r]eject | [s]kip | [q]uit")
        c = _ask(ask, f"  {menu}: ", choices)
        if c == "q":
            return False
        if c == "s":
            continue
        if c == "a":
            decide_requirement(run, log, reviewer, r["id"], "approve")
        elif c == "t":
            decide_requirement(run, log, reviewer, r["id"], "template")
        elif c == "e":
            text = _ask_text(ask, "  your wording (Enter to cancel): ", _shall)
            if text is None:
                print("  cancelled - not decided")
                continue
            decide_requirement(run, log, reviewer, r["id"], "edit", text=text)
        elif c == "r":
            why = _ask_text(ask, "  reason for rejecting (Enter to cancel): ", _need_words(3))
            if why is None:
                print("  cancelled - not decided")
                continue
            decide_requirement(run, log, reviewer, r["id"], "reject", reason=why)
        print(f"  saved: {r['id']} {log.entries[-1]['decision']} by {reviewer}")
    return True


def review_issues(run: dict, log: DecisionLog, reviewer: str, ask) -> bool:
    issues = sorted(run["consistency"]["issues"], key=lambda i: (SEV_ORDER[i["severity"]], i["id"]))
    done = log.latest("issue")
    todo = [i for i in issues if i["id"] not in done]
    print(f"\n=== Part 2 - Consistency issues: {len(issues) - len(todo)} of {len(issues)} decided "
          "(Enter = keep open) ===")
    for n, i in enumerate(todo, start=1):
        print("\n" + "-" * WIDTH)
        print(f"{i['id']}  [{i['severity'].upper()}]  {i['check']} {i['kind']}   ({n}/{len(todo)} left)"
              + ("   (found by the AI)" if i.get("source") == "model" else ""))
        print(_wrap("Issue:", i["description"]))
        print(_wrap("Evidence:", i["evidence"]))
        print(_wrap("Proposed fix:", i["proposed_fix"]))
        c = _ask(ask, "  [Enter] keep open | [r]esolved | [s]kip remaining | [q]uit: ", {"r", "s", "q", "o"}, "o")
        if c == "q":
            return False
        if c == "s":
            break
        if c == "o":
            decide_issue(run, log, reviewer, i["id"], "open")
        else:
            note = _ask_text(ask, "  how was it resolved? (Enter to cancel): ", _need_words(3))
            if note is None:
                print("  cancelled - not decided")
                continue
            decide_issue(run, log, reviewer, i["id"], "resolve", note=note)
    return True


def review_signoff(run: dict, log: DecisionLog, reviewer: str, ask) -> None:
    print(f"\n=== Part 3 - TARA report sign-off ===")
    if log.latest("signoff"):
        e = list(log.latest("signoff").values())[-1]
        print(f"  already {e['decision']} by {e['reviewer']} at {e['at']}")
        return
    facts = signoff_facts(run, log)
    if facts["undecided"]:
        print(f"  not possible yet: {len(facts['undecided'])} requirement(s) undecided ({', '.join(facts['undecided'])})")
        return
    print(f"  orphans: {facts['orphans']} | traceability complete: {facts['trace_complete']} | "
          f"open high issues: {len(facts['open_high_issues'])} | audit chains: "
          + ", ".join(f"{c['team']} {c['status']}" for c in facts["chains"]))
    if facts["orphans"] or facts["open_high_issues"]:
        print("  note: signing records that you accept the report with these findings open.")
    name = ask("  type your name to SIGN the TARA report, or press Enter to leave it unsigned: ").strip()
    if not name:
        print("  left unsigned")
        return
    if name != reviewer:
        print(f"  not signed: the name typed does not match the reviewer ({reviewer})")
        return
    comment = " ".join(ask("  comment for the record (optional): ").split())
    sign_off(run, log, reviewer, name, comment)
    print(f"  signed by {reviewer}")


# ── results ─────────────────────────────────────────────────────────

def merged(run: dict, log: DecisionLog) -> tuple[dict, dict, dict]:
    """The run's requirements and issues with the decisions applied, and the counts. Writes nothing."""
    req_dec, issue_dec, sign = log.latest("requirement"), log.latest("issue"), log.latest("signoff")
    reqs = copy.deepcopy(run["requirements"])
    for r in reqs["requirements"]:
        e = req_dec.get(r["id"])
        if not e:
            continue
        r["status"] = e["decision"]
        r["approved_by"], r["approved_at"] = e["reviewer"], e["at"]
        r["review_seq"] = e["seq"]
        if e["decision"] == "approved":
            r["requirement"], r["wording_source"] = e["text"], e["wording_source"]
        else:
            r["rejection_reason"] = e.get("reason")
    cons = copy.deepcopy(run["consistency"])
    for i in cons["issues"]:
        e = issue_dec.get(i["id"])
        if e:
            i["status"] = e["decision"]
            i["reviewed_by"], i["reviewed_at"], i["review_seq"] = e["reviewer"], e["at"], e["seq"]
            if e.get("reason"):
                i["resolution"] = e["reason"]
    counts = {"approved": sum(1 for r in reqs["requirements"] if r["status"] == "approved"),
              "rejected": sum(1 for r in reqs["requirements"] if r["status"] == "rejected"),
              "undecided": sum(1 for r in reqs["requirements"] if r["status"] == "proposed"),
              "edited_by_human": sum(1 for r in reqs["requirements"] if r.get("wording_source") == "human"
                                     and r["status"] == "approved"),
              "issues_found": len(cons["issues"]),
              "issues_resolved": sum(1 for i in cons["issues"] if i["status"] == "resolved"),
              "signed": bool(sign)}
    return reqs, cons, counts


def write_results(run: dict, log: DecisionLog, folder: pathlib.Path) -> dict:
    reqs, cons, counts = merged(run, log)
    sign = log.latest("signoff")
    folder.mkdir(parents=True, exist_ok=True)
    meta = {"usecase_id": log.usecase_id, "run_id": log.run_id, "run_at": run["run_at"],
            "decision_log": "decisions.json", "counts": counts}
    (folder / "approved_requirements.json").write_text(
        json.dumps(meta | {"requirements": reqs}, indent=2, ensure_ascii=False), encoding="utf-8", newline="\n")
    (folder / "consistency_reviewed.json").write_text(
        json.dumps(meta | {"consistency": cons}, indent=2, ensure_ascii=False), encoding="utf-8", newline="\n")
    signed = folder / "tara_report_signed.md"
    if sign:
        e = list(sign.values())[-1]
        report = run["tara_report"].replace("| | | |", f"| {e['reviewer']} | signed{': ' + e['reason'] if e.get('reason') else ''} | {e['at']} |")
        report = report.replace("status: **draft, awaiting expert sign-off**", f"status: **signed by {e['reviewer']}**")
        report = report.replace("has **not** been signed off.", f"was signed off by {e['reviewer']} "
                                f"(decision log entry {e['seq']}).")
        decided = "\n".join(f"| {r['id']} | {r['status']} | {r.get('approved_by') or ''} | {r.get('wording_source')} |"
                            for r in reqs["requirements"])
        report += ("\n## 9. Human review of the requirements\n\n| Id | Decision | By | Wording |\n|---|---|---|---|\n"
                   + decided + "\n")
        signed.write_text(report, encoding="utf-8", newline="\n")
    elif signed.exists():
        signed.unlink()
    return counts


def status(out_root: pathlib.Path, review_root: pathlib.Path, usecases: list[str]) -> None:
    for uc in usecases:
        try:
            run = load_run(out_root, uc)
        except ReviewError as exc:
            print(f"{uc}: {exc}")
            continue
        log_path = review_root / uc / run["run_id"] / "decisions.json"
        log = DecisionLog(log_path, run["run_id"], uc)
        counts = write_results(run, log, log_path.parent) if log.entries else None
        if not counts:
            print(f"{uc}: not reviewed yet (run {run['run_id']}, {run['mode']})")
            continue
        print(f"{uc}: requirements {counts['approved']} approved, {counts['rejected']} rejected, "
              f"{counts['undecided']} undecided | issues resolved {counts['issues_resolved']}/{counts['issues_found']} "
              f"| TARA {'SIGNED' if counts['signed'] else 'unsigned'} | log intact, {len(log.entries)} decisions")


def main(argv: Optional[list[str]] = None, ask: Callable[[str], str] = input) -> int:
    ap = argparse.ArgumentParser(description="Human review of Team 3's AI-drafted outputs.")
    ap.add_argument("usecase", nargs="?", help="e.g. UC-01")
    ap.add_argument("--reviewer", help="your name, recorded with every decision")
    ap.add_argument("--status", action="store_true", help="show review progress for every use case")
    ap.add_argument("--config", default=str(TEAM3 / "sources.json"))
    ap.add_argument("--out", default=None, help="run_all.py output root (default output/<product>)")
    ap.add_argument("--reviews", default=None, help="where decisions go (default reviews/<product>)")
    args = ap.parse_args(argv)
    cfg = json.loads(pathlib.Path(args.config).read_text(encoding="utf-8"))
    product = cfg.get("product", "product")
    out_root = pathlib.Path(args.out) if args.out else TEAM3 / "output" / product
    review_root = pathlib.Path(args.reviews) if args.reviews else TEAM3 / "reviews" / product
    try:
        if args.status:
            status(out_root, review_root, cfg["usecases"])
            return 0
        if not args.usecase or args.usecase not in cfg["usecases"]:
            print(f"REVIEW ERROR: name a use case: {', '.join(cfg['usecases'])}", file=sys.stderr)
            return 2
        reviewer = " ".join((args.reviewer or "").split()) or " ".join(ask("Reviewer name: ").split())
        if len(reviewer) < 2:
            print("REVIEW ERROR: a reviewer name is required - every decision is recorded with it", file=sys.stderr)
            return 2
        run = load_run(out_root, args.usecase)
        log_path = review_root / args.usecase / run["run_id"] / "decisions.json"
        log = DecisionLog(log_path, run["run_id"], args.usecase)
        print(f"Reviewing {product} {args.usecase} as {reviewer}")
        print(f"  outputs of run {run['run_id']} ({run['run_at']}, {run['mode']}"
              + (f", {run['model']}" if run.get("model") else "") + ")")
        print(f"  decisions are saved immediately to {log_path}")
        if log.entries:
            print(f"  resuming: {len(log.entries)} decision(s) already recorded, chain intact")
        if log.latest("signoff"):
            e = list(log.latest("signoff").values())[-1]
            print(f"  this run's TARA report was signed by {e['reviewer']} at {e['at']}; its decisions are closed")
            finished = False
        else:
            finished = review_requirements(run, log, reviewer, ask) and review_issues(run, log, reviewer, ask)
        if finished:
            review_signoff(run, log, reviewer, ask)
        counts = write_results(run, log, log_path.parent)
    except ReviewError as exc:
        print(f"REVIEW ERROR: {exc}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\nstopped - every decision made so far is saved", file=sys.stderr)
        return 130
    print("\n=== Result ===")
    print(f"  requirements: {counts['approved']} approved ({counts['edited_by_human']} edited), "
          f"{counts['rejected']} rejected, {counts['undecided']} undecided")
    total = counts["approved"] + counts["rejected"] + counts["undecided"]
    print(f"  Team 1 columns: total_requirements={total} (approved {counts['approved']}), "
          f"issues_found={counts['issues_found']}, issues_resolved={counts['issues_resolved']}")
    print(f"  TARA report: {'SIGNED' if counts['signed'] else 'unsigned'}")
    print(f"  files: {log_path.parent}")
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
