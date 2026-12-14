"""
Phase 4 — run the whole Team 3 chain for every use case.

    python run_all.py                 # AI (default): load inputs, run Requirement -> Trace/Audit -> Consistency
    python run_all.py UC-02           # one use case
    python run_all.py --no-load       # reuse team3/input/ as it is
    python run_all.py --no-llm        # deterministic templates only (offline / tests, ~5 s)

AI is the default: llama3.1:8b (Team 1's settings, see llm_defaults.py) drafts the requirement wording,
the TARA report's executive summary and the contradiction check; code checks every draft against the
inputs; every result stays `proposed` / `open` / unsigned until a human approves it. Ollama must be running.

Writes, per use case, to output/<product>/<UC>/:

    requirements.json    trace_audit.json    consistency.json    (what the orchestrator would persist:
                                                                 content + confidence + extra columns + llm_meta)
    tara_report.md       the Trace/Audit Agent's TARA report (draft, not signed off)
    summary.md           one page for the reviewer: counts, requirements, orphans, issues, what is still open

and output/<product>/run_manifest.json (inputs, versions, chains, per-file sha256).

Nothing is written outside team3/output/. Team 1's database is never touched; the agents are pure and
only the loader reads Team 1/Team 2 exports. Any failure stops the run with the use case and step named.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import shutil
import sys
import urllib.request

TEAM3 = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(TEAM3))

import llm_defaults  # noqa: E402

llm_defaults.apply()  # before any app.agents import: Team 1's shim reads OLLAMA_* once, at import

from app.agents import base_agent  # noqa: E402  (Team 1's shim: reads OLLAMA_* once, at import)
from app.agents.consistency_agent import ConsistencyAgent  # noqa: E402
from app.agents.kb_context import KnowledgeBase  # noqa: E402
from app.agents.requirement_agent import RequirementAgent  # noqa: E402
from app.agents.trace_audit_agent import TraceAuditAgent  # noqa: E402
from contract.agent_output import AgentOutput  # noqa: E402  (Team 1's, unedited)
from contract.check_contract import STEPS  # noqa: E402  (the orchestrator's extra-column rules)
from loader.build import build  # noqa: E402
from loader.errors import LoaderError  # noqa: E402

#: The orchestrator assigns versions; for a first run every requirement set is version 1.
REQUIREMENT_VERSION = 1
EXTRA = {step: extra_of for step, _m, _c, _k, extra_of in STEPS}
ARGS = {step: kwargs for step, _m, _c, kwargs, _e in STEPS}


class RunError(RuntimeError):
    pass


def _read(folder: pathlib.Path, name: str):
    path = folder / name
    if not path.is_file():
        raise RunError(f"missing {path} - run without --no-load, or `python -m loader`")
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: pathlib.Path, text: str) -> str:
    path.write_text(text, encoding="utf-8", newline="\n")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _persist(step: str, agent, record, usecase_id: str) -> dict:
    """The row the orchestrator would store, built with Team 1's own AgentOutput."""
    out = AgentOutput(content=record.model_dump(mode="json"), confidence=record.confidence, usecase_id=usecase_id,
                      llm_meta=agent.audit_meta(), extra_columns=EXTRA[step](record),
                      prompt_template_version=type(agent).prompt_template_version)
    return {"artefact_type": step, "agent": type(agent).name, "usecase_id": out.usecase_id,
            "prompt_template_version": out.prompt_template_version, "confidence": out.confidence,
            "needs_review": record.needs_review, "extra_columns": out.extra_columns, "llm_meta": out.llm_meta,
            "content": out.content}


def other_usecases(input_root: pathlib.Path, usecases: list[str]) -> dict:
    """Team 1/Team 2 inputs of every use case of the product, for the Consistency Agent's cross-use-case check."""
    out = {}
    for uc in usecases:
        d = input_root / uc
        if all((d / n).is_file() for n in ("assets.json", "threats.json", "risks.json")):
            out[uc] = {k: _read(d, f"{k}.json") for k in ("assets", "threats", "risks")}
    return out


def run_usecase(uc: str, in_dir: pathlib.Path, product: str, use_llm: bool, kb=None,
                others: dict | None = None) -> dict:
    manifest = _read(in_dir, "manifest.json")
    audit1, audit2 = _read(in_dir, "audit_team1.json"), _read(in_dir, "audit_team2.json")
    data = {"session_id": manifest["session_id"], "item_definition": _read(in_dir, "item_definition.json"),
            "usecase": _read(in_dir, "usecase.json"), "diagrams": _read(in_dir, "diagrams.json"),
            "assets": _read(in_dir, "assets.json"), "threats": _read(in_dir, "threats.json"),
            "risks": _read(in_dir, "risks.json"), "compliance": _read(in_dir, "compliance.json"),
            "versions": _read(in_dir, "versions.json"),
            "audit_trail": audit1["entries"], "audit_chain": audit1["audit_chain"]}
    if data["usecase"].get("id") != uc:
        raise RunError(f"{in_dir}/usecase.json is {data['usecase'].get('id')!r}, expected {uc!r}")

    def step(name: str, agent, extra: dict):
        args = {k: (extra | data)[k] for k in ARGS[name]}
        try:
            record = agent.run(**args)
        except Exception as exc:  # noqa: BLE001 - re-raised with context, never swallowed
            raise RunError(f"{uc} / {name}: {type(exc).__name__}: {exc}") from exc
        return record, _persist(name, agent, record, uc)

    req_rec, req_row = step("requirement", RequirementAgent(use_llm=use_llm, kb=kb,
                                                         product=product.replace("_", " "),
                                                         diagrams=data["diagrams"],
                                                         item_definition=data["item_definition"]), {})
    data["versions"] = dict(data["versions"]) | {"requirement": REQUIREMENT_VERSION}
    trace_rec, trace_row = step("trace_audit", TraceAuditAgent(team2_audit=audit2, product=product,
                                                               use_llm=use_llm),
                                {"requirements": req_row["content"]})
    cons_rec, cons_row = step("consistency", ConsistencyAgent(use_llm=use_llm, other_usecases=others),
                              {"requirements": req_row["content"], "traceability": trace_row["content"]})
    return {"manifest": manifest, "data": data, "records": (req_rec, trace_rec, cons_rec),
            "rows": {"requirements": req_row, "trace_audit": trace_row, "consistency": cons_row}}


def check_model() -> None:
    """AI mode: refuse to start unless the model the shim will call is installed (else every call fails)."""
    url, model = base_agent.OLLAMA_BASE_URL, base_agent.OLLAMA_MODEL
    try:
        with urllib.request.urlopen(f"{url}/api/tags", timeout=5) as resp:  # GET, local Ollama only
            names = {m.get("name") for m in json.load(resp).get("models", [])}
    except OSError as exc:
        raise RunError(f"AI mode: Ollama not reachable at {url} ({exc}); start Ollama, or run with --no-llm") from exc
    if model not in names and f"{model}:latest" not in names:
        raise RunError(f"AI mode: model {model!r} is not installed in Ollama (have {sorted(names)}); "
                       "set OLLAMA_MODEL before starting, e.g. OLLAMA_MODEL=llama3.1:8b")


def model_failures(res: dict) -> dict:
    req, trace, cons = res["records"]
    return {"requirement_wording": sum(1 for r in req.requirements if "model call failed" in (r.wording_note or "")),
            "requirement_needs_human_wording": sum(1 for r in req.requirements if r.wording_source == "failed"),
            "trace_summary": int("model call failed" in (trace.summary_note or "")),
            "consistency_m1": sum(1 for c in cons.checks if c.id == "M1" and not c.ran
                                  and "model call failed" in (c.skipped_reason or ""))}


# ── summary.md ──────────────────────────────────────────────────────

def _cell(x) -> str:
    return str(x if x not in (None, "") else "—").replace("|", "\\|").replace("\n", " ")


def summary_md(uc: str, product: str, res: dict, use_llm: bool) -> str:
    req, trace, cons = res["records"]
    rows, man, data = res["rows"], res["manifest"], res["data"]
    L = [f"# {product} · {uc} — Team 3 summary", "",
         f"{data['usecase'].get('title', '')}  ", f"Session `{man['session_id']}` · loader `{man['loader_version']}` · "
         f"mode: {'AI draft (' + base_agent.OLLAMA_MODEL + '), checked by code' if use_llm else 'deterministic (no model)'}", "",
         "**Status: draft for human approval.** The AI drafted it and code checked it; every requirement is "
         "`proposed`, the TARA report is not signed off, every issue is `open`. Nothing here is approved until a "
         "human approves it.", "",
         "## Database columns (Team 1's placeholder tables)", "",
         "| Table | Column | Value | Confidence |", "|---|---|---|---|"]
    for table, key in (("requirement_artefacts", "requirements"), ("trace_audit_artefacts", "trace_audit"),
                       ("consistency_artefacts", "consistency")):
        for col, val in rows[key]["extra_columns"].items():
            L.append(f"| `{table}` | `{col}` | {val} | {rows[key]['confidence']} |")
    v = data["versions"]
    L += ["", "## Inputs", "",
          "| Artefact | Version |", "|---|---|"] + [
          f"| {k} | {v[k]}{' (assumed: first draft; the orchestrator assigns it)' if k == 'requirement' else ''} |"
          for k in sorted(v)]
    L += ["", "| Audit chain | Result |", "|---|---|"]
    L += [f"| {c.team} | {c.status}: {_cell(c.summary)} |" for c in trace.chains]

    L += ["", f"## Requirements ({len(req.requirements)})", "",
          "| Id | Threat | Assets | Risk | Treatment | Resistance | Wording |", "|---|---|---|---|---|---|---|"]
    for r in req.requirements:
        L.append(f"| {r.id} | {', '.join(r.source_threats)} | {', '.join(r.assets)} | {_cell(r.risk_level)} | "
                 f"{_cell(r.treatment)} | {_cell(r.required_resistance)} | {r.wording_source} |")
    ai = [r for r in req.requirements if r.wording_source == "llm"]
    failed = [r for r in req.requirements if r.wording_source == "failed"]
    noted = [r for r in req.requirements if r.wording_note and r.wording_source == "llm"]
    if use_llm:
        L += ["", f"AI wording (written from the threat and the knowledge base, then toned down) for {len(ai)} of "
              f"{len(req.requirements)}; KB: {req.kb_version}."]
        if failed:
            L += [f"**{len(failed)} need human wording:** " + "; ".join(f"{r.id} ({r.wording_note})" for r in failed)]
        if noted:
            L += ["Notes: " + "; ".join(f"{r.id}: {r.wording_note}" for r in noted)]
    L += ["", "### Wording to approve", ""]
    for r in req.requirements:
        if r.wording_source == "failed":
            L += [f"**{r.id}** (needs human wording) {_cell(r.wording_note)}", ""]
            continue
        L += [f"**{r.id}** ({r.wording_source}) {_cell(r.requirement)}  ", f"*Verification:* {_cell(r.verification)}"]
        if r.kb_patterns or r.kb_mitigations:
            L += [f"*Knowledge base:* {', '.join(r.kb_patterns) or 'none'}; mitigations used: "
                  f"{', '.join(r.kb_mitigations) or 'none'}  "]
        L.append("")
    if req.rejected:
        L += ["", "Rejected (cited ids not in the input):"] + [f"- {x.threat_id}: {x.reason}" for x in req.rejected]

    kinds: dict[str, list[str]] = {}
    for o in trace.orphans:
        kinds.setdefault(o.kind, []).append(o.id)
    c = trace.counts
    L += ["", "## Traceability", "",
          f"- Trace rows complete: **{c['complete_rows']} / {c['rows']}**",
          f"- Version problems: **{c['version_problems']}**",
          f"- Orphans: **{len(trace.orphans)}**" + "".join(f" · {k}: {', '.join(ids)}" for k, ids in kinds.items()),
          f"- Traceability complete (SRS §3.5 item 8): **{'yes' if trace.trace_complete else 'no'}**",
          f"- Executive summary ({trace.summary_source}"
          + (f"; {trace.summary_note}" if trace.summary_note else "") + f"): {_cell(trace.summary)}",
          "- Full matrix, decision log and sign-off block: [tara_report.md](tara_report.md)"]

    sev_order = {"high": 0, "medium": 1, "low": 2}
    L += ["", f"## Consistency issues ({len(cons.issues)}: {cons.counts['high']} high, {cons.counts['medium']} "
          f"medium, {cons.counts['low']} low)", "",
          "| Id | Severity | Check | Kind | Affected | Description |", "|---|---|---|---|---|---|"]
    for i in sorted(cons.issues, key=lambda i: (sev_order[i.severity], i.id)):
        aff = ", ".join(a.split("/", 1)[1] for a in i.affected_ids[:6]) + (" …" if len(i.affected_ids) > 6 else "")
        L.append(f"| {i.id} | {i.severity} | {i.check} | {i.kind} | {_cell(aff)} | {_cell(i.description)} |")
    skipped = [f"{x.id} ({x.skipped_reason})" for x in cons.checks if not x.ran]
    L += ["", f"Checks run: {cons.counts['checks_run']}/{cons.counts['checks_possible']}"
          + (f"; not run: {', '.join(skipped)}" if skipped else "") + "."]

    questions = [q for rec in (req, trace, cons) for q in rec.open_questions]
    L += ["", "## Open questions for the expert", ""]
    L += [f"- {getattr(q, 'question', q)}" for q in questions] or ["- None raised by the agents."]
    L += ["", "## To do by humans", "",
          f"1. Approve or reject the {len(req.requirements)} proposed requirements.",
          f"2. Decide on the {len(trace.orphans)} orphan(s): add a threat/requirement, or record why none is needed.",
          f"3. Review the {len(cons.issues)} consistency issue(s); resolved ones are re-checked on the next run.",
          "4. Sign off the TARA report.", ""]
    return "\n".join(L)


def index_md(product: str, results: dict, stamp: str) -> str:
    L = [f"# {product} — Team 3 run", "", f"Run at {stamp}.", "",
         "| Use case | Requirements | Trace rows complete | Orphans | Issues (high/med/low) | Team 1 chain | Team 2 chain |",
         "|---|---|---|---|---|---|---|"]
    for uc, res in results.items():
        req, trace, cons = res["records"]
        L.append(f"| [{uc}]({uc}/summary.md) | {len(req.requirements)} | {trace.counts['complete_rows']}/"
                 f"{trace.counts['rows']} | {len(trace.orphans)} | {len(cons.issues)} ({cons.counts['high']}/"
                 f"{cons.counts['medium']}/{cons.counts['low']}) | {trace.chains[0].status} | {trace.chains[1].status} |")
    return "\n".join(L + [""])


# ── main ────────────────────────────────────────────────────────────

def kept_usecases(out_root: pathlib.Path, rerun: set[str]) -> dict:
    """Use cases from the previous run_manifest.json that this run does not redo.

    Running one use case must not make the others look un-run, so their entries are carried over, but
    only while every output file still has the SHA-256 recorded for it. An entry from before use cases
    carried their own run time and mode gets the old manifest's values."""
    path = out_root / "run_manifest.json"
    if not path.is_file():
        return {}
    try:
        old = json.loads(path.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return {}
    kept = {}
    for uc, info in (old.get("usecases") or {}).items():
        if uc in rerun:
            continue
        files = info.get("output_files_sha256") or {}
        if files and all((out_root / uc / n).is_file()
                         and hashlib.sha256((out_root / uc / n).read_bytes()).hexdigest() == h
                         for n, h in files.items()):
            kept[uc] = {"run_at": old.get("run_at"), "mode": old.get("mode"), "model": old.get("model")} | info
    return kept


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the Team 3 agents on every use case.")
    ap.add_argument("usecases", nargs="*", help="default: all in sources.json")
    ap.add_argument("--config", default=str(TEAM3 / "sources.json"))
    ap.add_argument("--no-load", action="store_true", help="reuse team3/input/ instead of re-running the loader")
    ap.add_argument("--no-llm", dest="llm", action="store_false",
                    help="deterministic templates only (default: the model drafts, code checks, a human approves)")
    ap.add_argument("--out", default=None, help="output root (default team3/output/<product>)")
    args = ap.parse_args(argv)

    cfg_path = pathlib.Path(args.config).resolve()
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    product = cfg.get("product", "product")
    usecases = args.usecases or cfg["usecases"]
    unknown = [u for u in usecases if u not in cfg["usecases"]]
    if unknown:
        print(f"RUN ERROR: {unknown} not in {cfg_path.name} usecases {cfg['usecases']}", file=sys.stderr)
        return 2
    input_root = cfg_path.parent / cfg["output_root"]
    out_root = pathlib.Path(args.out) if args.out else TEAM3 / "output" / product
    try:
        if args.llm:
            check_model()
        if not args.no_load:
            build(cfg, base_dir=cfg_path.parent)
        kb = None
        if args.llm:
            kb_path = cfg_path.parent / cfg.get("kb_snapshot", "data/kb/kb_snapshot.json")
            kb = KnowledgeBase.load(kb_path)
            print(f"Knowledge base: {kb.version() if kb else f'NOT FOUND at {kb_path}: the model gets threat facts only'}")
        others = other_usecases(input_root, cfg["usecases"])
        results = {uc: run_usecase(uc, input_root / uc, product, args.llm, kb, others) for uc in usecases}
    except (LoaderError, RunError) as exc:
        print(f"RUN ERROR: {exc}", file=sys.stderr)
        return 2

    stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    mode, model = ("llm" if args.llm else "deterministic"), (base_agent.OLLAMA_MODEL if args.llm else None)
    run_manifest = {"product": product, "run_at": stamp, "mode": mode, "model": model,
                    "requirement_version_assumed": REQUIREMENT_VERSION,
                    "usecases": kept_usecases(out_root, set(results))}
    for uc, res in results.items():
        d = out_root / uc
        if d.exists():
            shutil.rmtree(d)                     # no stale files from an earlier run
        d.mkdir(parents=True)
        files = {f"{name}.json": _write(d / f"{name}.json", json.dumps(row, indent=2, ensure_ascii=False))
                 for name, row in res["rows"].items()}
        trace = res["records"][1]
        files["tara_report.md"] = _write(d / "tara_report.md", trace.report_markdown)
        files["summary.md"] = _write(d / "summary.md", summary_md(uc, product, res, args.llm))
        man = res["manifest"]
        run_manifest["usecases"][uc] = {
            "run_at": stamp, "mode": mode, "model": model,
            "session_id": man["session_id"], "input_files_sha256": man["files_sha256"],
            "versions": res["data"]["versions"], "chains": {c.team: c.status for c in trace.chains},
            "extra_columns": {k: r["extra_columns"] for k, r in res["rows"].items()},
            "confidence": {k: r["confidence"] for k, r in res["rows"].items()},
            "llm_calls": {k: (r["llm_meta"] or {}).get("llm_calls", 0) for k, r in res["rows"].items()},
            "model_failures": model_failures(res) if args.llm else {},
            "output_files_sha256": files}
    _write(out_root / "summary.md", index_md(product, results, stamp))
    _write(out_root / "run_manifest.json", json.dumps(run_manifest, indent=2, ensure_ascii=False))

    for uc in results:
        info = run_manifest["usecases"][uc]
        cols ={k: v for row in info["extra_columns"].values() for k, v in row.items()}
        print(f"{uc}: {cols} | chains {info['chains']} | model calls {sum(info['llm_calls'].values())}")
    print(f"-> {out_root}")
    if args.llm:
        this_run = {uc: run_manifest["usecases"][uc] for uc in results}
        failed = {uc: f for uc, i in this_run.items() if any((f := i["model_failures"]).values())}
        calls = sum(sum(i["llm_calls"].values()) for i in this_run.values())
        if failed:
            print(f"MODEL FAILURES (code draft kept instead, reason recorded per item): {failed}", file=sys.stderr)
        if calls == 0:
            print("RUN ERROR: AI mode, but no model call succeeded (is Ollama running? or use --no-llm)",
                  file=sys.stderr)
            return 3
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
