"""
Live measurement of the Requirements Agent's optional model wording (needs Ollama).

    (model settings: Team 1 defaults from llm_defaults.py, e.g. llama3.1:8b)
    python tools/live_requirements.py UC-01 [--runs 1]

Reports rates, not guarantees: how many requirements kept the model's wording
after the code checks, and why the rest fell back to the template. Results are
written to output/live/requirements_<UC>.json.
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import sys
import time

TEAM3 = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TEAM3))

import llm_defaults  # noqa: E402

llm_defaults.apply()  # before app.agents: Team 1's shim reads OLLAMA_* once, at import

from app.agents.requirement_agent import RequirementAgent  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("usecase", nargs="?", default="UC-01")
    ap.add_argument("--runs", type=int, default=1)
    args = ap.parse_args()
    d = TEAM3 / "input" / "smart_door_lock" / args.usecase
    r = lambda n: json.loads((d / n).read_text(encoding="utf-8"))  # noqa: E731
    inp = {"session_id": "live", "usecase": r("usecase.json"), "assets": r("assets.json"),
           "threats": r("threats.json"), "risks": r("risks.json"), "compliance": r("compliance.json"),
           "versions": r("versions.json")}
    out, reasons, kept, total = [], collections.Counter(), 0, 0
    for run in range(args.runs):
        agent = RequirementAgent(use_llm=True)
        agent.reset_calls()
        t0 = time.perf_counter()
        rec = agent.run(**inp)
        secs = time.perf_counter() - t0
        for q in rec.requirements:
            total += 1
            if q.wording_source == "llm":
                kept += 1
            else:
                reasons[q.wording_note.split(":")[0] + ":" + q.wording_note.split(":", 1)[-1][:60]] += 1
        out.append({"run": run + 1, "seconds": round(secs, 1), "audit_meta": agent.audit_meta(),
                    "requirements": [q.model_dump(mode="json", include={"id", "requirement", "verification",
                                                                         "wording_source", "wording_note"})
                                     for q in rec.requirements]})
        print(f"run {run + 1}: {sum(q.wording_source == 'llm' for q in rec.requirements)}/{len(rec.requirements)} "
              f"model wordings kept, {secs:.0f}s, {agent.audit_meta()['llm_calls']} calls")
    print(f"\nKEPT {kept}/{total} ({100 * kept / total:.0f}%) · fallbacks: {dict(reasons) or 'none'}")
    dest = TEAM3 / "output" / "live"
    dest.mkdir(parents=True, exist_ok=True)
    (dest / f"requirements_{args.usecase}.json").write_text(
        json.dumps({"usecase": args.usecase, "kept": kept, "total": total, "fallbacks": dict(reasons), "runs": out},
                   indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
