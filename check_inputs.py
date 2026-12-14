"""
Phase 2 — run the starter kit's contract checker on the loaded demo inputs.

    python check_inputs.py                 # all use cases in sources.json
    python check_inputs.py UC-02

`contract/check_contract.py` is Team 1's and is not edited: it reads its SRS
fixtures through its `inputs()` function, so this script swaps in that one
function and then calls the checker's own `main()`. Everything else — the
purity checks, the exact `run()` arguments, the record checks — is unchanged.

What the orchestrator will pass, and how it is filled here:

  item_definition, usecase, diagrams, assets   Team 1 approved content (input/<UC>/*.json)
  threats, risks, compliance, versions         Team 2 export + merged versions
  audit_trail, audit_chain                     Team 1's audit log and OUR recomputed chain result
                                               (the orchestrator passes its own log; Team 2's chain is
                                               a separate question — see NOTES_FOR_TEAM1_TEAM2.md)
  diagrams                                     the approved DiagramSet (the kit passed None because
                                               Team 1's Phase 6 did not exist when it was written)

Each run's console output is saved to output/contract_check/<UC>.txt.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import pathlib
import sys

TEAM3 = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(TEAM3))

import llm_defaults  # noqa: E402

llm_defaults.apply()  # AI is the default (set TEAM3_USE_LLM=0 for a fast offline check)

from contract import check_contract  # noqa: E402  (Team 1's checker, unedited)


def load_inputs(folder: pathlib.Path) -> dict:
    def read(name: str):
        path = folder / name
        if not path.is_file():
            raise SystemExit(f"missing {path} — run `python -m loader` first")
        return json.loads(path.read_text(encoding="utf-8"))

    manifest = read("manifest.json")
    audit1 = read("audit_team1.json")
    return {
        "session_id": manifest["session_id"],
        "item_definition": read("item_definition.json"),
        "usecase": read("usecase.json"),
        "diagrams": read("diagrams.json"),
        "assets": read("assets.json"),
        "threats": read("threats.json"),
        "risks": read("risks.json"),
        "compliance": read("compliance.json"),
        "versions": read("versions.json"),
        "audit_trail": audit1["entries"],
        "audit_chain": audit1["audit_chain"],
    }


def check(uc: str, input_root: pathlib.Path, report_dir: pathlib.Path) -> int:
    data = load_inputs(input_root / uc)
    check_contract.inputs = lambda: dict(data)   # the one swap: inputs instead of SRS fixtures
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = check_contract.main()
    text = buf.getvalue()
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / f"{uc}.txt").write_text(text, encoding="utf-8", newline="\n")
    print(f"===== {uc} =====")
    print(text)
    return code


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Team 1's contract checker on the loaded inputs.")
    ap.add_argument("usecases", nargs="*", help="default: all in sources.json")
    ap.add_argument("--config", default=str(TEAM3 / "sources.json"))
    ap.add_argument("--reports", default=str(TEAM3 / "output" / "contract_check"), help="where <UC>.txt goes")
    args = ap.parse_args(argv)
    cfg_path = pathlib.Path(args.config).resolve()
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    usecases = args.usecases or cfg["usecases"]
    unknown = [u for u in usecases if u not in cfg["usecases"]]
    if unknown:
        print(f"CONTRACT ERROR: {unknown} not in {cfg_path.name} usecases {cfg['usecases']}", file=sys.stderr)
        return 2
    input_root = cfg_path.parent / cfg["output_root"]
    report_dir = pathlib.Path(args.reports)
    results = {uc: check(uc, input_root, report_dir) for uc in usecases}
    print("SUMMARY: " + ", ".join(f"{uc} {'PASSED' if c == 0 else 'FAILED'}" for uc, c in results.items()))
    return 0 if all(c == 0 for c in results.values()) else 1


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main(sys.argv[1:]))
