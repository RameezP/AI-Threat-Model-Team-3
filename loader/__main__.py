"""
Run the loader:

    python -m loader                      # from team3/, uses team3/sources.json
    python -m loader --config other.json
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from .build import build
from .errors import LoaderError

TEAM3 = pathlib.Path(__file__).resolve().parents[1]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m loader", description="Build team3/input/ from Team 1 and Team 2 data.")
    ap.add_argument("--config", default=str(TEAM3 / "sources.json"))
    ap.add_argument("--allow-broken-chain", action="store_true",
                    help="write inputs even if an audit chain fails (the failure is recorded in the manifest)")
    args = ap.parse_args(argv)
    cfg_path = pathlib.Path(args.config)
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        summary = build(cfg, base_dir=cfg_path.resolve().parent, allow_broken_chain=args.allow_broken_chain)
    except LoaderError as exc:
        print(f"LOADER ERROR: {exc}", file=sys.stderr)
        return 2
    for uc, s in summary.items():
        print(f"{uc}: {s['counts']}")
        print(f"   team1 chain: {s['team1_chain']} | team2 chain: {s['team2_chain']} "
              f"| team2 export entries in chain: {s['team2_export_in_chain']}")
        print(f"   findings: {s['findings']}")
        print(f"   -> {s['folder']}")
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
