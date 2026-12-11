"""Phase 2 baseline: the kit's contract holds on the loaded demo inputs, per use case."""

from __future__ import annotations

import json
import pathlib

import pytest

import check_inputs

TEAM3 = pathlib.Path(__file__).resolve().parents[1]
CFG = json.loads((TEAM3 / "sources.json").read_text(encoding="utf-8"))
INPUT_ROOT = TEAM3 / CFG["output_root"]


@pytest.mark.skipif(not INPUT_ROOT.is_dir(), reason="run `python -m loader` first")
@pytest.mark.parametrize("uc", CFG["usecases"])
def test_contract_passes_on_loaded_inputs(uc, tmp_path):
    assert check_inputs.check(uc, INPUT_ROOT, tmp_path) == 0
    assert "CONTRACT PASSED" in (tmp_path / f"{uc}.txt").read_text(encoding="utf-8")
