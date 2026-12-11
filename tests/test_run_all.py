"""run_all.py — end to end on the loaded demo inputs, written to a temp folder."""

from __future__ import annotations

import json
import pathlib

import pytest

import run_all
from contract.check_contract import EXTRA_TYPES

TEAM3 = pathlib.Path(__file__).resolve().parents[1]
needs_input = pytest.mark.skipif(not (TEAM3 / "input" / "smart_door_lock").is_dir(),
                                 reason="run `python -m loader` first")
FILES = {"requirements.json", "trace_audit.json", "consistency.json", "tara_report.md", "summary.md"}


@needs_input
def test_run_all_writes_everything(tmp_path):
    assert run_all.main(["--no-load", "--no-llm", "--out", str(tmp_path)]) == 0
    man = json.loads((tmp_path / "run_manifest.json").read_text(encoding="utf-8"))
    assert set(man["usecases"]) == {"UC-01", "UC-02", "UC-03"} and man["mode"] == "deterministic"
    for uc, info in man["usecases"].items():
        d = tmp_path / uc
        assert {p.name for p in d.iterdir()} == FILES
        assert info["chains"] == {"team1": "intact", "team2": "intact"}
        assert sum(info["llm_calls"].values()) == 0
        for name in ("requirements", "trace_audit", "consistency"):
            row = json.loads((d / f"{name}.json").read_text(encoding="utf-8"))
            assert row["usecase_id"] == uc and row["needs_review"] is True
            assert all(isinstance(v, EXTRA_TYPES[k]) for k, v in row["extra_columns"].items())
            assert row["content"]["session_id"] == info["session_id"]
        reqs = json.loads((d / "requirements.json").read_text(encoding="utf-8"))["content"]["requirements"]
        assert {r["status"] for r in reqs} == {"proposed"}
        summary = (d / "summary.md").read_text(encoding="utf-8")
        assert "**Status: draft for human approval.**" in summary and "not signed off" in summary
        assert "not** been signed off" in (d / "tara_report.md").read_text(encoding="utf-8")
    cols = man["usecases"]["UC-01"]["extra_columns"]
    assert cols["trace_audit"]["orphan_count"] == 11 and cols["requirements"]["total_requirements"] == 10


@needs_input
def test_rerun_leaves_no_stale_files(tmp_path):
    (tmp_path / "UC-02").mkdir()
    (tmp_path / "UC-02" / "old.json").write_text("{}")
    assert run_all.main(["UC-02", "--no-load", "--no-llm", "--out", str(tmp_path)]) == 0
    assert {p.name for p in (tmp_path / "UC-02").iterdir()} == FILES


def test_unknown_usecase_is_an_error(tmp_path, capsys):
    assert run_all.main(["UC-09", "--no-load", "--out", str(tmp_path)]) == 2
    assert "UC-09" in capsys.readouterr().err and not any(tmp_path.iterdir())


def test_missing_inputs_are_an_error(tmp_path, capsys):
    cfg = json.loads((TEAM3 / "sources.json").read_text(encoding="utf-8")) | {"output_root": "nowhere"}
    (tmp_path / "sources.json").write_text(json.dumps(cfg))
    assert run_all.main(["--config", str(tmp_path / "sources.json"), "--no-load", "--no-llm",
                         "--out", str(tmp_path / "o")]) == 2
    assert "missing" in capsys.readouterr().err and not (tmp_path / "o").exists()


def test_ai_mode_refuses_a_model_that_is_not_installed(tmp_path, capsys, monkeypatch):
    """Seen in Phase 4: the shim read OLLAMA_MODEL=llama3 (not installed) and every call 404'd silently."""
    monkeypatch.setattr(run_all.base_agent, "OLLAMA_MODEL", "no-such-model")

    class Tags:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, *a):
            return b'{"models": [{"name": "llama3.1:8b"}]}'

    monkeypatch.setattr(run_all.urllib.request, "urlopen", lambda *a, **k: Tags())
    assert run_all.main(["--no-load", "--out", str(tmp_path)]) == 2          # AI is the default
    err = capsys.readouterr().err
    assert "no-such-model" in err and "OLLAMA_MODEL" in err and not any(tmp_path.iterdir())


def test_ai_mode_without_ollama_says_how_to_continue(tmp_path, capsys, monkeypatch):
    def down(*a, **k):
        raise OSError("connection refused")
    monkeypatch.setattr(run_all.urllib.request, "urlopen", down)
    assert run_all.main(["--no-load", "--out", str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert "not reachable" in err and "--no-llm" in err


def test_entry_points_default_to_team1_model_settings():
    """A fresh `python run_all.py` must hand llama3.1:8b to Team 1's shim (it reads the env once, at import)."""
    import os
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if not k.startswith(("OLLAMA_", "LLM_"))}
    out = subprocess.run([sys.executable, "-c", "import run_all; b = run_all.base_agent; "
                          "print(b.OLLAMA_MODEL, b.LLM_TIMEOUT_SECONDS)"],
                         cwd=TEAM3, env=env, capture_output=True, text=True, check=True).stdout.split()
    assert out == ["llama3.1:8b", "300.0"]


def test_relative_source_paths_resolve_against_sources_json(tmp_path):
    """A fresh clone run from any folder: data/ paths are relative to sources.json, not the current folder."""
    from loader.build import resolve_paths
    cfg = json.loads((TEAM3 / "sources.json").read_text(encoding="utf-8"))
    got = resolve_paths(cfg, TEAM3)
    for path in (got["team1"]["session_dir"], got["team2"]["export_root"], got["team2"]["state_file"]):
        assert pathlib.Path(path).is_absolute() and pathlib.Path(path).exists()
    assert cfg["team2"]["state_file"] == "data/team2/SCRS_demo.json"           # the file itself stays relative
