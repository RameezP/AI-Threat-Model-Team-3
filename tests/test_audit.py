"""audit.py — the terminal audit view: it verifies every trail now and shows BROKEN after tampering."""

from __future__ import annotations

import json
import pathlib
import shutil

import pytest

import audit
import review
import run_all

TEAM3 = pathlib.Path(__file__).resolve().parents[1]
INPUT = TEAM3 / "input" / "smart_door_lock"
needs_input = pytest.mark.skipif(not INPUT.is_dir(), reason="run `python -m loader` first")


@pytest.fixture()
def world(tmp_path):
    """A private copy of the loaded inputs, one code-only run and a short review."""
    shutil.copytree(INPUT / "UC-01", tmp_path / "input" / "UC-01")
    from loader.build import resolve_paths
    cfg = resolve_paths(json.loads((TEAM3 / "sources.json").read_text(encoding="utf-8")), TEAM3) | {"output_root": "input"}
    (tmp_path / "sources.json").write_text(json.dumps(cfg), encoding="utf-8")
    out, rev = tmp_path / "out", tmp_path / "reviews"
    assert run_all.main(["UC-01", "--config", str(tmp_path / "sources.json"), "--no-load", "--no-llm",
                         "--out", str(out)]) == 0
    answers = iter(["a", "r", "not needed for this lock", "q"])
    assert review.main(["UC-01", "--reviewer", "Dana Reviewer", "--out", str(out), "--reviews", str(rev)],
                       ask=lambda _p: next(answers)) == 0
    return {"args": ["UC-01", "--config", str(tmp_path / "sources.json"), "--out", str(out), "--reviews", str(rev)],
            "input": tmp_path / "input" / "UC-01", "out": out, "reviews": rev}


@needs_input
def test_everything_verifies(world, capsys):
    assert audit.main(world["args"]) == 0
    text = capsys.readouterr().out
    assert "chain intact across 100 entries" in text and "41/41 entries" in text
    assert "output files match run_manifest.json" in text and "chain intact across 2 decisions" in text
    assert "requirement rejected" in text and "Dana Reviewer" in text and "BROKEN" not in text


@needs_input
def test_tampered_team1_entry_shows_broken(world, capsys):
    p = world["input"] / "audit_team1.json"
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["entries"][5]["actor"] = "Mallory"
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert audit.main(world["args"] + ["--team1"]) == 1
    assert "chain BROKEN at seq 6" in capsys.readouterr().out


@needs_input
def test_tampered_review_decision_shows_broken(world, capsys):
    p = next(world["reviews"].glob("UC-01/*/decisions.json"))
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["entries"][1]["decision"] = "approved"                 # flip a rejection after the fact
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert audit.main(world["args"] + ["--review"]) == 1
    assert "chain BROKEN: entry 2 content does not match its hash" in capsys.readouterr().out


@needs_input
def test_changed_agent_output_shows_broken(world, capsys):
    p = world["out"] / "UC-01" / "requirements.json"
    p.write_text(p.read_text(encoding="utf-8").replace('"proposed"', '"approved"', 1), encoding="utf-8")
    assert audit.main(world["args"] + ["--agents"]) == 1
    assert "changed or missing since the run: ['requirements.json']" in capsys.readouterr().out


@needs_input
def test_no_review_yet_is_not_a_failure(world, capsys):
    shutil.rmtree(world["reviews"])
    assert audit.main(world["args"] + ["--review"]) == 0
    assert "no review yet" in capsys.readouterr().out


def test_unknown_usecase(capsys):
    assert audit.main(["UC-09"]) == 2 and "UC-09" in capsys.readouterr().err


@needs_input
def test_log_saved_by_windows_powershell_with_bom_still_verifies(world, capsys):
    """DEMO.md's tamper demo uses PowerShell 5.1 Set-Content -Encoding utf8, which writes a BOM."""
    p = next(world["reviews"].glob("UC-01/*/decisions.json"))
    p.write_bytes(b"\xef\xbb\xbf" + p.read_bytes())
    assert audit.main(world["args"] + ["--review"]) == 0
    p.write_bytes(p.read_bytes().replace(b'"rejected"', b'"approved"'))
    assert audit.main(world["args"] + ["--review"]) == 1
    assert "content does not match its hash" in capsys.readouterr().out


@needs_input
def test_unreadable_log_is_broken_not_a_crash(world, capsys):
    p = next(world["reviews"].glob("UC-01/*/decisions.json"))
    p.write_text("{ not json", encoding="utf-8")
    assert audit.main(world["args"] + ["--review"]) == 1
    assert "not readable JSON" in capsys.readouterr().out


@needs_input
def test_missing_team2_state_is_not_checked_not_broken(world, capsys, tmp_path):
    cfg_path = pathlib.Path(world["args"][2])
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["team2"]["state_file"] = str(tmp_path / "nowhere.json")
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    assert audit.main(world["args"] + ["--team2"]) == 0
    assert "state file not found" in capsys.readouterr().out
