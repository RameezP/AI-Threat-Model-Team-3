"""review.py — the human-in-the-loop step, driven with scripted terminal answers."""

from __future__ import annotations

import hashlib
import json
import pathlib

import pytest

import review
import run_all

TEAM3 = pathlib.Path(__file__).resolve().parents[1]
needs_input = pytest.mark.skipif(not (TEAM3 / "input" / "smart_door_lock").is_dir(),
                                 reason="run `python -m loader` first")


@pytest.fixture(scope="module")
def outputs(tmp_path_factory):
    out = tmp_path_factory.mktemp("out")
    assert run_all.main(["UC-02", "--no-load", "--no-llm", "--out", str(out)]) == 0
    # make SR-01 look AI-drafted, so the "use template" choice exists (and keep run_manifest consistent)
    p = out / "UC-02" / "requirements.json"
    row = json.loads(p.read_text(encoding="utf-8"))
    r = row["content"]["requirements"][0]
    r["template_text"], r["requirement"], r["wording_source"] = r["requirement"], "The AI text shall do X for SR-01 here.", "llm"
    p.write_text(json.dumps(row, indent=2), encoding="utf-8", newline="\n")
    m = json.loads((out / "run_manifest.json").read_text(encoding="utf-8"))
    m["usecases"]["UC-02"]["output_files_sha256"]["requirements.json"] = hashlib.sha256(p.read_bytes()).hexdigest()
    (out / "run_manifest.json").write_text(json.dumps(m), encoding="utf-8")
    return out


def answers(*items):
    it = iter(items)

    def ask(prompt):
        try:
            return next(it)
        except StopIteration:
            raise AssertionError(f"unexpected question: {prompt}")
    return ask


def go(outputs, tmp_path, *items, reviewer="Dana Reviewer"):
    return review.main(["UC-02", "--reviewer", reviewer, "--out", str(outputs), "--reviews", str(tmp_path)],
                       ask=answers(*items))


def result(tmp_path):
    f = next(tmp_path.glob("UC-02/*/approved_requirements.json"))
    return json.loads(f.read_text(encoding="utf-8"))


def log_path(tmp_path):
    return next(tmp_path.glob("UC-02/*/decisions.json"))


N_ISSUES = 16


@needs_input
def test_full_review_with_every_choice(outputs, tmp_path):
    code = go(outputs, tmp_path,
              "t",                                    # SR-01: use the code template instead of the AI text
              "e", "no",                              # SR-02: edit, refused (no 'shall')...
              "The lock shall reject any e-key whose validity window has expired.",
              "r", "too vague",                       # SR-03: reject, reason too short...
              "duplicates SR-04 for the same asset",
              "x", "a",                               # SR-04: invalid key, then approve
              *["a"] * 6,                             # SR-05..SR-10 approve
              "r", "asset AS-3 added to the table",   # first issue resolved
              *[""] * (N_ISSUES - 1),                 # the rest kept open
              "Dana Reviewer", "reviewed in the demo")  # sign-off
    assert code == 0
    doc = result(tmp_path)
    reqs = {r["id"]: r for r in doc["requirements"]["requirements"]}
    assert reqs["SR-01"]["status"] == "approved" and reqs["SR-01"]["wording_source"] == "template"
    assert reqs["SR-02"]["wording_source"] == "human" and "validity window has expired" in reqs["SR-02"]["requirement"]
    assert reqs["SR-03"]["status"] == "rejected" and "duplicates" in reqs["SR-03"]["rejection_reason"]
    assert all(r["approved_by"] == "Dana Reviewer" for r in reqs.values())
    assert doc["counts"] == {"approved": 9, "rejected": 1, "undecided": 0, "edited_by_human": 1,
                             "issues_found": N_ISSUES, "issues_resolved": 1, "signed": True}
    signed = (log_path(tmp_path).parent / "tara_report_signed.md").read_text(encoding="utf-8")
    assert "signed by Dana Reviewer" in signed and "| SR-03 | rejected |" in signed
    # the AI-drafted evidence in output/ is untouched
    assert json.loads((outputs / "UC-02" / "requirements.json").read_text(encoding="utf-8"))["content"][
        "requirements"][0]["status"] == "proposed"


@needs_input
def test_quit_saves_and_resume_continues(outputs, tmp_path):
    assert go(outputs, tmp_path, "a", "a", "q") == 0
    assert len(json.loads(log_path(tmp_path).read_text(encoding="utf-8"))["entries"]) == 2
    # resume: SR-01, SR-02 are not asked again; skip SR-03.. by quitting
    assert go(outputs, tmp_path, "r", "out of scope for this release", "q") == 0
    reqs = {r["id"]: r["status"] for r in result(tmp_path)["requirements"]["requirements"]}
    assert reqs["SR-01"] == reqs["SR-02"] == "approved" and reqs["SR-03"] == "rejected" and reqs["SR-04"] == "proposed"


@needs_input
def test_signoff_impossible_while_requirements_undecided(outputs, tmp_path):
    go(outputs, tmp_path, *["s"] * 10, *[""] * N_ISSUES)          # skip every requirement
    doc = result(tmp_path)
    assert doc["counts"]["undecided"] == 10 and doc["counts"]["signed"] is False
    assert not (log_path(tmp_path).parent / "tara_report_signed.md").exists()


@needs_input
def test_signoff_needs_the_reviewers_own_name(outputs, tmp_path):
    go(outputs, tmp_path, *["a"] * 10, *[""] * N_ISSUES, "Somebody Else")
    assert result(tmp_path)["counts"]["signed"] is False


@needs_input
def test_tampered_decision_log_is_refused(outputs, tmp_path, capsys):
    go(outputs, tmp_path, "r", "not needed for this product", "q")
    p = log_path(tmp_path)
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["entries"][0]["decision"] = "approved"                     # someone edits the file afterwards
    p.write_text(json.dumps(doc), encoding="utf-8")
    assert go(outputs, tmp_path, "q") == 2
    assert "changed after it was written" in capsys.readouterr().err


@needs_input
def test_outputs_changed_after_run_are_refused(outputs, tmp_path, capsys):
    p = outputs / "UC-02" / "consistency.json"
    original = p.read_bytes()
    try:
        p.write_bytes(original.replace(b'"open"', b'"resolved"', 1))
        assert go(outputs, tmp_path, "q") == 2
        assert "differs from what run_all.py wrote" in capsys.readouterr().err
    finally:
        p.write_bytes(original)


def test_reviewer_name_required(tmp_path, capsys):
    assert review.main(["UC-02", "--out", str(tmp_path), "--reviews", str(tmp_path)], ask=answers("")) == 2
    assert "reviewer name is required" in capsys.readouterr().err


def test_hash_chain_detects_reordering(tmp_path):
    log = review.DecisionLog(tmp_path / "d.json", "run", "UC-01")
    log.add("requirement", "SR-01", "approved", "A")
    log.add("requirement", "SR-02", "rejected", "A", reason="x y z")
    assert log.verify() is None
    log.entries.reverse()
    assert "seq" in log.verify()


def test_requirement_without_ai_wording_cannot_be_approved_only_written_or_rejected(tmp_path):
    run = {"requirements": {"requirements": [
        {"id": "SR-01", "requirement": "", "wording_source": "failed", "template_text": "", "verification": ""}]}}
    log = review.DecisionLog(tmp_path / "d.json", "run", "UC-01")
    with pytest.raises(review.ReviewError, match="no wording to approve"):
        review.decide_requirement(run, log, "Dana Reviewer", "SR-01", "approve")
    with pytest.raises(review.ReviewError, match="no code template"):
        review.decide_requirement(run, log, "Dana Reviewer", "SR-01", "template")
    e = review.decide_requirement(run, log, "Dana Reviewer", "SR-01", "edit",
                                  text="The cloud API shall authenticate every unlock request with a session token.")
    assert e["decision"] == "approved" and e["wording_source"] == "human"
