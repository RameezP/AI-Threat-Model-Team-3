"""The web backend: the same rules as the terminal scripts, over HTTP. Offline: code-only runs, Ollama mocked."""

from __future__ import annotations

import io
import json
import pathlib
import shutil
import time

import pytest
from fastapi.testclient import TestClient

import run_all
from api import parsers
from api import server as api_server
from api.settings import Settings

TEAM3 = pathlib.Path(__file__).resolve().parents[2]
INPUT = TEAM3 / "input" / "smart_door_lock"
pytestmark = pytest.mark.skipif(not INPUT.is_dir(), reason="run `python -m loader` first")
UCS = ["UC-01", "UC-02"]


@pytest.fixture()
def world(tmp_path):
    """Private inputs for two use cases, UC-01 already run (code only); nothing written under team3/."""
    from loader.build import resolve_paths
    for uc in UCS:
        shutil.copytree(INPUT / uc, tmp_path / "input" / uc)
    cfg = resolve_paths(json.loads((TEAM3 / "sources.json").read_text(encoding="utf-8")), TEAM3) | {
        "output_root": "input", "usecases": UCS}
    (tmp_path / "sources.json").write_text(json.dumps(cfg), encoding="utf-8")
    settings = Settings(root=TEAM3, config=tmp_path / "sources.json", output_dir=tmp_path / "output",
                        reviews_dir=tmp_path / "reviews")
    assert run_all.main(["UC-01", "--config", str(settings.config), "--no-load", "--no-llm",
                         "--out", str(settings.out_root)]) == 0
    return {"client": TestClient(api_server.create_app(settings)), "settings": settings, "tmp": tmp_path}


def wait(client, job_id, seconds=120):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] != "running":
            return job
        time.sleep(0.2)
    raise AssertionError(f"job {job_id} still running after {seconds} s")


# ── status ──

def _fake_tags(names):
    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    return lambda *_a, **_k: Resp(json.dumps({"models": [{"name": n} for n in names]}).encode())


@pytest.mark.parametrize("tags, reachable, installed", [
    (["MODEL"], True, True), (["other-model:1b"], True, False), (None, False, False)])
def test_health_reports_ollama(world, monkeypatch, tags, reachable, installed):
    if tags is None:
        def down(*_a, **_k):
            raise OSError("connection refused")
        monkeypatch.setattr(api_server.urllib.request, "urlopen", down)
    else:
        model = api_server.base_agent.OLLAMA_MODEL
        monkeypatch.setattr(api_server.urllib.request, "urlopen", _fake_tags([model if t == "MODEL" else t for t in tags]))
    h = TestClient(api_server.create_app(world["settings"])).get("/api/health").json()
    assert (h["ollama"]["reachable"], h["ollama"]["installed"]) == (reachable, installed)
    assert installed or h["ollama"]["message"]
    assert h["inputs_loaded"] is True and h["last_run"]["mode"] == "deterministic"
    assert h["tests"]["ran"] is False and h["job"] is None


def test_usecases_dashboard_numbers(world):
    d = world["client"].get("/api/usecases").json()
    uc1, uc2 = d["usecases"]
    assert uc1["has_run"] and not uc2["has_run"]
    assert uc1["requirements_count"] == 10 and uc1["orphans_count"] == 11 and uc1["issues"]["issues"] == 12
    assert uc1["chains"] == {"team1": "intact", "team2": "intact"} and uc1["title"]
    assert uc1["review"]["counts"]["undecided"] == 10 and uc1["review"]["signed"] is False


def test_outputs_and_reports(world):
    c = world["client"]
    assert c.get("/api/usecases/UC-01/requirements").json()["content"]["requirements"][0]["id"] == "SR-01"
    assert "rows" in c.get("/api/usecases/UC-01/trace").json()["content"]
    assert c.get("/api/usecases/UC-01/consistency").json()["extra_columns"]["issues_found"] == 12
    assert c.get("/api/usecases/UC-01/report").json()["markdown"].startswith("#")
    assert c.get("/api/usecases/UC-02/requirements").status_code == 404
    assert c.get("/api/usecases/UC-09/requirements").status_code == 404


# ── jobs ──

def test_run_all_job_keeps_other_usecases_and_refuses_a_second_job(world):
    c = world["client"]
    job = c.post("/api/jobs/run-all", json={"usecases": ["UC-02"], "ai": False, "reload_inputs": False}).json()
    assert job["status"] == "running" and job["args"] == ["run_all.py", "UC-02", "--no-llm", "--no-load"]
    busy = c.post("/api/jobs/tests", json={"path": "tests/kit"})
    assert busy.status_code == 409 and "another job is running" in busy.json()["detail"]
    done = wait(c, job["id"])
    assert done["status"] == "succeeded", done["lines"]
    assert done["summary"]["usecases"]["UC-02"]["columns"]["orphan_count"] == 5
    ucs = {u["id"]: u for u in c.get("/api/usecases").json()["usecases"]}
    assert ucs["UC-01"]["has_run"] and ucs["UC-02"]["has_run"]          # UC-01 not lost by running UC-02
    stream = c.get(f"/api/jobs/{job['id']}/stream").text
    assert "UC-02:" in stream and "event: end" in stream
    assert (world["settings"].jobs_dir / f"{job['id']}.log").is_file()


def test_unknown_usecase_job_is_refused(world):
    r = world["client"].post("/api/jobs/run-all", json={"usecases": ["UC-09"], "ai": False})
    assert r.status_code == 400 and "UC-09" in r.json()["detail"]


def test_contract_job_and_report(world):
    c = world["client"]
    job = c.post("/api/jobs/contract", json={"usecases": ["UC-01"], "ai": False}).json()
    done = wait(c, job["id"])
    assert done["status"] == "succeeded", done["lines"][-20:]
    latest = c.get("/api/contract/latest").json()
    assert latest["all_passed"] and latest["summary"] == "UC-01 PASSED"
    steps = [a["step"] for a in latest["usecases"]["UC-01"]["agents"]]
    assert steps == ["REQUIREMENT", "TRACE_AUDIT", "CONSISTENCY"]
    assert latest["usecases"]["UC-01"]["agents"][0]["extra_columns"] == {"total_requirements": 10}


def test_tests_job_parses_junit_and_a_partial_run_does_not_unlock(world):
    c = world["client"]
    job = c.post("/api/jobs/tests", json={"path": "tests/kit/test_scripted_model.py"}).json()
    done = wait(c, job["id"])
    s = done["summary"]
    assert done["status"] == "succeeded" and s["total"] > 0 and s["failed_count"] == 0
    assert s["files"][0]["file"] == "tests/kit/test_scripted_model.py"
    assert s["passed"] is False                     # only the whole suite unlocks the agents
    assert c.get("/api/tests/latest").json()["job_id"] == job["id"]
    assert c.get(f"/api/files/{s['log_file']}").status_code == 200


@pytest.mark.parametrize("path", ["../sources.json", "app", "tests/../review.py", "tests/nope.py"])
def test_tests_path_must_be_inside_tests(world, path):
    assert world["client"].post("/api/jobs/tests", json={"path": path}).status_code == 400


# ── human review ──

def _state(c):
    return c.get("/api/usecases/UC-01/review").json()


def _req(c, rid, **body):
    return c.post(f"/api/usecases/UC-01/review/requirements/{rid}",
                  json={"run_id": _state(c)["run_id"], "reviewer": "Dana Reviewer"} | body)


def test_review_rules_are_the_terminal_rules(world):
    c = world["client"]
    assert _req(c, "SR-01", action="approve").json()["decision"]["decision"] == "approved"
    r = _req(c, "SR-01", action="reject", reason="changed my mind now")
    assert r.status_code == 400 and "already decided" in r.json()["detail"]
    assert _req(c, "SR-02", action="template").status_code == 400          # no template action any more
    assert "shall" in _req(c, "SR-02", action="edit", text="The lock must encrypt everything always").json()["detail"]
    assert _req(c, "SR-02", action="edit", text="The lock shall encrypt the audit log at rest.").status_code == 200
    assert _req(c, "SR-03", action="reject", reason="not needed").status_code == 400
    assert _req(c, "SR-03", action="reject", reason="not needed for this lock").status_code == 200
    assert _req(c, "SR-99", action="approve").status_code == 400
    r = c.post("/api/usecases/UC-01/review/requirements/SR-04",
               json={"run_id": _state(c)["run_id"], "reviewer": "D", "action": "approve"})
    assert r.status_code == 400 and "reviewer" in r.json()["detail"]
    st = _state(c)
    assert (st["counts"]["approved"], st["counts"]["rejected"], st["counts"]["undecided"]) == (2, 1, 7)
    assert st["chain_ok"] and st["decisions"] == 3
    assert next(x for x in st["requirements"] if x["id"] == "SR-02")["decision"]["wording_source"] == "human"
    saved = json.loads((world["settings"].review_root / "UC-01" / st["run_id"] / "decisions.json").read_text())
    assert [e["item"] for e in saved["entries"]] == ["SR-01", "SR-02", "SR-03"]


def test_stale_run_id_is_refused(world):
    r = world["client"].post("/api/usecases/UC-01/review/requirements/SR-01",
                             json={"run_id": "0000000000000000", "reviewer": "Dana Reviewer", "action": "approve"})
    assert r.status_code == 409 and "reload" in r.json()["detail"]


def test_issues_signoff_and_signed_report(world):
    c = world["client"]
    run_id = _state(c)["run_id"]
    issue = _state(c)["issues"][0]
    bad = c.post(f"/api/usecases/UC-01/review/issues/{issue['id']}",
                 json={"run_id": run_id, "reviewer": "Dana Reviewer", "action": "resolve", "note": "fixed"})
    assert bad.status_code == 400
    ok = c.post(f"/api/usecases/UC-01/review/issues/{issue['id']}",
                json={"run_id": run_id, "reviewer": "Dana Reviewer", "action": "resolve", "note": "fixed in the diagram"})
    assert ok.json()["state"]["counts"]["issues_resolved"] == 1
    sign = {"run_id": run_id, "reviewer": "Dana Reviewer", "typed_name": "Dana Reviewer", "comment": "ok"}
    r = c.post("/api/usecases/UC-01/review/signoff", json=sign)
    assert r.status_code == 400 and "undecided" in r.json()["detail"]
    for x in _state(c)["requirements"]:
        assert _req(c, x["id"], action="approve").status_code == 200
    assert c.post("/api/usecases/UC-01/review/signoff", json=sign | {"typed_name": "Someone Else"}).status_code == 400
    assert c.get("/api/usecases/UC-01/review/signed-report").status_code == 404
    st = c.post("/api/usecases/UC-01/review/signoff", json=sign).json()["state"]
    assert st["signed"]["reviewer"] == "Dana Reviewer" and st["can_sign"] is False
    assert "signed by Dana Reviewer" in c.get("/api/usecases/UC-01/review/signed-report").json()["markdown"]
    after = c.post(f"/api/usecases/UC-01/review/issues/{_state(c)['issues'][1]['id']}",
                   json={"run_id": run_id, "reviewer": "Dana Reviewer", "action": "open"})
    assert after.status_code == 400 and "already signed" in after.json()["detail"]
    dl = c.get(f"/api/files/reviews/smart_door_lock/UC-01/{run_id}/tara_report_signed.md")
    assert dl.status_code == 200 and "attachment" in dl.headers["content-disposition"]


# ── audit ──

def test_audit_shapes_and_tampered_review(world):
    c = world["client"]
    a = c.get("/api/usecases/UC-01/audit").json()
    t = a["trails"]
    assert t["team1"]["ok"] and t["team2"]["ok"] and t["agents"]["ok"] and t["review"]["ok"] is None
    assert t["team2"]["membership"].startswith("41/41")
    assert [s["agent"] for s in t["agents"]["steps"]] == ["requirements", "trace_audit", "consistency"]
    _req(c, "SR-01", action="approve")
    _req(c, "SR-02", action="reject", reason="duplicate of another requirement")
    log = world["settings"].review_root / "UC-01" / _state(c)["run_id"] / "decisions.json"
    log.write_text(log.read_text(encoding="utf-8").replace('"rejected"', '"approved"'), encoding="utf-8")
    t = c.get("/api/usecases/UC-01/audit").json()["trails"]
    assert t["review"]["ok"] is False and "BROKEN" in t["review"]["runs"][0]["summary"]
    assert c.get("/api/usecases/UC-01/review").status_code == 409
    assert c.get("/api/usecases").json()["usecases"][0]["review"]["error"]


def test_audit_without_inputs_is_404(world):
    shutil.rmtree(world["tmp"] / "input" / "UC-02")
    assert world["client"].get("/api/usecases/UC-02/audit").status_code == 404


# ── files ──

@pytest.mark.parametrize("path", ["sources.json", "output/../sources.json", "reviews/..%2F..%2Fsources.json",
                                  "input/UC-01/manifest.json", "output/nope.txt"])
def test_files_outside_output_and_reviews_are_refused(world, path):
    assert world["client"].get(f"/api/files/{path}").status_code == 404


# ── parsers ──

def test_contract_parser_reads_a_failure():
    text = ("REQUIREMENT  (app.agents.requirement_agent.RequirementAgent)\n  PASS  subclasses BaseAgent\n"
            "  FAIL  0 <= confidence <= 0.95  — got 1.2\n"
            "        confidence 1.2 · extra columns {'total_requirements': 3} · model calls 0\n\nCONTRACT FAILED\n")
    r = parsers.contract_report(text)
    assert r["passed"] is False and r["failed_checks"] == ["REQUIREMENT: 0 <= confidence <= 0.95"]
    assert r["agents"][0]["checks"][1]["detail"] == "got 1.2"
    assert r["agents"][0]["extra_columns"] == {"total_requirements": 3}


def test_run_all_line_parser():
    p = parsers.run_all_lines([
        "UC-01: {'total_requirements': 10, 'is_tara_report': True} | chains {'team1': 'intact'} | model calls 12",
        "RUN ERROR: AI mode: Ollama not reachable"])
    assert p["usecases"]["UC-01"]["columns"]["is_tara_report"] is True
    assert p["usecases"]["UC-01"]["model_calls"] == 12 and p["error"] == "AI mode: Ollama not reachable"


# ── SR Explorer ──

def test_sr_explorer_list_and_every_sr_resolves(world):
    c = world["client"]
    lst = c.get("/api/usecases/UC-01/sr").json()["requirements"]
    assert len(lst) == 10 and all(r["source_threats"] for r in lst)
    for r in lst:
        d = c.get(f"/api/usecases/UC-01/sr/{r['id']}").json()
        assert d["requirement"]["id"] == r["id"] and not d["gaps"]
        assert [t["id"] for t in d["threats"]] == r["source_threats"]
        assert d["assets"] and d["risks"] and d["compliance"]          # every UC-01 SR is Reduce with a mapping
        assert d["trace"]["rows"] and all(r["id"] in row["requirement_ids"] for row in d["trace"]["rows"])
        assert {"diagram", "asset"} <= {e["artefact_type"] for e in d["trace"]["approvals"]}
        assert d["diagram"]["available"] and set(d["diagram"]["highlight"]["entities"]) <= {
            e["id"] for e in d["diagram"]["entities"]}
        assert all(i["severity"] in ("low", "medium", "high") for i in d["issues"])


def test_sr_explorer_sr03_details(world):
    d = world["client"].get("/api/usecases/UC-01/sr/SR-03").json()
    assert [a["id"] for a in d["assets"]] == ["AS-21"] and d["threats"][0]["stride"] == ["T"]
    assert set(d["diagram"]["highlight"]["flows"]) == {"F9", "F11"}         # where the MAC result travels
    assert d["compliance"][0]["rule_id"] and d["knowledge_base"]["patterns"][0]["id"] == "CAPEC-665"
    other = {o["usecase_id"] for o in d["other_usecases"]}
    assert other == {"UC-02"}                                                  # this world has UC-01 and UC-02 only
    assert d["review"]["status"] == "proposed"


def test_sr_explorer_unknown_and_not_run(world):
    c = world["client"]
    assert c.get("/api/usecases/UC-01/sr/SR-99").status_code == 404
    assert c.get("/api/usecases/UC-02/sr").status_code == 404                  # UC-02 not run in this world
    assert c.get("/api/usecases/UC-09/sr/SR-01").status_code == 404


def test_sr_context_reports_missing_links(tmp_path):
    """A threat with no risk / compliance record still renders and says what is missing."""
    from api import sr_context
    uc = tmp_path / "in" / "UC-01"
    out = tmp_path / "out" / "UC-01"
    uc.mkdir(parents=True)
    out.mkdir(parents=True)
    (uc / "threats.json").write_text(json.dumps({"threats": [{"id": "T1", "scenario": "x", "asset_ids": ["AS-1"]}]}))
    (uc / "assets.json").write_text(json.dumps({"assets": []}))
    (out / "requirements.json").write_text(json.dumps({"content": {"requirements": [
        {"id": "SR-01", "requirement": "", "source_threats": ["T1", "T2"], "assets": ["AS-1"],
         "wording_source": "failed"}]}}))
    d = sr_context.build("UC-01", "SR-01", input_root=tmp_path / "in", out_root=tmp_path / "out")
    assert "threat T2 is not in threats.json" in d["gaps"] and "asset AS-1 is not in assets.json" in d["gaps"]
    assert "no risk record for T1" in d["gaps"] and d["diagram"] == {"available": False}
    assert d["knowledge_base"]["available"] is False and d["review"]["status"] is None
