"""FastAPI backend for the Team 3 console. Every result is computed here by the same Python code the terminal
uses (review.py, audit.py, run_all.py, check_inputs.py, pytest); the browser only shows and sends.

    .venv\\Scripts\\python -m uvicorn api.server:app --host 127.0.0.1 --port 8300
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import pathlib
import sys
import threading
import time
import urllib.request
from typing import Optional

TEAM3 = pathlib.Path(__file__).resolve().parents[1]
if str(TEAM3) not in sys.path:
    sys.path.insert(0, str(TEAM3))

import llm_defaults  # noqa: E402

llm_defaults.apply()  # same model settings as run_all.py (before any app.agents import)

from fastapi import FastAPI, HTTPException  # noqa: E402
from fastapi.responses import FileResponse, StreamingResponse  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

import audit  # noqa: E402
import review  # noqa: E402
from api import parsers, sr_context  # noqa: E402
from api.jobs import Job, JobBusy, JobManager  # noqa: E402
from api.settings import Settings  # noqa: E402
from app.agents import base_agent  # noqa: E402

BLOCKS_REVIEW = {"run_all", "load"}       # these rewrite the files a review reads


class RunAllBody(BaseModel):
    usecases: list[str] = Field(default_factory=list)
    ai: bool = True
    reload_inputs: bool = True


class ContractBody(BaseModel):
    usecases: list[str] = Field(default_factory=list)
    ai: bool = True


class TestsBody(BaseModel):
    path: str = "tests"


class RequirementDecision(BaseModel):
    run_id: str
    reviewer: str
    action: str
    text: Optional[str] = None
    reason: Optional[str] = None


class IssueDecision(BaseModel):
    run_id: str
    reviewer: str
    action: str
    note: Optional[str] = None


class SignOff(BaseModel):
    run_id: str
    reviewer: str
    typed_name: str
    comment: str = ""


def _read_json(path: pathlib.Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    s = settings or Settings()
    jobs = JobManager(s.root, s.jobs_dir, "output/jobs")
    review_lock = threading.Lock()
    ollama_cache: dict = {"at": 0.0, "value": None}
    app = FastAPI(title="Team 3 TARA console API", docs_url="/api/docs", openapi_url="/api/openapi.json")
    app.state.settings, app.state.jobs = s, jobs

    # ── helpers ──
    def known_uc(uc: str) -> str:
        if uc not in s.usecases:
            raise HTTPException(404, f"{uc} is not a use case in sources.json ({', '.join(s.usecases)})")
        return uc

    def manifest() -> Optional[dict]:
        p = s.out_root / "run_manifest.json"
        return _read_json(p) if p.is_file() else None

    def output_file(uc: str, name: str) -> pathlib.Path:
        p = s.out_root / known_uc(uc) / name
        if not p.is_file():
            raise HTTPException(404, f"no {name} for {uc} yet - run the agents first")
        return p

    def ollama() -> dict:
        if time.monotonic() - ollama_cache["at"] < 10 and ollama_cache["value"]:
            return ollama_cache["value"]
        url, model = base_agent.OLLAMA_BASE_URL, base_agent.OLLAMA_MODEL
        v = {"reachable": False, "installed": False, "model": model, "base_url": url, "message": ""}
        probe = url.replace("://localhost", "://127.0.0.1")   # Python tries IPv6 ::1 first: ~2 s per call
        try:
            with urllib.request.urlopen(f"{probe}/api/tags", timeout=2) as resp:  # GET, local Ollama only
                names = sorted(m.get("name") for m in json.load(resp).get("models", []))
            v["reachable"] = True
            v["installed"] = model in names or f"{model}:latest" in names
            v["message"] = "" if v["installed"] else f"model {model} is not installed (have {names}); run: ollama pull {model}"
        except OSError as exc:
            v["message"] = f"Ollama not reachable at {url} ({exc}); start Ollama, or run code-only"
        ollama_cache.update(at=time.monotonic(), value=v)
        return v

    def tests_latest(full_only: bool = False) -> dict:
        for name in (("latest_full_tests.json",) if full_only else ("latest_tests.json",)):
            p = s.jobs_dir / name
            if p.is_file():
                return _read_json(p)
        return {"ran": False, "files": []}

    def job_or_404(job_id: str) -> Job:
        job = jobs.jobs.get(job_id)
        if not job:
            raise HTTPException(404, f"no job {job_id} in this server session")
        return job

    def job_dict(job: Job, lines: bool = False) -> dict:
        return job.to_dict(lines=lines, rel_log=jobs.rel_log(job))

    def start(kind: str, args: list[str], cmd: list[str], payload: dict, finish, env=None) -> dict:
        try:
            return job_dict(jobs.start(kind, args, cmd, payload, finish, env))
        except JobBusy as exc:
            raise HTTPException(409, str(exc)) from exc

    def check_ucs(ucs: list[str]) -> list[str]:
        bad = [u for u in ucs if u not in s.usecases]
        if bad:
            raise HTTPException(400, f"unknown use case(s) {bad}; known: {s.usecases}")
        return ucs

    def review_summary(uc: str) -> Optional[dict]:
        try:
            run, log = review.open_review(s.out_root, s.review_root, uc)
        except review.ReviewError as exc:
            return {"error": str(exc)}
        st = review.review_state(run, log)
        return {"run_id": st["run_id"], "counts": st["counts"], "signed": bool(st["signed"]),
                "decisions": st["decisions"], "can_sign": st["can_sign"]}

    def open_for_write(uc: str, run_id: str):
        busy = jobs.current()
        if busy and busy.kind in BLOCKS_REVIEW:
            raise HTTPException(409, f"{busy.kind} is running and rewrites the outputs; wait for it, then reload")
        try:
            run, log = review.open_review(s.out_root, s.review_root, known_uc(uc))
        except review.ReviewError as exc:
            raise HTTPException(409, str(exc)) from exc
        if run["run_id"] != run_id:
            raise HTTPException(409, "the outputs changed since you opened this review — reload "
                                     f"(page shows run {run_id}, current run is {run['run_id']})")
        return run, log

    def decided(uc: str, body_run_id: str, act) -> dict:
        with review_lock:
            run, log = open_for_write(uc, body_run_id)
            try:
                entry = act(run, log)
            except review.ReviewError as exc:
                raise HTTPException(400, str(exc)) from exc
            review.write_results(run, log, log.path.parent)
            return {"decision": entry, "state": review.review_state(run, log)}

    # ── status ──
    @app.get("/api/health")
    def health():
        man = manifest()
        cur = jobs.current()
        full = tests_latest(full_only=True)
        return {"ollama": ollama(),
                "inputs_loaded": all((s.input_root / uc / "manifest.json").is_file() for uc in s.usecases),
                "last_run": {k: man.get(k) for k in ("run_at", "mode", "model")} if man else None,
                "job": job_dict(cur) if cur else None,
                "tests": full if full.get("ran") else tests_latest()}

    @app.get("/api/usecases")
    def usecases():
        man = manifest()
        out = []
        for uc in s.usecases:
            item = {"id": uc, "title": "", "has_run": False}
            uc_file = s.input_root / uc / "usecase.json"
            if uc_file.is_file():
                item["title"] = _read_json(uc_file).get("title", "")
            info = (man or {}).get("usecases", {}).get(uc)
            if info and (s.out_root / uc / "requirements.json").is_file():
                cols = {k: v for row in info["extra_columns"].values() for k, v in row.items()}
                cons_file = s.out_root / uc / "consistency.json"
                counts = _read_json(cons_file)["content"].get("counts", {}) if cons_file.is_file() else {}
                item |= {"has_run": True, "run_at": info.get("run_at", man["run_at"]),
                         "mode": info.get("mode", man.get("mode")), "model": info.get("model", man.get("model")),
                         "requirements_count": cols.get("total_requirements", 0),
                         "orphans_count": cols.get("orphan_count", 0),
                         "issues": {k: counts.get(k, 0) for k in ("issues", "high", "medium", "low")},
                         "chains": info["chains"], "confidence": info["confidence"], "llm_calls": info["llm_calls"],
                         "model_failures": {k: v for k, v in (info.get("model_failures") or {}).items() if v},
                         "versions": info["versions"], "extra_columns": cols, "review": review_summary(uc)}
            out.append(item)
        return {"product": s.product, "run_manifest": man, "usecases": out}

    # ── jobs ──
    def finish_run_all(job: Job, code: int) -> dict:
        p = parsers.run_all_lines(job.lines)
        hint = ("AI mode, but no model call succeeded — start Ollama or run code-only" if code == 3
                else p["error"] or None)
        return p | {"error_hint": hint}

    def finish_simple(prefixes: tuple[str, ...]):
        def finish(job: Job, code: int) -> dict:
            err = parsers.first_error(job.lines, prefixes)
            return {"error_hint": err if code else None}
        return finish

    @app.post("/api/jobs/run-all")
    def job_run_all(body: RunAllBody):
        ucs = check_ucs(body.usecases)
        args = ["run_all.py", *ucs] + ([] if body.ai else ["--no-llm"]) + ([] if body.reload_inputs else ["--no-load"])
        cmd = [s.python, str(s.root / "run_all.py"), *args[1:], "--config", str(s.config), "--out", str(s.out_root)]
        return start("run_all", args, cmd, body.model_dump(), finish_run_all)

    @app.post("/api/jobs/load")
    def job_load():
        cmd = [s.python, "-m", "loader", "--config", str(s.config)]
        return start("load", ["python", "-m", "loader"], cmd, {}, finish_simple(("LOADER ERROR",)))

    @app.post("/api/jobs/contract")
    def job_contract(body: ContractBody):
        ucs = check_ucs(body.usecases)
        if not all((s.input_root / uc / "manifest.json").is_file() for uc in (ucs or s.usecases)):
            raise HTTPException(400, "inputs are not loaded yet - load inputs or run the agents first")
        args = ["check_inputs.py", *ucs]
        cmd = [s.python, str(s.root / "check_inputs.py"), *ucs, "--config", str(s.config),
               "--reports", str(s.contract_dir)]

        def finish(job: Job, code: int) -> dict:
            rep = parsers.contract_reports(s.contract_dir, ucs or s.usecases)
            err = parsers.first_error(job.lines, ("CONTRACT ERROR", "Traceback"))
            return rep | {"error_hint": (err or f"contract check failed: {rep['summary']}") if code else None}
        return start("contract", args, cmd, body.model_dump(), finish, {"TEAM3_USE_LLM": "1" if body.ai else "0"})

    @app.post("/api/jobs/tests")
    def job_tests(body: TestsBody):
        scope = body.path.strip().replace("\\", "/").rstrip("/") or "tests"
        target = (s.root / scope).resolve()
        tests_root = (s.root / "tests").resolve()
        if ".." in scope.split("/") or not (target == tests_root or tests_root in target.parents) \
                or not target.exists():
            raise HTTPException(400, f"test path must be tests/ or a file or folder inside it: {body.path!r}")
        s.jobs_dir.mkdir(parents=True, exist_ok=True)
        holder: dict = {}

        def finish(job: Job, code: int) -> dict:
            xml = holder["xml"]
            if not xml.is_file():
                return {"ran": False, "error_hint": parsers.first_error(job.lines, ("ERROR", "error"))
                        or f"pytest exited with code {code} before writing results"}
            summary = parsers.junit(xml, s.root, scope) | {
                "ran_at": job.started_at, "job_id": job.id, "log_file": jobs.rel_log(job)}
            if code and not summary["failed_count"] and not summary["errors_count"]:
                summary["passed"] = False
            text = json.dumps(summary, indent=2, ensure_ascii=False)
            (s.jobs_dir / "latest_tests.json").write_text(text, encoding="utf-8")
            if scope == "tests":
                (s.jobs_dir / "latest_full_tests.json").write_text(text, encoding="utf-8")
            failed = summary["failed_count"] + summary["errors_count"]
            return summary | {"error_hint": f"{failed} test(s) failed" if failed else None}

        tag = hashlib.sha256(f"{time.time()}".encode()).hexdigest()[:8]
        holder["xml"] = s.jobs_dir / f"pytest-{tag}.xml"
        cmd = [s.python, "-m", "pytest", scope, "-q", "-p", "no:cacheprovider", f"--junitxml={holder['xml']}"]
        return start("tests", ["pytest", scope], cmd, {"path": scope}, finish)

    @app.get("/api/jobs")
    def list_jobs():
        return {"jobs": [job_dict(j) for j in sorted(jobs.jobs.values(), key=lambda j: j.started_at, reverse=True)]}

    @app.get("/api/jobs/{job_id}")
    def get_job(job_id: str):
        return job_dict(job_or_404(job_id), lines=True)

    @app.post("/api/jobs/{job_id}/cancel")
    def cancel_job(job_id: str):
        job_or_404(job_id)
        return job_dict(jobs.cancel(job_id))

    @app.get("/api/jobs/{job_id}/stream")
    async def stream_job(job_id: str):
        job = job_or_404(job_id)

        async def events():
            i = 0
            while True:
                n = len(job.lines)
                while i < n:
                    yield f"data: {json.dumps({'line': job.lines[i]}, ensure_ascii=False)}\n\n"
                    i += 1
                if job.status != "running" and i >= len(job.lines):
                    yield f"event: end\ndata: {json.dumps(job_dict(job), ensure_ascii=False)}\n\n"
                    return
                await asyncio.sleep(0.25)
        return StreamingResponse(events(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ── one use case's outputs ──
    for name, file in (("requirements", "requirements.json"), ("trace", "trace_audit.json"),
                       ("consistency", "consistency.json")):
        def _make(file=file):
            def handler(uc: str):
                return _read_json(output_file(uc, file))
            return handler
        app.get(f"/api/usecases/{{uc}}/{name}", name=f"usecase_{name}")(_make())

    # ── SR Explorer: everything one requirement is connected to (read-only) ──
    def kb_path() -> Optional[pathlib.Path]:
        rel = s.cfg().get("kb_snapshot", "data/kb/kb_snapshot.json")
        for base in (s.config.resolve().parent, s.root):
            if (base / rel).is_file():
                return base / rel
        return None

    @app.get("/api/usecases/{uc}/sr")
    def sr_list(uc: str):
        output_file(uc, "requirements.json")
        return {"usecase_id": uc, "requirements": sr_context.requirement_ids(s.out_root / uc)}

    @app.get("/api/usecases/{uc}/sr/{sr_id}")
    def sr_detail(uc: str, sr_id: str):
        output_file(uc, "requirements.json")
        try:
            run, log = review.open_review(s.out_root, s.review_root, uc)
            state = review.review_state(run, log)
        except review.ReviewError:
            state = None
        try:
            return sr_context.build(uc, sr_id, input_root=s.input_root, out_root=s.out_root, kb_path=kb_path(),
                                    usecases=s.usecases, review_state=state)
        except sr_context.NotFound as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.get("/api/usecases/{uc}/report")
    def report(uc: str):
        return {"markdown": output_file(uc, "tara_report.md").read_text(encoding="utf-8")}

    @app.get("/api/usecases/{uc}/summary")
    def summary(uc: str):
        return {"markdown": output_file(uc, "summary.md").read_text(encoding="utf-8")}

    # ── human review ──
    @app.get("/api/usecases/{uc}/review")
    def get_review(uc: str, reviewer: str = ""):
        try:
            run, log = review.open_review(s.out_root, s.review_root, known_uc(uc))
        except review.ReviewError as exc:
            code = 404 if "no outputs" in str(exc) or "is not in" in str(exc) else 409
            raise HTTPException(code, str(exc)) from exc
        return review.review_state(run, log)

    @app.post("/api/usecases/{uc}/review/requirements/{req_id}")
    def review_requirement(uc: str, req_id: str, body: RequirementDecision):
        return decided(uc, body.run_id, lambda run, log: review.decide_requirement(
            run, log, body.reviewer, req_id, body.action, text=body.text, reason=body.reason))

    @app.post("/api/usecases/{uc}/review/issues/{issue_id}")
    def review_issue(uc: str, issue_id: str, body: IssueDecision):
        return decided(uc, body.run_id, lambda run, log: review.decide_issue(
            run, log, body.reviewer, issue_id, body.action, note=body.note))

    @app.post("/api/usecases/{uc}/review/signoff")
    def review_signoff(uc: str, body: SignOff):
        return decided(uc, body.run_id, lambda run, log: review.sign_off(
            run, log, body.reviewer, body.typed_name, body.comment))

    @app.get("/api/usecases/{uc}/review/signed-report")
    def signed_report(uc: str):
        try:
            run, _log = review.open_review(s.out_root, s.review_root, known_uc(uc))
        except review.ReviewError as exc:
            raise HTTPException(404, str(exc)) from exc
        p = s.review_root / uc / run["run_id"] / "tara_report_signed.md"
        if not p.is_file():
            raise HTTPException(404, f"{uc} is not signed for run {run['run_id']}")
        return {"run_id": run["run_id"], "markdown": p.read_text(encoding="utf-8")}

    # ── audit, contract, tests ──
    @app.get("/api/usecases/{uc}/audit")
    def get_audit(uc: str, full: bool = True, verbose: bool = False):
        try:
            return audit.collect(known_uc(uc), s.config, str(s.out_root), str(s.review_root), full, verbose)
        except audit.AuditError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.get("/api/contract/latest")
    def contract_latest():
        return parsers.contract_reports(s.contract_dir, s.usecases)

    @app.get("/api/tests/latest")
    def get_tests_latest():
        return tests_latest()

    # ── files (downloads) ──
    @app.get("/api/files/{path:path}")
    def files(path: str):
        parts = [p for p in path.replace("\\", "/").split("/") if p]
        if not parts or parts[0] not in ("output", "reviews") or any(p in ("..", ".") for p in parts):
            raise HTTPException(404, "only files under output/ and reviews/ can be downloaded")
        base = (s.output_dir if parts[0] == "output" else s.reviews_dir).resolve()
        target = base.joinpath(*parts[1:]).resolve()
        if base not in target.parents or not target.is_file():
            raise HTTPException(404, f"no such file: {path}")
        return FileResponse(target, filename=target.name)

    return app


app = create_app()
