"""Long-running scripts as background jobs: one at a time, output captured line by line.

run_all.py deletes and rewrites output folders, so two jobs never run together. A job is the script run by
the venv's Python with team3/ as working directory - exactly what the terminal does.
"""

from __future__ import annotations

import datetime as dt
import os
import pathlib
import subprocess
import threading
import uuid
from typing import Callable, Optional


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class JobBusy(RuntimeError):
    pass


class Job:
    def __init__(self, kind: str, args: list[str], payload: dict, log_path: pathlib.Path):
        self.id = dt.datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        self.kind, self.args, self.payload = kind, args, payload
        self.started_at: str = _now()
        self.ended_at: Optional[str] = None
        self.exit_code: Optional[int] = None
        self.status = "running"
        self.summary: dict = {}
        self.lines: list[str] = []
        self.log_path = log_path
        self.cancel_requested = False
        self.proc: Optional[subprocess.Popen] = None

    def to_dict(self, lines: bool = False, rel_log: str = "") -> dict:
        d = {"id": self.id, "kind": self.kind, "args": self.args, "request_payload": self.payload,
             "started_at": self.started_at, "ended_at": self.ended_at, "exit_code": self.exit_code,
             "status": self.status, "summary": self.summary, "line_count": len(self.lines), "log_file": rel_log}
        if lines:
            d["lines"] = list(self.lines)
        return d


class JobManager:
    def __init__(self, cwd: pathlib.Path, log_dir: pathlib.Path, rel_log_prefix: str = "output/jobs"):
        self.cwd, self.log_dir, self.rel_prefix = cwd, log_dir, rel_log_prefix
        self.jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def rel_log(self, job: Job) -> str:
        return f"{self.rel_prefix}/{job.log_path.name}"

    def current(self) -> Optional[Job]:
        return next((j for j in self.jobs.values() if j.status == "running"), None)

    def start(self, kind: str, args: list[str], cmd: list[str], payload: dict,
              finish: Callable[[Job, int], dict], env_extra: Optional[dict] = None) -> Job:
        with self._lock:
            busy = self.current()
            if busy:
                raise JobBusy(f"another job is running: {busy.kind} since {busy.started_at}")
            self.log_dir.mkdir(parents=True, exist_ok=True)
            job = Job(kind, args, payload, self.log_dir / "pending.log")
            job.log_path = self.log_dir / f"{job.id}.log"
            env = os.environ.copy() | {"PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"} | (env_extra or {})
            job.proc = subprocess.Popen(cmd, cwd=self.cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        stdin=subprocess.DEVNULL, env=env, text=True, encoding="utf-8",
                                        errors="replace", bufsize=1)
            self.jobs[job.id] = job
        threading.Thread(target=self._follow, args=(job, finish), daemon=True).start()
        return job

    def _follow(self, job: Job, finish: Callable[[Job, int], dict]) -> None:
        with job.log_path.open("w", encoding="utf-8", newline="\n") as log:
            log.write(f"$ {' '.join(job.args)}\n")
            for line in job.proc.stdout:                       # stdout and stderr, in order
                line = line.rstrip("\r\n")
                job.lines.append(line)
                log.write(line + "\n")
                log.flush()
        code = job.proc.wait()
        try:
            summary = finish(job, code)
        except Exception as exc:  # noqa: BLE001 - shown to the user, never swallowed
            summary = {"error_hint": f"could not read the job's results: {type(exc).__name__}: {exc}"}
        job.summary, job.exit_code, job.ended_at = summary, code, _now()
        job.status = "cancelled" if job.cancel_requested else ("succeeded" if code == 0 else "failed")

    def cancel(self, job_id: str) -> Job:
        job = self.jobs[job_id]
        if job.status == "running" and job.proc is not None:
            job.cancel_requested = True
            job.proc.terminate()
        return job
