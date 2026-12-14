"""Turn the scripts' text output into data for the browser. Pure functions, no I/O except reading the given file."""

from __future__ import annotations

import json
import pathlib
import re
import xml.etree.ElementTree as ET
from typing import Optional

AGENT_HEAD = re.compile(r"^(REQUIREMENT|TRACE_AUDIT|CONSISTENCY)\s+\((.+)\)$")
CHECK_LINE = re.compile(r"^\s{2}(PASS|FAIL)\s{2}(.+?)(?:\s{2}— (.*))?$")
INFO_LINE = re.compile(r"^\s+confidence ([\d.]+) · extra columns (\{.*\}) · model calls (\d+)$")
UC_LINE = re.compile(r"^(UC-\d+):\s*(\{.*\})\s*\|\s*chains\s*(\{.*\})\s*\|\s*model calls\s*(\d+)\s*$")


def _literal(text: str):
    """The scripts print Python dicts ({'a': True}); read them without eval."""
    try:
        return json.loads(text.replace("'", '"').replace("True", "true").replace("False", "false")
                          .replace("None", "null"))
    except json.JSONDecodeError:
        return text


def contract_report(text: str) -> dict:
    """One output/contract_check/<UC>.txt -> {passed, agents: [{step, class_path, checks, confidence, ...}]}."""
    agents, cur = [], None
    for line in text.splitlines():
        m = AGENT_HEAD.match(line)
        if m:
            cur = {"step": m.group(1), "class_path": m.group(2), "checks": [], "confidence": None,
                   "extra_columns": {}, "model_calls": None}
            agents.append(cur)
            continue
        if cur is None:
            continue
        m = CHECK_LINE.match(line)
        if m:
            cur["checks"].append({"status": m.group(1), "label": m.group(2), "detail": m.group(3) or ""})
            continue
        m = INFO_LINE.match(line)
        if m:
            cur["confidence"] = float(m.group(1))
            cur["extra_columns"] = _literal(m.group(2))
            cur["model_calls"] = int(m.group(3))
            continue
        if not line.strip() or not line.startswith(" "):
            cur = None          # a blank line or the next section ends this agent's block
    every_check = [c for a in agents for c in a["checks"]]
    verdict = "CONTRACT PASSED" in text and "CONTRACT FAILED" not in text
    return {"passed": bool(agents) and verdict and all(c["status"] == "PASS" for c in every_check),
            "agents": agents, "checks": len(every_check),
            "failed_checks": [f"{a['step']}: {c['label']}" for a in agents for c in a["checks"] if c["status"] != "PASS"]}


def contract_reports(folder: pathlib.Path, usecases: list[str]) -> dict:
    found = {}
    for uc in usecases:
        p = folder / f"{uc}.txt"
        if p.is_file():
            found[uc] = contract_report(p.read_text(encoding="utf-8-sig")) | {"file": p.name,
                                                                               "mtime": p.stat().st_mtime}
    return {"usecases": found,
            "summary": ", ".join(f"{uc} {'PASSED' if r['passed'] else 'FAILED'}" for uc, r in found.items()),
            "all_passed": bool(found) and all(r["passed"] for r in found.values())}


def run_all_lines(lines: list[str]) -> dict:
    """What run_all.py printed: one line per use case, plus failures and errors."""
    ucs, failures, error = {}, "", ""
    for raw in lines:
        line = raw.strip()
        m = UC_LINE.match(line)
        if m:
            ucs[m.group(1)] = {"columns": _literal(m.group(2)), "chains": _literal(m.group(3)),
                               "model_calls": int(m.group(4))}
        elif line.startswith("MODEL FAILURES"):
            failures = line.split(":", 1)[1].strip() if ":" in line else line
        elif line.startswith(("RUN ERROR:", "LOADER ERROR:", "CONTRACT ERROR:")):
            error = line.split(":", 1)[1].strip()
    return {"usecases": ucs, "model_failures": failures, "error": error}


def _test_file(root: pathlib.Path, classname: str) -> str:
    parts = classname.split(".")
    for k in range(len(parts), 0, -1):
        cand = "/".join(parts[:k]) + ".py"
        if (root / cand).is_file():
            return cand
    return "/".join(parts) + ".py"


def junit(xml_path: pathlib.Path, root: pathlib.Path, scope: str) -> dict:
    """pytest --junitxml -> totals and one group per test file."""
    tree = ET.parse(xml_path)
    files: dict[str, dict] = {}
    duration = 0.0
    for suite in tree.iter("testsuite"):
        duration += float(suite.get("time") or 0)
    for tc in tree.iter("testcase"):
        fname = _test_file(root, tc.get("classname") or "")
        cls = (tc.get("classname") or "").rsplit(".", 1)[-1]
        name = tc.get("name") or ""
        if cls and cls[0].isupper():
            name = f"{cls}::{name}"
        status, message, detail = "passed", "", ""
        for child in tc:
            if child.tag in ("failure", "error"):
                status = "failed" if child.tag == "failure" else "error"
                message = (child.get("message") or "").strip()[:500]
                detail = (child.text or "").strip()[-4000:]
            elif child.tag == "skipped":
                status, message = "skipped", (child.get("message") or "").strip()[:500]
        g = files.setdefault(fname, {"file": fname, "total": 0, "passed": 0, "failed": 0, "errors": 0,
                                     "skipped": 0, "tests": []})
        g["total"] += 1
        g[{"passed": "passed", "failed": "failed", "error": "errors", "skipped": "skipped"}[status]] += 1
        g["tests"].append({"name": name, "status": status, "message": message, "detail": detail,
                           "time": round(float(tc.get("time") or 0), 3)})
    groups = sorted(files.values(), key=lambda g: g["file"])
    tot = {k: sum(g[k] for g in groups) for k in ("total", "passed", "failed", "errors", "skipped")}
    return {"ran": True, "path": scope, "duration": round(duration, 2), "total": tot["total"],
            "passed_count": tot["passed"], "failed_count": tot["failed"], "errors_count": tot["errors"],
            "skipped_count": tot["skipped"],
            # the agents unlock only on a full, clean run of the whole suite
            "passed": scope == "tests" and tot["total"] > 0 and tot["failed"] == 0 and tot["errors"] == 0,
            "files": groups}


def first_error(lines: list[str], prefixes: tuple[str, ...]) -> Optional[str]:
    for line in lines:
        s = line.strip()
        if s.startswith(prefixes):
            return s
    return None
