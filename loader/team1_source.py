"""
Team 1 inputs — read-only.

Two sources, same result (:class:`Team1Bundle`):

* :class:`ExportSource` — Team 1's "Option A" JSON export of one session
  (``session_<id>/item_definition.json``, ``audit_trail.json``,
  ``UC-0N/{usecase,diagrams,assets,versions}.json``). Used for the demo.
* :class:`ApiSource` — Team 1's read API (HTTP GET only):
  ``/api/v1/sessions/{id}/usecases``, ``/artefacts/{step}?usecase_id=``, ``/audit``.
* :class:`DbSource` — a Postgres copy of Team 1's database (Team 3's ``team3_demo_db``, restored
  from Team 1's dump by ``tools/demo_db.ps1``). SELECT only, inside ``BEGIN READ ONLY … ROLLBACK``,
  through ``psql`` in the container, so no driver is needed and the password stays in the container.

Approval is proven, not assumed. The ``approval_status`` stored *inside* an
artefact's content is a snapshot from creation time (it reads ``pending`` even
after approval); Team 1 records approval on the database row and in the audit
log. So every artefact must have a ``human_approval`` audit entry for its exact
type, use case and version, with no later rejection and no newer approved
version — otherwise loading stops with an error.
"""

from __future__ import annotations

import json
import pathlib
import datetime as dt
import re
import subprocess
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Optional

from .errors import LoaderError
from .ids import USECASE_RE, check_format

#: Team 1 artefact kinds -> the `artefact_type` its audit log uses.
AUDIT_TYPE = {"item_definition": "item_definition", "usecase": "usecase", "diagrams": "diagram", "assets": "asset"}
#: Team 1 API step names.
API_STEP = {"item_definition": "item_definition", "usecase": "usecase", "diagrams": "modelling", "assets": "asset"}


@dataclass
class Team1Bundle:
    source: str
    session_id: str
    item_definition: dict
    usecases: dict[str, dict]                     # uc -> {"usecase":…, "diagrams":…, "assets":…}
    versions: dict[str, dict]                     # uc -> {"item_definition":1, "usecase":1, "diagram":1, "asset":1}
    approvals: dict[str, dict] = field(default_factory=dict)  # uc -> kind -> approval facts
    audit_entries: list[dict] = field(default_factory=list)
    audit_claimed: Optional[str] = None


def _read_json(path: pathlib.Path) -> dict:
    if not path.is_file():
        raise LoaderError(f"Team 1 export: missing file {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise LoaderError(f"Team 1 export: {path} is not valid JSON ({exc})") from exc


def find_approval(entries: list[dict], kind: str, usecase_id: Optional[str], version: int, where: str) -> dict:
    """The audit evidence that this exact artefact version was approved by a human."""
    atype = AUDIT_TYPE[kind]

    def matches(e: dict) -> bool:
        d = e.get("detail") or e.get("detail_json") or {}
        return e.get("artefact_type") == atype and (usecase_id is None or d.get("usecase_id") == usecase_id)

    mine = [e for e in entries if matches(e)]
    approvals = [e for e in mine if e.get("event_type") == "human_approval"
                 and (e.get("detail") or e.get("detail_json") or {}).get("version") == version]
    if not approvals:
        raise LoaderError(f"{where}: no human_approval in Team 1's audit log for {atype} "
                          f"{usecase_id or ''} v{version} — refusing an unapproved artefact")
    approval = approvals[-1]
    newer = [e for e in mine if e.get("event_type") == "human_approval"
             and (e.get("detail") or e.get("detail_json") or {}).get("version", 0) > version]
    if newer:
        raise LoaderError(f"{where}: {atype} v{version} is stale — the audit log approves a newer version "
                          f"(seq {newer[-1].get('seq')}). Re-export from Team 1.")
    rejected_after = [e for e in mine if e.get("event_type") == "human_rejection"
                      and (e.get("seq") or 0) > (approval.get("seq") or 0)]
    if rejected_after:
        raise LoaderError(f"{where}: {atype} v{version} was rejected after approval (seq {rejected_after[-1].get('seq')})")
    return {"approved_by": approval.get("actor"), "approved_at": approval.get("created_at"),
            "audit_seq": approval.get("seq"), "artefact_db_id": approval.get("artefact_id")}


class ExportSource:
    """Team 1's Option A export folder for one session."""

    def __init__(self, session_dir: str | pathlib.Path):
        self.dir = pathlib.Path(session_dir)

    def load(self, usecase_ids: list[str]) -> Team1Bundle:
        if not self.dir.is_dir():
            raise LoaderError(f"Team 1 export folder not found: {self.dir}")
        audit = _read_json(self.dir / "audit_trail.json")
        entries = audit.get("entries")
        if not isinstance(entries, list) or not entries:
            raise LoaderError(f"{self.dir / 'audit_trail.json'}: no 'entries' list")
        item = _read_json(self.dir / "item_definition.json")
        session_id = item.get("session_id")
        if not session_id:
            raise LoaderError(f"{self.dir / 'item_definition.json'}: no session_id")

        bundle = Team1Bundle(source=f"team1-export:{self.dir}", session_id=session_id, item_definition=item,
                             usecases={}, versions={}, audit_entries=entries, audit_claimed=audit.get("audit_chain"))
        item_appr = find_approval(entries, "item_definition", None, item.get("version"), "item_definition.json")

        for uc in usecase_ids:
            check_format("use case", uc, USECASE_RE, "requested use cases")
            ucdir = self.dir / uc
            if not ucdir.is_dir():
                raise LoaderError(f"Team 1 export has no folder for {uc}: {ucdir}")
            arts = {k: _read_json(ucdir / f"{k}.json") for k in ("usecase", "diagrams", "assets")}
            v = _read_json(ucdir / "versions.json")
            for k, art in arts.items():
                if art.get("session_id") != session_id:
                    raise LoaderError(f"{ucdir / (k + '.json')}: session_id {art.get('session_id')!r} != {session_id!r}")
            if arts["usecase"].get("id") != uc:
                raise LoaderError(f"{ucdir / 'usecase.json'}: id {arts['usecase'].get('id')!r} != folder {uc}")
            for k in ("diagrams", "assets"):
                if arts[k].get("usecase_id") != uc:
                    raise LoaderError(f"{ucdir / (k + '.json')}: usecase_id {arts[k].get('usecase_id')!r} != {uc}")
            versions = {"item_definition": item.get("version"), "usecase": arts["usecase"].get("version"),
                        "diagram": arts["diagrams"].get("version"), "asset": arts["assets"].get("version")}
            declared = {k: v.get(k) for k in versions}
            if declared != versions:
                raise LoaderError(f"{ucdir / 'versions.json'}: declares {declared} but the artefacts are {versions}")
            bundle.usecases[uc] = arts
            bundle.versions[uc] = versions
            bundle.approvals[uc] = {"item_definition": item_appr} | {
                k: find_approval(entries, k, uc, arts[k].get("version"), f"{uc}/{k}.json") for k in arts}
        return bundle


class ApiSource:
    """Team 1's read API. GET only; ``fetch`` is injectable for tests."""

    def __init__(self, base_url: str, session_id: str, fetch: Optional[Callable[[str], dict]] = None,
                 timeout: float = 30.0):
        self.base = base_url.rstrip("/")
        self.session_id = session_id
        self.timeout = timeout
        self._fetch = fetch or self._http_get

    def _http_get(self, url: str) -> dict:
        req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 (local API)
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise LoaderError(f"Team 1 API GET {url} failed: {exc}") from exc

    def _url(self, path: str, **query) -> str:
        q = {k: v for k, v in query.items() if v is not None}
        sid = urllib.parse.quote(self.session_id)
        return f"{self.base}/api/v1/sessions/{sid}{path}" + (f"?{urllib.parse.urlencode(q)}" if q else "")

    def _approved_content(self, kind: str, usecase_id: Optional[str]) -> dict:
        payload = self._fetch(self._url(f"/artefacts/{API_STEP[kind]}", usecase_id=usecase_id))
        art = payload.get("artefact") or {}
        # This route returns the newest artefact of ANY status; only an approved one is accepted.
        if art.get("approval_status") != "approved":
            raise LoaderError(f"Team 1 API: newest {kind} for {usecase_id or 'session'} is "
                              f"{art.get('approval_status')!r}, not approved — approve it in Team 1 first")
        content = dict(art.get("content") or {})
        content.setdefault("version", art.get("version"))
        return content

    def load(self, usecase_ids: list[str]) -> Team1Bundle:
        audit = self._fetch(self._url("/audit"))
        entries = audit.get("entries") or []
        item = self._approved_content("item_definition", None)
        bundle = Team1Bundle(source=f"team1-api:{self.base}", session_id=self.session_id, item_definition=item,
                             usecases={}, versions={}, audit_entries=entries,
                             audit_claimed=(audit.get("verification") or {}).get("summary"))
        item_appr = find_approval(entries, "item_definition", None, item.get("version"), "API item_definition")
        for uc in usecase_ids:
            check_format("use case", uc, USECASE_RE, "requested use cases")
            arts = {k: self._approved_content(k, uc) for k in ("usecase", "diagrams", "assets")}
            bundle.usecases[uc] = arts
            bundle.versions[uc] = {"item_definition": item.get("version"), "usecase": arts["usecase"].get("version"),
                                   "diagram": arts["diagrams"].get("version"), "asset": arts["assets"].get("version")}
            bundle.approvals[uc] = {"item_definition": item_appr} | {
                k: find_approval(entries, k, uc, arts[k].get("version"), f"API {uc}/{k}") for k in arts}
        return bundle


#: Team 1 artefact kinds -> their table.
DB_TABLE = {"item_definition": "item_definition_artefacts", "usecase": "usecase_artefacts",
            "diagrams": "diagram_artefacts", "assets": "asset_artefacts"}
_SAFE = re.compile(r"^[A-Za-z0-9_.:-]+$")


class DbSource:
    """
    Team 1's tables in a Postgres container. Reads the newest APPROVED row of each artefact and the
    session's audit log; returns exactly what the export has (the export is these rows' content_json).
    ``query`` is injectable for tests: it takes SQL and returns the parsed JSON of its single result.
    """

    def __init__(self, container: str, session_id: str, query: Optional[Callable[[str], object]] = None,
                 timeout: float = 60.0):
        for name, value in (("container", container), ("session_id", session_id)):
            if not _SAFE.match(str(value or "")):
                raise LoaderError(f"team1.{name} {value!r} has characters that are not allowed")
        self.container, self.session_id, self.timeout = container, session_id, timeout
        self._query = query or self._psql

    def _psql(self, sql: str):
        cmd = ["docker", "exec", "-i", self.container, "sh", "-c",
               'psql -X -q -At -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"']
        script = f"SET TimeZone = 'UTC';\nBEGIN READ ONLY;\n{sql};\nROLLBACK;\n"
        try:
            r = subprocess.run(cmd, input=script, capture_output=True, text=True, encoding="utf-8",
                               timeout=self.timeout)
        except FileNotFoundError as exc:
            raise LoaderError("Team 1 database: docker is not installed or not on PATH") from exc
        except subprocess.TimeoutExpired as exc:
            raise LoaderError(f"Team 1 database: query timed out after {self.timeout:.0f} s") from exc
        if r.returncode != 0:
            err = (r.stderr or "").strip().splitlines()
            raise LoaderError(f"Team 1 database ({self.container}): {err[-1] if err else 'psql failed'} — "
                              "is it running? powershell -File tools\\demo_db.ps1 start")
        out = r.stdout.strip()
        return json.loads(out) if out else None

    def _approved_row(self, kind: str, usecase_id: Optional[str]) -> dict:
        uc_filter = "" if usecase_id is None else f" AND usecase_id = '{usecase_id}'"
        row = self._query(
            f"SELECT row_to_json(t) FROM (SELECT version, content_json, approved_by, approved_at, id "
            f"FROM {DB_TABLE[kind]} WHERE session_id = '{self.session_id}'{uc_filter} "
            f"AND approval_status = 'approved' ORDER BY version DESC LIMIT 1) t")
        if not row:
            raise LoaderError(f"Team 1 database: no approved {kind} for {usecase_id or 'the session'} in "
                              f"session {self.session_id}")
        content = dict(row.get("content_json") or {})
        if content.get("version") != row.get("version"):
            raise LoaderError(f"Team 1 database: {kind} {usecase_id or ''} row is v{row.get('version')} but its "
                              f"content says v{content.get('version')}")
        return content

    def load(self, usecase_ids: list[str]) -> Team1Bundle:
        if not self._query(f"SELECT to_json(count(*)) FROM tara_sessions WHERE id = '{self.session_id}'"):
            raise LoaderError(f"Team 1 database ({self.container}): no session {self.session_id}")
        rows = self._query(
            "SELECT coalesce(json_agg(row_to_json(a) ORDER BY seq), '[]'::json) FROM (SELECT seq, id, "
            "event_type, actor, artefact_type, artefact_id, detail_json AS detail, llm_provider, llm_model, "
            "prompt_template_v, prev_hash, entry_hash, created_at FROM audit_log "
            f"WHERE session_id = '{self.session_id}') a") or []
        if not rows:
            raise LoaderError(f"Team 1 database: session {self.session_id} has no audit entries")
        for e in rows:   # Postgres trims trailing microsecond zeros; write them the way Team 1's export does
            if isinstance(e.get("created_at"), str):
                e["created_at"] = dt.datetime.fromisoformat(e["created_at"]).isoformat()
        item = self._approved_row("item_definition", None)
        bundle = Team1Bundle(source=f"team1-db:{self.container}", session_id=self.session_id, item_definition=item,
                             usecases={}, versions={}, audit_entries=rows, audit_claimed=None)
        item_appr = find_approval(rows, "item_definition", None, item.get("version"), "db item_definition")
        for uc in usecase_ids:
            check_format("use case", uc, USECASE_RE, "requested use cases")
            arts = {k: self._approved_row(k, uc) for k in ("usecase", "diagrams", "assets")}
            if arts["usecase"].get("id") != uc:
                raise LoaderError(f"Team 1 database: use case row for {uc} has id {arts['usecase'].get('id')!r}")
            bundle.usecases[uc] = arts
            bundle.versions[uc] = {"item_definition": item.get("version"), "usecase": arts["usecase"].get("version"),
                                   "diagram": arts["diagrams"].get("version"), "asset": arts["assets"].get("version")}
            bundle.approvals[uc] = {"item_definition": item_appr} | {
                k: find_approval(rows, k, uc, arts[k].get("version"), f"db {uc}/{k}") for k in arts}
        return bundle
