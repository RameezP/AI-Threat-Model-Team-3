"""
Freeze the knowledge-base context the Requirements Agent gives the model.

    python tools/export_kb.py                 # reads Team 1's running database
    python tools/export_kb.py --container threat_postgres

For every attack pattern the approved threats cite (ATT&CK technique, CAPEC
pattern, Team 2 STRIDE seed), this writes `data/kb/kb_snapshot.json` with:

  * the pattern itself: name, description, and for CAPEC its prerequisites and consequences;
  * the official ATT&CK mitigations for it, through the KB's own links
    (technique <- mitigates <- mitigation; CAPEC -> taxonomy-mapping -> technique;
    a sub-technique with none of its own inherits its parent's);
  * the KB release each entry came from, and a SHA-256 over the entries.

Team 1's database is READ-ONLY for Team 3: every query runs inside
`BEGIN READ ONLY`, through `psql` in Team 1's own container, with the
credentials that container already has. Nothing is printed but counts.

The snapshot is committed with the other inputs under data/, so a fresh clone
(and a teammate without Team 1's database) runs with the same KB context.
Re-run this after Team 1 re-imports the KB, or when the threats change.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys
from datetime import datetime, timezone

TEAM3 = pathlib.Path(__file__).resolve().parents[1]
ID_OK = re.compile(r"^[A-Za-z&]+[-A-Za-z0-9.&]*$")
#: Team 2's STRIDE seed patterns are not in Team 1's database.
_SEED = pathlib.Path("trc_agents", "kb", "data", "stride_seed.json")
STRIDE_SEED = next((p for p in (TEAM3.parent / _SEED, TEAM3.parent / "ai-threat-modelling-main" / _SEED)
                    if p.is_file()), TEAM3.parent / _SEED)
KEEP_META = {"CAPEC": ("prerequisites", "consequences", "likelihood", "typical_severity"),
             "ATT&CK": ("tactics", "platforms", "domains")}


class ExportError(RuntimeError):
    pass


def _sql_ids(ids) -> str:
    bad = [i for i in ids if not ID_OK.match(i)]
    if bad:
        raise ExportError(f"refusing odd ids {bad}")
    return "ARRAY[" + ",".join("'" + i + "'" for i in sorted(ids)) + "]::text[]" if ids else "ARRAY[]::text[]"


def query(container: str, select: str):
    """One SELECT returning one JSON value, in a read-only transaction."""
    sql = f"BEGIN READ ONLY;\nSELECT coalesce(({select}), 'null'::json);\nROLLBACK;\n"
    cmd = ["docker", "exec", "-i", container, "sh", "-c",
           'psql -X -q -At -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"']
    try:
        out = subprocess.run(cmd, input=sql, capture_output=True, text=True, encoding="utf-8", timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ExportError(f"cannot run psql in container {container!r}: {exc}") from exc
    if out.returncode != 0:
        raise ExportError(f"query failed: {out.stderr.strip()[:300]}")
    lines = [ln for ln in out.stdout.splitlines() if ln.strip()]
    return json.loads(lines[-1])


def clean(text: str) -> str:
    """Drop ATT&CK's markdown links and (Citation: …) markers; keep the words."""
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\s+", " ", text).strip()


def cited_ids(config: dict, input_root: pathlib.Path) -> set[str]:
    ids = set()
    for uc in config["usecases"]:
        f = input_root / uc / "threats.json"
        if not f.is_file():
            raise ExportError(f"{f} is missing: run `python -m loader` first")
        for t in json.loads(f.read_text(encoding="utf-8")).get("threats", []):
            for ref in t.get("references") or []:
                if ref.get("reference_id"):
                    ids.add(ref["reference_id"])
    return ids


def export(container: str, ids: set[str]) -> dict:
    act = "(SELECT id FROM kb_releases WHERE active)"
    entry_json = ("json_build_object('family',e.family,'id',e.external_id,'kind',e.kind,'name',e.name,"
                  "'description',e.description,'url',e.url,'status',e.status,'release',e.release_id,"
                  "'meta',e.metadata_json)")

    def entries(want: set[str]) -> dict:
        rows = query(container, f"SELECT json_agg({entry_json}) FROM kb_entries e "
                                f"WHERE e.release_id IN {act} AND e.external_id = ANY({_sql_ids(want)})") or []
        return {r["id"]: r for r in rows}

    def links(relation: str, *, src: set[str] | None = None, dst: set[str] | None = None) -> list[dict]:
        cond = f"r.from_id = ANY({_sql_ids(src)})" if src is not None else f"r.to_id = ANY({_sql_ids(dst)})"
        return query(container, "SELECT json_agg(json_build_object('from',r.from_id,'to',r.to_id)) "
                                f"FROM kb_relationships r WHERE r.release_id IN {act} "
                                f"AND r.relation = '{relation}' AND {cond}") or []

    releases = query(container, "SELECT json_agg(json_build_object('id',id,'family',family,'version',version,"
                                "'released',released,'attribution',attribution,'license_url',license_url)) "
                                "FROM kb_releases WHERE active") or []
    found = entries(ids)

    # CAPEC -> ATT&CK techniques (taxonomy mapping) and CWE weaknesses
    capec = {i for i, e in found.items() if e["family"] == "CAPEC"}
    capec_attack: dict[str, list[str]] = {}
    capec_cwe: dict[str, list[str]] = {}
    for ln in links("taxonomy-mapping", src=capec):
        capec_attack.setdefault(ln["from"], []).append(ln["to"])
    for ln in links("related-weakness", src=capec):
        capec_cwe.setdefault(ln["from"], []).append(ln["to"])

    techniques = {i for i, e in found.items() if e["family"] == "ATT&CK"} | {t for v in capec_attack.values() for t in v}
    parent = {ln["from"]: ln["to"] for ln in links("subtechnique-of", src=techniques)}
    mitigated_by: dict[str, list[str]] = {}
    for ln in links("mitigates", dst=techniques | set(parent.values())):
        mitigated_by.setdefault(ln["to"], []).append(ln["from"])

    extra = entries((techniques - set(found)) | {m for v in mitigated_by.values() for m in v} | set(parent.values()))
    every = found | extra

    def brief(e: dict) -> dict:
        return {"id": e["id"], "family": e["family"], "name": e["name"], "description": clean(e["description"]),
                "url": e.get("url"), "release": e["release"]}

    def mitigations_for(tech: str) -> tuple[list[str], str]:
        own = sorted(set(mitigated_by.get(tech, [])))
        if own:
            return own, tech
        p = parent.get(tech)
        return (sorted(set(mitigated_by.get(p, []))), p) if p else ([], tech)

    patterns = {}
    for pid in sorted(ids):
        e = found.get(pid)
        if e is None:
            patterns[pid] = {"id": pid, "missing": True}
            continue
        p = brief(e)
        meta = e.get("meta") or {}
        p["details"] = {k: meta[k] for k in KEEP_META.get(e["family"], ()) if meta.get(k)}
        via = [pid] if e["family"] == "ATT&CK" else sorted(capec_attack.get(pid, []))
        p["related_attack"] = via if e["family"] == "CAPEC" else []
        p["related_cwe"] = sorted(capec_cwe.get(pid, []))
        mits, notes = [], []
        for tech in via:
            ms, source = mitigations_for(tech)
            if source != tech and ms:
                notes.append(f"{tech} has no mitigations of its own; using its parent {source}")
            mits += [m for m in ms if m not in mits]
        p["mitigations"] = [brief(every[m]) for m in mits if m in every]
        p["mitigation_note"] = "; ".join(notes)
        patterns[pid] = p

    # Team 2's STRIDE seed patterns (no mitigations in the seed)
    if STRIDE_SEED.is_file():
        for s in json.loads(STRIDE_SEED.read_text(encoding="utf-8")):
            if s.get("pattern_id") in ids:
                patterns[s["pattern_id"]] = {"id": s["pattern_id"], "family": "STRIDE", "name": s.get("title"),
                                             "description": clean(s.get("description", "")), "url": None,
                                             "release": "team2-stride-seed", "details": {}, "related_attack": [],
                                             "related_cwe": [], "mitigations": [], "mitigation_note": ""}

    body = json.dumps(patterns, sort_keys=True, ensure_ascii=False)
    return {
        "_about": "Knowledge-base context for the Requirements Agent, frozen from Team 1's KB (read-only). "
                  "Regenerate with `python tools/export_kb.py`.",
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "releases": releases,
        "patterns_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
        "patterns": patterns,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[1].strip())
    ap.add_argument("--config", default=str(TEAM3 / "sources.json"))
    ap.add_argument("--container", default="threat_postgres", help="Team 1's Postgres container")
    ap.add_argument("--out", default=str(TEAM3 / "data" / "kb" / "kb_snapshot.json"))
    a = ap.parse_args(argv)
    cfg_path = pathlib.Path(a.config)
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    try:
        ids = cited_ids(cfg, cfg_path.parent / cfg["output_root"])
        snap = export(a.container, ids)
    except ExportError as exc:
        print(f"EXPORT ERROR: {exc}", file=sys.stderr)
        return 2
    out = pathlib.Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(snap, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    pats = snap["patterns"]
    missing = sorted(p for p, v in pats.items() if v.get("missing"))
    print(f"{len(pats)} cited pattern(s); {sum(len(v.get('mitigations', [])) for v in pats.values())} mitigation link(s); "
          f"not in the KB: {missing or 'none'}")
    for r in snap["releases"]:
        print(f"  release {r['family']} {r['version']} ({r['released']})")
    print(f"-> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
