"""
Prove that nothing outside team3/ changed (stands in for `git diff --stat -- . ':!team3'`
until the work is on a git branch).

    python tools/untouched.py snapshot evidence/repo_now.sha256
    python tools/untouched.py compare  evidence/repo_before.sha256

The snapshot format is `sha256sum` output (`<hash>  ./<path>`), so the Phase 0
baseline taken with sha256sum compares directly. Read-only on the repository.
"""

from __future__ import annotations

import hashlib
import pathlib
import sys

TEAM3 = pathlib.Path(__file__).resolve().parents[1]
REPO = TEAM3.parent


def snapshot() -> dict[str, str]:
    out = {}
    for p in sorted(REPO.rglob("*")):
        if p.is_file() and TEAM3 not in p.parents:
            out["./" + p.relative_to(REPO).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def read(path: pathlib.Path) -> dict[str, str]:
    rows = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            h, name = line.split(None, 1)
            rows[name.lstrip("*")] = h
    return rows


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] not in ("snapshot", "compare"):
        print(__doc__)
        return 2
    path = pathlib.Path(argv[1])
    now = snapshot()
    if argv[0] == "snapshot":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"{h}  {n}\n" for n, h in now.items()), encoding="utf-8", newline="\n")
        print(f"snapshot of {len(now)} files outside team3/ -> {path}")
        return 0
    before = read(path)
    added = sorted(set(now) - set(before))
    removed = sorted(set(before) - set(now))
    changed = sorted(n for n in set(now) & set(before) if now[n] != before[n])
    for label, names in (("ADDED", added), ("REMOVED", removed), ("CHANGED", changed)):
        for n in names:
            print(f"{label}: {n}")
    if added or removed or changed:
        print(f"CHANGES OUTSIDE team3/: {len(added)} added, {len(removed)} removed, {len(changed)} changed")
        return 1
    print(f"NO CHANGES OUTSIDE team3/ ({len(now)} files identical to {path.name})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
