"""
Identifier rules.

IDs repeat across use cases (``AS-1`` and ``T1`` exist in every use case), so
every record is keyed by ``(usecase_id, id)``. In the written files the
original ``id`` is kept unchanged (the agents and the SRS use it) and a
qualified ``qid`` such as ``UC-01/AS-1`` is added next to it.
"""

from __future__ import annotations

import re

from .errors import LoaderError

USECASE_RE = re.compile(r"^UC-\d{2}$")
ASSET_RE = re.compile(r"^AS-\d+$")
THREAT_RE = re.compile(r"^T\d+$")


def qid(usecase_id: str, local_id: str) -> str:
    """``("UC-01", "AS-1") -> "UC-01/AS-1"``."""
    return f"{usecase_id}/{local_id}"


def check_format(kind: str, value: object, pattern: re.Pattern, where: str) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        raise LoaderError(f"{where}: {kind} id {value!r} does not match the SRS format {pattern.pattern}")
    return value


def check_unique(ids: list[str], what: str, where: str) -> None:
    seen, dupes = set(), set()
    for i in ids:
        (dupes if i in seen else seen).add(i)
    if dupes:
        raise LoaderError(f"{where}: duplicate {what} id(s) {sorted(dupes)}")
