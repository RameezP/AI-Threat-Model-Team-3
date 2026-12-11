"""
SHIM — a copy of Team 1's `app/core/clock.py`. Do not edit.
At integration this file is deleted and Team 1's real module is used.

Every timestamp in the system is timezone-aware UTC: it is part of an audit
trail that has to hold up as CRA compliance evidence.
"""

from __future__ import annotations

from datetime import datetime, timezone


def utcnow() -> datetime:
    """Timezone-aware current UTC time."""
    return datetime.now(timezone.utc)


def isoformat(value: datetime | None) -> str | None:
    """ISO-8601 string, or None. Naive values are assumed to be UTC."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()
