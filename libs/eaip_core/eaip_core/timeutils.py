"""Timezone-aware time helpers"""

from __future__ import annotations
from datetime import datetime, timezone

__all__ = ["utcnow", "iso", "parse_iso"]


def utcnow() -> datetime:
    """Current UTC time as an aware datetime."""
    return datetime.now(timezone.utc)


def iso(dt: datetime | None) -> str:
    """ISO-8601 string; naive datetimes are assumed to be UTC."""
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def parse_iso(value: str) -> datetime | None:
    """Parse an ISO-8601 string, tolerating empty input."""
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))
