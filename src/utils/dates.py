"""Provider timestamps: strict parsing, one output format, and readable ages."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

_ISO_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}:\d{2})(?:\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})?)?"
)
_EARLIEST = datetime(1990, 1, 1, tzinfo=timezone.utc)
_CLOCK_TOLERANCE = timedelta(days=1)


def parse_timestamp(value: Any) -> Optional[datetime]:
    """Read a Unix time or ISO 8601 text; text without an offset is UTC."""
    try:
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            return datetime.fromtimestamp(value, timezone.utc)
        match = _ISO_RE.fullmatch(value) if isinstance(value, str) and len(value) <= 64 else None
        if match is None:
            return None
        day, clock, offset = match.groups()
        offset = "+0000" if offset in (None, "Z") else offset.replace(":", "")
        return datetime.strptime(
            f"{day}T{clock or '00:00:00'}{offset}", "%Y-%m-%dT%H:%M:%S%z"
        ).astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def api_timestamp(value: Any) -> Optional[str]:
    """Return a provider time as "2026-12-31T16:33:40Z", or None if implausible."""
    parsed = parse_timestamp(value)
    if parsed is None or not _EARLIEST <= parsed <= datetime.now(timezone.utc) + _CLOCK_TOLERANCE:
        return None
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ")


def age_in_days(value: Any, now: Optional[datetime] = None) -> Optional[int]:
    """Calendar days (UTC, as dates are shown) since a timestamp, never negative."""
    parsed = parse_timestamp(value)
    if parsed is None:
        return None
    return max(0, ((now or datetime.now(timezone.utc)).date() - parsed.date()).days)


def age_text(days: int) -> str:
    if days == 0:
        return "today"
    if days < 60:
        return f"{days} day{'s' if days != 1 else ''} ago"
    if days < 730:
        return f"{days // 30} months ago"
    return f"{days // 365} years ago"
