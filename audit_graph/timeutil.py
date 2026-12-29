"""Compare CloudTrail and Config timestamps as real times."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def parse_time(value: Any) -> datetime | None:
    """Parse CloudTrail `...Z` and Config `....000Z` timestamps."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def time_sort_key(value: Any) -> tuple[int, datetime, str]:
    """Sort key that orders parseable timestamps by instant, not spelling."""
    text = "" if value is None else str(value)
    parsed = parse_time(text)
    if parsed is None:
        return (1, datetime.min.replace(tzinfo=timezone.utc), text)
    return (0, parsed, text)


def compare_time(left: Any, right: Any) -> int:
    """Return -1, 0, or 1 for two timestamps."""
    left_time = parse_time(left)
    right_time = parse_time(right)
    if left_time and right_time:
        if left_time < right_time:
            return -1
        if left_time > right_time:
            return 1
        return 0
    left_key = time_sort_key(left)
    right_key = time_sort_key(right)
    if left_key < right_key:
        return -1
    if left_key > right_key:
        return 1
    return 0


def in_range(timestamp: str, start: str = "", end: str = "") -> bool:
    """True when timestamp falls inside the optional start/end window."""
    if not timestamp:
        return True
    stamp = parse_time(timestamp)
    if start:
        start_time = parse_time(start)
        if stamp and start_time:
            if stamp < start_time:
                return False
        elif timestamp < start:
            return False
    if end:
        end_time = parse_time(end)
        if stamp and end_time:
            if stamp > end_time:
                return False
        elif timestamp > end:
            return False
    return True
