"""Before-and-after diffs between Config snapshots."""

from __future__ import annotations

import json
from typing import Any


def annotate_history(versions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach the diff from the previous snapshot to each history item."""
    annotated = []
    previous = None
    for item in versions:
        current = dict(item)
        current["changes"] = diff_snapshots(
            previous["snapshot"] if previous else None,
            current.get("snapshot") or {},
        )
        annotated.append(current)
        previous = current
    return annotated


def diff_snapshots(
    before: dict[str, Any] | None, after: dict[str, Any] | None
) -> list[dict[str, Any]]:
    before = before or {}
    after = after or {}
    changes = _diff_values(
        before.get("configuration") or {},
        after.get("configuration") or {},
        "configuration",
    )
    changes.extend(
        _diff_values(before.get("tags") or {}, after.get("tags") or {}, "tags")
    )
    if (before.get("configState") or "") != (after.get("configState") or ""):
        changes.append(
            {
                "path": "configState",
                "change": "changed" if before else "added",
                "before": before.get("configState"),
                "after": after.get("configState"),
            }
        )
    return changes


def _diff_values(before: Any, after: Any, path: str) -> list[dict[str, Any]]:
    if before == after:
        return []
    if isinstance(before, dict) and isinstance(after, dict):
        changes = []
        for key in sorted(set(before) | set(after)):
            child = f"{path}.{key}" if path else str(key)
            if key not in before:
                changes.append(
                    {"path": child, "change": "added", "before": None, "after": after[key]}
                )
            elif key not in after:
                changes.append(
                    {
                        "path": child,
                        "change": "removed",
                        "before": before[key],
                        "after": None,
                    }
                )
            else:
                changes.extend(_diff_values(before[key], after[key], child))
        return changes
    if _stable(before) != _stable(after):
        kind = "added" if before in (None, {}, []) else "changed"
        if after in (None, {}, []):
            kind = "removed"
        return [{"path": path, "change": kind, "before": before, "after": after}]
    return []


def _stable(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except TypeError:
        return str(value)
