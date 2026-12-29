"""Decide which notifications and events should enter the graph."""

from __future__ import annotations

import re
from typing import Any

CLOUDTRAIL_LOG_RE = re.compile(
    r"(^|/)AWSLogs/\d{12}/CloudTrail/[^/]+/\d{4}/\d{2}/\d{2}/.+\.json\.gz$"
)
DIGEST_RE = re.compile(r"/CloudTrail-Digest/")

READ_ONLY_PREFIXES = (
    "Describe",
    "List",
    "Get",
    "Head",
    "Lookup",
    "Search",
    "BatchGet",
    "Select",
)

READ_ONLY_NAMES = {
    "AssumeRole",  # session creation is noisy; the subsequent calls remain
    "Decrypt",
    "GenerateDataKey",
    "Encrypt",
}


def is_s3_test_event(payload: dict[str, Any] | None) -> bool:
    if not isinstance(payload, dict):
        return False
    if payload.get("Event") == "s3:TestEvent":
        return True
    records = payload.get("Records")
    if isinstance(records, list) and records:
        first = records[0] if isinstance(records[0], dict) else {}
        return first.get("eventName") == "s3:TestEvent" or first.get("Event") == "s3:TestEvent"
    return False


def is_cloudtrail_log_key(key: str) -> bool:
    if not key or DIGEST_RE.search(key):
        return False
    return bool(CLOUDTRAIL_LOG_RE.search(key))


def is_read_only_event(event: dict[str, Any]) -> bool:
    if event.get("readOnly") is True:
        return True
    if event.get("managementEvent") is False and event.get("eventCategory") == "Data":
        # Data events are out of scope for this PoC unless they mutate.
        name = event.get("eventName") or ""
        return name.startswith(READ_ONLY_PREFIXES) or name in READ_ONLY_NAMES
    name = event.get("eventName") or ""
    if name in READ_ONLY_NAMES:
        return True
    return name.startswith(READ_ONLY_PREFIXES)


def is_malformed_cloudtrail_event(event: Any) -> bool:
    if not isinstance(event, dict):
        return True
    if not event.get("eventName") or not event.get("eventTime"):
        return True
    return False
