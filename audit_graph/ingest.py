"""Idempotent CloudTrail and Config ingestion."""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
from io import BytesIO
from pathlib import Path
from typing import Any, Iterable

from audit_graph.filters import (
    is_cloudtrail_log_key,
    is_malformed_cloudtrail_event,
    is_read_only_event,
    is_s3_test_event,
)
from audit_graph.identity import canonical_principal, normalize_s3_key
from audit_graph.resources import (
    extract_cloudtrail_resources,
    is_sensitive_event,
    parse_config_item,
    related_resource_from_config,
    relationship_label,
)
from audit_graph.store import GraphStore

logger = logging.getLogger(__name__)

MAX_SUMMARY_CHARS = 1500
MAX_COMPRESSED_BYTES = 20 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 20 * 1024 * 1024


def ingest_cloudtrail_event(
    store: GraphStore,
    event: dict[str, Any],
    include_read_only: bool = False,
) -> str:
    """Ingest one CloudTrail event. Returns stored, duplicate, skipped, or malformed."""
    if is_malformed_cloudtrail_event(event):
        return "malformed"

    event_id = _event_id(event)
    if not store.mark_processed(f"ct:{event_id}"):
        return "duplicate"

    if is_read_only_event(event) and not include_read_only:
        return "skipped"

    principal = canonical_principal(event.get("userIdentity"))
    event_time = event.get("eventTime") or ""
    event_name = event.get("eventName") or ""
    error_code = event.get("errorCode") or ""
    resources = extract_cloudtrail_resources(event)
    resource_types = [item["resourceType"] for item in resources]
    action_id = f"action:{event_id}"

    store.upsert_node(
        principal["id"],
        "Principal",
        principal["name"],
        {
            "type": principal["type"],
            "arn": principal["arn"],
            "roleArn": principal.get("roleArn") or "",
            "accountId": principal.get("accountId") or "",
        },
        event_time,
    )
    store.upsert_node(
        action_id,
        "Action",
        event_name,
        {
            "eventId": event_id,
            "eventName": event_name,
            "eventTime": event_time,
            "eventSource": event.get("eventSource") or "",
            "awsRegion": event.get("awsRegion") or "",
            "sourceIPAddress": event.get("sourceIPAddress") or "",
            "userAgent": _clip(event.get("userAgent") or "", 180),
            "errorCode": error_code,
            "errorMessage": _clip(event.get("errorMessage") or "", 300),
            "readOnly": bool(event.get("readOnly")),
            "outcome": "failed" if error_code else "succeeded",
            "principalId": principal["id"],
            "principalName": principal["name"],
            "requestSummary": _summary(event.get("requestParameters")),
            "sensitive": is_sensitive_event(event_name, resource_types),
        },
        event_time,
    )
    store.upsert_edge(
        principal["id"],
        action_id,
        "PERFORMED",
        {"eventId": event_id},
        event_time,
    )

    if principal.get("roleArn"):
        role_id = principal["roleArn"]
        store.upsert_node(
            role_id,
            "Resource",
            principal["name"],
            {
                "arn": role_id,
                "resourceId": principal["name"],
                "resourceType": "AWS::IAM::Role",
                "name": principal["name"],
                "accountId": principal.get("accountId") or "",
                "region": "global",
            },
            event_time,
        )
        store.alias(principal["name"], role_id)
        store.alias(role_id, role_id)
        store.upsert_edge(
            principal["id"],
            role_id,
            "ASSUMED_ROLE",
            {},
            event_time,
        )

    for resource in resources:
        _upsert_resource(store, resource, event_time)
        store.upsert_edge(
            action_id,
            resource["id"],
            "ACTED_ON",
            {"eventId": event_id, "outcome": "failed" if error_code else "succeeded"},
            event_time,
        )
        if not error_code and _created_resource(event_name, resource):
            store.upsert_edge(
                principal["id"],
                resource["id"],
                "CREATED",
                {"eventId": event_id, "eventName": event_name},
                event_time,
            )

    _link_related_from_event(store, event, resources, event_time, failed=bool(error_code))
    return "stored"


def ingest_config_item(store: GraphStore, raw_item: dict[str, Any]) -> str:
    record = parse_config_item(raw_item)
    if not record:
        return "malformed"

    capture_time = record.get("captureTime") or ""
    status = record.get("configState") or "OK"
    version_key = f"cfg:{record['id']}:{capture_time}:{status}"
    if capture_time and not store.mark_processed(version_key):
        return "duplicate"

    _upsert_resource(
        store,
        record,
        capture_time,
        extra={
            "configuration": record.get("configuration") or {},
            "tags": record.get("tags") or {},
            "configState": status,
            "deleted": status in ("ResourceDeleted", "ResourceDeletedNotRecorded"),
        },
    )
    snapshot = {
        "resourceType": record["resourceType"],
        "name": record["name"],
        "configState": status,
        "configuration": _compact_configuration(record.get("configuration") or {}),
        "tags": record.get("tags") or {},
        "relationships": [
            {
                "name": relationship_label(rel),
                "resourceId": rel.get("resourceId"),
                "resourceType": rel.get("resourceType"),
            }
            for rel in record.get("relationships") or []
            if isinstance(rel, dict)
        ],
    }
    if capture_time:
        store.add_version(record["id"], capture_time, status, snapshot)

    for relationship in record.get("relationships") or []:
        related = related_resource_from_config(
            relationship, record.get("accountId") or "", record.get("region") or ""
        )
        if not related:
            continue
        related_id = store.resolve_alias(related["resourceId"]) or related["id"]
        if related_id != related["id"]:
            related["id"] = related_id
            related["arn"] = related_id
        _upsert_resource(store, related, capture_time)
        store.upsert_edge(
            record["id"],
            related["id"],
            relationship_label(relationship),
            {"source": "config"},
            capture_time,
        )
    return "stored"


def ingest_cloudtrail_bytes(
    store: GraphStore,
    payload: bytes,
    include_read_only: bool = False,
) -> dict[str, int]:
    return ingest_log_bytes(store, payload, include_read_only=include_read_only)


def ingest_log_bytes(
    store: GraphStore,
    payload: bytes,
    include_read_only: bool = False,
) -> dict[str, int]:
    """Ingest a CloudTrail log, Config snapshot, or Config history file."""
    counts = _empty_counts()
    try:
        data = _decode_cloudtrail_payload(payload)
    except PayloadTooLarge:
        counts["oversized"] += 1
        return counts
    if data is None:
        counts["malformed"] += 1
        return counts
    return ingest_log_payload(store, data, include_read_only=include_read_only)


def ingest_log_payload(
    store: GraphStore,
    payload: Any,
    include_read_only: bool = False,
) -> dict[str, int]:
    counts = _empty_counts()
    if is_s3_test_event(payload if isinstance(payload, dict) else None):
        counts["skipped"] += 1
        return counts
    if not isinstance(payload, dict):
        counts["malformed"] += 1
        return counts

    records = payload.get("Records")
    if isinstance(records, list):
        for event in records:
            result = ingest_cloudtrail_event(
                store, event, include_read_only=include_read_only
            )
            counts[result] = counts.get(result, 0) + 1
        return counts

    items = payload.get("configurationItems")
    if isinstance(items, list):
        for item in items:
            result = ingest_config_item(store, item if isinstance(item, dict) else {})
            counts[result] = counts.get(result, 0) + 1
        return counts

    if payload.get("detail-type") == "Config Configuration Item Change" or payload.get(
        "configurationItem"
    ):
        item = payload.get("configurationItem") or (
            payload.get("detail") or {}
        ).get("configurationItem") or payload
        result = ingest_config_item(store, item if isinstance(item, dict) else {})
        counts[result] = counts.get(result, 0) + 1
        return counts

    counts["skipped"] += 1
    return counts


OPTIONAL_SAMPLE_DIRS = {"import-example"}


MAX_REPORTED_FILES = 8


def ingest_path(
    store: GraphStore,
    path: str | Path,
    include_read_only: bool = False,
    file_report: dict[str, list[str]] | None = None,
) -> dict[str, int]:
    root = Path(path)
    counts = _empty_counts()
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    for file_path in files:
        if root.is_dir() and _is_optional_sample(root, file_path):
            continue
        name = file_path.name
        normalized = str(file_path).replace("\\", "/")
        display = _display_name(root, file_path)
        if name.endswith(".json.gz") or name.endswith(".json"):
            if "CloudTrail-Digest" in normalized:
                counts["skipped"] += 1
                _note_file(file_report, "skippedFiles", display)
                continue
            try:
                payload = _read_capped(file_path, MAX_COMPRESSED_BYTES)
            except PayloadTooLarge:
                counts["oversized"] += 1
                _note_file(file_report, "oversizedFiles", display)
                continue
            file_counts = ingest_log_bytes(
                store, payload, include_read_only=include_read_only
            )
            _merge_counts(counts, file_counts)
            _note_ingest_file(file_report, display, file_counts)
        else:
            counts["skipped"] += 1
            _note_file(file_report, "skippedFiles", display)
    return counts


def _is_optional_sample(root: Path, file_path: Path) -> bool:
    """Keep import fixtures out of a parent sample_data walk.

    Pointing ingest at the fixture folder itself still loads those files.
    """
    if root.name in OPTIONAL_SAMPLE_DIRS:
        return False
    try:
        relative = file_path.relative_to(root)
    except ValueError:
        return False
    return any(part in OPTIONAL_SAMPLE_DIRS for part in relative.parts)


def process_s3_notification(
    store: GraphStore,
    notification: dict[str, Any],
    s3_client,
    include_read_only: bool = False,
) -> dict[str, int]:
    counts = _empty_counts()
    if is_s3_test_event(notification):
        counts["skipped"] += 1
        return counts
    for record in notification.get("Records") or []:
        if not isinstance(record, dict):
            counts["malformed"] += 1
            continue
        if record.get("eventName") == "s3:TestEvent" or record.get("Event") == "s3:TestEvent":
            counts["skipped"] += 1
            continue
        bucket = ((record.get("s3") or {}).get("bucket") or {}).get("name")
        key = normalize_s3_key(((record.get("s3") or {}).get("object") or {}).get("key") or "")
        if not bucket or not key:
            counts["malformed"] += 1
            continue
        if not is_cloudtrail_log_key(key):
            counts["skipped"] += 1
            continue
        body = s3_client.get_object(Bucket=bucket, Key=key)["Body"].read(
            MAX_COMPRESSED_BYTES + 1
        )
        if len(body) > MAX_COMPRESSED_BYTES:
            raise PayloadTooLarge(
                f"CloudTrail object s3://{bucket}/{key} is larger than "
                f"{MAX_COMPRESSED_BYTES} bytes"
            )
        file_counts = ingest_cloudtrail_bytes(
            store, body, include_read_only=include_read_only
        )
        if file_counts.get("oversized"):
            raise PayloadTooLarge(
                f"CloudTrail object s3://{bucket}/{key} is too large to ingest"
            )
        _merge_counts(counts, file_counts)
    return counts


def unwrap_sqs_records(event: dict[str, Any]) -> list[dict[str, Any]]:
    notifications = []
    for record in event.get("Records") or []:
        body = record.get("body")
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except json.JSONDecodeError:
                notifications.append({"malformed": True, "messageId": record.get("messageId")})
                continue
        if isinstance(body, dict) and "Message" in body:
            try:
                body = json.loads(body["Message"])
            except (TypeError, json.JSONDecodeError):
                notifications.append({"malformed": True, "messageId": record.get("messageId")})
                continue
        if isinstance(body, dict):
            body["_messageId"] = record.get("messageId")
            notifications.append(body)
        else:
            notifications.append({"malformed": True, "messageId": record.get("messageId")})
    return notifications


def _upsert_resource(
    store: GraphStore,
    resource: dict[str, Any],
    updated_at: str,
    extra: dict[str, Any] | None = None,
) -> None:
    resolved = store.resolve_alias(resource.get("resourceId") or "") or resource["id"]
    props = {
        "arn": resolved,
        "resourceId": resource.get("resourceId") or "",
        "resourceType": resource.get("resourceType") or "AWS::Unknown",
        "name": resource.get("name") or resource.get("resourceId") or resolved,
        "accountId": resource.get("accountId") or "",
        "region": resource.get("region") or "",
    }
    if extra:
        props.update(extra)
    store.upsert_node(
        resolved,
        "Resource",
        props["name"],
        props,
        updated_at or "",
    )
    if resource.get("resourceId"):
        store.alias(resource["resourceId"], resolved)
    store.alias(resolved, resolved)
    if resource.get("arn"):
        store.alias(resource["arn"], resolved)


def _link_related_from_event(store, event, resources, event_time, failed: bool) -> None:
    if failed:
        return
    by_type: dict[str, list[dict[str, Any]]] = {}
    for resource in resources:
        by_type.setdefault(resource["resourceType"], []).append(resource)

    def link(src_type: str, dst_type: str, rel: str) -> None:
        for src in by_type.get(src_type) or []:
            for dst in by_type.get(dst_type) or []:
                if src["id"] != dst["id"]:
                    store.upsert_edge(src["id"], dst["id"], rel, {"source": "cloudtrail"}, event_time)

    link("AWS::EC2::Instance", "AWS::EC2::SecurityGroup", "USES_SECURITY_GROUP")
    link("AWS::EC2::Instance", "AWS::EC2::Subnet", "IN_SUBNET")
    link("AWS::EC2::Instance", "AWS::EC2::VPC", "IN_VPC")
    link("AWS::EC2::Instance", "AWS::EC2::NetworkInterface", "HAS_NETWORK_INTERFACE")
    link("AWS::EC2::SecurityGroup", "AWS::EC2::VPC", "IN_VPC")
    link("AWS::EC2::Subnet", "AWS::EC2::VPC", "IN_VPC")
    link("AWS::RDS::DBInstance", "AWS::EC2::SecurityGroup", "USES_SECURITY_GROUP")
    link("AWS::Lambda::Function", "AWS::IAM::Role", "USES_ROLE")
    link("AWS::Lambda::Function", "AWS::EC2::SecurityGroup", "USES_SECURITY_GROUP")


def _event_id(event: dict[str, Any]) -> str:
    if event.get("eventID"):
        return str(event["eventID"])
    material = "|".join(
        [
            str(event.get("eventTime") or ""),
            str(event.get("eventName") or ""),
            str(event.get("eventSource") or ""),
            str((event.get("userIdentity") or {}).get("arn") or ""),
            json.dumps(event.get("requestParameters") or {}, sort_keys=True, default=str),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


CREATED_EVENT_TYPES = {
    "CreateVpc": "AWS::EC2::VPC",
    "CreateSubnet": "AWS::EC2::Subnet",
    "CreateSecurityGroup": "AWS::EC2::SecurityGroup",
    "RunInstances": "AWS::EC2::Instance",
    "CreateBucket": "AWS::S3::Bucket",
    "CreateRole": "AWS::IAM::Role",
    "CreateUser": "AWS::IAM::User",
    "CreateFunction20150331": "AWS::Lambda::Function",
    "CreateFunction": "AWS::Lambda::Function",
    "CreateDBInstance": "AWS::RDS::DBInstance",
    "AllocateAddress": "AWS::EC2::EIP",
    "CreateVolume": "AWS::EC2::Volume",
}


def _created_resource(event_name: str, resource: dict) -> bool:
    expected = CREATED_EVENT_TYPES.get(event_name)
    if expected:
        return resource.get("resourceType") == expected
    return event_name.startswith(("Create", "Run", "Allocate")) and resource.get(
        "resourceType"
    ) not in ("AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::IAM::Policy")


class PayloadTooLarge(ValueError):
    """Raised when a log file or decompressed gzip exceeds the import cap."""


def _read_capped(path: Path, limit: int) -> bytes:
    size = path.stat().st_size
    if size > limit:
        raise PayloadTooLarge(f"{path} is larger than {limit} bytes")
    data = path.read_bytes()
    if len(data) > limit:
        raise PayloadTooLarge(f"{path} is larger than {limit} bytes")
    return data


def _decode_cloudtrail_payload(payload: bytes) -> dict[str, Any] | None:
    if len(payload) > MAX_COMPRESSED_BYTES:
        raise PayloadTooLarge("compressed log is too large")
    raw = payload
    if payload[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=BytesIO(payload)) as gz:
                raw = gz.read(MAX_DECOMPRESSED_BYTES + 1)
        except OSError:
            return None
        if len(raw) > MAX_DECOMPRESSED_BYTES:
            raise PayloadTooLarge("decompressed log is too large")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _summary(value: Any) -> str:
    if value in (None, "", {}):
        return ""
    try:
        text = json.dumps(value, default=str, sort_keys=True)
    except TypeError:
        text = str(value)
    return _clip(text, MAX_SUMMARY_CHARS)


def _compact_configuration(configuration: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(configuration, dict):
        return {"value": configuration}
    compact = {}
    for key, value in configuration.items():
        text = json.dumps(value, default=str)
        compact[key] = value if len(text) < 500 else _clip(text, 500)
    return compact


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _empty_counts() -> dict[str, int]:
    return {"stored": 0, "duplicate": 0, "skipped": 0, "malformed": 0, "oversized": 0}


def _merge_counts(target: dict[str, int], extra: dict[str, int]) -> None:
    for key, value in extra.items():
        target[key] = target.get(key, 0) + value


def _display_name(root: Path, file_path: Path) -> str:
    try:
        if root.is_dir():
            return str(file_path.relative_to(root)).replace("\\", "/")
    except ValueError:
        pass
    return file_path.name


def _note_file(
    file_report: dict[str, list[str]] | None, key: str, name: str
) -> None:
    if file_report is None:
        return
    names = file_report.setdefault(key, [])
    if name and name not in names and len(names) < MAX_REPORTED_FILES:
        names.append(name)


def _note_ingest_file(
    file_report: dict[str, list[str]] | None,
    name: str,
    file_counts: dict[str, int],
) -> None:
    if file_counts.get("oversized"):
        _note_file(file_report, "oversizedFiles", name)
        return
    stored = file_counts.get("stored") or 0
    duplicate = file_counts.get("duplicate") or 0
    if file_counts.get("skipped") and not stored and not duplicate:
        _note_file(file_report, "skippedFiles", name)
