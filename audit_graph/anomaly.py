"""Flag unusual audit events and explain each flag."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from audit_graph.query import _action_view, _in_range
from audit_graph.store import GraphStore

DELETE_PREFIXES = ("Delete", "Terminate", "Remove")
LOGGING_EVENTS = {
    "StopLogging": "This call stops CloudTrail logging.",
    "DeleteTrail": "This call deletes a CloudTrail trail.",
    "UpdateTrail": "This call changes a CloudTrail trail.",
    "PutEventSelectors": "This call changes which CloudTrail events are recorded.",
    "DeleteFlowLogs": "This call deletes VPC flow logs.",
    "StopConfigurationRecorder": "This call stops AWS Config recording.",
    "DeleteConfigurationRecorder": "This call deletes the AWS Config recorder.",
}
BROAD_POLICY_MARKERS = (
    "AdministratorAccess",
    "IAMFullAccess",
    '"Action": "*"',
    '"Action":"*"',
    '"AWS": "*"',
    '"Principal": "*"',
)
BURST_COUNT = 3
BURST_WINDOW = timedelta(minutes=15)


def unusual_activity(
    store: GraphStore, start: str = "", end: str = ""
) -> dict[str, Any]:
    actions = []
    for node in store.list_nodes("Action"):
        actions.append(_action_view(store, node))
    actions.sort(key=lambda item: item.get("eventTime") or "")
    window = [
        action
        for action in actions
        if _in_range(action.get("eventTime") or "", start, end)
    ]

    findings = []
    findings.extend(_new_source_ips(actions, window))
    findings.extend(_deletion_bursts(window))
    findings.extend(_high_risk_changes(window))
    findings.sort(key=lambda item: item.get("eventTime") or "", reverse=True)
    return {
        "question": "unusual activity",
        "findings": findings,
        "graph": _finding_graph(findings),
    }


def _new_source_ips(
    actions: list[dict[str, Any]], window: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    visible = {action["id"] for action in (window if window is not None else actions)}
    seen: dict[str, list[str]] = {}
    findings = []
    for action in actions:
        principal = action.get("principal") or {}
        principal_id = principal.get("id") or ""
        source_ip = action.get("sourceIPAddress") or ""
        if not principal_id or not source_ip:
            continue
        known = seen.setdefault(principal_id, [])
        if source_ip not in known:
            if known and action["id"] in visible:
                previous = ", ".join(known)
                findings.append(
                    _finding(
                        action,
                        "new-source-ip",
                        (
                            f"{principal.get('label') or 'This principal'} was first seen "
                            f"from {source_ip}. Earlier activity used {previous}."
                        ),
                    )
                )
            known.append(source_ip)
    return findings


def _deletion_bursts(actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_principal: dict[str, list[dict[str, Any]]] = {}
    for action in actions:
        name = action.get("eventName") or ""
        if not name.startswith(DELETE_PREFIXES):
            continue
        principal_id = (action.get("principal") or {}).get("id") or ""
        by_principal.setdefault(principal_id, []).append(action)

    findings = []
    flagged = set()
    for principal_id, items in by_principal.items():
        for index, action in enumerate(items):
            start = _parse_time(action.get("eventTime") or "")
            if not start:
                continue
            window = [
                item
                for item in items[index:]
                if _parse_time(item.get("eventTime") or "")
                and _parse_time(item.get("eventTime") or "") - start <= BURST_WINDOW
            ]
            if len(window) < BURST_COUNT:
                continue
            label = (action.get("principal") or {}).get("label") or "This principal"
            reason = (
                f"{label} made {len(window)} deletion calls between "
                f"{window[0]['eventTime']} and {window[-1]['eventTime']}."
            )
            for item in window:
                if item["id"] in flagged:
                    continue
                flagged.add(item["id"])
                findings.append(_finding(item, "deletion-burst", reason))
    return findings


def _high_risk_changes(actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings = []
    for action in actions:
        name = action.get("eventName") or ""
        summary = action.get("requestSummary") or ""
        if name in LOGGING_EVENTS:
            findings.append(_finding(action, "high-risk", LOGGING_EVENTS[name]))
            continue
        if name.startswith("AuthorizeSecurityGroup") and _opens_to_world(summary):
            findings.append(
                _finding(
                    action,
                    "high-risk",
                    "This security group change allows traffic from 0.0.0.0/0 or ::/0.",
                )
            )
            continue
        if name in ("AttachRolePolicy", "AttachUserPolicy", "PutRolePolicy", "PutUserPolicy", "PutBucketPolicy"):
            if any(marker in summary for marker in BROAD_POLICY_MARKERS) or _opens_to_world(summary):
                findings.append(
                    _finding(
                        action,
                        "high-risk",
                        "This change grants broad permissions or public access.",
                    )
                )
    return findings


def _opens_to_world(summary: str) -> bool:
    return "0.0.0.0/0" in summary or "::/0" in summary


def _finding(action: dict[str, Any], kind: str, reason: str) -> dict[str, Any]:
    return {
        "id": f"{kind}:{action['id']}",
        "kind": kind,
        "reason": reason,
        "eventTime": action.get("eventTime") or "",
        "eventName": action.get("eventName") or "",
        "outcome": action.get("outcome") or "",
        "sourceIPAddress": action.get("sourceIPAddress") or "",
        "principal": action.get("principal"),
        "resources": action.get("resources") or [],
        "actionId": action["id"],
    }


def _finding_graph(findings: list[dict[str, Any]]) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in findings:
        principal = finding.get("principal")
        if not principal:
            continue
        nodes[principal["id"]] = {
            "id": principal["id"],
            "kind": "Principal",
            "label": principal["label"],
            "subtitle": principal["props"].get("type") or "",
            "focus": False,
            "outcome": "",
            "sensitive": True,
            "deleted": False,
        }
        for resource in finding.get("resources") or []:
            nodes[resource["id"]] = {
                "id": resource["id"],
                "kind": "Resource",
                "label": resource["label"],
                "subtitle": (resource["props"].get("resourceType") or "").replace("AWS::", ""),
                "focus": False,
                "outcome": finding.get("outcome") or "",
                "sensitive": True,
                "deleted": False,
            }
            key = (principal["id"], resource["id"])
            current = edges.get(key)
            if not current:
                edges[key] = {
                    "id": f"{principal['id']}|FLAGGED|{resource['id']}",
                    "src": principal["id"],
                    "dst": resource["id"],
                    "rel": "FLAGGED",
                    "count": 1,
                    "timestamp": finding.get("eventTime") or "",
                    "failed": 1 if finding.get("outcome") == "failed" else 0,
                }
            else:
                current["count"] += 1
    return {
        "focus": "",
        "mode": "overview",
        "nodes": list(nodes.values()),
        "edges": list(edges.values()),
        "truncated": False,
    }


def _parse_time(value: str) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
