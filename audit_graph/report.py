"""Build a shareable incident report from the current viewer selection."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any

from audit_graph.anomaly import unusual_activity
from audit_graph.impact import impact_view
from audit_graph.query import (
    principal_activity,
    resource_activity,
    sensitive_changes,
    timeline,
)
from audit_graph.store import GraphStore
from audit_graph.timeutil import time_sort_key


def build_report(
    store: GraphStore,
    question: str = "overview",
    principal: str = "",
    resource: str = "",
    focus: str = "",
    depth: str = "2",
    start: str = "",
    end: str = "",
) -> dict[str, Any]:
    question = question or "overview"
    actions: list[dict[str, Any]] = []
    principals: dict[str, dict[str, Any]] = {}
    resources: dict[str, dict[str, Any]] = {}
    findings: list[dict[str, Any]] = []
    notes: list[str] = []

    if question == "principal" and principal:
        data = principal_activity(store, principal, start, end)
        actions = data.get("actions") or []
        if data.get("principal"):
            principals[data["principal"]["id"]] = data["principal"]
        notes.append(f"Activity for {data['principal']['label']}" if data.get("principal") else "Principal activity")
    elif question == "resource" and resource:
        data = resource_activity(store, resource, start, end)
        actions = data.get("actions") or []
        for item in data.get("principals") or []:
            principals[item["id"]] = item
        if data.get("resource"):
            resources[data["resource"]["id"]] = data["resource"]
        notes.append(
            f"Who touched {data['resource']['label']}" if data.get("resource") else "Resource activity"
        )
    elif question == "sensitive":
        data = sensitive_changes(store, start, end)
        actions = data.get("actions") or []
        notes.append("Security-sensitive changes")
    elif question == "impact":
        data = impact_view(store, focus or resource or principal, depth, start, end)
        for item in data.get("principals") or []:
            principals[item["id"]] = item
        for item in (data.get("dependsOn") or []) + (data.get("reachable") or []):
            resources[item["id"]] = item
        if data.get("focus"):
            target = principals if data["focus"]["kind"] == "Principal" else resources
            target[data["focus"]["id"]] = data["focus"]
        actions = _actions_touching(store, set(resources), start, end)
        notes.append(
            f"Impact of {data['focus']['label']} within {data['depth']} hops"
            if data.get("focus")
            else "Impact view"
        )
    elif question == "unusual":
        data = unusual_activity(store, start, end)
        findings = data.get("findings") or []
        action_ids = {item.get("actionId") for item in findings}
        actions = [
            action
            for action in _actions_touching(store, None, start, end)
            if action["id"] in action_ids
        ]
        notes.append("Unusual activity")
    else:
        actions = _actions_touching(store, None, start, end)
        notes.append("Overview of the selected time window")

    for action in actions:
        if action.get("principal"):
            principals[action["principal"]["id"]] = action["principal"]
        for item in action.get("resources") or []:
            resources[item["id"]] = item

    events = timeline(store, start, end, resource if question == "resource" else "")
    return {
        "title": "Audit incident report",
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "question": question,
        "summary": notes[0] if notes else "Audit report",
        "window": {"start": start, "end": end},
        "principals": sorted(principals.values(), key=lambda item: item.get("label") or ""),
        "resources": sorted(resources.values(), key=lambda item: item.get("label") or ""),
        "actions": sorted(actions, key=lambda item: time_sort_key(item.get("eventTime") or "")),
        "timeline": events.get("events") or [],
        "findings": findings,
    }


def render_report_html(report: dict[str, Any]) -> str:
    window = report.get("window") or {}
    principals = report.get("principals") or []
    resources = report.get("resources") or []
    actions = report.get("actions") or []
    findings = report.get("findings") or []
    timeline_events = report.get("timeline") or []

    def rows(items, cells):
        if not items:
            return "<tr><td colspan='4'>None in this view.</td></tr>"
        return "".join("<tr>" + "".join(f"<td>{html.escape(str(cell))}</td>" for cell in cells(item)) + "</tr>" for item in items)

    finding_html = "".join(
        f"<li><strong>{html.escape(item.get('eventName') or '')}</strong> "
        f"({html.escape(item.get('eventTime') or '')}): "
        f"{html.escape(item.get('reason') or '')}"
        f"{(' Source IP: ' + html.escape(item.get('sourceIPAddress') or '')) if item.get('sourceIPAddress') else ''}</li>"
        for item in findings
    ) or "<li>No unusual-activity findings in this view.</li>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{html.escape(report.get("title") or "Audit incident report")}</title>
  <style>
    body {{ font: 15px/1.45 Georgia, serif; color: #1c242b; margin: 32px auto; max-width: 920px; }}
    h1, h2 {{ font-family: "Segoe UI", sans-serif; }}
    h1 {{ margin-bottom: 4px; }}
    p.meta {{ color: #52606a; }}
    table {{ width: 100%; border-collapse: collapse; margin: 8px 0 24px; }}
    th, td {{ border-bottom: 1px solid #d5dee4; text-align: left; padding: 6px 4px; vertical-align: top; }}
    th {{ font-family: "Segoe UI", sans-serif; font-size: 13px; }}
  </style>
</head>
<body>
  <h1>{html.escape(report.get("title") or "Audit incident report")}</h1>
  <p class="meta">{html.escape(report.get("summary") or "")}<br>
  Window: {html.escape(window.get("start") or "start")} to {html.escape(window.get("end") or "end")}<br>
  Generated: {html.escape(report.get("generatedAt") or "")}</p>

  <h2>Principals</h2>
  <table>
    <thead><tr><th>Name</th><th>Type</th><th>Identity</th></tr></thead>
    <tbody>
      {rows(principals, lambda item: [item.get("label") or "", (item.get("props") or {}).get("type") or item.get("kind") or "", item.get("id") or ""])}
    </tbody>
  </table>

  <h2>Resources</h2>
  <table>
    <thead><tr><th>Name</th><th>Type</th><th>Identity</th></tr></thead>
    <tbody>
      {rows(resources, lambda item: [item.get("label") or "", (item.get("props") or {}).get("resourceType") or "", item.get("id") or ""])}
    </tbody>
  </table>

  <h2>Actions</h2>
  <table>
    <thead><tr><th>Time</th><th>Action</th><th>Principal</th><th>Resources</th></tr></thead>
    <tbody>
      {rows(actions, lambda item: [item.get("eventTime") or "", item.get("eventName") or "", (item.get("principal") or {}).get("label") or "", ", ".join(resource.get("label") or "" for resource in item.get("resources") or [])])}
    </tbody>
  </table>

  <h2>Timeline</h2>
  <table>
    <thead><tr><th>Time</th><th>Kind</th><th>Event</th><th>Principal</th></tr></thead>
    <tbody>
      {rows(timeline_events, lambda item: [item.get("time") or "", item.get("kind") or "", item.get("label") or "", item.get("principal") or ""])}
    </tbody>
  </table>

  <h2>Why events were flagged</h2>
  <ul>{finding_html}</ul>
</body>
</html>
"""


def _actions_touching(store, resource_ids, start, end):
    from audit_graph.query import _action_view, _in_range

    actions = []
    for node in store.list_nodes("Action"):
        if not _in_range(node["props"].get("eventTime") or "", start, end):
            continue
        view = _action_view(store, node)
        if resource_ids is not None:
            touched = {item["id"] for item in view.get("resources") or []}
            if not touched.intersection(resource_ids):
                continue
        actions.append(view)
    return actions
