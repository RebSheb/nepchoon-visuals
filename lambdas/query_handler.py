"""Read API for the deployed audit graph."""

from __future__ import annotations

import json
import os
from urllib.parse import parse_qs

from audit_graph import query
from audit_graph.anomaly import unusual_activity
from audit_graph.impact import impact_view
from audit_graph.report import build_report
from audit_graph.store import DynamoStore


def handler(event, context):
    method = (
        ((event.get("requestContext") or {}).get("http") or {}).get("method")
        or event.get("httpMethod")
        or "GET"
    ).upper()
    if method not in ("GET", "HEAD"):
        return _response(405, {"error": "query endpoint is read-only"})

    store = DynamoStore(os.environ["GRAPH_TABLE"])
    path = event.get("rawPath") or event.get("path") or "/"
    params = event.get("queryStringParameters") or {}
    if not params and event.get("rawQueryString"):
        params = {key: values[0] for key, values in parse_qs(event["rawQueryString"]).items()}

    start = params.get("start") or ""
    end = params.get("end") or ""
    routes = {
        "/api/summary": lambda: query.summary(store),
        "/api/principals": lambda: {"principals": query.list_principals(store)},
        "/api/resources": lambda: {"resources": query.list_resources(store)},
        "/api/overview": lambda: query.overview_graph(store, start, end),
        "/api/graph": lambda: query.neighborhood(store, params.get("focus") or "", start, end)
        if params.get("focus")
        else query.overview_graph(store, start, end),
        "/api/questions/principal-activity": lambda: query.principal_activity(
            store, params.get("principal") or "", start, end
        ),
        "/api/questions/resource-touch": lambda: query.resource_activity(
            store, params.get("resource") or "", start, end
        ),
        "/api/questions/sensitive": lambda: query.sensitive_changes(store, start, end),
        "/api/questions/unusual": lambda: unusual_activity(store, start, end),
        "/api/export": lambda: build_report(
            store,
            question=params.get("question") or "overview",
            principal=params.get("principal") or "",
            resource=params.get("resource") or "",
            focus=params.get("focus") or "",
            depth=params.get("depth") or "2",
            start=start,
            end=end,
        ),
        "/api/history": lambda: query.resource_history(store, params.get("resource") or ""),
        "/api/diff": lambda: query.snapshot_diff(
            store,
            params.get("resource") or "",
            params.get("before") or "",
            params.get("after") or "",
        ),
        "/api/timeline": lambda: query.timeline(
            store, start, end, params.get("resource") or ""
        ),
        "/api/impact": lambda: impact_view(
            store,
            params.get("focus") or params.get("resource") or params.get("principal") or "",
            params.get("depth") or 2,
            start,
            end,
        ),
    }
    if path not in routes:
        return _response(404, {"error": f"unknown path {path}"})
    return _response(200, routes[path]())


def _response(status: int, payload) -> dict:
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(payload, default=str),
    }
