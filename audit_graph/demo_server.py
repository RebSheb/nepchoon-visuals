"""Local demo HTTP server for the audit graph viewer."""

from __future__ import annotations

import json
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import threading
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from audit_graph import query
from audit_graph.store import GraphStore

VIEWER_DIR = Path(__file__).resolve().parents[1] / "viewer"


class AuditRequestHandler(SimpleHTTPRequestHandler):
    store: GraphStore
    store_lock = threading.Lock()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(VIEWER_DIR), **kwargs)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/"):
            self._handle_api(parsed.path, parse_qs(parsed.query))
            return
        if parsed.path in ("", "/"):
            self.path = "/index.html"
        super().do_GET()

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _handle_api(self, path: str, params: dict[str, list[str]]) -> None:
        start = _first(params, "start")
        end = _first(params, "end")
        try:
            with self.store_lock:
                payload = self._route(path, params, start, end)
            status = 200
        except Exception as exc:
            payload = {"error": str(exc)}
            status = 500
        body = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _route(self, path: str, params: dict[str, list[str]], start: str, end: str) -> Any:
        store = self.store
        if path == "/api/summary":
            return query.summary(store)
        if path == "/api/principals":
            return {"principals": query.list_principals(store)}
        if path == "/api/resources":
            return {"resources": query.list_resources(store)}
        if path == "/api/overview":
            return query.overview_graph(store, start, end)
        if path == "/api/graph":
            focus = _first(params, "focus")
            if not focus:
                return query.overview_graph(store, start, end)
            return query.neighborhood(store, focus, start, end)
        if path == "/api/questions/principal-activity":
            return query.principal_activity(store, _first(params, "principal"), start, end)
        if path == "/api/questions/resource-touch":
            return query.resource_activity(store, _first(params, "resource"), start, end)
        if path == "/api/questions/sensitive":
            return query.sensitive_changes(store, start, end)
        if path == "/api/history":
            return query.resource_history(store, _first(params, "resource"))
        return {"error": f"unknown path {path}"}


def serve(store: GraphStore, host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    AuditRequestHandler.store = store
    server = ThreadingHTTPServer((host, port), AuditRequestHandler)
    return server


def _first(params: dict[str, list[str]], key: str) -> str:
    values = params.get(key) or [""]
    return values[0]
