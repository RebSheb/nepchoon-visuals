"""Local demo HTTP server for the audit graph viewer."""

from __future__ import annotations

import base64
import json
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from audit_graph import query
from audit_graph.ask import (
    AskConfig,
    AskError,
    AwsQueryBackend,
    LocalQueryBackend,
    ask_question,
)
from audit_graph.aws_query import AwsQueryError, fetch_query
from audit_graph.ingest import (
    MAX_COMPRESSED_BYTES,
    MAX_REPORTED_FILES,
    PayloadTooLarge,
    ingest_log_bytes,
    ingest_path,
)
from audit_graph.report import build_report, render_report_html
from audit_graph.store import GraphStore

VIEWER_DIR = Path(__file__).resolve().parents[1] / "viewer"
MAX_IMPORT_BYTES = 20 * 1024 * 1024
MAX_ASK_BYTES = 16 * 1024
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


class AuditRequestHandler(SimpleHTTPRequestHandler):
    store: GraphStore | None = None
    store_lock = threading.Lock()
    aws_query_url = ""
    aws_region = ""
    include_read_only = False
    bind_host = "127.0.0.1"
    ask_config = AskConfig()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(VIEWER_DIR), **kwargs)

    def do_GET(self) -> None:  # noqa: N802
        if not self._guard_host():
            return
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/"):
            self._handle_api("GET", parsed.path, parse_qs(parsed.query), b"")
            return
        if parsed.path in ("", "/"):
            self.path = "/index.html"
        super().do_GET()

    def do_HEAD(self) -> None:  # noqa: N802
        if not self._guard_host():
            return
        super().do_HEAD()

    def do_POST(self) -> None:  # noqa: N802
        if not self._guard_host():
            return
        parsed = urlparse(self.path)
        if not parsed.path.startswith("/api/"):
            self._write_json(404, {"error": "not found"})
            return
        if not self._guard_state_change():
            return
        length = self._content_length()
        if length is None:
            return
        if parsed.path == "/api/ask" and length > MAX_ASK_BYTES:
            self._reject(413, "question is too large")
            return
        body = self.rfile.read(length) if length else b""
        self._handle_api("POST", parsed.path, parse_qs(parsed.query), body)

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _guard_host(self) -> bool:
        """Reject DNS-rebinding requests whose Host is not this local server."""
        hostname, port = _split_host(self.headers.get("Host") or "")
        if hostname not in _allowed_hosts(self.bind_host):
            self._reject(403, "invalid host")
            return False
        expected_port = str(self.server.server_address[1])
        if port and port != expected_port:
            self._reject(403, "invalid host")
            return False
        return True

    def _guard_state_change(self) -> bool:
        """Allow POSTs only from the viewer's own page."""
        origin = (self.headers.get("Origin") or "").strip()
        expected = _expected_origin(self.headers.get("Host") or "")
        if not origin or origin.rstrip("/") != expected:
            self._reject(403, "cross-site request blocked")
            return False
        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site and fetch_site not in ("same-origin", "none"):
            self._reject(403, "cross-site request blocked")
            return False
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._reject(415, "content type must be application/json")
            return False
        return True

    def _content_length(self) -> int | None:
        raw = self.headers.get("Content-Length")
        if raw in (None, ""):
            return 0
        try:
            length = int(raw)
        except ValueError:
            self._reject(400, "invalid content length")
            return None
        if length < 0:
            self._reject(400, "invalid content length")
            return None
        if length > MAX_IMPORT_BYTES:
            self._reject(413, "import request is too large")
            return None
        return length

    def _reject(self, status: int, message: str) -> None:
        if urlparse(self.path).path.startswith("/api/"):
            self._write_json(status, {"error": message})
            return
        body = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _handle_api(
        self, method: str, path: str, params: dict[str, list[str]], body: bytes
    ) -> None:
        try:
            if path == "/api/export" and method == "GET" and _first(params, "format") == "html":
                report = self._export_report(params)
                self._write_html(200, render_report_html(report))
                return

            if path == "/api/ask":
                self._handle_ask(method, body)
                return

            if self.aws_query_url:
                if path == "/api/source" and method == "GET":
                    self._write_json(
                        200,
                        {
                            "mode": "aws",
                            "readOnly": True,
                            "queryUrl": self.aws_query_url,
                            "ask": self.ask_config.public(),
                        },
                    )
                    return
                if method != "GET":
                    self._write_json(405, {"error": "deployed stack access is read-only"})
                    return
                payload = fetch_query(
                    self.aws_query_url,
                    path,
                    {key: _first(params, key) for key in params},
                    region=self.aws_region,
                )
                self._write_json(200, payload)
                return

            with self.store_lock:
                payload = self._route_local(method, path, params, body)
            self._write_json(200, payload)
        except AskError as exc:
            self._write_json(exc.status, {"error": str(exc)})
        except AwsQueryError as exc:
            self._write_json(502, {"error": str(exc)})
        except Exception as exc:
            self._write_json(500, {"error": str(exc)})

    def _route_local(
        self, method: str, path: str, params: dict[str, list[str]], body: bytes
    ) -> Any:
        store = self.store
        if store is None:
            return {"error": "no local graph is loaded"}
        start = _first(params, "start")
        end = _first(params, "end")
        if method == "POST" and path == "/api/import":
            return _import_local(store, body, self.include_read_only)
        if method != "GET":
            return {"error": "unsupported method"}
        if path == "/api/source":
            return {
                "mode": "local",
                "readOnly": False,
                "ask": self.ask_config.public(),
            }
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
        if path == "/api/diff":
            return query.snapshot_diff(
                store,
                _first(params, "resource"),
                _first(params, "before"),
                _first(params, "after"),
            )
        if path == "/api/timeline":
            return query.timeline(
                store, start, end, _first(params, "resource")
            )
        if path == "/api/questions/unusual":
            from audit_graph.anomaly import unusual_activity

            return unusual_activity(store, start, end)
        if path == "/api/export":
            return self._local_report(params)
        if path == "/api/impact":
            from audit_graph.impact import impact_view

            focus = _first(params, "focus") or _first(params, "resource") or _first(params, "principal")
            return impact_view(
                store,
                focus,
                _first(params, "depth") or 2,
                start,
                end,
            )
        return {"error": f"unknown path {path}"}

    def _handle_ask(self, method: str, body: bytes) -> None:
        if method != "POST":
            self._write_json(405, {"error": "ask accepts POST only"})
            return
        if not self.ask_config.enabled:
            self._write_json(
                503,
                {
                    "error": "plain-English questions are off until a model base URL and model name are set"
                },
            )
            return
        try:
            payload = json.loads(body.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._write_json(400, {"error": "ask request must be JSON"})
            return
        if not isinstance(payload, dict):
            self._write_json(400, {"error": "ask request must be JSON"})
            return
        if self.aws_query_url:
            backend = AwsQueryBackend(self.aws_query_url, self.aws_region)
        else:
            if self.store is None:
                self._write_json(500, {"error": "no local graph is loaded"})
                return
            backend = LocalQueryBackend(self.store, self.store_lock)
        result = ask_question(
            self.ask_config,
            backend,
            str(payload.get("question") or ""),
            str(payload.get("start") or ""),
            str(payload.get("end") or ""),
        )
        self._write_json(200, result)

    def _export_report(self, params: dict[str, list[str]]) -> dict[str, Any]:
        if self.aws_query_url:
            forwarded = {
                key: _first(params, key)
                for key in params
                if key != "format"
            }
            return fetch_query(
                self.aws_query_url,
                "/api/export",
                forwarded,
                region=self.aws_region,
            )
        with self.store_lock:
            return self._local_report(params)

    def _local_report(self, params: dict[str, list[str]]) -> dict[str, Any]:
        store = self.store
        if store is None:
            return {"error": "no local graph is loaded"}
        return build_report(
            store,
            question=_first(params, "question") or "overview",
            principal=_first(params, "principal"),
            resource=_first(params, "resource"),
            focus=_first(params, "focus"),
            depth=_first(params, "depth") or "2",
            start=_first(params, "start"),
            end=_first(params, "end"),
        )

    def _write_html(self, status: int, body_text: str) -> None:
        body = body_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _write_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def serve(
    store: GraphStore | None,
    host: str = "127.0.0.1",
    port: int = 8080,
    aws_query_url: str = "",
    aws_region: str = "",
    include_read_only: bool = False,
    ask_base_url: str = "",
    ask_model: str = "",
    ask_api_key: str = "",
    ask_timeout: float = 180.0,
) -> ThreadingHTTPServer:
    AuditRequestHandler.store = store
    AuditRequestHandler.aws_query_url = aws_query_url
    AuditRequestHandler.aws_region = aws_region
    AuditRequestHandler.include_read_only = include_read_only
    AuditRequestHandler.bind_host = host
    AuditRequestHandler.ask_config = AskConfig(
        ask_base_url, ask_model, ask_api_key, ask_timeout
    )
    return ThreadingHTTPServer((host, port), AuditRequestHandler)


def _import_local(store: GraphStore, body: bytes, include_read_only: bool) -> dict[str, Any]:
    if len(body) > MAX_IMPORT_BYTES:
        return {"error": "import request is too large"}
    try:
        payload = json.loads(body.decode("utf-8") or "{}")
    except json.JSONDecodeError:
        return {"error": "import request must be JSON"}

    counts = {"stored": 0, "duplicate": 0, "skipped": 0, "malformed": 0, "oversized": 0}
    imported: list[str] = []
    file_report = {"skippedFiles": [], "oversizedFiles": []}

    raw_path = (payload.get("path") or "").strip()
    if raw_path:
        path = Path(raw_path).expanduser()
        if not path.exists():
            return {"error": f"path not found: {path}"}
        _merge_counts(
            counts,
            ingest_path(
                store,
                path,
                include_read_only=include_read_only,
                file_report=file_report,
            ),
        )
        imported.append(str(path))

    for item in payload.get("files") or []:
        if not isinstance(item, dict):
            counts["malformed"] += 1
            continue
        name = str(item.get("name") or "upload.json")
        try:
            data = base64.b64decode(item.get("content") or "", validate=False)
        except (ValueError, TypeError):
            counts["malformed"] += 1
            continue
        if len(data) > MAX_COMPRESSED_BYTES:
            counts["oversized"] += 1
            _note_import_file(file_report, "oversizedFiles", name)
            imported.append(name)
            continue
        try:
            file_counts = ingest_log_bytes(
                store, data, include_read_only=include_read_only
            )
        except PayloadTooLarge:
            counts["oversized"] += 1
            _note_import_file(file_report, "oversizedFiles", name)
            imported.append(name)
            continue
        _merge_counts(counts, file_counts)
        if file_counts.get("oversized"):
            _note_import_file(file_report, "oversizedFiles", name)
        elif (
            file_counts.get("skipped")
            and not file_counts.get("stored")
            and not file_counts.get("duplicate")
        ):
            _note_import_file(file_report, "skippedFiles", name)
        imported.append(name)

    if not imported:
        return {"error": "path or files are required"}
    return {
        "imported": ", ".join(imported),
        "counts": counts,
        "skippedFiles": file_report["skippedFiles"][:MAX_REPORTED_FILES],
        "oversizedFiles": file_report["oversizedFiles"][:MAX_REPORTED_FILES],
        "summary": query.summary(store),
    }


def _merge_counts(target: dict[str, int], extra: dict[str, int]) -> None:
    for key, value in extra.items():
        target[key] = target.get(key, 0) + value


def _note_import_file(file_report: dict[str, list[str]], key: str, name: str) -> None:
    names = file_report.setdefault(key, [])
    clipped = name.replace("\\", "/").split("/")[-1][:120]
    if clipped and clipped not in names and len(names) < MAX_REPORTED_FILES:
        names.append(clipped)


def _first(params: dict[str, list[str]], key: str) -> str:
    values = params.get(key) or [""]
    return values[0]


def _allowed_hosts(bind_host: str) -> set[str]:
    allowed = set(LOOPBACK_HOSTS)
    host = (bind_host or "").strip().lower()
    if host and host not in {"0.0.0.0", "::", "[::]"}:
        allowed.add(host)
        if host.startswith("[") and host.endswith("]"):
            allowed.add(host[1:-1])
    return allowed


def _split_host(value: str) -> tuple[str, str]:
    host = (value or "").strip().lower()
    if not host:
        return "", ""
    if host.startswith("["):
        end = host.find("]")
        if end == -1:
            return host, ""
        hostname = host[: end + 1]
        rest = host[end + 1 :]
        port = rest[1:] if rest.startswith(":") else ""
        return hostname, port
    if host.count(":") == 1:
        hostname, port = host.rsplit(":", 1)
        return hostname, port
    return host, ""


def _expected_origin(host_header: str) -> str:
    host = (host_header or "").strip()
    return f"http://{host}".rstrip("/")
