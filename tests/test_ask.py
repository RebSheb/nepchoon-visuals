import json
import threading
import time
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from audit_graph.ask import (
    ALLOWED_TOOLS,
    AskConfig,
    _clip_json,
    _select_citations,
    _strip_think,
    completions_url,
)
from audit_graph.demo_server import serve
from audit_graph.ingest import ingest_path
from audit_graph.store import SqliteStore


ROOT = Path(__file__).resolve().parents[1]


class _MockModel(BaseHTTPRequestHandler):
    script: list[dict] = []
    requests: list[dict] = []
    delay = 0.0
    status = 200

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        type(self).requests.append(
            {
                "path": self.path,
                "body": body,
                "authorization": self.headers.get("Authorization") or "",
            }
        )
        if type(self).delay:
            time.sleep(type(self).delay)
        if type(self).status != 200:
            payload = json.dumps({"error": "mock failure"}).encode("utf-8")
            self.send_response(type(self).status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if not body.get("tools"):
            message = {
                "role": "assistant",
                "content": "Answered from the records already returned.",
            }
        elif not type(self).script:
            message = {"role": "assistant", "content": "No scripted reply."}
        else:
            message = type(self).script.pop(0)
        payload = json.dumps({"choices": [{"message": message}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return


def _start_model(script=None, delay=0.0, status=200):
    _MockModel.script = list(script or [])
    _MockModel.requests = []
    _MockModel.delay = delay
    _MockModel.status = status
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockModel)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}/v1"


def _start_viewer(store=None, aws_query_url="", model_url="", timeout=5.0):
    server = serve(
        store,
        "127.0.0.1",
        0,
        aws_query_url=aws_query_url,
        aws_region="us-east-1" if aws_query_url else "",
        ask_base_url=model_url,
        ask_model="synthetic-audit" if model_url else "",
        ask_api_key="local-test-key" if model_url else "",
        ask_timeout=timeout,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _origin(server):
    host, port = server.server_address
    return f"http://{host}:{port}"


def _request(server, method, path, body=None, headers=None, timeout=8):
    host, port = server.server_address
    conn = HTTPConnection(host, port, timeout=timeout)
    payload = None if body is None else json.dumps(body).encode("utf-8")
    request_headers = dict(headers or {})
    if payload is not None:
        request_headers.setdefault("Content-Type", "application/json")
        request_headers.setdefault("Origin", _origin(server))
    conn.request(method, path, body=payload, headers=request_headers)
    response = conn.getresponse()
    raw = response.read().decode("utf-8")
    status = response.status
    conn.close()
    data = json.loads(raw) if raw else {}
    return status, data


def _sample_store():
    store = SqliteStore(":memory:")
    ingest_path(store, ROOT / "sample_data")
    return store


def test_viewer_escapes_model_output():
    source = (ROOT / "viewer" / "app.js").read_text()
    assert "escapeHtml(visible)" in source
    assert "stripThink(payload.answer" in source
    assert "escapeHtml(item.label" in source
    html = (ROOT / "viewer" / "index.html").read_text()
    assert 'id="ask-panel"' in html
    assert 'id="ask-question"' in html
    assert 'id="toggle-left"' in html
    assert 'id="toggle-right"' in html
    source = (ROOT / "viewer" / "app.js").read_text()
    assert "audit-graph-panels" in source
    assert 'title="${escapeHtml(tip)}"' in source
    assert "<title>${escapeHtml(tip)}</title>" in source
    assert 'src="graph_layout.js"' in html
    css = (ROOT / "viewer" / "styles.css").read_text()
    assert "left-collapsed" in css
    assert "max-width: 1100px" in css
    css = (ROOT / "viewer" / "styles.css").read_text()
    assert "textarea { font: inherit; color: inherit; }" in css
    assert ".controls textarea::placeholder" in css


def test_ask_timeout_is_configurable_and_defaults_high_enough_for_reload():
    assert AskConfig().timeout == 180
    assert AskConfig(timeout=45).timeout == 45
    source = (ROOT / "demo.py").read_text()
    assert 'ASK_TIMEOUT", "180"' in source
    assert "--ask-timeout" in source


def test_think_blocks_are_removed_from_answers():
    assert _strip_think("<think>plan the lookup</think>\nbob stopped logging.") == (
        "bob stopped logging."
    )
    assert _strip_think("Visible answer.<think>hidden") == "Visible answer."


def test_ask_strips_think_blocks_from_the_model_answer():
    store = _sample_store()
    model, model_url = _start_model(
        [
            {
                "role": "assistant",
                "content": "<think>I should mention StopLogging.</think>bob stopped logging.",
            }
        ]
    )
    server = _start_viewer(store, model_url=model_url)
    try:
        status, payload = _request(
            server, "POST", "/api/ask", {"question": "Who stopped logging?"}
        )
        assert status == 200
        assert payload["answer"] == "bob stopped logging."
        assert "<think>" not in payload["answer"]
    finally:
        server.shutdown()
        server.server_close()
        model.shutdown()
        model.server_close()
        store.close()


def test_tool_results_are_trimmed_as_valid_json():
    payload = {
        "findings": [
            {
                "eventName": "StopLogging",
                "reason": "x" * 400,
                "principal": "bob",
            }
            for _ in range(40)
        ]
    }
    clipped = _clip_json(payload)
    parsed = json.loads(clipped)
    assert parsed["truncated"] is True
    assert len(clipped) <= 8000
    assert isinstance(parsed["findings"], list)
    assert parsed["findings"]


def test_citations_prefer_records_named_in_the_answer():
    citations = [
        {
            "kind": "finding",
            "id": "delete",
            "label": "DeleteVolume by bob",
            "terms": ["DeleteVolume", "Delete", "Volume", "bob", "198.51.100.77"],
            "strongTerms": ["DeleteVolume", "Volume"],
            "view": {"question": "unusual"},
        },
        {
            "kind": "finding",
            "id": "stop",
            "label": "StopLogging by bob",
            "terms": ["StopLogging", "Stop", "Logging", "bob", "CloudTrail"],
            "strongTerms": ["StopLogging", "Logging"],
            "view": {"question": "unusual"},
        },
    ]
    selected = _select_citations(
        "bob stopped CloudTrail logging from a new source IP.",
        citations,
    )
    assert [item["id"] for item in selected] == ["stop"]
    assert "terms" not in selected[0]


def test_completions_url_accepts_common_local_bases():
    assert (
        completions_url("http://127.0.0.1:11434")
        == "http://127.0.0.1:11434/v1/chat/completions"
    )
    assert (
        completions_url("http://127.0.0.1:1234/v1/")
        == "http://127.0.0.1:1234/v1/chat/completions"
    )


def test_ask_is_off_until_configured():
    store = _sample_store()
    server = _start_viewer(store)
    try:
        status, source = _request(server, "GET", "/api/source")
        assert status == 200
        assert source["ask"] == {"enabled": False, "model": ""}
        status, payload = _request(
            server, "POST", "/api/ask", {"question": "Who stopped logging?"}
        )
        assert status == 503
        assert "off" in payload["error"]
        status, summary = _request(server, "GET", "/api/summary")
        assert status == 200
        assert summary["actions"] >= 1
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_ask_uses_read_only_tools_and_returns_citations():
    store = _sample_store()
    model, model_url = _start_model(
        [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "unusual_activity",
                            "arguments": "{}",
                        },
                    }
                ],
            },
            {
                "role": "assistant",
                "content": "bob stopped CloudTrail logging from a new source IP.",
            },
        ]
    )
    server = _start_viewer(store, model_url=model_url)
    try:
        status, source = _request(server, "GET", "/api/source")
        assert source["ask"]["enabled"] is True
        assert source["ask"]["model"] == "synthetic-audit"
        assert "local-test-key" not in json.dumps(source)

        status, payload = _request(
            server,
            "POST",
            "/api/ask",
            {"question": "Who stopped logging?"},
        )
        assert status == 200
        assert "bob" in payload["answer"]
        assert payload["citations"]
        assert any(item["view"]["question"] == "unusual" for item in payload["citations"])
        assert any("StopLogging" in (item.get("label") or "") for item in payload["citations"])
        assert not any("DeleteVolume" in (item.get("label") or "") for item in payload["citations"])
        assert payload["toolCalls"] == 1

        first = _MockModel.requests[0]["body"]
        tool_names = {item["function"]["name"] for item in first["tools"]}
        assert tool_names == ALLOWED_TOOLS
        assert "import" not in json.dumps(first["tools"])
        assert _MockModel.requests[0]["authorization"] == "Bearer local-test-key"
        tool_message = _MockModel.requests[1]["body"]["messages"][-1]
        assert tool_message["role"] == "tool"
        assert "StopLogging" in tool_message["content"]
        assert store.list_nodes("Action")
    finally:
        server.shutdown()
        server.server_close()
        model.shutdown()
        model.server_close()
        store.close()


def test_ask_rejects_cross_site_posts_and_unknown_tools():
    store = _sample_store()
    before = len(store.list_nodes("Action"))
    model, model_url = _start_model(
        [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_bad",
                        "type": "function",
                        "function": {
                            "name": "import_logs",
                            "arguments": '{"path":"sample_data"}',
                        },
                    }
                ],
            },
            {
                "role": "assistant",
                "content": "<script>alert(1)</script> I could not import anything.",
            },
        ]
    )
    server = _start_viewer(store, model_url=model_url)
    try:
        status, denied = _request(
            server,
            "POST",
            "/api/ask",
            {"question": "Import more logs"},
            headers={"Origin": "https://evil.example"},
        )
        assert status == 403
        assert "cross-site" in denied["error"]

        status, payload = _request(
            server, "POST", "/api/ask", {"question": "Import more logs"}
        )
        assert status == 200
        assert payload["answer"].startswith("<script>")
        tool_message = _MockModel.requests[1]["body"]["messages"][-1]
        assert "unknown tool import_logs" in tool_message["content"]
        assert len(store.list_nodes("Action")) == before
    finally:
        server.shutdown()
        server.server_close()
        model.shutdown()
        model.server_close()
        store.close()


def test_ask_reports_unreachable_and_timeout():
    store = _sample_store()
    server = _start_viewer(store, model_url="http://127.0.0.1:1/v1", timeout=1)
    try:
        status, payload = _request(
            server, "POST", "/api/ask", {"question": "What happened?"}
        )
        assert status == 502
        assert "could not be reached" in payload["error"]
    finally:
        server.shutdown()
        server.server_close()

    model, model_url = _start_model(
        [{"role": "assistant", "content": "too slow"}],
        delay=1.5,
    )
    server = _start_viewer(store, model_url=model_url, timeout=0.3)
    try:
        status, payload = _request(
            server,
            "POST",
            "/api/ask",
            {"question": "What happened?"},
            timeout=8,
        )
        assert status == 504
        assert "timed out" in payload["error"]
    finally:
        server.shutdown()
        server.server_close()
        model.shutdown()
        model.server_close()
        store.close()


def test_ask_limits_tool_calls():
    store = _sample_store()
    looping = {
        "role": "assistant",
        "content": "",
        "tool_calls": [
            {
                "id": "call_loop",
                "type": "function",
                "function": {"name": "get_summary", "arguments": "{}"},
            }
        ],
    }
    model, model_url = _start_model([looping] * 8 + [{"role": "assistant", "content": "done"}])
    server = _start_viewer(store, model_url=model_url)
    try:
        status, payload = _request(
            server, "POST", "/api/ask", {"question": "Summarize the graph"}
        )
        assert status == 200
        assert payload["toolCalls"] == 6
        assert "records already returned" in payload["answer"]
        assert len(_MockModel.requests) <= 8
    finally:
        server.shutdown()
        server.server_close()
        model.shutdown()
        model.server_close()
        store.close()


def test_aws_mode_can_ask_without_writing(monkeypatch):
    calls = []

    def fake_fetch(base_url, path, params=None, region="", session=None):
        calls.append((path, dict(params or {})))
        if path == "/api/summary":
            return {
                "principals": 1,
                "resources": 1,
                "actions": 1,
                "failedActions": 0,
                "sensitiveActions": 1,
                "timeRange": {"start": "2026-12-13T15:04:00Z", "end": "2026-12-13T15:04:00Z"},
            }
        if path == "/api/questions/unusual":
            return {
                "findings": [
                    {
                        "id": "high-risk:action:evt-stop",
                        "eventName": "StopLogging",
                        "eventTime": "2026-12-13T15:04:00Z",
                        "reason": "bob stopped logging",
                        "principal": {"id": "bob", "label": "bob"},
                    }
                ]
            }
        raise AssertionError(f"unexpected query path {path}")

    monkeypatch.setattr("audit_graph.ask.fetch_query", fake_fetch)
    model, model_url = _start_model(
        [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_aws",
                        "type": "function",
                        "function": {"name": "unusual_activity", "arguments": "{}"},
                    }
                ],
            },
            {"role": "assistant", "content": "The deployed stack shows StopLogging."},
        ]
    )
    server = _start_viewer(
        None,
        aws_query_url="https://abc123.lambda-url.us-east-1.on.aws",
        model_url=model_url,
    )
    try:
        status, source = _request(server, "GET", "/api/source")
        assert source["mode"] == "aws"
        assert source["ask"]["enabled"] is True
        status, denied = _request(server, "POST", "/api/import", {"path": "sample_data"})
        assert status == 405
        status, payload = _request(
            server, "POST", "/api/ask", {"question": "What looks unusual?"}
        )
        assert status == 200
        assert "StopLogging" in payload["answer"]
        assert calls == [("/api/questions/unusual", {"start": "", "end": ""})]
        assert payload["citations"][0]["view"]["question"] == "unusual"
    finally:
        server.shutdown()
        server.server_close()
        model.shutdown()
        model.server_close()
