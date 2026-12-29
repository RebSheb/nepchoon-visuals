import base64
import json
import threading
from http.client import HTTPConnection
from pathlib import Path

from audit_graph.demo_server import serve
from audit_graph.ingest import ingest_path
from audit_graph.store import SqliteStore
from lambdas.query_handler import handler as query_handler


ROOT = Path(__file__).resolve().parents[1]


def _start(store=None, aws_query_url=""):
    server = serve(store, "127.0.0.1", 0, aws_query_url=aws_query_url)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _request(server, method, path, body=None):
    host, port = server.server_address
    conn = HTTPConnection(host, port, timeout=5)
    payload = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json"} if payload else {}
    conn.request(method, path, body=payload, headers=headers)
    response = conn.getresponse()
    data = json.loads(response.read().decode("utf-8"))
    status = response.status
    conn.close()
    return status, data


def test_local_import_accepts_folder_and_uploaded_gzip():
    store = SqliteStore(":memory:")
    ingest_path(store, ROOT / "sample_data" / "cloudtrail")
    server = _start(store)
    try:
        status, source = _request(server, "GET", "/api/source")
        assert status == 200
        assert source["mode"] == "local"

        status, payload = _request(
            server,
            "POST",
            "/api/import",
            {"path": str(ROOT / "sample_data" / "import-example")},
        )
        assert status == 200
        assert payload["counts"]["stored"] >= 1
        assert payload["summary"]["resources"] >= 1

        gzip_bytes = (ROOT / "sample_data" / "import-example" / "cloudtrail-extra.json.gz").read_bytes()
        status, again = _request(
            server,
            "POST",
            "/api/import",
            {
                "files": [
                    {
                        "name": "cloudtrail-extra.json.gz",
                        "content": base64.b64encode(gzip_bytes).decode("ascii"),
                    }
                ]
            },
        )
        assert status == 200
        assert again["counts"]["duplicate"] >= 1
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_aws_mode_is_read_only_and_does_not_import():
    server = _start(None, aws_query_url="https://abc123.lambda-url.us-east-1.on.aws")
    try:
        status, source = _request(server, "GET", "/api/source")
        assert status == 200
        assert source == {
            "mode": "aws",
            "readOnly": True,
            "queryUrl": "https://abc123.lambda-url.us-east-1.on.aws",
        }
        status, payload = _request(server, "POST", "/api/import", {"path": "sample_data"})
        assert status == 405
        assert "read-only" in payload["error"]
    finally:
        server.shutdown()
        server.server_close()


def test_query_handler_rejects_writes():
    result = query_handler(
        {"requestContext": {"http": {"method": "POST"}}, "rawPath": "/api/summary"},
        None,
    )
    assert result["statusCode"] == 405
    assert "read-only" in result["body"]
