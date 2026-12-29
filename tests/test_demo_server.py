import base64
import gzip
import json
import threading
from http.client import HTTPConnection
from pathlib import Path

from audit_graph.demo_server import MAX_IMPORT_BYTES, serve
from audit_graph.ingest import MAX_DECOMPRESSED_BYTES, ingest_path
from audit_graph.store import SqliteStore
from lambdas.query_handler import handler as query_handler


ROOT = Path(__file__).resolve().parents[1]


def _start(store=None, aws_query_url=""):
    server = serve(store, "127.0.0.1", 0, aws_query_url=aws_query_url)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _origin(server):
    host, port = server.server_address
    return f"http://{host}:{port}"


def _request(server, method, path, body=None, headers=None):
    host, port = server.server_address
    conn = HTTPConnection(host, port, timeout=5)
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


def test_import_rejects_cross_site_text_plain_and_foreign_origin():
    store = SqliteStore(":memory:")
    ingest_path(store, ROOT / "sample_data" / "cloudtrail")
    before = store.list_nodes("Action")
    server = _start(store)
    try:
        host, port = server.server_address
        conn = HTTPConnection(host, port, timeout=5)
        body = json.dumps({"path": str(ROOT / "sample_data" / "import-example")}).encode("utf-8")
        conn.request(
            "POST",
            "/api/import",
            body=body,
            headers={
                "Content-Type": "text/plain",
                "Origin": "https://evil.example",
            },
        )
        response = conn.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        conn.close()
        assert response.status == 403
        assert "cross-site" in payload["error"]
        assert store.list_nodes("Action") == before

        status, denied = _request(
            server,
            "POST",
            "/api/import",
            {"path": str(ROOT / "sample_data" / "import-example")},
            headers={"Origin": "https://evil.example"},
        )
        assert status == 403
        assert "cross-site" in denied["error"]
        assert store.get_node(
            "arn:aws:ec2:us-east-1:111122223333:volume/vol-0a11d17c0import1"
        ) is None
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_dns_rebinding_host_is_rejected():
    store = SqliteStore(":memory:")
    ingest_path(store, ROOT / "sample_data")
    server = _start(store)
    try:
        host, port = server.server_address
        conn = HTTPConnection(host, port, timeout=5)
        conn.putrequest("GET", "/api/summary", skip_host=True)
        conn.putheader("Host", "evil.example")
        conn.endheaders()
        response = conn.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        conn.close()
        assert response.status == 403
        assert payload["error"] == "invalid host"

        conn = HTTPConnection(host, port, timeout=5)
        body = json.dumps({"path": str(ROOT / "sample_data" / "import-example")}).encode("utf-8")
        conn.putrequest("POST", "/api/import", skip_host=True)
        conn.putheader("Host", "evil.example")
        conn.putheader("Origin", "http://evil.example")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(len(body)))
        conn.endheaders()
        conn.send(body)
        response = conn.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        conn.close()
        assert response.status == 403
        assert payload["error"] == "invalid host"
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_import_rejects_oversized_body_before_reading():
    store = SqliteStore(":memory:")
    server = _start(store)
    try:
        host, port = server.server_address
        conn = HTTPConnection(host, port, timeout=5)
        conn.putrequest("POST", "/api/import")
        conn.putheader("Origin", _origin(server))
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(MAX_IMPORT_BYTES + 1))
        conn.endheaders()
        response = conn.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        conn.close()
        assert response.status == 413
        assert "too large" in payload["error"]
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_import_caps_decompressed_gzip():
    store = SqliteStore(":memory:")
    server = _start(store)
    try:
        bomb = gzip.compress(b'{"Records":[]}' + b"0" * (MAX_DECOMPRESSED_BYTES + 64))
        status, payload = _request(
            server,
            "POST",
            "/api/import",
            {
                "files": [
                    {
                        "name": "bomb.json.gz",
                        "content": base64.b64encode(bomb).decode("ascii"),
                    }
                ]
            },
        )
        assert status == 200
        assert payload["counts"]["oversized"] >= 1
        assert payload["counts"]["stored"] == 0
        assert "bomb.json.gz" in payload["oversizedFiles"]
        assert payload["summary"]["actions"] == 0
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_import_reports_skipped_digest_and_oversized_upload(tmp_path):
    store = SqliteStore(":memory:")
    server = _start(store)
    try:
        digest_dir = tmp_path / "logs"
        digest = digest_dir / "CloudTrail-Digest" / "digest.json"
        digest.parent.mkdir(parents=True)
        digest.write_text('{"digestPublicKeyFingerprint":"abc"}')
        (digest_dir / "readme.txt").write_text("skip me")
        status, payload = _request(
            server,
            "POST",
            "/api/import",
            {"path": str(digest_dir)},
        )
        assert status == 200
        assert payload["counts"]["skipped"] >= 2
        assert any("digest.json" in name for name in payload["skippedFiles"])
        assert "readme.txt" in payload["skippedFiles"]

        bomb = gzip.compress(b'{"Records":[]}' + b"0" * (MAX_DECOMPRESSED_BYTES + 64))
        status, oversized = _request(
            server,
            "POST",
            "/api/import",
            {
                "files": [
                    {
                        "name": "bomb.json.gz",
                        "content": base64.b64encode(bomb).decode("ascii"),
                    }
                ]
            },
        )
        assert status == 200
        assert oversized["counts"]["oversized"] >= 1
        assert "bomb.json.gz" in oversized["oversizedFiles"]
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_aws_mode_is_read_only_and_does_not_import():
    server = _start(None, aws_query_url="https://abc123.lambda-url.us-east-1.on.aws")
    try:
        status, source = _request(server, "GET", "/api/source")
        assert status == 200
        assert source["mode"] == "aws"
        assert source["readOnly"] is True
        assert source["queryUrl"] == "https://abc123.lambda-url.us-east-1.on.aws"
        assert source["ask"]["enabled"] is False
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
