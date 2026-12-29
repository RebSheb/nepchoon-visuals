import threading
from http.client import HTTPConnection
from pathlib import Path

from audit_graph.demo_server import serve
from audit_graph.ingest import ingest_path
from audit_graph.report import build_report, render_report_html
from audit_graph.store import SqliteStore


ROOT = Path(__file__).resolve().parents[1]


def _sample_store():
    store = SqliteStore(":memory:")
    ingest_path(store, ROOT / "sample_data")
    return store


def test_unusual_report_lists_principals_actions_resources_and_timeline():
    store = _sample_store()
    report = build_report(store, question="unusual")
    labels = {item["label"] for item in report["principals"]}
    names = {item["eventName"] for item in report["actions"]}
    assert "bob" in labels
    assert "StopLogging" in names
    assert "AttachRolePolicy" in names
    assert report["timeline"]
    assert report["findings"]
    assert all(item["reason"] for item in report["findings"])
    resource_labels = {item["label"] for item in report["resources"]}
    assert "web-sg" in resource_labels or "app-runtime-role" in resource_labels


def test_report_html_is_shareable_and_escaped():
    store = _sample_store()
    report = build_report(
        store,
        question="unusual",
        start="2026-12-13T00:00:00Z",
        end="2026-12-13T23:59:59Z",
    )
    page = render_report_html(report)
    assert "<h1>Audit incident report</h1>" in page
    assert "bob" in page
    assert "StopLogging" in page
    assert "stops CloudTrail logging" in page
    assert "198.51.100.77" in page
    assert "<script>" not in page


def test_export_endpoint_returns_html_report():
    store = _sample_store()
    server = serve(store, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        conn = HTTPConnection(host, port, timeout=5)
        conn.request("GET", "/api/export?question=unusual&format=html")
        response = conn.getresponse()
        body = response.read().decode("utf-8")
        assert response.status == 200
        assert response.getheader("Content-Type").startswith("text/html")
        assert "Audit incident report" in body
        assert "DeleteVolume" in body
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        store.close()
