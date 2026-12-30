import gzip
import json
from pathlib import Path

from audit_graph.aws_query import AwsQueryError, fetch_query, region_from_function_url
from audit_graph.ingest import (
    MAX_COMPRESSED_BYTES,
    MAX_DECOMPRESSED_BYTES,
    ingest_log_bytes,
    ingest_path,
)
from audit_graph.query import resource_history, summary
from audit_graph.store import SqliteStore


ACCOUNT = "111122223333"


def test_import_gzipped_cloudtrail_and_config_snapshot(tmp_path):
    log = {
        "Records": [
            {
                "eventID": "evt-import-1",
                "eventTime": "2026-12-14T09:00:00Z",
                "eventName": "CreateSecurityGroup",
                "eventSource": "ec2.amazonaws.com",
                "awsRegion": "us-east-1",
                "recipientAccountId": ACCOUNT,
                "userIdentity": {
                    "type": "IAMUser",
                    "arn": f"arn:aws:iam::{ACCOUNT}:user/alice",
                    "accountId": ACCOUNT,
                    "userName": "alice",
                },
                "requestParameters": {"groupName": "import-sg", "vpcId": "vpc-1"},
                "responseElements": {"groupId": "sg-import-1"},
            }
        ]
    }
    log_path = tmp_path / "imported.json.gz"
    log_path.write_bytes(gzip.compress(json.dumps(log).encode("utf-8")))

    snapshot = {
        "fileVersion": "1.0",
        "configurationItems": [
            {
                "accountId": ACCOUNT,
                "awsRegion": "us-east-1",
                "resourceType": "AWS::EC2::SecurityGroup",
                "resourceId": "sg-import-1",
                "resourceName": "import-sg",
                "ARN": f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-import-1",
                "configurationItemCaptureTime": "2026-12-14T09:00:20.000Z",
                "configurationItemStatus": "OK",
                "configuration": {"groupName": "import-sg"},
                "relationships": [],
            }
        ],
    }
    (tmp_path / "ConfigSnapshot.json").write_text(json.dumps(snapshot))

    store = SqliteStore(":memory:")
    first = ingest_path(store, tmp_path)
    second = ingest_path(store, tmp_path)
    assert first["stored"] == 2
    assert second["duplicate"] == 2
    assert summary(store)["actions"] == 1
    history = resource_history(
        store, f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-import-1"
    )
    assert len(history["history"]) == 1
    assert store.get_node(
        f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-import-1"
    )["label"] == "import-sg"


def test_sample_import_example_is_a_config_snapshot():
    store = SqliteStore(":memory:")
    root = Path(__file__).resolve().parents[1]
    counts = ingest_path(store, root / "sample_data" / "import-example")
    assert counts["stored"] >= 2
    history = resource_history(
        store, "arn:aws:ec2:us-east-1:111122223333:security-group/sg-0a11d17c0web001"
    )
    assert history["history"]
    volume = store.get_node(
        "arn:aws:ec2:us-east-1:111122223333:volume/vol-0a11d17c0import1"
    )
    assert volume is not None
    assert volume["label"] == "imported-volume"


def test_default_sample_walk_skips_import_example():
    store = SqliteStore(":memory:")
    root = Path(__file__).resolve().parents[1]
    ingest_path(store, root / "sample_data")
    assert (
        store.get_node("arn:aws:ec2:us-east-1:111122223333:volume/vol-0a11d17c0import1")
        is None
    )


def test_ingest_path_reports_skipped_and_oversized_files(tmp_path):
    (tmp_path / "notes.txt").write_text("not a log")
    digest = tmp_path / "AWSLogs" / ACCOUNT / "CloudTrail-Digest" / "digest.json.gz"
    digest.parent.mkdir(parents=True)
    digest.write_bytes(gzip.compress(b'{"digestPublicKeyFingerprint":"abc"}'))
    huge = tmp_path / "huge.json"
    huge.write_bytes(b"{" + b"0" * (MAX_COMPRESSED_BYTES + 8))
    report = {"skippedFiles": [], "oversizedFiles": []}
    store = SqliteStore(":memory:")
    counts = ingest_path(store, tmp_path, file_report=report)
    assert counts["skipped"] >= 2
    assert counts["oversized"] == 1
    assert "notes.txt" in report["skippedFiles"]
    assert any("CloudTrail-Digest" in name for name in report["skippedFiles"])
    assert "huge.json" in report["oversizedFiles"]


def test_gzip_bomb_is_rejected_during_ingest():
    store = SqliteStore(":memory:")
    bomb = gzip.compress(b'{"Records":[{"eventName":"CreateVpc"}]}' + b"0" * (MAX_DECOMPRESSED_BYTES + 8))
    counts = ingest_log_bytes(store, bomb)
    assert counts["oversized"] == 1
    assert counts["malformed"] == 0
    assert summary(store)["actions"] == 0


def test_function_url_region_and_read_only_path():
    url = "https://abc123.lambda-url.us-east-1.on.aws/"
    assert region_from_function_url(url) == "us-east-1"
    try:
        fetch_query(url, "/admin", region="us-east-1")
    except AwsQueryError as exc:
        assert "only /api/" in str(exc)
    else:
        raise AssertionError("non-query paths must be rejected")


def test_fetch_query_signs_get_and_does_not_send_credentials(monkeypatch):
    captured = {}

    class FakeResponse:
        def read(self):
            return b'{"actions": 1}'

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_sign(url, region, session=None):
        captured["url"] = url
        captured["region"] = region
        return {"Authorization": "signed", "Accept": "application/json"}

    def fake_urlopen(request, timeout=20):
        captured["method"] = request.get_method()
        captured["headers"] = dict(request.header_items())
        return FakeResponse()

    monkeypatch.setattr("audit_graph.aws_query._sign_get", fake_sign)
    monkeypatch.setattr("audit_graph.aws_query.urlopen", fake_urlopen)
    payload = fetch_query(
        "https://abc123.lambda-url.us-west-2.on.aws",
        "/api/summary",
        {"start": "2026-12-10T00:00:00Z"},
    )
    assert payload == {"actions": 1}
    assert captured["method"] == "GET"
    assert captured["region"] == "us-west-2"
    assert "start=2026-12-10" in captured["url"]
    assert "Authorization" in captured["headers"]
    assert "secret" not in json.dumps(captured["headers"]).lower()
