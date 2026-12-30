import gzip
import json

from audit_graph.ingest import (
    MAX_COMPRESSED_BYTES,
    MAX_DECOMPRESSED_BYTES,
    PayloadTooLarge,
    process_s3_notification,
)
from audit_graph.store import SqliteStore
from lambdas.cloudtrail_handler import handler as cloudtrail_handler


ACCOUNT = "111122223333"
KEY = f"AWSLogs/{ACCOUNT}/CloudTrail/us-east-1/2026/12/12/{ACCOUNT}_CloudTrail_us-east-1_20261212T1600Z_big.json.gz"


class _Body:
    def __init__(self, data: bytes):
        self._data = data

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            return self._data
        return self._data[:size]


class _S3:
    def __init__(self, data: bytes):
        self.data = data

    def get_object(self, Bucket, Key):
        return {"Body": _Body(self.data)}


def _notification():
    return {
        "Records": [
            {
                "s3": {
                    "bucket": {"name": "synthetic-audit-logs"},
                    "object": {"key": KEY},
                }
            }
        ]
    }


def test_oversized_cloudtrail_object_is_not_dropped_silently():
    store = SqliteStore(":memory:")
    oversized = b"\x1f\x8b" + b"0" * (MAX_COMPRESSED_BYTES + 8)
    try:
        process_s3_notification(store, _notification(), _S3(oversized))
    except PayloadTooLarge as exc:
        assert "too large" in str(exc) or "larger than" in str(exc)
        assert KEY in str(exc)
    else:
        raise AssertionError("oversized CloudTrail objects must fail ingest")
    assert store.list_nodes("Action") == []


def test_gzip_bomb_cloudtrail_object_is_not_dropped_silently():
    store = SqliteStore(":memory:")
    bomb = gzip.compress(b'{"Records":[]}' + b"0" * (MAX_DECOMPRESSED_BYTES + 64))
    try:
        process_s3_notification(store, _notification(), _S3(bomb))
    except PayloadTooLarge as exc:
        assert KEY in str(exc)
        assert "too large" in str(exc)
    else:
        raise AssertionError("gzip bombs must fail ingest")
    assert store.list_nodes("Action") == []


def test_oversized_cloudtrail_message_is_reported_for_retry(monkeypatch):
    oversized = b"\x1f\x8b" + b"0" * (MAX_COMPRESSED_BYTES + 8)

    class FakeStore:
        pass

    monkeypatch.setenv("GRAPH_TABLE", "unused")
    monkeypatch.setattr("lambdas.cloudtrail_handler.DynamoStore", lambda name: FakeStore())
    monkeypatch.setattr(
        "lambdas.cloudtrail_handler.boto3.client",
        lambda service: _S3(oversized),
    )
    event = {
        "Records": [
            {
                "messageId": "msg-oversize",
                "body": json.dumps(_notification()),
            }
        ]
    }
    result = cloudtrail_handler(event, None)
    assert result["batchItemFailures"] == [{"itemIdentifier": "msg-oversize"}]
