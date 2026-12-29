from pathlib import Path

from audit_graph.anomaly import unusual_activity
from audit_graph.ingest import ingest_cloudtrail_event, ingest_path
from audit_graph.store import SqliteStore


ACCOUNT = "111122223333"


def _user(name):
    return {
        "type": "IAMUser",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "accountId": ACCOUNT,
        "userName": name,
    }


def test_sample_data_flags_new_ip_burst_and_high_risk_changes():
    store = SqliteStore(":memory:")
    ingest_path(store, Path(__file__).resolve().parents[1] / "sample_data")
    findings = unusual_activity(store)["findings"]
    kinds = {item["kind"] for item in findings}
    assert kinds >= {"new-source-ip", "deletion-burst", "high-risk"}

    reasons = " ".join(item["reason"] for item in findings)
    assert "198.51.100.77" in reasons
    assert "203.0.113.10" in reasons
    assert "deletion calls" in reasons
    assert "stops CloudTrail logging" in reasons
    assert "0.0.0.0/0" in reasons
    assert "broad permissions" in reasons
    assert all(item["reason"] for item in findings)


def test_first_source_ip_is_not_flagged():
    store = SqliteStore(":memory:")
    ingest_cloudtrail_event(
        store,
        {
            "eventID": "evt-first-ip",
            "eventTime": "2026-12-10T09:00:00Z",
            "eventName": "CreateVpc",
            "eventSource": "ec2.amazonaws.com",
            "awsRegion": "us-east-1",
            "recipientAccountId": ACCOUNT,
            "sourceIPAddress": "203.0.113.10",
            "userIdentity": _user("alice"),
            "responseElements": {"vpc": {"vpcId": "vpc-1"}},
        },
    )
    findings = unusual_activity(store)["findings"]
    assert findings == []


def test_unusual_activity_respects_the_time_window():
    store = SqliteStore(":memory:")
    ingest_path(store, Path(__file__).resolve().parents[1] / "sample_data")
    findings = unusual_activity(
        store, start="2026-12-10T00:00:00Z", end="2026-12-10T23:59:59Z"
    )["findings"]
    assert all(item["eventTime"].startswith("2026-12-10") for item in findings)
    assert not any(item["kind"] == "new-source-ip" for item in findings)
