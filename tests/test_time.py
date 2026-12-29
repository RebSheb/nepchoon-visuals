from audit_graph.ingest import ingest_cloudtrail_event, ingest_config_item
from audit_graph.query import resource_activity, timeline
from audit_graph.store import SqliteStore
from audit_graph.timeutil import compare_time, in_range, parse_time, time_sort_key


ACCOUNT = "111122223333"
SG = f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-1"


def test_z_and_millis_timestamps_are_the_same_instant():
    assert parse_time("2026-12-10T09:12:30Z") == parse_time("2026-12-10T09:12:30.000Z")
    assert compare_time("2026-12-10T09:12:30Z", "2026-12-10T09:12:30.000Z") == 0
    assert compare_time("2026-12-10T09:12:30.500Z", "2026-12-10T09:12:30Z") > 0
    # String order puts the later millisecond timestamp first.
    assert "2026-12-10T09:12:30.500Z" < "2026-12-10T09:12:30Z"
    ordered = sorted(
        ["2026-12-10T09:12:30.500Z", "2026-12-10T09:12:30Z"],
        key=time_sort_key,
    )
    assert ordered == ["2026-12-10T09:12:30Z", "2026-12-10T09:12:30.500Z"]


def test_range_includes_action_when_end_uses_config_millis():
    assert in_range(
        "2026-12-10T09:12:30Z",
        start="2026-12-10T09:12:30.000Z",
        end="2026-12-10T09:12:30.000Z",
    )
    assert not in_range(
        "2026-12-10T09:12:31Z",
        end="2026-12-10T09:12:30.000Z",
    )


def test_timeline_orders_mixed_cloudtrail_and_config_times():
    store = SqliteStore(":memory:")
    ingest_cloudtrail_event(
        store,
        {
            "eventID": "evt-same-second",
            "eventTime": "2026-12-10T09:12:30Z",
            "eventName": "AuthorizeSecurityGroupIngress",
            "eventSource": "ec2.amazonaws.com",
            "awsRegion": "us-east-1",
            "recipientAccountId": ACCOUNT,
            "userIdentity": {
                "type": "IAMUser",
                "arn": f"arn:aws:iam::{ACCOUNT}:user/alice",
                "accountId": ACCOUNT,
                "userName": "alice",
            },
            "requestParameters": {"groupId": "sg-1"},
        },
    )
    ingest_config_item(
        store,
        {
            "accountId": ACCOUNT,
            "awsRegion": "us-east-1",
            "resourceType": "AWS::EC2::SecurityGroup",
            "resourceId": "sg-1",
            "ARN": SG,
            "configurationItemCaptureTime": "2026-12-10T09:12:30.000Z",
            "configurationItemStatus": "OK",
            "configuration": {"groupName": "web-sg"},
            "relationships": [],
        },
    )
    ingest_config_item(
        store,
        {
            "accountId": ACCOUNT,
            "awsRegion": "us-east-1",
            "resourceType": "AWS::EC2::SecurityGroup",
            "resourceId": "sg-1",
            "ARN": SG,
            "configurationItemCaptureTime": "2026-12-10T09:12:30.500Z",
            "configurationItemStatus": "OK",
            "configuration": {"groupName": "web-sg", "changed": True},
            "relationships": [],
        },
    )

    data = timeline(
        store,
        start="2026-12-10T09:12:30.000Z",
        end="2026-12-10T09:12:30.000Z",
        resource_id=SG,
    )
    kinds = [item["kind"] for item in data["events"]]
    times = [item["time"] for item in data["events"]]
    assert "action" in kinds
    assert "2026-12-10T09:12:30Z" in times
    assert "2026-12-10T09:12:30.500Z" not in times

    full = timeline(store, resource_id=SG)
    ordered = [item["time"] for item in full["events"]]
    assert ordered == sorted(ordered, key=time_sort_key)
    assert ordered.index("2026-12-10T09:12:30Z") < ordered.index("2026-12-10T09:12:30.500Z")

    history = resource_activity(
        store, SG, start="2026-12-10T09:12:30.000Z", end="2026-12-10T09:12:30.000Z"
    )
    assert any(item["eventName"] == "AuthorizeSecurityGroupIngress" for item in history["actions"])
    captured = [item["capturedAt"] for item in history["history"]]
    assert captured == sorted(captured, key=time_sort_key)
