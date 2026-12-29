from audit_graph.identity import canonical_principal
from audit_graph.ingest import ingest_cloudtrail_event, ingest_config_item, ingest_path
from audit_graph.query import (
    overview_graph,
    principal_activity,
    resource_activity,
    sensitive_changes,
    summary,
)
from audit_graph.store import SqliteStore


ACCOUNT = "111122223333"


def _store():
    return SqliteStore(":memory:")


def _alice():
    return {
        "type": "IAMUser",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/alice",
        "accountId": ACCOUNT,
        "userName": "alice",
    }


def _role(session):
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/deploy-role/{session}",
        "accountId": ACCOUNT,
        "sessionContext": {
            "sessionIssuer": {
                "arn": f"arn:aws:iam::{ACCOUNT}:role/deploy-role",
                "accountId": ACCOUNT,
                "userName": "deploy-role",
            }
        },
    }


def test_assumed_role_sessions_share_one_principal():
    first = canonical_principal(_role("session-a"))
    second = canonical_principal(_role("session-b"))
    assert first["id"] == second["id"]
    assert first["id"].endswith(":assumed-role/deploy-role")
    assert first["roleArn"].endswith(":role/deploy-role")


def test_same_timestamp_events_stay_separate():
    store = _store()
    shared_time = "2026-12-10T10:00:00Z"
    ingest_cloudtrail_event(
        store,
        {
            "eventID": "evt-a",
            "eventTime": shared_time,
            "eventName": "RunInstances",
            "eventSource": "ec2.amazonaws.com",
            "awsRegion": "us-east-1",
            "recipientAccountId": ACCOUNT,
            "userIdentity": _role("session-a"),
            "responseElements": {
                "instancesSet": {"items": [{"instanceId": "i-aaa"}]}
            },
        },
    )
    ingest_cloudtrail_event(
        store,
        {
            "eventID": "evt-b",
            "eventTime": shared_time,
            "eventName": "CreateBucket",
            "eventSource": "s3.amazonaws.com",
            "awsRegion": "us-east-1",
            "recipientAccountId": ACCOUNT,
            "userIdentity": _alice(),
            "requestParameters": {"bucketName": "example-bucket"},
        },
    )
    actions = store.list_nodes("Action")
    assert len(actions) == 2
    alice_edges = store.edges_from(f"arn:aws:iam::{ACCOUNT}:user/alice", "PERFORMED")
    role_edges = store.edges_from(
        f"arn:aws:sts::{ACCOUNT}:assumed-role/deploy-role", "PERFORMED"
    )
    assert [edge["dst"] for edge in alice_edges] == ["action:evt-b"]
    assert [edge["dst"] for edge in role_edges] == ["action:evt-a"]


def test_replay_does_not_duplicate_actions():
    store = _store()
    event = {
        "eventID": "evt-replay",
        "eventTime": "2026-12-10T10:00:00Z",
        "eventName": "CreateSecurityGroup",
        "eventSource": "ec2.amazonaws.com",
        "awsRegion": "us-east-1",
        "recipientAccountId": ACCOUNT,
        "userIdentity": _alice(),
        "requestParameters": {"groupName": "web-sg", "vpcId": "vpc-1"},
        "responseElements": {"groupId": "sg-1"},
    }
    assert ingest_cloudtrail_event(store, event) == "stored"
    assert ingest_cloudtrail_event(store, event) == "duplicate"
    assert len(store.list_nodes("Action")) == 1


def test_failed_call_is_recorded_without_create_edge():
    store = _store()
    result = ingest_cloudtrail_event(
        store,
        {
            "eventID": "evt-denied",
            "eventTime": "2026-12-12T16:10:00Z",
            "eventName": "DeleteBucket",
            "eventSource": "s3.amazonaws.com",
            "awsRegion": "us-east-1",
            "recipientAccountId": ACCOUNT,
            "userIdentity": _alice(),
            "requestParameters": {"bucketName": "example-bucket"},
            "errorCode": "AccessDenied",
            "errorMessage": "denied",
        },
    )
    assert result == "stored"
    action = store.get_node("action:evt-denied")
    assert action["props"]["outcome"] == "failed"
    created = store.edges_from(f"arn:aws:iam::{ACCOUNT}:user/alice", "CREATED")
    assert created == []
    touched = store.edges_to("arn:aws:s3:::example-bucket", "ACTED_ON")
    assert len(touched) == 1


def test_read_only_and_malformed_events_are_skipped():
    store = _store()
    assert (
        ingest_cloudtrail_event(
            store,
            {
                "eventID": "evt-ro",
                "eventTime": "2026-12-13T09:00:00Z",
                "eventName": "DescribeInstances",
                "userIdentity": _alice(),
                "readOnly": True,
            },
        )
        == "skipped"
    )
    assert ingest_cloudtrail_event(store, {"eventName": "CreateVpc"}) == "malformed"
    assert store.list_nodes("Action") == []


def test_config_relationship_resource_ids_resolve_to_arns():
    store = _store()
    ingest_cloudtrail_event(
        store,
        {
            "eventID": "evt-sg",
            "eventTime": "2026-12-10T09:10:00Z",
            "eventName": "CreateSecurityGroup",
            "eventSource": "ec2.amazonaws.com",
            "awsRegion": "us-east-1",
            "recipientAccountId": ACCOUNT,
            "userIdentity": _alice(),
            "responseElements": {"groupId": "sg-1"},
            "requestParameters": {"vpcId": "vpc-1", "groupName": "web-sg"},
        },
    )
    ingest_config_item(
        store,
        {
            "accountId": ACCOUNT,
            "awsRegion": "us-east-1",
            "resourceType": "AWS::EC2::Instance",
            "resourceId": "i-1",
            "ARN": f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/i-1",
            "configurationItemCaptureTime": "2026-12-10T10:01:00.000Z",
            "configurationItemStatus": "ResourceDiscovered",
            "configuration": {"instanceType": "t3.micro"},
            "relationships": [
                {
                    "resourceId": "sg-1",
                    "resourceType": "AWS::EC2::SecurityGroup",
                    "relationshipName": "Is associated with SecurityGroup",
                }
            ],
        },
    )
    instance = f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/i-1"
    security_group = f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-1"
    edges = store.edges_from(instance)
    assert any(
        edge["dst"] == security_group and edge["rel"] == "IS_ASSOCIATED_WITH_SECURITYGROUP"
        for edge in edges
    )
    assert store.get_node(security_group) is not None


def test_config_history_keeps_each_snapshot():
    store = _store()
    base = {
        "accountId": ACCOUNT,
        "awsRegion": "us-east-1",
        "resourceType": "AWS::EC2::SecurityGroup",
        "resourceId": "sg-1",
        "ARN": f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-1",
        "configurationItemStatus": "OK",
        "relationships": [],
    }
    ingest_config_item(
        store,
        {
            **base,
            "configurationItemCaptureTime": "2026-12-10T09:12:30.000Z",
            "configuration": {"ipPermissions": [{"fromPort": 443}]},
        },
    )
    ingest_config_item(
        store,
        {
            **base,
            "configurationItemCaptureTime": "2026-12-12T14:22:20.000Z",
            "configuration": {"ipPermissions": [{"fromPort": 22}]},
        },
    )
    versions = store.list_versions(
        f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-1"
    )
    assert len(versions) == 2


def test_sample_data_end_to_end(tmp_path):
    from pathlib import Path
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    subprocess.check_call([sys.executable, str(root / "scripts" / "generate_sample_data.py")])
    store = _store()
    first = ingest_path(store, root / "sample_data")
    second = ingest_path(store, root / "sample_data")
    stats = summary(store)
    assert first["stored"] > 0
    assert second["duplicate"] >= first["stored"]
    assert stats["actions"] == first["stored"] - first.get("config_stored", 0) or stats["actions"] > 0
    # Actions come only from CloudTrail; Config adds resources and history.
    assert stats["actions"] >= 10
    assert stats["failedActions"] == 1

    bob = f"arn:aws:iam::{ACCOUNT}:user/bob"
    activity = principal_activity(store, bob)
    names = {item["eventName"] for item in activity["actions"]}
    assert "AuthorizeSecurityGroupIngress" in names
    assert "DeleteBucket" in names

    sg = f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-0a11d17c0web001"
    touched = resource_activity(store, sg)
    principals = {item["label"] for item in touched["principals"]}
    assert "alice" in principals and "bob" in principals
    assert len(touched["history"]) >= 2

    sensitive = sensitive_changes(store)
    assert any(item["eventName"] == "AuthorizeSecurityGroupIngress" for item in sensitive["actions"])

    graph = overview_graph(store)
    assert graph["nodes"]
    assert all(edge["src"] and edge["dst"] for edge in graph["edges"])
    # Overview should stay small enough to read.
    assert len(graph["nodes"]) <= 36

    role_principal = f"arn:aws:sts::{ACCOUNT}:assumed-role/deploy-role"
    assert store.get_node(role_principal) is not None
    # Two sessions, one principal, both mutations kept.
    role_actions = principal_activity(store, role_principal)["actions"]
    assert {item["eventName"] for item in role_actions} >= {"RunInstances", "StopInstances"}
