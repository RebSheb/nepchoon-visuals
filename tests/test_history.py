from pathlib import Path

from audit_graph.diff import annotate_history, diff_snapshots
from audit_graph.ingest import ingest_path
from audit_graph.query import snapshot_diff, timeline
from audit_graph.store import SqliteStore
from audit_graph.timeutil import time_sort_key


ACCOUNT = "111122223333"
SG = f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-0a11d17c0web001"


def _sample_store():
    store = SqliteStore(":memory:")
    root = Path(__file__).resolve().parents[1]
    ingest_path(store, root / "sample_data")
    return store


def test_security_group_diff_shows_ssh_open_and_close():
    store = _sample_store()
    history = snapshot_diff(store, SG)
    versions = history["history"]
    assert len(versions) >= 3

    opened = snapshot_diff(store, SG, versions[0]["id"], versions[1]["id"])
    paths = {item["path"] for item in opened["changes"]}
    assert "configuration.ipPermissions" in paths
    after = opened["after"]["snapshot"]["configuration"]["ipPermissions"]
    assert any(rule.get("fromPort") == 22 for rule in after)

    closed = snapshot_diff(store, SG, versions[1]["id"], versions[2]["id"])
    before = closed["before"]["snapshot"]["configuration"]["ipPermissions"]
    after = closed["after"]["snapshot"]["configuration"]["ipPermissions"]
    assert any(rule.get("fromPort") == 22 for rule in before)
    assert all(rule.get("fromPort") != 22 for rule in after)


def test_annotate_history_marks_first_snapshot_as_added():
    versions = annotate_history(
        [
            {
                "id": "v1",
                "capturedAt": "2026-12-10T09:12:30.000Z",
                "status": "OK",
                "snapshot": {"configuration": {"groupName": "web-sg"}, "tags": {}},
            }
        ]
    )
    assert versions[0]["changes"]
    assert versions[0]["changes"][0]["change"] == "added"


def test_diff_snapshots_reports_removed_fields():
    changes = diff_snapshots(
        {"configuration": {"publiclyAccessible": True}, "tags": {"Env": "demo"}},
        {"configuration": {}, "tags": {}},
    )
    kinds = {(item["path"], item["change"]) for item in changes}
    assert ("configuration.publiclyAccessible", "removed") in kinds
    assert ("tags.Env", "removed") in kinds


def test_resource_timeline_includes_actions_and_config_snapshots():
    store = _sample_store()
    data = timeline(store, resource_id=SG)
    kinds = {item["kind"] for item in data["events"]}
    assert kinds == {"action", "config"}
    times = [item["time"] for item in data["events"]]
    assert times == sorted(times, key=time_sort_key)
    assert any(item["label"] == "AuthorizeSecurityGroupIngress" for item in data["events"])
    assert data["truncated"] is False


def test_timeline_respects_the_time_window():
    store = _sample_store()
    data = timeline(store, start="2026-12-12T00:00:00Z", end="2026-12-12T23:59:59Z")
    assert data["events"]
    assert all(item["time"].startswith("2026-12-12") for item in data["events"])
    assert all(item["kind"] == "action" for item in data["events"])
