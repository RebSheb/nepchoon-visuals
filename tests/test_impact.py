from pathlib import Path

from audit_graph.impact import MAX_IMPACT_DEPTH, impact_view
from audit_graph.ingest import ingest_path
from audit_graph.store import SqliteStore


ACCOUNT = "111122223333"
SG = f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-0a11d17c0web001"
INSTANCE = f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/i-0a11d17c0web001"
DB = f"arn:aws:rds:us-east-1:{ACCOUNT}:db:audit-demo-db"
VPC = f"arn:aws:ec2:us-east-1:{ACCOUNT}:vpc/vpc-0a11d17c0demo001"


def _sample_store():
    store = SqliteStore(":memory:")
    ingest_path(store, Path(__file__).resolve().parents[1] / "sample_data")
    return store


def test_security_group_impact_lists_dependents_and_vpc():
    store = _sample_store()
    data = impact_view(store, SG, depth=2)
    depends = {item["id"] for item in data["dependsOn"]}
    reachable = {item["id"] for item in data["reachable"]}
    assert INSTANCE in depends
    assert DB in depends
    assert VPC in reachable
    assert data["graph"]["mode"] == "impact"
    assert data["graph"]["nodes"]
    assert all(node.get("depth") is not None for node in data["graph"]["nodes"])
    principals = {item["label"] for item in data["principals"]}
    assert "alice" in principals and "bob" in principals
    graph_ids = {node["id"] for node in data["graph"]["nodes"]}
    assert "arn:aws:s3:::synthetic-audit-artifacts-111122223333" not in graph_ids


def test_impact_depth_is_bounded():
    store = _sample_store()
    shallow = impact_view(store, SG, depth=1)
    deep = impact_view(store, SG, depth=99)
    assert shallow["depth"] == 1
    assert deep["depth"] == MAX_IMPACT_DEPTH
    shallow_ids = {node["id"] for node in shallow["graph"]["nodes"]}
    deep_ids = {node["id"] for node in deep["graph"]["nodes"]}
    assert shallow_ids <= deep_ids
    assert all(node["depth"] <= 1 for node in shallow["graph"]["nodes"])
    assert all(node["depth"] <= MAX_IMPACT_DEPTH for node in deep["graph"]["nodes"])


def test_principal_impact_starts_from_changed_resources():
    store = _sample_store()
    bob = f"arn:aws:iam::{ACCOUNT}:user/bob"
    data = impact_view(store, bob, depth=1)
    reachable = {item["id"] for item in data["reachable"]}
    assert SG in reachable
    assert data["focus"]["label"] == "bob"
    assert all(node["depth"] <= 1 for node in data["graph"]["nodes"])


def test_impact_node_count_stays_bounded():
    store = _sample_store()
    data = impact_view(store, VPC, depth=3)
    assert len(data["graph"]["nodes"]) <= 24
