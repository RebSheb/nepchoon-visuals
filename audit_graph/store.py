"""Graph storage used by the local demo and the AWS Lambdas."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable

from audit_graph.timeutil import time_sort_key


class GraphStore:
    """Minimal graph interface. Implementations must be idempotent on ids."""

    def upsert_node(
        self,
        node_id: str,
        kind: str,
        label: str,
        props: dict[str, Any],
        updated_at: str,
    ) -> None:
        raise NotImplementedError

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def list_nodes(self, kind: str | None = None) -> list[dict[str, Any]]:
        raise NotImplementedError

    def upsert_edge(
        self,
        src: str,
        dst: str,
        rel: str,
        props: dict[str, Any] | None = None,
        timestamp: str = "",
    ) -> None:
        raise NotImplementedError

    def edges_from(self, src: str, rel: str | None = None) -> list[dict[str, Any]]:
        raise NotImplementedError

    def edges_to(self, dst: str, rel: str | None = None) -> list[dict[str, Any]]:
        raise NotImplementedError

    def list_edges(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def add_version(
        self,
        resource_id: str,
        captured_at: str,
        status: str,
        snapshot: dict[str, Any],
    ) -> bool:
        raise NotImplementedError

    def list_versions(self, resource_id: str) -> list[dict[str, Any]]:
        raise NotImplementedError

    def mark_processed(self, event_id: str) -> bool:
        """Return True if this id is new, False if it was already stored."""
        raise NotImplementedError

    def alias(self, alias: str, resource_id: str) -> None:
        raise NotImplementedError

    def resolve_alias(self, alias: str) -> str | None:
        raise NotImplementedError

    def close(self) -> None:
        return None


class SqliteStore(GraphStore):
    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                label TEXT NOT NULL,
                props TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS edges (
                id TEXT PRIMARY KEY,
                src TEXT NOT NULL,
                dst TEXT NOT NULL,
                rel TEXT NOT NULL,
                props TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS edges_src ON edges(src, rel);
            CREATE INDEX IF NOT EXISTS edges_dst ON edges(dst, rel);
            CREATE TABLE IF NOT EXISTS versions (
                id TEXT PRIMARY KEY,
                resource_id TEXT NOT NULL,
                captured_at TEXT NOT NULL,
                status TEXT NOT NULL,
                snapshot TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS versions_resource ON versions(resource_id, captured_at);
            CREATE TABLE IF NOT EXISTS processed (
                event_id TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS aliases (
                alias TEXT PRIMARY KEY,
                resource_id TEXT NOT NULL
            );
            """
        )
        self.conn.commit()

    def upsert_node(self, node_id, kind, label, props, updated_at) -> None:
        current = self.get_node(node_id)
        merged = dict(current["props"]) if current else {}
        merged.update({k: v for k, v in props.items() if v is not None})
        label = _preferred_label(current, label, merged)
        self.conn.execute(
            """
            INSERT INTO nodes(id, kind, label, props, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                kind=excluded.kind,
                label=excluded.label,
                props=excluded.props,
                updated_at=excluded.updated_at
            """,
            (node_id, kind, label, json.dumps(merged, default=str), updated_at),
        )
        self.conn.commit()

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
        return _node_from_row(row) if row else None

    def list_nodes(self, kind: str | None = None) -> list[dict[str, Any]]:
        if kind:
            rows = self.conn.execute(
                "SELECT * FROM nodes WHERE kind = ? ORDER BY label", (kind,)
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM nodes ORDER BY kind, label").fetchall()
        return [_node_from_row(row) for row in rows]

    def upsert_edge(self, src, dst, rel, props=None, timestamp="") -> None:
        edge_id = f"{src}|{rel}|{dst}"
        self.conn.execute(
            """
            INSERT INTO edges(id, src, dst, rel, props, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                props=excluded.props,
                timestamp=excluded.timestamp
            """,
            (edge_id, src, dst, rel, json.dumps(props or {}, default=str), timestamp or ""),
        )
        self.conn.commit()

    def edges_from(self, src: str, rel: str | None = None) -> list[dict[str, Any]]:
        if rel:
            rows = self.conn.execute(
                "SELECT * FROM edges WHERE src = ? AND rel = ? ORDER BY timestamp",
                (src, rel),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM edges WHERE src = ? ORDER BY timestamp", (src,)
            ).fetchall()
        return [_edge_from_row(row) for row in rows]

    def edges_to(self, dst: str, rel: str | None = None) -> list[dict[str, Any]]:
        if rel:
            rows = self.conn.execute(
                "SELECT * FROM edges WHERE dst = ? AND rel = ? ORDER BY timestamp",
                (dst, rel),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM edges WHERE dst = ? ORDER BY timestamp", (dst,)
            ).fetchall()
        return [_edge_from_row(row) for row in rows]

    def list_edges(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM edges ORDER BY timestamp").fetchall()
        return [_edge_from_row(row) for row in rows]

    def add_version(self, resource_id, captured_at, status, snapshot) -> bool:
        version_id = f"{resource_id}|{captured_at}|{status}"
        existing = self.conn.execute(
            "SELECT 1 FROM versions WHERE id = ?", (version_id,)
        ).fetchone()
        if existing:
            return False
        self.conn.execute(
            """
            INSERT INTO versions(id, resource_id, captured_at, status, snapshot)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                version_id,
                resource_id,
                captured_at,
                status,
                json.dumps(snapshot, default=str),
            ),
        )
        self.conn.commit()
        return True

    def list_versions(self, resource_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT * FROM versions
            WHERE resource_id = ?
            """,
            (resource_id,),
        ).fetchall()
        versions = [
            {
                "id": row["id"],
                "resourceId": row["resource_id"],
                "capturedAt": row["captured_at"],
                "status": row["status"],
                "snapshot": json.loads(row["snapshot"]),
            }
            for row in rows
        ]
        versions.sort(key=lambda item: time_sort_key(item["capturedAt"]))
        return versions

    def mark_processed(self, event_id: str) -> bool:
        try:
            self.conn.execute(
                "INSERT INTO processed(event_id) VALUES (?)", (event_id,)
            )
            self.conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def alias(self, alias: str, resource_id: str) -> None:
        if not alias:
            return
        self.conn.execute(
            """
            INSERT INTO aliases(alias, resource_id) VALUES (?, ?)
            ON CONFLICT(alias) DO UPDATE SET resource_id=excluded.resource_id
            """,
            (alias, resource_id),
        )
        self.conn.commit()

    def resolve_alias(self, alias: str) -> str | None:
        row = self.conn.execute(
            "SELECT resource_id FROM aliases WHERE alias = ?", (alias,)
        ).fetchone()
        return row["resource_id"] if row else None

    def close(self) -> None:
        self.conn.close()


class DynamoStore(GraphStore):
    """Single-table DynamoDB store. Uses the Lambda runtime boto3."""

    def __init__(self, table_name: str, dynamodb=None) -> None:
        import boto3

        self.table_name = table_name
        resource = dynamodb or boto3.resource("dynamodb")
        self.table = resource.Table(table_name)

    def upsert_node(self, node_id, kind, label, props, updated_at) -> None:
        current = self.get_node(node_id)
        merged = dict(current["props"]) if current else {}
        merged.update({k: v for k, v in props.items() if v is not None})
        label = _preferred_label(current, label, merged)
        self.table.put_item(
            Item={
                "pk": f"N#{node_id}",
                "sk": "META",
                "entity": "node",
                "id": node_id,
                "kind": kind,
                "label": label,
                "props": json.dumps(merged, default=str),
                "updatedAt": updated_at,
                "gsi1pk": f"K#{kind}",
                "gsi1sk": f"N#{label}#{node_id}",
            }
        )

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        response = self.table.get_item(Key={"pk": f"N#{node_id}", "sk": "META"})
        item = response.get("Item")
        return _node_from_item(item) if item else None

    def list_nodes(self, kind: str | None = None) -> list[dict[str, Any]]:
        if kind:
            items = _query_gsi(self.table, "gsi1", "gsi1pk", f"K#{kind}")
        else:
            items = _scan_prefix(self.table, "entity", "node")
        return [_node_from_item(item) for item in items]

    def upsert_edge(self, src, dst, rel, props=None, timestamp="") -> None:
        payload = {
            "entity": "edge",
            "src": src,
            "dst": dst,
            "rel": rel,
            "props": json.dumps(props or {}, default=str),
            "timestamp": timestamp or "",
        }
        self.table.put_item(Item={"pk": f"N#{src}", "sk": f"E#{rel}#{dst}", **payload})
        self.table.put_item(Item={"pk": f"N#{dst}", "sk": f"I#{rel}#{src}", **payload})

    def edges_from(self, src: str, rel: str | None = None) -> list[dict[str, Any]]:
        prefix = f"E#{rel}#" if rel else "E#"
        return [_edge_from_item(item) for item in _query_pk(self.table, f"N#{src}", prefix)]

    def edges_to(self, dst: str, rel: str | None = None) -> list[dict[str, Any]]:
        prefix = f"I#{rel}#" if rel else "I#"
        return [_edge_from_item(item) for item in _query_pk(self.table, f"N#{dst}", prefix)]

    def list_edges(self) -> list[dict[str, Any]]:
        items = _scan_prefix(self.table, "entity", "edge")
        # Outgoing copies only, so each relationship is returned once.
        return [_edge_from_item(item) for item in items if str(item.get("sk", "")).startswith("E#")]

    def add_version(self, resource_id, captured_at, status, snapshot) -> bool:
        key = {"pk": f"N#{resource_id}", "sk": f"V#{captured_at}#{status}"}
        existing = self.table.get_item(Key=key).get("Item")
        if existing:
            return False
        self.table.put_item(
            Item={
                **key,
                "entity": "version",
                "resourceId": resource_id,
                "capturedAt": captured_at,
                "status": status,
                "snapshot": json.dumps(snapshot, default=str),
            }
        )
        return True

    def list_versions(self, resource_id: str) -> list[dict[str, Any]]:
        items = _query_pk(self.table, f"N#{resource_id}", "V#")
        versions = [
            {
                "id": f"{item['resourceId']}|{item['capturedAt']}|{item['status']}",
                "resourceId": item["resourceId"],
                "capturedAt": item["capturedAt"],
                "status": item["status"],
                "snapshot": json.loads(item.get("snapshot") or "{}"),
            }
            for item in items
        ]
        versions.sort(key=lambda item: time_sort_key(item["capturedAt"]))
        return versions

    def mark_processed(self, event_id: str) -> bool:
        try:
            self.table.put_item(
                Item={"pk": f"P#{event_id}", "sk": "META", "entity": "processed"},
                ConditionExpression="attribute_not_exists(pk)",
            )
            return True
        except Exception as exc:  # ConditionalCheckFailedException
            if exc.__class__.__name__ == "ConditionalCheckFailedException":
                return False
            error = getattr(exc, "response", {})
            if error.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise

    def alias(self, alias: str, resource_id: str) -> None:
        if not alias:
            return
        self.table.put_item(
            Item={
                "pk": f"A#{alias}",
                "sk": "META",
                "entity": "alias",
                "resourceId": resource_id,
            }
        )

    def resolve_alias(self, alias: str) -> str | None:
        item = self.table.get_item(Key={"pk": f"A#{alias}", "sk": "META"}).get("Item")
        return item.get("resourceId") if item else None


def _preferred_label(current, incoming: str, props: dict[str, Any]) -> str:
    if not current:
        return incoming
    current_label = current.get("label") or ""
    raw_ids = {
        props.get("resourceId") or "",
        props.get("arn") or "",
        current.get("id") or "",
    }
    if incoming in raw_ids and current_label and current_label not in raw_ids:
        return current_label
    return incoming or current_label


def _node_from_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "kind": row["kind"],
        "label": row["label"],
        "props": json.loads(row["props"]),
        "updatedAt": row["updated_at"],
    }


def _edge_from_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "src": row["src"],
        "dst": row["dst"],
        "rel": row["rel"],
        "props": json.loads(row["props"]),
        "timestamp": row["timestamp"],
    }


def _node_from_item(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": item["id"],
        "kind": item["kind"],
        "label": item["label"],
        "props": json.loads(item.get("props") or "{}"),
        "updatedAt": item.get("updatedAt") or "",
    }


def _edge_from_item(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": f"{item['src']}|{item['rel']}|{item['dst']}",
        "src": item["src"],
        "dst": item["dst"],
        "rel": item["rel"],
        "props": json.loads(item.get("props") or "{}"),
        "timestamp": item.get("timestamp") or "",
    }


def _query_pk(table, pk: str, sk_prefix: str) -> list[dict[str, Any]]:
    from boto3.dynamodb.conditions import Key

    items: list[dict[str, Any]] = []
    kwargs: dict[str, Any] = {
        "KeyConditionExpression": Key("pk").eq(pk) & Key("sk").begins_with(sk_prefix)
    }
    while True:
        response = table.query(**kwargs)
        items.extend(response.get("Items") or [])
        last = response.get("LastEvaluatedKey")
        if not last:
            break
        kwargs["ExclusiveStartKey"] = last
    return items


def _query_gsi(table, index: str, pk_name: str, pk_value: str) -> list[dict[str, Any]]:
    from boto3.dynamodb.conditions import Key

    items: list[dict[str, Any]] = []
    kwargs: dict[str, Any] = {
        "IndexName": index,
        "KeyConditionExpression": Key(pk_name).eq(pk_value),
    }
    while True:
        response = table.query(**kwargs)
        items.extend(response.get("Items") or [])
        last = response.get("LastEvaluatedKey")
        if not last:
            break
        kwargs["ExclusiveStartKey"] = last
    return items


def _scan_prefix(table, attr: str, value: str) -> list[dict[str, Any]]:
    from boto3.dynamodb.conditions import Attr

    items: list[dict[str, Any]] = []
    kwargs: dict[str, Any] = {"FilterExpression": Attr(attr).eq(value)}
    while True:
        response = table.scan(**kwargs)
        items.extend(response.get("Items") or [])
        last = response.get("LastEvaluatedKey")
        if not last:
            break
        kwargs["ExclusiveStartKey"] = last
    return items


def open_store_from_env() -> GraphStore:
    import os

    table = os.environ.get("GRAPH_TABLE")
    if table:
        return DynamoStore(table)
    path = os.environ.get("GRAPH_DB", ".demo/audit-graph.sqlite")
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    return SqliteStore(path)
