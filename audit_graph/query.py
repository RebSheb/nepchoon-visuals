"""Read-side queries for the viewer and the audit questions."""

from __future__ import annotations

from typing import Any

from audit_graph.diff import annotate_history, diff_snapshots
from audit_graph.resources import is_sensitive_resource
from audit_graph.store import GraphStore
from audit_graph.timeutil import compare_time, in_range as _in_range, time_sort_key

MAX_GRAPH_ACTIONS = 12
MAX_GRAPH_NODES = 36


def summary(store: GraphStore) -> dict[str, Any]:
    nodes = store.list_nodes()
    actions = [node for node in nodes if node["kind"] == "Action"]
    times = sorted(
        (node["props"].get("eventTime") or "" for node in actions if node["props"].get("eventTime")),
        key=time_sort_key,
    )
    return {
        "principals": sum(1 for node in nodes if node["kind"] == "Principal"),
        "resources": sum(1 for node in nodes if node["kind"] == "Resource"),
        "actions": len(actions),
        "failedActions": sum(1 for node in actions if node["props"].get("outcome") == "failed"),
        "sensitiveActions": sum(1 for node in actions if node["props"].get("sensitive")),
        "edges": len(store.list_edges()),
        "timeRange": {"start": times[0] if times else "", "end": times[-1] if times else ""},
    }


def list_principals(store: GraphStore) -> list[dict[str, Any]]:
    return [_public_node(node) for node in store.list_nodes("Principal")]


def list_resources(store: GraphStore) -> list[dict[str, Any]]:
    resources = []
    for node in store.list_nodes("Resource"):
        item = _public_node(node)
        item["sensitive"] = is_sensitive_resource(node["props"].get("resourceType") or "")
        resources.append(item)
    return resources


def principal_activity(
    store: GraphStore,
    principal_id: str,
    start: str = "",
    end: str = "",
) -> dict[str, Any]:
    principal = store.get_node(principal_id)
    actions = []
    for edge in store.edges_from(principal_id, "PERFORMED"):
        action = store.get_node(edge["dst"])
        if not action or not _in_range(action["props"].get("eventTime") or "", start, end):
            continue
        actions.append(_action_view(store, action))
    actions.sort(key=lambda item: time_sort_key(item["eventTime"]), reverse=True)
    return {
        "question": "everything a principal did",
        "principal": _public_node(principal) if principal else None,
        "actions": actions,
        "graph": neighborhood(store, principal_id, start, end),
    }


def resource_activity(
    store: GraphStore,
    resource_id: str,
    start: str = "",
    end: str = "",
) -> dict[str, Any]:
    resource = _resolve_node(store, resource_id)
    actions = []
    principals = {}
    if resource:
        for edge in store.edges_to(resource["id"], "ACTED_ON"):
            action = store.get_node(edge["src"])
            if not action or not _in_range(action["props"].get("eventTime") or "", start, end):
                continue
            view = _action_view(store, action)
            actions.append(view)
            if view.get("principal"):
                principals[view["principal"]["id"]] = view["principal"]
    actions.sort(key=lambda item: time_sort_key(item["eventTime"]), reverse=True)
    return {
        "question": "who touched a resource",
        "resource": _public_node(resource) if resource else None,
        "principals": list(principals.values()),
        "actions": actions,
        "history": annotate_history(store.list_versions(resource["id"])) if resource else [],
        "graph": neighborhood(store, resource["id"], start, end) if resource else _empty_graph(),
    }


def sensitive_changes(
    store: GraphStore, start: str = "", end: str = ""
) -> dict[str, Any]:
    actions = []
    for node in store.list_nodes("Action"):
        if not node["props"].get("sensitive"):
            continue
        if not _in_range(node["props"].get("eventTime") or "", start, end):
            continue
        actions.append(_action_view(store, node))
    actions.sort(key=lambda item: time_sort_key(item["eventTime"]), reverse=True)
    return {
        "question": "recent changes to security-sensitive resources",
        "actions": actions,
        "graph": sensitive_graph(store, actions),
    }


def sensitive_graph(store: GraphStore, actions: list[dict[str, Any]]) -> dict[str, Any]:
    """Readable sensitive view: principals linked to the sensitive resources they changed."""
    nodes: dict[str, dict[str, Any]] = {}
    aggregated: dict[tuple[str, str], dict[str, Any]] = {}
    for action in actions:
        principal = action.get("principal")
        if not principal:
            continue
        _add_node(store, principal["id"], nodes)
        for resource in action.get("resources") or []:
            if not is_sensitive_resource(resource["props"].get("resourceType") or ""):
                continue
            _add_node(store, resource["id"], nodes)
            key = (principal["id"], resource["id"])
            current = aggregated.get(key)
            event_time = action.get("eventTime") or ""
            if not current:
                aggregated[key] = {
                    "id": f"{principal['id']}|CHANGED|{resource['id']}",
                    "src": principal["id"],
                    "dst": resource["id"],
                    "rel": "CHANGED",
                    "count": 1,
                    "timestamp": event_time,
                    "failed": 1 if action.get("outcome") == "failed" else 0,
                }
            else:
                current["count"] += 1
                if compare_time(event_time, current["timestamp"]) > 0:
                    current["timestamp"] = event_time
                if action.get("outcome") == "failed":
                    current["failed"] += 1
    return {
        "focus": "",
        "mode": "overview",
        "nodes": list(nodes.values()),
        "edges": list(aggregated.values()),
        "truncated": False,
    }


def neighborhood(
    store: GraphStore,
    focus_id: str,
    start: str = "",
    end: str = "",
) -> dict[str, Any]:
    focus = _resolve_node(store, focus_id)
    if not focus:
        return _empty_graph()

    nodes: dict[str, dict[str, Any]] = {focus["id"]: _graph_node(focus, focus=True)}
    edges: list[dict[str, Any]] = []

    if focus["kind"] == "Principal":
        action_edges = [
            edge
            for edge in store.edges_from(focus["id"], "PERFORMED")
            if _action_in_range(store, edge["dst"], start, end)
        ]
        action_edges.sort(key=lambda edge: time_sort_key(edge["timestamp"]), reverse=True)
        for edge in action_edges[:MAX_GRAPH_ACTIONS]:
            _add_action_slice(store, edge["dst"], nodes, edges)
        for edge in store.edges_from(focus["id"], "ASSUMED_ROLE"):
            _add_node(store, edge["dst"], nodes)
            edges.append(_graph_edge(edge))
    elif focus["kind"] == "Resource":
        action_edges = [
            edge
            for edge in store.edges_to(focus["id"], "ACTED_ON")
            if _action_in_range(store, edge["src"], start, end)
        ]
        action_edges.sort(key=lambda edge: time_sort_key(edge["timestamp"]), reverse=True)
        for edge in action_edges[:MAX_GRAPH_ACTIONS]:
            action = store.get_node(edge["src"])
            if not action:
                continue
            nodes[action["id"]] = _graph_node(action)
            edges.append(_graph_edge(edge))
            for performed in store.edges_to(action["id"], "PERFORMED"):
                _add_node(store, performed["src"], nodes)
                edges.append(_graph_edge(performed))
        seen_pairs = set()
        for edge in store.edges_from(focus["id"]) + store.edges_to(focus["id"]):
            if edge["rel"] in ("PERFORMED", "ACTED_ON", "CREATED"):
                continue
            other = edge["dst"] if edge["src"] == focus["id"] else edge["src"]
            other_node = store.get_node(other)
            # Keep IAM role links from assumed-role principals off the
            # resource neighborhood; they belong on the principal view.
            if other_node and other_node["kind"] == "Principal":
                continue
            pair = tuple(sorted((edge["src"], edge["dst"])))
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            _add_node(store, other, nodes)
            edges.append(_graph_edge(edge))
    elif focus["kind"] == "Action":
        _add_action_slice(store, focus["id"], nodes, edges)

    return _trim_graph(focus["id"], nodes, edges)


def overview_graph(store: GraphStore, start: str = "", end: str = "") -> dict[str, Any]:
    """Readable overview: principals linked to resources they changed, not every action."""
    nodes: dict[str, dict[str, Any]] = {}
    aggregated: dict[tuple[str, str], dict[str, Any]] = {}

    for action in store.list_nodes("Action"):
        event_time = action["props"].get("eventTime") or ""
        if not _in_range(event_time, start, end):
            continue
        principal_id = action["props"].get("principalId")
        if not principal_id:
            continue
        _add_node(store, principal_id, nodes)
        for edge in store.edges_from(action["id"], "ACTED_ON"):
            resource = store.get_node(edge["dst"])
            if not resource:
                continue
            _add_node(store, resource["id"], nodes)
            key = (principal_id, resource["id"])
            current = aggregated.get(key)
            if not current:
                aggregated[key] = {
                    "id": f"{principal_id}|CHANGED|{resource['id']}",
                    "src": principal_id,
                    "dst": resource["id"],
                    "rel": "CHANGED",
                    "count": 1,
                    "timestamp": event_time,
                    "failed": 1 if action["props"].get("outcome") == "failed" else 0,
                }
            else:
                current["count"] += 1
                if compare_time(event_time, current["timestamp"]) > 0:
                    current["timestamp"] = event_time
                if action["props"].get("outcome") == "failed":
                    current["failed"] += 1

    edges = list(aggregated.values())
    # Keep the overview small: drop resources with no edges after a cap.
    if len(nodes) > MAX_GRAPH_NODES:
        ranked = sorted(
            edges,
            key=lambda item: (item["count"], time_sort_key(item["timestamp"])),
            reverse=True,
        )
        keep = set()
        kept_edges = []
        for edge in ranked:
            if len(keep) >= MAX_GRAPH_NODES and edge["src"] not in keep and edge["dst"] not in keep:
                continue
            keep.add(edge["src"])
            keep.add(edge["dst"])
            kept_edges.append(edge)
            if len(keep) >= MAX_GRAPH_NODES:
                break
        nodes = {node_id: node for node_id, node in nodes.items() if node_id in keep}
        edges = [edge for edge in kept_edges if edge["src"] in nodes and edge["dst"] in nodes]

    return {
        "focus": "",
        "mode": "overview",
        "nodes": list(nodes.values()),
        "edges": edges,
        "truncated": False,
    }


def resource_history(store: GraphStore, resource_id: str) -> dict[str, Any]:
    resource = _resolve_node(store, resource_id)
    if not resource:
        return {"resource": None, "history": []}
    return {
        "resource": _public_node(resource),
        "history": annotate_history(store.list_versions(resource["id"])),
    }


def snapshot_diff(
    store: GraphStore,
    resource_id: str,
    before_id: str = "",
    after_id: str = "",
) -> dict[str, Any]:
    """Diff two stored snapshots of one resource. Defaults to the latest pair."""
    history = resource_history(store, resource_id)
    versions = history["history"]
    if not versions:
        return {**history, "before": None, "after": None, "changes": []}

    after = _pick_version(versions, after_id) or versions[-1]
    before = _pick_version(versions, before_id)
    if before is None:
        index = versions.index(after)
        before = versions[index - 1] if index > 0 else None
    return {
        "resource": history["resource"],
        "history": versions,
        "before": before,
        "after": after,
        "changes": diff_snapshots(
            before["snapshot"] if before else None,
            after["snapshot"] if after else None,
        ),
    }


def timeline(
    store: GraphStore,
    start: str = "",
    end: str = "",
    resource_id: str = "",
) -> dict[str, Any]:
    """Ordered actions, plus Config snapshots for one resource when asked.

    Actions are already listed for the overview. Config snapshots are read
    only for the focused resource, so a timeline does not scan every version.
    """
    events: list[dict[str, Any]] = []
    resource = _resolve_node(store, resource_id) if resource_id else None
    for action in store.list_nodes("Action"):
        event_time = action["props"].get("eventTime") or ""
        if not _in_range(event_time, start, end):
            continue
        if resource:
            touched = {
                edge["dst"] for edge in store.edges_from(action["id"], "ACTED_ON")
            }
            if resource["id"] not in touched:
                continue
        view = _action_view(store, action)
        events.append(
            {
                "time": event_time,
                "kind": "action",
                "id": action["id"],
                "label": view.get("eventName") or action["label"],
                "principal": (view.get("principal") or {}).get("label") or "",
                "outcome": view.get("outcome") or "",
                "resources": [item["label"] for item in view.get("resources") or []],
            }
        )

    if resource:
        for version in annotate_history(store.list_versions(resource["id"])):
            captured = version.get("capturedAt") or ""
            if not _in_range(captured, start, end):
                continue
            events.append(
                {
                    "time": captured,
                    "kind": "config",
                    "id": version.get("id") or "",
                    "label": resource["label"],
                    "status": version.get("status") or "",
                    "changes": version.get("changes") or [],
                }
            )

    events.sort(key=lambda item: (time_sort_key(item.get("time") or ""), item.get("kind") or ""))
    truncated = len(events) > 200
    return {
        "events": events[:200],
        "truncated": truncated,
        "resource": _public_node(resource) if resource else None,
    }


def _pick_version(versions: list[dict[str, Any]], version_id: str) -> dict[str, Any] | None:
    if not version_id:
        return None
    for item in versions:
        if item.get("id") == version_id or item.get("capturedAt") == version_id:
            return item
    return None


def _action_view(store: GraphStore, action: dict[str, Any]) -> dict[str, Any]:
    principal = store.get_node(action["props"].get("principalId") or "")
    resources = []
    for edge in store.edges_from(action["id"], "ACTED_ON"):
        resource = store.get_node(edge["dst"])
        if resource:
            resources.append(_public_node(resource))
    props = action["props"]
    return {
        "id": action["id"],
        "eventId": props.get("eventId"),
        "eventName": props.get("eventName"),
        "eventTime": props.get("eventTime"),
        "eventSource": props.get("eventSource"),
        "awsRegion": props.get("awsRegion"),
        "sourceIPAddress": props.get("sourceIPAddress"),
        "outcome": props.get("outcome"),
        "errorCode": props.get("errorCode"),
        "errorMessage": props.get("errorMessage"),
        "sensitive": bool(props.get("sensitive")),
        "requestSummary": props.get("requestSummary") or "",
        "principal": _public_node(principal) if principal else None,
        "resources": resources,
    }


def _add_action_slice(store, action_id, nodes, edges) -> None:
    action = store.get_node(action_id)
    if not action:
        return
    nodes[action_id] = _graph_node(action)
    for edge in store.edges_to(action_id, "PERFORMED"):
        _add_node(store, edge["src"], nodes)
        edges.append(_graph_edge(edge))
    for edge in store.edges_from(action_id, "ACTED_ON"):
        _add_node(store, edge["dst"], nodes)
        edges.append(_graph_edge(edge))


def _add_node(store, node_id, nodes) -> None:
    if node_id in nodes:
        return
    node = store.get_node(node_id)
    if node:
        nodes[node_id] = _graph_node(node)


def _graph_node(node: dict[str, Any], focus: bool = False) -> dict[str, Any]:
    props = node["props"]
    subtitle = ""
    if node["kind"] == "Principal":
        subtitle = props.get("type") or ""
    elif node["kind"] == "Resource":
        subtitle = (props.get("resourceType") or "").replace("AWS::", "")
    elif node["kind"] == "Action":
        subtitle = props.get("eventTime") or ""
    return {
        "id": node["id"],
        "kind": node["kind"],
        "label": node["label"],
        "subtitle": subtitle,
        "focus": focus,
        "outcome": props.get("outcome") or "",
        "sensitive": bool(props.get("sensitive"))
        or is_sensitive_resource(props.get("resourceType") or ""),
        "deleted": bool(props.get("deleted")),
    }


def _graph_edge(edge: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": edge["id"],
        "src": edge["src"],
        "dst": edge["dst"],
        "rel": edge["rel"],
        "timestamp": edge.get("timestamp") or "",
        "count": 1,
    }


def _trim_graph(focus_id, nodes, edges) -> dict[str, Any]:
    unique_edges = []
    seen = set()
    for edge in edges:
        if edge["src"] not in nodes or edge["dst"] not in nodes:
            continue
        if edge["id"] in seen:
            continue
        seen.add(edge["id"])
        unique_edges.append(edge)
    truncated = False
    if len(nodes) > MAX_GRAPH_NODES:
        truncated = True
        keep = {focus_id}
        for edge in unique_edges:
            if len(keep) >= MAX_GRAPH_NODES:
                break
            keep.add(edge["src"])
            keep.add(edge["dst"])
        nodes = {node_id: node for node_id, node in nodes.items() if node_id in keep}
        unique_edges = [
            edge for edge in unique_edges if edge["src"] in nodes and edge["dst"] in nodes
        ]
    return {
        "focus": focus_id,
        "mode": "neighborhood",
        "nodes": list(nodes.values()),
        "edges": unique_edges,
        "truncated": truncated,
    }


def _public_node(node: dict[str, Any] | None) -> dict[str, Any] | None:
    if not node:
        return None
    return {
        "id": node["id"],
        "kind": node["kind"],
        "label": node["label"],
        "props": node["props"],
        "updatedAt": node.get("updatedAt") or "",
    }


def _resolve_node(store: GraphStore, node_id: str) -> dict[str, Any] | None:
    node = store.get_node(node_id)
    if node:
        return node
    resolved = store.resolve_alias(node_id)
    return store.get_node(resolved) if resolved else None


def _action_in_range(store: GraphStore, action_id: str, start: str, end: str) -> bool:
    action = store.get_node(action_id)
    if not action:
        return False
    return _in_range(action["props"].get("eventTime") or "", start, end)


def _empty_graph() -> dict[str, Any]:
    return {"focus": "", "mode": "neighborhood", "nodes": [], "edges": [], "truncated": False}
