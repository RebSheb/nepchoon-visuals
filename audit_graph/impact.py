"""Bounded impact and reachability queries."""

from __future__ import annotations

from typing import Any

from audit_graph.query import _action_in_range, _graph_edge, _graph_node, _public_node, _resolve_node
from audit_graph.store import GraphStore

MAX_IMPACT_DEPTH = 3
MAX_IMPACT_NODES = 24
ACTION_RELS = {"PERFORMED", "ACTED_ON"}


def impact_view(
    store: GraphStore,
    focus_id: str,
    depth: int = 2,
    start: str = "",
    end: str = "",
) -> dict[str, Any]:
    """Walk relationships out from a principal or resource.

    Depth is capped so the picture stays readable. Each hop is a key lookup
    on the focused node, not a table scan.
    """
    focus = _resolve_node(store, focus_id)
    depth = _clamp_depth(depth)
    if not focus:
        return {
            "focus": None,
            "depth": depth,
            "dependsOn": [],
            "reachable": [],
            "principals": [],
            "graph": {"focus": "", "mode": "impact", "nodes": [], "edges": [], "truncated": False},
        }

    nodes: dict[str, dict[str, Any]] = {
        focus["id"]: {**_graph_node(focus, focus=True), "depth": 0}
    }
    edges: list[dict[str, Any]] = []
    depends_on: dict[str, dict[str, Any]] = {}
    reachable: dict[str, dict[str, Any]] = {}
    principals: dict[str, dict[str, Any]] = {}
    frontier = [focus["id"]]
    truncated = False

    for distance in range(1, depth + 1):
        next_frontier: list[str] = []
        for node_id in frontier:
            node = store.get_node(node_id)
            if not node:
                continue
            for neighbor, edge, direction in _neighbors(store, node, start, end):
                # Principals are listed as actors. They are not bridges to
                # every other resource those principals happened to change.
                if neighbor["kind"] == "Principal" and focus["kind"] != "Principal":
                    principals[neighbor["id"]] = _public_node(neighbor)
                    continue
                if neighbor["kind"] == "Principal" and neighbor["id"] != focus["id"]:
                    principals[neighbor["id"]] = _public_node(neighbor)
                    continue
                if neighbor["id"] not in nodes:
                    if len(nodes) >= MAX_IMPACT_NODES:
                        truncated = True
                        continue
                    nodes[neighbor["id"]] = {**_graph_node(neighbor), "depth": distance}
                    next_frontier.append(neighbor["id"])
                edges.append(_graph_edge(edge))
                if node_id == focus["id"]:
                    _classify(focus, neighbor, direction, depends_on, reachable, principals)
                elif neighbor["id"] not in depends_on and neighbor["id"] != focus["id"]:
                    reachable[neighbor["id"]] = _public_node(neighbor)
        frontier = next_frontier
        if truncated:
            break

    graph_edges = _unique_edges(edges, nodes)
    return {
        "question": "what depends on or is reachable from this",
        "focus": _public_node(focus),
        "depth": depth,
        "dependsOn": list(depends_on.values()),
        "reachable": list(reachable.values()),
        "principals": list(principals.values()),
        "graph": {
            "focus": focus["id"],
            "mode": "impact",
            "nodes": list(nodes.values()),
            "edges": graph_edges,
            "truncated": truncated,
        },
    }


def _neighbors(store, node, start, end):
    found = []
    if node["kind"] == "Principal":
        for edge in store.edges_from(node["id"], "PERFORMED"):
            if not _action_in_range(store, edge["dst"], start, end):
                continue
            for acted in store.edges_from(edge["dst"], "ACTED_ON"):
                resource = store.get_node(acted["dst"])
                if resource:
                    found.append((resource, acted, "out"))
        for edge in store.edges_from(node["id"], "ASSUMED_ROLE"):
            role = store.get_node(edge["dst"])
            if role:
                found.append((role, edge, "out"))
        return found

    for edge in store.edges_from(node["id"]) + store.edges_to(node["id"]):
        if edge["rel"] in ACTION_RELS:
            if edge["rel"] == "ACTED_ON" and edge["dst"] == node["id"]:
                action = store.get_node(edge["src"])
                if not action or not _action_in_range(store, action["id"], start, end):
                    continue
                for performed in store.edges_to(action["id"], "PERFORMED"):
                    principal = store.get_node(performed["src"])
                    if principal:
                        found.append((principal, performed, "in"))
            continue
        other_id = edge["dst"] if edge["src"] == node["id"] else edge["src"]
        other = store.get_node(other_id)
        if not other or other["kind"] == "Action":
            continue
        direction = "out" if edge["src"] == node["id"] else "in"
        found.append((other, edge, direction))
    return found


def _classify(focus, neighbor, direction, depends_on, reachable, principals) -> None:
    if neighbor["id"] == focus["id"]:
        return
    public = _public_node(neighbor)
    if neighbor["kind"] == "Principal":
        principals[neighbor["id"]] = public
        return
    # Incoming relationship: the other resource depends on the focus side.
    if direction == "in":
        depends_on[neighbor["id"]] = public
    else:
        reachable[neighbor["id"]] = public


def _unique_edges(edges, nodes):
    unique = []
    seen = set()
    for edge in edges:
        if edge["src"] not in nodes or edge["dst"] not in nodes:
            continue
        if edge["id"] in seen:
            continue
        seen.add(edge["id"])
        unique.append(edge)
    return unique


def _clamp_depth(depth) -> int:
    try:
        value = int(depth)
    except (TypeError, ValueError):
        value = 2
    return max(1, min(value, MAX_IMPACT_DEPTH))
