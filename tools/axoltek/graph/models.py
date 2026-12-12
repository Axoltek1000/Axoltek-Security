# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Attack Graph Data Models and Serialization (assets/attack-graph.json).

Design notes:
  - Graph nodes represent assets, services, identities, findings, and external endpoints.
  - Graph edges represent exposures, network reachability, authentication, and exploits.
  - Deterministic edges reflect verified scans/ports/credentials/evidence (is_hypothesis = False).
  - AI-proposed pivot paths and theoretical chains are strictly flagged (is_hypothesis = True).
"""

from __future__ import annotations

import json
from collections import deque
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union


class NodeType(str, Enum):
    ASSET = "asset"
    SERVICE = "service"
    IDENTITY = "identity"
    FINDING = "finding"
    EXTERNAL_ENDPOINT = "external_endpoint"


class EdgeRelation(str, Enum):
    EXPOSES = "exposes"
    REACHES = "reaches"
    AUTHENTICATES = "authenticates"
    EXPLOITS = "exploits"


@dataclass
class GraphNode:
    id: str
    type: NodeType
    label: str
    properties: Dict[str, Any] = field(default_factory=dict)
    is_external: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type.value if isinstance(self.type, NodeType) else str(self.type),
            "label": self.label,
            "properties": self.properties,
            "is_external": self.is_external
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GraphNode":
        raw_type = data.get("type", "asset")
        try:
            node_type = NodeType(raw_type)
        except ValueError:
            node_type = NodeType.ASSET
        return cls(
            id=data["id"],
            type=node_type,
            label=data.get("label", data["id"]),
            properties=data.get("properties", {}),
            is_external=bool(data.get("is_external", False))
        )


@dataclass
class GraphEdge:
    source: str
    target: str
    relation: EdgeRelation
    is_hypothesis: bool = False
    evidence: str = ""
    label: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "relation": self.relation.value if isinstance(self.relation, EdgeRelation) else str(self.relation),
            "is_hypothesis": self.is_hypothesis,
            "evidence": self.evidence,
            "label": self.label
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GraphEdge":
        raw_rel = data.get("relation", "reaches")
        try:
            rel = EdgeRelation(raw_rel)
        except ValueError:
            rel = EdgeRelation.REACHES
        return cls(
            source=data["source"],
            target=data["target"],
            relation=rel,
            is_hypothesis=bool(data.get("is_hypothesis", False)),
            evidence=str(data.get("evidence", "")),
            label=str(data.get("label", ""))
        )


class AttackGraph:
    """Directed topological attack graph representing security exposure and attack chains."""

    def __init__(self) -> None:
        self.nodes: Dict[str, GraphNode] = {}
        self.edges: List[GraphEdge] = []
        self._adj: Dict[str, List[str]] = {}

    def add_node(self, node: GraphNode) -> None:
        self.nodes[node.id] = node
        if node.id not in self._adj:
            self._adj[node.id] = []

    def add_edge(self, edge: GraphEdge) -> None:
        # Avoid duplicate identical edges
        for existing in self.edges:
            if (
                existing.source == edge.source
                and existing.target == edge.target
                and existing.relation == edge.relation
                and existing.is_hypothesis == edge.is_hypothesis
            ):
                return
        self.edges.append(edge)
        if edge.source not in self._adj:
            self._adj[edge.source] = []
        self._adj[edge.source].append(edge.target)

    def get_node(self, node_id: str) -> Optional[GraphNode]:
        return self.nodes.get(node_id)

    def get_edges(
        self,
        source_id: Optional[str] = None,
        target_id: Optional[str] = None,
        relation: Optional[EdgeRelation] = None
    ) -> List[GraphEdge]:
        matches = []
        for e in self.edges:
            if source_id and e.source != source_id:
                continue
            if target_id and e.target != target_id:
                continue
            if relation and e.relation != relation:
                continue
            matches.append(e)
        return matches

    def find_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int = 6
    ) -> List[List[str]]:
        """Find simple directed paths from source to target using BFS."""
        if source_id not in self.nodes or target_id not in self.nodes:
            return []
        if source_id == target_id:
            return [[source_id]]

        paths: List[List[str]] = []
        queue: deque[List[str]] = deque([[source_id]])

        while queue:
            current_path = queue.popleft()
            if len(current_path) > max_depth:
                continue
            last_node = current_path[-1]

            for neighbor in self._adj.get(last_node, []):
                if neighbor == target_id:
                    paths.append(current_path + [neighbor])
                elif neighbor not in current_path:  # Prevent cycles
                    queue.append(current_path + [neighbor])

        return paths

    def find_paths_to_tier0(self, max_depth: int = 6) -> List[List[str]]:
        """Find attack paths from any external endpoint or finding to Tier-0 identities/assets."""
        tier0_nodes = [
            nid for nid, n in self.nodes.items()
            if n.properties.get("tier") == 0
            or n.properties.get("is_tier0") is True
            or "domain admin" in n.label.lower()
            or "dc" in n.label.lower()
        ]
        threat_origins = [
            nid for nid, n in self.nodes.items()
            if n.type == NodeType.EXTERNAL_ENDPOINT
            or (n.type == NodeType.FINDING and n.properties.get("severity") in ("Critical", "High"))
        ]

        all_paths: List[List[str]] = []
        for origin in threat_origins:
            for t0 in tier0_nodes:
                paths = self.find_paths(origin, t0, max_depth=max_depth)
                all_paths.extend(paths)
        return all_paths

    def summary(self) -> Dict[str, Any]:
        """Return structural statistics for the attack graph."""
        node_counts = {t.value: 0 for t in NodeType}
        for n in self.nodes.values():
            node_counts[n.type.value] = node_counts.get(n.type.value, 0) + 1

        edge_counts = {r.value: 0 for r in EdgeRelation}
        hypothesis_count = 0
        for e in self.edges:
            edge_counts[e.relation.value] = edge_counts.get(e.relation.value, 0) + 1
            if e.is_hypothesis:
                hypothesis_count += 1

        return {
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "node_counts": node_counts,
            "edge_counts": edge_counts,
            "hypothesis_edges": hypothesis_count,
            "deterministic_edges": len(self.edges) - hypothesis_count
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": "1.0",
            "summary": self.summary(),
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges]
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AttackGraph":
        graph = cls()
        for nd in data.get("nodes", []):
            graph.add_node(GraphNode.from_dict(nd))
        for ed in data.get("edges", []):
            graph.add_edge(GraphEdge.from_dict(ed))
        return graph

    def save_json(self, path: Union[str, Path]) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    @classmethod
    def load_json(cls, path: Union[str, Path]) -> "AttackGraph":
        p = Path(path)
        if not p.exists():
            return cls()
        data = json.loads(p.read_text(encoding="utf-8"))
        return cls.from_dict(data)

