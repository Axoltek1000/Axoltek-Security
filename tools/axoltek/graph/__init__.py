# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek Attack Graph Engine.

Design notes:
  - Models topological relationships between assets, services, identities, findings, and external endpoints.
  - Maintains strict distinction between deterministic observations and AI hypotheses.
  - Standalone SVG renderer for inline reporting.
"""

from axoltek.graph.builder import build_attack_graph
from axoltek.graph.models import AttackGraph, EdgeRelation, GraphEdge, GraphNode, NodeType
from axoltek.graph.renderer import render_attack_graph_svg

__all__ = [
    "AttackGraph",
    "GraphNode",
    "GraphEdge",
    "NodeType",
    "EdgeRelation",
    "build_attack_graph",
    "render_attack_graph_svg",
]

