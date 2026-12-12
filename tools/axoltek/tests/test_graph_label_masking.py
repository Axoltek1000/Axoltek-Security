# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The attack-graph SVG must keep whole labels so report masking can replace them.

Cutting a long host or account name (``name[:24] + "..."``) left a prefix that the
mask map could not match, leaking part of a masked name into the report.
"""

from __future__ import annotations

from axoltek.graph.models import AttackGraph, GraphNode, NodeType
from axoltek.graph.renderer import render_attack_graph_svg

LONG_HOST = "ws-finance-0042.branch.corp.example.com"
LONG_ACCT = "svc_reporting_sqlagent_prod"


def _graph() -> AttackGraph:
    g = AttackGraph()
    g.add_node(GraphNode(id="asset:1", type=NodeType.ASSET, label=LONG_HOST,
                         properties={"ip": "10.50.20.40"}))
    g.add_node(GraphNode(id="id:1", type=NodeType.IDENTITY, label=LONG_ACCT))
    return g


def test_long_labels_are_kept_whole_for_masking():
    svg = render_attack_graph_svg(_graph())
    assert LONG_HOST in svg
    assert LONG_ACCT in svg
    masked = svg.replace(LONG_HOST, "HOST-01").replace(LONG_ACCT, "ACCT-01")
    assert LONG_HOST[:10] not in masked
    assert LONG_ACCT[:10] not in masked


def test_labels_are_clipped_visually():
    svg = render_attack_graph_svg(_graph())
    assert 'clip-path="url(#ag-clip-' in svg
