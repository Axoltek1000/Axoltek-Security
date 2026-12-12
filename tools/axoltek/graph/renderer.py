# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Pure Python Standalone SVG Attack Graph Renderer.

Design notes:
  - Generates self-contained, valid SVG without external scripts, fonts, or CDNs.
  - Strict visual distinction between deterministic evidence edges (solid) and
    AI hypothesis edges (dashed glowing lines).
  - Clear 5-lane topological layout: Threats -> Ingress Services -> Assets -> Tier-0/Identity -> Findings.
"""

from __future__ import annotations

import html
from typing import Any, Dict, List, Tuple

from axoltek.graph.models import AttackGraph, EdgeRelation, GraphEdge, GraphNode, NodeType


def _escape(text: Any) -> str:
    """HTML/XML escape text for SVG elements."""
    return html.escape(str(text or ""), quote=True)


def render_attack_graph_svg(
    graph: AttackGraph,
    width: int = 1100,
    height: int = 700
) -> str:
    """Render an AttackGraph as an interactive, standalone SVG document."""
    # Group nodes by swimlane
    lanes: Dict[str, List[GraphNode]] = {
        "external": [],
        "services": [],
        "assets": [],
        "identities": [],
        "findings": []
    }

    for node in graph.nodes.values():
        if node.type == NodeType.EXTERNAL_ENDPOINT:
            lanes["external"].append(node)
        elif node.type == NodeType.SERVICE:
            lanes["services"].append(node)
        elif node.type == NodeType.ASSET:
            lanes["assets"].append(node)
        elif node.type == NodeType.IDENTITY:
            lanes["identities"].append(node)
        elif node.type == NodeType.FINDING:
            lanes["findings"].append(node)
        else:
            lanes["assets"].append(node)

    # Column X coordinates
    col_x = {
        "external": 110,
        "services": 310,
        "assets": 520,
        "identities": 730,
        "findings": 940
    }

    lane_titles = {
        "external": "THREATS & EXTERNAL",
        "services": "INGRESS & SERVICES",
        "assets": "INTERNAL ASSETS",
        "identities": "TIER-0 & IDENTITY",
        "findings": "EXPOSURE & FINDINGS"
    }

    # Position nodes within their respective columns.
    # No cap and a FIXED row pitch: every host/finding is drawn, nothing overlaps, nothing is
    # silently dropped (the old nodes[:8] cap + squeezed spacing hid piled nodes). The canvas
    # grows vertically to fit the busiest lane, so the SVG is fully print-safe.
    node_positions: Dict[str, Tuple[float, float, float, float]] = {}  # node_id -> (cx, cy, w, h)
    card_w = 160.0
    card_h = 56.0
    top_margin = 110.0
    bottom_margin = 90.0
    row_pitch = card_h + 26.0  # >= card height, so cards never touch

    max_lane = max((len(n) for n in lanes.values()), default=0)
    needed_height = top_margin + max_lane * row_pitch + bottom_margin + 40.0
    height = int(max(height, needed_height))

    for lane_key, nodes in lanes.items():
        cx = col_x[lane_key]
        for i, node in enumerate(nodes):  # ALL nodes (no cap)
            cy = top_margin + (i + 0.5) * row_pitch
            node_positions[node.id] = (float(cx), float(cy), card_w, card_h)

    # Build SVG content
    svg: List[str] = []
    svg.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" '
               f'aria-label="Attack paths: how the findings link together" '
               f'width="100%" height="100%" style="background:#090d16; border-radius:12px; font-family:system-ui,-apple-system,\'Segoe UI\',Roboto,sans-serif;">')
    svg.append('<title>Attack paths: how the findings link together</title>')

    # Definitions: Markers and Gradients
    svg.append('<defs>')
    svg.append('  <!-- Directional arrowheads -->')
    svg.append('  <marker id="arrow-det" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">')
    svg.append('    <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/>')
    svg.append('  </marker>')
    svg.append('  <marker id="arrow-hyp" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">')
    svg.append('    <path d="M 0 1 L 10 5 L 0 9 z" fill="#e879f9"/>')
    svg.append('  </marker>')
    svg.append('  <marker id="arrow-threat" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">')
    svg.append('    <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444"/>')
    svg.append('  </marker>')
    svg.append('  <filter id="glow-hyp" x="-20%" y="-20%" width="140%" height="140%">')
    svg.append('    <feGaussianBlur stdDeviation="3" result="blur" />')
    svg.append('    <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>')
    svg.append('  </filter>')
    svg.append('</defs>')

    # Background grid lines & column headers
    for lane_key, x in col_x.items():
        svg.append(f'  <line x1="{x}" y1="{top_margin - 35}" x2="{x}" y2="{height - bottom_margin + 20}" stroke="#1e293b" stroke-width="1" stroke-dasharray="4,4"/>')
        svg.append(f'  <rect x="{x - 85}" y="42" width="170" height="28" rx="6" fill="#0f172a" stroke="#334155" stroke-width="1"/>')
        svg.append(f'  <text x="{x}" y="60" fill="#94a3b8" font-size="11" font-weight="700" text-anchor="middle" letter-spacing="1">{_escape(lane_titles[lane_key])}</text>')

    # Graph Header Title
    svg.append('  <text x="30" y="30" fill="#f8fafc" font-size="16" font-weight="700">Topological Attack &amp; Exposure Graph</text>')
    hyp_count = sum(1 for e in graph.edges if e.is_hypothesis)
    det_count = len(graph.edges) - hyp_count
    svg.append(f'  <text x="{width - 30}" y="30" fill="#64748b" font-size="12" text-anchor="end">'
               f'Nodes: {len(graph.nodes)} | Deterministic Edges: {det_count} | Hypotheses: {hyp_count}</text>')

    # Render Edges
    for edge in graph.edges:
        if edge.source not in node_positions or edge.target not in node_positions:
            continue
        sx, sy, sw, sh = node_positions[edge.source]
        tx, ty, tw, th = node_positions[edge.target]

        # Calculate connection points: source right edge to target left edge (or left-to-right)
        if sx < tx:
            start_x = sx + (sw / 2)
            end_x = tx - (tw / 2)
        else:
            start_x = sx - (sw / 2)
            end_x = tx + (tw / 2)
        start_y = sy
        end_y = ty

        # Cubic Bezier control points
        dx = abs(end_x - start_x) * 0.5
        c1x = start_x + (dx if sx < tx else -dx)
        c1y = start_y
        c2x = end_x - (dx if sx < tx else -dx)
        c2y = end_y

        if edge.is_hypothesis:
            stroke_col = "#e879f9"
            marker_id = "arrow-hyp"
            dash_attr = 'stroke-dasharray="6,4" filter="url(#glow-hyp)"'
            tooltip = f"AI Hypothesis: {edge.label or edge.relation.value}"
        elif edge.relation == EdgeRelation.EXPLOITS or "threat" in edge.evidence.lower():
            stroke_col = "#ef4444"
            marker_id = "arrow-threat"
            dash_attr = ""
            tooltip = f"Exploit Path: {edge.label or edge.evidence}"
        else:
            stroke_col = "#38bdf8"
            marker_id = "arrow-det"
            dash_attr = ""
            tooltip = f"Verified: {edge.label or edge.relation.value}"

        path_d = f"M {start_x:.1f} {start_y:.1f} C {c1x:.1f} {c1y:.1f}, {c2x:.1f} {c2y:.1f}, {end_x:.1f} {end_y:.1f}"
        svg.append(f'  <g class="graph-edge">')
        svg.append(f'    <title>{_escape(tooltip)} ({_escape(edge.source)} -&gt; {_escape(edge.target)})</title>')
        svg.append(f'    <path d="{path_d}" fill="none" stroke="{stroke_col}" stroke-width="2" {dash_attr} marker-end="url(#{marker_id})" opacity="0.85"/>')
        svg.append(f'  </g>')

    # Render Nodes
    for node_idx, (node_id, (cx, cy, w, h)) in enumerate(node_positions.items()):
        node = graph.nodes[node_id]
        rx = cx - (w / 2)
        ry = cy - (h / 2)

        # Style by node type
        if node.type == NodeType.EXTERNAL_ENDPOINT:
            fill_bg = "#1e1b4b"
            stroke_col = "#ef4444"
            type_tag = "THREAT C2"
            tag_color = "#f87171"
        elif node.type == NodeType.SERVICE:
            fill_bg = "#172554"
            stroke_col = "#f59e0b"
            type_tag = "SERVICE"
            tag_color = "#fbbf24"
        elif node.type == NodeType.ASSET:
            is_t0 = node.properties.get("is_tier0", False)
            fill_bg = "#2e1065" if is_t0 else "#0f172a"
            stroke_col = "#a855f7" if is_t0 else "#38bdf8"
            type_tag = "TIER-0 HOST" if is_t0 else "HOST"
            tag_color = "#c084fc" if is_t0 else "#38bdf8"
        elif node.type == NodeType.IDENTITY:
            fill_bg = "#3b0764"
            stroke_col = "#c084fc"
            type_tag = "IDENTITY"
            tag_color = "#e879f9"
        elif node.type == NodeType.FINDING:
            sev = node.properties.get("severity", "Medium")
            if sev == "Critical":
                stroke_col = "#dc2626"
                fill_bg = "#450a0a"
            elif sev == "High":
                stroke_col = "#ea580c"
                fill_bg = "#431407"
            else:
                stroke_col = "#d97706"
                fill_bg = "#451a03"
            type_tag = f"FINDING ({sev.upper()})"
            tag_color = stroke_col
        else:
            fill_bg = "#0f172a"
            stroke_col = "#475569"
            type_tag = "ENTITY"
            tag_color = "#94a3b8"

        is_hyp = node.properties.get("is_hypothesis", False)
        if is_hyp:
            stroke_col = "#e879f9"
            type_tag = "[HYPOTHESIS]"
            tag_color = "#f472b6"

        label_text = node.label
        sub_text = node.properties.get("ip") or node.properties.get("cvss") or node.properties.get("proto") or ""

        svg.append(f'  <g class="graph-node" data-ag-detail="1" transform="translate({rx:.1f},{ry:.1f})" style="cursor:pointer;">')
        svg.append(f'    <title>{_escape(node.type.value.upper())}: {_escape(node.label)}\nProperties: {_escape(node.properties)}</title>')
        svg.append(f'    <rect width="{w:.1f}" height="{h:.1f}" rx="8" fill="{fill_bg}" stroke="{stroke_col}" stroke-width="1.8"/>')
        svg.append(f'    <text x="10" y="16" fill="{tag_color}" font-size="9" font-weight="700" letter-spacing="0.5">{_escape(type_tag)}</text>')
        # Full text stays in the markup (so report masking can replace whole
        # host/account names); a per-node clipPath hides the overflow visually.
        # Cutting the string here would leak an unmaskable prefix.
        clip_id = f"ag-clip-{node_idx}"
        svg.append(f'    <clipPath id="{clip_id}"><rect width="{max(w - 8, 1):.1f}" height="{h:.1f}"/></clipPath>')
        svg.append(f'    <g clip-path="url(#{clip_id})">')
        svg.append(f'    <text x="10" y="32" fill="#f8fafc" font-size="11" font-weight="600">{_escape(label_text)}</text>')
        if sub_text:
            svg.append(f'    <text x="10" y="46" fill="#94a3b8" font-size="9">{_escape(str(sub_text))}</text>')
        svg.append('    </g>')
        svg.append('  </g>')

    # Legend at bottom
    leg_y = height - 40
    svg.append(f'  <rect x="20" y="{leg_y - 12}" width="{width - 40}" height="36" rx="8" fill="#0f172a" stroke="#1e293b" stroke-width="1"/>')
    svg.append(f'  <text x="35" y="{leg_y + 10}" fill="#94a3b8" font-size="11" font-weight="700">LEGEND:</text>')

    # Solid Deterministic
    svg.append(f'  <line x1="100" y1="{leg_y + 6}" x2="135" y2="{leg_y + 6}" stroke="#38bdf8" stroke-width="2"/>')
    svg.append(f'  <text x="145" y="{leg_y + 10}" fill="#cbd5e1" font-size="11">Deterministic Evidence</text>')

    # Dashed Hypothesis
    svg.append(f'  <line x1="310" y1="{leg_y + 6}" x2="345" y2="{leg_y + 6}" stroke="#e879f9" stroke-width="2" stroke-dasharray="5,3"/>')
    svg.append(f'  <text x="355" y="{leg_y + 10}" fill="#e879f9" font-size="11">AI Lateral Hypothesis</text>')

    # Exploit Path
    svg.append(f'  <line x1="530" y1="{leg_y + 6}" x2="565" y2="{leg_y + 6}" stroke="#ef4444" stroke-width="2"/>')
    svg.append(f'  <text x="575" y="{leg_y + 10}" fill="#f87171" font-size="11">Exploit / Threat Flow</text>')

    # Tier-0 Identity
    svg.append(f'  <circle cx="740" cy="{leg_y + 6}" r="5" fill="#a855f7"/>')
    svg.append(f'  <text x="752" y="{leg_y + 10}" fill="#c084fc" font-size="11">Tier-0 Target</text>')

    # Local only guarantee
    svg.append(f'  <text x="{width - 35}" y="{leg_y + 10}" fill="#64748b" font-size="10" text-anchor="end">Offline SVG (Zero CDN)</text>')

    svg.append('</svg>')
    return "\n".join(svg)

