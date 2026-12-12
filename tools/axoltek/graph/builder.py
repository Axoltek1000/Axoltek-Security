# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Attack Graph Builder (assets/attack-graph.json).

Constructs the unified attack graph from report models, asset inventories,
compromise telemetry, and finding attack path chains.

Design notes:
  - Deterministic edges generated from port scans, credential audits, and confirmed flows.
  - AI-proposed pivot paths and lateral movement hypotheses are explicitly flagged
    with is_hypothesis = True.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple, Set

from axoltek.graph.models import AttackGraph, EdgeRelation, GraphEdge, GraphNode, NodeType


def _clean_id(raw: str) -> str:
    """Sanitize identifiers for safe graph node IDs."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", raw.strip())


def _extract_ports_from_text(text: str) -> List[Tuple[int, str]]:
    """Extract port/protocol pairs from text snippets (e.g. 445/tcp, 3389/rdp, port 80)."""
    ports = []
    # Match patterns like 445/tcp, 3389/udp, 443/https
    matches = re.findall(r"\b(\d{1,5})/(tcp|udp|http|https|smb|rdp|ssh|dns|ldap)\b", text, re.IGNORECASE)
    for p_str, proto in matches:
        try:
            port = int(p_str)
            if 1 <= port <= 65535:
                ports.append((port, proto.lower()))
        except ValueError:
            pass
    # Match patterns like "port 445", "ports 80, 443"
    port_matches = re.findall(r"\bports?\s+(\d{1,5})\b", text, re.IGNORECASE)
    for p_str in port_matches:
        try:
            port = int(p_str)
            if 1 <= port <= 65535:
                ports.append((port, "tcp"))
        except ValueError:
            pass
    return list(set(ports))


def build_attack_graph(
    report_model: Dict[str, Any],
    compromise_flows: Optional[List[Dict[str, Any]]] = None,
    include_hypotheses: bool = True
) -> AttackGraph:
    """Build a complete attack graph from engagement facts core model and telemetry."""
    graph = AttackGraph()

    findings = report_model.get("findings", [])
    scope_data = report_model.get("scope", {})
    known_assets: Set[str] = set()

    # 1. Assets from inventory / scope
    inventory = report_model.get("inventory", [])
    if isinstance(inventory, list):
        for item in inventory:
            if isinstance(item, dict):
                ip = item.get("ip") or item.get("host") or item.get("hostname", "")
                if ip:
                    clean_host = _clean_id(ip)
                    node_id = f"asset:{clean_host}"
                    is_t0 = item.get("is_tier0", False) or "dc" in ip.lower()
                    graph.add_node(GraphNode(
                        id=node_id,
                        type=NodeType.ASSET,
                        label=item.get("hostname") or ip,
                        properties={
                            "ip": ip,
                            "hostname": item.get("hostname", ""),
                            "os": item.get("os", "Unknown OS"),
                            "is_tier0": is_t0,
                            "tier": 0 if is_t0 else 1
                        }
                    ))
                    known_assets.add(clean_host)

    # 2. Extract Assets & Services referenced in Findings
    for f in findings:
        f_id = f.get("id", "F-UNKNOWN")
        f_assets = f.get("assets", "")
        f_title = f.get("title", "")
        f_cvss = f.get("cvss", "")
        f_severity = f.get("severity", "Medium")
        f_desc = f.get("description", "")
        f_evidence = f.get("evidence", "")

        # Create Finding Node
        f_node_id = f"finding:{_clean_id(f_id)}"
        graph.add_node(GraphNode(
            id=f_node_id,
            type=NodeType.FINDING,
            label=f"{f_id}: {f_title[:38]}..." if len(f_title) > 38 else f"{f_id}: {f_title}",
            properties={
                "finding_id": f_id,
                "title": f_title,
                "severity": f_severity,
                "cvss": f_cvss,
                "cve": f.get("cve", ""),
                "workstream": f.get("workstream", "general"),
                "mitre_attack": f.get("mitre_attack", "")
            }
        ))

        # Identify referenced IPs/hosts in finding assets/evidence
        ip_matches = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", f_assets + " " + f_desc)
        if not ip_matches:
            # Fallback to general asset name
            ip_matches = [f_assets.strip()[:30]] if f_assets.strip() else ["Default-Target"]

        for target_ref in ip_matches:
            clean_tgt = _clean_id(target_ref)
            tgt_asset_id = f"asset:{clean_tgt}"
            if clean_tgt not in known_assets:
                is_t0 = "dc" in clean_tgt.lower() or "domain" in clean_tgt.lower()
                graph.add_node(GraphNode(
                    id=tgt_asset_id,
                    type=NodeType.ASSET,
                    label=target_ref,
                    properties={"target_ref": target_ref, "is_tier0": is_t0, "tier": 0 if is_t0 else 1}
                ))
                known_assets.add(clean_tgt)

            # Discover and link services on this asset
            found_ports = _extract_ports_from_text(f_desc + " " + f_title + " " + f_evidence)
            if not found_ports:
                # Infer common ports from workstream / title
                tl = f_title.lower()
                if "smb" in tl or "admin share" in tl or "password reuse" in tl:
                    found_ports = [(445, "tcp")]
                elif "rdp" in tl or "remote desktop" in tl:
                    found_ports = [(3389, "tcp")]
                elif "kerberos" in tl or "kerberoast" in tl:
                    found_ports = [(88, "tcp")]
                elif "ldap" in tl:
                    found_ports = [(389, "tcp")]
                elif "web" in tl or "http" in tl or "api" in tl:
                    found_ports = [(443, "tcp")]

            for port, proto in found_ports:
                svc_node_id = f"service:{clean_tgt}:{port}"
                svc_label = f"{proto.upper()} ({port}/{proto})"
                graph.add_node(GraphNode(
                    id=svc_node_id,
                    type=NodeType.SERVICE,
                    label=svc_label,
                    properties={"port": port, "proto": proto, "asset": tgt_asset_id}
                ))
                # asset -> exposes -> service
                graph.add_edge(GraphEdge(
                    source=tgt_asset_id,
                    target=svc_node_id,
                    relation=EdgeRelation.EXPOSES,
                    is_hypothesis=False,
                    label="exposes"
                ))
                # finding -> exploits -> service
                graph.add_edge(GraphEdge(
                    source=f_node_id,
                    target=svc_node_id,
                    relation=EdgeRelation.EXPLOITS,
                    is_hypothesis=False,
                    evidence=f_id,
                    label=f"Exploits ({f_severity})"
                ))

            # If no ports discovered, link finding directly to asset
            if not found_ports:
                graph.add_edge(GraphEdge(
                    source=f_node_id,
                    target=tgt_asset_id,
                    relation=EdgeRelation.EXPLOITS,
                    is_hypothesis=False,
                    evidence=f_id,
                    label=f"Affects ({f_severity})"
                ))

        # Check for identities mentioned
        if any(w in f_title.lower() or w in f_desc.lower() for w in ["admin", "account", "kerberos", "da ", "domain admin"]):
            ident_name = "Domain Admins" if "domain admin" in f_title.lower() or "domain admin" in f_desc.lower() else "Local Administrator"
            ident_id = f"identity:{_clean_id(ident_name)}"
            graph.add_node(GraphNode(
                id=ident_id,
                type=NodeType.IDENTITY,
                label=ident_name,
                properties={"tier": 0 if "domain" in ident_name.lower() else 1, "is_tier0": "domain" in ident_name.lower()}
            ))
            # Identity authenticates to target asset
            for target_ref in ip_matches:
                tgt_asset_id = f"asset:{_clean_id(target_ref)}"
                graph.add_edge(GraphEdge(
                    source=ident_id,
                    target=tgt_asset_id,
                    relation=EdgeRelation.AUTHENTICATES,
                    is_hypothesis=False,
                    label="authenticates"
                ))

    # 3. External Endpoints & Compromise Flows (C2 / Threats)
    flows = compromise_flows or report_model.get("compromise_summary", {}).get("flows", [])
    for flow in flows:
        remote_ip = flow.get("remote_ip", "")
        if not remote_ip or remote_ip in ("127.0.0.1", "::1"):
            continue
        ext_node_id = f"external_endpoint:{_clean_id(remote_ip)}"
        country = flow.get("country", "Unknown")
        verdict = flow.get("verdict", "SUSPICIOUS")
        graph.add_node(GraphNode(
            id=ext_node_id,
            type=NodeType.EXTERNAL_ENDPOINT,
            label=f"{remote_ip} ({country})",
            properties={
                "ip": remote_ip,
                "country": country,
                "asn": flow.get("asn", ""),
                "threat_name": flow.get("threat_name", ""),
                "verdict": verdict
            },
            is_external=True
        ))

        # Link flow to local endpoint / asset
        local_ip = flow.get("local_ip", "")
        if local_ip:
            loc_id = f"asset:{_clean_id(local_ip)}"
            if loc_id in graph.nodes:
                direction = flow.get("direction", "outbound")
                if direction == "outbound":
                    # Internal asset beacons to external endpoint
                    graph.add_edge(GraphEdge(
                        source=loc_id,
                        target=ext_node_id,
                        relation=EdgeRelation.REACHES,
                        is_hypothesis=False,
                        evidence=f"C2 Flow ({verdict})",
                        label="Beacons to C2"
                    ))
                else:
                    # External endpoint reaches internal service/asset
                    graph.add_edge(GraphEdge(
                        source=ext_node_id,
                        target=loc_id,
                        relation=EdgeRelation.REACHES,
                        is_hypothesis=False,
                        evidence=f"Inbound Flow ({verdict})",
                        label="Inbound C2"
                    ))

    # 4. AI Hypothesis / Attack Path Extraction (is_hypothesis = True)
    if include_hypotheses:
        for f in findings:
            attack_path_str = f.get("attack_path", "")
            if not attack_path_str:
                continue

            # Parse chained steps e.g. "Phish -> hash -> lateral -> DA token"
            steps = [s.strip() for s in re.split(r"\s*(?:->|-->|=>|chained with)\s*", attack_path_str, flags=re.IGNORECASE) if s.strip()]
            if len(steps) >= 2:
                # Build an AI hypothesis chain
                f_node_id = f"finding:{_clean_id(f.get('id', ''))}"
                prev_node_id = f_node_id
                for i, step in enumerate(steps[:4]):
                    step_id = f"hypothesis:{_clean_id(f.get('id', ''))}:step_{i+1}"
                    # Create step node if needed or link to existing identity/asset
                    matched_identity = None
                    if "domain admin" in step.lower() or "da " in step.lower():
                        matched_identity = "identity:Domain_Admins"
                    elif "local admin" in step.lower():
                        matched_identity = "identity:Local_Administrator"

                    target_step_id = matched_identity if (matched_identity and matched_identity in graph.nodes) else step_id

                    if target_step_id == step_id and step_id not in graph.nodes:
                        graph.add_node(GraphNode(
                            id=step_id,
                            type=NodeType.FINDING,
                            label=f"[HYPOTHESIS] {step[:32]}",
                            properties={"is_hypothesis": True, "step": i + 1, "description": step}
                        ))

                    # Add hypothesis edge
                    graph.add_edge(GraphEdge(
                        source=prev_node_id,
                        target=target_step_id,
                        relation=EdgeRelation.REACHES if i > 0 else EdgeRelation.EXPLOITS,
                        is_hypothesis=True,
                        evidence="AI Attack Path Inference",
                        label=f"Hypothesis Step {i+1}"
                    ))
                    prev_node_id = target_step_id

    return graph

