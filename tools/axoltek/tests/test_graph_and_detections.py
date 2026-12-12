# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Pytest Suite for Phase P6: Attack Graph, Detection-as-Code & Continuous Re-Assessment.

Verifies:
  - Attack Graph Data Models, Path Finding, and Topological Traversal.
  - Deterministic vs. AI Hypothesis Edge Segregation (Safety Invariant 7).
  - Standalone Zero-CDN SVG Diagram Rendering (Safety Invariant 10).
  - Sigma YAML Rule Generation & ATT&CK Tagging.
  - SIEM Transpiler (Sentinel KQL & Splunk SPL).
  - Review-Before-Run Remediation Script Guardrails (Safety Invariant 5).
  - Headless Re-Assessment Schedule Generators (Windows XML, systemd, cron, plist).
  - Baseline Drift Comparator (DOM-12 Retest Verification).
  - Full Report v2 Pipeline Integration.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict

import pytest

from axoltek.detections.remediation import generate_remediation_script
from axoltek.detections.sigma import generate_sigma_rule
from axoltek.detections.transpiler import transpile_to_kql, transpile_to_spl
from axoltek.drift.comparator import compare_engagements, save_delta_json
from axoltek.drift.scheduler import (
    generate_crontab,
    generate_launchd_plist,
    generate_systemd_timer,
    generate_task_scheduler_xml,
)
from axoltek.graph.builder import build_attack_graph
from axoltek.graph.models import AttackGraph, EdgeRelation, GraphEdge, GraphNode, NodeType
from axoltek.graph.renderer import render_attack_graph_svg
from axoltek.report.model import build_report_model


# -----------------------------------------------------------------------------
# 1. Attack Graph Models & Path Finding Tests
# -----------------------------------------------------------------------------

def test_attack_graph_node_and_edge_models():
    """Verify node and edge creation, serialization, and deserialization."""
    graph = AttackGraph()

    asset_node = GraphNode(
        id="asset:10.50.20.15",
        type=NodeType.ASSET,
        label="DC01 (10.50.20.15)",
        properties={"ip": "10.50.20.15", "is_tier0": True, "os": "Windows Server 2022"}
    )
    svc_node = GraphNode(
        id="service:10.50.20.15:445",
        type=NodeType.SERVICE,
        label="SMB (445/tcp)",
        properties={"port": 445, "proto": "tcp"}
    )
    graph.add_node(asset_node)
    graph.add_node(svc_node)

    edge = GraphEdge(
        source="asset:10.50.20.15",
        target="service:10.50.20.15:445",
        relation=EdgeRelation.EXPOSES,
        is_hypothesis=False,
        label="exposes"
    )
    graph.add_edge(edge)

    assert len(graph.nodes) == 2
    assert len(graph.edges) == 1
    assert graph.get_node("asset:10.50.20.15") is not None
    assert graph.get_node("nonexistent") is None

    # Serialization roundtrip
    data = graph.to_dict()
    assert data["version"] == "1.0"
    assert data["summary"]["total_nodes"] == 2
    assert data["summary"]["deterministic_edges"] == 1
    assert data["summary"]["hypothesis_edges"] == 0

    reconstructed = AttackGraph.from_dict(data)
    assert len(reconstructed.nodes) == 2
    assert len(reconstructed.edges) == 1


def test_attack_graph_path_finding_and_cycles():
    """Verify directed BFS path traversal and cycle prevention."""
    graph = AttackGraph()

    # Create chain: Threat -> Ingress -> HostA -> HostB (Tier0)
    graph.add_node(GraphNode(id="ext:1", type=NodeType.EXTERNAL_ENDPOINT, label="Attacker", is_external=True))
    graph.add_node(GraphNode(id="svc:1", type=NodeType.SERVICE, label="Web (443)"))
    graph.add_node(GraphNode(id="asset:1", type=NodeType.ASSET, label="Web Server"))
    graph.add_node(GraphNode(id="asset:2", type=NodeType.ASSET, label="DC01", properties={"is_tier0": True}))

    graph.add_edge(GraphEdge(source="ext:1", target="svc:1", relation=EdgeRelation.REACHES))
    graph.add_edge(GraphEdge(source="svc:1", target="asset:1", relation=EdgeRelation.EXPLOITS))
    graph.add_edge(GraphEdge(source="asset:1", target="asset:2", relation=EdgeRelation.REACHES, is_hypothesis=True))

    # Add cycle: HostA -> HostA
    graph.add_edge(GraphEdge(source="asset:1", target="asset:1", relation=EdgeRelation.REACHES))

    paths = graph.find_paths("ext:1", "asset:2")
    assert len(paths) == 1
    assert paths[0] == ["ext:1", "svc:1", "asset:1", "asset:2"]

    # Verify Tier-0 path discovery
    tier0_paths = graph.find_paths_to_tier0()
    assert len(tier0_paths) >= 1
    assert tier0_paths[0][-1] == "asset:2"


# -----------------------------------------------------------------------------
# 2. Builder & Hypothesis Segregation (Safety Invariant 7)
# -----------------------------------------------------------------------------

def test_attack_graph_builder_hypothesis_segregation():
    """Verify deterministic vs AI hypothesis edge tagging per Safety Invariant 7."""
    mock_model = {
        "findings": [
            {
                "id": "F-0001",
                "title": "Local admin password reuse enables lateral compromise",
                "severity": "Critical",
                "cvss": "8.8",
                "assets": "10.50.20.15",
                "description": "Port 445 SMB password reuse",
                "attack_path": "Phish workstation -> extract hash -> lateral move -> Domain Admin session",
                "mitre_attack": "T1078.003, T1550.002"
            }
        ],
        "inventory": [
            {"ip": "10.50.20.15", "hostname": "DC01", "is_tier0": True}
        ]
    }

    graph = build_attack_graph(mock_model, include_hypotheses=True)
    summary = graph.summary()

    # Deterministic edges: asset -> exposes -> port 445; finding -> exploits -> port 445
    assert summary["deterministic_edges"] >= 2
    # AI hypothesis edges: extracted from attack_path chain
    assert summary["hypothesis_edges"] >= 1

    # Invariant: Every hypothesis edge must be marked is_hypothesis = True
    for e in graph.edges:
        if e.is_hypothesis:
            assert "hypothesis" in e.label.lower() or "hypothesis" in e.source.lower() or "ai" in e.evidence.lower()


# -----------------------------------------------------------------------------
# 3. Pure Python Standalone SVG Generator (Safety Invariant 10)
# -----------------------------------------------------------------------------

def test_attack_graph_svg_rendering_cleanliness():
    """Verify SVG is well-formed XML and contains zero external scripts/CDNs."""
    graph = AttackGraph()
    graph.add_node(GraphNode(id="ext:1", type=NodeType.EXTERNAL_ENDPOINT, label="Attacker IP", is_external=True))
    graph.add_node(GraphNode(id="svc:1", type=NodeType.SERVICE, label="SMB 445"))
    graph.add_node(GraphNode(id="asset:1", type=NodeType.ASSET, label="DC01", properties={"is_tier0": True}))
    graph.add_node(GraphNode(id="f:1", type=NodeType.FINDING, label="F-0001: Pass-the-Hash", properties={"severity": "Critical"}))

    graph.add_edge(GraphEdge(source="ext:1", target="svc:1", relation=EdgeRelation.REACHES, is_hypothesis=False))
    graph.add_edge(GraphEdge(source="svc:1", target="asset:1", relation=EdgeRelation.EXPOSES, is_hypothesis=False))
    graph.add_edge(GraphEdge(source="f:1", target="asset:1", relation=EdgeRelation.EXPLOITS, is_hypothesis=True))

    svg_content = render_attack_graph_svg(graph)

    # 1. Must be valid well-formed XML
    root = ET.fromstring(svg_content)
    assert root.tag.endswith("svg")

    # 2. Must contain hypothesis visual indicators (dashed stroke)
    assert 'stroke-dasharray="6,4"' in svg_content
    assert "arrow-hyp" in svg_content

    # 3. Safety Invariant 10: Zero external CDN references
    body_without_ns = svg_content.replace('xmlns="http://www.w3.org/2000/svg"', '')
    assert "http://" not in body_without_ns
    assert "https://" not in svg_content
    assert "<script" not in svg_content
    assert "fonts.googleapis.com" not in svg_content


# -----------------------------------------------------------------------------
# 4. Detection-as-Code & SIEM Transpiler Tests
# -----------------------------------------------------------------------------

def test_sigma_rule_generator():
    """Verify Sigma rule generation conforming to standard YAML specification."""
    finding = {
        "id": "F-0001",
        "title": "Local admin password reuse across servers",
        "description": "Same local admin password enables pass-the-hash",
        "severity": "High",
        "detection_engineering": "Alert on EventID 4624 LogonType=3 NTLM with RID-500",
        "mitre_attack": "T1078.003, T1550.002",
        "cve": "CVE-2024-9999"
    }

    yaml_str, rule_dict = generate_sigma_rule(finding)

    assert rule_dict["title"].startswith("Detect Local admin password reuse")
    assert rule_dict["status"] == "test"
    assert rule_dict["level"] == "high"
    assert "attack.t1078.003" in rule_dict["tags"]
    assert "attack.t1550.002" in rule_dict["tags"]
    assert rule_dict["logsource"]["service"] == "security"
    assert rule_dict["detection"]["selection"]["EventID"] == 4624
    assert rule_dict["detection"]["selection"]["LogonType"] == 3

    # YAML string formatting
    assert "id: " in yaml_str
    assert "detection:" in yaml_str
    assert "condition: selection" in yaml_str


def test_siem_transpiler_kql_and_spl():
    """Verify native transpilation into Microsoft Sentinel KQL and Splunk SPL."""
    finding = {
        "id": "F-0002",
        "title": "Weak Domain Admin Kerberos Passwords",
        "severity": "Critical",
        "detection_engineering": "Alert on Windows Security Event ID 4768 and Event ID 4769",
        "mitre_attack": "T1558.003"
    }

    _, rule_dict = generate_sigma_rule(finding)
    kql = transpile_to_kql(rule_dict)
    spl = transpile_to_spl(rule_dict)

    # Sentinel KQL checks
    assert "SecurityEvent" in kql
    assert "EventID in (4768, 4769)" in kql or "EventID == 4768" in kql
    assert "| project" in kql

    # Splunk SPL checks
    assert "index=wineventlog" in spl
    assert "EventCode=4768" in spl or "EventCode in" in spl or "4768" in spl
    assert "| table" in spl


# -----------------------------------------------------------------------------
# 5. Remediation Script Safety Invariant (Safety Invariant 5)
# -----------------------------------------------------------------------------

def test_remediation_review_before_run_safety_invariant():
    """Verify all generated remediation scripts enforce Safety Invariant 5."""
    findings = [
        {"id": "F-0001", "title": "Password reuse without LAPS", "remediation": "Deploy LAPS"},
        {"id": "F-0005", "title": "Legacy NetBIOS enabled", "remediation": "Disable NetBIOS"},
        {"id": "F-0007", "title": "Permissive DMARC Policy", "remediation": "Set DMARC to reject"},
        {"id": "F-0009", "title": "SMB signing disabled", "remediation": "Require SMB signing"}
    ]

    for f in findings:
        filename, script_content = generate_remediation_script(f)
        assert filename.startswith(f["id"].lower())
        # Safety Invariant 5 mandatory header
        assert "# REVIEW-BEFORE-RUN - DO NOT EXECUTE AUTOMATICALLY" in script_content
        assert "Safety Invariant 5" in script_content
        assert "Axoltek NEVER automatically executes remediation" in script_content


# -----------------------------------------------------------------------------
# 6. Schedulers & Continuous Assessment Tests
# -----------------------------------------------------------------------------

def test_scheduler_generators():
    """Verify Task Scheduler XML, systemd, cron, and launchd syntax."""
    # 1. Windows Task Scheduler XML
    xml_str = generate_task_scheduler_xml(cadence="weekly", start_time="02:00:00")
    # Must be valid XML
    root = ET.fromstring(xml_str)
    assert root.tag.endswith("Task")
    assert "LeastPrivilege" in xml_str
    assert "PT2H" in xml_str  # Execution limit
    assert "PT30M" in xml_str  # Random delay jitter

    # 2. Linux systemd units
    timer, service = generate_systemd_timer(cadence="daily", start_time="03:00")
    assert "[Timer]" in timer
    assert "OnCalendar=*-*-* 03:00:00" in timer
    assert "NoNewPrivileges=true" in service
    assert "ProtectSystem=strict" in service

    # 3. Crontab
    cron = generate_crontab(cadence="weekly")
    assert "0 2 * * 0" in cron

    # 4. macOS launchd plist
    plist = generate_launchd_plist(cadence="weekly")
    assert "com.axoltek.reassessment" in plist
    assert "<key>Weekday</key>" in plist


# -----------------------------------------------------------------------------
# 7. Baseline Drift Comparator (DOM-12 Retest Verification)
# -----------------------------------------------------------------------------

def test_baseline_drift_comparator_dom12(tmp_path: Path):
    """Verify DOM-12 retest verification: VERIFIED_FIXED vs NOT_RETESTED."""
    base_dir = tmp_path / "baseline"
    curr_dir = tmp_path / "current"
    base_dir.mkdir()
    curr_dir.mkdir()

    # Baseline Model with 2 findings
    b_report_dir = base_dir / "report"
    b_report_dir.mkdir()
    base_model = {
        "findings": [
            {"id": "F-0001", "check_id": "CHK-SMB-01", "asset_key": "10.50.20.15", "title": "SMB signing disabled"},
            {"id": "F-0002", "check_id": "CHK-NETBIOS-01", "asset_key": "10.50.20.15", "title": "NetBIOS active"}
        ],
        "inventory": [{"ip": "10.50.20.15"}]
    }
    (b_report_dir / "report-model.json").write_text(json.dumps(base_model), encoding="utf-8")

    # Current Model: F-0001 is fixed (absent), F-0002 was NOT re-tested (absent), F-0003 is new
    c_report_dir = curr_dir / "report"
    c_assets_dir = curr_dir / "assets"
    c_report_dir.mkdir()
    c_assets_dir.mkdir()

    curr_model = {
        "findings": [
            {"id": "F-0003", "check_id": "CHK-TLS-01", "asset_key": "10.50.20.15", "title": "Weak TLS 1.0 active"}
        ],
        "inventory": [{"ip": "10.50.20.15"}, {"ip": "10.50.20.20"}]
    }
    (c_report_dir / "report-model.json").write_text(json.dumps(curr_model), encoding="utf-8")

    # Record CHK-SMB-01 as having re-run and passed (DOM-12)
    cov_data = {
        "checks": [
            {"check_id": "CHK-SMB-01", "asset_key": "10.50.20.15", "result": "pass"}
        ]
    }
    (c_assets_dir / "correlation-coverage.json").write_text(json.dumps(cov_data), encoding="utf-8")

    delta = compare_engagements(base_dir, curr_dir)

    summary = delta["summary"]
    # F-0001 must be VERIFIED_FIXED because the check re-ran and passed
    assert summary["verified_fixed_count"] == 1
    assert delta["findings_delta"]["verified_fixed"][0]["id"] == "F-0001"

    # F-0002 must be NOT_RETESTED because it simply disappeared without a passing record
    assert summary["not_retested_count"] == 1
    assert delta["findings_delta"]["not_retested"][0]["id"] == "F-0002"

    # F-0003 is a NEW_EXPOSURE
    assert summary["new_exposures_count"] == 1
    assert delta["findings_delta"]["new_exposures"][0]["id"] == "F-0003"

    # Asset drift: 10.50.20.20 is a new asset
    assert "10.50.20.20" in delta["surface_drift"]["new_assets"]


# -----------------------------------------------------------------------------
# 8. Report Pipeline Integration
# -----------------------------------------------------------------------------

def _tree_fingerprint(root: Path) -> Dict[str, str]:
    """Relative path -> sha256 for every file under root (detects edits, adds, deletes)."""
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_full_report_integration_phase_p6(tmp_path: Path):
    """Verify build_report_model populates attack graph, detections, and remediations.

    build_report_model writes assets (attack-graph.json, sigma/sentinel rules,
    remediation scripts) into the engagement directory, so it runs against a
    temporary copy of the sample engagement: tests must never mutate the repo.
    """
    repo_root = Path(__file__).resolve().parent.parent.parent.parent
    repo_sample = repo_root / "examples" / "sample-engagement"

    if not repo_sample.exists():
        pytest.skip("sample-engagement not present")

    before = _tree_fingerprint(repo_sample)
    sample_eng = tmp_path / "sample-engagement"
    shutil.copytree(repo_sample, sample_eng)

    model = build_report_model(sample_eng, demo_mode=True)

    # Verify attack graph summary and detections
    assert "attack_graph_summary" in model
    assert model["attack_graph_summary"]["total_nodes"] > 0
    assert "detections_summary" in model
    assert model["detections_summary"]["rules_generated"] > 0
    assert model["detections_summary"]["remediation_scripts_generated"] > 0

    # Verify assets were written
    graph_path = sample_eng / "assets" / "attack-graph.json"
    assert graph_path.exists()
    sigma_dir = sample_eng / "assets" / "detections" / "sigma"
    assert sigma_dir.exists()
    assert len(list(sigma_dir.glob("*.yml"))) > 0
    remed_dir = sample_eng / "assets" / "remediation"
    assert remed_dir.exists()
    assert len(list(remed_dir.glob("*.ps1"))) > 0

    # Regression (test hygiene): the tracked sample engagement is left untouched.
    assert _tree_fingerprint(repo_sample) == before

