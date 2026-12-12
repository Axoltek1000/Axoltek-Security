# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for Axoltek Report v2 & Compliance Crosswalk Engine (Phase P2)."""

import json
import zipfile
from pathlib import Path
import pytest

from axoltek.report.cvss import calculate_cvss31, extract_or_calculate_cvss
from axoltek.report.model import build_report_model, save_report_model
from axoltek.report.ai_sections import validate_and_sanitize_ai_sections
from axoltek.report.renderer import render_html_report, render_markdown_report, build_report_v2
from axoltek.report.auditor_pack import (
    build_control_index,
    reverify_evidence_manifest,
    build_auditor_pack_zip
)


def test_cvss_calculations():
    # 1. Critical vector: 9.8
    score, sev, impact, expl = calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == 9.8
    assert sev == "Critical"
    assert impact == 5.87
    assert expl == 3.89

    # 2. Scope changed vector: 9.6
    score, sev, _, _ = calculate_cvss31("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N")
    assert score == 9.6
    assert sev == "Critical"

    # 3. Low vector: 3.9
    score, sev, _, _ = calculate_cvss31("CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N")
    assert score == 3.9
    assert sev == "Low"

    # 4. Incomplete vector raises error
    with pytest.raises(ValueError, match="missing metrics"):
        calculate_cvss31("CVSS:3.1/AV:N/AC:L")


def test_build_report_model(tmp_path: Path):
    eng = tmp_path / "engagement"
    eng.mkdir()
    findings_dir = eng / "findings"
    findings_dir.mkdir()

    # Scope
    scope_file = eng / "scope.json"
    scope_file.write_text(json.dumps({
        "engagementId": "ENG-TEST-P2",
        "company_name": "Acme Corp",
        "inScopeCidrs": ["10.0.0.0/24"],
        "inScopeHosts": ["10.0.0.5"]
    }), encoding="utf-8")

    # Real finding
    f1 = findings_dir / "F-0001.md"
    f1.write_text(
        "id: F-0001\n"
        "title: Domain Controller SMB Signing Disabled\n"
        "severity: High\n"
        "cvss: 7.5 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N)\n"
        "workstream: identity\n"
        "status: confirmed\n"
        "description: SMB signing is not enforced on DC.\n",
        encoding="utf-8"
    )

    # Synthetic demo finding
    f2 = findings_dir / "F-0002.md"
    f2.write_text(
        "id: F-0002\n"
        "title: Demo Vulnerability\n"
        "severity: Medium\n"
        "synthetic: true\n"
        "workstream: network\n"
        "status: candidate\n"
        "description: Synthetic test.\n",
        encoding="utf-8"
    )

    # 1. Non-demo mode: synthetic finding excluded
    model_prod = build_report_model(eng, demo_mode=False)
    assert model_prod["findings_summary"]["total"] == 1
    assert model_prod["findings"][0]["id"] == "F-0001"
    assert model_prod["findings"][0]["cvss_score"] == 7.5

    # 2. Demo mode: synthetic finding kept
    model_demo = build_report_model(eng, demo_mode=True)
    assert model_demo["findings_summary"]["total"] == 2
    assert model_demo["demo_mode"] is True

    # 3. Check domain maturity scorecard
    maturity = model_prod["maturity_scorecard"]
    assert "Active Directory & Kerberos" in maturity
    assert "coverage" in model_prod


def test_citation_validator():
    model = {
        "findings": [
            {"id": "F-0001", "title": "SMB signing disabled"},
            {"id": "F-0002", "title": "Weak password"}
        ]
    }

    ai_doc = {
        "sections": [
            {
                "id": "exec",
                "title": "Executive Summary",
                "blocks": [
                    {"type": "heading", "level": 2, "text": "Overview"},
                    {"type": "paragraph", "text": "The environment has several gaps."},
                    {"type": "claim", "text": "DC permits relay attacks", "cites_findings": ["F-0001"]},
                    {"type": "claim", "text": "Cloud breach imminent", "cites_findings": ["F-9999"]}  # Non-existent
                ]
            }
        ]
    }

    sanitized, warnings = validate_and_sanitize_ai_sections(ai_doc, model)
    assert len(sanitized["sections"]) == 1
    blocks = sanitized["sections"][0]["blocks"]
    assert len(blocks) == 4

    # Valid claim remains untouched
    assert blocks[2]["text"] == "DC permits relay attacks"

    # Invalid claim is tagged as unverified hypothesis
    assert "[Hypothesis - Unverified]" in blocks[3]["text"]
    assert len(warnings) >= 1
    assert "F-9999" in warnings[0]


def test_renderer_zero_google_fonts_and_csp(tmp_path: Path):
    model = {
        "schema": "axoltek.report-model/1",
        "generated_at": "2026-11-01T12:00:00Z",
        "demo_mode": False,
        "company_name": "Test Client Corp",
        "engagement_id": "ENG-2026-TEST",
        "authorized_by": "Auditor Lead",
        "findings_summary": {"critical": 1, "high": 0, "medium": 0, "low": 0, "total": 1},
        "findings": [
            {
                "id": "F-0001",
                "title": "Unauthenticated SMB Relay",
                "severity_normalized": "Critical",
                "cvss_score": 9.8,
                "workstream": "Network",
                "status": "confirmed",
                "assets": "10.0.0.1",
                "description": "Critical unauthenticated SMB relay possible.",
                "remediation": "Enable SMB signing via GPO."
            }
        ],
        "maturity_scorecard": {
            "Perimeter & Exposure": {"status": "assessed", "score": 3.5, "essential_eight_level": 2, "findings_count": 0}
        },
        "evidence_integrity": {"total_evidence_entries": 5, "chain_head_hash": "a1b2c3d4e5f6"}
    }

    html = render_html_report(model)
    md = render_markdown_report(model)

    # 1. Verify zero external Google Fonts calls (K17)
    assert "fonts.googleapis.com" not in html
    assert "fonts.gstatic.com" not in html
    assert "fonts.googleapis.com" not in md

    # 2. Verify strict CSP with SHA-256 script pin
    assert "Content-Security-Policy" in html
    assert "default-src 'none'" in html
    assert "sha256-" in html

    # 3. Verify content
    assert "Test Client Corp" in html
    assert "Test Client Corp" in md
    assert "F-0001" in html
    assert "F-0001" in md


def test_auditor_evidence_pack(tmp_path: Path):
    eng = tmp_path / "engagement"
    eng.mkdir()
    evidence_dir = eng / "evidence"
    evidence_dir.mkdir()

    # Create dummy evidence file
    evidence_file = evidence_dir / "nmap-scan.txt"
    evidence_content = b"Starting Nmap 7.94 scan..."
    evidence_file.write_bytes(evidence_content)

    import hashlib
    h = hashlib.sha256(evidence_content).hexdigest()

    # Write evidence manifest
    manifest_file = evidence_dir / "evidence-manifest.jsonl"
    manifest_file.write_text(
        json.dumps({"rel_path": "evidence/nmap-scan.txt", "sha256": h}) + "\n",
        encoding="utf-8"
    )

    model = {
        "findings": [
            {
                "id": "F-0001",
                "title": "Local admin password reuse",
                "check_id": "CHK-PASS-REUSE",
                "severity_normalized": "Critical",
                "evidence": "evidence/nmap-scan.txt"
            }
        ]
    }

    # 1. Build control index
    ctrl_rows = build_control_index(model)
    assert len(ctrl_rows) >= 4
    frameworks = {r["framework"] for r in ctrl_rows}
    assert "NIST-CSF-2.0" in frameworks
    assert "ISO-27001-2022" in frameworks

    # 2. Re-verify evidence manifest
    is_intact, verify_records = reverify_evidence_manifest(eng)
    assert is_intact is True
    assert len(verify_records) == 1
    assert verify_records[0]["status"] == "VERIFIED"

    # 3. Build zip pack
    zip_path = build_auditor_pack_zip(eng, model)
    assert zip_path.exists()
    assert zip_path.name == "auditor-evidence-pack.zip"

    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        assert "control-index.json" in names
        assert "control-index.csv" in names
        assert "evidence-verification.json" in names
