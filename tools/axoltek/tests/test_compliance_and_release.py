# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Pytest Suite for Phase P7: Tool Compliance, Privacy, Retention & Release Packaging.

Verifies:
  - Retention Expiration Calculation & Cryptographic Tombstoning (GDPR Art. 17 / NZ Privacy Act Principle 9).
  - PII Inventory, Classification Tiers, and Masking Tokenization.
  - Data-Subject Access Request (DSAR) Search & Right-to-Erasure Workflow.
  - Multi-Framework Compliance Documentation (docs/COMPLIANCE.md + templates).
  - Licensing Files (Apache-2.0 LICENSE and NOTICE, DISCLAIMER, CLA, Trademarks, Support, Third-Party Notices).
  - Pre-Publication Leak Scanner Invariants.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path

import pytest

from axoltek.compliance.dsar import DsarManager
from axoltek.compliance.pii import PiiClassifier, PiiTier
from axoltek.compliance.retention import (
    check_engagement_expiry,
    purge_engagement,
)


# -----------------------------------------------------------------------------
# 1. Retention Enforcement Tests
# -----------------------------------------------------------------------------

def test_retention_check_valid_and_expired(tmp_path: Path):
    """Verify retention expiration calculation for active vs expired engagements."""
    eng_dir = tmp_path / "eng_test"
    eng_dir.mkdir()

    now = datetime.now(timezone.utc)
    future_date = (now + timedelta(days=30)).isoformat()
    past_date = (now - timedelta(days=5)).isoformat()

    # 1. Active Engagement
    scope_active = {"engagementId": "ENG-ACTIVE", "retention": {"destroyBy": future_date}}
    (eng_dir / "scope.json").write_text(json.dumps(scope_active), encoding="utf-8")

    res_active = check_engagement_expiry(eng_dir, now_utc=now)
    assert res_active["valid"] is True
    assert res_active["is_expired"] is False
    assert res_active["days_remaining"] > 25.0

    # 2. Expired Engagement
    scope_expired = {"engagementId": "ENG-EXPIRED", "retention": {"destroyBy": past_date}}
    (eng_dir / "scope.json").write_text(json.dumps(scope_expired), encoding="utf-8")

    res_expired = check_engagement_expiry(eng_dir, now_utc=now)
    assert res_expired["valid"] is True
    assert res_expired["is_expired"] is True
    assert res_expired["days_remaining"] < 0.0


def test_retention_purge_and_tombstone(tmp_path: Path):
    """Verify that purging removes sensitive raw files and generates a valid tombstone."""
    eng_dir = tmp_path / "eng_purge"
    evidence_dir = eng_dir / "evidence"
    report_dir = eng_dir / "report"
    evidence_dir.mkdir(parents=True)
    report_dir.mkdir(parents=True)

    past_date = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    (eng_dir / "scope.json").write_text(json.dumps({"engagementId": "ENG-PURGE", "retention": {"destroyBy": past_date}}), encoding="utf-8")
    (report_dir / "posture-report.html").write_text("<html>Report</html>", encoding="utf-8")

    # Ephemeral capture files that must be shredded
    raw_pcap = evidence_dir / "capture.pcap"
    raw_dump = evidence_dir / "memory.dmp"
    raw_pcap.write_bytes(b"PCAP_DUMMY_DATA")
    raw_dump.write_bytes(b"DUMP_DUMMY_DATA")

    res = purge_engagement(eng_dir, dry_run=False, operator="Auditor-Alice")
    assert res["ok"] is True
    assert res["purged_files_count"] == 2

    # Verify ephemeral files are deleted
    assert not raw_pcap.exists()
    assert not raw_dump.exists()

    # Verify cryptographic tombstone was written
    tombstone_path = eng_dir / "retention-destruction-record.json"
    assert tombstone_path.exists()
    tomb_data = json.loads(tombstone_path.read_text(encoding="utf-8"))
    assert tomb_data["engagement_id"] == "ENG-PURGE"
    assert tomb_data["operator"] == "Auditor-Alice"
    assert "tombstone_signature" in tomb_data
    assert "report/posture-report.html" in tomb_data["retained_governance_hashes"]


# -----------------------------------------------------------------------------
# 2. PII Classification & Tokenization Tests
# -----------------------------------------------------------------------------

def test_pii_classification_tiers():
    """Verify detection and sensitivity tiering for PII and secrets."""
    classifier = PiiClassifier()

    sample_text = """
    Target administrator: Sarah Connor
    Email: sarah.connor@example.org
    IP Address: 192.168.10.45
    MAC Address: 00:1A:2B:3C:4D:5E
    AWS Key: AKIA1234567890ABCDEF
    Credentials: password = SuperSecretSummer2026!
    Health Record: Patient NHI is ABC1234
    """

    findings = classifier.scan_text(sample_text)
    assert len(findings) >= 5

    # Check Tier 1 Critical
    t1_types = {f.category for f in findings if f.tier == PiiTier.TIER_1_CRITICAL}
    assert "API_SECRET" in t1_types or "CREDENTIAL_STRING" in t1_types

    # Check Tier 2 High
    t2_types = {f.category for f in findings if f.tier == PiiTier.TIER_2_HIGH}
    assert "EMAIL_ADDRESS" in t2_types
    assert "HEALTH_IDENTIFIER_NHI" in t2_types

    # Check Tier 3 Operational
    t3_types = {f.category for f in findings if f.tier == PiiTier.TIER_3_OPERATIONAL}
    assert "IP_ADDRESS" in t3_types
    assert "MAC_ADDRESS" in t3_types


def test_pii_tokenization_masking():
    """Verify reversible tokenization masking preserving document readability."""
    classifier = PiiClassifier()
    sample = "User john.doe@example.org authenticated from 192.168.1.50 using password=Summer2026!"

    masked_text, mask_map = classifier.tokenize_text(sample)

    assert "Summer2026!" not in masked_text
    assert "[REDACTED-SECRET]" in masked_text
    assert "john.doe@example.org" not in masked_text
    assert "@masked-domain.local" in masked_text
    assert "192.168.1.50" not in masked_text


# -----------------------------------------------------------------------------
# 3. Data-Subject Access Request (DSAR) & Erasure Tests
# -----------------------------------------------------------------------------

def test_dsar_search_and_erasure(tmp_path: Path):
    """Verify subject search and Right-to-Erasure redaction workflow."""
    eng_dir = tmp_path / "eng_dsar"
    findings_dir = eng_dir / "findings"
    assets_dir = eng_dir / "assets"
    findings_dir.mkdir(parents=True)
    assets_dir.mkdir(parents=True)

    subject_email = "employee.victim@example.org"

    f1 = findings_dir / "F-0001.md"
    f1.write_text(f"title: Phishing target\ndescription: Email sent to {subject_email}\n", encoding="utf-8")

    f2 = assets_dir / "ad-users.json"
    f2.write_text(json.dumps([{"mail": subject_email, "name": "Victim Employee"}]), encoding="utf-8")

    mgr = DsarManager(eng_dir)

    # 1. Search Subject
    search_res = mgr.search_subject(subject_email)
    assert search_res["ok"] is True
    assert search_res["files_with_hits"] == 2
    assert search_res["total_matches"] == 2

    # 2. Erase Subject
    erase_res = mgr.erase_subject(subject_email, replacement="[REDACTED-DSAR]", operator="DPO-Smith")
    assert erase_res["ok"] is True
    assert erase_res["modified_files_count"] == 2

    # Verify contents no longer contain target email
    assert subject_email not in f1.read_text(encoding="utf-8")
    assert "[REDACTED-DSAR]" in f1.read_text(encoding="utf-8")
    assert subject_email not in f2.read_text(encoding="utf-8")

    # Verify audit receipt was written
    receipt_log = eng_dir / "assets" / "dsar-erasure-log.json"
    assert receipt_log.exists()
    entries = json.loads(receipt_log.read_text(encoding="utf-8"))
    assert len(entries) == 1
    assert entries[0]["operator"] == "DPO-Smith"
    assert "subject_identifier_hash" in entries[0]


# -----------------------------------------------------------------------------
# 4. Compliance Frameworks & Templates Tests
# -----------------------------------------------------------------------------

def test_compliance_framework_mappings_and_templates():
    """Verify that docs/COMPLIANCE.md covers all 7 frameworks and operational templates exist."""
    repo_root = Path(__file__).resolve().parent.parent.parent.parent

    comp_file = repo_root / "docs" / "COMPLIANCE.md"
    assert comp_file.exists()
    comp_text = comp_file.read_text(encoding="utf-8")

    # Assert 7 canonical frameworks
    assert "NIST Cybersecurity Framework" in comp_text or "NIST CSF 2.0" in comp_text
    assert "ISO/IEC 27001" in comp_text
    assert "CIS Controls v8" in comp_text
    assert "Essential Eight" in comp_text
    assert "GDPR" in comp_text
    assert "HIPAA" in comp_text
    assert "NZ Privacy Act 2020" in comp_text

    # Assert 5 operational templates exist
    tpl_dir = repo_root / "docs" / "templates"
    assert (tpl_dir / "gdpr_art30_record.md").exists()
    assert (tpl_dir / "dpia_template.md").exists()
    assert (tpl_dir / "consultant_client_dpa.md").exists()
    assert (tpl_dir / "hipaa_baa_note.md").exists()
    assert (tpl_dir / "nz_privacy_act_breach_procedure.md").exists()


# -----------------------------------------------------------------------------
# 5. Licensing & Legal Notices Tests
# -----------------------------------------------------------------------------

def test_licensing_files_and_third_party_notices():
    """Verify presence and validity of the Apache-2.0 LICENSE and NOTICE, DISCLAIMER, CLA, SUPPORT and third-party notices."""
    repo_root = Path(__file__).resolve().parent.parent.parent.parent

    # Check root license files
    assert (repo_root / "LICENSE").exists()
    lic = (repo_root / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in lic and "Version 2.0, January 2004" in lic
    assert "Apache License, Version 2.0" in (repo_root / "NOTICE").read_text(encoding="utf-8")

    # The dual-licensing model is retired: no separate commercial licence file.
    assert not (repo_root / "COMMERCIAL-LICENSE.md").exists()
    assert (repo_root / "DISCLAIMER.md").exists()
    assert "licensing@axoltek.net" in (repo_root / "SUPPORT.md").read_text(encoding="utf-8")

    assert (repo_root / "CLA.md").exists()
    assert (repo_root / "TRADEMARKS.md").exists()

    notices = repo_root / "THIRD-PARTY-NOTICES.md"
    assert notices.exists()
    notices_text = notices.read_text(encoding="utf-8")

    # Check mandatory third-party tools and DB-IP CC-BY 4.0 notice
    assert "DB-IP Lite" in notices_text
    assert "CC-BY 4.0" in notices_text
    assert "Natural Earth" in notices_text
    assert "abuse.ch" in notices_text
    assert "Nmap" in notices_text
    assert "hashcat" in notices_text

