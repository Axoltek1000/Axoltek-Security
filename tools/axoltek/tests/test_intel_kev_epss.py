# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for CISA KEV, FIRST EPSS, and SSVC Prioritization (Phase P5)."""

import pytest
from pathlib import Path

from axoltek.intel.cisa_kev import CisaKevCatalog, KevRecord
from axoltek.intel.epss import EpssCatalog, EpssRecord
from axoltek.intel.prioritizer import (
    ExploitationState,
    ExposureState,
    MissionImpact,
    SsvcDecision,
    SsvcPrioritizer,
)

SAMPLE_KEV_JSON = {
    "title": "CISA KEV Test",
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j",
            "vulnerabilityName": "Log4Shell",
            "dateAdded": "2021-12-10",
            "shortDescription": "JNDI RCE flaw",
            "requiredAction": "Patch",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known"
        },
        {
            "cveID": "CVE-2023-34362",
            "vendorProject": "Progress",
            "product": "MOVEit Transfer",
            "vulnerabilityName": "MOVEit SQLi",
            "dateAdded": "2023-06-02",
            "shortDescription": "SQLi RCE",
            "requiredAction": "Patch",
            "dueDate": "2023-06-16",
            "knownRansomwareCampaignUse": "Known"
        }
    ]
}

SAMPLE_EPSS_CSV = """#model_version:v2023.03.01
cve,epss,percentile
CVE-2021-44228,0.97521,0.99981
CVE-2023-34362,0.96825,0.99850
CVE-2024-1234,0.00120,0.12000
"""


def test_cisa_kev_parsing():
    catalog = CisaKevCatalog.from_dict(SAMPLE_KEV_JSON)
    assert catalog.count == 2
    assert catalog.contains("CVE-2021-44228")
    assert catalog.contains("cve-2021-44228")  # Case insensitivity
    assert not catalog.contains("CVE-2024-9999")

    rec = catalog.get("CVE-2021-44228")
    assert rec is not None
    assert rec.product == "Log4j"
    assert rec.is_ransomware is True
    assert catalog.is_ransomware_associated("CVE-2021-44228") is True


def test_epss_parsing():
    catalog = EpssCatalog.from_csv_text(SAMPLE_EPSS_CSV)
    assert catalog.count == 3
    assert catalog.contains("CVE-2021-44228")

    rec = catalog.get("CVE-2021-44228")
    assert rec is not None
    assert rec.epss_score == pytest.approx(0.97521)
    assert rec.percentile == pytest.approx(0.99981)
    assert rec.percentage_string == "97.52%"

    # Exploit likelihood threshold check
    assert catalog.is_high_likelihood("CVE-2021-44228", threshold=0.36) is True
    assert catalog.is_high_likelihood("CVE-2024-1234", threshold=0.36) is False


def test_ssvc_prioritizer_active_kev():
    kev = CisaKevCatalog.from_dict(SAMPLE_KEV_JSON)
    epss = EpssCatalog.from_csv_text(SAMPLE_EPSS_CSV)
    prioritizer = SsvcPrioritizer(kev, epss)

    # Active KEV on open asset -> Act Now (Critical)
    res = prioritizer.evaluate("CVE-2021-44228", exposure=ExposureState.OPEN, impact=MissionImpact.HIGH)
    assert res.decision == SsvcDecision.ACT_NOW
    assert res.exploitation == ExploitationState.ACTIVE
    assert res.recommended_severity == "Critical"
    assert res.in_kev is True
    assert "CISA KEV" in res.rationale


def test_ssvc_prioritizer_epss_high():
    # CVE-2023-9999 not in KEV, but high EPSS
    kev = CisaKevCatalog.from_dict(SAMPLE_KEV_JSON)
    epss = EpssCatalog.from_csv_text("cve,epss,percentile\nCVE-2023-9999,0.78,0.98\n")
    prioritizer = SsvcPrioritizer(kev, epss)

    res = prioritizer.evaluate("CVE-2023-9999", exposure=ExposureState.OPEN, impact=MissionImpact.HIGH)
    assert res.decision == SsvcDecision.ACT_NOW
    assert res.exploitation == ExploitationState.POC_HIGH
    assert res.recommended_severity == "High"


def test_ssvc_prioritizer_low_risk():
    kev = CisaKevCatalog.from_dict(SAMPLE_KEV_JSON)
    epss = EpssCatalog.from_csv_text(SAMPLE_EPSS_CSV)
    prioritizer = SsvcPrioritizer(kev, epss)

    # CVE-2024-1234: low EPSS, not in KEV, controlled internal exposure
    res = prioritizer.evaluate("CVE-2024-1234", exposure=ExposureState.CONTROLLED, impact=MissionImpact.LOW)
    assert res.decision == SsvcDecision.TRACK
    assert res.exploitation == ExploitationState.NONE_OBSERVED
    assert res.in_kev is False

