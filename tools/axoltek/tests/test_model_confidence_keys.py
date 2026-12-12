# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""parse_finding_markdown keeps vulnerability-match provenance keys (confidence & co.).

Before this fix the key whitelist dropped 'confidence', so 'potential' vs
'confirmed (credentialed)' never reached the report model. These tests check the new keys are
kept as single-line stripped strings, that 'cve' handling is unchanged, and that every finding in
examples/sample-engagement parses exactly as it did with the previous whitelist.
"""
from pathlib import Path

import pytest

from axoltek.report.model import parse_finding_markdown

REPO_ROOT = Path(__file__).resolve().parents[3]
SAMPLE_FINDINGS = REPO_ROOT / "examples" / "sample-engagement" / "findings"

NEW_KEYS = (
    "confidence", "match_source", "related_cves", "installed_version",
    "fixed_version", "kb", "merged_from", "credentialed_note",
)

# The whitelist as it stood before this change (reference for the "parses identically" check).
LEGACY_KEYS = (
    "id", "title", "severity", "severity_rationale", "cvss", "cvss_version",
    "cve", "kev", "epss", "ssvc_decision", "ssvc", "workstream", "assets",
    "status", "check_id", "asset_key", "source", "synthetic", "description",
    "evidence", "attack_path", "mitre_attack", "business_impact", "remediation",
    "detection_engineering", "verification_steps", "owner", "effort", "framework_refs",
    "counter_ids", "mandiant_layer", "evaluated", "evidence_only",
)
# Keys parse_finding_markdown derives itself rather than copying from the file.
DERIVED_KEYS = ("filename", "observed_at", "cvss_score", "cvss_vector", "severity_normalized")


def _legacy_reference(fp: Path) -> dict:
    """Re-implement the old line loop with the old whitelist (last occurrence wins, as before)."""
    out = {}
    for line in fp.read_text(encoding="utf-8-sig").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip().lower()
            if k in LEGACY_KEYS:
                out[k] = v.strip()
    return out


def test_new_provenance_keys_are_kept(tmp_path):
    fp = tmp_path / "F-9001-openssh.md"
    fp.write_text(
        "id: F-9001\n"
        "title: OpenSSH outdated\n"
        "severity: High\n"
        "cve: CVE-2024-6387\n"
        "confidence:   confirmed (credentialed)  \n"
        "match_source: package-inventory\n"
        "related_cves: CVE-2023-48795, CVE-2023-51385\n"
        "installed_version: 8.9p1\n"
        "fixed_version: 9.8p1\n"
        "kb: KB5034441\n"
        "merged_from: F-0101, F-0102\n"
        "credentialed_note: Version read from dpkg over an authenticated session.\n",
        encoding="utf-8",
    )
    f = parse_finding_markdown(fp)
    assert f is not None
    assert f["confidence"] == "confirmed (credentialed)"  # stripped like every other key
    assert f["match_source"] == "package-inventory"
    assert f["related_cves"] == "CVE-2023-48795, CVE-2023-51385"  # kept verbatim, not split
    assert f["installed_version"] == "8.9p1"
    assert f["fixed_version"] == "9.8p1"
    assert f["kb"] == "KB5034441"
    assert f["merged_from"] == "F-0101, F-0102"
    assert f["credentialed_note"] == "Version read from dpkg over an authenticated session."
    # 'cve' stays the single primary id (the only value the KEV/SSVC enrichment looks at).
    assert f["cve"] == "CVE-2024-6387"


def test_potential_confidence_and_cve_untouched_by_related(tmp_path):
    fp = tmp_path / "F-9002.md"
    fp.write_text(
        "id: F-9002\ntitle: Banner match only\nseverity: Medium\n"
        "confidence: potential\nrelated_cves: CVE-2021-44228\n",
        encoding="utf-8",
    )
    f = parse_finding_markdown(fp)
    assert f["confidence"] == "potential"
    # related_cves must never populate 'cve' (KEV lookup is keyed on 'cve' only).
    assert "cve" not in f


def test_values_are_single_line(tmp_path):
    # Continuation lines are not folded into the value: each key is one line, as before.
    fp = tmp_path / "F-9003.md"
    fp.write_text(
        "id: F-9003\ntitle: T\nseverity: Low\nconfidence: potential\n  more text on the next line\n",
        encoding="utf-8",
    )
    f = parse_finding_markdown(fp)
    assert f["confidence"] == "potential"
    assert "\n" not in f["confidence"]


def _sample_files():
    return sorted(SAMPLE_FINDINGS.glob("*.md"))


def test_sample_engagement_present():
    assert _sample_files(), f"no sample findings under {SAMPLE_FINDINGS}"


@pytest.mark.parametrize("fp", _sample_files(), ids=lambda p: p.name)
def test_sample_findings_parse_identically(fp):
    f = parse_finding_markdown(fp)
    ref = _legacy_reference(fp)
    if f is None:
        # Unchanged rejection rule: id and title are still required.
        assert not ("id" in ref and "title" in ref)
        return
    # Only a sample finding written for the credentialed era (F-0022, a "potential" finding that the
    # credentialed check rules out) carries the new keys; in every other one nothing new may appear ...
    if fp.name.startswith("F-0022-"):
        assert f.get("confidence") == "potential"
        assert set(f) <= set(LEGACY_KEYS) | set(DERIVED_KEYS) | set(NEW_KEYS)
    else:
        assert not (set(f) & set(NEW_KEYS))
        # ... every key is either a legacy file key or one the parser derives ...
        assert set(f) <= set(LEGACY_KEYS) | set(DERIVED_KEYS)
    # ... and every legacy file key carries exactly the value the old whitelist produced.
    assert {k: v for k, v in f.items() if k in LEGACY_KEYS} == ref
