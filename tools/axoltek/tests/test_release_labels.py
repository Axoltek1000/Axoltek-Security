# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""LB-05 release-label guards: no compliance/certification overclaims in display labels,
an unevaluated wireless rating is never numeric, and every public script carries both SPDX lines."""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path

import pytest

from axoltek.rf.wireless_assessor import NOT_EVALUATED, WirelessPhysicalAssessor
from axoltek.router.policy import (LEGACY_TAG_ALIASES, POLICY_OK_REASON, load_policy_profiles,
                                   normalize_tag)

REPO = Path(__file__).resolve().parents[3]
# REUSE-IgnoreStart
LICENSE_LINE = "SPDX-License-Identifier: Apache-2.0"
COPYRIGHT_LINE = "SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors"
# REUSE-IgnoreEnd
# Owned by the GUI writer; their headers are checked by that work stream.
GUI_OWNED = {"tools/gui_server.py", "tools/axoltek/rf/device_bridge.py", "tools/axoltek/i18n.py"}
PRIVATE_PREFIXES = ("firmware/", "docs/research", "docs-operator/")
OVERCLAIM = re.compile(r"\b(compliant|certified|certification)\b", re.IGNORECASE)


# --------------------------------------------------------------------- display labels
def test_policy_profile_names_do_not_claim_compliance():
    data = json.loads((REPO / "data" / "model-policy-profiles.json").read_text(encoding="utf-8"))
    for pid, prof in data["profiles"].items():
        assert not OVERCLAIM.search(prof.get("name", "")), f"profile {pid} name overclaims: {prof['name']}"
    names = {pid: p["name"] for pid, p in data["profiles"].items()}
    assert names["five-eyes-gov"] == "Five-Eyes government & defence aligned (self-assessed)"
    assert names["eu-regulated"] == "EU regulated / GDPR-aligned (self-assessed)"
    # Profile ids stay stable; tag ids were renamed from "*-compliant" to "*-aligned" (design C section 5).
    assert data["profiles"]["five-eyes-gov"]["requiredTags"] == ["five-eyes-aligned"]
    assert data["profiles"]["eu-regulated"]["requiredTags"] == ["eu-aligned"]


def test_no_tag_id_says_compliant():
    raw = (REPO / "data" / "model-catalog.json").read_text(encoding="utf-8")
    raw += (REPO / "data" / "model-policy-profiles.json").read_text(encoding="utf-8")
    assert "-compliant" not in raw
    catalog = json.loads((REPO / "data" / "model-catalog.json").read_text(encoding="utf-8"))
    tags = {t for m in catalog["models"] for t in m.get("policyTags", [])}
    assert {"five-eyes-aligned", "eu-aligned"} <= tags


def test_legacy_tag_ids_still_accepted_for_one_release():
    assert LEGACY_TAG_ALIASES == {"five-eyes-compliant": "five-eyes-aligned", "eu-compliant": "eu-aligned"}
    assert normalize_tag("five-eyes-compliant") == "five-eyes-aligned"
    assert normalize_tag("open-weights") == "open-weights"
    profiles = load_policy_profiles()
    fe = profiles["five-eyes-gov"]
    # A model catalog written before the rename still meets the profile.
    ok, _ = fe.meets_profile({"id": "x", "provider": "ollama", "origin": "USA", "policyTags": ["five-eyes-compliant"],
                         "commercial_use": "allowed"})
    assert ok
    # Membership checks with the legacy id keep working for one release.
    assert "five-eyes-compliant" in fe.required_tags and "five-eyes-aligned" in fe.required_tags
    # A profile file written before the rename is normalised on load.
    from axoltek.router.policy import PolicyProfile
    legacy = PolicyProfile(id="p", name="p", description="", prohibited_origins=[], required_tags=["eu-compliant"],
                           allowed_providers=[], allowed_endpoints=[])
    assert list(legacy.required_tags) == ["eu-aligned"]
    assert legacy.meets_profile({"policyTags": ["eu-aligned"]})[0]


def test_model_catalog_tag_labels_if_any_say_aligned():
    raw = json.loads((REPO / "data" / "model-catalog.json").read_text(encoding="utf-8"))

    def walk(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, str) and k.lower() in ("label", "displayname", "display", "name", "title"):
                    assert not OVERCLAIM.search(v), f"catalog label overclaims: {v}"
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(raw)


def test_policy_reason_is_self_assessed():
    profiles = load_policy_profiles()
    ok, reason = profiles["five-eyes-gov"].meets_profile(
        {"id": "x", "provider": "ollama", "origin": "USA", "policyTags": ["five-eyes-aligned"], "commercial_use": "allowed"})
    assert ok and reason == POLICY_OK_REASON == "Meets selected policy (self-assessed)"
    assert not OVERCLAIM.search(reason)
    # The deprecated name still works (one release) but warns.
    with pytest.warns(DeprecationWarning):
        ok2, reason2 = profiles["five-eyes-gov"].is_model_compliant(
            {"id": "x", "provider": "ollama", "origin": "USA", "policyTags": ["five-eyes-aligned"], "commercial_use": "allowed"})
    assert (ok2, reason2) == (ok, reason)


def test_scope_presets_have_no_certification_wording():
    for p in sorted((REPO / "scopes").glob("*.scope.json")):
        data = json.loads(p.read_text(encoding="utf-8"))
        for key in ("engagement", "engagementName", "description"):
            val = data.get(key)
            if isinstance(val, str):
                assert not re.search(r"\bcertification\b", val, re.IGNORECASE), f"{p.name}:{key}: {val}"
    names = [json.loads(p.read_text(encoding="utf-8")).get("engagement", "") for p in (REPO / "scopes").glob("*.scope.json")]
    assert any("PQC) Readiness Review" in n for n in names)
    assert any("Fortune 500 Final Hardening Review" in n for n in names)


def test_wireless_rating_bands_do_not_say_compliant():
    res = WirelessPhysicalAssessor.evaluate_posture(
        networks=[{"ssid": "Corp", "auth": "WPA2-PSK", "enc": "CCMP",
                   "bssids": [{"bssid": "aa:bb:cc:dd:ee:ff", "channel": 6, "rssi_dbm": -70}]}],
        walkthrough_answers={"keyboards": "unifying_dongles", "boundary_bleed": "yes"},
    )
    assert res["evaluated"] is True
    assert isinstance(res["score"], float)
    assert res["rating"].lower() != "compliant"


# --------------------------------------------------------------------- unevaluated rating
@pytest.mark.parametrize("ev", [None, {}, {"rating": "Fortified"}, {"score": None},
                                {"score": 9.5, "rating": "Fortified", "assessed": False},
                                {"score": 9.5, "rating": "Fortified", "evaluated": False}])
def test_unevaluated_rating_is_not_numeric(ev):
    score, rating = WirelessPhysicalAssessor.score_and_rating(ev)
    assert score is None
    assert rating == NOT_EVALUATED == "Not evaluated"
    assert WirelessPhysicalAssessor.format_score(score) == "n/a"
    assert not WirelessPhysicalAssessor.is_evaluated(ev)


def test_not_evaluated_result_shape():
    res = WirelessPhysicalAssessor.not_evaluated_result()
    assert res["score"] is None and res["evaluated"] is False and res["rating"] == "Not evaluated"


def test_commit_without_evaluation_writes_no_score_or_pass():
    with tempfile.TemporaryDirectory() as tmp:
        out = WirelessPhysicalAssessor.commit_to_engagement(tmp, {})
        assert out["ok"] and out["files"] == ["DOM13-AIRSPACE-NOT-EVALUATED.md"]
        md = (Path(tmp) / "findings" / "DOM13-AIRSPACE-NOT-EVALUATED.md").read_text(encoding="utf-8")
        assert "Compliant" not in md and "Verified" not in md
        assert "score_1_to_10: null" in md
        assert "**Wireless & Physical Score:** `n/a / 10.0` (Not evaluated)" in md
        summary = json.loads((Path(tmp) / "assets" / "wireless-posture.json").read_text(encoding="utf-8"))
        assert summary["evaluation"]["score"] is None
        assert summary["evaluation"]["evaluated"] is False


def test_llm_assistant_has_no_numeric_rating_default():
    src = (REPO / "tools" / "axoltek" / "rf" / "llm_assistant.py").read_text(encoding="utf-8")
    assert '"score", 8.5' not in src
    assert '"rating", "Compliant"' not in src


# --------------------------------------------------------------------- SPDX headers
def _public_scripts():
    try:
        out = subprocess.run(["git", "ls-files"], cwd=REPO, capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("git not available")
    for rel in out.splitlines():
        rel = rel.strip()
        if not rel.endswith((".py", ".ps1", ".sh")):
            continue
        if rel.startswith(PRIVATE_PREFIXES) or rel in GUI_OWNED:
            continue
        if (REPO / rel).is_file():
            yield rel


def test_public_scripts_have_both_spdx_lines():
    missing = []
    for rel in _public_scripts():
        head = "\n".join((REPO / rel).read_text(encoding="utf-8", errors="replace").splitlines()[:40])
        if LICENSE_LINE not in head or COPYRIGHT_LINE not in head:
            missing.append(rel)
    assert not missing, "missing SPDX header lines: " + ", ".join(missing)


def test_ps1_headers_stay_ascii():
    for rel in _public_scripts():
        if rel.endswith(".ps1"):
            head = (REPO / rel).read_bytes()[:400]
            if head.startswith(b"\xef\xbb\xbf"):
                head = head[3:]
            idx = head.find(b"SPDX-FileCopyrightText")
            if idx >= 0:
                line = head[idx:head.find(b"\n", idx)]
                assert all(b < 128 for b in line), rel


# --------------------------------------------------------------------- Tier-3 approval record (was "certificate")
def test_sample_tier3_record_renamed_with_redirect_stub():
    report = REPO / "examples" / "sample-engagement" / "report"
    record = (report / "tier3-authorization-record.html").read_text(encoding="utf-8")
    assert "Tier-3 Approval Record" in record and "operator-declared" in record.lower()
    for bad in ("Authorization Certificate", "Execution Certificate", "FORMAL COMPLIANCE RECORD",
                "Certificate ID", "Compliance Note"):
        assert bad not in record, bad
    stub = (report / "tier3-authorization-certificate.html").read_text(encoding="utf-8")
    assert 'http-equiv="refresh"' in stub and "url=tier3-authorization-record.html" in stub
    assert len(stub) < 1200  # a redirect only, kept for one release


def test_tier3_generator_writes_record_and_legacy_stub():
    src = (REPO / "tools" / "easy-run.ps1").read_text(encoding="ascii")
    assert '$certHtml = Join-Path $certDir "tier3-authorization-record.html"' in src
    assert '$legacyCertHtml = Join-Path $certDir "tier3-authorization-certificate.html"' in src
    assert "url=tier3-authorization-record.html" in src
    assert "Set-Content -Path $legacyCertHtml" in src


def test_tier3_heading_is_a_record_in_every_locale():
    from axoltek.i18n import CATALOG
    assert CATALOG["gui.tier3_heading"] == "Tier-3 Dual-Approval Governance & Audit Record"
    assert "Compliance" not in CATALOG["gui.wz_step3"]
    words = re.compile(r"certific|zertifi|証明書|인증서|证书|證書", re.IGNORECASE)
    for p in sorted((REPO / "tools" / "axoltek" / "locales").glob("*.json")):
        val = json.loads(p.read_text(encoding="utf-8")).get("gui.tier3_heading")
        if val is not None:
            assert not words.search(val), f"{p.name}: {val}"
