# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Integration-pass contracts: CT-log stub gating, remediation plan v2, i18n merge, compliance AI columns."""

import json
from datetime import datetime, timezone
from pathlib import Path

from axoltek.cloud.ct_portals import discover_ct_candidates
from axoltek.ownership import verify as ov


def _scope(tmp_path: Path, token=True):
    scope = {"inScopeDomains": ["example.org", "other.example"]}
    if token:
        scope["ownership"] = {"token": "axv-" + "a" * 32}
    return scope


def _verify_domain(tmp_path: Path, scope, domain):
    tok = ov.scope_token(scope)
    rec = ov.verify_domain(domain, tok, resolver=lambda name: [ov.expected_txt(tok)])
    ov.save_cache(tmp_path, ov.merge_records(ov.load_cache(tmp_path), [rec]))


def test_ct_stub_refuses_unverified_domains_and_never_widens(tmp_path):
    scope = _scope(tmp_path)
    calls = []

    def fetcher(dom):
        calls.append(dom)
        return [{"hostname": "portal.example.org", "issuer": "CA"}, {"hostname": "evil.test"},
                {"hostname": "*.example.org"}, "junk"]

    doc = discover_ct_candidates(scope, tmp_path, fetcher=fetcher, write=False)
    assert calls == [] and doc["status"] == "not_assessed"  # nothing verified: no fetch at all

    _verify_domain(tmp_path, scope, "example.org")
    doc = discover_ct_candidates(scope, tmp_path, fetcher=fetcher)
    assert calls == ["example.org"]
    assert {c["hostname"] for c in doc["candidates"]} == {"portal.example.org", "example.org"}
    assert {r["domain"] for r in doc["refused"]} == {"other.example"}
    assert json.loads((tmp_path / "assets" / "ct-portal-candidates.json").read_text(encoding="utf-8"))["status"] == "assessed"


def test_ct_stub_without_fetcher_or_token_is_not_assessed(tmp_path):
    doc = discover_ct_candidates(_scope(tmp_path, token=False), tmp_path, write=False)
    assert doc["status"] == "not_assessed" and doc["candidates"] == []
    assert all("ownership.token" in r["reason"] for r in doc["refused"])


def test_remediation_plan_v2_keeps_legacy_keys():
    from axoltek.report.remediation_agent import build_remediation_plan, build_remediation_plan_v2

    finding = {"title": "Application updates pending", "workstream": "patch", "check_id": "app-updates"}
    base = build_remediation_plan(finding)
    v2 = build_remediation_plan_v2(finding)
    for k in ("tier1_steps", "tier1_source", "tier2"):
        assert v2[k] == base[k]
    assert "catalogue" in v2


def test_report_lane_keys_are_merged_into_core_catalog():
    from axoltek import i18n

    en = json.loads((i18n.LOCALE_DIR / "en.json").read_text(encoding="utf-8"))
    extra = [k for k in en if not k.startswith("_")]
    assert extra and all(k in i18n.CATALOG for k in extra)
    assert not (set(i18n.EXTRA_CATALOG_KEYS) & set(i18n.CORE_CATALOG_KEYS))
    assert i18n.translator("fr")("rem.title") == "Plan de remédiation"


def test_compliance_rows_with_ai_columns():
    from axoltek.report.compliance_map import build_compliance_rows, build_compliance_rows_with_ai

    model = {"domains": [], "findings": []}
    assert len(build_compliance_rows_with_ai(model)) == len(build_compliance_rows(model))
