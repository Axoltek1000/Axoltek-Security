# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit C5-report-frameworks: framework gap-view sections in the posture report, regulator and auditor
variants, ``render --frameworks`` validation, the indicator relabel of the domain crosswalk (no "met"),
NZISM references that resolve in data/controls/nzism.json, footer attributions and the translation notice.

Synthetic data only (inline dicts, RFC 5737 addresses, example.invalid names); no network.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

from axoltek import i18n
from axoltek.report import compliance_map as CM
from axoltek.report import renderer as R

REPO = Path(__file__).resolve().parents[3]
LOCALES = Path(__file__).resolve().parents[1] / "locales"
LANGS = ("es", "fr", "de", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")

ATTR = "Synthetic Framework (c) Example Body, ids referenced only"


def _view(framework="ISO-27001-2022", title="Synthetic Framework 2022", **over):
    rows = [
        {"control_id": "A.8.8", "title": "Handle technical weaknesses | promptly", "group": "technological",
         "nature": "technical", "kind": "control", "assessable": "scan", "status": "gap_observed",
         "status_key": "gap.status_gap_observed", "direct_check_ids": ["cve-on-host"],
         "finding_ids": ["F-VULN-CRED-01"], "max_severity": "High", "related_finding_ids": [],
         "check_results": [], "evidence": [], "evidence_present": 1, "supporting_check_ids": ["eol-os"],
         "related": [{"check_id": "tls-weak", "via_hub": ["PR.DS-02"], "basis": "inherited",
                      "label_key": "gap.related_via_hub"}],
         "cde_conditional": False, "ref_status": "verified", "ref_note_key": None, "confidence": "high",
         "hub_refs": ["ID.RA-01"]},
        {"control_id": "A.8.20", "title": "Network <b>security</b>", "group": "technological",
         "nature": "technical", "kind": "control", "assessable": "partial", "status": "coverage_unknown",
         "status_key": "gap.status_coverage_unknown", "direct_check_ids": ["fw-host"], "finding_ids": [],
         "max_severity": None, "related_finding_ids": [], "check_results": [], "evidence": [],
         "evidence_present": 0, "supporting_check_ids": [], "related": [], "cde_conditional": True,
         "ref_status": "verify", "ref_note_key": "gap.ref_to_verify", "confidence": "medium", "hub_refs": []},
        {"control_id": "A.5.1", "title": "Security policies kept current", "group": "organizational",
         "nature": "organisational", "kind": "control", "assessable": "no", "status": "not_assessable",
         "status_key": "gap.status_not_assessable", "direct_check_ids": [], "finding_ids": [],
         "max_severity": None, "related_finding_ids": ["F-0009"], "check_results": [], "evidence": [],
         "evidence_present": 0, "supporting_check_ids": [], "related": [], "cde_conditional": False,
         "ref_status": "verified", "ref_note_key": None, "confidence": "high", "hub_refs": []},
    ]
    v = {"schema": "axoltek.gap-view/1", "framework": framework, "available": True, "title": title,
         "version": "2022", "label": "Alignment indicator, not certification", "label_key": "gap.alignment_label",
         "attribution": ATTR, "verify_items": ["Synthetic verify item one."],
         "caveat_keys": ["gap.caveat_not_audit", "gap.caveat_no_check_results"],
         "check_results_present": False, "cde_present": False,
         "summary": {"gap_observed": 1, "no_gap_observed": 0, "partial_evidence": 0, "coverage_unknown": 1,
                     "not_assessed": 0, "not_assessable": 1, "out_of_cde_scope": 0,
                     "technical_coverage_pct": 50, "technical_coverage_label_key": "gap.coverage_label"},
         "rows": rows, "unmapped_finding_ids": ["F-0042"]}
    v.update(over)
    return v


def _model(views=None, **extra):
    m = {"engagement_id": "ENG-C5", "company_name": "Example Org", "generated_at": "2026-11-28T00:00:00Z",
         "findings": [], "maturity_scorecard": {"Identity & access": {"status": "assessed", "score": 4.2},
                                                "Network exposure": {"status": "assessed", "score": 2.5},
                                                "Patch & vulnerability": {"status": "assessed", "score": 1.0}},
         "evidence_integrity": {"total_evidence_entries": 3, "chain_head_hash": "ab" * 32},
         "coverage": {"assessed_domain_count": 3, "total_domain_count": 8, "domains_unassessed": []},
         "gap_views": views if views is not None else [_view()]}
    m.update(extra)
    return m


@pytest.fixture(scope="module")
def base_model(tmp_path_factory):
    """A real (minimal) report model, so the full posture template renders; gap views are injected."""
    from axoltek.report.model import build_report_model
    eng = tmp_path_factory.mktemp("c5base") / "eng"
    (eng / "findings").mkdir(parents=True)
    (eng / "scope.json").write_text(json.dumps({"engagementId": "ENG-C5", "companyName": "Example Org",
                                                "inScopeCidrs": ["192.0.2.0/24"]}), encoding="utf-8")
    (eng / "findings" / "F-0001.md").write_text(
        "id: F-0001\ntitle: Synthetic finding\nseverity: Medium\nworkstream: network\ncheck_id: misc-1\n"
        "asset_key: 192.0.2.10\n", encoding="utf-8")
    return build_report_model(eng, persist_lifecycle=False)


def _full(base, views=None, **extra):
    m = copy.deepcopy(base)
    small = _model(views=views)
    m["maturity_scorecard"] = small["maturity_scorecard"]
    m["gap_views"] = small["gap_views"]
    m.update(extra)
    return m


def _assert_csp_ok(html: str) -> None:
    assert html.count("<script") <= 1
    h = R.compute_script_sha256(html)
    if h:
        assert f"'sha256-{h}'" in html


# ------------------------------------------------------------------ domain crosswalk relabel
def test_compliance_rows_carry_indicator_label_keys_never_met():
    rows = CM.build_compliance_rows(_model())
    by = {r["domain"]: r for r in rows}
    assert by["Identity & access"]["status_key"] == "comp.status_strong"
    assert by["Network exposure"]["status_key"] == "comp.status_some"
    assert by["Patch & vulnerability"]["status_key"] == "comp.status_significant"
    for r in rows:
        assert r["status_css"] in ("strong", "some", "significant", "na")
        for fw in r["frameworks"]:
            assert fw["status_key"] == r["status_key"] and fw["status_css"] == r["status_css"]
    assert CM.STATUS_LABEL_KEYS["n/a"] == "comp.status_na"


def test_compliance_rows_with_ai_carry_status_keys_for_every_column():
    rows = CM.build_compliance_rows_with_ai(_model())
    assert rows
    for r in rows:
        for fw in r["frameworks"]:
            assert fw["status_key"] == CM.STATUS_LABEL_KEYS.get(fw["status"], "comp.status_na"), fw
            assert fw["status_css"] == CM.STATUS_CSS.get(fw["status"], "na"), fw


@pytest.mark.parametrize("lang", LANGS)
def test_new_status_keys_are_localised_with_the_new_meaning(lang):
    raw = json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
    for new, old in (("comp.status_strong", "comp.status_met"), ("comp.status_some", "comp.status_partial"),
                     ("comp.status_significant", "comp.status_gap")):
        assert raw.get(new) and raw[new] == raw[old], (lang, new)


def test_status_label_keys_and_deprecated_keys_share_the_new_wording():
    assert i18n.CATALOG["comp.status_strong"] == "Strong indicators"
    assert i18n.CATALOG["comp.status_some"] == "Some gaps"
    assert i18n.CATALOG["comp.status_significant"] == "Significant gaps"
    assert i18n.CATALOG["comp.status_met"] == i18n.CATALOG["comp.status_strong"]
    assert i18n.CATALOG["comp.status_partial"] == i18n.CATALOG["comp.status_some"]
    assert i18n.CATALOG["comp.status_gap"] == i18n.CATALOG["comp.status_significant"]
    assert i18n.CATALOG["comp.title_indicator"] == "Framework alignment (indicator)"
    for k, v in CM.STATUS_LABEL_DEFAULTS.items():
        assert i18n.CATALOG[CM.STATUS_LABEL_KEYS[k]] == v


@pytest.mark.parametrize("lang", LANGS)
def test_deprecated_status_keys_no_longer_claim_met_in_any_locale(lang):
    old = {"es": "CUMPLIDO", "fr": "ATTEINT", "de": "ERFÜLLT", "it": "SODDISFATTO", "pt": "ATENDIDO",
           "ja": "達成", "ko": "충족", "zh-Hans": "达标", "zh-Hant": "符合"}
    raw = json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
    assert raw["comp.status_met"] != old[lang]
    assert raw["comp.status_met"].strip()


def test_nzism_references_resolve_in_the_corrected_catalogue():
    cat = json.loads((REPO / "data" / "controls" / "nzism.json").read_text(encoding="utf-8"))
    live = {c["id"] for c in cat["controls"] if not c.get("deprecated")}
    assert set(CM.NZISM_SECTIONS) == set(CM._CROSSWALK)
    for category, sections in CM.NZISM_SECTIONS.items():
        ref = CM._CROSSWALK[category]["NZISM"]
        for sec in sections:
            assert f"NZISM-{sec}" in live, (category, sec)
            chapter = sec.split(".")[0]
            assert chapter in ref, (category, sec, ref)


def test_posture_report_shows_indicator_heading_and_labels(tmp_path, base_model):
    html = R.render_html_report(_full(base_model, views=[]), lang="en")
    assert "Framework alignment (indicator)" in html
    assert "Strong indicators" in html and "Significant gaps" in html
    assert "Compliance Alignment" not in html
    # The contents list repeats every section heading, so locate the section card itself first.
    comp = html.split('id="framework-alignment"', 1)[1].split("Framework alignment (indicator)", 1)[1].split("</table>", 1)[0]
    assert "pill-met" not in comp and ">MET<" not in comp and "pill-strong" in comp
    _assert_csp_ok(html)


# ------------------------------------------------------------------ gap view partials
def test_posture_html_renders_gap_view_with_caveats_attribution_and_outside_group(base_model):
    html = R.render_html_report(_full(base_model), lang="en")
    assert 'id="fw-gap-ISO-27001-2022"' in html
    tech = html.split('id="technical-view"', 1)[1]
    assert 'id="fw-gap-ISO-27001-2022"' in tech          # technical tab, not the executive tab
    assert "Alignment indicator, not certification" in html
    assert i18n.CATALOG["gap.caveat_not_audit"] in html
    assert "Synthetic verify item one." in html
    assert "Gap observed" in html and "F-VULN-CRED-01" in html
    assert i18n.CATALOG["gap.ref_to_verify"] in html
    assert "Cardholder data environment only" in html
    assert "Possibly related (via NIST CSF hub)" in html
    outside = html.split('<details class="fw-outside">', 1)[1].split("</details>", 1)[0]
    assert "A.5.1" in outside and "F-0009" in outside
    assert "A.5.1" not in html.split('<details class="fw-outside">', 1)[0].split('id="fw-gap-ISO-27001-2022"', 1)[1]
    assert "Network &lt;b&gt;security&lt;/b&gt;" in html   # autoescaped reference data
    assert "50%" in html
    footer = html.split('class="legal-footer"', 1)[1]
    assert "Framework references" in footer and ATTR in footer
    _assert_csp_ok(html)


def test_no_gap_views_no_section_and_no_framework_footer(base_model):
    html = R.render_html_report(_full(base_model, views=[]), lang="en")
    assert "fw-gap-" not in html and "Framework references" not in html
    md = R.render_markdown_report(_full(base_model, views=[]), lang="en")
    assert "Framework gap view" not in md and "Framework references" not in md


def test_injected_markup_in_reference_data_is_escaped_and_csp_stays_pinned(base_model):
    v = _view(title="<script>alert(1)</script>")
    v["rows"][0]["title"] = "<script>alert(2)</script>"
    v["attribution"] = "<script>alert(3)</script>"
    html = R.render_html_report(_full(base_model, views=[v]), lang="en")
    assert "<script>alert" not in html
    _assert_csp_ok(html)


def test_markdown_gap_view_is_table_safe(base_model):
    md = R.render_markdown_report(_full(base_model), lang="en")
    assert "Framework gap view" in md and "Synthetic Framework 2022" in md
    assert "Handle technical weaknesses \\| promptly" in md
    assert "Controls outside the technical scan (1)" in md
    assert "Framework references" in md and ATTR in md
    assert "F-0042" in md   # unmapped findings listed
    assert "eol-os" in md and "tls-weak" in md   # supporting and hub-related checks, as in the HTML
    assert i18n.CATALOG["gap.supporting_label"] in md and i18n.CATALOG["gap.related_via_hub"] in md
    assert "Cardholder data environment only" in md
    outside = md.split("Controls outside the technical scan (1)", 1)[1]
    assert "A.5.1" in outside and "F-0009" in outside
    for line in md.splitlines():
        if line.startswith("| A.8.8"):
            assert line.count(" | ") == 5   # still six cells: no unescaped pipes


def test_unavailable_framework_shows_only_the_caveat(base_model):
    v = _view(framework="NZ-PSR", available=False, rows=[], verify_items=[],
              caveat_keys=["gap.caveat_not_audit", "gap.framework_unavailable"])
    html = R.render_html_report(_full(base_model, views=[v]), lang="en")
    assert i18n.CATALOG["gap.framework_unavailable"] in html
    sec = html.split('id="fw-gap-NZ-PSR"', 1)[1]
    assert "fw-summary" not in sec.split("</div>\n", 3)[0]


# ------------------------------------------------------------------ translation notice
def test_translation_notice_only_in_non_english_reports(base_model):
    notice = i18n.CATALOG["report.translation_notice"]
    assert "English version prevails" in notice
    en = R.render_html_report(_full(base_model), lang="en")
    # The "machine-translated" notice is for reports whose finding text was machine-translated (opt-in);
    # with English finding text the single body_english_note is shown instead (W5 review).
    es = R.render_html_report(_full(base_model), lang="es", body_in_lang=True)
    assert notice not in en
    assert R._report_translator("es")("report.translation_notice") in es
    assert notice not in R.render_markdown_report(_full(base_model), lang="en")
    es_notice = R._report_translator("es")("report.translation_notice")
    md_es = R.render_markdown_report(_full(base_model), lang="es", body_in_lang=True)
    assert es_notice in md_es
    # Shown at the top (before the first section) and again in the footer.
    assert es.index(es_notice) < es.index('class="section-card')
    assert es_notice in es.split('class="legal-footer"', 1)[1]
    assert md_es.index(es_notice) < md_es.index("\n## ")
    assert md_es.count(es_notice) >= 2
    _assert_csp_ok(es)


def test_translation_notice_at_top_of_variants_and_remediation(tmp_path):
    # Audience versions and the default remediation plan keep the English finding text (R6), so their
    # top notice is report.body_english_note, which also says that the English version prevails.
    notice_en = i18n.CATALOG["report.body_english_note"]
    notice_es = R._report_translator("es")("report.body_english_note")
    eng = _eng(tmp_path)
    for variant in ("board", "regulator", "auditor"):
        html = R.render_variant(_model(), variant, lang="es", engagement_dir=eng)
        assert html.index(notice_es) < html.index('class="card'), variant
        assert notice_en not in R.render_variant(_model(), variant, lang="en", engagement_dir=eng), variant
    md = R.render_variant(_model(), "itadmin", lang="es", engagement_dir=eng, fmt="md")
    assert notice_es in md
    rem = R.render_remediation_report(_model(), lang="es")
    assert rem.index(notice_es) < rem.index("</h1>") + 400
    _assert_csp_ok(rem)
    assert notice_en not in R.render_remediation_report(_model(), lang="en")


# ------------------------------------------------------------------ --frameworks / variants
def test_validate_frameworks_exact_keys_only():
    avail = ["ISO-27001-2022", "PCI-DSS-4.0.1"]
    assert R.validate_frameworks("ISO-27001-2022, PCI-DSS-4.0.1,ISO-27001-2022", available=avail) == \
        ["ISO-27001-2022", "PCI-DSS-4.0.1"]
    assert R.validate_frameworks(None, available=avail) == []
    for bad in ("../../etc/passwd", "iso-27001-2022", "data/controls/pci-dss-4.0.1.json", "ISO-27001-2022\x1b[2J"):
        with pytest.raises(ValueError) as ei:
            R.validate_frameworks(bad, available=avail)
        assert "\x1b" not in str(ei.value) and "/" not in str(ei.value).split("(available")[0]


def test_validate_frameworks_default_uses_loaded_catalogues():
    keys = R.available_frameworks()
    assert "ISO-27001-2022" in keys and "PCI-DSS-4.0.1" in keys
    assert R.validate_frameworks("PCI-DSS-4.0.1") == ["PCI-DSS-4.0.1"]


def test_parse_report_variants_includes_auditor():
    assert R.parse_report_variants("auditor,board,auditor") == ["auditor", "board"]
    assert "auditor" in R.parse_report_variants("all")
    with pytest.raises(ValueError):
        R.parse_report_variants("auditor,bogus")


# ------------------------------------------------------------------ regulator selection
AVAIL = ["ISO-27001-2022", "SOC2-TSC", "PCI-DSS-4.0.1", "NZ-Privacy-Act-2020", "GDPR", "MX-LFPDPPP-2025",
         "NZISM-NZPA", "HIPAA-Security", "ASD-Essential-Eight", "NZ-PSR"]


def _keys(sel):
    return [f["key"] for f in sel["frameworks"]]


@pytest.mark.parametrize("rep,expected", [
    ({"jurisdictions": ["NZ"]}, ["NZ-Privacy-Act-2020", "NZISM-NZPA", "NZ-PSR"]),
    ({"jurisdiction": "New Zealand"}, ["NZ-Privacy-Act-2020", "NZISM-NZPA", "NZ-PSR"]),
    ({"jurisdictions": ["EU"]}, ["GDPR"]),
    ({"jurisdictions": ["mx"]}, ["MX-LFPDPPP-2025"]),
    ({"jurisdictions": ["US"], "sectors": ["healthcare"]}, ["HIPAA-Security"]),
    ({"sectors": ["health"]}, []),                                   # HIPAA needs a US jurisdiction
    ({"sectors": ["payment-cards"]}, ["PCI-DSS-4.0.1"]),
    ({"cde": {"hosts": ["192.0.2.10"]}}, ["PCI-DSS-4.0.1"]),
    ({"jurisdictions": ["Atlantis", "../x"]}, []),
    ({}, []),
])
def test_regulator_frameworks_by_jurisdiction_and_sector(rep, expected):
    sel = R.regulator_frameworks({"reporting": rep}, available=AVAIL)
    assert _keys(sel) == expected


def test_regulator_frameworks_add_report_selection_with_reasons_and_filter_unavailable():
    sel = R.regulator_frameworks({"reporting": {"jurisdictions": ["NZ", "EU"]}},
                                 model={"selected_frameworks": ["ISO-27001-2022", "GDPR"]},
                                 available=["GDPR", "ISO-27001-2022", "NZ-Privacy-Act-2020"])
    assert _keys(sel) == ["NZ-Privacy-Act-2020", "GDPR", "ISO-27001-2022"]
    reasons = {f["key"]: f["reason_keys"] for f in sel["frameworks"]}
    assert reasons["GDPR"] == ["report.reg_reason_eu", "report.reg_reason_selected"]
    assert reasons["ISO-27001-2022"] == ["report.reg_reason_selected"]
    for rks in reasons.values():
        assert all(k in i18n.CATALOG for k in rks)


def _eng(tmp_path: Path, reporting=None) -> Path:
    eng = tmp_path / "eng"
    (eng / "report").mkdir(parents=True)
    scope = {"engagementId": "ENG-C5", "companyName": "Example Org", "inScopeCidrs": ["192.0.2.0/24"]}
    if reporting is not None:
        scope["reporting"] = reporting
    (eng / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    return eng


def test_regulator_variant_builds_jurisdiction_views_with_method_and_disclaimer(tmp_path):
    eng = _eng(tmp_path, {"jurisdictions": ["NZ"]})
    html = R.render_variant(_model(views=[]), "regulator", engagement_dir=eng)
    for fw in ("NZ-Privacy-Act-2020", "NZISM-NZPA"):
        assert f'id="fw-gap-{fw}"' in html
    assert "New Zealand jurisdiction" in html
    assert "Method" in html and "Limitations" in html
    assert html.count("Not legal advice; not a determination of compliance with") >= 2
    assert "Framework alignment (indicator)" in html
    footer = html.split('class="legal-footer"', 1)[1]
    assert "Framework references" in footer
    assert "<script" not in html


def test_regulator_variant_without_jurisdiction_says_so(tmp_path):
    eng = _eng(tmp_path)
    html = R.render_variant(_model(views=[]), "regulator", engagement_dir=eng)
    assert i18n.CATALOG["report.reg_no_frameworks"] in html
    assert "fw-gap-" not in html


def test_regulator_variant_with_unmatched_jurisdiction_does_not_claim_none_recorded(tmp_path):
    eng = _eng(tmp_path, {"jurisdictions": ["US"]})
    html = R.render_variant(_model(views=[]), "regulator", engagement_dir=eng)
    assert i18n.CATALOG["report.reg_no_frameworks"] not in html
    assert i18n.CATALOG["report.reg_no_matching_frameworks"].replace("{list}", "US") in html


def test_regulator_variant_reuses_model_views(tmp_path):
    eng = _eng(tmp_path)
    html = R.render_variant(_model(selected_frameworks=["ISO-27001-2022"]), "regulator", engagement_dir=eng)
    assert "Synthetic Framework 2022" in html and "Chosen for this report" in html


# ------------------------------------------------------------------ auditor variant
def test_auditor_variant_front_page(tmp_path):
    eng = _eng(tmp_path)
    html = R.render_variant(_model(), "auditor", engagement_dir=eng)
    assert i18n.CATALOG["report.aud_isnot_text"] in html
    assert i18n.CATALOG["report.aud_pack_missing"] in html
    assert "Synthetic Framework 2022" in html and "50%" in html
    assert ATTR in html.split('class="legal-footer"', 1)[1]
    assert "<script" not in html
    pack = eng / "report" / "auditor-evidence-pack.zip"
    pack.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    html = R.render_variant(_model(), "auditor", engagement_dir=eng)
    assert hashlib.sha256(pack.read_bytes()).hexdigest() in html
    assert i18n.CATALOG["report.aud_pack_missing"] not in html
    assert i18n.CATALOG["report.aud_pack_stale"] not in html   # no saved model to compare against


def test_auditor_front_flags_a_pack_older_than_the_report_model(tmp_path):
    import os
    eng = _eng(tmp_path)
    pack = eng / "report" / "auditor-evidence-pack.zip"
    pack.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    mp = eng / "report" / "report-model.json"
    mp.write_text(json.dumps(_model()), encoding="utf-8")
    os.utime(pack, (1_700_000_000, 1_700_000_000))
    os.utime(mp, (1_700_100_000, 1_700_100_000))
    front = R.build_auditor_front(_model(), eng)
    assert front["pack"]["stale"] is True
    assert front["pack"]["modified_utc"] == "2023-11-14T22:13:20Z"
    html = R.render_variant(_model(), "auditor", engagement_dir=eng)
    assert i18n.CATALOG["report.aud_pack_stale"] in html
    os.utime(pack, (1_700_200_000, 1_700_200_000))
    assert R.build_auditor_front(_model(), eng)["pack"]["stale"] is False
    assert i18n.CATALOG["report.aud_pack_stale"] not in R.render_variant(_model(), "auditor", engagement_dir=eng)


def test_build_report_variants_writes_auditor(tmp_path):
    eng = _eng(tmp_path)
    (eng / "report" / "report-model.json").write_text(json.dumps(_model()), encoding="utf-8")
    out = R.build_report_variants(eng, ["auditor"])
    assert [p.name for p in out] == ["variant-auditor.html"]
    assert "Auditor evidence pack" in out[0].read_text(encoding="utf-8")


# ------------------------------------------------------------------ CLI
def test_cli_rejects_unknown_framework_key(tmp_path, monkeypatch, capsys):
    from axoltek.report import cli
    eng = _eng(tmp_path)
    called = []
    monkeypatch.setattr(cli, "build_report_v2", lambda **kw: called.append(kw))
    monkeypatch.setattr(sys, "argv", ["cli", "render", str(eng), "--frameworks", "ISO-27001-2022,../../x"])
    with pytest.raises(SystemExit) as ei:
        cli.main()
    assert ei.value.code == 2 and not called
    assert "unknown framework key" in capsys.readouterr().err


def test_cli_passes_validated_frameworks(tmp_path, monkeypatch):
    from axoltek.report import cli
    eng = _eng(tmp_path)
    seen = {}

    def fake(**kw):
        seen.update(kw)
        return (eng / "a.html", eng / "a.md", eng / "r.html")

    monkeypatch.setattr(cli, "build_report_v2", fake)
    monkeypatch.setattr(sys, "argv", ["cli", "render", str(eng), "--frameworks", "PCI-DSS-4.0.1,ISO-27001-2022"])
    cli.main()
    assert seen["frameworks"] == ["PCI-DSS-4.0.1", "ISO-27001-2022"]
    seen.clear()
    monkeypatch.setattr(sys, "argv", ["cli", "render", str(eng)])
    cli.main()
    assert "frameworks" not in seen


# ------------------------------------------------------------------ catalogue hygiene for this unit
def test_unit_keys_are_in_catalog_and_translated():
    src = (Path(i18n.__file__)).read_text(encoding="utf-8")
    block = src.split("# ---- C5-report-frameworks:")[1].split("# ---- end C5-report-frameworks ----")[0]
    keys = re.findall(r'^\s+"([a-z_.0-9]+)":', block, re.M)
    assert len(keys) >= 50
    assert not (LOCALES / "_meta" / "_known_gaps.json").exists()   # translation gate closed
    raws = {lang: json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8")) for lang in LANGS}
    for k in keys:
        assert k in i18n.CATALOG
        text = i18n.CATALOG[k].lower()
        assert not re.search(r"\b(met|compliant|certified|tamper-proof|forensically sound|court-admissible)\b", text), k
        for lang in LANGS:
            assert isinstance(raws[lang].get(k), str) and raws[lang][k].strip(), (lang, k)


def test_new_templates_use_only_catalog_keys():
    tpl = Path(R.TEMPLATE_DIR)
    pat = re.compile(r'(?<![A-Za-z_.])t\("([a-z_.0-9]+)"\s*[,)]')
    for name in ("_framework_gap.html.j2", "_framework_gap.md.j2", "variant_auditor.html.j2",
                 "variant_regulator.html.j2", "_legal_footer.html.j2", "_legal_footer.md.j2"):
        text = (tpl / name).read_text(encoding="utf-8")
        assert text.startswith("{# SPDX-License-Identifier: Apache-2.0")
        for key in pat.findall(text):
            assert key in i18n.CATALOG, (name, key)
    for key in R.build_auditor_front(_model())["contents_keys"]:
        assert key in i18n.CATALOG
