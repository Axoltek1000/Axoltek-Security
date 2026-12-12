# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for axoltek.report.charts_extra (fictional data only)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

import pytest

from axoltek.report import charts_extra as cx
from axoltek.report.compliance_map import build_compliance_rows

_SVG_OPEN = re.compile(r"<svg\b[^>]*>\s*(?:<title>)?")
def _HAS_EVENT_ATTR(markup: str) -> bool:
    """True if any tag carries an on*= attribute (quoted values blanked first)."""
    stripped = re.sub(r'"[^"]*"', '""', markup)
    return re.search(r"<[^>]*\son[a-z]+\s*=", stripped) is not None


_EVIL = '<script>alert(1)</script>"&\'<img src=x onerror=y>'


def _assert_svg_contract(svg: str) -> ET.Element:
    assert svg.startswith("<svg")
    for m in _SVG_OPEN.finditer(svg):
        tag = m.group(0)
        assert 'role="img"' in tag
        assert "aria-label=" in tag
        assert tag.rstrip().endswith("<title>")
    low = svg.lower()
    assert "<script" not in low
    assert not _HAS_EVENT_ATTR(low)
    assert "href" not in low
    assert "http://" not in low.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert "https://" not in low
    # Well-formed XML (escaping is complete).
    return ET.fromstring(svg)


def _fake_t(key, fallback):
    return "T[" + key + "]"


# ----------------------------------------------------------------- donut ---
def test_donut_total_legend_and_segments():
    svg = cx.severity_donut_svg({"total": 99, "critical": 2, "high": 4, "medium": 2, "low": 1})
    _assert_svg_contract(svg)
    assert ">9</text>" in svg  # centre total = sum of parts, not "total"
    for lab in ("Critical", "High", "Medium", "Low"):
        assert lab in svg
    assert "Info" not in svg  # info hidden when zero
    assert svg.count("stroke-dasharray=") == 4
    for tok in ("var(--crit", "var(--high", "var(--med", "var(--low"):
        assert tok in svg
    assert "(22%)" in svg and "(44%)" in svg


def test_donut_aliases_and_single_segment():
    svg = cx.severity_donut_svg({"Crit": 3, "informational": 1})
    _assert_svg_contract(svg)
    assert ">4</text>" in svg
    assert "Info" in svg


@pytest.mark.parametrize("counts", [None, {}, {"total": 5}, {"critical": 0}, {"high": -3}, "x"])
def test_donut_empty_state(counts):
    assert cx.severity_donut_svg(counts) == ""


def test_donut_translated_and_deterministic():
    a = cx.severity_donut_svg({"critical": 1, "low": 2}, t=_fake_t)
    b = cx.severity_donut_svg({"low": 2, "critical": 1}, t=_fake_t)
    assert a == b
    assert "T[chartx.donut.title]" in a and "T[chartx.sev.critical]" in a


# --------------------------------------------------------------- heatmap ---
_MATRIX = {
    "Identity & Access": {"ISO 27001": 1.5, "NIST CSF": 1.5, "SOC 2": None},
    "Network Security": {"ISO 27001": 4.2, "NIST CSF": 4.2, "SOC 2": 4.2},
    "Backup": {"ISO 27001": 0.0},
}


def test_heatmap_cells_have_numbers_and_legend():
    svg = cx.maturity_framework_heatmap_svg(_MATRIX)
    root = _assert_svg_contract(svg)
    assert ">1.5</text>" in svg and ">4.2</text>" in svg and ">0.0</text>" in svg
    assert svg.count(">n/a</text>") >= 3  # SOC 2 None, Backup missing x2, + legend
    for lab in ("0–1", "1–2", "2–3", "3–4", "4–5"):
        assert lab in svg
    assert "Identity &amp; Access / ISO 27001: 1.5" in svg
    texts = [e.text for e in root.iter("{http://www.w3.org/2000/svg}text")]
    assert "ISO 27001" in texts and "NIST CSF" in texts


def test_heatmap_column_order_and_clamping():
    svg = cx.maturity_framework_heatmap_svg(
        {"D1": {"A": 9, "B": -2, "C": "bad", "D": float("nan")}}, frameworks=["B", "A", "C", "D"]
    )
    _assert_svg_contract(svg)
    assert svg.index(">B</text>") < svg.index(">A</text>")
    assert ">5.0</text>" in svg and ">0.0</text>" in svg
    assert svg.count(">n/a</text>") == 3  # C, D + legend


@pytest.mark.parametrize("m,fw", [(None, None), ({}, None), ({"D": {}}, None), ({"D": {"A": 1}}, [])])
def test_heatmap_empty_state(m, fw):
    assert cx.maturity_framework_heatmap_svg(m, frameworks=fw) == ""


def test_heatmap_escapes_untrusted_names():
    svg = cx.maturity_framework_heatmap_svg({_EVIL: {_EVIL: 2.0}})
    _assert_svg_contract(svg)
    assert "<script>" not in svg and "&lt;script&gt;" in svg


def test_heatmap_from_compliance_rows():
    model = {"maturity_scorecard": {
        "Network Security": {"status": "assessed", "score": 3.0},
        "Endpoint Security": {"status": "not_assessed", "score": None},
    }}
    matrix, fws = cx.heatmap_matrix_from_compliance_rows(build_compliance_rows(model))
    assert list(matrix) == ["Network Security", "Endpoint Security"]
    assert fws and all(v is None for v in matrix["Endpoint Security"].values())
    assert any(v == 3.0 for v in matrix["Network Security"].values())
    svg = cx.maturity_framework_heatmap_svg(matrix, fws)
    _assert_svg_contract(svg)
    assert ">3.0</text>" in svg


# ------------------------------------------------------------------ bars ---
_FINDINGS = [
    {"severity": "Critical", "assets": "10.50.20.45"},
    {"severity": "High", "assets": "10.50.20.45, 10.50.20.48"},
    {"severity": "High", "assets": "Domain corp.example.internal (2 account(s): svc-a, svc-b)"},
    {"severity": "Medium", "assets": ["10.50.20.48", "web01.example.com"]},
    {"severity": "Low", "assets": "10.50.30.15; 10.50.30.15"},
    {"severity": "Bogus", "assets": "10.50.99.99"},
    {"severity": "High", "assets": ""},
    "not a dict",
]


def test_aggregate_split_and_order():
    rows = cx.aggregate_findings_by_asset(_FINDINGS)
    names = [a for a, _c in rows]
    assert names[0] == "10.50.20.45"  # 2 findings incl. critical
    assert names[1] == "10.50.20.48"
    assert "Domain corp.example.internal (2 account(s): svc-a, svc-b)" in names  # paren comma kept
    assert "10.50.99.99" not in names  # unknown severity skipped
    d = dict(rows)
    assert d["10.50.30.15"]["low"] == 1  # duplicate in one finding counts once
    assert d["10.50.20.45"]["critical"] == 1 and d["10.50.20.45"]["high"] == 1


def test_bar_chart_contract_and_more_note():
    svg = cx.findings_by_asset_bar_svg(_FINDINGS, top_n=2)
    _assert_svg_contract(svg)
    assert "Findings by asset (top 2)" in svg
    assert "+3 more assets not shown" in svg
    assert "10.50.20.45 - Critical: 1" in svg
    full = cx.findings_by_asset_bar_svg(_FINDINGS, top_n=50)
    assert "more assets not shown" not in full


def test_bar_chart_never_splits_words_in_labels():
    long_name = "Supercalifragilisticexpialidocious-host-name-0001.example.com and more words here"
    svg = cx.findings_by_asset_bar_svg([{"severity": "High", "assets": long_name}])
    _assert_svg_contract(svg)
    # The first (overlong) token appears whole; nothing cut mid-word.
    assert "Supercalifragilisticexpialidocious-host-name-0001.example.com…" in svg
    assert "<title>" + long_name + "</title>" in svg


def test_bar_chart_escaping_and_empty():
    svg = cx.findings_by_asset_bar_svg([{"severity": "High", "assets": _EVIL}])
    _assert_svg_contract(svg)
    assert "<script>" not in svg
    assert cx.findings_by_asset_bar_svg([]) == ""
    assert cx.findings_by_asset_bar_svg(None) == ""
    assert cx.findings_by_asset_bar_svg([{"severity": "High"}]) == ""


def test_bar_chart_translated_placeholder_and_deterministic():
    t = lambda k, f: {"chartx.bar.more": "+{n} weitere", "chartx.bar.title": "Top {n}"}.get(k, f)
    a = cx.findings_by_asset_bar_svg(_FINDINGS, top_n=1, t=t)
    assert "+4 weitere" in a and "Top 1" in a
    assert a == cx.findings_by_asset_bar_svg(list(_FINDINGS), top_n=1, t=t)


# ------------------------------------------------------------------ KPIs ---
def test_risk_score_properties():
    assert cx.compute_risk_score({}) == 0
    low = cx.compute_risk_score({"low": 1})
    high = cx.compute_risk_score({"critical": 2, "high": 5})
    assert 0 < low < high <= 100
    assert cx.compute_risk_score({"critical": 2, "high": 5}, kev_count=2) > high
    assert cx.compute_risk_score({"critical": 1000}) == 100


def test_kpi_values_from_model():
    model = {
        "findings_summary": {"total": 3, "critical": 1, "high": 2, "medium": 0, "low": 0},
        "findings": [{"severity": "Critical", "in_cisa_kev": True}, {"severity": "High"},
                     {"severity": "High", "in_cisa_kev": "yes"}],
        "lifecycle": {"metrics": {"mttr_days": 12.5, "sla_days": {"High": 30}}},
    }
    v = cx.kpi_values_from_model(model)
    assert v["criticals"] == 1 and v["kev_count"] == 1
    assert v["mttr_days"] == 12.5 and v["mttr_target_days"] == 30.0
    assert v["risk_score"] == cx.compute_risk_score({"critical": 1, "high": 2}, 1)
    assert cx.kpi_values_from_model(None) == {}
    # Fallback when there is no summary.
    v2 = cx.kpi_values_from_model({"findings": [{"severity": "Critical"}]})
    assert v2["criticals"] == 1 and v2["mttr_days"] is None


def test_kpi_tiles_html():
    html = cx.kpi_tiles_html(risk_score=83, criticals=2, kev_count=1, mttr_days=12.5,
                             mttr_target_days=30)
    assert html.startswith('<div class="stats-grid kpi-tiles">')
    assert html.count('class="stat-card kpi-tile"') == 4
    assert "83" in html and "crit-color" in html
    assert "12.5" in html and "Target: 30 days or less" in html and "low-color" in html
    assert "<script" not in html.lower() and not _HAS_EVENT_ATTR(html.lower())
    ET.fromstring(html)  # well-formed


def test_kpi_tiles_unmeasured_mttr_and_empty():
    html = cx.kpi_tiles_html(criticals=0, kev_count=0)
    assert "Not yet measured" in html and "Risk score" not in html
    assert html.count('kpi-tile"') == 3
    assert cx.kpi_tiles_html() == ""
    over = cx.kpi_tiles_html(risk_score=250, mttr_days=45, mttr_target_days=30)
    assert ">100<" in over and "high-color" in over


def test_kpi_tiles_escape_translations():
    html = cx.kpi_tiles_html(risk_score=10, t=lambda k, f: _EVIL)
    assert "<script>" not in html and "&lt;script&gt;" in html
    ET.fromstring(html)


def test_kpi_from_model_feeds_tiles():
    v = cx.kpi_values_from_model({"findings_summary": {"critical": 0, "high": 0}})
    html = cx.kpi_tiles_html(**v)
    assert html.count('kpi-tile"') == 4 and "Not yet measured" in html
