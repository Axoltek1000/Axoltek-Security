# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for axoltek.report.diagrams (offline inline-SVG diagrams).

Synthetic, clearly fictional data only (10.50.x.x, RFC 5737, example.internal), plus a
read-only look at the shipped fictional sample model when it is present.
"""
from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[2]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from axoltek.report import diagrams  # noqa: E402
from axoltek.report.diagrams import (  # noqa: E402
    attack_path_svg,
    defence_flow_svg,
    remediation_roadmap_svg,
)

SAMPLE_MODEL = TOOLS.parent / "examples" / "sample-engagement" / "report" / "report-model.json"
SVG_NS = "{http://www.w3.org/2000/svg}"
EVIL = '<script>alert("x")</script> & " onload="bad()'


# ------------------------------------------------------------------ fixtures
def _graph(external=False, evil=False):
    title = EVIL if evil else "Local admin password reused across servers"
    nodes = [
        {"id": "finding:F-0001", "type": "finding", "label": "F-0001: Local admin",
         "properties": {"finding_id": "F-0001", "title": title, "severity": "Critical"}},
        {"id": "finding:F-0002", "type": "finding", "label": "F-0002: Weak passwords",
         "properties": {"finding_id": "F-0002", "title": "Weak passwords", "severity": "Medium"}},
        {"id": "asset:10.50.20.0_24", "type": "asset", "label": "10.50.20.0/24",
         "properties": {"target_ref": "10.50.20.0/24", "is_tier0": False, "tier": 1}},
        {"id": "service:10.50.20.0_24:445", "type": "service", "label": "TCP (445/tcp)",
         "properties": {"port": 445}},
        {"id": "identity:Domain_Admins", "type": "identity", "label": "Domain Admins",
         "properties": {"tier": 0, "is_tier0": True}},
        {"id": "hypothesis:x", "type": "hypothesis", "label": "ignored"},
    ]
    edges = [
        {"source": "asset:10.50.20.0_24", "target": "service:10.50.20.0_24:445", "relation": "exposes"},
        {"source": "finding:F-0001", "target": "service:10.50.20.0_24:445", "relation": "exploits"},
        {"source": "identity:Domain_Admins", "target": "asset:10.50.20.0_24", "relation": "authenticates"},
        {"source": "finding:F-0002", "target": "asset:10.50.20.0_24", "relation": "exploits",
         "is_hypothesis": True},
        {"source": "hypothesis:x", "target": "identity:Domain_Admins", "relation": "reaches"},
        {"source": "finding:F-0001", "target": "missing:node", "relation": "exploits"},
    ]
    if external:
        nodes.append({"id": "ext:192.0.2.14", "type": "external_endpoint", "label": "192.0.2.14",
                      "is_external": True, "properties": {}})
        edges.append({"source": "ext:192.0.2.14", "target": "finding:F-0001", "relation": "reaches"})
    return {"nodes": nodes, "edges": edges}


def _items(evil=False):
    return [
        {"id": "F-0001", "title": EVIL if evil else "Rotate shared local admin password",
         "severity": "Critical", "lifecycle_due": "2026-11-28", "lifecycle_overdue": True},
        {"id": "F-0002", "title": "Enforce a password policy", "severity": "High"},
        {"id": "F-0003", "title": "Retire end-of-life server", "severity": "Medium"},
        {"id": "F-0004", "title": "Tidy DNS records", "severity": "Low"},
        {"id": "F-0005", "title": "Already fixed", "severity": "Critical", "lifecycle_state": "closed"},
        {"id": "F-0006", "title": "KEV listed medium", "severity": "Medium", "in_cisa_kev": True},
    ]


def _ai(evil=False):
    return {
        "rows": [
            {"id": "C01", "title": EVIL if evil else "AI recon and external scanning", "layer": 3,
             "status": "no_gap_observed", "open_count": 0},
            {"id": "C02", "title": "Patch-diff n-day weaponisation", "layer": 3, "status": "gap", "open_count": 2},
            {"id": "C03", "title": "Edge-device exploitation", "layer": 1, "status": "partial", "open_count": 1},
            {"id": "C04", "title": "Unknown layer row", "layer": None, "status": "not_assessed"},
            {"id": "C05", "title": "Odd status", "layer": 2, "status": "weird"},
        ],
        "layers": [
            {"layer": 1, "key": "control_plane", "title": "Protect the control plane", "verdict": "likely",
             "gap_rows": [], "open_findings": 1},
            {"layer": 2, "title": "Restrict identities and keys", "verdict": "likely", "gap_rows": [],
             "open_findings": 0},
            {"layer": 3, "title": "Harden configurations", "verdict": "likely", "gap_rows": ["C02"],
             "open_findings": 2},
            {"layer": 5, "title": "Detect behavioural change", "verdict": "not_scored", "gap_rows": [],
             "open_findings": 0},
        ],
    }


def _all_svgs(evil=False):
    return [
        attack_path_svg(_graph(evil=evil)),
        remediation_roadmap_svg(_items(evil=evil), today="2026-12-11"),
        defence_flow_svg(_ai(evil=evil)),
    ]


# ------------------------------------------------------------------ shared invariants
def _check_well_formed(svg: str):
    root = ET.fromstring(svg)  # raises on any unescaped markup
    assert root.tag == SVG_NS + "svg"
    assert root.get("role") == "img"
    assert root.get("aria-label")
    kids = list(root)
    assert kids[0].tag == SVG_NS + "title" and kids[0].text == root.get("aria-label")
    assert kids[1].tag == SVG_NS + "desc" and kids[1].text
    return root


@pytest.mark.parametrize("idx", [0, 1, 2])
def test_every_diagram_is_accessible_and_well_formed(idx):
    svg = _all_svgs()[idx]
    assert svg.startswith("<svg ")
    _check_well_formed(svg)
    # Same check the release close-out test applies to the sample report.
    for m in re.finditer(r"<svg\b[^>]*>\s*(?:<title>)?", svg):
        tag = m.group(0)
        assert 'role="img"' in tag and "aria-label=" in tag and tag.endswith("<title>")


@pytest.mark.parametrize("idx", [0, 1, 2])
def test_csp_safe_no_script_handlers_or_external_refs(idx):
    raw = _all_svgs(evil=True)[idx]
    root = _check_well_formed(raw)
    for el in root.iter():
        assert not el.tag.lower().endswith("script")
        assert not [a for a in el.attrib if a.lower().startswith("on")], el.attrib
    svg = raw.lower()
    assert "<script" not in svg
    assert "href" not in svg
    assert "http://" not in svg.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert "https://" not in svg
    assert "<foreignobject" not in svg


@pytest.mark.parametrize("idx", [0, 1, 2])
def test_untrusted_labels_are_escaped(idx):
    svg = _all_svgs(evil=True)[idx]
    _check_well_formed(svg)
    assert "&lt;script&gt;" in svg
    assert '" onload="' not in svg


@pytest.mark.parametrize("idx", [0, 1, 2])
def test_colours_come_from_theme_variables(idx):
    svg = _all_svgs()[idx]
    stripped = re.sub(r"var\(--[a-z0-9-]+,\s*(?:var\(--[a-z0-9-]+,\s*)?#[0-9a-fA-F]{3,8}\)?\)", "", svg)
    stripped = re.sub(r"url\(#[A-Za-z0-9_-]+\)", "", stripped)
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", stripped), "hard-coded colour outside var()"
    assert "var(--text" in svg and "var(--border" in svg


@pytest.mark.parametrize("idx", [0, 1, 2])
def test_deterministic_output(idx):
    assert _all_svgs()[idx] == _all_svgs()[idx]


# ------------------------------------------------------------------ empty states
@pytest.mark.parametrize("value", [None, {}, [], "x", {"nodes": [], "edges": []}, {"attack_graph": {}}])
def test_attack_path_empty_state(value):
    assert attack_path_svg(value) == ""


def test_attack_path_without_edges_but_with_findings_uses_internet_entry():
    g = {"nodes": [{"id": "finding:F-1", "type": "finding", "properties": {"severity": "High", "title": "T"}}],
         "edges": []}
    svg = attack_path_svg(g)
    assert "Internet / attacker" in svg
    _check_well_formed(svg)


def test_attack_path_only_unknown_types_is_empty():
    g = {"nodes": [{"id": "h:1", "type": "hypothesis"}, {"id": "h:2", "type": "hypothesis"}],
         "edges": [{"source": "h:1", "target": "h:2"}]}
    assert attack_path_svg(g) == ""


@pytest.mark.parametrize("value", [None, [], {}, "x", [{"id": "F-1", "lifecycle_state": "closed"}]])
def test_roadmap_empty_state(value):
    assert remediation_roadmap_svg(value) == ""


@pytest.mark.parametrize("value", [None, {}, {"rows": []}, {"ai_readiness": {"rows": []}}, []])
def test_defence_flow_empty_state(value):
    assert defence_flow_svg(value) == ""


# ------------------------------------------------------------------ attack path specifics
def test_attack_path_columns_and_crown_jewel():
    svg = attack_path_svg(_graph())
    for col in ("Entry point", "Weakness", "Exposed service", "Host / identity", "Crown jewel"):
        assert col in svg
    assert "Domain Admins" in svg  # tier-0 identity lands in the crown-jewel column
    assert "Internet / attacker" in svg  # no external endpoint -> synthetic entry
    assert "ignored" not in svg  # unknown node type dropped
    assert "missing:node" not in svg


def test_attack_path_uses_external_endpoint_when_present():
    svg = attack_path_svg(_graph(external=True))
    assert "192.0.2.14" in svg
    assert "Internet / attacker" not in svg


def test_attack_path_edges_coloured_by_severity_and_hypothesis_dashed():
    svg = attack_path_svg(_graph())
    paths = re.findall(r'<path d="M[^"]*"[^>]*>', svg)
    assert paths
    assert any("var(--crit" in p and "arr-crit" in p for p in paths)
    assert any("var(--med" in p and "stroke-dasharray" in p for p in paths)  # F-0002 hypothesis edge
    assert "Inferred step" in svg  # legend
    for label in ("Critical", "High", "Medium", "Low"):
        assert label in svg


def test_attack_path_accepts_whole_model_and_marker_ids_prefixed():
    svg = attack_path_svg({"attack_graph": _graph()}, id_prefix='p"x<1')
    ids = re.findall(r'\bid="([^"]+)"', svg)
    assert ids and all(i.startswith("px1-") for i in ids)
    assert len(ids) == len(set(ids))
    for ref in re.findall(r"url\(#([^)]+)\)", svg):
        assert ref in ids


def test_attack_path_caps_columns_with_more_note():
    nodes = [{"id": "finding:F-%02d" % i, "type": "finding",
              "properties": {"finding_id": "F-%02d" % i, "title": "Finding %d" % i, "severity": "High"}}
             for i in range(12)]
    nodes.append({"id": "asset:a", "type": "asset", "label": "10.50.30.15", "properties": {}})
    edges = [{"source": n["id"], "target": "asset:a"} for n in nodes[:-1]]
    svg = attack_path_svg({"nodes": nodes, "edges": edges}, max_per_column=5)
    assert "+7 more" in svg
    assert "F-00" in svg and "F-11" not in svg  # stable order: severity, then id


def test_attack_path_truncates_long_labels():
    g = _graph()
    g["nodes"][2]["label"] = "10.50.20.0/24 " + "x" * 200
    svg = attack_path_svg(g)
    assert "…" in svg
    assert "x" * 60 in svg  # full text still available in the hover <title>
    assert re.search(r"<text[^>]*>[^<]{0,30}…</text>", svg)


def test_translator_is_used():
    t = lambda key, fb: "TR[" + key + "]"  # noqa: E731
    svg = attack_path_svg(_graph(), t=t)
    assert "TR[diag.ap.title]" in svg and "TR[diag.ap.col.crown]" in svg
    _check_well_formed(svg)
    svg = remediation_roadmap_svg(_items(), t=t)
    assert "TR[diag.rm.lane.now]" in svg and "TR[diag.rm.overdue]" in svg
    svg = defence_flow_svg(_ai(), t=t)
    assert "TR[diag.kc.status.gap]" in svg and "TR[diag.kc.controls]" in svg


def test_broken_translator_falls_back_to_english():
    def t(key, fb):
        raise RuntimeError("boom")
    assert "Remediation roadmap" in remediation_roadmap_svg(_items(), t=t)


# ------------------------------------------------------------------ roadmap specifics
def _lane_of(svg, item_id):
    """Return the lane heading text that precedes the item label."""
    pos = svg.index(item_id + " ·")
    heads = [(m.start(), m.group(1)) for m in re.finditer(r"font-weight:700\">([^<]+?) <tspan", svg)]
    return [h for s, h in heads if s < pos][-1]


def test_roadmap_lanes_by_sla_and_overdue():
    svg = remediation_roadmap_svg(_items())
    assert _lane_of(svg, "F-0001") == "Now (0-7 days)"  # overdue
    assert _lane_of(svg, "F-0002") == "Next 30 days"  # High SLA
    assert _lane_of(svg, "F-0003") == "Next 90 days"  # Medium SLA
    assert _lane_of(svg, "F-0004") == "Later (90-180 days)"  # Low SLA
    assert _lane_of(svg, "F-0006") == "Next 30 days"  # KEV pulls Medium forward
    assert "F-0005" not in svg  # closed
    assert "Overdue" in svg and "KEV" in svg


def test_roadmap_uses_due_dates_when_today_given():
    items = [
        {"id": "F-1", "title": "a", "severity": "Low", "lifecycle_due": "2026-12-14"},
        {"id": "F-2", "title": "b", "severity": "Critical", "lifecycle_due": "2027-02-20"},
        {"id": "F-3", "title": "c", "severity": "Low", "lifecycle_due": "2026-12-01"},
    ]
    svg = remediation_roadmap_svg(items, today="2026-12-11T03:14:34Z")
    assert _lane_of(svg, "F-1") == "Now (0-7 days)"
    assert _lane_of(svg, "F-2") == "Next 90 days"
    assert _lane_of(svg, "F-3") == "Now (0-7 days)"  # past due -> overdue
    # without a reference date the clock is never read: severity SLA decides
    svg2 = remediation_roadmap_svg(items)
    assert _lane_of(svg2, "F-2") == "Now (0-7 days)"


def test_roadmap_bars_coloured_by_severity_and_overdue_outlined():
    svg = remediation_roadmap_svg(_items())
    bars = re.findall(r'<rect x="[^"]+" y="[^"]+" width="[^"]+" height="14"[^>]*>', svg)
    assert len(bars) == 5
    assert any("var(--crit" in b and "stroke-dasharray" in b for b in bars)
    assert any("var(--low" in b for b in bars)


def test_roadmap_caps_lanes_and_truncates():
    items = [{"id": "F-%03d" % i, "title": "Long title " * 20, "severity": "Critical"} for i in range(15)]
    svg = remediation_roadmap_svg(items, max_per_lane=4)
    assert "+11 more" in svg
    assert "…" in svg
    assert "F-004 ·" not in svg and "F-003 ·" in svg


def test_roadmap_accepts_whole_model():
    assert "Rotate shared local admin password" in remediation_roadmap_svg({"findings": _items()})


# ------------------------------------------------------------------ defence flow specifics
def test_defence_flow_maps_rows_to_layers_with_status_colours():
    svg = defence_flow_svg({"ai_readiness": _ai()})
    for text in ("Layer 1: Protect the control plane", "Layer 3: Harden configurations",
                 "Layer 5: Detect behavioural change", "Unmapped"):
        assert text in svg
    paths = [p for p in re.findall(r'<path d="M[^"]*"[^>]*>', svg) if "marker-end" in p]
    assert len(paths) == 5
    assert any("arr-gap" in p and "var(--crit" in p for p in paths)
    assert any("arr-partial" in p and "var(--warn" in p for p in paths)
    assert any("arr-no-gap-observed" in p and "var(--ok" in p for p in paths)
    assert sum("arr-not-assessed" in p and "stroke-dasharray" in p for p in paths) == 2  # None layer + odd status
    assert "2 open findings" in svg


def test_defence_flow_row_cap():
    ai = {"rows": [{"id": "C%02d" % i, "title": "Cap %d" % i, "layer": 1, "status": "gap"} for i in range(30)]}
    svg = defence_flow_svg(ai, max_rows=10)
    assert "+20 more" in svg
    _check_well_formed(svg)


# ------------------------------------------------------------------ fictional sample model (read-only)
@pytest.mark.skipif(not SAMPLE_MODEL.exists(), reason="sample model not present")
def test_sample_model_renders_all_three():
    model = json.loads(SAMPLE_MODEL.read_text(encoding="utf-8"))
    ap = attack_path_svg(model)
    rm = remediation_roadmap_svg(model.get("findings"), today=str(model.get("generated_at") or "")[:10])
    kc = defence_flow_svg(model)
    for svg in (ap, rm, kc):
        assert svg
        _check_well_formed(svg)
        assert "<script" not in svg.lower()
    assert "Domain Admins" in ap


def test_module_public_api():
    assert set(diagrams.__all__) >= {"attack_path_svg", "remediation_roadmap_svg", "defence_flow_svg"}
    src = Path(diagrams.__file__).read_text(encoding="utf-8")
    assert src.startswith("# SPDX-License-Identifier: Apache-2.0")
    assert "import random" not in src and "date.today" not in src and "datetime.now" not in src
