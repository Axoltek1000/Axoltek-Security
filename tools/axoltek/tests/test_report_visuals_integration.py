# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Integration of the rich report visuals (report/visuals.py + navigation.py) into the posture report, the
remediation plan and the audience variants: sections appear only with data, the contents list matches the page,
the CSP script hash still covers the single inline block, hostile labels stay inert, and every new string is a
translated catalogue key. Uses only the fictional sample model (10.50.x.x, example.com) and RFC 5737 addresses."""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest

from axoltek import i18n
from axoltek.report import renderer as R
from axoltek.report import visuals as V
from axoltek.report.navigation import TOC_PLACEHOLDER, collect_sections, inject_navigation

REPO = Path(__file__).resolve().parents[3]
SAMPLE_MODEL = REPO / "examples" / "sample-engagement" / "report" / "report-model.json"
LOCALES = Path(__file__).resolve().parents[1] / "locales"
HOSTILE = '<script>alert(1)</script>"><img src=x onerror=alert(2)>'
NEW_IDS = ("at-a-glance", "attack-paths", "framework-alignment", "technical-findings", "remediation-roadmap",
           "defence-flow")


@pytest.fixture(scope="module")
def sample_model():
    return json.loads(SAMPLE_MODEL.read_text(encoding="utf-8"))


@pytest.fixture
def model(sample_model):
    return copy.deepcopy(sample_model)


def _csp_ok(html: str) -> None:
    assert html.count("<script") <= 1
    h = R.compute_script_sha256(html)
    if h:
        assert f"'sha256-{h}'" in html


def _svgs_named(html: str) -> None:
    for s in re.findall(r"<svg\b[^>]*>\s*(?:<title>)?", html):
        assert 'role="img"' in s and "aria-label=" in s and s.rstrip().endswith("<title>"), s[:120]


def _flow(ip, lat, lon, cc, verdict="MALICIOUS"):
    return {"src_ip": "10.50.20.40", "src_port": 50000, "dst_ip": ip, "dst_port": 443, "protocol": "tcp",
            "process_name": "updater.exe", "pid": 4242, "verdict": verdict, "asn": 64501, "org": "Example Net",
            "country_code": cc, "country_name": "Exampleland", "latitude": lat, "longitude": lon,
            "threat_source": "seed", "is_beacon": False, "rationale": "fictional test flow"}


# ------------------------------------------------------------------ posture report
def test_posture_report_has_new_visual_sections_and_valid_csp(model):
    html = R.render_html_report(model, lang="en")
    for sid in NEW_IDS:
        assert f'id="{sid}"' in html, sid
    assert 'class="stats-grid kpi-tiles"' in html
    assert "axd-attack-path" in html and "axd-roadmap" in html and "axd-defence-flow" in html
    assert 'id="axv-pat-critical"' in html                     # black-and-white print patterns
    assert TOC_PLACEHOLDER not in html
    _csp_ok(html)
    _svgs_named(html)
    # Existing features are kept.
    for marker in ('id="theme-toggle"', 'id="print-btn"', "@media print", "prefers-color-scheme: light",
                   'alt="Axoltek"', "Cybersecurity &amp; Frontier-AI Maturity Radar"):
        assert marker in html, marker


def test_new_sections_sit_in_the_intended_views(model):
    html = R.render_html_report(model, lang="en")
    exec_part, tech_part = html.split('id="technical-view"', 1)
    for sid in ("at-a-glance", "attack-paths", "framework-alignment"):
        assert f'id="{sid}"' in exec_part, sid
    for sid in ("technical-findings", "defence-flow", "remediation-roadmap"):
        assert f'id="{sid}"' in tech_part, sid
    # Heatmap next to the framework alignment table, asset bars in the findings register.
    fa = html.split('id="framework-alignment"', 1)[1].split("</table>", 1)[0]
    assert "<svg" in fa
    tf = html.split('id="technical-findings"', 1)[1].split('class="finding-card', 1)[0]
    assert "<svg" in tf


def test_contents_list_matches_rendered_sections(model):
    html = R.render_html_report(model, lang="en")
    for sid in re.findall(r'<li><a href="#([^"]+)">', html):
        assert f'id="{sid}"' in html, sid
    assert html.count('class="toc toc-side no-print"') == 1
    assert 'class="toc toc-mobile no-print"' in html and 'class="toc toc-print"' in html
    assert '<a href="#top">' in html and 'id="top"' in html
    side = html.split('class="toc toc-side no-print"', 1)[1].split("</nav>", 1)[0]
    assert ">At a glance<" in side and ">Remediation roadmap<" in side


def test_exposure_map_only_with_located_exposure(model):
    # The sample also carries public services, cloud regions and external graph nodes: clear every source.
    model["call_home_flows"] = []
    model["external_exposure"] = {"public_services": [], "cloud_regions": []}
    model["host_patch_status"] = []
    graph = model.get("attack_graph") or {}
    graph["nodes"] = [n for n in graph.get("nodes") or [] if n.get("type") != "external_endpoint"]
    assert 'id="exposure-map"' not in R.render_html_report(model, lang="en")
    model["call_home_flows"] = [_flow("203.0.113.88", 52.37, 4.89, "NL"), _flow("198.51.100.23", 40.71, -74.0, "US",
                                                                               "UNKNOWN")]
    html = R.render_html_report(model, lang="en")
    assert 'id="exposure-map"' in html and 'class="exposure-map"' in html
    assert 'class="exposure-country-table"' in html
    _csp_ok(html)
    _svgs_named(html)


def test_empty_model_hides_every_new_visual():
    out = V.visual_context({}, t=None)
    assert set(out) == set(V.VISUAL_KEYS) and all(v == "" for v in out.values())
    html = R.render_html_report({"findings": [], "findings_summary": {}, "maturity_scorecard": {},
                                 "evidence_integrity": {}, "generated_at": "2026-01-01T00:00:00Z"}, lang="en")
    for sid in ("at-a-glance", "attack-paths", "exposure-map", "remediation-roadmap", "defence-flow"):
        assert f'id="{sid}"' not in html, sid
    assert TOC_PLACEHOLDER not in html
    _csp_ok(html)


def test_hostile_labels_stay_inert_in_every_visual(model):
    for f in model["findings"][:4]:
        f["title"] = HOSTILE
        f["assets"] = HOSTILE
    for n in (model.get("attack_graph") or {}).get("nodes", [])[:6]:
        n["label"] = HOSTILE
    for r in (model.get("ai_readiness") or {}).get("rows", [])[:3]:
        r["title"] = HOSTILE
    model["call_home_flows"] = [dict(_flow("203.0.113.88", 52.37, 4.89, "NL"), org=HOSTILE, country_name=HOSTILE)]
    html = R.render_html_report(model, lang="en")
    assert "<script>alert" not in html and "<img src=x" not in html
    _csp_ok(html)                     # compute_script_sha256 refuses a second <script> anywhere
    rem = R.render_remediation_report(model, lang="en")
    assert "<script>alert" not in rem
    _csp_ok(rem)
    for v in ("board", "itadmin", "auditor", "regulator", "insurer"):
        out = R.render_variant(model, v, lang="en")
        assert "<script" not in out, v


def test_navigation_injection_escapes_and_never_adds_script():
    page = ('<nav><!--AXOLTEK:TOC--></nav><section id="executive-view">'
            '<div class="section-card" id="a1"><h2 class="section-title">A &amp; B <span>x</span></h2></div>'
            '<div class="section-card" id="a2"><h2>&lt;script&gt;</h2></div></section>'
            '<section id="technical-view" hidden><div class="section-card" id="t1"><h2>Tech</h2></div></section>')
    out = inject_navigation(page)
    assert [s[1] for s in collect_sections(page)] == ["a1", "a2", "t1"]
    assert '<a href="#a1">A &amp; B x</a>' in out and "&lt;script&gt;" in out and "<script" not in out
    assert out.count('class="back-top no-print"') == 3   # before a2, end of each view
    assert TOC_PLACEHOLDER not in out


# ------------------------------------------------------------------ remediation plan and variants
def test_remediation_report_has_glance_and_roadmap(model):
    html = R.render_remediation_report(model, lang="en")
    assert 'id="plan-at-a-glance"' in html and 'id="remediation-roadmap"' in html
    assert "axd-roadmap" in html and 'class="stats-grid kpi-tiles"' in html
    assert 'id="theme-toggle"' in html and 'id="print-btn"' in html
    _csp_ok(html)
    _svgs_named(html)


@pytest.mark.parametrize("variant,markers", [
    ("board", ("kpi-tiles", "axd-roadmap", 'id="board-picture"')),
    ("itadmin", ("axd-roadmap", 'id="itadmin-plan"')),
    ("auditor", ('id="auditor-maturity"',)),
    ("regulator", ("Maturity by domain and framework",)),
    ("insurer", ("kpi-tiles",)),
])
def test_variants_show_their_visuals_without_script(model, variant, markers):
    html = R.render_variant(model, variant, lang="en")
    for m in markers:
        assert m in html, (variant, m)
    assert "<script" not in html
    _svgs_named(html)


# ------------------------------------------------------------------ i18n
def _new_keys():
    prefixes = ("viz.", "toc.", "diag.", "chartx.", "exmap.")
    return sorted(k for k in i18n.CATALOG if k.startswith(prefixes))


def test_every_visual_key_is_in_catalog_and_all_locales():
    keys = _new_keys()
    assert len(keys) >= 90
    for lang in ("es", "fr", "de", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant"):
        raw = json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
        missing = [k for k in keys if not str(raw.get(k, "")).strip()]
        assert not missing, (lang, missing[:10])


def test_builder_keys_resolve_through_viz_translator():
    t = R._report_translator("de")
    tr = V.viz_translator(t)
    assert tr("diag.sev.critical", "Critical") == "Kritisch"
    assert tr("chartx.sev.high", "High") == "Hoch" and tr("exmap.risk.low", "Low") == "Niedrig"
    assert tr("no.such.key", "Fallback") == "Fallback"
    assert V.viz_translator(None)("diag.more", "+{n} more") == "+{n} more"


def test_german_report_translates_navigation_and_visuals(model):
    html = R.render_html_report(model, lang="de")
    assert ">Inhalt<" in html and "Nach oben" in html and "Auf einen Blick" in html
    assert "Behebungsfahrplan" in html and "Angriffspfade" in html
    _csp_ok(html)


# ------------------------------------------------------------------ masking / consistency regressions
LONG_HOST = "ws-finance-0042.branch.corp.example.com"   # fictional
LONG_ACCT = "svc_reporting_sqlagent_prod"                # fictional


def _with_long_names(model):
    """Put long (fictional) host / account names where the new diagrams truncate labels."""
    ag = model["attack_graph"]
    next(n for n in ag["nodes"] if n.get("type") in ("asset", "host"))["label"] = LONG_HOST
    next(n for n in ag["nodes"] if n.get("type") == "identity")["label"] = LONG_ACCT
    title = "Local admin password reused on " + LONG_HOST
    for f in model["findings"]:
        if f["id"] == "F-0001":
            f["title"] = title
        if f["id"] == "F-0002":
            f["title"] = "Kerberoastable service account " + LONG_ACCT + " uses a weak cipher"
    for n in ag["nodes"]:
        p = n.get("properties") or {}
        if p.get("finding_id") == "F-0001" and not str(n.get("id")).startswith("hypothesis:"):
            p["title"] = title
    return model


def _new_diagram_svgs(html: str):
    return re.findall(r'<svg\b[^>]*class="axd-diagram[^"]*"[^>]*>.*?</svg>', html, flags=re.S)


def test_masking_is_not_bypassed_by_truncated_diagram_labels(model):
    from axoltek.report.mask import apply_mask
    model = _with_long_names(model)
    mm = {LONG_HOST: "HOST-01", LONG_ACCT: "ACCT-01"}
    outputs = {
        "posture": R.render_html_report(copy.deepcopy(model), lang="en"),
        "remediation": R.render_remediation_report(copy.deepcopy(model), lang="en"),
        "board": R.render_variant(copy.deepcopy(model), "board", lang="en"),
        "itadmin": R.render_variant(copy.deepcopy(model), "itadmin", lang="en"),
    }
    for name, html in outputs.items():
        svgs = _new_diagram_svgs(apply_mask(html, mm))
        assert svgs, name
        blob = "".join(svgs)
        for secret in (LONG_HOST, LONG_ACCT):
            assert secret[:10] not in blob, (name, secret)
    # the new diagrams do carry the masked replacement (so the label was rendered, not dropped)
    posture = "".join(_new_diagram_svgs(apply_mask(outputs["posture"], mm)))
    assert "HOST-01" in posture


def test_diagram_truncation_only_at_word_boundaries():
    from axoltek.report.diagrams import _trunc
    assert _trunc("Local admin password reused on " + LONG_HOST, 40) == "Local admin password reused on…"
    assert _trunc(LONG_HOST, 20) == LONG_HOST            # a single over-long word is kept whole (clipped visually)
    assert _trunc("short label", 40) == "short label"


def test_attack_paths_ignore_ai_hypothesis_steps(model):
    from axoltek.report.diagrams import attack_path_svg
    real = [f for f in model["findings"]]
    nodes = model["attack_graph"]["nodes"]
    assert any(str(n.get("id")).startswith("hypothesis:") for n in nodes)   # the sample does carry hypotheses
    svg = attack_path_svg(model["attack_graph"], max_per_column=7)
    desc = re.search(r"<desc>(.*?)</desc>", svg).group(1)
    n_real = len([n for n in nodes if n.get("type") == "finding" and not str(n.get("id")).startswith("hypothesis:")
                  and (n.get("properties") or {}).get("is_hypothesis") is not True])
    assert n_real == len(real)
    assert desc.startswith(f"Left-to-right attack-path diagram. {n_real} weaknesses")
    assert f"+{n_real - 7} more" in svg
    assert "hypothesis:" not in svg


def test_roadmap_and_attack_paths_use_normalised_severity(model):
    diff = {f["id"]: f["severity_normalized"] for f in model["findings"]
            if f.get("severity_normalized") and f.get("severity") != f.get("severity_normalized")}
    assert diff   # the sample has raw / normalised mismatches (e.g. Critical -> High)
    ctx = V.visual_context(model)
    for fid, norm in diff.items():
        m = re.search(r"<title>" + re.escape(fid) + r" · [^<]*\((\w+)\)</title>", ctx["roadmap_svg"])
        assert m and m.group(1) == norm, (fid, norm, m and m.group(1))
        shown = re.findall(re.escape(fid) + r" · (\w+)</text>", ctx["attack_path_svg"])
        assert all(s == norm for s in shown), (fid, norm, shown)


def test_wide_diagrams_scroll_instead_of_shrinking_on_phones(model):
    html = R.render_html_report(model, lang="en")
    m = re.search(r"@media screen and \(max-width: 700px\) \{(.*?)\n\}", html, flags=re.S)
    assert m, "mobile rule missing"
    rule = m.group(1)
    assert "overflow-x:auto" in rule and "svg.axd-diagram { min-width:" in rule and "svg.axc-wide { min-width:" in rule
    assert 'class="axc-wide"' in html   # heatmap / asset bars opt in
