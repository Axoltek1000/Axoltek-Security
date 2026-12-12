# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 4 (adaptive defence: predict and watch), report lane: likely next attacker moves (predictions), ARTEX phase
coverage, defender tempo and what the watcher noticed.

* Built only from axoltek.swarm.report_view (adaptive_section for full reports, adaptive_public_section for the
  board / insurer / regulator versions). Public versions name attack stages only: no devices, hosts or ports.
* Every language: headings, column names and lines come from the catalogue (adapt.* / swarm.* keys).
* A run without the adaptive defence has no Wave 4 parts at all.

Synthetic data only (RFC 5737 addresses, example names). Uses lane A's demo run when lane A is installed.
"""
import re
import sys
import types

import pytest
from markupsafe import escape

from axoltek.report import renderer as R

LANGS = ["en", "de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]
HOST = re.compile(r"\b(192\.0\.2|198\.51\.100|203\.0\.113|10|172\.(1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b")
PHASES = ("recon", "foothold", "privilege_escalation", "internal_recon", "lateral_movement", "persistence",
          "objectives")


def _model():
    return {"schema": "axoltek.report-model/1", "generated_at": "2026-12-05T10:00:00Z", "demo_mode": False,
            "company_name": "Example Org", "engagement_id": "ENG-EXAMPLE", "authorized_by": "Example Lead",
            "findings_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}, "findings": [],
            "maturity_scorecard": {}, "evidence_integrity": {"total_evidence_entries": 0, "chain_head_hash": ""}}


@pytest.fixture
def watch_run(tmp_path):
    fixtures = pytest.importorskip("axoltek.swarm.fixtures")
    pytest.importorskip("axoltek.swarm.report_view")
    assert fixtures.make_demo_run(str(tmp_path), "watch")["ok"] is True
    return tmp_path


def _section():
    return {
        "routes": {"top": [{"route_id": "R-1", "title": "<b>192.0.2.10</b> remote desktop to file share",
                            "phases": ["recon", "foothold", "lateral_movement"], "state": "open", "score": 72},
                           {"route_id": "R-2", "title": "192.0.2.11 web login", "phases": ["foothold", "bogus"],
                            "state": "closed", "score": 20}],
                   "totals": {"open": 1, "being_closed": 0, "closed": 1}, "previous": {"open": 3}},
        "coverage": {"phases": [{"phase": p, "state": "gap" if p == "persistence" else "covered", "detections": 2,
                                 "hardening": 1, "deception": 0} for p in PHASES] +
                     [{"phase": "<script>", "state": "covered"}], "gaps": 1},
        "tempo": {"band_s": [900, 14400], "items": [
            {"kind": "evidence_to_proposal", "seconds": 45, "within_band": True, "count": 3},
            {"kind": "approval_to_verified", "seconds": 18000, "within_band": False, "count": 1},
            {"kind": "trip_to_draft", "seconds": None, "within_band": None, "count": 0},
            {"kind": "not_a_kind", "seconds": 1}]},
        "watcher": {"agentic_alerts": 2, "scanner_clients": 1, "agent_like_identities": 0, "beacons": 1,
                    "tarpit_files": 1},
    }


@pytest.mark.parametrize("lang", LANGS)
def test_wave4_parts_translated(lang):
    t = R._report_translator(lang)
    w4 = R._adaptive_wave4(_section(), t, public=False)
    assert w4 and all(w4[k] for k in ("routes", "coverage", "tempo", "watcher"))
    assert w4["routes"]["title"] == t("adapt.routes_title", "") and w4["routes"]["title"] != "adapt.routes_title"
    assert len(w4["routes"]["rows"]) == 2
    assert w4["routes"]["rows"][0]["state"] == t("swarm.route.state.open", "")
    assert t("swarm.phase.foothold", "") in w4["routes"]["rows"][0]["stages"]
    assert "-" in w4["routes"]["rows"][1]["stages"]            # unknown phase word never leaks through
    assert len(w4["coverage"]["rows"]) == len(PHASES)           # a non-phase row is dropped
    assert [r["state_id"] for r in w4["coverage"]["rows"]].count("gap") == 1
    assert len(w4["tempo"]["lines"]) == 3                       # unknown tempo kind dropped
    assert [x["value"] for x in w4["watcher"]["rows"]] == [2, 1, 0, 1, 1]
    for part in (w4["routes"], w4["coverage"], w4["tempo"]):
        for v in part.values():
            if isinstance(v, str):
                assert "adapt." not in v and "swarm." not in v and "{" not in v, v
    for line in w4["tempo"]["lines"]:
        assert "adapt." not in line and "{" not in line, line


def test_wave4_public_masks_route_titles():
    t = R._report_translator("en")
    w4 = R._adaptive_wave4(_section(), t, public=True)
    titles = [r["title"] for r in w4["routes"]["rows"]]
    assert titles == ["Predicted route 1", "Predicted route 2"]
    assert not HOST.search(repr(w4)) and w4["routes"]["public"] == t("adapt.routes_public", "")


def test_wave4_none_and_garbage():
    t = R._report_translator("en")
    assert R._adaptive_wave4(None, t, public=False) is None
    assert R._adaptive_wave4({}, t, public=False) is None
    assert R._adaptive_wave4({"routes": "x", "coverage": 5}, t, public=False) is None


def test_html_escapes_route_title(tmp_path, monkeypatch):
    mod = types.ModuleType("axoltek.swarm.report_view")
    base = {"schema": "axoltek.swarm.report/1", "run_id": "run-example", "chain": {"ok": True, "entries": 1},
            "cycles": [], "tempo": {}, "totals": {}, "stop_reason": "completed"}
    base.update(_section())
    mod.adaptive_section = lambda eng, public=False: None if public else base
    monkeypatch.setitem(sys.modules, "axoltek.swarm.report_view", mod)
    html = R.render_html_report(_model(), lang="en", engagement_dir=tmp_path)
    assert "<b>192.0.2.10</b>" not in html and "&lt;b&gt;192.0.2.10&lt;/b&gt;" in html
    t = R._report_translator("en")
    for k in ("adapt.routes_title", "adapt.coverage_title", "adapt.tempo_title", "adapt.watcher_title",
              "adapt.col_route_title", "adapt.col_stage", "adapt.col_deception"):
        assert str(escape(t(k, ""))) in html, k


@pytest.mark.parametrize("lang", LANGS)
def test_demo_watch_run_full_report(watch_run, lang):
    t = R._report_translator(lang)
    ctx = R.adaptive_report_context(watch_run, t)
    assert ctx["state"] == "full" and ctx["w4"]
    w4 = ctx["w4"]
    assert {r["state_id"] for r in w4["routes"]["rows"]} == {"open", "being_closed", "closed"}
    assert any(r["state_id"] == "gap" for r in w4["coverage"]["rows"])
    html = R.render_html_report(_model(), lang=lang, engagement_dir=watch_run)
    md = R.render_markdown_report(_model(), lang=lang, engagement_dir=watch_run)
    for k in ("adapt.routes_title", "adapt.coverage_title", "adapt.watcher_title", "adapt.col_stages",
              "adapt.col_detections"):
        v = t(k, "")
        assert v and v != k
        assert str(escape(v)) in md and str(escape(v)) in html, (k, lang)
    assert 'class="adaptive-routes"' in html and 'class="adaptive-coverage"' in html
    assert "| " + str(escape(t("adapt.col_route_title", ""))) + " |" in md
    # Markdown tables stand apart from the text around them (blank line before and after)
    for line_no, line in enumerate(md.splitlines()):
        if line.startswith("|---"):
            assert md.splitlines()[line_no - 2] == "", md.splitlines()[line_no - 2]


@pytest.mark.parametrize("variant", ["board", "insurer", "regulator"])
def test_demo_watch_run_public_variants(watch_run, variant):
    t = R._report_translator("en")
    out = R.render_variant(_model(), variant, lang="en", engagement_dir=watch_run)
    assert t("adapt.public_note", "") in out
    assert str(escape(t("adapt.routes_title", ""))) in out and str(escape(t("adapt.coverage_title", ""))) in out
    assert "Predicted route 1" in out
    sec = out[out.find('id="adaptive-defence"'):]
    sec = sec[:sec.find("</div>", sec.find(t("adapt.watcher_title", ""))) if t("adapt.watcher_title", "") in sec
              else len(sec)]
    assert not HOST.search(sec), HOST.search(sec)
    assert "tarpit/" not in out


def test_public_context_has_no_device_detail(watch_run):
    t = R._report_translator("en")
    pub = R.adaptive_report_context(watch_run, t, public=True)
    assert pub["state"] == "public" and pub["cycles"] == [] and pub["w4"]
    assert not HOST.search(repr(pub["w4"]))
    assert all(r["title"].startswith("Predicted route ") for r in pub["w4"]["routes"]["rows"])


def test_not_run_has_no_wave4(tmp_path):
    t = R._report_translator("en")
    ctx = R.adaptive_report_context(tmp_path, t)
    assert ctx["state"] == "not_run" and ctx["w4"] is None
    pub = R.adaptive_report_context(tmp_path, t, public=True)
    assert pub["w4"] is None
    html = R.render_html_report(_model(), lang="en", engagement_dir=tmp_path)
    assert t("adapt.routes_title", "") not in html
