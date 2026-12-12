# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5 (adaptive defence: closing the loop), report lane: the "Closed loop" part (found -> approved -> done ->
checked again -> still open), response packages, decoys, detections proven on sample attacks and the safeguards.

* Built only from axoltek.swarm.report_view (adaptive_section / adaptive_public_section). Counts and attack-stage
  words only, in every version: no devices, commands, names or decoy locations.
* Every language: headings and lines come from the catalogue (adapt.* / cer.state.* / sbx.state.* keys).
* A run without these parts has no Wave 5 part at all.

Synthetic data only. lane A's report_view is replaced by an in-memory module.
"""
import re
import sys
import types

import pytest
from markupsafe import escape

from axoltek.report import renderer as R

LANGS = ["en", "de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]
HOST = re.compile(r"\b(192\.0\.2|198\.51\.100|203\.0\.113|10|172\.(1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b")


def _model():
    return {"schema": "axoltek.report-model/1", "generated_at": "2026-12-05T10:00:00Z", "demo_mode": False,
            "company_name": "Example Org", "engagement_id": "ENG-EXAMPLE", "authorized_by": "Example Lead",
            "findings_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}, "findings": [],
            "maturity_scorecard": {}, "evidence_integrity": {"total_evidence_entries": 0, "chain_head_hash": ""}}


def _w5():
    return {
        "executions": {"succeeded": 3, "rolled_back": 1, "manual_rollback": 0, "refused": 2, "verified_fixed": 2,
                       "asset": "192.0.2.10"},
        "approvals": {"approved_by_people": 4, "auto_policy": 1},
        "totals": {"still_open": 1},
        "respond": {"drafts": 2, "waiting_two_people": 1, "released": 1, "refused": 0, "trip_to_draft_s": 42},
        "decoys": {"active": 2, "expiring_soon": 1, "expired": 0, "near": "192.0.2.20"},
        "replay": {"phases": [{"phase": "foothold", "fired": 2, "missed": 0},
                              {"phase": "persistence", "fired": 0, "missed": 1},
                              {"phase": "<script>", "fired": 9, "missed": 9}],
                   "totals": {"fired": 2, "partial": 0, "missed": 1}},
        "trust": {"ceremony": "active", "sandbox": "verified", "heads_intact": True},
    }


@pytest.mark.parametrize("lang", LANGS)
def test_wave5_parts_translated(lang):
    t = R._report_translator(lang)
    w5 = R._adaptive_wave5(_w5(), t, public=False)
    assert w5 and all(w5[k] for k in ("loop", "respond", "decoys", "replay", "trust"))
    assert w5["loop"]["title"] == t("adapt.loop_title", "") and w5["loop"]["title"] != "adapt.loop_title"
    assert w5["loop"]["none"] == ""
    assert len(w5["replay"]["rows"]) == 2                  # a non-phase row is dropped
    assert w5["replay"]["rows"][0]["phase"] == t("swarm.phase.foothold", "")
    assert t("cer.state.active", "") in w5["trust"]["rows"][0]
    assert t("sbx.state.verified", "") in w5["trust"]["rows"][1]
    assert w5["trust"]["rows"][2] == t("adapt.trust_heads_ok", "")
    for part in w5.values():
        for v in part.values():
            for s in (v if isinstance(v, list) else [v]):
                if isinstance(s, str):
                    assert "adapt." not in s and "cer.state" not in s and "sbx.state" not in s and "{" not in s, s
    assert not HOST.search(repr(w5))                       # counts only, never a device


def test_english_state_words_come_from_the_catalogue():
    t = R._report_translator("en")
    w5 = R._adaptive_wave5(_w5(), t, public=False)
    from axoltek.i18n import CATALOG
    assert CATALOG["cer.state.active"] in w5["trust"]["rows"][0]
    assert CATALOG["sbx.state.verified"] in w5["trust"]["rows"][1]


def test_wave5_none_garbage_and_broken_heads():
    t = R._report_translator("en")
    assert R._adaptive_wave5(None, t, public=False) is None
    assert R._adaptive_wave5({}, t, public=False) is None
    assert R._adaptive_wave5({"executions": "x", "trust": 5}, t, public=False) is None
    w5 = R._adaptive_wave5({"trust": {"ceremony": "<b>", "sandbox": "bogus", "heads_intact": False}}, t, public=True)
    assert w5["trust"]["rows"][0] and t("cer.state.damaged", "") in w5["trust"]["rows"][0]
    assert t("sbx.state.unavailable", "") in w5["trust"]["rows"][1]
    assert w5["trust"]["rows"][2] == t("adapt.trust_heads_bad", "")
    w5 = R._adaptive_wave5({"executions": {}, "replay": {"phases": []}}, t, public=False)
    assert w5["loop"]["none"] == t("adapt.loop_none", "") and w5["replay"]["none"] == t("adapt.replay_none", "")


def _fake_view(monkeypatch, full, public):
    mod = types.ModuleType("axoltek.swarm.report_view")
    base = {"schema": "axoltek.swarm.report/1", "run_id": "run-example", "chain": {"ok": True, "entries": 1},
            "cycles": [], "tempo": {}, "totals": {}, "stop_reason": "completed"}
    base.update(full)
    mod.adaptive_section = lambda eng, public=False: None if public else base
    mod.adaptive_public_section = lambda eng: public
    monkeypatch.setitem(sys.modules, "axoltek.swarm.report_view", mod)


@pytest.mark.parametrize("lang", ["en", "de", "ja"])
def test_html_and_markdown_render_closed_loop(tmp_path, monkeypatch, lang):
    _fake_view(monkeypatch, _w5(), _w5())
    t = R._report_translator(lang)
    html = R.render_html_report(_model(), lang=lang, engagement_dir=tmp_path)
    md = R.render_markdown_report(_model(), lang=lang, engagement_dir=tmp_path)
    for k in ("adapt.loop_title", "adapt.respond_title", "adapt.decoys_title", "adapt.replay_title",
              "adapt.trust_title", "adapt.col_fired", "adapt.col_missed"):
        v = str(escape(t(k, "")))
        assert v in html and v in md, (k, lang)
    assert 'class="adaptive-loop"' in html
    for line_no, line in enumerate(md.splitlines()):
        if line.startswith("|---"):
            assert md.splitlines()[line_no - 2] == "", md.splitlines()[line_no - 2]


@pytest.mark.parametrize("variant", ["board", "insurer", "regulator"])
def test_public_variants_show_counts_only(tmp_path, monkeypatch, variant):
    _fake_view(monkeypatch, _w5(), _w5())
    t = R._report_translator("en")
    out = R.render_variant(_model(), variant, lang="en", engagement_dir=tmp_path)
    assert str(escape(t("adapt.loop_title", ""))) in out
    sec = out[out.find('id="adaptive-defence"'):]
    assert not HOST.search(sec), HOST.search(sec)


def test_not_run_has_no_wave5(tmp_path):
    t = R._report_translator("en")
    ctx = R.adaptive_report_context(tmp_path, t)
    assert ctx["w5"] is None
    assert R.adaptive_report_context(tmp_path, t, public=True)["w5"] is None
    html = R.render_html_report(_model(), lang="en", engagement_dir=tmp_path)
    assert t("adapt.loop_title", "") not in html
