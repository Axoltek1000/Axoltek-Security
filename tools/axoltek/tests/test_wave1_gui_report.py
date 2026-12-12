# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 1 (adaptive defensive swarm, design section 14), report lane: the "Adaptive defence" timeline.

* Built only from axoltek.swarm.report_view.adaptive_section (deterministic, rule-based, no AI).
* Every report form shows the section: the full posture report (HTML + Markdown), the IT admin and auditor
  versions show the timeline; the public audience versions (board, insurer, regulator) never include
  blackboard detail; a run without the adaptive defence says "not run" plainly.
* Every language: headings and feed text come from the catalogue (swarm.* / adapt.* keys).

Synthetic data only (RFC 5737 addresses, example names). The swarm core is faked unless lane A is installed.
"""
import sys
import types

import pytest

from axoltek.report import renderer as R

LANGS = ["en", "de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]
SECRET = "192.0.2.77"   # appears only in blackboard detail


def _section():
    return {
        "schema": "axoltek.swarm.report/1", "run_id": "run-example",
        "chain": {"ok": True, "entries": 12, "head": "a" * 64, "reason": "ok"},
        "cycles": [{"cycle": 1, "started_at": "2026-12-05T10:00:00Z", "items": [
            {"ts": "2026-12-05T10:00:01Z",
             "trigger": {"key": "swarm.why.open_service", "params": {"asset": SECRET, "port": 22}},
             "observation": {"key": "swarm.msg.fact_open_service",
                             "params": {"asset": SECRET, "port": 22, "service": "ssh"}, "evidence_ids": ["EV-0001"]},
             "route": None,
             "action": {"action_id": "PROBE-BANNER", "tier": 1,
                        "msg": {"key": "swarm.msg.check_done",
                                "params": {"asset": SECRET, "check_key": "swarm.check.banner",
                                           "result_key": "swarm.result.ok"}}},
             "approved": "AUTO_TIER1", "verification": "VERIFIED_FIXED", "decided_by": "rule"},
            {"ts": "2026-12-05T10:00:05Z",
             "trigger": {"key": "swarm.why.finding", "params": {"asset": SECRET, "title": "Example finding"}},
             "observation": {"key": "swarm.msg.fact_open_service",
                             "params": {"asset": SECRET, "port": 445, "service": "smb"}, "evidence_ids": []},
             "route": None,
             "action": {"action_id": "PROBE-SMB-NEGOTIATE", "tier": 2,
                        "msg": {"key": "swarm.msg.recommend",
                                "params": {"action_key": "swarm.action.probe_smb_negotiate", "asset": SECRET,
                                           "tier": 2}}},
             "approved": "NONE", "verification": "PENDING", "decided_by": "rule"}]}],
        "tempo": {"evidence_to_action_s": 4.0, "kev_to_proposal_s": None},
        "totals": {"auto_done": 1, "recommended": 1, "verified_fixed": 1, "still_open": 0, "refused": 0,
                   "injection_contained": 0},
        "stop_reason": "completed",
    }


@pytest.fixture
def fake_view(monkeypatch):
    calls = []
    mod = types.ModuleType("axoltek.swarm.report_view")

    def adaptive_section(eng, public=False):
        calls.append(public)
        return None if public else _section()
    mod.adaptive_section = adaptive_section
    monkeypatch.setitem(sys.modules, "axoltek.swarm.report_view", mod)
    return calls


@pytest.fixture
def no_view(monkeypatch):
    mod = types.ModuleType("axoltek.swarm.report_view")
    mod.adaptive_section = lambda eng, public=False: None
    monkeypatch.setitem(sys.modules, "axoltek.swarm.report_view", mod)


def _model():
    return {"schema": "axoltek.report-model/1", "generated_at": "2026-12-05T10:00:00Z", "demo_mode": False,
            "company_name": "Example Org", "engagement_id": "ENG-EXAMPLE", "authorized_by": "Example Lead",
            "findings_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}, "findings": [],
            "maturity_scorecard": {}, "evidence_integrity": {"total_evidence_entries": 0, "chain_head_hash": ""}}


@pytest.mark.parametrize("lang", LANGS)
def test_context_full_is_translated(tmp_path, fake_view, lang):
    t = R._report_translator(lang)
    ctx = R.adaptive_report_context(tmp_path, t)
    assert ctx["state"] == "full" and ctx["title"] == t("adapt.title", "")
    rows = ctx["cycles"][0]["rows"]
    assert len(rows) == 2
    assert SECRET in rows[0]["observation"] and "EV-0001" in rows[0]["observation"]
    for r in rows:
        for v in r.values():
            assert "swarm." not in v and "{" not in v, v        # every key and placeholder resolved
    assert rows[0]["approved"] == t("adapt.approved_auto", "")
    assert rows[1]["approved"] == t("adapt.approved_none", "")
    assert rows[0]["verification"] == t("adapt.ver_verified_fixed", "")
    assert [x["value"] for x in ctx["totals"]] == [1, 1, 1, 0, 0, 0]
    assert ctx["stop"] and "{" not in ctx["stop"]


def test_public_and_not_run(tmp_path, fake_view, no_view):
    t = R._report_translator("en")
    pub = R.adaptive_report_context(tmp_path, t, public=True)
    assert pub["state"] == "public" and pub["cycles"] == [] and pub["note"] == t("adapt.public_note", "")
    nr = R.adaptive_report_context(tmp_path, t)
    assert nr["state"] == "not_run" and nr["note"] == t("adapt.not_run", "")
    assert R.adaptive_report_context(None, t)["state"] == "not_run"


def test_missing_core_or_crash_is_not_run(tmp_path, monkeypatch):
    mod = types.ModuleType("axoltek.swarm.report_view")

    def boom(eng, public=False):
        raise RuntimeError("x")
    mod.adaptive_section = boom
    monkeypatch.setitem(sys.modules, "axoltek.swarm.report_view", mod)
    assert R.adaptive_report_context(tmp_path, R._report_translator("en"))["state"] == "not_run"


def test_broken_chain_still_lists_items(tmp_path, monkeypatch):
    sec = _section()
    sec["chain"] = {"ok": False, "entries": 3, "head": None, "reason": "hash_mismatch"}
    mod = types.ModuleType("axoltek.swarm.report_view")
    mod.adaptive_section = lambda eng, public=False: sec
    monkeypatch.setitem(sys.modules, "axoltek.swarm.report_view", mod)
    ctx = R.adaptive_report_context(tmp_path, R._report_translator("en"))
    assert ctx["chain_ok"] is False and "hash_mismatch" in ctx["chain"] and ctx["cycles"][0]["rows"]


@pytest.mark.parametrize("lang", ["en", "de", "ja"])
def test_posture_html_and_md_show_timeline(tmp_path, fake_view, lang):
    t = R._report_translator(lang)
    html = R.render_html_report(_model(), lang=lang, engagement_dir=tmp_path)
    assert 'id="adaptive-defence"' in html and SECRET in html and t("adapt.col_route", "") in html
    md = R.render_markdown_report(_model(), lang=lang, engagement_dir=tmp_path)
    assert "## " + t("adapt.title", "") in md and SECRET in md


def test_posture_without_run_says_not_run(tmp_path, no_view):
    t = R._report_translator("en")
    html = R.render_html_report(_model(), lang="en", engagement_dir=tmp_path)
    assert 'id="adaptive-defence"' in html and t("adapt.not_run", "") in html
    assert t("adapt.not_run", "") in R.render_markdown_report(_model(), lang="en")


@pytest.mark.parametrize("variant", ["board", "insurer", "regulator"])
def test_public_variants_exclude_blackboard(tmp_path, fake_view, variant):
    t = R._report_translator("en")
    out = R.render_variant(_model(), variant, lang="en", engagement_dir=tmp_path)
    assert 'id="adaptive-defence"' in out and t("adapt.public_note", "") in out
    assert SECRET not in out
    assert fake_view == []        # the blackboard is not even read for a public version


@pytest.mark.parametrize("variant,fmt", [("itadmin", "html"), ("itadmin", "md"), ("auditor", "html")])
def test_internal_variants_show_timeline(tmp_path, fake_view, variant, fmt):
    if variant not in R.report_variants():
        pytest.skip(f"{variant} variant not available")
    out = R.render_variant(_model(), variant, lang="en", engagement_dir=tmp_path, fmt=fmt)
    assert SECRET in out and R._report_translator("en")("adapt.title", "") in out


def test_html_escapes_blackboard_text(tmp_path, monkeypatch):
    sec = _section()
    sec["cycles"][0]["items"][0]["observation"]["params"]["service"] = "<script>alert(1)</script>"
    mod = types.ModuleType("axoltek.swarm.report_view")
    mod.adaptive_section = lambda eng, public=False: sec
    monkeypatch.setitem(sys.modules, "axoltek.swarm.report_view", mod)
    html = R.render_html_report(_model(), lang="en", engagement_dir=tmp_path)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_real_swarm_core_section(tmp_path):
    fixtures = pytest.importorskip("axoltek.swarm.fixtures")
    pytest.importorskip("axoltek.swarm.report_view")
    assert fixtures.make_demo_run(str(tmp_path), "basic")["ok"] is True
    ctx = R.adaptive_report_context(tmp_path, R._report_translator("de"))
    assert ctx["state"] == "full" and ctx["cycles"]
    assert R.adaptive_report_context(tmp_path, R._report_translator("de"), public=True)["state"] == "public"


@pytest.mark.parametrize("lang", LANGS)
def test_whole_network_and_empty_detail_wording(lang):
    """Integration: whole-network steps carry asset "" (KEV list, drift check) and an open port may have no service
    name. The report says "all devices" in this language instead of a blank and leaves no empty "()" behind."""
    t = R._report_translator(lang)
    everyone = t("adapt.all_devices", "")
    assert everyone and everyone != "adapt.all_devices"
    kev = R._adaptive_text(t, {"key": "swarm.msg.check_done",
                               "params": {"asset": "", "check_key": "swarm.check.kev_version",
                                          "result_key": "swarm.result.ok"}})
    assert everyone in kev and "{asset}" not in kev
    svc = R._adaptive_text(t, {"key": "swarm.msg.fact_open_service",
                               "params": {"asset": "192.0.2.10", "port": "445", "service": ""}})
    assert "192.0.2.10" in svc and "()" not in svc and "\uff08\uff09" not in svc
    named = R._adaptive_text(t, {"key": "swarm.msg.fact_open_service",
                                 "params": {"asset": "192.0.2.10", "port": "445", "service": "445/microsoft-ds"}})
    assert "445/microsoft-ds" in named


def test_recommendation_names_its_tier_once(fake_view):
    ctx = R.adaptive_report_context("unused", R._report_translator("en"))
    rec = [r for c in ctx["cycles"] for r in c["rows"] if "Tier 2" in r["action"]]
    assert rec and all(r["action"].count("Tier 2") == 1 for r in rec), rec