# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 2 (adaptive defence: local AI in the loop), GUI lane: wording, translations and the report.

* Every new string (dai.*, dai.api.*, the new dfc.* and swarm.* keys, help.dai_*) is in the catalogue with a real
  translation in all nine locales and the same placeholders; every new control has five-part (i) help.
* Wording is plain and honest: off by default, AI-written scripts only while the owner is at the app and not on
  Gentle, the process-level limit of the script sandbox is stated, model notes are English; no file or console
  instructions, no overclaims.
* The report shows the AI summary and the model-written notes (marked English) in the full and internal
  versions only; public audience versions never read the blackboard.

Synthetic data only (example model names, RFC 5737 addresses).
"""
import json
import re
import sys
import types
from pathlib import Path

import pytest

from axoltek.i18n import CATALOG
from axoltek.report import renderer as R

TOOLS = Path(__file__).resolve().parents[2]
LOC = TOOLS / "axoltek" / "locales"
LANGS = ["de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]
HELP_IDS = ["dai_settings", "dai_ai", "dai_speed", "dai_models", "dai_scripts", "dai_cloud", "dai_eval", "dai_gate"]
HELP_PARTS = ["title", "what", "when", "safe", "skip"]
PH = re.compile(r"\{[a-zA-Z_][a-zA-Z0-9_]*\}")
NEW_DFC = ["dfc.src_ai", "dfc.src_rule", "dfc.src_fallback", "dfc.src_ai_title", "dfc.why_ai_title",
           "dfc.ai_counts", "dfc.ai_mode_local", "dfc.scripts_on", "dfc.scripts_off"]
# Short words that are the same in a language on purpose (brand-like "AI" labels and model column names).
IDENTICAL_OK = {"dai.eval_col_model"}
SECRET = "192.0.2.88"


def _locale(lang):
    return json.loads((LOC / f"{lang}.json").read_text(encoding="utf-8-sig"))


def _en_report():
    return json.loads((LOC / "en.json").read_text(encoding="utf-8-sig"))


def _wave2_keys():
    keys = [k for k in CATALOG if k.startswith("dai.") or any(k.startswith(f"help.{h}.") for h in HELP_IDS)]
    keys += [k for k in NEW_DFC if k in CATALOG]
    keys += [k for k in CATALOG if k.startswith(("swarm.eval.", "swarm.role.", "swarm.scripts.", "swarm.fallback.",
                                                 "swarm.ai."))]
    return sorted(set(keys))


def _page():
    return (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def test_every_page_key_exists():
    src = _page()
    a = src.index('id="dai-card"')
    b = src.index('id="dai-gate"')
    used = set(re.findall(r'data-i18n(?:-[a-z]+)?="([^"]+)"', src[a:b + 400]))
    js = src[src.index("var daiState"):src.index("let cachedPresets = [];")]
    used |= set(re.findall(r'\bt[f]?\("([a-z]+\.[a-z0-9_.]+[a-z0-9_])"', js))
    used.add("run.adaptive_default_on")
    assert len(used) > 40
    assert not sorted(k for k in used if k not in CATALOG)
    for e in ("bad_value", "model_not_installed", "policy_blocked", "eval_failed", "eval_untested", "unavailable",
              "save_failed", "busy", "not_loopback", "not_found", "io_error"):
        assert f"dai.api.{e}" in CATALOG, e
    for r in ("triage", "scout", "scribe", "scripter"):
        assert f"swarm.role.{r}" in CATALOG, r


def test_contract_message_keys_covered():
    explain = pytest.importorskip("axoltek.swarm.explain")
    missing = sorted(k for k in explain.MESSAGE_KEYS if k not in CATALOG)
    assert not missing, missing
    for k in ("swarm.msg.ai_ranked", "swarm.msg.ai_fallback", "swarm.msg.ai_note", "swarm.msg.script_refused",
              "swarm.refuse.script_not_attended", "swarm.eval.gate_missing", "swarm.eval.safe_only"):
        assert k in CATALOG, k


@pytest.mark.parametrize("hid", HELP_IDS)
def test_help_five_parts(hid):
    for part in HELP_PARTS:
        assert CATALOG.get(f"help.{hid}.{part}", "").strip(), (hid, part)
        for lang in LANGS:
            assert _locale(lang).get(f"help.{hid}.{part}", "").strip(), (lang, hid, part)


@pytest.mark.parametrize("lang", LANGS)
def test_real_translations(lang):
    loc = _locale(lang)
    en_rep = _en_report()
    keys = _wave2_keys()
    assert len(keys) > 120
    rep = ["adapt.intro_ai", "adapt.ai_title", "adapt.ai_summary", "adapt.ai_note"]
    for k in keys + rep:
        en = CATALOG.get(k) if k in CATALOG else en_rep[k]
        v = loc.get(k)
        assert isinstance(v, str) and v.strip(), (lang, k)
        assert set(PH.findall(v)) == set(PH.findall(en)), (lang, k)
        if lang != "ja" and k not in IDENTICAL_OK:
            assert v != en, (lang, k)


def test_report_keys_stay_in_en_json():
    en = _en_report()
    assert {"adapt.intro_ai", "adapt.ai_title", "adapt.ai_summary", "adapt.ai_note"} <= set(en)
    assert not [k for k in en if k.startswith(("dai.", "dfc.", "swarm."))]
    assert "adapt.intro_ai" not in CATALOG or CATALOG["adapt.intro_ai"] == en["adapt.intro_ai"]


def test_wording_honest_plain_and_gui_only():
    texts = {k: CATALOG[k] for k in _wave2_keys()}
    texts.update({k: v for k, v in _en_report().items() if k.startswith("adapt.")})
    texts.update({k: CATALOG[k] for k in ("swarm.msg.run_started", "dfc.intro", "run.adaptive_note",
                                          "help.adaptive_run.what", "help.dfc_status.what")})
    for k, v in texts.items():
        assert "AXOLTEK_" not in v and "environment variable" not in v.lower(), k
        assert not re.search(r"\.(json|ps1|ya?ml|env|py)\b", v), k
        assert not re.search(r"\b(command line|powershell|terminal|registry|ollama pull)\b", v, re.I), k
        assert not re.search(r"\b(guarantee[sd]?|100 ?%|unhackable|fully autonomous|self-healing|never wrong)\b",
                             v, re.I), k
        assert not re.search(r"\b(192\.168|10\.\d+\.\d+\.\d+)\b", v), k
    # the facts a person needs, said plainly
    assert "off by default" in CATALOG["help.dai_scripts.skip"].lower()
    sc = CATALOG["help.dai_scripts.when"]
    assert "Normal or Fast" in sc and "10 minutes" in sc and "close" in sc
    safe = CATALOG["help.dai_scripts.safe"]
    assert "your own Windows user" in safe and "later version" in safe          # process-level sandbox, stated
    assert "English" in CATALOG["help.dai_ai.what"]
    assert "nothing is downloaded" in CATALOG["help.dai_settings.safe"]
    assert "downloads no model" in CATALOG["help.dai_eval.safe"]
    assert "Watch mode is never switched on" in CATALOG["help.dai_gate.safe"]
    # cloud explanations are not built in this version: the text must say so, not describe a working feature
    assert "no text is sent" in CATALOG["help.dai_cloud.safe"]
    assert "not available in this version" in CATALOG["help.dai_cloud.what"]
    assert CATALOG["dai.cloud_warn"].startswith("Not available in this version")
    # Wave 1 switch text keeps its honesty markers (AI only when a checked local model was chosen)
    assert "no AI" in CATALOG["run.adaptive_note"] and "Tier 1" in CATALOG["run.adaptive_note"]
    assert "rule-based" in CATALOG["help.adaptive_run.what"] and "no AI" in CATALOG["help.adaptive_run.what"]
    assert "no AI" not in CATALOG["swarm.msg.run_started"]          # a run may now use a checked model


def test_no_personal_details_in_new_text():
    blob = json.dumps({k: CATALOG[k] for k in _wave2_keys()}, ensure_ascii=False).lower()
    for word in ("wife", "daughter", "son's", "my house", "my home", "@gmail", "@outlook"):
        assert word not in blob, word


# ------------------------------------------------------------------------------------------------ report
def _section(ai_used=True):
    return {
        "schema": "axoltek.swarm.report/1", "run_id": "run-example",
        "chain": {"ok": True, "entries": 6, "head": "b" * 64, "reason": "ok"},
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
             "approved": "AUTO_TIER1", "verification": "VERIFIED_FIXED", "decided_by": "model",
             "ai_note": "The SSH service on this example host answered <b>quickly</b> [EV-0001]."}]}],
        "tempo": {"evidence_to_action_s": 2.0, "kev_to_proposal_s": None},
        "totals": {"auto_done": 1, "recommended": 0, "verified_fixed": 1, "still_open": 0, "refused": 0,
                   "injection_contained": 0},
        "stop_reason": "completed",
        "ai": {"used": ai_used, "models": ["example-model:3b"] if ai_used else [], "ai_ranked": 3, "fallbacks": 1,
               "notes_dropped_uncited": 2},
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


def _model():
    return {"schema": "axoltek.report-model/1", "generated_at": "2026-12-05T10:00:00Z", "demo_mode": False,
            "company_name": "Example Org", "engagement_id": "ENG-EXAMPLE", "authorized_by": "Example Owner",
            "findings_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}, "findings": [],
            "maturity_scorecard": {}, "evidence_integrity": {"total_evidence_entries": 0, "chain_head_hash": ""}}


@pytest.mark.parametrize("lang", ["en", "de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"])
def test_report_context_ai_summary_translated(tmp_path, fake_view, lang):
    t = R._report_translator(lang)
    ctx = R.adaptive_report_context(tmp_path, t)
    assert ctx["intro"] == t("adapt.intro_ai", "") and ctx["intro"] != t("adapt.intro", "")
    ai = ctx["ai"]
    assert ai["title"] == t("adapt.ai_title", "")
    assert "example-model:3b" in ai["summary"] and "{" not in ai["summary"]
    for n in ("3", "1", "2"):
        assert n in ai["summary"]
    row = ctx["cycles"][0]["rows"][0]
    assert row["ai_note"].startswith("The SSH service") and row["decided"] == t("adapt.decided_model", "")


def test_report_context_without_ai_keeps_wave1_intro(tmp_path, monkeypatch):
    sec = _section(ai_used=False)
    mod = types.ModuleType("axoltek.swarm.report_view")
    mod.adaptive_section = lambda eng, public=False: sec
    monkeypatch.setitem(sys.modules, "axoltek.swarm.report_view", mod)
    t = R._report_translator("en")
    ctx = R.adaptive_report_context(tmp_path, t)
    assert ctx["intro"] == t("adapt.intro", "") and ctx["ai"] is None
    assert ctx["cycles"][0]["rows"][0]["ai_note"] == ""                # notes only when AI was really used
    assert "no AI" in ctx["intro"]


@pytest.mark.parametrize("bad", [{"used": True, "models": [1, None], "ai_ranked": "x", "fallbacks": -4,
                                  "notes_dropped_uncited": None}, "not a dict", None])
def test_report_context_survives_odd_ai_data(tmp_path, monkeypatch, bad):
    sec = _section()
    sec["ai"] = bad
    mod = types.ModuleType("axoltek.swarm.report_view")
    mod.adaptive_section = lambda eng, public=False: sec
    monkeypatch.setitem(sys.modules, "axoltek.swarm.report_view", mod)
    ctx = R.adaptive_report_context(tmp_path, R._report_translator("en"))
    assert ctx["state"] == "full"
    if ctx["ai"]:
        assert "{" not in ctx["ai"]["summary"] and "-4" not in ctx["ai"]["summary"]


def test_html_and_md_show_ai_note_marked_english_and_escaped(tmp_path, fake_view):
    t = R._report_translator("de")
    html = R.render_html_report(_model(), lang="de", engagement_dir=tmp_path)
    assert t("adapt.ai_title", "") in html and t("adapt.ai_note", "") in html
    assert '<span lang="en">The SSH service' in html
    assert "<b>quickly</b>" not in html and "&lt;b&gt;quickly&lt;/b&gt;" in html
    md = R.render_markdown_report(_model(), lang="de", engagement_dir=tmp_path)
    assert t("adapt.ai_title", "") in md and "The SSH service" in md


@pytest.mark.parametrize("variant", ["board", "insurer", "regulator"])
def test_public_variants_never_show_ai_notes(tmp_path, fake_view, variant):
    out = R.render_variant(_model(), variant, lang="en", engagement_dir=tmp_path)
    t = R._report_translator("en")
    assert "The SSH service" not in out and "example-model:3b" not in out and t("adapt.ai_title", "") not in out
    assert fake_view == []


def test_real_swarm_core_section_has_ai_block(tmp_path):
    fixtures = pytest.importorskip("axoltek.swarm.fixtures")
    pytest.importorskip("axoltek.swarm.report_view")
    if "ai" not in getattr(fixtures, "SCENARIOS", ()):
        pytest.skip("the swarm core has no AI demo scenario yet")
    assert fixtures.make_demo_run(str(tmp_path), "ai")["ok"] is True
    ctx = R.adaptive_report_context(tmp_path, R._report_translator("en"))
    assert ctx["state"] == "full" and ctx["ai"] and ctx["intro"] == R._report_translator("en")("adapt.intro_ai", "")
