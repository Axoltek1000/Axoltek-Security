# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 4 (adaptive defence: predict and watch): every new user-facing string is in the catalogue with a real
translation in all nine locales, every new control has five-part (i) help, every error the GUI can answer has a
catalogue key, the report's new parts are translated, and the wording is plain, honest (routes are predictions;
watch mode is opt-in; the Windows task asks first) and GUI-only (the console command for the alert service is
Advanced only).
"""
import json
import re
from pathlib import Path

import pytest

import gui_server as g
from axoltek.i18n import CATALOG

TOOLS = Path(__file__).resolve().parents[2]
LOC = TOOLS / "axoltek" / "locales"
LANGS = ["de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]
HELP_PARTS = ["title", "what", "when", "safe", "skip"]
PH = re.compile(r"\{[a-zA-Z_][a-zA-Z0-9_]*\}")
HELP_IDS = ["rte_routes", "rte_chokes", "rte_coverage", "wch_watch", "wch_mode", "wch_speed", "wch_startstop",
            "wch_schedule", "wch_found", "alr_panel", "alr_person", "alr_second", "alr_public", "alr_service",
            "imp_panel", "imp_file", "imp_kind"]
REPORT_KEYS = [
    "adapt.routes_title", "adapt.routes_intro", "adapt.col_route_title", "adapt.col_stages", "adapt.col_state",
    "adapt.col_score", "adapt.routes_totals", "adapt.routes_trend", "adapt.routes_none", "adapt.routes_public",
    "adapt.route_n", "adapt.coverage_title", "adapt.coverage_intro", "adapt.col_stage", "adapt.col_detections",
    "adapt.col_hardening", "adapt.col_deception", "adapt.col_coverage", "adapt.coverage_gaps", "adapt.coverage_none",
    "adapt.tempo_title", "adapt.tempo_intro", "adapt.tempo_kind.evidence_to_proposal",
    "adapt.tempo_kind.proposal_to_approval", "adapt.tempo_kind.approval_to_verified", "adapt.tempo_kind.trip_to_draft",
    "adapt.tempo_line", "adapt.tempo_unmeasured", "adapt.tempo_within", "adapt.tempo_outside",
    "adapt.tempo_band_unknown", "adapt.dur_s", "adapt.dur_min", "adapt.dur_h", "adapt.watcher_title",
    "adapt.watcher_agentic", "adapt.watcher_scanners", "adapt.watcher_agents", "adapt.watcher_beacons",
    "adapt.watcher_tarpit"]


def _locale(lang):
    return json.loads((LOC / f"{lang}.json").read_text(encoding="utf-8-sig"))


def _en_report():
    return json.loads((LOC / "en.json").read_text(encoding="utf-8-sig"))


def _identical_ok(lang):
    meta = json.loads((LOC / "_meta" / "_identical_ok.json").read_text(encoding="utf-8"))
    return set(meta.get("*", {})) | set(meta.get(lang, {}))


def _wave4_keys():
    src = (TOOLS / "axoltek" / "i18n.py").read_text(encoding="utf-8")
    a = src.index("# --- Wave 4 (adaptive defence: predict and watch) GUI keys - BEGIN")
    block = src[a:src.index("# --- Wave 4 GUI keys - END", a)]
    keys = re.findall(r'^\s*"([A-Za-z0-9_.-]+)":', block, re.M)
    assert len(keys) > 200
    return sorted(set(keys))


def _page():
    return (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def _wave4_html():
    src = _page()
    a = src.index('<div class="card" id="rte-card">')
    b = src.index('<div class="card" id="imp-card">')
    c = src.index('<div class="card" id="dfc-card-audit">', b)
    return src[a:c]


def _wave4_js():
    src = _page()
    a = src.index('// ---- Wave 4: "Likely next attacker moves"')
    return src[a:a + 90000]


def test_every_wave4_key_in_catalog():
    missing = [k for k in _wave4_keys() if not CATALOG.get(k, "").strip()]
    assert not missing, missing


@pytest.mark.parametrize("lang", LANGS)
def test_real_translations(lang):
    loc = _locale(lang)
    en_report = _en_report()
    ok_same = _identical_ok(lang)
    for k in _wave4_keys() + REPORT_KEYS:
        en = CATALOG[k] if k in CATALOG else en_report[k]
        v = loc.get(k)
        assert isinstance(v, str) and v.strip(), (lang, k)
        assert set(PH.findall(v)) == set(PH.findall(en)), (lang, k)
        if k not in ok_same and lang != "ja":
            assert v != en or len(en) < 4, (lang, k)
        assert "Axoltek" not in en or "Axoltek" in v, (lang, k)                 # do-not-translate brand
        assert "ARTEX" not in en or "ARTEX" in v, (lang, k)


def test_report_keys_in_english_catalogue():
    en_report = _en_report()
    for k in REPORT_KEYS:
        assert en_report.get(k, "").strip(), k


def test_page_keys_exist():
    html = _wave4_html()
    used = set(re.findall(r'data-i18n(?:-[a-z]+)?="([^"]+)"', html))
    assert {"rte.title", "wch.title", "alr.title", "imp.title"} <= used
    assert not sorted(k for k in used if k not in CATALOG)
    helps = set(re.findall(r'data-help="([^"]+)"', html))
    assert set(HELP_IDS) <= helps, sorted(set(HELP_IDS) - helps)
    for hid in helps:
        assert CATALOG.get(f"help.{hid}.title"), hid


def test_js_keys_exist():
    js = _wave4_js()
    keys = set(re.findall(r'\bt[f]?\("((?:rte|wch|alr|imp|swarm|dfc|adapt)\.[A-Za-z0-9_.-]+)"', js))
    assert len(keys) > 30
    prefixes = {k for k in keys if k.endswith(".")}
    assert not sorted(k for k in keys - prefixes if k not in CATALOG)
    for p in prefixes:
        assert any(k.startswith(p) for k in CATALOG), p


@pytest.mark.parametrize("hid", HELP_IDS)
def test_help_five_parts(hid):
    for part in HELP_PARTS:
        en = CATALOG.get(f"help.{hid}.{part}", "")
        assert en.strip(), (hid, part)
        for lang in LANGS:
            v = _locale(lang).get(f"help.{hid}.{part}", "")
            assert v.strip(), (lang, hid, part)
            assert lang == "ja" or v != en, (lang, hid, part)


def test_every_api_error_has_a_key():
    for table, prefix in ((g.WCH_ERRORS, "wch.api."), (g.ALR_ERRORS, "alr.api."), (g.IMP_ERRORS, "imp.api."),
                          (g.RTE_ERRORS, "rte.api.")):
        for err in table:
            assert CATALOG.get(prefix + err, "").strip(), prefix + err
            for lang in LANGS:
                assert _locale(lang).get(prefix + err, "").strip(), (lang, prefix + err)


def test_states_triggers_kinds_have_text():
    for st in g.WCH_STATES:
        assert f"wch.state.{st}" in CATALOG, st
    for k in g.IMP_KINDS:
        assert "imp.kind." + k.replace("-", "_") in CATALOG, k
    for sp in g.WCH_SPEEDS:
        assert f"wch.speed_{sp}" in CATALOG, sp


def test_lane_a_problem_codes_have_text():
    alert_setup = pytest.importorskip("axoltek.swarm.alert_setup")
    codes = {c for _pat, c in getattr(alert_setup, "_PROBLEM_PATTERNS", ())} | {"no_approvers", "public_url",
                                                                              "other"}
    for c in sorted(codes):
        k = "swarm.alertsetup.problem." + c
        assert CATALOG.get(k, "").strip(), k
        for lang in LANGS:
            assert _locale(lang).get(k, "").strip(), (lang, k)
    assert g.ALR_PROBLEM_RE.match("swarm.alertsetup.problem.same_person")
    assert not g.ALR_PROBLEM_RE.match("swarm.alertsetup.problem.<b>")


def test_wording_honest_plain_and_gui_only():
    en_report = _en_report()
    texts = {k: CATALOG[k] for k in _wave4_keys()}
    texts.update({k: en_report[k] for k in REPORT_KEYS})
    for k, v in texts.items():
        assert "AXOLTEK_" not in v and "environment variable" not in v.lower() and "$env:" not in v, k
        assert not re.search(r"\.(json|ps1|ya?ml|env|key|pub)\b", v), k        # no file instructions for users
        assert not re.search(r"\b(command line|terminal|powershell|console window)\b", v, re.I), k
        assert not re.search(r"\b(guarantee[sd]?|100 ?%|unhackable|fully autonomous|self-healing)\b", v, re.I), k
        assert not re.search(r"\b(192\.168|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.)", v), k
    # routes are predictions, not events
    assert "prediction" in en_report["adapt.routes_title"].lower()
    assert "prediction" in " ".join(CATALOG[f"help.rte_routes.{p}"] for p in HELP_PARTS).lower()
    # watch mode is opt-in; the Windows task is only made after the user confirms
    watch = " ".join(CATALOG[f"help.wch_watch.{p}"] for p in HELP_PARTS).lower()
    assert re.search(r"\b(off|opt-in|until you|only when you)\b", watch)
    sched = " ".join(CATALOG[f"help.wch_schedule.{p}"] for p in HELP_PARTS).lower()
    assert re.search(r"\b(ask|confirm)", sched)


def test_alert_cli_is_advanced_only():
    src = _page()
    adv = src.index('<details class="d28-adv" id="d28-alert-adv">')
    end = src.index("</details>", adv)
    cli = src.index('id="d28-alert-cli"')
    assert adv < cli < end
    lines = [ln for ln in src.splitlines() if "python -m axoltek.alerting serve" in ln]
    assert len(lines) == 2 and sum("cli = f'python -m" in ln for ln in lines) == 1   # page box + backend text
    assert re.findall(r'd28Set\("d28-alert-cli", s\.cli\)', src)               # the backend text fills that box only
    assert len(re.findall(r"\bs\.cli\b", src)) == 2
    assert "Defence tab" in CATALOG["dev28.alert_not_auto"]


def test_no_personal_details_in_wave4_text():
    keys = _wave4_keys()
    blob = json.dumps({k: CATALOG[k] for k in keys})
    for lang in LANGS:
        loc = _locale(lang)
        blob += json.dumps({k: loc.get(k, "") for k in keys + REPORT_KEYS}, ensure_ascii=False)
    assert not re.search(r"@(?!\{)[A-Za-z0-9-]+\.[a-z]{2,}", blob)               # no e-mail addresses
    assert not re.search(r"\+?\d[\d ()-]{8,}\d", blob)                          # no phone numbers
