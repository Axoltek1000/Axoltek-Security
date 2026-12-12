# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 1 (adaptive defensive swarm, design section 14): every new user-facing string is in the catalogue with a
real translation in all nine locales, every new control has five-part (i) help, the feed text covers every key
the swarm core can emit, and the wording is plain, honest (rule-based, no AI in Wave 1) and GUI-only.
"""
import json
import re
from pathlib import Path

import pytest

from axoltek.i18n import CATALOG

TOOLS = Path(__file__).resolve().parents[2]
LOC = TOOLS / "axoltek" / "locales"
LANGS = ["de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]
HELP_IDS = ["adaptive_run", "dfc_status", "dfc_controls", "dfc_feed", "dfc_done", "dfc_audit", "dfc_reset", "dfc_export"]
HELP_PARTS = ["title", "what", "when", "safe", "skip"]
PH = re.compile(r"\{[a-zA-Z_][a-zA-Z0-9_]*\}")
IDENTICAL_OK = {"dfc.btn_stop", "dfc.tier"}


def _meta_identical_ok(lang):
    """Keys the locale reviewers marked as legitimately the same as English (locales/_meta/_identical_ok.json)."""
    meta = json.loads((LOC / "_meta" / "_identical_ok.json").read_text(encoding="utf-8"))
    return set(meta.get("*", {})) | set(meta.get(lang, {}))


def _locale(lang):
    return json.loads((LOC / f"{lang}.json").read_text(encoding="utf-8-sig"))


def _en_report():
    return json.loads((LOC / "en.json").read_text(encoding="utf-8-sig"))


def _wave1_gui_keys():
    return sorted(k for k in CATALOG if k.startswith(("swarm.", "dfc.", "run.adaptive_"))
                  or any(k.startswith(f"help.{h}.") for h in HELP_IDS))


def _page():
    return (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def test_defence_console_keys_exist():
    src = _page()
    a = src.index('id="defence-tab"')
    panel = src[a:src.index("</main>", a)]
    run_row = src[src.index('id="run-adaptive-row"'):]
    run_row = run_row[:run_row.index("</div>\n", run_row.index("run.adaptive_note"))]
    used = set(re.findall(r'data-i18n(?:-[a-z]+)?="([^"]+)"', panel + run_row))
    assert used, "no data-i18n keys found in the Defence console"
    missing = sorted(k for k in used if k not in CATALOG)
    assert not missing, missing
    for hid in re.findall(r'data-help="([^"]+)"', panel + run_row):
        # Wave 2 AI controls: test_wave2_gui_i18n; Wave 3 approval cards / Tier-2 policy: test_wave3_gui_i18n
        assert hid in HELP_IDS or hid.startswith(("dai_", "apr_", "t2w_", "rte_", "wch_", "alr_", "imp_",
                                                     "cer_", "exe_", "rsp_", "dcy_", "rpl_", "sbx_",
                                                     "adf_", "wr_")) \
            or hid in ("dfc_heads", "dfc_heads_adopt"), hid   # Wave 4: test_wave4_gui_i18n; Wave 5: test_wave5_gui_i18n


def test_js_keys_exist():
    src = _page()
    a = src.index("var dfcLastSeq")
    js = src[a:src.index("async function dfcStop", a) + 3000]
    keys = set(re.findall(r'\bt\("((?:dfc|swarm|audit|run)\.[a-z0-9_.]+)"', js))
    keys |= set(re.findall(r'\btf\("((?:dfc|swarm|audit|run)\.[a-z0-9_.]+)"', js))
    assert keys
    prefixes = {k for k in keys if k.endswith(".")}          # t("swarm.state." + state) and similar
    assert not sorted(k for k in keys - prefixes if k not in CATALOG)
    for st in ("off", "working", "paused", "stopped", "finished", "error", "interrupted"):
        assert f"swarm.state.{st}" in CATALOG, st
    for p in prefixes:
        assert any(k.startswith(p) for k in CATALOG), p


@pytest.mark.parametrize("hid", HELP_IDS)
def test_help_five_parts(hid):
    for part in HELP_PARTS:
        assert CATALOG.get(f"help.{hid}.{part}", "").strip(), (hid, part)


@pytest.mark.parametrize("lang", LANGS)
def test_real_translations(lang):
    loc = _locale(lang)
    keys = _wave1_gui_keys() + [k for k in _en_report() if k.startswith("adapt.")]
    en_all = dict(CATALOG)
    en_all.update({k: v for k, v in _en_report().items() if k.startswith("adapt.")})
    assert len(keys) > 150
    for k in keys:
        v = loc.get(k)
        assert isinstance(v, str) and v.strip(), (lang, k)
        assert set(PH.findall(v)) == set(PH.findall(en_all[k])), (lang, k)
        if k not in IDENTICAL_OK and k not in _meta_identical_ok(lang) and lang != "ja":
            assert v != en_all[k], (lang, k)


def test_message_keys_covered():
    explain = pytest.importorskip("axoltek.swarm.explain")
    missing = sorted(k for k in explain.MESSAGE_KEYS if k not in CATALOG)
    assert not missing, missing
    for lang in LANGS:
        loc = _locale(lang)
        assert not [k for k in explain.MESSAGE_KEYS if k not in loc], lang


def test_action_labels_covered():
    actions = pytest.importorskip("axoltek.swarm.actions")
    for aid, spec in actions.REGISTRY.items():
        key = getattr(spec, "label_key", None) or "swarm.action." + aid.lower().replace("-", "_")
        assert key in CATALOG, aid


def test_report_keys_only_in_en_json():
    en = _en_report()
    adapt = [k for k in en if k.startswith("adapt.")]
    assert {"adapt.title", "adapt.not_run", "adapt.public_note", "adapt.col_route"} <= set(adapt)
    assert not [k for k in en if k.startswith(("dfc.", "swarm.", "run.adaptive"))]   # GUI text lives in CATALOG


def test_wording_honest_and_gui_only():
    switch = " ".join(CATALOG[k] for k in CATALOG if k.startswith(("run.adaptive_", "help.adaptive_run.")))
    assert re.search(r"rule-based", switch, re.I) and re.search(r"no AI", switch)
    assert "Tier 1" in switch
    en_report = _en_report()
    assert "no AI" in en_report["adapt.intro"] and "Rule-based" in en_report["adapt.intro"]
    texts = {k: CATALOG[k] for k in _wave1_gui_keys()}
    texts.update({k: v for k, v in en_report.items() if k.startswith("adapt.")})
    for k, v in texts.items():
        assert "AXOLTEK_" not in v and "environment variable" not in v.lower(), k
        assert not re.search(r"\.(json|ps1|ya?ml|env)\b", v), k       # no file instructions for users
        assert not re.search(r"\b(guarantee[sd]?|100 ?%|unhackable|fully autonomous|self-healing)\b", v, re.I), k
        assert not re.search(r"\b(192\.168|10\.\d+\.\d+\.\d+)\b", v), k   # no real-looking addresses in UI text
