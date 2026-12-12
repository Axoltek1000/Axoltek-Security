# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Milestone 3 (Waves D + E), lane GUI: the war-room text in all ten languages (contract 6 / 8.3).

* The 626 contract keys plus the GUI's own war-room keys are in the English catalog, once, between the Milestone 3
  markers, and every one has a real, non-empty translation in each of the nine other locales with exactly the same
  {placeholders}.
* No new entry in locales/_meta/_known_gaps.json (the translation gate stays closed).
* Fixed words stay fixed (ISOLATE, Axoltek); the Go / No-Go labels are short.
* Every key the CORE cards (warroom_cards.MESSAGE_KEYS) and DETECT (runner.MESSAGE_KEYS) can emit exists.
* Every new panel has the five-part (i) help.
* The overclaim lint passes on every new key in every locale (honest wording: nothing promises safety).
"""
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from axoltek.i18n import CATALOG, LANGUAGES

TOOLS = Path(__file__).resolve().parents[2]
LOC = TOOLS / "axoltek" / "locales"
LANGS = ["de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"]
PH = re.compile(r"\{[a-z_]+\}")
BEGIN = "# --- Milestone 3 (Waves D + E: war room) GUI keys - BEGIN"
END = "# --- Milestone 3 (Waves D + E: war room) GUI keys - END"
CONTRACT_KEYS = 626
HELP_IDS = ["wr_room", "wr_card", "wr_ai", "wr_health", "wr_detect", "wr_phone"]
HELP_PARTS = ["title", "what", "when", "safe", "skip"]


def _locale(lang):
    return json.loads((LOC / f"{lang}.json").read_text(encoding="utf-8-sig"))


def _keys():
    src = (TOOLS / "axoltek" / "i18n.py").read_text(encoding="utf-8")
    a = src.index(BEGIN)
    block = src[a:src.index(END, a)]
    keys = re.findall(r'''^\s*["']([A-Za-z0-9_.-]+)["']:''', block, re.M)
    return keys


def test_block_size_and_unique():
    keys = _keys()
    assert len(keys) == len(set(keys))
    assert len(keys) >= CONTRACT_KEYS, len(keys)
    # 626 contract keys + 31 GUI-own keys (contract 10.3) + 8 "could not check" health texts added at integration
    # (contract 10.4: every self-check can end in "unknown", so wr.health.<check>.unknown must exist for each)
    # + 20 keys from the M3 review fixes (contract 10.4): wr.card.unnamed.{who,where}, wr.card.title.plan,
    # wr.card.label.what_happens_now, wr.ui.signal_meta, wr.ai.memory, wr.ai.tier.0-4, wr.ai.policy.* (5) and
    # wr.health.state.* (4): plain words instead of internal ids in the GUI and on the phone.
    assert len(keys) == 685
    assert all(CATALOG.get(k, "").strip() for k in keys)


def test_languages_are_the_ten():
    assert set(LANGUAGES) == {"en", *LANGS}


@pytest.mark.parametrize("lang", LANGS)
def test_real_translations(lang):
    loc = _locale(lang)
    bad = []
    for k in _keys():
        en, v = CATALOG[k], loc.get(k)
        if not (isinstance(v, str) and v.strip()):
            bad.append((k, "missing"))
            continue
        if sorted(PH.findall(v)) != sorted(PH.findall(en)):
            bad.append((k, "placeholders"))
        for word in ("ISOLATE", "Axoltek"):
            if word in en and word not in v:
                bad.append((k, word))
        if "<" in v or ">" in v:
            bad.append((k, "markup"))
    assert not bad, bad[:20]


@pytest.mark.parametrize("lang", LANGS)
def test_mostly_translated(lang):
    """A real translation, not a copy of the English (a few identical words such as "Go" or ids may match)."""
    loc = _locale(lang)
    keys = [k for k in _keys() if len(CATALOG[k]) > 25]
    same = [k for k in keys if loc.get(k) == CATALOG[k]]
    assert len(same) <= len(keys) // 50, same[:20]


def test_go_no_go_short():
    for lang in ["en"] + LANGS:
        cat = CATALOG if lang == "en" else _locale(lang)
        for k in ("wr.ui.go", "wr.ui.no_go", "wr.ui.tab_now", "wr.ui.tab_talk", "wr.ui.tab_timeline"):
            assert 1 <= len(cat[k]) <= 14, (lang, k, cat[k])
        assert cat["wr.ui.go"] != cat["wr.ui.no_go"]


def test_no_known_gaps_growth():
    gaps_file = LOC / "_meta" / "_known_gaps.json"
    if not gaps_file.exists():
        return                         # the gate is closed: nothing can grow
    gaps = json.loads(gaps_file.read_text(encoding="utf-8"))
    new = set(_keys())
    text = json.dumps(gaps)
    assert not [k for k in new if f'"{k}"' in text]


def test_card_and_detector_keys_exist():
    from axoltek.swarm import warroom_cards
    from axoltek.detections.live import runner
    for keys in (warroom_cards.MESSAGE_KEYS, runner.MESSAGE_KEYS):
        missing = sorted(k for k in keys if k not in CATALOG)
        assert not missing, missing[:20]
        for lang in LANGS:
            loc = _locale(lang)
            assert not [k for k in keys if not str(loc.get(k, "")).strip()], lang


@pytest.mark.parametrize("hid", HELP_IDS)
def test_help_five_parts(hid):
    for part in HELP_PARTS:
        en = CATALOG.get(f"help.{hid}.{part}", "")
        assert en.strip(), (hid, part)
        for lang in LANGS:
            v = _locale(lang).get(f"help.{hid}.{part}", "")
            assert v.strip() and (lang == "ja" or v != en), (lang, hid, part)


def test_page_uses_only_known_keys():
    src = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    a = src.index('<div class="card" id="wr-card">')
    html = src[a:src.index('<div class="card" id="dfc-card-audit">', a)]
    used = set(re.findall(r'data-i18n(?:-[a-z]+)?="([^"]+)"', html))
    assert {"wr.ui.title", "wr.ai.title", "wr.health.title", "wr.detect.title"} <= used
    assert not sorted(k for k in used if k not in CATALOG)
    assert set(re.findall(r'data-help="([^"]+)"', html)) == set(HELP_IDS)


def _lint():
    spec = importlib.util.spec_from_file_location("_wr_overclaim", Path(__file__).with_name("test_overclaim_lint.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("_wr_overclaim", mod)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("lang", ["en"] + LANGS)
def test_overclaim_lint_on_new_keys(lang):
    lint = _lint()
    cat = CATALOG if lang == "en" else _locale(lang)
    fams = lint.LOCALE_FAMILIES[lang]
    hits = []
    for k in _keys():
        for hit in lint.scan_text(cat[k], fams):
            hits.append((k, hit[0], cat[k][:80]))
    assert not hits, hits[:10]


def test_honest_core_claims():
    """The words people rely on say what is true: two people, two devices, AI never decides, nothing is promised."""
    assert "second person on a second device" in CATALOG["wr.ui.go_help"]
    assert "may be wrong" in CATALOG["wr.ui.ai_label"]
    assert "never approves or runs anything" in CATALOG["wr.ai.subtitle"]
    assert "can be missed" in CATALOG["wr.detect.blocklist_limit"]
    assert "does not ship" in CATALOG["wr.detect.blocklist_help"]
    assert CATALOG["wr.health.overall.ok"].startswith("No problems found in the checks we could run")


def test_every_self_check_state_it_can_report_has_text_in_every_locale():
    """Integration (contract 10.4): each check of the H9 self-check can report ok, unknown (a check that could not
    run) and a fix; those texts exist, non-empty, in all 10 languages."""
    from axoltek import i18n as _i18n
    from axoltek.swarm import selfcheck
    for lang in ("en", "de", "es", "fr", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant"):
        cat = _i18n.load_catalog(lang)
        for cid in selfcheck.CHECKS:
            for k in (f"wr.health.{cid}.ok", f"wr.health.{cid}.unknown", f"wr.health.{cid}.fix"):
                assert str(cat.get(k, "")).strip(), (lang, k)