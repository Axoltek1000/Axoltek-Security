# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The "Where do I start?" goal cards are real controls, and every step of every goal path points at a real element.

GUIDE_PATHS (page script in tools/gui_server.py) lists, per goal, the element ids the "Your path" list opens. A
renamed or removed card would silently break a step, so each id is checked against the page markup here. The goal
buttons, the path panel and the new strings (catalog + all 9 locales) are checked as well, and the goal titles must
be free of invisible or replacement characters (the "hand?eld" glitch report).
"""
import ast
import json
import re
import unicodedata
from pathlib import Path

import pytest

import gui_server as gs
from axoltek.i18n import CATALOG

TOOLS = Path(gs.__file__).resolve().parent
LOCALES = TOOLS / "axoltek" / "locales"
LANGS9 = ("es", "fr", "de", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")
GOALS = [f"g{n}" for n in range(1, 7)]
NEW_KEYS = ("guide.change", "guide.choose", "guide.chosen", "guide.focus_only", "guide.path_help", "guide.path_title",
            "guide.step_proposals", "guide.step_save_report", "guide.step_wireless", "guide.hidden_note",
            "guide.path_announce", "guide.path_cleared", "guide.run_locked", "guide.show_all", "guide.step_ai",
            "guide.step_deliverables", "guide.step_optional", "guide.step_scope", "guide.step_tier", "guide.step_tier2")


def _page():
    tree = ast.parse((TOOLS / "gui_server.py").read_text(encoding="utf-8"))
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) \
                and n.value.value.startswith("<!DOCTYPE html>"):
            return n.value.value
    raise AssertionError("page template not found")


PAGE = _page()
MARKUP = re.sub(r"<style\b.*?</style>", "", re.sub(r"<script\b.*?</script>", "", PAGE, flags=re.S), flags=re.S)
IDS = re.findall(r'\sid="([^"]+)"', MARKUP)


def _paths():
    m = re.search(r"const GUIDE_PATHS = /\*guide-paths\*/(\{.*?\})/\*end-guide-paths\*/;", PAGE, flags=re.S)
    assert m, "GUIDE_PATHS block not found in the page script"
    return json.loads(m.group(1))


PATHS = _paths()


def _guide_block():
    i = MARKUP.index('<details class="card start-guide" id="start-guide"')
    return MARKUP[i: MARKUP.index("</details>", i)]


def _ids_of_panel(panel_id):
    """Ids inside a tab panel (matched by nesting depth of <div>)."""
    start = MARKUP.index(f'id="{panel_id}"')
    start = MARKUP.rindex("<div", 0, start)
    depth, pos = 0, start
    for m in re.finditer(r"<div\b|</div>", MARKUP[start:]):
        depth += 1 if m.group(0) == "<div" else -1
        if depth == 0:
            pos = start + m.end()
            break
    return set(re.findall(r'\sid="([^"]+)"', MARKUP[start:pos]))


def test_every_goal_has_a_path():
    assert sorted(PATHS) == GOALS
    for goal, steps in PATHS.items():
        assert len(steps) >= 3, goal
        for step in steps:
            assert isinstance(step, list) and len(step) in (2, 3) and all(isinstance(s, str) and s for s in step), (goal, step)
            assert len(step) == 2 or step[2] == "optional", (goal, step)


@pytest.mark.parametrize("goal", GOALS)
def test_every_path_step_targets_a_real_unique_element(goal):
    for target, *_ in PATHS[goal]:
        assert IDS.count(target) == 1, f"{goal}: step target #{target} must exist exactly once in the page (found {IDS.count(target)})"


@pytest.mark.parametrize("goal", GOALS)
def test_every_path_step_label_is_a_catalog_key(goal):
    for step in PATHS[goal]:
        key = step[1]
        assert key in CATALOG and CATALOG[key].strip(), (goal, key)
        # The path is a numbered list: a label must not carry a card number of its own ("2. 02 · Execution Tier").
        for lang in ("en",) + LANGS9:
            cat = CATALOG if lang == "en" else json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
            assert not re.match(r"\d+\s*·", cat.get(key, CATALOG[key])), (goal, lang, key)


def test_steps_sit_on_one_of_the_two_tabs_and_the_handheld_goal_uses_the_wireless_tab():
    orch, wire = _ids_of_panel("main-orchestrator-tab"), _ids_of_panel("wireless-security-tab")
    for goal, steps in PATHS.items():
        for step in steps:
            assert step[0] in orch or step[0] in wire, (goal, step[0])
    assert all(s[0] in wire for s in PATHS["g6"]), "every step of the handheld goal lives on the Wireless tab"
    assert all(s[0] in orch for g in GOALS[:5] for s in PATHS[g])


def test_business_goal_switches_to_tier_2_before_the_credentialed_wizard():
    """g2's card text: run once on Tier 1, then choose Tier 2, then the wizard, then Run. The path must match."""
    ids = [s[0] for s in PATHS["g2"]]
    first_run = ids.index("run-btn")
    wizard = ids.index("env-card")
    assert first_run < wizard and "card-tier" in ids[first_run + 1:wizard], ids
    assert ["card-tier", "guide.step_tier2"] in PATHS["g2"]
    assert ids[wizard + 1] == "run-btn"


def test_optional_steps_match_the_card_text():
    assert PATHS["g5"][-1] == ["card-ai", "guide.step_ai", "optional"]
    assert sum(len(s) == 3 for g in GOALS for s in PATHS[g]) == 1


def test_goal_buttons_are_described_by_their_card_text():
    block = _guide_block()
    for goal in GOALS:
        assert f'aria-describedby="guide-{goal}-use guide-{goal}-skip"' in block, goal
        assert f'<p id="guide-{goal}-use">' in block and f'<p id="guide-{goal}-skip">' in block, goal
    assert 'id="guide-live"' in block and 'aria-live="polite"' in block
    assert 'id="guide-path-h" tabindex' not in block


def test_each_tab_has_a_hidden_cards_notice():
    for tab in ("orchestrator", "wireless"):
        m = re.search(rf'<div class="guide-off-note" id="guide-off-note-{tab}"[^>]*>', MARKUP)
        assert m and "hidden" in m.group(0), tab
    assert MARKUP.count('data-i18n="guide.show_all"') == 2


def test_saved_goal_is_checked_with_own_property():
    assert "Object.prototype.hasOwnProperty.call(GUIDE_PATHS, g)" in PAGE
    assert "GUIDE_PATHS[saved]" not in PAGE


def test_goal_cards_are_real_toggle_buttons():
    block = _guide_block()
    for goal in GOALS:
        m = re.search(rf'<div class="guide-item" data-goal="{goal}">\s*<h3[^>]*>\s*<button ([^>]*)>', block)
        assert m, f"goal card {goal} has no button"
        attrs = m.group(1)
        assert 'type="button"' in attrs and f'id="guide-pick-{goal}"' in attrs
        assert 'aria-pressed="false"' in attrs and 'aria-controls="guide-path"' in attrs
        assert f'data-i18n="guide.{goal}_title"' in block
    assert 'id="guide-path"' in block and "hidden" in re.search(r'<div id="guide-path"[^>]*>', block).group(0)
    for el in ('id="guide-path-list"', 'id="guide-focus"', 'id="guide-change"'):
        assert el in block, el
    # The focus-only toggle is off by default.
    assert "checked" not in re.search(r'<input [^>]*id="guide-focus"[^>]*>', block).group(0)


def test_page_script_wires_the_guide():
    for fn in ("initGuidePaths", "guideSelect", "guideOpenTarget", "guideRenderPath", "guideApplyFocusMode"):
        assert f"function {fn}(" in PAGE, fn
    assert "initGuidePaths();" in PAGE
    assert 'localStorage.setItem("axoltek_guide_goal"' in PAGE and 'localStorage.removeItem("axoltek_guide_goal")' in PAGE


def test_new_guide_strings_are_translated_in_every_locale():
    for key in NEW_KEYS:
        assert key in CATALOG and CATALOG[key].strip(), key
    for lang in LANGS9:
        raw = json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
        for key in NEW_KEYS:
            v = raw.get(key)
            assert isinstance(v, str) and v.strip(), (lang, key)
            assert v != CATALOG[key], f"{lang}:{key} is still English"


BAD_CHARS = {chr(c) for c in (0x00AD, 0xFFFD, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF)} | {"?"}   # soft hyphen, replacement, zero-width


@pytest.mark.parametrize("lang", ("en",) + LANGS9)
def test_goal_titles_have_no_invisible_or_replacement_characters(lang):
    """g6 showed as "hand?eld": no soft hyphen, zero-width, replacement, control or stray '?' in any goal title."""
    cat = CATALOG if lang == "en" else json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
    for goal in GOALS:
        title = cat[f"guide.{goal}_title"]
        bad = [c for c in title if c in BAD_CHARS or unicodedata.category(c) in ("Cc", "Cf", "Co", "Cs")]
        assert not bad, (lang, goal, [hex(ord(c)) for c in bad])
    if lang == "en":
        assert CATALOG["guide.g6_title"] == "Use the Axoltek handheld"
        assert ">Use the Axoltek handheld<" in PAGE
