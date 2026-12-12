# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 5 (adaptive defence: closing the loop): every new user-facing string is in the catalogue with a real
translation in all nine locales, every new control has five-part (i) help, every error the GUI can answer has a
catalogue key, the report's "Closed loop" part is translated, and the wording is plain, honest (the owner makes the
key; Tier 3 needs two people; decoys are placed by a person; nothing on this computer is changed by the safety box
check) and GUI-only (the firewall rule text is Advanced only).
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
HELP_IDS = ["cer_key", "cer_review", "cer_sign", "cer_revoke", "exe_results", "exe_rollback", "rsp_panel",
            "dcy_panel", "dcy_placed", "rpl_panel", "rpl_run", "sbx_panel", "sbx_check", "sbx_unattended",
            "sbx_firewall", "dfc_heads", "cer_prev", "dfc_heads_adopt"]
REPORT_KEYS = [
    "adapt.loop_title", "adapt.loop_intro", "adapt.loop_line", "adapt.loop_none", "adapt.respond_title",
    "adapt.respond_line", "adapt.respond_speed", "adapt.respond_note", "adapt.decoys_title", "adapt.decoys_line",
    "adapt.replay_title", "adapt.replay_intro", "adapt.col_fired", "adapt.col_missed", "adapt.replay_totals",
    "adapt.replay_none", "adapt.trust_title", "adapt.trust_ceremony", "adapt.trust_sandbox", "adapt.trust_heads_ok",
    "adapt.trust_heads_bad", "adapt.watcher_llm"]
CHANGED = ["apr.intro", "swarm.card.what.containment", "swarm.card.what.decoy_deploy", "swarm.card.undo.containment",
           "dfc.rec_help"]


def _locale(lang):
    return json.loads((LOC / f"{lang}.json").read_text(encoding="utf-8-sig"))


def _en_report():
    return json.loads((LOC / "en.json").read_text(encoding="utf-8-sig"))


def _identical_ok(lang):
    meta = json.loads((LOC / "_meta" / "_identical_ok.json").read_text(encoding="utf-8"))
    return set(meta.get("*", {})) | set(meta.get(lang, {}))


def _wave5_keys():
    src = (TOOLS / "axoltek" / "i18n.py").read_text(encoding="utf-8")
    a = src.index("# --- Wave 5 (adaptive defence: closing the loop) GUI keys - BEGIN")
    block = src[a:src.index("# --- Wave 5 GUI keys - END", a)]
    keys = re.findall(r'^\s*"([A-Za-z0-9_.-]+)":', block, re.M)
    assert len(keys) > 300 and len(keys) == len(set(keys))
    return sorted(keys)


def _page():
    return (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def _wave5_html():
    src = _page()
    a = src.index('<div class="card" id="cer-card">')
    b = src.index('<div class="card" id="imp-card">', a)
    c = src.index('<div class="card" id="rsp-card">', b)
    d = src.index('<div class="card" id="dfc-card-audit">', c)
    e = src.index("</main>", d)
    return src[a:b] + src[c:e]


def _wave5_js():
    src = _page()
    a = src.index("// ---- Wave 5: the owner's fix catalogue key")
    b = src.index('// ---- Wave 4: "Likely next attacker moves"', a)
    return src[a:b]


def test_every_wave5_key_in_catalog():
    missing = [k for k in _wave5_keys() if not CATALOG.get(k, "").strip()]
    assert not missing, missing


@pytest.mark.parametrize("lang", LANGS)
def test_real_translations(lang):
    loc = _locale(lang)
    en_report = _en_report()
    ok_same = _identical_ok(lang)
    for k in _wave5_keys() + REPORT_KEYS + CHANGED:
        en = CATALOG[k] if k in CATALOG else en_report[k]
        v = loc.get(k)
        assert isinstance(v, str) and v.strip(), (lang, k)
        assert set(PH.findall(v)) == set(PH.findall(en)), (lang, k)
        if k not in ok_same and lang != "ja":
            assert v != en or len(en) < 4, (lang, k)
        assert "Axoltek" not in en or "Axoltek" in v, (lang, k)
        assert "ARTEX" not in en or "ARTEX" in v, (lang, k)


def test_report_keys_in_english_catalogue():
    en_report = _en_report()
    for k in REPORT_KEYS:
        assert en_report.get(k, "").strip(), k
        assert k in CATALOG, k                       # merged so the GUI and the report share them


def test_page_keys_exist():
    html = _wave5_html()
    used = set(re.findall(r'data-i18n(?:-[a-z]+)?="([^"]+)"', html))
    assert {"cer.title", "exe.title", "rsp.title", "dcy.title", "rpl.title", "sbx.title"} <= used
    assert not sorted(k for k in used if k not in CATALOG)
    helps = set(re.findall(r'data-help="([^"]+)"', html))
    assert set(HELP_IDS) <= helps, sorted(set(HELP_IDS) - helps)
    for hid in helps:
        assert CATALOG.get(f"help.{hid}.title"), hid


def test_no_inline_handlers_in_wave5_html():
    html = _wave5_html()
    assert not re.search(r"\son[a-z]+=", html)
    assert 'type="password"' in html and 'autocomplete="new-password"' in html


def test_js_keys_exist():
    js = _wave5_js()
    keys = set(re.findall(r'\bt[f]?\("((?:cer|exe|rsp|dcy|rpl|sbx|swarm|dfc|apr|adapt|imp|wch)\.[A-Za-z0-9_.-]+)"', js))
    assert len(keys) > 40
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
    for table, prefix in ((g.CER_ERRORS, "cer.api."), (g.EXE_ERRORS, "exe.api."), (g.RSP_ERRORS, "rsp.api."),
                          (g.DCY_ERRORS, "dcy.api."), (g.RPL_ERRORS, "rpl.api."), (g.SBX_ERRORS, "sbx.api.")):
        for err in table:
            assert CATALOG.get(prefix + err, "").strip(), prefix + err
            for lang in LANGS:
                assert _locale(lang).get(prefix + err, "").strip(), (lang, prefix + err)


def test_states_steps_and_kinds_have_text():
    for st in g.CER_STATES:
        assert f"cer.state.{st}" in CATALOG, st
    for st in g.RSP_STATES:
        assert f"rsp.state.{st}" in CATALOG, st
    for st in g.DCY_STATES:
        assert f"dcy.state.{st}" in CATALOG, st
    for st in g.SBX_STATES:
        assert f"sbx.state.{st}" in CATALOG, st
    for s in g.EXE_STEPS:
        assert f"exe.step.{s}" in CATALOG, s
    js = _wave5_js()
    for f in g.RSP_FILES:
        m = re.search(r'"%s": \["(rsp\.file\.[a-z_]+)"' % re.escape(f), js)
        assert m and m.group(1) in CATALOG, f
    assert "llm-usage" in g.IMP_KINDS and "imp.kind.llm_usage" in CATALOG


def test_lane_a_message_keys_have_text():
    explain = pytest.importorskip("axoltek.swarm.explain")
    for k in sorted(explain.MESSAGE_KEYS):
        assert CATALOG.get(k, "").strip(), k
        for lang in LANGS:
            assert _locale(lang).get(k, "").strip(), (lang, k)


def test_wording_honest_plain_and_gui_only():
    en_report = _en_report()
    texts = {k: CATALOG[k] for k in _wave5_keys() + CHANGED}
    texts.update({k: en_report[k] for k in REPORT_KEYS})
    for k, v in texts.items():
        assert "AXOLTEK_" not in v and "environment variable" not in v.lower() and "$env:" not in v, k
        assert not re.search(r"\.(json|ps1|ya?ml|env|key|pub)\b", v), k
        assert not re.search(r"\b(command line|terminal|powershell|console window)\b", v, re.I), k
        assert not re.search(r"\b(guarantee[sd]?|100 ?%|unhackable|fully autonomous|self-healing)\b", v, re.I), k
        assert not re.search(r"\b(192\.168|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.)", v), k
    help_of = lambda hid: " ".join(CATALOG[f"help.{hid}.{p}"] for p in HELP_PARTS).lower()   # noqa: E731
    # the key is made by the owner, here, and nothing runs before it
    assert re.search(r"\byou\b", help_of("cer_key")) and "passphrase" in help_of("cer_sign")
    # rollback only makes a card for approval
    assert re.search(r"\b(card|approv)", help_of("exe_rollback"))
    # decoys are placed by a person, never by the app
    assert re.search(r"\b(you|person)\b", help_of("dcy_placed"))
    # the safety box switch is off by default
    assert re.search(r"\boff\b", help_of("sbx_unattended"))
    # Tier 3 needs two different people
    assert "two" in CATALOG["apr.two_people_note"].lower()


def test_firewall_rule_is_advanced_only():
    html = _wave5_html()
    adv = html.index('id="sbx-adv"')
    assert html.rfind("<details", 0, adv) > html.rfind("</details>", 0, adv)


def test_no_personal_details_in_wave5_text():
    keys = _wave5_keys()
    blob = json.dumps({k: CATALOG[k] for k in keys})
    for lang in LANGS:
        loc = _locale(lang)
        blob += json.dumps({k: loc.get(k, "") for k in keys + REPORT_KEYS}, ensure_ascii=False)
    assert not re.search(r"@(?!\{)[A-Za-z0-9-]+\.[a-z]{2,}", blob)
    assert not re.search(r"\+?\d[\d ()-]{8,}\d", blob)
