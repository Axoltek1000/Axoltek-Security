# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave 3 (adaptive defence: "Needs your OK" cards, signed Tier-2 policy, phone link): every new user-facing string
is in the catalogue with a real translation in all nine locales, every new control has five-part (i) help, every
error the GUI can answer has a catalogue key, every key the swarm core can emit is translated, and the wording is
plain, honest (a recommendation stays a recommendation; the second person uses their own phone) and GUI-only.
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
REPORT_KEYS = ["adapt.approvals_line", "adapt.approved_people", "adapt.approved_policy", "adapt.approved_expired"]


def _locale(lang):
    return json.loads((LOC / f"{lang}.json").read_text(encoding="utf-8-sig"))


def _identical_ok(lang):
    meta = json.loads((LOC / "_meta" / "_identical_ok.json").read_text(encoding="utf-8"))
    return set(meta.get("*", {})) | set(meta.get(lang, {}))


def _wave3_keys():
    src = (TOOLS / "axoltek" / "i18n.py").read_text(encoding="utf-8")
    a = src.index("# --- Wave 3 (adaptive defence: Needs-your-OK cards")
    block = src[a:src.index("# --- Wave 3 GUI keys - END", a)]
    keys = re.findall(r'^\s*"([a-z0-9_.]+)":', block, re.M)
    assert len(keys) > 300
    return sorted(set(keys))


def _page():
    return (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def test_every_wave3_key_in_catalog():
    missing = [k for k in _wave3_keys() if not CATALOG.get(k, "").strip()]
    assert not missing, missing


@pytest.mark.parametrize("lang", LANGS)
def test_real_translations(lang):
    loc = _locale(lang)
    en_report = json.loads((LOC / "en.json").read_text(encoding="utf-8-sig"))
    ok_same = _identical_ok(lang)
    keys = _wave3_keys() + REPORT_KEYS
    for k in keys:
        en = CATALOG[k] if k in CATALOG else en_report[k]
        v = loc.get(k)
        assert isinstance(v, str) and v.strip(), (lang, k)
        assert set(PH.findall(v)) == set(PH.findall(en)), (lang, k)
        if k not in ok_same and lang != "ja" and not k.endswith((".tier", "_tier")):
            assert v != en or len(en) < 4, (lang, k)
        assert "Axoltek" not in en or "Axoltek" in v, (lang, k)                 # do-not-translate brand


def test_page_keys_exist():
    src = _page()
    a = src.index('<div class="card" id="apr-card">')
    b = src.index('<div class="card" id="t2w-card">')
    c = src.index("</main>", b)
    html = src[a:c]
    used = set(re.findall(r'data-i18n(?:-[a-z]+)?="([^"]+)"', html))
    assert {"apr.title", "t2w.title"} <= used
    assert not sorted(k for k in used if k not in CATALOG)
    helps = set(re.findall(r'data-help="([^"]+)"', html))
    assert {"apr_cards", "apr_name", "apr_phone", "apr_apply", "t2w_wizard", "t2w_unattended", "t2w_days",
            "t2w_preview", "t2w_sign", "t2w_revoke"} <= helps


def test_js_keys_exist():
    src = _page()
    a = src.index("// ---- Wave 3: \"Needs your OK\" cards")
    js = src[a:a + 60000]
    keys = set(re.findall(r'\bt[f]?\("((?:apr|t2w|hitl|swarm|dfc)\.[a-z0-9_.]+)"', js))
    assert len(keys) > 20
    prefixes = {k for k in keys if k.endswith(".")}
    assert not sorted(k for k in keys - prefixes if k not in CATALOG)
    for p in prefixes:
        assert any(k.startswith(p) for k in CATALOG), p


@pytest.mark.parametrize("hid", ["apr_cards", "apr_name", "apr_apply", "apr_phone", "t2w_wizard", "t2w_classes",
                                 "t2w_unattended", "t2w_targets", "t2w_days", "t2w_preview", "t2w_sign",
                                 "t2w_revoke"])
def test_help_five_parts(hid):
    for part in HELP_PARTS:
        assert CATALOG.get(f"help.{hid}.{part}", "").strip(), (hid, part)
        for lang in LANGS:
            assert _locale(lang).get(f"help.{hid}.{part}", "").strip(), (lang, hid, part)


def test_every_api_error_has_a_key():
    for table, prefix in ((g.APR_DECIDE_ERRORS, "apr.api."), (g.APR_COSIGN_ERRORS, "apr.api."),
                          (g.APR_APPLY_ERRORS, "apr.api."), (g.T2W_ERRORS, "t2w.api.")):
        for err in table:
            assert prefix + err in CATALOG, prefix + err
    for k in ("hitl.api.phone_required", "hitl.api.edit_not_available", "hitl.two_phone_help"):
        assert k in CATALOG, k


def test_swarm_message_keys_covered():
    explain = pytest.importorskip("axoltek.swarm.explain")
    missing = sorted(k for k in explain.MESSAGE_KEYS if k not in CATALOG)
    assert not missing, missing
    for lang in LANGS:
        loc = _locale(lang)
        assert not [k for k in explain.MESSAGE_KEYS if k not in loc], lang
    params = getattr(explain, "MESSAGE_PARAMS", {})
    for k, ps in params.items():
        if k in CATALOG:
            extra = set(PH.findall(CATALOG[k])) - {"{" + p + "}" for p in ps}
            assert not extra, (k, extra)          # the GUI text never asks for a value the core does not send


def test_card_states_and_classes_have_text():
    for st in ("pending", "waiting_second", "approved", "rejected", "skipped", "expired"):
        assert f"apr.state.{st}" in CATALOG, st
    t2 = pytest.importorskip("axoltek.trust.t2policy")
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        ch = t2.wizard_choices(d)
    for c in ch.get("classes") or []:
        for k in (c.get("label_key"), c.get("reason_key")):
            if k:
                assert k in CATALOG, k


def test_wording_honest_plain_and_gui_only():
    texts = {k: CATALOG[k] for k in _wave3_keys()}
    en_report = json.loads((LOC / "en.json").read_text(encoding="utf-8-sig"))
    texts.update({k: en_report[k] for k in REPORT_KEYS})
    for k, v in texts.items():
        assert "AXOLTEK_" not in v and "environment variable" not in v.lower() and "$env:" not in v, k
        assert not re.search(r"\.(json|ps1|ya?ml|env|key|pub)\b", v), k        # no file instructions for users
        assert not re.search(r"\b(command line|terminal|powershell|console window)\b", v, re.I), k
        assert not re.search(r"\b(guarantee[sd]?|100 ?%|unhackable|fully autonomous|self-healing)\b", v, re.I), k
        assert not re.search(r"\b(192\.168|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.)", v), k
    two = CATALOG["hitl.two_phone_help"] + " " + " ".join(CATALOG[f"help.apr_phone.{p}"] for p in HELP_PARTS)
    assert re.search(r"own phone", two) and re.search(r"recommendation", two)
    una = " ".join(CATALOG[f"help.t2w_unattended.{p}"] for p in HELP_PARTS).lower()
    assert "not available" in una or "not in this" in una


def test_no_personal_details_in_wave3_text():
    blob = json.dumps({k: CATALOG[k] for k in _wave3_keys()})
    for lang in LANGS:
        loc = _locale(lang)
        blob += json.dumps({k: loc.get(k, "") for k in _wave3_keys()}, ensure_ascii=False)
    assert not re.search(r"@(?!\{)[A-Za-z0-9-]+\.[a-z]{2,}", blob)               # no e-mail addresses
    assert not re.search(r"\+?\d[\d ()-]{8,}\d", blob)                          # no phone numbers
