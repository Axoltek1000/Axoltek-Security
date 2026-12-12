# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C (Milestone 2: active defence), GUI lane: every new string has a real translation in all nine locales,
every new panel has five-part (i) help, every error the server can answer has a key, the page uses textContent only
(no inline handlers, no innerHTML), secret fields are never prefilled, and the wording is honest ("device-bound",
never "phishing-resistant"; two different people; dry run by default; no unattended execution) and GUI-only.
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
HELP_IDS = ["adf_connectors", "adf_mode", "adf_devices", "adf_escalation", "adf_timeline"]
PH = re.compile(r"\{[a-z_]+\}")
FIXED = ("LIVE", "ISOLATE")


def _locale(lang):
    return json.loads((LOC / f"{lang}.json").read_text(encoding="utf-8-sig"))


def _keys():
    src = (TOOLS / "axoltek" / "i18n.py").read_text(encoding="utf-8")
    a = src.index("# --- Wave C (Milestone 2: active defence) GUI keys - BEGIN")
    block = src[a:src.index("# --- Wave C (Milestone 2: active defence) GUI keys - END", a)]
    keys = re.findall(r'''^\s*["']([A-Za-z0-9_.-]+)["']:''', block, re.M)
    assert len(keys) > 400 and len(keys) == len(set(keys))
    return keys


def _page():
    return (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def _html():
    src = _page()
    a = src.index('<div class="card" id="adf-conn-card">')
    return src[a:src.index('<div class="card" id="dfc-card-audit">', a)]


def _js():
    src = _page()
    a = src.index("// ---- Wave C (Milestone 2): active defence panels")
    return src[a:src.index("// ---- Wave 5: the owner's fix catalogue key", a)]


def test_every_key_in_catalog():
    assert not [k for k in _keys() if not CATALOG.get(k, "").strip()]


@pytest.mark.parametrize("lang", LANGS)
def test_real_translations(lang):
    loc = _locale(lang)
    for k in _keys():
        en, v = CATALOG[k], loc.get(k)
        assert isinstance(v, str) and v.strip(), (lang, k)
        assert set(PH.findall(v)) == set(PH.findall(en)), (lang, k)
        for word in FIXED + ("Axoltek",):
            assert word not in en or word in v, (lang, k, word)


def test_page_keys_and_help():
    html = _html()
    used = set(re.findall(r'data-i18n(?:-[a-z]+)?="([^"]+)"', html))
    assert {"adf.connectors.title", "adf.mode.title", "adf.approvers.title", "adf.warroom.title",
            "adf.timeline.title"} <= used
    assert not sorted(k for k in used if k not in CATALOG)
    helps = set(re.findall(r'data-help="([^"]+)"', html))
    assert set(HELP_IDS) <= helps


@pytest.mark.parametrize("hid", HELP_IDS)
def test_help_five_parts(hid):
    for part in HELP_PARTS:
        en = CATALOG.get(f"help.{hid}.{part}", "")
        assert en.strip(), (hid, part)
        for lang in LANGS:
            v = _locale(lang).get(f"help.{hid}.{part}", "")
            assert v.strip() and (lang == "ja" or v != en), (lang, hid, part)


def test_js_keys_exist():
    js = _js()
    keys = set(re.findall(r'\bt[f]?\("((?:adf|swarm|dfc)\.[A-Za-z0-9_.-]+)"', js))
    assert len(keys) > 50
    assert not sorted(k for k in keys if not k.endswith(".") and k not in CATALOG)
    for prefix in re.findall(r'\bt[f]?\("((?:adf|swarm)\.[A-Za-z0-9_.]+\.)" \+', js):
        assert any(k.startswith(prefix) for k in CATALOG), prefix


def test_every_api_error_has_a_key():
    for err in g.ADF_ERRORS:
        key = "adf.unavailable" if err == "unavailable" else "adf.api." + err
        assert CATALOG.get(key, "").strip(), key
        for lang in LANGS:
            assert _locale(lang).get(key, "").strip(), (lang, key)


def test_states_and_kinds_have_text():
    for p in g.ADF_PERMISSIONS:
        assert f"adf.scope.perm.{p}" in CATALOG, p
    for k in ("graph", "defender", "aws", "ad", "windows_firewall", "linux_firewall", "opnsense", "vpn", "webhook"):
        assert f"adf.connectors.kind.{k}" in CATALOG, k
    for s in ("none", "handshake", "active", "expired", "revoked"):
        assert f"swarm.seal.state.{s}" in CATALOG
    for s in ("ready", "absent", "unavailable", "damaged"):
        assert f"swarm.vault.state.{s}" in CATALOG
    for s in g.ADF_BACKUP_SLOTS + ("first", "second"):
        assert f"adf.approvers.slot.{s}" in CATALOG


def test_no_inline_handlers_or_html_injection():
    html, js = _html(), _js()
    assert not re.search(r"\son[a-z]+=", html)
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", js)
    # Secret fields: never prefilled, never autocompleted.
    for m in re.finditer(r'<input[^>]*type="password"[^>]*>', html):
        assert 'autocomplete="new-password"' in m.group(0) and "value=" not in m.group(0)
    assert "adfSecretClear()" in js and 'code.value = ""' in js
    # The enrolment link (and so any QR code of it) is never shown on this page: it goes only to the approver's own
    # phone app, so nobody at this computer can enrol a phone in someone else's name.
    assert '"image/svg+xml"' not in js and "qrSvg" not in js and "enrolUrl" not in js


def test_wording_honest_and_gui_only():
    texts = {k: CATALOG[k] for k in _keys()}
    for k, v in texts.items():
        low = v.lower()
        assert "phishing-resistant" not in low and "phishing resistant" not in low, k
        assert not re.search(r"\b(guarantee[sd]?|100 ?%|unhackable|fully autonomous|self-healing|unattended)\b", low), k
        assert "AXOLTEK_" not in v and "environment variable" not in low and "$env:" not in v, k
        assert not re.search(r"\b(command line|terminal|powershell|console window)\b", low), k
    help_of = lambda hid: " ".join(CATALOG[f"help.{hid}.{p}"] for p in HELP_PARTS).lower()   # noqa: E731
    assert "two" in help_of("adf_mode") and re.search(r"dry.run", help_of("adf_mode"))
    assert "two" in CATALOG["adf.mode.warning_2"].lower()
    assert "dry run" in CATALOG["adf.mode.dry_run"].lower()


def test_no_personal_details():
    keys = _keys()
    blob = json.dumps({k: CATALOG[k] for k in keys}) + _html() + _js()
    for lang in LANGS:
        loc = _locale(lang)
        blob += json.dumps({k: loc.get(k, "") for k in keys}, ensure_ascii=False)
    assert not re.search(r"[A-Za-z0-9._%+-]+@(?!example\.)[A-Za-z0-9-]+\.[a-z]{2,}", blob)
    assert not re.search(r"\b(192\.168|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.)", blob)
    assert not re.search(r"[A-Za-z]:\\\\Users\\\\", blob)
