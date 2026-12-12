# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tools panel + (i) install guides are fully translated: every reviewed guide step / note in
tools/tool-install-guides.json, every tool purpose and every category description in tools/tools.json has a
catalog key whose English text matches the source, and every locale has a translation with the same
placeholders and the same untranslatable tokens (URLs, file names, commands, package names)."""
import json
import re
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[2]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import gui_server  # noqa: E402

LOCALES = TOOLS / "axoltek" / "locales"
# Placeholder regex, untranslatable-token rules and the LANGS list live in the shared helper (also used by
# test_i18n_parity_strict.py); the names below keep this module's checks byte-for-byte the same.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from _i18n_tokens import CODE, LANGS, PH, TOK, tokens as _tokens  # noqa: E402,F401


def _en():
    return json.loads((LOCALES / "en.json").read_text(encoding="utf-8-sig"))


def _guide_items():
    doc = json.loads((TOOLS / "tool-install-guides.json").read_text(encoding="utf-8-sig"))
    for tid, blk in doc["tools"].items():
        for os_ in ("windows", "linux", "macos"):
            ob = blk.get(os_) or {}
            for kind in ("steps", "notes"):
                for it in ob.get(kind) or []:
                    yield f"{tid}/{os_}/{kind}", it


def _source_keys():
    """key -> English source text, from the guide file and tools.json."""
    out = {}
    for where, it in _guide_items():
        assert isinstance(it, dict) and it.get("key"), f"{where}: free text without a translation key: {it!r}"
        if not it.get("text"):
            continue
        assert out.setdefault(it["key"], it["text"]) == it["text"], f"{where}: key {it['key']} reused for different text"
    man = json.loads((TOOLS / "tools.json").read_text(encoding="utf-8-sig"))
    for t in man["tools"]:
        out["tp." + t["id"]] = t["purpose"]
    for c, d in man["categories"].items():
        out["tc." + c] = d
    return out


def test_every_guide_step_note_purpose_and_category_has_an_english_key():
    en = _en()
    src = _source_keys()
    assert len(src) >= 150
    for k, text in src.items():
        assert en.get(k) == text, f"locales/en.json {k!r} must equal the source text {text!r}"
    from axoltek import i18n
    assert all(k in i18n.CATALOG for k in src)


def test_guide_params_fill_every_placeholder_and_versions_live_in_params():
    for where, it in _guide_items():
        if not it.get("text"):
            continue
        want = {p[1:-1] for p in PH.findall(it["text"])}
        assert want == set((it.get("params") or {}).keys()), where
        # A pinned version inside the sentence itself would invalidate every translation on the next bump.
        assert not re.search(r"\bv?\d+\.\d+\.\d+\b", it["text"]) or it["key"] in {"tg.nikto.linux_note"}, (where, it["text"])


def test_every_locale_translates_every_tool_string_with_identical_placeholders_and_tokens():
    src = _source_keys()
    for lang in LANGS:
        cat = json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
        for k, text in src.items():
            tr = cat.get(k, "")
            assert isinstance(tr, str) and tr.strip(), f"{lang}: {k} is not translated"
            assert sorted(PH.findall(tr)) == sorted(PH.findall(text)), (lang, k, "placeholders differ")
            if k.startswith("tg."):
                lost = [x for x in _tokens(text) if x not in tr]
                assert not lost, (lang, k, "untranslatable tokens changed", lost)
            low = tr.lower().replace(" ", "")
            assert "|sh" not in low and "|bash" not in low and "iex(" not in low, (lang, k)
            assert "@latest" not in tr or "@latest" in text, (lang, k)


def test_safety_meaning_survives_in_every_locale():
    """Authorised-use and licence limits must not be dropped by a translation (they carry the tool's limits)."""
    src = _source_keys()
    for lang in LANGS:
        cat = json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
        for k in ("tg.aircrack.win", "tp.john", "tp.hashcat", "tp.gophish", "tp.caldera", "tc.cred", "tc.phishing", "tc.emulation"):
            assert "2" in cat[k], (lang, k, "Tier 2 marker lost")
        for k in ("tg.pingcastle.win_download", "tg.ciscat.register", "tg.nikto.linux_note", "tg.nmap.win_npcap"):
            assert len(cat[k]) >= len(src[k]) * 0.3, (lang, k)
        assert "GPL-3.0" in cat["tg.nikto.linux_note"]


def test_built_guides_have_no_untranslated_free_text_on_any_os():
    man = json.loads((TOOLS / "tools.json").read_text(encoding="utf-8-sig"))
    guides, _ = gui_server._load_tool_guides()
    from axoltek import i18n
    for t in man["tools"]:
        for os_ in ("windows", "linux", "macos"):
            g = gui_server.build_tool_guide(t, os_, guides)
            assert "notesLang" not in g
            for s in g["steps"] + g["notes"]:
                assert isinstance(s, dict) and not s.get("en"), (t["id"], os_, s)
                assert s.get("kind") or s.get("key") in i18n.CATALOG, (t["id"], os_, s)
                assert "{" not in s["text"], (t["id"], os_, s["text"])   # params filled in for the English view


def test_guide_item_without_key_is_english_only_and_gui_labels_only_that_case():
    assert gui_server._guide_i18n_item("Local note") == {"text": "Local note", "en": True}
    assert gui_server._guide_i18n_item({"text": "x"})["en"] is True
    assert gui_server._guide_i18n_item({"key": "bad key", "text": "x"})["en"] is True
    it = gui_server._guide_i18n_item({"key": "tg.a.b", "text": "Get {file} now", "params": {"file": "a.zip", "BAD": "x"}})
    assert it == {"text": "Get a.zip now", "key": "tg.a.b", "params": {"file": "a.zip"}}
    gui = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
    js = gui[gui.index("function toolKeyKnown("):gui.index("async function installTool(")]
    assert "tf(s.key, s.text" in js and "toolTextIsEnglishOnly(nt)" in js and "toolTextIsEnglishOnly(s)" in js
    assert 't("tp." + x.id, x.purpose' in gui and 't("tc." + cat, cats[cat])' in gui
    # Language switch redraws the tool list client-side, so the guide follows the selected language.
    assert '"rerenderTools"' in gui
