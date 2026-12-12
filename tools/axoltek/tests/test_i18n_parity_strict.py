# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Strict locale parity, read from the RAW locale files (never axoltek.i18n.load_catalog, which fills every gap
with English and so can never fail).

For each of the 9 non-English locales, every axoltek.i18n.CATALOG key must be present with a non-empty string,
with the same {placeholder} multiset, the same HTML tag multiset and every glossary do-not-translate term the
English text contains; no orphan keys outside CATALOG ('_'-prefixed metadata keys are ignored); and the value
must differ from English unless locales/_meta/_identical_ok.json justifies it.

Ramp mode: today's real debt is listed per locale and per check in locales/_meta/_known_gaps.json. An entry that
is no longer a gap fails the test until it is removed, so the file only shrinks. At the translation gate run with
AXOLTEK_I18N_STRICT_FINAL=1: then the existence of _known_gaps.json is itself a failure.

Also checks the GUI page in tools/gui_server.py: every data-help id has its help.<id>.title/what/when/safe/skip
keys and every data-i18n / -html / -title / -aria / -ph / -init key exists in CATALOG.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
for _p in (str(_HERE.parents[1]), str(_HERE)):   # tools/ (axoltek package) and tests/ (_i18n_tokens helper)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from axoltek import i18n  # noqa: E402
from _i18n_tokens import (LANGS, META, TOOLS, dnt_terms_in, html_tags, load_json,  # noqa: E402
                          load_locale_raw, placeholders)

CHECKS = ("missing", "identical", "placeholders", "html", "dnt")
KNOWN_GAPS = META / "_known_gaps.json"
HELP_PARTS = ("title", "what", "when", "safe", "skip")


def _known_gaps() -> dict:
    return load_json(KNOWN_GAPS) if KNOWN_GAPS.exists() else {}


def _identical_ok_for(lang: str) -> dict:
    doc = load_json(META / "_identical_ok.json")
    out = dict(doc.get("*") or {})
    out.update(doc.get(lang) or {})
    return out


def _allowed_identical(key: str, allowed: dict) -> bool:
    return key in allowed or any(p.endswith("*") and key.startswith(p[:-1]) for p in allowed)


def _dnt() -> list:
    return list(load_json(META / "_glossary.json")["dnt"])


def _violations(lang: str) -> dict:
    """{key: set(check names)} for every parity problem in the raw file of `lang` (before known-gap filtering)."""
    raw = load_locale_raw(lang)
    allowed = _identical_ok_for(lang)
    dnt = _dnt()
    out: dict = {}

    def bad(key, check):
        out.setdefault(key, set()).add(check)

    for key, en in i18n.CATALOG.items():
        if key not in raw:
            bad(key, "missing")
            continue
        val = raw[key]
        if not isinstance(val, str) or not val.strip():
            bad(key, "missing")      # an empty or non-string value is a missing translation (load_catalog drops it)
            continue
        if placeholders(val) != placeholders(en):
            bad(key, "placeholders")
        if html_tags(val) != html_tags(en):
            bad(key, "html")
        if dnt_terms_in(en, dnt) - dnt_terms_in(val, dnt):
            bad(key, "dnt")
        if val == en and not _allowed_identical(key, allowed):
            bad(key, "identical")
    return out


# ------------------------------------------------------------------ metadata files
def test_meta_files_are_well_formed():
    gaps = _known_gaps()
    for lang, entries in gaps.items():
        if lang.startswith("_"):
            continue
        assert lang in LANGS, f"_known_gaps.json: unknown locale {lang!r}"
        assert isinstance(entries, dict)
        for key, checks in entries.items():
            assert key in i18n.CATALOG, f"_known_gaps.json: {lang}/{key} is not a CATALOG key"
            assert checks and set(checks) <= set(CHECKS), f"_known_gaps.json: {lang}/{key}: {checks!r}"
    ok = load_json(META / "_identical_ok.json")
    for section, entries in ok.items():
        if section.startswith("_"):
            continue
        assert section == "*" or section in LANGS, f"_identical_ok.json: unknown section {section!r}"
        for key, why in entries.items():
            assert isinstance(why, str) and why.strip(), f"_identical_ok.json: {section}/{key} needs a justification"
            if key.endswith("*"):
                assert any(k.startswith(key[:-1]) for k in i18n.CATALOG), f"_identical_ok.json: {key} matches nothing"
            else:
                assert key in i18n.CATALOG, f"_identical_ok.json: {section}/{key} is not a CATALOG key"
    glossary = load_json(META / "_glossary.json")
    assert glossary["dnt"] and all(isinstance(t, str) and t.strip() for t in glossary["dnt"])
    for term, per in glossary["terms"].items():
        assert set(per) == set(LANGS), f"_glossary.json terms.{term} must cover all 9 locales"
    assert set(glossary["tone"]) == set(LANGS)
    status = load_json(META / "REVIEW-STATUS.json")
    assert {k for k in status if not k.startswith("_")} == set(LANGS)
    for lang in LANGS:
        st = status[lang]
        assert st["status"] in ("machine", "reviewed", "native"), (lang, st)
        assert isinstance(st["flagged"], list) and all(k in i18n.CATALOG for k in st["flagged"]), (lang, st)
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", st["updated"]), (lang, st)


def test_known_gaps_file_is_gone_at_the_translation_gate():
    """Translation gate: with AXOLTEK_I18N_STRICT_FINAL=1 no translation debt may remain recorded."""
    if os.environ.get("AXOLTEK_I18N_STRICT_FINAL") != "1":
        pytest.skip("ramp mode (set AXOLTEK_I18N_STRICT_FINAL=1 at the translation gate)")
    assert not KNOWN_GAPS.exists(), (f"{KNOWN_GAPS.relative_to(TOOLS.parent)} still exists: translate the listed "
                                     "keys and delete the file before the translation gate")


# ------------------------------------------------------------------ per-locale parity
@pytest.mark.parametrize("lang", LANGS)
def test_locale_has_no_orphan_keys(lang):
    raw = load_locale_raw(lang)
    orphans = sorted(k for k in raw if not k.startswith("_") and k not in i18n.CATALOG)
    assert not orphans, f"{lang}.json has keys that are not in CATALOG: {orphans[:20]}"


@pytest.mark.parametrize("lang", LANGS)
def test_locale_parity_with_catalog(lang):
    gaps = {k: set(v) for k, v in (_known_gaps().get(lang) or {}).items()}
    found = _violations(lang)
    new = {k: sorted(c - gaps.get(k, set())) for k, c in found.items() if c - gaps.get(k, set())}
    assert not new, f"{lang}: {len(new)} key(s) break parity (first 25): {dict(sorted(new.items())[:25])}"
    # Ratchet: a fixed gap must be removed from _known_gaps.json so it cannot silently come back.
    stale = {k: sorted(c - found.get(k, set())) for k, c in gaps.items() if c - found.get(k, set())}
    assert not stale, f"{lang}: _known_gaps.json lists gaps that are already fixed, remove them: {stale}"


@pytest.mark.parametrize("lang", LANGS)
def test_load_catalog_actually_serves_the_locale(lang):
    """Runtime guard: the raw checks above prove the file is right, this proves the product really loads it.
    load_catalog() swallows any read/parse error and silently returns English, so every raw translation must
    come back verbatim and a representative key must differ from English."""
    raw = load_locale_raw(lang)
    served = i18n.load_catalog(lang)
    lost = sorted(k for k, v in raw.items() if k in i18n.CATALOG and isinstance(v, str) and v.strip()
                  and served[k] != v)
    assert not lost, f"load_catalog({lang!r}) did not serve {len(lost)} raw translation(s): {lost[:10]}"
    assert served["findings.unreadable"] != i18n.CATALOG["findings.unreadable"], lang


def test_parity_check_catches_injected_defects(monkeypatch):
    """The checker itself must fail on each defect class (guards against a silently vacuous test)."""
    import _i18n_tokens
    real = load_locale_raw("fr")
    k_ph = next(k for k, v in i18n.CATALOG.items() if "{" in v and placeholders(v))
    k_html = next(k for k, v in i18n.CATALOG.items() if html_tags(v))
    k_dnt = next(k for k, v in i18n.CATALOG.items() if dnt_terms_in(v, ["Axoltek"]))
    k_plain = "report.what_todo"
    fake = dict(real)
    fake.pop("report.what_means")
    fake[k_ph] = "x"
    fake[k_html] = re.sub(r"<[^>]+>", "", real[k_html]) or "x"
    fake[k_dnt] = real[k_dnt].replace("Axoltek", "Axo")
    fake[k_plain] = i18n.CATALOG[k_plain]
    monkeypatch.setattr(sys.modules[__name__], "load_locale_raw", lambda lang: fake)
    v = _violations("fr")
    assert "missing" in v["report.what_means"]
    assert "placeholders" in v[k_ph]
    assert "html" in v[k_html]
    assert "dnt" in v[k_dnt]
    assert "identical" in v[k_plain]
    assert _i18n_tokens.load_locale_raw("fr") == real   # the helper itself was not modified


# ------------------------------------------------------------------ GUI page keys
GUI = (TOOLS / "gui_server.py").read_text(encoding="utf-8")


def test_every_gui_help_slot_has_all_five_help_keys():
    ids = sorted(set(re.findall(r'data-help="([a-z0-9][a-z0-9_.-]*)"', GUI)))
    assert len(ids) >= 20, ids
    missing = [f"help.{hid}.{part}" for hid in ids for part in HELP_PARTS if f"help.{hid}.{part}" not in i18n.CATALOG]
    assert not missing, missing


def test_every_gui_data_i18n_key_exists_in_catalog():
    missing = {}
    for attr in ("data-i18n", "data-i18n-html", "data-i18n-title", "data-i18n-aria", "data-i18n-ph",
                 "data-i18n-init"):
        keys = set(re.findall(r"\b" + attr + r'="([^"]+)"', GUI))
        assert keys, attr
        bad = sorted(k for k in keys if k not in i18n.CATALOG)
        if bad:
            missing[attr] = bad
    assert not missing, missing
