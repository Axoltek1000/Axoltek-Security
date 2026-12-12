# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The English catalog has two sources: the core CATALOG dict in axoltek/i18n.py and the report-lane keys in
axoltek/locales/en.json (merged at import time as EXTRA_CATALOG_KEYS). i18n.py only WARNS on a malformed en.json
so the GUI and report engine stay usable; this module is the build failure that comment in i18n.py promises:
en.json must parse, be a flat object of non-empty strings, never redefine a core key, and actually feed CATALOG.
"""
from __future__ import annotations

import codecs
import importlib.util
import json
import shutil
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for _p in (str(_HERE.parents[1]), str(_HERE)):   # tools/ (axoltek package) and tests/ (_i18n_tokens helper)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from axoltek import i18n  # noqa: E402
from _i18n_tokens import LANGS, LOCALES  # noqa: E402

EN_JSON = LOCALES / "en.json"


def _no_duplicates(pairs):
    seen = {}
    for k, v in pairs:
        assert k not in seen, f"duplicate key {k!r}"
        seen[k] = v
    return seen


def _strict_load(path: Path, encoding: str = "utf-8-sig") -> dict:
    """Parse rejecting duplicate keys (json.loads silently keeps the last one, hiding a lost translation).

    The default "utf-8-sig" matches how i18n.py reads en.json; non-English locales are read by load_catalog()
    with plain "utf-8", so callers pass that for them (a BOM there is a real, silent failure).
    """
    return json.loads(path.read_text(encoding=encoding), object_pairs_hook=_no_duplicates)


def test_en_json_parses_as_a_flat_object_of_non_empty_strings():
    data = _strict_load(EN_JSON)
    assert isinstance(data, dict) and data
    bad = [k for k, v in data.items() if not k.startswith("_") and not (isinstance(v, str) and v.strip())]
    assert not bad, f"en.json keys without a non-empty string value: {bad[:20]}"


def test_en_json_never_redefines_a_core_key():
    data = _strict_load(EN_JSON)
    overlap = sorted(k for k in data if k in i18n.CORE_CATALOG_KEYS)
    assert not overlap, ("en.json repeats core CATALOG keys (core always wins, so the en.json text is dead and "
                         f"misleading; edit i18n.py instead): {overlap[:20]}")


def test_extra_keys_are_loaded_and_merged_into_catalog():
    data = _strict_load(EN_JSON)
    assert i18n.EXTRA_CATALOG_KEYS, "en.json fed no keys into CATALOG (malformed or not found at import)"
    expected = {k for k, v in data.items() if not k.startswith("_") and isinstance(v, str) and v.strip()}
    assert set(i18n.EXTRA_CATALOG_KEYS) == expected
    assert not (i18n.EXTRA_CATALOG_KEYS & i18n.CORE_CATALOG_KEYS)
    assert all(i18n.CATALOG[k] == data[k] for k in i18n.EXTRA_CATALOG_KEYS)
    assert set(i18n.CATALOG) == set(i18n.CORE_CATALOG_KEYS) | set(i18n.EXTRA_CATALOG_KEYS)
    assert not any(k.startswith("_") for k in i18n.CATALOG), "metadata keys must never become catalog keys"


def test_core_catalog_is_well_formed():
    assert len(i18n.CORE_CATALOG_KEYS) > 1000
    bad = [k for k, v in i18n.CATALOG.items() if not (isinstance(v, str) and v.strip())]
    assert not bad, bad[:20]
    assert set(i18n.LANGUAGES) == {"en", *LANGS}
    assert i18n.available_languages() == i18n.LANGUAGES


def test_every_locale_file_parses_without_duplicate_keys():
    for lang in ["en", *LANGS]:
        path = LOCALES / f"{lang}.json"
        if lang != "en":
            # load_catalog() reads these with encoding="utf-8" inside a bare except: a BOM (e.g. saved by a
            # Windows editor) would make it silently serve 100% English.
            assert not path.read_bytes().startswith(codecs.BOM_UTF8), f"{lang}.json starts with a UTF-8 BOM"
        data = _strict_load(path, encoding="utf-8-sig" if lang == "en" else "utf-8")
        assert isinstance(data, dict), lang


def test_only_language_files_live_at_the_locales_top_level():
    """Callers glob locales/*.json and treat each file as a language; metadata belongs in locales/_meta/."""
    stems = {p.stem for p in LOCALES.glob("*.json")}
    assert stems == set(i18n.LANGUAGES), sorted(stems ^ set(i18n.LANGUAGES))


def test_malformed_en_json_warns_and_keeps_the_core_catalog(tmp_path, capsys):
    """The degraded path i18n.py takes on a broken en.json: warn on stderr, keep core keys, merge no extras."""
    shutil.copy2(Path(i18n.__file__), tmp_path / "i18n_copy.py")
    (tmp_path / "locales").mkdir()
    (tmp_path / "locales" / "en.json").write_text('{"broken": ', encoding="utf-8")
    spec = importlib.util.spec_from_file_location("_axoltek_i18n_malformed_copy", tmp_path / "i18n_copy.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert "locales/en.json could not be loaded" in capsys.readouterr().err
    assert mod.EXTRA_CATALOG_KEYS == frozenset()
    assert set(mod.CATALOG) == set(i18n.CORE_CATALOG_KEYS)
