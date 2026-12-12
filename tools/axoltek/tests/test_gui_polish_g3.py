# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""P3 unit G3 (GUI polish): guided-tour image allowlist + localized fallback, the 12-step tour, the
stdlib-only cloud-sync detector (GUI must start before the optional packages are installed), the contrast
fixes and the overclaim fallbacks. Synthetic fixtures only; no network, no browser."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

import gui_server
from axoltek.i18n import CATALOG

TOOLS = Path(gui_server.__file__).resolve().parent
SRC = (TOOLS / "gui_server.py").read_text(encoding="utf-8")
LOCALES = TOOLS / "axoltek" / "locales"
LANGS9 = ("es", "fr", "de", "it", "pt", "ja", "ko", "zh-Hans", "zh-Hant")
NEW_TUT_KEYS = [f"tut.s{n}_{p}" for n in (10, 11, 12) for p in ("title", "body")]


# ------------------------------------------------------------------ tutorial images

@pytest.fixture
def img_dir(tmp_path, monkeypatch):
    (tmp_path / "step1.png").write_bytes(b"EN1")
    (tmp_path / "step10.png").write_bytes(b"EN10")
    (tmp_path / "de").mkdir()
    (tmp_path / "de" / "step1.png").write_bytes(b"DE1")
    (tmp_path / "secret.txt").write_text("x")
    monkeypatch.setattr(gui_server, "TUTORIAL_IMG_DIR", tmp_path)
    return tmp_path


def test_english_and_localized_images_resolve(img_dir):
    assert gui_server.tutorial_image_path("/tutorial/img/step1.png").read_bytes() == b"EN1"
    assert gui_server.tutorial_image_path("/tutorial/img/de/step1.png").read_bytes() == b"DE1"
    assert gui_server.tutorial_image_path("/tutorial/img/step10.png").read_bytes() == b"EN10"


def test_missing_localized_capture_falls_back_to_english(img_dir):
    assert gui_server.tutorial_image_path("/tutorial/img/fr/step1.png").read_bytes() == b"EN1"
    assert gui_server.tutorial_image_path("/tutorial/img/zh-Hans/step10.png").read_bytes() == b"EN10"


def test_missing_english_capture_is_not_found(img_dir):
    assert gui_server.tutorial_image_path("/tutorial/img/step12.png") is None
    assert gui_server.tutorial_image_path("/tutorial/img/ja/step11.png") is None


@pytest.mark.parametrize("path", [
    "/tutorial/img/secret.txt", "/tutorial/img/step0.png", "/tutorial/img/step13.png", "/tutorial/img/step1.PNG",
    "/tutorial/img/../step1.png", "/tutorial/img/de/../step1.png", "/tutorial/img/xx/step1.png",
    "/tutorial/img/en/de/step1.png", "/tutorial/img/%2e%2e/step1.png", "/tutorial/img/", "/tutorial/img/de/",
    "/other/step1.png", "/tutorial/img/step1.png/", "/tutorial/img/DE/step1.png", "/tutorial/img/..%2fstep1.png",
])
def test_anything_off_the_allowlist_is_rejected(img_dir, path):
    assert gui_server.tutorial_image_path(path) is None


def test_bundled_english_images_still_resolve():
    for n in range(1, 10):
        assert gui_server.tutorial_image_path(f"/tutorial/img/step{n}.png") is not None


# ------------------------------------------------------------------ tour steps

def _tut_steps():
    body = re.search(r"const TUT_STEPS = \[(.*?)\n\];", SRC, re.S).group(1)
    return re.findall(r'\{ img: "(step\d+\.png)", t: "([\w.]+)", b: "([\w.]+)" \}', body)


def test_tour_has_twelve_steps_and_every_key_exists():
    steps = _tut_steps()
    assert len(steps) == 12
    for img, t, b in steps:
        assert gui_server.TUTORIAL_IMG_RE.fullmatch(img)
        assert t in CATALOG and b in CATALOG
    assert steps[-1][1] == "tut.s9_title"   # the language step stays last


def test_new_tour_keys_are_translated_for_all_nine_locales():
    assert not (LOCALES / "_meta" / "_known_gaps.json").exists()   # translation gate closed
    for lang in LANGS9:
        raw = json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))
        for key in NEW_TUT_KEYS:
            assert isinstance(raw.get(key), str) and raw[key].strip(), (lang, key)


def test_new_tour_text_makes_no_compliance_claim():
    for key in NEW_TUT_KEYS:
        low = CATALOG[key].lower()
        for bad in ("certif", "compliant", "guarantee", "tamper-proof"):
            assert bad not in low, (key, bad)


def test_tour_requests_the_localized_image_path():
    assert 'img.src = "/tutorial/img/" + (lang === "en" ? "" : encodeURIComponent(lang) + "/") + s.img' in SRC
    assert 'img.onerror = () => { img.style.display = "none"; }' in SRC


# ------------------------------------------------------------------ start-up without optional packages

def test_cloud_sync_detector_works_without_the_trust_package(monkeypatch, tmp_path):
    # A None entry in sys.modules makes "import axoltek.trust..." raise ImportError, which is what happens
    # when `cryptography` is missing (axoltek/trust/__init__.py imports it eagerly).
    monkeypatch.setitem(sys.modules, "axoltek.trust", None)
    monkeypatch.setitem(sys.modules, "axoltek.trust.cloud_sync", None)
    monkeypatch.setattr(gui_server, "_CLOUD_SYNC_DETECT", [])
    assert gui_server.cloud_sync_provider(str(tmp_path)) == ""
    assert callable(gui_server._CLOUD_SYNC_DETECT[0])


# ------------------------------------------------------------------ contrast + overclaims

def test_contrast_fixes_are_in_the_stylesheet():
    assert "\n  a { color: var(--accent); }\n" in SRC
    assert ".cs-dialog { background: var(--glass-strong);" in SRC


def test_overclaim_fallbacks_match_the_catalog():
    assert "Audit Certificate" not in SRC
    assert "Compliance Policy Profile" not in SRC
    assert f'data-i18n="gui.tier3_heading">{CATALOG["gui.tier3_heading"]}<' in SRC
    assert f'data-i18n="gui.wz_step3">{CATALOG["gui.wz_step3"].replace("&", "&amp;")}<' in SRC
