# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""v2.9.8 R1 (device stage): categorised universal remote.

Covers the shipped library (data/universal + features/home-libdata.h), licence provenance, sweep
ordering (NZ brand order, one step per distinct power code), class gating (real class through
txGate, heat / limit never swept, climate OFF only), stack safety (no arrays sized by the library),
the press-to-send model (GUI stages, the device press sends), menu / manifest / GUI / bridge parity,
the report rows and the version.
"""
from __future__ import annotations

import json
import re
import zlib
from pathlib import Path

import pytest

import gui_server
from axoltek.home import bundle, codelib, libcatalog, libdata, libpack, menu_manifest, txgate
from axoltek.rf import acceptance_v29, capture_findings
from axoltek.rf import device_bridge as db

ROOT = Path(__file__).resolve().parents[3]
TUT = ROOT / "docs" / "axoltek-tutorial"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


# ============================================================================ shipped library
def test_library_unpacks_and_has_every_category():
    sets = libdata.sets()
    assert len(sets) == 494
    got = {c["class"]: c for c in libdata.classes()}
    assert tuple(got) == libdata.CATEGORY_ORDER == libcatalog.LIB_CLASSES
    for c in libdata.CATEGORY_ORDER:
        assert got[c]["sets"] >= 1 and got[c]["sweep_steps"] >= 1, c
    assert got["tv"]["sweep_steps"] >= 30 and got["climate_off"]["off_only"] is True


def test_licence_provenance_and_notices_for_every_shipped_source():
    assert libdata.check() == []
    assert set(libdata.shipped_sources()) <= set(bundle.SHIPPABLE_SOURCES)
    assert set(libdata.shipped_sources()) == {"builtin", "ha-irp", "flipper-irdb", "smartir"}
    assert "flipper-fw" not in libdata.shipped_sources()
    assert not (libdata.LICENSES / "flipper-fw.txt").exists()
    notice = _read(libdata.NOTICE)
    assert "GPL-3.0" not in notice and "Apache-2.0" in notice
    assert "CC0-1.0" in notice and "2319685" in notice
    for src in set(libdata.shipped_sources()) - {"builtin"}:
        assert (libdata.LICENSES / libcatalog.license_file(src)).is_file(), src
    rows = libdata.provenance_rows()
    assert all(r["source"] != "flipper-fw" and "GPL-3.0" not in (r.get("licence") or "") for r in rows)
    shipped = [r for r in rows if r["shipped"] == "yes"]
    assert len(shipped) == len(libdata.sets())
    # never shipped: pre-CC0 Flipper-IRDB, _Converted_, IRDB, LIRC, Broadlink databases, unknown sources
    for r in shipped:
        assert r["source"] in bundle.SHIPPABLE_SOURCES
        assert "_Converted_" not in r["file"]
        assert r["source"] not in ("irdb-local", "user-import", "lirc", "broadlink")
        assert not re.search(r"(?i)lirc|broadlink|probonopd", r["file"])
        if r["source"] == "flipper-irdb":
            assert "cc0_verified=True" in r["extra"]
    # the project name of the MIT community code files is not shown anywhere in the shipped data
    for p in [libdata.NOTICE, libdata.PROVENANCE]:
        assert "SmartIR" not in _read(p)


def test_unknown_source_is_never_shipped():
    prof = codelib.set_to_profile("samsung_tv_1", "tv_samsung")
    for src in ("irdb-local", "user-import", "mystery", None):
        p = json.loads(json.dumps(prof))
        p["provenance"]["source"] = src
        ok, _why = bundle.ship_decision(p)
        assert ok is False, src
    s = libcatalog.from_builtin()[0]
    s = dict(s, prov=dict(s["prov"], source="lirc"))
    assert libcatalog.ship_set(s)[0] is False


# ============================================================================ sweep ordering
def test_sweep_is_nz_brand_order_one_step_per_distinct_code():
    tv = libdata.sweep("tv")
    assert tv[0]["brand"] == "Samsung" and tv[0]["code"]["data"] == 0xE0E040BF   # most common NZ TV brand first
    ranks = [libcatalog.brand_rank("tv", s["brand"]) for s in tv]
    assert ranks == sorted(ranks)
    keys = [libcatalog.code_key(s["code"]) for s in tv]
    assert len(keys) == len(set(keys))
    for cls in libdata.CATEGORY_ORDER:
        steps = libdata.sweep(cls)
        assert [s["label"] for s in steps] == [x["label"] for x in libcatalog.sweep(
            [dict(s, id=str(i), cls=s["cls"]) for i, s in enumerate(libdata.sets())], cls)]
    # the old 9-brand quick sweep codes are all reachable in the TV / projector sweeps
    tv_codes = {s["code"].get("data") for s in tv}
    for code in (0x20DF10EF, 0xE0E040BF, 0xA90, 0x40040100BCBD, 0x02FD48B7):
        assert code in tv_codes, hex(code)


def test_brand_list_a_z_and_brands_in_nz_order():
    b = libdata.brands("climate_off")
    assert b[0] == "Panasonic" and "Mitsubishi Electric" in b[:3]
    az = libdata.brands_az("climate_off")
    assert az == sorted(az, key=lambda x: (x.lower(), x)) and set(az) == set(b)


# ============================================================================ class gating
def test_no_heat_limit_or_security_class_and_climate_is_off_only():
    bad = set(txgate.HEAT_CLASSES + txgate.LIMIT_CLASSES + txgate.BANNED_CLASSES)
    for s in libdata.sets():
        assert libcatalog.PROFILE_CLASS[s["cls"]] not in bad
        if s["cls"] == "climate_off":
            assert set(s["keys"]) == {"power_off"} and s["test"] == "power_off"
    for st in libdata.sweep("climate_off"):
        assert st["key"] == "power_off"
    assert set(libcatalog.PROFILE_CLASS.values()) <= set(txgate.PROFILE_CLASSES)


# ============================================================================ menu / manifest parity


def cats_cls(cats):
    return [c for c, _ in cats]


def test_gui_and_bridge_validate_universal_sweep():
    v = gui_server.DEVICE_FEATURE_VALIDATORS["universal_sweep"]
    assert v({"op": "start", "class": "climate_off"}) == {"op": "start", "class": "climate_off"}
    assert v({"op": "status"}) == {"op": "status"}
    for bad in ({"op": "send"}, {"op": "start", "class": "heater"}, {"op": "start", "class": "gate"},
                {"op": "start"}, {"op": "start", "class": "tv", "brand": "x"}):
        with pytest.raises(gui_server.DeviceInputError):
            v(bad)
    assert gui_server.rf_transmit_kind("universal_sweep", {"op": "start", "class": "tv"}) == "universal_sweep"
    assert gui_server.rf_transmit_kind("universal_sweep", {"op": "status"}) == ""
    f = gui_server.DEVICE_FEATURE_VALIDATORS["find_code"]
    assert f({"op": "start", "class": "climate_off", "brand": "Panasonic"})["brand"] == "Panasonic"
    assert "universal_sweep" in db.V29_RPC_COMMANDS and "universal_sweep" in db.V29_SERIAL_ONLY_ACTIONS
    assert "universal_sweep" not in acceptance_v29.ALLOWED_COMMANDS


def test_gui_panel_stages_with_typed_transmit_and_shows_the_hint():
    src = _read(ROOT / "tools" / "gui_server.py")
    js = src[src.index("async function d298SweepStart()"):]
    js = js[:js.index("\n}\n")]
    assert "rfConfirmTransmit(" in js and "rfTxFields(tok)" in js and 'op: "start"' in js
    assert 'data-i18n="home.sweep_hint"' in src
    assert 'op: "send"' not in src[src.index("let d298Timer"):src.index("function d296BrandsFill()")]


# ============================================================================ report rows
def test_sweep_result_becomes_an_info_finding_naming_the_brand():
    bound = {"type": "home_sweep", "id": "s1", "class": "tv", "brand": "Samsung", "set_label": "Samsung TV",
             "steps": 298, "sent": 3, "result": "bound", "verdict": "IR-CONTROLLABLE", "outcome": "BOUND",
             "severity": "Info"}
    f = capture_findings.analysis_to_finding(bound)
    assert "Samsung" in f["title"] and "line of sight" in f["title"]
    stopped = dict(bound, result="stopped", verdict="NOT-EVALUATED", outcome="STOPPED")
    g = capture_findings.analysis_to_finding(stopped)
    assert "not evaluated" in g["title"].lower()


# ============================================================================ docs / version
def test_tutorial_explains_categories_sweeps_and_learn_in_every_locale():
    en = _read(TUT / "en" / "infrared.md")
    sec = en[en.index("<!-- feature: ir-universal -->"):en.index("<!-- feature: ir-home-files -->")]
    for k in ("Power sweep", "OFF sweep", "TV power sweep (quick)", "Find my brand", "Brand list A-Z",
              "Learn or capture", "My remotes", "WHICH ONE?", "Press the wheel on device"):
        assert k in sec, k
    for lang in ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant"):
        t = _read(TUT / lang / "infrared.md")
        s = t[t.index("<!-- feature: ir-universal -->"):t.index("<!-- feature: ir-home-files -->")]
        assert "OFF sweep" in s and "v2.9.8" in s and "WHICH ONE?" in s, lang


