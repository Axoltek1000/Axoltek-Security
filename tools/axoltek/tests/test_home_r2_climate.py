# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""v2.9.9 R2 (U1): on-device heat pump / AC engine, remote screen, set-up wizard, GUI staging.

Frames: the top ten brands are checked against Axoltek's synthetic state frames (climate_frames.VECTORS,
self-consistency) and, in test_home_m1_closeout.py, against literal regression bytes recorded from the
pre-migration encoder; optional local archive in gitignored firmware/irremote_lgpl_archive/ when present.
Every OFF frame decodes as OFF. Nothing here transmits.
"""
from __future__ import annotations

import json
from pathlib import Path
import os
import re

import pytest

import gui_server
from axoltek.home import bundle, climate_catalog as cc, climate_frames as F, climate_ui, libdata, schema
from axoltek.i18n import CATALOG, LOCALE_DIR
from axoltek.rf import device_bridge as db

ROOT = libdata.ROOT
LOCALES = ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")
TEN = ("Panasonic", "Mitsubishi Electric", "Daikin", "Fujitsu", "LG", "Samsung", "Toshiba", "Hitachi", "Midea", "Gree")


def _read(p):
    return p.read_text(encoding="utf-8")


# ============================================================ synthetic frames (self-consistency)
def test_golden_vectors_cover_the_top_ten_brands():
    protos = {p for p, _s, _h, _e in F.VECTORS}
    assert set(F.BRAND_PROTOCOL) == set(TEN)
    assert {F.BRAND_PROTOCOL[b] for b in TEN} <= protos
    for proto, src, hx, _exp in F.VECTORS:
        assert src.startswith("axoltek_synthetic:")
        assert proto in cc.ENGINE_PROTOCOLS


@pytest.mark.parametrize("proto,src,hx,exp", F.VECTORS, ids=[v[1] for v in F.VECTORS])
def test_golden_vector_decodes_like_the_library(proto, src, hx, exp):
    got = F.decode(proto, bytes.fromhex(hx))
    assert got["checksum_ok"], src
    for k, v in exp.items():
        assert got[k] == v, (src, k, got)


@pytest.mark.parametrize("proto,on,off", F.OFF_PAIRS)
def test_off_frame_equals_the_librarys_own_off(proto, on, off):
    assert F.off_frame(proto, bytes.fromhex(on)).hex() == off


@pytest.mark.parametrize("proto,base,state,want", F.ENCODE_PAIRS)
def test_encode_reproduces_a_library_vector(proto, base, state, want):
    assert F.encode(proto, bytes.fromhex(base), state["power"], state["mode"], state["temp_c"]).hex() == want


@pytest.mark.parametrize("proto,src,hx,exp", F.VECTORS, ids=[v[1] for v in F.VECTORS])
def test_every_off_frame_decodes_as_off(proto, src, hx, exp):
    off = F.off_frame(proto, bytes.fromhex(hx))
    got = F.decode(proto, off)
    assert got["power"] is False and got["checksum_ok"], (src, off.hex())
    # and OFF is idempotent: OFF of an OFF frame is still OFF
    assert F.decode(proto, F.off_frame(proto, off))["power"] is False


def test_on_frames_carry_mode_and_set_point_for_every_brand():
    first = {proto: F.base_frame(proto) for proto in F.BRAND_PROTOCOL.values()}
    assert set(first) == set(F.BRAND_PROTOCOL.values())
    fams = {c["protocol"]: c for e in cc.entries() for c in e["candidates"]}
    for proto, base in first.items():
        lo, hi = fams[proto]["temp_min"], fams[proto]["temp_max"]
        for mode in F._MODE_RAW[proto]:
            for t in (lo, (lo + hi) // 2, hi):
                if proto == "TOSHIBA_AC" and t < 17:
                    continue
                frame = F.encode(proto, base, True, mode, t)
                got = F.decode(proto, frame)
                assert got["checksum_ok"] and got["power"] and got["mode"] == mode and got["temp_c"] == t, \
                    (proto, mode, t, got)


def test_set_points_outside_16_31_are_refused():
    base = F.base_frame("GREE")
    for t in (15, 32):
        with pytest.raises(F.FrameError):
            F.encode("GREE", base, True, "heat", t)


def test_check_device_frame_for_acceptance():
    on = F.encode("MITSUBISHI_AC", F.base_frame("MITSUBISHI_AC"), True, "heat", 21)
    assert F.check_device_frame("MITSUBISHI_AC", on.hex(), True, "heat", 21) == []
    assert F.check_device_frame("MITSUBISHI_AC", on.hex(), True, "cool", 21)
    off = F.off_frame("MITSUBISHI_AC", on)
    assert F.check_device_frame("MITSUBISHI_AC", off.hex(), False) == []
    bad = bytearray(on)
    bad[-1] ^= 1
    assert "bad checksum" in F.check_device_frame("MITSUBISHI_AC", bad.hex(), True)


def test_samsung_power_change_is_a_true_extended_frame():
    std = F.encode("SAMSUNG_AC", F.base_frame("SAMSUNG_AC"), True, "cool", 24)
    ext = F.samsung_extended(std)
    assert len(ext) == 21 and ext[7:14] == F.SAMSUNG_EXT_MIDDLE
    assert ext[8] == 0xD2 and ext[7:14] != ext[14:21]
    off = F.off_frame("SAMSUNG_AC", ext)
    assert len(off) == 21 and F.decode("SAMSUNG_AC", off)["power"] is False
    # A collapsed 21-byte frame (section 1, section 2, section 2) must fail the hardware check.
    collapsed = F.fix_checksum("SAMSUNG_AC", ext[:7] + ext[14:21] + ext[14:21])
    assert "extended middle section missing" in F.check_device_frame("SAMSUNG_AC", collapsed.hex(), True)
    assert F.check_device_frame("SAMSUNG_AC", ext.hex(), True, "cool", 24) == []


def test_optional_local_lgpl_archive_works_both_present_and_absent(tmp_path):
    missing = tmp_path / "no_such_archive"
    assert F.archived_vectors(missing) is None
    assert cc.load_lgpl_archive(missing) is None
    arch = F.archived_vectors()
    if arch is not None:
        assert len(arch["vectors"]) >= 25
        for proto, src, hx, exp in arch["vectors"]:
            got = F.decode(proto, bytes.fromhex(hx))
            assert got["checksum_ok"], src
            for k, v in exp.items():
                assert got[k] == v, (src, k, got)
            off = F.off_frame(proto, bytes.fromhex(hx))
            assert F.decode(proto, off)["power"] is False


# ============================================================ catalogue for the engine
def test_catalogue_only_lists_protocols_the_engine_drives():
    assert cc.check() == []
    used = {c["protocol"] for e in cc.entries() for c in e["candidates"]}
    assert used == set(cc.ENGINE_PROTOCOLS)
    assert "DAIKIN312" not in used and "KELON168" not in used     # no state class in the pinned release
    for e in cc.entries():
        for c in e["candidates"]:
            if "timer" in c["features"]:
                assert c["protocol"] in {"PANASONIC_AC", "DAIKIN", "FUJITSU_AC", "MIDEA", "GREE"}
            pt = c["protocol"] in cc.POWER_TOGGLE_PROTOCOLS or (c["protocol"], c["model_name"]) in cc.POWER_TOGGLE_MODELS
            assert c["power_toggle"] == pt


def test_climate_bin_carries_the_power_toggle_flag_and_the_header_is_current():
    back = cc.unpack(cc.pack())
    ckp = [c for e in back for c in e["candidates"] if c["protocol"] == "PANASONIC_AC" and c["model"] == 5]
    assert ckp and ckp[0]["power_toggle"]
    assert not any(c["power_toggle"] for e in back for c in e["candidates"] if c["protocol"] == "MITSUBISHI_AC")


# ============================================================ profile schema (PC mirror of hrValidate)
def _engine_profile(**over):
    fam = next(c for e in cc.entries() if e["brand"] == "Panasonic" for c in e["candidates"])
    p = {"schema": 1, "id": "climate_panasonic", "name": "Panasonic heat pump", "class": "climate",
         "transport": "ir", "ir": {"carrier_hz": 37000, "repeat": 1, "aim_variant": 0},
         "climate": {"engine": "axoltek-climate", "engine_version": [1, 0, 0], "protocol": fam["protocol"],
                     "decode_type": fam["decode_type"], "model": fam["model"], "brand": "Panasonic",
                     "label": fam["label"], "temp_min": fam["temp_min"], "temp_max": fam["temp_max"],
                     "caps": fam["caps"], "toggle": fam["toggle"], "power_toggle": fam["power_toggle"]},
         "buttons": [{"key": "power_off", "label": "Off", "code_kind": "discrete_off", "off_verified": True,
                      "tested": True, "code": {"engine": "climate"}}],
         "safety": {"unattended_on": False, "max_on_min": 0, "verified_on_owner_hw": True},
         "provenance": {"source": "axoltek-climate", "licence": "Apache-2.0"}}
    p.update(over)
    return p


def test_engine_profile_validates_and_ships():
    p = _engine_profile()
    assert schema.validate_profile(p) == []
    import jsonschema
    jsonschema.validate(p, schema.load_json_schema())
    assert bundle.ship_decision(p)[0]


def test_engine_code_outside_an_engine_profile_is_refused():
    p = _engine_profile()
    p.pop("climate")
    assert any("engine code" in e for e in schema.validate_profile(p))
    p = _engine_profile(**{"class": "heater"})
    assert any("class must be climate" in e for e in schema.validate_profile(p))
    p = _engine_profile()
    p["climate"]["protocol"] = "DAIKIN312"
    assert any("unknown protocol family" in e for e in schema.validate_profile(p))
    p = _engine_profile()
    p["climate"]["temp_max"] = 35
    assert any("16-31" in e for e in schema.validate_profile(p))


# ============================================================ RPC validators (bridge + GUI)
def test_climate_request_validation():
    assert climate_ui.validate_request({"op": "status"}) == {"op": "status"}
    st = {"power": True, "mode": "heat", "temp_c": 21, "fan": "auto", "off_timer_h": 2}
    assert climate_ui.validate_request({"op": "stage", "id": "climate_panasonic", "state": st})["state"] == st
    assert climate_ui.validate_request({"op": "setup", "brand": "Panasonic"})["brand"] == "Panasonic"
    for bad in ({"op": "send"}, {"op": "stage", "state": st}, {"op": "stage", "id": "X!", "state": st},
                {"op": "stage", "id": "a", "state": {"temp_c": 32}}, {"op": "stage", "id": "a", "state": {"on_timer_h": 1}},
                {"op": "stage", "id": "a", "state": {"off_timer_h": 13}}, {"op": "setup", "brand": "Rinnai"},
                {"op": "setup", "brand": "Nope"}, {"op": "frame", "protocol": "GREE", "model": 1},
                {"op": "status", "extra": 1}):
        with pytest.raises(ValueError):
            climate_ui.validate_request(bad)
    # the browser never gets "frame"; the bridge (acceptance tooling) does
    assert climate_ui.validate_request({"op": "frame", "protocol": "GREE", "model": 1}, allow_frame=True)["model"] == 1


def test_gui_and_bridge_wiring():
    assert "climate" in db.V29_RPC_COMMANDS and "climate" not in db.V29_HTTP_OK_ACTIONS
    assert "climate" in db.V29_SERIAL_ONLY_ACTIONS
    assert gui_server.DEVICE_FEATURE_VALIDATORS["climate"] is gui_server._dv_climate
    with pytest.raises(gui_server.DeviceInputError):
        gui_server._dv_climate({"op": "frame", "protocol": "GREE", "model": 1})
    assert gui_server.rf_transmit_kind("climate", {"op": "stage"}) == "climate"
    assert gui_server.rf_transmit_kind("climate", {"op": "setup"}) == "climate"
    assert gui_server.rf_transmit_kind("climate", {"op": "status"}) == ""
    src = _read(Path(gui_server.__file__))
    assert 'id="d299-clim-status"' in src and "function d299ClimStage()" in src
    stage = src[src.index("async function d299ClimStage()"):src.index("async function d299ClimCancel()")]
    assert "d299ClimPost(" in stage
    post = src[src.index("async function d299ClimPost("):src.index("async function d299ClimSetup()")]
    assert "rfConfirmTransmit(" in post and "rfTxFields(tok)" in post


def test_new_gui_strings_in_every_locale():
    keys = [k for k in CATALOG if k.startswith("home.clim_")]
    assert len(keys) >= 40
    for lang in LOCALES:
        data = json.loads((LOCALE_DIR / f"{lang}.json").read_text(encoding="utf-8"))
        for k in keys:
            assert data.get(k), (lang, k)
            assert set(re.findall(r"\{\w+\}", CATALOG[k])) == set(re.findall(r"\{\w+\}", data[k])), (lang, k)


# ============================================================ docs, version, notices, production rule
def test_tutorial_heat_pump_section_in_every_language():
    for lang in ("en",) + LOCALES:
        t = _read(ROOT / "docs" / "axoltek-tutorial" / lang / "infrared.md")
        s = t[t.index("<!-- feature: ir-heat-pump -->"):t.index("<!-- feature: ir-rooms -->")]
        assert "](../../LEGAL.md)" in s and "IRremoteESP8266" in s and "16-31" in s, lang
        assert len(re.findall(r"^\d+\. ", s, re.M)) == 7, lang


# Old "comes in the next release" / range-test gate wording, per language (v2.9.9 is that release).
_STALE = {
    "en": ("do not open a remote page yet", "in the next release is offered"),
    "de": ("noch keine Fernbedienungsseite", "der nächsten Version wird"),
    "es": ("aún no abren una página", "de la próxima versión solo"),
    "fr": ("n'ouvrent pas encore de page", "de la prochaine version n'est"),
    "it": ("non aprono ancora una pagina", "della prossima versione viene"),
    "ja": ("まだリモコンページを開きません", "次のリリースのヒートポンプ操作"),
    "ko": ("아직 리모컨 페이지를 열지 않지만", "다음 릴리스의 히트펌프 제어"),
    "pt": ("ainda não abrem uma página", "da próxima versão só"),
    "zh-Hans": ("目前还不打开遥控页面", "下一个版本的热泵控制"),
    "zh-Hant": ("目前還不開啟遙控頁面", "下一個版本的熱泵控制"),
}


def test_tutorial_home_remotes_no_longer_promises_a_future_release():
    for lang, stale in _STALE.items():
        t = _read(ROOT / "docs" / "axoltek-tutorial" / lang / "infrared.md")
        s = t[t.index("<!-- feature: ir-home-remotes -->"):t.index("<!-- feature: ir-heat-pump -->")]
        for w in stale:
            assert w not in s, (lang, w)
        assert "Heat pump / AC > Full remote set-up" in s and "Send OFF now" in s, lang


def test_no_personal_context_in_u1_sources():
    paths = [ROOT / "tools/axoltek/home/climate_frames.py", ROOT / "tools/axoltek/home/climate_ui.py"]
    texts = [_read(p) for p in paths]
    tut = _read(ROOT / "docs/axoltek-tutorial/en/infrared.md")
    texts.append(tut[tut.index("<!-- feature: ir-heat-pump -->"):tut.index("<!-- feature: ir-rooms -->")])
    _assert_no_personal_context(texts, ROOT)


def _private_leak_patterns(root):
    """Personal words live only in the maintainer's git-ignored deny-list, never in this file."""
    path = Path(os.environ.get("AXOLTEK_LEAK_PATTERNS_FILE") or (Path(root) / ".local-audit" / "leak-patterns.txt"))
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#") or "\t" not in line:
            continue
        try:
            out.append(re.compile(line.split("\t", 1)[1].strip(), re.I))
        except re.error:
            continue
    return out


_GENERIC_PERSONAL = re.compile(r"\b(owner's|my (?:family|home|house)|@(?:gmail|hotmail|outlook|yahoo)\.com)\b", re.I)


def _assert_no_personal_context(texts, root):
    pats = _private_leak_patterns(root)
    for t in texts:
        assert not _GENERIC_PERSONAL.search(t)
        for rx in pats:
            assert not rx.search(t), "private deny-list pattern matched (value not shown)"
