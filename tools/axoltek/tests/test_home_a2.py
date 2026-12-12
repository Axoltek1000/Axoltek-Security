# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Smart Home Assist release A2 (firmware v2.9.7): acceptance tests from
Smart Home Assist design (Wave A, release A2: IR03, IR09, IR13, IR16-IR21, UX01, HX23
and the IR range measurement C8).

* Menu manifest parity (UX01): Infrared gains "5. Home Remotes" and "6. Rooms" before Back; the IR
  transmit indices are {1, 2, 3, 4, 5} in the firmware, the bridge, the GUI (Python and JS) and the
  acceptance tool; a remote / voice launch of the new rows opens nothing and sends nothing.
* Host model parity (tools/axoltek/home/remote_ui.py == features/home-remote.cpp tables): button
  order, hold-to-repeat keys, big-button defaults, rooms, AV categories, aim variants, harmless keys.
* Press-to-send rules: every send of a remote page, the aim helper and the range test is a physical
  wheel press (RPC select / turn / back refused), hold-to-repeat only while the wheel pin is low,
  < 3 Hz and at most 10 sends, never for heaters / limit classes; the tester never transmits or saves;
  projector "send twice" OFF and the ON cool-down; flashing light keys never sent.
* C8 range test: 10 presses per distance (1 / 3 / 5 m), YES / NO on the device, verdict thresholds,
  the record reaches the report as Info evidence; heat pumps only with their OFF button, heaters never.
* Rooms (IR09): storage-only RPCs, USB serial only, validated room ids in the bridge and the GUI.
* i18n, tutorial, version and changelog.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import gui_server
from axoltek.home import codelib, menu_manifest, remote_ui, schema, txgate
from axoltek.i18n import CATALOG, LOCALE_DIR
from axoltek.rf import acceptance_v29, capture_findings
from axoltek.rf import device_bridge as db

ROOT = Path(__file__).resolve().parents[3]
LOCALES = ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")
TUT = ROOT / "docs" / "axoltek-tutorial"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def _profile(cls="tv", keys=("power", "vol_up", "vol_down", "mute", "ch_up", "ch_down", "input"), **extra):
    btns = [{"key": k, "label": k, "code_kind": codelib.KEY_KIND.get(k, "other"),
             "code": {"proto": "NEC", "bits": 32, "data": "0x20DF10EF"}} for k in keys]
    p = {"schema": 1, "id": "lounge_tv", "name": "Lounge TV", "class": cls, "transport": "ir",
         "ir": {"carrier_hz": 38000, "repeat": 1}, "buttons": btns,
         "provenance": {"source": "builtin", "licence": "Apache-2.0"}}
    p.update(extra)
    return p


# ============================================================================ UX01 menu rows
def test_ir_menu_rows_and_transmit_indices_everywhere():
    assert menu_manifest.check_all() == []
    assert db.SUBMENU_ITEMS[4] == ["1. Capture IR Remote", "2. Universal Remote", "3. Saved Remotes (Play)",
                                   "4. Test Projector IR", "5. Home Remotes", "6. Rooms", "7. [Back to Main]"]
    assert menu_manifest.transmit_table()[4] == (1, 2, 3, 4, 5)          # design 6: IR indices {1,2,3,4,5}
    assert gui_server.RF_TRANSMIT_SUBMENUS[4] == (1, 2, 3, 4, 5)
    assert acceptance_v29.TRANSMIT_ITEMS[4] == (1, 2, 3, 4, 5)
    src = Path(gui_server.__file__).read_text(encoding="utf-8")
    assert "4: [1, 2, 3, 4, 5]," in src                                    # JS AXOLTEK_TRANSMIT_SUBMENUS
    assert '"5. Home Remotes", "6. Rooms", "7. [Back to Main]"]' in src     # JS AXOLTEK_SUBMENUS


# ============================================================================ IR03 / HX23 pages (host model)
def test_full_page_follows_the_pad_order_and_ends_with_options():
    p = _profile(keys=("mute", "power", "num_1", "vol_up", "custom_x", "ok"))
    assert remote_ui.tiles(p, easy=False) == ["power", "vol_up", "mute", "ok", "num_1", "custom_x", remote_ui.OPTIONS]


def test_big_button_page_tv_defaults_custom_keys_and_more():
    p = _profile()
    t = remote_ui.tiles(p, easy=True)
    assert t == ["power", "vol_up", "vol_down", "ch_up", "ch_down", "mute", remote_ui.MORE]
    assert 2 <= len(t) - 1 <= remote_ui.MAX_EASY_KEYS
    own = remote_ui.tiles(_profile(easy_keys=["mute", "power"]), easy=True)
    assert own == ["mute", "power", remote_ui.MORE]
    # an appliance with almost no known keys still gets 2 big buttons
    few = remote_ui.tiles(_profile(cls="other", keys=("btn_1", "btn_2", "btn_3")), easy=True)
    assert few == ["btn_1", "btn_2", remote_ui.MORE]


def test_projector_off_is_always_send_twice():
    p = _profile(cls="projector", keys=("power", "power_off", "input", "screen_down"))
    full = remote_ui.tiles(p, easy=False)
    assert remote_ui.OFF2 in full and "power_off" not in full
    toggle_only = remote_ui.tiles(_profile(cls="projector", keys=("power", "input")), easy=True)
    assert toggle_only[:2] == ["power", remote_ui.OFF2]


def test_projector_power_role_uses_the_code_kind_not_only_the_key_name():
    # v2.9.7 review: an imported projector with non-standard key names keeps the IR18 rules
    p = _profile(cls="projector", keys=("input",))
    p["buttons"] += [{"key": "lamp_off", "label": "Lamp off", "code_kind": "discrete_off",
                      "code": {"proto": "NEC", "bits": 32, "data": "0x1"}},
                     {"key": "lamp_on", "label": "Lamp on", "code_kind": "discrete_on",
                      "code": {"proto": "NEC", "bits": 32, "data": "0x2"}}]
    assert remote_ui.projector_role("lamp_off", "discrete_off") == "off"
    assert remote_ui.projector_role("power", "other") == "toggle"
    assert remote_ui.off2_button(p) == "lamp_off"
    for easy in (False, True):
        t = remote_ui.tiles(p, easy=easy)
        assert "lamp_off" not in t, easy
    assert remote_ui.OFF2 in remote_ui.tiles(p, easy=False)
    assert remote_ui.starts_cool_down(p, "lamp_off")
    assert remote_ui.send_refusal(p, "lamp_on", cool_left_s=30).startswith("Cooling down")
    assert remote_ui.send_refusal(p, "lamp_on", cool_left_s=0) == ""
    assert remote_ui.send_refusal(p, "lamp_off", cool_left_s=30) == ""          # OFF is always allowed
    assert remote_ui.send_refusal(p, "input", cool_left_s=30) == ""
    # a toggle-only projector (built-in epson set): OFF x2 sends the toggle, refused while cooling
    tog = _profile(cls="projector", keys=("power", "input"))
    assert remote_ui.off2_button(tog) == "power"
    assert remote_ui.send_refusal(tog, "power", cool_left_s=10).startswith("Cooling down")


def test_big_button_page_never_draws_more_than_eight_tiles():
    # v2.9.7 review: projector "power" 7th adds Power + OFF x2; the cap is re-applied (7 + MORE)
    keys = ("input", "screen_down", "screen_up", "screen_stop", "menu", "ok", "power")
    p = _profile(cls="projector", keys=keys, easy_keys=list(keys))
    t = remote_ui.tiles(p, easy=True)
    assert len(t) == remote_ui.MAX_EASY_KEYS + 1 and t[-1] == remote_ui.MORE


def test_flashing_light_keys_are_never_tiles():
    p = _profile(cls="light", keys=("power_on", "power_off", "flash", "strobe_fast", "bright_up"))
    for easy in (False, True):
        t = remote_ui.tiles(p, easy=easy)
        assert not any("flash" in k or "strobe" in k for k in t)


def test_hold_to_repeat_cap_rate_and_heater_rule():
    assert remote_ui.hold_sends(0) == 1                    # a click is one send
    assert remote_ui.hold_sends(remote_ui.REPEAT_DELAY_MS - 1) == 1
    assert remote_ui.hold_sends(60_000) == remote_ui.REPEAT_MAX
    assert remote_ui.repeats(_profile(), "vol_up") and not remote_ui.repeats(_profile(), "power")
    for cls in txgate.HEAT_CLASSES + txgate.LIMIT_CLASSES:
        assert not remote_ui.repeats(_profile(cls=cls), "vol_up"), cls
    assert not remote_ui.repeats(_profile(cls="socket", powers="heater"), "vol_up")


# ============================================================================ press-to-send (firmware)


def test_schema_aim_variant_easy_keys_and_room():
    assert schema.validate_profile(_profile(ir={"carrier_hz": 38000, "repeat": 1, "aim_variant": 5})) == []
    assert schema.validate_profile(_profile(ir={"carrier_hz": 38000, "repeat": 1, "aim_variant": 6}))
    assert schema.validate_profile(_profile(ir={"carrier_hz": 38000, "repeat": 1, "aim_variant": True}))
    assert schema.validate_profile(_profile(easy_keys=["power", "mute"])) == []
    assert schema.validate_profile(_profile(easy_keys=["power", "nope"]))
    assert schema.validate_profile(_profile(easy_keys=[{"x": 1}]))
    assert schema.validate_profile(_profile(easy_keys=["power"] * 8))
    assert schema.validate_profile(_profile(room="lounge")) == []
    assert schema.validate_profile(_profile(room="x" * 40))


# ============================================================================ C8 range model and report
def test_range_verdicts_and_targets():
    assert remote_ui.RANGE_DISTANCES_M == (1, 3, 5)
    assert remote_ui.range_verdict(10, 10) == remote_ui.range_verdict(10, 9) == "RELIABLE"
    assert remote_ui.range_verdict(10, 8) == remote_ui.range_verdict(10, 5) == "PARTIAL"
    assert remote_ui.range_verdict(10, 4) == "UNRELIABLE"
    assert remote_ui.range_verdict(9, 9) == "NOT-EVALUATED"                 # stopped before 10 sends
    assert remote_ui.harmless_key(_profile()) == "mute"
    hp = _profile(cls="climate", keys=("off", "heat_21"))
    hp["buttons"][0]["code_kind"] = "discrete_off"
    assert remote_ui.harmless_key(hp) == "off" and remote_ui.range_allowed(hp)
    assert remote_ui.harmless_key(_profile(cls="climate", keys=("heat_21",))) is None
    assert remote_ui.harmless_key(_profile(keys=("power", "power_on"))) is None
    for cls in txgate.HEAT_CLASSES:
        assert not remote_ui.range_allowed(_profile(cls=cls)), cls
    assert not remote_ui.range_allowed(_profile(cls="socket", powers="iron"))


def test_range_record_becomes_info_evidence_and_stopped_is_not_evaluated():
    rec = {"type": "home_range", "id": "a7", "class": "tv", "distance_m": 3, "sends": 10, "reacted": 9,
           "rate_pct": 90, "key": "mute", "aim_variant": 0, "led": "left", "verdict": "RELIABLE",
           "outcome": "DONE", "severity": "Info", "operator_confirmed": True}
    f = capture_findings.analysis_to_finding(rec)
    assert f["severity"] == "Info" and f["evidence_only"] == "true" and f["evaluated"] == ""
    assert "3 m" in f["title"] and "9/10" in f["title"] and "left side" in f["description"]
    stopped = dict(rec, outcome="STOPPED", sends=4, reacted=4, verdict="NOT-EVALUATED")
    g = capture_findings.analysis_to_finding(stopped)
    assert g["evaluated"] == "false" and "not evaluated" in g["title"].lower()
    assert "Infrared range test" in g["title"]


def test_rooms_summary_model():
    rows = [{"room": "lounge"}, {"room": "lounge"}, {"room": ""}, {}]
    assert remote_ui.rooms_summary(rows) == {"rooms": {"lounge": 2}, "no_room": 2}
    assert remote_ui.room_label("kids") == "Kids room" and remote_ui.room_label("") == "No room"


# ============================================================================ bridge / GUI
class _Fake(db.AxoltekDeviceBridge):
    def __init__(self):
        super().__init__("TEST_ONLY")
        self.sent = []

    def send_rpc(self, payload, timeout_ms=0, serial_only=False, keepalive=False, **kw):
        self.sent.append((payload, serial_only))
        return {"status": "ok", "results": [], "rooms": {}, "no_room": 0}


def test_bridge_rooms_and_range_are_serial_only_and_validated():
    for a in ("home_rooms", "home_set_room", "home_range"):
        assert a in db.V29_RPC_COMMANDS and a in db.V29_SERIAL_ONLY_ACTIONS
    b = _Fake()
    assert b._v29_payload("home_set_room", {"id": "lounge_tv", "room": "lounge"}) == \
        {"cmd": "home_set_room", "id": "lounge_tv", "room": "lounge"}
    assert b._v29_payload("home_set_room", {"id": "lounge_tv", "room": ""})["room"] == ""
    for bad in ({"id": "Bad Id", "room": "lounge"}, {"id": "tv", "room": "../x"}, {"id": "tv", "room": "Lounge Room"}):
        with pytest.raises(ValueError):
            b._v29_payload("home_set_room", bad)
    out = b.execute_command("home_range", {})
    assert out["ok"] and all(s for _p, s in b.sent)


def test_gui_rooms_and_range_validators_are_not_transmit_class():
    v = gui_server.DEVICE_FEATURE_VALIDATORS
    assert v["home_set_room"]({"id": "lounge_tv", "room": "Lounge"}) == {"id": "lounge_tv", "room": "lounge"}
    assert v["home_set_room"]({"id": "lounge_tv", "room": ""}) == {"id": "lounge_tv", "room": ""}
    for bad in ({"id": "lounge_tv", "room": "attic"}, {"id": "x y", "room": "lounge"},
                {"id": "lounge_tv", "room": "lounge", "send": True}):
        with pytest.raises(gui_server.DeviceInputError):
            v["home_set_room"](bad)
    assert v["home_rooms"]({}) == {} and v["home_range"]({}) == {}
    for a in ("home_rooms", "home_set_room", "home_range"):
        assert gui_server.rf_transmit_kind(a, {}) == ""
    src = Path(gui_server.__file__).read_text(encoding="utf-8")
    js_rooms = re.findall(r'\["([a-z]*)", "home\.room_[a-z]+", "[^"]+"\]', src)
    assert tuple(js_rooms) == ("",) + remote_ui.ROOM_IDS
    # v2.9.7 review: a refused room change puts the previous value back in the dropdown
    assert "return !!d;" in src[src.index("async function d297SetRoom("):]
    assert 'else room.value = room.dataset.prev || "";' in src
    assert "if (ok) room.dataset.prev = room.value;" in src


def test_a2_strings_in_every_locale():
    keys = [k for k in CATALOG if k.startswith(("home.room", "home.range"))]
    assert len(keys) >= 18
    for lang in LOCALES:
        data = json.loads((Path(LOCALE_DIR) / f"{lang}.json").read_text(encoding="utf-8"))
        for k in keys:
            assert data.get(k), (lang, k)
            assert set(re.findall(r"\{\w+\}", CATALOG[k])) == set(re.findall(r"\{\w+\}", data[k])), (lang, k)


# ============================================================================ codelib (IR17-IR20)
def test_codelib_a2_keys_are_appended_and_stb_sets_are_safe():
    assert codelib.KEYS[:26] == ("power", "power_on", "power_off", "vol_up", "vol_down", "mute", "input", "ch_up",
                                 "ch_down", "up", "down", "left", "right", "ok", "back", "menu", "home", "play",
                                 "pause", "stop", "bright_up", "bright_down", "red", "green", "blue", "white")
    assert "stb" in codelib.FIND_CLASSES
    stb = codelib.candidates("stb")
    assert {s["id"] for s in stb} >= {"roku_stb_1", "mce_stb_1"}
    for s in stb:
        assert s["test"] not in remote_ui.POWER_KEYS                    # the Find-my-code test key never powers
    sam = codelib.set_to_profile("samsung_tv_1", "tv_samsung")
    keys = {b["key"] for b in sam["buttons"]}
    assert {"num_1", "num_0", "play", "pause", "guide", "info"} <= keys     # IR03 full remote
    assert schema.validate_profile(sam) == []
    mce = codelib.set_to_profile("mce_stb_1", "kodi")
    assert mce["buttons"][0]["code"]["proto"].startswith("RC6") and schema.validate_profile(mce) == []


# ============================================================================ tutorial / version
def test_tutorial_documents_the_new_rows_in_every_language():
    shots = json.loads(_read(TUT / "images" / "SHOTLIST.json"))["shots"]
    by_file = {s["file"]: s for s in shots}
    for f, sub in (("ir-home-remotes-menu.png", 4), ("ir-rooms-menu.png", 5)):
        st = [x for x in by_file[f]["steps"] if x.get("rpc") == "ui_goto"][0]
        assert (st["menu"], st["sub"], st["run"]) == (4, sub, False)
    for lang in gui_server.DEVICE_GUIDE_LANGS:
        t = _read(TUT / lang / "infrared.md")
        assert "<!-- feature: ir-home-remotes -->" in t and "<!-- feature: ir-rooms -->" in t, lang
        assert "`5. [IR] Infrared` > `5. Home Remotes`" in t and "`5. [IR] Infrared` > `6. Rooms`" in t, lang
        assert t.index("feature: ir-home-files") < t.index("feature: ir-home-remotes") < t.index("feature: ir-saved")


