# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Built-in "essentials" code library and Find-my-code candidates.

The device needs a code set for "Find my code" with no PC and no SD card, so the device carries a
compact copy of this table (the device firmware is proprietary, unpublished and not covered
by the Apache License 2.0).

Provenance: every entry below is Axoltek's own compilation of (protocol,
address, command) values from public protocol references (IRremote / LIRC protocol notes, the
device makers' published key maps as reproduced in those notes). No Flipper firmware asset
(GPL-3.0), no Flipper-IRDB file and no IRDB (probonopd) data is copied, so the table ships under
the project licence with provenance "builtin". The first subset (device v2.9.6) covers the most common TV brand first
(Samsung) and the most common NZ TV brands; more sets arrive from GUI imports. Device v2.9.7
appends number / media / guide keys (full remotes) and the set-top box / media class
(Roku player, Windows Media Center RC6-6-32 for Kodi / HTPC). Key ids are append-only.

Safety: there is NO set for any heat-class, limit or security class. Find-my-code
only ever offers classes in FIND_CLASSES, and the device refuses any other class too.
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional

from . import ircodes, txgate

ROOT = Path(__file__).resolve().parents[3]

# Key ids (index = id in the device table). Order is part of the device format: append only.
KEYS = ("power", "power_on", "power_off", "vol_up", "vol_down", "mute", "input", "ch_up", "ch_down",
        "up", "down", "left", "right", "ok", "back", "menu", "home", "play", "pause", "stop",
        "bright_up", "bright_down", "red", "green", "blue", "white",
        # v2.9.7 A2 (IR03 / IR17-IR20): full daily-use remotes. Appended, so stored ids never shift.
        "num_1", "num_2", "num_3", "num_4", "num_5", "num_6", "num_7", "num_8", "num_9", "num_0",
        "rewind", "ffwd", "record", "info", "guide", "exit", "sound_mode", "screen_up", "screen_down",
        "screen_stop",
        # v2.9.8 R1: fan / purifier / light keys of the categorised universal library. Appended.
        "speed_up", "speed_down", "fan_low", "fan_mid", "fan_high", "oscillate", "timer", "mode",
        "swing", "night", "warmer", "cooler")
EXTRA_KEYS = KEYS[46:]   # the v2.9.8 append (libcatalog.EXTRA_KEYS)
KEY_LABELS = {"power": "Power", "power_on": "Power on", "power_off": "Power off", "vol_up": "Vol +",
              "vol_down": "Vol -", "mute": "Mute", "input": "Input", "ch_up": "Ch +", "ch_down": "Ch -",
              "up": "Up", "down": "Down", "left": "Left", "right": "Right", "ok": "OK", "back": "Back",
              "menu": "Menu", "home": "Home", "play": "Play", "pause": "Pause", "stop": "Stop",
              "bright_up": "Bright +", "bright_down": "Bright -", "red": "Red", "green": "Green",
              "blue": "Blue", "white": "White",
              "num_1": "1", "num_2": "2", "num_3": "3", "num_4": "4", "num_5": "5", "num_6": "6",
              "num_7": "7", "num_8": "8", "num_9": "9", "num_0": "0", "rewind": "Rewind", "ffwd": "Fast fwd",
              "record": "Record", "info": "Info", "guide": "Guide", "exit": "Exit", "sound_mode": "Sound mode",
              "screen_up": "Screen up", "screen_down": "Screen down", "screen_stop": "Screen stop",
              "speed_up": "Speed +", "speed_down": "Speed -", "fan_low": "Fan low", "fan_mid": "Fan mid",
              "fan_high": "Fan high", "oscillate": "Oscillate", "timer": "Timer", "mode": "Mode", "swing": "Swing",
              "night": "Night", "warmer": "Warmer", "cooler": "Cooler"}
# code_kind per key (design 3.2): discrete ON / OFF, toggle, other.
KEY_KIND = {"power": "toggle", "power_on": "discrete_on", "power_off": "discrete_off"}
KIND_IDS = {"other": 0, "discrete_on": 1, "discrete_off": 2, "toggle": 3}   # same ids as the device

FIND_CLASSES = ("tv", "projector", "stb", "light")
CLASS_LABELS = {"tv": "TV", "projector": "Projector", "stb": "Set-top box / media", "light": "LED light"}

# v2.9.7 A2: number / media keys of the sets below (command per key), from the same public protocol
# references as the A1 table.
_SAMSUNG_MORE = dict(num_1=0x04, num_2=0x05, num_3=0x06, num_4=0x08, num_5=0x09, num_6=0x0A, num_7=0x0C,
                     num_8=0x0D, num_9=0x0E, num_0=0x11, play=0x47, pause=0x4A, stop=0x46, rewind=0x45,
                     ffwd=0x48, record=0x49, info=0x1F, guide=0x4F, exit=0x2D)
_LG_MORE = dict(num_1=0x11, num_2=0x12, num_3=0x13, num_4=0x14, num_5=0x15, num_6=0x16, num_7=0x17,
                num_8=0x18, num_9=0x19, num_0=0x10, play=0xB0, pause=0xBA, stop=0xB1, rewind=0x8F, ffwd=0x8E,
                info=0xAA, guide=0xA9, exit=0x5B)
_SONY_MORE = dict(num_1=0, num_2=1, num_3=2, num_4=3, num_5=4, num_6=5, num_7=6, num_8=7, num_9=8, num_0=9,
                  info=58)
# Windows Media Center (RC6-6-32, customer 0x800F) as used by Kodi / HTPC receivers (IR20).
_MCE = dict(power=0x040C, vol_up=0x0410, vol_down=0x0411, mute=0x040E, ch_up=0x0412, ch_down=0x0413,
            up=0x041E, down=0x041F, left=0x0420, right=0x0421, ok=0x0422, back=0x0423, menu=0x0424,
            home=0x040D, play=0x0416, pause=0x0418, stop=0x0419, rewind=0x0415, ffwd=0x0414, record=0x0417,
            info=0x040F, guide=0x0426, num_0=0x0400, num_1=0x0401, num_2=0x0402, num_3=0x0403, num_4=0x0404,
            num_5=0x0405, num_6=0x0406, num_7=0x0407, num_8=0x0408, num_9=0x0409)

_TV_NEC_LG = dict(power=0x08, power_on=0xC4, power_off=0xC5, vol_up=0x02, vol_down=0x03, mute=0x09,
                  input=0x0B, ch_up=0x00, ch_down=0x01, up=0x40, down=0x41, left=0x07, right=0x06,
                  ok=0x44, back=0x28, menu=0x43, home=0x7C)

# (id, class, brand, label, protocol, address, {key: command}, test key)
SETS: List[Dict] = [
    dict(id="samsung_tv_1", cls="tv", brand="Samsung", label="Samsung TV (Samsung32)", proto="Samsung32",
         address=0x07, test="power",
         keys=dict(power=0x02, power_off=0x98, power_on=0x99, vol_up=0x07, vol_down=0x0B, mute=0x0F,
                   input=0x01, ch_up=0x12, ch_down=0x10, up=0x60, down=0x61, left=0x65, right=0x62,
                   ok=0x68, back=0x58, menu=0x1A, home=0x79, **_SAMSUNG_MORE)),
    dict(id="lg_tv_1", cls="tv", brand="LG", label="LG TV (NEC 0x04)", proto="NEC", address=0x04,
         test="power", keys=dict(_TV_NEC_LG, **_LG_MORE)),
    dict(id="sony_tv_1", cls="tv", brand="Sony", label="Sony TV (SIRC12)", proto="Sony", address=0x01,
         test="power",
         keys=dict(power=21, power_on=46, power_off=47, vol_up=18, vol_down=19, mute=20, input=37,
                   ch_up=16, ch_down=17, up=116, down=117, left=52, right=51, ok=101, home=96, **_SONY_MORE)),
    dict(id="panasonic_tv_1", cls="tv", brand="Panasonic", label="Panasonic TV (Kaseikyo)",
         proto="Kaseikyo48", address=0x008, test="power",
         keys=dict(power=0x3D, vol_up=0x20, vol_down=0x21, mute=0x32, input=0x05, ch_up=0x34, ch_down=0x35)),
    dict(id="philips_tv_rc5", cls="tv", brand="Philips", label="Philips TV (RC5)", proto="RC5", address=0x00,
         test="power", keys=dict(power=12, vol_up=16, vol_down=17, mute=13, ch_up=32, ch_down=33)),
    dict(id="philips_tv_rc6", cls="tv", brand="Philips", label="Philips TV (RC6)", proto="RC6", address=0x00,
         test="power", keys=dict(power=0x0C, vol_up=0x10, vol_down=0x11, mute=0x0D, ch_up=0x20, ch_down=0x21)),
    dict(id="toshiba_tv_1", cls="tv", brand="Toshiba", label="Toshiba TV (NEC 0x40)", proto="NEC", address=0x40,
         test="power",
         keys=dict(power=0x12, vol_up=0x1A, vol_down=0x1E, mute=0x10, input=0x0F, ch_up=0x1B, ch_down=0x1F)),
    dict(id="roku_tv_1", cls="tv", brand="TCL / Hisense (Roku)", label="Roku TV (NEC 0xC7EA)", proto="NEC",
         address=0xC7EA, test="power",
         keys=dict(power=0x17, vol_up=0x0F, vol_down=0x10, mute=0x20, home=0x03, up=0x19, down=0x33,
                   left=0x1E, right=0x2D, ok=0x2A, back=0x66)),
    dict(id="sharp_tv_1", cls="tv", brand="Sharp", label="Sharp TV (Sharp)", proto="Sharp", address=0x01,
         test="power", keys=dict(power=0x16)),
    dict(id="jvc_tv_1", cls="tv", brand="JVC", label="JVC TV (JVC)", proto="JVC", address=0x03,
         test="power", keys=dict(power=0x17)),
    dict(id="epson_proj_1", cls="projector", brand="Epson", label="Epson projector NEC 5583", proto="NEC",
         address=0x5583, test="power", keys=dict(power=0x90)),
    # v2.9.7 A2 (IR19 / IR20): set-top boxes and media players. The test key never switches power.
    dict(id="roku_stb_1", cls="stb", brand="Roku player", label="Roku player (NEC 0xC7EA)", proto="NEC",
         address=0xC7EA, test="home",
         keys=dict(home=0x03, up=0x19, down=0x33, left=0x1E, right=0x2D, ok=0x2A, back=0x66, play=0x4C,
                   rewind=0x34, ffwd=0x55)),
    dict(id="mce_stb_1", cls="stb", brand="Windows MCE / Kodi", label="Windows MCE / Kodi (RC6)",
         proto="RC6-32", address=0x800F, test="info", keys=_MCE),
    dict(id="led24_light_1", cls="light", brand="24-key LED strip", label="24-key RGB LED (NEC 0xEF00)",
         proto="NEC", address=0xEF00, test="power_on",
         keys=dict(power_on=0x03, power_off=0x02, bright_up=0x00, bright_down=0x01, red=0x04, green=0x05,
                   blue=0x06, white=0x07)),
]


def _checked() -> None:
    ids = set()
    for s in SETS:
        assert s["id"] not in ids, s["id"]
        ids.add(s["id"])
        assert s["cls"] in FIND_CLASSES, s["cls"]
        assert s["cls"] not in txgate.HEAT_CLASSES + txgate.LIMIT_CLASSES + txgate.BANNED_CLASSES
        assert s["test"] in s["keys"], s["id"]
        assert len(s["label"]) <= 27, s["id"]   # v2.9.6 review: one 27-character device line
        for k in s["keys"]:
            assert k in KEYS, k


_checked()


def key_code(s: Dict, key: str) -> Dict:
    p, bits, data = ircodes.encode(s["proto"], s["address"], s["keys"][key])
    return {"proto": p, "bits": bits, "data": "0x%X" % data}


def classes() -> List[Dict]:
    """[{class, label, brands: [...], sets: n}] in table order (GUI picker / device find_code list)."""
    out = []
    for c in FIND_CLASSES:
        brands: List[str] = []
        n = 0
        for s in SETS:
            if s["cls"] == c:
                n += 1
                if s["brand"] not in brands:
                    brands.append(s["brand"])
        out.append({"class": c, "label": CLASS_LABELS[c], "brands": brands, "sets": n})
    return out


def candidates(cls: str, brand: str = "") -> List[Dict]:
    """Find-my-code candidates in the device's order: the brand's sets, or every set of the class
    when no brand is given ("I don't know the brand"). G-HEAT / limit / security classes: none."""
    if cls not in FIND_CLASSES:
        return []
    return [s for s in SETS if s["cls"] == cls and (not brand or s["brand"] == brand)]


def set_to_profile(set_id: str, profile_id: str, name: str = "", room: str = "") -> Dict:
    """The profile the device writes when Find-my-code is answered YES (Python mirror)."""
    s = next(x for x in SETS if x["id"] == set_id)
    buttons = []
    for k in KEYS:
        if k in s["keys"]:
            b = {"key": k, "label": KEY_LABELS[k], "code_kind": KEY_KIND.get(k, "other"), "code": key_code(s, k)}
            buttons.append(b)
    p = {"schema": 1, "id": profile_id, "name": (name or s["label"])[:32], "class": s["cls"], "transport": "ir",
         "ir": {"carrier_hz": ircodes.PROTOCOLS[ircodes.canonical(s["proto"])][2], "repeat": 1, "aim_variant": 0},
         "buttons": buttons,
         "safety": {"unattended_on": False, "max_on_min": 0, "verified_on_owner_hw": True},
         "provenance": {"source": "builtin", "licence": "Apache-2.0", "set": s["id"]}}
    if room:
        p["room"] = room
    return p


# ---- header generator --------------------------------------------------------------------------
def _c_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def fallback_blob() -> bytes:
    """The built-in sets as an AXLB v1 library (libpack.py): the device's compiled-in fallback when the
    big library table fails its CRC check."""
    from . import libcatalog, libpack   # local: libcatalog imports this module
    return libpack.pack(libcatalog.from_builtin())

