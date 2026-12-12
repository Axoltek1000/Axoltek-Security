# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Daily-use remote model (device v2.9.7): the host mirror of the device remote pages.

The device draws a full-screen button grid per appliance, a large-button page, groups remotes by
room and type, and runs the aim helper and the IR range test. This module holds the SAME tables and
rules so the GUI can show rooms / range results and the tests can check the device tables against
this model.

Safety rules mirrored here:
  * every send is one physical wheel press; hold-to-repeat only while the wheel is held, at most
    REPEAT_MAX sends per hold, one every REPEAT_EVERY_MS (< 3 Hz), never for heat / limit classes;
  * projector OFF is sent twice (PROJ_OFF_GAP_MS apart) and ON / toggle is refused for PROJ_COOL_MS
    after it; the power role comes from the code_kind first, then the key name, and the same
    pre-send rules apply to every send path (remote page, hold-to-repeat, the button list);
  * light keys named *flash* / *strobe* are never sent;
  * the range test is 10 presses per distance, each answered YES / NO on the device; a heat pump is
    tested with its learned discrete OFF button only, heaters not at all.
Pure Python, no I/O.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Tuple

from . import txgate

REPEAT_MAX = 10
REPEAT_DELAY_MS = 500
REPEAT_EVERY_MS = 350
PROJ_COOL_MS = 90000
PROJ_OFF_GAP_MS = 1500
RANGE_SENDS = 10
RANGE_DISTANCES_M = (1, 3, 5)
RANGE_KEEP = 12
MAX_EASY_KEYS = 7
MAX_AIM_VARIANT = 5

# (key, tile label, big label, repeat, power) in the order of the full remote page.
PAD_KEYS: Tuple[Tuple[str, str, str, bool, bool], ...] = (
    ("power", "Power", "POWER", False, True), ("power_on", "On", "ON", False, True),
    ("power_off", "Off", "OFF", False, True), ("vol_up", "Vol +", "VOL +", True, False),
    ("vol_down", "Vol -", "VOL -", True, False), ("mute", "Mute", "MUTE", False, False),
    ("ch_up", "Ch +", "CH +", True, False), ("ch_down", "Ch -", "CH -", True, False),
    ("input", "Input", "INPUT", False, False), ("sound_mode", "Sound", "SOUND", False, False),
    ("home", "Home", "HOME", False, False), ("menu", "Menu", "MENU", False, False),
    ("up", "Up", "UP", True, False), ("down", "Down", "DOWN", True, False), ("left", "Left", "LEFT", True, False),
    ("right", "Right", "RIGHT", True, False), ("ok", "OK", "OK", False, False), ("back", "Back", "BACK", False, False),
    ("info", "Info", "INFO", False, False), ("guide", "Guide", "GUIDE", False, False), ("exit", "Exit", "EXIT", False, False),
    ("num_1", "1", "1", False, False), ("num_2", "2", "2", False, False), ("num_3", "3", "3", False, False),
    ("num_4", "4", "4", False, False), ("num_5", "5", "5", False, False), ("num_6", "6", "6", False, False),
    ("num_7", "7", "7", False, False), ("num_8", "8", "8", False, False), ("num_9", "9", "9", False, False),
    ("num_0", "0", "0", False, False),
    ("play", "Play", "PLAY", False, False), ("pause", "Pause", "PAUSE", False, False), ("stop", "Stop", "STOP", False, False),
    ("rewind", "Rew", "REW", False, False), ("ffwd", "FFwd", "FFWD", False, False), ("record", "Rec", "REC", False, False),
    ("screen_down", "Scr down", "SCR DN", False, False), ("screen_up", "Scr up", "SCR UP", False, False),
    ("screen_stop", "Scr stop", "SCR ST", False, False),
    ("bright_up", "Bright +", "BRIGHT", True, False), ("bright_down", "Bright -", "DIM", True, False),
    ("red", "Red", "RED", False, False), ("green", "Green", "GREEN", False, False), ("blue", "Blue", "BLUE", False, False),
    ("white", "White", "WHITE", False, False),
    ("speed", "Speed", "SPEED", False, False), ("oscillate", "Swing", "SWING", False, False),
    ("timer", "Timer", "TIMER", False, False),
    ("temp_up", "Temp +", "TEMP +", False, False), ("temp_down", "Temp -", "TEMP -", False, False),
    # v2.9.8 R1: fan / purifier / light keys of the universal library.
    ("speed_up", "Speed +", "SPEED+", False, False), ("speed_down", "Speed -", "SPEED-", False, False),
    ("fan_low", "Fan low", "LOW", False, False), ("fan_mid", "Fan mid", "MID", False, False),
    ("fan_high", "Fan high", "HIGH", False, False), ("mode", "Mode", "MODE", False, False),
    ("swing", "Louvre", "LOUVRE", False, False), ("night", "Night", "NIGHT", False, False),
    ("warmer", "Warmer", "WARMER", False, False), ("cooler", "Cooler", "COOLER", False, False),
)
PAD_ORDER = tuple(k[0] for k in PAD_KEYS)
REPEAT_KEYS = frozenset(k[0] for k in PAD_KEYS if k[3])
POWER_KEYS = frozenset(k[0] for k in PAD_KEYS if k[4])

EASY_DEFAULTS: Dict[str, Tuple[str, ...]] = {
    "tv": ("power", "vol_up", "vol_down", "ch_up", "ch_down", "mute"),
    "av": ("power", "vol_up", "vol_down", "mute", "input", "play"),
    "projector": ("power", "power_off", "input", "screen_down", "screen_up"),
    "stb": ("power", "ch_up", "ch_down", "ok", "back", "play"),
    "light": ("power_on", "power_off", "bright_up", "bright_down", "white"),
    "fan": ("power", "speed", "oscillate", "timer"),
    "heater": ("power_off", "power_on", "temp_up", "temp_down"),
}

ROOMS: Tuple[Tuple[str, str], ...] = (("lounge", "Lounge"), ("bedroom", "Bedroom"), ("kids", "Kids room"),
                                      ("garage", "Garage"), ("kitchen", "Kitchen"), ("dining", "Dining room"),
                                      ("office", "Office"), ("outdoor", "Outdoor"))
ROOM_IDS = tuple(r[0] for r in ROOMS)

CATEGORIES: Tuple[Tuple[str, str], ...] = (("tv", "TV"), ("av", "Sound / AV / players"),
                                           ("projector", "Projector / screen"), ("stb", "Set-top box / media"),
                                           ("light", "Lights"), ("fan", "Fans"), ("heater", "Heaters"),
                                           ("climate", "Heat pumps / AC"), ("other", "Other"))

AIM_VARIANTS = ("As learned", "Send 2x (repeat)", "Send 3x (repeat)", "Carrier 38 kHz", "Carrier 36 kHz",
                "Carrier 40 kHz")
HARMLESS_KEYS = ("mute", "info", "vol_up", "ok", "bright_up", "ch_up", "menu", "home")

OFF2 = "__off_x2__"        # projector "send twice" OFF tile
MORE = "__more__"          # large-button page: switch to the full page
OPTIONS = "__options__"    # full page: options list


def key_flashing(key: str) -> bool:
    return "flash" in key or "strobe" in key


def heat_like(cls: str, powers: str = "") -> bool:
    return any(c in txgate.HEAT_CLASSES or c in txgate.LIMIT_CLASSES for c in (cls, powers) if c)


def room_label(room: Optional[str]) -> str:
    if not room:
        return "No room"
    return dict(ROOMS).get(room, room[:24])


def _add(tiles: List[str], v: str) -> None:
    if v not in tiles and len(tiles) < 67:
        tiles.append(v)


def projector_role(key: str, code_kind: str = "other") -> Optional[str]:
    """IR18 power role of a projector button ("on" / "off" / "toggle" / None). The code_kind wins
    (an imported projector may name its buttons "lamp_on" / "lamp_off"); standard names are the
    fallback (device hrProjRole)."""
    if code_kind == "discrete_off":
        return "off"
    if code_kind == "discrete_on":
        return "on"
    if code_kind == "toggle":
        return "toggle"
    return {"power_off": "off", "power_on": "on", "power": "toggle"}.get(key)


def off2_button(profile: Dict) -> Optional[str]:
    """The key the projector OFF x2 tile sends: a discrete OFF (power_off first), else the "power"
    toggle; None when there is none (device hrProjOffButton)."""
    off = tog = None
    for b in profile.get("buttons", []):
        k, role = b.get("key", ""), projector_role(b.get("key", ""), b.get("code_kind", "other"))
        if role == "off" and not key_flashing(k) and (off is None or (k == "power_off" and off != "power_off")):
            off = k
        if tog is None and k == "power" and role == "toggle":
            tog = k
    return off if off is not None else tog


def send_refusal(profile: Dict, key: str, cool_left_s: int = 0) -> str:
    """Why the device refuses to send `key` now ("" = it may send): flashing / strobe keys never,
    a projector ON or toggle while the cool-down runs (device hrPreSend, every send path)."""
    if key_flashing(key):
        return "Flashing modes: never sent"
    if profile.get("class") == "projector" and cool_left_s > 0:
        kind = next((b.get("code_kind", "other") for b in profile.get("buttons", []) if b.get("key") == key), "other")
        if projector_role(key, kind) in ("on", "toggle"):
            return f"Cooling down: wait {cool_left_s} s"
    return ""


def starts_cool_down(profile: Dict, key: str) -> bool:
    """A successful send of `key` starts the projector cool-down (any discrete OFF)."""
    if profile.get("class") != "projector":
        return False
    kind = next((b.get("code_kind", "other") for b in profile.get("buttons", []) if b.get("key") == key), "other")
    return projector_role(key, kind) == "off"


def _add_key(profile: Dict, cls: str, key: str, tiles: List[str]) -> None:
    btns = {b.get("key", ""): b for b in reversed(profile.get("buttons", []))}
    if key not in btns or key_flashing(key):
        return
    proj = cls == "projector"
    if proj and projector_role(key, btns[key].get("code_kind", "other")) == "off":
        _add(tiles, OFF2)
        return
    _add(tiles, key)
    if proj and off2_button(profile) == key:
        _add(tiles, OFF2)


def tiles(profile: Dict, easy: bool) -> List[str]:
    """The tiles of the device remote page, in order (button keys or OFF2 / MORE / OPTIONS)."""
    btns = profile.get("buttons", [])
    keys = [b.get("key", "") for b in btns]
    cls = profile.get("class", "other")
    out: List[str] = []
    if easy:
        own = profile.get("easy_keys")
        for k in (own if isinstance(own, list) else EASY_DEFAULTS.get(cls, ())):
            if len(out) < MAX_EASY_KEYS:
                _add_key(profile, cls, k, out)
        del out[MAX_EASY_KEYS:]          # one key can add two tiles (projector Power + OFF x2)
        for k in PAD_ORDER:
            if len(out) >= 2:
                break
            _add_key(profile, cls, k, out)
        for k in keys:
            if len(out) >= 2:
                break
            _add_key(profile, cls, k, out)
        _add(out, MORE)
        return out
    for k in PAD_ORDER:
        _add_key(profile, cls, k, out)
    for b in btns[:64]:
        k = b.get("key", "")
        if key_flashing(k):
            continue
        if cls == "projector" and projector_role(k, b.get("code_kind", "other")) == "off":
            _add(out, OFF2)          # any projector OFF is the Off x2 tile
            continue
        _add(out, k)
    _add(out, OPTIONS)
    return out


def repeats(profile: Dict, key: str) -> bool:
    """Hold-to-repeat allowed for this key (never for heaters / limit classes, never a power key)."""
    return key in REPEAT_KEYS and not heat_like(profile.get("class", ""), profile.get("powers", "") or "")


def hold_sends(hold_ms: int) -> int:
    """Sends of one held press of `hold_ms` (the press itself, then repeats < 3 Hz, capped)."""
    if hold_ms < 0:
        return 0
    n = 1
    if hold_ms >= REPEAT_DELAY_MS:
        n += 1 + (hold_ms - REPEAT_DELAY_MS) // REPEAT_EVERY_MS
    return min(n, REPEAT_MAX)


def harmless_key(profile: Dict) -> Optional[str]:
    """The test key of the aim helper / range test: a heat pump's verified-or-not discrete OFF, else
    the first harmless key, else the first non-power, non-toggle key; None when there is none."""
    btns = profile.get("buttons", [])
    if profile.get("class") == "climate":
        return next((b["key"] for b in btns if b.get("code_kind") == "discrete_off"), None)
    keys = [b.get("key") for b in btns]
    for k in HARMLESS_KEYS:
        if k in keys:
            return k
    for b in btns:
        k = b.get("key", "")
        if k not in POWER_KEYS and b.get("code_kind", "other") not in ("toggle", "discrete_on") and not key_flashing(k):
            return k
    return None


def range_allowed(profile: Dict) -> bool:
    cls = profile.get("class", "")
    return not heat_like(cls, profile.get("powers", "") or "") and cls not in txgate.BANNED_CLASSES


def range_verdict(sends: int, reacted: int) -> str:
    if sends < RANGE_SENDS:
        return "NOT-EVALUATED"
    if reacted * 10 >= sends * 9:
        return "RELIABLE"
    if reacted * 2 >= sends:
        return "PARTIAL"
    return "UNRELIABLE"


def apply_aim(frames: int, period_ms: int, carrier_hz: int, variant: int) -> Tuple[int, int, int]:
    """(frames, period_ms, carrier_hz) after the IR16 aim variant (device hrApplyAim)."""
    if variant in (1, 2):
        frames = min(max(1, min(frames, 6)) * (variant + 1), 6)
        period_ms = period_ms or 110
    elif variant == 3:
        carrier_hz = 38000
    elif variant == 4:
        carrier_hz = 36000
    elif variant == 5:
        carrier_hz = 40000
    return frames, period_ms, carrier_hz


def rooms_summary(index_rows: Iterable[Dict]) -> Dict:
    """{rooms: {room: n}, no_room: n} like the device home_rooms RPC."""
    out: Dict[str, int] = {}
    none = 0
    for r in index_rows:
        room = r.get("room") or ""
        if not room:
            none += 1
        else:
            out[room] = out.get(room, 0) + 1
    return {"rooms": out, "no_room": none}
