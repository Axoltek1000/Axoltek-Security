# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Heat pump / AC state frame codec (device v2.9.9): a PC-side model of the state bytes the on-device
climate engine sends for the top ten brands.

Provenance (accurate statement, legal counsel review pending): the protocol tables (frame lengths,
field positions, mode values, discrete-OFF commands) and checksum facts are retained because the
frames must match what real units accept; comments, identifiers and test vectors derived from the
LGPL-2.1 IRremoteESP8266 library were removed. This is not a clean-room claim.

What is modelled per protocol: power, mode, set-point (C) and the checksum, plus the protocol's
discrete OFF form. That is what the safety rules enforce:
  * every OFF frame the engine can produce decodes as OFF (``off_frame`` + ``decode``);
  * an ON frame carries the mode and set-point the user chose, within 16-31 C;
  * every frame has a valid checksum (a unit ignores a frame with a bad one).

``VECTORS``, ``OFF_PAIRS`` and ``ENCODE_PAIRS`` are synthesized by this module's own encoder (no
copied third-party test vectors), so they only prove self-consistency. Independent regression
fixtures (literal bytes recorded from the pre-migration encoder) live in
``tests/fixtures/home_climate_frames_regression.json``. When a maintainer has the optional local
gitignored ``firmware/irremote_lgpl_archive/`` directory present, ``archived_vectors()`` can load
those local reference vectors for hardware acceptance checks.

This module never transmits and imports nothing from the firmware.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .climate_catalog import clamp_range

ARCHIVE_DIR = Path(__file__).resolve().parents[3] / "firmware" / "irremote_lgpl_archive"

MODES = ("auto", "cool", "heat", "dry", "fan_only")

# protocol -> {mode name: wire mode value}
_MODE_RAW: Dict[str, Dict[str, int]] = {
    "PANASONIC_AC": {"auto": 0, "dry": 2, "cool": 3, "heat": 4, "fan_only": 6},
    "MITSUBISHI_AC": {"auto": 4, "cool": 3, "dry": 2, "heat": 1, "fan_only": 7},
    "DAIKIN": {"auto": 0, "dry": 2, "cool": 3, "heat": 4, "fan_only": 6},
    "FUJITSU_AC": {"auto": 0, "cool": 1, "dry": 2, "fan_only": 3, "heat": 4},
    "LG2": {"cool": 0, "dry": 1, "fan_only": 2, "auto": 3, "heat": 4},
    "SAMSUNG_AC": {"auto": 0, "cool": 1, "dry": 2, "fan_only": 3, "heat": 4},
    "TOSHIBA_AC": {"auto": 0, "cool": 1, "dry": 2, "heat": 3, "fan_only": 4},
    "HITACHI_AC424": {"fan_only": 1, "cool": 3, "dry": 5, "heat": 6},
    "MIDEA": {"cool": 0, "dry": 1, "auto": 2, "heat": 3, "fan_only": 4},
    "GREE": {"auto": 0, "cool": 1, "dry": 2, "fan_only": 3, "heat": 4},
}
BRAND_PROTOCOL = {
    "Panasonic": "PANASONIC_AC",
    "Mitsubishi Electric": "MITSUBISHI_AC",
    "Daikin": "DAIKIN",
    "Fujitsu": "FUJITSU_AC",
    "LG": "LG2",
    "Samsung": "SAMSUNG_AC",
    "Toshiba": "TOSHIBA_AC",
    "Hitachi": "HITACHI_AC424",
    "Midea": "MIDEA",
    "Gree": "GREE",
}
INT_PROTOCOLS = {"LG2": 28, "MIDEA": 48}         # integer-state protocols: bits (bytes are little-endian)
FRAME_LENGTHS = {
    "PANASONIC_AC": 27,
    "MITSUBISHI_AC": 18,
    "DAIKIN": 35,
    "FUJITSU_AC": 16,
    "LG2": 4,
    "SAMSUNG_AC": 14,
    "TOSHIBA_AC": 9,
    "HITACHI_AC424": 53,
    "MIDEA": 6,
    "GREE": 8,
}
LG_OFF_COMMAND = 0x88C0051                       # LG 28-bit discrete power-off wire command
FUJITSU_CMD_TURN_OFF = 0x02                      # Fujitsu short power-off command byte
TOSHIBA_MODE_OFF = 7                             # Toshiba wire mode value for discrete power-off
HITACHI424_BUTTON_POWER_MODE = 0x13              # Hitachi 424-bit power/mode key code byte
MIDEA_MIN_F = 62                                 # Midea native Fahrenheit base offset
MIDEA_MIN_C = 17


class FrameError(ValueError):
    pass


def _bits(b: int, lo: int, w: int) -> int:
    return (b >> lo) & ((1 << w) - 1)


def _setbits(b: int, lo: int, w: int, v: int) -> int:
    m = ((1 << w) - 1) << lo
    return (b & ~m) | ((v << lo) & m)


def _int_of(proto: str, data: bytes) -> int:
    return int.from_bytes(data, "little")


def _bytes_of(proto: str, v: int) -> bytes:
    return v.to_bytes((INT_PROTOCOLS[proto] + 7) // 8, "little")


def _popcount(b: int) -> int:
    return bin(b & 0xFF).count("1")


def _rev8(b: int) -> int:
    return int(f"{b & 0xFF:08b}"[::-1], 2)


# ---- wire checksums ------------------------------------------------------------------------------
def _samsung_section_sum(sec: bytes) -> int:
    s = _popcount(sec[0]) + _popcount(sec[1] & 0x0F) + _popcount(sec[2] >> 4) + sum(_popcount(x) for x in sec[3:7])
    return (s ^ 0xFF) & 0xFF


def _samsung_get_sum(sec: bytes) -> int:
    return ((sec[2] & 0x0F) << 4) | (sec[1] >> 4)


def _samsung_put_sum(sec: bytearray) -> None:
    v = _samsung_section_sum(bytes(sec))
    sec[1] = (sec[1] & 0x0F) | ((v & 0x0F) << 4)
    sec[2] = (sec[2] & 0xF0) | (v >> 4)


def _block_sum(block: bytes) -> int:              # Kelvinator / Gree 8-byte block checksum
    s = 10
    for i in range(4):
        s += block[i] & 0x0F
    for i in range(4, 7):
        s += block[i] >> 4
    return s & 0x0F


def _midea_sum(v: int) -> int:
    s = 0
    t = v
    for _ in range(5):
        t >>= 8
        s += _rev8(t & 0xFF)
    return _rev8((256 - s) & 0xFF)


def _lg_sum(v: int) -> int:
    x = v >> 4
    s = 0
    for _ in range(6):
        s += x & 0xF
        x >>= 4
    return s & 0xF


def checksum_ok(proto: str, data: bytes) -> bool:
    d = bytes(data)
    if proto == "PANASONIC_AC":
        return len(d) == 27 and d[26] == sum(d[8:26]) & 0xFF
    if proto == "MITSUBISHI_AC":
        return len(d) == 18 and d[17] == sum(d[:17]) & 0xFF
    if proto == "DAIKIN":
        if len(d) == 35:
            return d[7] == sum(d[:7]) & 0xFF and d[15] == sum(d[8:15]) & 0xFF and d[34] == sum(d[16:34]) & 0xFF
        return len(d) == 27 and d[7] == sum(d[:7]) & 0xFF and d[26] == sum(d[8:26]) & 0xFF
    if proto == "FUJITSU_AC":
        if len(d) == 7:
            return d[6] == (~d[5]) & 0xFF
        if len(d) == 16:
            return d[15] == (0 - sum(d[7:15])) & 0xFF
        if len(d) == 15:
            return d[14] == (0x9B - sum(d[:14])) & 0xFF
        return len(d) == 6                       # 6-byte short command: no checksum byte
    if proto == "LG2":
        v = _int_of(proto, d)
        return (v & 0xF) == _lg_sum(v)
    if proto == "SAMSUNG_AC":
        if len(d) not in (14, 21):
            return False
        return all(_samsung_get_sum(d[i:i + 7]) == _samsung_section_sum(d[i:i + 7]) for i in range(0, len(d), 7))
    if proto == "TOSHIBA_AC":
        x = 0
        for b in d[:-1]:
            x ^= b
        return len(d) >= 7 and d[-1] == x
    if proto == "HITACHI_AC424":
        return len(d) == 53 and all(d[i + 1] == (~d[i]) & 0xFF for i in range(3, 53, 2))
    if proto == "MIDEA":
        v = _int_of(proto, d)
        return (v & 0xFF) == _midea_sum(v)
    if proto == "GREE":
        return len(d) == 8 and (d[7] >> 4) == _block_sum(d)
    raise FrameError(f"no model for {proto}")


def fix_checksum(proto: str, data: bytes) -> bytes:
    d = bytearray(data)
    if proto == "PANASONIC_AC":
        d[26] = sum(d[8:26]) & 0xFF
    elif proto == "MITSUBISHI_AC":
        d[17] = sum(d[:17]) & 0xFF
    elif proto == "DAIKIN":
        d[7] = sum(d[:7]) & 0xFF
        if len(d) == 35:
            d[15] = sum(d[8:15]) & 0xFF
            d[34] = sum(d[16:34]) & 0xFF
        else:
            d[26] = sum(d[8:26]) & 0xFF
    elif proto == "FUJITSU_AC":
        if len(d) == 7:
            d[6] = (~d[5]) & 0xFF
        elif len(d) == 16:
            d[15] = (0 - sum(d[7:15])) & 0xFF
        elif len(d) == 15:
            d[14] = (0x9B - sum(d[:14])) & 0xFF
    elif proto == "LG2":
        v = _int_of(proto, d)
        v = (v & ~0xF) | _lg_sum(v)
        return _bytes_of(proto, v)
    elif proto == "SAMSUNG_AC":
        for i in range(0, len(d), 7):
            sec = d[i:i + 7]
            _samsung_put_sum(sec)
            d[i:i + 7] = sec
    elif proto == "TOSHIBA_AC":
        x = 0
        for b in d[:-1]:
            x ^= b
        d[-1] = x
    elif proto == "HITACHI_AC424":
        for i in range(3, 53, 2):
            d[i + 1] = (~d[i]) & 0xFF
    elif proto == "MIDEA":
        v = _int_of(proto, d)
        v = (v & ~0xFF) | _midea_sum(v)
        return _bytes_of(proto, v)
    elif proto == "GREE":
        d[7] = (d[7] & 0x0F) | (_block_sum(d) << 4)
    else:
        raise FrameError(f"no model for {proto}")
    return bytes(d)


# ---- decode: power / mode / set-point ------------------------------------------------------------
def _mode_name(proto: str, raw: int) -> Optional[str]:
    for k, v in _MODE_RAW[proto].items():
        if v == raw:
            return k
    return None


def decode(proto: str, data: bytes) -> Dict:
    """{"power": bool, "mode": name or None, "temp_c": int or None, "checksum_ok": bool}"""
    d = bytes(data)
    out: Dict = {"checksum_ok": checksum_ok(proto, d), "mode": None, "temp_c": None}
    if proto == "PANASONIC_AC":
        out["power"] = bool(d[13] & 1)
        out["mode"] = _mode_name(proto, _bits(d[13], 4, 3))
        out["temp_c"] = _bits(d[14], 1, 5)
    elif proto == "MITSUBISHI_AC":
        out["power"] = bool(_bits(d[5], 5, 1))
        out["mode"] = _mode_name(proto, _bits(d[6], 3, 3))
        out["temp_c"] = 16 + _bits(d[7], 0, 4)
    elif proto == "DAIKIN":
        o = 21 if len(d) == 35 else 13
        out["power"] = bool(d[o] & 1)
        out["mode"] = _mode_name(proto, _bits(d[o], 4, 3))
        out["temp_c"] = d[o + 1] // 2
    elif proto == "FUJITSU_AC":
        if len(d) in (6, 7):                    # short command frame
            out["power"] = d[5] != FUJITSU_CMD_TURN_OFF
            out["command"] = d[5]
        else:
            out["power"] = True                 # a long frame is a state message for a running unit
            out["mode"] = _mode_name(proto, _bits(d[9], 0, 3))
            out["temp_c"] = 16 + (d[8] >> 4)
    elif proto == "LG2":
        v = _int_of(proto, d)
        out["power"] = _bits(v, 18, 2) != 3
        if out["power"]:
            out["mode"] = _mode_name(proto, _bits(v, 12, 3))
            out["temp_c"] = _bits(v, 8, 4) + 15
    elif proto == "SAMSUNG_AC":
        std = d if len(d) == 14 else d[:7] + d[14:21]
        out["power"] = _bits(std[6], 4, 2) == 3 and _bits(std[13], 4, 2) == 3
        out["mode"] = _mode_name(proto, _bits(std[12], 4, 3))
        out["temp_c"] = 16 + _bits(std[11], 4, 4)
    elif proto == "TOSHIBA_AC":
        m = _bits(d[6], 0, 3) if len(d) > 7 else None
        out["power"] = m is not None and m != TOSHIBA_MODE_OFF
        out["mode"] = _mode_name(proto, m) if m is not None and m != TOSHIBA_MODE_OFF else None
        out["temp_c"] = 17 + _bits(d[5], 4, 4) if len(d) > 7 else None
    elif proto == "HITACHI_AC424":
        out["power"] = bool(_bits(d[27], 4, 1))
        out["mode"] = _mode_name(proto, _bits(d[25], 0, 4))
        out["temp_c"] = _bits(d[13], 2, 6)
    elif proto == "MIDEA":
        v = _int_of(proto, d)
        b = _bytes_of(proto, v)
        out["power"] = bool(b[4] >> 7)
        out["mode"] = _mode_name(proto, _bits(b[4], 0, 3))
        t = _bits(b[3], 0, 5)
        if b[3] & 0x20:                         # native Fahrenheit
            f = t + MIDEA_MIN_F
            out["temp_c"] = round((f - 32) * 5 / 9)
        else:
            out["temp_c"] = t + MIDEA_MIN_C
    elif proto == "GREE":
        out["power"] = bool(_bits(d[0], 3, 1))
        out["mode"] = _mode_name(proto, _bits(d[0], 0, 3))
        out["temp_c"] = 16 + _bits(d[1], 0, 4)
    else:
        raise FrameError(f"no model for {proto}")
    return out


# ---- encode: set power / mode / set-point on a base frame ----------------------------------------
def encode(proto: str, base: bytes, power: bool, mode: str, temp_c: int) -> bytes:
    """The base frame with power, mode and set-point applied, checksum recomputed.

    Fails closed on a set-point outside the product range (16-31 C) or outside the protocol's own limits
    (climate_catalog.clamp_range). For some protocols the narrow set-point field would otherwise wrap
    (LG2 31 C -> 15 C, Midea 16 C -> 48 C) or keep the old value (Toshiba 16 C); for the others the value would
    encode, but the unit's catalogue range does not allow it, so it is refused all the same."""
    if not 16 <= temp_c <= 31:
        raise FrameError("set-point outside 16-31 C")
    if proto in _MODE_RAW:
        lo, hi = clamp_range(proto)
        if not lo <= temp_c <= hi:
            raise FrameError(f"{proto}: set-point {temp_c} C outside the unit's range {lo}-{hi} C")
    raw = _MODE_RAW[proto].get(mode)
    if raw is None:
        raise FrameError(f"{proto}: no mode {mode}")
    d = bytearray(base)
    if proto == "PANASONIC_AC":
        d[13] = _setbits(_setbits(d[13], 0, 1, int(power)), 4, 3, raw)
        d[14] = _setbits(d[14], 1, 5, temp_c)
    elif proto == "MITSUBISHI_AC":
        d[5] = _setbits(d[5], 5, 1, int(power))
        d[6] = _setbits(d[6], 3, 3, raw)
        d[7] = _setbits(d[7], 0, 4, temp_c - 16)
    elif proto == "DAIKIN":
        o = 21 if len(d) == 35 else 13
        d[o] = _setbits(_setbits(d[o], 0, 1, int(power)), 4, 3, raw)
        d[o + 1] = temp_c * 2
    elif proto == "FUJITSU_AC":
        if not power:
            return off_frame(proto, bytes(d))
        if len(d) not in (15, 16):
            raise FrameError("Fujitsu: a state frame needs a long base frame")
        d[9] = _setbits(d[9], 0, 3, raw)
        d[8] = _setbits(d[8], 4, 4, temp_c - 16)
    elif proto == "LG2":
        if not power:
            return off_frame(proto, bytes(d))
        v = _int_of(proto, d)
        v = _setbits(_setbits(_setbits(v, 18, 2, 0), 12, 3, raw), 8, 4, temp_c - 15)
        return fix_checksum(proto, _bytes_of(proto, v))
    elif proto == "SAMSUNG_AC":
        std = bytearray(d if len(d) == 14 else d[:7] + d[14:21])
        p = 3 if power else 0
        std[6] = _setbits(std[6], 4, 2, p)
        std[13] = _setbits(std[13], 4, 2, p)
        std[12] = _setbits(std[12], 4, 3, raw)
        std[11] = _setbits(std[11], 4, 4, temp_c - 16)
        d = std if len(d) == 14 else bytearray(std[:7] + d[7:14] + std[7:14])
    elif proto == "TOSHIBA_AC":
        if len(d) <= 7:
            raise FrameError("Toshiba: a state frame needs a long base frame")
        d[6] = _setbits(d[6], 0, 3, raw if power else TOSHIBA_MODE_OFF)
        d[5] = _setbits(d[5], 4, 4, temp_c - 17) if temp_c >= 17 else d[5]
    elif proto == "HITACHI_AC424":
        d[27] = _setbits(d[27], 4, 1, int(power))
        d[25] = _setbits(d[25], 0, 4, raw)
        d[13] = _setbits(d[13], 2, 6, temp_c)
        d[11] = HITACHI424_BUTTON_POWER_MODE
    elif proto == "MIDEA":
        b = bytearray(_bytes_of(proto, _int_of(proto, d)))
        b[4] = _setbits(_setbits(b[4], 7, 1, int(power)), 0, 3, raw)
        b[3] = _setbits(_setbits(b[3], 5, 1, 0), 0, 5, temp_c - MIDEA_MIN_C)
        d = b
    elif proto == "GREE":
        d[0] = _setbits(_setbits(d[0], 3, 1, int(power)), 0, 3, raw)
        d[1] = _setbits(d[1], 0, 4, temp_c - 16)
    else:
        raise FrameError(f"no model for {proto}")
    return fix_checksum(proto, bytes(d))


def off_frame(proto: str, base: bytes) -> bytes:
    """The protocol's discrete OFF built from a state frame (what the engine's OFF key / OFF test sends)."""
    d = bytearray(base)
    if proto == "FUJITSU_AC":                    # OFF is its own short command
        short = bytearray(d[:6]) if len(d) >= 6 else bytearray(6)
        short[5] = FUJITSU_CMD_TURN_OFF
        if len(d) in (7, 16):                   # 7-byte short code with an inverted check byte
            short.append(0)
            return fix_checksum(proto, bytes(short))
        return bytes(short)
    if proto == "LG2":                           # OFF is its own discrete command
        return _bytes_of(proto, LG_OFF_COMMAND)
    if proto == "TOSHIBA_AC":
        d[6] = _setbits(d[6], 0, 3, TOSHIBA_MODE_OFF)
        return fix_checksum(proto, bytes(d))
    return set_power(proto, bytes(d), False)


def set_power(proto: str, base: bytes, on: bool) -> bytes:
    """Only the power field changed, checksum recomputed."""
    d = bytearray(base)
    if proto == "PANASONIC_AC":
        d[13] = _setbits(d[13], 0, 1, int(on))
    elif proto == "MITSUBISHI_AC":
        d[5] = _setbits(d[5], 5, 1, int(on))
    elif proto == "DAIKIN":
        o = 21 if len(d) == 35 else 13
        d[o] = _setbits(d[o], 0, 1, int(on))
    elif proto == "SAMSUNG_AC":
        p = 3 if on else 0
        hi = 13 if len(d) == 14 else 20
        d[6] = _setbits(d[6], 4, 2, p)
        d[hi] = _setbits(d[hi], 4, 2, p)
    elif proto == "HITACHI_AC424":
        d[27] = _setbits(d[27], 4, 1, int(on))
        d[11] = HITACHI424_BUTTON_POWER_MODE
    elif proto == "MIDEA":
        d[4] = _setbits(d[4], 7, 1, int(on))
    elif proto == "GREE":
        d[0] = _setbits(d[0], 3, 1, int(on))
    elif proto in ("FUJITSU_AC", "LG2", "TOSHIBA_AC"):
        if on:
            raise FrameError(f"{proto}: ON is a full state frame (encode)")
        return off_frame(proto, bytes(d))
    else:
        raise FrameError(f"no model for {proto}")
    return fix_checksum(proto, bytes(d))


# Samsung hardware wire protocol: a power transition uses a 21-byte 3-section frame whose fixed
# 7-byte middle section has header 0x01, section flags 0x0F, and popcount checksum 0xD2.
SAMSUNG_EXT_MIDDLE = _sec = bytearray([0x01, 0x02, 0x0F, 0x00, 0x00, 0x00, 0x00])
_samsung_put_sum(_sec)
SAMSUNG_EXT_MIDDLE = bytes(_sec)
del _sec


def samsung_extended(std: bytes) -> bytes:
    """The extended (power change) frame for a 14-byte normal state, all three section checksums fixed."""
    if len(std) != 14:
        raise FrameError("SAMSUNG_AC: a normal state is 14 bytes")
    return fix_checksum("SAMSUNG_AC", bytes(std[:7]) + SAMSUNG_EXT_MIDDLE + bytes(std[7:14]))


def base_frame(proto: str, length: Optional[int] = None) -> bytes:
    """Baseline frame synthesized from a zeroed buffer with valid protocol checksums."""
    if proto not in FRAME_LENGTHS:
        raise FrameError(f"no model for {proto}")
    n = FRAME_LENGTHS[proto] if length is None else length
    return fix_checksum(proto, bytes(n))


def check_device_frame(proto: str, state_hex: str, want_power: bool, want_mode: Optional[str] = None,
                       want_temp: Optional[int] = None) -> List[str]:
    """Hardware acceptance: the bytes the device reports (climate op "frame") against the request."""
    errs: List[str] = []
    try:
        data = bytes.fromhex(state_hex)
    except ValueError:
        return ["state_hex is not hex"]
    if proto == "SAMSUNG_AC" and len(data) == 21 and data[7:14] != SAMSUNG_EXT_MIDDLE:
        errs.append("extended middle section missing")
    got = decode(proto, data)
    if not got["checksum_ok"]:
        errs.append("bad checksum")
    if got["power"] != want_power:
        errs.append(f"power {got['power']} != {want_power}")
    if want_power and want_mode is not None and got["mode"] != want_mode:
        errs.append(f"mode {got['mode']} != {want_mode}")
    if want_power and want_temp is not None and got["temp_c"] != want_temp:
        errs.append(f"temp {got['temp_c']} != {want_temp}")
    return errs


# ---- Axoltek synthetic frames (no copied third-party vectors; self-consistency only) --------------
def _build_synthetic_vectors() -> Tuple[
    Tuple[Tuple[str, str, str, Dict], ...],
    Tuple[Tuple[str, str, str], ...],
    Tuple[Tuple[str, str, Dict, str], ...],
]:
    vecs: List[Tuple[str, str, str, Dict]] = []
    off_pairs: List[Tuple[str, str, str]] = []
    enc_pairs: List[Tuple[str, str, Dict, str]] = []
    specs = (
        ("PANASONIC_AC", "cool", 24),
        ("PANASONIC_AC", "heat", 21),
        ("MITSUBISHI_AC", "cool", 24),
        ("MITSUBISHI_AC", "heat", 20),
        ("DAIKIN", "cool", 25),
        ("FUJITSU_AC", "cool", 24),
        ("FUJITSU_AC", "heat", 22),
        ("LG2", "cool", 25),
        ("SAMSUNG_AC", "cool", 24),
        ("SAMSUNG_AC", "heat", 19),
        ("TOSHIBA_AC", "auto", 22),
        ("HITACHI_AC424", "cool", 23),
        ("MIDEA", "auto", 25),
        ("GREE", "cool", 23),
    )
    for proto, mode, temp_c in specs:
        b = base_frame(proto)
        on_b = encode(proto, b, True, mode, temp_c)
        vecs.append((proto, f"axoltek_synthetic:{proto}:{mode}_{temp_c}_on", on_b.hex(),
                     {"power": True, "mode": mode, "temp_c": temp_c}))
        off_b = off_frame(proto, on_b)
        vecs.append((proto, f"axoltek_synthetic:{proto}:{mode}_{temp_c}_off", off_b.hex(),
                     {"power": False}))
    # Samsung 21-byte extended power-on and power-off transitions.
    sam_std = encode("SAMSUNG_AC", base_frame("SAMSUNG_AC"), True, "cool", 24)
    sam_ext_on = samsung_extended(sam_std)
    sam_ext_off = off_frame("SAMSUNG_AC", sam_ext_on)
    vecs.append(("SAMSUNG_AC", "axoltek_synthetic:SAMSUNG_AC:extended_on", sam_ext_on.hex(),
                 {"power": True, "mode": "cool", "temp_c": 24}))
    vecs.append(("SAMSUNG_AC", "axoltek_synthetic:SAMSUNG_AC:extended_off", sam_ext_off.hex(),
                 {"power": False, "mode": "cool", "temp_c": 24}))
    # Synthetic OFF transition pairs and state-re-encode pairs.
    for proto in ("GREE", "MIDEA", "FUJITSU_AC", "LG2"):
        on_b = encode(proto, base_frame(proto), True, "cool", 23)
        off_pairs.append((proto, on_b.hex(), off_frame(proto, on_b).hex()))
    sam_20 = encode("SAMSUNG_AC", sam_std, True, "cool", 20)
    enc_pairs.append(("SAMSUNG_AC", sam_std.hex(), {"power": True, "mode": "cool", "temp_c": 20}, sam_20.hex()))
    return tuple(vecs), tuple(off_pairs), tuple(enc_pairs)


VECTORS, OFF_PAIRS, ENCODE_PAIRS = _build_synthetic_vectors()


def archived_vectors(archive_dir: Optional[Path] = None) -> Optional[Dict]:
    """Optional local-only loader for gitignored ``firmware/irremote_lgpl_archive/irremote_vectors.json``.
    Returns None when the local archive is absent (all public builds and clean checkouts)."""
    root = ARCHIVE_DIR if archive_dir is None else Path(archive_dir)
    path = root / "irremote_vectors.json"
    if not path.is_file():
        return None
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {
        "vectors": [tuple(v) for v in raw.get("vectors", ())],
        "off_pairs": [tuple(p) for p in raw.get("off_pairs", ())],
        "encode_pairs": [tuple(p) for p in raw.get("encode_pairs", ())],
    }


def brands() -> List[str]:
    return list(BRAND_PROTOCOL)
