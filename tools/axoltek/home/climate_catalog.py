# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Heat pump / air-conditioner candidate catalogue and climate.bin (Axoltek catalogue schema).

For every heat-pump brand (NZ order, the same order as the "Heat pump / AC" category) this lists the
climate protocol families and remote-series variants the setup wizard tries, in try order, with the
unit's temperature limits and the features the climate remote screen offers. The on-device engine
builds the full-state frame from these; this module never transmits.

Provenance (accurate statement, legal counsel review pending): the protocol tables and checksum
facts this catalogue depends on are retained because they are interoperability facts the device
needs -- the protocol numbers written to climate.bin are the IRremoteESP8266 ``decode_type_t`` values
the device firmware switches on, and the remote-model numbers and temperature limits match that
release. Comments, identifiers and test vectors derived from the LGPL-2.1 library were removed; the
catalogue layout, brand order, labels and safety rules are Axoltek's own. This is not a clean-room
claim. Optional local hardware-acceptance material lives only in gitignored
``firmware/irremote_lgpl_archive/`` when present on a maintainer's workstation and is never required
or bundled in public builds.

Safety rules (enforced by ``check`` and by the device reader):
  * heat pumps are the "climate" class: full state is allowed only from the climate remote screen with a
    physical press; sweeps and scenes stay OFF-only (heat-class rules unchanged; heaters are not here);
  * set-points are clamped to the product range 16-31 C intersected with the protocol's own limits;
  * no candidate offers a schedule: "timer" means the unit's own on/off timer, sent with a press.

climate.bin v1 (little-endian, read in place):
  header 32 B  "AXCL", u8 version=1, u8 0, u16 brand_count, u16 cand_count, u8 engine_major, u8 engine_minor,
               u8 engine_patch, u8 0, u16 0, u32 strings_bytes, u32 0 (reserved), u32 0,
               u32 crc32 (of every byte after the header)
               engine_major/minor/patch = DEVICE_ENGINE_VERSION (the device refuses any other value)
  brands  8 B  u32 name_off, u16 first_cand, u8 cand_count, u8 flags (bit0 = no engine protocol: learn /
               OFF sweep only)
  cands  16 B  u32 label_off, u8 protocol (device decode_type_t number), i8 model (-1 = protocol default), u8 temp_min,
               u8 temp_max, u16 caps, u8 carrier_khz, u8 flags (bit0 = toggle protocol: needs the
               last-sent state; bit1 = power toggle: no discrete OFF), u32 proto_name_off
  strings      NUL-terminated ASCII
"""
from __future__ import annotations

import json
import re
import struct
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ARCHIVE_DIR = Path(__file__).resolve().parents[3] / "firmware" / "irremote_lgpl_archive"

# ---- catalogue schema metadata -------------------------------------------------------------------
# The catalogue itself (layout, brand order, labels, safety rules) is Axoltek's own work.
ENGINE = {
    "name": "axoltek-climate",
    "version": "v1.0.0",
    # Empty on purpose: the catalogue is not built from an upstream commit (no placeholder value). The key
    # stays because maintainer firmware generators read it.
    "commit": "",
    "licence": "Apache-2.0",
    "source": "builtin",
}
# Interoperability: the device's climate engine accepts climate.bin only when the header's
# engine_major / engine_minor / engine_patch bytes equal its own protocol-numbering release
# (firmware home-climate.h CLIMATE_ENGINE_MAJOR/MINOR/PATCH = 2, 9, 0). Numbers, not code.
DEVICE_ENGINE_VERSION: Tuple[int, int, int] = (2, 9, 0)

# Protocol numbers written to climate.bin ('u8 protocol'). These MUST equal the IRremoteESP8266
# decode_type_t values the device firmware switches on (interoperability facts; any renumbering makes
# the device drive the wrong protocol or refuse the candidate). Pinned by
# tests/test_home_m1_closeout.py::test_decode_type_numbers_are_the_device_numbers.
DECODE_TYPE: Dict[str, int] = {
    "LG": 10, "COOLIX": 15, "DAIKIN": 16, "KELVINATOR": 18, "MITSUBISHI_AC": 20, "GREE": 24, "TOSHIBA_AC": 32,
    "FUJITSU_AC": 33, "MIDEA": 34, "HAIER_AC": 38, "HITACHI_AC": 40, "HITACHI_AC1": 41, "HAIER_AC_YRW02": 44,
    "WHIRLPOOL_AC": 45, "SAMSUNG_AC": 46, "ELECTRA_AC": 48, "PANASONIC_AC": 49, "LG2": 51, "DAIKIN2": 53,
    "TECO": 55, "TCL112AC": 57, "MITSUBISHI_HEAVY_88": 59, "MITSUBISHI_HEAVY_152": 60, "DAIKIN216": 61,
    "SHARP_AC": 62, "DAIKIN160": 65, "DAIKIN176": 67, "DAIKIN128": 68, "DAIKIN152": 70, "MITSUBISHI136": 71,
    "MITSUBISHI112": 72, "HITACHI_AC424": 73, "DAIKIN64": 78, "CARRIER_AC64": 84, "HITACHI_AC344": 85,
    "PANASONIC_AC32": 96, "HAIER_AC176": 101, "KELON": 103, "HITACHI_AC264": 111, "HITACHI_AC296": 113,
    "HAIER_AC160": 115,
}

# Physical remote-series variant numbers per protocol family, written to climate.bin 'i8 model'. They
# must equal the remote-model numbers the device engine expects (interoperability facts; pinned by test).
MODEL_ENUMS: Dict[str, Dict[str, int]] = {
    "panasonic_ac": {"LKE": 1, "NKE": 2, "DKE": 3, "JKE": 4, "CKP": 5, "RKR": 6},
    "fujitsu_ac": {"AR-RAH2E": 1, "AR-DB1": 2, "AR-REB1E": 3, "AR-JW2": 4, "AR-RY4": 5, "AR-REW4E": 6},
    "lg_ac": {"GE6711AR2853M": 1, "AKB75215403": 2, "AKB74955603": 3, "AKB73757604": 4},
    "gree_ac": {"YAW1F": 1, "YBOFB": 2, "YX1FSF": 3},
    "haier_ac176": {"V9014557-A": 1, "V9014557-B": 2},
    "hitachi_ac1": {"R-LT0541-HTA-A": 1, "R-LT0541-HTA-B": 2},
    "sharp_ac": {"A907": 1, "A705": 2, "A903": 3},
    "tcl_ac": {"TAC09CHSD": 1, "GZ055BE1": 2},
    "whirlpool_ac": {"DG11J1-3A": 1, "DG11J1-91": 2},
}

# Hardware set-point temperature bounds (min C, max C) per protocol family.
PROTO_TEMPS: Dict[str, Tuple[int, int]] = {
    "PANASONIC_AC": (16, 30),
    "PANASONIC_AC32": (16, 30),
    "MITSUBISHI_AC": (16, 31),
    "MITSUBISHI112": (16, 31),
    "MITSUBISHI136": (17, 30),
    "MITSUBISHI_HEAVY_152": (17, 31),
    "MITSUBISHI_HEAVY_88": (17, 31),
    "DAIKIN": (10, 32),
    "DAIKIN2": (10, 32),
    "DAIKIN216": (10, 32),
    "DAIKIN152": (10, 32),
    "DAIKIN160": (10, 32),
    "DAIKIN176": (10, 32),
    "DAIKIN128": (16, 30),
    "DAIKIN64": (16, 30),
    "FUJITSU_AC": (16, 30),
    "LG": (16, 30),
    "LG2": (16, 30),
    "SAMSUNG_AC": (16, 30),
    "TOSHIBA_AC": (17, 30),
    "COOLIX": (17, 30),
    "HITACHI_AC": (16, 32),
    "HITACHI_AC1": (16, 32),
    "HITACHI_AC424": (16, 32),
    "HITACHI_AC344": (16, 32),
    "HITACHI_AC264": (16, 32),
    "HITACHI_AC296": (16, 31),
    "HAIER_AC": (16, 30),
    "HAIER_AC_YRW02": (16, 30),
    "HAIER_AC160": (16, 30),
    "HAIER_AC176": (16, 30),
    "MIDEA": (17, 30),
    "GREE": (16, 30),
    "KELVINATOR": (16, 30),
    "CARRIER_AC64": (16, 30),
    "ELECTRA_AC": (16, 32),
    "TCL112AC": (16, 31),
    "KELON": (18, 32),
    "WHIRLPOOL_AC": (18, 32),
    "SHARP_AC": (15, 30),
    "TECO": (16, 30),
}
# Product set-point range (design 3.4 / plan R2): never outside 16-31 C, whatever the protocol allows.
PRODUCT_MIN_C, PRODUCT_MAX_C = 16, 31

# ---- capabilities (u16 bit field; the climate remote screen shows only what the candidate offers) ----
CAP_BITS = {"auto": 0, "cool": 1, "heat": 2, "dry": 3, "fan_only": 4, "fan_speed": 5, "swing_v": 6, "swing_h": 7,
            "quiet": 8, "powerful": 9, "econo": 10, "timer": 11}
MODES = ("auto", "cool", "heat", "dry", "fan_only")
_BASE = MODES + ("fan_speed", "swing_v")
# Extra features per protocol beyond the base set. "timer" is the unit's own OFF timer only (never an ON timer).
PROTO_EXTRAS: Dict[str, Tuple[str, ...]] = {
    "PANASONIC_AC": ("swing_h", "quiet", "powerful", "timer"), "PANASONIC_AC32": ("swing_h",),
    "MITSUBISHI_AC": ("swing_h", "quiet"), "MITSUBISHI112": ("swing_h", "quiet"), "MITSUBISHI136": ("quiet",),
    "MITSUBISHI_HEAVY_152": ("swing_h", "quiet", "powerful", "econo"), "MITSUBISHI_HEAVY_88": ("swing_h", "powerful", "econo"),
    "DAIKIN": ("swing_h", "quiet", "powerful", "econo", "timer"), "DAIKIN2": ("swing_h", "quiet", "powerful", "econo"),
    "DAIKIN216": ("swing_h", "quiet", "powerful"), "DAIKIN152": ("quiet", "powerful", "econo"),
    "DAIKIN160": (), "DAIKIN176": ("swing_h",), "DAIKIN128": ("quiet", "powerful", "econo"),
    "DAIKIN64": ("quiet", "powerful"),
    "FUJITSU_AC": ("swing_h", "quiet", "timer"), "LG": (), "LG2": (),
    "SAMSUNG_AC": ("swing_h", "quiet", "powerful", "econo"), "TOSHIBA_AC": ("powerful", "econo"),
    "COOLIX": ("powerful",), "HITACHI_AC": ("swing_h",), "HITACHI_AC1": ("swing_h",),
    "HITACHI_AC424": (), "HITACHI_AC344": ("swing_h",), "HITACHI_AC264": (), "HITACHI_AC296": (),
    "HAIER_AC": (), "HAIER_AC_YRW02": ("swing_h", "powerful", "quiet"), "HAIER_AC160": ("powerful", "quiet"),
    "HAIER_AC176": ("swing_h", "powerful", "quiet"), "MIDEA": ("powerful", "quiet", "econo", "timer"),
    "GREE": ("swing_h", "powerful", "econo", "timer"), "KELVINATOR": ("swing_h", "quiet", "powerful"),
    "CARRIER_AC64": (), "ELECTRA_AC": ("swing_h", "quiet", "powerful"), "TCL112AC": ("swing_h", "powerful", "econo"),
    "KELON": ("powerful",), "WHIRLPOOL_AC": ("powerful",),
    "SHARP_AC": ("powerful",), "TECO": (),
}
# Base features a protocol does NOT have (no vertical-swing control).
PROTO_NO_BASE: Dict[str, Tuple[str, ...]] = {
    "DAIKIN176": ("swing_v",), "LG": ("swing_v",), "LG2": ("swing_v",), "HITACHI_AC264": ("swing_v",),
    "HITACHI_AC296": ("swing_v",), "TOSHIBA_AC": ("swing_v",),
}
# Toggle-type protocols: the frame depends on the previous state, so the device labels the screen "state assumed".
TOGGLE_PROTOCOLS = frozenset({
    "COOLIX", "MIDEA", "SAMSUNG_AC", "FUJITSU_AC", "DAIKIN128", "DAIKIN64", "ELECTRA_AC", "HITACHI_AC344",
    "HITACHI_AC424", "HITACHI_AC1", "SHARP_AC", "KELON", "PANASONIC_AC32", "WHIRLPOOL_AC", "LG", "LG2",
    "HAIER_AC160", "TOSHIBA_AC", "TCL112AC",
})
# Power-toggle protocols: the unit has no discrete OFF frame, only "power toggle".
POWER_TOGGLE_PROTOCOLS = frozenset({"DAIKIN128", "DAIKIN64", "PANASONIC_AC32", "KELON", "WHIRLPOOL_AC", "HITACHI_AC1"})
POWER_TOGGLE_MODELS = frozenset({("PANASONIC_AC", "CKP")})
# Carrier (kHz) where it is not 38.
CARRIER_KHZ = {"PANASONIC_AC": 37, "PANASONIC_AC32": 37, "DAIKIN2": 37, "DAIKIN216": 38}

# ---- brands in NZ order: (brand, [(protocol, variant name or None, label)]) -------------------------
BRANDS: Tuple[Tuple[str, Tuple[Tuple[str, Optional[str], str], ...]], ...] = (
    ("Panasonic", (("PANASONIC_AC", "RKR", "RKR remotes (current units)"),
                   ("PANASONIC_AC", "DKE", "DKE / PKR remotes"),
                   ("PANASONIC_AC", "NKE", "NKE remotes"),
                   ("PANASONIC_AC", "JKE", "JKE remotes"),
                   ("PANASONIC_AC", "CKP", "CKP remotes"),
                   ("PANASONIC_AC", "LKE", "LKE remotes"),
                   ("PANASONIC_AC32", None, "32-bit remotes (older units)"))),
    ("Mitsubishi Electric", (("MITSUBISHI_AC", None, "Wall units (MSZ series)"),
                             ("MITSUBISHI112", None, "KPOA remotes"),
                             ("MITSUBISHI136", None, "Ducted (PEAD, PAR-FA32MA)"))),
    ("Daikin", (("DAIKIN", None, "ARC466 / ARC433 remotes"), ("DAIKIN2", None, "ARC477 remotes"),
                ("DAIKIN216", None, "ARC433B69 remotes"), ("DAIKIN152", None, "ARC480 remotes"),
                ("DAIKIN160", None, "ARC423 remotes"), ("DAIKIN176", None, "BRC4C153 remotes"),
                ("DAIKIN128", None, "BRC52B63 remotes"), ("DAIKIN64", None, "BRC4C158 remotes"))),
    ("Fujitsu", (("FUJITSU_AC", "AR-REW4E", "AR-REW4E remotes"), ("FUJITSU_AC", "AR-RAH2E", "AR-RAH2E remotes"),
                 ("FUJITSU_AC", "AR-REB1E", "AR-REB1E remotes"), ("FUJITSU_AC", "AR-RY4", "AR-RY4 remotes"),
                 ("FUJITSU_AC", "AR-DB1", "AR-DB1 remotes"), ("FUJITSU_AC", "AR-JW2", "AR-JW2 remotes"))),
    ("Samsung", (("SAMSUNG_AC", None, "Wall units"),)),
    ("LG", (("LG2", "AKB74955603", "AKB74955603 remotes"), ("LG2", "AKB73757604", "AKB73757604 remotes"),
            ("LG2", "AKB75215403", "AKB75215403 remotes"), ("LG", "GE6711AR2853M", "Older 28-bit remotes"))),
    ("Toshiba", (("TOSHIBA_AC", None, "Wall units"), ("COOLIX", None, "Multi-split units"))),
    ("Hitachi", (("HITACHI_AC424", None, "424-bit remotes"), ("HITACHI_AC344", None, "344-bit remotes"),
                 ("HITACHI_AC264", None, "264-bit remotes"), ("HITACHI_AC296", None, "296-bit remotes"),
                 ("HITACHI_AC1", "R-LT0541-HTA-A", "R-LT0541-HTA (A)"),
                 ("HITACHI_AC1", "R-LT0541-HTA-B", "R-LT0541-HTA (B)"),
                 ("HITACHI_AC", None, "Older remotes"))),
    ("Mitsubishi Heavy", (("MITSUBISHI_HEAVY_152", None, "ZM / ZMXA remotes"), ("MITSUBISHI_HEAVY_88", None, "ZJ remotes"))),
    ("Midea", (("MIDEA", None, "Midea-built units"), ("COOLIX", None, "Coolix remotes"))),
    ("Haier", (("HAIER_AC_YRW02", None, "YR-W02 remotes"), ("HAIER_AC176", "V9014557-A", "V9014557 (A)"),
               ("HAIER_AC176", "V9014557-B", "V9014557 (B)"), ("HAIER_AC160", None, "160-bit remotes"),
               ("HAIER_AC", None, "Older remotes"))),
    ("Gree", (("GREE", "YAW1F", "YAW1F remotes"), ("GREE", "YBOFB", "YBOFB remotes"), ("GREE", "YX1FSF", "YX1FSF remotes"))),
    ("Carrier", (("TOSHIBA_AC", None, "42NQV / 38NYV units"), ("CARRIER_AC64", None, "64-bit remotes"),
                 ("MIDEA", None, "Midea-built units"))),
    ("Kelvinator", (("KELVINATOR", None, "KSV series"), ("GREE", "YAW1F", "Gree-built units"))),
    ("Hisense", (("KELON", None, "Kelon remotes"),
                 ("WHIRLPOOL_AC", "DG11J1-3A", "DG11J1 remotes"))),
    ("TCL", (("TCL112AC", "TAC09CHSD", "TAC09CHSD remotes"), ("TCL112AC", "GZ055BE1", "GZ055BE1 remotes"))),
    ("Rinnai", ()),
    ("Electrolux", (("ELECTRA_AC", None, "Electra-built units"), ("TCL112AC", "TAC09CHSD", "TCL-built units"))),
    ("Sharp", (("SHARP_AC", "A907", "A907 remotes"), ("SHARP_AC", "A903", "A903 / 820 remotes"),
               ("SHARP_AC", "A705", "A705 remotes"), ("KELVINATOR", None, "Kelvinator-built units"))),
    ("Hyundai", (("ELECTRA_AC", None, "AUX-built units"),)),
    ("Fisher & Paykel", ()),
    ("Teco", (("TECO", None, "Teco remotes"),)),
)
MODEL_ENUM_OF = {
    "PANASONIC_AC": "panasonic_ac",
    "FUJITSU_AC": "fujitsu_ac",
    "LG": "lg_ac",
    "LG2": "lg_ac",
    "GREE": "gree_ac",
    "HAIER_AC176": "haier_ac176",
    "HITACHI_AC1": "hitachi_ac1",
    "SHARP_AC": "sharp_ac",
    "TCL112AC": "tcl_ac",
    "WHIRLPOOL_AC": "whirlpool_ac",
}

MAGIC = b"AXCL"
VERSION = 1
HDR = struct.Struct("<4sBBHHBBBBHIIII")
BRAND = struct.Struct("<IHBB")
CAND = struct.Struct("<IBbBBHBBI")
assert HDR.size == 32 and BRAND.size == 8 and CAND.size == 16
F_BRAND_NO_ENGINE = 1
F_CAND_TOGGLE = 1
F_CAND_POWER_TOGGLE = 2     # no discrete OFF: OFF is a power toggle (never a discrete_off code)
MAX_CANDS_PER_BRAND = 16
MAX_LABEL = 31


class ClimateError(ValueError):
    pass


# Protocols the on-device climate engine has an adapter for.
ENGINE_PROTOCOLS = frozenset(PROTO_EXTRAS)


def caps_of(protocol: str) -> int:
    c = 0
    for f in _BASE + PROTO_EXTRAS.get(protocol, ()):
        if f not in PROTO_NO_BASE.get(protocol, ()):
            c |= 1 << CAP_BITS[f]
    return c


def cap_names(caps: int) -> List[str]:
    return [n for n, b in CAP_BITS.items() if caps >> b & 1]


def clamp_range(protocol: str) -> Tuple[int, int]:
    lo, hi = PROTO_TEMPS[protocol][:2]
    return max(lo, PRODUCT_MIN_C), min(hi, PRODUCT_MAX_C)


def entries() -> List[Dict]:
    """[{brand, no_engine, candidates: [{protocol, decode_type, model_name, model, label, temp_min, temp_max,
    caps, features, toggle, power_toggle, carrier_khz}]}] in NZ order."""
    out = []
    for brand, cands in BRANDS:
        rows = []
        for proto, model_name, label in cands:
            model = -1
            if model_name is not None:
                model = MODEL_ENUMS[MODEL_ENUM_OF[proto]][model_name]
            lo, hi = clamp_range(proto)
            caps = caps_of(proto)
            rows.append({"protocol": proto, "decode_type": DECODE_TYPE[proto], "model_name": model_name or "",
                         "model": model, "label": label, "temp_min": lo, "temp_max": hi, "caps": caps,
                         "features": cap_names(caps), "toggle": proto in TOGGLE_PROTOCOLS,
                         "power_toggle": proto in POWER_TOGGLE_PROTOCOLS or (proto, model_name) in POWER_TOGGLE_MODELS,
                         "carrier_khz": CARRIER_KHZ.get(proto, 38)})
        out.append({"brand": brand, "no_engine": not rows, "candidates": rows})
    return out


def check(ents: Optional[List[Dict]] = None) -> List[str]:
    """Release checks (empty = OK)."""
    errs: List[str] = []
    ents = entries() if ents is None else ents
    seen = set()
    for e in ents:
        b = e["brand"]
        if b in seen:
            errs.append(f"{b}: listed twice")
        seen.add(b)
        if len(e["candidates"]) > MAX_CANDS_PER_BRAND:
            errs.append(f"{b}: too many candidates")
        for c in e["candidates"]:
            if c["protocol"] not in DECODE_TYPE or DECODE_TYPE[c["protocol"]] != c["decode_type"]:
                errs.append(f"{b}: unknown protocol {c['protocol']}")
            if not PRODUCT_MIN_C <= c["temp_min"] <= c["temp_max"] <= PRODUCT_MAX_C:
                errs.append(f"{b} {c['protocol']}: set-point range {c['temp_min']}-{c['temp_max']} outside 16-31 C")
            if not c["caps"] & (1 << CAP_BITS["heat"]) and not c["caps"] & (1 << CAP_BITS["cool"]):
                errs.append(f"{b} {c['protocol']}: neither heat nor cool")
            if len(c["label"]) > MAX_LABEL or not c["label"].isascii():
                errs.append(f"{b} {c['protocol']}: label not one ASCII device line")
            if c["protocol"] not in ENGINE_PROTOCOLS:
                errs.append(f"{b} {c['protocol']}: no engine adapter on the device")
    return errs


def pack(ents: Optional[List[Dict]] = None) -> bytes:
    ents = entries() if ents is None else ents
    errs = check(ents)
    if errs:
        raise ClimateError("; ".join(errs[:3]))
    strings = bytearray()
    ix: Dict[str, int] = {}

    def s_off(t: str) -> int:
        if t not in ix:
            ix[t] = len(strings)
            strings.extend(t.encode("ascii") + b"\0")
        return ix[t]

    brands, cands = bytearray(), bytearray()
    n_c = 0
    for e in ents:
        brands += BRAND.pack(s_off(e["brand"]), n_c, len(e["candidates"]), F_BRAND_NO_ENGINE if e["no_engine"] else 0)
        for c in e["candidates"]:
            cands += CAND.pack(s_off(c["label"]), c["decode_type"], c["model"], c["temp_min"], c["temp_max"], c["caps"],
                               c["carrier_khz"], (F_CAND_TOGGLE if c["toggle"] else 0) |
                               (F_CAND_POWER_TOGGLE if c.get("power_toggle") else 0), s_off(c["protocol"]))
            n_c += 1
    body = bytes(brands + cands + strings)
    maj, mi, pa = DEVICE_ENGINE_VERSION
    hdr = HDR.pack(MAGIC, VERSION, 0, len(ents), n_c, maj, mi, pa, 0, 0, len(strings),
                   0, 0, zlib.crc32(body) & 0xFFFFFFFF)
    return hdr + body


def unpack(blob: bytes) -> List[Dict]:
    if len(blob) < HDR.size:
        raise ClimateError("short file")
    magic, ver, _r, nb, nc, maj, mi, pa, _r2, _r3, nstr, _commit, _a, crc = HDR.unpack_from(blob)
    if magic != MAGIC or ver != VERSION:
        raise ClimateError("not an AXCL v1 file")
    body = blob[HDR.size:]
    if zlib.crc32(body) & 0xFFFFFFFF != crc:
        raise ClimateError("CRC mismatch")
    str_off = BRAND.size * nb + CAND.size * nc
    if str_off + nstr != len(body):
        raise ClimateError("section sizes do not add up")
    if (maj, mi, pa) != DEVICE_ENGINE_VERSION:
        raise ClimateError("engine version mismatch")

    def s_at(o: int) -> str:
        if not 0 <= o < nstr:
            raise ClimateError("string offset out of range")
        e = body.index(b"\0", str_off + o)
        return body[str_off + o:e].decode("ascii")

    names = {v: k for k, v in DECODE_TYPE.items()}
    out = []
    for i in range(nb):
        name_off, first, cnt, flags = BRAND.unpack_from(body, BRAND.size * i)
        if first + cnt > nc or cnt > MAX_CANDS_PER_BRAND:
            raise ClimateError(f"brand {i}: candidate range out of bounds")
        rows = []
        for j in range(first, first + cnt):
            lab, dt, model, lo, hi, caps, khz, cf, pn = CAND.unpack_from(body, BRAND.size * nb + CAND.size * j)
            proto = s_at(pn)
            if names.get(dt) != proto:
                raise ClimateError(f"candidate {j}: protocol id / name mismatch")
            if not PRODUCT_MIN_C <= lo <= hi <= PRODUCT_MAX_C:
                raise ClimateError(f"candidate {j}: set-point range outside 16-31 C")
            rows.append({"protocol": proto, "decode_type": dt, "model": model, "label": s_at(lab), "temp_min": lo,
                         "temp_max": hi, "caps": caps, "features": cap_names(caps), "toggle": bool(cf & F_CAND_TOGGLE),
                         "power_toggle": bool(cf & F_CAND_POWER_TOGGLE), "carrier_khz": khz})
        out.append({"brand": s_at(name_off), "no_engine": bool(flags & F_BRAND_NO_ENGINE), "candidates": rows})
    return out


def load_lgpl_archive(archive_dir: Optional[Path] = None) -> Optional[Dict]:
    """Optional local-only loader for gitignored ``firmware/irremote_lgpl_archive/irremote_vectors.json``.
    Returns None when the local archive is absent (all public builds and clean checkouts)."""
    root = ARCHIVE_DIR if archive_dir is None else Path(archive_dir)
    path = root / "irremote_vectors.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


# ---- generic C header enum / constant parsers (maintainer hardware verification helpers) ----------------
def parse_decode_types(header_text: str) -> Dict[str, int]:
    m = re.search(r"enum\s+decode_type_t\s*\{(.*?)\};", header_text, re.S)
    if not m:
        raise ClimateError("decode_type_t not found")
    body = re.sub(r"//[^\n]*", "", m.group(1))
    out: Dict[str, int] = {}
    v = -2
    for item in (x.strip() for x in body.split(",")):
        if not item:
            continue
        if "=" in item:
            n, e = (s.strip() for s in item.split("=", 1))
            v = out[e] if e in out else int(e, 0)
        else:
            n, v = item, v + 1
        out[n] = v
    return out


def parse_enum(header_text: str, enum_name: str) -> Dict[str, int]:
    m = re.search(r"enum\s+" + re.escape(enum_name) + r"\s*\{(.*?)\};", header_text, re.S)
    if not m:
        raise ClimateError(f"{enum_name} not found")
    body = re.sub(r"//[^\n]*", "", m.group(1))
    out: Dict[str, int] = {}
    v = -1
    for item in (x.strip() for x in body.split(",")):
        if not item:
            continue
        if "=" in item:
            n, e = (s.strip() for s in item.split("=", 1))
            v = int(e, 0)
        else:
            n, v = item, v + 1
        out[n] = v
    return out


def parse_temp_constants(header_text: str) -> Dict[str, float]:
    return {m.group(1): float(m.group(2)) for m in
            re.finditer(r"const\s+(?:uint8_t|float)\s+(k\w+)\s*=\s*([0-9.]+)\s*;", header_text)}
