# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""IR protocol table and address/command <-> frame-bits conversion (device v2.9.6).

The device stores a decoded IR code as (protocol, bits, data) where ``data`` holds the bits in
TRANSMISSION ORDER (first bit on the air = most significant bit), exactly like
the device. Code databases (Flipper ``.ir`` parsed entries, IRDB CSV, the
built-in library) describe a key as (protocol, address, command) instead. This module converts
between the two so an imported code is re-synthesised on the device with the same air bits.

PROTOCOLS matches the device's protocol table (same order = same protocol ids, same names,
carrier, frames and period). Pure Python, no I/O.
"""
from __future__ import annotations

from typing import Dict, Optional, Tuple

# name -> (id, allowed bit counts, carrier Hz, frames per press, period ms). Order = IrProto ids.
PROTOCOLS: Dict[str, Tuple[int, Tuple[int, ...], int, int, int]] = {
    "RAW": (0, (), 38000, 1, 0),
    "NEC": (1, (32,), 38000, 2, 108),
    "Samsung32": (2, (32,), 38000, 2, 108),
    "Sony": (3, (12, 15, 20), 40000, 3, 45),
    "Kaseikyo48": (4, (48,), 37000, 2, 130),
    "RC5": (5, (14,), 36000, 3, 114),
    "RC6": (6, (20,), 36000, 3, 107),
    "LG28": (7, (28,), 38000, 2, 108),
    "Sharp": (8, (15,), 38000, 2, 40),
    "JVC": (9, (16,), 38000, 3, 60),
    "NECext": (10, (32,), 38000, 2, 108),
    "RC6-32": (11, (32,), 36000, 3, 107),
    "RCA": (12, (24,), 56000, 2, 72),
    "Pioneer": (13, (32, 64), 40000, 2, 85),
    "Denon": (14, (15,), 38000, 2, 65),
    "Symphony": (15, (12,), 38000, 3, 27),
    "Midea24": (16, (48,), 38000, 2, 110),
    "LegoPF": (17, (16,), 38000, 5, 80),
}
PROTO_NAMES = tuple(PROTOCOLS)

# Accepted spellings (case-insensitive) -> canonical name. Profiles written by Axoltek always use
# the canonical name; the aliases cover the A0 sample ("SAMSUNG"), Flipper and IRDB spellings.
ALIASES: Dict[str, str] = {
    "samsung": "Samsung32", "samsung32": "Samsung32",
    "sirc": "Sony", "sirc12": "Sony", "sirc15": "Sony", "sirc20": "Sony", "sony": "Sony",
    "sony12": "Sony", "sony15": "Sony", "sony20": "Sony",
    "kaseikyo": "Kaseikyo48", "kaseikyo48": "Kaseikyo48", "panasonic": "Kaseikyo48",
    "lg": "LG28", "lg28": "LG28",
    "nec": "NEC", "nec1": "NEC", "necext": "NECext", "nec_ext": "NECext",
    "rc6-32": "RC6-32", "rc6_32": "RC6-32", "rc6-6-32": "RC6-32", "mce": "RC6-32",
    "rc5": "RC5", "rc6": "RC6", "rca": "RCA", "pioneer": "Pioneer", "denon": "Denon",
    "symphony": "Symphony", "midea24": "Midea24", "legopf": "LegoPF", "lego": "LegoPF",
    "sharp": "Sharp", "jvc": "JVC", "raw": "RAW",
}

# Flipper Zero parsed protocols this importer can reproduce bit-exactly. NEC42 / NEC42ext /
# RC5X / Kaseikyo are skipped with a warning (their address layout is not verified here; the
# user can still learn those keys with the device).
FLIPPER_SUPPORTED = ("NEC", "NECext", "Samsung32", "RC5", "RC6", "SIRC", "SIRC15", "SIRC20", "RCA", "Pioneer")


class CodeError(ValueError):
    pass


def canonical(name: str) -> Optional[str]:
    if not isinstance(name, str):
        return None
    if name in PROTOCOLS:
        return name
    return ALIASES.get(name.strip().lower())


def proto_id(name: str) -> int:
    c = canonical(name)
    if c is None:
        raise CodeError(f"unknown IR protocol '{name}'")
    return PROTOCOLS[c][0]


def bits_ok(name: str, bits: int) -> bool:
    c = canonical(name)
    return c is not None and c != "RAW" and isinstance(bits, int) and bits in PROTOCOLS[c][1]


def rev(v: int, n: int) -> int:
    r = 0
    for _ in range(n):
        r = (r << 1) | (v & 1)
        v >>= 1
    return r


def _nec_bytes(b0: int, b1: int, b2: int, b3: int) -> int:
    return (rev(b0, 8) << 24) | (rev(b1, 8) << 16) | (rev(b2, 8) << 8) | rev(b3, 8)


def _check(v: int, bits: int, what: str) -> int:
    if not isinstance(v, int) or v < 0 or v >= (1 << bits):
        raise CodeError(f"{what} out of range (0-{(1 << bits) - 1})")
    return v


def encode(proto: str, address: int, command: int, bits: Optional[int] = None) -> Tuple[str, int, int]:
    """(protocol, address, command) -> (canonical protocol, bits, data in transmission order)."""
    p = canonical(proto)
    if p is None or p == "RAW":
        raise CodeError(f"cannot encode protocol '{proto}' from address/command")
    if p == "NEC":
        if address > 0xFF:                         # 16-bit address = NEC extended (same timing)
            _check(address, 16, "address")
            return "NEC", 32, _nec_bytes(address & 0xFF, address >> 8, _check(command, 8, "command"), (~command) & 0xFF)
        _check(address, 8, "address")
        _check(command, 8, "command")
        return "NEC", 32, _nec_bytes(address, (~address) & 0xFF, command, (~command) & 0xFF)
    if p == "NECext":
        _check(address, 16, "address")
        _check(command, 16, "command")
        if (command >> 8) == ((~command) & 0xFF):  # command + inverse: identical air bits as NEC
            return "NEC", 32, _nec_bytes(address & 0xFF, address >> 8, command & 0xFF, command >> 8)
        return "NECext", 32, _nec_bytes(address & 0xFF, address >> 8, command & 0xFF, command >> 8)
    if p == "Pioneer":
        _check(address, 8, "address")
        _check(command, 8, "command")
        return "Pioneer", 32, _nec_bytes(address, (~address) & 0xFF, command, (~command) & 0xFF)
    if p == "Samsung32":
        _check(address, 8, "address")
        _check(command, 8, "command")
        return "Samsung32", 32, _nec_bytes(address, address, command, (~command) & 0xFF)
    if p == "Sony":
        nb = bits or (12 if address < 32 else (15 if address < 256 else 20))
        if nb not in (12, 15, 20):
            raise CodeError("Sony SIRC is 12, 15 or 20 bits")
        _check(address, nb - 7, "address")
        _check(command, 7, "command")
        return "Sony", nb, (rev(command, 7) << (nb - 7)) | rev(address, nb - 7)
    if p == "RC5":
        _check(address, 5, "address")
        _check(command, 7, "command")
        return "RC5", 14, (1 << 13) | ((0 if command >= 64 else 1) << 12) | (address << 6) | (command & 0x3F)
    if p == "RC6":
        _check(address, 8, "address")
        _check(command, 8, "command")
        return "RC6", 20, (address << 8) | command
    if p == "RC6-32":
        _check(address, 16, "address")            # MCE: customer/address word, toggle bit 15 cleared
        _check(command, 16, "command")
        return "RC6-32", 32, (((address << 16) | command) & ~0x8000)
    if p == "RCA":
        _check(address, 4, "address")
        _check(command, 8, "command")
        return "RCA", 24, (address << 20) | (command << 12) | (((~address) & 0xF) << 8) | ((~command) & 0xFF)
    if p == "LG28":
        _check(address, 8, "address")
        _check(command, 16, "command")
        chk = sum((command >> s) & 0xF for s in (0, 4, 8, 12)) & 0xF
        return "LG28", 28, (address << 20) | (command << 4) | chk
    if p in ("Sharp", "Denon"):
        _check(address, 5, "address")
        _check(command, 8, "command")
        return p, 15, (rev(address, 5) << 10) | (rev(command, 8) << 2) | 0b10
    if p == "JVC":
        _check(address, 8, "address")
        _check(command, 8, "command")
        return "JVC", 16, (rev(address, 8) << 8) | rev(command, 8)
    if p == "Kaseikyo48":
        # address = 12-bit device/sub-device, vendor fixed to Panasonic 0x2002 unless bits says otherwise
        vendor = 0x2002
        _check(address, 12, "address")
        _check(command, 8, "command")
        rb0, rb1 = vendor & 0xFF, vendor >> 8
        vx = rb0 ^ rb1
        rb2 = (((vx >> 4) ^ vx) & 0xF) | ((address & 0xF) << 4)
        rb3 = address >> 4
        rb4 = command
        rb5 = rb2 ^ rb3 ^ rb4
        v = 0
        for b in (rb0, rb1, rb2, rb3, rb4, rb5):
            v = (v << 8) | rev(b, 8)
        return "Kaseikyo48", 48, v
    if p == "Symphony":
        return "Symphony", 12, _check(command, 12, "command")
    if p == "Midea24":
        _check(command, 24, "command")
        v = 0
        for i in (2, 1, 0):
            b = (command >> (8 * i)) & 0xFF
            v = (v << 16) | (b << 8) | ((~b) & 0xFF)
        return "Midea24", 48, v
    if p == "LegoPF":
        return "LegoPF", 16, _check(command, 16, "command")
    raise CodeError(f"no encoder for '{p}'")


def fields(proto: str, bits: int, data: int) -> Tuple[int, int]:
    """(address, command) of a decoded frame: same derivation as the device (display, export)."""
    p = canonical(proto)
    d = data
    if p == "NEC":
        b0, b1, b2 = (d >> 24) & 0xFF, (d >> 16) & 0xFF, (d >> 8) & 0xFF
        a, na = rev(b0, 8), rev(b1, 8)
        return (a if na == ((~a) & 0xFF) else (a | (na << 8))), rev(b2, 8)
    if p in ("NECext", "Pioneer"):
        w = (d >> 32) if (p == "Pioneer" and bits > 32) else d
        b = [(w >> s) & 0xFF for s in (24, 16, 8, 0)]
        return rev(b[0], 8) | (rev(b[1], 8) << 8), rev(b[2], 8) | (rev(b[3], 8) << 8)
    if p == "Samsung32":
        return rev((d >> 24) & 0xFF, 8), rev((d >> 8) & 0xFF, 8)
    if p == "Sony":
        return rev(d & ((1 << (bits - 7)) - 1), bits - 7), rev((d >> (bits - 7)) & 0x7F, 7)
    if p == "Kaseikyo48":
        rb = [rev((d >> (40 - 8 * i)) & 0xFF, 8) for i in range(6)]
        return (rb[2] >> 4) | (rb[3] << 4), rb[4]
    if p == "RC5":
        return (d >> 6) & 0x1F, (d & 0x3F) | (0 if (d >> 12) & 1 else 0x40)
    if p == "RC6":
        return (d >> 8) & 0xFF, d & 0xFF
    if p == "RC6-32":
        return (d >> 16) & 0xFFFF, d & 0xFFFF
    if p == "RCA":
        return (d >> 20) & 0xF, (d >> 12) & 0xFF
    if p == "LG28":
        return (d >> 20) & 0xFF, (d >> 4) & 0xFFFF
    if p in ("Sharp", "Denon"):
        return rev((d >> 10) & 0x1F, 5), rev((d >> 2) & 0xFF, 8)
    if p == "JVC":
        return rev((d >> 8) & 0xFF, 8), rev(d & 0xFF, 8)
    if p == "Symphony":
        return 0, d & 0xFFF
    if p == "Midea24":
        return 0, (((d >> 40) & 0xFF) << 16) | (((d >> 24) & 0xFF) << 8) | ((d >> 8) & 0xFF)
    if p == "LegoPF":
        return 0, d & 0xFFFF
    return 0, 0


def flipper_to_code(protocol: str, address: int, command: int) -> Dict:
    """A Flipper parsed entry -> profile ``code`` dict. Raises CodeError for unsupported ones."""
    if protocol not in FLIPPER_SUPPORTED:
        raise CodeError(f"Flipper protocol '{protocol}' is not reproduced bit-exactly yet: learn this key on the device")
    bits = {"SIRC": 12, "SIRC15": 15, "SIRC20": 20}.get(protocol)
    p, nb, data = encode("Sony" if bits else protocol, address, command, bits)
    return {"proto": p, "bits": nb, "data": "0x%X" % data}


def code_to_flipper(code: Dict) -> Optional[Tuple[str, int, int]]:
    """A decoded profile code -> (Flipper protocol, address, command), or None when Flipper has no
    parsed form for it (the exporter then writes the RAW timings)."""
    p = canonical(code.get("proto", ""))
    bits = code.get("bits")
    try:
        data = int(str(code.get("data", "0")), 16)
    except ValueError:
        return None
    if p is None or not bits_ok(p, bits):
        return None
    a, c = fields(p, bits, data)
    if p == "NEC":
        if a > 0xFF:
            return "NECext", a, c | (((~c) & 0xFF) << 8)
        return "NEC", a, c
    if p == "NECext":
        return "NECext", a, c
    if p == "Samsung32":
        return "Samsung32", a, c
    if p == "Sony":
        return {12: "SIRC", 15: "SIRC15", 20: "SIRC20"}[bits], a, c
    if p == "RC5" and c < 64:
        return "RC5", a, c
    if p == "RC6":
        return "RC6", a, c
    if p == "RCA":
        return "RCA", a, c
    if p == "Pioneer" and bits == 32:
        return "Pioneer", a & 0xFF, c & 0xFF
    return None


# ---- Pronto Hex (learned format 0000) -------------------------------------------------------
PRONTO_CLOCK = 0.241246   # us per Pronto frequency unit


def pronto_to_edges(text: str) -> Tuple[list, int]:
    """Pronto learned code ("0000 FREQ ONCE REPEAT ...") -> (edges in us, carrier Hz)."""
    words = text.split()
    if len(words) < 6 or len(words) > 4 + 2 * 1024:
        raise CodeError("Pronto code has the wrong length")
    try:
        nums = [int(w, 16) for w in words]
    except ValueError:
        raise CodeError("Pronto code must be 4-digit hex words")
    if any(w > 0xFFFF for w in nums):
        raise CodeError("Pronto words are 16-bit")
    if nums[0] != 0x0000:
        raise CodeError("only learned Pronto codes (0000) are supported")
    freq_code, once, repeat = nums[1], nums[2], nums[3]
    if freq_code == 0:
        raise CodeError("Pronto frequency word is 0")
    if len(nums) != 4 + 2 * (once + repeat):
        raise CodeError("Pronto pair counts do not match the code length")
    period = freq_code * PRONTO_CLOCK                # carrier period in us
    carrier = int(round(1e6 / period))
    pairs = nums[4:4 + 2 * once] if once else nums[4 + 2 * once:]
    edges = [max(1, min(65535, int(round(w * period)))) for w in pairs]
    if edges and len(edges) % 2 == 0:
        edges.pop()                                  # end on a mark (last space = inter-frame gap)
    return edges, carrier


def edges_to_pronto(edges: list, carrier: int) -> str:
    if not edges or carrier <= 0:
        raise CodeError("nothing to export")
    freq_code = int(round(1e6 / carrier / PRONTO_CLOCK))
    period = freq_code * PRONTO_CLOCK
    e = list(edges) + ([10000] if len(edges) % 2 else [])   # pairs: add a trailing gap
    words = [0x0000, freq_code, len(e) // 2, 0] + [max(1, int(round(x / period))) for x in e]
    return " ".join("%04X" % w for w in words)


def normalize_raw(edges) -> list:
    """Mark-first, mark-last, 1..65535 us durations (untrusted input)."""
    out = []
    for x in edges:
        try:
            v = int(round(abs(float(x))))
        except (TypeError, ValueError):
            raise CodeError("raw timings must be numbers")
        out.append(max(1, min(65535, v)))
    if out and len(out) % 2 == 0:
        out.pop()
    return out
