# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Raw IR timings -> decoded (protocol, bits, data), host side (v2.9.8 library builder).

Code databases often store a key as raw microsecond timings even when it is a plain NEC / Samsung /
Sony / RC5 / RC6 frame. A decoded key costs 10 bytes in the device library instead of 100-300
bytes of packed raw timings, and the device re-synthesises it exactly.

Analysis by synthesis: a candidate (protocol, bits, data) is read from the timings, then the frame
is re-synthesised with irframes.encode_frame (the line-for-line port of the device encoder) and
EVERY edge must match within tolerance. Anything that does not match exactly is left raw, so a
decode can never change what goes on the air. Pure Python, no I/O; input is untrusted.
"""
from __future__ import annotations

from typing import List, Optional, Tuple

from . import irframes

FRAME_GAP_US = 6000       # a space longer than this ends the first frame (NEC header space is 4500)
C = irframes.C


def first_frame(edges: List[int]) -> List[int]:
    """The edges up to (not including) the first long space: mark-first, mark-last."""
    out: List[int] = []
    for i, e in enumerate(edges):
        if i % 2 == 1 and e > FRAME_GAP_US:
            break
        out.append(int(e))
    if out and len(out) % 2 == 0:
        out.pop()
    return out


def _close(a: int, b: int) -> bool:
    return abs(a - b) <= max(180, b * 0.28)


def matches(edges: List[int], expected: List[int]) -> bool:
    return len(edges) == len(expected) and all(_close(a, b) for a, b in zip(edges, expected))


def _pd_bits(edges: List[int], start: int, nbits: int, one: int, zero: int) -> Optional[int]:
    v = 0
    for i in range(nbits):
        idx = start + 2 * i + 1
        if idx >= len(edges):
            return None
        s = edges[idx]
        v = (v << 1) | (1 if abs(s - one) < abs(s - zero) else 0)
    return v


# (protocol, bits, header mark, header space, one space, zero space)
_PD = (
    ("NEC", 32, C["IR_NEC_HDR_MARK"], C["IR_NEC_HDR_SPACE"], C["IR_NEC_ONE_SPACE"], C["IR_NEC_ZERO_SPACE"]),
    ("Samsung32", 32, C["IR_SAMSUNG_HDR_MARK"], C["IR_SAMSUNG_HDR_SPACE"], C["IR_SAMSUNG_ONE_SPACE"],
     C["IR_SAMSUNG_ZERO_SPACE"]),
    ("Kaseikyo48", 48, C["IR_KASEIKYO_HDR_MARK"], C["IR_KASEIKYO_HDR_SPACE"], C["IR_KASEIKYO_ONE_SPACE"],
     C["IR_KASEIKYO_ZERO_SPACE"]),
    ("LG28", 28, C["IR_LG_HDR_MARK"], C["IR_LG_HDR_SPACE"], C["IR_LG_ONE_SPACE"], C["IR_LG_ZERO_SPACE"]),
    ("JVC", 16, C["IR_JVC_HDR_MARK"], C["IR_JVC_HDR_SPACE"], C["IR_JVC_ONE_SPACE"], C["IR_JVC_ZERO_SPACE"]),
    ("RCA", 24, C["IR_RCA_HDR_MARK"], C["IR_RCA_HDR_SPACE"], C["IR_RCA_ONE_SPACE"], C["IR_RCA_ZERO_SPACE"]),
)


def _manchester(edges: List[int], t: int, lead_space: bool) -> Optional[List[int]]:
    """Edges -> half-bit levels (1 = mark) in units of t; None when a duration is not 1-2 t (RC6
    header 6t/2t and its double-width trailer are allowed up to 6 units)."""
    lv: List[int] = [0] if lead_space else []
    for i, e in enumerate(edges):
        n = int(round(e / t))
        if n < 1 or n > 6 or abs(e - n * t) > max(180, 0.3 * t * n):
            return None
        lv += [1 if i % 2 == 0 else 0] * n
    return lv


def _decode_rc5(edges: List[int]) -> Optional[Tuple[str, int, int]]:
    lv = _manchester(edges, C["IR_RC5_T"], True)
    if lv is None:
        return None
    if len(lv) % 2:
        lv.append(0)
    if len(lv) != 28:
        return None
    v = 0
    for i in range(0, 28, 2):
        pair = (lv[i], lv[i + 1])
        if pair == (0, 1):
            v = (v << 1) | 1
        elif pair == (1, 0):
            v <<= 1
        else:
            return None
    v &= ~(1 << 11)          # toggle bit cleared (the device toggles it per press)
    return ("RC5", 14, v)


def _decode_rc6(edges: List[int]) -> Optional[Tuple[str, int, int]]:
    lv = _manchester(edges, C["IR_RC6_T"], False)
    if lv is None or lv[:8] != [1] * 6 + [0, 0] or lv[8:10] != [1, 0]:
        return None
    body = lv[10:]
    if len(body) % 2:
        body.append(0)
    bits: List[int] = []
    i = 0
    while i < len(body):
        if len(bits) == 3:                         # trailer bit: double width
            seg = body[i:i + 4]
            if seg == [1, 1, 0, 0]:
                bits.append(1)
            elif seg == [0, 0, 1, 1]:
                bits.append(0)
            else:
                return None
            i += 4
            continue
        seg = body[i:i + 2]
        if seg == [1, 0]:
            bits.append(1)
        elif seg == [0, 1]:
            bits.append(0)
        else:
            return None
        i += 2
    if len(bits) != 20 or bits[:3] != [0, 0, 0]:
        return None                                # mode 0, 20 bits only (RC6-6-32 stays raw)
    v = 0
    for b in bits:
        v = (v << 1) | b
    v &= ~(1 << 16)                                # trailer / toggle bit cleared
    return ("RC6", 20, v)


def _candidates(f: List[int]):
    for proto, nbits, hm, hs, one, zero in _PD:
        if len(f) == 2 + 2 * nbits + 1 and _close(f[0], hm) and _close(f[1], hs):
            v = _pd_bits(f, 2, nbits, one, zero)
            if v is not None:
                yield proto, nbits, v
    if f and _close(f[0], C["IR_SONY_HDR_MARK"]):
        nbits = (len(f) - 1) // 2
        if nbits in (12, 15, 20) and len(f) == 1 + 2 * nbits:
            v = 0
            for i in range(nbits):
                m = f[2 + 2 * i]
                v = (v << 1) | (1 if abs(m - C["IR_SONY_ONE_MARK"]) < abs(m - C["IR_SONY_ZERO_MARK"]) else 0)
            yield "Sony", nbits, v
    if len(f) == 2 * 15 + 1 and _close(f[0], C["IR_SHARP_BIT_MARK"]):
        v = _pd_bits(f, 0, 15, C["IR_SHARP_ONE_SPACE"], C["IR_SHARP_ZERO_SPACE"])
        if v is not None:
            yield "Sharp", 15, v
    r = _decode_rc5(f)
    if r:
        yield r
    r = _decode_rc6(f)
    if r:
        yield r


def frames(edges: List[int]) -> List[List[int]]:
    """All frames of a capture, split at spaces longer than FRAME_GAP_US."""
    out: List[List[int]] = []
    cur: List[int] = []
    for i, e in enumerate(edges):
        if i % 2 == 1 and e > FRAME_GAP_US:
            out.append(cur)
            cur = []
            continue
        cur.append(int(e))
    if cur:
        out.append(cur)
    return [f[:-1] if len(f) % 2 == 0 else f for f in out if f]


def decode(edges: List[int]) -> Optional[Tuple[str, int, int]]:
    """(protocol, bits, data) when EVERY frame of `edges` is one the device would send for that code
    (first frame, its repeat variants or toggle variants), each re-synthesised edge-for-edge."""
    fs = frames(list(edges))
    if not fs or len(fs[0]) < 3:
        return None
    f = fs[0]
    for proto, nbits, v in _candidates(f):
        variants = [v]
        if proto == "RC5":
            variants.append(v | (1 << 11))
        elif proto == "RC6":
            variants.append(v | (1 << 16))
        try:
            allowed = [irframes.encode_frame(proto, nbits, x, k) for x in variants for k in range(4)]
        except ValueError:
            continue
        if any(matches(f, e) for e in allowed[:1] + allowed[4:5]) and                 all(any(matches(g, e) for e in allowed) for g in fs[1:]):
            return proto, nbits, v
    return None
