# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Packed RAW IR timings for appliance profiles (delta + LEB128 varint, base64).

Format (version 1), the same on the device (which checks its implementation against the golden
vector below and reports the result in home_info):

  varint(n)                      edge count (1..1536)
  n x varint(zigzag(e[i] - p))   p = e[i-2] (same level: mark vs mark, space vs space), 0 for i < 2

then standard base64 with padding. Marks repeat and spaces alternate between two lengths in
pulse-distance frames, so most deltas fit one byte (typically 40-60 % of 2 bytes per edge).
"""
from __future__ import annotations

import base64
import binascii
from typing import List

MAX_EDGES = 1536


class RawPackError(ValueError):
    pass


def _zz(v: int) -> int:
    return (v << 1) if v >= 0 else ((-v << 1) - 1)


def _unzz(u: int) -> int:
    return (u >> 1) if not (u & 1) else -((u + 1) >> 1)


def _varint(v: int, out: bytearray) -> None:
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return


def pack(edges: List[int]) -> str:
    n = len(edges)
    if not 1 <= n <= MAX_EDGES:
        raise RawPackError(f"raw code must have 1-{MAX_EDGES} edges")
    out = bytearray()
    _varint(n, out)
    for i, e in enumerate(edges):
        if not isinstance(e, int) or not 1 <= e <= 65535:
            raise RawPackError("edges are 1-65535 us integers")
        p = edges[i - 2] if i >= 2 else 0
        _varint(_zz(e - p), out)
    return base64.b64encode(bytes(out)).decode("ascii")


def unpack(b64: str, max_edges: int = MAX_EDGES) -> List[int]:
    try:
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        raise RawPackError("raw_b64 is not valid base64")
    pos = 0

    def rd() -> int:
        nonlocal pos
        v, shift = 0, 0
        while True:
            if pos >= len(raw) or shift > 28:
                raise RawPackError("truncated / oversized varint")
            b = raw[pos]
            pos += 1
            v |= (b & 0x7F) << shift
            if not b & 0x80:
                return v
            shift += 7

    n = rd()
    if not 1 <= n <= max_edges:
        raise RawPackError(f"raw code has {n} edges (limit {max_edges})")
    edges: List[int] = []
    for i in range(n):
        p = edges[i - 2] if i >= 2 else 0
        e = p + _unzz(rd())
        if not 1 <= e <= 65535:
            raise RawPackError("edge out of range")
        edges.append(e)
    if pos != len(raw):
        raise RawPackError("trailing bytes after the last edge")
    return edges


# Golden vector shared with the device (the device checks its own implementation against it).
GOLDEN_EDGES = [9000, 4500, 560, 1690, 560, 560, 560, 1690, 560, 40000, 3456]
