# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""A small local QR code encoder that draws an inline SVG (Milestone 2, Wave C contract section 5.3).

Used by the GUI's "Enrol a device" panel to show the enrolment link as a QR code. Everything is computed here, in
this process: no external library, no network, no CDN (owner rule: zero telemetry, zero CDN).

* Byte mode only (the input is UTF-8 encoded), versions 1..10, error correction levels L / M / Q / H.
* Reed-Solomon over GF(256) with the QR polynomial 0x11D, block interleaving, all eight masks scored with the four
  standard penalty rules, BCH-protected format information and (version 7 and up) version information.
* ``svg()`` returns one ``<svg>`` element that holds ``<path>`` elements only: no script, no text, no link, no
  embedded data. The encoded text itself never appears in the markup.

Public API::

    svg(data: str, *, ecc: str = "M", scale: int = 4) -> str      # raises ValueError for bad input / too long
    encode(data: str, *, ecc: str = "M") -> QrMatrix                 # the module matrix (tests, other renderers)
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Sequence, Tuple

__all__ = ["svg", "encode", "QrMatrix", "ECC_LEVELS", "MAX_VERSION", "capacity"]

MAX_VERSION = 10
ECC_LEVELS = ("L", "M", "Q", "H")
QUIET_ZONE = 4
SCALE_MIN, SCALE_MAX = 1, 16
#: Two-bit format code of each level (ISO/IEC 18004 table 12).
_ECC_FORMAT_BITS = {"L": 1, "M": 0, "Q": 3, "H": 2}

# Block structure per version and level: (ec codewords per block, ((blocks, data codewords per block), ...)).
_BLOCKS = {
    1: {"L": (7, ((1, 19),)), "M": (10, ((1, 16),)), "Q": (13, ((1, 13),)), "H": (17, ((1, 9),))},
    2: {"L": (10, ((1, 34),)), "M": (16, ((1, 28),)), "Q": (22, ((1, 22),)), "H": (28, ((1, 16),))},
    3: {"L": (15, ((1, 55),)), "M": (26, ((1, 44),)), "Q": (18, ((2, 17),)), "H": (22, ((2, 13),))},
    4: {"L": (20, ((1, 80),)), "M": (18, ((2, 32),)), "Q": (26, ((2, 24),)), "H": (16, ((4, 9),))},
    5: {"L": (26, ((1, 108),)), "M": (24, ((2, 43),)), "Q": (18, ((2, 15), (2, 16))), "H": (22, ((2, 11), (2, 12)))},
    6: {"L": (18, ((2, 68),)), "M": (16, ((4, 27),)), "Q": (24, ((4, 19),)), "H": (28, ((4, 15),))},
    7: {"L": (20, ((2, 78),)), "M": (18, ((4, 31),)), "Q": (18, ((2, 14), (4, 15))), "H": (26, ((4, 13), (1, 14)))},
    8: {"L": (24, ((2, 97),)), "M": (22, ((2, 38), (2, 39))), "Q": (22, ((4, 18), (2, 19))),
        "H": (26, ((4, 14), (2, 15)))},
    9: {"L": (30, ((2, 116),)), "M": (22, ((3, 36), (2, 37))), "Q": (20, ((4, 16), (4, 17))),
        "H": (24, ((4, 12), (4, 13)))},
    10: {"L": (18, ((2, 68), (2, 69))), "M": (26, ((4, 43), (1, 44))), "Q": (24, ((6, 19), (2, 20))),
         "H": (28, ((6, 15), (2, 16)))},
}
_ALIGN = {1: (), 2: (6, 18), 3: (6, 22), 4: (6, 26), 5: (6, 30), 6: (6, 34), 7: (6, 22, 38), 8: (6, 24, 42),
          9: (6, 26, 46), 10: (6, 28, 50)}


# ------------------------------------------------------------------------------------------------ GF(256) / RS
def _gf_tables() -> Tuple[List[int], List[int]]:
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_EXP, _LOG = _gf_tables()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _rs_generator(degree: int) -> List[int]:
    """Coefficients (highest power first, leading 1 included) of prod_{i<degree} (x - a^i)."""
    poly = [1]
    for i in range(degree):
        nxt = [0] * (len(poly) + 1)
        for j, c in enumerate(poly):
            nxt[j] ^= c
            nxt[j + 1] ^= _gf_mul(c, _EXP[i])
        poly = nxt
    return poly


def rs_remainder(data: Sequence[int], degree: int) -> List[int]:
    """The ``degree`` error-correction codewords of ``data`` (polynomial division remainder)."""
    gen = _rs_generator(degree)
    rem = [0] * degree
    for b in data:
        factor = (b & 0xFF) ^ rem[0]
        rem = rem[1:] + [0]
        if factor:
            for i in range(degree):
                rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


# ------------------------------------------------------------------------------------------------ sizes
def _data_codewords(version: int, ecc: str) -> int:
    _ec, groups = _BLOCKS[version][ecc]
    return sum(n * k for n, k in groups)


def _total_codewords(version: int) -> int:
    ec, groups = _BLOCKS[version]["L"]
    return sum(n * (k + ec) for n, k in groups)


def capacity(version: int, ecc: str) -> int:
    """Largest byte-mode payload (bytes) for ``version`` / ``ecc``."""
    count_bits = 8 if version <= 9 else 16
    return (_data_codewords(version, ecc) * 8 - 4 - count_bits) // 8


# ------------------------------------------------------------------------------------------------ matrix
@dataclass(frozen=True)
class QrMatrix:
    version: int
    ecc: str
    mask: int
    modules: Tuple[Tuple[bool, ...], ...]       # modules[row][col], True = dark

    @property
    def size(self) -> int:
        return len(self.modules)


class _Builder:
    def __init__(self, version: int):
        self.version = version
        self.size = version * 4 + 17
        n = self.size
        self.mod = [[False] * n for _ in range(n)]
        self.fn = [[False] * n for _ in range(n)]

    def set_fn(self, row: int, col: int, dark: bool) -> None:
        self.mod[row][col] = dark
        self.fn[row][col] = True

    def draw_function_patterns(self) -> None:
        n = self.size
        for i in range(n):                                   # timing patterns
            self.set_fn(6, i, i % 2 == 0)
            self.set_fn(i, 6, i % 2 == 0)
        for (r, c) in ((3, 3), (3, n - 4), (n - 4, 3)):      # finders + separators
            for dr in range(-4, 5):
                for dc in range(-4, 5):
                    rr, cc = r + dr, c + dc
                    if 0 <= rr < n and 0 <= cc < n:
                        dist = max(abs(dr), abs(dc))
                        self.set_fn(rr, cc, dist not in (2, 4))
        pos = _ALIGN[self.version]
        last = len(pos) - 1
        for i, r in enumerate(pos):
            for j, c in enumerate(pos):
                if (i == 0 and j == 0) or (i == 0 and j == last) or (i == last and j == 0):
                    continue                                 # overlaps a finder
                for dr in range(-2, 3):
                    for dc in range(-2, 3):
                        self.set_fn(r + dr, c + dc, max(abs(dr), abs(dc)) != 1)
        self.draw_format(0, "M")                              # reserve (real bits are drawn after masking)
        self.draw_version()

    def draw_format(self, mask: int, ecc: str) -> None:
        n = self.size
        bits = format_bits(ecc, mask)
        bit = lambda i: ((bits >> i) & 1) != 0             # noqa: E731
        for i in range(0, 6):
            self.set_fn(i, 8, bit(i))
        self.set_fn(7, 8, bit(6))
        self.set_fn(8, 8, bit(7))
        self.set_fn(8, 7, bit(8))
        for i in range(9, 15):
            self.set_fn(8, 14 - i, bit(i))
        for i in range(0, 8):
            self.set_fn(8, n - 1 - i, bit(i))
        for i in range(8, 15):
            self.set_fn(n - 15 + i, 8, bit(i))
        self.set_fn(n - 8, 8, True)                          # the dark module

    def draw_version(self) -> None:
        if self.version < 7:
            return
        bits = version_bits(self.version)
        n = self.size
        for i in range(18):
            dark = ((bits >> i) & 1) != 0
            a, b = n - 11 + i % 3, i // 3
            self.set_fn(b, a, dark)
            self.set_fn(a, b, dark)

    def data_positions(self) -> List[Tuple[int, int]]:
        """Every non-function module in the standard zig-zag order, as (row, col)."""
        n = self.size
        out = []
        right = n - 1
        while right >= 1:
            if right == 6:
                right = 5
            upward = ((right + 1) & 2) == 0
            for vert in range(n):
                row = n - 1 - vert if upward else vert
                for j in range(2):
                    col = right - j
                    if not self.fn[row][col]:
                        out.append((row, col))
            right -= 2
        return out


def format_bits(ecc: str, mask: int) -> int:
    """The 15 format information bits (BCH(15,5), XOR 0x5412) for ``ecc`` and ``mask``."""
    data = (_ECC_FORMAT_BITS[ecc] << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return ((data << 10) | (rem & 0x3FF)) ^ 0x5412


def version_bits(version: int) -> int:
    """The 18 version information bits (BCH(18,6), generator 0x1F25)."""
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    return (version << 12) | (rem & 0xFFF)


def mask_applies(mask: int, row: int, col: int) -> bool:
    x, y = col, row
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (x // 3 + y // 2) % 2 == 0
    if mask == 5:
        return x * y % 2 + x * y % 3 == 0
    if mask == 6:
        return (x * y % 2 + x * y % 3) % 2 == 0
    if mask == 7:
        return ((x + y) % 2 + x * y % 3) % 2 == 0
    raise ValueError("mask must be 0..7")


def _penalty(m: List[List[bool]]) -> int:
    n = len(m)
    score = 0
    lines = [list(r) for r in m] + [[m[r][c] for r in range(n)] for c in range(n)]
    finder_a = [True, False, True, True, True, False, True, False, False, False, False]
    finder_b = finder_a[::-1]
    for line in lines:
        run = 1
        for i in range(1, n):                                 # N1: runs of five or more
            if line[i] == line[i - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + run - 5
                run = 1
        if run >= 5:
            score += 3 + run - 5
        for i in range(n - 10):                               # N3: finder-like patterns
            seg = line[i:i + 11]
            if seg == finder_a or seg == finder_b:
                score += 40
    for r in range(n - 1):                                    # N2: 2x2 blocks
        for c in range(n - 1):
            v = m[r][c]
            if v == m[r][c + 1] == m[r + 1][c] == m[r + 1][c + 1]:
                score += 3
    dark = sum(sum(1 for v in row if v) for row in m)         # N4: balance
    pct = dark * 100 // (n * n)
    score += 10 * (abs(pct - 50) // 5)
    return score


def _codewords(payload: bytes, version: int, ecc: str) -> List[int]:
    count_bits = 8 if version <= 9 else 16
    bits: List[int] = []

    def put(value: int, length: int) -> None:
        for i in range(length - 1, -1, -1):
            bits.append((value >> i) & 1)

    put(0b0100, 4)
    put(len(payload), count_bits)
    for b in payload:
        put(b, 8)
    cap = _data_codewords(version, ecc) * 8
    put(0, min(4, cap - len(bits)))
    if len(bits) % 8:
        put(0, 8 - len(bits) % 8)
    data = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = (0xEC, 0x11)
    i = 0
    while len(data) < cap // 8:
        data.append(pad[i % 2])
        i += 1
    ec_len, groups = _BLOCKS[version][ecc]
    blocks, ecs = [], []
    pos = 0
    for count, k in groups:
        for _ in range(count):
            blk = data[pos:pos + k]
            pos += k
            blocks.append(blk)
            ecs.append(rs_remainder(blk, ec_len))
    out: List[int] = []
    for i in range(max(len(b) for b in blocks)):
        for b in blocks:
            if i < len(b):
                out.append(b[i])
    for i in range(ec_len):
        for e in ecs:
            out.append(e[i])
    return out


def encode(data: str, *, ecc: str = "M") -> QrMatrix:
    """The QR matrix for ``data`` (UTF-8, byte mode) at the smallest version 1..10 that fits."""
    if not isinstance(data, str):
        raise ValueError("data must be text")
    if ecc not in ECC_LEVELS:
        raise ValueError("ecc must be one of L, M, Q, H")
    payload = data.encode("utf-8")
    version = next((v for v in range(1, MAX_VERSION + 1) if len(payload) <= capacity(v, ecc)), None)
    if version is None:
        raise ValueError("data is too long for a version 10 QR code")
    words = _codewords(payload, version, ecc)
    base = _Builder(version)
    base.draw_function_patterns()
    positions = base.data_positions()
    best = None
    for mask in range(8):
        b = _Builder(version)
        b.mod = [row[:] for row in base.mod]
        b.fn = [row[:] for row in base.fn]
        i = 0
        total = len(words) * 8
        for (r, c) in positions:
            dark = False
            if i < total:
                dark = ((words[i >> 3] >> (7 - (i & 7))) & 1) != 0
            i += 1
            if mask_applies(mask, r, c):
                dark = not dark
            b.mod[r][c] = dark
        b.draw_format(mask, ecc)
        score = _penalty(b.mod)
        if best is None or score < best[0]:
            best = (score, mask, b.mod)
    _score, mask, mod = best
    return QrMatrix(version=version, ecc=ecc, mask=mask, modules=tuple(tuple(r) for r in mod))


def svg(data: str, *, ecc: str = "M", scale: int = 4) -> str:
    """An inline SVG of the QR code for ``data``: one ``<svg>`` with ``<path>`` elements only (no script, no text).

    ``scale`` is the size of one module in CSS pixels (1..16). A quiet zone of four modules surrounds the code."""
    if isinstance(scale, bool) or not isinstance(scale, int) or not SCALE_MIN <= scale <= SCALE_MAX:
        raise ValueError("scale must be an integer 1..16")
    qr = encode(data, ecc=ecc)
    n = qr.size
    full = n + 2 * QUIET_ZONE
    parts = []
    for r, row in enumerate(qr.modules):
        c = 0
        while c < n:
            if row[c]:
                start = c
                while c < n and row[c]:
                    c += 1
                parts.append(f"M{start + QUIET_ZONE} {r + QUIET_ZONE}h{c - start}v1h-{c - start}z")
            else:
                c += 1
    px = full * scale
    return ('<svg xmlns="http://www.w3.org/2000/svg" version="1.1" '
            f'width="{px}" height="{px}" viewBox="0 0 {full} {full}" shape-rendering="crispEdges">'
            f'<path fill="#ffffff" d="M0 0h{full}v{full}h-{full}z"/>'
            f'<path fill="#000000" d="{"".join(parts)}"/></svg>')
