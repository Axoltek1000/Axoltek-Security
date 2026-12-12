# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave C (lane GUI): the local QR encoder ``axoltek.qr_svg`` (contract section 5.3).

The encoder is checked against published known-answer values (Reed-Solomon, format and version information) and
every produced symbol is decoded again by an independent reader written here from the standard (function pattern
map, format information read from both copies, unmasking, zig-zag read, de-interleaving, a Reed-Solomon syndrome
check of every block and the byte-mode parse). The SVG output is checked for shape: one <svg> with <path> only, no
script, no text and no copy of the encoded data. Synthetic data only.
"""
import re
import xml.etree.ElementTree as ET

import pytest

from axoltek import qr_svg as q

# ------------------------------------------------------------------ independent reader (not using encoder code)
_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42],
          9: [6, 26, 46], 10: [6, 28, 50]}
# (ec per block, [(blocks, data per block)]) - ISO/IEC 18004 table 9, typed again here on purpose.
_TABLE = {
    (1, "L"): (7, [(1, 19)]), (1, "M"): (10, [(1, 16)]), (1, "Q"): (13, [(1, 13)]), (1, "H"): (17, [(1, 9)]),
    (2, "L"): (10, [(1, 34)]), (2, "M"): (16, [(1, 28)]), (2, "Q"): (22, [(1, 22)]), (2, "H"): (28, [(1, 16)]),
    (3, "L"): (15, [(1, 55)]), (3, "M"): (26, [(1, 44)]), (3, "Q"): (18, [(2, 17)]), (3, "H"): (22, [(2, 13)]),
    (4, "L"): (20, [(1, 80)]), (4, "M"): (18, [(2, 32)]), (4, "Q"): (26, [(2, 24)]), (4, "H"): (16, [(4, 9)]),
    (5, "L"): (26, [(1, 108)]), (5, "M"): (24, [(2, 43)]), (5, "Q"): (18, [(2, 15), (2, 16)]),
    (5, "H"): (22, [(2, 11), (2, 12)]),
    (6, "L"): (18, [(2, 68)]), (6, "M"): (16, [(4, 27)]), (6, "Q"): (24, [(4, 19)]), (6, "H"): (28, [(4, 15)]),
    (7, "L"): (20, [(2, 78)]), (7, "M"): (18, [(4, 31)]), (7, "Q"): (18, [(2, 14), (4, 15)]),
    (7, "H"): (26, [(4, 13), (1, 14)]),
    (8, "L"): (24, [(2, 97)]), (8, "M"): (22, [(2, 38), (2, 39)]), (8, "Q"): (22, [(4, 18), (2, 19)]),
    (8, "H"): (26, [(4, 14), (2, 15)]),
    (9, "L"): (30, [(2, 116)]), (9, "M"): (22, [(3, 36), (2, 37)]), (9, "Q"): (20, [(4, 16), (4, 17)]),
    (9, "H"): (24, [(4, 12), (4, 13)]),
    (10, "L"): (18, [(2, 68), (2, 69)]), (10, "M"): (26, [(4, 43), (1, 44)]), (10, "Q"): (24, [(6, 19), (2, 20)]),
    (10, "H"): (28, [(6, 15), (2, 16)]),
}
_TOTAL = {1: 26, 2: 44, 3: 70, 4: 100, 5: 134, 6: 172, 7: 196, 8: 242, 9: 292, 10: 346}
_REMAINDER_BITS = {1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0}
_FORMAT_LEVEL = {1: "L", 0: "M", 3: "Q", 2: "H"}


def _gf():
    exp, log = [0] * 512, [0] * 256
    x = 1
    for i in range(255):
        exp[i], log[x] = x, i
        x = (x << 1) ^ (0x11D if x & 0x80 else 0)
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


EXP, LOG = _gf()


def _syndromes_zero(codeword):
    """Every syndrome S_i = c(a^i), i < ec, is zero (the block is a valid RS codeword)."""
    def ev(i):
        acc = 0
        for c in codeword:
            acc = (EXP[LOG[acc] + i] if acc else 0) ^ c
        return acc
    return ev


def _function_map(version):
    n = 4 * version + 17
    fn = [[False] * n for _ in range(n)]
    for r in range(9):
        for c in range(9):
            fn[r][c] = True                                   # top-left finder, separator, format
    for r in range(9):
        for c in range(n - 8, n):
            fn[r][c] = True
    for r in range(n - 8, n):
        for c in range(9):
            fn[r][c] = True
    for i in range(n):
        fn[6][i] = fn[i][6] = True
    pos = _ALIGN[version]
    finder = lambda r, c: (r < 9 and c < 9) or (r < 9 and c >= n - 8) or (r >= n - 8 and c < 9)  # noqa: E731
    for r in pos:
        for c in pos:
            if finder(r, c):
                continue                                      # centre on a finder area: no pattern there
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    fn[r + dr][c + dc] = True
    if version >= 7:
        for i in range(6):
            for j in range(n - 11, n - 8):
                fn[i][j] = fn[j][i] = True
    return fn


def _read_format(m):
    n = len(m)
    a = 0
    order1 = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8),
              (2, 8), (1, 8), (0, 8)]                         # (row, col) for bits 14 .. 0
    for (r, c) in order1:
        a = (a << 1) | int(m[r][c])
    b = 0
    order2 = [(n - 1 - i, 8) for i in range(7)] + [(8, n - 8 + i) for i in range(8)]
    for (r, c) in order2:
        b = (b << 1) | int(m[r][c])
    return a, b


def _bch_format(v):
    rem = v
    for _ in range(10):
        rem = (rem << 1) ^ (0x537 if rem & 0x200 else 0)
    return ((v << 10) | rem) ^ 0x5412


def _mask(k, r, c):
    return [(r + c) % 2 == 0, r % 2 == 0, c % 3 == 0, (r + c) % 3 == 0, (r // 2 + c // 3) % 2 == 0,
            (r * c) % 2 + (r * c) % 3 == 0, ((r * c) % 2 + (r * c) % 3) % 2 == 0,
            ((r + c) % 2 + (r * c) % 3) % 2 == 0][k]


def decode(modules):
    """Decode a byte-mode symbol. Returns (bytes, version, level, mask)."""
    m = [list(r) for r in modules]
    n = len(m)
    version = (n - 17) // 4
    assert n == 4 * version + 17 and 1 <= version <= 10
    a, b = _read_format(m)
    assert a == b, "the two format copies differ"
    info = next(v for v in range(32) if _bch_format(v) == a)
    level, mask = _FORMAT_LEVEL[info >> 3], info & 7
    assert m[n - 8][8] is True, "dark module"
    fn = _function_map(version)
    bits = []
    col = n - 1
    up = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(n - 1, -1, -1) if up else range(n)
        for r in rows:
            for c in (col, col - 1):
                if not fn[r][c]:
                    bits.append(int(m[r][c] ^ _mask(mask, r, c)))
        up = not up
        col -= 2
    total = _TOTAL[version]
    assert len(bits) == total * 8 + _REMAINDER_BITS[version], (version, len(bits))
    words = [int("".join(map(str, bits[i * 8:i * 8 + 8])), 2) for i in range(total)]
    ec, groups = _TABLE[(version, level)]
    sizes = [k for cnt, k in groups for _ in range(cnt)]
    blocks = [[] for _ in sizes]
    it = iter(words)
    for i in range(max(sizes)):
        for bi, k in enumerate(sizes):
            if i < k:
                blocks[bi].append(next(it))
    ecb = [[] for _ in sizes]
    for _ in range(ec):
        for bi in range(len(sizes)):
            ecb[bi].append(next(it))
    data = []
    for bi, blk in enumerate(blocks):
        ev = _syndromes_zero(blk + ecb[bi])
        assert all(ev(i) == 0 for i in range(ec)), f"block {bi} fails the RS syndrome check"
        data += blk
    bitstr = "".join(f"{w:08b}" for w in data)
    assert bitstr[:4] == "0100", "byte mode"
    cl = 8 if version <= 9 else 16
    length = int(bitstr[4:4 + cl], 2)
    start = 4 + cl
    out = bytes(int(bitstr[start + 8 * i:start + 8 * i + 8], 2) for i in range(length))
    return out, version, level, mask


# ------------------------------------------------------------------ known answers
def test_reed_solomon_known_answer():
    # ISO/IEC 18004 worked example (1-M, "HELLO WORLD" data codewords) and its ten error-correction codewords.
    data = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17]
    assert q.rs_remainder(data, 10) == [196, 35, 39, 119, 235, 215, 231, 226, 93, 23]


@pytest.mark.parametrize("level,mask,expected", [
    ("M", 0, "101010000010010"), ("L", 0, "111011111000100"), ("L", 4, "110011000101111"),
    ("H", 7, "000100000111011"), ("Q", 2, "011111100110001")])
def test_format_information_known_answer(level, mask, expected):
    assert format(q.format_bits(level, mask), "015b") == expected


def test_version_information_known_answer():
    assert format(q.version_bits(7), "018b") == "000111110010010100"
    assert format(q.version_bits(10), "018b") == "001010010011010011"


def test_block_table_matches_total_codewords():
    for v in range(1, 11):
        for lvl in q.ECC_LEVELS:
            ec, groups = _TABLE[(v, lvl)]
            assert sum(n * (k + ec) for n, k in groups) == _TOTAL[v]
            assert q._BLOCKS[v][lvl] == (ec, tuple(tuple(g) for g in groups)), (v, lvl)


# ------------------------------------------------------------------ round trips
SAMPLES = ["", "A", "https://alerts.example.org/v1/enrol/" + "x" * 43, "Approver A - 198.51.100.7",
           "ünïcødé ✓ 日本語", "0" * 100]


@pytest.mark.parametrize("data", SAMPLES)
@pytest.mark.parametrize("level", ["L", "M", "Q", "H"])
def test_round_trip(data, level):
    if len(data.encode("utf-8")) > q.capacity(10, level):
        with pytest.raises(ValueError):
            q.encode(data, ecc=level)
        return
    m = q.encode(data, ecc=level)
    out, version, lvl, mask = decode(m.modules)
    assert out == data.encode("utf-8")
    assert (version, lvl, mask) == (m.version, level, m.mask)


def test_every_version_round_trips():
    seen = set()
    for v in range(1, 11):
        for lvl in q.ECC_LEVELS:
            cap = q.capacity(v, lvl)
            data = "".join(chr(0x41 + (i % 26)) for i in range(cap))
            m = q.encode(data, ecc=lvl)
            assert m.version == v, (v, lvl, m.version)
            assert decode(m.modules)[0] == data.encode()
            seen.add((v, lvl))
    assert len(seen) == 40


def test_smallest_version_is_chosen():
    assert q.encode("A", ecc="M").version == 1
    assert q.encode("A" * (q.capacity(1, "M") + 1), ecc="M").version == 2


def test_finder_patterns_and_timing():
    m = q.encode("https://alerts.example.org/v1/enrol/abc", ecc="M").modules
    n = len(m)
    for r0, c0 in ((0, 0), (0, n - 7), (n - 7, 0)):
        for r in range(7):
            for c in range(7):
                ring = max(abs(r - 3), abs(c - 3))
                assert m[r0 + r][c0 + c] == (ring != 2), (r0, c0, r, c)
    for i in range(8, n - 8):
        assert m[6][i] == (i % 2 == 0) and m[i][6] == (i % 2 == 0)


def test_masks_are_all_used_somewhere():
    masks = {q.encode(f"sample-{i}", ecc="M").mask for i in range(120)}
    assert len(masks) >= 4                              # the penalty rule really chooses between masks


# ------------------------------------------------------------------ refusals
@pytest.mark.parametrize("bad", [None, 12, b"bytes", ["x"]])
def test_non_text_refused(bad):
    with pytest.raises(ValueError):
        q.encode(bad)
    with pytest.raises(ValueError):
        q.svg(bad)


@pytest.mark.parametrize("ecc", ["", "m", "X", None, 1])
def test_bad_level_refused(ecc):
    with pytest.raises(ValueError):
        q.encode("x", ecc=ecc)


@pytest.mark.parametrize("scale", [0, 17, -1, 2.5, "4", True, None])
def test_bad_scale_refused(scale):
    with pytest.raises(ValueError):
        q.svg("x", scale=scale)


def test_too_long_refused():
    with pytest.raises(ValueError):
        q.svg("x" * (q.capacity(10, "M") + 1))


# ------------------------------------------------------------------ SVG shape
HOSTILE = ['"><script>alert(1)</script>', "<svg onload=alert(1)>", "javascript:alert(1)", "]]><!--", "&amp;&lt;"]


@pytest.mark.parametrize("data", HOSTILE + ["https://alerts.example.org/v1/enrol/token-0001"])
def test_svg_is_paths_only_and_never_contains_the_data(data):
    s = q.svg(data, scale=3)
    root = ET.fromstring(s)
    assert root.tag == "{http://www.w3.org/2000/svg}svg"
    assert {c.tag for c in root} == {"{http://www.w3.org/2000/svg}path"}
    for el in root.iter():
        for k, v in el.attrib.items():
            assert not k.lower().startswith("on"), k
            assert "javascript" not in v.lower() and "url(" not in v.lower()
        assert not (el.text or "").strip()
    low = s.lower()
    for bad in ("script", "<text", "<a ", "href", "foreignobject", "<image", "<style", "data:"):
        assert bad not in low, bad
    assert data not in s and "alert" not in s
    assert re.fullmatch(r'[A-Za-z0-9 ="./:#_<>\-]+', s), "only drawing characters"


def test_svg_draws_the_matrix():
    data = "https://alerts.example.org/v1/enrol/token-0002"
    m = q.encode(data)
    s = q.svg(data, scale=2)
    full = m.size + 2 * q.QUIET_ZONE
    assert f'viewBox="0 0 {full} {full}"' in s and f'width="{full * 2}"' in s
    d = re.findall(r'<path fill="#000000" d="([^"]*)"', s)[0]
    drawn = [[False] * m.size for _ in range(m.size)]
    for x, y, w in re.findall(r"M(\d+) (\d+)h(\d+)v1h-\d+z", d):
        for i in range(int(w)):
            drawn[int(y) - q.QUIET_ZONE][int(x) - q.QUIET_ZONE + i] = True
    assert tuple(tuple(r) for r in drawn) == m.modules
    assert decode(drawn)[0] == data.encode()


def test_module_has_no_network_or_process_imports():
    src = open(q.__file__, encoding="utf-8").read()
    for bad in ("import socket", "urllib", "http.client", "subprocess", "requests", "os.system", "eval(", "exec("):
        assert bad not in src, bad
    assert src.startswith("# SPDX-License-Identifier: Apache-2.0")
