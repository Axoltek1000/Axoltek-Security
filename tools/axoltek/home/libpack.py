# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Compact binary universal-remote library ("AXLB" v1), introduced with device v2.9.8.

One format serves both the library built into the device and the per-category library files it can
load (one file per category, so a sweep reads one small file). Records are fixed-size and
little-endian, so the device can read records in place: set N is at
sets_off + 16*N, key M at keys_off + 12*M. Strings are NUL-terminated ASCII in one pool.

  header  32 B  "AXLB", u8 version=1, u8 class_count, u16 brand_count, u16 set_count, u16 src_count,
                u32 key_count, u32 strings_bytes, u32 raw_bytes, u32 reserved, u32 crc32 (of all
                bytes after the header)
  classes 6 B   u8 class_id (index in LIB_CLASSES), u8 0, u16 first_set, u16 set_count
  brands  4 B   u32 string offset                           (sets of a class are in NZ brand order)
  sources 4 B   u32 string offset  "source|licence|commit7" (per-file provenance stays in PROVENANCE.csv
                next to the library; a set bound as a profile records lib CRC + set index)
  sets   16 B   u16 brand, u16 source, u32 label_off, u32 first_key, u8 key_count, u8 test_slot,
                u8 class_id, u8 flags (bit0 = climate OFF-only set, bit1 = label is the text after
                "<brand> ", so the brand is not stored twice, bit2 = power-sweep step: the first set of
                its class whose test code is new, libcatalog.sweep(); v2.9.8 firmware sweeps these)
  keys   12 B   u8 key_id (LIB_KEYS), u8 kind (tx-gate TxCodeKind), u8 proto (ircodes id; 0 = RAW),
                u8 bits (RAW: carrier kHz), u32 lo, u32 hi
                decoded: data = hi:lo (up to 64 bits, transmission order, as on the device)
                RAW:     lo = offset in the raw area, hi = edge count
  strings       NUL-terminated
  raw           rawpack v1 bytes (varint count + zigzag deltas, NOT base64), back to back
"""
from __future__ import annotations

import base64
import struct
import zlib
from typing import Dict, List, Tuple

from . import ircodes, libcatalog, rawpack

MAGIC = b"AXLB"
VERSION = 1
HDR = struct.Struct("<4sBBHHHIIIII")
CLS = struct.Struct("<BBHH")
OFF = struct.Struct("<I")
SET = struct.Struct("<HHIIBBBB")
KEY = struct.Struct("<BBBBII")
assert HDR.size == 32 and SET.size == 16 and KEY.size == 12


class LibPackError(ValueError):
    pass


def _raw_bytes(edges: List[int]) -> bytes:
    return base64.b64decode(rawpack.pack(edges))


def pack(sets: List[Dict]) -> bytes:
    """Sets (libcatalog.build output, device order) -> AXLB bytes."""
    strings = bytearray()
    str_ix: Dict[str, int] = {}

    def s_off(t: str) -> int:
        t = str(t).encode("ascii", "replace").decode("ascii")
        if t not in str_ix:
            str_ix[t] = len(strings)
            strings.extend(t.encode("ascii") + b"\0")
        return str_ix[t]

    brands: List[str] = []
    srcs: List[str] = []
    cls_rows: List[Tuple[int, int, int]] = []
    set_rows, key_rows = bytearray(), bytearray()
    raw = bytearray()
    raw_ix: Dict[bytes, int] = {}
    nkeys = 0
    for ci, cls in enumerate(libcatalog.LIB_CLASSES):
        mine = [s for s in sets if s["cls"] == cls]
        if mine:
            cls_rows.append((ci, len(set_rows) // SET.size, len(mine)))
        seen_codes = set()
        for s in mine:
            if s["brand"] not in brands:
                brands.append(s["brand"])
            p = s["prov"]
            src = "|".join((p["source"], p.get("licence", ""), str(p.get("commit", ""))[:7]))
            if src not in srcs:
                srcs.append(src)
            keys = list(s["keys"].items())
            if not 1 <= len(keys) <= 255:
                raise LibPackError(f"{s['id']}: {len(keys)} keys")
            slot = [k for k, _ in keys].index(s["test"])
            label, flags = s["label"], 1 if cls == "climate_off" else 0
            if label.startswith(s["brand"] + " "):
                label, flags = label[len(s["brand"]) + 1:], flags | 2
            if s["test"] and (cls != "climate_off" or s["test"] == "power_off"):
                ck = libcatalog.code_key(s["keys"][s["test"]])
                if ck not in seen_codes:              # = libcatalog.sweep(): one step per distinct code
                    seen_codes.add(ck)
                    flags |= 4
            set_rows += SET.pack(brands.index(s["brand"]), srcs.index(src), s_off(label), nkeys, len(keys), slot,
                                 ci, flags)
            for k, c in keys:
                kind = libcatalog.KIND_IDS[libcatalog.KEY_KIND.get(k, "other")]
                if libcatalog.is_raw(c):
                    b = _raw_bytes(c["raw"])
                    if b not in raw_ix:
                        raw_ix[b] = len(raw)
                        raw.extend(b)
                    key_rows += KEY.pack(libcatalog.LIB_KEYS.index(k), kind, 0, c["carrier"] // 1000, raw_ix[b], len(c["raw"]))
                else:
                    d = c["data"]
                    key_rows += KEY.pack(libcatalog.LIB_KEYS.index(k), kind, ircodes.proto_id(c["proto"]), c["bits"],
                                         d & 0xFFFFFFFF, d >> 32)
                nkeys += 1
    brand_offs = [s_off(b) for b in brands]
    src_offs = [s_off(x) for x in srcs]
    body = bytearray()
    for r in cls_rows:
        body += CLS.pack(r[0], 0, r[1], r[2])
    for o in brand_offs:
        body += OFF.pack(o)
    for o in src_offs:
        body += OFF.pack(o)
    body += set_rows + key_rows + strings + raw
    hdr = HDR.pack(MAGIC, VERSION, len(cls_rows), len(brands), len(set_rows) // SET.size, len(srcs), nkeys,
                   len(strings), len(raw), 0, zlib.crc32(bytes(body)) & 0xFFFFFFFF)
    return hdr + bytes(body)


def unpack(blob: bytes) -> List[Dict]:
    """AXLB bytes -> [{cls, brand, label, source, test, keys: {key: code}}] (validates everything)."""
    if len(blob) < HDR.size:
        raise LibPackError("short file")
    magic, ver, ncls, nbr, nsets, nsrc, nkeys, nstr, nraw, _r, crc = HDR.unpack_from(blob)
    if magic != MAGIC or ver != VERSION:
        raise LibPackError("not an AXLB v1 file")
    body = blob[HDR.size:]
    if zlib.crc32(body) & 0xFFFFFFFF != crc:
        raise LibPackError("CRC mismatch")
    pos = 0
    cls_rows = []
    for _ in range(ncls):
        cls_rows.append(CLS.unpack_from(body, pos))
        pos += CLS.size
    brand_offs = [OFF.unpack_from(body, pos + 4 * i)[0] for i in range(nbr)]
    pos += 4 * nbr
    src_offs = [OFF.unpack_from(body, pos + 4 * i)[0] for i in range(nsrc)]
    pos += 4 * nsrc
    sets_off, keys_off = pos, pos + SET.size * nsets
    str_off = keys_off + KEY.size * nkeys
    raw_off = str_off + nstr
    if raw_off + nraw != len(body):
        raise LibPackError("section sizes do not add up")

    def s_at(o: int) -> str:
        if not 0 <= o < nstr:
            raise LibPackError("string offset out of range")
        e = body.index(b"\0", str_off + o, raw_off)
        return body[str_off + o:e].decode("ascii")

    out = []
    for i in range(nsets):
        b, src, lab, fk, nk, slot, ci, flags = SET.unpack_from(body, sets_off + SET.size * i)
        if b >= nbr or src >= nsrc or ci >= len(libcatalog.LIB_CLASSES) or fk + nk > nkeys or slot >= nk:
            raise LibPackError(f"set {i}: index out of range")
        keys: Dict[str, Dict] = {}
        for j in range(nk):
            kid, kind, proto, bits, lo, hi = KEY.unpack_from(body, keys_off + KEY.size * (fk + j))
            k = libcatalog.LIB_KEYS[kid]
            if proto == 0:
                if lo + 1 > nraw:
                    raise LibPackError("raw offset out of range")
                edges = _read_raw(body[raw_off + lo:raw_off + nraw], hi)
                keys[k] = {"raw": edges, "carrier": bits * 1000}
            else:
                keys[k] = {"proto": ircodes.PROTO_NAMES[proto], "bits": bits, "data": lo | (hi << 32)}
        cls = libcatalog.LIB_CLASSES[ci]
        if cls == "climate_off" and (set(keys) != {"power_off"} or not flags & 1):
            raise LibPackError(f"set {i}: climate set is not OFF-only")
        if flags & 1 and cls != "climate_off":
            raise LibPackError(f"set {i}: OFF-only flag on a non-climate set")
        brand = s_at(brand_offs[b])
        out.append({"cls": cls, "brand": brand, "label": (brand + " " + s_at(lab)) if flags & 2 else s_at(lab), "source": s_at(src_offs[src]),
                    "test": list(keys)[slot], "keys": keys, "sweep": bool(flags & 4)})
    return out


def _read_raw(buf: bytes, n_expected: int) -> List[int]:
    pos = 0

    def rd() -> int:
        nonlocal pos
        v, sh = 0, 0
        while True:
            if pos >= len(buf) or sh > 28:
                raise LibPackError("truncated raw varint")
            b = buf[pos]
            pos += 1
            v |= (b & 0x7F) << sh
            if not b & 0x80:
                return v
            sh += 7

    n = rd()
    if n != n_expected or not 1 <= n <= rawpack.MAX_EDGES:
        raise LibPackError("raw edge count mismatch")
    out: List[int] = []
    for i in range(n):
        u = rd()
        d = (u >> 1) if not u & 1 else -((u + 1) >> 1)
        e = (out[i - 2] if i >= 2 else 0) + d
        if not 1 <= e <= 65535:
            raise LibPackError("raw edge out of range")
        out.append(e)
    return out


def size_report(sets: List[Dict]) -> Dict:
    """Measured sizes: whole library, per-class homefs files, and the decoded vs raw split."""
    blob = pack(sets)
    hdr = HDR.unpack_from(blob)
    ncls, nbr, nsets, nsrc, nkeys, nstr, nraw = hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7], hdr[8]
    n_raw_keys = sum(1 for s in sets for c in s["keys"].values() if libcatalog.is_raw(c))
    per_class = {}
    for cls in libcatalog.LIB_CLASSES:
        mine = [s for s in sets if s["cls"] == cls]
        if mine:
            b = pack(mine)
            per_class[cls] = {"bytes": len(b), "deflate": len(zlib.compress(b, 9))}
    return {
        "total_bytes": len(blob), "deflate_bytes": len(zlib.compress(blob, 9)),
        "header": HDR.size, "class_index": CLS.size * ncls, "brand_table": 4 * nbr, "source_table": 4 * nsrc,
        "set_records": SET.size * nsets, "key_records": KEY.size * nkeys, "strings": nstr, "raw_area": nraw,
        "sets": nsets, "keys": nkeys, "decoded_keys": nkeys - n_raw_keys, "raw_keys": n_raw_keys,
        "decoded_key_bytes": KEY.size * (nkeys - n_raw_keys), "raw_key_bytes": KEY.size * n_raw_keys + nraw,
        "per_class_files": per_class,
    }
