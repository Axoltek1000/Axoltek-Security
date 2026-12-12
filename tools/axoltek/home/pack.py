# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Signed, versioned library packs (``.axopack``) for device v2.9.9. PC side; never transmits.

A pack carries the universal-remote library to a device's storage without a firmware update:

  manifest.json   canonical JSON (sorted keys, no spaces, ASCII): format, name, calendar version,
                  prev_version, min_fw, key_id, the payload files with SHA-256, their 64 KB shards with
                  SHA-256, the sources (licence + commits), the measured budget
  manifest.sig    ECDSA P-256 / SHA-256 (DER) over the exact manifest bytes, by the project release key
                  (the device holds the release public key). The manifest holds
                  every shard's SHA-256, so the one signature covers the whole pack.
  index.bin       AXPI v1 brand index (below)
  entries.bin     the AXLB v1 code library (libpack.py), the same library the device ships with
  climate.bin     AXCL v1 heat pump / AC candidates (climate_catalog.py)
  NOTICE.txt      third-party notices plus the full licence texts
  PROVENANCE.csv  one row per set: source, licence, file, commit

Payload files are split into shards of at most 64 KB (``<file>.<n>``); install and delta updates move
whole shards. The ``.axopack`` container is: "AXPK", u8 version=1, u8 0, u16 entry count, then entries
{u8 name length, name, u32 length, bytes}: manifest.json, manifest.sig (absent = unsigned, which a
device refuses), then the shards in manifest order. Building is deterministic: the same inputs give
the same manifest and shard bytes (the ECDSA signature itself is randomised).

index.bin v1: header 16 B "AXPI", u8 version=1, u8 0, u16 count, u32 strings_bytes, u32 crc32 (body);
records 16 B {u8 class (0-7 = libcatalog.LIB_CLASSES, 8 = climate engine), u8 transports (bit0 decoded
IR, bit1 raw IR, bit2 AC engine), u16 flags (bit0 OFF-only), u32 brand string offset, u16 first,
u16 count (sets in entries.bin, or brands in climate.bin), u32 0}; then NUL-terminated strings.

Install (device side; host model ``DeviceModel`` below, same status words): USB serial
only, storage only. ``pack_install`` op=begin (manifest size, SHA-256, signature) -> put (manifest
chunks: hash, signature, manifest rules, space budget) -> put / keep per shard (1 KB chunks, SHA-256 per
shard; keep copies an unchanged shard from the installed version) -> commit (atomic swap:
packs/<name> -> .old/<name>, .staging/<name> -> packs/<name>, then .old removed). A power loss at any
point leaves the previous pack usable (``recover``).

    python -m axoltek.home.pack build --out DIR [--key PEM] [--version 2026.11.21]
    python -m axoltek.home.pack verify PACK [--pub PEM]
    python -m axoltek.home.pack keygen --key PEM --pub PEM   (maintainer, once)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import re
import struct
import sys
import zlib
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from . import bundle, climate_catalog, irdecode, irframes, libcatalog, libdata, libpack

FORMAT = "axopack"
FORMAT_VERSION = 1
SHARD_BYTES = 64 * 1024
MAX_SHARDS = 48
MAX_MANIFEST_BYTES = 16 * 1024
MAX_INSTALLED_BYTES = 1536 * 1024          # nz-core budget (installed, LittleFS blocks included)
MIN_FREE_AFTER = 512 * 1024                # refuse an install whose PEAK would leave less free
HOMEFS_BYTES = 0x480000
FS_BLOCK = 4096
CHUNK_BYTES = 1024
DEVICE_CHUNK_B64_MAX = 2048
MIN_FW = "2.9.9"
NZ_CORE = "nz-core"
NZ_CORE_VERSION = "2026.11.21"
PACK_ROOT, STAGING_ROOT, OLD_ROOT = "/lib/packs", "/lib/.staging", "/lib/.old"
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,15}")
VERSION_RE = re.compile(r"20\d\d\.(?:[1-9]|1[0-2])\.(?:[1-9]|[12]\d|3[01])(?:\.\d{1,3})?")
SHARD_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,24}")
PAYLOAD_ORDER = ("index.bin", "entries.bin", "climate.bin", "NOTICE.txt", "PROVENANCE.csv")

CONTAINER_MAGIC = b"AXPK"
CONTAINER_VERSION = 1
IDX_MAGIC = b"AXPI"
IDX_HDR = struct.Struct("<4sBBHII")
IDX_REC = struct.Struct("<BBHIHHI")
assert IDX_HDR.size == 16 and IDX_REC.size == 16
IDX_CLASS_CLIMATE = 8
T_DECODED, T_RAW, T_ENGINE = 1, 2, 4
F_OFF_ONLY = 1

# Release public key the platform checks packs against before install (base64 of the DER
# SubjectPublicKeyInfo). Absent until a release key is published: then no pack can be installed.
RELEASE_KEY_PATH = libdata.DATA_DIR.parent / "packs" / "release-public.spki.b64"


class PackError(ValueError):
    pass


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def fs_bytes(size: int) -> int:
    """LittleFS cost of one file: whole 4 KB blocks plus one metadata block."""
    return -(-size // FS_BLOCK) * FS_BLOCK + FS_BLOCK


# ---- payload ------------------------------------------------------------------------------------------
def build_index(sets: List[Dict], climate: List[Dict]) -> bytes:
    strings = bytearray()
    ix: Dict[str, int] = {}

    def s_off(t: str) -> int:
        t = t.encode("ascii", "replace").decode("ascii")
        if t not in ix:
            ix[t] = len(strings)
            strings.extend(t.encode("ascii") + b"\0")
        return ix[t]

    recs = bytearray()
    n = 0
    i = 0
    while i < len(sets):
        s = sets[i]
        j = i
        tr = 0
        while j < len(sets) and sets[j]["cls"] == s["cls"] and sets[j]["brand"] == s["brand"]:
            for c in sets[j]["keys"].values():
                tr |= T_RAW if "raw" in c else T_DECODED
            j += 1
        if j - i > 0xFFFF or i > 0xFFFF:
            raise PackError("index range too large")
        ci = libcatalog.LIB_CLASSES.index(s["cls"])
        recs += IDX_REC.pack(ci, tr, F_OFF_ONLY if s["cls"] == "climate_off" else 0, s_off(s["brand"]), i, j - i, 0)
        n += 1
        i = j
    for bi, e in enumerate(climate):
        recs += IDX_REC.pack(IDX_CLASS_CLIMATE, 0 if e["no_engine"] else T_ENGINE, 0, s_off(e["brand"]), bi, 1, 0)
        n += 1
    body = bytes(recs + strings)
    return IDX_HDR.pack(IDX_MAGIC, 1, 0, n, len(strings), zlib.crc32(body) & 0xFFFFFFFF) + body


def read_index(blob: bytes) -> List[Dict]:
    if len(blob) < IDX_HDR.size:
        raise PackError("index: short file")
    magic, ver, _r, n, nstr, crc = IDX_HDR.unpack_from(blob)
    body = blob[IDX_HDR.size:]
    if magic != IDX_MAGIC or ver != 1 or zlib.crc32(body) & 0xFFFFFFFF != crc or n * IDX_REC.size + nstr != len(body):
        raise PackError("index: bad header / CRC / sizes")
    so = n * IDX_REC.size
    out = []
    for k in range(n):
        ci, tr, fl, bo, first, cnt, _z = IDX_REC.unpack_from(body, k * IDX_REC.size)
        if bo >= nstr or ci > IDX_CLASS_CLIMATE:
            raise PackError("index: record out of range")
        e = body.index(b"\0", so + bo)
        out.append({"class": "climate" if ci == IDX_CLASS_CLIMATE else libcatalog.LIB_CLASSES[ci],
                    "brand": body[so + bo:e].decode("ascii"), "transports": tr, "off_only": bool(fl & F_OFF_ONLY),
                    "first": first, "count": cnt})
    return out


def notice_text() -> str:
    parts = [libdata.NOTICE.read_text(encoding="utf-8").rstrip(), "",
             f"[axoltek-climate] Heat pump / air-conditioner candidate catalogue ({climate_catalog.ENGINE['name']} "
             f"{climate_catalog.ENGINE['version']}), authored by Axoltek, licensed "
             f"{climate_catalog.ENGINE['licence']}.", ""]
    for p in sorted(libdata.LICENSES.glob("*.txt")):
        parts += ["=" * 72, f"LICENSES/{p.name}", "=" * 72, p.read_text(encoding="utf-8").rstrip(), ""]
    return "\n".join(parts) + "\n"


def sources_of(sets: List[Dict]) -> List[Dict]:
    """Aggregated pack sources: {source, licence, sets, commits (7-char, sorted)}; every one is allowlisted."""
    agg: Dict[str, Dict] = {}
    for s in sets:
        src, lic, commit = (s["source"].split("|") + ["", "", ""])[:3]
        ok, why = bundle.source_decision(src, lic, commit if src in bundle.THIRD_PARTY_SOURCES else None)
        if not ok:
            raise PackError(f"set {s['label']!r}: {why}")
        a = agg.setdefault(src, {"source": src, "licence": lic or bundle.SHIPPABLE_SOURCES[src], "sets": 0,
                                 "commits": set()})
        a["sets"] += 1
        if commit:
            a["commits"].add(commit)
    eng = climate_catalog.ENGINE
    eng_commit = eng.get("commit") if eng["source"] in bundle.THIRD_PARTY_SOURCES else None
    ok, why = bundle.source_decision(eng["source"], eng["licence"], eng_commit)
    if not ok:
        raise PackError(why)
    agg.setdefault(eng["source"], {"source": eng["source"], "licence": eng["licence"], "sets": 0, "commits": set()})
    return [{**a, "commits": sorted(a["commits"])} for _, a in sorted(agg.items())]


def payload(library: Optional[bytes] = None, provenance: Optional[str] = None) -> Tuple[Dict[str, bytes], Dict]:
    """The pack's payload files and the info block for the manifest. Checks the ship rules first."""
    lib = libdata.blob() if library is None else library
    sets = libpack.unpack(lib)                       # CRC, ranges, climate OFF-only (raises)
    if library is None:
        errs = libdata.check()
        if errs:
            raise PackError("library release check: " + "; ".join(errs[:3]))
    prov = libdata.PROVENANCE.read_text(encoding="utf-8") if provenance is None else provenance
    check_provenance(prov, len(sets))
    for s in sets:
        if s["cls"] not in libcatalog.LIB_CLASSES:
            raise PackError(f"class {s['cls']} is not a library class")
    clim = climate_catalog.entries()
    files = {"index.bin": build_index(sets, clim), "entries.bin": lib, "climate.bin": climate_catalog.pack(clim),
             "NOTICE.txt": notice_text().encode("utf-8"), "PROVENANCE.csv": prov.encode("utf-8")}
    info = {"library": {"format": "AXLB", "version": libpack.VERSION, "sets": len(sets),
                        "keys": sum(len(s["keys"]) for s in sets),
                        "crc32": "%08x" % (zlib.crc32(lib[libpack.HDR.size:]) & 0xFFFFFFFF)},
            "climate": {"format": "AXCL", "version": climate_catalog.VERSION, "brands": len(clim),
                        "candidates": sum(len(e["candidates"]) for e in clim),
                        "engine": climate_catalog.ENGINE["name"], "engine_version": climate_catalog.ENGINE["version"],
                        "device_engine_version": list(climate_catalog.DEVICE_ENGINE_VERSION)},
            "sources": sources_of(sets), "golden": golden_round_trip(sets)}
    return files, info


def golden_round_trip(sets: List[Dict]) -> Dict:
    """Golden-vector check of every decoded key in the pack: synthesise the frame with the host twin of the
    device encoder (irframes) and decode it back (irdecode). A protocol whose every key round-trips gets the
    "library-tested" badge; the rest stay "unverified" (still shipped: they are sent exactly as stored)."""
    per: Dict[str, List[int]] = {}
    for s in sets:
        for c in s["keys"].values():
            if "raw" in c:
                continue
            ok = irdecode.decode(irframes.encode_frame(c["proto"], c["bits"], c["data"])) == (c["proto"], c["bits"], c["data"])
            r = per.setdefault(c["proto"], [0, 0])
            r[0 if ok else 1] += 1
    return {"decoded_keys": sum(a + b for a, b in per.values()), "round_trip_ok": sum(a for a, _ in per.values()),
            "library_tested": sorted(p for p, (a, b) in per.items() if b == 0),
            "unverified": sorted(p for p, (a, b) in per.items() if b)}


def check_provenance(text: str, n_sets: int) -> None:
    import csv
    rows = list(csv.DictReader(io.StringIO(text)))
    shipped = [r for r in rows if r.get("shipped") == "yes"]
    if len(shipped) != n_sets:
        raise PackError(f"PROVENANCE lists {len(shipped)} shipped sets, library has {n_sets}")
    for r in shipped:
        src = r.get("source", "")
        if src in ("irdb-local", "user-import") or "_Converted_" in (r.get("file") or ""):
            raise PackError(f"{r.get('id')}: import-only provenance in a pack")
        ok, why = bundle.source_decision(src, r.get("licence"), r.get("commit") if src in bundle.THIRD_PARTY_SOURCES else None)
        if not ok:
            raise PackError(f"{r.get('id')}: {why}")
        if src == "flipper-irdb" and "cc0_verified=True" not in (r.get("extra") or ""):
            raise PackError(f"{r.get('id')}: Flipper-IRDB row not CC0-verified")


# ---- manifest, shards, signature ------------------------------------------------------------------------
def shard_files(files: Dict[str, bytes]) -> Tuple[List[Dict], Dict[str, bytes]]:
    rows, blobs = [], {}
    for name in PAYLOAD_ORDER:
        data = files[name]
        shards = []
        for k in range(0, max(len(data), 1), SHARD_BYTES):
            sid = f"{name}.{k // SHARD_BYTES}"
            b = data[k:k + SHARD_BYTES]
            shards.append({"id": sid, "size": len(b), "sha256": sha256(b)})
            blobs[sid] = b
        rows.append({"name": name, "size": len(data), "sha256": sha256(data), "shards": shards})
    return rows, blobs


def make_manifest(name: str, version: str, files: Dict[str, bytes], info: Dict, key_id: str = "",
                  prev_version: str = "") -> Tuple[Dict, Dict[str, bytes]]:
    if not NAME_RE.fullmatch(name):
        raise PackError("pack name: 1-16 of a-z 0-9 -")
    if not VERSION_RE.fullmatch(version) or (prev_version and not VERSION_RE.fullmatch(prev_version)):
        raise PackError("version: calendar version YYYY.M.D[.n]")
    rows, blobs = shard_files(files)
    if len(blobs) > MAX_SHARDS:
        raise PackError(f"{len(blobs)} shards, at most {MAX_SHARDS}")
    m = {"format": FORMAT, "format_version": FORMAT_VERSION, "name": name, "version": version,
         "prev_version": prev_version, "min_fw": MIN_FW, "key_id": key_id, "shard_bytes": SHARD_BYTES,
         "catalog_version": info["library"]["crc32"], "files": rows, **info}
    m["budget"] = budget(m)
    if m["budget"]["installed_fs_bytes"] > MAX_INSTALLED_BYTES:
        raise PackError(f"pack needs {m['budget']['installed_fs_bytes']} bytes installed, budget {MAX_INSTALLED_BYTES}")
    return m, blobs


def shard_list(m: Dict) -> List[Dict]:
    return [s for f in m["files"] for s in f["shards"]]


def budget(m: Dict, manifest_bytes: int = MAX_MANIFEST_BYTES, sig_bytes: int = 72) -> Dict:
    shards = shard_list(m)
    raw = sum(s["size"] for s in shards)
    inst = sum(fs_bytes(s["size"]) for s in shards) + fs_bytes(manifest_bytes) + fs_bytes(sig_bytes) + FS_BLOCK
    return {"payload_bytes": raw, "installed_fs_bytes": inst, "shards": len(shards),
            "largest_shard": max((s["size"] for s in shards), default=0),
            "peak_fs_bytes_update": 2 * inst,      # old pack + full staging (delta keeps copy too)
            "max_installed_bytes": MAX_INSTALLED_BYTES, "min_free_after": MIN_FREE_AFTER}


def key_id_of(spki_der: bytes) -> str:
    return sha256(spki_der)[:16]


def _crypto():
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    return hashes, serialization, ec


def generate_key():
    _h, _s, ec = _crypto()
    return ec.generate_private_key(ec.SECP256R1())


def public_der(key) -> bytes:
    _h, ser, _ec = _crypto()
    pub = key.public_key() if hasattr(key, "public_key") else key
    return pub.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)


def sign(manifest_bytes: bytes, key) -> bytes:
    hashes, _s, ec = _crypto()
    return key.sign(manifest_bytes, ec.ECDSA(hashes.SHA256()))


def verify_sig(manifest_bytes: bytes, sig: bytes, spki_der: bytes) -> bool:
    hashes, ser, ec = _crypto()
    from cryptography.exceptions import InvalidSignature
    try:
        pub = ser.load_der_public_key(spki_der)
        if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp256r1":
            return False
        pub.verify(sig, manifest_bytes, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def build(name: str = NZ_CORE, version: str = NZ_CORE_VERSION, key=None, prev_version: str = "",
          library: Optional[bytes] = None, provenance: Optional[str] = None) -> Dict:
    """{manifest, manifest_bytes, sig (b"" unsigned), shards {id: bytes}, files {name: bytes}}."""
    files, info = payload(library, provenance)
    kid = key_id_of(public_der(key)) if key is not None else ""
    m, blobs = make_manifest(name, version, files, info, kid, prev_version)
    mb = canonical(m)
    if len(mb) > MAX_MANIFEST_BYTES:
        raise PackError(f"manifest is {len(mb)} bytes, at most {MAX_MANIFEST_BYTES}")
    return {"manifest": m, "manifest_bytes": mb, "sig": sign(mb, key) if key is not None else b"",
            "shards": blobs, "files": files}


# ---- container ---------------------------------------------------------------------------------------
def to_container(p: Dict) -> bytes:
    ents = [("manifest.json", p["manifest_bytes"])]
    if p["sig"]:
        ents.append(("manifest.sig", p["sig"]))
    ents += [(s["id"], p["shards"][s["id"]]) for s in shard_list(p["manifest"])]
    out = bytearray(CONTAINER_MAGIC + struct.pack("<BBH", CONTAINER_VERSION, 0, len(ents)))
    for n, b in ents:
        nb = n.encode("ascii")
        out += struct.pack("<B", len(nb)) + nb + struct.pack("<I", len(b)) + b
    return bytes(out)


def check_manifest(m: Dict) -> None:
    """Structural manifest rules (the device applies the same)."""
    if not isinstance(m, dict) or m.get("format") != FORMAT or m.get("format_version") != FORMAT_VERSION:
        raise PackError("not an axopack v1 manifest")
    if not NAME_RE.fullmatch(str(m.get("name", ""))) or not VERSION_RE.fullmatch(str(m.get("version", ""))):
        raise PackError("bad name / version")
    if m.get("shard_bytes") != SHARD_BYTES:
        raise PackError("bad shard size")
    names = [f.get("name") for f in m.get("files", [])]
    if names != list(PAYLOAD_ORDER):
        raise PackError("unexpected payload file list")
    seen = set()
    shards = shard_list(m)
    if not 1 <= len(shards) <= MAX_SHARDS:
        raise PackError("shard count")
    for s in shards:
        if not SHARD_ID_RE.fullmatch(str(s.get("id", ""))) or s["id"] in seen or s["id"].startswith("."):
            raise PackError("bad shard id")
        seen.add(s["id"])
        if not isinstance(s.get("size"), int) or not 0 <= s["size"] <= SHARD_BYTES:
            raise PackError("bad shard size")
        if not re.fullmatch(r"[0-9a-f]{64}", str(s.get("sha256", ""))):
            raise PackError("bad shard hash")
    for src in m.get("sources", []):
        c = (src.get("commits") or [None])[0] if src.get("source") in bundle.THIRD_PARTY_SOURCES else None
        ok, why = bundle.source_decision(src.get("source"), src.get("licence"), c)
        if not ok:
            raise PackError(why)


def read_container(blob: bytes, spki_der: Optional[bytes] = None, require_sig: bool = True) -> Dict:
    """Parses and verifies a .axopack: entry list, manifest rules, signature, every shard hash, payload."""
    if blob[:4] != CONTAINER_MAGIC or len(blob) < 8:
        raise PackError("not an .axopack file")
    ver, _r, n = struct.unpack_from("<BBH", blob, 4)
    if ver != CONTAINER_VERSION:
        raise PackError("container version")
    pos, ents = 8, []
    for _ in range(n):
        if pos + 1 > len(blob):
            raise PackError("truncated")
        ln = blob[pos]
        name = blob[pos + 1:pos + 1 + ln].decode("ascii", "replace")
        pos += 1 + ln
        if pos + 4 > len(blob):
            raise PackError("truncated")
        (size,) = struct.unpack_from("<I", blob, pos)
        pos += 4
        if pos + size > len(blob):
            raise PackError("truncated")
        ents.append((name, blob[pos:pos + size]))
        pos += size
    if pos != len(blob):
        raise PackError("trailing bytes")
    d = dict(ents)
    if len(d) != len(ents) or ents[0][0] != "manifest.json":
        raise PackError("bad entry list")
    mb = d["manifest.json"]
    try:
        m = json.loads(mb)
    except ValueError:
        raise PackError("manifest is not JSON")
    if canonical(m) != mb:
        raise PackError("manifest is not canonical")
    check_manifest(m)
    sig = d.get("manifest.sig", b"")
    if require_sig:
        if not sig:
            raise PackError("unsigned pack")
        if spki_der is None or m.get("key_id") != key_id_of(spki_der) or not verify_sig(mb, sig, spki_der):
            raise PackError("signature does not verify")
    want = [s["id"] for s in shard_list(m)]
    got = [k for k, _ in ents if k not in ("manifest.json", "manifest.sig")]
    if got != want:
        raise PackError("shard list does not match the manifest")
    for s in shard_list(m):
        if len(d[s["id"]]) != s["size"] or sha256(d[s["id"]]) != s["sha256"]:
            raise PackError(f"shard {s['id']}: hash mismatch")
    files = {f["name"]: b"".join(d[s["id"]] for s in f["shards"]) for f in m["files"]}
    for f in m["files"]:
        if sha256(files[f["name"]]) != f["sha256"]:
            raise PackError(f"{f['name']}: hash mismatch")
    libpack.unpack(files["entries.bin"])
    climate_catalog.unpack(files["climate.bin"])
    read_index(files["index.bin"])
    return {"manifest": m, "manifest_bytes": mb, "sig": sig, "shards": {k: d[k] for k in want}, "files": files}


# ---- install plan (PC -> device RPC payloads) -----------------------------------------------------------
def _chunks(b: bytes) -> List[bytes]:
    return [b[i:i + CHUNK_BYTES] for i in range(0, len(b), CHUNK_BYTES)] or [b""]


def install_plan(p: Dict, installed: Optional[Dict[str, str]] = None) -> List[Dict]:
    """RPC payloads for one install. installed: shard id -> sha256 of the version on the device
    (from pack_list); unchanged shards are kept device-side instead of re-sent (delta update)."""
    if not p.get("sig"):
        raise PackError("unsigned pack: the device refuses it")
    mb = p["manifest_bytes"]
    out: List[Dict] = [{"cmd": "pack_install", "op": "begin", "name": p["manifest"]["name"], "size": len(mb),
                        "sha256": sha256(mb), "sig_b64": base64.b64encode(p["sig"]).decode("ascii")}]
    ch = _chunks(mb)
    for i, c in enumerate(ch):
        out.append({"cmd": "pack_install", "op": "put", "part": "manifest", "seq": i, "last": i == len(ch) - 1,
                    "chunk_b64": base64.b64encode(c).decode("ascii")})
    for k, s in enumerate(shard_list(p["manifest"])):
        if installed and installed.get(s["id"]) == s["sha256"]:
            out.append({"cmd": "pack_install", "op": "keep", "shard": k})
            continue
        ch = _chunks(p["shards"][s["id"]])
        for i, c in enumerate(ch):
            out.append({"cmd": "pack_install", "op": "put", "shard": k, "seq": i, "last": i == len(ch) - 1,
                        "chunk_b64": base64.b64encode(c).decode("ascii")})
    out.append({"cmd": "pack_install", "op": "commit"})
    return out


def install(send: Callable[[Dict], Dict], p: Dict, installed: Optional[Dict[str, str]] = None) -> Dict:
    reply: Dict = {"status": "no_reply"}
    for req in install_plan(p, installed):
        reply = send(req)
        if not isinstance(reply, dict) or reply.get("status") != "ok":
            if req.get("op") != "begin":
                send({"cmd": "pack_install", "op": "abort"})
            return reply if isinstance(reply, dict) else {"status": "no_reply"}
    return reply


# ---- host model of the device's pack handler: same rules and status words --------------------
def _ver_tuple(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


class DeviceModel:
    """In-memory homefs + the device's pack_install / pack_list / pack_remove handlers.

    crash_at: name of a commit step ("after_old", "after_new") at which a simulated power loss stops the
    commit; recover() is what the device runs before every pack command."""

    def __init__(self, spki_der: Optional[bytes], fw: str = MIN_FW, capacity: int = HOMEFS_BYTES, used: int = 0):
        self.key = spki_der
        self.fw = fw
        self.capacity = capacity
        self.other_used = used
        self.fs: Dict[str, bytes] = {}
        self.crash_at = ""
        self._reset()

    # -- filesystem helpers
    def used(self) -> int:
        return self.other_used + sum(fs_bytes(len(b)) for b in self.fs.values())

    def free(self) -> int:
        return self.capacity - self.used()

    def _dir(self, d: str) -> Dict[str, bytes]:
        return {k[len(d) + 1:]: v for k, v in self.fs.items() if k.startswith(d + "/")}

    def _rmdir(self, d: str) -> None:
        for k in [k for k in self.fs if k.startswith(d + "/")]:
            del self.fs[k]

    def _mvdir(self, a: str, b: str) -> None:
        for k in [k for k in self.fs if k.startswith(a + "/")]:
            self.fs[b + k[len(a):]] = self.fs.pop(k)

    def _names(self, root: str) -> List[str]:
        return sorted({k[len(root) + 1:].split("/")[0] for k in self.fs if k.startswith(root + "/")})

    def recover(self) -> None:
        for n in self._names(OLD_ROOT):
            if not self._dir(f"{PACK_ROOT}/{n}"):
                self._mvdir(f"{OLD_ROOT}/{n}", f"{PACK_ROOT}/{n}")   # commit interrupted: old pack back
            else:
                self._rmdir(f"{OLD_ROOT}/{n}")
        for n in self._names(STAGING_ROOT):
            if not self.active or n != self.name:
                self._rmdir(f"{STAGING_ROOT}/{n}")

    def _reset(self) -> None:
        if getattr(self, "name", ""):
            self._rmdir(f"{STAGING_ROOT}/{self.name}")
        self.active, self.name, self.phase = False, "", ""
        self.msize, self.mwant, self.sig, self.buf = 0, "", b"", b""
        self.shards: List[Dict] = []
        self.done: List[bool] = []
        self.cur, self.seq = -1, 0
        self.manifest: Dict = {}

    def _fail(self, status: str, **kw) -> Dict:
        self._reset()
        return {"status": status, **kw}

    def handle(self, req: Dict, from_serial: bool = True) -> Dict:
        cmd = req.get("cmd")
        if not from_serial:
            return {"status": "serial_only"}
        if cmd == "pack_list":
            self.recover()
            return {"status": "ok", "packs": self.list(), "free": self.free(), "total": self.capacity}
        if cmd == "pack_remove":
            if self.active:
                return {"status": "busy"}
            self.recover()
            n = str(req.get("name", ""))
            if not NAME_RE.fullmatch(n) or not self._dir(f"{PACK_ROOT}/{n}"):
                return {"status": "not_found"}
            self._rmdir(f"{PACK_ROOT}/{n}")
            return {"status": "ok", "removed": n}
        if cmd != "pack_install":
            return {"status": "unknown_command"}
        op = req.get("op")
        if op == "abort":
            self._reset()
            return {"status": "ok"}
        if op == "begin":
            self._reset()
            self.recover()
            if not self.key:
                return {"status": "no_release_key"}
            n = str(req.get("name", ""))
            if not NAME_RE.fullmatch(n):
                return {"status": "bad_name"}
            size = req.get("size", 0)
            if not isinstance(size, int) or not 2 <= size <= MAX_MANIFEST_BYTES:
                return {"status": "bad_size"}
            if not re.fullmatch(r"[0-9a-f]{64}", str(req.get("sha256", ""))):
                return {"status": "bad_sha256"}
            try:
                sig = base64.b64decode(str(req.get("sig_b64", "")), validate=True)
            except ValueError:
                sig = b""
            if not 8 <= len(sig) <= 72:
                return {"status": "bad_sig"}
            self.active, self.name, self.phase = True, n, "manifest"
            self.msize, self.mwant, self.sig = size, req["sha256"], sig
            return {"status": "ok", "next": "manifest"}
        if not self.active:
            return {"status": "no_install"}
        if op == "put" and self.phase == "manifest":
            return self._put_manifest(req)
        if op in ("put", "keep") and self.phase == "shards":
            k = req.get("shard", -1)
            if k != self.cur + 1 if self.seq == 0 else k != self.cur:
                return self._fail("shard_out_of_order")
            if op == "keep":
                if self.seq:
                    return self._fail("shard_out_of_order")
                s = self.shards[k]
                old = self.fs.get(f"{PACK_ROOT}/{self.name}/{s['id']}")
                if old is None or sha256(old) != s["sha256"]:
                    return self._fail("keep_mismatch")
                if self.free() - fs_bytes(len(old)) < MIN_FREE_AFTER:
                    return self._fail("no_space")
                self.fs[f"{STAGING_ROOT}/{self.name}/{s['id']}"] = old
                self.cur, self.done[k] = k, True
                return {"status": "ok", "next_shard": k + 1}
            return self._put_shard(req, k)
        if op == "commit" and self.phase == "shards":
            if not all(self.done):
                return self._fail("incomplete")
            return self._commit()
        return self._fail("bad_op")

    def _chunk(self, req: Dict, limit: int) -> Optional[bytes]:
        if req.get("seq") != self.seq:
            return None
        c = str(req.get("chunk_b64", ""))
        if len(c) > DEVICE_CHUNK_B64_MAX:
            return None
        try:
            b = base64.b64decode(c, validate=True)
        except ValueError:
            return None
        if len(self.buf) + len(b) > limit:
            return None
        return b

    def _put_manifest(self, req: Dict) -> Dict:
        b = self._chunk(req, self.msize)
        if b is None:
            return self._fail("bad_chunk")
        self.buf += b
        self.seq += 1
        if not req.get("last"):
            return {"status": "ok", "next_seq": self.seq}
        mb, self.buf, self.seq = self.buf, b"", 0
        if len(mb) != self.msize:
            return self._fail("partial_upload")
        if sha256(mb) != self.mwant:
            return self._fail("sha256_mismatch")
        if not verify_sig(mb, self.sig, self.key):
            return self._fail("bad_signature")
        try:
            m = json.loads(mb)
            check_manifest(m)
        except (ValueError, PackError):
            return self._fail("bad_manifest")
        if m.get("key_id") != key_id_of(self.key):
            return self._fail("wrong_key")
        if m["name"] != self.name:
            return self._fail("name_mismatch")
        if _ver_tuple(self.fw) < _ver_tuple(str(m.get("min_fw", ""))):
            return self._fail("needs_newer_firmware")
        self.manifest = m
        self.shards = shard_list(m)
        need = sum(fs_bytes(s["size"]) for s in self.shards) + fs_bytes(len(mb)) + fs_bytes(len(self.sig))
        if self.free() - need < MIN_FREE_AFTER:
            return self._fail("no_space", need=need, free=self.free())
        self.fs[f"{STAGING_ROOT}/{self.name}/manifest.json"] = mb
        self.fs[f"{STAGING_ROOT}/{self.name}/manifest.sig"] = self.sig
        self.done = [False] * len(self.shards)
        self.phase = "shards"
        return {"status": "ok", "shards": len(self.shards), "next_shard": 0}

    def _put_shard(self, req: Dict, k: int) -> Dict:
        s = self.shards[k] if 0 <= k < len(self.shards) else None
        if s is None:
            return self._fail("shard_out_of_order")
        b = self._chunk(req, s["size"])
        if b is None:
            return self._fail("bad_chunk")
        self.cur = k
        self.buf += b
        self.seq += 1
        if not req.get("last"):
            return {"status": "ok", "next_seq": self.seq}
        data, self.buf, self.seq = self.buf, b"", 0
        if len(data) != s["size"]:
            return self._fail("partial_upload")
        if sha256(data) != s["sha256"]:
            return self._fail("sha256_mismatch")
        self.fs[f"{STAGING_ROOT}/{self.name}/{s['id']}"] = data
        self.done[k] = True
        return {"status": "ok", "next_shard": k + 1}

    def _commit(self) -> Dict:
        n = self.name
        if self._dir(f"{PACK_ROOT}/{n}"):
            self._rmdir(f"{OLD_ROOT}/{n}")
            self._mvdir(f"{PACK_ROOT}/{n}", f"{OLD_ROOT}/{n}")
        if self.crash_at == "after_old":
            return {"status": "power_lost"}
        self._mvdir(f"{STAGING_ROOT}/{n}", f"{PACK_ROOT}/{n}")
        if self.crash_at == "after_new":
            return {"status": "power_lost"}
        self._rmdir(f"{OLD_ROOT}/{n}")
        v = self.manifest["version"]
        self.name = ""                                 # staging already moved: nothing to discard
        self._reset()
        return {"status": "ok", "installed": n, "version": v}

    def list(self) -> List[Dict]:
        out = []
        for n in self._names(PACK_ROOT):
            d = self._dir(f"{PACK_ROOT}/{n}")
            try:
                m = json.loads(d.get("manifest.json", b"{}"))
            except ValueError:
                m = {}
            out.append({"name": n, "version": m.get("version", ""), "key_id": m.get("key_id", ""),
                        "bytes": sum(len(b) for b in d.values()),
                        "shards": {s["id"]: s["sha256"] for s in shard_list(m)} if m.get("files") else {}})
        return out

    def installed_files(self, name: str) -> Dict[str, bytes]:
        """Reassembled payload files of an installed pack (what the readers see)."""
        d = self._dir(f"{PACK_ROOT}/{name}")
        m = json.loads(d["manifest.json"])
        return {f["name"]: b"".join(d[s["id"]] for s in f["shards"]) for f in m["files"]}


def release_key(path: Optional[Path] = None) -> Optional[bytes]:
    """DER of the published release public key (None when no release key is published yet)."""
    path = RELEASE_KEY_PATH if path is None else path
    if not path.is_file():
        return None
    return base64.b64decode(path.read_text(encoding="ascii").strip(), validate=True)


def size_report(p: Dict) -> Dict:
    m = p["manifest"]
    return {"name": m["name"], "version": m["version"], "manifest_bytes": len(p["manifest_bytes"]),
            "files": {f["name"]: {"bytes": f["size"], "shards": len(f["shards"])} for f in m["files"]},
            "container_bytes": len(to_container(p)), "golden": m["golden"], **m["budget"]}


SIZE_RECORD = libdata.DATA_DIR.parent / "packs" / "nz-core.size.json"


def size_record() -> Dict:
    """The measured nz-core budget as recorded in data/packs/nz-core.size.json (unsigned build: the
    signature adds at most 72 bytes; a test fails when the record drifts from the data)."""
    rep = size_report(build())
    rep.pop("container_bytes")
    return rep


def _load_key(path: Path, env: str = "AXOLTEK_PACK_KEY_PASSPHRASE"):
    import os
    _h, ser, _ec = _crypto()
    pw = os.environ.get(env)
    return ser.load_pem_private_key(path.read_bytes(), password=pw.encode("utf-8") if pw else None)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build the nz-core pack")
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--key", type=Path, help="release private key (PEM); unsigned when omitted")
    b.add_argument("--name", default=NZ_CORE)
    b.add_argument("--version", default=NZ_CORE_VERSION)
    b.add_argument("--prev-version", default="")
    v = sub.add_parser("verify", help="verify a .axopack")
    v.add_argument("pack", type=Path)
    v.add_argument("--pub", type=Path, help="public key PEM (default: the published release key)")
    v.add_argument("--unsigned-ok", action="store_true")
    k = sub.add_parser("keygen", help="maintainer: generate the release key (once)")
    k.add_argument("--key", type=Path, required=True, help="private key PEM to write (keep it offline)")
    k.add_argument("--pub", type=Path, required=True)
    a = ap.parse_args(argv)
    _h, ser, _ec = _crypto()
    if a.cmd == "keygen":
        import os
        if a.key.exists():
            raise SystemExit(f"{a.key} exists: refusing to overwrite a release key")
        key = generate_key()
        pw = os.environ.get("AXOLTEK_PACK_KEY_PASSPHRASE")
        enc = ser.BestAvailableEncryption(pw.encode("utf-8")) if pw else ser.NoEncryption()
        a.key.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, enc))
        a.pub.write_bytes(key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
        print("key id", key_id_of(public_der(key)))
        return 0
    if a.cmd == "build":
        key = _load_key(a.key) if a.key else None
        p = build(a.name, a.version, key, a.prev_version)
        a.out.mkdir(parents=True, exist_ok=True)
        fn = a.out / f"{p['manifest']['name']}-{p['manifest']['version']}.axopack"
        fn.write_bytes(to_container(p))
        rep = size_report(p)
        rep["signed"] = bool(p["sig"])
        (a.out / f"{p['manifest']['name']}.size.json").write_text(json.dumps(rep, indent=1), encoding="utf-8")
        print(json.dumps(rep, indent=1))
        return 0
    pub = ser.load_pem_public_key(a.pub.read_bytes()) if a.pub else None
    der = public_der(pub) if pub else release_key()
    p = read_container(a.pack.read_bytes(), der, require_sig=not a.unsigned_ok)
    print(json.dumps(size_report(p), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
