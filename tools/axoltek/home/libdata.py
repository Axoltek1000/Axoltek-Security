# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""The shipped universal-remote library (v2.9.8): data/universal/all.bin -> firmware + GUI.

data/universal/ holds the library exactly as libbuild.py wrote it from the maintainer's local clones:
  all.bin          AXLB v1 (libpack.py): every category, NZ brand order, sweep-step flags
  NOTICE.txt       third-party notices (CC0 Flipper-IRDB, MIT tables, plus Axoltek builtin sets)
  PROVENANCE.csv   one row per set (shipped and excluded): source, licence, file, commit, reason
  LICENSES/        the licence text of every shipped source
  stats.json       build counters and measured sizes

The GUI reads this library directly. The same library can be installed on an Axoltek device as a signed
.axopack (pack.py); the device firmware is proprietary, unpublished and not covered by the Apache License 2.0.

Rebuild (maintainer, from local clones; this module never downloads anything):
    python -m axoltek.home.libbuild --flipper-irdb ... --smartir ... --haip ... --out OUT
    copy OUT/lib/all.bin, NOTICE.txt, PROVENANCE.csv, stats.json, LICENSES/ to data/universal/
    python -m axoltek.home.libdata --check
"""
from __future__ import annotations

import argparse
import csv
import io
import sys
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional

from . import bundle, libcatalog, libpack

ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = Path(__file__).with_name("data") / "universal"
LIB_BIN = DATA_DIR / "all.bin"
NOTICE = DATA_DIR / "NOTICE.txt"
PROVENANCE = DATA_DIR / "PROVENANCE.csv"
LICENSES = DATA_DIR / "LICENSES"

# Device order of the "Universal Remote" category picker (menu_manifest.json "universal_remote").
CATEGORY_ORDER = ("tv", "projector", "av", "stb", "climate_off", "fan", "light", "purifier")
# Gap between two sweep steps on the device (ms) and the per-class sweep key rule.
SWEEP_GAP_MS = 150
OFF_ONLY_CLASSES = ("climate_off",)


def blob() -> bytes:
    return LIB_BIN.read_bytes()


@lru_cache(maxsize=1)
def sets() -> tuple:
    """Unpacked library (validated: CRC, ranges, climate OFF-only), device order."""
    return tuple(libpack.unpack(blob()))


def source_name(s: Dict) -> str:
    return s["source"].split("|", 1)[0]


def brands(cls: str) -> List[str]:
    """Brands of a category in device (NZ) order; 'Other brands' (brand-less sets) last."""
    out: List[str] = []
    for s in sets():
        if s["cls"] == cls and s["brand"] not in out:
            out.append(s["brand"])
    return out


def brands_az(cls: str) -> List[str]:
    """The device "Brand list A-Z" order (case-insensitive, the same order the device shows)."""
    return sorted(brands(cls), key=lambda b: (b.lower(), b))


def sweep(cls: str) -> List[Dict]:
    """Power-sweep steps of a category in device order: sets flagged as sweep steps, test key only."""
    out = []
    for i, s in enumerate(sets()):
        if s["cls"] == cls and s["sweep"]:
            out.append({"index": i, "brand": s["brand"], "label": s["label"], "key": s["test"],
                        "code": s["keys"][s["test"]]})
    return out


def candidates(cls: str, brand: str = "") -> List[Dict]:
    """Find-my-brand candidates (device order): every set of the brand, or of the class."""
    return [s for s in sets() if s["cls"] == cls and (not brand or s["brand"] == brand)]


def classes() -> List[Dict]:
    """GUI / bridge summary per category: label, profile class, brands (NZ order), counts."""
    out = []
    for c in CATEGORY_ORDER:
        mine = [s for s in sets() if s["cls"] == c]
        out.append({"class": c, "label": libcatalog.CLASS_LABELS[c], "profile_class": libcatalog.PROFILE_CLASS[c],
                    "brands": brands(c), "sets": len(mine), "sweep_steps": sum(1 for s in mine if s["sweep"]),
                    "off_only": c in OFF_ONLY_CLASSES})
    return out


def provenance_rows() -> List[Dict]:
    return list(csv.DictReader(io.StringIO(PROVENANCE.read_text(encoding="utf-8"))))


def shipped_sources() -> List[str]:
    return sorted({source_name(s) for s in sets()})


def check() -> List[str]:
    """Release checks of the shipped data (empty = OK): allowlisted sources only, a licence text and a
    NOTICE line for every third-party source, a PROVENANCE row (file + commit) for every shipped set,
    climate sets OFF-only, Flipper-IRDB rows CC0-verified."""
    errs: List[str] = []
    notice = NOTICE.read_text(encoding="utf-8")
    for tag in sorted({s["source"] for s in sets()}):
        src, lic = (tag.split("|") + ["", ""])[:2]
        if src not in bundle.SHIPPABLE_SOURCES or src in ("learned", "host-gen"):
            errs.append(f"source {src}: not on the library allowlist")
        elif lic != bundle.SHIPPABLE_SOURCES[src]:
            errs.append(f"source {src}: licence {lic!r} does not match")
    # Licence text present for every third-party source (and a real GPL-3.0 text for an opt-in GPL source).
    errs += libcatalog.licence_text_errors([{"prov": {"source": s}} for s in shipped_sources()], LICENSES)
    for src in shipped_sources():
        if src != "builtin":
            if f"[{libcatalog.notice_label(src)}]" not in notice:
                errs.append(f"source {src}: no NOTICE entry")
    rows = [r for r in provenance_rows() if r.get("shipped") == "yes"]
    if len(rows) != len(sets()):
        errs.append(f"PROVENANCE.csv lists {len(rows)} shipped sets, library has {len(sets())}")
    for r in rows:
        if r["source"] not in bundle.SHIPPABLE_SOURCES:
            errs.append(f"{r['id']}: source {r['source']} not shippable")
        if r["source"] != "builtin" and (not r["file"] or len(r["commit"]) < 7):
            errs.append(f"{r['id']}: no file + commit provenance")
        if r["source"] == "flipper-irdb" and "cc0_verified=True" not in r["extra"]:
            errs.append(f"{r['id']}: Flipper-IRDB row not CC0-verified")
    for i, s in enumerate(sets()):
        if s["cls"] == "climate_off" and set(s["keys"]) != {"power_off"}:
            errs.append(f"set {i}: climate set is not OFF-only")
    return errs


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="run the release checks of the shipped data")
    a = ap.parse_args(argv)
    if a.check:
        errs = check()
        for e in errs:
            print("FAIL", e)
        print("OK" if not errs else f"{len(errs)} problem(s)")
        return 1 if errs else 0
    for c in classes():
        print(f"{c['class']:12} sets {c['sets']:4}  sweep {c['sweep_steps']:4}  brands {len(c['brands'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
