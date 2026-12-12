# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Build the categorised universal-remote library from local clones or an existing pack (v2.9.8+, PC side only).

    python -m axoltek.home.libbuild --flipper-irdb CLONE --smartir CLONE --haip CLONE --out DIR \\
        [--exclude-licence GPL-3.0-only]
    python -m axoltek.home.libbuild --from-universal tools/axoltek/home/data/universal --out DIR \\
        [--exclude-licence GPL-3.0-only]

Public builds exclude GPL-3.0-only by default (DEFAULT_EXCLUDED_LICENCES = ("GPL-3.0-only",)).
--exclude-licence LICENCE (repeatable) leaves every set whose provenance licence matches out of the build.

Every clone is a local git checkout made by whoever runs the build (this tool never downloads anything). Files are read
as untrusted DATA: .ir / .json are parsed strictly, HA .py files only with ast (never imported).
Git is used only for history (commits, CC0 cutoff classification).

Writes to --out: catalog.json, PROVENANCE.csv, NOTICE.txt, stats.json, lib/<class>.bin, lib/all.bin.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from . import bundle, libcatalog as lc, libpack

DEFAULT_EXCLUDED_LICENCES: Tuple[str, ...] = bundle.DEFAULT_EXCLUDED_LICENCES

FW_ASSETS = "applications/main/infrared/resources/infrared/assets"
FW_FILES = {"tv.ir": "tv", "audio.ir": "av", "projector.ir": "projector", "ac.ir": "climate_off"}
IRDB_DIRS = {"TVs": "tv", "Projectors": "projector", "Audio_and_Video_Receivers": "av", "SoundBars": "av",
             "Speakers": "av", "Streaming_Devices": "stb", "Cable_Boxes": "stb", "DVB-T": "stb", "TV_Tuner": "stb",
             "Fans": "fan", "LED_Lighting": "light", "Air_Purifiers": "purifier", "ACs": "climate_off"}
SMARTIR_DIRS = ("media_player", "fan", "light", "climate")
MAX_FILE = 512 * 1024


def _git(repo: Path, *a: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "core.fsmonitor=false", *a], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=600, check=True).stdout


def _read(p: Path) -> Optional[str]:
    if not p.is_file() or p.is_symlink() or p.stat().st_size > MAX_FILE:
        return None
    try:
        return p.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None


def last_commits(repo: Path, sub: str) -> Dict[str, Dict]:
    """path -> {commit (last touching), author} in one git log pass."""
    out: Dict[str, Dict] = {}
    cur = None
    for ln in _git(repo, "log", "--format=@@%H\t%an", "--name-only", "--", sub).splitlines():
        if ln.startswith("@@"):
            h, _, an = ln[2:].partition("\t")
            cur = {"commit": h, "author": an}
        elif ln.strip() and cur and ln not in out:
            out[ln] = dict(cur)
    return out


def collect(fw: Optional[Path], irdb: Optional[Path], smartir: Optional[Path], haip: Optional[Path],
            stats: Dict) -> List[Dict]:
    sets: List[Dict] = lc.from_builtin()
    stats["files"] = {}
    if haip:
        commit = _git(haip, "rev-parse", "HEAD").strip()
        n = 0
        for p in sorted((haip / "infrared_protocols" / "codes").rglob("*.py")):
            rel = p.relative_to(haip).as_posix()
            if lc.haip_class(rel) is None:
                continue
            text = _read(p)
            if text is None:
                continue
            n += 1
            sets += lc.from_haip(text, rel, lc.provenance("ha-irp", rel, commit), stats)
        files = {r: _read(haip / r) or "" for r in ("infrared_protocols/commands/lg_ac.py",
                                                    "infrared_protocols/codes/coolix/climate.py")}
        sets += lc.haip_climate_off(files, commit)
        stats["files"]["ha-irp"] = n
    if irdb:
        verdicts = bundle.classify_irdb_clone(irdb)
        stats["irdb_verdicts"] = {"cc0": sum(1 for v in verdicts.values() if v["cc0"]),
                                  "excluded": sum(1 for v in verdicts.values() if not v["cc0"])}
        reasons: Dict[str, int] = {}
        for v in verdicts.values():
            if not v["cc0"]:
                reasons[v["reason"]] = reasons.get(v["reason"], 0) + 1
        stats["irdb_excluded_reasons"] = reasons
        n = 0
        for rel, v in sorted(verdicts.items()):
            top = rel.split("/")[0]
            if not v["cc0"] or top not in IRDB_DIRS:
                continue
            text = _read(irdb / rel)
            if text is None:
                lc._bump(stats, "irdb_file_unreadable")
                continue
            parts = rel.split("/")
            brand = parts[1] if len(parts) > 2 else ""
            model = Path(parts[-1]).stem
            if brand and model.lower().startswith(brand.lower().replace(" ", "_")):
                model = model[len(brand):].lstrip("_- ")
            n += 1
            try:
                sets += lc.from_flipper_file(text, IRDB_DIRS[top], brand, model.replace("_", " "),
                                             lc.provenance("flipper-irdb", rel, v["created"], cc0_verified=True,
                                                           blob=v["blob"]), stats)
            except ValueError:
                lc._bump(stats, "irdb_file_unparsable")
        stats["files"]["flipper-irdb"] = n
    if smartir:
        hist = last_commits(smartir, "codes")
        n = 0
        for d in SMARTIR_DIRS:
            for p in sorted((smartir / "codes" / d).glob("*.json")):
                rel = p.relative_to(smartir).as_posix()
                text = _read(p)
                h = hist.get(rel)
                if text is None or not h:
                    continue
                try:
                    doc = json.loads(text)
                    sets += lc.from_smartir(doc, d, lc.provenance("smartir", rel, h["commit"], contributor=h["author"]), stats)
                    n += 1
                except ValueError:
                    lc._bump(stats, "smartir_file_skipped")
        stats["files"]["smartir"] = n
    if fw:
        commit = _git(fw, "rev-parse", "HEAD").strip()
        n = 0
        for name, cls in FW_FILES.items():
            rel = f"{FW_ASSETS}/{name}"
            text = _read(fw / rel)
            if text is None:
                continue
            n += 1
            sets += lc.from_flipper_universal(text, cls, lc.provenance("flipper-fw", rel, commit), stats)
        stats["files"]["flipper-fw"] = n
    return sets


def _parse_extra(extra_str: str) -> Dict[str, object]:
    out: Dict[str, object] = {}
    for item in (extra_str or "").split(";"):
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        k = k.strip()
        if not k:
            continue
        if v == "True":
            out[k] = True
        elif v == "False":
            out[k] = False
        elif k == "group" and v.isdigit():
            out[k] = int(v)
        else:
            out[k] = v
    return out


def load_existing_universal(src_dir: Path) -> Tuple[List[Dict], List[Dict], Dict]:
    """Reconstruct (sets, excluded, build_stats) from an existing universal library directory."""
    unpacked = libpack.unpack((src_dir / "all.bin").read_bytes())
    prov_rows = list(csv.DictReader(io.StringIO((src_dir / "PROVENANCE.csv").read_text(encoding="utf-8"))))
    shipped_rows = [r for r in prov_rows if r.get("shipped") == "yes"]
    if len(shipped_rows) != len(unpacked):
        raise ValueError(f"PROVENANCE.csv has {len(shipped_rows)} shipped rows, all.bin has {len(unpacked)} sets")
    sets: List[Dict] = []
    for s, r in zip(unpacked, shipped_rows):
        src = r["source"]
        lic = bundle.SOURCE_LICENCES["builtin"] if src == "builtin" else r["licence"]
        prov: Dict[str, object] = {"source": src, "licence": lic}
        if r.get("file"):
            prov["file"] = r["file"]
        if r.get("commit"):
            prov["commit"] = r["commit"]
        prov.update(_parse_extra(r.get("extra", "")))
        brand = s["brand"]
        label = s["label"]
        model = label[len(brand) + 1:] if label.startswith(brand + " ") else ("" if label == brand else label)
        sets.append({
            "id": r["id"],
            "cls": s["cls"],
            "brand": brand,
            "model": model,
            "label": label,
            "keys": s["keys"],
            "test": s["test"],
            "prov": prov,
            "raw_names": [],
        })
    excluded: List[Dict] = [
        {
            "label": r.get("label", ""),
            "cls": r.get("class", ""),
            "source": r.get("source", ""),
            "file": r.get("file", ""),
            "reason": r.get("reason", ""),
        }
        for r in prov_rows
        if r.get("shipped") != "yes"
    ]
    stats_path = src_dir / "stats.json"
    build_stats = json.loads(stats_path.read_text(encoding="utf-8")).get("build", {}) if stats_path.is_file() else {}
    return sets, excluded, dict(build_stats)


def exclude_licences(sets: List[Dict], excluded: List[Dict], licences: Sequence[str]) -> List[Dict]:
    """Drop every set whose provenance licence is in ``licences``; record each one in ``excluded``."""
    drop = set(licences or ())
    if not drop:
        return sets
    kept = []
    for s in sets:
        p = s.get("prov") or {}
        if p.get("licence") in drop:
            excluded.append({"label": s.get("label"), "cls": s.get("cls"), "source": p.get("source"),
                             "file": p.get("file"), "reason": "licence-excluded"})
        else:
            kept.append(s)
    return kept


def notice_text(sets: List[Dict]) -> str:
    """NOTICE.txt for the library: the third-party notices plus Axoltek's own builtin sets."""
    text = lc.notices(sets)
    n = sum(1 for s in sets if s["prov"]["source"] == "builtin")
    own_lic = bundle.SOURCE_LICENCES["builtin"]
    if n:
        head, _, rest = text.partition("\n\n")
        own = (f"[axoltek-builtin] {n} sets authored by Axoltek, licensed {own_lic} "
               f"(full text: LICENSES/{own_lic}.txt in the Axoltek repository).")
        text = f"{head}\n\n{own}\n\n{rest}".rstrip("\n") + f"\nLicence text for [axoltek-builtin]: {own_lic}\n"
    return text


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--flipper-fw", type=Path)
    ap.add_argument("--flipper-irdb", type=Path)
    ap.add_argument("--smartir", type=Path)
    ap.add_argument("--haip", type=Path)
    ap.add_argument("--from-universal", type=Path,
                    help="rebuild from an existing packed universal directory instead of raw git clones")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--exclude-licence", action="append", default=None, metavar="SPDX_ID",
                    help="leave out every set with this licence (repeatable; default: GPL-3.0-only)")
    ap.add_argument("--no-default-excludes", action="store_true",
                    help="do not apply DEFAULT_EXCLUDED_LICENCES automatically (non-public builds only)")
    a = ap.parse_args(argv)

    active_excludes = sorted(
        set(a.exclude_licence or ())
        | (set() if a.no_default_excludes else set(DEFAULT_EXCLUDED_LICENCES))
    )
    excluded_sources = {
        src for src, lic in bundle.SOURCE_LICENCES.items() if lic in active_excludes
    }

    if a.from_universal:
        sets, excluded, stats = load_existing_universal(a.from_universal)
    else:
        stats = {}
        raw_sets = collect(a.flipper_fw, a.flipper_irdb, a.smartir, a.haip, stats)
        stats["sets_in"] = len(raw_sets)
        sets, excluded = lc.build(raw_sets, stats, exclude_licences=())

    sets = exclude_licences(sets, excluded, active_excludes)
    if excluded_sources:
        excluded = [e for e in excluded if e.get("source") not in excluded_sources]
        if isinstance(stats.get("files"), dict):
            stats["files"] = {k: v for k, v in stats["files"].items() if k not in excluded_sources}
    stats["excluded_licences"] = active_excludes

    out = a.out
    # Fail closed: the NOTICE cites LICENSES/<file> for every third-party source, so an opt-in GPL-3.0-only
    # build (--no-default-excludes with flipper-fw sets) must bundle the full GPL-3.0 text before anything ships.
    # The licence texts are gathered and checked in a private staging folder first, so a refused build leaves
    # --out exactly as it was (no stray LICENSES/ files, nothing overwritten).
    staging = Path(tempfile.mkdtemp(prefix="axoltek-libbuild-"))
    try:
        stage_lic = staging / "LICENSES"
        stage_lic.mkdir()
        if a.from_universal and (a.from_universal / "LICENSES").is_dir():
            for src in sorted({s["prov"]["source"] for s in sets if s["prov"]["source"] != "builtin"}):
                lf = lc.license_file(src)
                src_lf = a.from_universal / "LICENSES" / lf
                if not src_lf.is_file():
                    raise SystemExit(f"{src}: LICENSES/{lf} missing in {a.from_universal}")
                shutil.copyfile(src_lf, stage_lic / lf)
        for src, repo in (("flipper-fw", a.flipper_fw), ("flipper-irdb", a.flipper_irdb), ("smartir", a.smartir),
                          ("ha-irp", a.haip)):
            if not any(s["prov"]["source"] == src for s in sets):
                continue
            text = _read(repo / "LICENSE") if repo else None
            if text:
                (stage_lic / lc.license_file(src)).write_text(text, encoding="utf-8")
            elif repo:
                raise SystemExit(f"{src}: LICENSE file missing in {repo}: refusing to build without its licence text")
        lic_errs = lc.licence_text_errors(sets, stage_lic)
        if lic_errs:
            raise SystemExit("refusing to build: " + "; ".join(lic_errs))
        (out / "LICENSES").mkdir(parents=True, exist_ok=True)
        for f in sorted(stage_lic.iterdir()):
            shutil.copyfile(f, out / "LICENSES" / f.name)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    (out / "lib").mkdir(parents=True, exist_ok=True)
    (out / "catalog.json").write_text(json.dumps(lc.to_json(sets), indent=1), encoding="utf-8")
    (out / "PROVENANCE.csv").write_text(lc.provenance_csv(sets, excluded), encoding="utf-8", newline="\n")
    (out / "NOTICE.txt").write_text(notice_text(sets), encoding="utf-8", newline="\n")
    (out / "lib" / "all.bin").write_bytes(libpack.pack(sets))
    for cls in lc.LIB_CLASSES:
        mine = [s for s in sets if s["cls"] == cls]
        if mine:
            (out / "lib" / f"{cls}.bin").write_bytes(libpack.pack(mine))
    ex_reasons: Dict[str, int] = {}
    for e in excluded:
        ex_reasons[e["reason"]] = ex_reasons.get(e["reason"], 0) + 1
    report = {"build": stats, "sets_shipped": len(sets), "sets_excluded": len(excluded),
              "excluded_reasons": ex_reasons, "per_class": lc.stats_of(sets), "size": libpack.size_report(sets),
              "sweeps": {c: [x["label"] for x in lc.sweep(sets, c)] for c in lc.LIB_CLASSES}}
    (out / "stats.json").write_text(json.dumps(report, indent=1), encoding="utf-8", newline="\n")
    print(json.dumps({k: report[k] for k in ("sets_shipped", "sets_excluded", "excluded_reasons", "size")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
