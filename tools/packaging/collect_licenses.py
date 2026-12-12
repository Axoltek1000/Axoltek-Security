# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Installer licence collection (THIRD-PARTY-NOTICES.md section 2).

Two jobs, both used by the installer build scripts:

  * ``stage_legal_files(src, app)`` copies the repository's legal files (LICENSE, NOTICE,
    DISCLAIMER.md, THIRD-PARTY-NOTICES.md, TRADEMARKS.md, CLA.md, SECURITY.md, SUPPORT.md and
    LICENSES/) from the public export into the staged application root. Apache-2.0 section 4 asks for
    the licence text and the NOTICE file to travel with every copy, and the GUI's /legal pages and pack.ENGINE_LICENSE read them from there.
  * ``collect_third_party(site_packages, out, python_home)`` copies every installed distribution's own
    licence files (``*.dist-info/licenses/**`` or ``LICENSE*`` / ``COPYING*`` / ``NOTICE*`` / ``AUTHORS*``
    in the dist-info) into ``out/<distribution>-<version>/`` and, for a bundled CPython, its
    ``LICENSE.txt`` into ``out/CPython/``.

    python tools/packaging/collect_licenses.py --src EXPORT --app STAGE/app \\
        [--site-packages DIR ... --python-home DIR]

Nothing is downloaded; files are only copied.
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path
from typing import Iterable, List, Optional

LEGAL_FILES = ("LICENSE", "NOTICE", "DISCLAIMER.md", "THIRD-PARTY-NOTICES.md", "TRADEMARKS.md",
               "CLA.md", "SECURITY.md", "SUPPORT.md")
LEGAL_DIRS = ("LICENSES",)
_LICENCE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "AUTHORS")


def stage_legal_files(src: Path, app: Path) -> List[str]:
    """Copy the legal files from ``src`` into ``app``. Raises FileNotFoundError if one is missing."""
    src, app = Path(src), Path(app)
    app.mkdir(parents=True, exist_ok=True)
    copied: List[str] = []
    for name in LEGAL_FILES:
        f = src / name
        if not f.is_file():
            raise FileNotFoundError(f"legal file missing from the export: {name}")
        shutil.copy2(f, app / name)
        copied.append(name)
    for name in LEGAL_DIRS:
        d = src / name
        if not d.is_dir():
            raise FileNotFoundError(f"legal folder missing from the export: {name}/")
        shutil.copytree(d, app / name, dirs_exist_ok=True)
        copied.append(name + "/")
    return copied


def _licence_files(dist_info: Path) -> Iterable[Path]:
    lic_dir = dist_info / "licenses"
    if lic_dir.is_dir():
        yield from (p for p in sorted(lic_dir.rglob("*")) if p.is_file())
        return
    for p in sorted(dist_info.iterdir()):
        if p.is_file() and p.name.upper().startswith(_LICENCE_PREFIXES):
            yield p


def collect_third_party(site_packages: Iterable[Path], out: Path, python_home: Optional[Path] = None) -> List[str]:
    """Copy each installed distribution's licence files into ``out``; return the distributions found."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    found: List[str] = []
    for sp in site_packages:
        sp = Path(sp)
        if not sp.is_dir():
            continue
        for dist_info in sorted(sp.glob("*.dist-info")):
            files = list(_licence_files(dist_info))
            name = dist_info.name[: -len(".dist-info")]
            dest = out / name
            for f in files:
                rel = f.relative_to(dist_info / "licenses") if (dist_info / "licenses") in f.parents else Path(f.name)
                (dest / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f, dest / rel)
            if not files:
                dest.mkdir(parents=True, exist_ok=True)
                (dest / "NO-LICENCE-FILE-FOUND.txt").write_text(
                    f"{name}: the installed distribution ships no licence file in its dist-info. "
                    "See THIRD-PARTY-NOTICES.md section 2 for its licence.\n", encoding="utf-8")
            found.append(name)
    if python_home:
        lic = Path(python_home) / "LICENSE.txt"
        if lic.is_file():
            (out / "CPython").mkdir(parents=True, exist_ok=True)
            shutil.copy2(lic, out / "CPython" / "LICENSE.txt")
            found.append("CPython")
    return found


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--src", type=Path, required=True, help="public export (or repository) root")
    ap.add_argument("--app", type=Path, required=True, help="staged application root")
    ap.add_argument("--site-packages", type=Path, action="append", default=[])
    ap.add_argument("--python-home", type=Path)
    a = ap.parse_args(argv)
    staged = stage_legal_files(a.src, a.app)
    print("staged legal files: " + ", ".join(staged))
    if a.site_packages or a.python_home:
        found = collect_third_party(a.site_packages, a.app / "LICENSES" / "third-party", a.python_home)
        print(f"third-party licence sets: {len(found)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
