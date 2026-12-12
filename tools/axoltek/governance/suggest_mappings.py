# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Maintainer tool: suggest candidate check -> control mappings through the NIST CSF 2.0 hub.

For every check-map entry, the NIST CSF 2.0 subcategories it maps to directly are compared
with each target-framework control's ``hub_refs``. A control that shares at least one CSF id
becomes a *candidate* row in a review CSV. A human decides which candidates become direct
mappings and edits ``data/check-control-map.json`` by hand.

This tool NEVER writes the check map (contract: docs/CREDENTIALED-DEPTH-DESIGN.md 2.22 and
design section 1.8): it refuses an ``--out`` path that is the map itself, and it only reads
local files (no network). Controls marked ``assessable: "no"`` are never suggested, because
a scan can never be direct evidence for them.

    python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv
"""
from __future__ import annotations

import argparse
import csv
import io
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from axoltek.governance import crosswalk as X

CSV_FIELDS = ("check_id", "framework", "control_id", "control_title", "via_hub", "already_mapped")
_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(cell: Any) -> str:
    """Neutralise spreadsheet formula injection (cell starting with = + - @ tab CR)."""
    s = "" if cell is None else str(cell)
    return "'" + s if s.startswith(_FORMULA_LEAD) else s


def suggest(check_map: Dict[str, Any], catalogues: Dict[str, Any], framework: str) -> List[Dict[str, str]]:
    """Candidate mappings for ``framework`` derived from CSF hub overlap.

    Returns rows ``{"check_id", "framework", "control_id", "control_title", "via_hub",
    "already_mapped"}`` (all strings; ``via_hub`` is a ``;``-joined list of shared CSF ids,
    ``already_mapped`` is ``direct``, ``supporting`` or ``no``), sorted by check id then
    control id. ``assessable: "no"`` and deprecated controls are skipped. An unknown
    framework yields ``[]``.
    """
    cat = catalogues.get(framework)
    if not cat or framework == X.HUB_FRAMEWORK:
        return []
    mappings = X.check_map_mappings(check_map)
    rows: List[Dict[str, str]] = []
    for check_id in sorted(mappings):
        split = X.mapping_controls(mappings[check_id])
        csf = set(split["direct"].get(X.HUB_FRAMEWORK) or [])
        if not csf:
            continue
        direct = {X.resolve_control_id(framework, c, catalogues=catalogues)
                  for c in split["direct"].get(framework) or []}
        supporting = {X.resolve_control_id(framework, c, catalogues=catalogues)
                      for c in split["supporting"].get(framework) or []}
        for control_id in sorted(cat["controls"], key=_natural_key):
            entry = cat["controls"][control_id]
            if entry.get("assessable") == "no" or entry.get("deprecated"):
                continue
            shared = sorted(csf.intersection(entry.get("hub_refs") or []))
            if not shared:
                continue
            state = "direct" if control_id in direct else ("supporting" if control_id in supporting else "no")
            rows.append({"check_id": check_id, "framework": framework, "control_id": control_id,
                         "control_title": str(entry.get("title") or ""), "via_hub": ";".join(shared),
                         "already_mapped": state})
    return rows


def _natural_key(cid: str) -> List[Any]:
    """Sort 'A.8.10' after 'A.8.9' and '10.2' after '9.1'."""
    import re

    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", str(cid))]


def rows_to_csv(rows: Sequence[Dict[str, str]]) -> str:
    """Render suggestion rows as CSV text (formula-injection safe)."""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(CSV_FIELDS), lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({k: _csv_safe(r.get(k, "")) for k in CSV_FIELDS})
    return buf.getvalue()


def _same_file(a: Path, b: Path) -> bool:
    try:
        return a.resolve() == b.resolve()
    except OSError:
        return False


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m axoltek.governance.suggest_mappings",
        description="Write a review CSV of candidate check-to-control mappings found through the "
                    "NIST CSF 2.0 hub. Never edits the check map.")
    ap.add_argument("--framework", required=True, help="framework key, e.g. PCI-DSS-4.0.1")
    ap.add_argument("--out", help="CSV file to write (default: print to stdout)")
    ap.add_argument("--map", dest="map_path", help="check map to read (default: data/check-control-map.json)")
    ap.add_argument("--controls-dir", help="catalogue directory (default: data/controls)")
    ap.add_argument("--only-new", action="store_true", help="omit candidates that are already mapped")
    args = ap.parse_args(argv)

    map_path = Path(args.map_path) if args.map_path else X.DEFAULT_CHECK_MAP_FILE
    try:
        check_map = X.load_check_map(map_path)
        catalogues = X.load_catalogues(args.controls_dir)
    except X.CrosswalkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.framework not in catalogues:
        print(f"error: unknown framework '{args.framework}'. Known: {', '.join(sorted(catalogues))}",
              file=sys.stderr)
        return 2
    rows = suggest(check_map, catalogues, args.framework)
    if args.only_new:
        rows = [r for r in rows if r["already_mapped"] == "no"]
    text = rows_to_csv(rows)
    if not args.out:
        sys.stdout.write(text)
        return 0
    out = Path(args.out)
    if out.suffix.lower() != ".csv":
        print("error: --out must be a .csv file", file=sys.stderr)
        return 2
    if _same_file(out, map_path) or _same_file(out, X.DEFAULT_CHECK_MAP_FILE):
        print("error: refusing to overwrite the check map; this tool only writes a review CSV",
              file=sys.stderr)
        return 2
    # UTF-8 with BOM so spreadsheet tools open non-Latin titles correctly.
    out.write_text(text, encoding="utf-8-sig", newline="")
    print(f"wrote {len(rows)} candidate rows for {args.framework} to {out}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
