# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""CISA KEV delta detector (AI-adversary roadmap CM-1 / R-2).

Compares the previous KEV catalogue snapshot with the newly fetched one and lists the CVEs
that were added (and, for completeness, removed). A KEV delta that intersects the
inventory is what triggers a scheduled ``-Delta`` rescan (drift/scheduler.py) and the KEV
emergency lane (kev_fastlane.py).

Snapshot convention (offline, air-gap friendly):
  data/intel-cache/cisa_kev.json                       current catalogue
  data/intel-cache/kev-history/cisa_kev.previous.json  catalogue as it was before the last update

``snapshot_before_update()`` is called by the updater *before* it overwrites cisa_kev.json.
Nothing here touches the network.
"""
from __future__ import annotations

import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from axoltek.intel.cisa_kev import CisaKevCatalog, KevRecord

HISTORY_DIR_NAME = "kev-history"
PREVIOUS_SNAPSHOT_NAME = "cisa_kev.previous.json"

CatalogLike = Union[CisaKevCatalog, Dict[str, Any], str, Path, None]


def _as_catalog(src: CatalogLike) -> CisaKevCatalog:
    if src is None:
        return CisaKevCatalog()
    if isinstance(src, CisaKevCatalog):
        return src
    if isinstance(src, dict):
        return CisaKevCatalog.from_dict(src)
    return CisaKevCatalog.from_file(src)


def _catalog_version(src: CatalogLike) -> Optional[str]:
    data: Any = None
    if isinstance(src, dict):
        data = src
    elif isinstance(src, (str, Path)):
        try:
            data = json.loads(Path(src).read_text(encoding="utf-8-sig"))
        except Exception:
            data = None
    if isinstance(data, dict):
        v = data.get("catalogVersion") or data.get("dateReleased")
        return str(v) if v else None
    return None


@dataclass
class KevDelta:
    added: List[KevRecord] = field(default_factory=list)
    removed: List[str] = field(default_factory=list)
    previous_version: Optional[str] = None
    current_version: Optional[str] = None
    baseline_present: bool = True

    @property
    def added_cves(self) -> List[str]:
        return [r.cve_id for r in self.added]

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "previous_version": self.previous_version,
            "current_version": self.current_version,
            "baseline_present": self.baseline_present,
            "added": [r.to_dict() for r in self.added],
            "added_cves": self.added_cves,
            "removed_cves": list(self.removed),
        }


def compute_kev_delta(previous: CatalogLike, current: CatalogLike) -> KevDelta:
    """List CVEs present in ``current`` but not in ``previous`` (sorted by dateAdded, then id).

    With no previous snapshot (first run) ``baseline_present`` is False and ``added`` is
    empty: a first run has no "new" KEV entries, otherwise the whole catalogue would fire."""
    cur = _as_catalog(current)
    prev_missing = previous is None or (
        isinstance(previous, (str, Path)) and not Path(previous).exists())
    prev = _as_catalog(previous)
    if prev_missing:
        return KevDelta(added=[], removed=[], previous_version=None,
                        current_version=_catalog_version(current), baseline_present=False)
    prev_ids = prev.all_cves()
    cur_ids = cur.all_cves()
    added = [cur.get(c) for c in cur_ids - prev_ids]
    added_recs = sorted((r for r in added if r is not None), key=lambda r: (r.date_added, r.cve_id))
    return KevDelta(
        added=added_recs,
        removed=sorted(prev_ids - cur_ids),
        previous_version=_catalog_version(previous),
        current_version=_catalog_version(current),
        baseline_present=True,
    )


def previous_snapshot_path(cache_dir: Union[str, Path]) -> Path:
    return Path(cache_dir) / HISTORY_DIR_NAME / PREVIOUS_SNAPSHOT_NAME


def snapshot_before_update(cache_dir: Union[str, Path]) -> Optional[Path]:
    """Copy the current cisa_kev.json to kev-history/ before the updater replaces it."""
    cdir = Path(cache_dir)
    cur = cdir / "cisa_kev.json"
    if not cur.exists():
        return None
    dst = previous_snapshot_path(cdir)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(cur, dst)
    return dst


def delta_from_cache(cache_dir: Union[str, Path]) -> KevDelta:
    cdir = Path(cache_dir)
    return compute_kev_delta(previous_snapshot_path(cdir), cdir / "cisa_kev.json")
