# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""FIRST Exploit Prediction Scoring System (EPSS) Parser & Evaluator.

Design notes:
  - Ingests FIRST EPSS CSV (plain or gzip-compressed) offline.
  - Resolves near-term probability of exploitation and percentile.
  - Evaluates exploit likelihood thresholds for risk prioritization.
"""

from __future__ import annotations

import csv
import gzip
import io
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Set, Union


@dataclass
class EpssRecord:
    cve_id: str
    epss_score: float
    percentile: float

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @property
    def percentage_string(self) -> str:
        return f"{self.epss_score * 100:.2f}%"

    @property
    def percentile_string(self) -> str:
        return f"{self.percentile * 100:.1f}th"


class EpssCatalog:
    """Offline lookup engine for FIRST EPSS scores and percentiles."""

    def __init__(self, entries: Optional[Dict[str, EpssRecord]] = None):
        self._entries: Dict[str, EpssRecord] = entries or {}

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> EpssCatalog:
        p = Path(path)
        if not p.exists():
            return cls()

        try:
            if p.suffix == ".gz":
                with gzip.open(p, "rt", encoding="utf-8") as f:
                    return cls.from_csv_stream(f)
            else:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    return cls.from_csv_stream(f)
        except Exception:
            return cls()

    @classmethod
    def from_csv_text(cls, text: str) -> EpssCatalog:
        return cls.from_csv_stream(io.StringIO(text))

    @classmethod
    def from_csv_stream(cls, stream: io.TextIOBase) -> EpssCatalog:
        entries: Dict[str, EpssRecord] = {}
        reader = csv.reader(stream)
        for row in reader:
            if not row or not row[0] or row[0].startswith("#"):
                continue
            cve = row[0].strip().upper()
            if cve.lower() == "cve":
                continue
            try:
                score = float(row[1]) if len(row) > 1 else 0.0
                perc = float(row[2]) if len(row) > 2 else 0.0
                entries[cve] = EpssRecord(cve_id=cve, epss_score=score, percentile=perc)
            except (ValueError, IndexError):
                continue
        return cls(entries)

    def get(self, cve_id: str) -> Optional[EpssRecord]:
        clean = (cve_id or "").strip().upper()
        return self._entries.get(clean)

    def contains(self, cve_id: str) -> bool:
        clean = (cve_id or "").strip().upper()
        return clean in self._entries

    def is_high_likelihood(self, cve_id: str, threshold: float = 0.36) -> bool:
        """Return True if EPSS score meets or exceeds high-likelihood threshold (default 36%)."""
        rec = self.get(cve_id)
        return rec.epss_score >= threshold if rec else False

    @property
    def count(self) -> int:
        return len(self._entries)

    def all_cves(self) -> Set[str]:
        return set(self._entries.keys())

