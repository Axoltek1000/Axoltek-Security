# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""CISA Known Exploited Vulnerabilities (KEV) Catalog Parser & Matcher.

Design notes:
  - Ingests CISA KEV JSON catalog offline.
  - Provides O(1) in-memory lookup by standardized CVE ID (CVE-YYYY-NNNN).
  - Flags known ransomware campaign associations.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union


@dataclass
class KevRecord:
    cve_id: str
    vendor_project: str
    product: str
    vulnerability_name: str
    date_added: str
    short_description: str
    required_action: str
    due_date: str
    known_ransomware_campaign_use: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @property
    def is_ransomware(self) -> bool:
        return self.known_ransomware_campaign_use.strip().lower() == "known"


class CisaKevCatalog:
    """Offline lookup engine for CISA Known Exploited Vulnerabilities."""

    def __init__(self, entries: Optional[Dict[str, KevRecord]] = None):
        self._entries: Dict[str, KevRecord] = entries or {}

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> CisaKevCatalog:
        p = Path(path)
        if not p.exists():
            return cls()
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return cls.from_dict(data)
        except Exception:
            return cls()

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CisaKevCatalog:
        entries: Dict[str, KevRecord] = {}
        vulns = data.get("vulnerabilities", [])
        for v in vulns:
            cve = (v.get("cveID") or "").strip().upper()
            if not cve:
                continue
            rec = KevRecord(
                cve_id=cve,
                vendor_project=v.get("vendorProject", ""),
                product=v.get("product", ""),
                vulnerability_name=v.get("vulnerabilityName", ""),
                date_added=v.get("dateAdded", ""),
                short_description=v.get("shortDescription", ""),
                required_action=v.get("requiredAction", ""),
                due_date=v.get("dueDate", ""),
                known_ransomware_campaign_use=v.get("knownRansomwareCampaignUse", "Unknown")
            )
            entries[cve] = rec
        return cls(entries)

    def get(self, cve_id: str) -> Optional[KevRecord]:
        clean = (cve_id or "").strip().upper()
        return self._entries.get(clean)

    def contains(self, cve_id: str) -> bool:
        clean = (cve_id or "").strip().upper()
        return clean in self._entries

    def is_ransomware_associated(self, cve_id: str) -> bool:
        rec = self.get(cve_id)
        return rec.is_ransomware if rec else False

    @property
    def count(self) -> int:
        return len(self._entries)

    def all_cves(self) -> Set[str]:
        return set(self._entries.keys())

