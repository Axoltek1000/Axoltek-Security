# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""DB-IP Lite GeoIP & ASN Resolver with CC-BY 4.0 Attribution.

Design notes:
  - Resolves IP addresses to Country, ASN, Organization, and Geolocation coordinates.
  - Required attribution: "Geographical data courtesy of DB-IP (https://db-ip.com)".
  - Runs 100% offline; client IP addresses never leave the local boundary.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

ATTRIBUTION_NOTICE = "Geographical data courtesy of DB-IP (https://db-ip.com) under CC-BY 4.0 license"


@dataclass
class GeoRecord:
    ip: str
    country_code: str
    country_name: str
    asn: int
    org: str
    latitude: float
    longitude: float
    attribution: str = ATTRIBUTION_NOTICE

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class GeoIpResolver:
    """Offline GeoIP and ASN resolver using DB-IP Lite records."""

    def __init__(self):
        self._networks: List[Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], Dict[str, Any]]] = []

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> GeoIpResolver:
        instance = cls()
        p = Path(path)
        if not p.exists():
            return instance

        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            instance.load_dict(data)
        except Exception:
            pass
        return instance

    def load_dict(self, data: Dict[str, Any]):
        records = data.get("records", [])
        for rec in records:
            prefix = rec.get("prefix")
            if not prefix:
                continue
            try:
                net = ipaddress.ip_network(prefix, strict=False)
                self._networks.append((net, rec))
            except ValueError:
                continue

    def resolve(self, ip_str: str) -> GeoRecord:
        clean = (ip_str or "").strip()
        if not clean:
            return self._unknown_record(clean)

        try:
            addr = ipaddress.ip_address(clean)
        except ValueError:
            return self._unknown_record(clean)

        # First check explicit GeoIP network records
        for net, rec in self._networks:
            if addr in net:
                return GeoRecord(
                    ip=clean,
                    country_code=rec.get("country_code", "XX"),
                    country_name=rec.get("country_name", "Unknown Country"),
                    asn=int(rec.get("asn", 0)),
                    org=rec.get("org", "Unknown Organization"),
                    latitude=float(rec.get("latitude", 0.0)),
                    longitude=float(rec.get("longitude", 0.0))
                )

        # Private or loopback fallback
        if addr.is_private or addr.is_loopback:
            return GeoRecord(
                ip=clean,
                country_code="LOCAL",
                country_name="Internal Network",
                asn=0,
                org="Private RFC1918 / Loopback",
                latitude=0.0,
                longitude=0.0
            )

        return self._unknown_record(clean)

    def _unknown_record(self, ip: str) -> GeoRecord:
        return GeoRecord(
            ip=ip,
            country_code="XX",
            country_name="Unknown",
            asn=0,
            org="Unregistered / Unclassified",
            latitude=0.0,
            longitude=0.0
        )

    @property
    def count(self) -> int:
        return len(self._networks)
