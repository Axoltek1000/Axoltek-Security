# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Public Cloud Provider CIDR Range Matcher (AWS, Azure, GCP, M365).

Design notes:
  - Ingests offline published IP prefix lists for major cloud providers.
  - Matches flow destinations against known cloud services (e.g. AWS S3, CloudFront, Azure, GCP, M365).
  - Validates benign cloud flows to prevent false positives in compromise analysis.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


@dataclass
class CloudMatch:
    provider: str
    service: str
    region: str
    matched_cidr: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class CloudRanges:
    """Offline CIDR matcher for AWS, Azure, GCP, and Microsoft 365."""

    def __init__(self):
        # List of tuples: (ip_network, CloudMatch)
        self._networks: List[Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], CloudMatch]] = []

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> CloudRanges:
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
        providers = data.get("providers", {})
        for prov_name, prefixes in providers.items():
            for item in prefixes:
                prefix_str = item.get("prefix")
                service = item.get("service", "General")
                region = item.get("region", "global")
                if not prefix_str:
                    continue
                try:
                    net = ipaddress.ip_network(prefix_str, strict=False)
                    match = CloudMatch(
                        provider=prov_name,
                        service=service,
                        region=region,
                        matched_cidr=prefix_str
                    )
                    self._networks.append((net, match))
                except ValueError:
                    continue

    def match_ip(self, ip_str: str) -> Optional[CloudMatch]:
        clean = (ip_str or "").strip()
        if not clean:
            return None

        try:
            addr = ipaddress.ip_address(clean)
        except ValueError:
            return None

        for net, match in self._networks:
            if addr in net:
                return match
        return None

    def is_cloud_ip(self, ip_str: str) -> bool:
        return self.match_ip(ip_str) is not None

    @property
    def count(self) -> int:
        return len(self._networks)

