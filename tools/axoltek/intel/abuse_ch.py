# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""abuse.ch Threat Intelligence Feeds Parser (Feodo Tracker, ThreatFox, URLhaus).

Design notes:
  - Ingests offline feeds of active C2 IPs and malware IOCs.
  - Matches client outbound flows against known adversary infrastructure.
  - Hits establish an irrevocable MALICIOUS verdict floor that AI cannot suppress.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union


@dataclass
class ThreatHit:
    indicator: str
    source: str
    threat_type: str
    malware: str
    confidence: int
    details: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AbuseChFeeds:
    """Offline lookup engine for abuse.ch Feodo Tracker and ThreatFox IOCs."""

    def __init__(self):
        self._ip_hits: Dict[str, ThreatHit] = {}
        self._ip_port_hits: Dict[str, ThreatHit] = {}

    def load_feodo_json(self, path_or_data: Union[str, Path, List[Dict[str, Any]]]):
        if isinstance(path_or_data, (str, Path)):
            p = Path(path_or_data)
            if not p.exists():
                return
            try:
                records = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                return
        else:
            records = path_or_data

        if not isinstance(records, list):
            return

        for r in records:
            ip = (r.get("ip_address") or "").strip()
            port = r.get("port")
            malware = r.get("malware") or "Unknown C2"
            status = r.get("status") or "online"
            if not ip:
                continue

            hit = ThreatHit(
                indicator=ip,
                source="abuse.ch Feodo Tracker",
                threat_type="botnet_c2",
                malware=malware,
                confidence=100 if status == "online" else 85,
                details=f"Active C2 server for {malware} (status: {status})"
            )
            self._ip_hits[ip] = hit
            if port:
                self._ip_port_hits[f"{ip}:{port}"] = hit

    def load_threatfox_json(self, path_or_data: Union[str, Path, List[Dict[str, Any]]]):
        if isinstance(path_or_data, (str, Path)):
            p = Path(path_or_data)
            if not p.exists():
                return
            try:
                records = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                return
        else:
            records = path_or_data

        if not isinstance(records, list):
            return

        for r in records:
            ioc = (r.get("ioc") or r.get("ioc_value") or "").strip()
            if not ioc:
                continue
            threat_type = r.get("threat_type") or "malware_ioc"
            malware = r.get("malware_printable") or r.get("malware") or "Malware"
            conf = int(r.get("confidence_level", 75))

            clean_ip = ioc.split(":")[0] if ":" in ioc else ioc
            hit = ThreatHit(
                indicator=ioc,
                source="abuse.ch ThreatFox",
                threat_type=threat_type,
                malware=malware,
                confidence=conf,
                details=f"ThreatFox indicator ({threat_type}) associated with {malware}"
            )
            self._ip_hits[clean_ip] = hit
            if ":" in ioc:
                self._ip_port_hits[ioc] = hit

    def match_ip(self, ip: str) -> Optional[ThreatHit]:
        clean = (ip or "").strip()
        return self._ip_hits.get(clean)

    def match_endpoint(self, ip: str, port: Optional[int] = None) -> Optional[ThreatHit]:
        clean_ip = (ip or "").strip()
        if port is not None:
            combo = f"{clean_ip}:{port}"
            if combo in self._ip_port_hits:
                return self._ip_port_hits[combo]
        return self._ip_hits.get(clean_ip)

    @property
    def count(self) -> int:
        return len(self._ip_hits)

