# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Central Offline Threat Intelligence Cache Manager.

Design notes:
  - Loads, indexes, and manages all offline threat intelligence feeds.
  - Ensures zero external network calls occur during posture assessment runs.
  - Enforces DB-IP CC-BY 4.0 attribution and tracks cache freshness metadata.
  - CM-1 (AI-adversary roadmap): enforces freshness (get_freshness / can_claim_current) and
    exposes the KEV delta since the previous snapshot (kev_delta).
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Union

from axoltek.intel.abuse_ch import AbuseChFeeds, ThreatHit
from axoltek.intel.cisa_kev import CisaKevCatalog
from axoltek.intel.cloud_ranges import CloudMatch, CloudRanges
from axoltek.intel.epss import EpssCatalog
from axoltek.intel.freshness import cache_freshness
from axoltek.intel.geoip import ATTRIBUTION_NOTICE, GeoIpResolver, GeoRecord
from axoltek.intel.prioritizer import SsvcPrioritizer
from axoltek.intel.tor_exit import TorExitNodes
from axoltek.intel.kev_delta import KevDelta, delta_from_cache

DEFAULT_CACHE_DIR = Path(__file__).resolve().parent.parent.parent.parent / "data" / "intel-cache"


class IntelCacheManager:
    """Coordinates all offline threat intelligence engines and datasets."""

    def __init__(self, cache_dir: Optional[Union[str, Path]] = None):
        self.cache_dir = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
        self.kev = CisaKevCatalog()
        self.epss = EpssCatalog()
        self.abuse = AbuseChFeeds()
        self.tor = TorExitNodes()
        self.cloud = CloudRanges()
        self.geoip = GeoIpResolver()
        self.prioritizer = SsvcPrioritizer(self.kev, self.epss)
        self.is_loaded = False
        self.load_all()

    def load_all(self):
        """Load all available offline feeds from the cache directory."""
        if not self.cache_dir.exists():
            return

        # 1. CISA KEV
        kev_path = self.cache_dir / "cisa_kev.json"
        if kev_path.exists():
            self.kev = CisaKevCatalog.from_file(kev_path)

        # 2. FIRST EPSS
        epss_csv = self.cache_dir / "epss.csv"
        epss_gz = self.cache_dir / "epss_scores-current.csv.gz"
        if epss_csv.exists():
            self.epss = EpssCatalog.from_file(epss_csv)
        elif epss_gz.exists():
            self.epss = EpssCatalog.from_file(epss_gz)

        # 3. abuse.ch Feodo Tracker & ThreatFox
        feodo_path = self.cache_dir / "feodo_tracker.json"
        if feodo_path.exists():
            self.abuse.load_feodo_json(feodo_path)

        threatfox_path = self.cache_dir / "threatfox.json"
        if threatfox_path.exists():
            self.abuse.load_threatfox_json(threatfox_path)

        # 4. Tor Exit Nodes
        tor_path = self.cache_dir / "tor_exit_nodes.txt"
        if tor_path.exists():
            self.tor = TorExitNodes.from_file(tor_path)

        # 5. Cloud Ranges
        cloud_path = self.cache_dir / "cloud_ranges.json"
        if cloud_path.exists():
            self.cloud = CloudRanges.from_file(cloud_path)

        # 6. GeoIP DB
        geoip_path = self.cache_dir / "geoip_db.json"
        if geoip_path.exists():
            self.geoip = GeoIpResolver.from_file(geoip_path)

        self.prioritizer = SsvcPrioritizer(self.kev, self.epss)
        self.is_loaded = True

    def get_freshness(self, now: Optional[datetime] = None) -> Dict[str, Any]:
        """CM-1 freshness API: age and status per feed (fresh <=24 h, stale <=7 d, not_current >7 d).

        Stale intel only warns; it never blocks a run. When ``can_claim_current`` is False the
        report must not describe the intel as current."""
        return cache_freshness(self.cache_dir, now=now,
                               extra_feeds={"advisories": "advisories/index.json"})

    def can_claim_current(self, now: Optional[datetime] = None) -> bool:
        return bool(self.get_freshness(now).get("can_claim_current"))

    def kev_delta(self) -> KevDelta:
        """CVEs added to KEV since the previous snapshot (kev-history/cisa_kev.previous.json)."""
        return delta_from_cache(self.cache_dir)

    def get_status(self) -> Dict[str, Any]:
        """Return operational status and item counts for all feeds."""
        return {
            "cache_dir": str(self.cache_dir),
            "is_loaded": self.is_loaded,
            "freshness": self.get_freshness(),
            "counts": {
                "cisa_kev": self.kev.count,
                "epss": self.epss.count,
                "abuse_ch_iocs": self.abuse.count,
                "tor_exit_nodes": self.tor.count,
                "cloud_networks": self.cloud.count,
                "geoip_networks": self.geoip.count
            },
            "attribution": ATTRIBUTION_NOTICE
        }

    def enrich_ip(self, ip_str: str, port: Optional[int] = None) -> Dict[str, Any]:
        """Perform comprehensive offline enrichment for a single destination IP."""
        geo = self.geoip.resolve(ip_str)
        cloud_match = self.cloud.match_ip(ip_str)
        threat_hit = self.abuse.match_endpoint(ip_str, port)
        is_tor = self.tor.is_exit_node(ip_str)

        return {
            "ip": ip_str,
            "port": port,
            "geo": geo.to_dict(),
            "cloud": cloud_match.to_dict() if cloud_match else None,
            "threat": threat_hit.to_dict() if threat_hit else None,
            "is_tor_exit": is_tor,
            "is_known_cloud": cloud_match is not None,
            "is_threat_hit": threat_hit is not None or is_tor
        }

