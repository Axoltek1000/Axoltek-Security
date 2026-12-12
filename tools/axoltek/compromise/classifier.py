# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Flow & Compromise Classifier with Strict Threat Floor Enforcement.

Design notes:
  - Correlates socket and log flows with offline threat intelligence and beaconing telemetry.
  - Categorizes each flow into MALICIOUS, SUSPICIOUS, UNKNOWN, or LEGITIMATE.
  - Threat intelligence hits (abuse.ch, Tor exit) establish an unalterable MALICIOUS floor.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from axoltek.compromise.beacon import BeaconCandidate, BeaconDetector
from axoltek.compromise.collector import ProcessRecord, SocketConnection
from axoltek.compromise.log_importers import FlowRecord
from axoltek.intel.manager import IntelCacheManager


class FlowVerdict(str, Enum):
    MALICIOUS = "MALICIOUS"
    SUSPICIOUS = "SUSPICIOUS"
    UNKNOWN = "UNKNOWN"
    LEGITIMATE = "LEGITIMATE"


@dataclass
class ClassifiedFlow:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    process_name: str
    pid: int
    verdict: FlowVerdict
    asn: int
    org: str
    country_code: str
    country_name: str
    latitude: float
    longitude: float
    threat_source: str
    beacon_jitter: Optional[float]
    is_beacon: bool
    rationale: str

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["verdict"] = self.verdict.value
        return d


class FlowClassifier:
    """Enriches and classifies network flows against threat feeds and beacon detectors."""

    def __init__(self, intel: IntelCacheManager, beacon_detector: Optional[BeaconDetector] = None):
        self.intel = intel
        self.beacon_detector = beacon_detector or BeaconDetector()

    def classify_flows(
        self,
        flows: List[Dict[str, Any]],
        processes: Optional[Dict[int, ProcessRecord]] = None
    ) -> List[ClassifiedFlow]:
        proc_map = processes or {}

        # 1. Detect beaconing across the flow set
        beacons = self.beacon_detector.analyze_flows(flows)
        beacon_map: Dict[tuple[str, int], BeaconCandidate] = {
            (b.dst_ip, b.dst_port): b for b in beacons if b.is_beacon
        }

        results: List[ClassifiedFlow] = []
        for f in flows:
            cflow = self._classify_single_flow(f, proc_map, beacon_map)
            if cflow:
                results.append(cflow)

        return results

    def _classify_single_flow(
        self,
        flow: Dict[str, Any],
        proc_map: Dict[int, ProcessRecord],
        beacon_map: Dict[tuple[str, int], BeaconCandidate]
    ) -> Optional[ClassifiedFlow]:
        dst_ip = str(flow.get("dst_ip") or flow.get("remote_ip") or "").strip()
        dst_port = int(flow.get("dst_port") or flow.get("remote_port") or 0)
        src_ip = str(flow.get("src_ip") or flow.get("local_ip") or "127.0.0.1").strip()
        src_port = int(flow.get("src_port") or flow.get("local_port") or 0)
        proto = str(flow.get("protocol") or flow.get("proto") or "tcp").lower()
        pid = int(flow.get("pid") or 0)

        if not dst_ip or dst_ip in ("0.0.0.0", "::", "*") or dst_port <= 0:
            return None

        # Resolve process info
        proc = proc_map.get(pid)
        proc_name = proc.name if proc else str(flow.get("process_name") or f"pid_{pid}")

        # Query threat intel cache
        enrichment = self.intel.enrich_ip(dst_ip, dst_port)
        geo = enrichment.get("geo", {})
        cloud = enrichment.get("cloud")
        threat = enrichment.get("threat")
        is_tor = enrichment.get("is_tor_exit", False)

        # Check beacon hit
        b_hit = beacon_map.get((dst_ip, dst_port))
        is_beacon = b_hit is not None
        b_jitter = b_hit.jitter_ratio if b_hit else None

        # Determine verdict with Safety Invariant 7 floor enforcement
        if threat or is_tor:
            verdict = FlowVerdict.MALICIOUS
            source_label = threat.get("source") if threat else "Tor Exit Node"
            malware_label = threat.get("malware") if threat else "Tor Proxy"
            threat_source = f"{source_label} ({malware_label})"
            rationale = (
                f"Adversary infrastructure match: Destination {dst_ip}:{dst_port} "
                f"is listed in {threat_source}. Mandatory threat floor applied."
            )
        elif is_beacon:
            verdict = FlowVerdict.SUSPICIOUS
            threat_source = "Beacon Detector"
            rationale = (
                f"Covert C2 beaconing pattern detected to {dst_ip}:{dst_port} "
                f"({b_hit.details})."
            )
        elif cloud:
            verdict = FlowVerdict.LEGITIMATE
            threat_source = "None"
            rationale = f"Verified benign cloud infrastructure ({cloud.get('provider')} - {cloud.get('service')})."
        elif geo.get("country_code") == "LOCAL":
            verdict = FlowVerdict.LEGITIMATE
            threat_source = "None"
            rationale = "Internal RFC1918 / loopback local network communication."
        else:
            verdict = FlowVerdict.UNKNOWN
            threat_source = "None"
            rationale = f"Unclassified external public endpoint ({geo.get('country_name', 'Unknown')}, ASN {geo.get('asn', 0)})."

        return ClassifiedFlow(
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=proto,
            process_name=proc_name,
            pid=pid,
            verdict=verdict,
            asn=geo.get("asn", 0),
            org=geo.get("org", "Unknown"),
            country_code=geo.get("country_code", "XX"),
            country_name=geo.get("country_name", "Unknown"),
            latitude=float(geo.get("latitude", 0.0)),
            longitude=float(geo.get("longitude", 0.0)),
            threat_source=threat_source,
            beacon_jitter=b_jitter,
            is_beacon=is_beacon,
            rationale=rationale
        )

    def summarize(self, classified_flows: List[ClassifiedFlow]) -> Dict[str, Any]:
        """Aggregate summary metrics and geographic distribution."""
        total = len(classified_flows)
        external_ips: Set[str] = set()
        distinct_asns: Set[int] = set()
        countries: Set[str] = set()

        malicious_count = 0
        suspicious_count = 0
        legit_count = 0
        unknown_count = 0
        beacon_count = 0

        for f in classified_flows:
            if f.country_code != "LOCAL":
                external_ips.add(f.dst_ip)
                if f.asn > 0:
                    distinct_asns.add(f.asn)
                if f.country_name:
                    countries.add(f.country_name)

            if f.verdict == FlowVerdict.MALICIOUS:
                malicious_count += 1
            elif f.verdict == FlowVerdict.SUSPICIOUS:
                suspicious_count += 1
            elif f.verdict == FlowVerdict.LEGITIMATE:
                legit_count += 1
            else:
                unknown_count += 1

            if f.is_beacon:
                beacon_count += 1

        return {
            "total_flows": total,
            "distinct_external_endpoints": len(external_ips),
            "distinct_asns": len(distinct_asns),
            "countries_contacted": sorted(list(countries)),
            "verdict_counts": {
                "malicious": malicious_count,
                "suspicious": suspicious_count,
                "legitimate": legit_count,
                "unknown": unknown_count
            },
            "beacons_detected": beacon_count,
            "has_critical_indicators": malicious_count > 0 or suspicious_count > 0
        }

