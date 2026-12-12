# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""C2 Beaconing & Periodic Flow Detector.

Design notes:
  - Performs time-series delta analysis on network flows.
  - Calculates mean interval, standard deviation, and jitter ratio (sigma / mu).
  - Flags automated adversary beaconing (jitter < 0.15 indicates strict periodicity).
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple, Union


@dataclass
class FlowTimestamp:
    timestamp: float  # Unix epoch seconds
    src_ip: str
    dst_ip: str
    dst_port: int
    process_name: str = ""


@dataclass
class BeaconCandidate:
    dst_ip: str
    dst_port: int
    sample_count: int
    mean_interval_sec: float
    std_dev_sec: float
    jitter_ratio: float
    is_beacon: bool
    confidence: int
    classification: str
    details: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def parse_timestamp_epoch(ts: Union[int, float, str]) -> float:
    """Parse various timestamp representations into Unix epoch seconds."""
    if isinstance(ts, (int, float)):
        return float(ts)
    if isinstance(ts, str):
        # Handle ISO strings
        clean = ts.strip()
        try:
            dt = datetime.fromisoformat(clean.replace("Z", "+00:00"))
            return dt.timestamp()
        except Exception:
            try:
                return float(clean)
            except Exception:
                return 0.0
    return 0.0


class BeaconDetector:
    """Analyzes flow intervals to identify covert command-and-control beaconing."""

    def __init__(self, jitter_threshold: float = 0.15, min_samples: int = 4):
        self.jitter_threshold = jitter_threshold
        self.min_samples = min_samples

    def analyze_flows(self, flows: List[Dict[str, Any]]) -> List[BeaconCandidate]:
        """Group flows by destination endpoint and calculate cadence metrics."""
        grouped: Dict[Tuple[str, int], List[float]] = {}

        for f in flows:
            dst_ip = str(f.get("dst_ip") or f.get("remote_ip") or "").strip()
            dst_port = int(f.get("dst_port") or f.get("remote_port") or 0)
            raw_ts = f.get("timestamp") or f.get("ts") or f.get("collected_at")
            if not dst_ip or not dst_port or not raw_ts:
                continue

            epoch = parse_timestamp_epoch(raw_ts)
            if epoch > 0:
                key = (dst_ip, dst_port)
                if key not in grouped:
                    grouped[key] = []
                grouped[key].append(epoch)

        candidates: List[BeaconCandidate] = []
        for (dip, dport), epochs in grouped.items():
            if len(epochs) < self.min_samples:
                continue
            cand = self.evaluate_series(dip, dport, epochs)
            if cand:
                candidates.append(cand)

        return candidates

    def evaluate_series(self, dst_ip: str, dst_port: int, timestamps: List[float]) -> Optional[BeaconCandidate]:
        """Compute statistical intervals on sorted timestamps for a single endpoint."""
        sorted_ts = sorted(timestamps)
        deltas: List[float] = []
        for i in range(1, len(sorted_ts)):
            d = sorted_ts[i] - sorted_ts[i - 1]
            if d > 0:
                deltas.append(d)

        if len(deltas) < (self.min_samples - 1):
            return None

        n = len(deltas)
        mean_sec = sum(deltas) / n
        if mean_sec <= 0:
            return None

        # Compute standard deviation
        variance = sum((x - mean_sec) ** 2 for x in deltas) / n
        std_dev = math.sqrt(variance)
        jitter = std_dev / mean_sec

        # Determine beacon classification
        if jitter <= self.jitter_threshold and n >= 3:
            is_beacon = True
            confidence = min(98, int(80 + (1.0 - jitter) * 18))
            classification = "Regular C2 Beacon"
            details = (
                f"Strict interval periodicity detected ({mean_sec:.1f}s interval, "
                f"jitter {jitter * 100:.1f}% across {len(sorted_ts)} connections)"
            )
        elif jitter <= 0.35 and n >= 5:
            is_beacon = True
            confidence = 75
            classification = "Jittered C2 Beacon"
            details = (
                f"Controlled jittered cadence detected ({mean_sec:.1f}s +/- {std_dev:.1f}s, "
                f"jitter {jitter * 100:.1f}%)"
            )
        else:
            is_beacon = False
            confidence = max(10, int(40 - jitter * 20))
            classification = "Variable / Interactive"
            details = f"High variance in connection timing ({jitter * 100:.1f}% jitter); consistent with human/benign activity"

        return BeaconCandidate(
            dst_ip=dst_ip,
            dst_port=dst_port,
            sample_count=len(sorted_ts),
            mean_interval_sec=round(mean_sec, 2),
            std_dev_sec=round(std_dev, 2),
            jitter_ratio=round(jitter, 4),
            is_beacon=is_beacon,
            confidence=confidence,
            classification=classification,
            details=details
        )

