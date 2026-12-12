# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for C2 beaconing and interval jitter detection (Phase P5)."""

import pytest

from axoltek.compromise.beacon import BeaconDetector, parse_timestamp_epoch


def test_timestamp_epoch_parsing():
    assert parse_timestamp_epoch(1700000000.5) == 1700000000.5
    # ISO parsing
    ep = parse_timestamp_epoch("2026-11-01T00:00:00Z")
    assert ep > 0


def test_strict_beacon_detection():
    # Synthetic beacon with 60s interval (+/- 0.5s jitter)
    detector = BeaconDetector(jitter_threshold=0.15, min_samples=4)

    base = 1700000000.0
    flows = [
        {"remote_ip": "198.51.100.23", "remote_port": 443, "timestamp": base},
        {"remote_ip": "198.51.100.23", "remote_port": 443, "timestamp": base + 60.1},
        {"remote_ip": "198.51.100.23", "remote_port": 443, "timestamp": base + 120.2},
        {"remote_ip": "198.51.100.23", "remote_port": 443, "timestamp": base + 180.0},
        {"remote_ip": "198.51.100.23", "remote_port": 443, "timestamp": base + 240.3}
    ]

    beacons = detector.analyze_flows(flows)
    assert len(beacons) == 1
    b = beacons[0]
    assert b.dst_ip == "198.51.100.23"
    assert b.dst_port == 443
    assert b.is_beacon is True
    assert b.mean_interval_sec == pytest.approx(60.0, abs=1.0)
    assert b.jitter_ratio < 0.05
    assert b.classification == "Regular C2 Beacon"
    assert b.confidence >= 80


def test_random_traffic_not_flagged_as_beacon():
    # Random connection intervals (user web browsing)
    detector = BeaconDetector(jitter_threshold=0.15, min_samples=4)

    base = 1700000000.0
    flows = [
        {"remote_ip": "13.32.1.1", "remote_port": 443, "timestamp": base},
        {"remote_ip": "13.32.1.1", "remote_port": 443, "timestamp": base + 5.0},
        {"remote_ip": "13.32.1.1", "remote_port": 443, "timestamp": base + 350.0},
        {"remote_ip": "13.32.1.1", "remote_port": 443, "timestamp": base + 360.0},
        {"remote_ip": "13.32.1.1", "remote_port": 443, "timestamp": base + 1500.0}
    ]

    beacons = detector.analyze_flows(flows)
    assert len(beacons) == 1
    b = beacons[0]
    assert b.is_beacon is False
    assert b.jitter_ratio > 0.50
    assert "Variable" in b.classification


def test_insufficient_samples_ignored():
    detector = BeaconDetector(jitter_threshold=0.15, min_samples=4)
    # Only 2 events -> should not analyze
    flows = [
        {"remote_ip": "198.51.100.23", "remote_port": 443, "timestamp": 1700000000.0},
        {"remote_ip": "198.51.100.23", "remote_port": 443, "timestamp": 1700000060.0}
    ]
    assert len(detector.analyze_flows(flows)) == 0

