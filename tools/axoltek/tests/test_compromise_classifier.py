# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for flow classification & Safety Invariant 7 threat floor (Phase P5)."""

import pytest

from axoltek.compromise.beacon import BeaconDetector
from axoltek.compromise.classifier import ClassifiedFlow, FlowClassifier, FlowVerdict
from axoltek.compromise.collector import ProcessRecord
from axoltek.intel.manager import IntelCacheManager


@pytest.fixture
def classifier():
    intel = IntelCacheManager()
    return FlowClassifier(intel, beacon_detector=BeaconDetector(min_samples=4))


def test_malicious_threat_intel_floor(classifier):
    # Destination 198.51.100.23 is known QakBot C2 in offline feed
    flows = [
        {"src_ip": "192.168.1.10", "src_port": 49152, "remote_ip": "198.51.100.23", "remote_port": 443, "pid": 100}
    ]
    proc_map = {100: ProcessRecord(100, "malware.exe", "C:\\malware.exe", "", 0, "", "sha", False, "Unsigned")}

    results = classifier.classify_flows(flows, proc_map)
    assert len(results) == 1
    f = results[0]

    # Non-negotiable floor: MALICIOUS
    assert f.verdict == FlowVerdict.MALICIOUS
    assert "abuse.ch" in f.threat_source
    assert "QakBot" in f.threat_source
    assert "Mandatory threat floor applied" in f.rationale


def test_tor_exit_threat_floor(classifier):
    # Destination 198.51.100.99 is known Tor exit node in offline feed
    flows = [
        {"src_ip": "192.168.1.10", "src_port": 49153, "remote_ip": "198.51.100.99", "remote_port": 9001, "pid": 101}
    ]
    results = classifier.classify_flows(flows, {})
    assert len(results) == 1
    assert results[0].verdict == FlowVerdict.MALICIOUS
    assert "Tor Exit Node" in results[0].threat_source


def test_suspicious_beacon_classification(classifier):
    base = 1700000000.0
    # Regular connections to an unknown public IP (e.g. 198.51.100.5)
    flows = [
        {"src_ip": "192.168.1.10", "src_port": 49154, "remote_ip": "198.51.100.5", "remote_port": 8443, "timestamp": base + i * 30.0}
        for i in range(5)
    ]
    results = classifier.classify_flows(flows, {})
    assert len(results) == 5
    for f in results:
        assert f.verdict == FlowVerdict.SUSPICIOUS
        assert f.is_beacon is True
        assert f.threat_source == "Beacon Detector"


def test_legitimate_cloud_classification(classifier):
    # Destination in AWS CloudFront range
    flows = [
        {"src_ip": "192.168.1.10", "src_port": 49155, "remote_ip": "13.32.10.15", "remote_port": 443, "pid": 200}
    ]
    proc_map = {200: ProcessRecord(200, "legit.exe", "C:\\legit.exe", "", 0, "", "sha", True, "Amazon.com, Inc.")}

    results = classifier.classify_flows(flows, proc_map)
    assert len(results) == 1
    f = results[0]
    assert f.verdict == FlowVerdict.LEGITIMATE
    assert "AWS" in f.rationale


def test_legitimate_private_ip(classifier):
    # Local internal RFC1918 traffic
    flows = [
        {"src_ip": "192.168.1.10", "src_port": 49156, "remote_ip": "192.168.1.1", "remote_port": 445}
    ]
    results = classifier.classify_flows(flows, {})
    assert len(results) == 1
    assert results[0].verdict == FlowVerdict.LEGITIMATE
    assert results[0].country_code == "LOCAL"


def test_summary_aggregation(classifier):
    flows = [
        {"src_ip": "192.168.1.10", "src_port": 1, "remote_ip": "198.51.100.23", "remote_port": 443},  # Malicious
        {"src_ip": "192.168.1.10", "src_port": 2, "remote_ip": "13.32.10.15", "remote_port": 443},    # Legit Cloud
        {"src_ip": "192.168.1.10", "src_port": 3, "remote_ip": "192.168.1.1", "remote_port": 80}      # Legit Local
    ]
    classified = classifier.classify_flows(flows, {})
    summary = classifier.summarize(classified)

    assert summary["total_flows"] == 3
    assert summary["verdict_counts"]["malicious"] == 1
    assert summary["verdict_counts"]["legitimate"] == 2
    assert summary["has_critical_indicators"] is True
    assert summary["distinct_external_endpoints"] == 2

