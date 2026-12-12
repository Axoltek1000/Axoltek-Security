# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for standalone SVG world map generation (Phase P5)."""

import pytest

from axoltek.compromise.classifier import ClassifiedFlow, FlowVerdict
from axoltek.intel.geoip import ATTRIBUTION_NOTICE
from axoltek.report.map import generate_world_map_svg, project_coordinates


def test_equirectangular_projection():
    # Prime Meridian & Equator (0, 0) -> center of canvas (480, 240)
    x, y = project_coordinates(0.0, 0.0, 960, 480)
    assert x == pytest.approx(480.0, abs=0.5)
    assert y == pytest.approx(240.0, abs=0.5)

    # South-West bound (-90, -180) -> (0, 480)
    x_sw, y_sw = project_coordinates(-85.0, -180.0, 960, 480)
    assert x_sw == pytest.approx(0.0, abs=0.5)

    # North-East bound (90, 180) -> (960, 0)
    x_ne, y_ne = project_coordinates(85.0, 180.0, 960, 480)
    assert x_ne == pytest.approx(960.0, abs=0.5)


def test_svg_world_map_generation():
    flows = [
        ClassifiedFlow(
            src_ip="192.168.1.10",
            src_port=50000,
            dst_ip="198.51.100.23",
            dst_port=443,
            protocol="tcp",
            process_name="malware.exe",
            pid=100,
            verdict=FlowVerdict.MALICIOUS,
            asn=64500,
            org="Adversary C2 AS",
            country_code="US",
            country_name="United States",
            latitude=38.9,
            longitude=-77.0,
            threat_source="abuse.ch Feodo Tracker (QakBot)",
            beacon_jitter=None,
            is_beacon=False,
            rationale="C2 match"
        ),
        ClassifiedFlow(
            src_ip="192.168.1.10",
            src_port=50001,
            dst_ip="13.32.10.15",
            dst_port=443,
            protocol="tcp",
            process_name="sync.exe",
            pid=200,
            verdict=FlowVerdict.LEGITIMATE,
            asn=16509,
            org="Amazon.com, Inc.",
            country_code="US",
            country_name="United States",
            latitude=37.7,
            longitude=-122.4,
            threat_source="None",
            beacon_jitter=None,
            is_beacon=False,
            rationale="CloudFront"
        )
    ]

    # An explicit vantage point: without one the map draws destinations only (no made-up origin).
    svg = generate_world_map_svg(flows, assessor_lat=50.1, assessor_lon=8.7)

    # Verify structural integrity
    assert svg.startswith("<svg")
    assert svg.endswith("</svg>")
    assert 'viewBox="0 0 960 480"' in svg

    # Verify required legal & data attributions
    assert ATTRIBUTION_NOTICE in svg
    assert "Natural Earth" in svg

    # Verify endpoint and arc plotting
    assert 'stroke="#ef4444"' in svg  # Red arc for Malicious flow
    assert 'stroke="#22c55e"' in svg  # Green arc for Legitimate flow
    assert "Assessor Vantage" in svg

    # Strict CSP compliance: no <script> or javascript: handlers
    assert "<script" not in svg.lower()
    assert "javascript:" not in svg.lower()

