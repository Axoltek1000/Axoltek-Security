# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Unit tests for abuse.ch, Tor exit, Cloud ranges, and GeoIP enrichment (Phase P5)."""

import pytest

from axoltek.intel.abuse_ch import AbuseChFeeds, ThreatHit
from axoltek.intel.cloud_ranges import CloudMatch, CloudRanges
from axoltek.intel.geoip import ATTRIBUTION_NOTICE, GeoIpResolver, GeoRecord
from axoltek.intel.manager import IntelCacheManager
from axoltek.intel.tor_exit import TorExitNodes

SAMPLE_FEODO = [
    {
        "ip_address": "198.51.100.23",
        "port": 443,
        "status": "online",
        "malware": "QakBot"
    }
]

SAMPLE_THREATFOX = [
    {
        "ioc": "203.0.113.88:8080",
        "threat_type": "botnet_cc",
        "malware_printable": "Dridex",
        "confidence_level": 95
    }
]

SAMPLE_TOR_LINES = [
    "# Tor Exit Nodes",
    "ExitNode 198.51.100.99",
    "203.0.113.150"
]

SAMPLE_CLOUD_DICT = {
    "providers": {
        "AWS": [{"prefix": "13.32.0.0/15", "service": "CLOUDFRONT", "region": "global"}],
        "GCP": [{"prefix": "34.64.0.0/11", "service": "GoogleCloud", "region": "us-central1"}]
    }
}

SAMPLE_GEOIP_DICT = {
    "records": [
        {
            "prefix": "13.32.0.0/15",
            "country_code": "US",
            "country_name": "United States",
            "asn": 16509,
            "org": "Amazon.com, Inc.",
            "latitude": 38.9,
            "longitude": -77.0
        }
    ]
}


def test_abuse_ch_matching():
    feeds = AbuseChFeeds()
    feeds.load_feodo_json(SAMPLE_FEODO)
    feeds.load_threatfox_json(SAMPLE_THREATFOX)

    # IP match
    hit = feeds.match_ip("198.51.100.23")
    assert hit is not None
    assert hit.malware == "QakBot"
    assert hit.threat_type == "botnet_c2"

    # Port specific match
    ep_hit = feeds.match_endpoint("203.0.113.88", port=8080)
    assert ep_hit is not None
    assert ep_hit.malware == "Dridex"

    # Benign IP
    assert feeds.match_ip("8.8.8.8") is None


def test_tor_exit_matching():
    tor = TorExitNodes.from_lines(SAMPLE_TOR_LINES)
    assert tor.count == 2
    assert tor.is_exit_node("198.51.100.99") is True
    assert tor.is_exit_node("203.0.113.150") is True
    assert tor.is_exit_node("1.1.1.1") is False


def test_cloud_ranges_matching():
    cloud = CloudRanges()
    cloud.load_dict(SAMPLE_CLOUD_DICT)
    assert cloud.count == 2

    # Match AWS CloudFront
    m1 = cloud.match_ip("13.32.10.15")
    assert m1 is not None
    assert m1.provider == "AWS"
    assert m1.service == "CLOUDFRONT"

    # Match GCP
    m2 = cloud.match_ip("34.64.1.1")
    assert m2 is not None
    assert m2.provider == "GCP"

    # Non-cloud IP
    assert cloud.match_ip("198.51.100.1") is None


def test_geoip_resolution():
    geo = GeoIpResolver()
    geo.load_dict(SAMPLE_GEOIP_DICT)

    # Public IP
    res = geo.resolve("13.32.1.1")
    assert res.country_code == "US"
    assert res.asn == 16509
    assert "Amazon" in res.org
    assert res.latitude == 38.9
    assert ATTRIBUTION_NOTICE in res.attribution

    # Private RFC1918 IP
    priv = geo.resolve("192.168.1.1")
    assert priv.country_code == "LOCAL"
    assert priv.country_name == "Internal Network"


def test_intel_cache_manager_integration():
    mgr = IntelCacheManager()
    status = mgr.get_status()
    assert status["is_loaded"] is True
    assert status["counts"]["cisa_kev"] > 0
    assert status["counts"]["epss"] > 0
    assert status["counts"]["abuse_ch_iocs"] > 0
    assert status["counts"]["tor_exit_nodes"] > 0
    assert status["counts"]["cloud_networks"] > 0

    # Enrich known AWS IP
    enr = mgr.enrich_ip("13.32.0.10", 443)
    assert enr["is_known_cloud"] is True
    assert enr["cloud"]["provider"] == "AWS"

    # Enrich known C2 IP
    c2_enr = mgr.enrich_ip("198.51.100.23", 443)
    assert c2_enr["is_threat_hit"] is True
    assert c2_enr["threat"]["malware"] == "QakBot"

