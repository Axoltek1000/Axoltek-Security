# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Tests for the external-exposure world map (axoltek.report.exposure_map).

All data here is fictional: RFC 5737 documentation addresses, 10.50.x.x internal
addresses and example.com-style names.
"""

from __future__ import annotations

import re
import socket

import pytest

from axoltek.intel.geoip import ATTRIBUTION_NOTICE, GeoIpResolver
from axoltek.intel.cloud_ranges import CloudRanges
from axoltek.report import exposure_map as em

SVG_OPEN_RE = re.compile(r"<svg\b[^>]*>\s*(?:<title>)?")


def _resolver() -> GeoIpResolver:
    r = GeoIpResolver()
    r.load_dict({"records": [
        {"prefix": "198.51.100.0/24", "country_code": "US", "country_name": "United States",
         "asn": 64500, "org": "Example Net A", "latitude": 40.7, "longitude": -74.0},
        {"prefix": "203.0.113.0/24", "country_code": "NL", "country_name": "Netherlands",
         "asn": 64501, "org": "Example Net B", "latitude": 52.4, "longitude": 4.9},
    ]})
    return r


def _flow(ip, verdict="LEGITIMATE", cc="NL", name="Netherlands", lat=52.4, lon=4.9, org="Example Net B"):
    return {"src_ip": "10.50.1.20", "src_port": 50000, "dst_ip": ip, "dst_port": 443,
            "protocol": "tcp", "process_name": "app.exe", "pid": 100, "verdict": verdict,
            "asn": 64501, "org": org, "country_code": cc, "country_name": name,
            "latitude": lat, "longitude": lon, "threat_source": "", "beacon_jitter": None,
            "is_beacon": False, "rationale": ""}


def _model():
    return {
        "external_exposure": {
            "public_services": [
                {"ip": "198.51.100.10", "port": 443, "service": "portal.example.com HTTPS",
                 "severity": "High"},
                {"ip": "10.50.0.5", "port": 22, "service": "internal ssh", "severity": "Critical"},
            ],
            "cloud_regions": [
                {"provider": "aws", "region": "eu-west-1", "resources": 3, "risk": "medium"},
                {"provider": "examplecloud", "region": "nowhere-1"},
            ],
        },
        "call_home_flows": [
            _flow("203.0.113.88", "MALICIOUS"),
            _flow("203.0.113.88", "LEGITIMATE"),
            _flow("10.50.2.2", cc="LOCAL", name="Internal Network", lat=0.0, lon=0.0),
        ],
        "attack_graph": {"nodes": [
            {"id": "external_endpoint:203.0.113.88", "type": "external_endpoint",
             "properties": {"ip": "203.0.113.88"}},
            {"id": "external_endpoint:198.51.100.77", "type": "external_endpoint",
             "properties": {"ip": "198.51.100.77", "verdict": "SUSPICIOUS"}},
        ]},
        "host_patch_status": [
            {"ip": "10.50.1.10", "hostname": "HOST-01", "kev_count": 2},
            {"ip": "198.51.100.30", "hostname": "edge.example.com", "kev_count": 1},
        ],
    }


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)


def test_collect_points_from_model_sources():
    pts = em.collect_exposure_points(_model(), resolver=_resolver())
    by = {(p["kind"], p["ip"] or p["label"]): p for p in pts}
    # Internal addresses are never exposure.
    assert not any(p["ip"] and p["ip"].startswith("10.50.") for p in pts)
    svc = by[("public_service", "198.51.100.10")]
    assert svc["risk"] == "high" and svc["geo_source"] == "geoip" and svc["country_code"] == "US"
    ch = by[("call_home", "203.0.113.88")]
    assert ch["count"] == 2 and ch["risk"] == "critical"  # worst verdict wins
    # Graph endpoint already covered by a flow is not duplicated; uncovered one is added.
    assert sum(1 for p in pts if p["ip"] == "203.0.113.88") == 1
    assert by[("call_home", "198.51.100.77")]["risk"] == "high"
    host = by[("public_service", "198.51.100.30")]
    assert host["risk"] == "critical" and host["label"] == "edge.example.com"
    aws = by[("cloud_region", "aws eu-west-1")]
    assert aws["geo_source"] == "region_table" and aws["count"] == 3 and aws["country_code"] == "IE"
    unknown_region = by[("cloud_region", "examplecloud nowhere-1")]
    assert unknown_region["lat"] is None


def test_collect_is_deterministic_and_tolerates_garbage():
    m = _model()
    assert em.collect_exposure_points(m, _resolver()) == em.collect_exposure_points(m, _resolver())
    assert em.collect_exposure_points(None) == []
    assert em.collect_exposure_points({"call_home_flows": [None, "x", {}],
                                       "external_exposure": [1, {"kind": "bogus"}]}) == []


def test_cloud_matcher_adds_region_from_flow():
    cloud = CloudRanges()
    cloud.load_dict({"providers": {"aws": [{"prefix": "203.0.113.0/24", "region": "us-east-1"}]}})
    pts = em.collect_exposure_points({"call_home_flows": [_flow("203.0.113.5")]}, cloud=cloud)
    assert any(p["kind"] == "cloud_region" and p["country_code"] == "US" for p in pts)


def test_svg_structure_theme_and_attribution():
    svg = em.exposure_world_map_svg(em.collect_exposure_points(_model(), _resolver()))
    assert svg.startswith("<svg")
    for m in SVG_OPEN_RE.finditer(svg):
        tag = m.group(0)
        assert 'role="img"' in tag and "aria-label=" in tag and tag.rstrip().endswith("<title>")
    assert svg.count("<svg") == 1
    assert "<script" not in svg.lower()
    assert not re.search(r"\son[a-z]+\s*=", svg)
    assert "href" not in svg and "http://www.w3.org/2000/svg" in svg
    assert ' id="' not in svg  # no defs ids to collide with other charts
    assert "var(--crit" in svg and "var(--surface-2" in svg and "var(--border" in svg
    assert ATTRIBUTION_NOTICE in svg and "Natural Earth" in svg
    # Shapes encode kind: circle (service), rect (cloud), diamond path (call-home).
    assert 'data-kind="public_service"' in svg
    assert 'data-kind="cloud_region"' in svg
    assert 'data-kind="call_home"' in svg
    # No hard-coded vantage: no arcs or vantage marker unless asked.
    assert "Q " not in svg and "vantage" not in svg.lower()


def test_attribution_only_when_geoip_used():
    pts = [{"kind": "cloud_region", "label": "aws us-east-1", "lat": 38.9, "lon": -77.4,
            "country_code": "US", "risk": "low", "geo_source": "region_table"}]
    svg = em.exposure_world_map_svg(pts)
    assert svg and "Natural Earth" in svg and ATTRIBUTION_NOTICE not in svg
    pts[0]["geo_source"] = "geoip"
    assert ATTRIBUTION_NOTICE in em.exposure_world_map_svg(pts)


def test_explicit_vantage_draws_arcs():
    pts = em.collect_exposure_points(_model(), _resolver())
    svg = em.exposure_world_map_svg(pts, vantage=(0.0, 1.0))
    assert " Q " in svg
    assert em.exposure_world_map_svg(pts, vantage=(float("nan"), 1.0)).count(" Q ") == 0


def test_empty_state():
    assert em.exposure_world_map_svg([]) == ""
    assert em.exposure_world_map_svg(None) == ""
    # Points without coordinates do not plot, but still feed the table.
    only_unplaced = [{"kind": "public_service", "label": "x", "country_code": "XX", "risk": "high"}]
    assert em.exposure_world_map_svg(only_unplaced) == ""
    assert "Unknown location" in em.exposure_country_table_html(only_unplaced)
    assert em.exposure_country_table_html([]) == ""
    assert em.exposure_map_html([]) == ""


def test_escaping_of_untrusted_values():
    evil = '<script>alert(1)</script>"\'&'
    pts = [{"kind": "public_service", "label": evil, "ip": "198.51.100.1", "lat": 10, "lon": 10,
            "country_code": "ZZ", "country_name": evil, "risk": evil, "geo_source": "geoip"}]
    svg = em.exposure_world_map_svg(pts)
    table = em.exposure_country_table_html(pts)
    for out in (svg, table):
        assert "<script" not in out
        assert "&lt;script&gt;" in out
    # Unknown risk strings are normalised, never echoed into attributes.
    assert 'data-risk="info"' in svg

    def bad_t(key, fallback):
        return '<img src=x onerror=1>'
    svg2 = em.exposure_world_map_svg(pts, t=bad_t)
    assert "<img" not in svg2 and "&lt;img" in svg2


def test_deterministic_output():
    pts = em.collect_exposure_points(_model(), _resolver())
    a = em.exposure_world_map_svg(pts)
    b = em.exposure_world_map_svg(list(reversed(pts)))
    assert a == b
    assert em.exposure_country_table_html(pts) == em.exposure_country_table_html(list(reversed(pts)))


def test_country_counts_and_table():
    pts = em.collect_exposure_points(_model(), _resolver())
    rows = em.exposure_country_counts(pts)
    by = {r["country_code"]: r for r in rows}
    assert by["US"]["public_service"] == 2 and by["US"]["call_home"] == 1
    assert by["US"]["worst_risk"] == "critical"
    assert by["NL"]["call_home"] == 2 and by["IE"]["cloud_region"] == 3
    assert rows[0]["total"] >= rows[-1]["total"]
    assert rows[-1]["country"] == "Unknown"
    html_table = em.exposure_country_table_html(pts)
    assert html_table.startswith('<table class="exposure-country-table"><caption>')
    assert '<th scope="col">Country</th>' in html_table and '<th scope="row">United States</th>' in html_table


def test_translator_is_used():
    pts = em.collect_exposure_points(_model(), _resolver())
    seen = []

    def t(key, fallback):
        seen.append(key)
        return "XX-" + fallback
    svg = em.exposure_world_map_svg(pts, t=t)
    assert 'aria-label="XX-Internet-facing exposure by location"' in svg
    assert {"exmap.title", "exmap.risk.critical", "exmap.kind.cloud_region"} <= set(seen)
    # Legal notices are not translated.
    assert ATTRIBUTION_NOTICE in svg


def test_wrapped_html_and_offline_resolver_loader(tmp_path):
    pts = em.collect_exposure_points(_model(), _resolver())
    out = em.exposure_map_html(pts)
    assert out.startswith('<div class="diagram-wrap"><svg') and "</table>" in out
    assert em.load_offline_resolver(tmp_path) is None  # missing cache -> None, no network
    bundled = em.load_offline_resolver()
    if bundled is not None:
        rec = bundled.resolve("203.0.113.88")
        assert rec.country_code not in ("", "LOCAL")


def test_map_module_contract_unchanged():
    from axoltek.report.map import generate_world_map_svg
    assert "Natural Earth" in generate_world_map_svg([])
