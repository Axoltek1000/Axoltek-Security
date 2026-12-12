# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Standalone SVG World Map Generator with Natural Earth Geometries & DB-IP Attribution.

Design notes:
  - Generates self-contained, offline vector SVG map plotting call-home network connections.
  - Zero external CDN or script dependencies (100% strict CSP compatible).
  - Uses public-domain Natural Earth coastline geometry and equirectangular projection.
  - Color-coded connection arcs: Green (Legitimate), Amber (Unknown), Red (Suspicious/Malicious).
  - Embeds mandatory DB-IP Lite CC-BY 4.0 attribution in footer.
"""

from __future__ import annotations

import html as _html
import math
from typing import Any, Dict, List, Optional, Tuple

from axoltek.compromise.classifier import ClassifiedFlow, FlowVerdict
from axoltek.intel.geoip import ATTRIBUTION_NOTICE
from axoltek.report._worldgeo import LAND_RINGS

# Standard dimensions for the world map SVG canvas
VIEW_WIDTH = 960
VIEW_HEIGHT = 480


def project_coordinates(lat: float, lon: float, width: int = VIEW_WIDTH, height: int = VIEW_HEIGHT) -> Tuple[float, float]:
    """Equirectangular projection from (latitude, longitude) to (x, y) canvas pixels."""
    # Clamp to valid geographic ranges
    clamped_lat = max(-85.0, min(85.0, lat))
    clamped_lon = max(-180.0, min(180.0, lon))

    x = (clamped_lon + 180.0) * (width / 360.0)
    y = (90.0 - clamped_lat) * (height / 180.0)
    return round(x, 1), round(y, 1)


def generate_world_map_svg(
    flows: List[ClassifiedFlow],
    assessor_lat: Optional[float] = None,
    assessor_lon: Optional[float] = None,
    width: int = VIEW_WIDTH,
    height: int = VIEW_HEIGHT
) -> str:
    """Generate self-contained inline SVG world map visualizing external network destinations.

    There is no default vantage point: the assessor's location is personal context, so arcs and
    the vantage marker are drawn only when the caller passes ``assessor_lat`` / ``assessor_lon``.
    Without them the map shows the destinations only.
    """
    has_vantage = assessor_lat is not None and assessor_lon is not None
    if has_vantage:
        assessor_x, assessor_y = project_coordinates(assessor_lat, assessor_lon, width, height)

    # Group external endpoints by destination coordinates
    endpoints: Dict[Tuple[float, float], Dict[str, Any]] = {}
    for f in flows:
        if f.country_code == "LOCAL" or (f.latitude == 0.0 and f.longitude == 0.0):
            continue

        pt = project_coordinates(f.latitude, f.longitude, width, height)
        if pt not in endpoints:
            endpoints[pt] = {
                "ip": f.dst_ip,
                "country": f.country_name,
                "asn": f.asn,
                "org": f.org,
                "verdict": f.verdict,
                "threat_source": f.threat_source,
                "count": 0,
                "lat": f.latitude,
                "lon": f.longitude
            }
        endpoints[pt]["count"] += 1
        # Highest severity wins at a point
        if f.verdict == FlowVerdict.MALICIOUS:
            endpoints[pt]["verdict"] = FlowVerdict.MALICIOUS
        elif f.verdict == FlowVerdict.SUSPICIOUS and endpoints[pt]["verdict"] != FlowVerdict.MALICIOUS:
            endpoints[pt]["verdict"] = FlowVerdict.SUSPICIOUS

    # SVG markup generation
    svg_lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="Map of outside addresses this network talked to" '
        f'style="width:100%; height:auto; background:#0b1120; border-radius:8px; border:1px solid #1e293b; font-family:sans-serif;">',
        '<title>Map of outside addresses this network talked to</title>',
        '<defs>',
        '  <radialGradient id="oceanGrad" cx="50%" cy="50%" r="70%">',
        '    <stop offset="0%" stop-color="#0f172a" />',
        '    <stop offset="100%" stop-color="#070c18" />',
        '  </radialGradient>',
        '  <filter id="glow" x="-20%" y="-20%" width="140%" height="140%">',
        '    <feGaussianBlur stdDeviation="2.5" result="blur" />',
        '    <feComposite in="SourceGraphic" in2="blur" operator="over" />',
        '  </filter>',
        '</defs>',
        f'<rect width="{width}" height="{height}" fill="url(#oceanGrad)" />',
        # Graticules
        f'<line x1="0" y1="{height//2}" x2="{width}" y2="{height//2}" stroke="#1e293b" stroke-width="0.8" stroke-dasharray="4 4" />',
        f'<line x1="{width//2}" y1="0" x2="{width//2}" y2="{height}" stroke="#1e293b" stroke-width="0.8" stroke-dasharray="4 4" />'
    ]

    # Draw Landmasses from bundled Natural Earth 1:110m geometry (offline, public domain).
    # Each ring is a list of (lon, lat) vertices projected with the same equirectangular
    # projection used for the flow overlay, so land and flow points align pixel-for-pixel.
    for ring in LAND_RINGS:
        pts = []
        for lon, lat in ring:
            px, py = project_coordinates(lat, lon, width, height)
            pts.append(f"{px},{py}")
        if len(pts) < 3:
            continue
        d = "M " + " L ".join(pts) + " Z"
        svg_lines.append(f'<path d="{d}" fill="#1e293b" stroke="#334155" stroke-width="0.7" opacity="0.85" />')

    # Draw Connection Arcs (only from an explicitly given vantage point)
    for (x, y), ep in (endpoints.items() if has_vantage else ()):
        verdict = ep["verdict"]
        if verdict == FlowVerdict.MALICIOUS:
            color = "#ef4444"
        elif verdict == FlowVerdict.SUSPICIOUS:
            color = "#f59e0b"
        elif verdict == FlowVerdict.LEGITIMATE:
            color = "#22c55e"
        else:
            color = "#94a3b8"

        # Calculate quadratic curve control point
        cx = (assessor_x + x) / 2.0
        cy = min(assessor_y, y) - abs(x - assessor_x) * 0.18
        cy = max(20.0, cy)

        svg_lines.append(
            f'<path d="M {assessor_x},{assessor_y} Q {cx:.1f},{cy:.1f} {x},{y}" '
            f'fill="none" stroke="{color}" stroke-width="1.4" opacity="0.65" stroke-linecap="round" />'
        )

    # Draw Destination Endpoint Dots
    for (x, y), ep in endpoints.items():
        verdict = ep["verdict"]
        if verdict == FlowVerdict.MALICIOUS:
            color = "#ef4444"
            pulse = 'filter="url(#glow)"'
        elif verdict == FlowVerdict.SUSPICIOUS:
            color = "#f59e0b"
            pulse = 'filter="url(#glow)"'
        elif verdict == FlowVerdict.LEGITIMATE:
            color = "#22c55e"
            pulse = ""
        else:
            color = "#94a3b8"
            pulse = ""

        radius = min(8.0, 3.5 + math.log10(max(1, ep["count"])) * 2.0)
        # P3 security: every model / GeoIP-derived value is escaped (stored-XSS defence); the
        # literal &#10; line separators stay outside the escaped parts.
        _e = lambda v: _html.escape(str(v), quote=True)  # noqa: E731
        tooltip = (f"{_e(ep['ip'])} ({_e(ep['country'])}) - ASN {_e(ep['asn'])} {_e(ep['org'])}"
                   f"&#10;Verdict: {_e(verdict.value)}&#10;Connections: {_e(ep['count'])}")

        svg_lines.append(
            f'<circle cx="{x}" cy="{y}" r="{radius:.1f}" fill="{color}" stroke="#0b1120" stroke-width="1.2" {pulse}>'
            f'<title>{tooltip}</title>'
            f'</circle>'
        )

    # Draw Assessor Vantage Anchor (explicit coordinates only; never a built-in location)
    if has_vantage:
        svg_lines.append(
            f'<circle cx="{assessor_x}" cy="{assessor_y}" r="6" fill="#38bdf8" stroke="#ffffff" stroke-width="2" filter="url(#glow)">'
            f'<title>Assessment Vantage Point ({float(assessor_lat)}, {float(assessor_lon)})</title>'
            f'</circle>'
        )
        svg_lines.append(
            f'<text x="{assessor_x + 10}" y="{assessor_y + 4}" fill="#38bdf8" font-size="11" font-weight="bold">Assessor Vantage</text>'
        )
    else:
        svg_lines.append(
            '<text x="12" y="20" fill="#94a3b8" font-size="10">'
            'Assessor Vantage not geolocated: dots show destinations only</text>'
        )

    # Footer Attribution
    svg_lines.append(
        f'<text x="12" y="{height - 12}" fill="#64748b" font-size="9">'
        f'Basemap: Natural Earth 1:110m (public domain) | {ATTRIBUTION_NOTICE}'
        f'</text>'
    )
    svg_lines.append('</svg>')

    return "\n".join(svg_lines)

