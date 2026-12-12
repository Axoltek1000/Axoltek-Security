# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""External-exposure world map for the Axoltek posture report.

Plots the organisation's internet-facing exposure on the bundled equirectangular
Natural Earth basemap (same projection as :mod:`axoltek.report.map`):

  * ``public_service``  - internet-reachable services / public IPs (circle marker)
  * ``cloud_region``    - cloud provider regions the organisation runs in (square marker)
  * ``call_home``       - outside destinations seen in call-home telemetry (diamond marker)

Markers are coloured by risk (critical / high / medium / low / info) through the report's
CSS custom properties (``var(--crit)`` ...), so the map follows the dark / light theme and
the forced-light ``@media print`` palette. Shape AND colour encode meaning, so the map
does not rely on colour alone, and :func:`exposure_country_table_html` gives a per-country
count table for screen readers and print.

Design rules (see report/renderer.py):
  * Offline only. Geo lookup uses the bundled / cached offline resolver
    (:class:`axoltek.intel.geoip.GeoIpResolver`) and never touches the network.
  * The DB-IP CC-BY 4.0 notice is printed whenever geo-lookup data placed a marker.
  * No <script>, no event attributes, no external href, no <defs> ids (nothing to clash).
  * Every model-derived string is escaped.
  * Deterministic: same input gives byte-identical output (stable sorting, fixed rounding).
  * Empty state: '' when nothing can be plotted, so the template can hide the section.
  * No default vantage point: arcs are only drawn if the caller passes one explicitly.
"""

from __future__ import annotations

import html
import ipaddress
import math
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from axoltek.intel.geoip import ATTRIBUTION_NOTICE
from axoltek.report._worldgeo import LAND_RINGS
from axoltek.report.map import project_coordinates

VIEW_WIDTH = 960
MAP_HEIGHT = 480
LEGEND_HEIGHT = 64

BASEMAP_NOTICE = "Basemap: Natural Earth 1:110m (public domain)"

KINDS = ("public_service", "cloud_region", "call_home")
RISKS = ("critical", "high", "medium", "low", "info")
_RISK_RANK = {r: i for i, r in enumerate(RISKS)}  # lower = worse
_KIND_RANK = {k: i for i, k in enumerate(KINDS)}

_RISK_COLOUR = {
    "critical": "var(--crit, #f85149)",
    "high": "var(--high, #d29922)",
    "medium": "var(--med, #db6d28)",
    "low": "var(--low, #3fb950)",
    "info": "var(--muted, #9aa4af)",
}
_RISK_FALLBACK_LABEL = {
    "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
}
_KIND_FALLBACK_LABEL = {
    "public_service": "Public service",
    "cloud_region": "Cloud region",
    "call_home": "Call-home destination",
}

# Geo sources: only "geoip" triggers the DB-IP attribution notice.
GEO_SOURCE_GEOIP = "geoip"
GEO_SOURCE_MODEL = "model"
GEO_SOURCE_REGION = "region_table"

_FLOW_VERDICT_RISK = {
    "MALICIOUS": "critical",
    "SUSPICIOUS": "high",
    "UNKNOWN": "medium",
    "LEGITIMATE": "low",
}

# Approximate public metro locations of well-known cloud regions (public provider
# documentation; city-level only). Used to place cloud_region points without any lookup.
CLOUD_REGION_LOCATIONS: Dict[str, Tuple[float, float, str, str]] = {
    # AWS
    "aws:us-east-1": (38.9, -77.4, "US", "United States"),
    "aws:us-east-2": (40.0, -83.0, "US", "United States"),
    "aws:us-west-1": (37.4, -121.9, "US", "United States"),
    "aws:us-west-2": (45.8, -119.7, "US", "United States"),
    "aws:ca-central-1": (45.5, -73.6, "CA", "Canada"),
    "aws:sa-east-1": (-23.5, -46.6, "BR", "Brazil"),
    "aws:eu-west-1": (53.3, -6.3, "IE", "Ireland"),
    "aws:eu-west-2": (51.5, -0.1, "GB", "United Kingdom"),
    "aws:eu-central-1": (50.1, 8.7, "DE", "Germany"),
    "aws:ap-southeast-1": (1.35, 103.8, "SG", "Singapore"),
    "aws:ap-southeast-2": (-33.9, 151.2, "AU", "Australia"),
    "aws:ap-northeast-1": (35.7, 139.7, "JP", "Japan"),
    "aws:ap-south-1": (19.1, 72.9, "IN", "India"),
    # Azure
    "azure:eastus": (37.4, -79.4, "US", "United States"),
    "azure:eastus2": (36.7, -78.4, "US", "United States"),
    "azure:westus": (37.8, -122.4, "US", "United States"),
    "azure:westus2": (47.2, -119.9, "US", "United States"),
    "azure:centralus": (41.6, -93.6, "US", "United States"),
    "azure:northeurope": (53.3, -6.3, "IE", "Ireland"),
    "azure:westeurope": (52.4, 4.9, "NL", "Netherlands"),
    "azure:uksouth": (51.5, -0.1, "GB", "United Kingdom"),
    "azure:southeastasia": (1.3, 103.8, "SG", "Singapore"),
    "azure:australiaeast": (-33.9, 151.2, "AU", "Australia"),
    "azure:japaneast": (35.7, 139.8, "JP", "Japan"),
    # GCP
    "gcp:us-central1": (41.3, -95.9, "US", "United States"),
    "gcp:us-east1": (33.2, -80.0, "US", "United States"),
    "gcp:us-west1": (45.6, -121.2, "US", "United States"),
    "gcp:europe-west1": (50.4, 3.8, "BE", "Belgium"),
    "gcp:europe-west2": (51.5, -0.1, "GB", "United Kingdom"),
    "gcp:europe-west3": (50.1, 8.7, "DE", "Germany"),
    "gcp:asia-southeast1": (1.35, 103.8, "SG", "Singapore"),
    "gcp:asia-northeast1": (35.7, 139.7, "JP", "Japan"),
    "gcp:australia-southeast1": (-33.9, 151.2, "AU", "Australia"),
}
_PROVIDER_ALIASES = {
    "amazon": "aws", "aws": "aws", "amazon web services": "aws",
    "azure": "azure", "microsoft": "azure", "microsoft azure": "azure", "m365": "azure",
    "gcp": "gcp", "google": "gcp", "google cloud": "gcp",
}

Translator = Optional[Callable[[str, str], str]]


# ---------------------------------------------------------------- small helpers
def _t(t: Translator, key: str, fallback: str) -> str:
    if callable(t):
        try:
            val = t(key, fallback)
            if val:
                return str(val)
        except Exception:
            pass
    return fallback


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _float(value: Any) -> Optional[float]:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(f) or math.isinf(f):
        return None
    return f


def _int(value: Any, default: int = 1) -> int:
    try:
        i = int(value)
    except (TypeError, ValueError):
        return default
    return i if i > 0 else default


def _norm_risk(value: Any) -> str:
    s = str(value or "").strip().lower()
    if s in _RISK_RANK:
        return s
    aliases = {"crit": "critical", "med": "medium", "moderate": "medium",
               "informational": "info", "none": "info", "": "info"}
    if s in aliases:
        return aliases[s]
    up = str(value or "").strip().upper()
    if up in _FLOW_VERDICT_RISK:
        return _FLOW_VERDICT_RISK[up]
    return "info"


def _has_coords(lat: Optional[float], lon: Optional[float]) -> bool:
    if lat is None or lon is None:
        return False
    if lat == 0.0 and lon == 0.0:  # resolver "unknown" sentinel
        return False
    return -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0


def _country_label(code: str, name: str) -> str:
    code = (code or "").strip()
    name = (name or "").strip()
    if code in ("", "XX", "LOCAL"):
        return "Unknown"
    return name or code


# ---------------------------------------------------------------- offline intel
def load_offline_resolver(cache_dir: Optional[Path] = None):
    """Return a :class:`GeoIpResolver` loaded from the offline intel cache (never the network).

    Returns ``None`` if the cache file is missing or cannot be loaded."""
    try:
        from axoltek.intel.geoip import GeoIpResolver
        from axoltek.intel.manager import DEFAULT_CACHE_DIR
        base = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
        path = base / "geoip_db.json"
        if not path.exists():
            return None
        resolver = GeoIpResolver.from_file(path)
        return resolver if resolver.count else None
    except Exception:
        return None


def _geo_lookup(resolver: Any, ip: str) -> Optional[Dict[str, Any]]:
    """Resolve ``ip`` with an offline resolver; ``None`` for local / unknown / failure."""
    if resolver is None or not ip:
        return None
    try:
        rec = resolver.resolve(ip)
    except Exception:
        return None
    code = getattr(rec, "country_code", "") or ""
    lat = _float(getattr(rec, "latitude", None))
    lon = _float(getattr(rec, "longitude", None))
    if code in ("LOCAL", "XX", "") or not _has_coords(lat, lon):
        return None
    return {"lat": lat, "lon": lon, "country_code": code,
            "country_name": getattr(rec, "country_name", "") or code,
            "asn": getattr(rec, "asn", 0), "org": getattr(rec, "org", "") or ""}


def _is_internal_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    return addr.is_loopback or addr.is_link_local or (
        addr.is_private and not _is_documentation(addr))


def _is_documentation(addr: Any) -> bool:
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"):
        try:
            if addr in ipaddress.ip_network(net):
                return True
        except TypeError:
            continue
    return False


def _region_point(provider: str, region: str) -> Optional[Tuple[float, float, str, str]]:
    prov = _PROVIDER_ALIASES.get(str(provider or "").strip().lower(), str(provider or "").strip().lower())
    reg = str(region or "").strip().lower()
    return CLOUD_REGION_LOCATIONS.get(f"{prov}:{reg}")


# ---------------------------------------------------------------- model -> points
def collect_exposure_points(model: Dict[str, Any], resolver: Any = None,
                            cloud: Any = None) -> List[Dict[str, Any]]:
    """Build normalised exposure points from a report model. Pure and offline.

    Sources (all optional; missing keys are skipped):
      * ``model["external_exposure"]`` - either a list of point-like dicts, or a dict with
        ``public_services`` / ``services`` / ``public_ips`` and ``cloud_regions`` lists.
        Service rows: ``{ip, port, service|label, risk|severity, lat|latitude, lon|longitude,
        country_code, country_name, count}``; coords missing -> offline ``resolver``.
        Cloud rows: ``{provider, region, label?, risk?, resources|count?}`` placed with
        :data:`CLOUD_REGION_LOCATIONS` (or explicit lat/lon).
      * ``model["call_home_flows"]`` - ClassifiedFlow dicts (already geo-resolved by the
        offline DB-IP resolver; verdict -> risk). With a ``cloud`` matcher
        (``CloudRanges``), destinations in a known cloud region also add a cloud_region point.
      * ``model["attack_graph"]["nodes"]`` of type ``external_endpoint`` not already covered
        by a flow (resolved with ``resolver``).
      * ``model["host_patch_status"]`` rows whose IP resolves to a real country (i.e. a
        public address) or that carry ``internet_facing: true``.

    Returns a list of dicts with keys: kind, label, ip, port, lat, lon, country_code,
    country_name, risk, geo_source, count. ``lat``/``lon`` may be ``None`` (the point is
    then counted in the table but not plotted). Order is deterministic.
    """
    if not isinstance(model, dict):
        return []
    points: List[Dict[str, Any]] = []
    seen: set = set()

    def add(kind: str, label: str, ip: str, port: Any, lat: Optional[float], lon: Optional[float],
            code: str, name: str, risk: str, source: str, count: int = 1) -> None:
        key = (kind, ip or "", str(port or ""), label if not ip else "")
        if key in seen:
            return
        seen.add(key)
        ok = _has_coords(lat, lon)
        points.append({
            "kind": kind, "label": str(label or ip or ""), "ip": ip or None,
            "port": _int(port, 0) or None,
            "lat": round(lat, 4) if ok else None, "lon": round(lon, 4) if ok else None,
            "country_code": (code or "").strip() or "XX",
            "country_name": (name or "").strip(),
            "risk": _norm_risk(risk), "geo_source": source if ok else None,
            "count": _int(count),
        })

    def add_service(row: Dict[str, Any], kind: str = "public_service") -> None:
        ip = str(row.get("ip") or row.get("address") or "").strip()
        if ip and _is_internal_ip(ip):
            return
        lat = _float(row.get("lat", row.get("latitude")))
        lon = _float(row.get("lon", row.get("longitude")))
        code = str(row.get("country_code") or "")
        name = str(row.get("country_name") or row.get("country") or "")
        source = GEO_SOURCE_MODEL
        if not _has_coords(lat, lon):
            geo = _geo_lookup(resolver, ip)
            if geo:
                lat, lon, source = geo["lat"], geo["lon"], GEO_SOURCE_GEOIP
                code = code or geo["country_code"]
                name = name or geo["country_name"]
            else:
                lat = lon = None
        label = row.get("label") or row.get("service") or row.get("name") or ip
        add(kind, str(label), ip, row.get("port"), lat, lon, code, name,
            row.get("risk") or row.get("severity") or "info", source, row.get("count", 1))

    def add_cloud(row: Dict[str, Any]) -> None:
        provider = str(row.get("provider") or "")
        region = str(row.get("region") or "")
        lat = _float(row.get("lat", row.get("latitude")))
        lon = _float(row.get("lon", row.get("longitude")))
        code = str(row.get("country_code") or "")
        name = str(row.get("country_name") or "")
        source = GEO_SOURCE_MODEL
        if not _has_coords(lat, lon):
            hit = _region_point(provider, region)
            if hit:
                lat, lon, source = hit[0], hit[1], GEO_SOURCE_REGION
                code = code or hit[2]
                name = name or hit[3]
            else:
                lat = lon = None
        label = row.get("label") or " ".join(x for x in (provider, region) if x) or "cloud"
        add("cloud_region", str(label), "", "", lat, lon, code, name,
            row.get("risk") or row.get("severity") or "info", source,
            row.get("resources", row.get("count", 1)))

    # 1. Explicit external exposure (future / integrator-provided model key)
    ext = model.get("external_exposure")
    if isinstance(ext, list):
        for row in ext:
            if not isinstance(row, dict):
                continue
            kind = str(row.get("kind") or "public_service")
            if kind == "cloud_region":
                add_cloud(row)
            elif kind in KINDS:
                add_service(row, kind)
    elif isinstance(ext, dict):
        for key in ("public_services", "services", "public_ips"):
            for row in ext.get(key) or []:
                if isinstance(row, dict):
                    add_service(row)
        for row in ext.get("cloud_regions") or []:
            if isinstance(row, dict):
                add_cloud(row)

    # 2. Call-home flows (geo already resolved by the offline DB-IP resolver)
    flow_ips: set = set()
    for f in model.get("call_home_flows") or []:
        if not isinstance(f, dict):
            continue
        ip = str(f.get("dst_ip") or f.get("remote_ip") or "").strip()
        if not ip or f.get("country_code") == "LOCAL" or _is_internal_ip(ip):
            continue
        flow_ips.add(ip)
        lat, lon = _float(f.get("latitude")), _float(f.get("longitude"))
        org = str(f.get("org") or "")
        label = f"{ip} {org}".strip()
        verdict = str(f.get("verdict") or "UNKNOWN").upper()
        key = ("call_home", ip, "", "")
        if key in seen:  # many flows to one destination: bump count, keep worst risk
            for p in points:
                if p["kind"] == "call_home" and p["ip"] == ip:
                    p["count"] += 1
                    r = _FLOW_VERDICT_RISK.get(verdict, "medium")
                    if _RISK_RANK[r] < _RISK_RANK[p["risk"]]:
                        p["risk"] = r
                    break
        else:
            add("call_home", label, ip, "", lat, lon, str(f.get("country_code") or ""),
                str(f.get("country_name") or ""), _FLOW_VERDICT_RISK.get(verdict, "medium"),
                GEO_SOURCE_GEOIP)
        if cloud is not None:
            try:
                m = cloud.match_ip(ip)
            except Exception:
                m = None
            if m is not None:
                add_cloud({"provider": getattr(m, "provider", ""),
                           "region": getattr(m, "region", ""), "risk": "info"})

    # 3. Attack-graph external endpoints not already covered by a flow
    graph = model.get("attack_graph") or {}
    for node in (graph.get("nodes") or []) if isinstance(graph, dict) else []:
        if not isinstance(node, dict) or node.get("type") != "external_endpoint":
            continue
        props = node.get("properties") or {}
        ip = str(props.get("ip") or "").strip()
        if not ip or ip in flow_ips or _is_internal_ip(ip):
            continue
        add_service({"ip": ip, "label": ip,
                     "risk": _FLOW_VERDICT_RISK.get(str(props.get("verdict") or "").upper(), "medium")},
                    kind="call_home")

    # 4. Hosts with public addresses from credentialed patch status
    for row in model.get("host_patch_status") or []:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("ip") or "").strip()
        if not ip or _is_internal_ip(ip):
            continue
        geo = _geo_lookup(resolver, ip)
        if not geo and not row.get("internet_facing"):
            continue
        kev = _int(row.get("kev_count"), 0)
        eol = str(row.get("eol_state") or "").lower()
        risk = "critical" if kev else ("high" if eol in ("eol", "end_of_life", "unsupported") else "low")
        label = row.get("hostname") or ip
        if geo:
            add("public_service", str(label), ip, "", geo["lat"], geo["lon"],
                geo["country_code"], geo["country_name"], risk, GEO_SOURCE_GEOIP)
        else:
            add("public_service", str(label), ip, "", None, None, "XX", "", risk, GEO_SOURCE_MODEL)

    points.sort(key=lambda p: (_KIND_RANK.get(p["kind"], 9), _RISK_RANK[p["risk"]],
                               p["country_code"], p["ip"] or "", p["label"], p["port"] or 0))
    return points


# ---------------------------------------------------------------- aggregation
def _clean_points(points: Iterable[Any]) -> List[Dict[str, Any]]:
    out = []
    for p in points or []:
        if not isinstance(p, dict):
            continue
        kind = str(p.get("kind") or "public_service")
        if kind not in KINDS:
            kind = "public_service"
        lat, lon = _float(p.get("lat", p.get("latitude"))), _float(p.get("lon", p.get("longitude")))
        ok = _has_coords(lat, lon)
        out.append({
            "kind": kind,
            "label": str(p.get("label") or p.get("ip") or ""),
            "ip": str(p.get("ip") or ""),
            "lat": lat if ok else None,
            "lon": lon if ok else None,
            "country_code": str(p.get("country_code") or "XX"),
            "country_name": str(p.get("country_name") or ""),
            "risk": _norm_risk(p.get("risk")),
            "geo_source": p.get("geo_source"),
            "count": _int(p.get("count", 1)),
        })
    return out


def exposure_country_counts(points: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Aggregate points per country.

    Returns rows sorted by total (desc) then country: ``{country_code, country, public_service,
    cloud_region, call_home, total, worst_risk}``; counts are summed ``count`` values."""
    rows: Dict[str, Dict[str, Any]] = {}
    for p in _clean_points(points):
        label = _country_label(p["country_code"], p["country_name"])
        code = p["country_code"] if label != "Unknown" else "XX"
        row = rows.setdefault(code + "|" + label, {
            "country_code": code, "country": label, "public_service": 0,
            "cloud_region": 0, "call_home": 0, "total": 0, "worst_risk": "info"})
        row[p["kind"]] += p["count"]
        row["total"] += p["count"]
        if _RISK_RANK[p["risk"]] < _RISK_RANK[row["worst_risk"]]:
            row["worst_risk"] = p["risk"]
    return sorted(rows.values(), key=lambda r: (-r["total"], r["country"] == "Unknown",
                                                r["country"], r["country_code"]))


def _group_plotted(points: List[Dict[str, Any]], width: int, height: int):
    groups: Dict[Tuple[float, float], Dict[str, Any]] = {}
    for p in points:
        if p["lat"] is None:
            continue
        xy = project_coordinates(p["lat"], p["lon"], width, height)
        g = groups.setdefault(xy, {"risk": "info", "kind": p["kind"], "count": 0,
                                   "items": [], "countries": set()})
        g["count"] += p["count"]
        g["items"].append(p)
        g["countries"].add(_country_label(p["country_code"], p["country_name"]))
        if _RISK_RANK[p["risk"]] < _RISK_RANK[g["risk"]]:
            g["risk"] = p["risk"]
        if _KIND_RANK[p["kind"]] < _KIND_RANK[g["kind"]]:
            g["kind"] = p["kind"]
    return groups


def _marker(kind: str, x: float, y: float, r: float, fill: str, extra: str) -> Tuple[str, str]:
    """Return (open_tag, close_tag) for a marker shape so a <title> can be nested."""
    common = (f'fill="{fill}" stroke="var(--surface, #161b22)" stroke-width="1.2" '
              f'fill-opacity="0.92"{extra}')
    if kind == "cloud_region":
        s = r * 1.7
        return (f'<rect x="{x - s / 2:.1f}" y="{y - s / 2:.1f}" width="{s:.1f}" height="{s:.1f}" '
                f'rx="1.5" {common}>', '</rect>')
    if kind == "call_home":
        d = r * 1.25
        return (f'<path d="M {x:.1f},{y - d:.1f} L {x + d:.1f},{y:.1f} L {x:.1f},{y + d:.1f} '
                f'L {x - d:.1f},{y:.1f} Z" {common}>', '</path>')
    return (f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r:.1f}" {common}>', '</circle>')


# ---------------------------------------------------------------- SVG
def exposure_world_map_svg(points: Iterable[Dict[str, Any]], t: Translator = None,
                           vantage: Optional[Tuple[float, float]] = None,
                           width: int = VIEW_WIDTH, height: int = MAP_HEIGHT) -> str:
    """Return an inline, CSP-safe SVG world map of external exposure, or '' if nothing plots.

    ``points``: dicts as produced by :func:`collect_exposure_points` (kind, label, ip, lat,
    lon, country_code, country_name, risk, geo_source, count). ``t``: optional
    ``t(key, fallback)`` translator. ``vantage``: optional ``(lat, lon)``; when given, arcs
    are drawn from it to each marker (there is deliberately no default location).
    """
    pts = _clean_points(points)
    groups = _group_plotted(pts, width, height)
    if not groups:
        return ""

    title = _t(t, "exmap.title", "Internet-facing exposure by location")
    used_geoip = any(p["geo_source"] == GEO_SOURCE_GEOIP and p["lat"] is not None for p in pts)
    total_h = height + LEGEND_HEIGHT

    out: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {total_h}" role="img" '
        f'width="100%" aria-label="{_esc(title)}" class="exposure-map" '
        f'style="max-width:{width}px;height:auto;font-family:system-ui,-apple-system,'
        f'Segoe UI,sans-serif;">',
        f'<title>{_esc(title)}</title>',
        f'<desc>{_esc(_t(t, "exmap.desc", "Markers show internet-facing services, cloud regions and call-home destinations, coloured by risk. A per-country table follows the map."))}</desc>',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="8" '
        f'fill="var(--surface-2, #0f1620)" stroke="var(--border, #30363d)" stroke-width="1"/>',
        f'<line x1="0" y1="{height / 2:.1f}" x2="{width}" y2="{height / 2:.1f}" '
        f'stroke="var(--border, #30363d)" stroke-width="0.6" stroke-dasharray="4 4"/>',
        f'<line x1="{width / 2:.1f}" y1="0" x2="{width / 2:.1f}" y2="{height}" '
        f'stroke="var(--border, #30363d)" stroke-width="0.6" stroke-dasharray="4 4"/>',
        '<g aria-hidden="true">',
    ]
    for ring in LAND_RINGS:
        coords = [project_coordinates(lat, lon, width, height) for lon, lat in ring]
        if len(coords) < 3:
            continue
        d = "M " + " L ".join(f"{x},{y}" for x, y in coords) + " Z"
        out.append(f'<path d="{d}" fill="var(--border, #30363d)" fill-opacity="0.55" '
                   f'stroke="var(--muted, #9aa4af)" stroke-opacity="0.35" stroke-width="0.5"/>')
    out.append('</g>')

    ordered = sorted(groups.items(), key=lambda kv: (-_RISK_RANK[kv[1]["risk"]], kv[0]))

    if vantage is not None:
        vlat, vlon = _float(vantage[0]), _float(vantage[1])
        if _has_coords(vlat, vlon):
            vx, vy = project_coordinates(vlat, vlon, width, height)
            out.append('<g aria-hidden="true" fill="none" stroke-linecap="round">')
            for (x, y), g in ordered:
                cx = (vx + x) / 2.0
                cy = max(20.0, min(vy, y) - abs(x - vx) * 0.18)
                out.append(f'<path d="M {vx},{vy} Q {cx:.1f},{cy:.1f} {x},{y}" '
                           f'stroke="{_RISK_COLOUR[g["risk"]]}" stroke-width="1.2" opacity="0.55"/>')
            out.append('</g>')
            out.append(f'<circle cx="{vx}" cy="{vy}" r="4.5" fill="var(--accent, #e4572e)" '
                       f'stroke="var(--text-bright, #f0f6fc)" stroke-width="1.5">'
                       f'<title>{_esc(_t(t, "exmap.vantage", "Assessment vantage point"))}</title></circle>')

    risk_word = {r: _t(t, f"exmap.risk.{r}", _RISK_FALLBACK_LABEL[r]) for r in RISKS}
    kind_word = {k: _t(t, f"exmap.kind.{k}", _KIND_FALLBACK_LABEL[k]) for k in KINDS}
    for (x, y), g in ordered:
        r = min(9.0, 4.0 + math.log10(max(1, g["count"])) * 2.5)
        items = sorted(g["items"], key=lambda p: (_RISK_RANK[p["risk"]], p["label"]))
        lines = [f'{_esc(", ".join(sorted(g["countries"])))} - '
                 f'{_esc(risk_word[g["risk"]])} ({_esc(g["count"])})']
        for p in items[:6]:
            lines.append(f'{_esc(kind_word[p["kind"]])}: {_esc(p["label"])} '
                         f'[{_esc(risk_word[p["risk"]])}]')
        if len(items) > 6:
            lines.append(f"+{len(items) - 6}")
        open_tag, close_tag = _marker(g["kind"], x, y, r, _RISK_COLOUR[g["risk"]],
                                      f' data-risk="{g["risk"]}" data-kind="{g["kind"]}"')
        out.append(f'{open_tag}<title>{"&#10;".join(lines)}</title>{close_tag}')

    # Legend (shape = kind, colour = risk) below the map
    ly = height + 22
    out.append(f'<g font-size="11" fill="var(--text, #c9d1d9)">')
    lx = 12.0
    for k in KINDS:
        o, c = _marker(k, lx + 5, ly - 4, 4.5, "var(--muted, #9aa4af)", "")
        out.append(f'{o}{c}<text x="{lx + 15:.1f}" y="{ly}">{_esc(kind_word[k])}</text>')
        lx += 26 + len(kind_word[k]) * 6.2
    lx = max(lx + 16, width * 0.5)
    for rk in RISKS:
        out.append(f'<rect x="{lx:.1f}" y="{ly - 9}" width="10" height="10" rx="2" '
                   f'fill="{_RISK_COLOUR[rk]}"/><text x="{lx + 14:.1f}" y="{ly}">'
                   f'{_esc(risk_word[rk])}</text>')
        lx += 26 + len(risk_word[rk]) * 6.2
    out.append('</g>')

    notice = BASEMAP_NOTICE + (f" | {ATTRIBUTION_NOTICE}" if used_geoip else "")
    out.append(f'<text x="12" y="{height + LEGEND_HEIGHT - 12}" font-size="9" '
               f'fill="var(--muted, #9aa4af)">{_esc(notice)}</text>')
    out.append('</svg>')
    return "\n".join(out)


# ---------------------------------------------------------------- table fallback
def exposure_country_table_html(points: Iterable[Dict[str, Any]], t: Translator = None) -> str:
    """Return an escaped HTML ``<table>`` of exposure counts per country, or '' if empty.

    Uses the report's existing table styling (class ``exposure-country-table``); the
    highest-risk cell carries ``data-risk="<risk>"`` as an optional styling hook."""
    rows = exposure_country_counts(points)
    if not rows:
        return ""
    caption = _t(t, "exmap.table.caption", "Internet-facing exposure per country")
    head = [
        _t(t, "exmap.table.country", "Country"),
        _t(t, "exmap.kind.public_service", _KIND_FALLBACK_LABEL["public_service"]),
        _t(t, "exmap.kind.cloud_region", _KIND_FALLBACK_LABEL["cloud_region"]),
        _t(t, "exmap.kind.call_home", _KIND_FALLBACK_LABEL["call_home"]),
        _t(t, "exmap.table.total", "Total"),
        _t(t, "exmap.table.worst", "Highest risk"),
    ]
    unknown = _t(t, "exmap.table.unknown", "Unknown location")
    parts = [f'<table class="exposure-country-table"><caption>{_esc(caption)}</caption>',
             "<thead><tr>" + "".join(f'<th scope="col">{_esc(h)}</th>' for h in head)
             + "</tr></thead><tbody>"]
    for r in rows:
        country = unknown if r["country"] == "Unknown" else r["country"]
        risk = r["worst_risk"]
        parts.append(
            f'<tr><th scope="row">{_esc(country)}</th>'
            f'<td>{r["public_service"]}</td><td>{r["cloud_region"]}</td>'
            f'<td>{r["call_home"]}</td><td>{r["total"]}</td>'
            f'<td data-risk="{_esc(risk)}">'
            f'{_esc(_t(t, f"exmap.risk.{risk}", _RISK_FALLBACK_LABEL[risk]))}</td></tr>')
    parts.append("</tbody></table>")
    return "".join(parts)


def exposure_map_html(points: Iterable[Dict[str, Any]], t: Translator = None,
                      vantage: Optional[Tuple[float, float]] = None) -> str:
    """Convenience: ``<div class="diagram-wrap">`` + SVG, then the country table. '' if empty."""
    pts = list(points or [])
    svg = exposure_world_map_svg(pts, t=t, vantage=vantage)
    table = exposure_country_table_html(pts, t=t)
    if not svg and not table:
        return ""
    body = f'<div class="diagram-wrap">{svg}</div>' if svg else ""
    return body + table
