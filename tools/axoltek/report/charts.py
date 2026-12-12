# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Self-contained inline-SVG chart builders for the Axoltek security report.

These functions return CSP-safe SVG strings (no <script>, no external refs, no
data: images) that embed directly inside the HTML report. They read the report's
CSS custom properties (--accent, --text, --muted, --border, --surface, --bg,
--crit, --high, --low ...) via var(...) with hardcoded fallbacks, so the charts
track the report's light/dark theme automatically.

Only stdlib is used (math, html). Nothing here mutates the model.
"""

from __future__ import annotations

import html
import math

# Maximum number of radar axes. The headline reference is an 8-axis spider, and
# more than ~8 spokes becomes unreadable, so we render at most this many domains.
_MAX_AXES = 8


def _t(t, key: str, fallback: str) -> str:
    """Translate via the optional ``t(key, fallback)`` callable, else fallback."""
    if callable(t):
        try:
            val = t(key, fallback)
            if val:
                return str(val)
        except Exception:
            pass
    return fallback


def _esc(value) -> str:
    """HTML/XML-escape any value taken from the model (quotes included)."""
    return html.escape("" if value is None else str(value), quote=True)


def _polar(cx: float, cy: float, radius: float, angle_rad: float):
    """Return (x, y) for a point at ``radius``/``angle_rad`` from (cx, cy).

    Angle 0 points straight up; angles increase clockwise.
    """
    return (
        cx + radius * math.sin(angle_rad),
        cy - radius * math.cos(angle_rad),
    )


def _num(value):
    """Coerce to float or return None."""
    try:
        if value is None:
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def _wrap_label(text: str, width: int = 15, max_lines: int = 2):
    """Word-wrap ``text`` into up to ``max_lines`` lines of ~``width`` chars."""
    words = str(text).split()
    lines = []
    current = ""
    for word in words:
        candidate = (current + " " + word).strip()
        if len(candidate) <= width or not current:
            current = candidate
        else:
            lines.append(current)
            current = word
        if len(lines) >= max_lines:
            break
    if current and len(lines) < max_lines:
        lines.append(current)
    # Fold any overflow words into the last line, then ellipsise if needed.
    if not lines:
        lines = [str(text)]
    if len(lines) == max_lines:
        last = lines[-1]
        if len(last) > width + 3:
            lines[-1] = last[: width + 1].rstrip() + "…"
    return lines


def _select_domains(scorecard: dict):
    """Pick up to ``_MAX_AXES`` domains: assessed first, then the rest.

    Dict order is preserved within each group so the layout stays stable.
    """
    if not isinstance(scorecard, dict):
        return []
    items = list(scorecard.items())
    assessed = [kv for kv in items if (kv[1] or {}).get("status") == "assessed"]
    others = [kv for kv in items if (kv[1] or {}).get("status") != "assessed"]
    ordered = assessed + others
    return ordered[:_MAX_AXES]


def build_maturity_radar_svg(scorecard: dict, target: float = 4.0, t=None) -> str:
    """Build the maturity radar (spider) chart as an inline SVG string.

    Args:
        scorecard: ``model['maturity_scorecard']`` mapping domain -> dict with
            ``status`` ("assessed"/"not_assessed"), ``score`` (0.0-5.0 or None),
            ``essential_eight_level`` (int or None) and ``findings_count``.
        target: benchmark score drawn as a dashed polygon on every axis (0-5).
        t: optional ``t(key, fallback)`` translator for the legend labels.

    Returns an SVG string beginning with ``<svg``. If there are no domains, a
    small placeholder SVG is returned (still a valid ``<svg`` string).
    """
    domains = _select_domains(scorecard)

    org_label = _t(t, "radar.org", "Organisation Score")
    bench_label = _t(t, "radar.benchmark", "Target Benchmark (NIST / CIS / ISO / E8)")
    title_label = _t(t, "radar.title", "Security Maturity by Domain")

    cx, cy, radius = 320.0, 300.0, 210.0
    scale_max = 5.0
    target_clamped = max(0.0, min(scale_max, _num(target) if _num(target) is not None else 4.0))

    parts = []
    parts.append(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 560" '
        'role="img" width="100%" '
        'aria-label="' + _esc(title_label) + '" '
        'style="max-width:640px;font-family:\'Segoe UI\',system-ui,-apple-system,'
        'sans-serif">'
        '<title>' + _esc(title_label) + '</title>'
    )

    # Title
    parts.append(
        '<text x="320" y="30" text-anchor="middle" '
        'font-size="17" font-weight="700" '
        'fill="var(--text-bright, var(--text, #1a1a1a))">'
        + _esc(title_label) + "</text>"
    )

    if not domains:
        parts.append(
            '<text x="320" y="300" text-anchor="middle" font-size="14" '
            'fill="var(--muted, #888)">No maturity data available</text>'
        )
        parts.append("</svg>")
        return "".join(parts)

    n = len(domains)
    angles = [i * (2.0 * math.pi / n) for i in range(n)]

    grid = 'var(--border, #d0d0d0)'
    muted = 'var(--muted, #888)'
    text_col = 'var(--text, #333)'
    accent = 'var(--accent, #e4572e)'

    # Concentric polygon grid rings (levels 1..5).
    for level in range(1, int(scale_max) + 1):
        rr = radius * (level / scale_max)
        pts = []
        for a in angles:
            x, y = _polar(cx, cy, rr, a)
            pts.append("{:.1f},{:.1f}".format(x, y))
        parts.append(
            '<polygon points="' + " ".join(pts) + '" fill="none" '
            'stroke="' + grid + '" stroke-width="1" '
            + ('stroke-opacity="0.9"' if level == int(scale_max) else 'stroke-opacity="0.45"')
            + " />"
        )

    # Radial spokes + ring scale numbers along the top (12 o'clock) axis.
    for a in angles:
        x, y = _polar(cx, cy, radius, a)
        parts.append(
            '<line x1="{:.1f}" y1="{:.1f}" x2="{:.1f}" y2="{:.1f}" '
            'stroke="{}" stroke-width="1" stroke-opacity="0.45" />'.format(
                cx, cy, x, y, grid
            )
        )
    for level in range(1, int(scale_max) + 1):
        rr = radius * (level / scale_max)
        parts.append(
            '<text x="{:.1f}" y="{:.1f}" text-anchor="middle" '
            'font-size="9" fill="{}" opacity="0.8">{}</text>'.format(
                cx + 4, cy - rr + 3, muted, level
            )
        )

    # Target benchmark polygon (dashed outline).
    tgt_pts = []
    for a in angles:
        x, y = _polar(cx, cy, radius * (target_clamped / scale_max), a)
        tgt_pts.append("{:.1f},{:.1f}".format(x, y))
    parts.append(
        '<polygon points="' + " ".join(tgt_pts) + '" fill="none" '
        'stroke="var(--text, #555)" stroke-width="1.8" '
        'stroke-dasharray="6 4" stroke-opacity="0.75" '
        'stroke-linejoin="round" />'
    )

    # Organisation score polygon (filled, semi-transparent accent).
    org_pts = []
    org_vertices = []
    for a, (_name, dom) in zip(angles, domains):
        dom = dom or {}
        score = _num(dom.get("score"))
        if dom.get("status") != "assessed" or score is None:
            score = 0.0
        score = max(0.0, min(scale_max, score))
        x, y = _polar(cx, cy, radius * (score / scale_max), a)
        org_pts.append("{:.1f},{:.1f}".format(x, y))
        org_vertices.append((x, y))
    parts.append(
        '<polygon points="' + " ".join(org_pts) + '" '
        'fill="' + accent + '" fill-opacity="0.28" '
        'stroke="' + accent + '" stroke-width="2.2" '
        'stroke-linejoin="round" />'
    )
    for x, y in org_vertices:
        parts.append(
            '<circle cx="{:.1f}" cy="{:.1f}" r="3.4" fill="{}" '
            'stroke="var(--surface, #fff)" stroke-width="1" />'.format(x, y, accent)
        )

    # Axis labels around the perimeter.
    label_r = radius + 22
    for a, (name, _dom) in zip(angles, domains):
        lx, ly = _polar(cx, cy, label_r, a)
        cos_a = math.sin(a)  # horizontal component (because angle 0 = up)
        if cos_a > 0.15:
            anchor = "start"
        elif cos_a < -0.15:
            anchor = "end"
        else:
            anchor = "middle"
        lines = _wrap_label(name, width=15, max_lines=2)
        dy0 = -((len(lines) - 1) * 6.0)
        if ly < cy - 40:
            dy0 -= 4
        tspans = []
        for idx, line in enumerate(lines):
            tspans.append(
                '<tspan x="{:.1f}" dy="{:.1f}">{}</tspan>'.format(
                    lx, dy0 if idx == 0 else 12.0, _esc(line)
                )
            )
        parts.append(
            '<text x="{:.1f}" y="{:.1f}" text-anchor="{}" font-size="11.5" '
            'font-weight="600" fill="{}">{}</text>'.format(
                lx, ly, anchor, text_col, "".join(tspans)
            )
        )

    # Legend (bottom, compact).
    ly = 530
    parts.append(
        '<rect x="120" y="{:.0f}" width="16" height="12" rx="2" '
        'fill="{}" fill-opacity="0.35" stroke="{}" stroke-width="2" />'.format(
            ly - 10, accent, accent
        )
    )
    parts.append(
        '<text x="142" y="{:.0f}" font-size="12" fill="{}">{}</text>'.format(
            ly, text_col, _esc(org_label)
        )
    )
    # Approximate horizontal offset so the two legend items don't overlap.
    bench_x = 142 + max(90, min(220, len(org_label) * 7 + 30))
    parts.append(
        '<line x1="{:.0f}" y1="{:.0f}" x2="{:.0f}" y2="{:.0f}" '
        'stroke="var(--text, #555)" stroke-width="2" stroke-dasharray="6 4" />'.format(
            bench_x, ly - 4, bench_x + 18, ly - 4
        )
    )
    parts.append(
        '<text x="{:.0f}" y="{:.0f}" font-size="12" fill="{}">{}</text>'.format(
            bench_x + 24, ly, text_col, _esc(bench_label)
        )
    )

    parts.append("</svg>")
    return "".join(parts)


def _looks_like_cidr(value: str) -> bool:
    return "/" in value and any(c.isdigit() for c in value)


def _collect_topology(model: dict):
    """Derive (externals, subnets, hosts) lists from whatever the model exposes."""
    subnets: list[str] = []
    hosts: list[str] = []
    externals: list[str] = []

    def _add(bucket, value):
        value = str(value).strip()
        if value and value not in bucket:
            bucket.append(value)

    coverage = model.get("coverage") or {}
    for cidr in coverage.get("in_scope_cidrs") or []:
        _add(subnets, cidr)
    for host in coverage.get("in_scope_hosts") or []:
        _add(hosts, host)

    # Explicit inventory/assets/scope if ever present.
    for key in ("inventory", "assets"):
        data = model.get(key)
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    label = item.get("ip") or item.get("hostname") or item.get("name") or item.get("label")
                else:
                    label = item
                if label:
                    _add(hosts, label)
    scope = model.get("scope")
    if isinstance(scope, dict):
        for cidr in scope.get("cidrs") or scope.get("in_scope_cidrs") or []:
            _add(subnets, cidr)
        for host in scope.get("hosts") or scope.get("in_scope_hosts") or []:
            _add(hosts, host)

    # Attack-graph nodes are the richest source in practice.
    ag = model.get("attack_graph") or {}
    for node in ag.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        ntype = node.get("type")
        props = node.get("properties") or {}
        label = props.get("target_ref") or node.get("label") or node.get("id")
        if not label:
            continue
        label = str(label)
        if ntype == "external_endpoint":
            _add(externals, label)
        elif ntype == "asset":
            if _looks_like_cidr(label):
                _add(subnets, label)
            else:
                _add(hosts, label)

    # Call-home summary for the internet side.
    ch = model.get("call_home_summary") or {}
    ext_count = ch.get("distinct_external_endpoints") or 0

    return externals, subnets, hosts, ext_count


def build_topology_svg(model: dict, t=None) -> str:
    """Build a simple left-to-right network topology diagram as inline SVG.

    Internet / Gateway -> in-scope subnet(s) -> a few representative hosts.
    Returns "" (empty string) when there is not enough data to draw anything,
    so the caller can simply omit the section.
    """
    if not isinstance(model, dict):
        return ""

    externals, subnets, hosts, ext_count = _collect_topology(model)

    # Drop loopback from the representative host list if we have real hosts.
    non_loopback = [h for h in hosts if h not in ("127.0.0.1", "::1", "localhost")]
    if non_loopback:
        hosts = non_loopback
    subnets = subnets[:3]
    hosts = hosts[:5]

    if not subnets and not hosts and not externals and not ext_count:
        return ""

    title_label = _t(t, "topology.title", "Network Topology (In-Scope)")
    internet_label = _t(t, "topology.internet", "Internet / Gateway")
    subnet_fallback = _t(t, "topology.subnet", "In-Scope Subnet")

    accent = 'var(--accent, #e4572e)'
    surface = 'var(--surface, #ffffff)'
    border = 'var(--border, #d0d0d0)'
    text_col = 'var(--text, #333)'
    text_bright = 'var(--text-bright, var(--text, #1a1a1a))'
    muted = 'var(--muted, #888)'

    # Column x positions.
    x_net, x_sub, x_host = 24, 268, 512
    box_w_net, box_w_sub, box_w_host = 168, 168, 184
    box_h = 46

    rows = max(len(hosts), 1)
    row_gap = 18
    host_block_h = rows * box_h + (rows - 1) * row_gap
    content_h = max(host_block_h, 120)
    top = 56
    height = top + content_h + 36
    mid_y = top + content_h / 2.0

    parts = []
    parts.append(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 {:.0f}" '
        'role="img" width="100%" '
        'aria-label="{}" '
        'style="max-width:720px;font-family:\'Segoe UI\',system-ui,-apple-system,'
        'sans-serif"><title>{}</title>'.format(height, _esc(title_label), _esc(title_label))
    )
    parts.append(
        '<text x="24" y="28" font-size="15" font-weight="700" '
        'fill="{}">{}</text>'.format(text_bright, _esc(title_label))
    )

    def _box(x, y, w, h, title, subtitle, accent_box=False):
        stroke = accent if accent_box else border
        sw = "2.2" if accent_box else "1.5"
        out = [
            '<rect x="{:.0f}" y="{:.0f}" width="{:.0f}" height="{:.0f}" rx="8" '
            'fill="{}" stroke="{}" stroke-width="{}" />'.format(
                x, y, w, h, surface, stroke, sw
            )
        ]
        ty = y + (h / 2 + 5) if not subtitle else y + h / 2 - 2
        out.append(
            '<text x="{:.0f}" y="{:.0f}" text-anchor="middle" font-size="12.5" '
            'font-weight="600" fill="{}">{}</text>'.format(
                x + w / 2, ty, text_bright, _esc(title)
            )
        )
        if subtitle:
            out.append(
                '<text x="{:.0f}" y="{:.0f}" text-anchor="middle" font-size="10.5" '
                'fill="{}">{}</text>'.format(x + w / 2, y + h / 2 + 13, muted, _esc(subtitle))
            )
        return "".join(out)

    def _shorten(s, limit=24):
        s = str(s)
        return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"

    # Internet / gateway box.
    net_sub = None
    if ext_count or externals:
        count = ext_count or len(externals)
        net_sub = "{} external endpoint{}".format(count, "" if count == 1 else "s")
    net_y = mid_y - box_h / 2
    parts.append(_box(x_net, net_y, box_w_net, box_h, internet_label, net_sub, accent_box=True))

    # Subnet box (first subnet is primary; note extras).
    if subnets:
        primary = _shorten(subnets[0], 22)
        sub_sub = None
        if len(subnets) > 1:
            sub_sub = "+{} more subnet{}".format(len(subnets) - 1, "" if len(subnets) - 1 == 1 else "s")
    else:
        primary = subnet_fallback
        sub_sub = None
    sub_y = mid_y - box_h / 2
    parts.append(_box(x_sub, sub_y, box_w_sub, box_h, primary, sub_sub, accent_box=False))

    # Connector: internet -> subnet.
    parts.append(
        '<line x1="{:.0f}" y1="{:.1f}" x2="{:.0f}" y2="{:.1f}" stroke="{}" '
        'stroke-width="2" />'.format(
            x_net + box_w_net, mid_y, x_sub, mid_y, muted
        )
    )

    # Host boxes stacked on the right.
    if hosts:
        start_y = top + (content_h - host_block_h) / 2.0
        sub_cx = x_sub + box_w_sub
        for i, host in enumerate(hosts):
            hy = start_y + i * (box_h + row_gap)
            host_cy = hy + box_h / 2
            parts.append(
                '<line x1="{:.0f}" y1="{:.1f}" x2="{:.0f}" y2="{:.1f}" '
                'stroke="{}" stroke-width="1.6" stroke-opacity="0.85" />'.format(
                    sub_cx, mid_y, x_host, host_cy, border
                )
            )
            parts.append(_box(x_host, hy, box_w_host, box_h, _shorten(host, 24), None))
    else:
        parts.append(
            '<text x="{:.0f}" y="{:.1f}" text-anchor="middle" font-size="11" '
            'fill="{}">No representative hosts enumerated</text>'.format(
                x_host + box_w_host / 2, mid_y, muted
            )
        )

    parts.append("</svg>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# AI-Adversary Defence additions (roadmap Rep-1 / Rep-4). Additive only.
# ---------------------------------------------------------------------------

def build_layer_radar_svg(layers, t=None) -> str:
    """5-axis radar of the Mandiant defence layers (indicative readiness, 0-5).

    Reuses the maturity radar renderer: a layer whose verdict is not_assessed or
    not_scored has no score and is drawn at 0 like an unassessed maturity domain. The
    benchmark ring is 4.0 ("no high-impact gap observed"). Returns '' when no layer
    has a score, so the report never draws an empty, misleading chart.
    """
    scorecard = {}
    for layer in layers or []:
        if not isinstance(layer, dict):
            continue
        score = _num(layer.get("indicative_score"))
        name = "L{} {}".format(layer.get("layer", "?"), layer.get("title") or "")
        scorecard[name] = {"status": "assessed" if score is not None else "not_assessed", "score": score}
    if not any(v["score"] is not None for v in scorecard.values()):
        return ""

    def _tr(key, fallback=""):
        overrides = {
            "radar.title": _t(t, "air.radar_title", "Indicative readiness by Mandiant defence layer"),
            "radar.org": _t(t, "air.radar_org", "Your estate (indicative)"),
            "radar.benchmark": _t(t, "air.radar_target", "No high-impact gap observed"),
        }
        return overrides.get(key, fallback)

    return build_maturity_radar_svg(scorecard, target=4.0, t=_tr)


def build_trend_svg(series, title: str = "", unit: str = "", max_value=None) -> str:
    """Small inline-SVG line chart for one metric across runs.

    ``series`` is a list of (label, value) pairs, oldest first. Returns '' for fewer
    than two numeric points (a single point is not a trend).
    """
    pts = [(str(lbl), _num(val)) for lbl, val in (series or []) if _num(val) is not None]
    if len(pts) < 2:
        return ""
    w, h, pad_l, pad_r, pad_t, pad_b = 420.0, 170.0, 44.0, 14.0, 28.0, 30.0
    vals = [v for _, v in pts]
    vmax = _num(max_value) if _num(max_value) is not None else max(vals)
    vmax = vmax if vmax and vmax > 0 else 1.0
    vmin = 0.0
    inner_w, inner_h = w - pad_l - pad_r, h - pad_t - pad_b
    step = inner_w / (len(pts) - 1)
    coords = []
    for i, (_lbl, v) in enumerate(pts):
        x = pad_l + i * step
        y = pad_t + inner_h - (inner_h * (min(v, vmax) - vmin) / (vmax - vmin))
        coords.append((x, y))
    accent = "var(--accent, #e4572e)"
    muted = "var(--muted, #888)"
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 420 170" role="img" width="100%" '
        'aria-label="' + _esc(title) + '" style="max-width:420px;font-family:system-ui,sans-serif">'
        '<title>' + _esc(title) + '</title>',
        '<text x="8" y="16" font-size="12" font-weight="700" fill="var(--text-bright, var(--text, #222))">'
        + _esc(title) + "</text>",
        '<line x1="{0:.0f}" y1="{1:.0f}" x2="{2:.0f}" y2="{1:.0f}" stroke="var(--border, #ccc)" />'.format(
            pad_l, pad_t + inner_h, w - pad_r),
        '<text x="{:.0f}" y="{:.0f}" font-size="9" text-anchor="end" fill="{}">{}</text>'.format(
            pad_l - 4, pad_t + 4, muted, _esc("{:g}{}".format(round(vmax, 1), unit))),
        '<text x="{:.0f}" y="{:.0f}" font-size="9" text-anchor="end" fill="{}">0</text>'.format(
            pad_l - 4, pad_t + inner_h, muted),
        '<polyline fill="none" stroke="' + accent + '" stroke-width="2.2" stroke-linejoin="round" points="'
        + " ".join("{:.1f},{:.1f}".format(x, y) for x, y in coords) + '" />',
    ]
    for (x, y), (lbl, v) in zip(coords, pts):
        parts.append('<circle cx="{:.1f}" cy="{:.1f}" r="3" fill="{}" />'.format(x, y, accent))
        parts.append('<text x="{:.1f}" y="{:.1f}" font-size="9" text-anchor="middle" fill="{}">{}</text>'.format(
            x, y - 7, muted, _esc("{:g}".format(round(v, 1)))))
    first, last = pts[0][0], pts[-1][0]
    parts.append('<text x="{:.0f}" y="{:.0f}" font-size="9" fill="{}">{}</text>'.format(pad_l, h - 8, muted, _esc(first)))
    parts.append('<text x="{:.0f}" y="{:.0f}" font-size="9" text-anchor="end" fill="{}">{}</text>'.format(
        w - pad_r, h - 8, muted, _esc(last)))
    parts.append("</svg>")
    return "".join(parts)
