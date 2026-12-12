# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Mermaid-style diagrams for the Axoltek report, drawn as offline inline SVG.

The report runs under a strict CSP with no external JavaScript, so a client-side
library such as Mermaid cannot be used. These builders lay the diagrams out in
Python instead and return plain SVG strings:

* :func:`attack_path_svg` - a left-to-right layered attack-path graph (entry
  point -> weakness -> exposed service -> host / identity -> crown jewel), with
  edges coloured by severity and a legend.
* :func:`remediation_roadmap_svg` - a Gantt-style roadmap with swimlanes
  (Now / 30 days / 90 days / Later), bars coloured by severity.
* :func:`defence_flow_svg` - a defence-flow (kill-chain) diagram mapping the
  AI-attacker capabilities of the counter matrix to the defence layers.

Rules every builder follows:

* Deterministic layout: no randomness and no wall clock. Same input gives the
  same bytes.
* Every model string is truncated first and then XML-escaped.
* Colours come from the report's CSS custom properties (``var(--token, #fb)``)
  set through ``style=""``, so dark, light and print themes all work.
* The ``<svg>`` carries ``role="img"`` and ``aria-label`` and is immediately
  followed by ``<title>`` and ``<desc>``.
* No ``<script>``, no event handlers, no external references. ``<defs>`` ids
  carry a per-diagram prefix so several diagrams can share a page.
* Empty input returns ``''`` so the template can hide the section.

Only the standard library is used. Nothing here mutates the model.
"""

from __future__ import annotations

import datetime as _dt
import html
import re

__all__ = [
    "attack_path_svg",
    "remediation_roadmap_svg",
    "defence_flow_svg",
    "SEVERITY_ORDER",
]

# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")
_SEV_RANK = {s.lower(): i for i, s in enumerate(SEVERITY_ORDER)}
_SEV_RANK.update({"informational": 4, "none": 4, "moderate": 2, "crit": 0, "med": 2})
_SEV_KEY = {0: "crit", 1: "high", 2: "med", 3: "low", 4: "info"}
#: Full severity names for the ``data-sev`` print hook (black-and-white patterns in the report print CSS).
_SEV_NAME = {0: "critical", 1: "high", 2: "medium", 3: "low", 4: "info"}
_SEV_COLOUR = {
    0: "var(--crit, #f85149)",
    1: "var(--high, #d29922)",
    2: "var(--med, #db6d28)",
    3: "var(--low, #3fb950)",
    4: "var(--muted, #8b949e)",
}

_FONT = "font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif"
_TEXT = "var(--text, #24292f)"
_TEXT_BRIGHT = "var(--text-bright, var(--text, #0a0c10))"
_MUTED = "var(--muted, #6e7781)"
_BORDER = "var(--border, #d0d7de)"
_SURFACE = "var(--surface, #ffffff)"
_SURFACE2 = "var(--surface-2, #f0f3f6)"
_ACCENT = "var(--accent, #e4572e)"
_OK = "var(--ok, #3fb950)"
_WARN = "var(--warn, #d29922)"

_WS = re.compile(r"\s+")
_PREFIX_OK = re.compile(r"[^A-Za-z0-9_-]")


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


def _fmt(text: str, **values) -> str:
    """Fill ``{name}`` placeholders without ``str.format`` (safe on braces)."""
    for name, value in values.items():
        text = text.replace("{" + name + "}", str(value))
    return text


def _esc(value) -> str:
    """XML/HTML-escape any value (quotes included)."""
    return html.escape("" if value is None else str(value), quote=True)


def _clean(value) -> str:
    """Collapse whitespace and drop control characters."""
    text = "" if value is None else str(value)
    text = "".join(ch for ch in text if ch >= " " or ch in "\t\n")
    return _WS.sub(" ", text).strip()


def _trunc(value, limit: int) -> str:
    """Whitespace-normalise and shorten to about ``limit`` characters by dropping *whole* words.

    Never cuts inside a word: report masking (``mask.apply_mask``) replaces
    host / account names by exact match on the final HTML, so a label cut in
    the middle of a name would leak an unmaskable prefix. If the first word
    alone is longer than ``limit`` it is kept whole (callers clip it visually
    with a ``clipPath``, which leaves the full text in the markup for masking).
    Shortening happens on the raw text, before escaping, so an entity such as
    ``&amp;`` can never be cut in half.
    """
    text = _clean(value)
    if limit < 2 or len(text) <= limit:
        return text
    words = text.split(" ")
    out = words[0]
    for w in words[1:]:
        if len(out) + 1 + len(w) + 1 > limit:  # +1 for the trailing ellipsis
            break
        out += " " + w
    return out + "…" if out != text else out


def _clip_def(clip_id: str, x, y, w, h) -> str:
    """A rectangular ``clipPath`` (internal ``#fragment`` reference only, so CSP-safe)."""
    return '<clipPath id="{i}"><rect x="{x}" y="{y}" width="{w}" height="{h}"/></clipPath>'.format(
        i=clip_id, x=_f(x), y=_f(y), w=_f(w), h=_f(h)
    )


def _prefix(value: str, default: str) -> str:
    cleaned = _PREFIX_OK.sub("", str(value or ""))
    return cleaned or default


def _sev_rank(value) -> int:
    if value is None:
        return 4
    return _SEV_RANK.get(_clean(value).lower(), 4)


def _sev_label(rank: int, t) -> str:
    name = SEVERITY_ORDER[rank] if 0 <= rank < len(SEVERITY_ORDER) else "Info"
    return _t(t, "diag.sev." + name.lower(), name)


def _svg_open(width: int, height: int, label: str, desc: str, max_width: int, css_class: str) -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" role="img" '
        'width="100%" aria-label="{lab}" class="axd-diagram {cls}" '
        'style="max-width:{mw}px;height:auto;{font}">'
        "<title>{lab}</title><desc>{desc}</desc>"
    ).format(
        w=int(width),
        h=int(height),
        lab=_esc(label),
        cls=_esc(css_class),
        mw=int(max_width),
        font=_FONT,
        desc=_esc(desc),
    )


def _f(x: float) -> str:
    """Stable number formatting for coordinates."""
    return ("%.1f" % x).rstrip("0").rstrip(".")


def _arrow_markers(prefix: str, keys_colours) -> str:
    parts = ["<defs>"]
    for key, colour in keys_colours:
        parts.append(
            '<marker id="{p}-arr-{k}" viewBox="0 0 10 10" refX="9" refY="5" '
            'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            '<path d="M0,0 L10,5 L0,10 z" style="fill:{c}"/></marker>'.format(
                p=prefix, k=key, c=colour
            )
        )
    parts.append("</defs>")
    return "".join(parts)


def _legend(items, x: float, y: float, t=None, swatch: str = "line") -> str:
    """Render a horizontal legend. ``items`` = [(label, colour, dashed)] or [(label, colour, dashed, sev)]
    (``sev`` adds a ``data-sev`` print hook so the swatch gets its black-and-white pattern in print)."""
    out = ['<g class="axd-legend">']
    cx = x
    for item in items:
        label, colour, dashed = item[0], item[1], item[2]
        sev_attr = ' data-sev="{0}"'.format(item[3]) if len(item) > 3 and item[3] else ""
        if swatch == "line":
            out.append(
                '<line x1="{x1}" y1="{y}" x2="{x2}" y2="{y}" style="stroke:{c};stroke-width:3{d}"/>'.format(
                    x1=_f(cx), x2=_f(cx + 22), y=_f(y), c=colour,
                    d=";stroke-dasharray:5 4" if dashed else "",
                )
            )
            tx = cx + 28
        else:
            out.append(
                '<rect x="{x}" y="{y}" width="14" height="10" rx="2"{a} style="fill:{c}{d}"/>'.format(
                    x=_f(cx), y=_f(y - 5), c=colour, a=sev_attr,
                    d=";fill-opacity:.25;stroke:{0};stroke-dasharray:3 2".format(colour) if dashed else "",
                )
            )
            tx = cx + 20
        safe = _trunc(label, 30)
        out.append(
            '<text x="{x}" y="{y}" style="fill:{c};font-size:11px" dominant-baseline="middle">{l}</text>'.format(
                x=_f(tx), y=_f(y + 1), c=_TEXT, l=_esc(safe)
            )
        )
        cx = tx + 7 * len(safe) + 22
    out.append("</g>")
    return "".join(out)


def _unwrap(obj, key):
    """Accept either the sub-structure or the whole report model."""
    if isinstance(obj, dict) and key in obj and isinstance(obj.get(key), (dict, list)):
        return obj.get(key)
    return obj


# --------------------------------------------------------------------------- #
# (a) Attack path
# --------------------------------------------------------------------------- #

_AP_COLUMNS = (
    ("diag.ap.col.entry", "Entry point"),
    ("diag.ap.col.weakness", "Weakness"),
    ("diag.ap.col.service", "Exposed service"),
    ("diag.ap.col.host", "Host / identity"),
    ("diag.ap.col.crown", "Crown jewel"),
)
_AP_INTERNET = "__axd_internet__"


def _props(node) -> dict:
    p = node.get("properties") if isinstance(node, dict) else None
    return p if isinstance(p, dict) else {}


def _is_tier0(node) -> bool:
    p = _props(node)
    if p.get("is_tier0") is True or node.get("is_crown_jewel") is True or p.get("crown_jewel") is True:
        return True
    tier = p.get("tier")
    return isinstance(tier, (int, float)) and not isinstance(tier, bool) and tier == 0


def _is_hypothesis_node(node) -> bool:
    """AI hypothesis steps are typed ``finding`` in the graph but are not real findings."""
    if _props(node).get("is_hypothesis") is True or node.get("is_hypothesis") is True:
        return True
    return str(node.get("id") or "").startswith("hypothesis:")


def _ap_column(node):
    if _is_hypothesis_node(node):
        return None
    ntype = _clean(node.get("type")).lower()
    if ntype == "external_endpoint" or (node.get("is_external") is True and ntype not in ("finding",)):
        return 0
    if ntype == "finding":
        return 1
    if ntype == "service":
        return 2
    if ntype in ("asset", "identity", "host"):
        return 4 if _is_tier0(node) else 3
    return None


def _normalised_severities(findings) -> dict:
    """``{finding_id: severity}`` preferring ``severity_normalized`` (as the tiles, donut and register do)."""
    out = {}
    if not isinstance(findings, list):
        return out
    for f in findings:
        if not isinstance(f, dict) or f.get("id") is None:
            continue
        s = f.get("severity_normalized") or f.get("severity")
        if s:
            out[_clean(f.get("id"))] = s
    return out


def attack_path_svg(graph, t=None, max_per_column: int = 7, id_prefix: str = "axd-ap", severities=None) -> str:
    """Layered left-to-right attack-path diagram.

    ``graph`` is ``model["attack_graph"]`` (or the whole model):
    ``{"nodes": [{id, type, label, properties{severity, title, finding_id,
    is_tier0, tier}, is_external}], "edges": [{source, target, relation,
    is_hypothesis}]}``. Node types map to columns: ``external_endpoint`` ->
    entry, ``finding`` -> weakness, ``service`` -> exposed service,
    ``asset``/``identity`` -> host/identity, or crown jewel when
    ``properties.is_tier0`` is true or ``properties.tier == 0``. Unknown node
    types, AI hypothesis steps (``properties.is_hypothesis`` or an id starting
    ``hypothesis:``) and edges to missing nodes are ignored. ``severities``
    is an optional ``{finding_id: severity}`` map (normally the findings'
    ``severity_normalized``) that overrides the raw graph severity so the
    diagram matches the register; when ``graph`` is the whole model it is
    derived from ``model["findings"]``. When the graph has no external endpoint, a synthetic
    "Internet / attacker" entry node feeds every shown weakness.

    Edges are re-oriented to run left to right; edges inside one column are
    not drawn. Edge colour is the highest severity of the weakness(es)
    upstream of it; hypothesis edges are dashed. At most ``max_per_column``
    nodes are shown per column (most severe first) with a "+N more" note.
    Returns ``''`` when nothing can be drawn.
    """
    if severities is None and isinstance(graph, dict) and isinstance(graph.get("findings"), list):
        severities = _normalised_severities(graph.get("findings"))
    sev_map = severities if isinstance(severities, dict) else {}
    graph = _unwrap(graph, "attack_graph")
    if not isinstance(graph, dict):
        return ""
    raw_nodes = graph.get("nodes") or []
    raw_edges = graph.get("edges") or []
    if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list):
        return ""
    max_per_column = max(1, int(max_per_column or 1))
    prefix = _prefix(id_prefix, "axd-ap")

    nodes = {}
    col_of = {}
    for n in raw_nodes:
        if not isinstance(n, dict) or n.get("id") is None:
            continue
        nid = str(n.get("id"))
        if nid in nodes:
            continue
        col = _ap_column(n)
        if col is None:
            continue
        nodes[nid] = n
        col_of[nid] = col

    # Oriented, de-duplicated edges between known nodes in different columns.
    edges = {}
    for e in raw_edges:
        if not isinstance(e, dict):
            continue
        a, b = str(e.get("source")), str(e.get("target"))
        if a not in nodes or b not in nodes or col_of[a] == col_of[b]:
            continue
        if col_of[a] > col_of[b]:
            a, b = b, a
        hyp = e.get("is_hypothesis") is True
        if (a, b) in edges:
            edges[(a, b)] = edges[(a, b)] and hyp
        else:
            edges[(a, b)] = hyp

    adj = {nid: set() for nid in nodes}
    for a, b in edges:
        adj[a].add(b)
        adj[b].add(a)

    # Severity: findings carry it; propagate downstream (left to right).
    sev = {nid: 4 for nid in nodes}
    for nid, n in nodes.items():
        if col_of[nid] == 1:
            p = _props(n)
            fid = _clean(p.get("finding_id") or nid.split(":", 1)[-1])
            sev[nid] = _sev_rank(sev_map.get(fid) or p.get("severity") or n.get("severity"))
    for col in (1, 2, 3):
        for (a, b) in sorted(edges):
            if col_of[a] == col:
                sev[b] = min(sev[b], sev[a])
    for (a, b) in sorted(edges):  # entry points inherit from what they reach
        if col_of[a] == 0:
            sev[a] = min(sev[a], sev[b])

    def label_of(nid):
        n = nodes[nid]
        p = _props(n)
        if col_of[nid] == 1:
            return _clean(p.get("title") or n.get("label") or nid)
        return _clean(n.get("label") or p.get("target_ref") or nid)

    findings = [nid for nid in nodes if col_of[nid] == 1]
    findings.sort(key=lambda nid: (sev[nid], 0 if adj[nid] else 1, _clean(_props(nodes[nid]).get("finding_id") or nid)))
    kept = {1: findings[:max_per_column]}
    hidden = {1: max(0, len(findings) - max_per_column)}
    kept_set = set(kept[1])
    order_index = {nid: i for i, nid in enumerate(kept[1])}

    for col in (2, 3, 4):
        cands = [nid for nid in nodes if col_of[nid] == col and any(o in kept_set and col_of[o] < col for o in adj[nid])]

        def bary(nid, col=col):
            idx = [order_index[o] for o in adj[nid] if o in kept_set and col_of[o] < col]
            return sum(idx) / len(idx) if idx else 1e9

        cands.sort(key=lambda nid: (sev[nid], bary(nid), label_of(nid), nid))
        chosen = cands[:max_per_column]
        hidden[col] = max(0, len(cands) - max_per_column)
        chosen.sort(key=lambda nid: (bary(nid), sev[nid], label_of(nid), nid))
        kept[col] = chosen
        kept_set.update(chosen)
        for i, nid in enumerate(chosen):
            order_index[nid] = i

    entries = [nid for nid in nodes if col_of[nid] == 0 and any(o in kept_set for o in adj[nid])]
    entries.sort(key=lambda nid: (sev[nid], label_of(nid), nid))
    hidden[0] = max(0, len(entries) - max_per_column)
    entries = entries[:max_per_column]

    draw_edges = [(a, b, hyp) for (a, b), hyp in sorted(edges.items()) if a in kept_set and b in kept_set]
    synthetic = not entries
    if synthetic:
        if not kept[1]:
            return ""
        entries = [_AP_INTERNET]
        col_of[_AP_INTERNET] = 0
        sev[_AP_INTERNET] = min(sev[f] for f in kept[1])
        draw_edges = [(_AP_INTERNET, f, False) for f in kept[1]] + draw_edges
    else:
        draw_edges = [(a, b, hyp) for (a, b), hyp in sorted(edges.items()) if a in entries and b in kept_set] + draw_edges
    kept[0] = entries

    if not draw_edges:
        return ""

    # ---- geometry -------------------------------------------------------- #
    width, box_w, box_h, pitch = 1000, 172, 38, 50
    col_x = [16 + c * 196 for c in range(5)]
    top = 92
    rows = max(len(kept[c]) + (1 if hidden.get(c) else 0) for c in range(5))
    rows = max(rows, 1)
    height = top + rows * pitch + 56

    pos = {}
    for c in range(5):
        items = kept[c]
        offset = (rows - len(items)) * pitch / 2.0 if c in (0,) else 0.0
        for i, nid in enumerate(items):
            pos[nid] = (col_x[c], top + offset + i * pitch)

    n_find = len(findings)
    n_crown = len([nid for nid in nodes if col_of.get(nid) == 4])
    title = _t(t, "diag.ap.title", "Attack paths: from entry point to crown jewels")
    desc = _fmt(
        _t(
            t,
            "diag.ap.desc",
            "Left-to-right attack-path diagram. {findings} weaknesses, {crown} crown-jewel assets or identities. "
            "Lines are coloured by the most severe weakness upstream; dashed lines are inferred (hypothesis) steps.",
        ),
        findings=n_find,
        crown=n_crown,
    )

    out = [_svg_open(width, height, title, desc, 1000, "axd-attack-path")]
    out.append(_arrow_markers(prefix, [(_SEV_KEY[r], _SEV_COLOUR[r]) for r in range(5)]))
    # One clip strip per column: a single over-long word (kept whole for masking) is clipped to its box.
    out.append("<defs>" + "".join(
        _clip_def("{0}-clip-{1}".format(prefix, c), col_x[c] + 8, 0, box_w - 14, height) for c in range(5)
    ) + "</defs>")
    out.append(
        '<text x="16" y="28" style="fill:{c};font-size:16px;font-weight:600">{t}</text>'.format(
            c=_TEXT_BRIGHT, t=_esc(title)
        )
    )
    for c, (key, fb) in enumerate(_AP_COLUMNS):
        cx = col_x[c] + box_w / 2.0
        out.append(
            '<text x="{x}" y="64" text-anchor="middle" style="fill:{m};font-size:11px;font-weight:600;'
            'letter-spacing:.06em;text-transform:uppercase">{l}</text>'.format(
                x=_f(cx), m=_MUTED, l=_esc(_t(t, key, fb))
            )
        )
        if c < 4:
            out.append(
                '<line x1="{x}" y1="74" x2="{x}" y2="{y2}" style="stroke:{b};stroke-width:1;stroke-dasharray:2 6"/>'.format(
                    x=_f(col_x[c] + box_w + 12), y2=_f(height - 50), b=_BORDER
                )
            )

    # edges first (beneath the boxes)
    out.append('<g class="axd-edges" style="fill:none">')
    for a, b, hyp in draw_edges:
        ax, ay = pos[a]
        bx, by = pos[b]
        x1, y1 = ax + box_w, ay + box_h / 2.0
        x2, y2 = bx - 2, by + box_h / 2.0
        dx = (x2 - x1) / 2.0
        r = sev[b] if col_of[a] == 0 else sev[a]
        width_px = "2.4" if r == 0 else "1.8"
        out.append(
            '<path d="M{x1},{y1} C{c1},{y1} {c2},{y2} {x2},{y2}" marker-end="url(#{p}-arr-{k})" '
            'style="stroke:{col};stroke-width:{w};stroke-opacity:.85{d}"/>'.format(
                x1=_f(x1), y1=_f(y1), c1=_f(x1 + dx), c2=_f(x2 - dx), x2=_f(x2), y2=_f(y2),
                p=prefix, k=_SEV_KEY[r], col=_SEV_COLOUR[r], w=width_px,
                d=";stroke-dasharray:5 4" if hyp else "",
            )
        )
    out.append("</g>")

    type_names = {
        "service": _t(t, "diag.ap.type.service", "Service"),
        "asset": _t(t, "diag.ap.type.asset", "Host / asset"),
        "host": _t(t, "diag.ap.type.asset", "Host / asset"),
        "identity": _t(t, "diag.ap.type.identity", "Identity"),
        "external_endpoint": _t(t, "diag.ap.type.external", "External endpoint"),
    }
    crown_word = _t(t, "diag.ap.crown", "Crown jewel")

    out.append('<g class="axd-nodes">')
    for c in range(5):
        for nid in kept[c]:
            x, y = pos[nid]
            r = sev[nid]
            if nid == _AP_INTERNET:
                full = _t(t, "diag.ap.internet", "Internet / attacker")
                line1, line2 = full, _t(t, "diag.ap.internet_sub", "Assumed starting point")
            elif c == 1:
                p = _props(nodes[nid])
                fid = _clean(p.get("finding_id") or nid.split(":", 1)[-1])
                full = fid + ": " + label_of(nid)
                line1 = fid + " · " + _sev_label(r, t)
                line2 = label_of(nid)
            else:
                full = label_of(nid)
                line1 = full
                ntype = _clean(nodes[nid].get("type")).lower()
                line2 = crown_word if c == 4 else type_names.get(ntype, ntype.replace("_", " ").title())
            stroke = _SEV_COLOUR[0] if c == 4 else _BORDER
            stroke_w = "1.6" if c == 4 else "1"
            out.append("<g><title>{0}</title>".format(_esc(full)))
            out.append(
                '<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" '
                'style="fill:{f};stroke:{s};stroke-width:{sw}"/>'.format(
                    x=_f(x), y=_f(y), w=box_w, h=box_h, f=_SURFACE2, s=stroke, sw=stroke_w
                )
            )
            out.append(
                '<rect x="{x}" y="{y}" width="4" height="{h}" rx="2" style="fill:{c}"/>'.format(
                    x=_f(x), y=_f(y), h=box_h, c=_SEV_COLOUR[r] if nid != _AP_INTERNET else _ACCENT
                )
            )
            out.append(
                '<text x="{x}" y="{y}" clip-path="url(#{cp})" style="fill:{c};font-size:11px;font-weight:600">{l}</text>'.format(
                    x=_f(x + 10), y=_f(y + 15), c=_TEXT_BRIGHT, l=_esc(_trunc(line1, 25)),
                    cp="{0}-clip-{1}".format(prefix, c),
                )
            )
            out.append(
                '<text x="{x}" y="{y}" clip-path="url(#{cp})" style="fill:{c};font-size:10px">{l}</text></g>'.format(
                    x=_f(x + 10), y=_f(y + 30), c=_MUTED, l=_esc(_trunc(line2, 28)),
                    cp="{0}-clip-{1}".format(prefix, c),
                )
            )
        if hidden.get(c):
            y = top + len(kept[c]) * pitch + 14
            out.append(
                '<text x="{x}" y="{y}" text-anchor="middle" style="fill:{m};font-size:11px;font-style:italic">{l}</text>'.format(
                    x=_f(col_x[c] + box_w / 2.0), y=_f(y), m=_MUTED,
                    l=_esc(_fmt(_t(t, "diag.more", "+{n} more"), n=hidden[c])),
                )
            )
    out.append("</g>")

    legend_items = [(_sev_label(r, t), _SEV_COLOUR[r], False) for r in range(4)]
    legend_items.append((_t(t, "diag.ap.hypothesis", "Inferred step"), _MUTED, True))
    out.append(_legend(legend_items, 16, height - 22, t))
    out.append("</svg>")
    return "".join(out)


# --------------------------------------------------------------------------- #
# (b) Remediation roadmap
# --------------------------------------------------------------------------- #

_RM_LANES = (
    ("diag.rm.lane.now", "Now (0-7 days)", 0, 7),
    ("diag.rm.lane.d30", "Next 30 days", 7, 30),
    ("diag.rm.lane.d90", "Next 90 days", 30, 90),
    ("diag.rm.lane.later", "Later (90-180 days)", 90, 180),
)
_RM_SEV_LANE = {0: 0, 1: 1, 2: 2, 3: 3, 4: 3}
_CLOSED_STATES = {"closed", "resolved", "fixed", "remediated", "accepted", "risk_accepted",
                  "false_positive", "verified", "superseded"}


def _as_date(value):
    if isinstance(value, _dt.datetime):
        return value.date()
    if isinstance(value, _dt.date):
        return value
    text = _clean(value)
    if len(text) >= 10:
        try:
            return _dt.date.fromisoformat(text[:10])
        except ValueError:
            return None
    return None


def _truthy(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "1", "y")
    return value is True or (isinstance(value, (int, float)) and value == 1)


def _rm_scale(days: float, x0: float, seg_w: float) -> float:
    """Piecewise-linear day scale: each lane window gets an equal-width segment."""
    days = max(0.0, min(float(days), 180.0))
    for i, (_k, _fb, lo, hi) in enumerate(_RM_LANES):
        if days <= hi:
            return x0 + i * seg_w + (days - lo) / float(hi - lo) * seg_w
    return x0 + 4 * seg_w


def remediation_roadmap_svg(items, t=None, today=None, max_per_lane: int = 8, id_prefix: str = "axd-rm") -> str:
    """Gantt-style remediation roadmap with Now / 30 / 90 / Later swimlanes.

    ``items`` is a list of dicts: the report's remediation items or
    ``model["findings"]`` (the whole model is accepted too). Keys read:
    ``id`` (or ``finding_id``), ``title``, ``severity_normalized`` (falling
    back to ``severity``), ``lifecycle_due``
    (or ``due``; ISO date), ``lifecycle_overdue`` (or ``overdue``),
    ``in_cisa_kev`` (or ``kev``) and ``lifecycle_state``. Items whose
    lifecycle state is closed, fixed, accepted or similar are skipped.

    Lane choice: overdue -> Now. Otherwise, when both ``today`` (a date or an
    ISO string; pass ``model["generated_at"]`` for a deterministic result) and
    a due date are known, the days left pick the lane. Otherwise the severity
    SLA does (Critical -> Now, High -> 30, Medium -> 90, Low -> Later; KEV
    items are at most the 30-day lane). The function never reads the clock.

    Each bar runs from the start of its lane window to the due day (or the end
    of the window); overdue bars get a dashed outline and an "Overdue" tag.
    Returns ``''`` when there are no open items.
    """
    items = _unwrap(items, "findings")
    if isinstance(items, dict):
        items = items.get("items") or items.get("remediation_items") or []
    if not isinstance(items, (list, tuple)):
        return ""
    max_per_lane = max(1, int(max_per_lane or 1))
    prefix = _prefix(id_prefix, "axd-rm")
    ref = _as_date(today)

    lanes = {i: [] for i in range(4)}
    for idx, it in enumerate(items):
        if not isinstance(it, dict):
            continue
        state = _clean(it.get("lifecycle_state") or "").lower().replace(" ", "_")
        if state in _CLOSED_STATES:
            continue
        # Normalised severity first, so the roadmap agrees with the tiles, donut and findings register.
        rank = _sev_rank(it.get("severity_normalized") or it.get("severity"))
        overdue = _truthy(it.get("lifecycle_overdue", it.get("overdue")))
        kev = _truthy(it.get("in_cisa_kev", it.get("kev")))
        due = _as_date(it.get("lifecycle_due") or it.get("due"))
        days = (due - ref).days if (due is not None and ref is not None) else None
        if days is not None and days < 0:
            overdue = True
        if overdue:
            lane = 0
        elif days is not None:
            lane = 0 if days <= 7 else 1 if days <= 30 else 2 if days <= 90 else 3
        else:
            lane = _RM_SEV_LANE.get(rank, 3)
            if kev:
                lane = min(lane, 1)
        ident = _clean(it.get("id") or it.get("finding_id") or "")
        lanes[lane].append({
            "id": ident,
            "title": _clean(it.get("title") or ident or "-"),
            "rank": rank,
            "overdue": overdue,
            "kev": kev,
            "days": days,
            "idx": idx,
        })

    total = sum(len(v) for v in lanes.values())
    if not total:
        return ""
    for lane in lanes.values():
        lane.sort(key=lambda d: (0 if d["overdue"] else 1, d["rank"],
                                 d["days"] if d["days"] is not None else 10 ** 6, d["id"], d["idx"]))

    width = 1000
    label_w = 380
    x0, x1 = label_w + 10, width - 20
    seg_w = (x1 - x0) / 4.0
    row_h, lane_head = 22, 24
    top = 76

    lane_heights = []
    for i in range(4):
        n = len(lanes[i])
        rows = min(n, max_per_lane) + (1 if n > max_per_lane else 0)
        lane_heights.append(lane_head + max(rows, 1) * row_h + 8)
    height = top + sum(lane_heights) + 50

    title = _t(t, "diag.rm.title", "Remediation roadmap")
    counts = [len(lanes[i]) for i in range(4)]
    desc = _fmt(
        _t(
            t,
            "diag.rm.desc",
            "Timeline of open fixes in four lanes: {now} now, {d30} within 30 days, {d90} within 90 days, "
            "{later} later. Bars are coloured by severity; dashed outlines are overdue.",
        ),
        now=counts[0], d30=counts[1], d90=counts[2], later=counts[3],
    )

    out = [_svg_open(width, height, title, desc, 1000, "axd-roadmap")]
    # Row labels are clipped to the label column (a single over-long word is kept whole for masking).
    out.append("<defs>" + _clip_def(prefix + "-clip-label", 30, 0, x0 - 44, height) + "</defs>")
    out.append(
        '<text x="16" y="28" style="fill:{c};font-size:16px;font-weight:600">{t}</text>'.format(
            c=_TEXT_BRIGHT, t=_esc(title)
        )
    )
    # time axis header
    tick_days = (0, 7, 30, 90, 180)
    for i, (key, fb, lo, hi) in enumerate(_RM_LANES):
        cx = x0 + i * seg_w + seg_w / 2.0
        out.append(
            '<text x="{x}" y="56" text-anchor="middle" style="fill:{m};font-size:11px;font-weight:600">{l}</text>'.format(
                x=_f(cx), m=_MUTED, l=_esc(_trunc(_t(t, key, fb), 26))
            )
        )
    day_word = _t(t, "diag.rm.day", "day {n}")
    for d in tick_days:
        x = _rm_scale(d, x0, seg_w)
        out.append(
            '<line x1="{x}" y1="64" x2="{x}" y2="{y2}" style="stroke:{b};stroke-width:1;stroke-dasharray:3 4"/>'.format(
                x=_f(x), y2=_f(height - 44), b=_BORDER
            )
        )
        out.append(
            '<text x="{x}" y="{y}" text-anchor="middle" style="fill:{m};font-size:9px">{l}</text>'.format(
                x=_f(x), y=_f(height - 34), m=_MUTED, l=_esc(_fmt(day_word, n=d))
            )
        )

    overdue_word = _t(t, "diag.rm.overdue", "Overdue")
    kev_word = _t(t, "diag.rm.kev", "KEV")
    y = top
    for i, (key, fb, lo, hi) in enumerate(_RM_LANES):
        lh = lane_heights[i]
        out.append(
            '<rect x="8" y="{y}" width="{w}" height="{h}" rx="6" style="fill:{f};fill-opacity:{o};stroke:{b};stroke-width:1"/>'.format(
                y=_f(y), w=width - 16, h=_f(lh - 4), f=_SURFACE2, o=".9" if i % 2 == 0 else ".45", b=_BORDER
            )
        )
        out.append(
            '<text x="18" y="{y}" style="fill:{c};font-size:12px;font-weight:700">{l} '
            '<tspan style="fill:{m};font-weight:400">({n})</tspan></text>'.format(
                y=_f(y + 17), c=_TEXT_BRIGHT, l=_esc(_t(t, key, fb)), m=_MUTED, n=len(lanes[i])
            )
        )
        ry = y + lane_head
        shown = lanes[i][:max_per_lane]
        if not shown:
            out.append(
                '<text x="30" y="{y}" style="fill:{m};font-size:11px;font-style:italic">{l}</text>'.format(
                    y=_f(ry + 14), m=_MUTED, l=_esc(_t(t, "diag.rm.empty", "Nothing scheduled in this window"))
                )
            )
        for d in shown:
            colour = _SEV_COLOUR[d["rank"]]
            head = (d["id"] + " · ") if d["id"] else ""
            label = head + d["title"]
            full = label + " (" + _sev_label(d["rank"], t) + ")"
            out.append("<g><title>{0}</title>".format(_esc(full)))
            out.append(
                '<circle cx="24" cy="{y}" r="4" style="fill:{c}"/>'.format(y=_f(ry + 10), c=colour)
            )
            out.append(
                '<text x="34" y="{y}" clip-path="url(#{cp})" style="fill:{c};font-size:11px">{l}</text>'.format(
                    y=_f(ry + 14), c=_TEXT, l=_esc(_trunc(label, 52)), cp=prefix + "-clip-label"
                )
            )
            start = _rm_scale(lo, x0, seg_w)
            if d["overdue"]:
                end = _rm_scale(hi, x0, seg_w)
            elif d["days"] is not None:
                end = _rm_scale(max(d["days"], lo), x0, seg_w)
            else:
                end = _rm_scale(hi, x0, seg_w)
            bw = max(end - start, 8.0)
            extra = ";stroke:{0};stroke-width:2;stroke-dasharray:4 3".format(_SEV_COLOUR[0]) if d["overdue"] else ""
            out.append(
                '<rect x="{x}" y="{y}" width="{w}" height="14" rx="3" data-sev="{s}" style="fill:{c};fill-opacity:.85{e}"/>'.format(
                    x=_f(start), y=_f(ry + 3), w=_f(bw), c=colour, e=extra, s=_SEV_NAME[d["rank"]]
                )
            )
            tags = []
            if d["overdue"]:
                tags.append(overdue_word)
            if d["kev"]:
                tags.append(kev_word)
            if tags:
                out.append(
                    '<text x="{x}" y="{y}" style="fill:{c};font-size:10px;font-weight:700">{l}</text>'.format(
                        x=_f(start + bw + 6), y=_f(ry + 14), c=_SEV_COLOUR[0], l=_esc(" · ".join(tags))
                    )
                )
            out.append("</g>")
            ry += row_h
        if len(lanes[i]) > max_per_lane:
            out.append(
                '<text x="34" y="{y}" style="fill:{m};font-size:11px;font-style:italic">{l}</text>'.format(
                    y=_f(ry + 14), m=_MUTED,
                    l=_esc(_fmt(_t(t, "diag.more", "+{n} more"), n=len(lanes[i]) - max_per_lane)),
                )
            )
        y += lh

    legend_items = [(_sev_label(r, t), _SEV_COLOUR[r], False, _SEV_NAME[r]) for r in range(4)]
    legend_items.append((overdue_word, _SEV_COLOUR[0], True))
    out.append(_legend(legend_items, 16, height - 14, t, swatch="box"))
    out.append("</svg>")
    return "".join(out)


# --------------------------------------------------------------------------- #
# (c) Defence flow (AI-attacker capability -> defence layer)
# --------------------------------------------------------------------------- #

_KC_STATUS = {
    "gap": ("diag.kc.status.gap", "Gap", "var(--crit, #f85149)", False),
    "partial": ("diag.kc.status.partial", "Partial", _WARN, False),
    "no_gap_observed": ("diag.kc.status.no_gap", "No gap observed", _OK, False),
    "not_assessed": ("diag.kc.status.not_assessed", "Not assessed", _MUTED, True),
}


def _kc_status(row) -> str:
    s = _clean(row.get("status")).lower()
    return s if s in _KC_STATUS else "not_assessed"


def _layer_no(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def defence_flow_svg(ai_readiness, t=None, max_rows: int = 24, id_prefix: str = "axd-kc") -> str:
    """Defence-flow diagram: AI-attacker capabilities -> defence layers.

    ``ai_readiness`` is ``model["ai_readiness"]`` (or the whole model):
    ``{"rows": [{id, title, layer (int), status gap|partial|no_gap_observed|
    not_assessed, open_count}], "layers": [{layer, title, verdict,
    gap_rows[], open_findings}]}``.

    Capabilities are listed on the left, grouped by the layer that counters
    them (ordered by layer, then id). Each one links to its defence layer on
    the right; the link colour shows the status (gap red, partial amber, no
    gap observed green, not assessed grey and dashed). Each layer box shows
    its verdict and counts. Rows without a layer go to an "Unmapped" box.
    Returns ``''`` when there are no rows.
    """
    ai = _unwrap(ai_readiness, "ai_readiness")
    if not isinstance(ai, dict):
        return ""
    rows = [r for r in (ai.get("rows") or []) if isinstance(r, dict) and (r.get("id") or r.get("title"))]
    if not rows:
        return ""
    max_rows = max(1, int(max_rows or 1))
    prefix = _prefix(id_prefix, "axd-kc")

    layers_meta = {}
    for lay in ai.get("layers") or []:
        if isinstance(lay, dict):
            no = _layer_no(lay.get("layer"))
            if no is not None and no not in layers_meta:
                layers_meta[no] = lay

    rows = sorted(
        rows,
        key=lambda r: (
            _layer_no(r.get("layer")) if _layer_no(r.get("layer")) is not None else 10 ** 6,
            _clean(r.get("id")),
            _clean(r.get("title")),
        ),
    )
    hidden_rows = max(0, len(rows) - max_rows)
    rows = rows[:max_rows]

    groups = []  # [(layer_no or None, [rows])]
    for r in rows:
        no = _layer_no(r.get("layer"))
        if groups and groups[-1][0] == no:
            groups[-1][1].append(r)
        else:
            groups.append((no, [r]))
    # show layers that exist but have no (shown) rows, so the defence stack is complete
    present = {g[0] for g in groups}
    for no in sorted(layers_meta):
        if no not in present:
            groups.append((no, []))
    groups.sort(key=lambda g: (g[0] is None, g[0] if g[0] is not None else 0))

    width = 1000
    left_x, left_w = 16, 430
    right_x, right_w = 620, 364
    row_h, row_pitch, gap = 22, 26, 12
    top = 76

    layout = []
    y = top
    for no, grp in groups:
        gh = max(len(grp) * row_pitch, 60)
        layout.append((no, grp, y, gh))
        y += gh + gap
    height = int(y + (24 if hidden_rows else 0) + 40)

    counts = {k: 0 for k in _KC_STATUS}
    for r in rows:
        counts[_kc_status(r)] += 1
    title = _t(t, "diag.kc.title", "Defence flow: attacker capabilities to defence layers")
    desc = _fmt(
        _t(
            t,
            "diag.kc.desc",
            "Each AI-attacker capability on the left links to the defence layer that counters it. "
            "{gap} with gaps, {partial} partial, {ok} with no gap observed, {na} not assessed.",
        ),
        gap=counts["gap"], partial=counts["partial"], ok=counts["no_gap_observed"], na=counts["not_assessed"],
    )

    out = [_svg_open(width, height, title, desc, 1000, "axd-defence-flow")]
    out.append(_arrow_markers(prefix, [(k.replace("_", "-"), v[2]) for k, v in _KC_STATUS.items()]))
    out.append(
        '<text x="16" y="28" style="fill:{c};font-size:16px;font-weight:600">{t}</text>'.format(
            c=_TEXT_BRIGHT, t=_esc(title)
        )
    )
    for x, key, fb in ((left_x, "diag.kc.capabilities", "Attacker capability"),
                       (right_x, "diag.kc.controls", "Defence layer")):
        out.append(
            '<text x="{x}" y="60" style="fill:{m};font-size:11px;font-weight:600;letter-spacing:.06em;'
            'text-transform:uppercase">{l}</text>'.format(x=x, m=_MUTED, l=_esc(_t(t, key, fb)))
        )

    edges, boxes = ['<g class="axd-edges" style="fill:none">'], ['<g class="axd-nodes">']
    layer_word = _t(t, "diag.kc.layer", "Layer {n}")
    unmapped_word = _t(t, "diag.kc.unmapped", "Unmapped")
    for no, grp, gy, gh in layout:
        ly_mid = gy + gh / 2.0
        # layer box
        meta = layers_meta.get(no, {}) if no is not None else {}
        ltitle = _clean(meta.get("title")) if meta else ""
        head = _fmt(layer_word, n=no) if no is not None else unmapped_word
        verdict = _clean(meta.get("verdict")) if meta else ""
        verdict_txt = _t(t, "diag.kc.verdict." + verdict, verdict.replace("_", " ")) if verdict else ""
        gap_rows = meta.get("gap_rows") if isinstance(meta.get("gap_rows"), list) else None
        n_gap = len(gap_rows) if gap_rows is not None else sum(1 for r in grp if _kc_status(r) == "gap")
        open_f = meta.get("open_findings")
        stats = _fmt(_t(t, "diag.kc.layer_stats", "{gaps} gaps · {open} open findings"),
                     gaps=n_gap, open=open_f if isinstance(open_f, int) and not isinstance(open_f, bool) else 0)
        stroke = _KC_STATUS["gap"][2] if n_gap else _BORDER
        full = head + (": " + ltitle if ltitle else "")
        boxes.append("<g><title>{0}</title>".format(_esc(full + (" - " + verdict_txt if verdict_txt else ""))))
        boxes.append(
            '<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" style="fill:{f};stroke:{s};stroke-width:1.4"/>'.format(
                x=right_x, y=_f(gy), w=right_w, h=_f(gh), f=_SURFACE2, s=stroke
            )
        )
        boxes.append(
            '<text x="{x}" y="{y}" style="fill:{c};font-size:12px;font-weight:700">{l}</text>'.format(
                x=right_x + 12, y=_f(ly_mid - 8), c=_TEXT_BRIGHT, l=_esc(_trunc(full, 50))
            )
        )
        sub = (verdict_txt + " · " if verdict_txt else "") + stats
        boxes.append(
            '<text x="{x}" y="{y}" style="fill:{c};font-size:10px">{l}</text></g>'.format(
                x=right_x + 12, y=_f(ly_mid + 10), c=_MUTED, l=_esc(_trunc(sub, 62))
            )
        )
        # capability rows, centred within the group
        start = gy + (gh - len(grp) * row_pitch) / 2.0 + (row_pitch - row_h) / 2.0
        for i, r in enumerate(grp):
            ry = start + i * row_pitch
            status = _kc_status(r)
            skey, sfb, colour, dashed = _KC_STATUS[status]
            rid = _clean(r.get("id"))
            rtitle = _clean(r.get("title")) or rid
            label = (rid + " · " if rid else "") + rtitle
            stat_txt = _t(t, skey, sfb)
            oc = r.get("open_count")
            tip = label + " - " + stat_txt
            if isinstance(oc, int) and not isinstance(oc, bool) and oc:
                tip += " (" + _fmt(_t(t, "diag.kc.open", "{n} open findings"), n=oc) + ")"
            x1, y1 = left_x + left_w, ry + row_h / 2.0
            x2, y2 = right_x - 2, ly_mid
            dx = (x2 - x1) / 2.0
            edges.append(
                '<path d="M{x1},{y1} C{c1},{y1} {c2},{y2} {x2},{y2}" marker-end="url(#{p}-arr-{k})" '
                'style="stroke:{c};stroke-width:1.6;stroke-opacity:.8{d}"/>'.format(
                    x1=_f(x1), y1=_f(y1), c1=_f(x1 + dx), c2=_f(x2 - dx), x2=_f(x2), y2=_f(y2),
                    p=prefix, k=status.replace("_", "-"), c=colour, d=";stroke-dasharray:4 4" if dashed else "",
                )
            )
            boxes.append("<g><title>{0}</title>".format(_esc(tip)))
            boxes.append(
                '<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="5" style="fill:{f};stroke:{b};stroke-width:1"/>'.format(
                    x=left_x, y=_f(ry), w=left_w, h=row_h, f=_SURFACE, b=_BORDER
                )
            )
            boxes.append(
                '<rect x="{x}" y="{y}" width="4" height="{h}" rx="2" style="fill:{c}"/>'.format(
                    x=left_x, y=_f(ry), h=row_h, c=colour
                )
            )
            boxes.append(
                '<text x="{x}" y="{y}" style="fill:{c};font-size:11px">{l}</text>'.format(
                    x=left_x + 10, y=_f(ry + 15), c=_TEXT, l=_esc(_trunc(label, 48))
                )
            )
            boxes.append(
                '<text x="{x}" y="{y}" text-anchor="end" style="fill:{c};font-size:10px;font-weight:600">{l}</text></g>'.format(
                    x=left_x + left_w - 8, y=_f(ry + 15), c=colour, l=_esc(_trunc(stat_txt, 18))
                )
            )
    edges.append("</g>")
    boxes.append("</g>")
    out.extend(edges)
    out.extend(boxes)
    if hidden_rows:
        out.append(
            '<text x="{x}" y="{y}" style="fill:{m};font-size:11px;font-style:italic">{l}</text>'.format(
                x=left_x, y=_f(height - 44), m=_MUTED, l=_esc(_fmt(_t(t, "diag.more", "+{n} more"), n=hidden_rows))
            )
        )
    legend_items = [(_t(t, v[0], v[1]), v[2], v[3]) for v in _KC_STATUS.values()]
    out.append(_legend(legend_items, 16, height - 16, t))
    out.append("</svg>")
    return "".join(out)
