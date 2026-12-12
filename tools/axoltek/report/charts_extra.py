# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Extra inline-SVG / HTML visuals for the Axoltek security report.

Companion to :mod:`axoltek.report.charts` (same conventions, same helpers):

* ``severity_donut_svg``            - findings by severity, centre total + legend.
* ``maturity_framework_heatmap_svg`` - domains x frameworks score grid (0-5)
                                       with a colour-band legend and a number in
                                       every cell (colour is never the only cue).
* ``findings_by_asset_bar_svg``     - stacked horizontal bars by severity for
                                       the top-N assets, "+N more" when truncated.
* ``kpi_tiles_html``                - executive KPI tiles (risk score, criticals,
                                       KEV count, mean time to remediate vs target)
                                       as plain HTML using the report's existing
                                       ``.stats-grid`` / ``.stat-card`` classes.

Rules shared with charts.py:

* stdlib only, deterministic (same input -> byte-identical output, no clock, no
  randomness, no dict-order surprises: everything is sorted or kept in input
  order explicitly);
* CSP-safe: no ``<script>``, no event attributes, no external ``href``, no
  ``<defs>`` ids (so nothing can collide with other SVGs on the page);
* every model-derived string goes through ``_esc``;
* every ``<svg>`` carries ``role="img"`` + ``aria-label`` and is immediately
  followed by ``<title>`` (test_release_closeout_uat checks this);
* colours are ``var(--token, #fallback)`` so dark / light / print themes apply;
* empty input -> ``''`` so the template can hide the section with ``{% if %}``.

Masking note: the report masks hostnames / account names *after* rendering by
string substitution over the HTML. A label cut in the middle of a word would
leave an unmaskable prefix behind, so labels here are only ever shortened at
word boundaries (whole words are kept or dropped, never split) and the full,
unshortened label is also emitted inside a ``<title>`` tooltip.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .charts import _esc, _num, _t

__all__ = [
    "SEVERITY_ORDER",
    "severity_donut_svg",
    "maturity_framework_heatmap_svg",
    "heatmap_matrix_from_compliance_rows",
    "aggregate_findings_by_asset",
    "findings_by_asset_bar_svg",
    "compute_risk_score",
    "kpi_values_from_model",
    "kpi_tiles_html",
]

_FONT = "font-family:'Segoe UI',system-ui,-apple-system,sans-serif"

# Severity order, the CSS token for each and the hard-coded dark fallback
# (same values the posture template defines for --crit/--high/--med/--low).
SEVERITY_ORDER: Tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_SEV_COLOUR = {
    "critical": "var(--crit, #f85149)",
    "high": "var(--high, #d29922)",
    "medium": "var(--med, #db6d28)",
    "low": "var(--low, #3fb950)",
    "info": "var(--muted, #9aa4af)",
}
_SEV_KEY = {
    "critical": ("chartx.sev.critical", "Critical"),
    "high": ("chartx.sev.high", "High"),
    "medium": ("chartx.sev.medium", "Medium"),
    "low": ("chartx.sev.low", "Low"),
    "info": ("chartx.sev.info", "Info"),
}
_SEV_ALIASES = {
    "critical": "critical", "crit": "critical",
    "high": "high",
    "medium": "medium", "med": "medium", "moderate": "medium",
    "low": "low",
    "info": "info", "informational": "info", "none": "info",
}

_TEXT = "var(--text, #c9d1d9)"
_TEXT_BRIGHT = "var(--text-bright, var(--text, #f0f6fc))"
_MUTED = "var(--muted, #9aa4af)"
_BORDER = "var(--border, #30363d)"
_SURFACE2 = "var(--surface-2, #0f1620)"


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def _fmt(template: str, **values: Any) -> str:
    """Substitute ``{name}`` placeholders with ``str.replace`` (never ``format``).

    Translations are data; ``str.format`` on them could raise or reach
    attributes. Values are inserted as-is and escaped later by the caller.
    """
    out = str(template)
    for k, v in values.items():
        out = out.replace("{" + k + "}", str(v))
    return out


def _int(value: Any) -> int:
    n = _num(value)
    if n is None or n != n or n < 0:  # None, NaN, negative
        return 0
    if math.isinf(n):
        return 0
    return int(n)


def _norm_sev(value: Any) -> Optional[str]:
    if value is None:
        return None
    return _SEV_ALIASES.get(str(value).strip().lower())


def _sev_label(t, sev: str) -> str:
    key, fallback = _SEV_KEY[sev]
    return _t(t, key, fallback)


def _shorten_words(text: str, limit: int) -> str:
    """Shorten ``text`` to about ``limit`` chars by dropping *whole* words.

    Never splits a word (see the masking note in the module docstring). If the
    first word alone is longer than ``limit`` it is kept whole.
    """
    words = str(text).split()
    if not words:
        return ""
    joined = " ".join(words)
    if len(joined) <= limit:
        return joined
    out = words[0]
    for w in words[1:]:
        if len(out) + 1 + len(w) + 1 > limit:  # +1 for the trailing ellipsis
            break
        out += " " + w
    return out + "…" if out != joined else out


def _svg_open(view_w: int, view_h: int, label: str, max_w: int, css_class: str = "") -> str:
    lab = _esc(label)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        'role="img" width="100%" aria-label="{lab}"{cls} '
        'style="max-width:{mw}px;{font}">'
        "<title>{lab}</title>"
    ).format(w=view_w, h=view_h, lab=lab, mw=max_w, font=_FONT,
             cls=' class="{0}"'.format(_esc(css_class)) if css_class else "")


# --------------------------------------------------------------------------- #
# (a) severity donut
# --------------------------------------------------------------------------- #
def _severity_counts(counts: Any) -> Dict[str, int]:
    """Normalise a counts mapping (``findings_summary`` style) to SEVERITY_ORDER."""
    out = {s: 0 for s in SEVERITY_ORDER}
    if not isinstance(counts, Mapping):
        return out
    # Iterate in sorted key order so aliases resolve deterministically.
    for key in sorted(counts.keys(), key=lambda k: str(k)):
        sev = _norm_sev(key)
        if sev is None:
            continue  # e.g. "total" - recomputed from the parts
        out[sev] += _int(counts.get(key))
    return out


def severity_donut_svg(counts: Mapping[str, Any], t=None) -> str:
    """Donut chart of findings by severity with the total in the centre.

    Args:
        counts: mapping severity -> count, e.g. ``model['findings_summary']``
            (``{"total": 9, "critical": 2, "high": 4, "medium": 2, "low": 1}``).
            Keys are case-insensitive; ``crit``/``med``/``informational`` are
            accepted; ``total`` and unknown keys are ignored (the centre total
            is the sum of the severity counts, so it always matches the ring).
        t: optional ``t(key, fallback)`` translator.

    Returns ``''`` when every count is zero / missing.
    """
    sev = _severity_counts(counts)
    total = sum(sev.values())
    if total <= 0:
        return ""

    title = _t(t, "chartx.donut.title", "Findings by severity")
    total_lbl = _t(t, "chartx.donut.total", "findings")
    shown = [s for s in SEVERITY_ORDER if sev[s] > 0 or s != "info"]
    summary = ", ".join(
        "{} {}".format(sev[s], _sev_label(t, s)) for s in shown
    )
    aria = "{}: {} ({})".format(title, total, summary)

    w, h = 440, 240
    cx, cy, r, stroke = 120.0, 125.0, 78.0, 30.0
    circ = 2.0 * math.pi * r

    parts: List[str] = [_svg_open(w, h, aria, w)]
    parts.append(
        '<text x="12" y="22" font-size="15" font-weight="700" fill="{}">{}</text>'.format(
            _TEXT_BRIGHT, _esc(title)
        )
    )
    # Track ring (visible behind tiny segments and in print).
    parts.append(
        '<circle cx="{:.1f}" cy="{:.1f}" r="{:.1f}" fill="none" stroke="{}" '
        'stroke-width="{:.1f}" stroke-opacity="0.5" />'.format(cx, cy, r, _BORDER, stroke)
    )
    # Segments: one circle per severity using dasharray, starting at 12 o'clock.
    offset = 0.0
    for s in SEVERITY_ORDER:
        n = sev[s]
        if n <= 0:
            continue
        seg = circ * n / total
        pct = 100.0 * n / total
        parts.append(
            '<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" fill="none" '
            'stroke="{col}" stroke-width="{sw:.1f}" '
            'stroke-dasharray="{seg:.3f} {gap:.3f}" stroke-dashoffset="{off:.3f}" '
            'transform="rotate(-90 {cx:.1f} {cy:.1f})">'
            "<title>{lab}: {n} ({pct:.0f}%)</title></circle>".format(
                cx=cx, cy=cy, r=r, col=_SEV_COLOUR[s], sw=stroke,
                seg=seg, gap=max(circ - seg, 0.0), off=-offset,
                lab=_esc(_sev_label(t, s)), n=n, pct=pct,
            )
        )
        offset += seg
    # Centre total.
    parts.append(
        '<text x="{:.1f}" y="{:.1f}" text-anchor="middle" font-size="34" '
        'font-weight="800" fill="{}">{}</text>'.format(cx, cy + 8, _TEXT_BRIGHT, total)
    )
    parts.append(
        '<text x="{:.1f}" y="{:.1f}" text-anchor="middle" font-size="12" '
        'fill="{}">{}</text>'.format(cx, cy + 27, _MUTED, _esc(total_lbl))
    )
    # Legend (count + percentage, so colour is not the only cue).
    ly = 70.0
    for s in shown:
        n = sev[s]
        pct = (100.0 * n / total) if total else 0.0
        parts.append(
            '<rect x="250" y="{:.1f}" width="14" height="14" rx="3" fill="{}" data-sev="{}" />'.format(
                ly - 11, _SEV_COLOUR[s], s
            )
        )
        parts.append(
            '<text x="272" y="{:.1f}" font-size="13" fill="{}">{}</text>'.format(
                ly, _TEXT, _esc(_sev_label(t, s))
            )
        )
        parts.append(
            '<text x="428" y="{:.1f}" text-anchor="end" font-size="13" '
            'font-weight="700" fill="{}">{} <tspan font-weight="400" fill="{}">'
            "({:.0f}%)</tspan></text>".format(ly, _TEXT_BRIGHT, n, _MUTED, pct)
        )
        ly += 26.0
    parts.append("</svg>")
    return "".join(parts)


# --------------------------------------------------------------------------- #
# (b) maturity x framework heatmap
# --------------------------------------------------------------------------- #
# Five bands over the 0-5 maturity scale. Tinted fills (fill-opacity) keep the
# numeric label readable on both the dark and the light palette.
_BANDS: Tuple[Tuple[float, str, float, str], ...] = (
    # (upper bound exclusive, colour, opacity, range label)
    (1.0, "var(--crit, #f85149)", 0.55, "0–1"),
    (2.0, "var(--med, #db6d28)", 0.50, "1–2"),
    (3.0, "var(--high, #d29922)", 0.45, "2–3"),
    (4.0, "var(--ok, #3fb950)", 0.30, "3–4"),
    (float("inf"), "var(--ok, #3fb950)", 0.60, "4–5"),
)


def _band(score: float) -> Tuple[str, float]:
    for upper, col, op, _lab in _BANDS:
        if score < upper:
            return col, op
    return _BANDS[-1][1], _BANDS[-1][2]


def heatmap_matrix_from_compliance_rows(
    rows: Iterable[Mapping[str, Any]],
) -> Tuple[Dict[str, Dict[str, Optional[float]]], List[str]]:
    """Adapter: ``compliance_map.build_compliance_rows(model)`` -> heatmap input.

    The per-framework cell carries the domain score where the crosswalk has a
    mapped control reference for that framework, else ``None`` (shown as n/a).
    This is the same coarse, honest view the framework-alignment table shows:
    the score is the domain's, not a per-framework audit result.

    Returns ``(matrix, frameworks)`` with frameworks in first-seen order.
    """
    matrix: Dict[str, Dict[str, Optional[float]]] = {}
    frameworks: List[str] = []
    for row in rows or []:
        if not isinstance(row, Mapping):
            continue
        domain = row.get("domain")
        if domain is None or str(domain).strip() == "":
            continue
        score = _num(row.get("score"))
        if row.get("status") == "n/a":
            score = None
        cells: Dict[str, Optional[float]] = {}
        for fw in row.get("frameworks") or []:
            if not isinstance(fw, Mapping):
                continue
            name = fw.get("name")
            if name is None:
                continue
            name = str(name)
            if name not in frameworks:
                frameworks.append(name)
            cells[name] = score if str(fw.get("ref") or "").strip() else None
        matrix[str(domain)] = cells
    return matrix, frameworks


def maturity_framework_heatmap_svg(
    matrix: Mapping[str, Mapping[str, Any]],
    frameworks: Optional[Sequence[str]] = None,
    scale_max: float = 5.0,
    t=None,
) -> str:
    """Heatmap of maturity scores: one row per domain, one column per framework.

    Args:
        matrix: ``{domain: {framework: score}}`` with scores on 0..``scale_max``
            (values are clamped). ``None`` / missing / non-numeric -> "n/a" cell.
            Row order = mapping order. Use
            :func:`heatmap_matrix_from_compliance_rows` to build it from the
            report's compliance rows.
        frameworks: column order. Default: first-seen order across the rows.
        scale_max: top of the scale (default 5.0, the maturity scale).
        t: optional ``t(key, fallback)`` translator.

    Every cell shows its number (one decimal) or "n/a" as text, plus a
    ``<title>`` "domain / framework: score", so colour is never the only cue.
    Returns ``''`` when there are no rows or no columns.
    """
    if not isinstance(matrix, Mapping) or not matrix:
        return ""
    domains = [str(d) for d in matrix.keys() if str(d).strip()]
    if frameworks is None:
        cols: List[str] = []
        for d in matrix.values():
            if isinstance(d, Mapping):
                for fw in d.keys():
                    if str(fw) not in cols:
                        cols.append(str(fw))
    else:
        cols = []
        for fw in frameworks:
            if str(fw) not in cols:
                cols.append(str(fw))
    if not domains or not cols:
        return ""
    smax = _num(scale_max)
    if smax is None or smax <= 0 or math.isinf(smax):
        smax = 5.0

    title = _t(t, "chartx.heatmap.title", "Maturity by domain and framework (0–5)")
    na = _t(t, "chartx.heatmap.na", "n/a")
    legend_lbl = _t(t, "chartx.heatmap.legend", "Score")
    note = _t(
        t, "chartx.heatmap.note",
        "Indicative alignment only: each cell repeats the domain score where a control is mapped.",
    )

    label_w, cell_w, cell_h, top = 250, 92, 30, 74
    w = max(label_w + cell_w * len(cols) + 20, 600)
    grid_bottom = top + cell_h * len(domains)
    h = grid_bottom + 78

    aria = "{} - {} x {}".format(title, len(domains), len(cols))
    parts: List[str] = [_svg_open(w, h, aria, w, "axc-wide")]
    parts.append(
        '<text x="12" y="24" font-size="15" font-weight="700" fill="{}">{}</text>'.format(
            _TEXT_BRIGHT, _esc(title)
        )
    )
    # Column headers.
    for j, fw in enumerate(cols):
        x = label_w + j * cell_w + cell_w / 2.0
        lines = _wrap_words(fw, 12, 2)
        for k, line in enumerate(lines):
            parts.append(
                '<text x="{:.1f}" y="{:.1f}" text-anchor="middle" font-size="11.5" '
                'font-weight="700" fill="{}">{}</text>'.format(
                    x, top - 24 + 13 * k + (6 if len(lines) == 1 else 0), _TEXT, _esc(line)
                )
            )
    # Rows.
    for i, dom in enumerate(domains):
        y = top + i * cell_h
        row = matrix.get(dom)
        if not isinstance(row, Mapping):
            # Key may have been str()-converted; fall back to a scan.
            row = next((v for k, v in matrix.items() if str(k) == dom), {}) or {}
        parts.append(
            '<text x="{:.1f}" y="{:.1f}" text-anchor="end" font-size="12" fill="{}">'
            "<title>{}</title>{}</text>".format(
                label_w - 10, y + cell_h / 2.0 + 4, _TEXT,
                _esc(dom), _esc(_shorten_words(dom, 38)),
            )
        )
        for j, fw in enumerate(cols):
            x = label_w + j * cell_w
            raw = row.get(fw) if isinstance(row, Mapping) else None
            score = _num(raw)
            if score is not None and (score != score or math.isinf(score)):
                score = None
            if score is None:
                parts.append(
                    '<rect x="{:.1f}" y="{:.1f}" width="{}" height="{}" rx="3" fill="{}" '
                    'stroke="{}" stroke-dasharray="3 3"><title>{} / {}: {}</title></rect>'.format(
                        x + 2, y + 2, cell_w - 4, cell_h - 4, _SURFACE2, _BORDER,
                        _esc(dom), _esc(fw), _esc(na),
                    )
                )
                parts.append(
                    '<text x="{:.1f}" y="{:.1f}" text-anchor="middle" font-size="11" '
                    'fill="{}">{}</text>'.format(
                        x + cell_w / 2.0, y + cell_h / 2.0 + 4, _MUTED, _esc(na)
                    )
                )
                continue
            score = max(0.0, min(smax, score))
            scaled = score * 5.0 / smax
            col, op = _band(scaled)
            val = "{:.1f}".format(score)
            parts.append(
                '<rect x="{:.1f}" y="{:.1f}" width="{}" height="{}" rx="3" fill="{}" '
                'fill-opacity="{:.2f}" stroke="{}"><title>{} / {}: {}</title></rect>'.format(
                    x + 2, y + 2, cell_w - 4, cell_h - 4, col, op, _BORDER,
                    _esc(dom), _esc(fw), val,
                )
            )
            parts.append(
                '<text x="{:.1f}" y="{:.1f}" text-anchor="middle" font-size="12" '
                'font-weight="700" fill="{}">{}</text>'.format(
                    x + cell_w / 2.0, y + cell_h / 2.0 + 4, _TEXT_BRIGHT, val
                )
            )
    # Colour-scale legend.
    ly = grid_bottom + 24
    parts.append(
        '<text x="12" y="{:.1f}" font-size="12" font-weight="700" fill="{}">{}</text>'.format(
            ly + 11, _TEXT, _esc(legend_lbl)
        )
    )
    lx = 70.0
    for _upper, col, op, lab in _BANDS:
        parts.append(
            '<rect x="{:.1f}" y="{:.1f}" width="22" height="14" rx="2" fill="{}" '
            'fill-opacity="{:.2f}" stroke="{}" />'.format(lx, ly, col, op, _BORDER)
        )
        parts.append(
            '<text x="{:.1f}" y="{:.1f}" font-size="11.5" fill="{}">{}</text>'.format(
                lx + 27, ly + 11, _TEXT, lab
            )
        )
        lx += 72.0
    parts.append(
        '<rect x="{:.1f}" y="{:.1f}" width="22" height="14" rx="2" fill="{}" '
        'stroke="{}" stroke-dasharray="3 3" />'.format(lx, ly, _SURFACE2, _BORDER)
    )
    parts.append(
        '<text x="{:.1f}" y="{:.1f}" font-size="11.5" fill="{}">{}</text>'.format(
            lx + 27, ly + 11, _MUTED, _esc(na)
        )
    )
    parts.append(
        '<text x="12" y="{:.1f}" font-size="11" fill="{}">{}</text>'.format(
            ly + 40, _MUTED, _esc(note)
        )
    )
    parts.append("</svg>")
    return "".join(parts)


def _wrap_words(text: str, width: int, max_lines: int) -> List[str]:
    """Wrap on word boundaries; never splits a word; last line word-shortened."""
    words = str(text).split()
    if not words:
        return [""]
    lines: List[str] = []
    cur = ""
    for i, wd in enumerate(words):
        cand = (cur + " " + wd).strip()
        if len(cand) <= width or not cur:
            cur = cand
            continue
        lines.append(cur)
        cur = wd
        if len(lines) == max_lines - 1:
            cur = " ".join(words[i:])
            break
    lines.append(cur)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
    lines[-1] = _shorten_words(lines[-1], width + 2)
    return lines


# --------------------------------------------------------------------------- #
# (c) findings by asset - stacked horizontal bars
# --------------------------------------------------------------------------- #
def _split_assets(value: Any) -> List[str]:
    """Split an ``assets`` field into individual asset labels.

    * list/tuple -> each non-empty element;
    * str -> split on top-level ``,`` ``;`` and newlines only (commas inside
      parentheses/brackets are kept, e.g. "Domain X (2 accounts: a, b)").
    Whitespace is collapsed; empty pieces are dropped; order is preserved and
    duplicates within one finding count once.
    """
    pieces: List[str] = []
    if value is None:
        return pieces
    if isinstance(value, (list, tuple)):
        raw = [str(v) for v in value if v is not None]
    else:
        raw = []
        depth = 0
        cur = []
        for ch in str(value):
            if ch in "([{":
                depth += 1
            elif ch in ")]}" and depth > 0:
                depth -= 1
            if depth == 0 and ch in ",;\n":
                raw.append("".join(cur))
                cur = []
                continue
            cur.append(ch)
        raw.append("".join(cur))
    for p in raw:
        p = re.sub(r"\s+", " ", p).strip()
        if p and p not in pieces:
            pieces.append(p)
    return pieces


def aggregate_findings_by_asset(
    findings: Iterable[Mapping[str, Any]],
) -> List[Tuple[str, Dict[str, int]]]:
    """Count findings per asset and severity.

    Args:
        findings: ``model['findings']`` - dicts with ``assets`` (str or list)
            and ``severity`` (``Critical``/``High``/... ; ``severity_normalized``
            is used when present). Findings without a recognised severity or
            without assets are skipped.

    Returns ``[(asset, {critical, high, medium, low, info}), ...]`` sorted by
    total desc, then severity-weighted (critical first), then asset name, so the
    order is fully deterministic.
    """
    agg: Dict[str, Dict[str, int]] = {}
    for f in findings or []:
        if not isinstance(f, Mapping):
            continue
        sev = _norm_sev(f.get("severity_normalized")) or _norm_sev(f.get("severity"))
        if sev is None:
            continue
        for asset in _split_assets(f.get("assets")):
            bucket = agg.setdefault(asset, {s: 0 for s in SEVERITY_ORDER})
            bucket[sev] += 1

    def _key(item):
        name, c = item
        return (
            -sum(c.values()),
            tuple(-c[s] for s in SEVERITY_ORDER),
            name.lower(),
            name,
        )

    return sorted(agg.items(), key=_key)


def findings_by_asset_bar_svg(
    findings: Iterable[Mapping[str, Any]],
    top_n: int = 8,
    t=None,
) -> str:
    """Stacked horizontal bar chart: findings per asset, split by severity.

    Args:
        findings: ``model['findings']`` (see :func:`aggregate_findings_by_asset`).
        top_n: number of assets shown (clamped to 1..25). When more assets
            exist, a "+N more assets not shown" note is added.
        t: optional ``t(key, fallback)`` translator.

    Bars carry their total at the end and each segment a ``<title>``
    tooltip ("asset - Severity: n"). Returns ``''`` when no finding has both an
    asset and a recognised severity.
    """
    rows = aggregate_findings_by_asset(findings)
    if not rows:
        return ""
    try:
        n_show = int(top_n)
    except (TypeError, ValueError):
        n_show = 8
    n_show = max(1, min(25, n_show))
    shown = rows[:n_show]
    hidden = len(rows) - len(shown)

    title = _t(t, "chartx.bar.title", "Findings by asset (top {n})")
    title = _fmt(title, n=len(shown))
    more = _fmt(_t(t, "chartx.bar.more", "+{n} more assets not shown"), n=hidden)

    used = [s for s in SEVERITY_ORDER if any(c[s] for _a, c in rows)]
    max_total = max(sum(c.values()) for _a, c in shown) or 1

    label_w, bar_x, bar_w, row_h, top = 250, 262, 380, 28, 64
    w = bar_x + bar_w + 50
    grid_bottom = top + row_h * len(shown)
    h = grid_bottom + (52 if hidden > 0 else 30)

    aria = "{}: {}".format(
        title,
        "; ".join("{} {}".format(_shorten_words(a, 40), sum(c.values())) for a, c in shown),
    )
    parts: List[str] = [_svg_open(w, h, aria, w, "axc-wide")]
    parts.append(
        '<text x="12" y="24" font-size="15" font-weight="700" fill="{}">{}</text>'.format(
            _TEXT_BRIGHT, _esc(title)
        )
    )
    # Legend (top).
    lx = 12.0
    for s in used:
        lab = _sev_label(t, s)
        parts.append(
            '<rect x="{:.1f}" y="36" width="12" height="12" rx="2" fill="{}" data-sev="{}" />'.format(
                lx, _SEV_COLOUR[s], s
            )
        )
        parts.append(
            '<text x="{:.1f}" y="46" font-size="12" fill="{}">{}</text>'.format(
                lx + 17, _TEXT, _esc(lab)
            )
        )
        lx += 17 + 7.5 * len(lab) + 18
    # Axis baseline.
    parts.append(
        '<line x1="{}" y1="{}" x2="{}" y2="{}" stroke="{}" stroke-width="1" />'.format(
            bar_x, top - 4, bar_x, grid_bottom, _BORDER
        )
    )
    for i, (asset, c) in enumerate(shown):
        y = top + i * row_h
        total = sum(c.values())
        parts.append(
            '<text x="{:.1f}" y="{:.1f}" text-anchor="end" font-size="12" fill="{}">'
            "<title>{}</title>{}</text>".format(
                label_w, y + row_h / 2.0 + 4, _TEXT, _esc(asset), _esc(_shorten_words(asset, 36))
            )
        )
        x = float(bar_x)
        for s in SEVERITY_ORDER:
            n = c[s]
            if n <= 0:
                continue
            seg = bar_w * n / max_total
            parts.append(
                '<rect x="{:.2f}" y="{:.1f}" width="{:.2f}" height="{}" fill="{}" data-sev="{}">'
                "<title>{} - {}: {}</title></rect>".format(
                    x, y + 5, seg, row_h - 10, _SEV_COLOUR[s], s,
                    _esc(asset), _esc(_sev_label(t, s)), n,
                )
            )
            x += seg
        parts.append(
            '<text x="{:.2f}" y="{:.1f}" font-size="12" font-weight="700" fill="{}">{}</text>'.format(
                x + 6, y + row_h / 2.0 + 4, _TEXT_BRIGHT, total
            )
        )
    if hidden > 0:
        parts.append(
            '<text x="{}" y="{:.1f}" font-size="12" font-style="italic" fill="{}">{}</text>'.format(
                bar_x, grid_bottom + 26, _MUTED, _esc(more)
            )
        )
    parts.append("</svg>")
    return "".join(parts)


# --------------------------------------------------------------------------- #
# (d) executive KPI tiles (HTML)
# --------------------------------------------------------------------------- #
# Indicative risk score weights (documented in the report method notes).
_RISK_WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.0}
_RISK_KEV_WEIGHT = 5.0
_RISK_SCALE = 50.0


def compute_risk_score(counts: Mapping[str, Any], kev_count: int = 0) -> int:
    """Indicative 0-100 risk score from severity counts (+ KEV-listed findings).

    ``weighted = 10*critical + 5*high + 2*medium + 0.5*low + 5*kev`` and
    ``score = round(100 * (1 - exp(-weighted / 50)))``: saturating, monotonic,
    0 for no findings. It is a prioritisation aid, not a compliance measure.
    """
    sev = _severity_counts(counts)
    weighted = sum(_RISK_WEIGHTS[s] * sev[s] for s in SEVERITY_ORDER)
    weighted += _RISK_KEV_WEIGHT * _int(kev_count)
    if weighted <= 0:
        return 0
    return int(round(100.0 * (1.0 - math.exp(-weighted / _RISK_SCALE))))


def kpi_values_from_model(model: Mapping[str, Any]) -> Dict[str, Any]:
    """Derive the :func:`kpi_tiles_html` arguments from the report model.

    * ``criticals``      - ``findings_summary.critical``;
    * ``kev_count``      - findings with ``in_cisa_kev`` true;
    * ``risk_score``     - :func:`compute_risk_score`;
    * ``mttr_days``      - ``lifecycle.metrics.mttr_days`` (None if unmeasured);
    * ``mttr_target_days`` - ``lifecycle.metrics.sla_days.High`` (default 30).

    Returns ``{}`` for a non-mapping model.
    """
    if not isinstance(model, Mapping):
        return {}
    summary = model.get("findings_summary") or {}
    findings = model.get("findings") or []
    if not isinstance(summary, Mapping) or not any(_norm_sev(k) for k in summary.keys()):
        # Fall back to counting the findings list.
        summary = {}
        for f in findings if isinstance(findings, list) else []:
            if isinstance(f, Mapping):
                s = _norm_sev(f.get("severity_normalized")) or _norm_sev(f.get("severity"))
                if s:
                    summary[s] = summary.get(s, 0) + 1
    kev = 0
    for f in findings if isinstance(findings, list) else []:
        if isinstance(f, Mapping) and f.get("in_cisa_kev") is True:
            kev += 1
    sev = _severity_counts(summary)
    lifecycle = model.get("lifecycle") or {}
    metrics = (lifecycle.get("metrics") if isinstance(lifecycle, Mapping) else None) or {}
    mttr = _num(metrics.get("mttr_days")) if isinstance(metrics, Mapping) else None
    sla = (metrics.get("sla_days") if isinstance(metrics, Mapping) else None) or {}
    target = _num(sla.get("High")) if isinstance(sla, Mapping) else None
    return {
        "risk_score": compute_risk_score(sev, kev),
        "criticals": sev["critical"],
        "kev_count": kev,
        "mttr_days": mttr,
        "mttr_target_days": target if target is not None else 30.0,
    }


def _risk_class(score: int) -> str:
    if score >= 70:
        return "crit-color"
    if score >= 40:
        return "high-color"
    if score >= 15:
        return "med-color"
    return "low-color"


def _fmt_days(value: float) -> str:
    return "{:.1f}".format(value).rstrip("0").rstrip(".") if value != int(value) else str(int(value))


def kpi_tiles_html(
    risk_score: Optional[Any] = None,
    criticals: Optional[Any] = None,
    kev_count: Optional[Any] = None,
    mttr_days: Optional[Any] = None,
    mttr_target_days: Optional[Any] = 30,
    t=None,
) -> str:
    """Executive-summary KPI tiles as plain HTML (no script, no SVG).

    Args (all optional; pass :func:`kpi_values_from_model` output as ``**kw``):
        risk_score: 0-100 indicative risk score (clamped).
        criticals: number of critical findings.
        kev_count: findings on the CISA KEV list.
        mttr_days: measured mean time to remediate (days); ``None`` -> "-",
            "not yet measured".
        mttr_target_days: target shown under the MTTR tile.
        t: optional ``t(key, fallback)`` translator.

    Uses the report's existing classes ``.stats-grid``, ``.stat-card``,
    ``.stat-num``, ``.stat-label`` and ``.crit-color/.high-color/.med-color/
    .low-color`` plus a ``kpi-tiles`` hook class and a small inline-styled
    sub-line in ``var(--muted)``. Returns ``''`` when every value is ``None``.
    """
    if risk_score is None and criticals is None and kev_count is None and mttr_days is None:
        return ""

    sub_style = 'style="font-size:12px;color:var(--muted, #9aa4af);margin-top:4px"'
    tiles: List[str] = []

    def tile(num_html: str, num_cls: str, label: str, sub: str, aria: str) -> str:
        cls = "stat-num" + (" " + num_cls if num_cls else "")
        return (
            '<div class="stat-card kpi-tile" role="group" aria-label="{aria}">'
            '<div class="{cls}">{num}</div>'
            '<div class="stat-label">{label}</div>'
            "{sub}</div>"
        ).format(
            aria=_esc(aria), cls=cls, num=num_html, label=_esc(label),
            sub=('<div class="kpi-sub" {}>{}</div>'.format(sub_style, _esc(sub)) if sub else ""),
        )

    if risk_score is not None:
        n = _num(risk_score)
        score = 0 if n is None or n != n or math.isinf(n) else int(round(max(0.0, min(100.0, n))))
        label = _t(t, "chartx.kpi.risk", "Risk score")
        sub = _t(t, "chartx.kpi.risk_sub", "Indicative, 0–100 (higher is worse)")
        tiles.append(tile(
            '{}<span style="font-size:14px;font-weight:600;color:var(--muted, #9aa4af)">/100</span>'.format(score),
            _risk_class(score), label, sub, "{}: {}/100".format(label, score),
        ))
    if criticals is not None:
        c = _int(criticals)
        label = _t(t, "chartx.kpi.criticals", "Critical findings")
        sub = _t(t, "chartx.kpi.criticals_sub", "Fix first")
        tiles.append(tile(str(c), "crit-color" if c else "low-color", label, sub,
                          "{}: {}".format(label, c)))
    if kev_count is not None:
        k = _int(kev_count)
        label = _t(t, "chartx.kpi.kev", "Known exploited (KEV)")
        sub = _t(t, "chartx.kpi.kev_sub", "On the CISA KEV list")
        tiles.append(tile(str(k), "crit-color" if k else "low-color", label, sub,
                          "{}: {}".format(label, k)))
    # MTTR tile is shown whenever any tile is shown: "not yet measured" is useful.
    label = _t(t, "chartx.kpi.mttr", "Mean time to remediate")
    tgt = _num(mttr_target_days)
    tgt_txt = ""
    if tgt is not None and tgt == tgt and not math.isinf(tgt) and tgt > 0:
        tgt_txt = _fmt(_t(t, "chartx.kpi.mttr_target", "Target: {days} days or less"),
                       days=_fmt_days(tgt))
    m = _num(mttr_days)
    if m is None or m != m or math.isinf(m) or m < 0:
        unmeasured = _t(t, "chartx.kpi.mttr_none", "Not yet measured")
        sub = (unmeasured + " · " + tgt_txt) if tgt_txt else unmeasured
        tiles.append(tile("–", "", label, sub, "{}: {}".format(label, unmeasured)))
    else:
        days_unit = _t(t, "chartx.kpi.days", "days")
        cls = "" if not tgt_txt else ("low-color" if m <= tgt else "high-color")
        num = '{}<span style="font-size:14px;font-weight:600;color:var(--muted, #9aa4af)"> {}</span>'.format(
            _esc(_fmt_days(m)), _esc(days_unit))
        tiles.append(tile(num, cls, label, tgt_txt,
                          "{}: {} {}{}".format(label, _fmt_days(m), days_unit,
                                              (", " + tgt_txt) if tgt_txt else "")))

    return '<div class="stats-grid kpi-tiles">' + "".join(tiles) + "</div>"
