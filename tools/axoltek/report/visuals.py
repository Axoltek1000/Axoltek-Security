# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Report visuals glue: builds every rich visual for the HTML reports from the report MODEL only.

Each builder (``charts_extra``, ``diagrams``, ``exposure_map``) is pure, offline and escapes its own input. This
module only picks the right part of the model for each one, wraps every call so that a failing visual becomes an
empty string (the template then hides that section), and translates through the report translator.

Nothing here reads engagement files: the only file read is the bundled offline geo seed
(``data/intel-cache/geoip_db.json``) used to place internet-facing addresses that have no coordinates.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional

Translator = Optional[Callable[[str, str], str]]

#: Every key :func:`visual_context` returns (all strings; '' means "not shown").
VISUAL_KEYS = (
    "kpi_tiles_html", "severity_donut_svg", "attack_path_svg", "exposure_map_svg", "exposure_table_html",
    "maturity_heatmap_svg", "asset_bars_svg", "roadmap_svg", "defence_flow_svg",
)

# The three builders each ask for their own severity / risk label keys; they all mean the same five words, so the
# report answers them from one shared set (viz.sev.*) and translators only maintain one copy.
_SEV_ALIAS_RE = re.compile(r"^(?:diag\.sev|chartx\.sev|exmap\.risk)\.(critical|high|medium|low|info)$")


def viz_translator(t: Translator) -> Callable[[str, str], str]:
    """Wrap the report translator ``t(key, default)`` for the visual builders (shared severity words)."""

    def tr(key: str, default: str = "") -> str:
        if not callable(t):
            return default
        m = _SEV_ALIAS_RE.match(key or "")
        if m:
            key = "viz.sev." + m.group(1)
        try:
            out = t(key, default)
        except Exception:
            return default
        # The catalog translator answers an unknown key with the key itself: use the builder's English instead.
        return default if (not out or out == key) else out

    return tr


def _safe(fn: Callable[[], str]) -> str:
    try:
        out = fn()
        return out if isinstance(out, str) else ""
    except Exception:
        return ""


def _findings(model: Dict[str, Any]) -> List[Dict[str, Any]]:
    f = (model or {}).get("findings")
    return [x for x in f if isinstance(x, dict)] if isinstance(f, list) else []


def _today(model: Dict[str, Any]) -> Optional[str]:
    """The model's own generation date (never the system clock), so a re-render is reproducible."""
    g = (model or {}).get("generated_at")
    return g[:10] if isinstance(g, str) and len(g) >= 10 else None


def kpi_and_donut(model: Dict[str, Any], t: Translator = None) -> Dict[str, str]:
    """Executive KPI tiles + severity donut (posture, remediation and audience variants)."""
    from axoltek.report import charts_extra as CX
    tr = viz_translator(t)
    model = model if isinstance(model, dict) else {}
    if not model.get("findings_summary") and not _findings(model):
        return {"kpi_tiles_html": "", "severity_donut_svg": ""}   # nothing was assessed: no zero-filled tiles
    return {
        "kpi_tiles_html": _safe(lambda: CX.kpi_tiles_html(t=tr, **CX.kpi_values_from_model(model or {}))),
        "severity_donut_svg": _safe(lambda: CX.severity_donut_svg((model or {}).get("findings_summary") or {}, t=tr)),
    }


def roadmap(model: Dict[str, Any], t: Translator = None) -> str:
    from axoltek.report.diagrams import remediation_roadmap_svg
    return _safe(lambda: remediation_roadmap_svg(_findings(model), t=viz_translator(t), today=_today(model)))


def asset_bars(model: Dict[str, Any], t: Translator = None) -> str:
    from axoltek.report.charts_extra import findings_by_asset_bar_svg
    return _safe(lambda: findings_by_asset_bar_svg(_findings(model), t=viz_translator(t)))


def maturity_heatmap(compliance_rows: Optional[Iterable[Dict[str, Any]]], t: Translator = None) -> str:
    from axoltek.report import charts_extra as CX

    def build() -> str:
        rows = list(compliance_rows or [])
        if not rows:
            return ""
        mx, fw = CX.heatmap_matrix_from_compliance_rows(rows)
        return CX.maturity_framework_heatmap_svg(mx, fw, t=viz_translator(t))

    return _safe(build)


def exposure(model: Dict[str, Any], t: Translator = None, resolver: Any = None) -> Dict[str, str]:
    """Exposure world map + per-country table. Empty strings when the model has no located exposure."""
    from axoltek.report import exposure_map as EM
    tr = viz_translator(t)
    try:
        res = resolver if resolver is not None else EM.load_offline_resolver()
    except Exception:
        res = None
    try:
        points = EM.collect_exposure_points(model or {}, resolver=res)
    except Exception:
        points = []
    svg = _safe(lambda: EM.exposure_world_map_svg(points, t=tr)) if points else ""
    # The table is the screen-reader / print companion of the map, so it is shown only with the map.
    table = _safe(lambda: EM.exposure_country_table_html(points, t=tr)) if svg else ""
    return {"exposure_map_svg": svg, "exposure_table_html": table}


def visual_context(model: Dict[str, Any], t: Translator = None,
                   compliance_rows: Optional[Iterable[Dict[str, Any]]] = None,
                   resolver: Any = None) -> Dict[str, str]:
    """All new visuals for the posture report, keyed by :data:`VISUAL_KEYS`. Never raises."""
    from axoltek.report.diagrams import attack_path_svg, defence_flow_svg
    model = model if isinstance(model, dict) else {}
    tr = viz_translator(t)
    out: Dict[str, str] = {k: "" for k in VISUAL_KEYS}
    out.update(kpi_and_donut(model, t))
    # Normalised severities so the attack-path colours/labels agree with the tiles, donut and register.
    sev_map = {str(f.get("id")): (f.get("severity_normalized") or f.get("severity"))
               for f in _findings(model) if f.get("id") is not None and (f.get("severity_normalized") or f.get("severity"))}
    out["attack_path_svg"] = _safe(lambda: attack_path_svg(model.get("attack_graph") or {}, t=tr, severities=sev_map))
    out.update(exposure(model, t, resolver=resolver))
    out["maturity_heatmap_svg"] = maturity_heatmap(compliance_rows, t)
    out["asset_bars_svg"] = asset_bars(model, t)
    out["roadmap_svg"] = roadmap(model, t)
    out["defence_flow_svg"] = _safe(lambda: defence_flow_svg(model.get("ai_readiness") or {}, t=tr))
    return out
