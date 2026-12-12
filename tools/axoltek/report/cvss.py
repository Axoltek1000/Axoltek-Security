# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""CVSS v3.1 Base Score Calculator in Python.

Design notes:
  - Computes CVSS v3.1 base score, impact sub-score, exploitability sub-score,
    and severity band directly from the vector string in code.
  - Implements the official FIRST.org CVSS v3.1 specification (§7.1) with
    precision-safe rounding.
"""

from __future__ import annotations

import math
import re
from typing import Dict, Optional, Tuple

AV_METRICS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_METRICS = {"L": 0.77, "H": 0.44}
PR_METRICS_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_METRICS_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
UI_METRICS = {"N": 0.85, "R": 0.62}
CIA_METRICS = {"N": 0.0, "L": 0.22, "H": 0.56}


def cvss_roundup(val: float) -> float:
    """Official CVSS v3.1 RoundUp function to 1 decimal place (FIRST.org §7.4)."""
    int_input = round(val * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def score_to_severity(score: float) -> str:
    """Map a CVSS base score to standard severity string."""
    if score == 0.0:
        return "None"
    elif score < 4.0:
        return "Low"
    elif score < 7.0:
        return "Medium"
    elif score < 9.0:
        return "High"
    else:
        return "Critical"


def parse_vector(vector_str: str) -> Dict[str, str]:
    """Parse a CVSS 3.1 vector string into metric dictionary."""
    clean = vector_str.strip()
    if clean.startswith("CVSS:3.1/"):
        clean = clean[9:]
    elif clean.startswith("CVSS:3.0/"):
        clean = clean[9:]

    parts = clean.split("/")
    metrics = {}
    for part in parts:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k.upper()] = v.upper()
    return metrics


def calculate_cvss31(vector_str: str) -> Tuple[float, str, float, float]:
    """Calculate CVSS v3.1 base score, severity band, impact, and exploitability.

    Returns:
        (base_score, severity, impact_subscore, exploitability_subscore)
    """
    m = parse_vector(vector_str)
    required = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    missing = [k for k in required if k not in m]
    if missing:
        raise ValueError(f"Incomplete CVSS:3.1 vector, missing metrics: {missing}")

    av = AV_METRICS.get(m["AV"])
    ac = AC_METRICS.get(m["AC"])
    s = m["S"]
    scope_changed = (s == "C")

    if scope_changed:
        pr = PR_METRICS_CHANGED.get(m["PR"])
    else:
        pr = PR_METRICS_UNCHANGED.get(m["PR"])

    ui = UI_METRICS.get(m["UI"])
    c = CIA_METRICS.get(m["C"])
    i = CIA_METRICS.get(m["I"])
    a = CIA_METRICS.get(m["A"])

    if None in (av, ac, pr, ui, c, i, a):
        raise ValueError(f"Invalid metric value in vector: {vector_str}")

    # Impact Sub-Score (ISS)
    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))

    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base_score = 0.0
    elif not scope_changed:
        base_score = cvss_roundup(min(impact + exploitability, 10.0))
    else:
        base_score = cvss_roundup(min(1.08 * (impact + exploitability), 10.0))

    severity = score_to_severity(base_score)
    return base_score, severity, round(impact, 2), round(exploitability, 2)


def extract_or_calculate_cvss(raw_cvss: str) -> Tuple[Optional[float], Optional[str], Optional[str]]:
    """Extract score, vector, and severity from freeform CVSS string or calculate it.

    Returns:
        (score, vector_clean, severity)
    """
    clean_lower = (raw_cvss or "").strip().lower()
    if not clean_lower or clean_lower in ("n/a", "not scored", "none", "unknown") or clean_lower.startswith("n/a "):
        return None, None, None

    vec_match = re.search(r"(CVSS:3\.[01]/[A-Z0-9/:]+)", raw_cvss, re.IGNORECASE)
    if vec_match:
        vec = vec_match.group(1).upper()
        try:
            score, severity, _, _ = calculate_cvss31(vec)
            return score, vec, severity
        except Exception:
            pass

    # Fallback to extracting numeric score if present
    num_match = re.search(r"(\d+\.\d+)", raw_cvss)
    if num_match:
        score = float(num_match.group(1))
        return score, None, score_to_severity(score)

    return None, None, None
