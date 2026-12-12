# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek governance helpers (AI-adversary roadmap G-1..G-5, G-4 crosswalk).

Data-only helpers: control-catalogue loading, the AI-governance crosswalk and the
admin-pack template index. Nothing here touches the network or a live system.
Compliance output is an alignment indicator, not certification.
"""

from axoltek.governance.crosswalk import (
    AI_STANDARDS,
    ALIGNMENT_LABEL,
    build_ai_compliance_rows,
    controls_for_check,
    controls_for_counter,
    extend_compliance_rows,
    load_catalogues,
    load_crosswalk,
    validate_crosswalk,
)

__all__ = [
    "AI_STANDARDS",
    "ALIGNMENT_LABEL",
    "build_ai_compliance_rows",
    "controls_for_check",
    "controls_for_counter",
    "extend_compliance_rows",
    "load_catalogues",
    "load_crosswalk",
    "validate_crosswalk",
]
