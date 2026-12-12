# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek Report v2 & Compliance Crosswalk Engine (Phase P2).

Exports:
  - Deterministic facts core model generator (build_report_model, save_report_model)
  - Mathematical CVSS v3.1 calculator (calculate_cvss31, extract_or_calculate_cvss)
  - Typed AI narrative blocks and citation validator (validate_and_sanitize_ai_sections)
  - Unified Jinja2 report renderer (render_html_report, render_markdown_report, build_report_v2)
  - Auditor evidence pack & SHA-256 integrity re-checker (build_auditor_pack_zip, reverify_evidence_manifest)
"""

from axoltek.report.cvss import (
    calculate_cvss31,
    extract_or_calculate_cvss,
    score_to_severity,
)

from axoltek.report.model import (
    build_report_model,
    save_report_model,
    calculate_domain_maturity,
    parse_finding_markdown,
)

from axoltek.report.ai_sections import (
    validate_block,
    validate_and_sanitize_ai_sections,
    save_ai_sections,
)

from axoltek.report.renderer import (
    render_html_report,
    render_markdown_report,
    build_report_v2,
)

from axoltek.report.auditor_pack import (
    build_control_index,
    reverify_evidence_manifest,
    build_auditor_pack_zip,
)

__all__ = [
    # CVSS
    "calculate_cvss31",
    "extract_or_calculate_cvss",
    "score_to_severity",
    # Model
    "build_report_model",
    "save_report_model",
    "calculate_domain_maturity",
    "parse_finding_markdown",
    # AI Sections
    "validate_block",
    "validate_and_sanitize_ai_sections",
    "save_ai_sections",
    # Renderer
    "render_html_report",
    "render_markdown_report",
    "build_report_v2",
    # Auditor Pack
    "build_control_index",
    "reverify_evidence_manifest",
    "build_auditor_pack_zip",
]

