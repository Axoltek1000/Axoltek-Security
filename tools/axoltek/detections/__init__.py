# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek Detection-as-Code and Remediation Engine.

Design notes:
  - Generates portable Sigma rules for every confirmed finding.
  - Transpiles rules to Microsoft Sentinel KQL and Splunk SPL.
  - Synthesizes REVIEW-BEFORE-RUN remediation scripts.
"""

from axoltek.detections.remediation import generate_remediation_script
from axoltek.detections.sigma import generate_sigma_rule
from axoltek.detections.transpiler import transpile_to_kql, transpile_to_spl

__all__ = [
    "generate_sigma_rule",
    "transpile_to_kql",
    "transpile_to_spl",
    "generate_remediation_script",
]

