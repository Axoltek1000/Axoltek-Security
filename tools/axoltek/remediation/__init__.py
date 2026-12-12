# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek remediation lane (AI-adversary roadmap R-3, R-4, R-5).

  * catalogue  - signed, schema-validated remediation command catalogue
                 (data/remediation-commands.json). argv only, no shell, strict
                 parameter validation, approval binding by SHA-256 of argv.
  * guidance   - catalogue-backed extension of report/remediation_agent.py: the
                 LLM may only reword guidance text, never choose or alter commands.
  * exporters  - REVIEW-BEFORE-RUN exports: Ansible, Intune/GPO, Azure Policy,
                 AWS SCP, WSUS approval lists.
  * tickets    - change tickets for Jira, ServiceNow and TheHive (CSV / JSON).
  * audit      - hash-chained JSONL audit log shared with patch/rings.py.

Nothing in this package executes a command. Execution stays on the existing
Tier-2 human-in-the-loop path.
"""
from .catalogue import (  # noqa: F401
    CatalogueError,
    LoadedCatalogue,
    ParamValidationError,
    RenderedCommand,
    argv_sha256,
    build_approval_request,
    load_catalogue,
    prepare_tier2_execution,
    render_entry,
    sign_catalogue,
    validate_catalogue,
    verify_approval,
)
