# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Finding lifecycle (roadmap R-1, requirement row 8).

Persists the shared contract ``<engagement>/lifecycle/triage.json`` and computes the
remediation metrics (MTTR, SLA compliance, open age) that the report's trend dashboard
(Rep-4) and AI-Adversary Readiness section (Rep-1) consume. Import from
``axoltek.lifecycle.store``; the package itself stays import-light so
``python -m axoltek.lifecycle.store`` runs cleanly.
"""
