# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Egress posture test (AI-adversary roadmap S-6, Tier 2, task T2-EGRESS-POSTURE-01).

Benign by construction: by default it only RESOLVES org-owned canary names (one per
destination category: webhook, OAST, tunnel, paste, file-share, LLM API) and records whether
the DNS/egress filter blocked them. An optional TCP connect to an org-owned canary endpoint on
443 sends no application data. Third-party category domains are never connected to; resolving
them is a separate explicit opt-in. Every run needs an approval record carrying a SOC
deconfliction ticket id.
"""

from axoltek.egress.posture import run_posture  # noqa: F401
