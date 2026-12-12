# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Benign telemetry replay (AI-adversary roadmap D-7, Tier 3, task T3-TELEMETRY-REPLAY-01).

Detection validation without exploitation: a plan of clearly labelled, harmless actions whose
telemetry should fire the detections (D-1 agentic Sigma rules), plus SIEM alert-id recording and
a verified cleanup post-check. Generators and plans only: the actions run through the existing
Tier-3 approval flow, by a human, never from this package and never from LLM output.
"""

from axoltek.replay.plan import build_plan  # noqa: F401
