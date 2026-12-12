# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek Continuous Re-Assessment and Baseline Drift Engine.

Design notes:
  - Generates headless re-run definitions across OS schedulers.
  - Implements DOM-12 retest verification (VERIFIED_FIXED vs NOT_RETESTED).
  - Evaluates attack surface drift across engagements.
"""

from axoltek.drift.comparator import compare_engagements, save_delta_json
from axoltek.drift.scheduler import (
    generate_crontab,
    generate_kev_delta_rescan_trigger,
    generate_launchd_plist,
    generate_systemd_timer,
    generate_task_scheduler_xml,
)

__all__ = [
    "generate_task_scheduler_xml",
    "generate_systemd_timer",
    "generate_crontab",
    "generate_launchd_plist",
    "generate_kev_delta_rescan_trigger",
    "compare_engagements",
    "save_delta_json",
]

