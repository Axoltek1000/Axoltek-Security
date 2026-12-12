# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Shared safety classifiers used by every automation lane (never-auto-touch asset class)."""

from axoltek.safety.never_touch import (  # noqa: F401
    NEVER_TOUCH_CLASSES,
    classify,
    classify_location,
    is_never_touch,
    location_host,
    never_touch_flagged,
)
