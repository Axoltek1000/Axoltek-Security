# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Axoltek patch-posture collection (roadmap #8).

Local OS / application patch-currency detection for the scanner host, plus
helpers to turn the result into report findings. This answers "what OS patches
am I missing" without needing a credentialed external scanner.
"""
from .os_patch import collect_patch_posture, patch_posture_findings, write_patch_findings  # noqa: F401
from .device_fingerprint import fingerprint_inventory, write_device_findings  # noqa: F401
from .exposure_rules import analyze_inventory, write_exposure_findings  # noqa: F401
