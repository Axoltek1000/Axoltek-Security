# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""
Axoltek RF, Wireless & Physical Security Package (Domain 13)
============================================================
Provides hardware serial communication with the Axoltek Security Device
(LilyGO T-Embed CC1101 / Plus), the 1-10 Wireless & Physical Security Scoring
Engine, and Dual-Mode (Guided Walkthrough + Model-Routed Manual) LLM assistance.
"""

from axoltek.rf.device_bridge import AxoltekDeviceBridge, get_shared_bridge
from axoltek.rf.wireless_assessor import WirelessPhysicalAssessor
from axoltek.rf.llm_assistant import WirelessLlmAssistant

__all__ = [
    "AxoltekDeviceBridge",
    "get_shared_bridge",
    "WirelessPhysicalAssessor",
    "WirelessLlmAssistant",
]

