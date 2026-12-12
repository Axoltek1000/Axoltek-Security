# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Live detectors D1-D9 (Milestone 3 Wave D, docs/dev/MILESTONE3-WAVE-DE-CONTRACT.md 3.7 / 5.1-5.3).

They look through imported logs, signed alerts and heartbeats for known attack patterns and hand what they find to
the war room. They never run anything: a containment plan they propose still needs two people on two enrolled
devices. Detectors are pure functions (``detect(records, alerts, heartbeats, settings, now)``); the runner does the
reading and writing."""

from __future__ import annotations

from typing import Callable, Dict, Tuple

from axoltek.detections.live.base import DETECTORS, FINDING_SCHEMA, SEVERITIES, Finding, Signal
from axoltek.detections.live import cloud, edge, endpoint, identity

#: Detector id -> pure detect function.
DETECTOR_FUNCS: Dict[str, Callable] = {**identity.DETECTORS, **endpoint.DETECTORS, **cloud.DETECTORS,
                                       **edge.DETECTORS}


def _message_keys() -> Tuple[str, ...]:
    from axoltek.detections.live.runner import MESSAGE_KEYS
    return MESSAGE_KEYS


MESSAGE_KEYS: Tuple[str, ...] = _message_keys()

__all__ = ["DETECTORS", "DETECTOR_FUNCS", "FINDING_SCHEMA", "SEVERITIES", "Finding", "Signal", "MESSAGE_KEYS"]
