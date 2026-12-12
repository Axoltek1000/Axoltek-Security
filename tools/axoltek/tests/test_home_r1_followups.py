# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""R1 follow-ups from live testing: RAW library repeats and the WHICH ONE? reaction allowance."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


def raw_frames(edges_us: list[int], climate: bool) -> int:
    """Host mirror of hrLibRawFrames."""
    if climate or not edges_us:
        return 1
    return 2 if sum(edges_us) < 90000 else 1


def test_raw_policy_mirror():
    nec_like = [9000, 4500] + [560, 560] * 32 + [560]
    assert raw_frames(nec_like, False) == 2
    assert raw_frames(nec_like, True) == 1
    ac_like = [3500, 1750] + [430, 1300] * 140 + [430]
    assert raw_frames(ac_like, False) == 1


