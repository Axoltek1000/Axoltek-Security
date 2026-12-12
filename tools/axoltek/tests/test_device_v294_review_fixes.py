# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Firmware / platform v2.9.4 review fixes (Bluetooth mode, idle timer, run modes, RPC).

Host-side checks only (the device firmware is not part of this repository). The
acceptance-harness checks are pure: no serial port is opened and nothing reaches hardware.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from axoltek.rf import acceptance_v29 as acc

ROOT = Path(__file__).resolve().parents[3]


# ---- 1. boot-loop guard covers the whole BT-mode boot ------------------------------------


# ---- 2. held BLE stack: Wi-Fi pause undone, refusal really releases ---------------------


# ---- 3. idle timer only counts authenticated HTTP requests ------------------------------


# ---- 4. privacy_mode across a mode restart ----------------------------------------------


# ---- 5. capture items: mode until_capture -----------------------------------------------


def test_acceptance_until_capture_accepts_early_done():
    last = {"outcome": "DONE", "elapsed_ms": 1500, "seq": 4}
    rec = {"type": "nfc", "verdict": "ok", "duration_ms": 1500}
    assert acc.evaluate_run(15000, last, "nfc", rec, mode="until_capture") == []


def test_acceptance_until_capture_nothing_found_needs_full_window():
    last = {"outcome": "NOTHING FOUND", "elapsed_ms": 4000, "seq": 4}
    rec = {"type": "nfc", "verdict": "none", "duration_ms": 4000}
    probs = acc.evaluate_run(15000, last, "nfc", rec, mode="until_capture")
    assert any("less than 95" in p for p in probs)
    last_ok = {"outcome": "NOTHING FOUND", "elapsed_ms": 15000, "seq": 4}
    assert acc.evaluate_run(15000, last_ok, "nfc", rec, mode="until_capture") == []


def test_acceptance_mode_for_knows_until_capture():
    specs = {"menus": [[{"mode": "until_capture", "default_ms": 15000}]]}
    assert acc.mode_for(specs, 0, 0) == "until_capture"
    assert "until_capture" in acc.RUN_MODES


# ---- 6. pending op waits for the STA join -----------------------------------------------


# ---- 7. run_stop cancels a pending mode-restart op --------------------------------------


# ---- 8. parked USB RPC replies carry cmd + id -------------------------------------------


# ---- 9. net_diag RPC pumps ---------------------------------------------------------------

