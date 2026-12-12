# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Smart Home Assist A0: class-aware transmit gate (design 3.18) cross-cutting tests (design 6).

* G-HEAT matrix: every G-HEAT class (and a socket powering one) x every path.
* G-PAIR refusal list.
* The host model (axoltek.home.txgate) and the firmware header (features/tx-gate.h) use the same
  class tables and the same check order.
* Static gate-caller audit: every TX primitive in firmware src/** sits in a function that calls
  txGate( before it (allowlist with reasons); txGateReason( is only called inside txGate().
* Unattended (OD-1) and armed-session (OD-2) paths are compiled out.

Pure: nothing is flashed, no serial port is opened.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from axoltek.home import txgate as g

ROOT = Path(__file__).resolve().parents[3]

HEAT_TARGETS = [(c, "") for c in g.HEAT_CLASSES] + [("socket", "heater")]
# Paths of the cross-cutting matrix -> the gate origin they use.
PATHS = {
    "scene": "scene", "schedule": "schedule", "voice": "voice", "mqtt": "mqtt", "ha": "ha",
    "net19": "lan", "lan_rpc": "gui_typed", "web_remote": "web_remote", "ir_repeater": "repeater",
}
# The sweep path has no G-HEAT table at all (IR07): see test_sweep_table_has_no_heat_class.
# Paths that exist in the A0 build (attended, non-physical): the rest are AMEND, compiled out.
A0_PATHS = {"scene", "voice", "lan_rpc"}


def _req(cls, powers, kind, verified, power_on, origin):
    return g.TxRequest(transport="ir", cls=cls, powers=powers, code_kind=kind, off_verified=verified,
                       power_on=power_on, origin=origin, physical_confirm=origin in ("scene", "voice", "physical"),
                       typed_confirm=origin == "gui_typed")


# ============================================================================ G-HEAT matrix
@pytest.mark.parametrize("cls,powers", HEAT_TARGETS)
@pytest.mark.parametrize("path", sorted(PATHS))
def test_g_heat_matrix(cls, powers, path):
    origin = PATHS[path]
    # an ON request is refused
    assert g.policy(_req(cls, powers, "discrete_on", False, True, origin)) is not None
    # a toggle code is refused
    assert g.policy(_req(cls, powers, "toggle", False, False, origin)) is not None
    # a discrete OFF without off_verified is refused
    assert g.policy(_req(cls, powers, "discrete_off", False, False, origin)) is not None
    # a verified discrete OFF is accepted only on non-physical paths that exist in the build
    verdict = g.policy(_req(cls, powers, "discrete_off", True, False, origin))
    if path in A0_PATHS:
        assert verdict is None, (path, verdict)
    else:
        assert verdict and verdict.startswith("unattended_disabled"), (path, verdict)


@pytest.mark.parametrize("cls,powers", HEAT_TARGETS)
@pytest.mark.parametrize("kind", ["discrete_on", "toggle", "discrete_off", "other"])
def test_g_heat_physical_press_on_appliance_page_accepts_on_and_toggle(cls, powers, kind):
    r = g.TxRequest(cls=cls, powers=powers, code_kind=kind, power_on=kind == "discrete_on",
                    origin="physical", physical_confirm=True)
    assert g.policy(r) is None
    # ... but never without the press itself
    r.physical_confirm = False
    assert g.policy(r) is not None


def test_limit_classes_physical_only_and_banned_classes_never():
    for c in g.LIMIT_CLASSES:
        assert g.policy(g.TxRequest(cls=c, origin="physical", physical_confirm=True)) is None
        for o in ("gui_typed", "voice", "scene"):
            r = g.TxRequest(cls=c, origin=o, physical_confirm=True, typed_confirm=True,
                            code_kind="discrete_off", off_verified=True)
            assert g.policy(r).startswith("limit_class")
    for c in g.BANNED_CLASSES:
        for o in g.ORIGINS:
            for t in g.TRANSPORTS:
                r = g.TxRequest(transport=t, cls=c, origin=o, physical_confirm=True, typed_confirm=True,
                                lan_private=True)
                assert g.policy(r, amend_enabled=True,
                                build={"unattended": True, "armed_session": True}).startswith("class_banned")
    assert g.policy(g.TxRequest(cls="socket", powers="garage", physical_confirm=True)).startswith("class_banned")
    assert g.policy(g.TxRequest(cls="spaceship", physical_confirm=True)).startswith("class_unknown")


def test_amend_origins_compiled_out_by_default_and_attended_rules():
    for o in g.AMEND_ORIGINS:
        r = g.TxRequest(origin=o, physical_confirm=True, typed_confirm=True)
        assert g.policy(r).startswith("unattended_disabled")
        assert g.policy(r, amend_enabled=True).startswith("unattended_disabled")   # not compiled in
    assert g.policy(g.TxRequest(origin="physical", physical_confirm=False)) == "physical_confirm_required"
    assert g.policy(g.TxRequest(origin="gui_typed", typed_confirm=False)) == "typed_confirm_required"
    assert g.policy(g.TxRequest(origin="gui_typed", typed_confirm=True)) is None
    assert g.policy(g.TxRequest(transport="lan", origin="physical", physical_confirm=True)).startswith("lan_not_private")


# ============================================================================ G-PAIR
@pytest.mark.parametrize("cls", ["access", "alarm", "garage", "gate", "vehicle", "lock", "life_safety"])
def test_pairing_refused_for_security_classes(cls):
    on = {"unattended": False, "armed_session": False, "pairing": True}
    out = g.pair_gate(cls, False, True, True, True, True, build=on)
    assert out and out.startswith("pair_refused")


def test_pairing_rules():
    on = {"pairing": True}
    # receiver whose remote was classified security
    assert g.pair_gate("blind", True, True, True, True, True, build=on).startswith("pair_refused")
    # A0 build: pairing compiled out
    assert g.pair_gate("blind", False, True, True, True, True).startswith("pair_disabled")
    # warning screen must be shown before an allowed pairing
    assert g.pair_gate("blind", False, True, False, True, True, build=on) == "pair_warning_required"
    assert g.pair_gate("fan", False, True, True, False, True, build=on) == "typed_confirm_required"
    assert g.pair_gate("light", False, True, True, True, False, build=on).startswith("pair_button_required")
    for c in g.PAIR_ALLOWED:
        assert g.pair_gate(c, False, True, True, True, True, build=on) is None
    assert g.pair_gate("tv", False, True, True, True, True, build=on).startswith("pair_refused")
    assert "garage" in g.PAIR_WARNING and "alarm" in g.PAIR_WARNING


def test_each_pairing_writes_a_log_row_and_a_report_row(tmp_path):
    from axoltek.home import report_log
    report_log.append_row(tmp_path, "home_pairing", {"class": "blind", "method": "somfy_prog"})
    sec = report_log.load_section(tmp_path)
    assert len(sec["home_pairings"]) == 1
    assert any(f["type"] == "home_pairings" for f in sec["findings"])


# ============================================================================ static caller audit
PRIMITIVES = [
    r"\baxo_rmt_tx_begin\s*\(", r"\baxo_rmt_tx_send\s*\(", r"\birSendPress\s*\(",
    r"ccWriteStrobe\s*\(\s*CC1101_STX\s*\)", r"\bCC1101_STX\b(?!\s+0x)",
    r"W_TX_PAYLOAD|nrfWritePayload\s*\(",                         # nRF24 transmit
    r"\bstartAdvertising\s*\(|BLEAdvertising|->writeValue\s*\(",  # BLE advertising / GATT write
    r"\.POST\s*\(|\.PUT\s*\(|\bbeginPacket\s*\(",                  # LAN commands
]
# file::function -> why it may hold a primitive without calling txGate( itself.
ALLOWLIST = {
    "radios.h::irSendPress": "one press on an RMT channel that transmitIrFrame / runUniversalRemoteSweep "
                             "opened after txGate(); irSendPress( calls are audited like any primitive",
    "ir_rmt.cpp::axo_rmt_ir_selftest": "opens and closes the IR RMT TX channel; sends nothing",
    "ir_rmt.cpp::axo_rmt_tx_begin": "the primitive itself",
    "ir_rmt.cpp::axo_rmt_tx_send": "the primitive itself",
    "canary-watch-events.cpp::*": "signed alert webhook to the user's alert service (not an appliance command)",
    "canary-watch-net.cpp::*": "LAN tripwire DNS canary probes (not an appliance command)",
}

_STRIP = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*.*?\*/', re.S)


