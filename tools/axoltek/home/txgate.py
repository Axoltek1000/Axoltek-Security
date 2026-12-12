# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Host model of the device class-aware transmit gate and pairing-gate (4.1 / 4.3).

This matches the device's transmit rules (same class tables, same check order, same reason
prefixes; the device firmware is proprietary, unpublished and not covered by the Apache License 2.0).
tests/test_home_a0_gate.py runs the cross-cutting heat-class matrix and the pairing refusal list against this model.
The GUI and future PC-side paths (scenes, schedules, MQTT / HA) call the same rules before they
ask the device to send, so the PC never offers what the device would refuse.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

BANNED_CLASSES = ("security", "life_safety", "access", "alarm", "garage", "gate", "vehicle", "lock")
HEAT_CLASSES = ("heater", "gas_fire", "electric_blanket", "cooking", "kettle", "clothes_dryer", "iron")
LIMIT_CLASSES = ("water_heater", "ev_charger", "pump")
PROFILE_CLASSES = (
    "climate", "heater", "gas_fire", "electric_blanket", "cooking", "kettle", "clothes_dryer", "iron",
    "water_heater", "ev_charger", "pump", "ventilation", "fan", "purifier", "dehumidifier", "tv", "av",
    "projector", "stb", "light", "blind", "socket", "vacuum", "camera", "toy", "doorbell", "sensor", "other",
)
PAIR_ALLOWED = ("climate", "fan", "light", "socket", "blind", "doorbell")

ORIGINS = ("physical", "gui_typed", "voice", "scene", "schedule", "lan", "mqtt", "ha", "web_remote", "repeater")
AMEND_ORIGINS = ("schedule", "lan", "mqtt", "ha", "web_remote", "repeater")
ATTENDED_PHYSICAL_ORIGINS = ("physical", "voice", "scene")
TRANSPORTS = ("ir", "subghz", "nrf24", "ble", "lan")
CODE_KINDS = ("other", "discrete_on", "discrete_off", "toggle")

# Build switches (firmware -D flags). A0 defaults: OD-1 / OD-2 "not for now", G-PAIR is Wave B.
DEFAULT_BUILD = {"unattended": False, "armed_session": False, "pairing": False}


@dataclass
class TxRequest:
    transport: str = "ir"
    freq_mhz: float = 0.0
    cls: str = ""
    powers: str = ""
    code_kind: str = "other"
    off_verified: bool = False
    power_on: bool = False
    origin: str = "physical"
    physical_confirm: bool = False
    typed_confirm: bool = False
    lan_private: bool = False


def is_heat_request(r: TxRequest) -> bool:
    return r.cls in HEAT_CLASSES or (r.cls == "socket" and r.powers in HEAT_CLASSES)


def amend_compiled(origin: str, build: Optional[dict] = None) -> bool:
    b = dict(DEFAULT_BUILD, **(build or {}))
    if origin == "repeater":
        return bool(b["armed_session"])
    return bool(b["unattended"])


def policy(r: TxRequest, amend_enabled: bool = False, build: Optional[dict] = None) -> Optional[str]:
    """None = allowed by policy (the device radio checks still follow), else the reason."""
    c = r.cls or ""
    if r.origin not in ORIGINS:
        return "origin_unknown"
    if c and c in BANNED_CLASSES:
        return "class_banned: security / access classes never transmit"
    if c and c not in PROFILE_CLASSES:
        return "class_unknown: not an appliance class"
    if r.powers and r.powers in BANNED_CLASSES:
        return "class_banned: security / access classes never transmit"
    physical_page = r.origin == "physical" and r.physical_confirm
    if is_heat_request(r) and not physical_page:
        if r.code_kind != "discrete_off":
            return "heat_off_only: only a verified discrete OFF code"
        if not r.off_verified:
            return "heat_off_only: OFF code not verified on the appliance"
        if r.power_on:
            return "heat_off_only: heaters are never switched on remotely"
    if c and c in LIMIT_CLASSES and not physical_page:
        return "limit_class: physical press on the appliance page only"
    if r.origin in AMEND_ORIGINS and not (amend_compiled(r.origin, build) and amend_enabled):
        return "unattended_disabled: press-to-send only (project decision OD-1)"
    if r.origin in ATTENDED_PHYSICAL_ORIGINS and not r.physical_confirm:
        return "physical_confirm_required"
    if r.origin == "gui_typed" and not r.typed_confirm:
        return "typed_confirm_required"
    if r.transport == "lan" and not r.lan_private:
        return "lan_not_private: RFC1918 targets only"
    return None


def pair_gate(cls: str, remote_classified_security: bool = False, feature_enabled: bool = False,
              warning_shown: bool = False, typed_confirm: bool = False, pair_button_pressed: bool = False,
              build: Optional[dict] = None) -> Optional[str]:
    """G-PAIR: None = the pairing may proceed, else the refusal reason."""
    b = dict(DEFAULT_BUILD, **(build or {}))
    if cls in BANNED_CLASSES:
        return "pair_refused: never pair to a gate, garage door, alarm, lock or car"
    if cls not in PAIR_ALLOWED:
        return "pair_refused: class not allowed to pair"
    if remote_classified_security:
        return "pair_refused: the receiver's remote was classified as security"
    if not (b["pairing"] and feature_enabled):
        return "pair_disabled: pairing is not enabled in this build"
    if not warning_shown:
        return "pair_warning_required"
    if not typed_confirm:
        return "typed_confirm_required"
    if not pair_button_pressed:
        return "pair_button_required: press PROG / learn on the appliance"
    return None


PAIR_WARNING = "Never pair Axoltek to a gate, garage door, alarm or car."
