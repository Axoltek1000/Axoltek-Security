# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""D3: a device-code sign-in for a user who never used one (code phishing). Synthetic data only."""

from datetime import timedelta

from axoltek.detections.live import identity
from axoltek.swarm import fixtures_detect as fx

S = fx.settings()
T = fx.BASE


def test_first_device_code_signin_with_activity_has_two_sources():
    r, _a, _h = fx.scenario_d3(T)
    (f,) = identity.d3(r, [], [], S, T)
    d = f.to_dict()
    assert d["detection_class"] == "device_code_phish" and d["independent_sources"] == 2
    assert d["facts"] == {"baseline_days": 30} and d["targets"] == {"user": fx.USER}


def test_transfer_method_also_counts():
    (f,) = identity.d3([fx.signin(T, OriginalTransferMethod="deviceCodeFlow")], [], [], S, T)
    assert f.independent_sources == 1


def test_user_with_a_device_code_history_is_not_reported_again():
    r = [fx.signin(T - timedelta(days=10), AuthenticationProtocol="deviceCode"),
         fx.signin(T, AuthenticationProtocol="deviceCode")]
    (f,) = identity.d3(r, [], [], S, T)          # only the first one (no history before it)
    assert f.signals[0].count == 1


def test_history_older_than_the_baseline_does_not_protect():
    r = [fx.signin(T - timedelta(days=40), AuthenticationProtocol="deviceCode"),
         fx.signin(T, AuthenticationProtocol="deviceCode")]
    (f,) = identity.d3(r, [], [], S, T)
    assert f.signals[0].count == 2


def test_normal_signin_is_not_reported():
    assert identity.d3([fx.signin(T, AuthenticationProtocol="none")], [], [], S, T) == []


def test_failed_device_code_is_not_reported():
    assert identity.d3([fx.signin(T, ok=False, AuthenticationProtocol="deviceCode")], [], [], S, T) == []


def test_activity_after_60_minutes_does_not_count():
    r = [fx.signin(T, ip=fx.ATTACKER_IP, AuthenticationProtocol="deviceCode"),
         fx.ual(T + timedelta(minutes=61), "MailItemsAccessed", ip=fx.ATTACKER_IP)]
    (f,) = identity.d3(r, [], [], S, T)
    assert f.independent_sources == 1


def test_activity_from_another_address_does_not_count():
    r = [fx.signin(T, ip=fx.ATTACKER_IP, AuthenticationProtocol="deviceCode"),
         fx.ual(T + timedelta(minutes=5), "MailItemsAccessed", ip=fx.HOME_IP)]
    (f,) = identity.d3(r, [], [], S, T)
    assert f.independent_sources == 1
