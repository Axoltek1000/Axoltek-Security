# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""D4: sign-in check changed, then a new device (or a burst of prompts accepted). Synthetic data only."""

from datetime import timedelta

from axoltek.detections.live import identity
from axoltek.swarm import fixtures_detect as fx

S = fx.settings()
T = fx.BASE


def test_change_then_new_device_has_two_sources():
    r, _a, _h = fx.scenario_d4(T)
    (f,) = identity.d4(r, [], [], S, T)
    d = f.to_dict()
    assert d["detection_class"] == "mfa_reset_new_device" and d["independent_sources"] == 2
    assert d["facts"] == {"pattern": "reset_then_new_device", "hours": 2}
    assert d["targets"] == {"user": fx.USER}             # the affected user, not the admin who acted


def test_known_device_after_change_is_not_reported():
    r = [fx.signin(T - timedelta(days=5), DeviceId="dev-home", Asn=64496),
         fx.ual(T, "User registered security info", fx.USER, Workload="AzureActiveDirectory"),
         fx.signin(T + timedelta(hours=2), DeviceId="dev-home", Asn=64496)]
    assert identity.d4(r, [], [], S, T) == []


def test_new_device_after_the_window_is_not_reported():
    r, _a, _h = fx.scenario_d4(T)
    r[-1] = fx.signin(T + timedelta(hours=25), ip=fx.ATTACKER_IP, DeviceId="dev-new", Asn=64511)
    assert identity.d4(r, [], [], S, T) == []


def test_burst_then_accept_is_one_source():
    r, _a, _h = fx.scenario_d4_burst(T)
    (f,) = identity.d4(r, [], [], S, T)
    assert f.facts["pattern"] == "burst_then_accept" and f.independent_sources == 1


def test_burst_plus_signed_alert_is_two_sources():
    r, _a, _h = fx.scenario_d4_burst(T)
    al = fx.alert("mfa_reset_new_device", T + timedelta(minutes=5), targets={"user": fx.USER})
    (f,) = identity.d4(r, [al], [], S, T)
    assert f.independent_sources == 2


def test_short_burst_is_not_reported():
    r = [fx.signin(T + timedelta(seconds=i), ok=False, code=500121) for i in range(4)] + \
        [fx.signin(T + timedelta(minutes=1))]
    assert identity.d4(r, [], [], S, T) == []


def test_other_failure_codes_do_not_count():
    r = [fx.signin(T + timedelta(seconds=i), ok=False, code=50126) for i in range(8)] + \
        [fx.signin(T + timedelta(minutes=1))]
    assert identity.d4(r, [], [], S, T) == []


def test_method_ids_only_from_a_signed_alert():
    r, _a, _h = fx.scenario_d4(T)
    al = fx.alert("mfa_reset_new_device", T + timedelta(hours=3), targets={"user": fx.USER},
                  params={"method_ids": ["m-attacker-1"], "added_since": fx.iso(T)})
    (f,) = identity.d4(r, [al], [], S, T)
    assert f.to_dict()["targets"]["method_ids"] == ["m-attacker-1"] and f.targets["added_since"] == fx.iso(T)


def test_alert_with_bad_method_ids_adds_no_target():
    r, _a, _h = fx.scenario_d4(T)
    al = fx.alert("mfa_reset_new_device", T, targets={"user": fx.USER}, params={"method_ids": ["../../etc"]})
    (f,) = identity.d4(r, [al], [], S, T)
    assert "method_ids" not in f.targets
