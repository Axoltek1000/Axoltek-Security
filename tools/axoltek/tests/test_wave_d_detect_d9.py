# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""D9: the network gate went silent, changed, or a new VPN account was used. Synthetic data only."""

from datetime import timedelta

from axoltek.detections.live import edge
from axoltek.swarm import fixtures_detect as fx

S = fx.settings()
T = fx.BASE


def _by(fs):
    return {f.detection_class: f for f in fs}


def test_scenario_gives_the_three_classes():
    r, a, h = fx.scenario_d9(T)
    by = _by(edge.d9(r, a, h, S, T))
    assert set(by) == {"edge_log_silence", "edge_config_change", "vpn_session_anomaly"}
    assert by["edge_log_silence"].advice_only and by["edge_config_change"].advice_only
    assert by["edge_log_silence"].facts == {"minutes_silent": 45}


def test_new_account_with_a_session_is_two_by_the_family_rule():
    _r, a, _h = fx.scenario_d9(T)
    f = _by(edge.d9([], a, [], S, T))["vpn_session_anomaly"]
    assert f.independent_sources == 2 and f.targets == {"vpn_user": fx.VPN_USER} and not f.advice_only


def test_session_for_another_account_is_not_an_anomaly():
    a = [fx.alert("vpn_account_created", T, detector="opnsense", params={"vpn_user": fx.VPN_USER}),
         fx.alert("vpn_session", T, detector="opnsense", params={"vpn_user": "other@example.com"})]
    assert "vpn_session_anomaly" not in _by(edge.d9([], a, [], S, T))


def test_session_before_the_account_is_not_an_anomaly():
    a = [fx.alert("vpn_session", T, detector="opnsense", params={"vpn_user": fx.VPN_USER}),
         fx.alert("vpn_account_created", T + timedelta(minutes=5), detector="opnsense",
                  params={"vpn_user": fx.VPN_USER})]
    assert "vpn_session_anomaly" not in _by(edge.d9([], a, [], S, T))


def test_quiet_gate_within_the_threshold_is_fine():
    h = [fx.sensor("edge_heartbeat", "gw-01", T - timedelta(minutes=10))]
    assert edge.d9([], [], h, S, T) == []


def test_threshold_follows_the_setting():
    h = [fx.sensor("edge_heartbeat", "gw-01", T - timedelta(minutes=45))]
    assert edge.d9([], [], h, fx.settings(thresholds={"d9_silent_min": 60}), T) == []


def test_invalid_vpn_user_is_dropped():
    a = [fx.alert("vpn_account_created", T, params={"vpn_user": "bad user;rm -rf"}),
         fx.alert("vpn_session", T + timedelta(minutes=1), params={"vpn_user": "bad user;rm -rf"})]
    assert edge.d9([], a, [], S, T) == []
