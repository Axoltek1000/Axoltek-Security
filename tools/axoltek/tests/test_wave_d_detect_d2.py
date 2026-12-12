# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""D2: one sign-in session used from two networks (copied session token). Synthetic data only."""

from datetime import timedelta

from axoltek.detections.live import identity
from axoltek.swarm import fixtures_detect as fx

S = fx.settings()
T = fx.BASE


def test_session_reuse_with_mail_access_has_two_sources():
    r, _a, _h = fx.scenario_d2(T)
    (f,) = identity.d2(r, [], [], S, T)
    d = f.to_dict()
    assert d["detection_class"] == "token_replay" and d["independent_sources"] == 2
    assert d["facts"] == {"asns": 2, "minutes": 20} and d["targets"] == {"user": fx.USER}


def test_session_reuse_without_mail_is_one_source_only():
    r, _a, _h = fx.scenario_d2(T)
    (f,) = identity.d2(r[:2], [], [], S, T)
    assert f.independent_sources == 1


def test_signed_alert_adds_an_independent_source():
    r, _a, _h = fx.scenario_d2(T)
    al = fx.alert("token_replay", T + timedelta(minutes=30), targets={"user": fx.USER})
    (f,) = identity.d2(r[:2], [al], [], S, T)
    assert f.independent_sources == 2


def test_alert_of_another_class_is_not_a_source():
    r, _a, _h = fx.scenario_d2(T)
    al = fx.alert("device_code_phish", T, targets={"user": fx.USER})
    (f,) = identity.d2(r[:2], [al], [], S, T)
    assert f.independent_sources == 1


def test_all_interactive_is_not_reuse():
    r = [fx.signin(T, SessionId="s", Asn=1, IsInteractive=True),
         fx.signin(T + timedelta(minutes=5), ip=fx.ATTACKER_IP, SessionId="s", Asn=2, IsInteractive=True)]
    assert identity.d2(r, [], [], S, T) == []


def test_same_network_is_not_reuse():
    r = [fx.signin(T, SessionId="s", Asn=1, IsInteractive=True),
         fx.signin(T + timedelta(minutes=5), SessionId="s", Asn=1, IsInteractive=False)]
    assert identity.d2(r, [], [], S, T) == []


def test_outside_window_is_not_reuse():
    r = [fx.signin(T, SessionId="s", Asn=1, IsInteractive=True),
         fx.signin(T + timedelta(minutes=61), SessionId="s", Asn=2, IsInteractive=False)]
    assert identity.d2(r, [], [], S, T) == []


def test_token_id_and_country_work_like_session_and_network():
    r = [fx.signin(T, UniqueTokenId="tok", Location="NZ", IsInteractive=True),
         fx.signin(T + timedelta(minutes=5), ip=fx.ATTACKER_IP, UniqueTokenId="tok", Location="XX",
                   IsInteractive=False)]
    (f,) = identity.d2(r, [], [], S, T)
    assert f.facts["asns"] == 2


def test_one_session_id_for_two_users_is_ignored():
    r = [fx.signin(T, SessionId="s", Asn=1, IsInteractive=True),
         fx.signin(T + timedelta(minutes=5), fx.USER2, SessionId="s", Asn=2, IsInteractive=False)]
    assert identity.d2(r, [], [], S, T) == []
