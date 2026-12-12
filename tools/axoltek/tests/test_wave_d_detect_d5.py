# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""D5: app permissions, robot-helper keys and tenant trust changes. Synthetic data only."""

from datetime import timedelta

from axoltek.detections.live import identity
from axoltek.swarm import fixtures_detect as fx

S = fx.settings()
T = fx.BASE


def _by_class(fs):
    return {f.detection_class: f for f in fs}


def test_three_classes_from_one_log():
    r, _a, _h = fx.scenario_d5(T)
    by = _by_class(identity.d5(r, [], [], S, T))
    assert set(by) == {"oauth_consent_abuse", "sp_credential_added", "tenant_trust_change"}
    assert by["tenant_trust_change"].advice_only is True and by["tenant_trust_change"].targets == {}
    assert by["oauth_consent_abuse"].targets == {"grant_id": fx.GRANT_ID}
    assert by["sp_credential_added"].targets == {"object_id": fx.SP_ID}


def test_app_signin_from_a_new_address_is_a_second_source():
    r, _a, _h = fx.scenario_d5(T)
    f = _by_class(identity.d5(r, [], [], S, T))["sp_credential_added"]
    assert f.independent_sources == 2
    assert {s.family for s in f.signals} == {"sp_credential", "app_activity"}


def test_app_activity_before_the_grant_does_not_count():
    r = [fx.signin(T - timedelta(minutes=10), fx.SP_ID, ip=fx.ATTACKER_IP),
         fx.ual(T, "Add service principal credentials.", fx.ADMIN, target=fx.SP_ID)]
    (f,) = identity.d5(r, [], [], S, T)
    assert f.independent_sources == 1


def test_allow_listed_actor_is_not_reported():
    r, _a, _h = fx.scenario_d5(T)
    assert identity.d5(r, [], [], fx.settings(d5_allowed_actors=[fx.ADMIN, fx.USER]), T) == []


def test_object_id_that_is_not_a_uuid_gives_no_target():
    r = [fx.ual(T, "Add service principal credentials.", fx.ADMIN, target="not-a-uuid; drop table")]
    (f,) = identity.d5(r, [], [], S, T)
    assert f.targets == {} and f.detection_class == "sp_credential_added"


def test_en_dash_and_hyphen_operation_names_both_count():
    for op in ("Update application – Certificates and secrets management",
               "Update application - Certificates and secrets management"):
        (f,) = identity.d5([fx.ual(T, op, fx.ADMIN, target=fx.SP_ID)], [], [], S, T)
        assert f.detection_class == "sp_credential_added"


def test_unrelated_operations_are_ignored():
    assert identity.d5([fx.ual(T, "MailItemsAccessed"), fx.ual(T, "Add user.")], [], [], S, T) == []
