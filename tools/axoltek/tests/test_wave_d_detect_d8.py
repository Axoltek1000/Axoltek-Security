# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""D8: backups or cloud data being destroyed, and new cloud keys. Synthetic data only."""

from datetime import timedelta

from axoltek.detections.live import cloud
from axoltek.swarm import fixtures_detect as fx

S = fx.settings()
T = fx.BASE


def test_mass_delete_plus_own_key_writes_is_two_sources_with_a_long_term_key():
    r, _a, _h = fx.scenario_d8(T)
    (f,) = cloud.d8(r, [], [], S, T)
    d = f.to_dict()
    assert d["detection_class"] == "cloud_ransom_precursor" and d["independent_sources"] == 2
    assert d["targets"] == {"access_key_id": fx.AWS_KEY, "account_id": fx.AWS_ACCOUNT, "user_name": fx.AWS_USER}
    assert d["facts"]["deletes"] == 10 and d["facts"]["ssec_writes"] == 20 and not d["advice_only"]
    assert {s["source"] for s in d["signals"]} == {"cloudtrail", "cloudtrail_data"}


def test_few_deletes_are_not_reported():
    r = [fx.ct(T + timedelta(seconds=i), "DeleteSnapshot") for i in range(9)]
    assert cloud.d8(r, [], [], S, T) == []


def test_deletes_spread_over_hours_are_not_a_burst():
    r = [fx.ct(T + timedelta(minutes=10 * i), "DeleteSnapshot") for i in range(10)]
    assert cloud.d8(r, [], [], S, T) == []


def test_versioning_suspended_alone_is_one_source():
    r = [fx.ct(T, "PutBucketVersioning", req={"VersioningConfiguration": {"Status": "Suspended"}})]
    (f,) = cloud.d8(r, [], [], S, T)
    assert f.independent_sources == 1


def test_delete_burst_plus_backup_weakening_counts_two_families():
    r = [fx.ct(T + timedelta(seconds=i), "DeleteSnapshot") for i in range(10)]
    r.append(fx.ct(T + timedelta(minutes=30), "DeleteBackupVaultLockConfiguration"))
    (f,) = cloud.d8(r, [], [], S, T)
    assert f.independent_sources == 2


def test_families_more_than_an_hour_apart_do_not_pair():
    r = [fx.ct(T + timedelta(seconds=i), "DeleteSnapshot") for i in range(10)]
    r.append(fx.ct(T + timedelta(hours=3), "DeleteBackupVaultLockConfiguration"))
    (f,) = cloud.d8(r, [], [], S, T)
    assert f.independent_sources == 1


def test_versioning_enabled_is_not_weakening():
    r = [fx.ct(T, "PutBucketVersioning", req={"VersioningConfiguration": {"Status": "Enabled"}})]
    assert cloud.d8(r, [], [], S, T) == []


def test_temporary_key_is_advice_only():
    r = [fx.ct(T + timedelta(seconds=i), "DeleteSnapshot", key=fx.AWS_TEMP_KEY) for i in range(10)]
    r.append(fx.ct(T, "DeleteBackupVaultLockConfiguration", key=fx.AWS_TEMP_KEY))
    (f,) = cloud.d8(r, [], [], S, T)
    assert f.advice_only and "access_key_id" not in f.targets and f.facts["key_type"] == "temporary"


def test_new_key_creation_is_cloud_key_anomaly_once_per_30_days():
    r = [fx.ct(T, "CreateAccessKey"), fx.ct(T + timedelta(days=2), "CreateAccessKey")]
    (f,) = cloud.d8(r, [], [], S, T)
    assert f.detection_class == "cloud_key_anomaly" and f.signals[0].count == 1


def test_key_anomaly_needs_a_signed_alert_for_two_sources():
    al = fx.alert("cloud_key_anomaly", T, targets={"access_key_id": fx.AWS_KEY})
    (f,) = cloud.d8([fx.ct(T, "CreateAccessKey")], [al], [], S, T)
    assert f.independent_sources == 2
