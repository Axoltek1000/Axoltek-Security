# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""D7: security tool silent while the computer is still busy, and risky drivers. Synthetic data only."""

from datetime import timedelta

from axoltek.detections.live import endpoint
from axoltek.swarm import fixtures_detect as fx

S = fx.settings()
T = fx.BASE


def test_silent_edr_with_activity_is_two_sources_edr_silent_host():
    r, _a, h = fx.scenario_d7_silent(T)
    (f,) = endpoint.d7(r, [], h, S, T)
    d = f.to_dict()
    assert d["detection_class"] == "edr_silent_host" and d["independent_sources"] == 2
    assert d["targets"] == {"host_ip": fx.HOST_IP} and d["facts"] == {"minutes_silent": 90}
    assert any(e.startswith("hb:") for e in d["evidence_ids"])


def test_machine_id_from_a_signed_alert_makes_it_edr_heartbeat_lost():
    r, _a, h = fx.scenario_d7_silent(T)
    al = fx.alert("edr_heartbeat_lost", T, detector="defender", targets={"host_name": fx.HOST},
                  params={"machine_id": fx.MACHINE_ID})
    (f,) = endpoint.d7(r, [al], h, S, T)
    assert f.detection_class == "edr_heartbeat_lost" and f.targets["machine_id"] == fx.MACHINE_ID


def test_recent_heartbeat_is_not_silence():
    h = [fx.sensor("edr_heartbeat", fx.HOST, T - timedelta(minutes=5))]
    assert endpoint.d7([], [], h, S, T) == []


def test_silence_threshold_comes_from_the_m2_setting():
    h = [fx.sensor("edr_heartbeat", fx.HOST, T - timedelta(minutes=50))]
    assert endpoint.d7([], [], h, fx.settings(edr_silent_minutes=60), T) == []
    assert endpoint.d7([], [], h, fx.settings(edr_silent_minutes=30), T)


def test_sensor_seen_once_is_not_reported():
    h = [fx.sensor("edr_heartbeat", fx.HOST, T - timedelta(hours=3), first=T - timedelta(hours=3), count=1)]
    assert endpoint.d7([], [], h, S, T) == []


def test_heartbeat_from_the_future_is_ignored():
    h = [fx.sensor("edr_heartbeat", fx.HOST, T + timedelta(days=1))]
    assert endpoint.d7([], [], h, S, T) == []


def test_silence_without_activity_is_one_source():
    _r, _a, h = fx.scenario_d7_silent(T)
    (f,) = endpoint.d7([], [], h, S, T)
    assert f.independent_sources == 1


def test_unsigned_driver_plus_kernel_service_is_two_sources():
    r, _a, _h = fx.scenario_d7_byovd(T)
    (f,) = endpoint.d7(r, [], [], S, T)
    assert f.detection_class == "byovd_driver_load" and f.independent_sources == 2 and f.severity == "critical"
    assert f.targets == {"host_ip": fx.HOST_IP}


def test_signed_valid_driver_is_only_reported_when_on_the_persons_list():
    good = fx.win(T, "sysmon", "driver_load", ImageLoaded="C:\\Windows\\System32\\drivers\\ok.sys",
                  Signed="true", SignatureStatus="Valid", Hashes="SHA256=" + "b" * 64)
    assert endpoint.d7([good], [], [], S, T) == []
    (f,) = endpoint.d7([good], [], [], fx.settings(driver_blocklist=["b" * 64]), T)
    assert f.detection_class == "byovd_driver_load"


def test_kernel_service_from_a_system_folder_is_not_reported():
    r = [fx.win(T, "evtx", "service_install", channel="System", ServiceName="okdrv",
                ImagePath="C:\\Windows\\System32\\drivers\\ok.sys", ServiceType="kernel mode driver")]
    assert endpoint.d7(r, [], [], S, T) == []


def test_driver_load_plus_silence_counts_two():
    r, _a, _h = fx.scenario_d7_byovd(T)
    h = [fx.sensor("edr_heartbeat", fx.HOST, T - timedelta(hours=2))]
    by = {f.detection_class: f for f in endpoint.d7([r[0]], [], h, S, T)}
    assert by["byovd_driver_load"].independent_sources == 2
