# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""D6: remote-control tools nobody approved. Synthetic data only."""

from axoltek.detections.live import endpoint
from axoltek.swarm import fixtures_detect as fx

S = fx.settings()
T = fx.BASE


def test_service_plus_network_is_two_sources_with_inventory_address():
    r, _a, _h = fx.scenario_d6(T)
    (f,) = endpoint.d6(r, [], [], S, T)
    d = f.to_dict()
    assert d["detection_class"] == "rmm_unsanctioned" and d["independent_sources"] == 2
    assert d["targets"] == {"host_ip": fx.HOST_IP} and d["facts"] == {"tool": "anydesk", "hosts": 1}
    assert {s["source"] for s in d["signals"]} == {"sysmon", "evtx_system"}


def test_process_plus_network_from_sysmon_counts_two_by_the_family_rule():
    r, _a, _h = fx.scenario_d6(T)
    (f,) = endpoint.d6([r[0], r[2]], [], [], S, T)
    assert f.independent_sources == 2


def test_process_alone_is_one_source():
    r, _a, _h = fx.scenario_d6(T)
    (f,) = endpoint.d6([r[0]], [], [], S, T)
    assert f.independent_sources == 1


def test_sanctioned_tool_is_not_reported():
    r, _a, _h = fx.scenario_d6(T)
    assert endpoint.d6(r, [], [], fx.settings(sanctioned_rmm=["anydesk"]), T) == []


def test_host_not_in_inventory_has_no_target():
    r, _a, _h = fx.scenario_d6(T)
    (f,) = endpoint.d6(r, [], [], fx.settings(inventory={}), T)
    assert f.targets == {}


def test_address_written_in_the_log_is_never_used():
    r = [fx.win(T, "sysmon", "process_create", host="203.0.113.9", Image="C:\\x\\AnyDesk.exe")]
    (f,) = endpoint.d6(r, [], [], fx.settings(inventory={}), T)
    assert "host_ip" not in f.targets


def test_ordinary_program_is_not_reported():
    r = [fx.win(T, "sysmon", "process_create", Image="C:\\Windows\\notepad.exe")]
    assert endpoint.d6(r, [], [], S, T) == []


def test_renamed_tool_is_found_by_original_file_name():
    r = [fx.win(T, "sysmon", "process_create", Image="C:\\x\\svc.exe", OriginalFileName="TeamViewer.exe")]
    (f,) = endpoint.d6(r, [], [], S, T)
    assert f.facts["tool"] == "teamviewer"


def test_application_channel_service_install_is_not_a_source():
    r = [fx.win(T, "evtx", "service_install", channel="Application", ServiceName="AnyDesk",
                ImagePath="C:\\x\\AnyDesk.exe")]
    assert endpoint.d6(r, [], [], S, T) == []
