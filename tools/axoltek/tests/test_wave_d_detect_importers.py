# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Wave D additive importer changes (contract 5.1): driver loads, service installs and the extra Entra sign-in
fields. Old outputs are pinned so nothing that worked before changes. Synthetic fixtures only."""

from __future__ import annotations

import json
from pathlib import Path

from axoltek.compromise import event_importers as ei
from axoltek.detections.live import endpoint, identity
from axoltek.swarm import fixtures_detect as fx

FIX = Path(__file__).parent / "fixtures" / "wave_d"


def _write(tmp_path, name):
    doc = json.loads((FIX / name).read_text(encoding="utf-8"))
    p = tmp_path / name
    p.write_text(json.dumps(doc["records"]), encoding="utf-8")
    return p


def _evtx(tmp_path):
    return ei.parse_evtx_json(_write(tmp_path, "evtx-flat.json"))


def test_fixtures_carry_the_license_and_say_synthetic():
    for f in FIX.glob("*.json"):
        doc = json.loads(f.read_text(encoding="utf-8"))
        assert "Apache-2.0" in doc["_license"] and "ynthetic" in doc["_comment"]


def test_new_windows_actions(tmp_path):
    evs = _evtx(tmp_path)
    acts = [(e.source, e.action) for e in evs]
    assert acts == [("sysmon", "driver_load"), ("evtx", "service_install"), ("evtx_security", "service_install"),
                    ("sysmon", "process_create"), ("evtx", "event_7045"), ("evtx_security", "logon_success")]
    assert evs[1].fields["Channel"] == "System" and evs[1].fields["ServiceType"] == "kernel mode driver"


def test_old_windows_outputs_are_unchanged(tmp_path):
    evs = _evtx(tmp_path)
    logon = evs[-1]
    assert (logon.identity, logon.src_ip, logon.outcome, logon.control_plane) == ("user.one", "192.0.2.30",
                                                                                  "success", "identity")
    proc = evs[3]
    assert proc.target == "C:\\Users\\Public\\AnyDesk.exe" and proc.fields["EventCategory"] == "process_creation"


def test_other_sysmon_ids_keep_their_generic_action(tmp_path):
    p = tmp_path / "x.json"
    p.write_text(json.dumps([{"EventID": 13, "Channel": "Microsoft-Windows-Sysmon/Operational",
                              "TimeCreated": "2026-11-02T09:00:00Z"}]), encoding="utf-8")
    assert ei.parse_evtx_json(p)[0].action == "sysmon_13"


def test_imported_windows_events_feed_d7(tmp_path):
    recs = []
    for n, e in enumerate(_evtx(tmp_path), start=1):
        d = e.to_dict() if hasattr(e, "to_dict") else dict(e.__dict__)
        d["_eid"] = f"IMP-0000aaaa:{n}"
        recs.append(d)
    by = {f.detection_class: f for f in endpoint.d7(recs, [], [], fx.settings(), fx.BASE)}
    assert by["byovd_driver_load"].independent_sources == 2
    assert by["byovd_driver_load"].targets == {"host_ip": fx.HOST_IP}


def test_entra_extra_fields(tmp_path):
    evs = ei.parse_entra_signins(_write(tmp_path, "entra-signins.json"))
    f = evs[0].fields
    assert f["AuthenticationProtocol"] == "deviceCode" and f["OriginalTransferMethod"] == "deviceCodeFlow"
    assert f["RiskLevelDuringSignIn"] == "high" and f["RiskState"] == "atRisk" and f["SessionId"] == "sess-1"
    assert f["UniqueTokenId"] == "tok-1" and f["Asn"] == 64511 and f["DeviceId"] == "dev-new"
    assert f["IsInteractive"] is True and f["RiskEventTypes"] == "unfamiliarFeatures,anonymizedIPAddress"


def test_entra_rows_without_the_new_fields_are_exactly_as_before(tmp_path):
    evs = ei.parse_entra_signins(_write(tmp_path, "entra-signins.json"))
    assert set(evs[1].fields) == {"UserPrincipalName", "IPAddress", "ResultType", "ResultDescription",
                                  "AppDisplayName", "ResourceDisplayName", "ClientAppUsed", "UserAgent", "Location",
                                  "ConditionalAccessStatus"}
    assert evs[1].action == "signin_failure" and evs[1].fields["ResultType"] == 500121


def test_nested_values_are_never_copied_into_the_new_fields(tmp_path):
    p = tmp_path / "s.json"
    p.write_text(json.dumps([{"createdDateTime": "2026-11-02T09:00:00Z", "userPrincipalName": "a@example.com",
                              "status": {"errorCode": 0}, "sessionId": {"evil": "x" * 100},
                              "riskEventTypes_v2": ["a"] * 50}]), encoding="utf-8")
    f = ei.parse_entra_signins(p)[0].fields
    assert "SessionId" not in f and f["RiskEventTypes"].count("a") == 10


def test_imported_entra_rows_feed_d3(tmp_path):
    recs = []
    for n, e in enumerate(ei.parse_entra_signins(_write(tmp_path, "entra-signins.json")), start=1):
        d = e.to_dict() if hasattr(e, "to_dict") else dict(e.__dict__)
        d["_eid"] = f"IMP-0000bbbb:{n}"
        recs.append(d)
    (f,) = identity.d3(recs, [], [], fx.settings(), fx.BASE)
    assert f.targets == {"user": fx.USER}
