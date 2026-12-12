# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Detect lane (roadmap D-2): offline EVTX/Sysmon, Entra, M365 UAL, CloudTrail and Azure
Activity importers, masking and end-to-end use with the D-1 pack. Fixtures only."""

from __future__ import annotations

import gzip
import json
import shutil
from pathlib import Path

import pytest

from axoltek.compromise import IdentifierMasker, LogImporter, SecurityEvent
from axoltek.compromise import event_importers as ei
from axoltek.detections import agentic_pack as ap
from axoltek.detections import matcher

LOGS = Path(__file__).parent / "fixtures" / "detect" / "logs"


def test_evtx_xml_security_and_sysmon():
    evs = ei.parse_evtx_xml(LOGS / "security_events.xml")
    assert [e.event_id for e in evs] == ["4625", "4720", "4769", "4688", "11"]
    fail, created, tgs, proc, fcreate = evs
    assert fail.source == "evtx_security" and fail.outcome == "failure" and fail.identity == "alice"
    assert fail.src_ip == "203.0.113.9" and fail.control_plane == "identity" and fail.host == "dc01.example.test"
    assert fail.timestamp.startswith("2026-11-17T10:00:00.123456")
    assert created.action == "account_created" and created.fields["TargetUserName"] == "ArtexProbe"
    assert tgs.src_ip == "10.0.0.50" and tgs.target == "svc-sql" and tgs.fields["TicketEncryptionType"] == "0x17"
    assert proc.fields["Image"].endswith("curl.exe") and proc.fields["ParentImage"].endswith("cmd.exe")
    assert proc.fields["EventCategory"] == "process_creation" and proc.control_plane == "host"
    assert fcreate.source == "sysmon" and fcreate.fields["TargetFilename"].endswith("cl1217.jsp")


def test_evtx_xml_without_root_element():
    evs = ei.parse_evtx_xml(LOGS / "wevtutil_noroot.xml")
    assert [e.action for e in evs] == ["logon_success", "group_member_added"]
    assert evs[1].fields["MemberName"] == "CN=probe,OU=x"


def test_evtx_xml_refuses_doctype_entities():
    with pytest.raises(ValueError):
        ei.parse_evtx_xml(LOGS / "evil_entity.xml")
    # the directory importer skips it instead of crashing
    assert ei.import_directory(LOGS)


def test_evtx_json_variants():
    sysmon = ei.parse_evtx_json(LOGS / "sysmon_evtx_dump.jsonl")
    assert [e.action for e in sysmon] == ["dns_query", "process_create", "network_connection"]
    assert sysmon[0].fields["QueryName"] == "x9.oast.fun" and sysmon[0].control_plane == "network"
    assert sysmon[1].fields["EventID"] == 1 and sysmon[1].identity == "EXAMPLE\\svc-sql"
    assert sysmon[2].target == "x9.oast.fun" and sysmon[2].src_ip == "10.0.0.20"
    wl = ei.parse_evtx_json(LOGS / "winlogbeat.jsonl")
    assert wl[0].event_id == "4662" and wl[0].identity == "svc-backup"
    assert wl[1].event_id == "4724" and wl[1].timestamp.startswith("2026-11-18")


def test_entra_signins():
    evs = ei.parse_entra_signins(LOGS / "entra_signins.json")
    assert len(evs) == 2
    assert evs[0].outcome == "failure" and evs[0].fields["ResultType"] == 50126
    assert evs[0].fields["UserAgent"] == "python-httpx/0.27.0" and evs[0].fields["Location"] == "NL"
    assert evs[1].outcome == "success" and evs[1].control_plane == "identity"


def test_m365_ual_json_and_csv():
    evs = ei.parse_m365_ual(LOGS / "ual.json")
    assert evs[0].action == "Add member to role." and evs[0].control_plane == "identity"
    assert evs[1].control_plane == "cloud" and evs[1].src_ip == "198.51.100.4"
    csv_evs = ei.parse_m365_ual(LOGS / "ual_export.csv")
    assert csv_evs[0].action == "Reset user password." and csv_evs[0].target == "carol@example.test"


def test_cloudtrail_and_gzip(tmp_path):
    evs = ei.parse_cloudtrail(LOGS / "cloudtrail.json")
    assert [e.control_plane for e in evs] == ["identity", "identity", "db", "cloud"]
    assert evs[1].outcome == "failure" and evs[1].identity.endswith("user/leaked")
    gz = tmp_path / "ct.json.gz"
    gz.write_bytes(gzip.compress((LOGS / "cloudtrail.json").read_bytes()))
    assert len(ei.import_events(gz)) == 4


def test_azure_activity_shapes():
    evs = ei.parse_azure_activity(LOGS / "azure_activity.json")
    assert evs[0].fields["operationName"] == "Microsoft.Resources/deployments/validate/action"
    assert evs[0].src_ip == "203.0.113.77" and evs[0].control_plane == "cloud"
    assert evs[1].control_plane == "identity" and evs[1].identity == "stolen@example.test"


@pytest.mark.parametrize("name,kind", [
    ("security_events.xml", "evtx_xml"), ("sysmon_evtx_dump.jsonl", "evtx_json"), ("winlogbeat.jsonl", "evtx_json"),
    ("entra_signins.json", "entra_signin"), ("ual.json", "m365_ual"), ("ual_export.csv", "m365_ual"),
    ("cloudtrail.json", "cloudtrail"), ("azure_activity.json", "azure_activity"),
])
def test_detect_kind(name, kind):
    assert ei.detect_kind(LOGS / name) == kind


def test_unknown_and_missing_files(tmp_path):
    f = tmp_path / "x.json"
    f.write_text('{"hello": "world"}', encoding="utf-8")
    assert ei.import_events(f) == []
    assert ei.import_events(tmp_path / "missing.json") == []
    assert ei.import_directory(tmp_path / "nope") == []
    empty = tmp_path / "e.json"
    empty.write_text("", encoding="utf-8")
    assert ei.import_events(empty) == []


def test_size_limit(tmp_path, monkeypatch):
    f = tmp_path / "big.json"
    f.write_text('{"Records": []}', encoding="utf-8")
    monkeypatch.setattr(ei, "MAX_IMPORT_BYTES", 4)
    with pytest.raises(ValueError):
        ei._read_text(f, max_bytes=4)


def test_logimporter_additive_methods_delegate():
    assert len(LogImporter.import_events(LOGS / "cloudtrail.json")) == 4
    assert len(LogImporter.parse_evtx_xml(LOGS / "security_events.xml")) == 5
    assert len(LogImporter.parse_evtx_json(LOGS / "winlogbeat.jsonl")) == 2
    assert len(LogImporter.parse_entra_signins(LOGS / "entra_signins.json")) == 2
    assert len(LogImporter.parse_m365_ual(LOGS / "ual.json")) == 2
    assert len(LogImporter.parse_cloudtrail(LOGS / "cloudtrail.json")) == 4
    assert len(LogImporter.parse_azure_activity(LOGS / "azure_activity.json")) == 2
    # existing flow API untouched
    assert LogImporter.import_file(LOGS / "missing.log") == []


def test_masking_is_stable_and_complete(tmp_path):
    evs = ei.import_directory(LOGS)
    m = IdentifierMasker()
    masked = [m.mask_event(e) for e in evs]
    blob = json.dumps(masked)
    for secret in ("alice", "203.0.113.9", "dc01.example.test", "stolen@example.test", "111122223333"):
        assert secret not in blob, secret
    assert m.mask_map["alice"].startswith("ACCT-")
    assert m.mask_map["dc01.example.test"].startswith("HOST-")
    # stable tokens across events
    tokens = {d["host"] for d, e in zip(masked, evs) if e.host == "dc01.example.test"}
    assert len(tokens) == 1
    out = tmp_path / "events.jsonl"
    m2 = ei.write_events_jsonl(evs, out)
    assert m2 is not None and "alice" not in out.read_text(encoding="utf-8")
    assert len(list(ei.iter_jsonl(out))) == len(evs)
    raw = tmp_path / "raw.jsonl"
    assert ei.write_events_jsonl(evs, raw, mask=False) is None
    assert "alice" in raw.read_text(encoding="utf-8")


def test_masker_continues_existing_map():
    m = IdentifierMasker({"bob": "ACCT-07"})
    assert m.token("BOB", "ACCT") == "ACCT-07"
    assert m.token("carol", "ACCT") == "ACCT-08"
    assert m.token("ACCT-08", "ACCT") == "ACCT-08"
    assert m.mask_text("login by carol from x") == "login by ACCT-08 from x"


def test_imported_events_feed_the_sigma_pack():
    pack = ap.load_pack(egress_categories_path=LOGS / "none.json", today="2026-11-18")
    evs = [e.to_dict() for e in ei.import_directory(LOGS)]
    names = {a["rule_name"] for a in ap.evaluate_pack(pack, evs)}
    assert {"agentic_egress_webhook_oast_tunnel", "agentic_shell_spawns_downloader", "agentic_webroot_new_script",
            "agentic_dcsync_non_dc", "agentic_cloud_persistence_unusual_region",
            "agentic_hunt_artexprobe_accounts", "agentic_hunt_jsp_iteration_names"} <= names


def test_security_event_dataclass_roundtrip():
    e = SecurityEvent(timestamp="t", source="s", event_id="1", action="a")
    d = e.to_dict()
    assert d["fields"] == {} and d["outcome"] == "unknown"
    assert matcher.get_field({"fields": {"X": 1}}, "x") == 1


# --- review regressions -------------------------------------------------------

def test_gzip_bomb_is_capped_while_streaming(tmp_path):
    p = tmp_path / "bomb.json.gz"
    p.write_bytes(gzip.compress(b" " * (3 * 1024 * 1024)))
    with pytest.raises(ValueError, match="decompresses beyond"):
        ei._read_text(p, max_bytes=1024 * 1024)


def test_malformed_xml_is_valueerror_and_directory_import_continues(tmp_path):
    (tmp_path / "bad.xml").write_text("<Event><System><EventID>4625</Event>", encoding="utf-8")
    (tmp_path / "huge_ts.json").write_text(json.dumps([{"TimeCreated": "9" * 20, "EventID": 4625}]),
                                           encoding="utf-8")
    with pytest.raises(ValueError):
        ei.parse_evtx_xml(tmp_path / "bad.xml")
    events = ei.import_directory(tmp_path)  # must not raise
    assert all(e.timestamp == "" for e in events)


def test_masking_covers_identifiers_inside_free_text():
    m = IdentifierMasker()
    ev = SecurityEvent(timestamp="", source="sysmon", event_id="1", action="process_create",
                       identity="alice", host="WS01", target=r"C:\Users\alice\x.exe",
                       fields={"CommandLine": r"C:\Users\alice\x.exe --host ws01", "User": "alice"})
    d = m.mask_event(ev)
    blob = json.dumps(d).lower()
    assert "alice" not in blob and "ws01" not in blob
    assert d["fields"]["CommandLine"] == r"C:\Users\ACCT-01\x.exe --host HOST-01"
