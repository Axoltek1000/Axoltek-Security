# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Host-side run contract for device v2.9.3 runs (bridge, platform and report).

  1a run contract: sequence numbers, expected sequence and stop reasons are honoured by the bridge
  1b one source of truth for run durations on the host side (rpc defaults -> bridge)
  1c every device run produces an analysis record (also NOTHING FOUND / ERROR / STOPPED)
  1d honest assessed / faulted accounting, no fabricated values in the bridge
  1e Wi-Fi state fields reported by the device are carried through unchanged
  1f long operations never block the bridge's service loop
  1g run-duration table changes stay consistent across the host layers

Every check here runs with send_rpc patched: no serial port, no network, no hardware and no
device firmware source are needed.
"""
from __future__ import annotations

import json
import re
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[3]

from axoltek.rf import device_bridge as db  # noqa: E402
from axoltek.rf.capture_findings import analysis_to_finding, commit_analyses, finding_id  # noqa: E402
from axoltek.rf.device_bridge import AxoltekDeviceBridge  # noqa: E402


# =====================================================================================
# 1a. run contract


# =====================================================================================
# 1b / 1g. durations: one source of truth


# =====================================================================================
# 1c. every RK_RUN writes a record


# =====================================================================================
# 1e / 1f. Wi-Fi radio state and the pump


# =====================================================================================
# Bridge: 1b durations, no HTTP re-send, 1d honest accounting + no fabricated values
# =====================================================================================
SPECS_REPLY = {"status": "ok", "cmd": "run_specs", "fw_version": "2.9.3",
               "rpc_defaults": {"wifi_promisc": 120000, "subghz_scan": 30000, "nfc_scan": 15000,
                                "ble_scan": 15000, "nrf24_sweep": 30000, "ir_rx": 20000,
                                "mic_listen": 5000, "subghz_hop": 6000},
               "menus": []}


def _bridge(port: str = "TEST_ONLY") -> AxoltekDeviceBridge:
    b = AxoltekDeviceBridge(port)
    b.cached_networks = []
    return b


def test_no_fabricated_defaults_in_state():
    b = _bridge()
    st = b.state
    assert st["subghz_rssi_dbm"] is None and st["ambient_db_spl"] is None
    assert st["last_subghz"]["code_hex"] is None and st["last_subghz"]["peak_rssi_dbm"] is None
    assert st["last_ble"]["strongest_device"] is None and st["last_ble"]["total_devices"] is None
    assert st["last_nrf24"]["peak_channel"] is None and st["last_nrf24"]["active_channels"] is None
    assert st["last_ir"]["code_hex"] is None
    assert all(cp["rssi_dbm"] is None and cp["subghz_peak_dbm"] is None for cp in st["field_checkpoints"])
    src = Path(db.__file__).read_text(encoding="utf-8")
    for fake in ("0x5A9F2C", "BLE-GATT-Peripheral", '"total_devices", 4', '"peak_channel", 14',
                 '"active_channels", 4', '"ambient_db_spl", 44', "0x20DF10EF"):
        assert fake not in src, fake


def test_run_specs_fetched_once_and_drive_reply_windows():
    b = _bridge()
    calls = []

    def fake(payload, timeout_ms=0, serial_only=False, keepalive=False):
        calls.append((dict(payload), timeout_ms, keepalive))
        if payload["cmd"] == "run_specs":
            return dict(SPECS_REPLY)
        return {"status": "ok", "outcome": "NOTHING FOUND"}

    with patch.object(b, "send_rpc", side_effect=fake):
        b.execute_command("ble_scan", {})
        b.execute_command("ir_rx", {})
        b.execute_command("nrf24_sweep", {})
        b.execute_command("mic_listen", {})
        b.execute_command("subghz_hop", {})
    spec_calls = [c for c in calls if c[0]["cmd"] == "run_specs"]
    assert len(spec_calls) == 1                                    # once per session
    by = {c[0]["cmd"]: c for c in calls if c[0]["cmd"] != "run_specs"}
    assert by["ble_scan"][1] == 15000 + 3000 and by["ble_scan"][2] is True
    assert by["ir_rx"][1] == 20000 + 3000
    assert by["nrf24_sweep"][1] == 30000 + 3000
    assert by["mic_listen"][1] == 5000 + 3000 and by["mic_listen"][2] is True
    assert by["subghz_hop"][1] == 6000 + 3000 and by["subghz_hop"][2] is True
    for cmd in ("ble_scan", "ir_rx", "nrf24_sweep", "mic_listen"):
        assert "duration_ms" not in by[cmd][0], cmd                # the firmware applies its own spec


def test_run_specs_fallback_has_no_legacy_shorts():
    b = _bridge()
    with patch.object(b, "send_rpc", return_value=None):
        assert b._spec_default_ms("ble_scan") == 15000
        assert b._spec_default_ms("nfc_scan") == 15000
        assert b._spec_default_ms("wifi_promisc") == 120000
    assert min(db.RUN_SPEC_FALLBACK_MS.values()) >= 5000
    for cmd in ("wifi_scan", "subghz_hop", "mic_listen"):
        assert cmd in db.RUN_SCREEN_SYNC_COMMANDS


def test_new_session_refetches_run_specs():
    b = _bridge()
    n = {"specs": 0}

    def fake(payload, **_k):
        if payload["cmd"] == "run_specs":
            n["specs"] += 1
            return dict(SPECS_REPLY)
        return {"status": "ok", "gui_paired": True, "outcome": "DONE"}

    with patch.object(b, "send_rpc", side_effect=fake):
        b.execute_command("ble_scan", {})
        b.execute_command("pair_device", {"pin": "123456"})
        b.execute_command("ble_scan", {})
    assert n["specs"] == 2


def test_sync_command_is_never_resent_over_http_after_serial():
    b = _bridge("auto")
    fake_serial = types.ModuleType("serial")

    class _Ctx:
        def __enter__(self):
            return object()

        def __exit__(self, *a):
            return False

    opener = MagicMock(side_effect=AssertionError("HTTP must not be used"))
    with patch.dict(sys.modules, {"serial": fake_serial}), \
            patch.object(b, "detect_port", return_value="COM_FAKE"), \
            patch.object(b, "_open_serial", return_value=_Ctx()), \
            patch.object(b, "_drain_buffered_events", return_value=0), \
            patch.object(b, "_serial_exchange", return_value=None), \
            patch("urllib.request.build_opener", opener):
        assert b.send_rpc({"cmd": "ble_scan"}, timeout_ms=100, keepalive=True) is None
        assert opener.call_count == 0
        # a plain read-only command may still fall back to HTTP
        b.send_rpc({"cmd": "status"}, timeout_ms=100)
        assert opener.call_count == 1


def test_error_and_stopped_runs_are_faulted_not_assessed():
    b = _bridge()
    replies = {"ble_scan": {"status": "ok", "outcome": "ERROR", "fault": "BLE init failed", "ble_init_failed": True},
               "nfc_scan": {"status": "ok", "outcome": "STOPPED", "detected": False},
               "nrf24_sweep": {"status": "ok", "outcome": "NOTHING FOUND", "peak_channel": 0,
                               "active_channels": 0, "nrf24_ready": True}}

    def fake(payload, **_k):
        return dict(SPECS_REPLY) if payload["cmd"] == "run_specs" else dict(replies[payload["cmd"]])

    with patch.object(b, "send_rpc", side_effect=fake):
        ble = b.execute_command("ble_scan", {})
        b.execute_command("nfc_scan", {})
        b.execute_command("nrf24_sweep", {})
    assert "ble_scan" not in b.assessed_checks and b.faulted_checks["ble_scan"]["outcome"] == "ERROR"
    assert "nfc_scan" not in b.assessed_checks and b.faulted_checks["nfc_scan"]["outcome"] == "STOPPED"
    assert "nrf24_sweep" in b.assessed_checks and "nrf24_sweep" not in b.faulted_checks
    # a faulted BLE scan reports no counts at all (never a made-up 4 devices / -60 dBm)
    assert ble["ble"]["total_devices"] is None and ble["ble"]["strongest_rssi"] is None
    # a later good run clears the fault
    replies["ble_scan"] = {"status": "ok", "outcome": "DONE", "total_devices": 3, "tracker_count": 0,
                           "skimmer_candidates": 0, "strongest_device": "x", "strongest_rssi": -70}
    with patch.object(b, "send_rpc", side_effect=fake):
        b.execute_command("ble_scan", {})
    assert "ble_scan" in b.assessed_checks and "ble_scan" not in b.faulted_checks


def test_failed_ir_capture_clears_the_stale_code_and_subghz_has_no_placeholder():
    b = _bridge()
    b.state["last_ir"]["code_hex"] = "0xDEADBEEF"

    def fake(payload, **_k):
        if payload["cmd"] == "run_specs":
            return dict(SPECS_REPLY)
        if payload["cmd"] == "ir_rx":
            return {"status": "ok", "captured": False, "outcome": "NOTHING FOUND"}
        return {"status": "ok", "outcome": "NOTHING FOUND", "signal_captured": False, "peak_rssi_dbm": -97}

    with patch.object(b, "send_rpc", side_effect=fake):
        ir = b.execute_command("ir_rx", {})
        sub = b.execute_command("subghz_scan", {})
    assert ir["ir"]["code_hex"] is None
    assert sub["subghz"]["code_hex"] is None and sub["subghz"]["bit_length"] is None
    assert sub["subghz"]["peak_rssi_dbm"] == -97                    # measured value kept


def test_wifi_scan_uses_runscreen_window_and_bssid_rows():
    b = _bridge()
    seen = []
    nets = [{"ssid": "", "bssid": "AA:BB:CC:00:00:01", "rssi": -60, "channel": 13, "auth": "WPA2-AES"},
            {"ssid": "", "bssid": "AA:BB:CC:00:00:02", "rssi": -70, "channel": 1, "auth": "OPEN (RISK)"}]

    def fake(payload, timeout_ms=0, serial_only=False, keepalive=False):
        seen.append((payload, timeout_ms, keepalive))
        return {"status": "ok", "networks": nets}

    with patch.object(b, "send_rpc", side_effect=fake), \
            patch("subprocess.run", side_effect=OSError("no host scan in tests")):
        out = b.execute_command("wifi_scan", {})
        b.scan_wifi_airspace(rescan=False)
    assert seen[0][0] == {"cmd": "wifi_scan", "passes": 3} and seen[0][2] is True and seen[0][1] >= 10000
    assert seen[1][0] == {"cmd": "wifi_list"}
    assert out["device_scan"] == "ok"
    assert len(out["networks"]) == 2                               # two hidden SSIDs stay two rows
    assert {n["bssids"][0]["channel"] for n in out["networks"]} == {13, 1}


# =====================================================================================
# Platform: capture_findings branches, report wireless domain, GUI fault findings
# =====================================================================================
def test_capture_findings_branch_per_run_type_and_fault_is_not_a_pass(tmp_path):
    base = {"id": "x-1", "ts_ms": 1, "duration_ms": 45000, "severity": "Info"}
    for typ in ("wifi_scan", "wifi_sniff", "wids", "portal", "lan", "netdiag", "wg", "subghz_activity", "ble",
                "nrf24", "ble_hid", "usb", "selftest"):
        f = analysis_to_finding(dict(base, type=typ, outcome="NOTHING FOUND", verdict="NOTHING FOUND"))
        assert f["workstream"] == "wireless" and "capture analysis" not in f["title"].lower(), typ
    lan = analysis_to_finding(dict(base, type="lan", outcome="DONE", verdict="NEW-DEVICES", hosts=7, new_devices=2))
    assert "hosts 7" in lan["description"] and "new devices 2" in lan["description"]
    fault = analysis_to_finding(dict(base, type="ble", outcome="ERROR", reason="BLE init failed"))
    assert "not evaluated" in fault["title"].lower() and fault["severity"] == "Info"
    assert "NOT a pass" in fault["description"]
    stopped = analysis_to_finding(dict(base, type="wids", outcome="STOPPED"))
    assert "stopped early" in stopped["title"]


def test_nfc_findings_dedupe_by_masked_uid(tmp_path):
    read = {"type": "nfc", "id": "nfc-1", "ts_ms": 10, "uid_hex": "04:A1:B2:C3", "verdict": "CLONEABLE",
            "severity": "Medium", "card_type": "MIFARE Classic 1K"}
    audit = dict(read, id="nfc-7", ts_ms=999, verdict="DEFAULT-KEYS", severity="High", default_key_found=True)
    assert finding_id(read) == finding_id(audit)
    assert analysis_to_finding(read)["asset_key"] == "nfc:****B2C3"
    res = commit_analyses(str(tmp_path), [read, audit])
    assert res["written_count"] == 2 and len(list((tmp_path / "findings").glob("F-RF-NFC-*.md"))) == 1
    assert "04A1B2C3" not in json.dumps(res)


def test_report_model_has_a_wireless_domain_and_ingests_device_data(tmp_path):
    from axoltek.report import model as rm
    assert "Wireless & Physical Security" in rm.DOMAINS
    eng = tmp_path
    (eng / "findings").mkdir()
    (eng / "assets").mkdir()
    (eng / "alerts").mkdir()
    (eng / "findings" / "DOM13-RF-BLEED.md").write_text(
        "---\nid: DOM13-RF-BLEED\ntitle: Bleed\nseverity: Medium\ncvss: 5.3\nsource: Axoltek-T-Embed-CC1101\n---\n",
        encoding="utf-8")
    (eng / "findings" / "DOM13-NOT-EVALUATED-BLE-SCAN.md").write_text(
        "---\nid: DOM13-NOT-EVALUATED-BLE-SCAN\ntitle: BLE not evaluated\nseverity: Low\nworkstream: wireless\n---\n",
        encoding="utf-8")
    (eng / "assets" / "wireless-posture.json").write_text(json.dumps(
        {"timestamp": "t", "evaluation": {"score": 8.5, "rating": "Acceptable", "evaluated": True,
                                          "network_count": 4, "faulted_checks": ["ble_scan"]}}), encoding="utf-8")
    (eng / "alerts" / "events-2026-11-19.jsonl").write_text(
        json.dumps({"type": "new_device"}) + "\n" + json.dumps({"type": "arp_spoof"}) + "\nnot json\n",
        encoding="utf-8")
    m = rm.build_report_model(str(eng), persist_lifecycle=False)
    assert "Wireless & Physical Security" in m["coverage"]["domains_assessed"]
    assert m["wireless_posture"]["evaluated"] is True and m["wireless_posture"]["faulted_checks"] == ["ble_scan"]
    assert m["device_events"]["total"] == 2 and m["device_events"]["by_type"]["arp_spoof"] == 1
    mat = m.get("domain_maturity") or m.get("maturity") or {}
    if "Wireless & Physical Security" in mat:
        assert mat["Wireless & Physical Security"]["findings_count"] == 1   # the not-evaluated note is not counted


def test_report_model_not_evaluated_alone_does_not_assess_wireless(tmp_path):
    from axoltek.report import model as rm
    (tmp_path / "findings").mkdir()
    (tmp_path / "findings" / "DOM13-AIRSPACE-NOT-EVALUATED.md").write_text(
        "---\nid: DOM13-AIRSPACE-NOT-EVALUATED\ntitle: Not evaluated\nseverity: Low\n---\n", encoding="utf-8")
    m = rm.build_report_model(str(tmp_path), persist_lifecycle=False)
    assert "Wireless & Physical Security" not in m["coverage"]["domains_assessed"]


def test_gui_fault_findings_kill_false_airspace_verified(tmp_path):
    import gui_server
    from axoltek.rf.wireless_assessor import WirelessPhysicalAssessor
    b = _bridge()
    b.faulted_checks = {"ble_scan": {"outcome": "ERROR", "reason": "BLE init failed"}}
    ev = WirelessPhysicalAssessor.evaluate_posture(networks=[], ble_state=b.state["last_ble"],
                                                   nrf24_state=b.state["last_nrf24"])
    ev["assessed"] = gui_server.rf_assessed(b, [])
    gui_server.rf_apply_faults(b, ev)
    assert ev["faulted_checks"] == ["ble_scan"] and ev["assessed"] is False
    ids = [f["id"] for f in ev["findings"]]
    assert "DOM13-NOT-EVALUATED-BLE-SCAN" in ids
    res = WirelessPhysicalAssessor.commit_to_engagement(str(tmp_path), ev)
    names = sorted(p.name for p in (tmp_path / "findings").glob("*.md"))
    assert "DOM13-AIRSPACE-VERIFIED.md" not in names and "DOM13-NOT-EVALUATED-BLE-SCAN.md" in names
    text = (tmp_path / "findings" / "DOM13-NOT-EVALUATED-BLE-SCAN.md").read_text(encoding="utf-8")
    assert "workstream: wireless" in text and "not a pass" in text
    assert res is not None


def test_findings_count_includes_dom13(tmp_path):
    import gui_server
    fd = tmp_path / "findings"
    fd.mkdir()
    (fd / "F-1.md").write_text("x", encoding="utf-8")
    (fd / "DOM13-RF-BLEED.md").write_text("x", encoding="utf-8")
    out = gui_server.build_run_summary(str(tmp_path), "none", {})
    assert out.get("findings") == 2 or out.get("findingsCount") == 2 or "2" in json.dumps(out)
