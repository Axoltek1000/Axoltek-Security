# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Bridge + GUI tests for device firmware v2.9 (device brief R4/R5/R6/R7).

No hardware, serial port or network is touched: send_rpc is patched, and the serial-exchange
tests use an in-memory fake port.
"""
import base64
import email.message
import io
import json
import re
import struct
import threading
import time
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import gui_server
from gui_server import OrchestratorHandler
from axoltek.i18n import CATALOG, LOCALE_DIR
from axoltek.rf import device_bridge as db
from axoltek.rf.capture_findings import analysis_to_finding, commit_analyses, mask_uid
from axoltek.rf.device_bridge import AxoltekDeviceBridge

PAGE = None


def _page():
    import ast
    tree = ast.parse(Path(gui_server.__file__).read_text(encoding="utf-8"))
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) \
                and n.value.value.startswith("<!DOCTYPE html>"):
            return n.value.value
    raise AssertionError("page template not found")


PAGE = _page()


def handler(path, body=None):
    inst = OrchestratorHandler.__new__(OrchestratorHandler)
    inst.path = path
    inst._guard = MagicMock(return_value=True)
    inst.send_json = MagicMock()
    inst.send_error = MagicMock()
    inst.server = SimpleNamespace(_rf_assistant=MagicMock())
    raw = json.dumps(body or {}).encode()
    inst.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    inst.rfile = io.BytesIO(raw)
    return inst


def post(path, body, bridge):
    req = handler(path, body)
    with patch("axoltek.rf.get_shared_bridge", return_value=bridge):
        req.do_POST()
    args = req.send_json.call_args
    return args.args[0], (args.args[1] if len(args.args) > 1 else 200)


@pytest.fixture
def bridge():
    b = AxoltekDeviceBridge("TEST_ONLY")
    b.cached_networks = []
    return b


RUN_STATUS = {"status": "ok", "cmd": "run_status", "pair_code": "123456",
              "run": {"active": True, "title": "CAPTURE REMOTE", "elapsed_ms": 12000, "total_ms": 30000,
                      "remaining_ms": 18000, "status": "Listening", "last": {"outcome": "NONE"}},
              "screen_lines": ["CAPTURE REMOTE", "Listening 00:12 / 00:30", "", "", "", "", "BACK/Click=Stop"]}


# ---------------------------------------------------------------- bridge: tables and transports
def test_v29_serial_only_split():
    # v2.9.5 A0: home_info is read-only, so it may use the HTTP /rpc fallback too.
    assert db.V29_HTTP_OK_ACTIONS == {"run_status", "run_specs", "run_stop", "analysis_list", "analysis_get",
                                      "home_info"}
    for a in ("set_time", "tx_region_set", "homefs_format"):
        assert a in db.V29_SERIAL_ONLY_ACTIONS
    for a in ("run_start", "ui_goto", "selftest", "subghz_classify", "screen_capture"):
        assert a in db.V29_SERIAL_ONLY_ACTIONS
    assert "navigate" in db.MODULE_RPC_COMMANDS["voice_simulate"][0]
    assert db.module_rpc_is_serial_only("voice_simulate", {"id": 2, "navigate": True})


def test_settings_menu_has_selftest_before_back_and_gui_mirror_matches():
    s = db.SUBMENU_ITEMS[8]
    assert s[13:] == ["14. Factory Reset", "15. Power Off Device", "16. Hardware Self-Test", "17. [Back to Main]"]
    m = re.search(r"const AXOLTEK_SUBMENUS = (\[.*?\]);\n", PAGE, re.S)
    assert json.loads(m.group(1)) == db.SUBMENU_ITEMS


def test_run_status_strips_pin_and_caches(bridge):
    with patch.object(bridge, "send_rpc", return_value=dict(RUN_STATUS)) as sr:
        out = bridge.execute_command("run_status", {})
    assert out["ok"] and out["result"]["run"]["remaining_ms"] == 18000
    assert "pair_code" not in json.dumps(out)
    assert sr.call_args.kwargs.get("serial_only") is False  # read-only: HTTP fallback allowed
    assert bridge.state["run"]["active"] is True and bridge.state["screen_lines"][1].startswith("Listening")


@pytest.mark.parametrize("action,params", [("run_start", {"menu": 1, "sub": 2}), ("ui_goto", {"menu": 0, "sub": -1}),
                                           ("selftest", {}), ("subghz_classify", {"presses": 3})])
def test_screen_rpcs_are_serial_only(bridge, action, params):
    seen = {}

    def fake(payload, timeout_ms=0, serial_only=False, keepalive=False):
        seen.update(payload=payload, serial_only=serial_only, keepalive=keepalive)
        return {"status": "ok", "deferred": True}

    with patch.object(bridge, "send_rpc", side_effect=fake):
        out = bridge.execute_command(action, params)
    assert out["ok"] and seen["serial_only"] is True and seen["payload"]["cmd"] == action
    assert seen["keepalive"] == (action in ("selftest", "subghz_classify"))


@pytest.mark.parametrize("params", [{"menu": 9, "sub": 0}, {"menu": 8, "sub": 17}, {"menu": "x", "sub": 0},
                                    {"menu": 1}])
def test_run_start_validates_indices_before_the_device(bridge, params):
    with patch.object(bridge, "send_rpc", side_effect=AssertionError("must not reach the device")):
        out = bridge.execute_command("run_start", params)
    assert out["ok"] is False


@pytest.mark.parametrize("reply,reason", [({"status": "refused", "run_kind": "transmit"}, "refused"),
                                          ({"status": "busy", "busy_cmd": "run_start"}, "busy"),
                                          ({"status": "invalid_item"}, "invalid_item"),
                                          ({"status": "error", "error": "serial_only"}, "serial_only")])
def test_v29_refusals_carry_reason(bridge, reply, reason):
    with patch.object(bridge, "send_rpc", return_value=reply):
        out = bridge.execute_command("run_start", {"menu": 1, "sub": 2})
    assert out["ok"] is False and out["reason"] == reason


def test_analysis_get_by_id_and_invalid_id(bridge):
    with patch.object(bridge, "send_rpc", return_value={"status": "ok", "analysis": {"id": "nfc-1"}}) as sr:
        out = bridge.execute_command("analysis_get", {"id": "nfc-1"})
    assert out["ok"] and sr.call_args.args[0] == {"cmd": "analysis_get", "id": "nfc-1"}
    with patch.object(bridge, "send_rpc", side_effect=AssertionError("must not reach the device")):
        assert bridge.execute_command("analysis_get", {"id": "x;rm -rf"})["ok"] is False
        assert bridge.execute_command("analysis_get", {})["ok"] is False


def test_subghz_classify_freq_must_be_in_a_receive_band(bridge):
    with patch.object(bridge, "send_rpc", side_effect=AssertionError("must not reach the device")):
        assert bridge.execute_command("subghz_classify", {"freq": 360.0})["ok"] is False
        assert bridge.execute_command("subghz_classify", {"presses": 4})["ok"] is False


# ---------------------------------------------------------------- legacy RPCs: outcome / fault / gate
def test_scans_report_outcome_and_fault_and_never_the_nfc_key(bridge):
    def fake(payload, timeout_ms=0, serial_only=False, keepalive=False):
        assert keepalive is True
        if payload["cmd"] == "nfc_scan":
            return {"status": "ok", "detected": False, "outcome": "ERROR", "fault": "PN532 not detected",
                    "working_key": "FFFFFFFFFFFF", "pn532_ready": False}
        return {"status": "ok", "outcome": "NOTHING FOUND", "signal_captured": False}

    with patch.object(bridge, "send_rpc", side_effect=fake):
        nfc = bridge.execute_command("nfc_scan", {"duration_ms": 15000})
        sub = bridge.execute_command("subghz_scan", {"duration_ms": 30000})
    assert nfc["nfc"]["outcome"] == "ERROR" and nfc["nfc"]["fault"] == "PN532 not detected"
    assert "FFFFFFFFFFFF" not in json.dumps(nfc["nfc"])
    assert sub["subghz"]["outcome"] == "NOTHING FOUND"


def test_durations_clamped_to_firmware_window(bridge):
    seen = []
    with patch.object(bridge, "send_rpc", side_effect=lambda p, **k: seen.append((p, k)) or {"status": "ok"}):
        bridge.execute_command("wifi_promisc", {"duration_ms": 5})
        bridge.execute_command("ble_scan", {"duration_ms": 9_999_999})
        bridge.execute_command("ir_rx", {})
    # v2.9.3 (timing audit 1b): an omitted duration reads run_specs once (the firmware default).
    seen = [(p, k) for p, k in seen if p.get("cmd") != "run_specs"]
    assert seen[0][0]["duration_ms"] == 300
    assert seen[1][0]["duration_ms"] == 600000
    assert "duration_ms" not in seen[2][0]  # legacy default kept when omitted
    assert all(k.get("keepalive") for _, k in seen)


def test_subghz_tx_block_reason_and_region_forwarded(bridge):
    seen = {}

    def blocked(payload, timeout_ms=0, serial_only=False):
        seen.update(payload)
        return {"status": "tx_blocked", "reason": "Region NZ: 315 MHz blocked"}

    with patch.object(bridge, "send_rpc", side_effect=blocked):
        out = bridge.execute_command("subghz_tx", {"region": "nz", "freq": 315.0})
    assert out["ok"] is False and out["reason"] == "tx_blocked" and "315 MHz blocked" in out["error"]
    assert seen["region"] == "NZ" and seen["freq"] == 315.0
    with patch.object(bridge, "send_rpc", side_effect=AssertionError("must not reach the device")):
        assert bridge.execute_command("subghz_tx", {"region": "N Z;"})["ok"] is False


def test_universal_remote_reports_rf_gate(bridge):
    reply = {"status": "ok", "brands_sent": 8, "summary": "IR 8/8, blocked: Region NZ", "outcome": "DONE",
             "rf_sent": False}
    with patch.object(bridge, "send_rpc", return_value=reply):
        out = bridge.execute_command("universal_remote", {"menu": 4})
    assert out["rf_sent"] is False and out["outcome"] == "DONE" and "blocked" in out["summary"]


# ---------------------------------------------------------------- serial exchange: keepalive + injection
class FakeSerial:
    """In-memory port: replies are scripted; writes of injected commands queue their replies."""

    def __init__(self, script, run_active_probes=2):
        self.lines = list(script)
        self.writes = []
        self.lock = threading.Lock()
        self.active_left = run_active_probes

    def write(self, data):
        with self.lock:
            self.writes.append(json.loads(data.decode()))
            cmd = self.writes[-1].get("cmd")
            if cmd == "run_status":
                active = self.active_left > 0
                self.active_left -= 1
                self.lines.insert(0, json.dumps({"status": "ok", "cmd": "run_status",
                                                 "run": {"active": active, "remaining_ms": 50 if active else 0}}))
                if not active:
                    self.lines.append(json.dumps({"status": "ok", "cmd": "subghz_scan", "outcome": "DONE"}))
            elif cmd == "run_stop":
                self.lines.insert(0, json.dumps({"status": "ok", "was_active": True, "dropped_pending": False}))

    def flush(self):
        pass

    def readline(self):
        time.sleep(0.01)
        with self.lock:
            return (self.lines.pop(0) + "\n").encode() if self.lines else b""


def test_keepalive_keeps_waiting_while_the_run_is_active(bridge):
    bridge.KEEPALIVE_LEAD_S = 10.0
    bridge.KEEPALIVE_GAP_S = 0.05
    ser = FakeSerial([], run_active_probes=2)
    out = bridge._serial_exchange(ser, {"cmd": "subghz_scan"}, timeout_ms=100, keepalive=True)
    assert out == {"status": "ok", "cmd": "subghz_scan", "outcome": "DONE"}
    # Two "still active" answers, then "finished": at least three probes. A slow machine may send a few more
    # while the final reply is still on its way, which is harmless; what matters is that it waited for the run.
    assert [w["cmd"] for w in ser.writes].count("run_status") >= 3
    assert ser.active_left < 0                           # every "still active" answer was consumed, then "finished"
    assert bridge._inflight_serial is None


def test_without_keepalive_the_reply_window_is_unchanged(bridge):
    ser = FakeSerial([])
    t0 = time.time()
    assert bridge._serial_exchange(ser, {"cmd": "status"}, timeout_ms=150, keepalive=False) is None
    assert time.time() - t0 < 1.0 and [w["cmd"] for w in ser.writes] == ["status"]


def test_stop_is_written_onto_the_inflight_port_and_its_reply_is_not_taken_as_the_answer(bridge):
    ser = FakeSerial([])
    bridge._inflight_serial, bridge._inflight_cmd = ser, "subghz_scan"
    out = bridge.request_run_stop()
    assert out["ok"] and out["result"]["injected"] is True and ser.writes == [{"cmd": "run_stop"}]
    ser.lines.append(json.dumps({"status": "ok", "cmd": "subghz_scan", "outcome": "STOPPED"}))
    bridge._inflight_serial = None
    with bridge._inject_lock:
        bridge._inj_stop = 1
    # The exchange resets counters on entry, so simulate the in-flight read loop directly.
    assert bridge._consume_injected_reply(json.loads(ser.lines[0])) is True
    assert bridge._consume_injected_reply({"status": "ok", "cmd": "subghz_scan"}) is False


def test_progress_poll_during_inflight_returns_cached_status(bridge):
    ser = FakeSerial([])
    bridge._note_run_status(dict(RUN_STATUS))
    bridge._inflight_serial, bridge._inflight_cmd = ser, "nfc_scan"
    out = bridge.execute_command("run_status", {})
    assert out["ok"] and out["result"]["cached"] is True and out["result"]["in_flight"] == "nfc_scan"
    assert ser.writes == [{"cmd": "run_status"}] and "pair_code" not in json.dumps(out)
    bridge._inflight_serial = None


def test_stop_without_inflight_uses_a_normal_rpc(bridge):
    with patch.object(bridge, "send_rpc", return_value={"status": "ok", "was_active": True,
                                                        "dropped_pending": True}) as sr:
        out = bridge.execute_command("run_stop", {})
    assert out["ok"] and out["result"]["dropped_pending"] is True
    assert sr.call_args.args[0] == {"cmd": "run_stop"}


# ---------------------------------------------------------------- screen capture + PNG
def _frame(w, h):
    return bytes((x * 7 + y) & 0xFF for y in range(h) for x in range(w * 2))


def test_capture_screen_reassembles_and_checks_crc(bridge):
    w, h = 6, 5
    frame = _frame(w, h)

    def fake(payload, timeout_ms=0, serial_only=False):
        assert serial_only is True
        if payload["op"] == "begin":
            return {"status": "ok", "w": w, "h": h, "chunk_rows_max": 8, "crc32": f"{zlib.crc32(frame):08x}"}
        if payload["op"] == "chunk":
            y, rows = payload["y"], payload["rows"]
            blob = frame[y * w * 2:(y + rows) * w * 2]
            return {"status": "ok", "y": y, "rows": rows, "w": w, "crc32": f"{zlib.crc32(blob):08x}",
                    "data": base64.b64encode(blob).decode()}
        return {"status": "ok"}

    with patch.object(bridge, "send_rpc", side_effect=fake) as sr:
        out = bridge.capture_screen(chunk_rows=2)
    png = out["png"]
    assert png[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", png[16:24]) == (w, h)
    assert sr.call_args_list[-1].args[0] == {"cmd": "screen_capture", "op": "end"}


def test_capture_screen_refused_while_a_secret_is_shown(bridge):
    with patch.object(bridge, "send_rpc", return_value={"status": "error", "error": "secret_on_screen"}):
        with pytest.raises(db.DeviceRejected) as ei:
            bridge.capture_screen()
    assert ei.value.reason == "secret_on_screen"


def test_rgb565_to_png_pixels():
    png = db.rgb565be_to_png(b"\xf8\x00\x07\xe0\x00\x1f\xff\xff", 2, 2)
    idat = png[png.index(b"IDAT") + 4: png.index(b"IEND") - 8]
    raw = zlib.decompress(idat)
    assert raw == b"\x00" + bytes((255, 0, 0, 0, 255, 0)) + b"\x00" + bytes((0, 0, 255, 255, 255, 255))


# ---------------------------------------------------------------- capture analyses -> findings
SUB_FIXED = {"type": "subghz", "id": "subghz-3", "ts_ms": 1234, "freq_mhz": 433.92, "presses": 3,
             "verdict": "FIXED", "severity": "High", "protocol": "PT2262", "bit_length": 24,
             "remediation": "Replace with a rolling-code (KeeLoq/HCS) receiver or update the firmware.",
             "evidence_timings_hash": "a1b2c3d4"}
NFC_DEF = {"type": "nfc", "id": "nfc-1", "ts_ms": 99, "uid_hex": "04A1B2C3D4E5F6", "atqa": 4, "sak": 8,
           "card_type": "MIFARE Classic 1K", "default_key_found": True, "verdict": "DEFAULT-KEYS",
           "severity": "High", "remediation": "Migrate to DESFire EV2/EV3 or equivalent."}


def test_analysis_maps_to_platform_finding_format(tmp_path):
    from axoltek.report.model import parse_finding_markdown
    res = commit_analyses(str(tmp_path), [SUB_FIXED, NFC_DEF,
                                          {"type": "ir", "id": "ir-1", "verdict": "CLONEABLE", "severity": "Info",
                                           "protocol": "NEC", "remediation": "IR is unauthenticated by design."}])
    assert res["written_count"] == 3
    parsed = [parse_finding_markdown(tmp_path / "findings" / f) for f in res["files"]]
    sev = {p["id"].split("-")[2]: p["severity_normalized"] for p in parsed}
    assert sev == {"SUBGHZ": "High", "NFC": "High", "IR": "Info"}
    for p in parsed:
        assert p["id"].startswith("F-RF-") and p["workstream"] == "wireless" and p["remediation"]
    nfc_text = (tmp_path / "findings" / res["files"][1]).read_text(encoding="utf-8")
    assert "04A1B2C3D4E5F6" not in nfc_text and "****E5F6" in nfc_text
    # Re-committing the same record overwrites, it never duplicates.
    commit_analyses(str(tmp_path), [SUB_FIXED])
    assert len(list((tmp_path / "findings").glob("F-RF-*.md"))) == 3


def test_device_text_cannot_inject_finding_keys(tmp_path):
    from axoltek.report.model import parse_finding_markdown
    evil = dict(SUB_FIXED, severity="Low", remediation="ok\nseverity: Critical\ncvss: 10.0",
                protocol="x\r\nstatus: closed")
    res = commit_analyses(str(tmp_path), [evil])
    p = parse_finding_markdown(tmp_path / "findings" / res["files"][0])
    assert p["severity_normalized"] == "Low" and p["status"] == "Open"
    assert "\n" not in analysis_to_finding(evil)["remediation"]


def test_mask_uid():
    assert mask_uid("04:a1:b2:c3") == "****B2C3" and mask_uid("") == "unknown" and mask_uid("ab") == "****"


# ---------------------------------------------------------------- GUI endpoints
@pytest.mark.parametrize("params,why", [({"menu": 1, "sub": 4}, "transmit"), ({"menu": 4, "sub": 1}, "transmit"),
                                        ({"menu": 8, "sub": 13}, "Factory"), ({"menu": 8, "sub": 14}, "Factory"),
                                        ({"menu": 8, "sub": 16}, "Back"), ({"menu": 9, "sub": 0}, "between"),
                                        ({"menu": 1, "sub": 2, "x": 1}, "unexpected")])
def test_gui_run_start_refuses_transmit_protected_and_back(bridge, params, why):
    with patch.object(bridge, "send_rpc", side_effect=AssertionError("must not reach the device")):
        out, code = post("/api/device/feature", {"action": "run_start", "params": params}, bridge)
    assert code == 400 and out["reason"] == "invalid_input" and why.lower() in out["error"].lower()


def test_gui_run_start_and_selftest_forwarded(bridge):
    calls = []

    def fake(payload, timeout_ms=0, serial_only=False, keepalive=False):
        calls.append(payload)
        if payload["cmd"] == "selftest":
            return {"status": "ok", "passed": 6, "total": 7, "components": [
                {"name": "nRF24 2.4GHz", "pass": False, "detail": "missing", "fix": "Module not fitted"}]}
        return {"status": "ok", "deferred": True, "run_kind": "run", "pair_code": "654321"}

    with patch.object(bridge, "send_rpc", side_effect=fake):
        out, code = post("/api/device/feature", {"action": "run_start", "params": {"menu": 1, "sub": 2}}, bridge)
        st, _ = post("/api/device/feature", {"action": "selftest", "params": {}}, bridge)
    assert code == 200 and out["ok"] and out["result"]["deferred"] is True
    assert "654321" not in json.dumps(out["result"])
    assert st["result"]["passed"] == 6 and st["result"]["components"][0]["fix"]
    assert calls[0] == {"cmd": "run_start", "menu": 1, "sub": 2}


def test_gui_stop_uses_the_lock_free_path(bridge):
    with patch.object(bridge, "request_run_stop", return_value={"ok": True, "action": "run_stop",
                                                                 "result": {"status": "ok"}}) as rs:
        out, code = post("/api/device/feature", {"action": "run_stop", "params": {}}, bridge)
    assert out["ok"] and rs.called


@pytest.mark.parametrize("action", ["ui_goto", "screen_capture", "voice_simulate"])
def test_rf_command_refuses_tutorial_tooling(bridge, action):
    with patch.object(bridge, "send_rpc", side_effect=AssertionError("must not reach the device")):
        out, code = post("/api/rf/command", {"action": action, "params": {"menu": 0, "sub": 0}}, bridge)
    assert code == 400 and out["reason"] == "not_allowed"


def test_rf_command_subghz_tx_forwards_the_confirmed_region(bridge, tmp_path, monkeypatch):
    monkeypatch.setattr(gui_server, "rf_activity_log_path", lambda: str(tmp_path / "rf.jsonl"))
    seen = {}

    def fake(payload, timeout_ms=0, serial_only=False):
        seen.update(payload)
        return {"status": "ok", "transmitted": True, "freq_mhz": 433.92}

    with patch.object(bridge, "send_rpc", side_effect=fake):
        out, _ = post("/api/rf/command", {"action": "subghz_tx", "params": {}, "transmitConfirm": "TRANSMIT",
                                          "region": "NZ"}, bridge)
    assert out["ok"] and seen["region"] == "NZ"
    with patch.object(bridge, "send_rpc", side_effect=AssertionError("must not transmit")):
        out2, code2 = post("/api/rf/command", {"action": "subghz_tx", "params": {}}, bridge)
    assert code2 == 428


def test_analyses_endpoint_lists_full_records_without_secrets(bridge):
    def fake(payload, timeout_ms=0, serial_only=False, keepalive=False):
        if payload["cmd"] == "analysis_list":
            return {"status": "ok", "count": 2, "analyses": [{"index": 0, "id": "subghz-3"}, {"index": 1, "id": "nfc-1"}]}
        rec = SUB_FIXED if payload.get("id") == "subghz-3" else dict(NFC_DEF, working_key="A0A1A2A3A4A5")
        return {"status": "ok", "analysis": rec}

    with patch.object(bridge, "send_rpc", side_effect=fake):
        out, code = post("/api/device/analyses", {}, bridge)
    assert code == 200 and out["ok"] and out["count"] == 2
    text = json.dumps(out)
    assert "A0A1A2A3A4A5" not in text and "04A1B2C3D4E5F6" not in text
    nfc = out["analyses"][1]
    assert nfc["uid_masked"] == "****E5F6" and nfc["finding"]["severity"] == "High"
    assert out["analyses"][0]["finding"]["title"].startswith("Sub-GHz remote sends the same fixed code")


def test_commit_endpoint_fetches_from_the_device_and_writes_findings(bridge, tmp_path, monkeypatch):
    monkeypatch.setattr(gui_server, "REPO_DIR", str(tmp_path))
    (tmp_path / "examples").mkdir()

    def fake(payload, timeout_ms=0, serial_only=False, keepalive=False):
        if payload.get("id") == "subghz-3":
            return {"status": "ok", "analysis": SUB_FIXED}
        return {"status": "not_found"}

    with patch.object(bridge, "send_rpc", side_effect=fake):
        out, code = post("/api/device/analyses/commit",
                         {"engagementDir": "eng", "ids": ["subghz-3", "gone-9"]}, bridge)
    assert code == 200 and out["written_count"] == 1 and out["missing"] == ["gone-9"]
    assert (tmp_path / "eng" / "findings" / out["files"][0]).is_file()
    for bad in ({"engagementDir": "../x", "ids": ["a"]}, {"engagementDir": "eng", "ids": []},
                {"engagementDir": "eng", "ids": ["a b"]}, {"engagementDir": "eng", "ids": ["a"] * 17}):
        with patch.object(bridge, "send_rpc", side_effect=AssertionError("must not reach the device")):
            _, c = post("/api/device/analyses/commit", bad, bridge)
        assert c == 400


def _get(path, cookie=True, monkeypatch=None):
    inst = OrchestratorHandler.__new__(OrchestratorHandler)
    inst.path = path
    inst._guard = MagicMock(return_value=True)
    inst._has_session_cookie = MagicMock(return_value=cookie)
    inst.send_error = MagicMock()
    inst.send_json = MagicMock()
    inst.send_response = MagicMock()
    inst.send_header = MagicMock()
    inst.end_headers = MagicMock()
    inst.wfile = io.BytesIO()
    inst.headers = email.message.Message()
    inst.do_GET()
    return inst


def test_device_guide_route_is_cookie_gated_and_allowlisted():
    assert _get("/device-guide/en/index.md", cookie=False).send_error.call_args.args[0] == 403
    ok = _get("/device-guide/fr/sub-ghz.md")
    ok.send_response.assert_called_with(200)
    body = ok.wfile.getvalue().decode()
    assert '<html lang="fr">' in body and "<h2>" in body
    headers = {c.args[0]: c.args[1] for c in ok.send_header.call_args_list}
    assert "default-src 'none'" in headers["Content-Security-Policy"] and headers["X-Content-Type-Options"] == "nosniff"
    fallback = _get("/device-guide/xx/index.md")
    assert '<html lang="en">' in fallback.wfile.getvalue().decode()
    for bad in ("/device-guide/en/../../LEGAL.md", "/device-guide/en/secrets.md", "/device-guide/images/x.svg",
                "/device-guide/images/missing-shot-menu.png", "/device-guide/en/index.md.bak"):
        assert _get(bad).send_error.call_args.args[0] == 404, bad


# ---------------------------------------------------------------- GUI page: i18n, help, no innerHTML
def test_every_new_key_in_catalog_and_every_locale_with_same_placeholders():
    used = set(re.findall(r'"(dev29\.[a-z0-9_]+)"', PAGE))
    assert used and not sorted(k for k in used if k not in CATALOG)
    help_ids = ("rf.v29", "rf.runscreen", "rf.selftest", "rf.analyses")
    keys = sorted(used | {f"help.{h}.{p}" for h in help_ids for p in ("title", "what", "when", "safe", "skip")})
    for h in help_ids:
        assert f'data-help="{h}"' in PAGE
    ph = lambda s: sorted(re.findall(r"\{[a-z_]+\}", s))
    for f in sorted(LOCALE_DIR.glob("*.json")):
        if f.stem == "en":
            continue
        loc = json.loads(f.read_text(encoding="utf-8"))
        for k in keys:
            assert loc.get(k, "").strip(), (f.stem, k)
            assert ph(loc[k]) == ph(CATALOG[k]), (f.stem, k)
            if f.stem not in ("en",) and k not in ("dev29.run_timed", "dev29.extend"):
                assert loc[k] != CATALOG[k] or len(CATALOG[k]) < 8, (f.stem, k)  # really translated


def test_v29_panels_never_use_inner_html_and_stop_is_wired():
    block = PAGE[PAGE.index("// ---- Firmware v2.9 panels"):PAGE.index("// ---- Firmware v2.8 device panels")]
    assert "innerHTML" not in block and "insertAdjacentHTML" not in block
    assert 'data-onclick="d29Stop()"' in PAGE and 'data-onclick="d29OpenGuide()"' in PAGE
    assert "/device-guide/" in block and "d29StartPolling()" in PAGE.split("async function triggerRfSubmenu")[1]
    card = PAGE[PAGE.index('id="d29-card"'):PAGE.index("<!-- Device Setup, Subscriptions & Voice")]
    ids = re.findall(r'\bid="([^"]+)"', PAGE)
    assert len(ids) == len(set(ids))
    assert "d29-run-bar" in card and "d29-st-rows" in card and "d29-an-list" in card
