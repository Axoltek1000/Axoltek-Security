# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Firmware v2.9.3 timing audit, SECTIONS 2-4 (P1 / P2 / P3 item fixes) and the section-6
acceptance harness (tools/axoltek/rf/acceptance_v29.py).

Host-side checks only (the device firmware is not part of this repository). The
harness is tested with a fake serial link: no port is opened, nothing is sent to hardware.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from axoltek.rf import acceptance_v29 as acc
from axoltek.rf.capture_findings import analysis_to_finding
from axoltek.rf.wireless_assessor import WirelessPhysicalAssessor

ROOT = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------------------
# Acceptance harness: safety rules (pure logic)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("port", ["COM7", "com7", r"\\.\COM7", " COM7 "])
def test_harness_refuses_a_configured_port(port, monkeypatch):
    monkeypatch.setenv(acc.REFUSED_PORTS_ENV, "COM7, COM12")
    with pytest.raises(acc.AcceptanceRefused):
        acc.normalise_port(port)


def test_harness_refuses_nothing_by_default(monkeypatch):
    monkeypatch.delenv(acc.REFUSED_PORTS_ENV, raising=False)
    monkeypatch.setattr(acc, "_EXTRA_REFUSED", set())
    assert acc.refused_ports() == frozenset()
    assert acc.normalise_port("COM7") == "COM7"


@pytest.mark.parametrize("port", ["", None, "   "])
def test_harness_requires_a_port(port):
    with pytest.raises(acc.AcceptanceRefused):
        acc.normalise_port(port)


def test_harness_accepts_the_device_port():
    assert acc.normalise_port("COM3") == "COM3"


def test_port_is_a_required_cli_argument():
    with pytest.raises(SystemExit):
        acc.build_parser().parse_args([])

def test_refuse_port_cli_argument_refuses_before_anything_opens(monkeypatch):
    monkeypatch.delenv(acc.REFUSED_PORTS_ENV, raising=False)
    monkeypatch.setattr(acc, "_EXTRA_REFUSED", set())
    assert acc.main(["--port", "COM7", "--refuse-port", "COM7", "--list"]) == 2


def test_transmit_and_protected_tables_match_the_gui_server():
    import gui_server
    assert {m: tuple(v) for m, v in gui_server.RF_TRANSMIT_SUBMENUS.items()} == acc.TRANSMIT_ITEMS
    assert {m: tuple(v) for m, v in gui_server.RUN_START_PROTECTED.items()} == acc.PROTECTED_ITEMS


def test_receive_items_never_include_transmit_or_protected():
    for (m, s) in acc.RECEIVE_ITEMS:
        assert not acc.is_transmit_or_protected(m, s), (m, s)


@pytest.mark.parametrize("item", [(0, 2), (0, 10), (1, 4), (2, 2), (3, 3), (4, 1), (4, 3), (5, 0), (8, 13), (8, 14)])
def test_unsafe_items_are_refused(item):
    with pytest.raises(acc.AcceptanceRefused):
        acc.check_item_allowed(*item)
    with pytest.raises(acc.AcceptanceRefused):
        acc.check_command_allowed({"cmd": "run_start", "menu": item[0], "sub": item[1]})


def test_items_not_on_the_receive_list_are_refused():
    for item in ((0, 9), (6, 0), (2, 1), (8, 0)):     # WireGuard, Ollama, key audit, Wi-Fi picker
        with pytest.raises(acc.AcceptanceRefused):
            acc.check_item_allowed(*item)


def test_only_allow_listed_commands_are_sent():
    for cmd in ("subghz_tx", "ir_tx", "play_saved_remote", "factory_reset", "ui_input", "usb_session"):
        with pytest.raises(acc.AcceptanceRefused):
            acc.check_command_allowed({"cmd": cmd})
    acc.check_command_allowed({"cmd": "run_status"})


def test_parse_items():
    assert acc.parse_items("3/0, 3/1,3/0") == [(3, 0), (3, 1)]
    assert acc.parse_items("") == sorted(acc.RECEIVE_ITEMS)
    with pytest.raises(acc.AcceptanceRefused):
        acc.parse_items("3/3")
    with pytest.raises(acc.AcceptanceRefused):
        acc.parse_items("x")


def test_redact_removes_secrets():
    out = acc.redact({"session_token": "abc", "a": [{"pair_code": "123456"}], "ok": 1})
    assert out == {"session_token": "<redacted>", "a": [{"pair_code": "<redacted>"}], "ok": 1}


# ---------------------------------------------------------------------------
# Acceptance harness: run evaluation (pure logic)
# ---------------------------------------------------------------------------

SPECS = {"fw_version": "2.9.3", "menus": [[] for _ in range(9)]}
SPECS["menus"][3] = [{"default_ms": 15000, "record_type": "ble"}, {"default_ms": 30000, "record_type": "ble"}]


def test_run_finished_uses_the_sequence_number():
    st = {"run": {"active": False, "last": {"seq": 4}}}
    assert not acc.run_finished(st, 5)                 # the previous run's result: not ours
    st["run"]["last"]["seq"] = 5
    assert acc.run_finished(st, 5)
    st["run"]["active"] = True
    assert not acc.run_finished(st, 5)
    assert not acc.run_finished({"run": {"last": {"seq": 9}}, "pending_action": {"menu": 3}}, 5)


def test_evaluate_run_pass_and_failures():
    good = {"outcome": "DONE", "elapsed_ms": 14800, "stop_why": ""}
    rec = {"type": "ble", "duration_ms": 14800, "verdict": "CLEAN"}
    assert acc.evaluate_run(15000, good, "ble", rec) == []
    short = dict(good, elapsed_ms=200)
    assert any("less than 95" in p for p in acc.evaluate_run(15000, short, "ble", rec))
    stopped = dict(good, stop_why="button")
    assert any("stopped early" in p for p in acc.evaluate_run(15000, stopped, "ble", rec))
    assert any("no analysis record" in p for p in acc.evaluate_run(15000, good, "ble", None))
    assert any("record type" in p for p in acc.evaluate_run(15000, good, "ble", dict(rec, type="nrf24")))
    assert any("no verdict" in p for p in acc.evaluate_run(15000, good, "ble", dict(rec, verdict="")))
    fault = {"outcome": "ERROR", "elapsed_ms": 15000, "stop_why": "", "reason": "BLE init failed"}
    assert any("NOT EVALUATED" in p for p in acc.evaluate_run(15000, fault, "ble", rec))
    # self-ending items (default 0) have no duration floor
    assert acc.evaluate_run(0, dict(good, elapsed_ms=3000), "ble", rec) == []
    # capture items write no record when nothing was heard
    assert acc.evaluate_run(20000, {"outcome": "NOTHING FOUND", "elapsed_ms": 20000}, "ir", None) == []


def test_evaluate_negative_run_stop():
    assert acc.evaluate_run(0, {"stop_why": "rpc_run_stop"}, "ble", None, expect_stop_why="rpc_run_stop") == []
    assert acc.evaluate_run(0, {"stop_why": ""}, "ble", None, expect_stop_why="rpc_run_stop")


def test_fault_record_is_reported_not_evaluated():
    rec = {"type": "ble", "outcome": "ERROR", "verdict": "NOT EVALUATED", "reason": "BLE init failed",
           "duration_ms": 1200, "id": "a1"}
    assert acc.fault_is_not_evaluated(rec)


class FakeSerial:
    """Scripted device: answers the allow-listed commands; records everything written."""

    def __init__(self, port, *, outcome="DONE", elapsed=15000, stop_why=""):
        self.port, self.written, self.lines = port, [], []
        self.seq, self.outcome, self.elapsed, self.stop_why = 4, outcome, elapsed, stop_why
        self.polls = 0

    def write(self, data):
        req = json.loads(data.decode().strip())
        self.written.append(req)
        cmd = req["cmd"]
        if cmd == "verify_pair_code":
            rep = {"status": "ok", "cmd": cmd, "gui_paired": True, "session_token": "s3cr3t"}
        elif cmd == "run_specs":
            rep = dict(SPECS, status="ok", cmd=cmd)
        elif cmd == "run_start":
            rep = {"status": "ok", "deferred": True, "expect_seq": self.seq + 1, "default_ms": 15000}
        elif cmd == "run_stop":
            rep = {"status": "ok", "was_active": True}
            self.stop_why = "rpc_run_stop"
        elif cmd == "run_status":
            self.polls += 1
            done = self.polls >= 2
            last = {"seq": self.seq + 1 if done else self.seq, "outcome": self.outcome, "elapsed_ms": self.elapsed,
                    "stop_why": self.stop_why, "analysis_id": "an7" if done else "old"}
            rep = {"status": "ok", "cmd": cmd, "run": {"active": not done, "last": last}}
        elif cmd == "analysis_get":
            rep = {"status": "ok", "cmd": cmd, "analysis": {"id": req["id"], "type": "ble", "verdict": "CLEAN",
                                                           "duration_ms": self.elapsed, "outcome": self.outcome}}
        else:
            rep = {"status": "unknown"}
        self.lines.append(b'{"evt":{"type":"noise"}}\n')
        self.lines.append((json.dumps(rep) + "\n").encode())

    def readline(self):
        return self.lines.pop(0) if self.lines else b""

    def close(self):
        pass


def test_full_run_against_a_fake_device(monkeypatch):
    monkeypatch.setattr(acc, "POLL_S", 0.0)
    fake = {}

    def opener(port):
        fake["s"] = FakeSerial(port)
        return fake["s"]

    logs = []
    with acc.SerialRpc("COM3", opener=opener) as rpc:
        rep = acc.run_acceptance(rpc, [(3, 0)], negative=False, pin=None, log=logs.append)
    assert rep["passed"] == rep["total"] == 1, rep
    sent = [w["cmd"] for w in fake["s"].written]
    assert sent[0] == "verify_pair_code" and fake["s"].written[0]["code"] == "AUTO"
    assert set(sent) <= acc.ALLOWED_COMMANDS
    assert {"menu": 3, "sub": 0} == {k: fake["s"].written[sent.index("run_start")][k] for k in ("menu", "sub")}
    assert "s3cr3t" not in json.dumps(acc.redact(rep)) and "s3cr3t" not in " ".join(logs)


def test_short_run_fails_against_a_fake_device(monkeypatch):
    monkeypatch.setattr(acc, "POLL_S", 0.0)
    with acc.SerialRpc("COM3", opener=lambda p: FakeSerial(p, elapsed=200)) as rpc:
        rep = acc.run_acceptance(rpc, [(3, 0)], negative=False, pin="123-456", log=lambda _m: None)
    assert rep["passed"] == 0


def test_negative_check_against_a_fake_device(monkeypatch):
    monkeypatch.setattr(acc, "POLL_S", 0.0)
    monkeypatch.setattr(acc, "NEGATIVE_STOP_AFTER_S", 0.0)
    with acc.SerialRpc("COM3", opener=lambda p: FakeSerial(p)) as rpc:
        res = acc.run_negative(rpc, sleep=lambda _s: None)
    assert res["pass"], res


def test_serial_client_refuses_a_configured_port_before_opening(monkeypatch):
    monkeypatch.setenv(acc.REFUSED_PORTS_ENV, "COM7")
    opened = []
    with pytest.raises(acc.AcceptanceRefused):
        acc.SerialRpc("COM7", opener=lambda p: opened.append(p))
    assert opened == []


# ---------------------------------------------------------------------------
# Firmware P2 / P3 item fixes (source level)


# ---------------------------------------------------------------------------
# Platform: findings / report / intake
# ---------------------------------------------------------------------------

def test_selftest_record_becomes_instrument_health():
    f = analysis_to_finding({"type": "selftest", "outcome": "ERROR", "verdict": "FAULT", "passed": 8, "total": 9,
                             "failed_parts": "nRF24 2.4GHz", "speaker_loopback": "pass", "duration_ms": 4000,
                             "id": "st1"})
    assert f["severity"] == "Info" and "Instrument health: 8/9" in f["title"]
    assert "nRF24" in f["description"] and "NOT EVALUATED" in f["description"]


def test_ir_tx_and_audio_records():
    f = analysis_to_finding({"type": "ir_tx", "outcome": "DONE", "verdict": "TARGET-REACTED", "severity": "Low",
                             "item": "PROJECTOR IR TEST", "codes_sent": 2, "duration_ms": 0, "id": "t1"})
    assert "operator confirmed" in f["title"].lower()
    a = analysis_to_finding({"type": "audio", "outcome": "DONE", "verdict": "MEASURED", "leq_dba": 41.2,
                             "unit": "dB(A) uncal.", "duration_ms": 30000, "id": "a1"})
    assert "leq dba 41.2" in a["description"]


def test_nfc_rejected_keys_state_their_coverage():
    f = analysis_to_finding({"type": "nfc", "verdict": "CLONEABLE", "severity": "Medium",
                             "card_type": "MIFARE Classic 1K", "uid_hex": "04AABBCC",
                             "key_audit_coverage": "KeyA sector-0 only (4 default keys)", "id": "n1"})
    assert "KeyA sector-0 only" in f["description"]


def _bleed(cps):
    res = WirelessPhysicalAssessor.evaluate_posture(networks=[], field_checkpoints=cps)
    return [x for x in res["findings"] if x["id"].startswith("DOM13-RF-BLEED")]


def test_field_walk_boundary_measurement_feeds_rf_bleed():
    cp = {"step": 1, "completed": True, "rssi_measured": True, "rssi_dbm": -50, "target_ssid": "CorpNet"}
    assert _bleed([cp]) and "CorpNet" in _bleed([cp])[0]["title"]
    assert not _bleed([dict(cp, rssi_measured=False)])        # stale scan value: not a measurement
    assert not _bleed([dict(cp, step=3)])                      # indoors: not the boundary
    assert not _bleed([dict(cp, rssi_dbm=-80)])
    assert not _bleed([dict(cp, rssi_dbm=None)])


def test_intake_judges_freshness_on_sent_at():
    from axoltek.alerting import intake
    now = 1_800_000_000.0
    iso = lambda t: __import__("datetime").datetime.fromtimestamp(t, __import__("datetime").timezone.utc) \
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    base = {"v": 1, "device_id": "aabbccddeeff", "seq": 1, "boot": 1, "type": "tripwire", "src_ip": "",
            "src_mac": "", "dst_port": 0, "detail": ""}
    if "tripwire" not in intake.DEVICE_TYPES:
        base["type"] = sorted(intake.DEVICE_TYPES)[0]
    old_queued = dict(base, ts=iso(now - 3600), sent_at=iso(now - 2))
    assert intake.validate_device(old_queued, now, 300)["sent_at"]
    with pytest.raises(intake.Reject):                       # an old SEND is still a replay
        intake.validate_device(dict(base, ts=iso(now - 3600), sent_at=iso(now - 3600)), now, 300)
    with pytest.raises(intake.Reject):                       # event after its own send stamp
        intake.validate_device(dict(base, ts=iso(now + 1000), sent_at=iso(now)), now, 300)
    with pytest.raises(intake.Reject):                       # older firmware: ts window unchanged
        intake.validate_device(dict(base, ts=iso(now - 3600)), now, 300)
    assert intake.validate_device(dict(base, ts=iso(now - 5)), now, 300)


def test_gui_net_diag_timeouts_cover_the_firmware_worst_case():
    import gui_server
    ping = gui_server._dv_net_diag({"op": "ping", "host": "example.com"})
    assert ping["count"] == 10 and ping["timeout_ms"] == 2500 + 3200 * 10
    assert gui_server._dv_net_diag({"op": "dns", "host": "example.com"})["timeout_ms"] == 16000
    assert gui_server._dv_net_diag({"op": "tcp", "host": "example.com", "port": 443})["timeout_ms"] == 12000
    assert gui_server._dv_net_diag({"op": "speed"})["timeout_ms"] == 50000
