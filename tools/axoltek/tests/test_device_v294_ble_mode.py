# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Firmware / platform v2.9.4: "restart into Bluetooth mode".

v2.9.3 hardware showed ESP-SR (~52 KB internal, permanent, never stoppable) + Wi-Fi/AP/HTTP +
the NimBLE stack cannot share internal RAM. v2.9.4 restarts the device into a Bluetooth mode
(no ESP-SR this boot, BLE first, Wi-Fi only when the measured RAM allows it) with a one-shot
pending op in RTC no-init RAM, and the platform reconnects across the restart.

Host-side checks only (the device firmware is not part of this repository). The
bridge and the acceptance harness are tested with a fake serial link that drops and comes back:
no real port is opened and nothing reaches hardware.
"""
from __future__ import annotations

import json
import re
import sys
import types
from pathlib import Path
from typing import Any, Dict, List

import pytest

from axoltek.rf import acceptance_v29 as acc
from axoltek.rf import device_bridge as db

ROOT = Path(__file__).resolve().parents[3]
TOOLS = ROOT / "tools"
LOCALES = ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


# =============================================================================
# Firmware (source level)


# =============================================================================
# Platform: i18n + GUI
# =============================================================================

def test_new_gui_strings_exist_in_every_locale():
    from axoltek.i18n import CATALOG
    keys = [k for k in CATALOG if k.startswith("dev29.bt_")]
    assert len(keys) >= 14
    for lang in LOCALES:
        data = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        for k in keys:
            assert k in data and data[k].strip(), (lang, k)
            assert set(re.findall(r"\{\w+\}", data[k])) == set(re.findall(r"\{\w+\}", CATALOG[k])), (lang, k)


def test_gui_allows_bt_mode_actions_and_shows_restarting_state():
    gui = _read(TOOLS / "gui_server.py")
    assert '"ble_mode_enter": _dv_empty' in gui and '"ble_mode_exit": _dv_empty' in gui
    assert '"selftest": _dv_simple(ble_mode=("bool",))' in gui
    for k in ("dev29.bt_restarting", "dev29.bt_reconnected", "dev29.bt_reason_restart_timeout", "d29BleMode"):
        assert k in gui, k
    # the transmit-class list the GUI uses for its start list is unchanged
    assert "AXOLTEK_TRANSMIT_SUBMENUS" in gui


# =============================================================================
# Bridge: reconnect across the restart (fake serial that drops and comes back)
# =============================================================================

class FakeDevice:
    """A tiny device model: answers JSON lines, restarts into / out of BT mode, disappears from
    the port list for a while, then comes back with the run contract intact."""

    def __init__(self, down_polls: int = 3, run_polls: int = 2):
        self.ble_mode = False
        self.present = True
        self.down_polls = down_polls
        self.run_polls = run_polls
        self.seq = 10
        self.last_seq = 10
        self.pending_seq = 0
        self.port_checks = 0
        self.opened: List[str] = []
        self.sent: List[Dict[str, Any]] = []
        self.paired = False

    def port_list(self) -> List[str]:
        if not self.present:
            self.port_checks += 1
            if self.port_checks >= self.down_polls:
                self.present = True
        return (["COM3"] if self.present else []) + ["COM7"]     # another device's port: never opened

    def handle(self, req: Dict[str, Any]) -> Dict[str, Any]:
        self.sent.append(req)
        cmd = req.get("cmd")
        if cmd == "ble_scan" and not self.ble_mode:
            expect = self.seq + 1
            self.pending_seq = expect
            self.present = False            # restarts after the reply
            self.port_checks = 0
            self.ble_mode = True
            self.paired = False
            return {"status": "ok", "cmd": "ble_scan", "restarting": True, "restarting_for_ble": True,
                    "restart_mode": "ble", "expect_seq": expect, "auto_run": True, "restart_eta_ms": 12000,
                    "duration_ms": 15000}
        if cmd == "ble_mode_exit":
            self.present = False
            self.port_checks = 0
            self.ble_mode = False
            return {"status": "ok", "restarting": True, "restarting_for_ble": False, "restart_mode": "normal",
                    "expect_seq": self.seq, "auto_run": False}
        if cmd == "status":
            return {"status": "ok", "app": "Axoltek OS", "version": "2.9.4", "ble_mode": self.ble_mode}
        if cmd == "verify_pair_code":
            self.paired = req.get("code") == "AUTO"
            return {"status": "ok", "gui_paired": self.paired}
        if cmd == "run_status":
            if self.pending_seq:
                self.run_polls -= 1
                if self.run_polls > 0:
                    self.seq = self.pending_seq
                    return {"status": "ok", "cmd": "run_status", "ble_mode": self.ble_mode,
                            "run": {"active": True, "seq": self.seq, "last": {"seq": self.last_seq}}}
                self.last_seq = self.pending_seq
                self.pending_seq = 0
            return {"status": "ok", "cmd": "run_status", "ble_mode": self.ble_mode,
                    "run": {"active": False, "seq": self.seq,
                            "last": {"seq": self.last_seq, "outcome": "DONE", "analysis_id": "ble-7",
                                     "elapsed_ms": 15020, "stop_why": ""}}}
        if cmd == "analysis_get":
            return {"status": "ok", "cmd": "analysis_get", "analysis": {
                "type": "ble", "id": "ble-7", "outcome": "DONE", "total_devices": 5, "tracker_count": 1,
                "skimmer_candidates": 0, "strongest_rssi": -61, "strongest_device": "AA:BB:**:**:**:FF",
                "separated_persistent": 0, "duration_ms": 15020, "verdict": "TRACKERS-NEARBY"}}
        if cmd == "run_specs":
            return {"status": "ok", "cmd": "run_specs", "rpc_defaults": {"ble_scan": 15000}, "menus": []}
        return {"status": "ok"}


class FakeSerial:
    def __init__(self, dev: FakeDevice, port: str, *a: Any, **kw: Any):
        if port == "COM7":
            raise AssertionError("COM7 must never be opened")
        if not dev.present:
            raise OSError("port not present")
        dev.opened.append(port)
        self.dev = dev
        self.out: List[bytes] = []
        self.dtr = self.rts = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    @property
    def in_waiting(self) -> int:
        return 0

    def read(self, n: int = 1) -> bytes:
        return b""

    def reset_input_buffer(self) -> None:
        pass

    def write(self, data: bytes) -> int:
        for line in data.decode("utf-8").splitlines():
            if line.strip():
                self.out.append((json.dumps(self.dev.handle(json.loads(line))) + "\n").encode("utf-8"))
        return len(data)

    def flush(self) -> None:
        pass

    def readline(self) -> bytes:
        return self.out.pop(0) if self.out else b""

    def close(self) -> None:
        pass


@pytest.fixture()
def fake_bridge(monkeypatch):
    dev = FakeDevice()
    fake_serial = types.SimpleNamespace(Serial=lambda port, *a, **kw: FakeSerial(dev, port, *a, **kw))
    monkeypatch.setitem(sys.modules, "serial", fake_serial)
    monkeypatch.setattr(db, "DEVICE_RESTART_SETTLE_S", 0.0)
    monkeypatch.setattr(db, "DEVICE_RESTART_POLL_S", 0.0)
    br = db.AxoltekDeviceBridge(preferred_port="auto")
    br.transport_mode = "usb"                       # never the HTTP fallback in tests
    br.state["port"] = "COM3"
    monkeypatch.setattr(br, "detect_port", lambda: "COM3" if dev.present else None)
    monkeypatch.setattr(br, "_list_serial_ports", dev.port_list)
    br._paired_via = "usb_auto"
    return br, dev


def test_restart_info_parsing():
    assert db.AxoltekDeviceBridge.restart_info({"status": "ok"}) is None
    assert db.AxoltekDeviceBridge.restart_info({"restarting": False}) is None
    info = db.AxoltekDeviceBridge.restart_info({"restarting": True, "restarting_for_ble": True, "expect_seq": "12"})
    assert info["mode"] == "ble" and info["expect_seq"] == 12 and info["auto_run"] is True
    info = db.AxoltekDeviceBridge.restart_info({"restarting": True, "restart_mode": "normal", "auto_run": False})
    assert info["mode"] == "normal" and info["auto_run"] is False


def test_ble_scan_reconnects_across_the_restart_and_reads_the_record(fake_bridge):
    br, dev = fake_bridge
    out = br.execute_command("ble_scan", {})
    assert out["ok"], out
    ble = out["ble"]
    assert ble["total_devices"] == 5 and ble["tracker_count"] == 1 and ble["analysis_id"] == "ble-7"
    assert ble["outcome"] == "DONE"
    # the port went away and came back; only COM3 was ever opened
    assert dev.port_checks >= 1 and set(dev.opened) == {"COM3"}
    cmds = [r["cmd"] for r in dev.sent]
    # re-paired over USB AUTO after the restart, then followed run_status to expect_seq
    i_scan = cmds.index("ble_scan")
    assert "verify_pair_code" in cmds[i_scan:]
    assert cmds.index("verify_pair_code", i_scan) < cmds.index("run_status", i_scan)
    assert cmds[-1] == "analysis_get"
    assert not any(r.get("code") not in (None, "AUTO") for r in dev.sent)     # never a PIN
    assert "device_restarting" not in br.state
    assert "ble_scan" in br.assessed_checks


def test_restart_waits_for_the_announced_mode(fake_bridge):
    br, dev = fake_bridge
    # device "comes back" but still in normal mode for a while: not accepted as the restart
    dev.present = False
    dev.ble_mode = False
    replies = iter([False, False, True])

    def port_list():
        dev.present = True
        dev.ble_mode = next(replies, True)
        return ["COM3"]
    br._list_serial_ports = port_list
    ticks = iter(range(0, 1000))
    out = br.await_device_restart({"mode": "ble", "expect_seq": 0, "auto_run": True}, wait_run=False,
                                  sleep=lambda s: None, clock=lambda: float(next(ticks)))
    assert out["reconnected"] and out["mode"] == "ble"
    statuses = [r for r in dev.sent if r["cmd"] == "status"]
    assert len(statuses) >= 3


def test_restart_timeout_is_reported_not_faked(fake_bridge):
    br, dev = fake_bridge
    dev.present = False
    dev.down_polls = 10 ** 9
    t = iter(range(0, 10 ** 6, 5))
    out = br.await_device_restart({"mode": "ble", "expect_seq": 3, "auto_run": True},
                                  sleep=lambda s: None, clock=lambda: float(next(t)))
    assert out["reconnected"] is False and out["error"] == "device_not_back"
    assert not out["seq_reached"]
    assert not any(r["cmd"] == "status" for r in dev.sent)       # never talked to another port
    assert "device_restarting" not in br.state


def test_pin_session_is_not_resent_after_a_restart(fake_bridge):
    br, dev = fake_bridge
    br._paired_via = "pin"
    br._wifi_session_token = "x" * 32
    assert br._repair_after_restart() == "pin_required"
    assert br._wifi_session_token is None and br.state["gui_paired"] is False
    assert not any(r["cmd"] == "verify_pair_code" for r in dev.sent)


def test_ble_mode_exit_reconnects_without_waiting_for_a_run(fake_bridge):
    br, dev = fake_bridge
    dev.ble_mode = True
    out = br.execute_command("ble_mode_exit", {})
    assert out["ok"], out
    rs = out["result"]["restart"]
    assert rs["reconnected"] and rs["mode"] == "normal" and rs["seq_reached"] is False
    assert not any(r["cmd"] == "run_status" for r in dev.sent)


def test_poll_run_status_reports_the_restart(fake_bridge):
    br, _ = fake_bridge
    br.state["device_restarting"] = {"mode": "ble", "expect_seq": 4, "since": 0}
    out = br.poll_run_status()
    assert out["ok"] and out["result"]["device_restarting"]["mode"] == "ble"


def test_bridge_command_tables():
    assert "ble_mode_enter" in db.V29_RPC_COMMANDS and "ble_mode_exit" in db.V29_RPC_COMMANDS
    assert "ble_mode" in db.V29_RPC_COMMANDS["selftest"][0]
    # starting / mode changes stay USB serial only
    assert {"ble_mode_enter", "ble_mode_exit", "selftest", "run_start"} <= db.V29_SERIAL_ONLY_ACTIONS


# =============================================================================
# Acceptance harness: reconnect across the restart (still receive-only, never another port)
# =============================================================================

class HarnessDevice(FakeDevice):
    def handle(self, req):
        self.sent.append(req)
        cmd = req.get("cmd")
        if cmd == "run_start" and req.get("menu") == 3 and req.get("sub") in (0, 1) and not self.ble_mode:
            expect = self.seq + 1
            self.pending_seq = expect
            self.present = False
            self.port_checks = 0
            self.ble_mode = True
            return {"status": "ok", "deferred": True, "run_kind": "run", "menu": 3, "sub": req["sub"],
                    "default_ms": 15000, "restarting": True, "restarting_for_ble": True, "restart_mode": "ble",
                    "expect_seq": expect, "auto_run": True}
        self.sent.pop()
        return super().handle(req)


def _harness(dev: HarnessDevice, monkeypatch, stale: List[str] = ()):
    monkeypatch.setattr(acc, "RESTART_SETTLE_S", 0.0)
    monkeypatch.setattr(acc, "RESTART_POLL_S", 0.0)
    monkeypatch.setattr(acc, "POLL_S", 0.0)
    state = {"opens": 0}

    def opener(port):
        state["opens"] += 1
        dev.port_list()
        s = FakeSerial(dev, port)
        s.out.extend((x + "\n").encode() for x in stale)
        s.reset_input_buffer = lambda: s.out.clear()
        return s
    return acc.SerialRpc("COM3", opener=opener), state


def test_harness_follows_the_bt_mode_restart(monkeypatch):
    dev = HarnessDevice(down_polls=3)
    rpc, state = _harness(dev, monkeypatch)
    specs = {"menus": [[{}] * 12, [], [], [{"default_ms": 15000, "record_type": "ble"}] * 4]}
    with rpc:
        res = acc.run_item(rpc, specs, 3, 0, pin=None, sleep=lambda s: None)
    assert res["pass"], res
    assert res["restart"]["mode"] == "ble" and res["ble_mode"] is True
    assert state["opens"] >= 2                                   # closed and reopened the SAME port
    assert set(dev.opened) == {"COM3"}
    cmds = [r["cmd"] for r in dev.sent]
    assert set(cmds) <= acc.ALLOWED_COMMANDS
    assert cmds.index("verify_pair_code") > cmds.index("run_start")


def test_harness_drains_a_late_reply_before_the_next_command(monkeypatch):
    dev = HarnessDevice()
    stale = [json.dumps({"status": "ok", "cmd": "run_status", "run": {"last": {"seq": 99}}}),
             json.dumps({"status": "ok", "deferred": True, "expect_seq": 99})]
    rpc, _ = _harness(dev, monkeypatch, stale=stale)
    with rpc:
        r = rpc.call({"cmd": "verify_pair_code", "code": "AUTO"})
    assert r.get("gui_paired") is True                          # the stale lines were not taken as the reply


def test_harness_still_refuses_transmit_and_a_configured_port(monkeypatch):
    monkeypatch.setenv(acc.REFUSED_PORTS_ENV, "COM7")
    with pytest.raises(acc.AcceptanceRefused):
        acc.check_item_allowed(3, 3)                             # BadBLE stays transmit-class
    with pytest.raises(acc.AcceptanceRefused):
        acc.SerialRpc("COM7")
    assert "ble_mode_enter" not in acc.ALLOWED_COMMANDS and "status" not in acc.ALLOWED_COMMANDS
