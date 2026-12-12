# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""v2.9.4 task B: the serial / HTTP RPC stays responsive during every run, and the run contract.

Hardware evidence (v2.9.3, 2026-11-20): Net diagnostics 0/8 gave no run_status reply for > 4 s,
the self-test blocked the RPC loop for about 60 s, timed receive items reported default_ms 0, LAN
sweeps that finished at 37-38 s were flagged against a 45 s window, and the acceptance harness
read late replies as answers to later commands (3/0 BLE matched to the hopper's record).

Checks (source level for the firmware, behaviour for the Python harness / bridge):
  * blocking network calls in run bodies are polled through the shared run-screen pump
    (async DNS, non-blocking connect, raw polled HTTP GET, pumped ping-stop wait);
  * the self-test pumps the RPC between every probe and inside the mic / speaker waits;
  * run_specs: every timed receive item reports a non-zero default_ms and a mode
    ("fixed" / "bounded"); run.last.completed and the analysis record's "completed";
  * every reply carries the request's cmd (+ echoed id);
  * acceptance_v29 / device_bridge match replies by cmd / id and drop stale lines.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from axoltek.rf import acceptance_v29 as acc
from axoltek.rf import device_bridge as db

ROOT = Path(__file__).resolve().parents[3]


# =============================================================================
# 1. Polled steps: nothing in a run body blocks the RPC for more than ~250 ms


# =============================================================================
# 2. run_specs: non-zero default_ms + mode for every timed receive item
# =============================================================================


def test_wifi_scan_bound_formula_matches_the_firmware():
    # Python mirror of wifiScanBoundMs(): per pass 13 ch x dwell x 1.25 + 1 s.
    def bound(passes, active):
        total = 0
        for p in range(passes):
            passive = (p == passes - 1) if passes >= 3 else (p % 2 == 1)
            ms = 260 if passive else active
            total += ms * 13 * 5 // 4 + 1000
        return total
    assert bound(3, 150) == 12099 and bound(1, 180) == 3925
    real_3pass = (150 + 150 + 260) * 13            # dwell time alone
    assert real_3pass <= bound(3, 150)


# =============================================================================
# 3. Natural completion: run.last.completed + bounded items


# =============================================================================
# 4. Every reply carries the request's cmd (and echoes "id")
# =============================================================================


def _py_tag(out: str, cmd: str, rid=None) -> dict:
    """Python model of rpcTagReply(): what a client sees on the wire."""
    obj = json.loads(out)
    if "cmd" not in obj:
        obj = {"cmd": cmd, **obj}
    elif obj["cmd"] != cmd and "req_cmd" not in obj:
        obj = {"req_cmd": cmd, **obj}
    if rid is not None and "id" not in obj:
        obj["id"] = rid
    return obj


def test_tag_model_and_matcher_agree():
    assert acc.reply_matches(_py_tag('{"status":"ok"}', "run_status", 7), "run_status", 7)
    assert not acc.reply_matches(_py_tag('{"status":"ok"}', "run_status", 7), "run_start", 8)
    canary = _py_tag('{"status":"ok","cmd":"canary_ui"}', "ui_input")
    assert acc.reply_matches(canary, "ui_input") and db.rpc_reply_matches(canary, "ui_input")
    # analysis_get: "id" is the record id parameter, matched by cmd only
    rec = _py_tag('{"status":"ok","analysis":{"id":"ble-3"}}', "analysis_get", "ble-3")
    assert acc.reply_matches(rec, "analysis_get", None)
    # older firmware (no cmd at all) is still accepted; events never are
    assert acc.reply_matches({"status": "ok"}, "run_start", 3)
    assert not acc.reply_matches({"evt": {"type": "x"}}, "run_status")
    assert not db.rpc_reply_matches({"status": "ok", "cmd": "subghz_hop"}, "run_status")


# =============================================================================
# 5. Harness matching with a fake serial that emits late / stale replies
# =============================================================================

SPECS = {"status": "ok", "cmd": "run_specs", "fw_version": "2.9.4", "contract": 2,
         "menus": [[{"label": "Wi-Fi scan", "kind": "run", "default_ms": 12100, "mode": "bounded",
                     "record_type": "wifi_scan"}] + [{"kind": "run", "default_ms": 45000, "mode": "bounded",
                                                       "record_type": "lan"}] * 11,
                   [{"kind": "instant"}, {"kind": "run", "default_ms": 8000, "mode": "fixed",
                                          "record_type": "subghz_activity"}]]}


class LateSerial:
    """Fake device that answers with contract-2 tags but ALSO leaves late replies of earlier
    commands on the line (and injects stale lines after the drain, as a slow device would)."""

    def __init__(self, port, *, elapsed=8200, completed=True, mode="fixed"):
        self.port = port
        self.written, self.out = [], []
        self.seq = 10
        self.elapsed, self.completed, self.mode = elapsed, completed, mode
        self.polls = 0
        self.started = None

    def reset_input_buffer(self):
        self.out.clear()

    def write(self, data):
        req = json.loads(data.decode().strip())
        self.written.append(req)
        cmd, rid = req["cmd"], req.get("id")
        # a late reply of an EARLIER command lands right after the drain, before ours
        self.out.append((json.dumps({"status": "ok", "cmd": "run_status", "id": -1,
                                     "run": {"active": False, "last": {"seq": 3, "analysis_id": "subghz_activity-8"}}})
                         + "\n").encode())
        self.out.append((json.dumps({"status": "ok", "cmd": "run_start", "deferred": True, "expect_seq": 4})
                         + "\n").encode())
        if cmd == "verify_pair_code":
            rep = {"status": "ok", "gui_paired": True}
        elif cmd == "run_specs":
            rep = dict(SPECS)
        elif cmd == "run_start":
            self.started = (req["menu"], req["sub"])
            rep = {"status": "ok", "deferred": True, "expect_seq": self.seq + 1,
                   "default_ms": 8000 if self.mode == "fixed" else 45000, "mode": self.mode}
        elif cmd == "run_status":
            self.polls += 1
            done = self.polls >= 2
            last = {"seq": self.seq + 1 if done else self.seq, "outcome": "NOTHING FOUND",
                    "elapsed_ms": self.elapsed, "stop_why": "", "completed": self.completed,
                    "mode": self.mode, "analysis_id": "rec-11" if done else "old-10"}
            rep = {"status": "ok", "run": {"active": not done, "last": last}}
        elif cmd == "analysis_get":
            rtype = "subghz_activity" if self.mode == "fixed" else "lan"
            rep = {"status": "ok", "analysis": {"id": req["id"], "type": rtype, "verdict": "NOTHING FOUND",
                                                "duration_ms": self.elapsed, "run_seq": self.seq + 1,
                                                "completed": self.completed}}
        else:
            rep = {"status": "unknown"}
        rep = _py_tag(json.dumps(rep), cmd, rid if cmd != "analysis_get" else None)
        self.out.append(b'{"evt":{"type":"noise"}}\n')
        self.out.append((json.dumps(rep) + "\n").encode())

    def readline(self):
        return self.out.pop(0) if self.out else b""

    def close(self):
        pass


def test_harness_discards_late_replies_and_sends_ids(monkeypatch):
    monkeypatch.setattr(acc, "POLL_S", 0.0)
    fake = {}

    def opener(port):
        fake["s"] = LateSerial(port)
        return fake["s"]

    with acc.SerialRpc("COM3", opener=opener) as rpc:
        r = rpc.call({"cmd": "verify_pair_code", "code": "AUTO"})
        assert r.get("gui_paired") is True and r["cmd"] == "verify_pair_code"
        res = acc.run_item(rpc, SPECS, 1, 1, sleep=lambda s: None)
    assert res["pass"], res
    assert res["expect_seq"] == 11 and res["seq"] == 11 and res["mode"] == "fixed"
    ids = [w.get("id") for w in fake["s"].written if w["cmd"] != "analysis_get"]
    assert all(isinstance(i, int) for i in ids) and len(set(ids)) == len(ids)
    assert all("id" not in w or w["id"] == "rec-11" for w in fake["s"].written if w["cmd"] == "analysis_get")


def test_harness_bounded_item_finishing_early_passes(monkeypatch):
    monkeypatch.setattr(acc, "POLL_S", 0.0)
    with acc.SerialRpc("COM3", opener=lambda p: LateSerial(p, elapsed=38300, mode="bounded")) as rpc:
        acc.pair(rpc, None)                                  # the device echoes ids: strict matching
        res = acc.run_item(rpc, SPECS, 0, 5, sleep=lambda s: None)
    assert res["pass"], res                                  # 38.3 s of a 45 s bound is correct, not "short"


def test_harness_bounded_item_must_report_completed(monkeypatch):
    monkeypatch.setattr(acc, "POLL_S", 0.0)
    with acc.SerialRpc("COM3", opener=lambda p: LateSerial(p, elapsed=45000, completed=False,
                                                           mode="bounded")) as rpc:
        acc.pair(rpc, None)                                  # the device echoes ids: strict matching
        res = acc.run_item(rpc, SPECS, 0, 5, sleep=lambda s: None)
    assert not res["pass"] and any("completed=true" in p for p in res["problems"])


def test_evaluate_run_modes_and_seq():
    rec = {"type": "lan", "verdict": "INVENTORIED", "duration_ms": 38000, "run_seq": 11}
    ok = {"outcome": "DONE", "elapsed_ms": 38000, "stop_why": "", "completed": True, "seq": 11}
    assert acc.evaluate_run(45000, ok, "lan", rec, mode="bounded", expect_seq=11) == []
    assert any("more than 110" in p for p in
               acc.evaluate_run(30000, ok, "lan", rec, mode="bounded", expect_seq=11))
    assert any("less than 95" in p for p in acc.evaluate_run(45000, ok, "lan", rec, mode="fixed"))
    # a record of ANOTHER run (the hopper's) is never accepted for this run
    other = dict(rec, run_seq=8, type="subghz_activity")
    probs = acc.evaluate_run(45000, ok, "lan", other, mode="bounded", expect_seq=11)
    assert any("belongs to run seq 8" in p for p in probs) and any("record type" in p for p in probs)
    assert any("not the run that was started" in p for p in
               acc.evaluate_run(45000, dict(ok, seq=12), "lan", rec, mode="bounded", expect_seq=11))
    assert any("default_ms 0" in p for p in
               acc.evaluate_run(0, ok, "lan", rec, mode="fixed"))


# =============================================================================
# 6. Bridge: _serial_exchange drops stale lines by cmd
# =============================================================================

class _BridgeSerial:
    def __init__(self, lines):
        self.lines = list(lines)
        self.writes = []

    def write(self, data):
        self.writes.append(json.loads(data.decode().strip()))

    def flush(self):
        pass

    def readline(self):
        return (self.lines.pop(0) + "\n").encode() if self.lines else b""


def test_bridge_serial_exchange_skips_stale_replies():
    br = db.AxoltekDeviceBridge.__new__(db.AxoltekDeviceBridge)
    import threading
    br._inject_lock = threading.Lock()
    br._write_lock = threading.Lock()
    br._inj_status = br._inj_stop = 0
    br._inflight_cmd = ""
    br._inflight_serial = None
    br.device_events = []
    br._event_listeners = []
    br._lock = threading.RLock()
    br.state = {}
    ser = _BridgeSerial([
        json.dumps({"status": "ok", "cmd": "subghz_hop", "outcome": "DONE"}),     # late reply, other command
        json.dumps({"status": "busy", "cmd": "run_start"}),                        # stale busy
        json.dumps({"status": "ok", "cmd": "status", "version": "2.9.4"}),
    ])
    out = br._serial_exchange(ser, {"cmd": "status"}, timeout_ms=500, keepalive=False)
    assert out == {"status": "ok", "cmd": "status", "version": "2.9.4"}
