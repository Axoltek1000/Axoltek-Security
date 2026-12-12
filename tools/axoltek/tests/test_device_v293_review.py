# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Firmware / platform v2.9.3: regressions for the stage-review findings (heap reservation release,
run-record isolation, non-blocking Ollama, privacy capture gating, honest wireless accounting)."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
WD = "Wireless & Physical Security"


# --------------------------------------------------------------------------- report accounting
def _commit(tmp_path, recs):
    from axoltek.rf.capture_findings import commit_analyses
    return commit_analyses(str(tmp_path), recs)


def _model(tmp_path):
    from axoltek.report import model as rm
    return rm.build_report_model(str(tmp_path), persist_lifecycle=False)


def test_error_record_leaves_the_wireless_domain_not_assessed(tmp_path):
    res = _commit(tmp_path, [{"type": "nrf24", "id": "nrf24-3", "ts_ms": 5, "outcome": "ERROR",
                              "reason": "nRF24 not fitted", "duration_ms": 10}])
    assert "NOT-EVALUATED" in res["files"][0]
    body = (tmp_path / "findings" / res["files"][0]).read_text(encoding="utf-8")
    assert "\nevaluated: false\n" in body
    m = _model(tmp_path)
    assert WD not in m["coverage"]["domains_assessed"]
    assert m["maturity_scorecard"][WD]["status"] == "not_assessed"


def test_clean_results_mark_assessed_without_lowering_the_score(tmp_path):
    recs = [{"type": "ble", "id": f"ble-{i}", "ts_ms": i, "outcome": "NOTHING FOUND", "verdict": "NOTHING FOUND",
             "severity": "Info", "duration_ms": 10000} for i in range(6)]
    recs.append({"type": "selftest", "id": "selftest-9", "ts_ms": 99, "outcome": "DONE", "passed": 9, "total": 9,
                 "severity": "Info", "record_role": "instrument_health"})
    _commit(tmp_path, recs)
    m = _model(tmp_path)
    assert WD in m["coverage"]["domains_assessed"]
    row = m["maturity_scorecard"][WD]
    assert row["status"] == "assessed" and row["findings_count"] == 0 and row["score"] == 4.5


def test_plain_nfc_read_never_downgrades_an_audited_card(tmp_path):
    uid = "04A1B2C3D4E5F6"
    audited = {"type": "nfc", "id": "nfc-1", "ts_ms": 1, "uid_hex": uid, "verdict": "DEFAULT-KEYS",
               "severity": "High", "outcome": "DONE", "key_audit": "done"}
    plain = {"type": "nfc", "id": "nfc-2", "ts_ms": 2, "uid_hex": uid, "verdict": "CLONEABLE",
             "severity": "Medium", "outcome": "DONE", "key_audit": "not_run"}
    first = _commit(tmp_path, [audited])
    second = _commit(tmp_path, [plain])
    assert second["kept_stronger"] == first["files"]
    body = (tmp_path / "findings" / first["files"][0]).read_text(encoding="utf-8")
    assert "severity: High" in body


# --------------------------------------------------------------------------- bridge / GUI accounting
def _bare_bridge():
    from axoltek.rf.device_bridge import AxoltekDeviceBridge
    b = AxoltekDeviceBridge.__new__(AxoltekDeviceBridge)
    b.assessed_checks, b.faulted_checks = set(), {}
    return b


@pytest.mark.parametrize("dev_scan", ["timeout", "busy", "error"])
def test_wifi_scan_that_did_not_run_is_faulted(dev_scan):
    b = _bare_bridge()
    b._account_check("wifi_scan", {"ok": True, "networks": [], "device_scan": dev_scan,
                                   "outcome": "ERROR", "fault": f"device_scan {dev_scan}"})
    assert "wifi_scan" in b.faulted_checks and "wifi_scan" not in b.assessed_checks


def test_bridge_wifi_scan_marks_a_missing_device_scan_as_error():
    src = (ROOT / "tools" / "axoltek" / "rf" / "device_bridge.py").read_text(encoding="utf-8")
    blk = src[src.index('if action == "wifi_scan":'):src.index('if action == "wifi_promisc":')]
    assert 'out["outcome"] = "ERROR"' in blk and "last_device_outcome" in blk
    gs = (ROOT / "tools" / "gui_server.py").read_text(encoding="utf-8")
    assert 'eval_res["assessed"] = True\n' not in gs


def test_partial_fault_flags_the_score_partial():
    import gui_server
    b = _bare_bridge()
    b.assessed_checks = {"wifi_scan"}
    b.faulted_checks = {"nrf24_sweep": {"outcome": "ERROR", "reason": "nRF24 not fitted"}}
    ev = {"score": 10.0, "rating": "Excellent", "assessed": True, "findings": []}
    gui_server.rf_apply_faults(b, ev)
    assert ev["partial"] is True and "Partial (1 checks not evaluated)" in ev["rating"]
    clean = {"score": 10.0, "rating": "Excellent", "assessed": True, "findings": []}
    b.faulted_checks = {}
    gui_server.rf_apply_faults(b, clean)
    assert clean["partial"] is False and clean["rating"] == "Excellent"


# --------------------------------------------------------------------------- tutorial runner fails closed
class _NoPrivacyBridge:
    def __init__(self, raise_on_privacy=True, frame_privacy=True):
        self.calls, self.raise_on_privacy, self.frame_privacy = [], raise_on_privacy, frame_privacy

    def request_run_stop(self):
        self.calls.append("stop")

    def _v29_rpc(self, action, params):
        self.calls.append((action, params))
        if action == "privacy_mode":
            if self.raise_on_privacy:
                raise RuntimeError("unknown command")
            return {"privacy_mode": params.get("on")}

    def send_rpc(self, payload, timeout_ms=0, serial_only=False):
        self.calls.append(("send", payload, serial_only))

    def capture_screen(self):
        from axoltek.rf import device_bridge as db
        cap = {"png": db.rgb565be_to_png(b"\x00\x00\xff\xff\x00\x00\xf8\x00", 2, 2), "uniform": False}
        if self.frame_privacy:
            cap["privacy_mode"] = True
        return cap


def _shots():
    return {"shots": [{"file": "home-main-menu.png", "page": "getting-started", "kind": "menu", "caption": "x",
                       "steps": [{"rpc": "ui_goto", "menu": 0, "sub": -1}, {"capture": True}]}]}


def test_tutorial_runner_writes_nothing_without_privacy_mode(tmp_path):
    from axoltek.rf.tutorial_shots import run_shotlist
    br = _NoPrivacyBridge(raise_on_privacy=True)
    res = run_shotlist(br, _shots(), tmp_path, sleep=lambda s: None)
    assert res["written"] == [] and res["failed"][0]["error"] == "privacy_mode_unavailable"
    assert not list(Path(tmp_path).glob("*.png"))
    assert not any(c == "stop" or (isinstance(c, tuple) and c[0] == "ui_goto") for c in br.calls)


def test_tutorial_runner_refuses_an_unconfirmed_frame(tmp_path):
    from axoltek.rf.tutorial_shots import run_shotlist
    br = _NoPrivacyBridge(raise_on_privacy=False, frame_privacy=False)
    res = run_shotlist(br, _shots(), tmp_path, sleep=lambda s: None)
    assert res["written"] == [] and "privacy_mode_unavailable" in res["failed"][0]["error"]
    assert not list(Path(tmp_path).glob("*.png"))


def test_set_privacy_reads_the_wrapped_bridge_reply():
    """Regression (2026-11-20 on hardware): AxoltekDeviceBridge._v29_rpc wraps the device reply in
    {"ok", "action", "result": {...}}. The runner must read the confirmation from "result" and still
    fail closed when it is missing or wrong."""
    from axoltek.rf import tutorial_shots as ts

    class Wrapped:
        def __init__(self, reply):
            self.reply = reply

        def _v29_rpc(self, action, params):
            return self.reply(params)

    ok = Wrapped(lambda p: {"ok": True, "action": "privacy_mode",
                            "result": {"status": "ok", "privacy_mode": p["on"]}})
    assert ts._set_privacy(ok, True) is True
    assert ts._set_privacy(ok, False) is True
    wrong = Wrapped(lambda p: {"ok": True, "result": {"status": "ok", "privacy_mode": not p["on"]}})
    assert ts._set_privacy(wrong, True) is False
    missing = Wrapped(lambda p: {"ok": True, "result": {"status": "ok"}})
    assert ts._set_privacy(missing, True) is False
    flat = Wrapped(lambda p: {"status": "ok", "privacy_mode": p["on"]})
    assert ts._set_privacy(flat, True) is True
