# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Firmware v2.9.3: IR teach & test, screenshot privacy mode and the single version constant.

Firmware checks read the source (the tree is gitignored; they skip when it is absent). Bridge,
GUI, findings, i18n and tutorial-runner checks always run.
"""
import json
import re
from pathlib import Path

import pytest

import gui_server
from axoltek import i18n
from axoltek.rf import capture_findings as cf
from axoltek.rf import device_bridge as db
from axoltek.rf.tutorial_shots import run_shotlist

TOOLS = Path(gui_server.__file__).resolve().parent
REPO = TOOLS.parent


# --------------------------------------------------------------------------- bridge
def test_bridge_payloads_and_serial_only():
    assert {"ir_teach", "privacy_mode"} <= db.V29_SERIAL_ONLY_ACTIONS
    assert not ({"ir_teach", "privacy_mode"} & db.V29_HTTP_OK_ACTIONS)
    br = db.AxoltekDeviceBridge.__new__(db.AxoltekDeviceBridge)
    assert br._v29_payload("ir_teach", {"op": "start", "device_class": "access"}) == \
        {"cmd": "ir_teach", "op": "start", "device_class": "access"}
    assert br._v29_payload("ir_teach", {}) == {"cmd": "ir_teach", "op": "status"}
    for bad in ({"op": "send"}, {"op": "answer"}, {"op": "start", "device_class": "car"}):
        with pytest.raises(ValueError):
            br._v29_payload("ir_teach", bad)
    assert br._v29_payload("privacy_mode", {"on": True}) == {"cmd": "privacy_mode", "on": True}
    for bad in ({}, {"on": "yes"}, {"on": True, "fixed_clock": 1}):
        with pytest.raises(ValueError):
            br._v29_payload("privacy_mode", bad)


# --------------------------------------------------------------------------- GUI
def test_gui_gates_teach_start_as_transmit_and_never_exposes_sends():
    assert gui_server.rf_transmit_kind("ir_teach", {"op": "start"}) == "ir_teach"
    assert gui_server.rf_transmit_kind("ir_teach", {"op": "status"}) == ""
    assert gui_server.rf_transmit_kind("ir_teach", {"op": "cancel"}) == ""
    kind, region, refusal = gui_server.rf_transmit_gate("ir_teach", {"op": "start"}, {"region": "NZ"})
    assert refusal and refusal[1] == 428
    kind, region, refusal = gui_server.rf_transmit_gate("ir_teach", {"op": "start"},
                                                        {"region": "NZ", "transmitConfirm": "TRANSMIT"})
    assert kind == "ir_teach" and refusal is None
    v = gui_server.DEVICE_FEATURE_VALIDATORS["ir_teach"]
    assert v({"op": "start", "device_class": "alarm"}) == {"op": "start", "device_class": "alarm"}
    assert v({"op": "cancel", "device_class": "alarm"}) == {"op": "cancel"}
    for bad in ({"op": "send"}, {"op": "start", "variant": 1}, {"op": "answer", "yes": True}):
        with pytest.raises(gui_server.DeviceInputError):
            v(bad)
    assert "privacy_mode" in gui_server.RF_COMMAND_REFUSED_MODULE_ACTIONS
    assert "privacy_mode" not in gui_server.DEVICE_FEATURE_VALIDATORS


def test_gui_panel_strings_are_translated_everywhere():
    keys = [k for k in i18n.CATALOG if k.startswith("dev293.irt_")]
    assert len(keys) == 21
    src = Path(gui_server.__file__).read_text(encoding="utf-8")
    for k in keys:
        assert k in src, k
    for lang in i18n.LANGUAGES:
        if lang == "en":
            continue
        loc = json.loads((TOOLS / "axoltek" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        for k in keys:
            assert loc.get(k), (lang, k)
            assert set(re.findall(r"\{\w+\}", loc[k])) == set(re.findall(r"\{\w+\}", i18n.CATALOG[k])), (lang, k)


# --------------------------------------------------------------------------- tutorial runner
class _Bridge:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def request_run_stop(self):
        self.calls.append("stop")

    def _v29_rpc(self, action, params):
        self.calls.append((action, params))
        if action == "privacy_mode":
            return {"privacy_mode": params.get("on")}   # v2.9.3 review: device confirms

    def send_rpc(self, payload, timeout_ms=0, serial_only=False):
        self.calls.append(("send", payload, serial_only))

    def capture_screen(self):
        if self.fail:
            raise RuntimeError("cable pulled")
        return {"png": db.rgb565be_to_png(b"\x00\x00\xff\xff\x00\x00\xf8\x00", 2, 2), "uniform": False, "privacy_mode": True}


def _shots():
    return {"shots": [{"file": "home-main-menu.png", "page": "getting-started", "kind": "menu", "caption": "x",
                       "steps": [{"rpc": "ui_goto", "menu": 0, "sub": -1}, {"capture": True}]}]}


@pytest.mark.parametrize("fail", [False, True])
def test_tutorial_runner_turns_privacy_on_first_and_off_last(tmp_path, fail):
    br = _Bridge(fail)
    run_shotlist(br, _shots(), tmp_path, sleep=lambda s: None)
    assert br.calls[0] == ("privacy_mode", {"on": True})
    assert br.calls[-1] == ("privacy_mode", {"on": False})


def test_tutorial_runner_still_turns_privacy_off_when_the_run_raises(tmp_path, monkeypatch):
    import axoltek.rf.tutorial_shots as ts
    br = _Bridge()

    def boom(*a, **k):
        raise RuntimeError("bad")
    monkeypatch.setattr(ts, "_run_shots", boom)
    with pytest.raises(RuntimeError):
        run_shotlist(br, _shots(), tmp_path, sleep=lambda s: None)
    assert br.calls == [("privacy_mode", {"on": True}), ("privacy_mode", {"on": False})]


# --------------------------------------------------------------------------- findings
def _rec(**kw):
    base = {"type": "ir_teach", "id": "ir_teach-3", "ts_ms": 1, "protocol": "Samsung32", "captures": 3,
            "consistency": "decoded_match", "attempts": 1, "variants_total": 9}
    base.update(kw)
    return base


def test_teach_findings_by_device_class_and_outcome():
    tv = cf.analysis_to_finding(_rec(outcome="DONE", verdict="REPLAYABLE (no rolling/auth)", severity="Info",
                                     device_class="consumer", working_variant="Samsung32 38k x2"))
    assert tv["severity"] == "Info" and "replayed" in tv["title"] and "TV" in tv["assets"]
    gate = cf.analysis_to_finding(_rec(outcome="DONE", verdict="REPLAYABLE (no rolling/auth)", severity="High",
                                       device_class="access"))
    assert gate["severity"] == "High" and gate["attack_path"]
    none = cf.analysis_to_finding(_rec(outcome="NOTHING FOUND", verdict="NOT-REPRODUCED", severity="Info", attempts=9))
    assert "could not be reproduced" in none["title"] and "not proof" in none["description"]
    stop = cf.analysis_to_finding(_rec(outcome="STOPPED", verdict="PARTIAL", severity="Info"))
    assert "not evaluated" in stop["title"] and "NOT a pass" in stop["description"]
    assert tv["check_id"] == "axoltek.capture.irteach" and tv["workstream"] == "wireless"
