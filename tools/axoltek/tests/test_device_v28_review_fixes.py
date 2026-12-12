# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""Regression tests for the v2.8 device review fixes:

* /api/rf/command refuses module RPCs that have no server-side validator
  (usb_msc_start / usb_msc_stop / voice_simulate), like set_alert_sink.
* Every state-changing module RPC is serial-only (no plain-HTTP pairing-AP fallback).
* Serial device events already buffered before an RPC are kept, and a background
  event pump reads the USB link between RPCs while a forwarder is registered.
* Tripwire polling is skipped while the Wireless tab is hidden or a poll is pending.
* Translations of the reworded safety texts are not stale copies of the old text.

No hardware, serial port or network is touched.
"""
import json
import subprocess
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import gui_server
from axoltek.rf import device_bridge as db
from axoltek.rf.device_bridge import AxoltekDeviceBridge

from test_gui_v28_device_panels import PAGE, _js_function, post  # noqa: E402

TOOLS = Path(gui_server.__file__).resolve().parent
REPO = TOOLS.parent
LOCALE_DIR = TOOLS / "axoltek" / "locales"
LANGS = ("de", "es", "fr", "it", "ja", "ko", "pt", "zh-Hans", "zh-Hant")
EVT = {"v": 1, "device_id": "a1b2c3d4e5f6", "seq": 3, "boot": 77, "ts": "", "type": "canary_hit",
       "src_ip": "192.168.1.50", "src_mac": "", "dst_port": 445, "detail": "tripwire 445"}


@pytest.fixture
def bridge():
    b = AxoltekDeviceBridge("TEST_ONLY")
    b.cached_networks = []
    return b


# ---------------------------------------------------------------- /api/rf/command bypass
@pytest.mark.parametrize("action,params", [
    ("usb_msc_start", {"writable": True}),
    ("usb_msc_start", {}),
    ("usb_msc_stop", {}),
    ("voice_simulate", {"id": 3}),
    ("voice_simulate", {"id": 0}),
    ("VOICE_SIMULATE", {"id": 0}),
    (" usb_msc_start ", {"writable": True}),
])
def test_rf_command_refuses_unvalidated_module_rpcs(action, params, bridge):
    with patch.object(bridge, "send_rpc", side_effect=AssertionError("must not reach the device")):
        out, code = post("/api/rf/command", {"action": action, "params": params}, bridge)
    assert code == 400 and out["ok"] is False
    assert out.get("reason") == "not_allowed"


def test_every_module_rpc_is_validated_or_refused():
    refused = gui_server.RF_COMMAND_REFUSED_MODULE_ACTIONS
    for action in db.MODULE_RPC_COMMANDS:
        assert action in gui_server.DEVICE_FEATURE_VALIDATORS or action in refused, action
    assert {"usb_msc_start", "usb_msc_stop", "voice_simulate"} <= refused
    assert not (refused & set(gui_server.DEVICE_FEATURE_VALIDATORS))


def test_rf_command_still_forwards_validated_and_legacy_actions(bridge):
    with patch.object(bridge, "send_rpc", return_value={"status": "ok"}) as rpc:
        out, code = post("/api/rf/command", {"action": "usb_msc_status", "params": {}}, bridge)
        assert code == 200 and out["ok"] is True
        assert rpc.call_args.args[0] == {"cmd": "usb_msc_status"}


# ---------------------------------------------------------------- serial-only for state changes
READ_ONLY = {"canary_status", "canary_hits", "canary_devices", "canary_alerts", "net_diag", "wg_status",
             "usb_mode_info", "usb_msc_status", "spectrum_presets", "spectrum_sweep", "voice_status"}


def test_serial_only_set_covers_every_mutating_module_rpc():
    for action in db.MODULE_RPC_COMMANDS:
        if action in READ_ONLY:
            assert not db.module_rpc_is_serial_only(action, {}), action
        elif action == "travel_router":
            assert not db.module_rpc_is_serial_only(action, {"op": "status"})
            assert not db.module_rpc_is_serial_only(action, {})
            for op in ("start", "stop", "set_timer", "regen_pass"):
                assert db.module_rpc_is_serial_only(action, {"op": op}), op
        else:
            assert db.module_rpc_is_serial_only(action, {}), action
    for a in ("net_diag_target", "voice_wake", "voice_config", "canary_tripwire", "wg_connect", "usb_msc_start"):
        assert a in db.MUTATING_SERIAL_ONLY_ACTIONS


@pytest.mark.parametrize("action,params", [
    ("net_diag_target", {"host": "192.168.1.1"}),
    ("voice_wake", {"enable": True}),
    ("voice_config", {"mic_gain": 4}),
    ("canary_tripwire", {"enable": True}),
    ("canary_watch", {"enable": True}),
    ("canary_baseline", {"action": "start"}),
    ("canary_watch_config", {"resolver": "1.1.1.1"}),
    ("canary_test_event", {}),
    ("wg_connect", {}),
    ("wg_disconnect", {}),
    ("wg_clear", {}),
    ("wg_auto", {"enabled": True}),
    ("travel_router", {"op": "start"}),
    ("travel_router", {"op": "set_timer", "minutes": 30}),
    ("usb_msc_start", {"writable": False}),
    ("usb_msc_stop", {}),
    ("voice_simulate", {"id": 3}),
])
def test_state_changes_never_use_the_http_fallback(action, params, monkeypatch):
    b = AxoltekDeviceBridge()
    monkeypatch.setattr(b, "detect_port", lambda: None)
    monkeypatch.setattr("urllib.request.build_opener", MagicMock(side_effect=AssertionError("HTTP fallback used")))
    res = b.execute_command(action, params)
    assert res["ok"] is False and res["reason"] == "serial_only"


def test_state_change_in_wifi_ap_mode_is_refused_without_http(monkeypatch):
    b = AxoltekDeviceBridge()
    b.transport_mode = "wifi_ap"
    monkeypatch.setattr("urllib.request.build_opener", MagicMock(side_effect=AssertionError("HTTP fallback used")))
    res = b.execute_command("net_diag_target", {"host": "192.168.1.1"})
    assert res["ok"] is False and res["reason"] == "serial_only"


def test_read_only_module_rpcs_keep_the_wifi_fallback(monkeypatch):
    b = AxoltekDeviceBridge()
    seen = []

    def fake(payload, timeout_ms=2400, serial_only=False):
        seen.append((payload["cmd"], serial_only))
        return {"status": "ok"}

    monkeypatch.setattr(b, "send_rpc", fake)
    for action, params in (("canary_status", {}), ("net_diag", {"op": "info"}), ("travel_router", {"op": "status"}),
                           ("spectrum_presets", {})):
        assert b.execute_command(action, params)["ok"] is True
    assert all(so is False for _, so in seen)
    b.execute_command("travel_router", {"op": "stop"})
    assert seen[-1] == ("travel_router", True)


def test_no_response_over_usb_is_reported_as_no_response(monkeypatch):
    b = AxoltekDeviceBridge()
    monkeypatch.setattr(b, "detect_port", lambda: "COM3")
    monkeypatch.setattr(b, "send_rpc", lambda *a, **k: None)
    res = b.execute_command("canary_tripwire", {"enable": True})
    assert res["ok"] is False and res["reason"] == "no_response"


# ---------------------------------------------------------------- serial device events
class _BufSerial:
    def __init__(self, data):
        self._data = data
        self.reset_called = False

    @property
    def in_waiting(self):
        return len(self._data)

    def read(self, n):
        out, self._data = self._data[:n], self._data[n:]
        return out

    def reset_input_buffer(self):
        self.reset_called = True
        self._data = b""


def test_buffered_events_are_kept_before_the_input_buffer_is_reset(bridge):
    seen = []
    bridge.add_event_listener(seen.append)
    raw = (json.dumps({"evt": EVT}) + "\r\n" + '{"status":"ok","stale":1}\r\nnoise\r\n{"evt":{"type":"bogus"}}\n').encode()
    ser = _BufSerial(raw)
    assert bridge._drain_buffered_events(ser) == 1
    assert seen == [EVT] and ser.reset_called


def test_send_rpc_no_longer_discards_queued_events_blindly():
    src = Path(db.__file__).read_text(encoding="utf-8")
    body = src[src.index("    def send_rpc("):src.index("    def _merge_status_fields(")]
    assert "self._drain_buffered_events(ser)" in body
    assert "ser.reset_input_buffer()" not in body


def test_event_pump_polls_only_while_a_listener_is_registered(bridge, monkeypatch):
    calls = []
    started = threading.Event()

    def fake_poll(duration_ms=1500):
        calls.append(duration_ms)
        started.set()
        time.sleep(duration_ms / 1000.0)
        return []

    monkeypatch.setattr(bridge, "poll_device_events", fake_poll)
    assert bridge.start_event_pump(window_ms=20, gap_s=0.01) is True
    try:
        time.sleep(0.15)
        assert calls == []  # no forwarder registered -> the port is left alone
        bridge.add_event_listener(lambda e: None)
        assert started.wait(3.0)
        assert bridge.start_event_pump() is False  # only one pump per bridge
    finally:
        bridge.stop_event_pump()
        bridge._event_pump_thread.join(3.0)
    assert not bridge._event_pump_thread.is_alive()


def test_gui_link_starts_the_event_pump():
    src = Path(gui_server.__file__).read_text(encoding="utf-8")
    fn = src[src.index("def alerting_link_device("):src.index("class OrchestratorHandler(")]
    assert fn.index("bridge.add_event_listener(fwd)") < fn.index('getattr(bridge, "start_event_pump"')


# ---------------------------------------------------------------- tripwire polling guard
def test_tripwire_poll_skips_hidden_tab_and_pending_poll():
    tick = _js_function("d28TripTick")
    assert "d28TripBusy" in tick and "finally" in tick
    assert "d28WirelessShown()" in tick and "document.hidden" in tick
    shown = _js_function("d28WirelessShown")
    assert 'byId("wireless-security-tab")' in shown and "offsetParent" in shown
    toggle = _js_function("d28OnToggle")
    assert "setInterval(() => d28TripTick(det, false), 5000)" in toggle
    assert "setInterval(() => { if (!document.hidden && det.open) d28TripRefresh(); }" not in toggle


# ---------------------------------------------------------------- stale translations
REWORDED = ("help.rf.chat.safe", "help.rf.device.safe", "help.rf.mirror.safe", "help.rf.mirror.what",
            "help.rf.score.safe", "guide.g6_use", "guide.g6_skip")
# Phrases of the old, now false, texts (e.g. "without further confirmation", "starts at 10").
STALE_PHRASES = {
    "de": ("ohne weitere Bestätigung", "beginnt bei 10 und sinkt nur", "vier Tasten"),
    "es": ("sin confirmación adicional", "empieza en 10 y solo baja", "cuatro botones"),
    "fr": ("sans confirmation supplémentaire", "part de 10 et ne baisse que", "quatre boutons"),
    "it": ("senza ulteriori conferme", "parte da 10 e scende solo", "quattro pulsanti"),
    "ja": ("追加の確認なし", "10 から始まり、チェックで問題が見つかったときだけ", "右の 4 つ"),
    "ko": ("추가 확인 없이", "10에서 시작해 점검에서 문제가 발견될 때만", "오른쪽 4개"),
    "pt": ("sem confirmação extra", "começa em 10 e só cai", "quatro botões"),
    "zh-Hans": ("无需额外确认", "从 10 分开始，只有", "右侧四个"),
    "zh-Hant": ("不會再額外確認", "從 10 開始，只有", "右側四個"),
}


@pytest.mark.parametrize("lang", LANGS)
def test_reworded_safety_texts_are_retranslated(lang):
    data = json.loads((LOCALE_DIR / f"{lang}.json").read_text(encoding="utf-8"))
    for key in REWORDED:
        val = data[key]
        for phrase in STALE_PHRASES[lang]:
            assert phrase not in val, (lang, key, phrase)
    assert "10" in data["help.rf.score.safe"]
    assert "replay" in data["help.rf.chat.safe"]


def _git(*args):
    return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, timeout=60)


def _head_catalog(tmp_path):
    src = _git("show", "HEAD:tools/axoltek/i18n.py")
    en = _git("show", "HEAD:tools/axoltek/locales/en.json")
    if src.returncode != 0:
        return None
    pkg = tmp_path / "head_i18n"
    (pkg / "locales").mkdir(parents=True)
    (pkg / "i18n.py").write_bytes(src.stdout)
    (pkg / "locales" / "en.json").write_bytes(en.stdout if en.returncode == 0 else b"{}")
    import importlib.util
    spec = importlib.util.spec_from_file_location("_axoltek_head_i18n", pkg / "i18n.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return dict(mod.CATALOG)


def test_no_translation_left_stale_when_its_english_source_changed(tmp_path):
    """Flags any locale value still byte-identical to HEAD whose English source changed since HEAD."""
    try:
        head_cat = _head_catalog(tmp_path)
    except (OSError, subprocess.SubprocessError):
        head_cat = None
    if head_cat is None:
        pytest.skip("git HEAD not available")
    from axoltek.i18n import CATALOG
    changed = [k for k in CATALOG if k in head_cat and head_cat[k] != CATALOG[k]]
    stale = []
    for lang in LANGS:
        res = _git("show", f"HEAD:tools/axoltek/locales/{lang}.json")
        if res.returncode != 0:
            continue
        head_loc = json.loads(res.stdout.decode("utf-8"))
        cur = json.loads((LOCALE_DIR / f"{lang}.json").read_text(encoding="utf-8"))
        for k in changed:
            if k in head_loc and k in cur and cur[k] == head_loc[k] and cur[k] != CATALOG[k]:
                stale.append(f"{lang}:{k}")
    assert stale == [], f"translations not updated after the English text changed: {stale[:20]}"
