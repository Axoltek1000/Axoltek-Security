# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""GUI tests for the firmware v2.8 device panels and the earlier GUI gap fixes.

Covers: auth on the new endpoints, server-side input validation, serial_only / busy handling with a
fake bridge, secrets never echoed (WireGuard config, alert-sink key), menu-table sync (firmware ->
bridge -> GUI), transmit confirm gates, "Not assessed" score state, duplicate-id fix, escaping of
device values, TinyUSB port handling. No hardware, serial port or network is touched.
"""
import ast
import collections
import email.message
import io
import json
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import gui_server
from gui_server import OrchestratorHandler
from axoltek.i18n import CATALOG
from axoltek.rf import device_bridge as db
from axoltek.rf.device_bridge import AxoltekDeviceBridge

TOOLS = Path(gui_server.__file__).resolve().parent
PRIV = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
PUB = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
PSK = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE="
WG_CONF = f"""[Interface]
PrivateKey = {PRIV}
Address = 10.8.0.2/32, fd00::2/128
DNS = 1.1.1.1
[Peer]
PublicKey = {PUB}
PresharedKey = {PSK}
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""


def _page():
    tree = ast.parse(Path(gui_server.__file__).read_text(encoding="utf-8"))
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str) \
                and n.value.value.startswith("<!DOCTYPE html>"):
            return n.value.value
    raise AssertionError("page template not found")


PAGE = _page()


def _js_function(name):
    start = PAGE.index(f"function {name}(")
    nxt = re.search(r"\n(?:async )?function \w+\(", PAGE[start + 10:])
    return PAGE[start: start + 10 + (nxt.start() if nxt else len(PAGE))]


def handler(path, body=None, method_headers=None):
    inst = OrchestratorHandler.__new__(OrchestratorHandler)
    inst.path = path
    inst._guard = MagicMock(return_value=True)
    inst.send_json = MagicMock()
    inst.send_error = MagicMock()
    inst.server = SimpleNamespace(_rf_assistant=MagicMock())
    raw = json.dumps(body or {}).encode()
    inst.headers = method_headers or {"Content-Type": "application/json", "Content-Length": str(len(raw))}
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


# ---------------------------------------------------------------- auth (same guard as device endpoints)
@pytest.mark.parametrize("path,method", [("/api/device/feature", "POST"), ("/api/device/alerting/link", "POST"),
                                         ("/api/device/alerting", "GET"), ("/api/device/alerting/package", "GET")])
def test_new_endpoints_require_session_token(path, method, monkeypatch):
    monkeypatch.setattr(gui_server, "ALLOWED_HOSTS", {"127.0.0.1:8765"})
    inst = OrchestratorHandler.__new__(OrchestratorHandler)
    inst.path = path
    hdr = email.message.Message()
    hdr["Host"] = "127.0.0.1:8765"
    hdr["Content-Type"] = "application/json"
    hdr["Content-Length"] = "2"
    inst.headers = hdr
    inst.rfile = io.BytesIO(b"{}")
    inst.send_json = MagicMock()
    inst.send_error = MagicMock()
    inst.server = SimpleNamespace()
    with patch("axoltek.rf.get_shared_bridge", side_effect=AssertionError("bridge must not be reached")):
        (inst.do_POST if method == "POST" else inst.do_GET)()
    inst.send_error.assert_called_once()
    assert inst.send_error.call_args.args[0] == 403
    inst.send_json.assert_not_called()


def test_new_endpoints_reject_foreign_host(monkeypatch):
    monkeypatch.setattr(gui_server, "ALLOWED_HOSTS", {"127.0.0.1:8765"})
    inst = OrchestratorHandler.__new__(OrchestratorHandler)
    inst.path = "/api/device/feature"
    hdr = email.message.Message()
    hdr["Host"] = "evil.example:8765"
    inst.headers = hdr
    inst.send_error = MagicMock()
    inst.send_json = MagicMock()
    inst.do_POST()
    assert inst.send_error.call_args.args[0] == 421


# ---------------------------------------------------------------- server-side input validation
@pytest.mark.parametrize("action,params", [
    ("canary_tripwire", {"ports": [22, 70000]}),
    ("canary_tripwire", {"ports": list(range(1, 14))}),
    ("canary_tripwire", {"enable": "yes"}),
    ("canary_watch", {"interval_min": 1}),
    ("canary_baseline", {"action": "delete"}),
    ("canary_watch_config", {"resolver": "8.8.8"}),
    ("net_diag", {"op": "ping", "host": "a;rm -rf /"}),
    ("net_diag", {"op": "ping", "host": "x" * 64}),
    ("net_diag", {"op": "tcp", "host": "10.0.0.1", "port": 0}),
    ("net_diag", {"op": "tcp", "host": "10.0.0.1"}),
    ("net_diag", {"op": "portscan", "host": "10.0.0.1"}),
    ("net_diag", {"op": "dns"}),
    ("net_diag_target", {"url": "https://evil.example/x"}),
    ("travel_router", {"op": "set_timer", "minutes": 0}),
    ("travel_router", {"op": "regen_pass"}),
    ("spectrum_sweep", {"start_mhz": 350, "stop_mhz": 380}),
    ("spectrum_sweep", {"start_mhz": 433, "stop_mhz": 433.05}),
    ("spectrum_sweep", {"start_mhz": 433, "stop_mhz": 870}),
    ("voice_config", {"mic_gain": 9}),
    ("wg_config", {"config": "[Interface]\nPrivateKey = short\n"}),
    ("wg_config", {"config": WG_CONF.replace("10.8.0.2/32", "10.8.0.2")}),
    ("canary_status", {"evil": 1}),
    ("set_alert_sink", {"url": "http://x", "key_hex": "ab" * 32}),
    ("usb_msc_start", {}),
    ("voice_simulate", {"id": 0}),
    ("factory_reset", {"confirm": True}),
])
def test_invalid_input_is_rejected_before_the_device(action, params, bridge):
    with patch.object(bridge, "send_rpc", side_effect=AssertionError("must not reach the device")):
        out, code = post("/api/device/feature", {"action": action, "params": params}, bridge)
    assert code == 400
    assert out["ok"] is False and out["reason"] == "invalid_input"


def test_valid_requests_are_forwarded_sanitised(bridge):
    with patch.object(bridge, "send_rpc", return_value={"status": "ok"}) as rpc:
        out, _ = post("/api/device/feature", {"action": "canary_tripwire", "params": {"ports": "22, 445,445 3389", "banner": True}}, bridge)
        assert out["ok"] is True
        assert rpc.call_args.args[0] == {"cmd": "canary_tripwire", "ports": [22, 445, 3389], "banner": True}
        post("/api/device/feature", {"action": "net_diag", "params": {"op": "speed"}}, bridge)
        assert rpc.call_args.args[0] == {"cmd": "net_diag", "op": "summary", "throughput": True}
        assert rpc.call_args.kwargs["timeout_ms"] >= 30000
        post("/api/device/feature", {"action": "net_diag", "params": {"op": "tcp", "host": "192.168.1.1", "port": "443"}}, bridge)
        assert rpc.call_args.args[0] == {"cmd": "net_diag", "op": "tcp", "host": "192.168.1.1", "port": 443}
        post("/api/device/feature", {"action": "spectrum_sweep", "params": {"start_mhz": 433.0, "stop_mhz": 434.5}}, bridge)
        assert rpc.call_args.args[0] == {"cmd": "spectrum_sweep", "start_mhz": 433.0, "stop_mhz": 434.5, "bins": 128}


def test_rf_command_applies_the_same_validation(bridge):
    with patch.object(bridge, "send_rpc", side_effect=AssertionError("must not reach the device")):
        out, code = post("/api/rf/command", {"action": "net_diag", "params": {"op": "tcp", "host": "1.2.3.4", "port": 99999}}, bridge)
        assert code == 400 and out["reason"] == "invalid_input"
        out, code = post("/api/rf/command", {"action": "set_alert_sink", "params": {"url": "http://x", "key_hex": "ab" * 32}}, bridge)
        assert code == 400


# ---------------------------------------------------------------- serial_only / busy handling
@pytest.mark.parametrize("reply,reason", [
    ({"status": "error", "cmd": "canary_tripwire", "error": "serial_only"}, "serial_only"),
    ({"status": "busy", "cmd": "canary_status", "reason": "usb_msc_export"}, "busy"),
    ({"status": "error", "cmd": "net_diag", "error": "wifi_sta_offline"}, "wifi_sta_offline"),
    (None, "serial_only"),  # state change, no USB link: never retried over the open pairing AP
])
def test_device_refusals_carry_a_reason_code(reply, reason, bridge):
    with patch.object(bridge, "send_rpc", return_value=reply):
        out, code = post("/api/device/feature", {"action": "canary_tripwire", "params": {"enable": True}}, bridge)
    assert code == 200 and out["ok"] is False and out["reason"] == reason


def test_gui_maps_serial_only_and_busy_to_translated_messages():
    js = PAGE[PAGE.index("const D28_REASONS"):PAGE.index("function d28ReasonText")]
    for code, key in (("serial_only", "dev28.reason_serial_only"), ("busy", "dev28.reason_busy")):
        assert f'{code}: ["{key}"' in js
        assert key in CATALOG


# ---------------------------------------------------------------- secrets are never echoed
def test_wireguard_config_secret_never_echoed_and_serial_only(bridge):
    calls = []

    def fake(payload, timeout_ms=2400, serial_only=False):
        calls.append((dict(payload), serial_only))
        return {"status": "ok", "private_key": PRIV, "echo": "bad " + PRIV, "note": PSK}

    with patch.object(bridge, "send_rpc", side_effect=fake):
        out, code = post("/api/device/feature", {"action": "wg_config", "params": {"config": WG_CONF, "auto_connect": False}}, bridge)
    assert code == 200 and out["ok"] is True
    blob = json.dumps(out)
    assert PRIV not in blob and PSK not in blob and "PrivateKey" not in blob
    assert out["peer_key_prefix"] == PUB[:6] + "..."
    sent, serial_only = calls[0]
    assert serial_only is True
    assert sent["private_key"] == PRIV and sent["preshared_key"] == PSK
    assert sent["address"] == "10.8.0.2/32" and sent["allowed_ips"] == "0.0.0.0/0"
    assert sent["endpoint"] == "vpn.example.com" and sent["endpoint_port"] == 51820 and sent["keepalive"] == 25


def test_wireguard_failure_does_not_echo_config(bridge):
    with patch.object(bridge, "send_rpc", return_value={"status": "error", "error": "serial_only"}):
        out, _ = post("/api/device/feature", {"action": "wg_config", "params": {"config": WG_CONF}}, bridge)
    assert out["ok"] is False and out["reason"] == "serial_only"
    assert PRIV not in json.dumps(out) and PSK not in json.dumps(out)


def test_secret_rpc_never_uses_wifi_fallback(monkeypatch):
    b = AxoltekDeviceBridge()
    monkeypatch.setattr(b, "detect_port", lambda: None)
    monkeypatch.setattr("urllib.request.build_opener", MagicMock(side_effect=AssertionError("HTTP fallback used")))
    res = b.execute_command("wg_config", {"private_key": PRIV, "peer_public_key": PUB, "endpoint": "1.2.3.4",
                                          "address": "10.0.0.2/32"})
    assert res["ok"] is False and res["reason"] == "no_response"
    assert PRIV not in json.dumps(res)


def test_alert_link_never_returns_key_and_rolls_back_on_failure(tmp_path, bridge):
    pytest.importorskip("axoltek.alerting.config")
    from axoltek.alerting import config as acfg
    sent = {}

    def ok_rpc(payload, timeout_ms=2400, serial_only=False):
        sent.update(payload, serial_only=serial_only)
        return {"status": "ok", "configured": True, "host": "http://127.0.0.1"}

    with patch.object(bridge, "send_rpc", side_effect=ok_rpc):
        out = gui_server.alerting_link_device(str(tmp_path), bridge, "lab")
    key = sent["key_hex"]
    assert re.fullmatch(r"[0-9a-f]{64}", key) and sent["serial_only"] is True
    assert out["ok"] is True and key not in json.dumps(out)
    assert out["sink_host"].startswith("http://")
    devices = acfg.load(str(tmp_path)).get("devices") or []
    assert any(d.get("key_hex") == key for d in devices)
    # The serial event pump runs so events between GUI RPCs still reach the forwarder.
    assert bridge._event_pump_thread.is_alive()
    bridge.stop_event_pump()
    bridge.remove_event_listener(bridge._gui_alert_forwarder)

    with patch.object(bridge, "send_rpc", return_value={"status": "error", "error": "serial_only"}):
        out2 = gui_server.alerting_link_device(str(tmp_path), bridge, "lab2")
    assert out2["ok"] is False and out2["reason"] == "serial_only"
    devices = acfg.load(str(tmp_path)).get("devices") or []
    assert len(devices) == 1  # the failed key was removed again


def test_alert_link_endpoint_validates_label(bridge):
    out, code = post("/api/device/alerting/link", {"engagementDir": "./engagement", "label": "<script>"}, bridge)
    assert code == 400 and out["ok"] is False


def test_alerting_status_is_read_only_and_reports_decoy_approver(tmp_path, monkeypatch):
    pytest.importorskip("axoltek.alerting.config")
    (tmp_path / "alerting.json").write_text(json.dumps({"deception": {"autoResponse": {
        "enabled": True, "approvedBy": "Jane Citizen", "approvedAt": "2026-11-01T09:00:00+13:00"}}}), encoding="utf-8")
    monkeypatch.setattr(gui_server, "resolve_eng_dir", lambda raw, allow_examples=False: str(tmp_path))
    monkeypatch.setattr(gui_server, "_alerting_probe", lambda bind, port, timeout=0.6: False)
    req = handler("/api/device/alerting?eng=./engagement")
    req.do_GET()
    out = req.send_json.call_args.args[0]
    assert out["ok"] and out["available"]
    assert out["service"]["running"] is False and "axoltek.alerting serve" in out["service"]["cli"]
    assert out["decoy"]["approved_by"] == "Jane Citizen" and out["decoy"]["enabled"] is True
    assert out["pending"] == []
    assert "key_hex" not in json.dumps(out)


# ---------------------------------------------------------------- menu sync (firmware -> bridge -> GUI)
def _gui_submenus():
    m = re.search(r"const AXOLTEK_SUBMENUS = (\[.*?\n\]);", PAGE, re.S)
    return json.loads(m.group(1))


def test_gui_submenus_match_bridge_exactly():
    assert _gui_submenus() == db.SUBMENU_ITEMS


def test_lcd_static_buttons_match_wifi_menu():
    # The first-paint sub-menu is rendered from SUBMENU_ITEMS when the page is served (all items, not 4).
    html = gui_server.render_lcd_mirror_parts()["submenu_buttons"]
    for i, label in enumerate(db.SUBMENU_ITEMS[0]):
        m = re.search(rf'id="lcd-sub-{i}"[^>]*>▸ ([^<]+)<', html)
        assert m and m.group(1).replace("&amp;", "&") == label
    assert "__LCD_SUBMENU_BUTTONS__" in PAGE


# ---------------------------------------------------------------- transmit confirm gates
def test_transmit_confirm_gates_present():
    assert "function rfConfirmTransmit(" in PAGE and "window.confirm(" in _js_function("rfConfirmTransmit")
    assert "rfConfirmTransmit(" in _js_function("submitRoutedRfChat")
    assert "AXOLTEK_TRANSMIT_SUBMENUS" in _js_function("triggerRfSubmenu")
    assert "RF_TRANSMIT_ACTIONS[action]" in _js_function("triggerRfCommand")
    assert "rfConfirmTransmit(" in _js_function("d28TrStart")
    tx = PAGE[PAGE.index("const RF_TRANSMIT_ACTIONS"):].split("\n", 1)[0]
    for action in ("evil_portal", "subghz_tx", "ir_tx"):
        assert action + ":" in tx
    # The confirm call must come before the request is sent.
    for fn in ("submitRoutedRfChat", "triggerRfSubmenu", "triggerRfCommand"):
        body = _js_function(fn)
        assert body.index("rfConfirmTransmit") < body.index("fetch(")


def test_transmit_submenu_map_points_at_transmitting_items():
    m = re.search(r"const AXOLTEK_TRANSMIT_SUBMENUS = \{(.*?)\};", PAGE, re.S)
    entries = dict((int(k), [int(x) for x in v.split(",")]) for k, v in re.findall(r"(\d+): \[([\d, ]+)\]", m.group(1)))
    names = {db.SUBMENU_ITEMS[mi][ii] for mi, idxs in entries.items() for ii in idxs}
    assert {"3. Captive Portal AP", "11. Travel Router", "4. Saved Remotes (Play)", "5. Universal Remote",
            "4. BadBLE HID Test", "2. Run DuckyScript", "4. Test Projector IR"} <= names
    assert not any("Back to Main" in n or "Spectrum" in n for n in names)


# ---------------------------------------------------------------- other GUI gap fixes
def test_no_duplicate_element_ids_and_preflight_list():
    ids = collections.Counter(re.findall(r'\bid="([^"]+)"', PAGE))
    assert [k for k, v in ids.items() if v > 1] == []
    assert 'id="preflight-list"' in PAGE and 'byId("preflight-list")' in PAGE


@pytest.mark.parametrize("fn", ["loadRfProviders", "rfLoadTz", "rfLoadRadioStations"])
def test_device_values_not_parsed_as_markup(fn):
    assert "innerHTML" not in _js_function(fn)


def test_v28_panels_never_use_inner_html():
    block = PAGE[PAGE.index("// ---- Firmware v2.8 device panels"):PAGE.index("async function runPatchScan")]
    assert "innerHTML" not in block and "insertAdjacentHTML" not in block


def test_score_shows_not_assessed_until_a_check_runs(bridge):
    assert 'id="rf-score-pill" class="pill p-faint" data-i18n-init="dev28.score_not_assessed"' in PAGE
    with patch.object(bridge, "send_rpc", return_value={"status": "ok"}), \
         patch("axoltek.rf.get_shared_bridge", return_value=bridge):
        req = handler("/api/rf/status")
        req.do_GET()
        assert req.send_json.call_args.args[0]["evaluation"]["assessed"] is False
        out, _ = post("/api/rf/command", {"action": "ble_scan"}, bridge)
    assert out["evaluation"]["assessed"] is True
    assert "ev.assessed === false" in _js_function("renderWirelessEvaluation")


def test_voice_stack_labelled_display_only():
    assert 'data-i18n="dev28.voice_stack_display_only"' in PAGE


# ---------------------------------------------------------------- TinyUSB (PID 0x0002) port handling
class _FakeSerial:
    def __init__(self, *a, **k):
        self.log = [("init", a)]
        self.is_open = bool(a)

    def __setattr__(self, k, v):
        if k in ("dtr", "rts"):
            self.log.append((k, v, getattr(self, "is_open", False)))
        object.__setattr__(self, k, v)

    def open(self):
        self.log.append(("open",))
        self.is_open = True


def test_tinyusb_port_opened_without_toggling_lines():
    b = AxoltekDeviceBridge()
    b._note_port_pid("COM11", {"COM11": db.ESP_TINYUSB_PID})
    assert b.port_no_toggle is True and b.detected_usb_pid == 0x0002
    ser = b._open_serial(SimpleNamespace(Serial=_FakeSerial), "COM11", 1.0)
    line_sets = [e for e in ser.log if e[0] in ("dtr", "rts")]
    assert line_sets and all(open_ is False for _, _, open_ in line_sets)  # set before open only
    b._note_port_pid("COM3", {"COM3": db.ESP_USB_JTAG_PID})
    assert b.port_no_toggle is False


def test_detect_port_accepts_tinyusb_pid(monkeypatch):
    if not hasattr(__import__("os"), "name") or __import__("os").name != "nt":
        pytest.skip("Windows registry path")
    import winreg
    b = AxoltekDeviceBridge()
    monkeypatch.setattr(AxoltekDeviceBridge, "_espressif_ports", staticmethod(lambda: {"COM12": db.ESP_TINYUSB_PID}))
    monkeypatch.setattr(winreg, "OpenKey", lambda *a: object())
    vals = iter([("a", "COM5", 1), ("b", "COM12", 1)])

    def enum(_k, _i):
        try:
            return next(vals)
        except StopIteration:
            raise OSError

    monkeypatch.setattr(winreg, "EnumValue", enum)
    monkeypatch.setattr(winreg, "CloseKey", lambda k: None)
    assert b.detect_port() == "COM12"
    assert b.port_no_toggle is True


# ---------------------------------------------------------------- i18n coverage of the new UI
def test_every_new_gui_key_and_help_id_is_in_catalog():
    used = set(re.findall(r'data-i18n(?:-init|-html|-ph|-title|-aria)?="(dev28\.[a-z0-9_]+)"', PAGE))
    used |= set(re.findall(r'\b(?:t|tf)\("(dev28\.[a-z0-9_]+)"', PAGE))
    used |= set(re.findall(r'"(dev28\.[a-z0-9_]+)"', PAGE))
    missing = sorted(k for k in used if k not in CATALOG)
    assert missing == []
    for hid in ("rf.v28", "rf.tripwire", "rf.newdev", "rf.netdiag", "rf.wireguard", "rf.travel",
                "rf.voice_offline", "rf.spectrum", "rf.usb", "rf.alerting"):
        assert f'data-help="{hid}"' in PAGE
        for part in ("title", "what", "when", "safe", "skip"):
            assert CATALOG.get(f"help.{hid}.{part}", "").strip(), f"help.{hid}.{part}"


def test_updated_help_no_longer_claims_no_confirmation():
    for k in ("help.rf.chat.safe", "help.rf.device.safe"):
        assert "no extra confirmation" not in CATALOG[k] and "confirm" in CATALOG[k]
    assert "Tripwire" in CATALOG["guide.g6_use"]
