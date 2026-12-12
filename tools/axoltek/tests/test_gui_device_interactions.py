# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
"""GUI requests must never replace an action with an unsolicited radio scan."""
import io
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from gui_server import OrchestratorHandler
from axoltek.rf.device_bridge import AxoltekDeviceBridge


def handler(path, body=None):
    instance = OrchestratorHandler.__new__(OrchestratorHandler)
    instance.path = path
    instance._guard = MagicMock(return_value=True)
    instance.send_json = MagicMock()
    instance.send_error = MagicMock()
    instance.server = SimpleNamespace(_rf_assistant=MagicMock())
    raw = json.dumps(body or {}).encode()
    instance.headers = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    instance.rfile = io.BytesIO(raw)
    return instance


def test_show_pin_command_does_not_scan_and_replace_pairing_screen():
    bridge = AxoltekDeviceBridge("TEST_ONLY")
    bridge.cached_networks = []
    with patch.object(bridge, "send_rpc", return_value={"status": "ok"}) as rpc, \
         patch.object(bridge, "scan_wifi_airspace", side_effect=AssertionError("Unexpected scan")), \
         patch("axoltek.rf.get_shared_bridge", return_value=bridge):
        request = handler("/api/rf/command", {"action": "show_pair_code"})
        request.do_POST()
    assert request.send_json.call_args.args[0]["ok"] is True
    assert rpc.call_count == 1
    assert rpc.call_args.args[0] == {"cmd": "show_pair_code"}


def test_status_refresh_does_not_scan_or_navigate():
    bridge = AxoltekDeviceBridge("TEST_ONLY")
    with patch.object(bridge, "send_rpc", return_value={"status": "ok"}) as rpc, \
         patch.object(bridge, "scan_wifi_airspace", side_effect=AssertionError("Unexpected scan")), \
         patch("axoltek.rf.get_shared_bridge", return_value=bridge):
        request = handler("/api/rf/status")
        request.do_GET()
    assert request.send_json.call_args.args[0]["ok"] is True
    assert rpc.call_count == 1
    assert rpc.call_args.args[0] == {"cmd": "status"}


def test_device_error_reaches_gui():
    bridge = AxoltekDeviceBridge("TEST_ONLY")
    with patch.object(bridge, "send_rpc", return_value={"status": "invalid_pin"}), \
         patch("axoltek.rf.get_shared_bridge", return_value=bridge):
        request = handler("/api/rf/command", {"action": "pair_device", "params": {"pin": "000000"}})
        request.do_POST()
    result = request.send_json.call_args.args[0]
    assert result["ok"] is False
    assert "invalid_pin" in result["error"]
